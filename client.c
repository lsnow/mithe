#include <sys/socket.h>
#include <sys/epoll.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/err.h>
#include "trojan.h"
#include "udp.h"

/* Bound pipelined bytes so they fit alongside the Trojan header. */
#define SOCKS5_READ_LIMIT 512
#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_UDP_ASSOCIATE 0x03

int client_init(server_context_t *ctx)
{
    config_t *cfg = ctx->config;
    ctx->listen_fd = create_listening_socket(ctx);
    if (ctx->listen_fd < 0) {
        LOG_ERROR("Failed to create listening socket on %s:%d: %s",
                  cfg->local_addr, cfg->local_port, strerror(errno));
        return -1;
    }
    connection_t *listener = connection_new(ctx->listen_fd, CONN_TYPE_CLIENT);
    if (!listener || connection_register(ctx, listener, EPOLLIN) < 0) {
        return -1;
    }
    LOG_INFO("Client listening on %s:%d", cfg->local_addr, cfg->local_port);
    return 0;
}

void client_handle_accept(server_context_t *ctx)
{
    struct sockaddr_storage client_addr;
    socklen_t addr_len = sizeof(client_addr);
    int client_fd = accept_inbound(ctx, (struct sockaddr *)&client_addr, &addr_len);
    if (client_fd < 0) {
        return;
    }
    connection_t *conn = connection_new(client_fd, CONN_TYPE_CLIENT);
    if (!conn) {
        close(client_fd);
        return;
    }
    conn->inbound = true;
    conn->state = CONN_STATE_SOCKS5_AUTH;
    if (connection_register(ctx, conn, EPOLLIN | EPOLLOUT | EPOLLET) < 0) {
        return;
    }
    char host[NI_MAXHOST], port[NI_MAXSERV];
    if (!getnameinfo((struct sockaddr *)&client_addr, addr_len, host, sizeof(host),
                     port, sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV)) {
        LOG_INFO("New client connection from %s port %s", host, port);
    }
}

static void handle_socks5_auth(connection_t *conn, server_context_t *ctx)
{
    buffer_t *in = &conn->tx_buf;
    if (!buffer_acquire(ctx, in) || buffer_read_from_socket(in, conn->fd, SOCKS5_READ_LIMIT) < 0) {
        connection_close(conn, ctx);
        return;
    }
    uint8_t *data = buffer_read_ptr(in);
    if (buffer_avail_read(in) < 2 || buffer_avail_read(in) < 2u + data[1]) {
        buffer_recycle(ctx, in);
        return;
    }
    bool ok = data[0] == 5 && memchr(data + 2, 0, data[1]);
    uint8_t resp[] = {5, ok ? 0 : 0xff};
    if (send(conn->fd, resp, sizeof(resp), MSG_NOSIGNAL) != sizeof(resp) || !ok) {
        connection_close(conn, ctx);
        return;
    }
    buffer_advance_read(in, 2u + data[1]);
    buffer_compact(in);
    conn->state = CONN_STATE_SOCKS5_REQ;
}

static int setup_tls(connection_t *remote)
{
    config_t *cfg = remote->config;
    const char *name = cfg->ssl.sni[0] ? cfg->ssl.sni : cfg->remote_addr;
    remote->ssl = SSL_new(cfg->tls);
    if (!remote->ssl || !SSL_set_fd(remote->ssl, remote->fd)) {
        return -1;
    }
    SSL_set_connect_state(remote->ssl);
    struct in6_addr ip;
    bool numeric = inet_pton(AF_INET, name, &ip) == 1 || inet_pton(AF_INET6, name, &ip) == 1;
    if (!numeric && !SSL_set_tlsext_host_name(remote->ssl, name)) {
        return -1;
    }
    if (cfg->ssl.verify && cfg->ssl.verify_hostname) {
        X509_VERIFY_PARAM *param = SSL_get0_param(remote->ssl);
        int ok = numeric ? X509_VERIFY_PARAM_set1_ip_asc(param, name)
                         : X509_VERIFY_PARAM_set1_host(param, name, 0);
        if (!ok) {
            return -1;
        }
    }
    return 0;
}

static void start_tunnel(connection_t *conn, server_context_t *ctx);

static void handle_socks5_req(connection_t *conn, server_context_t *ctx)
{
    buffer_t *in = &conn->tx_buf;
    if (!buffer_acquire(ctx, in) || buffer_read_from_socket(in, conn->fd, SOCKS5_READ_LIMIT) < 0) {
        connection_close(conn, ctx);
        return;
    }
    uint8_t cmd;
    size_t consumed = 0;
    int result = socks5_parse_request(buffer_read_ptr(in), buffer_avail_read(in), conn->dest_addr,
                                      &conn->dest_port, &consumed, &cmd);
    if (result > 0) {
        buffer_recycle(ctx, in);
        return;
    }
    if (result < 0) {
        connection_close(conn, ctx);
        return;
    }
    conn->state = cmd == SOCKS5_CMD_UDP_ASSOCIATE ? CONN_STATE_SOCKS5_UDP : CONN_STATE_INIT;
    if (cmd == SOCKS5_CMD_CONNECT && ctx->driver && ctx->driver->connect_stream) {
        ctx->driver->connect_stream(ctx, conn, consumed);
        return;
    }
    buffer_advance_read(in, consumed);
    if (cmd == SOCKS5_CMD_UDP_ASSOCIATE && buffer_avail_read(in)) {
        connection_close(conn, ctx);
        return;
    }
    connection_t *remote = preconnect_take(ctx, conn->config);
    if (remote) {
        remote->peer = conn;
        conn->peer = remote;
        start_tunnel(remote, ctx);
        return;
    }
    remote = connection_new(-1, CONN_TYPE_CLIENT);
    if (!remote) {
        connection_close(conn, ctx);
        return;
    }
    remote->peer = conn;
    conn->peer = remote;
    dial_start(ctx, remote, conn->config->remote_addr, conn->config->remote_port);
}

/* Called once before epoll registration for a deferred Fast Open connect.
 * Only drive OpenSSL here: application writes require both TCP and TLS completion.
 * Return -1 only for a transport failure during the speculative first write. */
int client_handshake_step(connection_t *conn, server_context_t *ctx)
{
    if (!conn->ssl) {
        conn->tls_started_us = monotonic_us();
        /* A deferred TFO candidate may create SSL before it wins the race. */
        bool transport = (conn->race_owner ? conn->race_owner : conn)->transport != NULL;
        if (setup_tls(conn) < 0 || (transport && !ctx->driver->client_tls(conn->ssl))) {
            ctx->tls_failed++;
            LOG_ERROR("Cannot initialize client TLS");
            connection_close(conn, ctx);
            return 0;
        }
        if (!transport && tls_offer_session(conn->config, conn->ssl)) {
            ctx->tls_offered++;
        }
    }
    ERR_clear_error();
    int ret = SSL_do_handshake(conn->ssl);
    if (ret <= 0) {
        int err = SSL_get_error(conn->ssl, ret);
        if (conn->state == CONN_STATE_CONNECTING && err == SSL_ERROR_SYSCALL) {
            return -1;
        }
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            ctx->tls_failed++;
            long verify = SSL_get_verify_result(conn->ssl);
            if (verify != X509_V_OK) {
                tls_record_verify_error(ctx, verify);
                LOG_ERROR("TLS certificate verification failed: %s", X509_verify_cert_error_string(verify));
            } else {
                LOG_ERROR("TLS handshake failed (SSL error %d): %s", err,
                          ERR_error_string(ERR_get_error(), NULL));
            }
            connection_close(conn, ctx);
        }
        return 0;
    }
    return 1;
}

static void handshake_complete(connection_t *conn, server_context_t *ctx)
{
    if (conn->dial_deadline_ms && dial_expire(ctx, conn, monotonic_ms())) return;
    /* Dedicated transports finish dialing only after application negotiation. */
    if (!conn->transport) dial_complete(ctx, conn);
    if (conn->config->tcp.fast_open) {
        record_syn_data(ctx, conn->fd);
    }
    latency_record(&ctx->monitor.tls, conn->tls_started_us);
    tls_record_handshake(ctx, conn->ssl);
    if (conn->transport) {
        if (!ctx->driver->tls_ready(ctx, conn)) connection_close(conn, ctx);
        return;
    }
    if (conn->preconnect_slot) {
        preconnect_ready(ctx, conn);
        return;
    }
    start_tunnel(conn, ctx);
}

/* Both fresh and preconnected TLS sockets send exactly one standard header. */
static void start_tunnel(connection_t *conn, server_context_t *ctx)
{
    connection_t *local = conn->peer;
    bool udp = local->state == CONN_STATE_SOCKS5_UDP;
    if (!buffer_acquire(ctx, &conn->tx_buf)) {
        connection_close(conn, ctx);
        return;
    }
    int len = trojan_build_header(buffer_write_ptr(&conn->tx_buf), conn->config->password_hashes[0],
                                  local->dest_addr, local->dest_port,
                                  udp ? SOCKS5_CMD_UDP_ASSOCIATE : SOCKS5_CMD_CONNECT);
    buffer_advance_write(&conn->tx_buf, len);
    if (udp) {
        if (udp_start(ctx, conn) < 0) {
            uint8_t reply[10];
            socks5_build_response(reply, 1, NULL, 0);
            send(local->fd, reply, sizeof(reply), MSG_NOSIGNAL);
            connection_close(conn, ctx);
        } else {
            udp_process(ctx, conn);
        }
        return;
    }
    /* Transfer any pipelined bytes once, after the request but before relay. */
    size_t early = buffer_avail_read(&local->tx_buf);
    if (early > buffer_avail_write(&conn->tx_buf)) {
        connection_close(conn, ctx);
        return;
    }
    memcpy(buffer_write_ptr(&conn->tx_buf), buffer_read_ptr(&local->tx_buf), early);
    buffer_advance_write(&conn->tx_buf, early);
    ctx->upstream_bytes += early;
    buffer_advance_read(&local->tx_buf, early);
    buffer_compact(&local->tx_buf);
    len = socks5_build_response(buffer_write_ptr(&local->tx_buf), 0, NULL, 0);
    buffer_advance_write(&local->tx_buf, len);
    conn->state = local->state = CONN_STATE_PROXYING;
    connection_start_timer(ctx, conn);
    local->activity_ms = conn->activity_ms;
    connection_relay(conn, ctx, 0);
}

void client_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if ((events & EPOLLERR) || ((events & EPOLLHUP) && conn->state != CONN_STATE_PROXYING)) {
        connection_close(conn, ctx);
        return;
    }
    if (conn->preconnect_slot && (events & EPOLLRDHUP)) {
        connection_close(conn, ctx);
        return;
    }
    /* ET: advance immediately after each transition, without waiting for a new edge. */
    if (conn->state == CONN_STATE_SOCKS5_AUTH) {
        handle_socks5_auth(conn, ctx);
    }
    if (conn->state == CONN_STATE_SOCKS5_REQ) {
        handle_socks5_req(conn, ctx);
        if (conn->state == CONN_STATE_SOCKS5_UDP && (events & EPOLLRDHUP)) {
            connection_close(conn, ctx);
        }
        return;
    }
    if (conn->state == CONN_STATE_SOCKS5_UDP) {
        /* The TCP control channel carries no further SOCKS5 data. */
        if ((events & (EPOLLRDHUP | EPOLLIN)) ||
            buffer_write_to_socket(&conn->tx_buf, conn->fd) < 0) {
            connection_close(conn, ctx);
        } else {
            buffer_recycle(ctx, &conn->tx_buf);
        }
        return;
    }
    if (conn->state == CONN_STATE_CONNECTING && (events & EPOLLOUT)) {
        conn->state = CONN_STATE_HANDSHAKING;
        connection_start_timer(ctx, conn);
    }
    if (conn->state == CONN_STATE_HANDSHAKING) {
        if (client_handshake_step(conn, ctx) > 0) {
            handshake_complete(conn, ctx);
        }
    } else if (conn->state == CONN_STATE_PROXYING) {
        connection_relay(conn, ctx, events);
    }
    if (conn->state == CONN_STATE_PRECONNECTED && !preconnect_healthy(conn)) {
        connection_close(conn, ctx);
    }
}
