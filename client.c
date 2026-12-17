#include <sys/socket.h>
#include <sys/epoll.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/err.h>
#include "trojan.h"
#include "udp.h"

#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_UDP_ASSOCIATE 0x03

int client_init(server_context_t *ctx)
{
    config_t *cfg = ctx->config;
    ctx->listen_fd = create_listening_socket(cfg->local_addr, cfg->local_port, cfg->tcp.reuse_port);
    if (ctx->listen_fd < 0) {
        LOG_ERROR("Failed to create listening socket on %s:%d: %s",
                  cfg->local_addr, cfg->local_port, strerror(errno));
        return -1;
    }
    ctx->ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx->ssl_ctx) {
        LOG_ERROR("Failed to create SSL context: %s", ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }
    if (cfg->ssl.verify) {
        SSL_CTX_set_verify(ctx->ssl_ctx, SSL_VERIFY_PEER, NULL);
        const char *cert = cfg->ssl.cert;
        int ok = *cert ? SSL_CTX_load_verify_locations(ctx->ssl_ctx, cert, NULL)
                       : SSL_CTX_set_default_verify_paths(ctx->ssl_ctx);
        if (!ok) {
            LOG_ERROR("Cannot load trusted certificates: %s", ERR_error_string(ERR_get_error(), NULL));
            return -1;
        }
    }
    if (cfg->ssl.partial_write) {
        SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    }
    if (cfg->ssl.accept_moving_write_buffer) {
        SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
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
    int client_fd = accept4(ctx->listen_fd, (struct sockaddr *)&client_addr, &addr_len,
                            SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (client_fd < 0) {
        return;
    }
    connection_t *conn = connection_new(client_fd, CONN_TYPE_CLIENT);
    if (!conn) {
        close(client_fd);
        return;
    }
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
    buffer_t *in = &conn->rx_buf;
    if (buffer_read_from_socket(in, conn->fd) < 0) {
        connection_close(conn, ctx);
        return;
    }
    uint8_t *data = buffer_read_ptr(in);
    if (buffer_avail_read(in) < 2 || buffer_avail_read(in) < 2u + data[1]) {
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

static int setup_tls(connection_t *remote, server_context_t *ctx)
{
    config_t *cfg = ctx->config;
    const char *name = cfg->ssl.sni[0] ? cfg->ssl.sni : cfg->remote_addr;
    remote->ssl = SSL_new(ctx->ssl_ctx);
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

static void handle_socks5_req(connection_t *conn, server_context_t *ctx)
{
    buffer_t *in = &conn->rx_buf;
    if (buffer_read_from_socket(in, conn->fd) < 0) {
        connection_close(conn, ctx);
        return;
    }
    uint8_t cmd;
    size_t consumed = 0;
    int result = socks5_parse_request(buffer_read_ptr(in), buffer_avail_read(in), conn->dest_addr,
                                      &conn->dest_port, &consumed, &cmd);
    if (result > 0) {
        return;
    }
    if (result < 0) {
        connection_close(conn, ctx);
        return;
    }
    conn->state = cmd == SOCKS5_CMD_UDP_ASSOCIATE ? CONN_STATE_SOCKS5_UDP : CONN_STATE_INIT;
    buffer_advance_read(in, consumed);
    buffer_compact(in);
    connection_t *remote = connection_new(-1, CONN_TYPE_CLIENT);
    if (!remote) {
        connection_close(conn, ctx);
        return;
    }
    remote->peer = conn;
    conn->peer = remote;
    dial_start(ctx, remote, ctx->config->remote_addr, ctx->config->remote_port);
}

static void handle_handshaking(connection_t *conn, server_context_t *ctx)
{
    ERR_clear_error();
    int ret = SSL_do_handshake(conn->ssl);
    if (ret <= 0) {
        int err = SSL_get_error(conn->ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            LOG_ERROR("SSL handshake failed: %s", ERR_error_string(ERR_get_error(), NULL));
            connection_close(conn, ctx);
        }
        return;
    }
    connection_t *local = conn->peer;
    bool udp = local->state == CONN_STATE_SOCKS5_UDP;
    int len = trojan_build_header(buffer_write_ptr(&conn->tx_buf), ctx->config->password,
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
    len = socks5_build_response(buffer_write_ptr(&local->tx_buf), 0, NULL, 0);
    buffer_advance_write(&local->tx_buf, len);
    conn->state = local->state = CONN_STATE_PROXYING;
    conn->activity_ms = local->activity_ms = monotonic_ms();
}

void client_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if ((events & EPOLLERR) || ((events & EPOLLHUP) && conn->state != CONN_STATE_PROXYING)) {
        connection_close(conn, ctx);
        return;
    }
    /* ET: advance immediately after each transition, without waiting for a new edge. */
    if (conn->state == CONN_STATE_SOCKS5_AUTH) {
        handle_socks5_auth(conn, ctx);
    }
    if (conn->state == CONN_STATE_SOCKS5_REQ) {
        handle_socks5_req(conn, ctx);
    }
    if (conn->state == CONN_STATE_SOCKS5_UDP) {
        /* The TCP control channel carries no further SOCKS5 data. */
        if ((events & EPOLLRDHUP) || buffer_avail_read(&conn->rx_buf) ||
            buffer_read_from_socket(&conn->rx_buf, conn->fd) != 0 ||
            buffer_write_to_socket(&conn->tx_buf, conn->fd) < 0) {
            connection_close(conn, ctx);
        }
        return;
    }
    if (conn->state == CONN_STATE_CONNECTING && (events & EPOLLOUT)) {
        if (setup_tls(conn, ctx) < 0) {
            connection_close(conn, ctx);
            return;
        }
        conn->state = CONN_STATE_HANDSHAKING;
        conn->activity_ms = monotonic_ms();
    }
    if (conn->state == CONN_STATE_HANDSHAKING) {
        handle_handshaking(conn, ctx);
    }
    if (conn->state == CONN_STATE_PROXYING) {
        connection_relay(conn, ctx);
    }
}
