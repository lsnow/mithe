#include "trojan.h"
#include "udp.h"
#include <sys/epoll.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/err.h>

int server_init(server_context_t *ctx)
{
    config_t *cfg = ctx->config;
    ctx->listen_fd = create_listening_socket(ctx);
    if (ctx->listen_fd < 0) {
        LOG_ERROR("Failed to create listening socket: %s", strerror(errno));
        return -1;
    }
    connection_t *listener = connection_new(ctx->listen_fd, CONN_TYPE_SERVER);
    if (!listener || connection_register(ctx, listener, EPOLLIN) < 0) {
        return -1;
    }
    LOG_INFO("Server listening on %s:%d", cfg->local_addr, cfg->local_port);
    return 0;
}

void server_handle_accept(server_context_t *ctx)
{
    int fd = accept_inbound(ctx, NULL, NULL);
    if (fd < 0) {
        return;
    }
    connection_t *conn = connection_new(fd, CONN_TYPE_SERVER);
    if (!conn) {
        close(fd);
        return;
    }
    conn->ssl = SSL_new(ctx->ssl_ctx);
    if (!conn->ssl || !SSL_set_fd(conn->ssl, fd)) {
        ctx->tls_failed++;
        LOG_ERROR("Cannot initialize server TLS");
        connection_free(conn);
        return;
    }
    SSL_set_accept_state(conn->ssl);
    conn->inbound = true;
    conn->tls_started_us = monotonic_us();
    conn->state = CONN_STATE_HANDSHAKING;
    connection_register(ctx, conn, EPOLLIN | EPOLLOUT | EPOLLET);
}

static uint16_t fallback_port(const config_t *cfg, SSL *ssl)
{
    const unsigned char *selected;
    unsigned int len;
    SSL_get0_alpn_selected(ssl, &selected, &len);
    for (size_t i = 0; len && i < cfg->ssl.override_count; i++) {
        const char *name = cfg->ssl.overrides[i].protocol;
        if (strlen(name) == len && !memcmp(selected, name, len)) {
            return cfg->ssl.overrides[i].port;
        }
    }
    return cfg->target_port;
}

static void handle_trojan_header(connection_t *conn, server_context_t *ctx)
{
    buffer_t *in = &conn->tx_buf;
    if (!buffer_acquire(ctx, in) || buffer_read_from_ssl(in, conn->ssl, NULL) < 0) {
        connection_close(conn, ctx);
        return;
    }
    size_t avail = buffer_avail_read(in);
    if (!avail) {
        buffer_recycle(ctx, in);
        return;
    }
    size_t consumed = 0;
    uint8_t command;
    int ret = trojan_parse_header(buffer_read_ptr(in), avail, conn->config,
                                  conn->dest_addr, &conn->dest_port, &consumed, &command);
    if (ret > 0) {
        return; /* Incomplete header, wait for another TLS record. */
    }
    if (ret == 0 && command == 0x03) {
        buffer_advance_read(in, consumed);
        if (udp_start(ctx, conn) < 0) {
            connection_close(conn, ctx);
        } else {
            udp_process(ctx, conn);
        }
        return;
    }
    if (ret < 0) {
        ctx->fallbacks++;
    }
    const char *addr = ret < 0 ? conn->config->target_addr : conn->dest_addr;
    uint16_t port = ret < 0 ? fallback_port(conn->config, conn->ssl) : conn->dest_port;
    connection_t *dest = connection_new(-1, CONN_TYPE_SERVER);
    if (!dest) {
        connection_close(conn, ctx);
        return;
    }
    dest->peer = conn;
    conn->peer = dest;
    /* Transfer ownership of pipelined bytes without copying the payload. */
    buffer_advance_read(in, consumed);
    ctx->upstream_bytes += buffer_avail_read(in);
    dest->tx_buf = *in;
    *in = (buffer_t){0};
    buffer_recycle(ctx, &dest->tx_buf);
    conn->state = CONN_STATE_INIT; /* Only the outgoing fd completes connect(). */
    dial_start(ctx, dest, addr, port);
}

void server_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if ((events & EPOLLERR) || ((events & EPOLLHUP) && conn->state != CONN_STATE_PROXYING)) {
        connection_close(conn, ctx);
        return;
    }
    if (conn->state == CONN_STATE_HANDSHAKING) {
        ERR_clear_error();
        int ret = SSL_do_handshake(conn->ssl);
        if (ret <= 0) {
            int err = SSL_get_error(conn->ssl, ret);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                ctx->tls_failed++;
                log_msg(LOG_ALL, "Server TLS handshake failed (SSL error %d): %s", err,
                        ERR_error_string(ERR_get_error(), NULL));
                connection_close(conn, ctx);
            }
            return;
        }
        if (ctx->tfo_listener) {
            record_syn_data(ctx, conn->fd);
        }
        latency_record(&ctx->monitor.tls, conn->tls_started_us);
        tls_record_handshake(ctx, conn->ssl);
        if (ctx->driver && ctx->driver->tls_ready(ctx, conn)) return;
        conn->state = CONN_STATE_TROJAN_HEADER;
    }
    if (conn->state == CONN_STATE_TROJAN_HEADER) {
        handle_trojan_header(conn, ctx);
        return;
    }
    bool starting = conn->state == CONN_STATE_CONNECTING;
    if (starting && (events & EPOLLOUT)) {
        conn->state = conn->peer->state = CONN_STATE_PROXYING;
        connection_start_timer(ctx, conn);
        conn->peer->activity_ms = conn->activity_ms;
    }
    if (conn->state == CONN_STATE_PROXYING) {
        connection_relay(conn, ctx, starting ? 0 : events);
    }
}
