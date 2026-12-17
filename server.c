#include "trojan.h"
#include "udp.h"
#include <sys/epoll.h>
#include <unistd.h>
#include <errno.h>
#include <openssl/err.h>

int server_init(server_context_t *ctx)
{
    config_t *cfg = ctx->config;
    ctx->listen_fd = create_listening_socket(cfg->local_addr, cfg->local_port, cfg->tcp.reuse_port);
    if (ctx->listen_fd < 0) {
        LOG_ERROR("Failed to create listening socket: %s", strerror(errno));
        return -1;
    }
    ctx->ssl_ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx->ssl_ctx || !SSL_CTX_use_certificate_chain_file(ctx->ssl_ctx, cfg->ssl.cert) ||
        !SSL_CTX_use_PrivateKey_file(ctx->ssl_ctx, cfg->ssl.key, SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx->ssl_ctx)) {
        LOG_ERROR("Server TLS configuration failed: %s", ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }
    if (cfg->ssl.partial_write) {
        SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    }
    if (cfg->ssl.accept_moving_write_buffer) {
        SSL_CTX_set_mode(ctx->ssl_ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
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
    int fd = accept4(ctx->listen_fd, NULL, NULL, SOCK_NONBLOCK);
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
        connection_free(conn);
        return;
    }
    SSL_set_accept_state(conn->ssl);
    conn->state = CONN_STATE_HANDSHAKING;
    connection_register(ctx, conn, EPOLLIN | EPOLLOUT | EPOLLET);
}

static void handle_trojan_header(connection_t *conn, server_context_t *ctx)
{
    buffer_t *in = &conn->rx_buf;
    if (buffer_read_from_ssl(in, conn->ssl) < 0) {
        connection_close(conn, ctx);
        return;
    }
    size_t avail = buffer_avail_read(in);
    if (!avail) {
        return;
    }
    size_t consumed = 0;
    uint8_t command;
    int ret = trojan_parse_header(buffer_read_ptr(in), avail, ctx->config->password,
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
    const char *addr = ret < 0 ? ctx->config->target_addr : conn->dest_addr;
    uint16_t port = ret < 0 ? ctx->config->target_port : conn->dest_port;
    connection_t *dest = connection_new(-1, CONN_TYPE_SERVER);
    if (!dest) {
        connection_close(conn, ctx);
        return;
    }
    dest->peer = conn;
    conn->peer = dest;
    memcpy(buffer_write_ptr(&dest->tx_buf), buffer_read_ptr(in) + consumed, avail - consumed);
    buffer_advance_write(&dest->tx_buf, avail - consumed);
    buffer_advance_read(in, avail);
    buffer_compact(in);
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
                connection_close(conn, ctx);
            }
            return;
        }
        conn->state = CONN_STATE_TROJAN_HEADER;
    }
    if (conn->state == CONN_STATE_TROJAN_HEADER) {
        handle_trojan_header(conn, ctx);
        return;
    }
    if (conn->state == CONN_STATE_CONNECTING && (events & EPOLLOUT)) {
        conn->state = conn->peer->state = CONN_STATE_PROXYING;
        conn->activity_ms = conn->peer->activity_ms = monotonic_ms();
    }
    if (conn->state == CONN_STATE_PROXYING) {
        connection_relay(conn, ctx);
    }
}
