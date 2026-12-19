#include "trojan.h"
#include "udp.h"
#include <stdlib.h>
#include <openssl/err.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

connection_t *connection_new(int fd, conn_type_t type)
{
    connection_t *conn = calloc(1, sizeof(*conn));
    if (!conn) {
        return NULL;
    }

    conn->fd = fd;
    conn->type = type;
    conn->state = CONN_STATE_INIT;
    conn->peer = NULL;

    return conn;
}

void connection_free(connection_t *conn)
{
    if (!conn) {
        return;
    }

    if (conn->ssl) {
        if (!conn->write_closed && SSL_is_init_finished(conn->ssl)) {
            SSL_shutdown(conn->ssl);
        }
        SSL_free(conn->ssl);
    }

    if (conn->fd >= 0) {
        close(conn->fd);
    }

    free(conn->tx_buf.data);
    config_release(conn->config);
    free(conn);
}

void connection_close(connection_t *conn, server_context_t *ctx)
{
    if (!conn || conn->state == CONN_STATE_CLOSING) {
        return;
    }
    /* Candidate sockets borrow the owner's configuration and are not linked
     * into ctx->connections. Fatal TLS/watch errors abort the logical dial. */
    if (conn->race_owner) {
        connection_close(conn->race_owner, ctx);
        return;
    }
    if (conn->dial_started_us) {
        ctx->monitor.dial_active--;
        conn->dial_started_us = 0;
    }
    if (conn->endpoint && conn->type == CONN_TYPE_SERVER) ctx->driver->target_failed(ctx, conn);
    if (conn->transport) ctx->driver->detach(ctx, conn);
    if (conn->preconnect_slot) {
        preconnect_closed(ctx, conn);
    }
    if (conn->inbound && conn->state == CONN_STATE_PROXYING) {
        ctx->monitor.tcp_active--;
    }
    conn->state = CONN_STATE_CLOSING;
    if (conn->inbound) {
        ctx->active_connections--;
    }
    if (conn->udp) {
        ctx->udp_sessions--;
    }
    dial_cancel(ctx, conn);
    if (conn->fd >= 0) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->fd, NULL);
        if (conn->fd == ctx->listen_fd) {
            ctx->listen_fd = -1;
            ctx->listener = NULL;
        }
    }
    if (conn->prev) {
        conn->prev->next = conn->next;
    } else {
        ctx->connections = conn->next;
    }
    if (conn->next) {
        conn->next->prev = conn->prev;
    }
    conn->next = ctx->retired;
    ctx->retired = conn;

    udp_cleanup(conn);

    connection_t *peer = conn->peer;
    conn->peer = NULL;
    if (peer) {
        peer->peer = NULL;
        connection_close(peer, ctx);
    }
}

/* Send only our FIN or close_notify; the reverse stream is still readable. */
static int finish_write(connection_t *dst)
{
    if (dst->write_closed) {
        return 0;
    }
    if (dst->ssl) {
        ERR_clear_error();
        int ret = SSL_shutdown(dst->ssl);
        if (ret < 0) {
            int err = SSL_get_error(dst->ssl, ret);
            return (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) ? 0 : -1;
        }
    } else if (shutdown(dst->fd, SHUT_WR) < 0 && errno != ENOTCONN) {
        return -1;
    }
    dst->write_closed = true;
    return 0;
}

/* One spare per event loop keeps the unblocked relay path allocation-free.
 * Only the current owner may use the storage, including across SSL retries. */
bool buffer_acquire(server_context_t *ctx, buffer_t *buf)
{
    if (!buf->data) {
        buf->data = ctx->spare_buffer ? ctx->spare_buffer : malloc(MAX_BUFFER_SIZE);
        ctx->spare_buffer = NULL;
    }
    return buf->data != NULL;
}

void buffer_recycle(server_context_t *ctx, buffer_t *buf)
{
    if (!buf->data || buffer_avail_read(buf)) {
        return;
    }
    if (ctx->spare_buffer) {
        free(buf->data);
    } else {
        ctx->spare_buffer = buf->data;
    }
    *buf = (buffer_t){0};
}

static int read_tcp(buffer_t *buf, int fd, size_t limit, bool short_read_ok, bool *drained);

/* Never change a pending SSL_write buffer. A writable event on dst resumes
 * the paused read on src without a fresh EPOLLIN event. */
static int relay_drain(connection_t *src, connection_t *dst, server_context_t *ctx,
                       bool short_read_ok, bool *wrote)
{
    buffer_t *out = &dst->tx_buf;
    bool drained = false;
    for (;;) {
        if (buffer_avail_read(out)) {
            int n = dst->ssl ? buffer_write_to_ssl(out, dst->ssl)
                             : buffer_write_to_socket(out, dst->fd);
            if (n > 0) {
                *wrote = true;
            }
            if (n < 0 || buffer_avail_read(out)) {
                return n;
            }
            buffer_compact(out);
        }
        if (src->read_eof) {
            return finish_write(dst);
        }
        if (drained) {
            return 0;
        }
        int n = src->ssl ? buffer_read_from_ssl(out, src->ssl, &drained)
                         : read_tcp(out, src->fd, MAX_BUFFER_SIZE, short_read_ok, &drained);
        if (n == BUFFER_EOF) {
            src->read_eof = true;
            return finish_write(dst);
        }
        if (n <= 0) {
            return n;
        }
        if (src->inbound) {
            ctx->upstream_bytes += n;
        } else {
            ctx->downstream_bytes += n;
        }
    }
}

static int relay_direction(connection_t *src, connection_t *dst, server_context_t *ctx,
                           bool short_read_ok)
{
    if (!buffer_acquire(ctx, &dst->tx_buf)) {
        return -1;
    }
    bool wrote = false;
    int result = relay_drain(src, dst, ctx, short_read_ok, &wrote);
    /* One clock sample per batch, not per 16 KiB write. */
    if (wrote) {
        src->activity_ms = dst->activity_ms = monotonic_ms();
    }
    buffer_recycle(ctx, &dst->tx_buf);
    return result;
}

void connection_relay(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    connection_t *peer = conn->peer;
    bool starting = !events;
    if (starting) ctx->monitor.tcp_active++;
    bool readable = events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLHUP);
    bool short_read_ok = (events & EPOLLIN) && !(events & (EPOLLPRI | EPOLLRDHUP | EPOLLHUP));
    /* TLS reads may need a write edge. Plain TCP reads do not. */
    if (!peer || ((starting || buffer_avail_read(&conn->tx_buf) || peer->read_eof) &&
                  relay_direction(peer, conn, ctx, false) < 0) ||
        ((starting || readable || conn->ssl) && relay_direction(conn, peer, ctx, short_read_ok) < 0) ||
        (conn->write_closed && peer->write_closed)) {
        connection_close(conn, ctx);
    }
}

/* SYN data is not implied by successful setsockopt or connect. */
void record_syn_data(server_context_t *ctx, int fd)
{
#ifdef TCPI_OPT_SYN_DATA
    struct tcp_info info = {0};
    socklen_t len = sizeof(info);
    if (!getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) && (info.tcpi_options & TCPI_OPT_SYN_DATA)) {
        ctx->tfo_syn_data++;
    }
#else
    (void)ctx;
    (void)fd;
#endif
}

int create_listening_socket(server_context_t *ctx)
{
    const config_t *cfg = ctx->config;
    const char *addr = cfg->local_addr;
    uint16_t port = cfg->local_port;
    struct sockaddr_storage local = {0};
    struct sockaddr_in *v4 = (struct sockaddr_in *)&local;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&local;
    socklen_t len;
    if (inet_pton(AF_INET, addr, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
        len = sizeof(*v4);
    } else if (inet_pton(AF_INET6, addr, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
        len = sizeof(*v6);
    } else {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(local.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (cfg->tcp.reuse_port) {
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
    }

    if (bind(fd, (struct sockaddr *)&local, len) < 0) {
        close(fd);
        return -1;
    }

    /* Only the TLS listener is eligible, never the local SOCKS listener. */
    if (cfg->run_type == RUN_SERVER && cfg->tcp.fast_open) {
#ifdef TCP_FASTOPEN
        int qlen = cfg->tcp.fast_open_qlen;
        ctx->tfo_listener = setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN, &qlen, sizeof(qlen)) == 0;
#endif
        if (!ctx->tfo_listener) {
            ctx->tfo_fallbacks++;
            LOG_WARN("TCP Fast Open unavailable on TLS listener; using ordinary TCP");
        }
    }
    if (listen(fd, DEFAULT_BACKLOG) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

/* High-performance buffer I/O functions */

int buffer_read_from_socket(buffer_t *buf, int fd, size_t limit)
{
    return read_tcp(buf, fd, limit, false, NULL);
}

static int read_tcp(buffer_t *buf, int fd, size_t limit, bool short_read_ok, bool *drained)
{
    if (limit > MAX_BUFFER_SIZE) {
        return -1;
    }
    int total_read = 0;
    while (buf->write_pos < limit) {
        ssize_t n = recv(fd, buffer_write_ptr(buf), limit - buf->write_pos, 0);
        if (n > 0) {
            buffer_advance_write(buf, n);
            total_read += n;
            /* On a normal Linux TCP read edge, a short recv exhausts the
             * stream (epoll(7)). Other paths must probe for FIN or EAGAIN. */
            if (short_read_ok && buf->write_pos < limit) {
                *drained = true;
                break;
            }
        } else if (n == 0) {
            return total_read ? total_read : BUFFER_EOF;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                if (drained) *drained = true;
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
    }
    
    return total_read;
}

int buffer_write_to_socket(buffer_t *buf, int fd)
{
    int total_written = 0;
    
    while (buffer_avail_read(buf) > 0) {
        ssize_t n = send(fd, buffer_read_ptr(buf), buffer_avail_read(buf), MSG_NOSIGNAL);
        if (n > 0) {
            buffer_advance_read(buf, n);
            total_written += n;
        } else if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
    }
    
    return total_written;
}

int buffer_read_from_ssl(buffer_t *buf, SSL *ssl, bool *drained)
{
    int total_read = 0;
    
    while (1) {
        if (buffer_avail_write(buf) == 0) {
            buffer_compact(buf);
            if (buffer_avail_write(buf) == 0) {
                break;
            }
        }
        
        ERR_clear_error();
        int n = SSL_read(ssl, buffer_write_ptr(buf), (int)buffer_avail_write(buf));
        if (n > 0) {
            buffer_advance_write(buf, n);
            total_read += n;
        } else {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                if (drained) *drained = true;
                break;
            }
            if (err == SSL_ERROR_ZERO_RETURN) {
                return total_read ? total_read : BUFFER_EOF;
            }
            return -1;
        }
    }
    
    return total_read;
}

int buffer_write_to_ssl(buffer_t *buf, SSL *ssl)
{
    int total_written = 0;
    
    while (buffer_avail_read(buf) > 0) {
        ERR_clear_error();
        int n = SSL_write(ssl, buffer_read_ptr(buf), (int)buffer_avail_read(buf));
        if (n > 0) {
            buffer_advance_read(buf, n);
            total_written += n;
        } else {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                break;
            }
            return -1;
        }
    }
    
    return total_written;
}
