#include "udp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <openssl/err.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

#define UDP_TARGETS 64

/* One TLS connection owns the association and its datagram sockets. All three
 * descriptors point to the same epoll object and are drained together. */
struct udp_session {
    int sockets[2];
    struct sockaddr_storage client;
    bool pinned;
    uint8_t targets[UDP_TARGETS][19];
    unsigned cursor;
    uint8_t input[UDP_FRAME_MAX];
    size_t used;
    udp_packet_t pending;
    uint8_t output[UDP_FRAME_MAX];
    size_t sent;
    size_t queued;
};

static socklen_t addr_size(const struct sockaddr_storage *addr)
{
    return addr->ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
}

static void set_port(struct sockaddr_storage *addr, uint16_t port)
{
    if (addr->ss_family == AF_INET) {
        ((struct sockaddr_in *)addr)->sin_port = htons(port);
    } else {
        ((struct sockaddr_in6 *)addr)->sin6_port = htons(port);
    }
}

static int open_socket(server_context_t *ctx, connection_t *tls, int family)
{
    int *slot = &tls->udp->sockets[family == AF_INET6];
    if (*slot >= 0) {
        return *slot;
    }
    int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct epoll_event ev = { .events = EPOLLIN | EPOLLET, .data.ptr = tls };
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        close(fd);
        return -1;
    }
    *slot = fd;
    return fd;
}

void udp_cleanup(connection_t *tls)
{
    if (!tls->udp) {
        return;
    }
    for (int i = 0; i < 2; i++) {
        if (tls->udp->sockets[i] >= 0) {
            close(tls->udp->sockets[i]);
        }
    }
    free(tls->udp);
    tls->udp = NULL;
}

int udp_start(server_context_t *ctx, connection_t *tls)
{
    if (ctx->udp_sessions >= ctx->config->max_udp_sessions) {
        ctx->udp_rejected++;
        return -1;
    }
    struct udp_session *s = tls->udp = calloc(1, sizeof(*s));
    if (!s) {
        return -1;
    }
    ctx->udp_sessions++;
    s->sockets[0] = s->sockets[1] = -1;
    tls->state = CONN_STATE_UDP_TUNNEL;
    connection_start_timer(ctx, tls);
    if (tls->type == CONN_TYPE_SERVER) {
        /* The first datagrams may share the record containing the request. */
        s->used = buffer_avail_read(&tls->tx_buf);
        memcpy(s->input, buffer_read_ptr(&tls->tx_buf), s->used);
        buffer_advance_read(&tls->tx_buf, s->used);
        buffer_recycle(ctx, &tls->tx_buf);
        return 0;
    }

    connection_t *control = tls->peer;
    struct sockaddr_storage local;
    socklen_t len = sizeof(local);
    if (getsockname(control->fd, (struct sockaddr *)&local, &len) < 0) {
        return -1;
    }
    int fd = open_socket(ctx, tls, local.ss_family);
    set_port(&local, 0);
    if (fd < 0 || bind(fd, (struct sockaddr *)&local, len) < 0 ||
        getsockname(fd, (struct sockaddr *)&local, &len) < 0) {
        return -1;
    }
    len = sizeof(s->client);
    if (getpeername(control->fd, (struct sockaddr *)&s->client, &len) < 0) {
        return -1;
    }
    set_port(&s->client, control->dest_port);
    s->pinned = control->dest_port != 0;
    if (!buffer_acquire(ctx, &control->tx_buf)) {
        return -1;
    }
    buffer_compact(&control->tx_buf);
    uint8_t *reply = buffer_write_ptr(&control->tx_buf);
    reply[0] = 5;
    reply[1] = reply[2] = 0;
    buffer_advance_write(&control->tx_buf, 3 + udp_address(reply + 3, &local));
    int result = buffer_write_to_socket(&control->tx_buf, control->fd);
    buffer_recycle(ctx, &control->tx_buf);
    return result < 0 ? -1 : 0;
}

/* Accept replies only from endpoints used by this association. */
static bool known_target(struct udp_session *s, const uint8_t *address, size_t len)
{
    for (unsigned i = 0; i < UDP_TARGETS; i++) {
        if (!memcmp(s->targets[i], address, len)) {
            return true;
        }
    }
    return false;
}

static void forward_datagram(server_context_t *ctx, connection_t *tls, const udp_packet_t *p)
{
    struct udp_session *s = tls->udp;
    if (tls->type == CONN_TYPE_CLIENT) {
        if (s->pinned) {
            uint8_t data[UDP_FRAME_MAX];
            size_t n = udp_encode(data, true, p);
            int fd = s->sockets[s->client.ss_family == AF_INET6];
            sendto(fd, data, n, MSG_NOSIGNAL, (struct sockaddr *)&s->client, addr_size(&s->client));
        }
        return;
    }
    struct sockaddr_storage dest = p->endpoint;
    set_port(&dest, p->port);
    int fd = open_socket(ctx, tls, dest.ss_family);
    if (fd < 0 || sendto(fd, p->payload, p->length, MSG_NOSIGNAL,
                         (struct sockaddr *)&dest, addr_size(&dest)) < 0) {
        return; /* A single failed UDP send does not end the association. */
    }
    uint8_t wire[19];
    size_t len = udp_address(wire, &dest);
    if (!known_target(s, wire, len)) {
        memcpy(s->targets[s->cursor++ % UDP_TARGETS], wire, len);
    }
}

/* A pending DNS lookup pins the first complete frame in input. Only this
 * association pauses its TLS reads; return traffic continues independently. */
void udp_lookup_done(server_context_t *ctx, connection_t *tls, const struct sockaddr_storage *addr)
{
    struct udp_session *s = tls->udp;
    if (addr) {
        s->pending.endpoint = *addr;
        forward_datagram(ctx, tls, &s->pending);
    }
    size_t consumed = s->pending.address_len + 4 + s->pending.length;
    s->used -= consumed;
    memmove(s->input, s->input + consumed, s->used);
    udp_process(ctx, tls);
}

static int read_tunnel(server_context_t *ctx, connection_t *tls)
{
    struct udp_session *s = tls->udp;
    while (!tls->dial) {
        size_t offset = 0;
        while (offset < s->used) {
            udp_packet_t p;
            int rc = udp_decode(s->input + offset, s->used - offset, false, &p);
            if (rc < 0) {
                return -1;
            }
            if (rc > 0) {
                break;
            }
            tls->activity_ms = monotonic_ms();
            ctx->udp_frames_in++;
            if (tls->type == CONN_TYPE_SERVER && p.domain[0]) {
                rc = udp_lookup(ctx, tls, p.domain, &p.endpoint);
                if (rc == 0) {
                    s->pending = p;
                    break;
                }
            }
            if (rc >= 0) {
                forward_datagram(ctx, tls, &p);
            }
            offset += p.address_len + 4 + p.length;
        }
        if (offset) {
            s->used -= offset;
            memmove(s->input, s->input + offset, s->used);
            if (tls->dial) {
                s->pending.address = s->input;
                s->pending.payload = s->input + s->pending.address_len + 4;
            }
        }
        if (tls->dial) {
            return 0;
        }
        ERR_clear_error();
        int n = SSL_read(tls->ssl, s->input + s->used, (int)(sizeof(s->input) - s->used));
        if (n <= 0) {
            int err = SSL_get_error(tls->ssl, n);
            return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ? 0 : -1;
        }
        s->used += n;
    }
    return 0;
}

static bool accept_client(struct udp_session *s, const struct sockaddr_storage *from)
{
    uint8_t expected[19], actual[19];
    size_t len = udp_address(expected, &s->client);
    if (udp_address(actual, from) != len || memcmp(expected, actual, s->pinned ? len : len - 2)) {
        return false;
    }
    s->client = *from;
    s->pinned = true;
    return true;
}

/* Keep exactly one encoded frame stable while OpenSSL needs a write retry. */
static int flush_frame(connection_t *tls)
{
    struct udp_session *s = tls->udp;
    while (s->sent < s->queued) {
        ERR_clear_error();
        int n = SSL_write(tls->ssl, s->output + s->sent, (int)(s->queued - s->sent));
        if (n <= 0) {
            int err = SSL_get_error(tls->ssl, n);
            return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ? 1 : -1;
        }
        s->sent += n;
    }
    s->sent = s->queued = 0;
    return 0;
}

static int drain_datagrams(server_context_t *ctx, connection_t *tls)
{
    struct udp_session *s = tls->udp;
    int rc = flush_frame(tls);
    if (rc) {
        return rc;
    }
    for (int i = 0; i < 2; i++) {
        int fd = s->sockets[i];
        while (fd >= 0) {
            uint8_t data[UDP_BUFFER_SIZE], wire[19];
            struct sockaddr_storage from;
            socklen_t len = sizeof(from);
            ssize_t n = recvfrom(fd, data, sizeof(data), 0, (struct sockaddr *)&from, &len);
            if (n < 0) {
                if (errno == EINTR || errno == ECONNREFUSED) {
                    continue;
                }
                break;
            }
            udp_packet_t p;
            if (tls->type == CONN_TYPE_CLIENT) {
                if (udp_decode(data, n, true, &p) || !accept_client(s, &from)) {
                    continue;
                }
            } else {
                p.address_len = udp_address(wire, &from);
                if (!known_target(s, wire, p.address_len)) {
                    continue;
                }
                p.address = wire;
                p.payload = data;
                p.length = n;
            }
            tls->activity_ms = monotonic_ms();
            s->queued = udp_encode(s->output, false, &p);
            ctx->udp_frames_out++;
            rc = flush_frame(tls);
            if (rc) {
                return rc;
            }
        }
    }
    return 0;
}

void udp_process(server_context_t *ctx, connection_t *tls)
{
    /* The authenticated request precedes all datagrams, exactly once. */
    if (buffer_avail_read(&tls->tx_buf)) {
        if (buffer_write_to_ssl(&tls->tx_buf, tls->ssl) < 0) {
            connection_close(tls, ctx);
            return;
        }
        if (buffer_avail_read(&tls->tx_buf)) {
            return;
        }
        buffer_recycle(ctx, &tls->tx_buf);
    }
    if (read_tunnel(ctx, tls) < 0 || drain_datagrams(ctx, tls) < 0) {
        connection_close(tls, ctx);
    }
}
