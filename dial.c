#include "dial.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <sys/epoll.h>
#include <unistd.h>

static bool enable_client_tfo(server_context_t *ctx, int fd)
{
    ctx->tfo_attempts++;
#ifdef TCP_FASTOPEN_CONNECT
    int on = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_FASTOPEN_CONNECT, &on, sizeof(on)) == 0) {
        return true;
    }
#else
    (void)fd;
#endif
    ctx->tfo_fallbacks++;
    if (ctx->tfo_fallbacks == 1) {
        LOG_WARN("TCP Fast Open unavailable; using ordinary TCP");
    }
    return false;
}

/* The deadline belongs to the outbound endpoint, not the address list:
 * client TLS negotiation continues after dial_connected frees that list. */
bool dial_expire(server_context_t *ctx, connection_t *conn, int64_t now)
{
    if (!conn->dial_deadline_ms || now < conn->dial_deadline_ms) return false;
    ctx->timeouts++;
    ctx->dial_timeouts++;
    connection_close(conn, ctx);
    return true;
}

/* One sample per successful outbound dial, including queueing and retries.
 * Client TLS is part of the dial; an idle preconnection's lifetime is not. */
void dial_complete(server_context_t *ctx, connection_t *conn)
{
    latency_record(&ctx->monitor.dial, conn->dial_started_us);
    ctx->monitor.dial_active--;
    conn->dial_started_us = 0;
    conn->dial_deadline_ms = 0;
}

void dial_connected(server_context_t *ctx, connection_t *conn)
{
    latency_record(&ctx->monitor.connect, conn->dial->started_us);
    if (conn->type == CONN_TYPE_SERVER) dial_complete(ctx, conn);
    if (conn->dial->addresses.addr[conn->candidate].ss_family == AF_INET) {
        ctx->connect_ipv4++;
    } else {
        ctx->connect_ipv6++;
    }
    dial_cancel(ctx, conn);
}

/* Keep resolver order within each family. Only change this waiter's copy. */
static bool order_addresses(struct dial *d)
{
    const config_t *cfg = d->owner->config;
    addresses_t *a = &d->addresses;
    if (a->count < 2 || (!cfg->tcp.prefer_ipv4 && !cfg->tcp.happy_eyeballs)) return false;
    int first = cfg->tcp.prefer_ipv4 ? AF_INET : a->addr[0].ss_family;
    unsigned index[2][DNS_ADDRESSES], count[2] = {0};
    for (unsigned i = 0; i < a->count; i++) {
        unsigned family = a->addr[i].ss_family != first;
        index[family][count[family]++] = i;
    }
    if (!count[0] || !count[1]) return false;
    addresses_t ordered = {0};
    unsigned pos[2] = {0}, family = 0;
    while (ordered.count < a->count) {
        if (pos[family] == count[family]) family ^= 1;
        ordered.addr[ordered.count++] = a->addr[index[family][pos[family]++]];
        if (cfg->tcp.happy_eyeballs) family ^= 1;
    }
    *a = ordered;
    return cfg->tcp.happy_eyeballs;
}

static void discard_socket(connection_t *conn)
{
    SSL_free(conn->ssl);
    conn->ssl = NULL;
    close(conn->fd);
    conn->fd = -1;
}

/* Both paths share TCP setup. Only a deferred TFO connect may write a
 * ClientHello here; application data is reserved for the winning socket. */
int dial_attempt(server_context_t *ctx, connection_t *conn, struct dial *d, bool plain)
{
    struct sockaddr_storage addr = d->addresses.addr[conn->candidate];
    socklen_t len;
    if (addr.ss_family == AF_INET) {
        ((struct sockaddr_in *)&addr)->sin_port = htons(d->port);
        len = sizeof(struct sockaddr_in);
    } else {
        ((struct sockaddr_in6 *)&addr)->sin6_port = htons(d->port);
        len = sizeof(struct sockaddr_in6);
    }
    for (;;) {
        if (d->owner->dial_deadline_ms && dial_expire(ctx, d->owner, monotonic_ms())) return -1;
        int fd = socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) return 0;
        bool tfo = !plain && conn->type == CONN_TYPE_CLIENT && conn->config->tcp.fast_open &&
                   enable_client_tfo(ctx, fd);
        conn->fd = fd;
        ctx->monitor.connect_attempts++;
        int rc = connect(fd, (struct sockaddr *)&addr, len);
        bool failed = rc < 0 && errno != EINPROGRESS;
        conn->state = CONN_STATE_CONNECTING;
        if (tfo && rc == 0) {
            failed = client_handshake_step(conn, ctx) < 0;
            if (conn->state == CONN_STATE_CLOSING) return -1;
        }
        if (!failed) {
            return connection_watch(ctx, conn, EPOLLIN | EPOLLOUT | EPOLLET) < 0 ? -1 : 1;
        }
        discard_socket(conn);
        if (!tfo) return 0;
        ctx->tfo_fallbacks++;
        plain = true;
    }
}

void dial_retry(server_context_t *ctx, connection_t *conn)
{
    struct dial *d = conn->dial;
    if (conn->state == CONN_STATE_RESOLVING) {
        d->started_us = monotonic_us();
        if (order_addresses(d)) {
            conn->state = CONN_STATE_RACING;
            race_launch(ctx, d);
            return;
        }
    }
    if (conn->fd >= 0) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->fd, NULL);
        bool plain = conn->ssl != NULL;
        discard_socket(conn);
        if (plain) {
            ctx->tfo_fallbacks++;
            if (dial_attempt(ctx, conn, d, true)) return;
        }
    }
    while (d->next < d->addresses.count) {
        conn->candidate = d->next++;
        if (conn->candidate) ctx->connect_retries++;
        if (dial_attempt(ctx, conn, d, false)) return;
    }
    ctx->connect_failed++;
    LOG_WARN("No reachable address for %s:%u", d->host, d->port);
    connection_close(conn, ctx);
}

void dial_start(server_context_t *ctx, connection_t *conn, const char *host, uint16_t port)
{
    conn->state = CONN_STATE_RESOLVING;
    conn->dial_started_us = monotonic_us();
    ctx->monitor.dial_started++;
    ctx->monitor.dial_active++;
    connection_register(ctx, conn, 0);
    if (conn->config->dial_timeout) {
        conn->dial_deadline_ms = conn->activity_ms + (int64_t)conn->config->dial_timeout * 1000;
        schedule_expiry(ctx, conn->dial_deadline_ms);
    }
    int rc = resolver_lookup(ctx, conn, host, port);
    if (rc < 0) {
        connection_close(conn, ctx);
    } else if (rc > 0) {
        dial_retry(ctx, conn);
    }
}
