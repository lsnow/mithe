#include "trojan.h"
#include "udp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <unistd.h>

#define DNS_WORKERS 2
#define DNS_PENDING 128
#define DNS_CACHE 64
#define DNS_ADDRESSES 16

typedef struct {
    uint64_t id;
    int64_t deadline;
    char host[256];
} query_t;

typedef struct {
    unsigned count;
    struct sockaddr_storage addr[DNS_ADDRESSES];
} addresses_t;

typedef struct {
    uint64_t id;
    addresses_t addresses;
} answer_t;

typedef struct {
    char host[256];
    int64_t expires;
    addresses_t addresses;
} cache_entry_t;

struct dial {
    uint64_t started_us;
    query_t query;
    addresses_t addresses;
    unsigned next;
    uint16_t port;
};

struct resolver {
    int channel[2];
    pthread_t workers[DNS_WORKERS];
    int started;
    uint64_t serial;
    connection_t *pending[DNS_PENDING];
    cache_entry_t cache[DNS_CACHE];
    unsigned cursor;
};

/* Only fixed-size messages cross threads. No worker holds a connection pointer. */
static void *resolve_worker(void *arg)
{
    int fd = *(int *)arg;
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    for (;;) {
        query_t q;
        ssize_t n = recv(fd, &q, sizeof(q), 0);
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n != sizeof(q)) {
            break;
        }
        if (q.deadline && monotonic_ms() >= q.deadline) {
            continue;
        }
        answer_t answer = { .id = q.id };
        struct addrinfo *list = NULL;
        if (getaddrinfo(q.host, NULL, &hints, &list) == 0) {
            addresses_t *a = &answer.addresses;
            for (struct addrinfo *ai = list; ai && a->count < DNS_ADDRESSES; ai = ai->ai_next) {
                if ((ai->ai_family == AF_INET || ai->ai_family == AF_INET6) &&
                    ai->ai_addrlen <= sizeof(a->addr[0])) {
                    memcpy(&a->addr[a->count++], ai->ai_addr, ai->ai_addrlen);
                }
            }
            freeaddrinfo(list);
        }
        do {
            n = send(fd, &answer, sizeof(answer), MSG_NOSIGNAL);
        } while (n < 0 && errno == EINTR);
        if (n != sizeof(answer)) {
            break;
        }
    }
    return NULL;
}

void resolver_cleanup(server_context_t *ctx)
{
    struct resolver *r = ctx->resolver;
    if (!r) {
        return;
    }
    shutdown(r->channel[1], SHUT_RDWR);
    for (int i = 0; i < r->started; i++) {
        pthread_join(r->workers[i], NULL);
    }
    close(r->channel[0]);
    close(r->channel[1]);
    free(r);
    ctx->resolver = NULL;
}

int resolver_init(server_context_t *ctx)
{
    struct resolver *r = calloc(1, sizeof(*r));
    if (!r || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, r->channel) < 0) {
        free(r);
        return -1;
    }
    ctx->resolver = r;
    struct epoll_event ev = { .events = EPOLLIN, .data.ptr = NULL };
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, r->channel[0], &ev) < 0) {
        resolver_cleanup(ctx);
        return -1;
    }
    /* Workers inherit a blocked mask; only the epoll thread handles shutdown. */
    sigset_t blocked, saved;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGINT);
    sigaddset(&blocked, SIGTERM);
    sigaddset(&blocked, SIGUSR1);
    sigaddset(&blocked, SIGHUP);
    if (pthread_sigmask(SIG_BLOCK, &blocked, &saved)) {
        resolver_cleanup(ctx);
        return -1;
    }
    for (; r->started < DNS_WORKERS; r->started++) {
        if (pthread_create(&r->workers[r->started], NULL, resolve_worker, &r->channel[1])) {
            break;
        }
    }
    pthread_sigmask(SIG_SETMASK, &saved, NULL);
    if (r->started != DNS_WORKERS) {
        resolver_cleanup(ctx);
        return -1;
    }
    return 0;
}

void resolver_flush(server_context_t *ctx)
{
    memset(ctx->resolver->cache, 0, sizeof(ctx->resolver->cache));
}

void dial_cancel(server_context_t *ctx, connection_t *conn)
{
    if (!conn->dial) {
        return;
    }
    uint64_t id = conn->dial->query.id;
    if (id && ctx->resolver->pending[id % DNS_PENDING] == conn) {
        ctx->resolver->pending[id % DNS_PENDING] = NULL;
    }
    free(conn->dial);
    conn->dial = NULL;
}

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
        LOG_WARN("TCP_FASTOPEN_CONNECT unavailable; using ordinary TCP");
    }
    return false;
}

/* An SSL object can exist during the dial only for a deferred Fast Open.
 * Retry this address once on a fresh socket without TFO or pending TLS state. */
static void discard_fast_open(server_context_t *ctx, connection_t *conn)
{
    SSL_free(conn->ssl);
    conn->ssl = NULL;
    close(conn->fd);
    conn->fd = -1;
    conn->dial->next--;
    ctx->tfo_fallbacks++;
}

void dial_connected(server_context_t *ctx, connection_t *conn)
{
    latency_record(&ctx->monitor.connect, conn->dial->started_us);
    dial_cancel(ctx, conn);
}

void dial_retry(server_context_t *ctx, connection_t *conn)
{
    struct dial *d = conn->dial;
    /* One logical dial includes retries, but excludes DNS resolution. */
    if (conn->state == CONN_STATE_RESOLVING) d->started_us = monotonic_us();
    if (conn->config->tcp.prefer_ipv4 && !d->next && d->addresses.count > 1) {
        /* Apply preference only to this TCP dial, never to the shared DNS cache. */
        addresses_t ordered = {0};
        for (int pass = 0; pass < 2; pass++) {
            int family = pass ? AF_INET6 : AF_INET;
            for (unsigned i = 0; i < d->addresses.count; i++) {
                if (d->addresses.addr[i].ss_family == family) {
                    ordered.addr[ordered.count++] = d->addresses.addr[i];
                }
            }
        }
        d->addresses = ordered;
    }
    bool retry_plain = conn->ssl != NULL;
    if (conn->fd >= 0) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->fd, NULL);
        if (retry_plain) {
            discard_fast_open(ctx, conn);
        } else {
            close(conn->fd);
            conn->fd = -1;
        }
    }
    while (d->next < d->addresses.count) {
        bool try_tfo = !retry_plain && conn->type == CONN_TYPE_CLIENT && conn->config->tcp.fast_open;
        if (d->next && !retry_plain) {
            ctx->connect_retries++;
        }
        retry_plain = false;
        struct sockaddr_storage addr = d->addresses.addr[d->next++];
        socklen_t len;
        if (addr.ss_family == AF_INET) {
            ((struct sockaddr_in *)&addr)->sin_port = htons(d->port);
            len = sizeof(struct sockaddr_in);
        } else {
            ((struct sockaddr_in6 *)&addr)->sin6_port = htons(d->port);
            len = sizeof(struct sockaddr_in6);
        }
        int fd = socket(addr.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0) {
            continue;
        }
        bool tfo = try_tfo && enable_client_tfo(ctx, fd);
        conn->fd = fd;
        ctx->monitor.connect_attempts++;
        int rc = connect(fd, (struct sockaddr *)&addr, len);
        if (rc < 0 && errno != EINPROGRESS) {
            if (tfo) {
                discard_fast_open(ctx, conn);
                retry_plain = true;
            } else {
                close(fd);
                conn->fd = -1;
            }
            continue;
        }
        conn->state = CONN_STATE_CONNECTING;
        if (tfo && rc == 0) {
            /* With a cached cookie Linux defers the SYN until the first write.
             * Generate ClientHello now, not after waiting for EPOLLOUT. Keep
             * the dial and connect timer until SO_ERROR confirms completion. */
            if (client_handshake_step(conn, ctx) < 0) {
                discard_fast_open(ctx, conn);
                retry_plain = true;
                continue;
            }
            if (conn->state == CONN_STATE_CLOSING) {
                return;
            }
        }
        connection_watch(ctx, conn, EPOLLIN | EPOLLOUT | EPOLLET);
        return;
    }
    ctx->connect_failed++;
    LOG_WARN("No reachable address for %s:%u", d->query.host, d->port);
    connection_close(conn, ctx);
}

/* 1: numeric or cached, 0: queued, -1: failed. */
static int lookup(server_context_t *ctx, connection_t *conn, const char *host, uint16_t port)
{
    struct resolver *r = ctx->resolver;
    struct dial *d = conn->dial = calloc(1, sizeof(*d));
    if (!d || !*host || strlen(host) >= sizeof(d->query.host)) {
        return -1;
    }
    strcpy(d->query.host, host);
    d->port = port;
    struct sockaddr_storage *addr = &d->addresses.addr[0];
    if (inet_pton(AF_INET, host, &((struct sockaddr_in *)addr)->sin_addr) == 1) {
        addr->ss_family = AF_INET;
    } else if (inet_pton(AF_INET6, host, &((struct sockaddr_in6 *)addr)->sin6_addr) == 1) {
        addr->ss_family = AF_INET6;
    }
    if (addr->ss_family) {
        d->addresses.count = 1;
        return 1;
    }
    int64_t now = monotonic_ms();
    for (unsigned i = 0; i < DNS_CACHE; i++) {
        cache_entry_t *entry = &r->cache[i];
        if (entry->expires > now && !strcmp(entry->host, host)) {
            ctx->dns_hits++;
            d->addresses = entry->addresses;
            return 1;
        }
    }
    if (conn->config->dns_timeout) {
        d->query.deadline = now + (int64_t)conn->config->dns_timeout * 1000;
        schedule_expiry(ctx, d->query.deadline);
    }
    for (unsigned i = 0; i < DNS_PENDING; i++) {
        uint64_t id = ++r->serial;
        if (!r->pending[id % DNS_PENDING]) {
            r->pending[id % DNS_PENDING] = conn;
            d->query.id = id;
            d->started_us = monotonic_us();
            if (send(r->channel[0], &d->query, sizeof(d->query), MSG_DONTWAIT | MSG_NOSIGNAL)
                    == sizeof(d->query)) {
                ctx->dns_queries++;
                return 0;
            }
            break;
        }
    }
    ctx->dns_full++;
    LOG_WARN("DNS queue full");
    return -1;
}

void dial_start(server_context_t *ctx, connection_t *conn, const char *host, uint16_t port)
{
    conn->state = CONN_STATE_RESOLVING;
    connection_register(ctx, conn, 0);
    int rc = lookup(ctx, conn, host, port);
    if (rc < 0) {
        connection_close(conn, ctx);
    } else if (rc > 0) {
        dial_retry(ctx, conn);
    }
}

int udp_lookup(server_context_t *ctx, connection_t *tls, const char *name,
               struct sockaddr_storage *result)
{
    int rc = lookup(ctx, tls, name, 0);
    if (rc > 0) {
        *result = tls->dial->addresses.addr[0];
    }
    if (rc != 0) {
        dial_cancel(ctx, tls);
    }
    return rc;
}

void udp_check_dns(server_context_t *ctx, connection_t *tls, int64_t now)
{
    int64_t deadline = tls->dial->query.deadline;
    if (deadline && now >= deadline) {
        ctx->timeouts++;
        ctx->dns_timeouts++;
        dial_cancel(ctx, tls);
        udp_lookup_done(ctx, tls, NULL);
    } else {
        schedule_expiry(ctx, deadline);
    }
}

void resolver_dispatch(server_context_t *ctx)
{
    struct resolver *r = ctx->resolver;
    answer_t answer;
    while (recv(r->channel[0], &answer, sizeof(answer), MSG_DONTWAIT) == sizeof(answer)) {
        connection_t **slot = &r->pending[answer.id % DNS_PENDING];
        connection_t *conn = *slot;
        if (!conn || conn->dial->query.id != answer.id) {
            continue; /* Timed out or closed; this slot may already be reused. */
        }
        *slot = NULL;
        struct dial *d = conn->dial;
        int64_t now = monotonic_ms();
        if (!answer.addresses.count || (d->query.deadline && now >= d->query.deadline)) {
            if (d->query.deadline && now >= d->query.deadline) {
                ctx->timeouts++;
                ctx->dns_timeouts++;
            } else {
                ctx->dns_failed++;
            }
            LOG_WARN("DNS lookup failed or expired for %s", d->query.host);
            if (conn->state == CONN_STATE_UDP_TUNNEL) {
                dial_cancel(ctx, conn);
                udp_lookup_done(ctx, conn, NULL);
            } else {
                connection_close(conn, ctx);
            }
            continue;
        }
        latency_record(&ctx->monitor.dns, d->started_us);
        if (conn->config == ctx->config && ctx->config->dns_cache_ttl) {
            cache_entry_t *entry = &r->cache[r->cursor++ % DNS_CACHE];
            strcpy(entry->host, d->query.host);
            entry->expires = now + (int64_t)ctx->config->dns_cache_ttl * 1000;
            entry->addresses = answer.addresses;
        }
        if (conn->state == CONN_STATE_UDP_TUNNEL) {
            dial_cancel(ctx, conn);
            udp_lookup_done(ctx, conn, &answer.addresses.addr[0]);
        } else {
            d->addresses = answer.addresses;
            dial_retry(ctx, conn);
        }
    }
}
