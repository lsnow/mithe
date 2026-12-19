#include "dial.h"
#include "udp.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <pthread.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/queue.h>
#include <unistd.h>

#define DNS_BUCKETS 512

typedef struct {
    uint64_t id;
    char host[256];
} query_t;

typedef struct {
    uint64_t id;
    bool not_found;
    addresses_t addresses;
} answer_t;

/* All entries share one LRU. Separate insertion queues keep expiry ordered
 * for the two fixed TTLs, even when a hit moves an entry in the LRU. */
typedef struct cache_entry {
    LIST_ENTRY(cache_entry) bucket;
    TAILQ_ENTRY(cache_entry) recent;
    TAILQ_ENTRY(cache_entry) expiry;
    int64_t expires;
    char host[256];
    unsigned count; /* Zero only for EAI_NONAME. */
    struct sockaddr_storage addr[];
} cache_entry_t;

TAILQ_HEAD(cache_queue, cache_entry);

typedef struct {
    uint64_t id, started_us;
    struct dial *head;
    bool in_flight; /* Reserve the slot until the worker replies, even after cancellation. */
} pending_t;

struct resolver {
    int channel[2];
    pthread_t workers[MAX_DNS_WORKERS];
    unsigned started;
    int64_t next_full_warning_ms;
    uint64_t serial;
    pending_t pending[DNS_PENDING];
    LIST_HEAD(cache_bucket, cache_entry) buckets[DNS_BUCKETS];
    struct cache_queue lru, expiry[2];
};

/* A job has no single waiter's deadline: later arrivals can still use its
 * answer after the original requester times out. Only the loop owns waiters. */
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
        answer_t answer = { .id = q.id };
        struct addrinfo *list = NULL;
        int result = getaddrinfo(q.host, NULL, &hints, &list);
        answer.not_found = result == EAI_NONAME;
        if (result == 0) {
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
    /* Wake all blocked readers and writers before joining. A worker already
     * inside getaddrinfo must return before its shared channel can be freed. */
    shutdown(r->channel[1], SHUT_RDWR);
    for (unsigned i = 0; i < r->started; i++) {
        int rc = pthread_join(r->workers[i], NULL);
        if (rc) LOG_ERROR("Cannot join DNS worker %u: %s", i + 1, strerror(rc));
    }
    ctx->dns_running = 0;
    close(r->channel[0]);
    close(r->channel[1]);
    resolver_flush(ctx);
    free(r);
    ctx->resolver = NULL;
}

int resolver_init(server_context_t *ctx)
{
    unsigned count = ctx->config->dns_workers;
    if (!count || count > MAX_DNS_WORKERS) return -1;
    struct resolver *r = calloc(1, sizeof(*r));
    if (!r || socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, r->channel) < 0) {
        LOG_ERROR("Cannot initialize DNS channel: %s", strerror(errno));
        free(r);
        return -1;
    }
    ctx->resolver = r;
    TAILQ_INIT(&r->lru);
    TAILQ_INIT(&r->expiry[0]);
    TAILQ_INIT(&r->expiry[1]);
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
    int rc = pthread_sigmask(SIG_BLOCK, &blocked, &saved);
    if (rc) {
        LOG_ERROR("Cannot block DNS worker signals: %s", strerror(rc));
        resolver_cleanup(ctx);
        return -1;
    }
    for (; r->started < count; r->started++) {
        rc = pthread_create(&r->workers[r->started], NULL, resolve_worker, &r->channel[1]);
        if (rc) {
            LOG_ERROR("Cannot start DNS worker %u/%u: %s", r->started + 1, count, strerror(rc));
            break;
        }
    }
    int restore = pthread_sigmask(SIG_SETMASK, &saved, NULL);
    if (restore) LOG_ERROR("Cannot restore event loop signal mask: %s", strerror(restore));
    if (rc || restore) {
        resolver_cleanup(ctx);
        return -1;
    }
    return 0;
}

static struct cache_bucket *cache_bucket(struct resolver *r, const char *host)
{
    uint32_t hash = 2166136261u;
    for (const unsigned char *p = (const unsigned char *)host; *p; p++) {
        hash = (hash ^ *p) * 16777619u;
    }
    return &r->buckets[hash % DNS_BUCKETS];
}

static void cache_remove(server_context_t *ctx, cache_entry_t *entry)
{
    struct resolver *r = ctx->resolver;
    LIST_REMOVE(entry, bucket);
    TAILQ_REMOVE(&r->lru, entry, recent);
    TAILQ_REMOVE(&r->expiry[entry->count == 0], entry, expiry);
    ctx->dns_cached--;
    free(entry);
}

void resolver_flush(server_context_t *ctx)
{
    cache_entry_t *entry;
    while ((entry = TAILQ_FIRST(&ctx->resolver->lru))) {
        cache_remove(ctx, entry);
    }
}

void resolver_expire(server_context_t *ctx, int64_t now)
{
    for (unsigned i = 0; i < 2; i++) {
        cache_entry_t *entry;
        while ((entry = TAILQ_FIRST(&ctx->resolver->expiry[i])) && entry->expires <= now) {
            cache_remove(ctx, entry);
            ctx->dns_expired++;
        }
    }
}

/* 1: positive, -1: cached missing name, 0: miss. Never extend TTL on hit. */
static int cache_lookup(server_context_t *ctx, struct dial *d, int64_t now)
{
    struct resolver *r = ctx->resolver;
    cache_entry_t *entry;
    LIST_FOREACH(entry, cache_bucket(r, d->host), bucket) {
        if (strcmp(entry->host, d->host)) continue;
        if (entry->expires <= now) {
            cache_remove(ctx, entry);
            ctx->dns_expired++;
            return 0;
        }
        TAILQ_REMOVE(&r->lru, entry, recent);
        TAILQ_INSERT_TAIL(&r->lru, entry, recent);
        if (!entry->count) {
            ctx->dns_negative_hits++;
            return -1;
        }
        ctx->dns_hits++;
        d->addresses.count = entry->count;
        memcpy(d->addresses.addr, entry->addr, entry->count * sizeof(entry->addr[0]));
        return 1;
    }
    return 0;
}

/* In-flight merging guarantees one producer per name and generation. */
static void cache_store(server_context_t *ctx, const char *host, const answer_t *answer, int64_t now)
{
    const config_t *cfg = ctx->config;
    unsigned count = answer->addresses.count;
    int ttl = answer->not_found ? cfg->dns_negative_ttl : cfg->dns_cache_ttl;
    if (!cfg->dns_cache_size || !cfg->dns_cache_ttl || !ttl || (!count && !answer->not_found)) return;

    struct resolver *r = ctx->resolver;
    size_t bytes = count * sizeof(struct sockaddr_storage);
    cache_entry_t *entry = malloc(sizeof(*entry) + bytes);
    if (!entry) return; /* Cache pressure must not fail an otherwise valid lookup. */
    strcpy(entry->host, host);
    entry->expires = now + (int64_t)ttl * 1000;
    entry->count = count;
    if (count) memcpy(entry->addr, answer->addresses.addr, bytes);

    resolver_expire(ctx, now);
    if (ctx->dns_cached >= (unsigned)cfg->dns_cache_size) {
        cache_remove(ctx, TAILQ_FIRST(&r->lru));
        ctx->dns_evictions++;
    }
    struct cache_bucket *bucket = cache_bucket(r, host);
    LIST_INSERT_HEAD(bucket, entry, bucket);
    TAILQ_INSERT_TAIL(&r->lru, entry, recent);
    TAILQ_INSERT_TAIL(&r->expiry[count == 0], entry, expiry);
    ctx->dns_cached++;
}

/* Intrusive links let cancellation detach any waiter in constant time. */
static void attach(server_context_t *ctx, pending_t *job, struct dial *d)
{
    d->waiting_next = job->head;
    d->waiting_link = &job->head;
    if (job->head) job->head->waiting_link = &d->waiting_next;
    job->head = d;
    ctx->dns_waiters++;
}

static void detach(server_context_t *ctx, struct dial *d)
{
    if (!d->waiting_link) return;
    *d->waiting_link = d->waiting_next;
    if (d->waiting_next) d->waiting_next->waiting_link = d->waiting_link;
    d->waiting_link = NULL;
    d->waiting_next = NULL;
    ctx->dns_waiters--;
}

void dial_cancel(server_context_t *ctx, connection_t *conn)
{
    if (!conn->dial) return;
    detach(ctx, conn->dial);
    race_cancel(ctx, conn->dial);
    free(conn->dial);
    conn->dial = NULL;
}

unsigned resolver_queue_depth(const server_context_t *ctx)
{
    unsigned queued = 0;
    if (!ctx->resolver) return 0;
    for (unsigned i = 0; i < DNS_PENDING; i++) {
        const pending_t *job = &ctx->resolver->pending[i];
        if (job->head && !job->in_flight) queued++;
    }
    return queued;
}

/* Keep queued work in the loop until a worker is available. Cancelling the
 * last waiter then drops the work without sending a stale request to libc. */
static bool submit(server_context_t *ctx, pending_t *job)
{
    struct resolver *r = ctx->resolver;
    query_t q = { .id = job->id };
    strcpy(q.host, job->head->host);
    ssize_t n;
    do {
        n = send(r->channel[0], &q, sizeof(q), MSG_DONTWAIT | MSG_NOSIGNAL);
    } while (n < 0 && errno == EINTR);
    if (n != sizeof(q)) {
        ctx->dns_submit_failed++;
        LOG_ERROR("Cannot submit DNS query: %s", n < 0 ? strerror(errno) : "short write");
        return false;
    }
    job->in_flight = true;
    ctx->dns_running++;
    ctx->dns_queries++;
    return true;
}

static int enqueue(server_context_t *ctx, struct dial *d)
{
    struct resolver *r = ctx->resolver;
    /* The address lookup has no port or transport. Do not share work across
     * configuration generations, even if the text of the hostname matches. */
    for (unsigned i = 0; i < DNS_PENDING; i++) {
        pending_t *job = &r->pending[i];
        if (job->head && job->head->owner->config == d->owner->config &&
            !strcmp(job->head->host, d->host)) {
            attach(ctx, job, d);
            ctx->dns_merged++;
            return 0;
        }
    }
    for (unsigned i = 0; i < DNS_PENDING; i++) {
        uint64_t id = ++r->serial;
        pending_t *job = &r->pending[id % DNS_PENDING];
        if (job->head || job->in_flight) continue;
        *job = (pending_t){ .id = id, .started_us = monotonic_us() };
        attach(ctx, job, d);
        if (ctx->dns_running >= r->started) {
            ctx->monitor.dns_queued_total++;
        } else if (!submit(ctx, job)) {
            detach(ctx, d);
            return -1;
        }
        return 0;
    }
    ctx->dns_full++;
    int64_t now = monotonic_ms();
    if (now >= r->next_full_warning_ms) {
        LOG_WARN("DNS queue full (%u running, %u pending slots); rejecting new lookup",
                 ctx->dns_running, (unsigned)DNS_PENDING);
        r->next_full_warning_ms = now + 1000;
    }
    return -1;
}

int resolver_lookup(server_context_t *ctx, connection_t *conn, const char *host, uint16_t port)
{
    struct dial *d = conn->dial = calloc(1, sizeof(*d));
    if (!d || !*host || strlen(host) >= sizeof(d->host)) {
        return -1;
    }
    d->owner = conn;
    strcpy(d->host, host);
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
    /* Count requests before coalescing, not worker submissions. Numeric
     * addresses, disabled caches and retired generations never probe it. */
    ctx->monitor.dns_lookups++;
    if (conn->config == ctx->config && ctx->config->dns_cache_size && ctx->config->dns_cache_ttl) {
        ctx->monitor.dns_cache_checks++;
        int hit = ctx->dns_cached ? cache_lookup(ctx, d, now) : 0;
        if (hit) return hit;
    }
    if (conn->config->dns_timeout) {
        d->dns_deadline = now + (int64_t)conn->config->dns_timeout * 1000;
        schedule_expiry(ctx, d->dns_deadline);
    }
    return enqueue(ctx, d);
}

int udp_lookup(server_context_t *ctx, connection_t *tls, const char *name,
               struct sockaddr_storage *result)
{
    int rc = resolver_lookup(ctx, tls, name, 0);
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
    int64_t deadline = tls->dial->dns_deadline;
    if (deadline && now >= deadline) {
        ctx->timeouts++;
        ctx->dns_timeouts++;
        dial_cancel(ctx, tls);
        udp_lookup_done(ctx, tls, NULL);
    } else {
        schedule_expiry(ctx, deadline);
    }
}

static void deliver(server_context_t *ctx, pending_t *job, const answer_t *answer)
{
    const addresses_t *addresses = answer ? &answer->addresses : NULL;
    /* UDP completion may immediately submit another query, reusing this slot.
     * Detach the entire list first, retaining O(1) cancellation during callbacks. */
    struct dial *head = job->head;
    head->waiting_link = &head;
    job->head = NULL;
    uint64_t started_us = job->started_us;
    int64_t now = monotonic_ms();
    bool recorded = false;
    while (head) {
        struct dial *d = head;
        connection_t *conn = d->owner;
        detach(ctx, d);
        if (dial_expire(ctx, conn, now)) continue;
        bool expired = d->dns_deadline && now >= d->dns_deadline;
        if (expired) {
            ctx->timeouts++;
            ctx->dns_timeouts++;
        } else if (answer && !recorded) {
            recorded = true;
            if (!addresses->count) {
                ctx->dns_failed++;
                LOG_WARN("DNS lookup failed for %s", d->host);
            } else {
                latency_record(&ctx->monitor.dns, started_us);
            }
            if (conn->config == ctx->config) {
                cache_store(ctx, d->host, answer, now);
            }
        }
        bool ok = !expired && addresses && addresses->count;
        if (conn->state == CONN_STATE_UDP_TUNNEL) {
            dial_cancel(ctx, conn);
            udp_lookup_done(ctx, conn, ok ? &addresses->addr[0] : NULL);
        } else if (ok) {
            d->addresses = *addresses;
            dial_retry(ctx, conn);
        } else {
            connection_close(conn, ctx);
        }
    }
}

static void start_waiting(server_context_t *ctx)
{
    struct resolver *r = ctx->resolver;
    while (ctx->dns_running < r->started) {
        pending_t *oldest = NULL;
        int64_t now = monotonic_ms();
        for (unsigned i = 0; i < DNS_PENDING; i++) {
            pending_t *job = &r->pending[i];
            if (job->in_flight || !job->head) continue;
            /* TCP has a total dial deadline; UDP waiters sharing the same
             * query only have a DNS deadline. Any live waiter can use it. */
            const struct dial *d = job->head;
            while (d && ((d->dns_deadline && now >= d->dns_deadline) ||
                         (d->owner->dial_deadline_ms && now >= d->owner->dial_deadline_ms))) {
                d = d->waiting_next;
            }
            if (!d) continue;
            if (!oldest || job->id < oldest->id) oldest = job;
        }
        if (!oldest) break;
        if (submit(ctx, oldest)) {
            latency_record(&ctx->monitor.dns_queue, oldest->started_us);
        } else {
            deliver(ctx, oldest, NULL);
        }
    }
}

void resolver_dispatch(server_context_t *ctx)
{
    struct resolver *r = ctx->resolver;
    answer_t answer;
    while (recv(r->channel[0], &answer, sizeof(answer), MSG_DONTWAIT) == sizeof(answer)) {
        pending_t *job = &r->pending[answer.id % DNS_PENDING];
        if (!job->in_flight || job->id != answer.id) continue;
        job->in_flight = false;
        if (job->head) deliver(ctx, job, &answer);
        /* A late reply still returns a worker slot, even after cancellation. */
        ctx->dns_running--;
        start_waiting(ctx);
    }
}
