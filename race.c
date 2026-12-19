#include "dial.h"
#include <errno.h>
#include <sys/epoll.h>
#include <unistd.h>

/* Only dual-stack dials enter this queue. Equal delays usually append at
 * the tail. Removal on completion/cancellation never scans other dials. */
static void unschedule(server_context_t *ctx, struct dial *d)
{
    if (!d->wake_ms) return;
    if (d->timer_prev) d->timer_prev->timer_next = d->timer_next;
    else ctx->race_first = d->timer_next;
    if (d->timer_next) d->timer_next->timer_prev = d->timer_prev;
    else ctx->race_last = d->timer_prev;
    d->timer_prev = d->timer_next = NULL;
    d->wake_ms = 0;
}

static void schedule(server_context_t *ctx, struct dial *d)
{
    const config_t *cfg = d->owner->config;
    int64_t wake = d->owner->dial_deadline_ms;
    bool room = !d->attempt[0] || !d->attempt[1];
    for (unsigned i = 0; i < 2; i++) {
        connection_t *a = d->attempt[i];
        if (!a) continue;
        int64_t delay = (int64_t)cfg->connect_timeout * 1000;
        if (room && d->next < d->addresses.count && (!delay || cfg->tcp.happy_eyeballs_delay < delay)) {
            delay = cfg->tcp.happy_eyeballs_delay;
        }
        if (delay && (!wake || a->activity_ms + delay < wake)) wake = a->activity_ms + delay;
    }
    if (!wake) return;
    struct dial *prev = ctx->race_last;
    while (prev && prev->wake_ms > wake) prev = prev->timer_prev;
    d->wake_ms = wake;
    d->timer_prev = prev;
    d->timer_next = prev ? prev->timer_next : ctx->race_first;
    if (prev) prev->timer_next = d;
    else ctx->race_first = d;
    if (d->timer_next) d->timer_next->timer_prev = d;
    else ctx->race_last = d;
}

int64_t race_wait(server_context_t *ctx, int64_t now, int64_t wait)
{
    if (ctx->race_first && ctx->race_first->wake_ms - now < wait) {
        return ctx->race_first->wake_ms - now;
    }
    return wait;
}

/* An event for the other socket can still be in the current epoll batch.
 * Close the fd now, but keep its event identity alive through release_retired. */
static void retire(server_context_t *ctx, connection_t *a)
{
    struct dial *d = a->race_owner->dial;
    d->attempt[d->attempt[1] == a] = NULL;
    if (a->fd >= 0) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, a->fd, NULL);
        SSL_free(a->ssl);
        a->ssl = NULL;
        close(a->fd);
        a->fd = -1;
    }
    a->config = NULL; /* borrowed from the owner */
    a->race_owner = NULL;
    a->state = CONN_STATE_CLOSING;
    a->next = ctx->retired;
    ctx->retired = a;
}

void race_cancel(server_context_t *ctx, struct dial *d)
{
    unschedule(ctx, d);
    for (unsigned i = 0; i < 2; i++) {
        if (d->attempt[i]) {
            if (d->attempt[i]->fd >= 0) ctx->connect_cancelled++;
            retire(ctx, d->attempt[i]);
        }
    }
}

/* Start one candidate. Immediate errors advance without waiting for a timer.
 * A deferred TFO failure retries the same index once without early writes. */
static void launch(server_context_t *ctx, struct dial *d, bool plain, unsigned index)
{
    connection_t *owner = d->owner;
    unsigned slot = d->attempt[0] != NULL;
    bool parallel = d->attempt[1 - slot] != NULL;
    while (plain || d->next < d->addresses.count) {
        connection_t *a = connection_new(-1, owner->type);
        if (!a) {
            /* Avoid spinning on an already due launch timer under pressure. */
            d->next = d->addresses.count;
            break;
        }
        d->attempt[slot] = a;
        a->race_owner = owner;
        a->config = owner->config;
        a->candidate = plain ? index : d->next++;
        if (!plain && a->candidate) ctx->connect_retries++;
        int status = dial_attempt(ctx, a, d, plain);
        if (status < 0) return; /* Fatal error closed the owner and freed d. */
        if (status > 0) {
            if (parallel) ctx->connect_parallel++;
            schedule(ctx, d);
            return;
        }
        retire(ctx, a);
        plain = false;
    }
    if (parallel) {
        schedule(ctx, d);
    } else {
        ctx->connect_failed++;
        LOG_WARN("No reachable address for %s:%u", d->host, d->port);
        connection_close(owner, ctx);
    }
}

void race_launch(server_context_t *ctx, struct dial *d)
{
    launch(ctx, d, false, 0);
}

/* Transfer the winning socket and any speculative ClientHello state to the
 * original endpoint. Only that endpoint can start TLS application I/O. */
connection_t *race_result(server_context_t *ctx, connection_t *a, bool success)
{
    connection_t *owner = a->race_owner;
    struct dial *d = owner->dial;
    if (dial_expire(ctx, owner, monotonic_ms())) return NULL;
    unschedule(ctx, d);
    if (!success) {
        bool plain = a->ssl != NULL;
        unsigned index = a->candidate;
        if (plain) ctx->tfo_fallbacks++;
        retire(ctx, a);
        launch(ctx, d, plain, index);
        return NULL;
    }
    struct epoll_event ev = {
        .events = EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP,
        .data.ptr = owner
    };
    if (owner->type == CONN_TYPE_SERVER) ev.events |= EPOLLPRI;
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, a->fd, &ev) < 0) {
        LOG_ERROR("Cannot promote TCP candidate: %s", strerror(errno));
        connection_close(owner, ctx);
        return NULL;
    }
    owner->fd = a->fd;
    owner->ssl = a->ssl;
    owner->tls_started_us = a->tls_started_us;
    owner->candidate = a->candidate;
    owner->state = CONN_STATE_CONNECTING;
    a->fd = -1;
    a->ssl = NULL;
    retire(ctx, a);
    return owner;
}

void race_tick(server_context_t *ctx, int64_t now)
{
    while (ctx->race_first && ctx->race_first->wake_ms <= now) {
        struct dial *d = ctx->race_first;
        if (dial_expire(ctx, d->owner, now)) continue;
        int64_t limit = (int64_t)d->owner->config->connect_timeout * 1000;
        connection_t *expired = NULL;
        for (unsigned i = 0; i < 2; i++) {
            connection_t *a = d->attempt[i];
            if (a && limit && now - a->activity_ms >= limit) {
                expired = a;
                break;
            }
        }
        if (expired) {
            ctx->timeouts++;
            ctx->monitor.connect_timeouts++;
            race_result(ctx, expired, false);
        } else {
            unschedule(ctx, d);
            race_launch(ctx, d);
        }
    }
}
