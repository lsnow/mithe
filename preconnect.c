#include "trojan.h"
#include <openssl/err.h>

/* The epoll thread owns the slots. A slot covers DNS, TCP and TLS setup as
 * well as the idle state. Once claimed, a socket can never return to the pool. */
static void detach(server_context_t *ctx, connection_t *conn)
{
    ctx->preconnect.slots[conn->preconnect_slot - 1] = NULL;
    conn->preconnect_slot = 0;
    ctx->preconnect.count--;
    if (conn->state == CONN_STATE_PRECONNECTED) {
        ctx->preconnect.ready--;
    }
}

static void backoff(server_context_t *ctx, int64_t now)
{
    ctx->preconnect.failed++;
    if (now < ctx->preconnect.retry_ms) {
        return; /* Count simultaneous failures as one retry round. */
    }
    unsigned delay = ctx->preconnect.delay_ms;
    delay = delay ? 2 * delay : 1000;
    if (delay > 30000) {
        delay = 30000;
    }
    ctx->preconnect.delay_ms = delay;
    ctx->preconnect.retry_ms = now + delay;
}

static bool expired(connection_t *conn, int64_t now)
{
    return now - conn->activity_ms >= (int64_t)conn->config->preconnect_timeout * 1000;
}

void preconnect_closed(server_context_t *ctx, connection_t *conn)
{
    detach(ctx, conn);
    int64_t now = monotonic_ms();
    if (conn->state == CONN_STATE_PRECONNECTED && expired(conn, now)) {
        ctx->preconnect.expired++;
    } else {
        backoff(ctx, now);
    }
}

void preconnect_reset(server_context_t *ctx)
{
    for (unsigned i = 0; i < MAX_PRECONNECT; i++) {
        connection_t *conn = ctx->preconnect.slots[i];
        if (conn) {
            detach(ctx, conn);
            connection_close(conn, ctx);
        }
    }
    ctx->preconnect.retry_ms = 0;
    ctx->preconnect.delay_ms = 0;
}

void preconnect_fill(server_context_t *ctx, int64_t now)
{
    config_t *cfg = ctx->config;
    if (ctx->preconnect.count >= (unsigned)cfg->preconnect_size ||
        ctx->accept_resume_ms || now < ctx->preconnect.retry_ms) {
        return;
    }
    for (int i = 0; i < cfg->preconnect_size && ctx->running == 1; i++) {
        if (ctx->preconnect.slots[i]) {
            continue;
        }
        connection_t *conn = connection_new(-1, CONN_TYPE_CLIENT);
        if (!conn) {
            backoff(ctx, now);
            return;
        }
        ctx->preconnect.slots[i] = conn;
        ctx->preconnect.count++;
        conn->preconnect_slot = i + 1;
        dial_start(ctx, conn, cfg->remote_addr, cfg->remote_port);
        if (conn->state == CONN_STATE_CLOSING) {
            return;
        }
    }
}

/* Process post-handshake tickets without consuming any application bytes.
 * A clean idle tunnel has no application data until we send a Trojan header. */
bool preconnect_healthy(connection_t *conn)
{
    unsigned char byte;
    ERR_clear_error();
    int n = SSL_peek(conn->ssl, &byte, 1);
    return n <= 0 && SSL_get_error(conn->ssl, n) == SSL_ERROR_WANT_READ;
}

void preconnect_ready(server_context_t *ctx, connection_t *conn)
{
    conn->state = CONN_STATE_PRECONNECTED;
    ctx->preconnect.ready++;
    connection_start_timer(ctx, conn);
}

static connection_t *oldest_ready(server_context_t *ctx)
{
    int64_t now = monotonic_ms();
    connection_t *oldest = NULL;
    for (int i = 0; i < ctx->config->preconnect_size; i++) {
        connection_t *conn = ctx->preconnect.slots[i];
        if (!conn || conn->state != CONN_STATE_PRECONNECTED) {
            continue;
        }
        if (expired(conn, now)) {
            connection_close(conn, ctx);
        } else if (!oldest || conn->activity_ms < oldest->activity_ms) {
            oldest = conn;
        }
    }
    return oldest;
}

connection_t *preconnect_take(server_context_t *ctx, config_t *cfg)
{
    if (!cfg->preconnect_size || cfg != ctx->config || ctx->running != 1) {
        return NULL;
    }
    while (ctx->preconnect.ready) {
        connection_t *oldest = oldest_ready(ctx);
        if (!oldest) {
            break;
        }
        /* A peer close may still be queued later in the same epoll batch. */
        if (!preconnect_healthy(oldest)) {
            connection_close(oldest, ctx);
            continue;
        }
        detach(ctx, oldest);
        ctx->preconnect.hits++;
        ctx->preconnect.retry_ms = 0;
        ctx->preconnect.delay_ms = 0;
        return oldest;
    }
    ctx->preconnect.misses++;
    return NULL;
}
