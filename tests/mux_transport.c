/* Link-time fixture only. Never bypass the configuration gate in trojan. */
#include "mux_transport.h"
#include <stdio.h>
#include <stdlib.h>

/* Only this fixture opts a validated generation into the real loop lifecycle. */
int __real_config_load(const char *filename, config_t *cfg);
int __wrap_config_load(const char *filename, config_t *cfg)
{
    int rc = __real_config_load(filename, cfg);
    if (!rc) cfg->mux.enabled = true;
    return rc;
}

int __real_epoll_loop_run(server_context_t *ctx);
static void (*real_tick)(server_context_t *, int64_t);
static bool exercised, send_limited;
static size_t last_count = SIZE_MAX, last_ready = SIZE_MAX;

static void check_admission(server_context_t *ctx, uint64_t now)
{
    /* The fixture negotiates two streams on each of two transports. */
    mux_transport_t *a = mux_manager_pick(ctx);
    if (!a) abort();
    uint32_t id;
    if (mux_stream_create(mux_transport_streams(a), now, &id) != MUX_STREAM_OK) abort();
    mux_transport_t *b = mux_manager_pick(ctx);
    if (!b || b == a) abort();
    for (unsigned i = 0; i < 2; i++) {
        if (mux_stream_create(mux_transport_streams(b), now, &id) != MUX_STREAM_OK) abort();
    }
    if (mux_manager_pick(ctx) != a || mux_stream_create(mux_transport_streams(a), now, &id) != MUX_STREAM_OK ||
        mux_manager_pick(ctx) || mux_stream_create(mux_transport_streams(a), now, &id) != MUX_STREAM_LIMIT) abort();
    fprintf(stderr, "admission OK\n");
    exercised = true;
}

static void observe(server_context_t *ctx, int64_t now)
{
    real_tick(ctx, now);
    size_t count = mux_manager_count(ctx), ready = 0;
    for (connection_t *c = ctx->connections; c; c = c->next) {
        /* Bound kernel buffering for the final-RX-queue shutdown test.
         * The peer waits for this marker before sending application data. */
        if (c->endpoint && c->inbound && !send_limited && getenv("TEST_MUX_SMALL_SOCKET")) {
            int bytes = 8192;
            if (setsockopt(c->fd, SOL_SOCKET, SO_SNDBUF, &bytes, sizeof(bytes))) abort();
            send_limited = true;
            fprintf(stderr, "bounded SOCKS send buffer\n");
        }
        if (!c->transport) continue;
        if (c->preconnect_slot || c->peer) abort();
        if (mux_transport_streams(c->transport)) ready++;
    }
    if (count != last_count || ready != last_ready) {
        fprintf(stderr, "physical=%zu ready=%zu\n", count, ready);
        last_count = count;
        last_ready = ready;
    }
    if (ready == 2 && !exercised && ctx->config->run_type == RUN_CLIENT && getenv("TEST_MUX_ADMISSION")) {
        check_admission(ctx, (uint64_t)now);
    }
}

int __wrap_epoll_loop_run(server_context_t *ctx)
{
    /* Force real OpenSSL partial writes across the 257-byte DATA frames
     * in the batching test, including a split inside the next header. */
    if (getenv("TEST_MUX_FRAGMENT") && !SSL_CTX_set_max_send_fragment(ctx->ssl_ctx, 517)) abort();
    if (!ctx->driver || mux_manager_install(ctx)) abort();
    if ((ctx->driver->connect_stream != NULL) != (ctx->config->run_type == RUN_CLIENT)) abort();
    real_tick = ctx->driver->tick;
    ctx->driver->tick = observe;
    if (!getenv("TEST_MUX_CLIENT")) {
        /* Transport-only tests exercise synthetic IDs without SOCKS admission. */
        ctx->driver->connect_stream = NULL;
        mux_manager_fill(ctx);
        mux_manager_fill(ctx); /* Pending dials must already occupy capacity. */
    }
    if (mux_manager_pick(ctx)) abort();
    return __real_epoll_loop_run(ctx);
}
