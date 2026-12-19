#ifndef MUX_FLOW_H
#define MUX_FLOW_H

#include "mux.h"
#include <stdbool.h>
#include <stddef.h>

/* Each direction starts with the same negotiated limit. On receive:
 * available + bytes still queued + consumed but unadvertised == limit.
 * No per-update allocation and no additive overflow on peer input. */
typedef struct {
    size_t limit, send, receive, returned;
    size_t held; /* Unused local send allowance, not outstanding DATA. */
    size_t batch;
} mux_credit_t;

/* Wide streams start with a local 1 MiB flight cap. Aggregate credit is
 * never withheld: unrelated streams must not wait for one another to grow. */
static inline mux_credit_t mux_credit_new(size_t stream_window, size_t aggregate_window)
{
    size_t limit = aggregate_window ? aggregate_window : stream_window;
    bool wide = stream_window > MUX_STREAM_WINDOW_INITIAL;
    size_t held = !aggregate_window && wide ? limit - MUX_STREAM_WINDOW_INITIAL : 0;
    size_t batch = wide ? 128 * 1024 : 32 * 1024;
    return (mux_credit_t){ .limit = limit, .send = limit - held, .held = held,
                           .receive = limit, .batch = batch < limit / 2 ? batch : limit / 2 };
}

static inline bool mux_credit_update(mux_credit_t *credit, size_t delta)
{
    /* Validate against bytes actually sent before releasing any held credit.
     * One byte of delivery allows one extra byte in flight, up to the cap. */
    if (!delta || delta > credit->limit - credit->held - credit->send) return false;
    size_t growth = delta < credit->held ? delta : credit->held;
    credit->held -= growth;
    credit->send += delta + growth;
    return true;
}

static inline size_t mux_credit_buffered(const mux_credit_t *credit)
{
    return credit->limit - credit->receive - credit->returned;
}

/* Keep the batch smaller than the initial flight cap. At zero wire
 * credit even one consumed byte must unblock the peer. */
static inline bool mux_credit_due(const mux_credit_t *credit)
{
    return credit->returned && (!credit->receive || credit->returned >= credit->batch);
}

#endif
