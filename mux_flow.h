#ifndef MUX_FLOW_H
#define MUX_FLOW_H

#include <stdbool.h>
#include <stddef.h>

/* Each direction starts with the same negotiated limit. On receive:
 * available + bytes still queued + consumed but unadvertised == limit.
 * No per-update allocation and no additive overflow on peer input. */
typedef struct {
    size_t limit, send, receive, returned;
} mux_credit_t;

static inline mux_credit_t mux_credit_new(size_t limit)
{
    return (mux_credit_t){ .limit = limit, .send = limit, .receive = limit };
}

static inline bool mux_credit_update(mux_credit_t *credit, size_t delta)
{
    if (!delta || delta > credit->limit - credit->send) return false;
    credit->send += delta;
    return true;
}

static inline size_t mux_credit_buffered(const mux_credit_t *credit)
{
    return credit->limit - credit->receive - credit->returned;
}

/* Batch socket progress until half a window (at most 32 KiB). If the peer
 * has exhausted its credit, even one consumed byte must unblock it. */
static inline bool mux_credit_due(const mux_credit_t *credit)
{
    return credit->returned && (!credit->receive || credit->returned >= credit->limit / 2 ||
                                credit->returned >= 32768);
}

#endif
