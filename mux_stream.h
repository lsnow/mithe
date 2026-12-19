#ifndef MUX_STREAM_H
#define MUX_STREAM_H

#include "mux.h"
#include <stddef.h>
#include <stdint.h>

/* One event-loop-owned index per transport. All times are monotonic ms.
 * Endpoints retain (transport, ID), never a pointer into this index. */
typedef struct mux_streams mux_streams_t;

typedef enum {
    MUX_STREAM_ABSENT,
    MUX_STREAM_OPENING,
    MUX_STREAM_OPEN,
    MUX_STREAM_HALF_LOCAL,
    MUX_STREAM_HALF_REMOTE,
    MUX_STREAM_DRAINING
} mux_stream_state_t;

typedef enum {
    MUX_STREAM_OK,
    MUX_STREAM_CLOSED,     /* Terminal transition; ID no longer indexed. */
    MUX_STREAM_UNKNOWN,
    MUX_STREAM_INVALID,    /* Wrong role, ID, direction or transition. */
    MUX_STREAM_LIMIT,
    MUX_STREAM_EXHAUSTED,  /* ID space exhausted; drain the transport. */
    MUX_STREAM_BLOCKED,    /* No data appended; retry after draining. */
    MUX_STREAM_NOMEM
} mux_stream_result_t;

typedef enum {
    MUX_TX, /* Local endpoint to transport. */
    MUX_RX  /* Transport to local endpoint. */
} mux_direction_t;

/* Zero disables the respective timeout. These are stream deadlines, not
 * mux.idle_timeout (which applies to a transport without streams). */
mux_streams_t *mux_streams_new(const mux_config_t *cfg, bool server,
                               uint64_t open_timeout_ms, uint64_t idle_timeout_ms);
void mux_streams_free(mux_streams_t *set);
size_t mux_streams_count(const mux_streams_t *set);
size_t mux_streams_buffered(const mux_streams_t *set, mux_direction_t dir);
mux_stream_state_t mux_stream_state(const mux_streams_t *set, uint32_t id);

/* Client allocates IDs, server accepts strictly increasing nonzero IDs. */
mux_stream_result_t mux_stream_create(mux_streams_t *set, uint64_t now, uint32_t *id);
mux_stream_result_t mux_stream_accept(mux_streams_t *set, uint32_t id, uint64_t now);
mux_stream_result_t mux_stream_confirm(mux_streams_t *set, uint32_t id, uint64_t now);
mux_stream_result_t mux_stream_reject(mux_streams_t *set, uint32_t id);
mux_stream_result_t mux_stream_reset(mux_streams_t *set, uint32_t id);

/* Record a successful read or completed frame write, never a retry.
 * BLOCKED means older queued bytes must be delivered before this payload. */
mux_stream_result_t mux_stream_direct_progress(mux_streams_t *set, uint32_t id,
                                              mux_direction_t dir, uint64_t now);

/* Append is all-or-nothing. Peek borrows the first contiguous span until
 * consume or removal. It does not refresh the idle timer. */
mux_stream_result_t mux_stream_append(mux_streams_t *set, uint32_t id, mux_direction_t dir,
                                      const uint8_t *data, size_t length, uint64_t now);
size_t mux_stream_peek(const mux_streams_t *set, uint32_t id, mux_direction_t dir, const uint8_t **data);
mux_stream_result_t mux_stream_consume(mux_streams_t *set, uint32_t id, mux_direction_t dir,
                                       size_t length, uint64_t now);

/* FIN seals a direction immediately. Acknowledge only after queued bytes
 * drain and the corresponding FIN or endpoint shutdown has been committed. */
mux_stream_result_t mux_stream_fin(mux_streams_t *set, uint32_t id, mux_direction_t dir, uint64_t now);
bool mux_stream_fin_ready(const mux_streams_t *set, uint32_t id, mux_direction_t dir);
mux_stream_result_t mux_stream_fin_done(mux_streams_t *set, uint32_t id, mux_direction_t dir, uint64_t now);

/* Before dispatch, repeat until zero. Each nonzero ID has been removed. */
uint32_t mux_stream_expire_one(mux_streams_t *set, uint64_t now);

#endif
