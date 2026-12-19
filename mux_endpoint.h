#ifndef MUX_ENDPOINT_H
#define MUX_ENDPOINT_H

#include "mux_transport.h"
#include "mux_frame.h"
#include "mux_flow.h"
#include <sys/queue.h>

TAILQ_HEAD(endpoint_queue, mux_endpoint);
LIST_HEAD(endpoint_bucket, mux_endpoint);

#define MUX_BATCH_FRAMES 16u

/* Descriptors outlive individual endpoints during TLS retries. */
typedef struct {
    uint32_t id;
    mux_frame_type_t type;
    uint16_t length, end;
} mux_write_t;

/* Per-transport endpoints share one pinned output batch and one TLS writer. */
typedef struct {
    struct endpoint_queue endpoints, ready, blocked, opening;
    struct endpoint_bucket *buckets;
    size_t bucket_count;
    connection_t *owner;
    size_t count, remote_fins, stream_window;
    mux_credit_t credit;
    size_t *targets; /* Server only: event-loop-wide target reservation count. */
    uint32_t last_id, last_data_id;
    size_t last_data_length, used;
    mux_write_t batch[MUX_BATCH_FRAMES];
    unsigned frames, completed;
    uint8_t *output;
    bool wake_writer, draining;
} mux_endpoints_t;

typedef struct mux_endpoint {
    TAILQ_ENTRY(mux_endpoint) link, work, timer;
    LIST_ENTRY(mux_endpoint) bucket;
    struct endpoint_queue *queued;
    mux_endpoints_t *pool;
    connection_t *local;
    uint32_t id;
    int64_t deadline;
    size_t request, early;
    mux_credit_t credit;
    uint8_t error;
    bool opened, confirmed, readable, paused, prefer_data, remote_fin;
} endpoint_t;

void mux_endpoint_index(endpoint_t *ep);
void mux_endpoint_schedule(endpoint_t *ep);
void mux_client_bind(server_context_t *ctx, mux_endpoints_t *pool, connection_t *local, size_t request);
/* OPEN has already passed frame validation and ID admission. Zero means the
 * endpoint owns the response, including synchronous dial failure. */
uint8_t mux_server_open(server_context_t *ctx, mux_endpoints_t *pool, const mux_frame_t *frame);
void mux_server_failed(server_context_t *ctx, connection_t *target);
void mux_endpoint_clear(server_context_t *ctx, mux_endpoints_t *pool);
void mux_endpoint_cutoff(server_context_t *ctx, mux_endpoints_t *pool, uint32_t last);
void mux_endpoint_eof(server_context_t *ctx, mux_endpoints_t *pool);
connection_t *mux_endpoint_event(server_context_t *ctx, connection_t *local, uint32_t events);
void mux_endpoint_expire(server_context_t *ctx, mux_endpoints_t *pool, int64_t now);
bool mux_endpoint_receive(server_context_t *ctx, mux_endpoints_t *pool, const mux_frame_t *frame, int64_t now);
size_t mux_endpoint_output(server_context_t *ctx, mux_endpoints_t *pool, int64_t now, unsigned *budget);
void mux_endpoint_written(server_context_t *ctx, mux_endpoints_t *pool, size_t offset, int64_t now);

#endif
