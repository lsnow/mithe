#ifndef MUX_CLIENT_H
#define MUX_CLIENT_H

#include "mux_transport.h"
#include "mux_frame.h"
#include <sys/queue.h>

/* Embedded in the transport. Only the physical owner writes SSL. */
typedef struct {
    TAILQ_HEAD(, mux_endpoint) endpoints;
    connection_t *owner;
    size_t count;
    uint32_t last_id, writing_id;
    mux_frame_type_t writing_type;
    size_t writing_length;
    uint8_t *output;
    bool reset_pending;
} mux_client_t;

void mux_client_bind(server_context_t *ctx, mux_client_t *client, connection_t *local, size_t request);
void mux_client_clear(server_context_t *ctx, mux_client_t *client);
connection_t *mux_client_event(server_context_t *ctx, connection_t *local, uint32_t events);
void mux_client_expire(server_context_t *ctx, mux_client_t *client, int64_t now);
bool mux_client_receive(server_context_t *ctx, mux_client_t *client, const mux_frame_t *frame, int64_t now);
size_t mux_client_output(server_context_t *ctx, mux_client_t *client, int64_t now);
void mux_client_written(server_context_t *ctx, mux_client_t *client, int64_t now);

#endif
