#ifndef MUX_TRANSPORT_H
#define MUX_TRANSPORT_H

#include "trojan.h"
#include "mux_stream.h"

/* The event loop owns one optional driver from initialization to cleanup. */
bool mux_manager_install(server_context_t *ctx);
void mux_manager_uninstall(server_context_t *ctx);

/* Demand-driven: start the floor, then grow on admission pressure.
 * Pending dials occupy slots; draining transports do not. */
void mux_manager_fill(server_context_t *ctx);
size_t mux_manager_count(const server_context_t *ctx);
mux_transport_t *mux_manager_pick(server_context_t *ctx);

/* Borrowed until transport teardown; no streams before version/auth success. */
mux_streams_t *mux_transport_streams(mux_transport_t *transport);

#endif
