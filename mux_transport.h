#ifndef MUX_TRANSPORT_H
#define MUX_TRANSPORT_H

#include "trojan.h"
#include "mux_stream.h"

#define MUX_ALPN "trojan-mux/1"

/* One driver per event loop. Install before dialing and uninstall before
 * epoll_loop_cleanup. No entry point in the standard executable installs it. */
bool mux_manager_install(server_context_t *ctx);
void mux_manager_uninstall(server_context_t *ctx);
void mux_client_enable(server_context_t *ctx);

/* Demand-driven: reserve up to mux.connections including pending dials.
 * Idle retirement does not immediately create replacement sockets. */
void mux_manager_fill(server_context_t *ctx);
size_t mux_manager_count(const server_context_t *ctx);
mux_transport_t *mux_manager_pick(server_context_t *ctx);

/* Borrowed until transport teardown; no streams before version/auth success. */
mux_streams_t *mux_transport_streams(mux_transport_t *transport);

#endif
