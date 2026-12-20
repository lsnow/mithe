#include "mux.h"
#include <stddef.h>

mux_config_t mux_config_defaults(bool server)
{
    return (mux_config_t){
        .enabled = false,
        .min_connections = server ? 0 : 2,
        .max_connections = server ? 0 : 4,
        .max_streams = 128,
        .stream_window = 64 * 1024,
        .connection_window = 1024 * 1024,
        .idle_timeout = 60,
        .keepalive_interval = 30
    };
}

const char *mux_config_error(const mux_config_t *mux, bool server)
{
    if (server ? mux->max_connections != 0 : (mux->max_connections < 1 || mux->max_connections > MUX_CONNECTIONS_MAX)) {
        return "mux.max_connections";
    }
    if (mux->min_connections && (mux->min_connections < 2 || mux->min_connections > mux->max_connections)) {
        return "mux.min_connections (must be 2 through mux.max_connections)";
    }
    if (mux->max_streams < 1 || mux->max_streams > MUX_STREAMS_MAX) return "mux.max_streams";
    if (mux->stream_window < MUX_STREAM_WINDOW_MIN || mux->stream_window > MUX_STREAM_WINDOW_MAX) return "mux.stream_window";
    if (mux->connection_window < mux->stream_window || mux->connection_window > MUX_CONNECTION_WINDOW_MAX) {
        return "mux.connection_window (must cover at least one stream window and not exceed 16 MiB)";
    }
    if (mux->idle_timeout < 0 || mux->idle_timeout > 86400) return "mux.idle_timeout";
    if (mux->keepalive_interval < 0 || mux->keepalive_interval > 3600) return "mux.keepalive_interval";

    /* Never accept a request for multiplexing and silently send standard
     * traffic. Startup, -t and reload all pass through this gate. */
    if (mux->enabled) return "mux.enabled (multiplexing is not supported in this build)";
    return NULL;
}
