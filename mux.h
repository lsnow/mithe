#ifndef MUX_H
#define MUX_H

#include <stdbool.h>

#define MUX_ALPN "mux/1"
#define MUX_CONNECTIONS_MAX 16
#define MUX_STREAMS_MAX 1024
#define MUX_STREAM_WINDOW_MIN 16384
#define MUX_STREAM_WINDOW_INITIAL (1024 * 1024)
#define MUX_CONNECTION_WINDOW_MAX (16 * 1024 * 1024)
#define MUX_STREAM_WINDOW_MAX MUX_CONNECTION_WINDOW_MAX

/* A transport owns the stream ID namespace. Neither type is a socket peer
 * or an entry in the single-use preconnection pool. */
typedef struct mux_transport mux_transport_t;
typedef struct mux_stream mux_stream_t;

/* Immutable per configuration generation. Windows are byte credits, not
 * buffer allocations; intervals are in seconds. */
typedef struct {
    bool enabled;
    /* Client only. A zero floor selects the legacy fixed-size policy. */
    int min_connections, max_connections;
    int max_streams;
    int stream_window;
    int connection_window;
    int idle_timeout;
    int keepalive_interval;
} mux_config_t;

mux_config_t mux_config_defaults(bool server);
/* Validate transport limits only. Public activation policy lives in config.c. */
const char *mux_config_error(const mux_config_t *mux, bool server);

#endif
