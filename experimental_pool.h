#ifndef EXPERIMENTAL_POOL_H
#define EXPERIMENTAL_POOL_H

/* Private to the unlinked client_pool.c / server_session.c prototype.
 * These types and its wire format are unrelated to mux.h. */
#include "trojan.h"
#include <time.h>

#define MIXING_WINDOW_US 50000

typedef struct pool_conn {
    int fd;
    SSL *ssl;
    bool connected;
    time_t last_used;
} pool_conn_t;

typedef struct packet_entry {
    uint32_t seq_num;
    uint8_t *data;
    size_t len;
    struct packet_entry *next;
} packet_entry_t;

typedef struct simple_session {
    uint32_t session_id;
    int client_fd;
    int target_fd;
    uint32_t seq_expected;
    packet_entry_t *packet_queue;
    time_t created;
    struct simple_session *next;
} simple_session_t;

int client_init_pool(server_context_t *ctx);
int client_pool_send(server_context_t *ctx, connection_t *conn, const uint8_t *data, size_t len);
void client_pool_flush(server_context_t *ctx);
void client_pool_cleanup(server_context_t *ctx);
void client_pool_maintain(void);
bool client_is_pool_connection(connection_t *conn);
int client_pool_get_epoll_fd(int idx);
simple_session_t *server_find_or_create_session(uint32_t session_id, int client_fd);
void server_cleanup_expired_sessions(void);

#endif
