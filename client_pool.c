#include "experimental_pool.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/epoll.h>
#include <openssl/err.h>

/* Connection pool state */
static struct {
    pool_conn_t conns[MAX_POOL_SIZE];
    int size;
    int current_idx;
    bool initialized;
    server_context_t *ctx;
} g_pool = {{{0}}, 0, 0, false, NULL};

/* Mixing buffer entry with pre-allocated space for header */
typedef struct mix_buf_entry {
    connection_t *client_conn;
    uint8_t *buffer;
    size_t header_len;
    size_t payload_len;
    struct timeval enqueue_time;
    struct mix_buf_entry *next;
} mix_buf_entry_t;

static struct {
    mix_buf_entry_t *head;
    mix_buf_entry_t *tail;
    size_t total_bytes;
    int total_entries;
} g_mix_buffer = {NULL, NULL, 0, 0};

/* Forward declarations */
static int reconnect_pool_connection(int idx);
static void cleanup_expired_mix_buffer(void);

static int start_async_connect(const char *addr, uint16_t port)
{
    struct hostent *host = gethostbyname(addr);
    if (!host) {
        LOG_ERROR("Failed to resolve %s: %s", addr, strerror(errno));
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        LOG_ERROR("Failed to create socket: %s", strerror(errno));
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        LOG_ERROR("Failed to set nonblocking: %s", strerror(errno));
        close(fd);
        return -1;
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    memcpy(&sin.sin_addr, host->h_addr_list[0], host->h_length);

    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 && errno != EINPROGRESS) {
        LOG_ERROR("Failed to connect: %s", strerror(errno));
        close(fd);
        return -1;
    }

    return fd;
}

int client_init_pool(server_context_t *ctx)
{
    if (!ctx) return -1;
    
    g_pool.ctx = ctx;
    
    /* Pool is enabled when pool_size > 1 */
    if (ctx->config->pool_size <= 1) {
        LOG_INFO("Connection pool disabled (pool_size=%d)", ctx->config->pool_size);
        g_pool.initialized = false;
        return 0;
    }

    g_pool.size = ctx->config->pool_size;
    if (g_pool.size < 1) g_pool.size = 1;
    if (g_pool.size > MAX_POOL_SIZE) g_pool.size = MAX_POOL_SIZE;

    LOG_INFO("Initializing connection pool with %d connections", g_pool.size);

    int success_count = 0;
    for (int i = 0; i < g_pool.size; i++) {
        int fd = start_async_connect(ctx->config->remote_addr, ctx->config->remote_port);
        if (fd < 0) {
            LOG_ERROR("Failed to create pool connection %d", i);
            g_pool.conns[i].fd = -1;
            g_pool.conns[i].ssl = NULL;
            g_pool.conns[i].connected = false;
            continue;
        }

        g_pool.conns[i].fd = fd;
        g_pool.conns[i].ssl = SSL_new(ctx->ssl_ctx);
        if (!g_pool.conns[i].ssl) {
            LOG_ERROR("Failed to create SSL for pool connection %d", i);
            close(fd);
            g_pool.conns[i].fd = -1;
            continue;
        }

        SSL_set_fd(g_pool.conns[i].ssl, fd);

        if (ctx->config->ssl.sni[0]) {
            SSL_set_tlsext_host_name(g_pool.conns[i].ssl, ctx->config->ssl.sni);
        } else {
            SSL_set_tlsext_host_name(g_pool.conns[i].ssl, ctx->config->remote_addr);
        }

        long mode = 0;
        if (ctx->config->ssl.partial_write) mode |= SSL_MODE_ENABLE_PARTIAL_WRITE;
        if (ctx->config->ssl.accept_moving_write_buffer) mode |= SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
        if (mode) SSL_set_mode(g_pool.conns[i].ssl, mode);

        g_pool.conns[i].connected = false;
        g_pool.conns[i].last_used = time(NULL);

        /* Add to epoll for handshake */
        struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
        ev.data.ptr = &g_pool.conns[i];
        if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
            LOG_ERROR("Failed to add pool connection %d to epoll: %s", i, strerror(errno));
            SSL_free(g_pool.conns[i].ssl);
            close(fd);
            g_pool.conns[i].fd = -1;
            g_pool.conns[i].ssl = NULL;
            continue;
        }

        success_count++;
        LOG_INFO("Pool connection %d created (fd=%d)", i, fd);
    }

    if (success_count == 0) {
        LOG_ERROR("Failed to create any pool connection");
        return -1;
    }

    g_pool.initialized = true;
    g_pool.current_idx = 0;
    
    LOG_INFO("Connection pool initialized with %d/%d connections", success_count, g_pool.size);
    return 0;
}

static int reconnect_pool_connection(int idx)
{
    if (!g_pool.ctx || idx < 0 || idx >= g_pool.size) return -1;
    
    LOG_INFO("Reconnecting pool connection %d", idx);
    
    /* Clean up old connection */
    if (g_pool.conns[idx].ssl) {
        SSL_shutdown(g_pool.conns[idx].ssl);
        SSL_free(g_pool.conns[idx].ssl);
        g_pool.conns[idx].ssl = NULL;
    }
    if (g_pool.conns[idx].fd >= 0) {
        epoll_ctl(g_pool.ctx->epoll_fd, EPOLL_CTL_DEL, g_pool.conns[idx].fd, NULL);
        close(g_pool.conns[idx].fd);
        g_pool.conns[idx].fd = -1;
    }
    
    /* Create new connection */
    int fd = start_async_connect(g_pool.ctx->config->remote_addr, g_pool.ctx->config->remote_port);
    if (fd < 0) {
        LOG_ERROR("Failed to reconnect pool connection %d", idx);
        return -1;
    }
    
    g_pool.conns[idx].fd = fd;
    g_pool.conns[idx].ssl = SSL_new(g_pool.ctx->ssl_ctx);
    if (!g_pool.conns[idx].ssl) {
        LOG_ERROR("Failed to create SSL for reconnected pool connection %d", idx);
        close(fd);
        return -1;
    }
    
    SSL_set_fd(g_pool.conns[idx].ssl, fd);
    
    if (g_pool.ctx->config->ssl.sni[0]) {
        SSL_set_tlsext_host_name(g_pool.conns[idx].ssl, g_pool.ctx->config->ssl.sni);
    } else {
        SSL_set_tlsext_host_name(g_pool.conns[idx].ssl, g_pool.ctx->config->remote_addr);
    }
    
    long mode = 0;
    if (g_pool.ctx->config->ssl.partial_write) mode |= SSL_MODE_ENABLE_PARTIAL_WRITE;
    if (g_pool.ctx->config->ssl.accept_moving_write_buffer) mode |= SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
    if (mode) SSL_set_mode(g_pool.conns[idx].ssl, mode);
    
    g_pool.conns[idx].connected = false;
    g_pool.conns[idx].last_used = time(NULL);
    
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
    ev.data.ptr = &g_pool.conns[idx];
    if (epoll_ctl(g_pool.ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev) < 0) {
        LOG_ERROR("Failed to add reconnected pool connection %d to epoll", idx);
        SSL_free(g_pool.conns[idx].ssl);
        close(fd);
        g_pool.conns[idx].fd = -1;
        g_pool.conns[idx].ssl = NULL;
        return -1;
    }
    
    LOG_INFO("Pool connection %d reconnected (fd=%d)", idx, fd);
    return 0;
}

void client_pool_cleanup(server_context_t *ctx)
{
    (void)ctx;
    if (!g_pool.initialized) return;

    for (int i = 0; i < g_pool.size; i++) {
        if (g_pool.conns[i].ssl) {
            SSL_shutdown(g_pool.conns[i].ssl);
            SSL_free(g_pool.conns[i].ssl);
        }
        if (g_pool.conns[i].fd >= 0) {
            close(g_pool.conns[i].fd);
        }
    }

    /* Free mixing buffer */
    mix_buf_entry_t *entry = g_mix_buffer.head;
    while (entry) {
        mix_buf_entry_t *next = entry->next;
        free(entry->buffer);
        free(entry);
        entry = next;
    }
    memset(&g_mix_buffer, 0, sizeof(g_mix_buffer));

    memset(&g_pool, 0, sizeof(g_pool));
    LOG_INFO("Connection pool cleaned up");
}

/* Check and maintain pool connections */
void client_pool_maintain(void)
{
    if (!g_pool.initialized) return;

    time_t now = time(NULL);
    
    for (int i = 0; i < g_pool.size; i++) {
        /* Check if connection is stale (no activity for 60 seconds) */
        if (g_pool.conns[i].connected && (now - g_pool.conns[i].last_used > 60)) {
            LOG_INFO("Pool connection %d is stale, reconnecting", i);
            reconnect_pool_connection(i);
            continue;
        }
        
        /* Check if connection failed (SSL error) */
        if (g_pool.conns[i].ssl && !g_pool.conns[i].connected) {
            /* Try handshake again */
            int ret = SSL_do_handshake(g_pool.conns[i].ssl);
            if (ret <= 0) {
                int err = SSL_get_error(g_pool.conns[i].ssl, ret);
                if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                    LOG_ERROR("Pool connection %d handshake failed, reconnecting", i);
                    reconnect_pool_connection(i);
                }
            } else {
                g_pool.conns[i].connected = true;
                LOG_INFO("Pool connection %d handshake completed", i);
            }
        }
    }
}

static pool_conn_t *select_pool_connection(void)
{
    if (!g_pool.initialized || g_pool.size == 0) return NULL;

    /* Find next available connection */
    for (int i = 0; i < g_pool.size; i++) {
        int idx = (g_pool.current_idx + i) % g_pool.size;
        if (g_pool.conns[idx].connected && g_pool.conns[idx].ssl && g_pool.conns[idx].fd >= 0) {
            g_pool.current_idx = (idx + 1) % g_pool.size;
            g_pool.conns[idx].last_used = time(NULL);
            return &g_pool.conns[idx];
        }
    }

    /* No ready connection - try to use first one even if not ready */
    if (g_pool.size > 0) {
        return &g_pool.conns[0];
    }
    return NULL;
}

/* Queue data for mixing */
int client_pool_send(server_context_t *ctx, connection_t *conn, const uint8_t *data, size_t len)
{
    (void)ctx;
    
    if (!g_pool.initialized) {
        return -1;
    }

    if (!conn || !data || len == 0) {
        return -1;
    }

    /* Check if buffer is too large */
    if (g_mix_buffer.total_entries > 1000 || g_mix_buffer.total_bytes > 10 * 1024 * 1024) {
        LOG_WARN("Mixing buffer full, dropping packet");
        return -1;
    }

    mix_buf_entry_t *entry = malloc(sizeof(mix_buf_entry_t));
    if (!entry) {
        LOG_ERROR("Failed to allocate mix buffer entry");
        return -1;
    }

    size_t header_len = sizeof(uint32_t);
    entry->buffer = malloc(header_len + len);
    if (!entry->buffer) {
        LOG_ERROR("Failed to allocate mix buffer");
        free(entry);
        return -1;
    }

    /* Build header */
    uint32_t session_id = (uint32_t)(uintptr_t)conn;
    memcpy(entry->buffer, &session_id, header_len);
    memcpy(entry->buffer + header_len, data, len);
    
    entry->client_conn = conn;
    entry->header_len = header_len;
    entry->payload_len = len;
    gettimeofday(&entry->enqueue_time, NULL);
    entry->next = NULL;

    /* Add to queue */
    if (g_mix_buffer.tail) {
        g_mix_buffer.tail->next = entry;
    } else {
        g_mix_buffer.head = entry;
    }
    g_mix_buffer.tail = entry;
    g_mix_buffer.total_entries++;
    g_mix_buffer.total_bytes += len;

    LOG_INFO("Queued %zu bytes (total %zu entries, %zu bytes)", 
             len, g_mix_buffer.total_entries, g_mix_buffer.total_bytes);
    return 0;
}

static void cleanup_expired_mix_buffer(void)
{
    struct timeval now;
    gettimeofday(&now, NULL);

    mix_buf_entry_t *entry = g_mix_buffer.head;
    mix_buf_entry_t *prev = NULL;

    while (entry) {
        long elapsed_us = (now.tv_sec - entry->enqueue_time.tv_sec) * 1000000 +
                         (now.tv_usec - entry->enqueue_time.tv_usec);

        /* Remove entries older than 500ms (stuck packets) */
        if (elapsed_us > 500000) {
            LOG_WARN("Removing expired mix buffer entry (%ld us old)", elapsed_us);
            
            mix_buf_entry_t *to_free = entry;
            if (prev) {
                prev->next = entry->next;
            } else {
                g_mix_buffer.head = entry->next;
            }
            if (entry == g_mix_buffer.tail) {
                g_mix_buffer.tail = prev;
            }
            entry = entry->next;

            g_mix_buffer.total_entries--;
            g_mix_buffer.total_bytes -= to_free->payload_len;
            free(to_free->buffer);
            free(to_free);
        } else {
            prev = entry;
            entry = entry->next;
        }
    }
}

/* Flush mixing buffer - called periodically */
void client_pool_flush(server_context_t *ctx)
{
    (void)ctx;
    if (!g_pool.initialized) return;

    struct timeval now;
    gettimeofday(&now, NULL);

    mix_buf_entry_t *entry = g_mix_buffer.head;
    mix_buf_entry_t *prev = NULL;

    while (entry) {
        long elapsed_us = (now.tv_sec - entry->enqueue_time.tv_sec) * 1000000 +
                         (now.tv_usec - entry->enqueue_time.tv_usec);

        if (elapsed_us >= MIXING_WINDOW_US) {
            pool_conn_t *pc = select_pool_connection();
            if (pc && pc->ssl && pc->connected) {
                size_t total_len = entry->header_len + entry->payload_len;
                int ret = SSL_write(pc->ssl, entry->buffer, total_len);
                
                if (ret > 0) {
                    LOG_INFO("Sent %zu bytes via pool conn %d", total_len, pc->fd);
                } else {
                    int err = SSL_get_error(pc->ssl, ret);
                    if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                        LOG_ERROR("Failed to send via pool conn %d: %s", pc->fd, strerror(errno));
                    }
                }
            }

            mix_buf_entry_t *to_free = entry;
            if (prev) {
                prev->next = entry->next;
            } else {
                g_mix_buffer.head = entry->next;
            }
            if (entry == g_mix_buffer.tail) {
                g_mix_buffer.tail = prev;
            }
            entry = entry->next;

            g_mix_buffer.total_entries--;
            g_mix_buffer.total_bytes -= to_free->payload_len;
            free(to_free->buffer);
            free(to_free);
        } else {
            prev = entry;
            entry = entry->next;
        }
    }
    
    /* Cleanup expired entries */
    cleanup_expired_mix_buffer();
}

/* Handle pool connection events */
void client_handle_pool_connection(pool_conn_t *pc, server_context_t *ctx, uint32_t events)
{
    (void)ctx;
    
    if (!pc || !pc->ssl) return;

    int idx = -1;
    for (int i = 0; i < g_pool.size; i++) {
        if (&g_pool.conns[i] == pc) {
            idx = i;
            break;
        }
    }
    
    if (idx < 0) {
        LOG_ERROR("Unknown pool connection");
        return;
    }

    if (events & (EPOLLERR | EPOLLHUP)) {
        LOG_WARN("Pool connection %d error/hangup, reconnecting", idx);
        reconnect_pool_connection(idx);
        return;
    }

    if (!pc->connected) {
        int ret = SSL_do_handshake(pc->ssl);
        if (ret <= 0) {
            int err = SSL_get_error(pc->ssl, ret);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                LOG_ERROR("Pool connection %d handshake failed: %s", idx, 
                         ERR_error_string(ERR_get_error(), NULL));
                reconnect_pool_connection(idx);
                return;
            }
        } else {
            pc->connected = true;
            LOG_INFO("Pool connection %d ready (fd=%d)", idx, pc->fd);
        }
    }
}

/* Check if a connection is a pool connection */
bool client_is_pool_connection(connection_t *conn)
{
    if (!g_pool.initialized || !conn) return false;
    
    for (int i = 0; i < g_pool.size; i++) {
        if (&g_pool.conns[i] == (pool_conn_t*)conn) {
            return true;
        }
    }
    return false;
}

/* Get pool connection fd for epoll */
int client_pool_get_epoll_fd(int idx)
{
    if (!g_pool.initialized || idx < 0 || idx >= g_pool.size) return -1;
    return g_pool.conns[idx].fd;
}
