#include "trojan.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/time.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/epoll.h>

/* Simple connection pool - global state for minimal version */
static struct {
    pool_conn_t conns[MAX_POOL_SIZE];
    int size;
    int current_idx;
    bool initialized;
} g_pool = {{0}, 0, 0, false};

/* Simple mixing buffer */
typedef struct mix_buf_entry {
    connection_t *client_conn;
    uint8_t *data;
    size_t len;
    struct timeval enqueue_time;
    struct mix_buf_entry *next;
} mix_buf_entry_t;

static struct {
    mix_buf_entry_t *head;
    mix_buf_entry_t *tail;
} g_mix_buffer = {NULL, NULL};

static int start_async_connect(const char *addr, uint16_t port)
{
    struct hostent *host = gethostbyname(addr);
    if (!host) return -1;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;

    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    memcpy(&sin.sin_addr, host->h_addr_list[0], host->h_length);

    if (connect(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }

    return fd;
}

int client_init_pool(server_context_t *ctx)
{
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

    for (int i = 0; i < g_pool.size; i++) {
        int fd = start_async_connect(ctx->config->remote_addr, ctx->config->remote_port);
        if (fd < 0) {
            LOG_ERROR("Failed to create pool connection %d", i);
            return -1;
        }

        g_pool.conns[i].fd = fd;
        g_pool.conns[i].ssl = SSL_new(ctx->ssl_ctx);
        if (!g_pool.conns[i].ssl) {
            close(fd);
            return -1;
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
        ev.data.ptr = &g_pool.conns[i];  /* Use pointer to pool conn */
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev);

        LOG_INFO("Pool connection %d created (fd=%d)", i, fd);
    }

    g_pool.initialized = true;
    g_pool.current_idx = 0;
    return 0;
}

void client_pool_cleanup(server_context_t *ctx)
{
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
        free(entry->data);
        free(entry);
        entry = next;
    }
    g_mix_buffer.head = g_mix_buffer.tail = NULL;

    memset(&g_pool, 0, sizeof(g_pool));
    LOG_INFO("Connection pool cleaned up");
}

/* Select a pool connection (round-robin) */
static pool_conn_t *select_pool_connection(void)
{
    if (!g_pool.initialized || g_pool.size == 0) return NULL;

    /* Find next available connection */
    for (int i = 0; i < g_pool.size; i++) {
        int idx = (g_pool.current_idx + i) % g_pool.size;
        if (g_pool.conns[idx].connected && g_pool.conns[idx].ssl) {
            g_pool.current_idx = (idx + 1) % g_pool.size;
            g_pool.conns[idx].last_used = time(NULL);
            return &g_pool.conns[idx];
        }
    }

    /* No ready connection, return first one anyway (will queue) */
    return &g_pool.conns[0];
}

/* Queue data for mixing */
void client_pool_send(server_context_t *ctx, connection_t *conn, const uint8_t *data, size_t len)
{
    if (!g_pool.initialized) {
        /* Fallback: send directly using traditional method */
        if (conn->peer && conn->peer->ssl) {
            SSL_write(conn->peer->ssl, data, len);
        }
        return;
    }

    /* Create mixing buffer entry */
    mix_buf_entry_t *entry = malloc(sizeof(mix_buf_entry_t));
    if (!entry) return;

    entry->client_conn = conn;
    entry->data = malloc(len);
    if (!entry->data) {
        free(entry);
        return;
    }
    memcpy(entry->data, data, len);
    entry->len = len;
    gettimeofday(&entry->enqueue_time, NULL);
    entry->next = NULL;

    /* Add to queue */
    if (g_mix_buffer.tail) {
        g_mix_buffer.tail->next = entry;
    } else {
        g_mix_buffer.head = entry;
    }
    g_mix_buffer.tail = entry;

    LOG_INFO("Queued %zu bytes for mixing", len);
}

/* Flush mixing buffer - send all queued data through random pool connections */
void client_pool_flush(server_context_t *ctx)
{
    if (!g_pool.initialized) return;

    struct timeval now;
    gettimeofday(&now, NULL);

    mix_buf_entry_t *entry = g_mix_buffer.head;
    mix_buf_entry_t *prev = NULL;

    while (entry) {
        /* Check if ready to send (mixing window expired) */
        long elapsed_us = (now.tv_sec - entry->enqueue_time.tv_sec) * 1000000 +
                         (now.tv_usec - entry->enqueue_time.tv_usec);

        if (elapsed_us >= MIXING_WINDOW_US) {
            /* Send through random pool connection */
            pool_conn_t *pc = select_pool_connection();
            if (pc && pc->ssl && pc->connected) {
                /* Prepend simple header with session ID */
                uint32_t header = (uint32_t)(uintptr_t)entry->client_conn;  /* Use conn ptr as session ID */
                
                SSL_write(pc->ssl, &header, sizeof(header));
                SSL_write(pc->ssl, entry->data, entry->len);

                LOG_INFO("Sent %zu bytes via pool conn %d", entry->len, pc->fd);
            }

            /* Remove from list */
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

            free(to_free->data);
            free(to_free);
        } else {
            prev = entry;
            entry = entry->next;
        }
    }
}

/* Handle pool connection handshake */
void client_handle_pool_connection(pool_conn_t *pc, server_context_t *ctx, uint32_t events)
{
    if (!pc || !pc->ssl) return;

    if (!pc->connected) {
        /* Try to complete handshake */
        int ret = SSL_do_handshake(pc->ssl);
        if (ret <= 0) {
            int err = SSL_get_error(pc->ssl, ret);
            if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
                LOG_ERROR("Pool connection handshake failed");
                return;
            }
        } else {
            pc->connected = true;
            LOG_INFO("Pool connection ready (fd=%d)", pc->fd);
        }
    }
}
