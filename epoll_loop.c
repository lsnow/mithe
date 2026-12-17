#include <sys/epoll.h>
#include <unistd.h>
#include <netinet/tcp.h>
#include <errno.h>
#include "trojan.h"

int epoll_loop_init(server_context_t *ctx)
{
    ctx->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (ctx->epoll_fd < 0) {
        return -1;
    }
    ctx->listen_fd = -1;
    ctx->connections = NULL;
    ctx->retired = NULL;
    ctx->running = true;
    return 0;
}

int connection_register(server_context_t *ctx, connection_t *conn, uint32_t events)
{
    conn->next = ctx->connections;
    if (conn->next) {
        conn->next->prev = conn;
    }
    ctx->connections = conn;
    if (conn->fd != ctx->listen_fd) {
        int no_delay = ctx->config->tcp.no_delay;
        int keep_alive = ctx->config->tcp.keep_alive;
        if (setsockopt(conn->fd, IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay)) < 0 ||
            setsockopt(conn->fd, SOL_SOCKET, SO_KEEPALIVE, &keep_alive, sizeof(keep_alive)) < 0) {
            LOG_WARN("Failed to configure TCP socket: %s", strerror(errno));
        }
    }
    struct epoll_event ev = { .events = events, .data.ptr = conn };
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, conn->fd, &ev) < 0) {
        LOG_ERROR("epoll registration failed: %s", strerror(errno));
        connection_close(conn, ctx);
        return -1;
    }
    return 0;
}

/* An epoll batch may still reference either endpoint of a closed pair. */
static void release_retired(server_context_t *ctx)
{
    while (ctx->retired) {
        connection_t *conn = ctx->retired;
        ctx->retired = conn->next;
        connection_free(conn);
    }
}

void epoll_loop_run(server_context_t *ctx)
{
    struct epoll_event events[MAX_EVENTS];
    while (ctx->running) {
        int nfds = epoll_wait(ctx->epoll_fd, events, MAX_EVENTS, -1);
        if (nfds < 0 && errno != EINTR) {
            LOG_ERROR("epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < nfds; i++) {
            connection_t *conn = events[i].data.ptr;
            if (conn->state == CONN_STATE_CLOSING) {
                continue;
            }
            if (conn->fd == ctx->listen_fd) {
                if (ctx->config->run_type == RUN_CLIENT) {
                    client_handle_accept(ctx);
                } else {
                    server_handle_accept(ctx);
                }
            } else if (ctx->config->run_type == RUN_CLIENT) {
                client_handle_connection(conn, ctx, events[i].events);
            } else {
                server_handle_connection(conn, ctx, events[i].events);
            }
        }
        release_retired(ctx);
    }
}

void epoll_loop_cleanup(server_context_t *ctx)
{
    while (ctx->connections) {
        connection_close(ctx->connections, ctx);
    }
    release_retired(ctx);
    if (ctx->listen_fd >= 0) {
        close(ctx->listen_fd);
    }
    close(ctx->epoll_fd);
}
