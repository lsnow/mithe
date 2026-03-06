#include <sys/epoll.h>
#include <stdlib.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include "trojan.h"

int epoll_loop_init(server_context_t *ctx)
{
    ctx->epoll_fd = epoll_create1(0);
    if (ctx->epoll_fd < 0) {
        LOG_ERROR("Failed to create epoll fd: %s", strerror(errno));
        return -1;
    }
    ctx->connections = NULL;
    ctx->running = true;
    return 0;
}

void epoll_loop_run(server_context_t *ctx)
{
    struct epoll_event events[MAX_EVENTS];

    while (ctx->running) {
        int nfds = epoll_wait(ctx->epoll_fd, events, MAX_EVENTS, -1);

        for (int i = 0; i < nfds; i++) {
            connection_t *conn = (connection_t *)events[i].data.ptr;

            if (conn->fd == ctx->listen_fd) {
                if (ctx->config->run_type == RUN_CLIENT) {
                    client_handle_accept(ctx);
                } else {
                    server_handle_accept(ctx);
                }
            } else {
                if (ctx->config->run_type == RUN_CLIENT) {
                    client_handle_connection(conn, ctx, events[i].events);
                } else {
                    server_handle_connection(conn, ctx, events[i].events);
                }
            }
        }
    }
}

void epoll_loop_cleanup(server_context_t *ctx)
{
    if (ctx->epoll_fd >= 0)
        close(ctx->epoll_fd);
}
