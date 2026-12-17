#include <sys/epoll.h>
#include <unistd.h>
#include <time.h>
#include <netinet/tcp.h>
#include <errno.h>
#include "trojan.h"
#include "udp.h"

#define SWEEP_MS 250

int64_t monotonic_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

int epoll_loop_init(server_context_t *ctx)
{
    ctx->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (ctx->epoll_fd < 0) {
        return -1;
    }
    ctx->listen_fd = -1;
    ctx->connections = NULL;
    ctx->retired = NULL;
    if (resolver_init(ctx) < 0) {
        close(ctx->epoll_fd);
        return -1;
    }
    ctx->running = true;
    return 0;
}

static void watch_listener(server_context_t *ctx, bool enabled)
{
    struct epoll_event ev = { .events = enabled ? EPOLLIN : 0, .data.ptr = ctx->listener };
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, ctx->listen_fd, &ev) < 0) {
        LOG_ERROR("Cannot update listener: %s", strerror(errno));
        ctx->running = -1;
    }
}

int accept_inbound(server_context_t *ctx, struct sockaddr *addr, socklen_t *len)
{
    int fd = accept4(ctx->listen_fd, addr, len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
        if (errno == EMFILE || errno == ENFILE) {
            /* A level-triggered listener stays readable while the queue is full. */
            LOG_WARN("Descriptor limit reached; pausing accept for one second");
            watch_listener(ctx, false);
            ctx->accept_resume_ms = monotonic_ms() + 1000;
        }
        return -1;
    }
    if (ctx->active_connections >= ctx->config->max_connections) {
        close(fd);
        return -1;
    }
    return fd;
}

int connection_register(server_context_t *ctx, connection_t *conn, uint32_t events)
{
    if (conn->inbound) {
        ctx->active_connections++;
    } else if (conn->fd >= 0 && conn->fd == ctx->listen_fd) {
        ctx->listener = conn;
    }
    conn->next = ctx->connections;
    if (conn->next) {
        conn->next->prev = conn;
    }
    ctx->connections = conn;
    if (conn->fd < 0) {
        conn->activity_ms = monotonic_ms();
        return 0; /* Tracked during DNS resolution, no socket yet. */
    }
    return connection_watch(ctx, conn, events);
}

int connection_watch(server_context_t *ctx, connection_t *conn, uint32_t events)
{
    if (conn->fd != ctx->listen_fd) {
        conn->activity_ms = monotonic_ms();
        events |= EPOLLRDHUP;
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

static void expire_connections(server_context_t *ctx, int64_t now)
{
    connection_t *next;
    for (connection_t *conn = ctx->connections; conn; conn = next) {
        next = conn->next;
        int seconds;
        switch (conn->state) {
            case CONN_STATE_RESOLVING:
                seconds = ctx->config->dns_timeout;
                break;
            case CONN_STATE_CONNECTING:
                seconds = ctx->config->connect_timeout;
                break;
            case CONN_STATE_SOCKS5_AUTH:
            case CONN_STATE_SOCKS5_REQ:
            case CONN_STATE_HANDSHAKING:
            case CONN_STATE_TROJAN_HEADER:
                seconds = ctx->config->handshake_timeout;
                break;
            case CONN_STATE_UDP_TUNNEL:
                seconds = ctx->config->udp_timeout;
                break;
            case CONN_STATE_PROXYING:
                seconds = ctx->config->idle_timeout;
                break;
            default:
                continue; /* Listener or endpoint waiting on its connecting peer. */
        }
        if (seconds && now - conn->activity_ms >= (int64_t)seconds * 1000) {
            /* Closing a pair unlinks both endpoints and reuses their next fields. */
            if (next && next == conn->peer) {
                next = next->next;
            }
            if (conn->state == CONN_STATE_CONNECTING) {
                dial_retry(ctx, conn);
            } else {
                connection_close(conn, ctx);
            }
        } else if (conn->state == CONN_STATE_UDP_TUNNEL && conn->dial) {
            udp_check_dns(ctx, conn, now);
        }
    }
}

void epoll_loop_run(server_context_t *ctx)
{
    struct epoll_event events[MAX_EVENTS];
    int64_t sweep = monotonic_ms() + SWEEP_MS;
    int64_t deadline = 0;
    while (ctx->running >= 0) {
        if (!ctx->running && ctx->listener) {
            deadline = monotonic_ms() + (int64_t)ctx->config->shutdown_timeout * 1000;
            connection_close(ctx->listener, ctx);
            release_retired(ctx);
        }
        int64_t before = monotonic_ms();
        if (deadline && (!ctx->active_connections || before >= deadline)) {
            break;
        }
        if (ctx->listener && ctx->accept_resume_ms && before >= ctx->accept_resume_ms) {
            ctx->accept_resume_ms = 0;
            watch_listener(ctx, true);
        }
        int64_t wait = sweep - before;
        if (deadline && wait > deadline - before) {
            wait = deadline - before;
        }
        int nfds = epoll_wait(ctx->epoll_fd, events, MAX_EVENTS, wait > 0 ? (int)wait : 0);
        if (nfds < 0 && errno != EINTR) {
            LOG_ERROR("epoll_wait: %s", strerror(errno));
            break;
        }
        for (int i = 0; i < nfds; i++) {
            connection_t *conn = events[i].data.ptr;
            if (!conn) {
                resolver_dispatch(ctx);
                continue;
            }
            if (conn->state == CONN_STATE_CLOSING) {
                continue;
            }
            if (conn->state == CONN_STATE_UDP_TUNNEL) {
                udp_process(ctx, conn);
                continue;
            }
            if (conn->state == CONN_STATE_CONNECTING) {
                int error = 0;
                socklen_t len = sizeof(error);
                if (getsockopt(conn->fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0 || error ||
                    (events[i].events & (EPOLLERR | EPOLLHUP))) {
                    dial_retry(ctx, conn);
                    continue;
                }
                if (!(events[i].events & EPOLLOUT)) {
                    continue;
                }
                dial_cancel(ctx, conn);
            }
            if (conn == ctx->listener) {
                if (ctx->running != 1 || ctx->accept_resume_ms) {
                    continue;
                }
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
        int64_t now = monotonic_ms();
        if (now >= sweep) {
            expire_connections(ctx, now);
            sweep = now + SWEEP_MS;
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
    resolver_cleanup(ctx);
    if (ctx->listen_fd >= 0) {
        close(ctx->listen_fd);
    }
    close(ctx->epoll_fd);
}
