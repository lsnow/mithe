#include <sys/epoll.h>
#include <unistd.h>
#include <time.h>
#include <inttypes.h>
#include <stdio.h>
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

static int timeout_seconds(const config_t *cfg, conn_state_t state)
{
    switch (state) {
        case CONN_STATE_RESOLVING: return cfg->dns_timeout;
        case CONN_STATE_CONNECTING: return cfg->connect_timeout;
        case CONN_STATE_SOCKS5_AUTH:
        case CONN_STATE_SOCKS5_REQ:
        case CONN_STATE_HANDSHAKING:
        case CONN_STATE_TROJAN_HEADER: return cfg->handshake_timeout;
        case CONN_STATE_UDP_TUNNEL: return cfg->udp_timeout;
        case CONN_STATE_PROXYING: return cfg->idle_timeout;
        case CONN_STATE_PRECONNECTED: return cfg->preconnect_timeout;
        default: return 0;
    }
}

/* A lower bound, not a per-packet timer queue. Activity can only postpone an
 * existing deadline. New connections and state transitions may move it up. */
void schedule_expiry(server_context_t *ctx, int64_t deadline)
{
    if (deadline && (!ctx->next_expiry_ms || deadline < ctx->next_expiry_ms)) {
        ctx->next_expiry_ms = deadline;
    }
}

void connection_start_timer(server_context_t *ctx, connection_t *conn)
{
    conn->activity_ms = monotonic_ms();
    int seconds = timeout_seconds(conn->config, conn->state);
    if (seconds) {
        schedule_expiry(ctx, conn->activity_ms + (int64_t)seconds * 1000);
    }
}

static void print_stats(const server_context_t *ctx, int64_t uptime_ms)
{
    fprintf(stderr, "stats active=%d udp=%d accepted=%" PRIu64 " rejected=%" PRIu64
            " timeouts=%" PRIu64 " sweeps=%" PRIu64 " tcp_up=%" PRIu64 " tcp_down=%" PRIu64
            " udp_in=%" PRIu64 " udp_out=%" PRIu64
            " uptime_s=%" PRId64 " peak=%d limit=%d udp_limit=%d"
            " tls_ok=%" PRIu64 " tls_failed=%" PRIu64 " verify_failed=%" PRIu64
            " tls_offered=%" PRIu64 " tls_resumed=%" PRIu64 " tls_full=%" PRIu64
            " fallbacks=%" PRIu64 " dns_queries=%" PRIu64 " dns_hits=%" PRIu64
            " dns_failed=%" PRIu64 " dns_timeouts=%" PRIu64 " dns_full=%" PRIu64
            " connect_failed=%" PRIu64 " connect_retries=%" PRIu64
            " fd_pauses=%" PRIu64 " udp_rejected=%" PRIu64
            " reloads=%" PRIu64 " reload_failed=%" PRIu64
            " preconnect_ready=%u preconnect_pending=%u preconnect_hits=%" PRIu64
            " preconnect_misses=%" PRIu64 " preconnect_expired=%" PRIu64
            " preconnect_failed=%" PRIu64 "\n",
            ctx->active_connections, ctx->udp_sessions, ctx->accepted, ctx->rejected,
            ctx->timeouts, ctx->sweeps, ctx->upstream_bytes, ctx->downstream_bytes,
            ctx->udp_frames_in, ctx->udp_frames_out, uptime_ms / 1000,
            ctx->peak_connections, ctx->config->max_connections, ctx->config->max_udp_sessions,
            ctx->tls_ok, ctx->tls_failed, ctx->verify_failed,
            ctx->tls_offered, ctx->tls_resumed, ctx->tls_ok - ctx->tls_resumed, ctx->fallbacks,
            ctx->dns_queries, ctx->dns_hits, ctx->dns_failed, ctx->dns_timeouts, ctx->dns_full,
            ctx->connect_failed, ctx->connect_retries, ctx->fd_pauses, ctx->udp_rejected,
            ctx->reloads, ctx->reload_failed, ctx->preconnect.ready,
            ctx->preconnect.count - ctx->preconnect.ready, ctx->preconnect.hits,
            ctx->preconnect.misses, ctx->preconnect.expired, ctx->preconnect.failed);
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
        ctx->listener_failed = true;
    }
}

int accept_inbound(server_context_t *ctx, struct sockaddr *addr, socklen_t *len)
{
    int fd = accept4(ctx->listen_fd, addr, len, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0) {
        if (errno == EMFILE || errno == ENFILE) {
            /* A level-triggered listener stays readable while the queue is full. */
            LOG_WARN("Descriptor limit reached; pausing accept for one second");
            ctx->fd_pauses++;
            watch_listener(ctx, false);
            ctx->accept_resume_ms = monotonic_ms() + 1000;
        }
        return -1;
    }
    if (ctx->active_connections >= ctx->config->max_connections) {
        ctx->rejected++;
        close(fd);
        return -1;
    }
    return fd;
}

int connection_register(server_context_t *ctx, connection_t *conn, uint32_t events)
{
    /* Outbound endpoints inherit the generation of their inbound peer, even
     * when a SOCKS request or TLS handshake spans a successful reload. */
    if (conn->inbound || conn->peer || conn->preconnect_slot) {
        conn->config = conn->peer ? conn->peer->config : ctx->config;
        conn->config->refs++;
    }
    if (conn->inbound) {
        ctx->active_connections++;
        if (ctx->active_connections > ctx->peak_connections) {
            ctx->peak_connections = ctx->active_connections;
        }
        ctx->accepted++;
    } else if (conn->fd >= 0 && conn->fd == ctx->listen_fd) {
        ctx->listener = conn;
    }
    conn->next = ctx->connections;
    if (conn->next) {
        conn->next->prev = conn;
    }
    ctx->connections = conn;
    if (conn->fd < 0) {
        connection_start_timer(ctx, conn);
        return 0; /* Tracked during DNS resolution, no socket yet. */
    }
    return connection_watch(ctx, conn, events);
}

int connection_watch(server_context_t *ctx, connection_t *conn, uint32_t events)
{
    if (conn->fd != ctx->listen_fd) {
        connection_start_timer(ctx, conn);
        events |= EPOLLRDHUP;
        int no_delay = conn->config->tcp.no_delay;
        int keep_alive = conn->config->tcp.keep_alive;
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
    ctx->sweeps++;
    ctx->next_expiry_ms = 0;
    connection_t *next;
    for (connection_t *conn = ctx->connections; conn; conn = next) {
        next = conn->next;
        if (conn == ctx->listener) {
            continue;
        }
        int seconds = timeout_seconds(conn->config, conn->state);
        int64_t deadline = conn->activity_ms + (int64_t)seconds * 1000;
        if (seconds && now >= deadline) {
            if (conn->state != CONN_STATE_PRECONNECTED) {
                ctx->timeouts++;
            }
            if (conn->state == CONN_STATE_RESOLVING) {
                ctx->dns_timeouts++;
            }
            /* Closing a pair unlinks both endpoints and reuses their next fields. */
            if (next && next == conn->peer) {
                next = next->next;
            }
            if (conn->state == CONN_STATE_CONNECTING) {
                dial_retry(ctx, conn);
            } else {
                connection_close(conn, ctx);
            }
        } else {
            if (seconds) {
                schedule_expiry(ctx, deadline);
            }
            if (conn->state == CONN_STATE_UDP_TUNNEL && conn->dial) {
                udp_check_dns(ctx, conn, now);
            }
        }
    }
}

int epoll_loop_run(server_context_t *ctx)
{
    struct epoll_event events[MAX_EVENTS];
    int64_t started = monotonic_ms();
    int64_t sweep = started + SWEEP_MS;
    int64_t next_stats = started + (int64_t)ctx->config->stats_interval * 1000;
    int64_t deadline = 0;
    while (ctx->running >= 0 && !ctx->listener_failed) {
        if (ctx->running && ctx->reload_requested) {
            ctx->reload_requested = 0;
            if (config_reload(ctx) == 0) {
                preconnect_reset(ctx);
                release_retired(ctx);
                next_stats = monotonic_ms() + (int64_t)ctx->config->stats_interval * 1000;
            }
        }
        int64_t before = monotonic_ms();
        if (ctx->running == 1 && ctx->config->preconnect_size) {
            preconnect_fill(ctx, before);
        }
        bool periodic = ctx->config->stats_interval && before >= next_stats;
        if (ctx->stats_requested || periodic) {
            ctx->stats_requested = 0;
            print_stats(ctx, before - started);
            if (periodic) {
                next_stats = before + (int64_t)ctx->config->stats_interval * 1000;
            }
        }
        if (!ctx->running && ctx->listener) {
            deadline = monotonic_ms() + (int64_t)ctx->config->shutdown_timeout * 1000;
            preconnect_reset(ctx);
            connection_close(ctx->listener, ctx);
            release_retired(ctx);
        }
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
            return -1;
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
                    log_msg(LOG_ALL, "TCP connect failed: %s", error ? strerror(error) : "socket error");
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
            if (ctx->next_expiry_ms && now >= ctx->next_expiry_ms) {
                expire_connections(ctx, now);
            }
            sweep = now + SWEEP_MS;
        }
        release_retired(ctx);
    }
    return ctx->listener_failed ? -1 : 0;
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
