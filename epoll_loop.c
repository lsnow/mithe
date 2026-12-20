#include <sys/epoll.h>
#include <unistd.h>
#include <time.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif
#include <netinet/tcp.h>
#include <errno.h>
#include "trojan.h"
#include "mux_transport.h"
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

/* One allowlist for the existing stderr format and the local management API. */
int format_stats(const server_context_t *ctx, char *out, size_t capacity, bool json)
{
#define COUNTER(name) { #name, ctx->name }
    const metric_t fields[] = {
        { "active", ctx->active_connections }, { "udp", ctx->udp_sessions },
        COUNTER(accepted), COUNTER(rejected), COUNTER(timeouts), COUNTER(sweeps),
        { "tcp_up", ctx->upstream_bytes }, { "tcp_down", ctx->downstream_bytes },
        { "udp_in", ctx->udp_frames_in }, { "udp_out", ctx->udp_frames_out },
        { "uptime_s", (monotonic_ms() - ctx->started_ms) / 1000 },
        { "peak", ctx->peak_connections }, { "limit", ctx->config->max_connections },
        { "udp_limit", ctx->config->max_udp_sessions },
        COUNTER(tls_ok), COUNTER(tls_failed), COUNTER(verify_failed),
        COUNTER(tls_offered), COUNTER(tls_resumed), { "tls_full", ctx->tls_ok - ctx->tls_resumed },
        COUNTER(tls12), COUNTER(tls13), COUNTER(tls_version_other),
#define SUITE_STAT(id, name) COUNTER(name),
        TLS_SUITE_COUNTERS(SUITE_STAT)
#undef SUITE_STAT
        COUNTER(suite_other),
        COUNTER(tls_aes128_gcm), COUNTER(tls_aes256_gcm), COUNTER(tls_chacha20), COUNTER(tls_cipher_other),
        COUNTER(group_x25519), COUNTER(group_p256), COUNTER(group_p384), COUNTER(group_x25519_mlkem768),
        COUNTER(group_other), COUNTER(group_unknown), COUNTER(verify_expired), COUNTER(verify_future),
        COUNTER(verify_name), COUNTER(verify_other), COUNTER(peer_expiring),
        { "server_cert_remaining_s", ctx->config->run_type == RUN_SERVER ? tls_cert_remaining(ctx->ssl_ctx) : 0 },
        { "verify_chain_enabled", ctx->config->run_type == RUN_CLIENT && ctx->config->ssl.verify },
        { "verify_name_enabled", ctx->config->run_type == RUN_CLIENT && ctx->config->ssl.verify &&
                                 ctx->config->ssl.verify_hostname },
        COUNTER(fallbacks), COUNTER(dns_queries), COUNTER(dns_hits), COUNTER(dns_failed),
        COUNTER(dns_timeouts), COUNTER(dns_full), COUNTER(dns_merged), COUNTER(dns_waiters),
        COUNTER(dns_cached), COUNTER(dns_negative_hits), COUNTER(dns_evictions), COUNTER(dns_expired),
        { "dns_workers", ctx->config->dns_workers }, COUNTER(dns_running),
        { "dns_queued", resolver_queue_depth(ctx) }, { "dns_capacity", DNS_PENDING },
        COUNTER(dns_submit_failed), { "dns_lookups", ctx->monitor.dns_lookups },
        { "dns_cache_checks", ctx->monitor.dns_cache_checks },
        { "dns_queued_total", ctx->monitor.dns_queued_total },
        { "dial_started", ctx->monitor.dial_started }, { "dial_active", ctx->monitor.dial_active },
        COUNTER(connect_failed), COUNTER(connect_retries), COUNTER(dial_timeouts),
        COUNTER(connect_ipv4), COUNTER(connect_ipv6), COUNTER(connect_parallel), COUNTER(connect_cancelled),
        COUNTER(fd_pauses), COUNTER(udp_rejected), COUNTER(reloads), COUNTER(reload_failed),
        COUNTER(tfo_listener), COUNTER(tfo_attempts), COUNTER(tfo_fallbacks), COUNTER(tfo_syn_data),
        { "preconnect_ready", ctx->preconnect.ready },
        { "preconnect_pending", ctx->preconnect.count - ctx->preconnect.ready },
        { "preconnect_hits", ctx->preconnect.hits }, { "preconnect_misses", ctx->preconnect.misses },
        { "preconnect_expired", ctx->preconnect.expired }, { "preconnect_failed", ctx->preconnect.failed }
    };
#undef COUNTER
    return format_metrics(fields, sizeof(fields) / sizeof(fields[0]), out, capacity, json);
}

int format_metrics(const metric_t *fields, size_t count, char *out, size_t capacity, bool json)
{
    const char *prefix = json ? "{\"v\":1,\"ok\":true,\"data\":{" : "stats";
    size_t used = strlen(prefix);
    if (used >= capacity) {
        return -1;
    }
    memcpy(out, prefix, used);
    bool first = true;
    for (size_t i = 0; i < count; i++) {
        if (!fields[i].key) continue;
        int n = snprintf(out + used, capacity - used,
                         json ? "%s\"%s\":%" PRIu64 : "%s%s=%" PRIu64,
                         json ? (first ? "" : ",") : " ", fields[i].key, fields[i].value);
        first = false;
        if (n < 0 || (size_t)n >= capacity - used) {
            return -1;
        }
        used += n;
    }
    if (capacity - used < 3) {
        return -1;
    }
    strcpy(out + used, json ? "}}" : "\n");
    return 0;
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
    if (ctx->config->mux.enabled && !mux_manager_install(ctx)) {
        LOG_ERROR("Cannot initialize mux transport manager");
        close(ctx->epoll_fd);
        return -1;
    }
    if (control_init(ctx) < 0 || resolver_init(ctx) < 0) {
        mux_manager_uninstall(ctx);
        control_cleanup(ctx);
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
    if (conn->inbound || conn->peer || conn->preconnect_slot || conn->transport || conn->endpoint) {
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
        if (conn->race_owner) conn->activity_ms = monotonic_ms();
        else connection_start_timer(ctx, conn);
        events |= EPOLLRDHUP;
        /* Urgent data can interrupt a plain TCP read before the queue is empty. */
        if ((conn->type == CONN_TYPE_CLIENT) == conn->inbound) {
            events |= EPOLLPRI;
        }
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
        /* An expired transport can retire multiple pending SOCKS endpoints.
         * A retired node's next now belongs to the deferred-free list. */
        if (conn->state == CONN_STATE_CLOSING) {
            next = ctx->connections;
            continue;
        }
        next = conn->next;
        if (conn == ctx->listener) {
            continue;
        }
        int seconds = timeout_seconds(conn->config, conn->state);
        int64_t deadline = conn->activity_ms + (int64_t)seconds * 1000;
        if (conn->dial_deadline_ms && now >= conn->dial_deadline_ms) {
            if (next && next == conn->peer) next = next->next;
            dial_expire(ctx, conn, now);
            continue;
        }
        /* Keep the same deadline even when a per-address timeout starts a retry. */
        schedule_expiry(ctx, conn->dial_deadline_ms);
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
                ctx->monitor.connect_timeouts++;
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
    int64_t started = ctx->started_ms = monotonic_ms();
    monitor_start(&ctx->monitor);
    int64_t sweep = started + SWEEP_MS;
    int64_t next_stats = started + (int64_t)ctx->config->stats_interval * 1000;
    int64_t deadline = 0;
#ifdef __GLIBC__
    uint64_t trimmed_at = 0;
    int64_t next_trim = 0, idle_since = 0;
#endif
    while (ctx->running >= 0 && !ctx->listener_failed) {
        if (ctx->running && ctx->reload_requested) {
            ctx->reload_requested = 0;
            int result = config_reload(ctx);
            if (result == 0) {
                if (ctx->driver) ctx->driver->retire(ctx);
                preconnect_reset(ctx);
                release_retired(ctx);
                next_stats = monotonic_ms() + (int64_t)ctx->config->stats_interval * 1000;
            }
            control_reload_done(ctx, result);
        }
        int64_t before = monotonic_ms();
        if (ctx->running == 1 && ctx->config->preconnect_size) {
            preconnect_fill(ctx, before);
        }
        bool periodic = ctx->config->stats_interval && before >= next_stats;
        if (ctx->stats_requested || periodic) {
            ctx->stats_requested = 0;
            char report[STATS_CAPACITY];
            if (format_stats(ctx, report, sizeof(report), false) == 0) {
                fputs(report, stderr);
            }
            if (periodic) {
                next_stats = before + (int64_t)ctx->config->stats_interval * 1000;
            }
        }
        if (!ctx->running && ctx->listener) {
            control_cleanup(ctx);
            deadline = monotonic_ms() + (int64_t)ctx->config->shutdown_timeout * 1000;
            if (ctx->driver) ctx->driver->retire(ctx);
            preconnect_reset(ctx);
            connection_close(ctx->listener, ctx);
            release_retired(ctx);
        }
        /* An outbound transport may still be flushing GOAWAY or close_notify
         * after the last inbound SOCKS socket has retired. */
        if (deadline && (before >= deadline || (!ctx->active_connections && !(ctx->driver && ctx->connections)))) {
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
        if (ctx->race_first) wait = race_wait(ctx, monotonic_ms(), wait);
        int nfds = epoll_wait(ctx->epoll_fd, events, MAX_EVENTS, wait > 0 ? (int)wait : 0);
        if (nfds < 0 && errno != EINTR) {
            LOG_ERROR("epoll_wait: %s", strerror(errno));
            return -1;
        }
        bool control_ready = false;
        for (int i = 0; i < nfds; i++) {
            if (ctx->control && events[i].data.ptr == ctx->control) {
                control_ready = true;
                continue;
            }
            connection_t *conn = events[i].data.ptr;
            if (!conn) {
                resolver_dispatch(ctx);
                continue;
            }
            if (conn->state == CONN_STATE_CLOSING) {
                continue;
            }
            /* A ready socket must not win against an already expired dial. */
            if (conn->dial_deadline_ms && dial_expire(ctx, conn, monotonic_ms())) continue;
            if (conn->state == CONN_STATE_TRANSPORT) {
                ctx->driver->event(ctx, conn, events[i].events);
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
                    if (conn->race_owner) race_result(ctx, conn, false);
                    else dial_retry(ctx, conn);
                    continue;
                }
                if (!(events[i].events & EPOLLOUT)) {
                    continue;
                }
                if (conn->race_owner) {
                    conn = race_result(ctx, conn, true);
                    if (!conn) continue;
                }
                dial_connected(ctx, conn);
                if (conn->endpoint) {
                    ctx->driver->event(ctx, conn, events[i].events);
                    continue;
                }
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
        if (control_ready && ctx->running == 1) {
            control_dispatch(ctx);
        }
        int64_t now = monotonic_ms();
        if (ctx->race_first) race_tick(ctx, now);
        if (now >= sweep) {
            if (ctx->driver) ctx->driver->tick(ctx, now);
            if (ctx->dns_cached) resolver_expire(ctx, now);
            if (ctx->web_pid > 0) {
                web_child_check(ctx);
            }
            if (ctx->control) {
                control_tick(ctx, now);
            }
            if (ctx->next_expiry_ms && now >= ctx->next_expiry_ms) {
                expire_connections(ctx, now);
            }
            sweep = now + SWEEP_MS;
        }
        release_retired(ctx);
#ifdef __GLIBC__
        /* Return free heap pages after bursts, never on a busy dispatch path. */
        if (ctx->active_connections) {
            idle_since = 0;
        } else if (!idle_since) {
            idle_since = now;
        } else if (nfds == 0 && now - idle_since >= 1000 && now >= next_trim &&
                   ctx->accepted - trimmed_at >= 256) {
            malloc_trim(0);
            trimmed_at = ctx->accepted;
            next_trim = now + 30000;
        }
#endif
    }
    return ctx->listener_failed ? -1 : 0;
}

void epoll_loop_cleanup(server_context_t *ctx)
{
    control_cleanup(ctx);
    /* Physical transports own their logical endpoints. Tear them down while
     * epoll, the resolver and the driver callbacks are still available. */
    mux_manager_uninstall(ctx);
    while (ctx->connections) {
        connection_close(ctx->connections, ctx);
    }
    release_retired(ctx);
    free(ctx->spare_buffer);
    ctx->spare_buffer = NULL;
    resolver_cleanup(ctx);
    if (ctx->listen_fd >= 0) {
        close(ctx->listen_fd);
    }
    close(ctx->epoll_fd);
}
