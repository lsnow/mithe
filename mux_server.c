#include "mux_endpoint.h"
#include <arpa/inet.h>
#include <stdlib.h>
#include <sys/epoll.h>

/* The decoder already validated the exact ATYP-specific length, domain
 * characters and nonzero port. Copy before releasing the borrowed frame. */
static bool destination(connection_t *target, const mux_frame_t *frame)
{
    const uint8_t *p = frame->payload;
    size_t n = frame->length;
    target->dest_port = (uint16_t)(p[n - 2] * 256u + p[n - 1]);
    if (p[0] == 3) {
        memcpy(target->dest_addr, p + 2, p[1]);
        target->dest_addr[p[1]] = '\0';
        return true;
    }
    return inet_ntop(p[0] == 1 ? AF_INET : AF_INET6, p + 1,
                     target->dest_addr, sizeof(target->dest_addr)) != NULL;
}

uint8_t mux_server_open(server_context_t *ctx, mux_endpoints_t *pool, const mux_frame_t *frame)
{
    if (ctx->running != 1 || ctx->config != pool->owner->config ||
        *pool->targets >= (size_t)ctx->config->max_connections) return 1;
    connection_t *target = connection_new(-1, CONN_TYPE_SERVER);
    if (!target) return 1;
    if (!destination(target, frame)) {
        connection_free(target);
        return 8;
    }
    endpoint_t *ep = calloc(1, sizeof(*ep));
    if (!ep) {
        connection_free(target);
        return 1;
    }
    ep->pool = pool;
    ep->id = frame->stream_id;
    ep->local = target;
    target->endpoint = ep;
    mux_endpoint_index(ep);
    TAILQ_INSERT_TAIL(&pool->endpoints, ep, link);
    pool->count++;
    (*pool->targets)++;
    /* The resolver can fail synchronously. Publish all ownership first and
     * never inspect the target after handing it to the ordinary dialer. */
    dial_start(ctx, target, target->dest_addr, target->dest_port);
    return 0;
}

/* Invoked by connection_close only for dialer-initiated closes. Explicit
 * stream teardown severs the endpoint first. Do not enter SSL recursively
 * from a DNS callback, address race, expiry scan or synchronous dial. */
void mux_server_failed(server_context_t *ctx, connection_t *target)
{
    endpoint_t *ep = target->endpoint;
    mux_endpoints_t *pool = ep->pool;
    target->endpoint = NULL;
    ep->local = NULL;
    ctx->monitor.mux_streams_failed++;
    (*pool->targets)--;
    if (target->dial_deadline_ms && monotonic_ms() >= target->dial_deadline_ms) ep->error = 6;
    else ep->error = target->state == CONN_STATE_RESOLVING ? 4 : 1;
    mux_stream_reject(mux_transport_streams(pool->owner->transport), ep->id);
    mux_endpoint_schedule(ep);
    pool->wake_writer = true;
    /* Wake an ET writer even if no more peer input follows this failure.
     * The maintenance sweep also checks wake_writer. */
    struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP, .data.ptr = pool->owner };
    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, pool->owner->fd, &ev);
}
