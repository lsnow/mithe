#include "mux_endpoint.h"
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/epoll.h>

#define BASE_QUANTUM 4096u

static mux_streams_t *streams(mux_endpoints_t *pool)
{
    return mux_transport_streams(pool->owner->transport);
}

/* Client reservations have no ID until OPEN. Keep assigned IDs indexed
 * through teardown, including tombstones awaiting RESET or OPEN_ERROR. */
void mux_endpoint_index(endpoint_t *ep)
{
    mux_endpoints_t *pool = ep->pool;
    LIST_INSERT_HEAD(&pool->buckets[ep->id % pool->bucket_count], ep, bucket);
}

static endpoint_t *find(mux_endpoints_t *pool, uint32_t id)
{
    if (!id) return NULL;
    endpoint_t *ep;
    LIST_FOREACH(ep, &pool->buckets[id % pool->bucket_count], bucket) {
        if (ep->id == id) return ep;
    }
    return NULL;
}

static void queue_work(endpoint_t *ep, struct endpoint_queue *queue)
{
    if (ep->queued == queue) return;
    if (ep->queued) TAILQ_REMOVE(ep->queued, ep, work);
    ep->queued = queue;
    if (queue) TAILQ_INSERT_TAIL(queue, ep, work);
}

/* A closed window still permits one peek for EOF. After a positive peek,
 * keep ET readiness but wait for the missing credit, not another edge.
 * Grants and terminal replies bypass both DATA gates. */
void mux_endpoint_schedule(endpoint_t *ep)
{
    mux_endpoints_t *pool = ep->pool;
    struct endpoint_queue *queue = &pool->ready;
    if (ep->local && ep->confirmed && (ep->remote_fin || !mux_credit_due(&ep->credit))) {
        if (!ep->readable || ep->local->read_eof) queue = NULL;
        else if (ep->paused || ep->early) {
            if (!ep->credit.send) queue = NULL;
            else if (!pool->credit.send) queue = &pool->blocked;
        }
    }
    queue_work(ep, queue);
}

static void cancel_deadline(endpoint_t *ep)
{
    if (!ep->deadline) return;
    TAILQ_REMOVE(&ep->pool->opening, ep, timer);
    ep->deadline = 0;
}

static void failure(server_context_t *ctx, connection_t *local, uint8_t code)
{
    uint8_t reply[10];
    int n = socks5_build_response(reply, code, NULL, 0);
    (void)send(local->fd, reply, n, MSG_NOSIGNAL);
    connection_close(local, ctx);
}

static void confirmed(server_context_t *ctx, endpoint_t *ep)
{
    monitor_t *m = &ctx->monitor;
    ep->confirmed = true;
    ep->credit = mux_credit_new(ep->pool->stream_window, 0);
    mux_endpoint_schedule(ep);
    m->tcp_active++;
    m->mux_streams_opened++;
    m->mux_streams++;
    if (m->mux_streams > m->mux_streams_peak) m->mux_streams_peak = m->mux_streams;
}

/* Keep a bounded tombstone until RESET or OPEN_ERROR has a pinned wire image.
 * No queued output borrows endpoint memory, even on a partial SSL write. */
static void finish(server_context_t *ctx, endpoint_t *ep, uint8_t code, bool reset)
{
    mux_endpoints_t *pool = ep->pool;
    cancel_deadline(ep);
    if (ep->local) {
        connection_t *local = ep->local;
        local->endpoint = NULL;
        ep->local = NULL;
        /* Discarded RX bytes no longer occupy the connection window. Never
         * refund TX here: the peer must account for crossed DATA/RESET. */
        pool->credit.returned += mux_credit_buffered(&ep->credit);
        /* Only local detachment counts, never subsequent tombstone cleanup. */
        if (ep->confirmed) {
            ctx->monitor.tcp_active--;
            ctx->monitor.mux_streams--;
        } else {
            ctx->monitor.mux_streams_failed++;
        }
        if (pool->targets) {
            (*pool->targets)--;
            connection_close(local, ctx);
        } else if (!ep->confirmed && code) failure(ctx, local, code);
        else connection_close(local, ctx);
    }
    if (ep->id) {
        mux_stream_reset(streams(pool), ep->id);
        if (reset) {
            if (pool->targets && !ep->confirmed && !ep->opened) ep->error = code ? code : 1;
            mux_endpoint_schedule(ep);
            pool->wake_writer = true;
            return;
        }
        LIST_REMOVE(ep, bucket);
    }
    queue_work(ep, NULL);
    TAILQ_REMOVE(&pool->endpoints, ep, link);
    if (ep->remote_fin) pool->remote_fins--;
    pool->count--;
    free(ep);
}

void mux_endpoint_clear(server_context_t *ctx, mux_endpoints_t *pool)
{
    while (pool->count) finish(ctx, TAILQ_FIRST(&pool->endpoints), 1, false);
    free(pool->buckets);
    free(pool->output);
}

/* Only clients originate OPEN. Cancel reservations and IDs the peer did
 * not accept. No request or application byte is moved to another dial. */
void mux_endpoint_cutoff(server_context_t *ctx, mux_endpoints_t *pool, uint32_t last)
{
    if (pool->targets) return;
    endpoint_t *ep, *next;
    for (ep = TAILQ_FIRST(&pool->endpoints); ep; ep = next) {
        next = TAILQ_NEXT(ep, link);
        if (!ep->id || ep->id > last) finish(ctx, ep, 1, false);
    }
}

/* A clean TLS EOF after both FINs can precede the local socket becoming
 * writable. Keep only those final RX queues; never wait for another frame. */
void mux_endpoint_eof(server_context_t *ctx, mux_endpoints_t *pool)
{
    endpoint_t *ep, *next;
    for (ep = TAILQ_FIRST(&pool->endpoints); ep; ep = next) {
        next = TAILQ_NEXT(ep, link);
        if (!ep->local || mux_stream_state(streams(pool), ep->id) != MUX_STREAM_DRAINING) {
            finish(ctx, ep, 1, false);
        }
    }
}

void mux_client_bind(server_context_t *ctx, mux_endpoints_t *client, connection_t *local, size_t request)
{
    endpoint_t *ep = client ? calloc(1, sizeof(*ep)) : NULL;
    if (!ep) {
        ctx->monitor.mux_streams_failed++;
        failure(ctx, local, 1);
        return;
    }
    ep->local = local;
    ep->pool = client;
    ep->request = request;
    ep->readable = true;
    if (local->config->dial_timeout) {
        ep->deadline = monotonic_ms() + (int64_t)local->config->dial_timeout * 1000;
        TAILQ_INSERT_TAIL(&client->opening, ep, timer);
    }
    local->state = CONN_STATE_TRANSPORT;
    local->endpoint = ep;
    TAILQ_INSERT_TAIL(&client->endpoints, ep, link);
    client->count++;
    mux_endpoint_schedule(ep);
}

static void committed(server_context_t *ctx, endpoint_t *ep, mux_direction_t dir, int64_t now)
{
    if (mux_stream_fin_done(streams(ep->pool), ep->id, dir, now) == MUX_STREAM_CLOSED) {
        finish(ctx, ep, 0, false);
    }
}

/* Direct and queued RX share the same delivery and credit accounting.
 * Zero means wait for EPOLLOUT, not a delivered byte. */
static ssize_t send_local(server_context_t *ctx, endpoint_t *ep, const uint8_t *data, size_t size)
{
    ssize_t n;
    do n = send(ep->local->fd, data, size, MSG_NOSIGNAL); while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return 0;
    if (n <= 0) return -1;
    ep->credit.returned += (size_t)n;
    ep->pool->credit.returned += (size_t)n;
    if (ep->pool->targets) ctx->upstream_bytes += (size_t)n;
    else ctx->downstream_bytes += (size_t)n;
    return n;
}

/* Flush SOCKS success first, then queued data, then the remote half-close. */
static void flush(server_context_t *ctx, endpoint_t *ep, int64_t now)
{
    connection_t *local = ep->local;
    buffer_t *reply = &local->tx_buf;
    if (buffer_avail_read(reply)) {
        if (buffer_write_to_socket(reply, local->fd) < 0) goto error;
        if (buffer_avail_read(reply)) return;
        if (!ep->early) buffer_recycle(ctx, reply);
    }
    mux_streams_t *set = streams(ep->pool);
    const uint8_t *data;
    size_t size;
    while ((size = mux_stream_peek(set, ep->id, MUX_RX, &data))) {
        ssize_t n = send_local(ctx, ep, data, size);
        if (n < 0) goto error;
        /* A partial drain or newly exhausted window can make a grant due
         * even when the socket blocks before the queue is empty. */
        if (!n) break;
        mux_stream_consume(set, ep->id, MUX_RX, (size_t)n, now);
    }
    if (!ep->remote_fin && mux_credit_due(&ep->credit)) mux_endpoint_schedule(ep);
    if (mux_stream_fin_ready(set, ep->id, MUX_RX)) {
        if (shutdown(local->fd, SHUT_WR) < 0 && errno != ENOTCONN) goto error;
        committed(ctx, ep, MUX_RX, now);
    }
    return;
error:
    finish(ctx, ep, 0, true);
}

connection_t *mux_endpoint_event(server_context_t *ctx, connection_t *local, uint32_t events)
{
    endpoint_t *ep = local->endpoint;
    connection_t *owner = ep->pool->owner;
    /* Only the dial winner reaches this point, after SO_ERROR was checked. */
    bool connected = local->state == CONN_STATE_CONNECTING;
    if (connected) local->state = CONN_STATE_TRANSPORT;
    if (events & EPOLLERR) finish(ctx, ep, 0, true);
    else {
        if (connected || (events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLHUP))) {
            ep->readable = true;
            if (connected || ep->confirmed) mux_endpoint_schedule(ep);
        }
        if (ep->confirmed && (events & EPOLLOUT)) flush(ctx, ep, monotonic_ms());
    }
    return owner;
}

void mux_endpoint_expire(server_context_t *ctx, mux_endpoints_t *pool, int64_t now)
{
    if (!pool->count) return;
    /* One configuration generation per transport, hence FIFO deadlines. */
    endpoint_t *ep;
    while ((ep = TAILQ_FIRST(&pool->opening)) && now >= ep->deadline) {
        finish(ctx, ep, 6, true);
    }
    mux_streams_t *set = streams(pool);
    uint32_t id;
    while (set && (id = mux_stream_expire_one(set, now))) {
        ep = find(pool, id);
        if (!ep) continue;
        /* The stream timer and total target dial timer can fire together.
         * Preserve the ordinary dialer's timeout accounting and cleanup. */
        if (pool->targets && ep->local && dial_expire(ctx, ep->local, now)) continue;
        finish(ctx, ep, 6, true);
    }
}

bool mux_endpoint_receive(server_context_t *ctx, mux_endpoints_t *pool, const mux_frame_t *frame, int64_t now)
{
    uint32_t id = frame->stream_id;
    uint32_t delta = 0;
    if (frame->type == MUX_WINDOW_UPDATE) {
        memcpy(&delta, frame->payload, sizeof(delta));
        delta = ntohl(delta);
        if (!id) {
            if (!mux_credit_update(&pool->credit, delta)) return false;
            endpoint_t *waiting;
            while ((waiting = TAILQ_FIRST(&pool->blocked))) queue_work(waiting, &pool->ready);
            return true;
        }
    }
    if (!id || id > pool->last_id || frame->type == MUX_OPEN) return false;
    endpoint_t *ep = find(pool, id);
    if (frame->type == MUX_DATA) {
        /* Charge the aggregate even for late frames crossing a RESET. */
        if (frame->length > pool->credit.receive) return false;
        pool->credit.receive -= frame->length;
        if (!ep || !ep->local || frame->length > ep->credit.receive) {
            pool->credit.returned += frame->length;
            if (ep && ep->local) goto error;
            return true;
        }
        ep->credit.receive -= frame->length;
    }
    if (!ep || !ep->local) return true; /* A late reply can cross a local RESET. */
    mux_streams_t *set = streams(pool);
    if (frame->type == MUX_RESET) {
        finish(ctx, ep, 1, false);
        return true;
    }
    if (!ep->confirmed) {
        if (pool->targets) goto error;
        if (frame->type == MUX_OPEN_ERROR) {
            finish(ctx, ep, frame->payload[0], false);
            return true;
        }
        if (!ep->opened || frame->type != MUX_OPEN_OK || mux_stream_confirm(set, id, now) != MUX_STREAM_OK) goto error;
        buffer_t *in = &ep->local->tx_buf;
        /* Pipelined bytes stay behind the SOCKS reply until both credit
         * levels allow transmission. They never bypass scheduler admission. */
        uint8_t reply[10];
        size_t length = socks5_build_response(reply, 0, NULL, 0);
        ep->early = buffer_avail_read(in);
        if (ep->early > MAX_BUFFER_SIZE - length) goto error;
        if (ep->early) memmove(in->data + length, buffer_read_ptr(in), ep->early);
        memcpy(in->data, reply, length);
        in->read_pos = 0;
        in->write_pos = length;
        ep->request = length; /* Offset of the first unsent early byte. */
        cancel_deadline(ep);
        confirmed(ctx, ep);
    } else if (frame->type == MUX_WINDOW_UPDATE) {
        if (!mux_credit_update(&ep->credit, delta)) goto error;
        mux_endpoint_schedule(ep);
        return true;
    } else if (frame->type == MUX_DATA) {
        /* The decoder lends its payload only until this callback returns.
         * Never bypass a SOCKS reply, a queued prefix or a remote FIN. */
        mux_stream_result_t rc = mux_stream_direct_progress(set, id, MUX_RX, now);
        if (rc != MUX_STREAM_OK && rc != MUX_STREAM_BLOCKED) goto error;
        size_t sent = 0;
        if (rc == MUX_STREAM_OK && !buffer_avail_read(&ep->local->tx_buf)) {
            while (sent < frame->length) {
                ssize_t n = send_local(ctx, ep, frame->payload + sent, frame->length - sent);
                if (n < 0) goto error;
                if (!n) break;
                sent += (size_t)n;
            }
        }
        if (sent < frame->length && mux_stream_append(set, id, MUX_RX, frame->payload + sent,
                                                      frame->length - sent, now) != MUX_STREAM_OK) goto error;
        /* A queued prefix or SOCKS reply already awaits EPOLLOUT. Do not
         * retry a blocked write on every subsequent incoming DATA frame. */
        if (mux_credit_due(&ep->credit)) mux_endpoint_schedule(ep);
        return true;
    } else if (frame->type == MUX_FIN) {
        if (mux_stream_fin(set, id, MUX_RX, now) != MUX_STREAM_OK) goto error;
        ep->remote_fin = true;
        pool->remote_fins++;
    } else goto error;
    flush(ctx, ep, now);
    return true;
error:
    finish(ctx, ep, 1, true);
    return true;
}

static size_t encode(mux_endpoints_t *pool, const mux_frame_t *frame)
{
    size_t size = mux_frame_encode(pool->output + pool->used, MUX_FRAME_MAX - pool->used, frame);
    if (!size) return 0;
    pool->used += size;
    pool->batch[pool->frames++] = (mux_write_t){frame->stream_id, frame->type,
                                               (uint16_t)frame->length, (uint16_t)pool->used};
    pool->last_data_id = frame->type == MUX_DATA ? frame->stream_id : 0;
    pool->last_data_length = frame->length;
    return size;
}

/* The transport serializes reads and writes, so while an encoded grant is
 * pinned no more DATA can be decoded. A failed write retires the transport. */
static size_t grant(mux_endpoints_t *pool, mux_credit_t *credit, uint32_t id)
{
    uint32_t delta = htonl((uint32_t)credit->returned);
    mux_frame_t f = {MUX_WINDOW_UPDATE, id, (const uint8_t *)&delta, sizeof(delta)};
    size_t size = encode(pool, &f);
    if (size) {
        credit->receive += credit->returned;
        credit->returned = 0;
    }
    return size;
}

/* Read no more than the available credit. BUFFER_EOF is distinct from
 * a credit pause and EAGAIN, which both return zero. */
static int pull(server_context_t *ctx, endpoint_t *ep, uint8_t *buf, size_t room)
{
    if (ep->early) {
        if (!room) return 0;
        buffer_t *in = &ep->local->tx_buf;
        size_t n = room < ep->early ? room : ep->early;
        memcpy(buf, in->data + ep->request, n);
        ep->request += n;
        ep->early -= n;
        if (!ep->early) buffer_recycle(ctx, in);
        return (int)n;
    }
    /* FIN consumes no credit. Peek once at a closed window to distinguish
     * EOF from payload without draining the socket. */
    if (!room && ep->paused) return 0;
    ep->paused = false;
    ssize_t n;
    do n = recv(ep->local->fd, buf, room ? room : 1, room ? 0 : MSG_PEEK); while (n < 0 && errno == EINTR);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        ep->readable = false;
        return 0;
    }
    if (!n) return BUFFER_EOF;
    if (n > 0 && !room) {
        ep->paused = true;
        return 0;
    }
    return (int)n;
}

/* Only consecutive DATA turns for the same ID can grow the quantum. */
static size_t data_room(const mux_endpoints_t *pool, const endpoint_t *ep)
{
    size_t room = ep->credit.send < pool->credit.send ? ep->credit.send : pool->credit.send;
    size_t quantum = BASE_QUANTUM;
    if (pool->last_data_id == ep->id) {
        if (pool->last_data_length >= 2 * BASE_QUANTUM) quantum = MUX_PAYLOAD_MAX;
        else if (pool->last_data_length >= BASE_QUANTUM) quantum = 2 * BASE_QUANTUM;
    }
    if (room <= quantum) return room;
    /* Avoid leaving a tiny tail (e.g. eight bytes at a 16 KiB boundary). */
    if (quantum > BASE_QUANTUM && room - quantum < BASE_QUANTUM) return room - BASE_QUANTUM;
    return quantum;
}

/* Pull at most one quantum when TLS has a free output slot. A paused
 * endpoint keeps its ET readiness until the next usable credit grant. */
static size_t prepare(server_context_t *ctx, endpoint_t *ep, int64_t now)
{
    mux_endpoints_t *pool = ep->pool;
    mux_streams_t *set = streams(pool);
    mux_frame_t f = {MUX_RESET, ep->id, NULL, 0};
    if (ep->error) {
        f = (mux_frame_t){MUX_OPEN_ERROR, ep->id, &ep->error, 1};
        size_t size = encode(pool, &f);
        finish(ctx, ep, 0, false);
        return size;
    }
    if (pool->targets && ep->local && !ep->confirmed) {
        if (ep->local->state != CONN_STATE_TRANSPORT) return 0;
        f.type = MUX_OPEN_OK;
        ep->opened = true;
        return encode(pool, &f);
    }
    if (!ep->id) {
        if (mux_stream_create(set, now, &ep->id) != MUX_STREAM_OK) {
            finish(ctx, ep, 1, false);
            return 0;
        }
        mux_endpoint_index(ep);
        buffer_t *in = &ep->local->tx_buf;
        f = (mux_frame_t){MUX_OPEN, ep->id, buffer_read_ptr(in) + 3, ep->request - 3};
        size_t size = encode(pool, &f);
        if (!size) finish(ctx, ep, 8, false);
        else {
            pool->last_id = ep->id;
            buffer_advance_read(in, ep->request);
        }
        return size;
    }
    if (ep->local) {
        if (!ep->confirmed) return 0;
        bool due = !ep->remote_fin && mux_credit_due(&ep->credit);
        size_t room = data_room(pool, ep);
        if (due && (!ep->prefer_data || !room || !ep->readable || ep->local->read_eof)) {
            ep->prefer_data = true;
            size_t size = grant(pool, &ep->credit, ep->id);
            mux_endpoint_schedule(ep);
            return size;
        }
        if (!ep->readable || ep->local->read_eof) return 0;
        ep->prefer_data = false;
        size_t capacity = MUX_PAYLOAD_MAX - pool->used;
        if (room > capacity) room = capacity;
        uint8_t *buf = pool->output + pool->used + MUX_HEADER_SIZE;
        int n = pull(ctx, ep, buf, room);
        if (!n) {
            size_t size = due ? grant(pool, &ep->credit, ep->id) : 0;
            mux_endpoint_schedule(ep);
            return size;
        }
        if (n == BUFFER_EOF) {
            ep->local->read_eof = true;
            if (mux_stream_fin(set, ep->id, MUX_TX, now) != MUX_STREAM_OK) goto error;
            f.type = MUX_FIN;
        } else {
            if (n < 0 || mux_stream_direct_progress(set, ep->id, MUX_TX, now) != MUX_STREAM_OK) goto error;
            /* pull() already filled the transport's pinned payload. The pump
             * cannot reuse it or schedule FIN until this write completes. */
            f = (mux_frame_t){MUX_DATA, ep->id, buf, (size_t)n};
            size_t size = encode(pool, &f);
            if (!size) goto error;
            ep->credit.send -= f.length;
            pool->credit.send -= f.length;
            return size;
        }
        return encode(pool, &f);
    }
error:
    finish(ctx, ep, 0, false);
    return encode(pool, &f);
}

static size_t next_frame(server_context_t *ctx, mux_endpoints_t *pool, int64_t now)
{
    /* A draining peer that sent its last FIN can already be in TLS
     * shutdown. Local RX progress must not emit useless grants after it. */
    if ((!pool->draining || pool->remote_fins < pool->count) && mux_credit_due(&pool->credit)) {
        return grant(pool, &pool->credit, 0);
    }
    /* Pop before prepare: it can destroy ep. A successful DATA write
     * rejoins at the tail only after the pinned frame is committed. */
    pool->wake_writer = false;
    endpoint_t *ep;
    while ((ep = TAILQ_FIRST(&pool->ready))) {
        queue_work(ep, NULL);
        size_t n = prepare(ctx, ep, now);
        if (n) return n;
    }
    return 0;
}

/* Never wait for more work. Leave room for at least one normal turn (also
 * covers the longest OPEN) before popping another ready endpoint. */
size_t mux_endpoint_output(server_context_t *ctx, mux_endpoints_t *pool, int64_t now, unsigned *budget)
{
    pool->used = pool->frames = pool->completed = 0;
    while (*budget && pool->frames < MUX_BATCH_FRAMES &&
           MUX_FRAME_MAX - pool->used >= MUX_HEADER_SIZE + BASE_QUANTUM) {
        if (!next_frame(ctx, pool, now)) break;
        (*budget)--;
        if (pool->last_id == UINT32_MAX || TAILQ_EMPTY(&pool->ready)) break;
    }
    return pool->used;
}

static void written(server_context_t *ctx, mux_endpoints_t *pool, const mux_write_t *frame, int64_t now)
{
    if (frame->type == MUX_WINDOW_UPDATE) return;
    endpoint_t *ep = find(pool, frame->id);
    if (!ep || !ep->local) return;
    if (frame->type == MUX_OPEN) ep->opened = true;
    if (frame->type == MUX_OPEN_OK) {
        if (mux_stream_confirm(streams(pool), ep->id, now) != MUX_STREAM_OK) {
            finish(ctx, ep, 0, true);
            return;
        }
        confirmed(ctx, ep);
    } else if (frame->type == MUX_FIN) {
        committed(ctx, ep, MUX_TX, now);
    } else if (frame->type == MUX_DATA) {
        mux_stream_direct_progress(streams(pool), ep->id, MUX_TX, now);
        mux_endpoint_schedule(ep);
        if (pool->targets) ctx->downstream_bytes += frame->length;
        else ctx->upstream_bytes += frame->length;
    }
}

void mux_endpoint_written(server_context_t *ctx, mux_endpoints_t *pool, size_t offset, int64_t now)
{
    /* A short SSL write may end anywhere, including inside a frame header. */
    while (pool->completed < pool->frames && pool->batch[pool->completed].end <= offset) {
        written(ctx, pool, &pool->batch[pool->completed++], now);
    }
}
