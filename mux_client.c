#include "mux_client.h"
#include <errno.h>
#include <stdlib.h>
#include <sys/epoll.h>

#define CLIENT_CHUNK 4096

typedef struct mux_endpoint {
    TAILQ_ENTRY(mux_endpoint) link;
    mux_client_t *client;
    connection_t *local;
    uint32_t id;
    int64_t deadline;
    size_t request;
    bool opened, confirmed, readable;
} endpoint_t;

static mux_streams_t *streams(mux_client_t *client)
{
    return mux_transport_streams(client->owner->transport);
}

static endpoint_t *find(mux_client_t *client, uint32_t id)
{
    endpoint_t *ep;
    TAILQ_FOREACH(ep, &client->endpoints, link) {
        if (ep->id == id) return ep;
    }
    return NULL;
}

static void failure(server_context_t *ctx, connection_t *local, uint8_t code)
{
    uint8_t reply[10];
    int n = socks5_build_response(reply, code, NULL, 0);
    (void)send(local->fd, reply, n, MSG_NOSIGNAL);
    connection_close(local, ctx);
}

/* Keep a bounded tombstone until RESET has its own pinned wire image.
 * No queued output borrows endpoint memory, even on a partial SSL write. */
static void finish(server_context_t *ctx, endpoint_t *ep, uint8_t code, bool reset)
{
    mux_client_t *client = ep->client;
    if (ep->local) {
        connection_t *local = ep->local;
        local->endpoint = NULL;
        ep->local = NULL;
        if (ep->confirmed) ctx->monitor.tcp_active--;
        if (!ep->confirmed && code) failure(ctx, local, code);
        else connection_close(local, ctx);
    }
    if (ep->id) {
        mux_stream_reset(streams(client), ep->id);
        if (reset) {
            client->reset_pending = true;
            return;
        }
    }
    TAILQ_REMOVE(&client->endpoints, ep, link);
    client->count--;
    free(ep);
}

void mux_client_clear(server_context_t *ctx, mux_client_t *client)
{
    while (client->count) finish(ctx, TAILQ_FIRST(&client->endpoints), 1, false);
    free(client->output);
}

void mux_client_bind(server_context_t *ctx, mux_client_t *client, connection_t *local, size_t request)
{
    endpoint_t *ep = client ? calloc(1, sizeof(*ep)) : NULL;
    if (!ep) {
        failure(ctx, local, 1);
        return;
    }
    ep->local = local;
    ep->client = client;
    ep->request = request;
    ep->readable = true;
    if (local->config->dial_timeout) ep->deadline = monotonic_ms() + (int64_t)local->config->dial_timeout * 1000;
    local->state = CONN_STATE_TRANSPORT;
    local->endpoint = ep;
    TAILQ_INSERT_TAIL(&client->endpoints, ep, link);
    client->count++;
}

static void committed(server_context_t *ctx, endpoint_t *ep, mux_direction_t dir, int64_t now)
{
    if (mux_stream_fin_done(streams(ep->client), ep->id, dir, now) == MUX_STREAM_CLOSED) {
        finish(ctx, ep, 0, false);
    }
}

/* Flush SOCKS success first, then queued data, then the remote half-close. */
static void flush(server_context_t *ctx, endpoint_t *ep, int64_t now)
{
    connection_t *local = ep->local;
    buffer_t *reply = &local->tx_buf;
    if (buffer_avail_read(reply)) {
        if (buffer_write_to_socket(reply, local->fd) < 0) goto error;
        if (buffer_avail_read(reply)) return;
        buffer_recycle(ctx, reply);
    }
    mux_streams_t *set = streams(ep->client);
    const uint8_t *data;
    size_t size;
    while ((size = mux_stream_peek(set, ep->id, MUX_RX, &data))) {
        ssize_t n = send(local->fd, data, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return;
        if (n <= 0) goto error;
        mux_stream_consume(set, ep->id, MUX_RX, (size_t)n, now);
        ctx->downstream_bytes += (size_t)n;
    }
    if (mux_stream_fin_ready(set, ep->id, MUX_RX)) {
        if (shutdown(local->fd, SHUT_WR) < 0 && errno != ENOTCONN) goto error;
        committed(ctx, ep, MUX_RX, now);
    }
    return;
error:
    finish(ctx, ep, 0, true);
}

connection_t *mux_client_event(server_context_t *ctx, connection_t *local, uint32_t events)
{
    endpoint_t *ep = local->endpoint;
    connection_t *owner = ep->client->owner;
    if (events & EPOLLERR) finish(ctx, ep, 0, true);
    else {
        if (events & (EPOLLIN | EPOLLPRI | EPOLLRDHUP | EPOLLHUP)) ep->readable = true;
        if (ep->confirmed && (events & EPOLLOUT)) flush(ctx, ep, monotonic_ms());
    }
    return owner;
}

void mux_client_expire(server_context_t *ctx, mux_client_t *client, int64_t now)
{
    if (!client->count) return;
    endpoint_t *ep, *next;
    for (ep = TAILQ_FIRST(&client->endpoints); ep; ep = next) {
        next = TAILQ_NEXT(ep, link);
        if (ep->local && !ep->confirmed && ep->deadline && now >= ep->deadline) {
            finish(ctx, ep, 6, true);
        }
    }
    mux_streams_t *set = streams(client);
    uint32_t id;
    while (set && (id = mux_stream_expire_one(set, now))) {
        ep = find(client, id);
        if (ep) finish(ctx, ep, 6, true);
    }
}

bool mux_client_receive(server_context_t *ctx, mux_client_t *client, const mux_frame_t *frame, int64_t now)
{
    uint32_t id = frame->stream_id;
    if (!id || id > client->last_id || frame->type == MUX_OPEN || frame->type == MUX_WINDOW_UPDATE) return false;
    endpoint_t *ep = find(client, id);
    if (!ep || !ep->local) return true; /* A late reply can cross a local RESET. */
    mux_streams_t *set = streams(client);
    if (frame->type == MUX_RESET) {
        finish(ctx, ep, 1, false);
        return true;
    }
    if (!ep->confirmed) {
        if (frame->type == MUX_OPEN_ERROR) {
            finish(ctx, ep, frame->payload[0], false);
            return true;
        }
        if (!ep->opened || frame->type != MUX_OPEN_OK || mux_stream_confirm(set, id, now) != MUX_STREAM_OK) goto error;
        buffer_t *in = &ep->local->tx_buf;
        size_t early = buffer_avail_read(in);
        if (early && mux_stream_append(set, id, MUX_TX, buffer_read_ptr(in), early, now) != MUX_STREAM_OK) goto error;
        in->read_pos = 0;
        in->write_pos = socks5_build_response(in->data, 0, NULL, 0);
        ep->confirmed = true;
        ctx->monitor.tcp_active++;
    } else if (frame->type == MUX_DATA) {
        if (mux_stream_append(set, id, MUX_RX, frame->payload, frame->length, now) != MUX_STREAM_OK) goto error;
    } else if (frame->type == MUX_FIN) {
        if (mux_stream_fin(set, id, MUX_RX, now) != MUX_STREAM_OK) goto error;
    } else goto error;
    flush(ctx, ep, now);
    return true;
error:
    finish(ctx, ep, 1, true);
    return true;
}

static size_t encode(mux_client_t *client, const mux_frame_t *frame)
{
    client->writing_id = frame->stream_id;
    client->writing_type = frame->type;
    client->writing_length = frame->length;
    return mux_frame_encode(client->output, MUX_FRAME_MAX, frame);
}

/* Pull at most one chunk when TLS has a free output slot. The socket's
 * readable bit remains set until EAGAIN, including across an ET pause. */
static size_t prepare(server_context_t *ctx, endpoint_t *ep, int64_t now)
{
    mux_client_t *client = ep->client;
    mux_streams_t *set = streams(client);
    mux_frame_t f = {MUX_RESET, ep->id, NULL, 0};
    if (!ep->id) {
        if (mux_stream_create(set, now, &ep->id) != MUX_STREAM_OK) {
            finish(ctx, ep, 1, false);
            return 0;
        }
        buffer_t *in = &ep->local->tx_buf;
        f = (mux_frame_t){MUX_OPEN, ep->id, buffer_read_ptr(in) + 3, ep->request - 3};
        size_t size = encode(client, &f);
        if (!size) finish(ctx, ep, 8, false);
        else {
            client->last_id = ep->id;
            buffer_advance_read(in, ep->request);
        }
        return size;
    }
    if (ep->local) {
        if (!ep->confirmed || !ep->readable || ep->local->read_eof) return 0;
        f.length = mux_stream_peek(set, ep->id, MUX_TX, &f.payload);
        if (!f.length) {
            uint8_t *buf = client->output + MUX_HEADER_SIZE;
            ssize_t n;
            do n = recv(ep->local->fd, buf, CLIENT_CHUNK, 0); while (n < 0 && errno == EINTR);
            if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                ep->readable = false;
                return 0;
            }
            if (n < 0) goto error;
            if (!n) {
                ep->local->read_eof = true;
                if (mux_stream_fin(set, ep->id, MUX_TX, now) != MUX_STREAM_OK) goto error;
            } else {
                if (mux_stream_append(set, ep->id, MUX_TX, buf, (size_t)n, now) != MUX_STREAM_OK) goto error;
                f.length = mux_stream_peek(set, ep->id, MUX_TX, &f.payload);
            }
        }
        f.type = f.length ? MUX_DATA : MUX_FIN;
        return encode(client, &f);
    }
error:
    finish(ctx, ep, 0, false);
    return encode(client, &f);
}

size_t mux_client_output(server_context_t *ctx, mux_client_t *client, int64_t now)
{
    size_t count = client->count;
    client->reset_pending = false;
    while (count--) {
        endpoint_t *ep = TAILQ_FIRST(&client->endpoints);
        TAILQ_REMOVE(&client->endpoints, ep, link);
        TAILQ_INSERT_TAIL(&client->endpoints, ep, link);
        size_t n = prepare(ctx, ep, now);
        if (n) return n;
    }
    return 0;
}

void mux_client_written(server_context_t *ctx, mux_client_t *client, int64_t now)
{
    endpoint_t *ep = find(client, client->writing_id);
    if (!ep || !ep->local) return;
    if (client->writing_type == MUX_OPEN) ep->opened = true;
    if (client->writing_type == MUX_FIN) {
        committed(ctx, ep, MUX_TX, now);
    } else if (client->writing_type == MUX_DATA) {
        mux_stream_consume(streams(client), ep->id, MUX_TX, client->writing_length, now);
        ctx->upstream_bytes += client->writing_length;
    }
}
