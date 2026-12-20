#include "mux_transport.h"
#include "mux_frame.h"
#include "mux_endpoint.h"
#include <openssl/err.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/queue.h>

/* Only the transport writes TLS. The fixed negotiation records and one
 * control reply fit in the same pinned buffer, even across WANT_WRITE. */
#define SETTINGS_SIZE 11
#define AUTH_SIZE (SETTINGS_SIZE + HASH_HEX_LEN)
#define CONTROL_BATCH 64
#define MUX_BUDGET (512u * 1024 * 1024)

typedef enum {
    DIALING, SEND_OFFER, WAIT_OFFER, SEND_AUTH, WAIT_AUTH, SEND_ACK, WAIT_ACK, READY, DRAINING, TLS_SHUTDOWN
} phase_t;

/* Slots belong to one client generation. A draining socket releases its
 * slot immediately but remains in the manager's bounded lifetime list. */
typedef struct {
    mux_transport_t *active;
    int64_t retry_at;
    unsigned delay;
    bool recover;
} slot_t;

struct mux_transport {
    LIST_ENTRY(mux_transport) link;
    connection_t *conn;
    phase_t phase;
    slot_t *slot;
    uint32_t last_accepted, cutoff;
    bool goaway_pending, received_goaway, peer_eof, protocol_error;
    mux_config_t limits;
    mux_streams_t *streams;
    mux_decoder_t *decoder;
    uint8_t record[AUTH_SIZE], nonce[8];
    size_t offset, pending, reservation;
    int64_t auth_deadline, idle_since, probe_at, pong_deadline, write_deadline;
    bool resume, read_wants_write, stream_write;
    mux_endpoints_t pool;
};

typedef struct {
    transport_driver_t driver; /* First: ctx->driver points to this member. */
    LIST_HEAD(, mux_transport) list;
    size_t count, targets, reserved;
    int last_stream_limit; /* Estimate for elastic dials before the next offer. */
    slot_t slots[MUX_CONNECTIONS_MAX];
} manager_t;

static void fill(server_context_t *ctx, bool recovery);

static manager_t *manager(const server_context_t *ctx)
{
    return (manager_t *)ctx->driver;
}

static mux_transport_t *attach(server_context_t *ctx, connection_t *conn)
{
    manager_t *m = manager(ctx);
    mux_transport_t *t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    t->conn = conn;
    t->pool.owner = conn;
    if (conn->type == CONN_TYPE_SERVER) t->pool.targets = &m->targets;
    TAILQ_INIT(&t->pool.endpoints);
    TAILQ_INIT(&t->pool.ready);
    TAILQ_INIT(&t->pool.blocked);
    TAILQ_INIT(&t->pool.opening);
    t->phase = DIALING;
    conn->transport = t;
    LIST_INSERT_HEAD(&m->list, t, link);
    m->count++;
    return t;
}

static void backoff(slot_t *slot)
{
    unsigned delay = slot->delay ? slot->delay * 2 : 1;
    slot->delay = delay > 30 ? 30 : delay;
    slot->retry_at = monotonic_ms() + slot->delay * 1000;
}

static void release_slot(mux_transport_t *t)
{
    if (!t->slot) return;
    *t->slot = (slot_t){0};
    t->slot = NULL;
}

/* Called once by connection_close, including failed DNS and TCP attempts.
 * Only connection_t is an epoll identity; its FD/SSL are retired by the loop. */
static void detach(server_context_t *ctx, connection_t *conn)
{
    mux_transport_t *t = conn->transport;
    if (t->slot) {
        slot_t *slot = t->slot;
        slot->active = NULL;
        /* Elastic idle losses may also need a floor replacement. Only DNS/TCP
         * failures of a replacement keep the automatic retry chain alive. */
        slot->recover = ctx->running == 1 && conn->config == ctx->config && !t->protocol_error &&
            ((t->phase == READY && (t->pool.count || ctx->config->mux.min_connections)) ||
             (slot->recover && t->phase == DIALING && !conn->tls_started_us));
        backoff(slot);
    }
    /* Authenticated transports stay counted through graceful draining. */
    if (t->phase >= READY) ctx->monitor.mux_connections--;
    mux_endpoint_clear(ctx, &t->pool);
    conn->transport = NULL;
    LIST_REMOVE(t, link);
    manager(ctx)->count--;
    manager(ctx)->reserved -= t->reservation;
    mux_streams_free(t->streams);
    free(t->decoder);
    OPENSSL_cleanse(t->record, sizeof(t->record));
    free(t);
}

static void put32(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 24);
    p[1] = (uint8_t)(value >> 16);
    p[2] = (uint8_t)(value >> 8);
    p[3] = (uint8_t)value;
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void settings(uint8_t *p, const mux_config_t *cfg)
{
    p[0] = MUX_FRAME_VERSION;
    p[1] = (uint8_t)(cfg->max_streams >> 8);
    p[2] = (uint8_t)cfg->max_streams;
    put32(p + 3, cfg->stream_window);
    put32(p + 7, cfg->connection_window);
}

/* Validate the peer's offer before taking minima. Never let a client raise
 * the server's limits, even if the larger values would be locally legal. */
static bool negotiate(mux_transport_t *t, bool server)
{
    const uint8_t *p = t->record;
    int streams = p[1] * 256 + p[2];
    uint32_t stream = get32(p + 3), total = get32(p + 7);
    if (p[0] != MUX_FRAME_VERSION || !streams || streams > MUX_STREAMS_MAX ||
        stream < MUX_STREAM_WINDOW_MIN || stream > MUX_STREAM_WINDOW_MAX ||
        total < stream || total > MUX_CONNECTION_WINDOW_MAX) return false;
    mux_config_t *cfg = &t->limits;
    if (server && (streams > cfg->max_streams || stream > (unsigned)cfg->stream_window ||
                   total > (unsigned)cfg->connection_window)) return false;
    if (streams < cfg->max_streams) cfg->max_streams = streams;
    if (stream < (unsigned)cfg->stream_window) cfg->stream_window = (int)stream;
    if (total < (unsigned)cfg->connection_window) cfg->connection_window = (int)total;
    return true;
}

/* A logical admission budget, not an RSS estimate. Charge a receive window,
 * partial head/tail blocks per stream and fixed framing scratch space before
 * acknowledging the settings. The queues themselves remain demand allocated. */
static bool provision(server_context_t *ctx, mux_transport_t *t)
{
    const config_t *cfg = t->conn->config;
    size_t window = (size_t)t->limits.connection_window;
    size_t charge = window + (size_t)t->limits.max_streams * 8192 + 65536;
    manager_t *m = manager(ctx);
    if (charge > MUX_BUDGET - m->reserved) return false;
    m->reserved += charge;
    t->reservation = charge;
    t->pool.bucket_count = (size_t)t->limits.max_streams;
    t->pool.buckets = calloc(t->pool.bucket_count, sizeof(*t->pool.buckets));
    if (!t->pool.buckets) return false;
    t->pool.stream_window = (size_t)t->limits.stream_window;
    t->pool.credit = mux_credit_new(t->pool.stream_window, window);
    t->streams = mux_streams_new(&t->limits, cfg->run_type == RUN_SERVER,
                                 (uint64_t)cfg->dial_timeout * 1000, (uint64_t)cfg->idle_timeout * 1000);
    t->decoder = calloc(1, sizeof(*t->decoder));
    return t->streams && t->decoder;
}

static bool ready(server_context_t *ctx, mux_transport_t *t, int64_t now)
{
    if (t->slot) {
        dial_complete(ctx, t->conn);
        *t->slot = (slot_t){ .active = t };
        manager(ctx)->last_stream_limit = t->limits.max_streams;
    }
    t->phase = READY;
    ctx->monitor.mux_connections++;
    t->idle_since = t->pool.count ? 0 : now;
    t->probe_at = now + t->limits.keepalive_interval * 1000;
    LOG_INFO("Mux transport ready (streams=%d)", t->limits.max_streams);
    return true;
}

/* The server speaks first. A client sends the normal Trojan digest only
 * after verified TLS, exact ALPN and a valid versioned server offer. */
static bool advance(server_context_t *ctx, mux_transport_t *t, int64_t now)
{
    const config_t *cfg = t->conn->config;
    t->offset = 0;
    switch (t->phase) {
        case SEND_OFFER:
            t->phase = WAIT_AUTH;
            return true;
        case WAIT_OFFER:
            if (!negotiate(t, false)) return false;
            settings(t->record, &t->limits);
            memcpy(t->record + SETTINGS_SIZE, cfg->password_hashes[0], HASH_HEX_LEN);
            t->phase = SEND_AUTH;
            return true;
        case SEND_AUTH:
            OPENSSL_cleanse(t->record, sizeof(t->record));
            t->phase = WAIT_ACK;
            return true;
        case WAIT_AUTH: {
            int match = 0;
            for (size_t i = 0; i < cfg->password_count; i++) {
                match |= CRYPTO_memcmp(t->record + SETTINGS_SIZE, cfg->password_hashes[i], HASH_HEX_LEN) == 0;
            }
            OPENSSL_cleanse(t->record + SETTINGS_SIZE, HASH_HEX_LEN);
            if (!match || !negotiate(t, true) || !provision(ctx, t)) return false;
            t->phase = SEND_ACK;
            return true;
        }
        case WAIT_ACK: {
            uint8_t expected[SETTINGS_SIZE];
            settings(expected, &t->limits);
            if (memcmp(t->record, expected, sizeof(expected)) || !provision(ctx, t)) return false;
            return ready(ctx, t, now);
        }
        case SEND_ACK:
            return ready(ctx, t, now);
        default:
            return false;
    }
}

/* Positive: progress, zero: resume on readiness, negative: terminal. */
static int transfer(mux_transport_t *t, bool write, uint8_t *buf, size_t size)
{
    SSL *ssl = t->conn->ssl;
    ERR_clear_error();
    int n = write ? SSL_write(ssl, buf, (int)size) : SSL_read(ssl, buf, (int)size);
    if (n > 0) {
        t->read_wants_write = false;
        return n;
    }
    int err = SSL_get_error(ssl, n);
    t->read_wants_write = !write && err == SSL_ERROR_WANT_WRITE;
    return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE ? 0 : -1;
}

/* Consume even refused IDs. A synchronous refusal needs one control slot,
 * not a queue of failed endpoints. Only the authenticated decoder gets here. */
static bool accept_stream(server_context_t *ctx, mux_transport_t *t, const mux_frame_t *frame, int64_t now)
{
    if (!t->pool.targets) return false;
    uint32_t id = frame->stream_id;
    mux_stream_result_t rc = mux_stream_accept(t->streams, id, now);
    if (rc == MUX_STREAM_INVALID) return false;
    t->pool.last_id = id;
    uint8_t code = 1;
    if (rc == MUX_STREAM_OK) {
        if (t->phase == READY && t->pool.count < (size_t)t->limits.max_streams) {
            code = mux_server_open(ctx, &t->pool, frame);
            if (!code) {
                t->last_accepted = id;
                t->idle_since = 0;
                return true;
            }
        }
        mux_stream_reject(t->streams, id);
    }
    ctx->monitor.mux_streams_failed++;
    mux_frame_t reject = {MUX_OPEN_ERROR, id, &code, 1};
    t->pending = mux_frame_encode(t->record, sizeof(t->record), &reject);
    t->write_deadline = now + 10000;
    return t->pending != 0;
}

static void drain(server_context_t *ctx, mux_transport_t *t, bool notify)
{
    if (t->phase != READY) return;
    slot_t *slot = t->slot;
    release_slot(t);
    if (slot && ctx->config->mux.min_connections && (!notify || t->pool.last_id == UINT32_MAX)) {
        /* A peer GOAWAY or exhausted ID space can remove a floor slot.
         * Rate-limit replacements even when a peer immediately drains. */
        slot->recover = true;
        backoff(slot);
    }
    t->phase = DRAINING;
    t->pool.draining = true;
    t->goaway_pending = notify;
    if (notify && !t->write_deadline) t->write_deadline = monotonic_ms() + 10000;
    mux_endpoint_cutoff(ctx, &t->pool, t->pool.last_id);
}

/* Send close_notify only after the last pinned frame. A successful first
 * SSL_shutdown call (zero) is enough: no more peer data is required. */
static bool shutdown_tls(mux_transport_t *t, int64_t now)
{
    if (t->phase != TLS_SHUTDOWN) {
        t->phase = TLS_SHUTDOWN;
        t->write_deadline = now + 10000;
        t->conn->write_closed = true;
    }
    ERR_clear_error();
    int rc = SSL_shutdown(t->conn->ssl);
    if (rc >= 0) return false;
    int err = SSL_get_error(t->conn->ssl, rc);
    return err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE;
}

static bool control(server_context_t *ctx, mux_transport_t *t, const mux_frame_t *frame, int64_t now)
{
    switch (frame->type) {
        case MUX_PING: {
            mux_frame_t pong = *frame;
            pong.type = MUX_PONG;
            t->pending = mux_frame_encode(t->record, sizeof(t->record), &pong);
            t->write_deadline = now + 10000;
            return t->pending != 0;
        }
        case MUX_PONG:
            if (!t->pong_deadline || now >= t->pong_deadline ||
                memcmp(frame->payload, t->nonce, sizeof(t->nonce))) return false;
            t->pong_deadline = 0;
            t->probe_at = now + t->limits.keepalive_interval * 1000;
            return true;
        case MUX_GOAWAY: {
            /* Clients never accept server-initiated streams, so their
             * boundary is zero. A repeated boundary may only decrease. */
            uint32_t last = get32(frame->payload);
            if (last > (t->pool.targets ? 0 : t->pool.last_id) ||
                (t->received_goaway && last > t->cutoff)) return false;
            t->received_goaway = true;
            t->cutoff = last;
            drain(ctx, t, false);
            mux_endpoint_cutoff(ctx, &t->pool, last);
            return true;
        }
        case MUX_OPEN:
            return accept_stream(ctx, t, frame, now);
        default:
            return (t->pool.targets || ctx->driver->connect_stream) &&
                   mux_endpoint_receive(ctx, &t->pool, frame, now);
    }
}

/* Return false for terminal errors. Never release the owner from a helper
 * while a caller could still be using its transport or borrowed input. */
static bool pump(server_context_t *ctx, mux_transport_t *t, int64_t now)
{
    t->resume = false;
    if (t->phase == TLS_SHUTDOWN) return shutdown_tls(t, now);
    mux_endpoint_expire(ctx, &t->pool, now);
    if (t->peer_eof) {
        mux_endpoint_eof(ctx, &t->pool);
        return t->pool.count || shutdown_tls(t, now);
    }
    while (t->phase < READY) {
        if (now >= t->auth_deadline) return false;
        bool write = t->phase == SEND_OFFER || t->phase == SEND_AUTH || t->phase == SEND_ACK;
        size_t size = t->phase == SEND_AUTH || t->phase == WAIT_AUTH ? AUTH_SIZE : SETTINGS_SIZE;
        int n = transfer(t, write, t->record + t->offset, size - t->offset);
        if (n <= 0) return n == 0;
        t->offset += (size_t)n;
        if (t->offset == size && !advance(ctx, t, now)) return false;
    }
    buffer_t *in = &t->conn->tx_buf;
    unsigned budget = CONTROL_BATCH;
    bool read_blocked = false, try_output = true;
    for (;;) {
        if (t->pending) {
            uint8_t *out = t->stream_write ? t->pool.output : t->record;
            int n = transfer(t, true, out + t->offset, t->pending - t->offset);
            if (n <= 0) return n == 0;
            t->offset += (size_t)n;
            if (t->stream_write) mux_endpoint_written(ctx, &t->pool, t->offset, now);
            if (t->offset < t->pending) continue;
            t->offset = t->pending = 0;
            t->write_deadline = 0;
            t->stream_write = false;
        }
        if (t->phase == READY && t->pool.last_id == UINT32_MAX) drain(ctx, t, true);
        if (t->goaway_pending && !t->read_wants_write) {
            uint8_t last[4];
            put32(last, t->last_accepted);
            mux_frame_t goaway = {MUX_GOAWAY, 0, last, sizeof(last)};
            t->pending = mux_frame_encode(t->record, sizeof(t->record), &goaway);
            if (!t->pending) return false;
            t->goaway_pending = false;
            t->write_deadline = now + 10000;
            continue;
        }
        if (t->phase == DRAINING && !t->goaway_pending && !t->pool.count && !t->read_wants_write) {
            return shutdown_tls(t, now);
        }
        if (!budget) {
            /* Rearm ET even when OpenSSL already holds all remaining input. */
            struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP, .data.ptr = t->conn };
            if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, t->conn->fd, &ev) < 0) return false;
            t->resume = true;
            return true;
        }
        if ((!TAILQ_EMPTY(&t->pool.ready) || mux_credit_due(&t->pool.credit)) &&
            (try_output || read_blocked) && !t->read_wants_write) {
            if (!t->pool.output) t->pool.output = malloc(MUX_FRAME_MAX);
            if (!t->pool.output) return false;
            t->pending = mux_endpoint_output(ctx, &t->pool, now, &budget);
            try_output = false;
            if (t->pending) {
                t->stream_write = true;
                t->write_deadline = now + 10000;
                continue;
            }
        }
        if (read_blocked) return true;
        if (!buffer_avail_read(in)) {
            if (!buffer_acquire(ctx, in)) return false;
            in->read_pos = in->write_pos = 0;
            int n = transfer(t, false, in->data, MAX_BUFFER_SIZE);
            if (n <= 0) {
                if (!t->read_wants_write) buffer_recycle(ctx, in);
                if (n < 0) {
                    if (t->phase != DRAINING || !(SSL_get_shutdown(t->conn->ssl) & SSL_RECEIVED_SHUTDOWN) ||
                        !mux_decoder_finish(t->decoder)) return false;
                    t->peer_eof = true;
                    mux_endpoint_eof(ctx, &t->pool);
                    return t->pool.count || shutdown_tls(t, now);
                }
                if (t->read_wants_write) return true;
                if (t->goaway_pending) continue;
                if (!t->pool.count && !mux_credit_due(&t->pool.credit)) return true;
                read_blocked = true;
                continue;
            }
            in->write_pos = (size_t)n;
        }
        size_t used;
        mux_frame_t frame;
        int rc = mux_frame_next(t->decoder, buffer_read_ptr(in), buffer_avail_read(in), &used, &frame);
        if (rc == MUX_FRAME_ERROR || (rc == MUX_FRAME_READY && !control(ctx, t, &frame, now))) {
            t->protocol_error = true;
            return false;
        }
        buffer_advance_read(in, used);
        try_output = true;
        budget--;
    }
}

static void event(server_context_t *ctx, connection_t *conn, uint32_t events)
{
    if (conn->endpoint) {
        conn = mux_endpoint_event(ctx, conn, events);
        if (!conn->transport->streams) return;
        events = 0;
    }
    /* RDHUP can accompany the final DATA, FIN and TLS close_notify. */
    if ((events & EPOLLERR) || !pump(ctx, conn->transport, monotonic_ms())) {
        connection_close(conn, ctx);
    }
}

static bool client_tls(SSL *ssl)
{
    static unsigned char private_session;
    unsigned char protocols[sizeof(MUX_ALPN)] = { sizeof(MUX_ALPN) - 1 };
    memcpy(protocols + 1, MUX_ALPN, sizeof(MUX_ALPN) - 1);
    return SSL_set_app_data(ssl, &private_session) &&
           SSL_set_alpn_protos(ssl, protocols, sizeof(protocols)) == 0;
}

static bool tls_ready(server_context_t *ctx, connection_t *conn)
{
    const unsigned char *alpn = NULL;
    unsigned length = 0;
    SSL_get0_alpn_selected(conn->ssl, &alpn, &length);
    bool selected = length == sizeof(MUX_ALPN) - 1 && !memcmp(alpn, MUX_ALPN, length);
    bool server = conn->type == CONN_TYPE_SERVER;
    if (server && !selected) return false; /* Standard Trojan path, including fallback. */
    if (!server && !selected) LOG_WARN("Mux requires ALPN " MUX_ALPN "; refusing protocol downgrade");
    if (!selected || conn->config != ctx->config || !ctx->running ||
        (!server && SSL_get_verify_result(conn->ssl) != X509_V_OK)) {
        connection_close(conn, ctx);
        return true;
    }
    mux_transport_t *t = server ? attach(ctx, conn) : conn->transport;
    if (!t) {
        connection_close(conn, ctx);
        return true;
    }
    t->limits = conn->config->mux;
    t->phase = server ? SEND_OFFER : WAIT_OFFER;
    if (server) settings(t->record, &t->limits);
    int seconds = conn->config->handshake_timeout;
    t->auth_deadline = monotonic_ms() + (seconds ? (int64_t)seconds * 1000 : 10000);
    conn->state = CONN_STATE_TRANSPORT;
    event(ctx, conn, 0);
    return true;
}

static unsigned pending_limit(server_context_t *ctx, const mux_transport_t *t)
{
    const mux_config_t *cfg = &ctx->config->mux;
    if (!cfg->min_connections) return cfg->max_streams;
    if (t->phase == SEND_AUTH || t->phase == WAIT_ACK) return t->limits.max_streams;
    int last = manager(ctx)->last_stream_limit;
    return last ? last : cfg->max_streams;
}

/* Slots only reference the current generation. Use negotiated capacity for
 * ready transports; pending reservations already occupy their own slots. */
typedef struct {
    unsigned active, ready, used, capacity;
} load_t;

static load_t pool_load(server_context_t *ctx)
{
    manager_t *m = manager(ctx);
    const mux_config_t *cfg = &ctx->config->mux;
    load_t load = {0};
    for (int i = 0; i < cfg->max_connections; i++) {
        mux_transport_t *t = m->slots[i].active;
        if (!t) continue;
        load.active++;
        load.used += t->pool.count;
        if (t->phase == READY) {
            load.ready++;
            load.capacity += t->limits.max_streams;
        } else {
            load.capacity += pending_limit(ctx, t);
        }
    }
    return load;
}

static bool can_shrink(server_context_t *ctx, mux_transport_t *t)
{
    int floor = ctx->config->mux.min_connections;
    if (!floor) return true; /* Server or legacy fixed-size client. */
    if (!t->slot || t->phase != READY) return false;
    load_t load = pool_load(ctx);
    /* Don't count a pending dial as a replacement. Recheck after every
     * drain so simultaneous expirations cannot retire the floor. */
    return load.ready == load.active && load.ready > (unsigned)floor &&
           load.used * 4 <= (load.capacity - t->limits.max_streams) * 3;
}

static bool maintain(server_context_t *ctx, mux_transport_t *t, int64_t now)
{
    mux_endpoint_expire(ctx, &t->pool, now);
    if (t->phase == TLS_SHUTDOWN) return now < t->write_deadline && shutdown_tls(t, now);
    if (t->peer_eof) return pump(ctx, t, now);
    if (t->phase == DIALING) return true; /* Existing DNS, TCP and TLS timers. */
    if (t->phase < READY) return now < t->auth_deadline;
    if (mux_streams_count(t->streams) || t->pool.count) t->idle_since = 0;
    else {
        if (!t->idle_since) t->idle_since = now;
        if (t->limits.idle_timeout && now - t->idle_since >= t->limits.idle_timeout * 1000 &&
            can_shrink(ctx, t)) drain(ctx, t, true);
    }
    if ((t->pong_deadline && now >= t->pong_deadline) ||
        (t->write_deadline && now >= t->write_deadline)) return false;
    if (t->resume || t->goaway_pending || (t->phase == DRAINING && !t->pool.count)) return pump(ctx, t, now);
    bool final_rx = t->pool.draining && t->pool.remote_fins == t->pool.count;
    int interval = final_rx ? 0 : t->limits.keepalive_interval;
    if (interval && now >= t->probe_at && !t->pong_deadline && !t->pending && !t->read_wants_write) {
        if (RAND_bytes(t->nonce, sizeof(t->nonce)) != 1) return false;
        mux_frame_t ping = {MUX_PING, 0, t->nonce, sizeof(t->nonce)};
        t->pending = mux_frame_encode(t->record, sizeof(t->record), &ping);
        t->pong_deadline = now + interval * 1000;
        return t->pending && pump(ctx, t, now);
    }
    return !t->pool.wake_writer || pump(ctx, t, now);
}

static void tick(server_context_t *ctx, int64_t now)
{
    mux_transport_t *t = LIST_FIRST(&manager(ctx)->list);
    while (t) {
        mux_transport_t *next = LIST_NEXT(t, link);
        if (!maintain(ctx, t, now)) connection_close(t->conn, ctx);
        t = next;
    }
    fill(ctx, true);
}

/* A successful generation change or SIGTERM retires every previously
 * admitted transport. Do not wait for the next sweep to stop admission. */
static void retire(server_context_t *ctx)
{
    manager_t *m = manager(ctx);
    mux_transport_t *t = LIST_FIRST(&m->list);
    while (t) {
        mux_transport_t *next = LIST_NEXT(t, link);
        if (t->phase < READY) {
            release_slot(t);
            connection_close(t->conn, ctx);
        } else if (t->phase == READY) {
            drain(ctx, t, true);
            event(ctx, t->conn, 0);
        }
        t = next;
    }
    memset(m->slots, 0, sizeof(m->slots));
    m->last_stream_limit = 0;
}

static void connect_stream(server_context_t *ctx, connection_t *local, size_t request);

bool mux_manager_install(server_context_t *ctx)
{
    if (ctx->driver || !ctx->config->mux.enabled) return false;
    manager_t *m = calloc(1, sizeof(*m));
    if (!m) return false;
    m->driver = (transport_driver_t){
        .connect_stream = ctx->config->run_type == RUN_CLIENT ? connect_stream : NULL,
        .client_tls = client_tls, .tls_ready = tls_ready, .event = event, .tick = tick, .detach = detach,
        .target_failed = mux_server_failed, .retire = retire
    };
    LIST_INIT(&m->list);
    ctx->driver = &m->driver;
    return true;
}

void mux_manager_uninstall(server_context_t *ctx)
{
    manager_t *m = manager(ctx);
    if (!m) return;
    while (!LIST_EMPTY(&m->list)) connection_close(LIST_FIRST(&m->list)->conn, ctx);
    ctx->driver = NULL;
    free(m);
}

size_t mux_manager_count(const server_context_t *ctx)
{
    return ctx->driver ? manager(ctx)->count : 0;
}

static void fill(server_context_t *ctx, bool recovery)
{
    config_t *cfg = ctx->config;
    if (!ctx->driver || ctx->running != 1 || cfg->run_type != RUN_CLIENT ||
        !cfg->ssl.verify || !cfg->ssl.verify_hostname || ctx->accept_resume_ms) return;
    manager_t *m = manager(ctx);
    int64_t now = monotonic_ms();
    const mux_config_t *limits = &cfg->mux;
    unsigned remaining = limits->max_connections;
    if (limits->min_connections) {
        load_t load = pool_load(ctx);
        unsigned floor = limits->min_connections;
        /* Only admissions include a prospective stream. A maintenance tick
         * can replace a lost slot, never start the pool without demand. */
        unsigned demand = load.used + (recovery ? 0 : 1);
        if (load.active < floor) remaining = floor - load.active;
        else if (demand * 4 > load.capacity * 3) remaining = 1;
        else return;
    }
    for (int i = 0; i < limits->max_connections && remaining && ctx->running == 1; i++) {
        /* Allow old streams to drain across reloads, but cap overlap even
         * under repeated GOAWAY or rapid configuration changes. */
        if (m->count >= MUX_CONNECTIONS_MAX + (unsigned)limits->max_connections) break;
        slot_t *slot = &m->slots[i];
        if (slot->active || (recovery && !slot->recover) || slot->retry_at > now) continue;
        connection_t *conn = connection_new(-1, CONN_TYPE_CLIENT);
        mux_transport_t *t = conn ? attach(ctx, conn) : NULL;
        if (!t) {
            connection_free(conn);
            backoff(slot);
            break;
        }
        remaining--;
        slot->active = t;
        t->slot = slot;
        dial_start(ctx, conn, cfg->remote_addr, cfg->remote_port);
    }
}

void mux_manager_fill(server_context_t *ctx)
{
    fill(ctx, false);
}

mux_transport_t *mux_manager_pick(server_context_t *ctx)
{
    if (!ctx->driver || ctx->running != 1 || ctx->config->run_type != RUN_CLIENT) return NULL;
    mux_transport_t *t, *best = NULL;
    size_t least = SIZE_MAX;
    LIST_FOREACH(t, &manager(ctx)->list, link) {
        if (t->phase != READY || t->conn->config != ctx->config) continue;
        size_t count = ctx->driver->connect_stream ? t->pool.count : mux_streams_count(t->streams);
        if (count < (unsigned)t->limits.max_streams && count < least) {
            best = t;
            least = count;
        }
    }
    return best;
}

static void connect_stream(server_context_t *ctx, connection_t *local, size_t request)
{
    mux_transport_t *best = NULL;
    if (ctx->running == 1 && ctx->config == local->config) {
        mux_manager_fill(ctx);
        best = mux_manager_pick(ctx);
        if (!best) {
            /* Reserve bounded slots on handshaking transports, without
             * assigning IDs or emitting OPEN before authentication. */
            mux_transport_t *t;
            LIST_FOREACH(t, &manager(ctx)->list, link) {
                if (t->phase >= READY || t->conn->config != local->config ||
                    t->pool.count >= pending_limit(ctx, t)) continue;
                if (!best || t->pool.count < best->pool.count) best = t;
            }
        }
    }
    mux_client_bind(ctx, best ? &best->pool : NULL, local, request);
    if (best && best->phase == READY) {
        best->idle_since = 0;
        event(ctx, best->conn, 0);
    }
}

mux_streams_t *mux_transport_streams(mux_transport_t *t)
{
    return t && t->phase >= READY ? t->streams : NULL;
}
