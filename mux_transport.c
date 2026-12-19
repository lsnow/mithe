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
    DIALING, SEND_OFFER, WAIT_OFFER, SEND_AUTH, WAIT_AUTH, SEND_ACK, WAIT_ACK, READY, DRAINING
} phase_t;

struct mux_transport {
    LIST_ENTRY(mux_transport) link;
    connection_t *conn;
    phase_t phase;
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
} manager_t;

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
    t->phase = DIALING;
    conn->transport = t;
    LIST_INSERT_HEAD(&m->list, t, link);
    m->count++;
    return t;
}

/* Called once by connection_close, including failed DNS and TCP attempts.
 * Only connection_t is an epoll identity; its FD/SSL are retired by the loop. */
static void detach(server_context_t *ctx, connection_t *conn)
{
    mux_transport_t *t = conn->transport;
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
    t->pool.stream_window = (size_t)t->limits.stream_window;
    t->pool.credit = mux_credit_new(window);
    t->streams = mux_streams_new(&t->limits, cfg->run_type == RUN_SERVER,
                                 (uint64_t)cfg->dial_timeout * 1000, (uint64_t)cfg->idle_timeout * 1000);
    t->decoder = calloc(1, sizeof(*t->decoder));
    return t->streams && t->decoder;
}

static bool ready(server_context_t *ctx, mux_transport_t *t, int64_t now)
{
    if (t->conn->type == CONN_TYPE_CLIENT) dial_complete(ctx, t->conn);
    t->phase = READY;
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
                t->idle_since = 0;
                return true;
            }
        }
        mux_stream_reject(t->streams, id);
    }
    mux_frame_t reject = {MUX_OPEN_ERROR, id, &code, 1};
    t->pending = mux_frame_encode(t->record, sizeof(t->record), &reject);
    t->write_deadline = now + 10000;
    return t->pending != 0;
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
        case MUX_GOAWAY:
            t->phase = DRAINING;
            return mux_streams_count(t->streams) != 0;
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
    mux_endpoint_expire(ctx, &t->pool, now);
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
            if (t->offset < t->pending) continue;
            t->offset = t->pending = 0;
            t->write_deadline = 0;
            if (t->stream_write) {
                mux_endpoint_written(ctx, &t->pool, now);
                t->stream_write = false;
            }
        }
        if (!budget) {
            /* Rearm ET even when OpenSSL already holds all remaining input. */
            struct epoll_event ev = { .events = EPOLLIN | EPOLLOUT | EPOLLET | EPOLLRDHUP, .data.ptr = t->conn };
            if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_MOD, t->conn->fd, &ev) < 0) return false;
            t->resume = true;
            return true;
        }
        if ((t->pool.count || mux_credit_due(&t->pool.credit)) &&
            (try_output || read_blocked) && !t->read_wants_write) {
            if (!t->pool.output) t->pool.output = malloc(MUX_FRAME_MAX);
            if (!t->pool.output) return false;
            t->pending = mux_endpoint_output(ctx, &t->pool, now);
            try_output = false;
            if (t->pending) {
                t->stream_write = true;
                t->write_deadline = now + 10000;
                budget--;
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
                if (n < 0 || t->read_wants_write || (!t->pool.count && !mux_credit_due(&t->pool.credit))) return n == 0;
                read_blocked = true;
                continue;
            }
            in->write_pos = (size_t)n;
        }
        size_t used;
        mux_frame_t frame;
        int rc = mux_frame_next(t->decoder, buffer_read_ptr(in), buffer_avail_read(in), &used, &frame);
        if (rc == MUX_FRAME_ERROR) return false;
        buffer_advance_read(in, used);
        if (rc == MUX_FRAME_READY && !control(ctx, t, &frame, now)) return false;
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
    if ((events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) || !pump(ctx, conn->transport, monotonic_ms())) {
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

static bool maintain(server_context_t *ctx, mux_transport_t *t, int64_t now)
{
    mux_endpoint_expire(ctx, &t->pool, now);
    if (t->conn->config != ctx->config || !ctx->running) {
        if (!t->streams || !mux_streams_count(t->streams)) return false;
        t->phase = DRAINING;
    }
    if (t->phase == DIALING) return true; /* Existing DNS, TCP and TLS timers. */
    if (t->phase < READY) return now < t->auth_deadline;
    if (mux_streams_count(t->streams) || t->pool.count) t->idle_since = 0;
    else {
        if (t->phase == DRAINING) return false;
        if (!t->idle_since) t->idle_since = now;
        if (t->limits.idle_timeout && now - t->idle_since >= t->limits.idle_timeout * 1000) return false;
    }
    if ((t->pong_deadline && now >= t->pong_deadline) ||
        (t->write_deadline && now >= t->write_deadline)) return false;
    if (t->resume) return pump(ctx, t, now);
    int interval = t->limits.keepalive_interval;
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
}

bool mux_manager_install(server_context_t *ctx)
{
    if (ctx->driver) return false;
    manager_t *m = calloc(1, sizeof(*m));
    if (!m) return false;
    m->driver = (transport_driver_t){
        .client_tls = client_tls, .tls_ready = tls_ready, .event = event, .tick = tick, .detach = detach,
        .target_failed = mux_server_failed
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

void mux_manager_fill(server_context_t *ctx)
{
    config_t *cfg = ctx->config;
    if (!ctx->driver || ctx->running != 1 || cfg->run_type != RUN_CLIENT ||
        !cfg->ssl.verify || !cfg->ssl.verify_hostname) return;
    while (manager(ctx)->count < (unsigned)cfg->mux.connections) {
        connection_t *conn = connection_new(-1, CONN_TYPE_CLIENT);
        if (!conn) break;
        if (!attach(ctx, conn)) {
            connection_free(conn);
            break;
        }
        dial_start(ctx, conn, cfg->remote_addr, cfg->remote_port);
        if (conn->state == CONN_STATE_CLOSING) break;
    }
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
                    t->pool.count >= (unsigned)local->config->mux.max_streams) continue;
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

void mux_client_enable(server_context_t *ctx)
{
    if (ctx->driver && ctx->config->run_type == RUN_CLIENT) ctx->driver->connect_stream = connect_stream;
}

mux_streams_t *mux_transport_streams(mux_transport_t *t)
{
    return t && t->phase >= READY ? t->streams : NULL;
}
