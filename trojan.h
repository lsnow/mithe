#ifndef TROJAN_H
#define TROJAN_H

#include <stdint.h>
#include <string.h>
#include <stdbool.h>
#include <signal.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <sys/socket.h>
#include <sys/un.h>

#define MAX_BUFFER_SIZE 16384
#define MAX_EVENTS 1024
#define DEFAULT_BACKLOG 128
#define UDP_BUFFER_SIZE 65535
#define UDP_TIMEOUT 60
#define MAX_PASSWORDS 64
#define MAX_PRECONNECT 16
#define MAX_DNS_WORKERS 16
#define DNS_PENDING 128
#define HASH_HEX_LEN 56
#define MAX_ALPN_OVERRIDES 16
#define TLS_CACHE_SIZE 8

/* IANA cipher suite IDs, shared by handshake accounting and stats output. */
#define TLS_SUITE_COUNTERS(X) \
    X(0x1301, suite_1301) X(0x1302, suite_1302) X(0x1303, suite_1303) \
    X(0x1304, suite_1304) X(0x1305, suite_1305) \
    X(0xc02b, suite_c02b) X(0xc02c, suite_c02c) X(0xc02f, suite_c02f) X(0xc030, suite_c030) \
    X(0x009e, suite_009e) X(0x009f, suite_009f) \
    X(0xcca8, suite_cca8) X(0xcca9, suite_cca9) X(0xccaa, suite_ccaa)

/* Simple connection pool */
#define MAX_POOL_SIZE 3
#define MIXING_WINDOW_US 50000  /* 50ms mixing window */

typedef enum {
    LOG_ALL = 0,
    LOG_INFO = 1,
    LOG_WARN = 2,
    LOG_ERROR = 3,
    LOG_FATAL = 4,
    LOG_OFF = 5
} log_level_t;

typedef enum {
    RUN_CLIENT,
    RUN_SERVER
} run_type_t;

typedef enum {
    TLS_PROFILE_DEFAULT,
    TLS_PROFILE_FIREFOX120,
    TLS_PROFILE_CHROME120,
    TLS_PROFILE_IOS14
} tls_profile_t;

typedef struct {
    run_type_t run_type;
    char local_addr[256];
    uint16_t local_port;
    char remote_addr[256];
    uint16_t remote_port;
    char target_addr[256];
    uint16_t target_port;
    char password_hashes[MAX_PASSWORDS][HASH_HEX_LEN + 1];
    size_t password_count;
    log_level_t log_level;
    
    int dns_timeout, dns_workers;
    int dns_cache_ttl, dns_cache_size, dns_negative_ttl;
    int dial_timeout, connect_timeout;
    int handshake_timeout;
    int idle_timeout;
    int udp_timeout;
    int max_connections;
    int max_udp_sessions;
    int shutdown_timeout;
    int stats_interval;
    char control_socket[sizeof(((struct sockaddr_un *)0)->sun_path)];
    int preconnect_size;
    int preconnect_timeout;

    /* Published generations are owned only by the event loop and its endpoints. */
    SSL_CTX *tls;
    unsigned refs;
    struct {
        SSL_SESSION *session;
        int64_t expires_ms;
    } sessions[TLS_CACHE_SIZE];
    unsigned session_count;
    bool cache_retired;

    /* Connection pool config: enabled when pool_size > 1 */
    int pool_size;  /* Default: 3, set to 1 to disable pool */
    
    struct {
        bool verify;
        bool verify_hostname;
        bool prefer_server_cipher;
        int min_version;
        char cert[512];
        char chain[512];
        char key[512];
        char key_password[256];
        char cipher[512];
        char cipher_tls13[256];
        char sni[256];
        unsigned char alpn[1024];
        unsigned int alpn_len;
        struct {
            char protocol[256];
            uint16_t port;
        } overrides[MAX_ALPN_OVERRIDES];
        size_t override_count;
        bool reuse_session;
        bool session_ticket;
        tls_profile_t profile;
        long session_timeout;
        char plain_http_response[512];
        char curves[256];
        char dhparam[512];
        bool partial_write;
        bool accept_moving_write_buffer;
    } ssl;
    
    struct {
        bool prefer_ipv4, happy_eyeballs;
        int happy_eyeballs_delay;
        bool no_delay;
        bool keep_alive;
        bool reuse_port;
        bool fast_open;
        int fast_open_qlen;
    } tcp;
} config_t;

typedef enum {
    CONN_STATE_INIT,
    CONN_STATE_HANDSHAKING,
    CONN_STATE_PRECONNECTED,
    CONN_STATE_SOCKS5_AUTH,
    CONN_STATE_SOCKS5_REQ,
    CONN_STATE_SOCKS5_UDP,
    CONN_STATE_UDP_TUNNEL,
    CONN_STATE_TROJAN_HEADER,
    CONN_STATE_RESOLVING,
    CONN_STATE_RACING,
    CONN_STATE_CONNECTING,
    CONN_STATE_PROXYING,
    CONN_STATE_CLOSING
} conn_state_t;

typedef enum {
    CONN_TYPE_CLIENT,
    CONN_TYPE_SERVER
} conn_type_t;

/* Storage is pinned only for handshake data and pending writes. */
typedef struct {
    size_t read_pos;
    size_t write_pos;
    uint8_t *data;
} buffer_t;

static inline size_t buffer_avail_read(const buffer_t *buf)
{
    return buf->write_pos - buf->read_pos;
}

static inline size_t buffer_avail_write(const buffer_t *buf)
{
    return MAX_BUFFER_SIZE - buf->write_pos;
}

static inline uint8_t *buffer_read_ptr(buffer_t *buf)
{
    return buf->data + buf->read_pos;
}

static inline uint8_t *buffer_write_ptr(buffer_t *buf)
{
    return buf->data + buf->write_pos;
}

static inline void buffer_advance_read(buffer_t *buf, size_t n)
{
    buf->read_pos += n;
}

static inline void buffer_advance_write(buffer_t *buf, size_t n)
{
    buf->write_pos += n;
}

static inline void buffer_compact(buffer_t *buf)
{
    if (buf->read_pos > 0) {
        size_t data_len = buffer_avail_read(buf);
        if (data_len > 0) {
            memmove(buf->data, buffer_read_ptr(buf), data_len);
        }
        buf->read_pos = 0;
        buf->write_pos = data_len;
    }
}

typedef struct connection {
    int fd;
    conn_type_t type;
    conn_state_t state;
    int64_t activity_ms, dial_deadline_ms;
    uint64_t tls_started_us, dial_started_us;
    struct dial *dial;
    struct connection *race_owner; /* Only for temporary TCP candidates. */
    unsigned candidate;
    config_t *config;
    unsigned preconnect_slot; /* One-based; zero for normal connections. */
    bool inbound;
    bool read_eof;
    bool write_closed;
    SSL *ssl;
    
    struct udp_session *udp;
    struct connection *peer;
    
    char dest_addr[256];
    uint16_t dest_port;
    
    struct connection *next;
    struct connection *prev;
    buffer_t tx_buf;
} connection_t;

typedef struct {
    uint64_t count, total_us, max_us;
} latency_t;

typedef struct {
    latency_t dns, dns_queue, connect, tls, dial;
    uint64_t dial_started, dial_active;
    uint64_t dns_lookups, dns_cache_checks, dns_queued_total;
    uint64_t connect_attempts, connect_timeouts, tcp_active;
    uint64_t sampled_us, window_us, cpu_us, accepted, up, down;
    uint64_t cpu_bp, accepts_milli_s, up_bps, down_bps;
    uint64_t resources_us, rss_kib, peak_rss_kib, virtual_kib, threads, fds, fd_limit, active;
} monitor_t;

typedef struct {
    int epoll_fd;
    int listen_fd;
    SSL_CTX *ssl_ctx;
    config_t *config;
    connection_t *connections;
    connection_t *retired;
    uint8_t *spare_buffer;
    struct resolver *resolver;
    struct dial *race_first, *race_last;
    struct control *control;
    pid_t web_pid;
    int64_t started_ms;
    monitor_t monitor;
    connection_t *listener;
    int64_t accept_resume_ms;
    bool listener_failed;
    int active_connections;
    int udp_sessions;
    int64_t next_expiry_ms;
    uint64_t accepted, rejected, timeouts, dial_timeouts, sweeps;
    uint64_t upstream_bytes, downstream_bytes;
    uint64_t udp_frames_in, udp_frames_out;
    int peak_connections;
    uint64_t tls_ok, tls_failed, verify_failed, fallbacks;
    uint64_t tls_offered, tls_resumed;
    uint64_t tls12, tls13, tls_version_other;
#define SUITE_FIELD(id, name) uint64_t name;
    TLS_SUITE_COUNTERS(SUITE_FIELD)
#undef SUITE_FIELD
    uint64_t suite_other;
    uint64_t tls_aes128_gcm, tls_aes256_gcm, tls_chacha20, tls_cipher_other;
    uint64_t group_x25519, group_p256, group_p384, group_x25519_mlkem768, group_other, group_unknown;
    uint64_t verify_expired, verify_future, verify_name, verify_other, peer_expiring;
    uint64_t tfo_attempts, tfo_fallbacks, tfo_syn_data;
    bool tfo_listener;
    uint64_t dns_queries, dns_hits, dns_failed, dns_timeouts, dns_full, dns_merged, dns_waiters;
    uint64_t dns_cached, dns_negative_hits, dns_evictions, dns_expired;
    uint64_t dns_submit_failed;
    unsigned dns_running;
    uint64_t connect_failed, connect_retries, fd_pauses, udp_rejected;
    uint64_t connect_ipv4, connect_ipv6, connect_parallel, connect_cancelled;
    uint64_t reloads, reload_failed;
    struct {
        connection_t *slots[MAX_PRECONNECT];
        unsigned count, ready;
        int64_t retry_ms;
        unsigned delay_ms;
        uint64_t hits, misses, expired, failed;
    } preconnect;
    const char *config_path;
    volatile sig_atomic_t reload_requested;
    volatile sig_atomic_t stats_requested;
    volatile sig_atomic_t running;
} server_context_t;

/* Simple pool connection */
typedef struct pool_conn {
    int fd;
    SSL *ssl;
    bool connected;
    time_t last_used;
} pool_conn_t;

/* Packet queue entry for out-of-order reassembly */
typedef struct packet_entry {
    uint32_t seq_num;
    uint8_t *data;
    size_t len;
    struct packet_entry *next;
} packet_entry_t;

/* Simple session for server side */
typedef struct simple_session {
    uint32_t session_id;
    int client_fd;
    int target_fd;
    uint32_t seq_expected;
    packet_entry_t *packet_queue;  /* Out-of-order packets */
    time_t created;
    struct simple_session *next;
} simple_session_t;

/* Config functions */
int config_load(const char *filename, config_t *config);
void config_release(config_t *cfg);
int config_reload(server_context_t *ctx);
SSL_CTX *tls_context_new(config_t *cfg);
void tls_record_handshake(server_context_t *ctx, SSL *ssl);
void tls_record_verify_error(server_context_t *ctx, long verify);
uint64_t tls_cert_remaining(SSL_CTX *ctx);
bool tls_offer_session(config_t *cfg, SSL *ssl);
void tls_retire_cache(config_t *cfg);

/* Log functions */
void log_init(log_level_t level);
#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
void log_msg(log_level_t level, const char *fmt, ...);
#define LOG_INFO(...) log_msg(LOG_INFO, __VA_ARGS__)
#define LOG_WARN(...) log_msg(LOG_WARN, __VA_ARGS__)
#define LOG_ERROR(...) log_msg(LOG_ERROR, __VA_ARGS__)
#define LOG_FATAL(...) log_msg(LOG_FATAL, __VA_ARGS__)

/* Crypto functions */
int sha224_hash(const uint8_t *input, size_t len, char *output);

/* SOCKS5 functions */
/* Both header parsers return 0 on success, 1 for incomplete input, -1 on error. */
int socks5_parse_request(const uint8_t *data, size_t len, char *addr, uint16_t *port, size_t *consumed, uint8_t *cmd);
int socks5_build_response(uint8_t *buf, uint8_t rep, const char *addr, uint16_t port);

/* Trojan protocol functions */
int trojan_parse_header(const uint8_t *data, size_t len, const config_t *cfg, char *addr,
                        uint16_t *port, size_t *consumed, uint8_t *cmd);
int trojan_build_header(uint8_t *buf, const char *hash, const char *addr, uint16_t port, uint8_t cmd);

/* Epoll loop functions */
#define STATS_CAPACITY 4096
typedef struct { const char *key; uint64_t value; } metric_t;
uint64_t monotonic_us(void);
void monitor_start(monitor_t *m);
void latency_record(latency_t *latency, uint64_t started_us);
int format_metrics(const metric_t *fields, size_t count, char *out, size_t capacity, bool json);
int monitor_report(server_context_t *ctx, bool resources, char *out, size_t capacity);
int format_stats(const server_context_t *ctx, char *out, size_t capacity, bool json);
int control_init(server_context_t *ctx);
void control_cleanup(server_context_t *ctx);
void control_dispatch(server_context_t *ctx);
void control_tick(server_context_t *ctx, int64_t now);
void control_reload_done(server_context_t *ctx, int result);

int epoll_loop_init(server_context_t *ctx);
int epoll_loop_run(server_context_t *ctx);
int web_child_start(server_context_t *ctx, const char *port, bool no_browser, bool reload);
void web_child_check(server_context_t *ctx);
void web_child_stop(server_context_t *ctx);
void epoll_loop_cleanup(server_context_t *ctx);

int64_t monotonic_ms(void);
int connection_watch(server_context_t *ctx, connection_t *conn, uint32_t events);
int accept_inbound(server_context_t *ctx, struct sockaddr *addr, socklen_t *len);
int resolver_init(server_context_t *ctx);
void resolver_cleanup(server_context_t *ctx);
void resolver_dispatch(server_context_t *ctx);
unsigned resolver_queue_depth(const server_context_t *ctx);
void resolver_flush(server_context_t *ctx);
void resolver_expire(server_context_t *ctx, int64_t now);
void dial_start(server_context_t *ctx, connection_t *conn, const char *host, uint16_t port);
bool dial_expire(server_context_t *ctx, connection_t *conn, int64_t now);
void dial_retry(server_context_t *ctx, connection_t *conn);
void dial_connected(server_context_t *ctx, connection_t *conn);
void dial_complete(server_context_t *ctx, connection_t *conn);
connection_t *race_result(server_context_t *ctx, connection_t *attempt, bool success);
int64_t race_wait(server_context_t *ctx, int64_t now, int64_t wait);
void race_tick(server_context_t *ctx, int64_t now);
void dial_cancel(server_context_t *ctx, connection_t *conn);
/* Registration takes ownership even on failure. */
int connection_register(server_context_t *ctx, connection_t *conn, uint32_t events);
/* Events == 0 starts both directions before waiting for the next edge. */
void connection_relay(connection_t *conn, server_context_t *ctx, uint32_t events);
void schedule_expiry(server_context_t *ctx, int64_t deadline);
void connection_start_timer(server_context_t *ctx, connection_t *conn);

/* Connection functions */
connection_t *connection_new(int fd, conn_type_t type);
void connection_free(connection_t *conn);
void connection_close(connection_t *conn, server_context_t *ctx);
int create_listening_socket(server_context_t *ctx);
void record_syn_data(server_context_t *ctx, int fd);
int client_handshake_step(connection_t *conn, server_context_t *ctx);

/* Client functions with pool */
void preconnect_fill(server_context_t *ctx, int64_t now);
void preconnect_reset(server_context_t *ctx);
void preconnect_closed(server_context_t *ctx, connection_t *conn);
void preconnect_ready(server_context_t *ctx, connection_t *conn);
bool preconnect_healthy(connection_t *conn);
connection_t *preconnect_take(server_context_t *ctx, config_t *cfg);

int client_init(server_context_t *ctx);
void client_handle_accept(server_context_t *ctx);
void client_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events);
int client_init_pool(server_context_t *ctx);
int client_pool_send(server_context_t *ctx, connection_t *conn, const uint8_t *data, size_t len);
void client_pool_flush(server_context_t *ctx);
void client_pool_cleanup(server_context_t *ctx);
void client_pool_maintain(void);
bool client_is_pool_connection(connection_t *conn);
int client_pool_get_epoll_fd(int idx);

/* Server functions with session */
int server_init(server_context_t *ctx);
void server_handle_accept(server_context_t *ctx);
void server_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events);
simple_session_t *server_find_or_create_session(uint32_t session_id, int client_fd);
void server_cleanup_expired_sessions(void);

/* Buffer I/O functions */
/* Reads return bytes, 0 for would-block, BUFFER_EOF for clean EOF, -1 on error. */
#define BUFFER_EOF (-2)
bool buffer_acquire(server_context_t *ctx, buffer_t *buf);
void buffer_recycle(server_context_t *ctx, buffer_t *buf);
int buffer_read_from_socket(buffer_t *buf, int fd, size_t limit);
int buffer_write_to_socket(buffer_t *buf, int fd);
int buffer_read_from_ssl(buffer_t *buf, SSL *ssl, bool *drained);
int buffer_write_to_ssl(buffer_t *buf, SSL *ssl);

#endif
