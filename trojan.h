#ifndef TROJAN_H
#define TROJAN_H

#include <stdint.h>
#include <stdbool.h>
#include <netinet/in.h>
#include <openssl/ssl.h>
#include <sys/socket.h>

#define TROJAN_VERSION "1.0.0"
#define MAX_BUFFER_SIZE 16384
#define MAX_EVENTS 1024
#define DEFAULT_BACKLOG 128
#define UDP_BUFFER_SIZE 65535
#define UDP_TIMEOUT 60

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

typedef struct {
    run_type_t run_type;
    char local_addr[256];
    uint16_t local_port;
    char remote_addr[256];
    uint16_t remote_port;
    char target_addr[256];
    uint16_t target_port;
    char password[256];
    log_level_t log_level;
    
    struct {
        bool verify;
        bool verify_hostname;
        char cert[512];
        char key[512];
        char key_password[256];
        char cipher[512];
        char cipher_tls13[256];
        char sni[256];
        char alpn[256];
        bool reuse_session;
        bool session_ticket;
        long session_timeout;
        char plain_http_response[512];
        char curves[256];
        char dhparam[512];
        bool partial_write;              /* Enable SSL_MODE_ENABLE_PARTIAL_WRITE */
        bool accept_moving_write_buffer; /* Enable SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER */
    } ssl;
    
    struct {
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
    CONN_STATE_SOCKS5_AUTH,
    CONN_STATE_SOCKS5_REQ,
    CONN_STATE_SOCKS5_UDP,
    CONN_STATE_TROJAN_HEADER,
    CONN_STATE_CONNECTING,
    CONN_STATE_PROXYING,
    CONN_STATE_CLOSING
} conn_state_t;

typedef enum {
    CONN_TYPE_CLIENT,
    CONN_TYPE_SERVER
} conn_type_t;

/* Double buffer for zero-copy I/O */
typedef struct {
    uint8_t data[MAX_BUFFER_SIZE];
    size_t read_pos;
    size_t write_pos;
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
    SSL *ssl;
    BIO *rbio;
    BIO *wbio;
    
    int peer_fd;
    struct connection *peer;
    
    buffer_t rx_buf;
    buffer_t tx_buf;
    
    char dest_addr[256];
    uint16_t dest_port;
    
    struct connection *next;
    struct connection *prev;
} connection_t;

typedef struct {
    int epoll_fd;
    int listen_fd;
    SSL_CTX *ssl_ctx;
    config_t *config;
    connection_t *connections;
    bool running;
} server_context_t;

/* UDP session structure */
typedef struct udp_session {
    int client_fd;                    /* UDP socket for client side */
    int remote_fd;                    /* UDP socket for remote side (client mode) or target (server mode) */
    struct sockaddr_storage client_addr;
    socklen_t client_addr_len;
    struct sockaddr_storage remote_addr;
    socklen_t remote_addr_len;
    SSL *ssl;                         /* For tunneling UDP over TLS (client mode) */
    time_t last_activity;
    struct udp_session *next;
    struct udp_session *prev;
} udp_session_t;

typedef struct {
    udp_session_t *sessions;
    int session_count;
    int epoll_fd;
    config_t *config;
    SSL_CTX *ssl_ctx;                 /* For client mode to create SSL connections */
} udp_relay_t;

/* Config functions */
int config_load(const char *filename, config_t *config);

/* Log functions */
void log_init(log_level_t level);
void log_msg(log_level_t level, const char *fmt, ...);
#define LOG_INFO(...) log_msg(LOG_INFO, __VA_ARGS__)
#define LOG_WARN(...) log_msg(LOG_WARN, __VA_ARGS__)
#define LOG_ERROR(...) log_msg(LOG_ERROR, __VA_ARGS__)
#define LOG_FATAL(...) log_msg(LOG_FATAL, __VA_ARGS__)

/* Crypto functions */
int sha224_hash(const uint8_t *input, size_t len, char *output);

/* SOCKS5 functions */
int socks5_parse_request(const uint8_t *data, size_t len, char *addr, uint16_t *port, size_t *consumed, uint8_t *cmd);
int socks5_build_response(uint8_t *buf, uint8_t rep, const char *addr, uint16_t port);
int socks5_build_udp_response(uint8_t *buf, const struct sockaddr *addr);

/* Trojan protocol functions */
int trojan_parse_header(const uint8_t *data, size_t len, const char *password, char *addr, uint16_t *port, size_t *consumed);
int trojan_build_header(uint8_t *buf, const char *password, const char *addr, uint16_t port);

/* UDP packet functions */
int udp_packet_parse(const uint8_t *data, size_t len, struct sockaddr_storage *addr, uint8_t **payload, size_t *payload_len);
int udp_packet_build(uint8_t *buf, const struct sockaddr *addr, const uint8_t *payload, size_t payload_len);

/* Epoll loop functions */
int epoll_loop_init(server_context_t *ctx);
void epoll_loop_run(server_context_t *ctx);
void epoll_loop_cleanup(server_context_t *ctx);

/* Connection functions */
connection_t *connection_new(int fd, conn_type_t type);
void connection_free(connection_t *conn);
int connection_set_nonblocking(int fd);
void connection_close(connection_t *conn, server_context_t *ctx);
int create_listening_socket(const char *addr, uint16_t port, bool reuse_port);

/* Client functions */
int client_init(server_context_t *ctx);
void client_handle_accept(server_context_t *ctx);
void client_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events);

/* Server functions */
int server_init(server_context_t *ctx);
void server_handle_accept(server_context_t *ctx);
void server_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events);

/* Buffer I/O functions for high performance */
int buffer_read_from_socket(buffer_t *buf, int fd);
int buffer_write_to_socket(buffer_t *buf, int fd);
int buffer_read_from_ssl(buffer_t *buf, SSL *ssl);
int buffer_write_to_ssl(buffer_t *buf, SSL *ssl);

/* UDP Relay functions */
udp_relay_t *udp_relay_init(config_t *config, int epoll_fd, SSL_CTX *ssl_ctx);
void udp_relay_cleanup(udp_relay_t *relay);
int udp_relay_start_session(udp_relay_t *relay, const struct sockaddr *client_addr, socklen_t addr_len,
                            const char *dest_addr, uint16_t dest_port, connection_t *tcp_conn);
void udp_relay_handle_packet(udp_relay_t *relay, int fd, uint32_t events);
void udp_relay_cleanup_expired(udp_relay_t *relay);

#endif
