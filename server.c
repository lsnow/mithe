#include "trojan.h"
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <openssl/err.h>

static int start_async_connect(const char *addr, uint16_t port)
{
    struct hostent *host = gethostbyname(addr);
    if (!host) {
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    connection_set_nonblocking(fd);

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    memcpy(&sin.sin_addr, host->h_addr_list[0], host->h_length);

    int ret = connect(fd, (struct sockaddr *)&sin, sizeof(sin));
    if (ret < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }

    return fd;
}

static int check_async_connect(int fd)
{
    int so_error;
    socklen_t len = sizeof(so_error);

    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_error, &len) < 0) {
        return -1;
    }

    return so_error;
}

int server_init(server_context_t *ctx)
{
    ctx->listen_fd = create_listening_socket(ctx->config->local_addr, ctx->config->local_port,
                                             ctx->config->tcp.reuse_port);
    if (ctx->listen_fd < 0) {
        LOG_ERROR("Failed to create listening socket: %s", strerror(errno));
        return -1;
    }

    connection_set_nonblocking(ctx->listen_fd);

    /* Create SSL context */
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    const SSL_METHOD *method = TLS_server_method();
    ctx->ssl_ctx = SSL_CTX_new(method);
    if (!ctx->ssl_ctx) {
        LOG_ERROR("Failed to create SSL context: %s", ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }

    /* Load certificate and key */
    if (SSL_CTX_use_certificate_file(ctx->ssl_ctx, ctx->config->ssl.cert, SSL_FILETYPE_PEM) <= 0) {
        LOG_ERROR("Failed to load certificate from %s: %s", 
                  ctx->config->ssl.cert, ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }

    if (SSL_CTX_use_PrivateKey_file(ctx->ssl_ctx, ctx->config->ssl.key, SSL_FILETYPE_PEM) <= 0) {
        LOG_ERROR("Failed to load private key from %s: %s", 
                  ctx->config->ssl.key, ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }

    /* Add listen fd to epoll */
    connection_t *listener = connection_new(ctx->listen_fd, CONN_TYPE_SERVER);
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.ptr = listener;
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, ctx->listen_fd, &ev) == -1) {
        LOG_ERROR("Failed to add listening socket to epoll: %s", strerror(errno));
        return -1;
    }

    LOG_INFO("Server listening on %s:%d", ctx->config->local_addr, ctx->config->local_port);
    return 0;
}

void server_handle_accept(server_context_t *ctx)
{
    struct sockaddr_in client_addr;
    socklen_t addr_len = sizeof(client_addr);

    int client_fd = accept(ctx->listen_fd, (struct sockaddr *)&client_addr, &addr_len);
    if (client_fd < 0) {
        LOG_ERROR("Failed to accept new connection: %s", strerror(errno));
        return;
    }

    connection_set_nonblocking(client_fd);

    connection_t *conn = connection_new(client_fd, CONN_TYPE_SERVER);
    conn->state = CONN_STATE_HANDSHAKING;
    conn->ssl = SSL_new(ctx->ssl_ctx);
    SSL_set_fd(conn->ssl, client_fd);
    SSL_set_accept_state(conn->ssl);

    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
    ev.data.ptr = conn;
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, client_fd, &ev) == -1) {
        LOG_ERROR("Failed to add client connection to epoll: %s", strerror(errno));
        connection_free(conn);
        return;
    }

    LOG_INFO("New connection from %s:%d",
             inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
}

static void handle_handshaking(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (!conn->ssl) {
        connection_close(conn, ctx);
        return;
    }

    int ret = SSL_do_handshake(conn->ssl);
    if (ret <= 0) {
        int err = SSL_get_error(conn->ssl, ret);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
            LOG_ERROR("SSL handshake failed: %s", ERR_error_string(ERR_get_error(), NULL));
            connection_close(conn, ctx);
        }
        return;
    }

    /* SSL handshake complete - configure SSL modes */
    long mode = 0;
    if (ctx->config->ssl.partial_write) {
        mode |= SSL_MODE_ENABLE_PARTIAL_WRITE;
    }
    if (ctx->config->ssl.accept_moving_write_buffer) {
        mode |= SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER;
    }
    if (mode != 0) {
        SSL_set_mode(conn->ssl, mode);
    }

    conn->state = CONN_STATE_TROJAN_HEADER;
}

static void handle_trojan_header(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    /* Read as much data as possible */
    if (events & EPOLLIN) {
        int n = buffer_read_from_ssl(&conn->rx_buf, conn->ssl);
        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }
    }

    size_t avail = buffer_avail_read(&conn->rx_buf);
    if (avail == 0) {
        return;
    }

    size_t consumed = 0;
    int ret = trojan_parse_header(buffer_read_ptr(&conn->rx_buf), avail, ctx->config->password,
                                   conn->dest_addr, &conn->dest_port, &consumed);

    if (ret < 0) {
        /* Invalid password - redirect to fallback */
        LOG_WARN("Invalid trojan header, redirecting to fallback");

        int target_fd = start_async_connect(ctx->config->target_addr, ctx->config->target_port);
        if (target_fd < 0) {
            connection_close(conn, ctx);
            return;
        }

        connection_t *target = connection_new(target_fd, CONN_TYPE_SERVER);
        target->peer = conn;
        conn->peer = target;

        /* Move remaining data from client rx to target tx */
        if (avail > consumed) {
            size_t remaining = avail - consumed;
            if (remaining <= buffer_avail_write(&target->tx_buf)) {
                memcpy(buffer_write_ptr(&target->tx_buf),
                       buffer_read_ptr(&conn->rx_buf) + consumed, remaining);
                buffer_advance_write(&target->tx_buf, remaining);
            }
        }

        buffer_advance_read(&conn->rx_buf, avail);

        struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
        ev.data.ptr = target;
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, target_fd, &ev);

        conn->state = CONN_STATE_CONNECTING;
        target->state = CONN_STATE_CONNECTING;
        return;
    }

    /* Valid trojan header - start async connect to destination */
    int dest_fd = start_async_connect(conn->dest_addr, conn->dest_port);
    if (dest_fd < 0) {
        LOG_ERROR("Failed to start async connect to destination %s:%d: %s",
                  conn->dest_addr, conn->dest_port, strerror(errno));
        connection_close(conn, ctx);
        return;
    }

    connection_t *dest = connection_new(dest_fd, CONN_TYPE_SERVER);
    dest->peer = conn;
    conn->peer = dest;

    /* Move remaining data from client rx to dest tx */
    if (avail > consumed) {
        size_t remaining = avail - consumed;
        if (remaining <= buffer_avail_write(&dest->tx_buf)) {
            memcpy(buffer_write_ptr(&dest->tx_buf),
                   buffer_read_ptr(&conn->rx_buf) + consumed, remaining);
            buffer_advance_write(&dest->tx_buf, remaining);
        }
    }

    buffer_advance_read(&conn->rx_buf, avail);

    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
    ev.data.ptr = dest;
    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, dest_fd, &ev);

    conn->state = CONN_STATE_CONNECTING;
    dest->state = CONN_STATE_CONNECTING;

    LOG_INFO("Connecting to destination %s:%d", conn->dest_addr, conn->dest_port);
}

static void handle_connecting(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (events & EPOLLOUT) {
        int err = check_async_connect(conn->fd);
        if (err != 0) {
            LOG_ERROR("Async connect to destination failed: %s", strerror(err));
            connection_close(conn, ctx);
            return;
        }

        /* Connection established - start proxying */
        conn->state = CONN_STATE_PROXYING;
        if (conn->peer) {
            conn->peer->state = CONN_STATE_PROXYING;
        }

        LOG_INFO("Connected to %s:%d",
                 conn->dest_addr[0] ? conn->dest_addr : "fallback",
                 conn->dest_port);
    }
}

static void handle_proxying(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (!conn->peer) {
        connection_close(conn, ctx);
        return;
    }

    /* Read from this connection to its rx_buf, then forward to peer's tx_buf */
    if (events & EPOLLIN) {
        int n;
        if (conn->ssl) {
            n = buffer_read_from_ssl(&conn->rx_buf, conn->ssl);
        } else {
            n = buffer_read_from_socket(&conn->rx_buf, conn->fd);
        }

        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }

        /* Move data from rx_buf to peer's tx_buf */
        size_t avail = buffer_avail_read(&conn->rx_buf);
        size_t space = buffer_avail_write(&conn->peer->tx_buf);
        size_t to_copy = (avail < space) ? avail : space;

        if (to_copy > 0) {
            memcpy(buffer_write_ptr(&conn->peer->tx_buf),
                   buffer_read_ptr(&conn->rx_buf), to_copy);
            buffer_advance_write(&conn->peer->tx_buf, to_copy);
            buffer_advance_read(&conn->rx_buf, to_copy);
        }

        /* Compact buffer if needed */
        if (buffer_avail_read(&conn->rx_buf) == 0) {
            buffer_compact(&conn->rx_buf);
        }
    }

    /* Write from tx_buf to socket */
    if ((events & EPOLLOUT) && buffer_avail_read(&conn->tx_buf) > 0) {
        int n;
        if (conn->ssl) {
            n = buffer_write_to_ssl(&conn->tx_buf, conn->ssl);
        } else {
            n = buffer_write_to_socket(&conn->tx_buf, conn->fd);
        }

        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }

        /* Compact buffer after writing */
        if (buffer_avail_read(&conn->tx_buf) == 0) {
            buffer_compact(&conn->tx_buf);
        }
    }

    /* If peer has data in tx_buf, we need to write it */
    if (buffer_avail_read(&conn->tx_buf) > 0) {
        int n;
        if (conn->ssl) {
            n = buffer_write_to_ssl(&conn->tx_buf, conn->ssl);
        } else {
            n = buffer_write_to_socket(&conn->tx_buf, conn->fd);
        }

        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }
    }
}

void server_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (events & EPOLLERR || events & EPOLLHUP) {
        connection_close(conn, ctx);
        return;
    }

    switch (conn->state) {
        case CONN_STATE_HANDSHAKING:
            handle_handshaking(conn, ctx, events);
            break;

        case CONN_STATE_TROJAN_HEADER:
            handle_trojan_header(conn, ctx, events);
            break;

        case CONN_STATE_CONNECTING:
            handle_connecting(conn, ctx, events);
            break;

        case CONN_STATE_PROXYING:
            handle_proxying(conn, ctx, events);
            break;

        default:
            break;
    }
}
