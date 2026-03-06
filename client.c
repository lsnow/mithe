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
#include "trojan.h"

#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_UDP_ASSOCIATE 0x03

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

int client_init(server_context_t *ctx)
{
    ctx->listen_fd = create_listening_socket(ctx->config->local_addr, ctx->config->local_port,
                                              ctx->config->tcp.reuse_port);
    if (ctx->listen_fd < 0) {
        LOG_ERROR("Failed to create listening socket on %s:%d: %s",
                  ctx->config->local_addr, ctx->config->local_port, strerror(errno));
        return -1;
    }

    connection_set_nonblocking(ctx->listen_fd);

    /* Create SSL context */
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    const SSL_METHOD *method = TLS_client_method();
    ctx->ssl_ctx = SSL_CTX_new(method);
    if (!ctx->ssl_ctx) {
        LOG_ERROR("Failed to create SSL context: %s", ERR_error_string(ERR_get_error(), NULL));
        return -1;
    }

    SSL_CTX_set_default_verify_paths(ctx->ssl_ctx);

    if (!ctx->config->ssl.verify) {
        SSL_CTX_set_verify(ctx->ssl_ctx, SSL_VERIFY_NONE, NULL);
    }

    if (ctx->config->ssl.cert[0]) {
        SSL_CTX_load_verify_locations(ctx->ssl_ctx, ctx->config->ssl.cert, NULL);
    }

    /* Add listen fd to epoll */
    connection_t *listener = connection_new(ctx->listen_fd, CONN_TYPE_CLIENT);
    struct epoll_event ev;
    ev.events = EPOLLIN;
    ev.data.ptr = listener;
    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, ctx->listen_fd, &ev);

    LOG_INFO("Client listening on %s:%d", ctx->config->local_addr, ctx->config->local_port);
    return 0;
}

void client_handle_accept(server_context_t *ctx)
{
    struct sockaddr_in client_addr;
    socklen_t addr_len = sizeof(client_addr);

    int client_fd = accept(ctx->listen_fd, (struct sockaddr *)&client_addr, &addr_len);
    if (client_fd < 0) {
        return;
    }

    connection_set_nonblocking(client_fd);

    connection_t *conn = connection_new(client_fd, CONN_TYPE_CLIENT);
    conn->state = CONN_STATE_SOCKS5_AUTH;

    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
    ev.data.ptr = conn;
    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, client_fd, &ev);

    LOG_INFO("New client connection from %s:%d",
             inet_ntoa(client_addr.sin_addr), ntohs(client_addr.sin_port));
}

static void handle_socks5_auth(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    char buf[256];
    ssize_t n = recv(conn->fd, buf, sizeof(buf), 0);
    if (n <= 0) {
        if (n < 0 && errno == EAGAIN) {
            return;
        }
        connection_close(conn, ctx);
        return;
    }

    /* Send no-auth method */
    uint8_t resp[] = {0x05, 0x00};
    send(conn->fd, resp, 2, MSG_NOSIGNAL);
    conn->state = CONN_STATE_SOCKS5_REQ;
}

static int handle_udp_associate(connection_t *conn, server_context_t *ctx)
{
    /* Create UDP socket */
    int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        LOG_ERROR("Failed to create UDP socket for SOCKS5 UDP ASSOCIATE: %s", strerror(errno));
        return -1;
    }

    connection_set_nonblocking(udp_fd);

    /* Bind to ephemeral port */
    struct sockaddr_in udp_addr;
    memset(&udp_addr, 0, sizeof(udp_addr));
    udp_addr.sin_family = AF_INET;
    udp_addr.sin_addr.s_addr = INADDR_ANY;
    udp_addr.sin_port = 0;

    if (bind(udp_fd, (struct sockaddr *)&udp_addr, sizeof(udp_addr)) < 0) {
        LOG_ERROR("Failed to bind UDP socket: %s", strerror(errno));
        close(udp_fd);
        return -1;
    }

    /* Get the bound address */
    socklen_t addr_len = sizeof(udp_addr);
    if (getsockname(udp_fd, (struct sockaddr *)&udp_addr, &addr_len) < 0) {
        LOG_ERROR("Failed to get UDP socket name: %s", strerror(errno));
        close(udp_fd);
        return -1;
    }

    /* Send UDP ASSOCIATE success response */
    uint8_t resp[10];
    int resp_len = socks5_build_udp_response(resp, (struct sockaddr *)&udp_addr);
    if (send(conn->fd, resp, resp_len, MSG_NOSIGNAL) < 0) {
        LOG_ERROR("Failed to send UDP ASSOCIATE response to client: %s", strerror(errno));
        close(udp_fd);
        return -1;
    }

    LOG_INFO("UDP ASSOCIATE started on %s:%d",
             inet_ntoa(udp_addr.sin_addr), ntohs(udp_addr.sin_port));

    /* Store UDP socket in the connection's peer_fd field */
    conn->peer_fd = udp_fd;

    /* Add UDP socket to epoll for reading */
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLET;
    ev.data.ptr = conn;
    if (epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, udp_fd, &ev) < 0) {
        LOG_ERROR("Failed to add UDP socket to epoll: %s", strerror(errno));
        close(udp_fd);
        return -1;
    }

    return 0;
}

static void handle_socks5_req(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    uint8_t buf[512];
    ssize_t n = recv(conn->fd, buf, sizeof(buf), 0);
    if (n <= 0) {
        if (n < 0 && errno == EAGAIN) {
            return;
        }
        connection_close(conn, ctx);
        return;
    }

    uint8_t cmd;
    size_t consumed = 0;
    if (socks5_parse_request(buf, n, conn->dest_addr, &conn->dest_port, &consumed, &cmd) < 0) {
        connection_close(conn, ctx);
        return;
    }

    if (cmd == SOCKS5_CMD_UDP_ASSOCIATE) {
        /* Handle UDP ASSOCIATE command */
        if (handle_udp_associate(conn, ctx) < 0) {
            /* Send failure response */
            uint8_t resp[10];
            int resp_len = socks5_build_response(resp, 0x01, NULL, 0);
            send(conn->fd, resp, resp_len, MSG_NOSIGNAL);
            connection_close(conn, ctx);
            return;
        }

        /* Change state to UDP mode */
        conn->state = CONN_STATE_SOCKS5_UDP;

        /* Start async connect to remote server for the control channel */
        int remote_fd = start_async_connect(ctx->config->remote_addr, ctx->config->remote_port);
        if (remote_fd < 0) {
            LOG_ERROR("Failed to start async connect to remote server %s:%d for UDP control channel: %s",
                      ctx->config->remote_addr, ctx->config->remote_port, strerror(errno));
            connection_close(conn, ctx);
            return;
        }

        connection_t *remote = connection_new(remote_fd, CONN_TYPE_CLIENT);
        remote->ssl = SSL_new(ctx->ssl_ctx);
        SSL_set_fd(remote->ssl, remote_fd);

        if (ctx->config->ssl.sni[0]) {
            SSL_set_tlsext_host_name(remote->ssl, ctx->config->ssl.sni);
        } else {
            SSL_set_tlsext_host_name(remote->ssl, ctx->config->remote_addr);
        }

        remote->state = CONN_STATE_HANDSHAKING;
        remote->peer = conn;
        conn->peer = remote;

        /* Move remaining data from SOCKS5 request to remote tx buffer */
        if ((size_t)n > consumed) {
            size_t remaining = n - consumed;
            if (remaining <= buffer_avail_write(&remote->tx_buf)) {
                memcpy(buffer_write_ptr(&remote->tx_buf), buf + consumed, remaining);
                buffer_advance_write(&remote->tx_buf, remaining);
            }
        }

        struct epoll_event ev;
        ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
        ev.data.ptr = remote;
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, remote_fd, &ev);

        remote->state = CONN_STATE_CONNECTING;
        return;
    }

    /* For CONNECT command, proceed with existing TCP proxy logic */
    /* Send success response */
    uint8_t resp[10];
    int resp_len = socks5_build_response(resp, 0, NULL, 0);
    send(conn->fd, resp, resp_len, MSG_NOSIGNAL);

    /* Start async connect to remote server */
    int remote_fd = start_async_connect(ctx->config->remote_addr, ctx->config->remote_port);
    if (remote_fd < 0) {
        LOG_ERROR("Failed to start async connect to remote server %s:%d: %s",
                  ctx->config->remote_addr, ctx->config->remote_port, strerror(errno));
        connection_close(conn, ctx);
        return;
    }

    connection_t *remote = connection_new(remote_fd, CONN_TYPE_CLIENT);
    remote->ssl = SSL_new(ctx->ssl_ctx);
    SSL_set_fd(remote->ssl, remote_fd);

    if (ctx->config->ssl.sni[0]) {
        SSL_set_tlsext_host_name(remote->ssl, ctx->config->ssl.sni);
    } else {
        SSL_set_tlsext_host_name(remote->ssl, ctx->config->remote_addr);
    }

    remote->state = CONN_STATE_HANDSHAKING;
    remote->peer = conn;
    conn->peer = remote;

    /* Move remaining data from SOCKS5 request to remote tx buffer */
    if ((size_t)n > consumed) {
        size_t remaining = n - consumed;
        if (remaining <= buffer_avail_write(&remote->tx_buf)) {
            memcpy(buffer_write_ptr(&remote->tx_buf), buf + consumed, remaining);
            buffer_advance_write(&remote->tx_buf, remaining);
        }
    }

    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLOUT | EPOLLET;
    ev.data.ptr = remote;
    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, remote_fd, &ev);

    conn->state = CONN_STATE_CONNECTING;
    remote->state = CONN_STATE_CONNECTING;
}

static void handle_udp_data(connection_t *conn, server_context_t *ctx)
{
    if (conn->peer_fd < 0 || !conn->peer) {
        return;
    }

    connection_t *remote = conn->peer;
    uint8_t udp_buf[UDP_BUFFER_SIZE];
    struct sockaddr_storage client_addr;
    socklen_t addr_len = sizeof(client_addr);

    /* Receive UDP packet from client */
    ssize_t n = recvfrom(conn->peer_fd, udp_buf, sizeof(udp_buf), 0,
                         (struct sockaddr *)&client_addr, &addr_len);
    if (n <= 0) {
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_ERROR("UDP recvfrom failed: %s", strerror(errno));
        }
        return;
    }

    /* Parse SOCKS5 UDP header to get destination */
    struct sockaddr_storage dest_addr;
    uint8_t *payload;
    size_t payload_len;
    
    if (udp_packet_parse(udp_buf, n, &dest_addr, &payload, &payload_len) < 0) {
        LOG_ERROR("Failed to parse SOCKS5 UDP packet from client, packet size: %zd bytes", n);
        return;
    }

    /* Build Trojan UDP header with destination */
    uint8_t trojan_header[512];
    int header_len = trojan_build_header(trojan_header, ctx->config->password,
                                         (char *)inet_ntoa(((struct sockaddr_in *)&dest_addr)->sin_addr),
                                         ntohs(((struct sockaddr_in *)&dest_addr)->sin_port));
    if (header_len < 0) {
        LOG_ERROR("Failed to build Trojan header for UDP to %s:%d",
                  inet_ntoa(((struct sockaddr_in *)&dest_addr)->sin_addr),
                  ntohs(((struct sockaddr_in *)&dest_addr)->sin_port));
        return;
    }

    /* Check if we have enough space in remote's tx_buf */
    size_t total_len = header_len + 2 + payload_len; /* header + 0x0D0A + payload */
    if (total_len > buffer_avail_write(&remote->tx_buf)) {
        LOG_WARN("Remote tx buffer full, dropping UDP packet");
        return;
    }

    /* Send Trojan header */
    memcpy(buffer_write_ptr(&remote->tx_buf), trojan_header, header_len);
    buffer_advance_write(&remote->tx_buf, header_len);

    /* Send CRLF separator */
    uint8_t crlf[] = {0x0D, 0x0A};
    memcpy(buffer_write_ptr(&remote->tx_buf), crlf, 2);
    buffer_advance_write(&remote->tx_buf, 2);

    /* Send UDP payload */
    memcpy(buffer_write_ptr(&remote->tx_buf), payload, payload_len);
    buffer_advance_write(&remote->tx_buf, payload_len);

    /* Try to send immediately via SSL */
    if (remote->ssl && remote->state == CONN_STATE_PROXYING) {
        buffer_write_to_ssl(&remote->tx_buf, remote->ssl);
    }
}

static void handle_udp_response(connection_t *conn, server_context_t *ctx)
{
    if (!conn->peer || conn->peer_fd < 0) {
        return;
    }

    connection_t *udp_conn = conn->peer;
    if (udp_conn->state != CONN_STATE_SOCKS5_UDP) {
        return;
    }

    /* Read from SSL to rx_buf */
    int n = buffer_read_from_ssl(&conn->rx_buf, conn->ssl);
    if (n < 0) {
        connection_close(conn, ctx);
        return;
    }

    /* Process UDP packets from the buffer */
    while (buffer_avail_read(&conn->rx_buf) > 0) {
        /* Each UDP packet from server is: [destination][CRLF][payload] */
        /* For simplicity, we look for CRLF and assume rest is payload */
        uint8_t *data = buffer_read_ptr(&conn->rx_buf);
        size_t avail = buffer_avail_read(&conn->rx_buf);

        /* Find CRLF separator */
        size_t i;
        for (i = 0; i < avail - 1; i++) {
            if (data[i] == 0x0D && data[i + 1] == 0x0A) {
                break;
            }
        }

        if (i >= avail - 1) {
            /* No complete packet yet, need more data */
            break;
        }

        /* Extract payload (everything after CRLF) */
        uint8_t *payload = data + i + 2;
        size_t payload_len = avail - i - 2;

        /* For now, we need to parse the SOCKS5 UDP header format to get the actual payload */
        /* The server wraps UDP packets in SOCKS5 UDP header format */
        if (payload_len > 0) {
            /* Wrap the payload in SOCKS5 UDP header and send to client */
            uint8_t udp_packet[UDP_BUFFER_SIZE];
            
            /* Build SOCKS5 UDP header pointing to the original destination */
            /* For response, destination is the address from the SOCKS5 UDP header */
            struct sockaddr_in client_addr;
            memset(&client_addr, 0, sizeof(client_addr));
            client_addr.sin_family = AF_INET;
            client_addr.sin_addr.s_addr = inet_addr("0.0.0.0");
            client_addr.sin_port = 0;

            int header_len = udp_packet_build(udp_packet, (struct sockaddr *)&client_addr, payload, payload_len);
            if (header_len > 0) {
                /* Send to UDP client via the UDP socket */
                /* We need to track client addresses - for now send to last known client */
                struct sockaddr_in dest;
                memset(&dest, 0, sizeof(dest));
                dest.sin_family = AF_INET;
                dest.sin_addr.s_addr = inet_addr("127.0.0.1");
                dest.sin_port = 0;
                
                /* Actually, we should track the client address from incoming UDP packets */
                /* For now, this is a simplified implementation */
                sendto(udp_conn->peer_fd, udp_packet, header_len, 0,
                       (struct sockaddr *)&dest, sizeof(dest));
            }
        }

        /* Advance read position past this packet */
        buffer_advance_read(&conn->rx_buf, i + 2 + payload_len);
    }

    if (buffer_avail_read(&conn->rx_buf) == 0) {
        buffer_compact(&conn->rx_buf);
    }
}

static void handle_udp_proxying(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (!conn->peer) {
        connection_close(conn, ctx);
        return;
    }

    connection_t *remote = conn->peer;

    /* Handle UDP data from client */
    if ((events & EPOLLIN) && conn->peer_fd >= 0) {
        /* Check if the event is for UDP socket */
        /* This is called when TCP socket has data, not UDP */
        /* UDP data is handled separately in client_handle_connection */
    }

    /* Handle data from remote (server) via TCP/TLS tunnel */
    if (events & EPOLLIN) {
        /* Read UDP packets wrapped in Trojan protocol from remote */
        int n = buffer_read_from_ssl(&remote->rx_buf, remote->ssl);
        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }

        /* Process and forward to UDP client */
        if (n > 0) {
            handle_udp_response(remote, ctx);
        }
    }

    /* Write to remote */
    if ((events & EPOLLOUT) && buffer_avail_read(&remote->tx_buf) > 0) {
        int n = buffer_write_to_ssl(&remote->tx_buf, remote->ssl);
        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }
    }

    /* Keep trying to write any remaining data */
    if (buffer_avail_read(&remote->tx_buf) > 0) {
        int n = buffer_write_to_ssl(&remote->tx_buf, remote->ssl);
        if (n < 0) {
            connection_close(conn, ctx);
            return;
        }
    }
}

static void handle_connecting(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (events & EPOLLOUT) {
        int err = check_async_connect(conn->fd);
        if (err != 0) {
            LOG_ERROR("Async connect to %s:%d failed: %s",
                      ctx->config->remote_addr, ctx->config->remote_port, strerror(err));
            connection_close(conn, ctx);
            return;
        }

        /* Connection established - start SSL handshake */
        conn->state = CONN_STATE_HANDSHAKING;
    }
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

    /* Check if this is UDP or TCP */
    if (conn->peer && conn->peer->state == CONN_STATE_SOCKS5_UDP) {
        /* For UDP, send Trojan header for UDP ASSOCIATE */
        uint8_t header[512];
        /* Use the destination from the UDP ASSOCIATE request */
        int header_len = trojan_build_header(header, ctx->config->password,
                                              conn->peer->dest_addr, conn->peer->dest_port);

        if ((size_t)header_len <= buffer_avail_write(&conn->tx_buf)) {
            memcpy(buffer_write_ptr(&conn->tx_buf), header, header_len);
            buffer_advance_write(&conn->tx_buf, header_len);
        }

        conn->state = CONN_STATE_PROXYING;
        /* UDP connection stays in SOCKS5_UDP state */
    } else {
        /* For TCP, send Trojan header with destination */
        uint8_t header[512];
        int header_len = trojan_build_header(header, ctx->config->password,
                                              conn->peer->dest_addr, conn->peer->dest_port);

        if ((size_t)header_len <= buffer_avail_write(&conn->tx_buf)) {
            memcpy(buffer_write_ptr(&conn->tx_buf), header, header_len);
            buffer_advance_write(&conn->tx_buf, header_len);
        }

        conn->state = CONN_STATE_PROXYING;
        if (conn->peer) {
            conn->peer->state = CONN_STATE_PROXYING;
        }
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

void client_handle_connection(connection_t *conn, server_context_t *ctx, uint32_t events)
{
    if (events & EPOLLERR || events & EPOLLHUP) {
        connection_close(conn, ctx);
        return;
    }

    /* Check if this event is for a UDP socket (stored in peer_fd) */
    /* For UDP ASSOCIATE, we need to handle both TCP (control) and UDP (data) sockets */
    if (conn->state == CONN_STATE_SOCKS5_UDP && conn->peer_fd >= 0 && (events & EPOLLIN)) {
        /* Check if UDP socket has data available */
        handle_udp_data(conn, ctx);
    }

    switch (conn->state) {
        case CONN_STATE_SOCKS5_AUTH:
            handle_socks5_auth(conn, ctx, events);
            break;

        case CONN_STATE_SOCKS5_REQ:
            handle_socks5_req(conn, ctx, events);
            break;

        case CONN_STATE_SOCKS5_UDP:
            handle_udp_proxying(conn, ctx, events);
            break;

        case CONN_STATE_CONNECTING:
            handle_connecting(conn, ctx, events);
            break;

        case CONN_STATE_HANDSHAKING:
            handle_handshaking(conn, ctx, events);
            break;

        case CONN_STATE_PROXYING:
            handle_proxying(conn, ctx, events);
            break;

        default:
            break;
    }

    /* Handle proxy data for connections in proxying state */
    if (conn->state == CONN_STATE_PROXYING) {
        handle_proxying(conn, ctx, events);
    }
}
