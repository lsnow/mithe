#include "trojan.h"
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <time.h>

static udp_session_t *udp_session_new(void)
{
    udp_session_t *session = calloc(1, sizeof(udp_session_t));
    if (session) {
        session->client_fd = -1;
        session->remote_fd = -1;
        session->last_activity = time(NULL);
    }
    return session;
}

static void udp_session_free(udp_session_t *session)
{
    if (!session) return;
    
    if (session->client_fd >= 0) {
        close(session->client_fd);
    }
    if (session->remote_fd >= 0) {
        close(session->remote_fd);
    }
    if (session->ssl) {
        SSL_free(session->ssl);
    }
    
    free(session);
}

udp_relay_t *udp_relay_init(config_t *config, int epoll_fd, SSL_CTX *ssl_ctx)
{
    udp_relay_t *relay = calloc(1, sizeof(udp_relay_t));
    if (!relay) {
        return NULL;
    }
    
    relay->config = config;
    relay->epoll_fd = epoll_fd;
    relay->ssl_ctx = ssl_ctx;
    relay->sessions = NULL;
    relay->session_count = 0;
    
    return relay;
}

void udp_relay_cleanup(udp_relay_t *relay)
{
    if (!relay) return;
    
    udp_session_t *session = relay->sessions;
    while (session) {
        udp_session_t *next = session->next;
        udp_session_free(session);
        session = next;
    }
    
    free(relay);
}

static udp_session_t *find_session_by_client(udp_relay_t *relay, const struct sockaddr *addr, socklen_t addr_len)
{
    udp_session_t *session = relay->sessions;
    while (session) {
        if (session->client_addr_len == addr_len &&
            memcmp(&session->client_addr, addr, addr_len) == 0) {
            return session;
        }
        session = session->next;
    }
    return NULL;
}

/* Client mode: Start UDP session tunneled through TCP/TLS */
int udp_relay_start_session_client(udp_relay_t *relay, const struct sockaddr *client_addr, socklen_t addr_len,
                                    const char *dest_addr, uint16_t dest_port, connection_t *tcp_conn)
{
    /* In client mode, UDP is tunneled through the existing TCP connection */
    /* The tcp_conn should be in UDP relay state */
    
    /* Create UDP socket for local client communication */
    int udp_fd = socket(client_addr->sa_family, SOCK_DGRAM, 0);
    if (udp_fd < 0) {
        LOG_ERROR("Failed to create UDP socket: %s", strerror(errno));
        return -1;
    }
    
    connection_set_nonblocking(udp_fd);
    
    /* Bind to local address */
    struct sockaddr_storage local_addr;
    memset(&local_addr, 0, sizeof(local_addr));
    local_addr.ss_family = client_addr->sa_family;
    
    if (bind(udp_fd, (struct sockaddr *)&local_addr, sizeof(local_addr)) < 0) {
        LOG_ERROR("Failed to bind UDP socket: %s", strerror(errno));
        close(udp_fd);
        return -1;
    }
    
    udp_session_t *session = udp_session_new();
    if (!session) {
        close(udp_fd);
        return -1;
    }
    
    session->client_fd = udp_fd;
    memcpy(&session->client_addr, client_addr, addr_len);
    session->client_addr_len = addr_len;
    
    /* Store destination info */
    memset(&session->remote_addr, 0, sizeof(session->remote_addr));
    session->remote_addr.ss_family = AF_INET;  /* Simplified - should resolve dest_addr */
    struct sockaddr_in *sin = (struct sockaddr_in *)&session->remote_addr;
    inet_pton(AF_INET, dest_addr, &sin->sin_addr);
    sin->sin_port = htons(dest_port);
    session->remote_addr_len = sizeof(struct sockaddr_in);
    
    /* Add to linked list */
    session->next = relay->sessions;
    if (relay->sessions) {
        relay->sessions->prev = session;
    }
    relay->sessions = session;
    relay->session_count++;
    
    /* Add to epoll */
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLET;
    ev.data.ptr = session;
    epoll_ctl(relay->epoll_fd, EPOLL_CTL_ADD, udp_fd, &ev);
    
    LOG_INFO("UDP session started (client mode)");
    
    return 0;
}

/* Server mode: Start UDP session to target */
int udp_relay_start_session_server(udp_relay_t *relay, const struct sockaddr *client_addr, socklen_t addr_len)
{
    /* Check if session already exists */
    udp_session_t *existing = find_session_by_client(relay, client_addr, addr_len);
    if (existing) {
        existing->last_activity = time(NULL);
        return 0;  /* Session exists, just update activity */
    }
    
    /* Create UDP socket for client communication */
    int client_fd = socket(client_addr->sa_family, SOCK_DGRAM, 0);
    if (client_fd < 0) {
        LOG_ERROR("Failed to create UDP socket: %s", strerror(errno));
        return -1;
    }
    
    connection_set_nonblocking(client_fd);
    
    /* Create UDP socket for remote communication */
    int remote_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (remote_fd < 0) {
        LOG_ERROR("Failed to create remote UDP socket: %s", strerror(errno));
        close(client_fd);
        return -1;
    }
    
    connection_set_nonblocking(remote_fd);
    
    udp_session_t *session = udp_session_new();
    if (!session) {
        close(client_fd);
        close(remote_fd);
        return -1;
    }
    
    session->client_fd = client_fd;
    session->remote_fd = remote_fd;
    memcpy(&session->client_addr, client_addr, addr_len);
    session->client_addr_len = addr_len;
    
    /* Add to linked list */
    session->next = relay->sessions;
    if (relay->sessions) {
        relay->sessions->prev = session;
    }
    relay->sessions = session;
    relay->session_count++;
    
    /* Add client fd to epoll */
    struct epoll_event ev;
    ev.events = EPOLLIN | EPOLLET;
    ev.data.ptr = session;
    epoll_ctl(relay->epoll_fd, EPOLL_CTL_ADD, client_fd, &ev);
    
    LOG_INFO("UDP session started (server mode), total sessions: %d", relay->session_count);
    
    return 0;
}

void udp_relay_handle_packet_client(udp_relay_t *relay, udp_session_t *session)
{
    uint8_t buf[UDP_BUFFER_SIZE];
    struct sockaddr_storage src_addr;
    socklen_t src_len = sizeof(src_addr);
    
    ssize_t n = recvfrom(session->client_fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&src_addr, &src_len);
    if (n <= 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_ERROR("UDP recvfrom error: %s", strerror(errno));
        }
        return;
    }
    
    session->last_activity = time(NULL);
    
    /* Parse SOCKS5 UDP request */
    struct sockaddr_storage dest_addr;
    uint8_t *payload;
    size_t payload_len;
    
    if (udp_packet_parse(buf, n, &dest_addr, &payload, &payload_len) < 0) {
        LOG_WARN("Failed to parse UDP packet");
        return;
    }
    
    /* Build Trojan UDP packet: [Address][Payload] */
    uint8_t trojan_buf[UDP_BUFFER_SIZE];
    int trojan_len = udp_packet_build(trojan_buf, (struct sockaddr *)&dest_addr, payload, payload_len);
    if (trojan_len < 0) {
        LOG_WARN("Failed to build Trojan UDP packet");
        return;
    }
    
    /* Send through TCP connection (need to find associated TCP conn) */
    /* This is simplified - in real implementation, need to find the right TCP connection */
    LOG_INFO("UDP packet from client, dest: %s:%d, size: %zu",
             inet_ntoa(((struct sockaddr_in *)&dest_addr)->sin_addr),
             ntohs(((struct sockaddr_in *)&dest_addr)->sin_port),
             payload_len);
}

void udp_relay_handle_packet_server(udp_relay_t *relay, udp_session_t *session)
{
    uint8_t buf[UDP_BUFFER_SIZE];
    struct sockaddr_storage src_addr;
    socklen_t src_len = sizeof(src_addr);
    
    /* Receive from client side */
    ssize_t n = recvfrom(session->client_fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&src_addr, &src_len);
    if (n <= 0) {
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
            LOG_ERROR("UDP recvfrom error: %s", strerror(errno));
        }
        return;
    }
    
    session->last_activity = time(NULL);
    
    /* Parse SOCKS5 UDP request */
    struct sockaddr_storage dest_addr;
    uint8_t *payload;
    size_t payload_len;
    
    if (udp_packet_parse(buf, n, &dest_addr, &payload, &payload_len) < 0) {
        LOG_WARN("Failed to parse UDP packet");
        return;
    }
    
    /* Forward to destination */
    ssize_t sent = sendto(session->remote_fd, payload, payload_len, 0,
                          (struct sockaddr *)&dest_addr, 
                          dest_addr.ss_family == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6));
    if (sent < 0) {
        LOG_ERROR("UDP sendto error: %s", strerror(errno));
        return;
    }
    
    LOG_INFO("UDP forwarded to %s:%d, size: %zd",
              inet_ntoa(((struct sockaddr_in *)&dest_addr)->sin_addr),
              ntohs(((struct sockaddr_in *)&dest_addr)->sin_port),
              sent);
}

void udp_relay_handle_packet(udp_relay_t *relay, int fd, uint32_t events)
{
    if (!relay) return;
    
    /* Find session by fd */
    udp_session_t *session = relay->sessions;
    while (session) {
        if (session->client_fd == fd || session->remote_fd == fd) {
            break;
        }
        session = session->next;
    }
    
    if (!session) {
        LOG_WARN("UDP packet for unknown session");
        return;
    }
    
    if (relay->config->run_type == RUN_CLIENT) {
        udp_relay_handle_packet_client(relay, session);
    } else {
        udp_relay_handle_packet_server(relay, session);
    }
}

void udp_relay_cleanup_expired(udp_relay_t *relay)
{
    if (!relay) return;
    
    time_t now = time(NULL);
    udp_session_t *session = relay->sessions;
    
    while (session) {
        udp_session_t *next = session->next;
        
        if (now - session->last_activity > UDP_TIMEOUT) {
            LOG_INFO("Cleaning up expired UDP session");
            
            /* Remove from epoll */
            epoll_ctl(relay->epoll_fd, EPOLL_CTL_DEL, session->client_fd, NULL);
            
            /* Remove from linked list */
            if (session->prev) {
                session->prev->next = session->next;
            } else {
                relay->sessions = session->next;
            }
            if (session->next) {
                session->next->prev = session->prev;
            }
            
            udp_session_free(session);
            relay->session_count--;
        }
        
        session = next;
    }
}
