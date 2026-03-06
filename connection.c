#include "trojan.h"
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

connection_t *connection_new(int fd, conn_type_t type)
{
    connection_t *conn = calloc(1, sizeof(connection_t));
    if (!conn) {
        return NULL;
    }

    conn->fd = fd;
    conn->type = type;
    conn->state = CONN_STATE_INIT;
    conn->peer_fd = -1;
    conn->peer = NULL;

    return conn;
}

void connection_free(connection_t *conn)
{
    if (!conn) {
        return;
    }

    if (conn->ssl) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
    }

    if (conn->fd >= 0) {
        close(conn->fd);
    }

    free(conn);
}

int connection_set_nonblocking(int fd)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

void connection_close(connection_t *conn, server_context_t *ctx)
{
    if (!conn) {
        return;
    }

    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->fd, NULL);

    /* Close UDP socket if present (for SOCKS5 UDP ASSOCIATE) */
    if (conn->peer_fd >= 0) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->peer_fd, NULL);
        close(conn->peer_fd);
        conn->peer_fd = -1;
    }

    if (conn->peer && conn->peer->fd >= 0) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, conn->peer->fd, NULL);
        connection_free(conn->peer);
        conn->peer = NULL;
    }

    connection_free(conn);
}

/* Create listening socket */
int create_listening_socket(const char *addr, uint16_t port, bool reuse_port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (reuse_port) {
        setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &opt, sizeof(opt));
    }

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    inet_pton(AF_INET, addr, &sin.sin_addr);

    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        close(fd);
        return -1;
    }

    if (listen(fd, DEFAULT_BACKLOG) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

/* High-performance buffer I/O functions */

int buffer_read_from_socket(buffer_t *buf, int fd)
{
    int total_read = 0;
    
    while (1) {
        if (buffer_avail_write(buf) == 0) {
            buffer_compact(buf);
            if (buffer_avail_write(buf) == 0) {
                break;
            }
        }
        
        ssize_t n = recv(fd, buffer_write_ptr(buf), buffer_avail_write(buf), 0);
        if (n > 0) {
            buffer_advance_write(buf, n);
            total_read += n;
        } else if (n == 0) {
            return -1;
        } else {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
    }
    
    return total_read;
}

int buffer_write_to_socket(buffer_t *buf, int fd)
{
    int total_written = 0;
    
    while (buffer_avail_read(buf) > 0) {
        ssize_t n = send(fd, buffer_read_ptr(buf), buffer_avail_read(buf), MSG_NOSIGNAL);
        if (n > 0) {
            buffer_advance_read(buf, n);
            total_written += n;
        } else if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
    }
    
    return total_written;
}

int buffer_read_from_ssl(buffer_t *buf, SSL *ssl)
{
    int total_read = 0;
    
    while (1) {
        if (buffer_avail_write(buf) == 0) {
            buffer_compact(buf);
            if (buffer_avail_write(buf) == 0) {
                break;
            }
        }
        
        int n = SSL_read(ssl, buffer_write_ptr(buf), (int)buffer_avail_write(buf));
        if (n > 0) {
            buffer_advance_write(buf, n);
            total_read += n;
        } else {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                break;
            }
            return -1;
        }
    }
    
    return total_read;
}

int buffer_write_to_ssl(buffer_t *buf, SSL *ssl)
{
    int total_written = 0;
    
    while (buffer_avail_read(buf) > 0) {
        int n = SSL_write(ssl, buffer_read_ptr(buf), (int)buffer_avail_read(buf));
        if (n > 0) {
            buffer_advance_read(buf, n);
            total_written += n;
        } else {
            int err = SSL_get_error(ssl, n);
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                break;
            }
            return -1;
        }
    }
    
    return total_written;
}
