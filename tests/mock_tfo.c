/* Test-only link wrappers: drive deferred connect and option failure paths
 * without changing kernel settings or relying on cached Fast Open cookies. */
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __real_setsockopt(int fd, int level, int option, const void *value, socklen_t size);

static int deferred = -1;

int __wrap_setsockopt(int fd, int level, int option, const void *value, socklen_t size)
{
    const char *mode = getenv("TEST_TFO");
    if (mode && level == IPPROTO_TCP) {
#ifdef TCP_FASTOPEN
        if (option == TCP_FASTOPEN) {
            if (size != sizeof(int) || *(const int *)value != 7) {
                abort(); /* The configured queue length must reach the TLS listener. */
            }
            errno = ENOPROTOOPT;
            return -1;
        }
#endif
#ifdef TCP_FASTOPEN_CONNECT
        if (option == TCP_FASTOPEN_CONNECT) {
            if (!strcmp(mode, "unsupported")) {
                errno = ENOPROTOOPT;
                return -1;
            }
            deferred = fd;
            return 0;
        }
#endif
    }
    return __real_setsockopt(fd, level, option, value, size);
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    if (fd != deferred) {
        return __real_connect(fd, addr, len);
    }
    deferred = -1;
    if (!strcmp(getenv("TEST_TFO"), "connect_error")) {
        errno = EOPNOTSUPP;
        return -1;
    }
    if (!strcmp(getenv("TEST_TFO"), "write_error")) {
        return 0; /* First TLS write will fail on this unconnected socket. */
    }
    int rc = __real_connect(fd, addr, len);
    if (rc == 0 || errno != EINPROGRESS) {
        return rc;
    }
    /* Present the same successful connect result as the cookie-present path. */
    struct pollfd pfd = { .fd = fd, .events = POLLOUT };
    if (poll(&pfd, 1, 3000) != 1 || !(pfd.revents & POLLOUT)) {
        abort();
    }
    return 0;
}
