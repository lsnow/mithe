#include "control_client.h"
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

int control_exchange(const struct sockaddr_un *addr, const char *cmd, int timeout,
                     char buf[REPLY_MAX + 1], const char **stage)
{
    int saved;
    *stage = "socket";
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct timeval tv = { .tv_sec = timeout };
    *stage = "set timeout";
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        goto fail;
    }
    *stage = "connect";
    if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) < 0) {
        goto fail;
    }
    *stage = "send";
    if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) != (ssize_t)strlen(cmd)) {
        goto fail;
    }
    *stage = "receive";
    ssize_t n = recv(fd, buf, REPLY_MAX, MSG_TRUNC);
    if (n < 0) {
        goto fail;
    }
    close(fd);
    if (!n || n > REPLY_MAX || memchr(buf, 0, n)) {
        errno = EPROTO;
        return -1;
    }
    buf[n] = '\0';
    return 0;
fail:
    saved = errno;
    close(fd);
    errno = saved;
    return -1;
}
