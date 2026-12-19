#include "trojan.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/stat.h>
#include <unistd.h>

#define CONTROL_CLIENTS 16
#define CONTROL_TIMEOUT_MS 2000
#define CONTROL_REQUEST_MAX 32

struct control {
    int listener;
    int reload_fd;
    int64_t resume_ms;
    struct stat bound;
    struct {
        int fd;
        int64_t deadline;
    } clients[CONTROL_CLIENTS];
};

/* All control fds use a single epoll marker. Scan only this small fixed set,
 * once per signalled batch, never a pointer to a retired management client. */
static int watch(server_context_t *ctx, int fd)
{
    struct epoll_event ev = { .events = EPOLLIN, .data.ptr = ctx->control };
    return epoll_ctl(ctx->epoll_fd, EPOLL_CTL_ADD, fd, &ev);
}

void control_cleanup(server_context_t *ctx)
{
    struct control *ctl = ctx->control;
    if (!ctl) {
        return;
    }
    for (int i = 0; i < CONTROL_CLIENTS; i++) {
        if (ctl->clients[i].fd >= 0) {
            close(ctl->clients[i].fd);
        }
    }
    if (ctl->reload_fd >= 0) {
        close(ctl->reload_fd);
    }
    if (ctl->listener >= 0) {
        const char *path = ctx->config->control_socket;
        struct stat st;
        if (S_ISSOCK(ctl->bound.st_mode) && lstat(path, &st) == 0 &&
            st.st_dev == ctl->bound.st_dev && st.st_ino == ctl->bound.st_ino) {
            if (unlink(path) < 0) {
                LOG_WARN("Cannot remove control socket: %s", strerror(errno));
            }
        }
        close(ctl->listener);
    }
    free(ctl);
    ctx->control = NULL;
}

int control_init(server_context_t *ctx)
{
    const char *path = ctx->config->control_socket;
    if (!*path) {
        return 0;
    }
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    strcpy(addr.sun_path, path);
    char *slash = strrchr(addr.sun_path, '/');
    *slash = '\0';
    struct stat dir;
    if (stat(*addr.sun_path ? addr.sun_path : "/", &dir) < 0 || !S_ISDIR(dir.st_mode) ||
        dir.st_uid != geteuid() || (dir.st_mode & (S_IWGRP | S_IWOTH))) {
        LOG_ERROR("control_socket requires a directory owned by the service user without group/other write access");
        return -1;
    }
    *slash = '/';
    struct control *ctl = calloc(1, sizeof(*ctl));
    if (!ctl) {
        return -1;
    }
    ctx->control = ctl;
    ctl->reload_fd = -1;
    for (int i = 0; i < CONTROL_CLIENTS; i++) {
        ctl->clients[i].fd = -1;
    }
    ctl->listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (ctl->listener < 0) {
        goto fail;
    }
    /* Bind exclusively, never unlink an existing socket or regular file. */
    mode_t mask = umask(0177);
    int rc = bind(ctl->listener, (struct sockaddr *)&addr, sizeof(addr));
    umask(mask);
    if (rc < 0 || lstat(path, &ctl->bound) < 0) {
        goto fail;
    }
    /* Inherited default ACLs may override umask on Linux. */
    if (!S_ISSOCK(ctl->bound.st_mode) || ctl->bound.st_uid != geteuid() ||
        (ctl->bound.st_mode & 0777) != 0600) {
        errno = EACCES;
        goto fail;
    }
    if (listen(ctl->listener, CONTROL_CLIENTS) < 0 || watch(ctx, ctl->listener) < 0) {
        goto fail;
    }
    return 0;
fail:
    LOG_ERROR("Cannot initialize control socket: %s", strerror(errno));
    control_cleanup(ctx);
    return -1;
}

/* SOCK_SEQPACKET sends the complete response or none. Never stall the proxy
 * on a client that has disconnected or cannot receive its one reply. */
static void reply(int fd, const char *packet)
{
    if (send(fd, packet, strlen(packet), MSG_NOSIGNAL) < 0) {
        log_msg(LOG_ALL, "Control reply failed: %s", strerror(errno));
    }
    close(fd);
}

#define OK "{\"v\":1,\"ok\":true"
#define ERROR(code) "{\"v\":1,\"ok\":false,\"error\":\"" code "\"}"

void control_reload_done(server_context_t *ctx, int result)
{
    struct control *ctl = ctx->control;
    if (ctl && ctl->reload_fd >= 0) {
        reply(ctl->reload_fd, result == 0 ? OK "}" : ERROR("reload_failed"));
        ctl->reload_fd = -1;
    }
}

static void command(server_context_t *ctx, int fd, const char *cmd)
{
    char out[STATS_CAPACITY];
    if (!strcmp(cmd, "ping")) {
        reply(fd, OK ",\"data\":\"pong\"}");
    } else if (!strcmp(cmd, "status")) {
        snprintf(out, sizeof(out), OK ",\"data\":{\"version\":\"%s\",\"pid\":%ld,"
                 "\"mode\":\"%s\",\"state\":\"running\",\"uptime_s\":%lld}}", TROJAN_VERSION,
                 (long)getpid(), ctx->config->run_type == RUN_CLIENT ? "client" : "server",
                 (long long)((monotonic_ms() - ctx->started_ms) / 1000));
        reply(fd, out);
    } else if (!strcmp(cmd, "stats")) {
        reply(fd, format_stats(ctx, out, sizeof(out), true) < 0 ? ERROR("internal") : out);
    } else if (!strcmp(cmd, "resources") || !strcmp(cmd, "performance")) {
        int rc = monitor_report(ctx, !strcmp(cmd, "resources"), out, sizeof(out));
        reply(fd, rc < 0 ? ERROR("internal") : out);
    } else if (!strcmp(cmd, "reload")) {
        if (ctx->control->reload_fd >= 0) {
            reply(fd, ERROR("busy"));
        } else {
            ctx->control->reload_fd = fd;
            ctx->reload_requested = 1;
        }
    } else {
        reply(fd, ERROR("unknown_command"));
    }
}

void control_dispatch(server_context_t *ctx)
{
    struct control *ctl = ctx->control;
    int64_t now = monotonic_ms();
    bool accepting = !ctl->resume_ms;
    unsigned waiting = 0;
    for (int i = 0; i < CONTROL_CLIENTS; i++) {
        int fd = ctl->clients[i].fd;
        if (fd < 0 && accepting) {
            fd = accept4(ctl->listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (fd < 0) {
                accepting = false;
                if (errno != EAGAIN && errno != EINTR) {
                    epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, ctl->listener, NULL);
                    ctl->resume_ms = now + 1000;
                }
                continue;
            }
            struct ucred peer;
            socklen_t len = sizeof(peer);
            if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) < 0 || len != sizeof(peer) ||
                (peer.uid != geteuid() && peer.uid != 0) || watch(ctx, fd) < 0) {
                close(fd);
                continue;
            }
            ctl->clients[i].fd = fd;
            ctl->clients[i].deadline = now + CONTROL_TIMEOUT_MS;
        }
        if (fd < 0) {
            continue;
        }
        char buf[CONTROL_REQUEST_MAX + 1];
        ssize_t n = recv(fd, buf, CONTROL_REQUEST_MAX, MSG_TRUNC);
        if (n < 0 && (errno == EAGAIN || errno == EINTR)) {
            waiting++;
            continue;
        }
        ctl->clients[i].fd = -1;
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, fd, NULL);
        if (n <= 0) {
            close(fd);
        } else if (n > CONTROL_REQUEST_MAX || memchr(buf, 0, n)) {
            reply(fd, ERROR("bad_request"));
        } else {
            buf[n] = '\0';
            command(ctx, fd, buf);
        }
    }
    /* A full queue of idle clients must not make the listener spin. */
    if (waiting == CONTROL_CLIENTS && !ctl->resume_ms) {
        epoll_ctl(ctx->epoll_fd, EPOLL_CTL_DEL, ctl->listener, NULL);
        ctl->resume_ms = now + 250;
    }
}

void control_tick(server_context_t *ctx, int64_t now)
{
    struct control *ctl = ctx->control;
    for (int i = 0; i < CONTROL_CLIENTS; i++) {
        if (ctl->clients[i].fd >= 0 && now >= ctl->clients[i].deadline) {
            close(ctl->clients[i].fd);
            ctl->clients[i].fd = -1;
        }
    }
    if (ctl->resume_ms && now >= ctl->resume_ms) {
        ctl->resume_ms = watch(ctx, ctl->listener) == 0 ? 0 : now + 1000;
    }
}
