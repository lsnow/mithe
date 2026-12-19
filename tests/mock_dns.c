/* Link wrappers for the resolver test binary only. */
#include <arpa/inet.h>
#include <errno.h>
#include <sys/timerfd.h>
#include <sys/epoll.h>
#include <poll.h>
#include <netdb.h>
#include <pthread.h>
#include <stdio.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int __real_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);
int __real_connect(int, const struct sockaddr *, socklen_t);

/* For the simultaneous-success test, temporarily suppress the first
 * socket's writable edge until both loopback sockets are registered. */
int __real_epoll_ctl(int, int, int, struct epoll_event *);
static int held = -1, second = -1;
static struct epoll_event saved;

int __wrap_epoll_ctl(int epfd, int op, int fd, struct epoll_event *ev)
{
    if (op == EPOLL_CTL_ADD && fd == held) {
        saved = *ev;
        struct epoll_event quiet = *ev;
        quiet.events = EPOLLET;
        return __real_epoll_ctl(epfd, op, fd, &quiet);
    }
    int rc = __real_epoll_ctl(epfd, op, fd, ev);
    if (op == EPOLL_CTL_ADD && fd == second) {
        if (__real_epoll_ctl(epfd, EPOLL_CTL_MOD, held, &saved)) abort();
        held = second = -1;
    }
    return rc;
}

/* An unarmed timerfd never signals EPOLLOUT. Simulate pending TCP attempts
 * deterministically without relying on routes, packet loss or firewall rules. */
int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
    const char *stall = getenv("TEST_DIAL_STALL");
    bool v4 = addr->sa_family == AF_INET;
    bool v6 = addr->sa_family == AF_INET6;
    if (stall && ((v6 && (!strcmp(stall, "all") || !strcmp(stall, "v6"))) ||
                  (v4 && (!strcmp(stall, "all") || !strcmp(stall, "v4") ||
                          ((const struct sockaddr_in *)addr)->sin_addr.s_addr == htonl(0x7f000002))))) {
        int timer = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
        if (timer < 0 || dup2(timer, fd) < 0) abort();
        close(timer);
        errno = EINPROGRESS;
        return -1;
    }
    int rc = __real_connect(fd, addr, len);
    if ((v4 || v6) && stall && !strcmp(stall, "both")) {
        if (v6) held = fd;
        else second = fd;
    }
    if (v4 && getenv("TEST_DIAL_DEFER") && rc < 0 && errno == EINPROGRESS) {
        struct pollfd p = { .fd = fd, .events = POLLOUT };
        if (poll(&p, 1, 2000) != 1) abort();
        return 0;
    }
    return rc;
}
int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
int __real_pthread_join(pthread_t, void **);

int __wrap_pthread_create(pthread_t *thread, const pthread_attr_t *attr,
                          void *(*start)(void *), void *arg)
{
    static int attempts;
    const char *fail = getenv("TEST_DNS_FAIL_WORKER");
    if (fail && ++attempts == atoi(fail)) return EAGAIN;
    return __real_pthread_create(thread, attr, start, arg);
}

int __wrap_pthread_join(pthread_t thread, void **result)
{
    int rc = __real_pthread_join(thread, result);
    const char *path = getenv("TEST_DNS_JOIN_LOG");
    if (path && !rc) {
        FILE *log = fopen(path, "a");
        if (!log) abort();
        fputs("joined\n", log);
        fclose(log);
    }
    return rc;
}

int __wrap_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                       struct addrinfo **result)
{
    const char *path = getenv("TEST_DNS_LOG");
    if (!path || !host) {
        return EAI_FAIL;
    }
    FILE *log = fopen(path, "a");
    if (!log) {
        return EAI_FAIL;
    }
    fprintf(log, "%s\n", host);
    fclose(log);
    if (!strcmp(host, "dual.test") || !strcmp(host, "many.test")) {
        const char *names[] = { "::1", "::1", "127.0.0.2", "127.0.0.1" };
        struct addrinfo **tail = result;
        for (unsigned i = 0; i < 4; i++) {
            if (!strcmp(host, "dual.test") && (i == 1 || i == 2)) continue;
            int rc = __real_getaddrinfo(names[i], service, hints, tail);
            if (rc) {
                if (*result) freeaddrinfo(*result);
                return rc;
            }
            while (*tail) tail = &(*tail)->ai_next;
        }
        return 0;
    }
    if (!strcmp(host, "temporary.test")) return EAI_AGAIN;
    if (!strcmp(host, "error.test")) return EAI_FAIL;
    const char *gate = getenv("TEST_DNS_GATE");
    if (gate && (!strcmp(host, "shared.test") || !strcmp(host, "failed.test") ||
                 !strncmp(host, "blocked-", 8))) {
        /* Let the test count the exact set of waiters before completing. */
        for (int i = 0; i < 2000 && access(gate, F_OK) != 0; i++) {
            usleep(5000);
        }
        if (!strcmp(host, "failed.test")) return EAI_NONAME;
    } else if (strcmp(host, "slow.test") == 0) {
        usleep(2000000);
    } else if (strcmp(host, "retry.test") != 0 && strcmp(host, "udp.test") != 0 &&
               strncmp(host, "cached-", 7) != 0) {
        return EAI_NONAME;
    }
    int rc = __real_getaddrinfo("127.0.0.1", service, hints, result);
    if (rc || strcmp(host, "retry.test") != 0) {
        return rc;
    }
    /* The test listener binds only to 127.0.0.1. Force a refused address first. */
    struct addrinfo *first = NULL;
    rc = __real_getaddrinfo("127.0.0.2", service, hints, &first);
    if (rc) {
        freeaddrinfo(*result);
        return rc;
    }
    first->ai_next = *result;
    *result = first;
    return 0;
}
