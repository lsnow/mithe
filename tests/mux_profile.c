/* Link-time counters for the optional loopback profiler only. No malloc
 * interposition inside shared libraries, logging on the signal stack or
 * counters shared with DNS workers. */
#include "mux_transport.h"
#include "mux_frame.h"
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>

static volatile sig_atomic_t snapshot;
static __thread struct {
    uint64_t allocations, allocated_bytes, frees;
    uint64_t tls_reads, tls_writes, tls_bytes, data_frames, inplace_frames, updates;
    uint64_t sends, receives, waits;
} counts;

static void request_snapshot(int sig)
{
    (void)sig;
    snapshot = 1;
}

void *__real_malloc(size_t n);
void *__wrap_malloc(size_t n)
{
    void *p = __real_malloc(n);
    if (p) {
        counts.allocations++;
        counts.allocated_bytes += n;
    }
    return p;
}

void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size)
{
    void *p = __real_calloc(n, size);
    if (p) {
        counts.allocations++;
        counts.allocated_bytes += n * size;
    }
    return p;
}

void __real_free(void *p);
void __wrap_free(void *p)
{
    if (p) counts.frees++;
    __real_free(p);
}

int __real_SSL_write(SSL *ssl, const void *buf, int len);
int __wrap_SSL_write(SSL *ssl, const void *buf, int len)
{
    counts.tls_writes++;
    int n = __real_SSL_write(ssl, buf, len);
    if (n > 0) counts.tls_bytes += n;
    return n;
}

int __real_SSL_read(SSL *ssl, void *buf, int len);
int __wrap_SSL_read(SSL *ssl, void *buf, int len)
{
    counts.tls_reads++;
    return __real_SSL_read(ssl, buf, len);
}

ssize_t __real_send(int fd, const void *buf, size_t size, int flags);
ssize_t __wrap_send(int fd, const void *buf, size_t size, int flags)
{
    counts.sends++;
    return __real_send(fd, buf, size, flags);
}

ssize_t __real_recv(int fd, void *buf, size_t size, int flags);
ssize_t __wrap_recv(int fd, void *buf, size_t size, int flags)
{
    counts.receives++;
    return __real_recv(fd, buf, size, flags);
}

size_t __real_mux_frame_encode(uint8_t *dst, size_t size, const mux_frame_t *frame);
size_t __wrap_mux_frame_encode(uint8_t *dst, size_t size, const mux_frame_t *frame)
{
    size_t n = __real_mux_frame_encode(dst, size, frame);
    if (n && frame->type == MUX_DATA) {
        counts.data_frames++;
        if (frame->payload == dst + MUX_HEADER_SIZE) counts.inplace_frames++;
    }
    if (n && frame->type == MUX_WINDOW_UPDATE) counts.updates++;
    return n;
}

int __real_epoll_wait(int fd, struct epoll_event *events, int limit, int timeout);
int __wrap_epoll_wait(int fd, struct epoll_event *events, int limit, int timeout)
{
    if (snapshot) {
        snapshot = 0;
#define FIELD(name) " " #name "=%" PRIu64
        fprintf(stderr, "profile" FIELD(allocations) FIELD(allocated_bytes) FIELD(frees)
                FIELD(tls_reads) FIELD(tls_writes) FIELD(tls_bytes) FIELD(data_frames)
                FIELD(inplace_frames) FIELD(updates) FIELD(sends) FIELD(receives) FIELD(waits) "\n",
                counts.allocations, counts.allocated_bytes, counts.frees,
                counts.tls_reads, counts.tls_writes, counts.tls_bytes, counts.data_frames,
                counts.inplace_frames, counts.updates, counts.sends, counts.receives, counts.waits);
#undef FIELD
    }
    counts.waits++;
    return __real_epoll_wait(fd, events, limit, timeout);
}

int __real_config_load(const char *filename, config_t *cfg);
int __wrap_config_load(const char *filename, config_t *cfg)
{
    int rc = __real_config_load(filename, cfg);
    if (!rc && getenv("TEST_MUX_CLIENT")) cfg->mux.enabled = true;
    return rc;
}

int __real_epoll_loop_run(server_context_t *ctx);
int __wrap_epoll_loop_run(server_context_t *ctx)
{
    if ((ctx->driver != NULL) != (getenv("TEST_MUX_CLIENT") != NULL)) abort();
    signal(SIGUSR2, request_snapshot);
    return __real_epoll_loop_run(ctx);
}
