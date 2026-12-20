/* Only the event loop updates these counters. No history or per-peer labels. */
#include "trojan.h"
#include <dirent.h>
#include <inttypes.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SECOND_US 1000000ULL

static uint64_t clock_us(clockid_t clock)
{
    struct timespec ts;
    if (clock_gettime(clock, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * SECOND_US + ts.tv_nsec / 1000;
}

uint64_t monotonic_us(void)
{
    return clock_us(CLOCK_MONOTONIC);
}

void latency_record(latency_t *latency, uint64_t started_us)
{
    uint64_t now = monotonic_us();
    if (!started_us || now < started_us) return;
    uint64_t elapsed = now - started_us;
    latency->count++;
    latency->total_us += elapsed;
    if (elapsed > latency->max_us) latency->max_us = elapsed;
}

void monitor_start(monitor_t *m)
{
    m->sampled_us = monotonic_us();
    m->cpu_us = clock_us(CLOCK_PROCESS_CPUTIME_ID);
}

/* The first window starts at loop startup. Subsequent windows span actual
 * demand, including pauses in polling. No timer or per-packet sampling. */
static void rates(server_context_t *ctx, uint64_t now)
{
    monitor_t *m = &ctx->monitor;
    if (now <= m->sampled_us || (m->window_us && now < m->sampled_us + SECOND_US)) return;
    uint64_t cpu = clock_us(CLOCK_PROCESS_CPUTIME_ID);
    m->window_us = now - m->sampled_us;
    double scale = (double)SECOND_US / m->window_us;
    m->cpu_bp = cpu >= m->cpu_us ? (uint64_t)((cpu - m->cpu_us) * scale / 100.0 + 0.5) : 0;
    m->accepts_milli_s = (uint64_t)((ctx->accepted - m->accepted) * scale * 1000 + 0.5);
    m->up_bps = (uint64_t)((ctx->upstream_bytes - m->up) * scale + 0.5);
    m->down_bps = (uint64_t)((ctx->downstream_bytes - m->down) * scale + 0.5);
    m->sampled_us = now;
    m->cpu_us = cpu;
    m->accepted = ctx->accepted;
    m->up = ctx->upstream_bytes;
    m->down = ctx->downstream_bytes;
}

static uint64_t open_fds(void)
{
    /* Recent Linux kernels report the count without directory enumeration. */
    struct stat st;
    if (stat("/proc/self/fd", &st) == 0 && st.st_size > 0) return st.st_size;
    DIR *dir = opendir("/proc/self/fd");
    if (!dir) return 0;
    uint64_t count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        if (entry->d_name[0] != '.') count++;
    }
    closedir(dir);
    return count ? count - 1 : 0;
}

static void resources(server_context_t *ctx, uint64_t now)
{
    monitor_t *m = &ctx->monitor;
    if (m->resources_us && now < m->resources_us + SECOND_US) return;
    m->resources_us = now;
    m->active = ctx->active_connections;
    m->rss_kib = m->virtual_kib = m->threads = 0;
    uint64_t high_water = 0;
    FILE *file = fopen("/proc/self/status", "re");
    if (file) {
        char line[256];
        while (fgets(line, sizeof(line), file)) {
            if (sscanf(line, "VmRSS: %" SCNu64, &m->rss_kib) == 1 ||
                sscanf(line, "VmHWM: %" SCNu64, &high_water) == 1 ||
                sscanf(line, "VmSize: %" SCNu64, &m->virtual_kib) == 1) continue;
            if (sscanf(line, "Threads: %" SCNu64, &m->threads) == 1) break;
        }
        fclose(file);
    }
    /* Linux RSS accounting can be approximate after reclaim. Never report a
     * peak below an earlier observation or the current resident set. */
    if (m->rss_kib > high_water) high_water = m->rss_kib;
    if (high_water > m->peak_rss_kib) m->peak_rss_kib = high_water;
    m->fds = open_fds();
    struct rlimit limit;
    m->fd_limit = getrlimit(RLIMIT_NOFILE, &limit) == 0 ? limit.rlim_cur : 0;
}

/* Basis points: 10000 = 100%. Omit unavailable values, including ratios
 * with no observations, instead of reporting a misleading zero. */
static metric_t ratio(const char *key, uint64_t value, uint64_t total)
{
    if (!total) return (metric_t){0};
    return (metric_t){key, (uint64_t)(10000.0 * value / total + 0.5)};
}

#define TIMING(key, t) \
    { key "_samples", (t).count }, \
    { (t).count ? key "_avg_us" : NULL, (t).count ? (t).total_us / (t).count : 0 }, \
    { (t).count ? key "_max_us" : NULL, (t).max_us }

int monitor_report(server_context_t *ctx, bool resource_view, char *out, size_t capacity)
{
    uint64_t now = monotonic_us();
    monitor_t *m = &ctx->monitor;
    rates(ctx, now);
    if (resource_view) {
        resources(ctx, now);
        const metric_t fields[] = {
            {"pid", getpid()}, {"sample_ms", m->resources_us / 1000}, {"window_ms", m->window_us / 1000},
            {"cpu_bp", m->cpu_bp}, {"cpu_us", m->cpu_us}, {"active", m->active},
            {m->rss_kib ? "rss_kib" : NULL, m->rss_kib},
            {m->peak_rss_kib ? "peak_rss_kib" : NULL, m->peak_rss_kib},
            {m->virtual_kib ? "virtual_kib" : NULL, m->virtual_kib},
            {m->threads ? "threads" : NULL, m->threads}, {m->fds ? "fds" : NULL, m->fds},
            {m->fd_limit ? "fd_limit" : NULL, m->fd_limit},
            {m->rss_kib && m->active ? "rss_per_active_bytes" : NULL,
             m->active ? m->rss_kib * 1024 / m->active : 0}
        };
        return format_metrics(fields, sizeof(fields) / sizeof(fields[0]), out, capacity, true);
    }
    const metric_t fields[] = {
        {"pid", getpid()}, {"sample_ms", m->sampled_us / 1000}, {"window_ms", m->window_us / 1000},
        {"tcp_active", m->tcp_active}, {"udp_active", ctx->udp_sessions},
        {ctx->driver ? "mux_connections" : NULL, m->mux_connections},
        {ctx->driver ? "mux_streams" : NULL, m->mux_streams},
        {ctx->driver ? "mux_streams_peak" : NULL, m->mux_streams_peak},
        {ctx->driver ? "mux_streams_opened" : NULL, m->mux_streams_opened},
        {ctx->driver ? "mux_streams_failed" : NULL, m->mux_streams_failed},
        {"tcp_up_bytes_s", m->up_bps}, {"tcp_down_bytes_s", m->down_bps},
        {"accepts_milli_s", m->accepts_milli_s},
        TIMING("dns", m->dns), TIMING("dns_queue", m->dns_queue),
        {"dns_lookups", m->dns_lookups}, {"dns_queries", ctx->dns_queries},
        {"dns_cache_checks", m->dns_cache_checks}, {"dns_hits", ctx->dns_hits},
        {"dns_negative_hits", ctx->dns_negative_hits}, {"dns_merged", ctx->dns_merged},
        ratio("dns_cache_hit_bp", ctx->dns_hits + ctx->dns_negative_hits, m->dns_cache_checks),
        ratio("dns_merge_bp", ctx->dns_merged, m->dns_lookups),
        {"dns_cached", ctx->dns_cached}, {"dns_cache_size", ctx->config->dns_cache_size},
        {"dns_evictions", ctx->dns_evictions}, {"dns_expired", ctx->dns_expired},
        {"dns_workers", ctx->config->dns_workers}, {"dns_running", ctx->dns_running},
        {"dns_queued", resolver_queue_depth(ctx)}, {"dns_queued_total", m->dns_queued_total},
        {"dns_waiters", ctx->dns_waiters}, {"dns_full", ctx->dns_full},
        {"dns_submit_failed", ctx->dns_submit_failed}, {"dns_failed", ctx->dns_failed},
        {"dns_timeouts", ctx->dns_timeouts},
        TIMING("dial", m->dial), {"dial_started", m->dial_started}, {"dial_active", m->dial_active},
        {"dial_timeouts", ctx->dial_timeouts},
        /* Completed dials include failures and cancellations, never live attempts. */
        ratio("dial_timeout_bp", ctx->dial_timeouts, m->dial_started - m->dial_active),
        TIMING("connect", m->connect), TIMING("tls", m->tls),
        {"connect_ipv4", ctx->connect_ipv4}, {"connect_ipv6", ctx->connect_ipv6},
        {"connect_parallel", ctx->connect_parallel}, {"connect_cancelled", ctx->connect_cancelled},
        {"connect_retries", ctx->connect_retries},
        {"connect_attempts", m->connect_attempts}, {"connect_timeouts", m->connect_timeouts},
        {"connect_failed", ctx->connect_failed},
        ratio("connect_failure_bp", ctx->connect_failed, m->connect.count + ctx->connect_failed),
        ratio("connect_timeout_bp", m->connect_timeouts, m->connect_attempts),
        ratio("tls_failure_bp", ctx->tls_failed, ctx->tls_ok + ctx->tls_failed),
        ratio("tls_resumed_bp", ctx->tls_resumed, ctx->tls_ok),
        ratio("tls_offer_hit_bp", ctx->tls_resumed, ctx->tls_offered),
        ratio("preconnect_hit_bp", ctx->preconnect.hits, ctx->preconnect.hits + ctx->preconnect.misses)
    };
    return format_metrics(fields, sizeof(fields) / sizeof(fields[0]), out, capacity, true);
}
