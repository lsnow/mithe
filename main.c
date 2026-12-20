#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <getopt.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include "trojan.h"

static server_context_t server_ctx;
static char *web_directory;

static void signal_handler(int sig)
{
    if (sig == SIGHUP) {
        server_ctx.reload_requested = 1;
        return;
    }
    if (sig == SIGUSR1) {
        server_ctx.stats_requested = 1;
        return;
    }
    server_ctx.running = server_ctx.running > 0 ? 0 : -1;
}

void config_release(config_t *cfg)
{
    if (cfg && --cfg->refs == 0) {
        tls_retire_cache(cfg);
        SSL_CTX_free(cfg->tls);
        OPENSSL_clear_free(cfg, sizeof(*cfg));
    }
}

/* Keep the configuration at a stable address: the ALPN callback borrows it. */
static config_t *load_generation(const char *path)
{
    config_t *cfg = OPENSSL_zalloc(sizeof(*cfg));
    if (!cfg || config_load(path, cfg) < 0) {
        OPENSSL_clear_free(cfg, sizeof(*cfg));
        return NULL;
    }
    cfg->refs = 1;
    cfg->tls = tls_context_new(cfg);
    OPENSSL_cleanse(cfg->ssl.key_password, sizeof(cfg->ssl.key_password));
    if (!cfg->tls) {
        config_release(cfg);
        return NULL;
    }
    return cfg;
}

int config_reload(server_context_t *ctx)
{
    config_t *old = ctx->config;
    config_t *next = load_generation(ctx->config_path);
    if (next && web_directory && !next->control_socket[0]) {
        strcpy(next->control_socket, old->control_socket);
    }
    bool workers_changed = next && next->dns_workers != old->dns_workers;
    bool mux_changed = next && next->mux.enabled != old->mux.enabled;
    if (!next || workers_changed || mux_changed || next->run_type != old->run_type || next->local_port != old->local_port ||
        strcmp(next->local_addr, old->local_addr) || next->tcp.reuse_port != old->tcp.reuse_port ||
        strcmp(next->control_socket, old->control_socket) ||
        (old->run_type == RUN_SERVER && (next->tcp.fast_open != old->tcp.fast_open ||
         (old->tcp.fast_open && next->tcp.fast_open_qlen != old->tcp.fast_open_qlen)))) {
        fprintf(stderr, "reload failed: %s; keeping previous configuration\n",
                workers_changed ? "dns_workers change requires restart" :
                mux_changed ? "mux.enabled change requires restart" :
                next ? "listener or mode change requires restart" : "invalid configuration or TLS credentials");
        config_release(next);
        ctx->reload_failed++;
        return -1;
    }
    ctx->config = next;
    ctx->ssl_ctx = next->tls;
    log_init(next->log_level);
    resolver_flush(ctx);
    tls_retire_cache(old);
    config_release(old);
    ctx->reloads++;
    fprintf(stderr, "reload successful\n");
    return 0;
}

void print_usage(const char *prog)
{
    fprintf(stderr, "Usage: %s [-htv] [-c CONFIG] [--web [--web-port PORT] [--no-browser] [--allow-reload]]\n", prog);
    fprintf(stderr, "  --web      Launch sibling trojan-web on loopback (default port 8080)\n");
    fprintf(stderr, "  --no-browser    Print a one-time login URL to stdout instead of opening it\n");
    fprintf(stderr, "  --allow-reload  Allow confirmed WebUI reloads (default: read-only)\n");
    fprintf(stderr, "  -c CONFIG  Specify config file (default: config.json)\n");
    fprintf(stderr, "  -h         Show this help\n");
    fprintf(stderr, "  -t         Test config file\n");
    fprintf(stderr, "  -v         Show version\n");
}

int main(int argc, char *argv[])
{
    const char *config_file = "config.json";
    int test_config = 0;
    int opt;
    bool web = false, no_browser = false, allow_reload = false;
    const char *port = NULL;
    char temp[] = "/tmp/trojan-web-XXXXXX";
    enum { WEB = 1000, WEB_PORT, NO_BROWSER, ALLOW_RELOAD };
    static const struct option opts[] = {
        {"help", no_argument, NULL, 'h'}, {"version", no_argument, NULL, 'v'},
        {"web", no_argument, NULL, WEB}, {"web-port", required_argument, NULL, WEB_PORT},
        {"no-browser", no_argument, NULL, NO_BROWSER}, {"allow-reload", no_argument, NULL, ALLOW_RELOAD},
        {0}
    };
    while ((opt = getopt_long(argc, argv, "c:htv", opts, NULL)) != -1) {
        switch (opt) {
            case WEB: web = true; break;
            case WEB_PORT: port = optarg; break;
            case NO_BROWSER: no_browser = true; break;
            case ALLOW_RELOAD: allow_reload = true; break;
            case 'c':
                config_file = optarg;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            case 't':
                test_config = 1;
                break;
            case 'v':
                printf("trojan %s\n", TROJAN_VERSION);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    long web_port = port ? strtol(port, NULL, 10) : 8080;
    if (optind != argc || (!web && (port || no_browser || allow_reload)) ||
        (port && port[strspn(port, "0123456789")]) || web_port < 1 || web_port > 65535) {
        print_usage(argv[0]);
        return 1;
    }

    /* Apply before loading secrets and before spawning resolver threads. */
    umask(0077);
    const struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) < 0 || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0) {
        perror("Cannot apply process restrictions");
        return 1;
    }

    int status = 1;
    server_ctx.config_path = config_file;
    server_ctx.config = load_generation(config_file);
    if (!server_ctx.config) {
        fprintf(stderr, "Failed to load configuration or TLS credentials\n");
        return 1;
    }
    server_ctx.ssl_ctx = server_ctx.config->tls;
    log_init(server_ctx.config->log_level);
    LOG_INFO("Welcome to trojan %s", TROJAN_VERSION);
    if (test_config) {
        LOG_INFO("Configuration and TLS credentials validated");
        status = 0;
        goto cleanup;
    }
    if (web) {
        signal(SIGCHLD, SIG_DFL);
        if (!server_ctx.config->control_socket[0]) {
            web_directory = mkdtemp(temp);
            if (!web_directory) {
                perror("Cannot create private WebUI directory");
                goto cleanup;
            }
            snprintf(server_ctx.config->control_socket, sizeof(server_ctx.config->control_socket),
                     "%s/control.sock", web_directory);
        }
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, signal_handler);
    signal(SIGHUP, signal_handler);

    // Initialize epoll
    if (epoll_loop_init(&server_ctx) < 0) {
        LOG_FATAL("Failed to initialize epoll");
        goto cleanup;
    }
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // Initialize client or server
    int ret;
    if (server_ctx.config->run_type == RUN_CLIENT) {
        ret = client_init(&server_ctx);
    } else {
        ret = server_init(&server_ctx);
    }

    if (ret == 0 && web) {
        ret = web_child_start(&server_ctx, port ? port : "8080", no_browser, allow_reload);
    }
    if (ret < 0) {
        LOG_FATAL("Failed to initialize");
    } else {
        LOG_INFO("Starting %s", server_ctx.config->run_type == RUN_CLIENT ? "client" : "server");
        status = epoll_loop_run(&server_ctx) == 0 ? 0 : 1;
        LOG_INFO("Shutting down...");
    }
    web_child_stop(&server_ctx);
    epoll_loop_cleanup(&server_ctx);
cleanup:
    if (web_directory && rmdir(web_directory) < 0) {
        perror("Cannot remove private WebUI directory");
    }
    config_release(server_ctx.config);
    return status;
}
