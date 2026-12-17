#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include "trojan.h"

static server_context_t server_ctx;

static void signal_handler(int sig)
{
    if (sig == SIGUSR1) {
        server_ctx.stats_requested = 1;
        return;
    }
    server_ctx.running = server_ctx.running > 0 ? 0 : -1;
}

void print_usage(const char *prog)
{
    fprintf(stderr, "Usage: %s [-htv] [-c CONFIG]\n", prog);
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

    while ((opt = getopt(argc, argv, "c:htv")) != -1) {
        switch (opt) {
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

    // Load config
    config_t config = {0};
    int status = 1;
    if (config_load(config_file, &config) < 0) {
        fprintf(stderr, "Failed to load config: %s\n", config_file);
        goto cleanup;
    }

    log_init(config.log_level);

    LOG_INFO("Welcome to trojan %s", TROJAN_VERSION);

    server_ctx.config = &config;
    server_ctx.ssl_ctx = tls_context_new(&config);
    OPENSSL_cleanse(config.ssl.key_password, sizeof(config.ssl.key_password));
    if (!server_ctx.ssl_ctx) {
        goto cleanup;
    }
    if (test_config) {
        LOG_INFO("Configuration and TLS credentials validated");
        status = 0;
        goto cleanup;
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGUSR1, signal_handler);

    // Initialize epoll
    if (epoll_loop_init(&server_ctx) < 0) {
        LOG_FATAL("Failed to initialize epoll");
        goto cleanup;
    }
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // Initialize client or server
    int ret;
    if (config.run_type == RUN_CLIENT) {
        ret = client_init(&server_ctx);
    } else {
        ret = server_init(&server_ctx);
    }

    if (ret < 0) {
        LOG_FATAL("Failed to initialize");
    } else {
        LOG_INFO("Starting %s", config.run_type == RUN_CLIENT ? "client" : "server");
        status = epoll_loop_run(&server_ctx) == 0 ? 0 : 1;
        LOG_INFO("Shutting down...");
    }
    epoll_loop_cleanup(&server_ctx);
cleanup:
    SSL_CTX_free(server_ctx.ssl_ctx);
    OPENSSL_cleanse(&config, sizeof(config));
    return status;
}
