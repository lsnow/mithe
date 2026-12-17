#define SJSON_IMPLEMENT
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#include "sjson.h"
#pragma GCC diagnostic pop
#include "trojan.h"

static void config_set_defaults(config_t *config)
{
    memset(config, 0, sizeof(config_t));
    strcpy(config->local_addr, "127.0.0.1");
    config->local_port = 1080;
    strcpy(config->remote_addr, "127.0.0.1");
    config->remote_port = 443;
    config->log_level = LOG_INFO;

    config->ssl.verify = true;
    config->ssl.verify_hostname = true;
    strcpy(config->ssl.cipher, "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:DHE-RSA-AES128-SHA:DHE-RSA-AES256-SHA:AES128-SHA:AES256-SHA:DES-CBC3-SHA");
    strcpy(config->ssl.cipher_tls13, "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384");
    config->ssl.reuse_session = true;
    config->ssl.session_ticket = false;
    config->ssl.session_timeout = 600;
    config->ssl.partial_write = true;               /* Enable by default for better performance */
    config->ssl.accept_moving_write_buffer = true;  /* Enable by default for better performance */
    
    config->pool_size = 3;  /* Default connection pool size, set to 1 to disable */

    config->tcp.no_delay = true;
    config->tcp.keep_alive = true;
    config->tcp.reuse_port = false;
    config->tcp.fast_open = false;
    config->tcp.fast_open_qlen = 20;
}

int config_load(const char *filename, config_t *config)
{
    FILE *fp = fopen(filename, "r");
    if (!fp) {
        fprintf(stderr, "Failed to open config file: %s\n", filename);
        return -1;
    }

    fseek(fp, 0, SEEK_END);
    long size = ftell(fp);
    fseek(fp, 0, SEEK_SET);

    char *buf = malloc(size + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }

    fread(buf, 1, size, fp);
    buf[size] = '\0';
    fclose(fp);

    config_set_defaults(config);

    sjson_context *ctx = sjson_create_context(0, 0, NULL);
    if (!ctx) {
        free(buf);
        return -1;
    }

    sjson_node *root = sjson_decode(ctx, buf);
    free(buf);

    if (!root) {
        sjson_destroy_context(ctx);
        return -1;
    }

    const char *run_type = sjson_get_string(root, "run_type", "");
    if (strcmp(run_type, "server") == 0) {
        config->run_type = RUN_SERVER;
        // Server defaults
        strcpy(config->local_addr, "0.0.0.0");
        config->local_port = 443;
        strcpy(config->target_addr, "127.0.0.1");
        config->target_port = 80;
    } else {
        config->run_type = RUN_CLIENT;
    }

    const char *local_addr = sjson_get_string(root, "local_addr", NULL);
    if (local_addr) strncpy(config->local_addr, local_addr, sizeof(config->local_addr) - 1);

    config->local_port = (uint16_t)sjson_get_int(root, "local_port", config->local_port);

    const char *remote_addr = sjson_get_string(root, "remote_addr", NULL);
    if (remote_addr) strncpy(config->remote_addr, remote_addr, sizeof(config->remote_addr) - 1);

    config->remote_port = (uint16_t)sjson_get_int(root, "remote_port", config->remote_port);

    const char *target_addr = sjson_get_string(root, "target_addr", NULL);
    if (target_addr) strncpy(config->target_addr, target_addr, sizeof(config->target_addr) - 1);

    config->target_port = (uint16_t)sjson_get_int(root, "target_port", config->target_port);

    config->log_level = sjson_get_int(root, "log_level", config->log_level);

    config->dns_timeout = sjson_get_int(root, "dns_timeout", 5);
    config->dns_cache_ttl = sjson_get_int(root, "dns_cache_ttl", 60);
    config->connect_timeout = sjson_get_int(root, "connect_timeout", 10);
    config->handshake_timeout = sjson_get_int(root, "handshake_timeout", 10);
    config->idle_timeout = sjson_get_int(root, "idle_timeout", 300);
    config->udp_timeout = sjson_get_int(root, "udp_timeout", UDP_TIMEOUT);
    if (config->dns_timeout < 0 || config->dns_cache_ttl < 0 || config->connect_timeout < 0 ||
        config->handshake_timeout < 0 || config->idle_timeout < 0 || config->udp_timeout < 0) {
        fprintf(stderr, "Timeouts must be non-negative seconds\n");
        sjson_destroy_context(ctx);
        return -1;
    }

    /* Connection pool config: pool_size > 1 enables connection pool */
    config->pool_size = sjson_get_int(root, "pool_size", config->pool_size);
    if (config->pool_size < 1) config->pool_size = 1;
    if (config->pool_size > MAX_POOL_SIZE) config->pool_size = MAX_POOL_SIZE;

    sjson_node *password_array = sjson_find_member(root, "password");
    if (password_array && password_array->tag == SJSON_ARRAY) {
        sjson_node *first = sjson_first_child(password_array);
        if (first && first->tag == SJSON_STRING) {
            strncpy(config->password, first->string_, sizeof(config->password) - 1);
        }
    }

    sjson_node *ssl_obj = sjson_find_member(root, "ssl");
    if (ssl_obj) {
        const char *cert = sjson_get_string(ssl_obj, "cert", NULL);
        if (cert) strncpy(config->ssl.cert, cert, sizeof(config->ssl.cert) - 1);

        const char *key = sjson_get_string(ssl_obj, "key", NULL);
        if (key) strncpy(config->ssl.key, key, sizeof(config->ssl.key) - 1);

        const char *key_password = sjson_get_string(ssl_obj, "key_password", NULL);
        if (key_password) strncpy(config->ssl.key_password, key_password, sizeof(config->ssl.key_password) - 1);

        const char *cipher = sjson_get_string(ssl_obj, "cipher", NULL);
        if (cipher) strncpy(config->ssl.cipher, cipher, sizeof(config->ssl.cipher) - 1);

        const char *cipher_tls13 = sjson_get_string(ssl_obj, "cipher_tls13", NULL);
        if (cipher_tls13) strncpy(config->ssl.cipher_tls13, cipher_tls13, sizeof(config->ssl.cipher_tls13) - 1);

        const char *sni = sjson_get_string(ssl_obj, "sni", NULL);
        if (sni) strncpy(config->ssl.sni, sni, sizeof(config->ssl.sni) - 1);

        config->ssl.verify = sjson_get_bool(ssl_obj, "verify", config->ssl.verify);
        config->ssl.verify_hostname = sjson_get_bool(ssl_obj, "verify_hostname", config->ssl.verify_hostname);
        config->ssl.reuse_session = sjson_get_bool(ssl_obj, "reuse_session", config->ssl.reuse_session);
        config->ssl.session_ticket = sjson_get_bool(ssl_obj, "session_ticket", config->ssl.session_ticket);
        config->ssl.session_timeout = sjson_get_int(ssl_obj, "session_timeout", config->ssl.session_timeout);
        config->ssl.partial_write = sjson_get_bool(ssl_obj, "partial_write", config->ssl.partial_write);
        config->ssl.accept_moving_write_buffer = sjson_get_bool(ssl_obj, "accept_moving_write_buffer", config->ssl.accept_moving_write_buffer);
    }

    sjson_node *tcp_obj = sjson_find_member(root, "tcp");
    if (tcp_obj) {
        config->tcp.no_delay = sjson_get_bool(tcp_obj, "no_delay", config->tcp.no_delay);
        config->tcp.keep_alive = sjson_get_bool(tcp_obj, "keep_alive", config->tcp.keep_alive);
        config->tcp.reuse_port = sjson_get_bool(tcp_obj, "reuse_port", config->tcp.reuse_port);
        config->tcp.fast_open = sjson_get_bool(tcp_obj, "fast_open", config->tcp.fast_open);
        config->tcp.fast_open_qlen = sjson_get_int(tcp_obj, "fast_open_qlen", config->tcp.fast_open_qlen);
    }

    sjson_destroy_context(ctx);
    return 0;
}
