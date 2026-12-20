#define SJSON_IMPLEMENT
#include <arpa/inet.h>
#include <limits.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#include "sjson.h"
#pragma GCC diagnostic pop
#include "trojan.h"

#define CONFIG_BYTES (64 * 1024)

static int invalid(const char *field)
{
    fprintf(stderr, "Invalid configuration field: %s\n", field);
    return -1;
}

static bool integer(const sjson_node *node, int low, int high)
{
    return node->tag == SJSON_NUMBER && node->number_ >= low && node->number_ <= high &&
           node->number_ == (int)node->number_;
}

static bool text(const sjson_node *node, char *dst, size_t capacity)
{
    if (node->tag != SJSON_STRING || strlen(node->string_) >= capacity) {
        return false;
    }
    strcpy(dst, node->string_);
    return true;
}

static int load_passwords(sjson_node *array, config_t *cfg)
{
    if (!array || array->tag != SJSON_ARRAY || !sjson_first_child(array)) {
        return invalid("password");
    }
    sjson_node *item;
    sjson_foreach(item, array) {
        if (item->tag != SJSON_STRING || !item->string_[0] || strlen(item->string_) > 255 ||
            cfg->password_count == MAX_PASSWORDS) {
            return invalid("password");
        }
        size_t len = strlen(item->string_);
        int rc = sha224_hash((const uint8_t *)item->string_, len,
                             cfg->password_hashes[cfg->password_count]);
        OPENSSL_cleanse(item->string_, len);
        if (rc != 0) {
            return invalid("password");
        }
        cfg->password_count++;
    }
    return 0;
}

/* Validate before conversion. The sjson convenience getters assert on wrong types. */
#define NUMBER(obj, field, low, high) \
    if (!strcmp(node->key, #field)) { \
        if (!integer(node, low, high)) return invalid(#field); \
        (obj).field = (int)node->number_; \
        continue; \
    }
#define STRING(obj, field) \
    if (!strcmp(node->key, #field)) { \
        if (!text(node, (obj).field, sizeof((obj).field))) return invalid(#field); \
        continue; \
    }
#define FLAG(obj, field) \
    if (!strcmp(node->key, #field)) { \
        if (node->tag != SJSON_BOOL) return invalid(#field); \
        (obj).field = node->bool_; \
        continue; \
    }

static int read_ssl(sjson_node *obj, config_t *cfg)
{
    if (obj->tag != SJSON_OBJECT) {
        return invalid("ssl");
    }
    sjson_node *node;
    sjson_foreach(node, obj) {
        if (sjson_find_member(obj, node->key) != node) {
            return invalid("duplicate ssl key");
        }
        if (!strcmp(node->key, "profile")) {
            if (cfg->run_type != RUN_CLIENT || node->tag != SJSON_STRING) {
                return invalid("ssl.profile");
            }
            const char *name = node->string_;
            if (!strcmp(name, "default")) {
                cfg->ssl.profile = TLS_PROFILE_DEFAULT;
            } else if (!strcmp(name, "firefox120") || !strcmp(name, "firefox")) {
                cfg->ssl.profile = TLS_PROFILE_FIREFOX120;
            } else if (!strcmp(name, "chrome120") || !strcmp(name, "chrome")) {
                cfg->ssl.profile = TLS_PROFILE_CHROME120;
            } else if (!strcmp(name, "ios14") || !strcmp(name, "ios")) {
                cfg->ssl.profile = TLS_PROFILE_IOS14;
            } else {
                return invalid("ssl.profile");
            }
            continue;
        }
        STRING(cfg->ssl, cert)
        if (!strcmp(node->key, "chain")) {
            if (cfg->run_type != RUN_SERVER || !text(node, cfg->ssl.chain, sizeof(cfg->ssl.chain))) {
                return invalid("ssl.chain");
            }
            continue;
        }
        STRING(cfg->ssl, key)
        STRING(cfg->ssl, key_password)
        STRING(cfg->ssl, cipher)
        STRING(cfg->ssl, cipher_tls13)
        STRING(cfg->ssl, sni)
        STRING(cfg->ssl, curves)
        STRING(cfg->ssl, plain_http_response)
        STRING(cfg->ssl, dhparam)
        FLAG(cfg->ssl, verify)
        FLAG(cfg->ssl, verify_hostname)
        FLAG(cfg->ssl, prefer_server_cipher)
        FLAG(cfg->ssl, reuse_session)
        FLAG(cfg->ssl, session_ticket)
        FLAG(cfg->ssl, partial_write)
        FLAG(cfg->ssl, accept_moving_write_buffer)
        NUMBER(cfg->ssl, session_timeout, 0, INT_MAX)
        if (!strcmp(node->key, "min_version")) {
            if (node->tag != SJSON_STRING) {
                return invalid("ssl.min_version");
            }
            if (!strcmp(node->string_, "1.2")) {
                cfg->ssl.min_version = TLS1_2_VERSION;
#ifdef TLS1_3_VERSION
            } else if (!strcmp(node->string_, "1.3")) {
                cfg->ssl.min_version = TLS1_3_VERSION;
#endif
            } else {
                return invalid("ssl.min_version");
            }
            continue;
        }
        if (!strcmp(node->key, "alpn") && node->tag == SJSON_ARRAY) {
            sjson_node *item;
            sjson_foreach(item, node) {
                size_t len = item->tag == SJSON_STRING ? strlen(item->string_) : 0;
                if (!len || len > 255 || cfg->ssl.alpn_len + 1 + len > sizeof(cfg->ssl.alpn)) {
                    return invalid("ssl.alpn");
                }
                if (!strcmp(item->string_, MUX_ALPN)) return invalid("ssl.alpn (reserved for mux)");
                cfg->ssl.alpn[cfg->ssl.alpn_len++] = (unsigned char)len;
                memcpy(cfg->ssl.alpn + cfg->ssl.alpn_len, item->string_, len);
                cfg->ssl.alpn_len += len;
            }
            continue;
        }
        if (!strcmp(node->key, "alpn_port_override") && node->tag == SJSON_OBJECT) {
            sjson_node *entry;
            sjson_foreach(entry, node) {
                size_t index = cfg->ssl.override_count;
                if (cfg->run_type != RUN_SERVER || index == MAX_ALPN_OVERRIDES ||
                    !entry->key[0] || strlen(entry->key) > 255 || !integer(entry, 1, 65535) ||
                    sjson_find_member(node, entry->key) != entry) {
                    return invalid("ssl.alpn_port_override");
                }
                if (!strcmp(entry->key, MUX_ALPN)) return invalid("ssl.alpn_port_override (reserved for mux)");
                strcpy(cfg->ssl.overrides[index].protocol, entry->key);
                cfg->ssl.overrides[index].port = (uint16_t)entry->number_;
                cfg->ssl.override_count++;
            }
            continue;
        }
        return invalid("unknown ssl option");
    }
    /* Apply profile defaults after parsing so explicit settings win in any order. */
    if (cfg->ssl.profile != TLS_PROFILE_DEFAULT) {
        if (!cfg->ssl.verify || !cfg->ssl.verify_hostname) {
            return invalid("ssl.profile requires verify and verify_hostname");
        }
        if (!sjson_find_member(obj, "session_ticket")) {
            cfg->ssl.session_ticket = cfg->ssl.profile != TLS_PROFILE_IOS14;
        }
        if (!sjson_find_member(obj, "alpn")) {
            static const unsigned char protocols[] = "\x02h2\x08http/1.1";
            cfg->ssl.alpn_len = sizeof(protocols) - 1;
            memcpy(cfg->ssl.alpn, protocols, cfg->ssl.alpn_len);
        }
    }
    return 0;
}

static int read_tcp(sjson_node *obj, config_t *cfg)
{
    if (obj->tag != SJSON_OBJECT) {
        return invalid("tcp");
    }
    sjson_node *node;
    sjson_foreach(node, obj) {
        if (sjson_find_member(obj, node->key) != node) {
            return invalid("duplicate tcp key");
        }
        FLAG(cfg->tcp, no_delay)
        FLAG(cfg->tcp, keep_alive)
        FLAG(cfg->tcp, reuse_port)
        FLAG(cfg->tcp, fast_open)
        NUMBER(cfg->tcp, fast_open_qlen, 0, INT_MAX)
        FLAG(cfg->tcp, prefer_ipv4)
        FLAG(cfg->tcp, happy_eyeballs)
        NUMBER(cfg->tcp, happy_eyeballs_delay, 10, 2000)
        return invalid("unknown tcp option");
    }
    return 0;
}

static int read_mux(sjson_node *obj, config_t *cfg)
{
    if (obj->tag != SJSON_OBJECT) return invalid("mux");
    bool fixed = sjson_find_member(obj, "connections") != NULL;
    bool elastic = sjson_find_member(obj, "min_connections") || sjson_find_member(obj, "max_connections");
    if ((fixed || elastic) && cfg->run_type == RUN_SERVER) return invalid("mux connection counts (client only)");
    if (fixed && elastic) return invalid("mux.connections conflicts with min_connections/max_connections");
    sjson_node *node;
    sjson_foreach(node, obj) {
        if (sjson_find_member(obj, node->key) != node) return invalid("duplicate mux key");
        FLAG(cfg->mux, enabled)
        if (!strcmp(node->key, "connections")) {
            if (!integer(node, 1, MUX_CONNECTIONS_MAX)) return invalid("mux.connections");
            cfg->mux.min_connections = 0;
            cfg->mux.max_connections = (int)node->number_;
            continue;
        }
        NUMBER(cfg->mux, min_connections, 2, MUX_CONNECTIONS_MAX)
        NUMBER(cfg->mux, max_connections, 2, MUX_CONNECTIONS_MAX)
        NUMBER(cfg->mux, max_streams, 0, INT_MAX)
        NUMBER(cfg->mux, stream_window, 0, INT_MAX)
        NUMBER(cfg->mux, connection_window, 0, INT_MAX)
        NUMBER(cfg->mux, idle_timeout, 0, INT_MAX)
        NUMBER(cfg->mux, keepalive_interval, 0, INT_MAX)
        return invalid("unknown mux option");
    }
    const char *error = mux_config_error(&cfg->mux, cfg->run_type == RUN_SERVER);
    return error ? invalid(error) : 0;
}

static int parse_config(sjson_node *root, config_t *cfg)
{
    if (!root || root->tag != SJSON_OBJECT) {
        return invalid("JSON root");
    }
    sjson_node *mode = sjson_find_member(root, "run_type");
    if (!mode || mode->tag != SJSON_STRING ||
        (strcmp(mode->string_, "client") && strcmp(mode->string_, "server"))) {
        return invalid("run_type");
    }
    bool server = !strcmp(mode->string_, "server");
    *cfg = (config_t){
        .run_type = server ? RUN_SERVER : RUN_CLIENT,
        .local_port = server ? 443 : 1080, .remote_port = 443, .target_port = 80,
        .log_level = LOG_INFO, .pool_size = 3, .preconnect_timeout = 5,
        .mux = mux_config_defaults(server),
        .dns_timeout = 5, .dns_workers = 2, .dns_cache_ttl = 60, .dns_cache_size = 256,
        .dns_negative_ttl = 5,
        .dial_timeout = 15, .connect_timeout = 10,
        .handshake_timeout = 10, .idle_timeout = 300, .udp_timeout = UDP_TIMEOUT,
        .max_connections = 4096, .max_udp_sessions = 256, .shutdown_timeout = 2,
        .ssl = { .verify = true, .verify_hostname = true, .min_version = TLS1_2_VERSION,
                 .reuse_session = true, .session_timeout = 600, .partial_write = true,
                 .accept_moving_write_buffer = true },
        .tcp = { .no_delay = true, .keep_alive = true, .fast_open_qlen = 20,
                 .happy_eyeballs = true, .happy_eyeballs_delay = 250 }
    };
    strcpy(cfg->local_addr, server ? "0.0.0.0" : "127.0.0.1");
    strcpy(cfg->target_addr, "127.0.0.1");
    sjson_node *node;
    sjson_foreach(node, root) {
        if (sjson_find_member(root, node->key) != node) {
            return invalid("duplicate key");
        }
        if (node == mode || !strcmp(node->key, "password")) {
            continue;
        }
        if (!strcmp(node->key, "mysql")) {
            /* Accept upstream example files, never silently disable requested auth. */
            sjson_node *enabled = sjson_find_member(node, "enabled");
            if (!server || !enabled || enabled->tag != SJSON_BOOL || enabled->bool_) {
                return invalid("mysql.enabled (MySQL authentication not supported)");
            }
            sjson_node *field;
            sjson_foreach(field, node) {
                if (sjson_find_member(node, field->key) != field) return invalid("duplicate mysql key");
            }
            continue;
        }
        if (!strcmp(node->key, "ssl")) {
            if (read_ssl(node, cfg)) return -1;
            continue;
        }
        if (!strcmp(node->key, "mux")) {
            if (read_mux(node, cfg)) return -1;
            continue;
        }
        if (!strcmp(node->key, "tcp")) {
            if (read_tcp(node, cfg)) return -1;
            continue;
        }
        STRING(*cfg, control_socket)
        STRING(*cfg, local_addr)
        STRING(*cfg, remote_addr)
        STRING(*cfg, target_addr)
        NUMBER(*cfg, local_port, 1, 65535)
        NUMBER(*cfg, remote_port, 1, 65535)
        NUMBER(*cfg, target_port, 1, 65535)
        NUMBER(*cfg, log_level, LOG_ALL, LOG_OFF)
        NUMBER(*cfg, dns_timeout, 0, INT_MAX)
        NUMBER(*cfg, dns_workers, 1, MAX_DNS_WORKERS)
        NUMBER(*cfg, dns_cache_ttl, 0, INT_MAX)
        NUMBER(*cfg, dns_cache_size, 0, 4096)
        NUMBER(*cfg, dns_negative_ttl, 0, 86400)
        NUMBER(*cfg, dial_timeout, 0, INT_MAX)
        NUMBER(*cfg, connect_timeout, 0, INT_MAX)
        NUMBER(*cfg, handshake_timeout, 0, INT_MAX)
        NUMBER(*cfg, idle_timeout, 0, INT_MAX)
        NUMBER(*cfg, udp_timeout, 0, INT_MAX)
        NUMBER(*cfg, shutdown_timeout, 0, INT_MAX)
        NUMBER(*cfg, stats_interval, 0, INT_MAX)
        if (!server) {
            NUMBER(*cfg, preconnect_size, 0, MAX_PRECONNECT)
            NUMBER(*cfg, preconnect_timeout, 1, 3600)
        }
        NUMBER(*cfg, max_connections, 1, INT_MAX)
        NUMBER(*cfg, max_udp_sessions, 0, INT_MAX)
        NUMBER(*cfg, pool_size, 1, MAX_POOL_SIZE)
        return invalid("unknown option");
    }
    /* Check after parsing both objects, independent of JSON key order. */
    if (!server && cfg->mux.enabled && (!cfg->ssl.verify || !cfg->ssl.verify_hostname)) {
        return invalid("mux.enabled requires ssl.verify and ssl.verify_hostname");
    }
    if (server && cfg->tcp.fast_open && !cfg->tcp.fast_open_qlen) {
        return invalid("tcp.fast_open_qlen");
    }
    if (cfg->control_socket[0] && (cfg->control_socket[0] != '/' ||
        cfg->control_socket[strlen(cfg->control_socket) - 1] == '/')) {
        return invalid("control_socket");
    }
    struct in6_addr ip;
    if (inet_pton(AF_INET, cfg->local_addr, &ip) != 1 && inet_pton(AF_INET6, cfg->local_addr, &ip) != 1) {
        return invalid("local_addr");
    }
    /* Upstream uses remote_* for the server's fallback. Explicit target_*
     * fields take precedence, independently of JSON key order. */
    if (server && !sjson_find_member(root, "target_addr") && sjson_find_member(root, "remote_addr")) {
        strcpy(cfg->target_addr, cfg->remote_addr);
    }
    if (server && !sjson_find_member(root, "target_port") && sjson_find_member(root, "remote_port")) {
        cfg->target_port = cfg->remote_port;
    }
    if (!server && !cfg->remote_addr[0]) return invalid("remote_addr");
    if (server && !cfg->target_addr[0]) return invalid("target_addr");
    if (server && (!cfg->ssl.cert[0] || !cfg->ssl.key[0])) return invalid("ssl.cert / ssl.key");
    return load_passwords(sjson_find_member(root, "password"), cfg);
}

int config_load(const char *filename, config_t *cfg)
{
    /* Inspect the opened file, not a pathname that can change during reload. */
    int fd = open(filename, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        perror("Cannot open configuration");
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || (st.st_mode & S_IWOTH)) {
        fprintf(stderr, "Configuration must be a regular file without world-write permission\n");
        close(fd);
        return -1;
    }
    FILE *fp = fdopen(fd, "rb");
    if (!fp) {
        close(fd);
        return -1;
    }
    char *buf = malloc(CONFIG_BYTES + 1);
    if (!buf) {
        fclose(fp);
        return -1;
    }
    size_t size = fread(buf, 1, CONFIG_BYTES + 1, fp);
    bool valid = !ferror(fp) && size > 0 && size <= CONFIG_BYTES && !memchr(buf, 0, size);
    fclose(fp);
    int rc = -1;
    if (valid) {
        buf[size] = '\0';
        sjson_context *ctx = sjson_create_context(0, 0, NULL);
        if (ctx) {
            rc = parse_config(sjson_decode(ctx, buf), cfg);
            sjson_destroy_context(ctx);
        }
    }
    OPENSSL_cleanse(buf, size);
    free(buf);
    return rc;
}
