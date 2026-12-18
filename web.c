/* Optional loopback HTTP frontend. No proxy config access or shell commands. */
#include "control_client.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <microhttpd.h>
#include <openssl/crypto.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>
#include "web_assets.h"

#define TOKEN_LEN 64
#define JSON "application/json; charset=utf-8"

typedef struct {
    struct sockaddr_un socket;
    char token[TOKEN_LEN + 2];
    char origin[48];
    bool reload;
} web_t;

static bool load_token(const char *path, web_t *web)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        return false;
    }
    struct stat st;
    bool valid = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                 !(st.st_mode & 0077) && (st.st_size == TOKEN_LEN || st.st_size == TOKEN_LEN + 1) &&
                 read(fd, web->token, sizeof(web->token)) == st.st_size &&
                 (st.st_size == TOKEN_LEN || web->token[TOKEN_LEN] == '\n') &&
                 strspn(web->token, "0123456789abcdefABCDEF") == TOKEN_LEN;
    close(fd);
    return valid;
}

static enum MHD_Result respond(struct MHD_Connection *conn, unsigned code, const char *type,
                               const char *body, bool reload)
{
    struct MHD_Response *res = MHD_create_response_from_buffer(strlen(body), (void *)body,
                                                               MHD_RESPMEM_MUST_COPY);
    if (!res) {
        return MHD_NO;
    }
    const char *csp = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                      "frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
    enum MHD_Result result = MHD_NO;
    if (MHD_add_response_header(res, "Content-Type", type) &&
        MHD_add_response_header(res, "Cache-Control", "no-store") &&
        MHD_add_response_header(res, "Content-Security-Policy", csp) &&
        MHD_add_response_header(res, "X-Content-Type-Options", "nosniff") &&
        MHD_add_response_header(res, "Referrer-Policy", "no-referrer") &&
        MHD_add_response_header(res, "Cross-Origin-Resource-Policy", "same-origin") &&
        (!reload || MHD_add_response_header(res, "X-Reload-Allowed", "1"))) {
        result = MHD_queue_response(conn, code, res);
    }
    MHD_destroy_response(res);
    return result;
}

static const char *header(struct MHD_Connection *conn, const char *key)
{
    return MHD_lookup_connection_value(conn, MHD_HEADER_KIND, key);
}

static enum MHD_Result handle(void *cls, struct MHD_Connection *conn, const char *url,
                              const char *method, const char *version, const char *upload,
                              size_t *size, void **req)
{
    (void)version;
    (void)upload;
    (void)size;
    (void)req;
    const web_t *web = cls;
    const char *host = header(conn, "Host");
    const char *origin = header(conn, "Origin");
    const char *length = header(conn, "Content-Length");
    if (!host || strcmp(host, web->origin + strlen("http://")) ||
        (origin && strcmp(origin, web->origin))) {
        return respond(conn, 403, JSON, "{\"error\":\"origin\"}", false);
    }
    if (!url || (length && strcmp(length, "0")) || header(conn, "Transfer-Encoding") ||
        MHD_get_connection_values(conn, MHD_GET_ARGUMENT_KIND, NULL, NULL) > 0) {
        return respond(conn, 400, JSON, "{\"error\":\"bad_request\"}", false);
    }
    bool get = !strcmp(method, "GET");
    if (get && !strcmp(url, "/")) {
        return respond(conn, 200, "text/html; charset=utf-8", index_html, false);
    }
    if (get && !strcmp(url, "/app.js")) {
        return respond(conn, 200, "text/javascript; charset=utf-8", app_js, false);
    }
    if (get && !strcmp(url, "/style.css")) {
        return respond(conn, 200, "text/css; charset=utf-8", style_css, false);
    }
    /* Fixed routes only. Neither the socket path nor the command is user supplied. */
    const char *cmd;
    if (!strcmp(url, "/api/status")) {
        cmd = "status";
    } else if (!strcmp(url, "/api/stats")) {
        cmd = "stats";
    } else if (!strcmp(url, "/api/reload")) {
        cmd = "reload";
    } else {
        return respond(conn, 404, JSON, "{\"error\":\"not_found\"}", false);
    }
    bool reload = !strcmp(cmd, "reload");
    if (reload ? strcmp(method, "POST") != 0 : !get) {
        return respond(conn, 405, JSON, "{\"error\":\"method\"}", false);
    }
    const char *auth = header(conn, "Authorization");
    if (!auth || strncmp(auth, "Bearer ", 7) || strlen(auth + 7) != TOKEN_LEN ||
        CRYPTO_memcmp(auth + 7, web->token, TOKEN_LEN)) {
        return respond(conn, 401, JSON, "{\"error\":\"unauthorized\"}", false);
    }
    if (reload && (!web->reload || !origin)) {
        return respond(conn, 403, JSON, "{\"error\":\"forbidden\"}", false);
    }
    char buf[REPLY_MAX + 1];
    const char *stage;
    if (control_exchange(&web->socket, cmd, 3, buf, &stage) < 0) {
        return respond(conn, 502, JSON, "{\"error\":\"control_unavailable\"}", false);
    }
    return respond(conn, 200, JSON, buf, web->reload);
}

static int usage(int status)
{
    fprintf(status ? stderr : stdout,
            "Usage: trojan-web -k TOKEN_FILE [-s SOCKET] [-p PORT] [--allow-reload]\n"
            "  Listens only on 127.0.0.1 (default port 8080), read-only by default.\n"
            "  Token: 64 hex characters, owner-only file. Default socket: " DEFAULT_SOCKET "\n");
    return status;
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        {"socket", required_argument, NULL, 's'}, {"port", required_argument, NULL, 'p'},
        {"token-file", required_argument, NULL, 'k'}, {"allow-reload", no_argument, NULL, 'r'},
        {"help", no_argument, NULL, 'h'}, {"version", no_argument, NULL, 'v'}, {0}
    };
    web_t web = { .socket.sun_family = AF_UNIX };
    const char *path = DEFAULT_SOCKET, *key = NULL;
    long port = 8080;
    int opt;
    while ((opt = getopt_long(argc, argv, "s:p:k:rhv", opts, NULL)) != -1) {
        switch (opt) {
            case 's': path = optarg; break;
            case 'p':
                port = strtol(optarg, NULL, 10);
                if (optarg[strspn(optarg, "0123456789")] || port < 1 || port > 65535) {
                    return usage(2);
                }
                break;
            case 'k': key = optarg; break;
            case 'r': web.reload = true; break;
            case 'h': return usage(0);
            case 'v': puts("trojan-web " TROJAN_VERSION); return 0;
            default: return usage(2);
        }
    }
    if (optind != argc || !key || *path != '/' || strlen(path) >= sizeof(web.socket.sun_path)) {
        return usage(2);
    }
    const struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L)) {
        perror("trojan-web: process restrictions");
        return 1;
    }
    if (!load_token(key, &web)) {
        fprintf(stderr, "trojan-web: expected a private, owner-only token file with 64 hex digits\n");
        OPENSSL_cleanse(web.token, sizeof(web.token));
        return 1;
    }
    strcpy(web.socket.sun_path, path);
    if (port == 80) {
        strcpy(web.origin, "http://127.0.0.1");
    } else {
        snprintf(web.origin, sizeof(web.origin), "http://127.0.0.1:%ld", port);
    }
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons(port),
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &signals, NULL)) {
        return 1;
    }
    struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_THREAD_PER_CONNECTION,
        port, NULL, NULL, handle, &web, MHD_OPTION_SOCK_ADDR, (struct sockaddr *)&local,
        MHD_OPTION_CONNECTION_LIMIT, 16u, MHD_OPTION_CONNECTION_TIMEOUT, 10u, MHD_OPTION_END);
    if (!daemon) {
        fprintf(stderr, "trojan-web: cannot start loopback HTTP listener\n");
        OPENSSL_cleanse(web.token, sizeof(web.token));
        return 1;
    }
    fprintf(stderr, "trojan-web: %s/ (%s)\n", web.origin, web.reload ? "reload enabled" : "read-only");
    int sig;
    sigwait(&signals, &sig);
    MHD_stop_daemon(daemon);
    OPENSSL_cleanse(web.token, sizeof(web.token));
    return 0;
}
