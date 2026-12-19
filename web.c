/* Optional loopback HTTP frontend. No proxy config access or shell commands. */
#include "control_client.h"
#include "web_auth.h"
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
#include <sys/wait.h>
#include <unistd.h>
#include "web_assets.h"

#define JSON "application/json; charset=utf-8"

typedef struct {
    struct sockaddr_un socket;
    web_auth_t auth;
    char origin[48];
    bool reload;
} web_t;

/* Never scan arbitrary sockets or silently pick between two instances. */
static bool discover_socket(struct sockaddr_un *addr)
{
    const char *roots[] = { getenv("XDG_RUNTIME_DIR"), getenv("HOME"), "/run", "/run" };
    const char *suffix[] = { "/trojan-c/control.sock", "/.config/trojan/control.sock",
                             "/trojan-c-client/control.sock", "/trojan-c-server/control.sock" };
    for (size_t i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
        char path[sizeof(addr->sun_path)];
        if (!roots[i] || *roots[i] != '/') {
            continue;
        }
        int n = snprintf(path, sizeof(path), "%s%s", roots[i], suffix[i]);
        struct stat st;
        if (n < 0 || (size_t)n >= sizeof(path) || lstat(path, &st) || !S_ISSOCK(st.st_mode) ||
            st.st_uid != geteuid() || (st.st_mode & 0077)) {
            continue;
        }
        if (*addr->sun_path) {
            fprintf(stderr, "trojan-web: multiple control sockets; select one with -s PATH\n");
            return false;
        }
        strcpy(addr->sun_path, path);
    }
    if (!*addr->sun_path) {
        fprintf(stderr, "trojan-web: no private control socket found; use -s PATH or trojan --web\n");
        return false;
    }
    return true;
}

static bool load_token(const char *path, web_auth_t *web)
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
    web_t *web = cls;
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
    const char *auth = header(conn, "Authorization");
    const char *secret = auth && !strncmp(auth, "Bearer ", 7) && strlen(auth + 7) == TOKEN_LEN
                         ? auth + 7 : NULL;
    bool login = !strcmp(url, "/api/login");
    if (login || !strcmp(url, "/api/logout")) {
        if (strcmp(method, "POST")) {
            return respond(conn, 405, JSON, "{\"error\":\"method\"}", false);
        }
        if (!origin) {
            return respond(conn, 403, JSON, "{\"error\":\"origin\"}", false);
        }
        char token[TOKEN_LEN + 1];
        if (!secret || !(login ? web_redeem(&web->auth, secret, token) :
                                 web_authorize(&web->auth, secret, true))) {
            return respond(conn, 401, JSON, "{\"error\":\"unauthorized\"}", false);
        }
        if (!login) {
            return respond(conn, 200, JSON, "{\"ok\":true}", false);
        }
        char body[96];
        snprintf(body, sizeof(body), "{\"token\":\"%s\"}", token);
        enum MHD_Result result = respond(conn, 200, JSON, body, false);
        OPENSSL_cleanse(token, sizeof(token));
        OPENSSL_cleanse(body, sizeof(body));
        return result;
    }
    /* Fixed routes only. Neither the socket path nor the command is user supplied. */
    const char *cmd;
    if (!strcmp(url, "/api/status")) {
        cmd = "status";
    } else if (!strcmp(url, "/api/stats")) {
        cmd = "stats";
    } else if (!strcmp(url, "/api/resources")) {
        cmd = "resources";
    } else if (!strcmp(url, "/api/performance")) {
        cmd = "performance";
    } else if (!strcmp(url, "/api/reload")) {
        cmd = "reload";
    } else {
        return respond(conn, 404, JSON, "{\"error\":\"not_found\"}", false);
    }
    bool reload = !strcmp(cmd, "reload");
    if (reload ? strcmp(method, "POST") != 0 : !get) {
        return respond(conn, 405, JSON, "{\"error\":\"method\"}", false);
    }
    if (!secret || !web_authorize(&web->auth, secret, false)) {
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
            "Usage: trojan-web [-k TOKEN_FILE] [-s SOCKET] [-p PORT] [--allow-reload] [--no-browser]\n"
            "  Loopback only (127.0.0.1:8080), read-only by default. Auto-detect a private socket.\n"
            "  Default: open a 60-second single-use link. SIGUSR1 issues a new link.\n"
            "  --no-browser  Print the one-time URL to private stdout instead.\n"
            "  -k FILE       Manual login with 64 hex characters in an owner-only file.\n");
    return status;
}

int main(int argc, char **argv)
{
    static const struct option opts[] = {
        {"socket", required_argument, NULL, 's'}, {"port", required_argument, NULL, 'p'},
        {"token-file", required_argument, NULL, 'k'}, {"allow-reload", no_argument, NULL, 'r'},
        {"no-browser", no_argument, NULL, 'n'}, {"supervised", no_argument, NULL, 1000},
        {"help", no_argument, NULL, 'h'}, {"version", no_argument, NULL, 'v'}, {0}
    };
    web_t web = { .socket.sun_family = AF_UNIX, .auth.lock = PTHREAD_MUTEX_INITIALIZER };
    const char *path = NULL, *key = NULL;
    bool no_browser = false, supervised = false;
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
            case 'n': no_browser = true; break;
            case 1000: supervised = true; break;
            case 'h': return usage(0);
            case 'v': puts("trojan-web " TROJAN_VERSION); return 0;
            default: return usage(2);
        }
    }
    if (optind != argc || (path && (*path != '/' || strlen(path) >= sizeof(web.socket.sun_path)))) {
        return usage(2);
    }
    umask(0077);
    signal(SIGPIPE, SIG_IGN);
    if (supervised) {
        struct ucred peer;
        socklen_t len = sizeof(peer);
        if (getsockopt(STDIN_FILENO, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
            prctl(PR_SET_PDEATHSIG, SIGTERM) || peer.pid != getppid() || peer.uid != geteuid() ||
            fcntl(STDIN_FILENO, F_SETFD, FD_CLOEXEC) < 0) {
            return 1;
        }
    }
    const struct rlimit no_core = {0, 0};
    if (setrlimit(RLIMIT_CORE, &no_core) || prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L)) {
        perror("trojan-web: process restrictions");
        return 1;
    }
    web.auth.temporary = !key;
    if (key && !load_token(key, &web.auth)) {
        fprintf(stderr, "trojan-web: expected a private, owner-only token file with 64 hex digits\n");
        web_auth_clear(&web.auth);
        return 1;
    }
    if (path || key) {
        strcpy(web.socket.sun_path, path ? path : DEFAULT_SOCKET);
    } else if (!discover_socket(&web.socket)) {
        web_auth_clear(&web.auth);
        return 1;
    }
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
    sigaddset(&signals, SIGUSR1);
    sigaddset(&signals, SIGCHLD);
    if (sigprocmask(SIG_BLOCK, &signals, NULL)) {
        web_auth_clear(&web.auth);
        return 1;
    }
    struct MHD_Daemon *daemon = MHD_start_daemon(MHD_USE_INTERNAL_POLLING_THREAD | MHD_USE_THREAD_PER_CONNECTION,
        port, NULL, NULL, handle, &web, MHD_OPTION_SOCK_ADDR, (struct sockaddr *)&local,
        MHD_OPTION_CONNECTION_LIMIT, 16u, MHD_OPTION_CONNECTION_TIMEOUT, 10u, MHD_OPTION_END);
    if (!daemon) {
        fprintf(stderr, "trojan-web: cannot start loopback HTTP listener\n");
        web_auth_clear(&web.auth);
        return 1;
    }
    int status = 1;
    fprintf(stderr, "trojan-web: %s/ (%s)\n", web.origin, web.reload ? "reload enabled" : "read-only");
    if (!key) {
        fprintf(stderr, "trojan-web: single-use login expires in 60s; renew with kill -USR1 %ld\n", (long)getpid());
        if (!web_issue(&web.auth, web.origin, no_browser)) {
            goto stop;
        }
    }
    if (supervised) {
        if (send(STDIN_FILENO, "1", 1, MSG_NOSIGNAL) != 1) {
            goto stop;
        }
        close(STDIN_FILENO);
    }
    for (;;) {
        struct timespec interval = { .tv_sec = 1 };
        int sig = sigtimedwait(&signals, NULL, key ? NULL : &interval);
        if (sig == SIGTERM || sig == SIGINT) {
            status = 0;
            break;
        }
        if (sig < 0 && errno != EAGAIN && errno != EINTR) {
            break;
        }
        if (sig == SIGCHLD) {
            int code;
            while (waitpid(-1, &code, WNOHANG) > 0) {
                if (!WIFEXITED(code) || WEXITSTATUS(code)) {
                    fprintf(stderr, "trojan-web: browser opener failed; try --no-browser\n");
                }
            }
        }
        if (!key && sig == SIGUSR1 && !web_issue(&web.auth, web.origin, no_browser)) {
            fprintf(stderr, "trojan-web: cannot issue login link\n");
        }
        web_expire(&web.auth);
    }
stop:
    MHD_stop_daemon(daemon);
    web_auth_clear(&web.auth);
    return status;
}
