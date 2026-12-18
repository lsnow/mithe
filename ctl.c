/* Standalone client for the local protocol. No proxy configuration or TLS keys. */
#include <errno.h>
#include <getopt.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define SJSON_IMPLEMENT
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wsign-compare"
#include "sjson.h"
#pragma GCC diagnostic pop

#define DEFAULT_SOCKET "/run/trojan-c-client/control.sock"
#define REPLY_MAX 4096

enum { CTL_OK, CTL_IO, CTL_USAGE, CTL_REJECTED };
static volatile sig_atomic_t stopped;

static void stop_watch(int sig)
{
    (void)sig;
    stopped = 1;
}

static void usage(FILE *out)
{
    fprintf(out, "Usage: trojan-ctl [options] ping|status|stats|reload\n"
            "  -s, --socket PATH     absolute Unix socket path (default " DEFAULT_SOCKET ")\n"
            "  -j, --json            print the complete JSON reply\n"
            "  -w, --watch           repeat stats until interrupted\n"
            "  -i, --interval SEC    watch interval (1-3600, default 1)\n"
            "  -t, --timeout SEC     socket operation timeout (1-60, default 5)\n"
            "  -v, --version         show tool version\n"
            "  -h, --help            show this help\n");
}

static int seconds(const char *text, int maximum)
{
    if (!*text || text[strspn(text, "0123456789")]) {
        return -1;
    }
    long value = strtol(text, NULL, 10);
    return value >= 1 && value <= maximum ? (int)value : -1;
}

/* One request per socket. In particular, never retry an ambiguous reload. */
static int exchange(const struct sockaddr_un *addr, const char *cmd, int timeout, char *buf)
{
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        perror("trojan-ctl: socket");
        return -1;
    }
    struct timeval tv = { .tv_sec = timeout };
    const char *stage = "set timeout";
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        goto fail;
    }
    stage = "connect";
    if (connect(fd, (const struct sockaddr *)addr, sizeof(*addr)) < 0) {
        goto fail;
    }
    stage = "send";
    if (send(fd, cmd, strlen(cmd), MSG_NOSIGNAL) != (ssize_t)strlen(cmd)) {
        goto fail;
    }
    stage = "receive";
    ssize_t n = recv(fd, buf, REPLY_MAX, MSG_TRUNC);
    if (n < 0) {
        goto fail;
    }
    close(fd);
    if (!n || n > REPLY_MAX || memchr(buf, 0, n)) {
        fprintf(stderr, "trojan-ctl: empty, oversized or invalid reply\n");
        return -1;
    }
    buf[n] = '\0';
    return 0;
fail:
    if (!stopped) {
        fprintf(stderr, "trojan-ctl: %s (%s): %s\n", stage, addr->sun_path,
                errno == EAGAIN ? "timeout or busy" : strerror(errno));
    }
    close(fd);
    return -1;
}

static bool token(const char *s)
{
    return *s && !s[strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+")];
}

static bool format_fields(sjson_node *data, bool stats, const char *buf, char *out, size_t size)
{
    if (!data || data->tag != SJSON_OBJECT || !sjson_first_child(data)) {
        return false;
    }
    /* sjson stores numbers as doubles. For v1's flat data object, keep the
     * original unsigned decimal spelling so text output is also exact. */
    const char *cursor = strchr(strchr(buf, '{') + 1, '{');
    sjson_node *item;
    sjson_foreach(item, data) {
        if (!token(item->key) || sjson_find_member(data, item->key) != item ||
            !cursor || !(cursor = strchr(cursor, ':'))) {
            return false;
        }
        cursor++;
        cursor += strspn(cursor, " ");
        const char *value = cursor;
        size_t len;
        if (item->tag == SJSON_NUMBER) {
            len = strspn(cursor, "0123456789");
            if (!len || !strchr(" ,}", cursor[len]) || len > 20 ||
                (len == 20 && strncmp(cursor, "18446744073709551615", 20) > 0)) {
                return false;
            }
        } else if (!stats && item->tag == SJSON_STRING && token(item->string_)) {
            value = item->string_;
            len = strlen(value);
        } else {
            return false;
        }
        int n = snprintf(out, size, "%-22s %.*s\n", item->key, (int)len, value);
        if (n < 0 || (size_t)n >= size) {
            return false;
        }
        out += n;
        size -= n;
    }
    if (stats) {
        return true;
    }
    const char *required[] = {"version", "mode", "state", "pid", "uptime_s"};
    for (size_t i = 0; i < sizeof(required) / sizeof(required[0]); i++) {
        item = sjson_find_member(data, required[i]);
        if (!item || item->tag != (i < 3 ? SJSON_STRING : SJSON_NUMBER)) {
            return false;
        }
    }
    return true;
}

static int render(const char *cmd, const char *buf, bool json, bool watch)
{
    /* v1 has only printable ASCII tokens, no escapes or nested user data. */
    unsigned objects = 0;
    for (const unsigned char *p = (const unsigned char *)buf; *p; p++) {
        if (*p < 32 || *p > 126 || *p == '\\' || *p == '[' || (*p == '{' && ++objects > 2)) {
            return CTL_IO;
        }
    }
    sjson_context *parser = sjson_create_context(0, 0, NULL);
    if (!parser) {
        return CTL_IO;
    }
    int rc = CTL_IO;
    sjson_node *root = sjson_decode(parser, buf);
    if (!root || root->tag != SJSON_OBJECT) {
        goto done;
    }
    sjson_node *version = sjson_find_member(root, "v");
    sjson_node *ok = sjson_find_member(root, "ok");
    sjson_node *data = sjson_find_member(root, "data");
    sjson_node *error = sjson_find_member(root, "error");
    if (!version || version->tag != SJSON_NUMBER || version->number_ != 1 ||
        !ok || ok->tag != SJSON_BOOL) {
        goto done;
    }
    if (!ok->bool_) {
        if (error && error->tag == SJSON_STRING && token(error->string_) &&
            sjson_child_count(root) == 3) {
            if (json) {
                puts(buf);
            } else {
                fprintf(stderr, "trojan-ctl: %s: %s\n", cmd, error->string_);
            }
            rc = CTL_REJECTED;
        }
        goto done;
    }
    char fields[REPLY_MAX * 2];
    bool ping = !strcmp(cmd, "ping");
    bool reload = !strcmp(cmd, "reload");
    if (sjson_child_count(root) != (reload ? 2 : 3) ||
        (ping && (!data || data->tag != SJSON_STRING || strcmp(data->string_, "pong"))) ||
        (!ping && !reload && !format_fields(data, !strcmp(cmd, "stats"), buf, fields, sizeof(fields)))) {
        goto done;
    }
    if (json) {
        puts(buf); /* Preserve the original 64-bit counters, not a re-encoded DOM. */
    } else if (ping || reload) {
        puts(ping ? "pong" : "reload successful");
    } else {
        if (watch) {
            printf("--- stats %ld ---\n", (long)time(NULL));
        }
        fputs(fields, stdout);
    }
    rc = CTL_OK;
done:
    sjson_destroy_context(parser);
    return rc;
}

int main(int argc, char **argv)
{
    static const struct option options[] = {
        {"socket", required_argument, NULL, 's'}, {"json", no_argument, NULL, 'j'},
        {"watch", no_argument, NULL, 'w'}, {"interval", required_argument, NULL, 'i'},
        {"timeout", required_argument, NULL, 't'}, {"version", no_argument, NULL, 'v'},
        {"help", no_argument, NULL, 'h'}, {NULL, 0, NULL, 0}
    };
    const char *path = DEFAULT_SOCKET;
    bool json = false, watch = false;
    int interval = 0, timeout = 5, opt;
    while ((opt = getopt_long(argc, argv, "s:jwi:t:vh", options, NULL)) != -1) {
        switch (opt) {
            case 's': path = optarg; break;
            case 'j': json = true; break;
            case 'w': watch = true; break;
            case 'i': interval = seconds(optarg, 3600); break;
            case 't': timeout = seconds(optarg, 60); break;
            case 'v': puts("trojan-ctl " TROJAN_VERSION); return CTL_OK;
            case 'h': usage(stdout); return CTL_OK;
            default: usage(stderr); return CTL_USAGE;
        }
    }
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    const char *cmd = argv[optind];
    if (optind + 1 != argc || path[0] != '/' || strlen(path) >= sizeof(addr.sun_path) ||
        timeout < 0 || interval < 0 || (interval && !watch) || (watch && strcmp(cmd, "stats")) ||
        (strcmp(cmd, "ping") && strcmp(cmd, "status") && strcmp(cmd, "stats") && strcmp(cmd, "reload"))) {
        usage(stderr);
        return CTL_USAGE;
    }
    strcpy(addr.sun_path, path);
    if (watch) {
        struct sigaction action = { .sa_handler = stop_watch };
        sigemptyset(&action.sa_mask);
        sigaction(SIGINT, &action, NULL);
        sigaction(SIGTERM, &action, NULL);
    }
    while (!stopped) {
        char buf[REPLY_MAX + 1];
        if (exchange(&addr, cmd, timeout, buf) < 0) {
            return stopped ? CTL_OK : CTL_IO;
        }
        int rc = render(cmd, buf, json, watch);
        if (rc == CTL_IO) {
            fprintf(stderr, "trojan-ctl: invalid or unsupported control reply\n");
        }
        if (fflush(stdout) || ferror(stdout)) {
            return CTL_IO;
        }
        if (!watch || rc || stopped) {
            return rc;
        }
        sleep(interval ? interval : 1);
    }
    return CTL_OK;
}
