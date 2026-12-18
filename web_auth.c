/* A short-lived launch ticket is never accepted as an API token. */
#include "web_auth.h"
#include <fcntl.h>
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define LOGIN_TTL 60

static time_t now(void)
{
    struct timespec ts;
    return clock_gettime(CLOCK_MONOTONIC, &ts) == 0 ? ts.tv_sec : -1;
}

static bool random_hex(char *out)
{
    static const char hex[] = "0123456789abcdef";
    unsigned char bytes[TOKEN_LEN / 2];
    if (RAND_bytes(bytes, sizeof(bytes)) != 1) {
        return false;
    }
    for (size_t i = 0; i < sizeof(bytes); i++) {
        out[i * 2] = hex[bytes[i] >> 4];
        out[i * 2 + 1] = hex[bytes[i] & 15];
    }
    out[TOKEN_LEN] = '\0';
    OPENSSL_cleanse(bytes, sizeof(bytes));
    return true;
}

/* Called with the lock held or after stopping the HTTP threads. */
static void discard(web_auth_t *auth)
{
    auth->deadline = 0;
    OPENSSL_cleanse(auth->ticket, sizeof(auth->ticket));
    if (*auth->directory) {
        char path[96];
        snprintf(path, sizeof(path), "%s/login.html", auth->directory);
        unlink(path);
        rmdir(auth->directory);
        auth->directory[0] = '\0';
    }
}

/* The opener's argv is visible to other local users. Give it only the path
 * to a private redirect file, never the login URL or session token. */
static bool open_browser(web_auth_t *auth, const char *url)
{
    strcpy(auth->directory, "/tmp/trojan-login-XXXXXX");
    if (!mkdtemp(auth->directory)) {
        auth->directory[0] = '\0';
        return false;
    }
    char path[96];
    snprintf(path, sizeof(path), "%s/login.html", auth->directory);
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0) {
        return false;
    }
    int n = dprintf(fd, "<!doctype html><meta name=referrer content=no-referrer>"
                       "<meta http-equiv=refresh content=\"0;url=%s\">", url);
    if (close(fd) || n < 0) {
        return false;
    }
    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr)) {
        return false;
    }
    sigset_t empty;
    sigemptyset(&empty);
    pid_t pid;
    char *args[] = { "xdg-open", path, NULL };
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions)) {
        posix_spawnattr_destroy(&attr);
        return false;
    }
    bool ok = !posix_spawnattr_setsigmask(&attr, &empty) &&
              !posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK) &&
              !posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) &&
              !posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0) &&
              !posix_spawn_file_actions_adddup2(&actions, STDOUT_FILENO, STDERR_FILENO) &&
              !posix_spawnp(&pid, args[0], &actions, &attr, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    posix_spawnattr_destroy(&attr);
    return ok;
}

bool web_issue(web_auth_t *auth, const char *origin, bool no_browser)
{
    char url[160];
    pthread_mutex_lock(&auth->lock);
    discard(auth);
    time_t start = now();
    bool ok = start >= 0 && random_hex(auth->ticket);
    if (ok) {
        auth->deadline = start + LOGIN_TTL;
        snprintf(url, sizeof(url), "%s/#login=%s", origin, auth->ticket);
        bool desktop = geteuid() != 0 && (getenv("DISPLAY") || getenv("WAYLAND_DISPLAY"));
        if (no_browser || !desktop || !open_browser(auth, url)) {
            /* Do not silently send a credential to a service log. */
            if (no_browser || isatty(STDOUT_FILENO)) {
                ok = printf("%s\n", url) > 0 && !fflush(stdout);
            } else {
                fprintf(stderr, "trojan-web: no desktop or terminal; use --no-browser with private stdout, or -k\n");
                ok = false;
            }
        }
    }
    OPENSSL_cleanse(url, sizeof(url));
    if (!ok) {
        discard(auth);
    }
    pthread_mutex_unlock(&auth->lock);
    return ok;
}

bool web_redeem(web_auth_t *auth, const char *ticket, char token[TOKEN_LEN + 1])
{
    pthread_mutex_lock(&auth->lock);
    time_t current = now();
    bool ok = auth->temporary && current >= 0 && current < auth->deadline &&
              !CRYPTO_memcmp(ticket, auth->ticket, TOKEN_LEN) && random_hex(token);
    if (ok) {
        discard(auth);
        memcpy(auth->token, token, TOKEN_LEN + 1);
    }
    pthread_mutex_unlock(&auth->lock);
    return ok;
}

bool web_authorize(web_auth_t *auth, const char *token, bool logout)
{
    pthread_mutex_lock(&auth->lock);
    bool ok = *auth->token && !CRYPTO_memcmp(token, auth->token, TOKEN_LEN);
    if (ok && logout && auth->temporary) {
        OPENSSL_cleanse(auth->token, sizeof(auth->token));
    }
    pthread_mutex_unlock(&auth->lock);
    return ok;
}

void web_expire(web_auth_t *auth)
{
    pthread_mutex_lock(&auth->lock);
    if (auth->deadline && now() >= auth->deadline) {
        discard(auth);
    }
    pthread_mutex_unlock(&auth->lock);
}

void web_auth_clear(web_auth_t *auth)
{
    discard(auth);
    OPENSSL_cleanse(auth->token, sizeof(auth->token));
    pthread_mutex_destroy(&auth->lock);
}
