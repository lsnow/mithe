/* Core side of --web. Only launch our sibling program, never search PATH. */
#include "trojan.h"
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

void web_child_check(server_context_t *ctx)
{
    if (waitpid(ctx->web_pid, NULL, WNOHANG) == ctx->web_pid) {
        ctx->web_pid = 0;
        LOG_WARN("trojan-web exited; proxy remains active");
    }
}

void web_child_stop(server_context_t *ctx)
{
    pid_t pid = ctx->web_pid;
    if (pid <= 0) {
        return;
    }
    ctx->web_pid = 0;
    kill(pid, SIGTERM);
    int64_t deadline = monotonic_ms() + 5000;
    while (monotonic_ms() < deadline) {
        pid_t rc = waitpid(pid, NULL, WNOHANG);
        if (rc == pid || (rc < 0 && errno == ECHILD)) {
            return;
        }
        usleep(10000);
    }
    kill(pid, SIGKILL);
    while (waitpid(pid, NULL, 0) < 0 && errno == EINTR) {}
}

int web_child_start(server_context_t *ctx, const char *port, bool no_browser, bool reload)
{
    char exe[PATH_MAX];
    ssize_t n = readlink("/proc/self/exe", exe, sizeof(exe));
    if (n <= 0 || (size_t)n >= sizeof(exe)) {
        return -1;
    }
    exe[n] = '\0';
    char *base = strrchr(exe, '/');
    if (!base || (size_t)(base - exe) + sizeof("/trojan-web") > sizeof(exe)) {
        return -1;
    }
    strcpy(base, "/trojan-web");
    char *args[10] = { exe, "--supervised", "-s", ctx->config->control_socket, "-p", (char *)port };
    size_t count = 6;
    if (no_browser) args[count++] = "--no-browser";
    if (reload) args[count++] = "--allow-reload";

    /* Spawn after binding both listeners. Pass a private startup channel as
     * stdin; the child checks the parent's identity before arming PDEATHSIG. */
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0) {
        return -1;
    }
    posix_spawn_file_actions_t actions;
    int error = posix_spawn_file_actions_init(&actions);
    if (!error) {
        error = posix_spawn_file_actions_adddup2(&actions, pair[1], STDIN_FILENO);
        if (!error) {
            error = posix_spawn(&ctx->web_pid, exe, &actions, NULL, args, environ);
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    close(pair[1]);
    if (error) {
        ctx->web_pid = 0;
        LOG_ERROR("Cannot launch sibling trojan-web: %s (build/install with WebUI enabled)", strerror(error));
        close(pair[0]);
        return -1;
    }
    struct pollfd ready = { .fd = pair[0], .events = POLLIN };
    char ack;
    bool ok = poll(&ready, 1, 5000) > 0 && read(pair[0], &ack, 1) == 1 && ack == '1';
    close(pair[0]);
    if (!ok) {
        web_child_stop(ctx);
        LOG_ERROR("trojan-web failed to start");
        return -1;
    }
    return 0;
}
