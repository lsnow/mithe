#include "trojan.h"
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static log_level_t threshold = LOG_INFO;
static bool use_color;

void log_init(log_level_t level)
{
    threshold = level;
    use_color = isatty(STDERR_FILENO) && !getenv("NO_COLOR");
}

void log_msg(log_level_t level, const char *fmt, ...)
{
    static const char *names[] = {"debug", "info", "warn", "error", "fatal"};
    static const char *colors[] = {"\033[90m", "\033[32m", "\033[33m", "\033[31m", "\033[35m"};
    if (level < threshold || level >= LOG_OFF) {
        return;
    }
    char message[2048];
    va_list args;
    va_start(args, fmt);
    int rc = vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);
    if (rc < 0) {
        return;
    }
    /* A hostname or error string must not create extra journal entries. */
    for (char *p = message; *p; p++) {
        if ((unsigned char)*p < 32 || *p == 127) {
            *p = '?';
        }
    }
    time_t now = time(NULL);
    struct tm tm_info;
    char stamp[40] = "-";
    if (localtime_r(&now, &tm_info)) {
        strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%S%z", &tm_info);
    }
    fprintf(stderr, "[%s] %s%s%s: %s\n", stamp, use_color ? colors[level] : "",
            names[level], use_color ? "\033[0m" : "", message);
}
