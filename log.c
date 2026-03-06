#include "trojan.h"
#include <stdio.h>
#include <stdarg.h>
#include <time.h>

/* ANSI color codes */
#define COLOR_RESET   "\033[0m"
#define COLOR_GRAY    "\033[90m"
#define COLOR_GREEN   "\033[32m"
#define COLOR_YELLOW  "\033[33m"
#define COLOR_RED     "\033[31m"
#define COLOR_MAGENTA "\033[35m"

static log_level_t g_log_level = LOG_INFO;

void log_init(log_level_t level)
{
    g_log_level = level;
}

void log_msg(log_level_t level, const char *fmt, ...)
{
    if (level < g_log_level) {
        return;
    }

    const char *level_str[] = {"debug", "info", "warn", "error", "fatal"};
    const char *color_codes[] = {
        COLOR_GRAY,    /* ALL */
        COLOR_GREEN,   /* INFO */
        COLOR_YELLOW,  /* WARN */
        COLOR_RED,     /* ERROR */
        COLOR_MAGENTA  /* FATAL */
    };

    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    char time_buf[32];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);

    fprintf(stderr, "%s[%s]%s %s%s%s: ",
            COLOR_GRAY, time_buf, COLOR_RESET,
            color_codes[level], level_str[level], COLOR_RESET);

    va_list args;
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);

    fprintf(stderr, "\n");
    fflush(stderr);
}
