#ifndef WEB_AUTH_H
#define WEB_AUTH_H

#include <pthread.h>
#include <stdbool.h>
#include <time.h>

#define TOKEN_LEN 64

typedef struct {
    pthread_mutex_t lock;
    bool temporary;
    char token[TOKEN_LEN + 2];
    char ticket[TOKEN_LEN + 1];
    time_t deadline;
    char directory[64];
} web_auth_t;

bool web_issue(web_auth_t *auth, const char *origin, bool no_browser);
bool web_redeem(web_auth_t *auth, const char *ticket, char token[TOKEN_LEN + 1]);
bool web_authorize(web_auth_t *auth, const char *token, bool logout);
void web_expire(web_auth_t *auth);
void web_auth_clear(web_auth_t *auth);

#endif
