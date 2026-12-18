#ifndef CONTROL_CLIENT_H
#define CONTROL_CLIENT_H

#include <sys/un.h>

#define DEFAULT_SOCKET "/run/trojan-c-client/control.sock"
#define REPLY_MAX 4096

/* One request per socket. Never retry a reload with an ambiguous result. */
int control_exchange(const struct sockaddr_un *addr, const char *cmd, int timeout,
                     char buf[REPLY_MAX + 1], const char **stage);

#endif
