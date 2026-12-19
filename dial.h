#ifndef DIAL_H
#define DIAL_H

#include "trojan.h"

#define DNS_ADDRESSES 16

typedef struct {
    unsigned count;
    struct sockaddr_storage addr[DNS_ADDRESSES];
} addresses_t;

/* Event-loop only. Each TCP or UDP waiter owns its port, deadline and
 * eventual address list. No connection pointers cross the worker socket. */
struct dial {
    connection_t *owner;
    struct dial *waiting_next, **waiting_link;
    int64_t dns_deadline;
    uint64_t started_us;
    char host[256];
    addresses_t addresses;
    unsigned next;
    uint16_t port;
    connection_t *attempt[2];
    struct dial *timer_prev, *timer_next;
    int64_t wake_ms;
};

void race_launch(server_context_t *ctx, struct dial *d);
void race_cancel(server_context_t *ctx, struct dial *d);
/* 1: watching, 0: address failed, -1: owner closed. */
int dial_attempt(server_context_t *ctx, connection_t *conn, struct dial *d, bool plain);

/* 1: numeric/cache hit, 0: waiting, -1: failed. */
int resolver_lookup(server_context_t *ctx, connection_t *conn, const char *host, uint16_t port);

#endif
