#ifndef UDP_H
#define UDP_H

#include "trojan.h"

/* ATYP + domain length + domain + port, then length and CRLF. */
#define UDP_ADDR_MAX 259
#define UDP_FRAME_MAX (UDP_ADDR_MAX + 4 + UDP_BUFFER_SIZE)

typedef struct {
    const uint8_t *address;
    size_t address_len;
    const uint8_t *payload;
    size_t length;
    struct sockaddr_storage endpoint;
    char domain[256];
    uint16_t port;
} udp_packet_t;

/* 0 = complete, 1 = more stream bytes needed, -1 = invalid. */
int udp_decode(const uint8_t *data, size_t len, bool socks, udp_packet_t *packet);
size_t udp_address(uint8_t *buf, const struct sockaddr_storage *addr);
size_t udp_encode(uint8_t *out, bool socks, const udp_packet_t *packet);

int udp_start(server_context_t *ctx, connection_t *tls);
void udp_process(server_context_t *ctx, connection_t *tls);
void udp_cleanup(connection_t *tls);
int udp_lookup(server_context_t *ctx, connection_t *tls, const char *name,
               struct sockaddr_storage *result);
void udp_lookup_done(server_context_t *ctx, connection_t *tls, const struct sockaddr_storage *addr);
void udp_check_dns(server_context_t *ctx, connection_t *tls, int64_t now);

#endif
