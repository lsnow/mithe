#include "udp.h"
#include <arpa/inet.h>

int udp_decode(const uint8_t *data, size_t len, bool socks, udp_packet_t *p)
{
    memset(p, 0, sizeof(*p));
    if (socks) {
        /* SOCKS5 fragmentation is not supported. */
        if (len < 4 || data[0] || data[1] || data[2]) {
            return -1;
        }
        data += 3;
        len -= 3;
    }
    if (len < 2) {
        return 1;
    }
    size_t n;
    switch (data[0]) {
        case 1: n = 7; break;
        case 4: n = 19; break;
        case 3:
            if (!data[1]) {
                return -1;
            }
            n = 4u + data[1];
            break;
        default: return -1;
    }
    if (len < n || (!socks && len < n + 4)) {
        return 1;
    }
    p->address = data;
    p->address_len = n;
    p->port = (data[n - 2] << 8) | data[n - 1];
    if (data[0] == 1) {
        struct sockaddr_in *ip = (struct sockaddr_in *)&p->endpoint;
        ip->sin_family = AF_INET;
        ip->sin_port = htons(p->port);
        memcpy(&ip->sin_addr, data + 1, 4);
    } else if (data[0] == 4) {
        struct sockaddr_in6 *ip = (struct sockaddr_in6 *)&p->endpoint;
        ip->sin6_family = AF_INET6;
        ip->sin6_port = htons(p->port);
        memcpy(&ip->sin6_addr, data + 1, 16);
    } else {
        if (memchr(data + 2, 0, data[1])) {
            return -1;
        }
        memcpy(p->domain, data + 2, data[1]);
    }
    if (socks) {
        p->length = len - n;
    } else {
        if (data[n + 2] != '\r' || data[n + 3] != '\n') {
            return -1;
        }
        p->length = (data[n] << 8) | data[n + 1];
        n += 4;
        if (len - n < p->length) {
            return 1;
        }
    }
    p->payload = data + n;
    return 0;
}

size_t udp_address(uint8_t *buf, const struct sockaddr_storage *addr)
{
    if (addr->ss_family == AF_INET) {
        const struct sockaddr_in *ip = (const struct sockaddr_in *)addr;
        buf[0] = 1;
        memcpy(buf + 1, &ip->sin_addr, 4);
        memcpy(buf + 5, &ip->sin_port, 2);
        return 7;
    }
    const struct sockaddr_in6 *ip = (const struct sockaddr_in6 *)addr;
    buf[0] = 4;
    memcpy(buf + 1, &ip->sin6_addr, 16);
    memcpy(buf + 17, &ip->sin6_port, 2);
    return 19;
}

size_t udp_encode(uint8_t *out, bool socks, const udp_packet_t *p)
{
    size_t n = 0;
    if (socks) {
        memset(out, 0, 3);
        n += 3;
    }
    memcpy(out + n, p->address, p->address_len);
    n += p->address_len;
    if (!socks) {
        out[n++] = p->length >> 8;
        out[n++] = p->length & 0xff;
        out[n++] = '\r';
        out[n++] = '\n';
    }
    memcpy(out + n, p->payload, p->length);
    return n + p->length;
}
