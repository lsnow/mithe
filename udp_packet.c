#include "trojan.h"
#include <sys/socket.h>
#include <sys/epoll.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <time.h>

#define SOCKS5_ATYP_IPV4 0x01
#define SOCKS5_ATYP_DOMAIN 0x03
#define SOCKS5_ATYP_IPV6 0x04

int socks5_build_udp_response(uint8_t *buf, const struct sockaddr *addr)
{
    buf[0] = 0x05;
    buf[1] = 0x00;
    buf[2] = 0x00;
    
    if (addr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        buf[3] = SOCKS5_ATYP_IPV4;
        memcpy(buf + 4, &sin->sin_addr, 4);
        memcpy(buf + 8, &sin->sin_port, 2);
        return 10;
    } else if (addr->sa_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
        buf[3] = SOCKS5_ATYP_IPV6;
        memcpy(buf + 4, &sin6->sin6_addr, 16);
        memcpy(buf + 20, &sin6->sin6_port, 2);
        return 22;
    }
    
    return -1;
}

int udp_packet_parse(const uint8_t *data, size_t len, struct sockaddr_storage *addr, 
                     uint8_t **payload, size_t *payload_len)
{
    if (len < 10) {
        return -1;
    }
    
    /* Skip RSV (2 bytes) and FRAG (1 byte) */
    size_t pos = 3;
    
    uint8_t atyp = data[pos++];
    
    switch (atyp) {
        case SOCKS5_ATYP_IPV4:
            if (len < pos + 4 + 2) return -1;
            memset(addr, 0, sizeof(*addr));
            addr->ss_family = AF_INET;
            struct sockaddr_in *sin = (struct sockaddr_in *)addr;
            memcpy(&sin->sin_addr, data + pos, 4);
            pos += 4;
            memcpy(&sin->sin_port, data + pos, 2);
            pos += 2;
            break;
            
        case SOCKS5_ATYP_DOMAIN:
            if (len < pos + 1) return -1;
            uint8_t domain_len = data[pos++];
            if (len < pos + domain_len + 2) return -1;
            /* For domain, we need to resolve it - simplified here */
            /* In real implementation, resolve domain to IP */
            memset(addr, 0, sizeof(*addr));
            addr->ss_family = AF_INET;
            sin = (struct sockaddr_in *)addr;
            sin->sin_addr.s_addr = inet_addr("127.0.0.1");
            pos += domain_len;
            memcpy(&sin->sin_port, data + pos, 2);
            pos += 2;
            break;
            
        case SOCKS5_ATYP_IPV6:
            if (len < pos + 16 + 2) return -1;
            memset(addr, 0, sizeof(*addr));
            addr->ss_family = AF_INET6;
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
            memcpy(&sin6->sin6_addr, data + pos, 16);
            pos += 16;
            memcpy(&sin6->sin6_port, data + pos, 2);
            pos += 2;
            break;
            
        default:
            return -1;
    }
    
    *payload = (uint8_t *)data + pos;
    *payload_len = len - pos;
    
    return 0;
}

int udp_packet_build(uint8_t *buf, const struct sockaddr *addr, const uint8_t *payload, size_t payload_len)
{
    buf[0] = 0x00;  /* RSV */
    buf[1] = 0x00;
    buf[2] = 0x00;  /* FRAG */
    
    size_t pos = 3;
    
    if (addr->sa_family == AF_INET) {
        struct sockaddr_in *sin = (struct sockaddr_in *)addr;
        buf[pos++] = SOCKS5_ATYP_IPV4;
        memcpy(buf + pos, &sin->sin_addr, 4);
        pos += 4;
        memcpy(buf + pos, &sin->sin_port, 2);
        pos += 2;
    } else if (addr->sa_family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)addr;
        buf[pos++] = SOCKS5_ATYP_IPV6;
        memcpy(buf + pos, &sin6->sin6_addr, 16);
        pos += 16;
        memcpy(buf + pos, &sin6->sin6_port, 2);
        pos += 2;
    } else {
        return -1;
    }
    
    memcpy(buf + pos, payload, payload_len);
    
    return pos + payload_len;
}
