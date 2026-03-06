#include "trojan.h"
#include <string.h>
#include <arpa/inet.h>

#define SOCKS5_VERSION 0x05
#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_UDP_ASSOCIATE 0x03
#define SOCKS5_ATYP_IPV4 0x01
#define SOCKS5_ATYP_DOMAIN 0x03
#define SOCKS5_ATYP_IPV6 0x04
#define SOCKS5_REP_SUCCESS 0x00

int socks5_parse_request(const uint8_t *data, size_t len, char *addr, uint16_t *port, size_t *consumed, uint8_t *cmd)
{
    if (len < 10)
        return -1;

    if (data[0] != SOCKS5_VERSION)
        return -1;
    if (data[2] != 0x00)
        return -1;

    *cmd = data[1];
    if (*cmd != SOCKS5_CMD_CONNECT && *cmd != SOCKS5_CMD_UDP_ASSOCIATE)
        return -1;

    uint8_t atyp = data[3];
    size_t addr_len = 0;
    size_t header_len = 0;

    switch (atyp) {
        case SOCKS5_ATYP_IPV4:
            if (len < 10) return -1;
            snprintf(addr, 256, "%d.%d.%d.%d", data[4], data[5], data[6], data[7]);
            *port = ntohs(*(uint16_t *)(data + 8));
            header_len = 10;
            break;

        case SOCKS5_ATYP_DOMAIN:
            addr_len = data[4];
            if (len < 5 + addr_len + 2) return -1;
            memcpy(addr, data + 5, addr_len);
            addr[addr_len] = '\0';
            *port = ntohs(*(uint16_t *)(data + 5 + addr_len));
            header_len = 5 + addr_len + 2;
            break;

        case SOCKS5_ATYP_IPV6:
            if (len < 22) return -1;
            snprintf(addr, 256, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                     data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
                     data[12], data[13], data[14], data[15], data[16], data[17], data[18], data[19]);
            *port = ntohs(*(uint16_t *)(data + 20));
            header_len = 22;
            break;

        default:
            return -1;
    }

    *consumed = header_len;
    return 0;
}

int socks5_build_response(uint8_t *buf, uint8_t rep, const char *addr, uint16_t port)
{
    buf[0] = SOCKS5_VERSION;
    buf[1] = rep;
    buf[2] = 0x00;
    buf[3] = SOCKS5_ATYP_IPV4;
    buf[4] = 0x00;
    buf[5] = 0x00;
    buf[6] = 0x00;
    buf[7] = 0x00;
    buf[8] = 0x00;
    buf[9] = 0x00;
    return 10;
}
