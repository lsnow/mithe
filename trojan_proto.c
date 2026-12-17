#include "trojan.h"
#include <string.h>
#include <arpa/inet.h>

#define CRLF "\r\n"

int trojan_parse_header(const uint8_t *data,
                        size_t len,
                        const config_t *cfg,
                        char *addr, uint16_t *port,
                        size_t *consumed, uint8_t *command)
{
    if (len < 56 + 2) {
        /* Wait for a full credential before comparing it. */
        for (size_t i = 0; i < len && i < 56; i++) {
            if (!(data[i] >= '0' && data[i] <= '9') && !(data[i] >= 'a' && data[i] <= 'f')) {
                return -1;
            }
        }
        return 1;
    }
    /* Check every configured digest, regardless of which entry matches. */
    int matched = 0;
    for (size_t i = 0; i < cfg->password_count; i++) {
        matched |= CRYPTO_memcmp(data, cfg->password_hashes[i], HASH_HEX_LEN) == 0;
    }
    if (!matched) {
        return -1;
    }

    size_t pos = 56;
    if (data[pos] != '\r' || data[pos + 1] != '\n')
        return -1;

    pos += 2;

    if (len < pos + 5)
        return 1;

    uint8_t cmd = data[pos];
    pos++;

    if (cmd != 0x01 && cmd != 0x03)
        return -1;

    uint8_t atyp = data[pos];
    pos++;

    size_t addr_len = 0;
    switch (atyp) {
        case 0x01: // IPv4
            if (len < pos + 4 + 2)
                return 1;
            snprintf(addr, 256, "%d.%d.%d.%d", data[pos], data[pos+1], data[pos+2], data[pos+3]);
            pos += 4;
            break;

        case 0x03: // Domain
            addr_len = data[pos];
            pos++;
            if (len < pos + addr_len + 2)
                return 1;
            memcpy(addr, data + pos, addr_len);
            addr[addr_len] = '\0';
            pos += addr_len;
            break;

        case 0x04: // IPv6
            if (len < pos + 16 + 2)
                return 1;
            snprintf(addr, 256, "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
                     data[pos], data[pos+1], data[pos+2], data[pos+3],
                     data[pos+4], data[pos+5], data[pos+6], data[pos+7],
                     data[pos+8], data[pos+9], data[pos+10], data[pos+11],
                     data[pos+12], data[pos+13], data[pos+14], data[pos+15]);
            pos += 16;
            break;

        default:
            return -1;
    }

    *port = (data[pos] << 8) | data[pos + 1];
    pos += 2;

    if (len < pos + 2)
        return 1;

    if (data[pos] != '\r' || data[pos + 1] != '\n')
        return -1;

    pos += 2;

    *command = cmd;
    *consumed = pos;
    return 0;
}

int trojan_build_header(uint8_t *buf, const char *hash, const char *addr, uint16_t port, uint8_t cmd)
{
    size_t pos = 0;
    memcpy(buf + pos, hash, 56);
    pos += 56;
    buf[pos++] = '\r';
    buf[pos++] = '\n';

    buf[pos++] = cmd;

    struct in_addr in;
    struct in6_addr in6;
    if (inet_pton(AF_INET, addr, &in) == 1) {
        buf[pos++] = 0x01; // IPv4
        memcpy(buf + pos, &in.s_addr, 4);
        pos += 4;
    } else if (inet_pton(AF_INET6, addr, &in6) == 1) {
        buf[pos++] = 0x04;
        memcpy(buf + pos, &in6, sizeof(in6));
        pos += sizeof(in6);
    } else {
        size_t addr_len = strlen(addr);
        buf[pos++] = 0x03; // Domain
        buf[pos++] = (uint8_t)addr_len;
        memcpy(buf + pos, addr, addr_len);
        pos += addr_len;
    }

    uint16_t port_be = htons(port);
    memcpy(buf + pos, &port_be, 2);
    pos += 2;

    buf[pos++] = '\r';
    buf[pos++] = '\n';

    return pos;
}
