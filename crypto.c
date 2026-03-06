#include "trojan.h"
#include <string.h>
#include <openssl/sha.h>

int sha224_hash(const uint8_t *input, size_t len, char *output)
{
    unsigned char hash[SHA224_DIGEST_LENGTH];
    SHA224(input, len, hash);

    for (int i = 0; i < SHA224_DIGEST_LENGTH; i++) {
        sprintf(output + i * 2, "%02x", hash[i]);
    }
    output[SHA224_DIGEST_LENGTH * 2] = '\0';

    return 0;
}
