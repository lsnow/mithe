/* Only linked into the resolver test binary via --wrap=getaddrinfo. */
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int __real_getaddrinfo(const char *, const char *, const struct addrinfo *, struct addrinfo **);

int __wrap_getaddrinfo(const char *host, const char *service, const struct addrinfo *hints,
                       struct addrinfo **result)
{
    const char *path = getenv("TEST_DNS_LOG");
    if (!path || !host) {
        return EAI_FAIL;
    }
    FILE *log = fopen(path, "a");
    if (!log) {
        return EAI_FAIL;
    }
    fprintf(log, "%s\n", host);
    fclose(log);
    if (strcmp(host, "slow.test") == 0) {
        usleep(2000000);
    } else if (strcmp(host, "retry.test") != 0 && strcmp(host, "udp.test") != 0) {
        return EAI_NONAME;
    }
    int rc = __real_getaddrinfo("127.0.0.1", service, hints, result);
    if (rc || strcmp(host, "retry.test") != 0) {
        return rc;
    }
    /* The test listener binds only to 127.0.0.1. Force a refused address first. */
    struct addrinfo *first = NULL;
    rc = __real_getaddrinfo("127.0.0.2", service, hints, &first);
    if (rc) {
        freeaddrinfo(*result);
        return rc;
    }
    first->ai_next = *result;
    *result = first;
    return 0;
}
