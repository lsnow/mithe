#include "trojan.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509v3.h>
#include <ctype.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#define EXPIRY_WARNING_S (14 * 86400)
#define MAX_CHAIN_CERTS 16

static uint64_t cert_remaining(const X509 *cert)
{
    int days, seconds;
    if (!cert || !ASN1_TIME_diff(&days, &seconds, NULL, X509_get0_notAfter(cert)) ||
        days < 0 || seconds < 0) {
        return 0;
    }
    return (uint64_t)days * 86400 + seconds;
}

uint64_t tls_cert_remaining(SSL_CTX *ctx)
{
    return cert_remaining(SSL_CTX_get0_certificate(ctx));
}

/* Never prompt on stdin when a daemon or a configuration check loads a key. */
static int pem_password(char *out, int size, int writing, void *arg)
{
    (void)writing;
    const char *password = arg;
    int len = (int)strlen(password);
    if (!len || len >= size) {
        return 0;
    }
    memcpy(out, password, len + 1);
    return len;
}

static int server_credentials(SSL_CTX *ctx, const config_t *cfg)
{
    int fd = open(cfg->ssl.key, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        perror("Cannot open ssl.key");
        return 0;
    }
    struct stat st;
    if (fstat(fd, &st) < 0) {
        perror("Cannot stat ssl.key");
        close(fd);
        return 0;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & (S_IWGRP | S_IWOTH))) {
        fprintf(stderr, "ssl.key must be a regular file without group or other write access\n");
        close(fd);
        return 0;
    }
    if (st.st_mode & S_IROTH) {
        LOG_WARN("ssl.key allows read access to others; prefer 0600 or 0640 with a trusted group");
    }
    /* Read the checked descriptor, including when a certificate symlink rotates. */
    BIO *input = BIO_new_fd(fd, BIO_CLOSE);
    if (!input) {
        close(fd);
        return 0;
    }
    EVP_PKEY *key = PEM_read_bio_PrivateKey(input, NULL, pem_password, (void *)cfg->ssl.key_password);
    BIO_free(input);
    if (!key) {
        return 0;
    }
    SSL_CTX_set_default_passwd_cb(ctx, pem_password);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, (void *)cfg->ssl.key_password);
    int ok = SSL_CTX_use_certificate_chain_file(ctx, cfg->ssl.cert) &&
             SSL_CTX_use_PrivateKey(ctx, key) && SSL_CTX_check_private_key(ctx);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, NULL);
    SSL_CTX_set_default_passwd_cb(ctx, NULL);
    EVP_PKEY_free(key);
    if (ok) {
        X509 *leaf = SSL_CTX_get0_certificate(ctx);
        int days, seconds;
        uint64_t left = cert_remaining(leaf);
        if (!left || !ASN1_TIME_diff(&days, &seconds, X509_get0_notBefore(leaf), NULL) ||
            days < 0 || seconds < 0) {
            fprintf(stderr, "ssl.cert: expired, not yet valid or invalid leaf certificate dates\n");
            return 0;
        }
        if (left <= EXPIRY_WARNING_S) {
            LOG_WARN("Server leaf certificate expires within 14 days");
        }
    }
    return ok;
}

/* An extra chain is sent to peers, never added to the local trust store.
 * Follow issuer links rather than assuming a CA bundle is in wire order. */
static bool append_issuers(SSL_CTX *ctx, X509 **certs, size_t count)
{
    STACK_OF(X509) *existing = NULL;
    if (!SSL_CTX_get0_chain_certs(ctx, &existing)) {
        return false;
    }
    X509 *child = SSL_CTX_get0_certificate(ctx);
    bool used[MAX_CHAIN_CERTS] = {false};
    for (int i = 0; i < sk_X509_num(existing); i++) {
        child = sk_X509_value(existing, i);
        for (size_t j = 0; j < count; j++) {
            if (X509_cmp(child, certs[j]) == 0) used[j] = true;
        }
    }
    bool root = false;
    while (!root) {
        size_t i = 0;
        while (i < count && (used[i] || X509_check_issued(certs[i], child) != X509_V_OK)) {
            i++;
        }
        if (i == count) {
            break;
        }
        X509 *issuer = certs[i];
        EVP_PKEY *pub = X509_get0_pubkey(issuer);
        if (!pub || X509_verify(child, pub) != 1) {
            return false;
        }
        /* Do not send a self-signed root from the extra file. */
        root = X509_check_issued(issuer, issuer) == X509_V_OK && X509_verify(issuer, pub) == 1;
        if (!root && !SSL_CTX_add1_chain_cert(ctx, issuer)) {
            return false;
        }
        for (size_t j = 0; j < count; j++) {
            if (X509_cmp(issuer, certs[j]) == 0) used[j] = true;
        }
        child = issuer;
    }
    for (size_t i = 0; i < count; i++) {
        if (!used[i]) {
            fprintf(stderr, "ssl.chain: missing or unrelated issuer certificate\n");
            return false;
        }
    }
    return true;
}

static bool server_chain(SSL_CTX *ctx, const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0) {
        perror("Cannot open ssl.chain");
        return false;
    }
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size <= 0 || st.st_size > 1024 * 1024) {
        fprintf(stderr, "ssl.chain must be a nonempty regular PEM file (max 1 MiB)\n");
        close(fd);
        return false;
    }
    FILE *file = fdopen(fd, "rb");
    if (!file) {
        close(fd);
        return false;
    }
    X509 *certs[MAX_CHAIN_CERTS];
    size_t count = 0;
    bool ok = false;
    for (;;) {
        int c;
        do {
            c = fgetc(file);
        } while (isspace(c));
        if (c == EOF) {
            ok = !ferror(file) && count && append_issuers(ctx, certs, count);
            break;
        }
        if (c != '-' || ungetc(c, file) == EOF || count == MAX_CHAIN_CERTS) {
            break;
        }
        X509 *cert = PEM_read_X509(file, NULL, pem_password, "");
        if (!cert || X509_check_ca(cert) <= 0) {
            X509_free(cert);
            break;
        }
        certs[count++] = cert;
    }
    fclose(file);
    for (size_t i = 0; i < count; i++) {
        X509_free(certs[i]);
    }
    return ok;
}

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                       const unsigned char *in, unsigned int in_len, void *arg)
{
    (void)ssl;
    const config_t *cfg = arg;
    /* Dedicated mux sockets offer exactly one protocol. Never select it for
     * ordinary Trojan, UDP, fallback or mixed application protocol offers. */
    if (cfg->mux.enabled && in_len == sizeof(MUX_ALPN) && in[0] == sizeof(MUX_ALPN) - 1 &&
        !memcmp(in + 1, MUX_ALPN, sizeof(MUX_ALPN) - 1)) {
        *out = in + 1;
        *out_len = in[0];
        return SSL_TLSEXT_ERR_OK;
    }
    if (!cfg->ssl.alpn_len) return SSL_TLSEXT_ERR_NOACK;
    unsigned char *selected;
    if (SSL_select_next_proto(&selected, out_len, cfg->ssl.alpn, cfg->ssl.alpn_len,
                              in, in_len) != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_NOACK;
    }
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}

/* One generation has one upstream, trust policy, ALPN list and SSL_CTX.
 * All access, including post-handshake NewSessionTicket, is on the epoll thread. */
static void remove_session(config_t *cfg, unsigned index)
{
    SSL_SESSION_free(cfg->sessions[index].session);
    cfg->session_count--;
    memmove(&cfg->sessions[index], &cfg->sessions[index + 1],
            (cfg->session_count - index) * sizeof(cfg->sessions[0]));
    cfg->sessions[cfg->session_count].session = NULL;
}

void tls_retire_cache(config_t *cfg)
{
    cfg->cache_retired = true;
    while (cfg->session_count) {
        remove_session(cfg, cfg->session_count - 1);
    }
}

static bool single_use(const SSL_SESSION *session)
{
#ifdef TLS1_3_VERSION
    return SSL_SESSION_get_protocol_version(session) >= TLS1_3_VERSION;
#else
    (void)session;
    return false;
#endif
}

static int cache_session(SSL *ssl, SSL_SESSION *session)
{
    config_t *cfg = SSL_CTX_get_app_data(SSL_get_SSL_CTX(ssl));
    /* Dedicated transports override ALPN per socket. Never feed their
     * tickets into the generation's standard Trojan session cache. */
    if (SSL_get_app_data(ssl) || cfg->cache_retired || (!cfg->ssl.session_ticket && single_use(session))) {
        return 0;
    }
    long lifetime = SSL_SESSION_get_timeout(session);
    if (lifetime > cfg->ssl.session_timeout) {
        lifetime = cfg->ssl.session_timeout;
    }
    if (lifetime <= 0) {
        return 0;
    }
    unsigned long hint = SSL_SESSION_get_ticket_lifetime_hint(session);
    if (hint && hint < (unsigned long)lifetime) {
        lifetime = (long)hint;
    }
    /* TLS 1.2 needs only one reusable session. TLS 1.3 may issue several
     * independent tickets, each of which is offered at most once. */
    int64_t now = monotonic_ms();
    for (unsigned i = cfg->session_count; i > 0; i--) {
        if (cfg->sessions[i - 1].expires_ms <= now || !single_use(session) ||
            !single_use(cfg->sessions[i - 1].session)) {
            remove_session(cfg, i - 1);
        }
    }
    if (cfg->session_count == TLS_CACHE_SIZE) {
        remove_session(cfg, 0);
    }
    unsigned i = cfg->session_count++;
    cfg->sessions[i].session = session;
    cfg->sessions[i].expires_ms = now + (int64_t)lifetime * 1000;
    return 1; /* Keep the callback's reference, not the SSL object's reference. */
}

bool tls_offer_session(config_t *cfg, SSL *ssl)
{
    while (cfg->session_count) {
        unsigned i = cfg->session_count - 1;
        SSL_SESSION *session = cfg->sessions[i].session;
        bool valid = cfg->sessions[i].expires_ms > monotonic_ms();
#if OPENSSL_VERSION_NUMBER >= 0x10101000L
        valid = valid && SSL_SESSION_is_resumable(session);
#endif
        if (valid && SSL_set_session(ssl, session)) {
            if (single_use(session)) {
                remove_session(cfg, i); /* SSL_set_session took its own reference. */
            }
            return true;
        }
        remove_session(cfg, i);
        ERR_clear_error();
    }
    return false;
}

/* Expand OpenSSL expressions first, then retain authenticated ephemeral AEAD
 * suites in the configured order. Never let an expression lower security level. */
static bool configure_tls12(SSL_CTX *ctx, const char *expression)
{
    int level = SSL_CTX_get_security_level(ctx);
    const char *list = *expression ? expression : "ECDHE+AESGCM:ECDHE+CHACHA20";
    if (!SSL_CTX_set_cipher_list(ctx, list) || SSL_CTX_get_security_level(ctx) < level) {
        return false;
    }
    STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ctx);
    char selected[1024];
    size_t used = 0;
    bool filtered = false;
    for (int i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
        const SSL_CIPHER *suite = sk_SSL_CIPHER_value(ciphers, i);
        if (!strcmp(SSL_CIPHER_get_version(suite), "TLSv1.3")) {
            continue;
        }
        int auth = SSL_CIPHER_get_auth_nid(suite);
        int kx = SSL_CIPHER_get_kx_nid(suite);
        int cipher = SSL_CIPHER_get_cipher_nid(suite);
        if ((auth != NID_auth_rsa && auth != NID_auth_ecdsa) ||
            (kx != NID_kx_ecdhe && kx != NID_kx_dhe) ||
            (cipher != NID_aes_128_gcm && cipher != NID_aes_256_gcm && cipher != NID_chacha20_poly1305)) {
            filtered = true;
            continue;
        }
        int n = snprintf(selected + used, sizeof(selected) - used, "%s%s",
                         used ? ":" : "", SSL_CIPHER_get_name(suite));
        if (n < 0 || (size_t)n >= sizeof(selected) - used) {
            return false;
        }
        used += n;
    }
    if (!used) {
        fprintf(stderr, "ssl.cipher: no permitted ephemeral AES-GCM or ChaCha20-Poly1305 suite\n");
        return false;
    }
    if (filtered) {
        LOG_WARN("Ignoring TLS 1.2 suites outside the authenticated ephemeral AEAD policy");
    }
    return SSL_CTX_set_cipher_list(ctx, selected) == 1;
}

#ifdef TLS1_3_VERSION
/* OpenSSL otherwise silently ignores unknown names in a mixed list. */
static bool configure_tls13(SSL_CTX *ctx, const char *list)
{
    if (!SSL_CTX_set_ciphersuites(ctx, list)) {
        return false;
    }
    STACK_OF(SSL_CIPHER) *ciphers = SSL_CTX_get_ciphers(ctx);
    for (;;) {
        size_t len = strcspn(list, ":");
        bool found = false;
        for (int i = 0; i < sk_SSL_CIPHER_num(ciphers); i++) {
            const SSL_CIPHER *suite = sk_SSL_CIPHER_value(ciphers, i);
            const char *name = SSL_CIPHER_get_name(suite);
            if (!strcmp(SSL_CIPHER_get_version(suite), "TLSv1.3") &&
                SSL_CIPHER_is_aead(suite) && strlen(name) == len && !memcmp(name, list, len)) {
                found = true;
                break;
            }
        }
        if (!found || !list[len]) {
            return found;
        }
        list += len + 1;
    }
}
#endif

/* Negotiation preferences only. The same AEAD and verification policy applies
 * to every profile; OpenSSL remains responsible for the handshake itself. */
static bool configure_profile(SSL_CTX *ctx, config_t *cfg)
{
#if OPENSSL_VERSION_NUMBER >= 0x30000000L && !defined(OPENSSL_NO_TLS1_3)
    static const char *const suites[] = {
        [TLS_PROFILE_FIREFOX120] =
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
        [TLS_PROFILE_CHROME120] =
            "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305",
        [TLS_PROFILE_IOS14] =
            "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:"
            "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:"
            "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305"
    };
    static const char *const groups[] = {
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
        [TLS_PROFILE_FIREFOX120] = "*X25519:*P-256:P-384:P-521:ffdhe2048:ffdhe3072",
#else
        [TLS_PROFILE_FIREFOX120] = "X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072",
#endif
        [TLS_PROFILE_CHROME120] = "X25519:P-256:P-384",
        [TLS_PROFILE_IOS14] = "X25519:P-256:P-384:P-521"
    };
    tls_profile_t profile = cfg->ssl.profile;
    bool firefox = profile == TLS_PROFILE_FIREFOX120;
    if (!cfg->ssl.cipher[0]) {
        strcpy(cfg->ssl.cipher, suites[profile]);
    }
    if (!cfg->ssl.cipher_tls13[0]) {
        strcpy(cfg->ssl.cipher_tls13, firefox ?
               "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384" :
               "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256");
    }
    if (!cfg->ssl.curves[0]) {
        strcpy(cfg->ssl.curves, groups[profile]);
    }
    const char *signatures = firefox ?
        "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:"
        "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
        "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512" :
        "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:"
        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:"
        "rsa_pss_rsae_sha512:rsa_pkcs1_sha512";
    if (!SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set1_sigalgs_list(ctx, signatures)) {
        return false;
    }
#ifndef OPENSSL_NO_OCSP
    if (SSL_CTX_set_tlsext_status_type(ctx, TLSEXT_STATUSTYPE_ocsp) != 1) {
        return false;
    }
#endif
    return true;
#else
    (void)ctx;
    (void)cfg;
    fprintf(stderr, "ssl.profile requires OpenSSL 3.0+ with TLS 1.3\n");
    return false;
#endif
}

SSL_CTX *tls_context_new(config_t *cfg)
{
    bool server = cfg->run_type == RUN_SERVER;
    unsigned long error;
    const char *field = "ssl.min_version";
    ERR_clear_error();
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, cfg->ssl.min_version)) {
        goto fail;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
#ifdef SSL_OP_NO_RENEGOTIATION
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION);
#endif
    field = "ssl.profile";
    if (cfg->ssl.profile != TLS_PROFILE_DEFAULT && !configure_profile(ctx, cfg)) {
        goto fail;
    }
    field = "ssl.cipher";
    if (!configure_tls12(ctx, cfg->ssl.cipher)) {
        goto fail;
    }
    field = "ssl.cipher_tls13";
#ifdef TLS1_3_VERSION
    if (cfg->ssl.cipher_tls13[0] && !configure_tls13(ctx, cfg->ssl.cipher_tls13)) {
        goto fail;
    }
#else
    if (cfg->ssl.cipher_tls13[0]) {
        fprintf(stderr, "ssl.cipher_tls13 requires TLS 1.3 support\n");
        goto fail;
    }
#endif
    field = "ssl.curves";
    if (cfg->ssl.curves[0] && !SSL_CTX_set1_curves_list(ctx, cfg->ssl.curves)) {
        goto fail;
    }
    if (cfg->ssl.alpn_len || (server && cfg->mux.enabled)) {
        field = "ssl.alpn";
        if (server) {
            SSL_CTX_set_alpn_select_cb(ctx, select_alpn, (void *)cfg);
        } else if (SSL_CTX_set_alpn_protos(ctx, cfg->ssl.alpn, cfg->ssl.alpn_len) != 0) {
            goto fail;
        }
    }
    bool reuse = cfg->ssl.reuse_session && cfg->ssl.session_timeout > 0;
    field = "ssl.reuse_session";
    if (reuse) {
        SSL_CTX_set_timeout(ctx, cfg->ssl.session_timeout);
    } else {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    }
    if (!reuse || !cfg->ssl.session_ticket) {
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
#ifdef TLS1_3_VERSION
        if (server && !SSL_CTX_set_num_tickets(ctx, 0)) {
            goto fail;
        }
#endif
    }
    if (!server && reuse) {
        if (!SSL_CTX_set_app_data(ctx, cfg)) {
            goto fail;
        }
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
        SSL_CTX_sess_set_new_cb(ctx, cache_session);
    }
    if (server) {
        static const unsigned char sid[] = "trojan-c";
        if (!SSL_CTX_set_session_id_context(ctx, sid, sizeof(sid) - 1)) {
            goto fail;
        }
        field = "ssl.cert / ssl.key";
        if (!server_credentials(ctx, cfg)) {
            goto fail;
        }
        field = "ssl.chain";
        if (cfg->ssl.chain[0] && !server_chain(ctx, cfg->ssl.chain)) {
            goto fail;
        }
        if (cfg->ssl.prefer_server_cipher) {
            SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
        }
    } else if (cfg->ssl.verify) {
        field = "ssl.cert (trusted CA)";
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        const char *cert = cfg->ssl.cert;
        if (!(*cert ? SSL_CTX_load_verify_locations(ctx, cert, NULL)
                    : SSL_CTX_set_default_verify_paths(ctx))) {
            goto fail;
        }
    }
    /* Fetch TLS headers and payloads together. AUTO_RETRY processes control
     * records already read ahead without waiting for another TCP read edge. */
    SSL_CTX_set_read_ahead(ctx, 1);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY | SSL_MODE_RELEASE_BUFFERS);
    if (cfg->ssl.partial_write) {
        SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    }
    if (cfg->ssl.accept_moving_write_buffer) {
        SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    }
    if (!server && (!cfg->ssl.verify || !cfg->ssl.verify_hostname)) {
        LOG_WARN("TLS peer identity verification is incomplete; enable ssl.verify and ssl.verify_hostname");
    }
    return ctx;

fail:
    error = ERR_get_error();
    fprintf(stderr, "TLS configuration failed for %s: %s\n", field,
            error ? ERR_error_string(error, NULL) : "unsupported setting");
    SSL_CTX_free(ctx);
    ERR_clear_error(); /* Failed reloads must not contaminate live SSL I/O. */
    return NULL;
}

void tls_record_verify_error(server_context_t *ctx, long verify)
{
    ctx->verify_failed++;
    switch (verify) {
        case X509_V_ERR_CERT_HAS_EXPIRED: ctx->verify_expired++; break;
        case X509_V_ERR_CERT_NOT_YET_VALID: ctx->verify_future++; break;
        case X509_V_ERR_HOSTNAME_MISMATCH:
        case X509_V_ERR_IP_ADDRESS_MISMATCH: ctx->verify_name++; break;
        default: ctx->verify_other++; break;
    }
}

static void record_group(server_context_t *ctx, SSL *ssl, bool reused)
{
#ifdef SSL_get_negotiated_group
    /* TLS 1.2 abbreviates the handshake: a cached group is not a fresh exchange. */
    int group = reused && SSL_version(ssl) == TLS1_2_VERSION ? 0 : SSL_get_negotiated_group(ssl);
    switch (group) {
        case 0: ctx->group_unknown++; break;
        case NID_X25519: ctx->group_x25519++; break;
        case NID_X9_62_prime256v1: ctx->group_p256++; break;
        case NID_secp384r1: ctx->group_p384++; break;
        default: {
            const char *name = SSL_group_to_name(ssl, group);
            if (name && !strcmp(name, "X25519MLKEM768")) {
                ctx->group_x25519_mlkem768++;
            } else {
                ctx->group_other++;
            }
        }
    }
#else
    (void)ssl;
    (void)reused;
    ctx->group_unknown++;
#endif
}

void tls_record_handshake(server_context_t *ctx, SSL *ssl)
{
    bool reused = SSL_session_reused(ssl);
    ctx->tls_ok++;
    ctx->tls_resumed += reused;
    switch (SSL_version(ssl)) {
        case TLS1_2_VERSION: ctx->tls12++; break;
#ifdef TLS1_3_VERSION
        case TLS1_3_VERSION: ctx->tls13++; break;
#endif
        default: ctx->tls_version_other++; break;
    }
    const SSL_CIPHER *suite = SSL_get_current_cipher(ssl);
    /* SSL_CIPHER_get_protocol_id is unavailable on OpenSSL 1.1.0. */
    switch (SSL_CIPHER_get_id(suite) & 0xffff) {
#define RECORD_SUITE(id, name) case id: ctx->name++; break;
        TLS_SUITE_COUNTERS(RECORD_SUITE)
#undef RECORD_SUITE
        default: ctx->suite_other++; break;
    }
    switch (SSL_CIPHER_get_cipher_nid(suite)) {
        case NID_aes_128_gcm: ctx->tls_aes128_gcm++; break;
        case NID_aes_256_gcm: ctx->tls_aes256_gcm++; break;
        case NID_chacha20_poly1305: ctx->tls_chacha20++; break;
        default: ctx->tls_cipher_other++; break;
    }
    record_group(ctx, ssl, reused);
    if (!reused && !SSL_is_server(ssl) && (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER)) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509 *peer = SSL_get0_peer_certificate(ssl);
#else
        X509 *peer = SSL_get_peer_certificate(ssl);
#endif
        if (peer && cert_remaining(peer) <= EXPIRY_WARNING_S) {
            ctx->peer_expiring++;
        }
#if OPENSSL_VERSION_NUMBER < 0x30000000L
        X509_free(peer);
#endif
    }
}
