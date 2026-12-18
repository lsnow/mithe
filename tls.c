#include "trojan.h"
#include <openssl/err.h>
#include <openssl/pem.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
    if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & (S_IWGRP | S_IROTH | S_IWOTH))) {
        fprintf(stderr, "ssl.key must be a protected regular file (use 0600 or 0640)\n");
        close(fd);
        return 0;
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
    return ok;
}

static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *out_len,
                       const unsigned char *in, unsigned int in_len, void *arg)
{
    (void)ssl;
    const config_t *cfg = arg;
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
    if (cfg->cache_retired || (!cfg->ssl.session_ticket && single_use(session))) {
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
    field = "ssl.cipher";
    if (cfg->ssl.cipher[0] && !SSL_CTX_set_cipher_list(ctx, cfg->ssl.cipher)) {
        goto fail;
    }
    field = "ssl.cipher_tls13";
#ifdef TLS1_3_VERSION
    if (cfg->ssl.cipher_tls13[0] && !SSL_CTX_set_ciphersuites(ctx, cfg->ssl.cipher_tls13)) {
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
    if (cfg->ssl.alpn_len) {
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
    if (cfg->ssl.partial_write) {
        SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE);
    }
    if (cfg->ssl.accept_moving_write_buffer) {
        SSL_CTX_set_mode(ctx, SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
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
