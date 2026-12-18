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

SSL_CTX *tls_context_new(const config_t *cfg)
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
    if (server) {
        field = "ssl.cert / ssl.key";
        if (!server_credentials(ctx, cfg)) {
            goto fail;
        }
        SSL_CTX_set_timeout(ctx, cfg->ssl.session_timeout);
        if (!cfg->ssl.reuse_session) {
            SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
        }
        if (!cfg->ssl.session_ticket || !cfg->ssl.reuse_session) {
            SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
#ifdef TLS1_3_VERSION
            SSL_CTX_set_num_tickets(ctx, 0);
#endif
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
