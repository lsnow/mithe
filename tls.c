#include "trojan.h"
#include <openssl/err.h>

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
    SSL_CTX_set_default_passwd_cb(ctx, pem_password);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, (void *)cfg->ssl.key_password);
    int ok = SSL_CTX_use_certificate_chain_file(ctx, cfg->ssl.cert) &&
             SSL_CTX_use_PrivateKey_file(ctx, cfg->ssl.key, SSL_FILETYPE_PEM) &&
             SSL_CTX_check_private_key(ctx);
    SSL_CTX_set_default_passwd_cb_userdata(ctx, NULL);
    SSL_CTX_set_default_passwd_cb(ctx, NULL);
    return ok;
}

SSL_CTX *tls_context_new(const config_t *cfg)
{
    bool server = cfg->run_type == RUN_SERVER;
    ERR_clear_error();
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx, cfg->ssl.min_version)) {
        goto fail;
    }
    if (cfg->ssl.cipher[0] && !SSL_CTX_set_cipher_list(ctx, cfg->ssl.cipher)) {
        goto fail;
    }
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
    if (cfg->ssl.curves[0] && !SSL_CTX_set1_curves_list(ctx, cfg->ssl.curves)) {
        goto fail;
    }
    if (server) {
        if (!server_credentials(ctx, cfg)) {
            goto fail;
        }
        if (cfg->ssl.prefer_server_cipher) {
            SSL_CTX_set_options(ctx, SSL_OP_CIPHER_SERVER_PREFERENCE);
        }
    } else if (cfg->ssl.verify) {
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
    fprintf(stderr, "TLS configuration failed: %s\n", ERR_error_string(ERR_get_error(), NULL));
    SSL_CTX_free(ctx);
    return NULL;
}
