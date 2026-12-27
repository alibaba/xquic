/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_SSL_CBS_H
#define XQC_SSL_CBS_H

#include <openssl/ssl.h>

/*
 * OpenSSL 3.0 deprecated HMAC_CTX and SSL_CTX_set_tlsext_ticket_key_cb():
 * Tongsuo 8.4 and later hand the session ticket callback an EVP_MAC_CTX.
 */
#if !defined(OPENSSL_IS_BORINGSSL) && OPENSSL_VERSION_NUMBER >= 0x30000000L
#define XQC_SSL_TICKET_EVP_MAC 1
typedef EVP_MAC_CTX xqc_ssl_ticket_hmac_ctx_t;
#else
typedef HMAC_CTX xqc_ssl_ticket_hmac_ctx_t;
#endif

/**
 * @brief this file describes all the callback functions registered in ssl lib
 */


/**
 * @brief log key material
 * @see SSL_CTX_set_keylog_callback
 */
void xqc_ssl_keylog_cb(const SSL *ssl, const char *line);

/**
 * @brief log tls message
 * @see SSL_CTX_set_msg_callback
 */
void
xqc_ssl_msg_cb(int write_p, int version, int content_type, 
    const void *buf, size_t len, SSL *ssl, void *arg);


/**
 * @brief select an ALPN protocol from the client's list of offered protocols
 * @see SSL_CTX_set_alpn_select_cb
 */
int xqc_ssl_alpn_select_cb(SSL *ssl, const unsigned char **out, unsigned char *outlen,
    const unsigned char *in, unsigned int inlen, void *arg);


/**
 * @brief be called when encrypting a new ticket and when decrypting a ticket from the client
 * 
 * @param encrypt 1:encrypt a new ticket; 0:decrypt a ticket
 * @see SSL_CTX_set_tlsext_ticket_key_cb, SSL_CTX_set_tlsext_ticket_key_evp_cb
 */
int xqc_ssl_session_ticket_key_cb(SSL *ssl, unsigned char *key_name,
                                  unsigned char *iv, EVP_CIPHER_CTX *ectx,
                                  xqc_ssl_ticket_hmac_ctx_t *hctx, int encrypt);

#ifndef OPENSSL_IS_BORINGSSL
int xqc_ssl_tp_ticket_generate_cb(SSL *ssl, void *arg);

SSL_TICKET_RETURN xqc_ssl_tp_ticket_decrypt_cb(SSL *ssl, SSL_SESSION *session,
    const unsigned char *keyname, size_t keyname_len, SSL_TICKET_STATUS status,
    void *arg);
#endif


/**
 * @brief be called when a new session is established and ready to be cached
 * @see SSL_CTX_sess_set_new_cb
 */
int xqc_ssl_new_session_cb(SSL *ssl, SSL_SESSION *session);

#ifndef OPENSSL_IS_BORINGSSL
/**
 * @brief reject a ClientHello that carries a non-empty legacy_session_id
 * @see SSL_CTX_set_client_hello_cb
 */
int xqc_ssl_client_hello_cb(SSL *ssl, int *al, void *arg);
#endif

/**
 * @brief be called when server need to verify client's certificate
 */
int xqc_ssl_cert_verify_cb(int ok, X509_STORE_CTX *store_ctx);


/**
 * @brief certificate callback
 */
int xqc_ssl_cert_cb(SSL *ssl, void *arg);

#endif