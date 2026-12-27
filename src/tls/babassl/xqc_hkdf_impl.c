/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "src/tls/xqc_hkdf.h"
#include <openssl/kdf.h>

#if OPENSSL_VERSION_NUMBER >= 0x30000000L

#include <openssl/core_names.h>
#include <openssl/params.h>

/*
 * Since OpenSSL 3.0 the EVP_PKEY_HKDF context of the code below only wraps
 * the provider's HKDF: each call would look up the key exchange method,
 * create a KDF context inside it and translate every control call into
 * parameters. Derive with the provider's KDF directly instead.
 */
static xqc_int_t
xqc_hkdf_derive(int mode, uint8_t *dest, size_t destlen, const uint8_t *secret,
                size_t secretlen, const uint8_t *salt, size_t saltlen,
                const uint8_t *info, size_t infolen, const xqc_digest_t *md)
{
    EVP_KDF     *kdf;
    EVP_KDF_CTX *kctx;
    OSSL_PARAM   params[6];
    OSSL_PARAM  *p = params;
    char        *mdname = (char *)EVP_MD_get0_name(md->digest);
    xqc_int_t    ret = -XQC_TLS_DERIVE_KEY_ERROR;

    kdf = EVP_KDF_fetch(NULL, OSSL_KDF_NAME_HKDF, NULL);
    if (kdf == NULL) {
        return -XQC_TLS_DERIVE_KEY_ERROR;
    }

    kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (kctx == NULL) {
        return -XQC_TLS_NOBUF;
    }

    *p++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *p++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, mdname, 0);
    *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)secret,
                                             secretlen);
    if (salt != NULL) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT,
                                                 (void *)salt, saltlen);
    }

    if (info != NULL) {
        *p++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO,
                                                 (void *)info, infolen);
    }

    *p = OSSL_PARAM_construct_end();

    if (EVP_KDF_derive(kctx, dest, destlen, params) == XQC_SSL_SUCCESS) {
        ret = XQC_OK;
    }

    EVP_KDF_CTX_free(kctx);
    return ret;
}

xqc_int_t
xqc_hkdf_expand(uint8_t *dest, size_t destlen, const uint8_t *secret,
                size_t secretlen, const uint8_t *info, size_t infolen,
                const xqc_digest_t *ctx)
{
    return xqc_hkdf_derive(EVP_KDF_HKDF_MODE_EXPAND_ONLY, dest, destlen, secret,
                           secretlen, NULL, 0, info, infolen, ctx);
}

xqc_int_t
xqc_hkdf_extract(uint8_t *dest, size_t destlen, const uint8_t *secret,
                 size_t secretlen, const uint8_t *salt, size_t saltlen,
                 const xqc_digest_t *ctx)
{
    int mdlen = EVP_MD_get_size(ctx->digest);

    /*
     * The pseudorandom key is as long as the digest. EVP_PKEY_derive()
     * wrote that many bytes into a larger buffer, while EVP_KDF_derive()
     * wants the exact length.
     */
    if (mdlen <= 0 || destlen < (size_t)mdlen) {
        return -XQC_TLS_DERIVE_KEY_ERROR;
    }

    return xqc_hkdf_derive(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, dest, (size_t)mdlen,
                           secret, secretlen, salt, saltlen, NULL, 0, ctx);
}

#else

xqc_int_t
xqc_hkdf_expand(uint8_t *dest, size_t destlen, const uint8_t *secret, size_t secretlen,
    const uint8_t *info, size_t infolen, const xqc_digest_t *ctx) 
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (pctx == NULL) {
        return -XQC_TLS_NOBUF;
    }

    if (EVP_PKEY_derive_init(pctx) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_hkdf_mode(pctx, EVP_PKEY_HKDEF_MODE_EXPAND_ONLY) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_set_hkdf_md(pctx, ctx->digest) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, "", 0) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, secret, secretlen) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info, infolen) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_derive(pctx, dest, &destlen) != XQC_SSL_SUCCESS) {
        goto err;
    }

    EVP_PKEY_CTX_free(pctx);
    return XQC_OK;

err:
    EVP_PKEY_CTX_free(pctx);
    return -XQC_TLS_DERIVE_KEY_ERROR;
}


xqc_int_t
xqc_hkdf_extract(uint8_t *dest, size_t destlen, const uint8_t *secret, size_t secretlen,
    const uint8_t *salt, size_t saltlen, const xqc_digest_t *ctx)
{
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (pctx == NULL) {
        return -XQC_TLS_NOBUF;
    }

    if (EVP_PKEY_derive_init(pctx) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_hkdf_mode(pctx, EVP_PKEY_HKDEF_MODE_EXTRACT_ONLY) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_set_hkdf_md(pctx, ctx->digest) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt, saltlen) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_CTX_set1_hkdf_key(pctx, secret, secretlen) != XQC_SSL_SUCCESS) {
        goto err;
    }

    if (EVP_PKEY_derive(pctx, dest, &destlen) != XQC_SSL_SUCCESS) {
        goto err;
    }

    EVP_PKEY_CTX_free(pctx);
    return XQC_OK;

err:
    EVP_PKEY_CTX_free(pctx);
    return -XQC_TLS_DERIVE_KEY_ERROR;
}

#endif
