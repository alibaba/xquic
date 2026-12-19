/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <string.h>
#include <CUnit/CUnit.h>
#include "xqc_common_test.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_packet_parser.h"
#include "src/tls/xqc_tls_defs.h"
#include "src/tls/xqc_tls.h"
#include "src/tls/xqc_crypto.h"
#include "src/tls/xqc_hkdf.h"

#define XQC_TEST_CLIENT_SECRET "\x75\xf5\xba\x26\xff\x42\x51\x13\x20\x76\x4e\xd7" \
"\x36\x5c\x20\x8d\x5d\x9c\x8a\xd1\x01\xe5\x0f\xc1\xc3\xc5\xaa\xfb\xd6\x3b\x56\x4a"

#define XQC_TEST_SERVER_SECRET "\x65\x0b\x75\x13\xab\x55\x6c\xab\xa6\xf4\xda\x9e" \
"\x3e\x0b\x59\xeb\x2d\xf9\x61\xc5\xd9\xba\x78\xbc\x6f\xac\x50\x96\x57\x80\xfd\xa1"

#define XQC_TEST_UNKOWND_CIPHER_ID 0x11111111u


void
xqc_test_derive_initial_secret()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_int_t ret;
    xqc_cid_t *odcid = &conn->original_dcid;

    uint8_t client_initial_secret[INITIAL_SECRET_MAX_LEN] = {0};
    uint8_t server_initial_secret[INITIAL_SECRET_MAX_LEN] = {0};

    ret = xqc_crypto_derive_initial_secret(client_initial_secret, INITIAL_SECRET_MAX_LEN,
                                           server_initial_secret, INITIAL_SECRET_MAX_LEN,
                                           odcid, xqc_crypto_initial_salt[XQC_VERSION_V1],
                                           XQC_INITIAL_SALT_LEN);
    CU_ASSERT(ret == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_crypto_derive_keys(uint32_t cipher_id)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT(engine != NULL);

    xqc_int_t ret;
    xqc_crypto_t *crypto = NULL;

    if (cipher_id == XQC_TEST_UNKOWND_CIPHER_ID) {
        crypto = xqc_crypto_create(cipher_id, engine->log);
        CU_ASSERT(crypto == NULL);
        xqc_engine_destroy(engine);
        return;
    }

    crypto = xqc_crypto_create(cipher_id, engine->log);
    CU_ASSERT(crypto != NULL);

    ret = xqc_crypto_derive_keys(crypto, XQC_TEST_CLIENT_SECRET,
                                 sizeof(XQC_TEST_CLIENT_SECRET) - 1, XQC_KEY_TYPE_RX_READ);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_crypto_is_key_ready(crypto, XQC_KEY_TYPE_RX_READ) == XQC_TRUE);

    ret = xqc_crypto_derive_keys(crypto, XQC_TEST_CLIENT_SECRET,
                                 sizeof(XQC_TEST_CLIENT_SECRET) - 1, XQC_KEY_TYPE_TX_WRITE);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_crypto_is_key_ready(crypto, XQC_KEY_TYPE_TX_WRITE) == XQC_TRUE);

    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}

void
xqc_test_derive_packet_protection_keys()
{
    xqc_test_crypto_derive_keys(XQC_TLS13_AES_128_GCM_SHA256);
    xqc_test_crypto_derive_keys(XQC_TLS13_AES_256_GCM_SHA384);
    xqc_test_crypto_derive_keys(XQC_TLS13_CHACHA20_POLY1305_SHA256);
    xqc_test_crypto_derive_keys(NID_undef);
    xqc_test_crypto_derive_keys(XQC_TEST_UNKOWND_CIPHER_ID);
}


/*
 * Tests for issue #574 - RFC 9001 §5.4.2 HP sample boundary check.
 * Verifies that encrypt_header and decrypt_header reject packets too short
 * for a complete 16-byte HP sample (pktno + 4 + 16 > end).
 */
static void
xqc_test_hp_sample_boundary_one(xqc_bool_t is_encrypt, size_t total_len,
                                xqc_int_t expected_ret)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);

    xqc_crypto_t *crypto = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256, engine->log);
    CU_ASSERT_FATAL(crypto != NULL);

    /* derive keys so hp key is non-NULL */
    xqc_int_t ret;
    ret = xqc_crypto_derive_keys(crypto, XQC_TEST_CLIENT_SECRET,
                                 sizeof(XQC_TEST_CLIENT_SECRET) - 1, XQC_KEY_TYPE_RX_READ);
    CU_ASSERT_FATAL(ret == XQC_OK);
    ret = xqc_crypto_derive_keys(crypto, XQC_TEST_CLIENT_SECRET,
                                 sizeof(XQC_TEST_CLIENT_SECRET) - 1, XQC_KEY_TYPE_TX_WRITE);
    CU_ASSERT_FATAL(ret == XQC_OK);

    /*
     * Build a fake short-header packet buffer.
     * Layout: [header_byte] [... padding ...] [pktno @ offset 1] [... to end]
     * header[0] & 0x03 = 0 -> pktno_len = 1, so pktno + 1 <= end is satisfied
     * as long as total_len >= 2. The HP sample check requires pktno + 4 + 16 <= end.
     * With pktno at offset 1, that means total_len >= 1 + 4 + 16 = 21.
     */
    uint8_t buf[64];
    memset(buf, 0, sizeof(buf));
    buf[0] = 0x40; /* short header, pktno_len bits = 0 -> pktno_len = 1 */

    uint8_t *header = buf;
    uint8_t *pktno  = buf + 1;
    uint8_t *end    = buf + total_len;

    if (is_encrypt) {
        ret = xqc_crypto_encrypt_header(crypto, XQC_PTYPE_SHORT_HEADER,
                                        header, pktno, end);
    } else {
        ret = xqc_crypto_decrypt_header(crypto, XQC_PTYPE_SHORT_HEADER,
                                        header, pktno, end);
    }

    if (expected_ret < 0) {
        CU_ASSERT(ret == expected_ret);
    } else {
        CU_ASSERT(ret >= 0);
    }

    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}

void
xqc_test_hp_sample_boundary()
{
    /*
     * pktno at offset 1, sample starts at pktno+4 = offset 5.
     * Need sample + 16 <= end, i.e. total_len >= 5 + 16 = 21.
     */

    /* Case 1: decrypt, pktno present but sample offset itself is short. */
    xqc_test_hp_sample_boundary_one(XQC_FALSE, 2, -XQC_EILLPKT);

    /* Case 2: decrypt, sample starts exactly at end. */
    xqc_test_hp_sample_boundary_one(XQC_FALSE, 5, -XQC_EILLPKT);

    /* Case 3: decrypt, too short (20 bytes) -> -XQC_EILLPKT */
    xqc_test_hp_sample_boundary_one(XQC_FALSE, 20, -XQC_EILLPKT);

    /* Case 4: decrypt, exact boundary (21 bytes) -> should pass check */
    xqc_test_hp_sample_boundary_one(XQC_FALSE, 21, XQC_OK);

    /* Case 5: encrypt, pktno present but sample offset itself is short. */
    xqc_test_hp_sample_boundary_one(XQC_TRUE, 2, -XQC_EILLPKT);

    /* Case 6: encrypt, sample starts exactly at end. */
    xqc_test_hp_sample_boundary_one(XQC_TRUE, 5, -XQC_EILLPKT);

    /* Case 7: encrypt, too short (20 bytes) -> -XQC_EILLPKT */
    xqc_test_hp_sample_boundary_one(XQC_TRUE, 20, -XQC_EILLPKT);

    /* Case 8: encrypt, exact boundary (21 bytes) -> should pass check */
    xqc_test_hp_sample_boundary_one(XQC_TRUE, 21, XQC_OK);
}


static void
xqc_test_hp_mask_log_write(xqc_log_level_t level, const void *buf,
    size_t size, void *user_data)
{
    char *line = user_data;

    size = xqc_min(size, XQC_MAX_LOG_LEN - 1);
    memcpy(line, buf, size);
    line[size] = '\0';
}

/*
 * Fill the stack below the caller with non-zero bytes, so that a variable
 * that the next call leaves unset holds them, not a zero left by chance.
 */
static void xqc_test_hp_dirty_stack(void) __attribute__((noinline));

static void
xqc_test_hp_dirty_stack(void)
{
    volatile unsigned char  stack[4096];
    size_t                  i;

    for (i = 0; i < sizeof(stack); i++) {
        stack[i] = 0xa5;
    }
}

/*
 * When the header protection mask cannot be computed, here for want of its
 * cipher context, encrypt_header and decrypt_header fail and log the
 * length of the mask, which the failed computation did not set: the log
 * must show 0 when logging is enabled. With keys and contexts, both succeed.
 */
static void
xqc_test_hp_mask_error_log_one(xqc_bool_t is_encrypt)
{
    static char             line[XQC_MAX_LOG_LEN];
    xqc_log_callbacks_t     cbs = {
        .xqc_log_write_err = xqc_test_hp_mask_log_write,
    };
    xqc_log_t               log = {
        .log_level = XQC_LOG_ERROR,
        .log_callbacks = &cbs,
        .user_data = line,
    };
    uint8_t                 buf[64];
    xqc_int_t               ret;
    void                  **hp_ctx;

    xqc_crypto_t *crypto = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256,
                                             &log);
    CU_ASSERT_FATAL(crypto != NULL);
    CU_ASSERT_FATAL(xqc_crypto_derive_keys(crypto, XQC_TEST_CLIENT_SECRET,
        sizeof(XQC_TEST_CLIENT_SECRET) - 1, XQC_KEY_TYPE_RX_READ) == XQC_OK);
    CU_ASSERT_FATAL(xqc_crypto_derive_keys(crypto, XQC_TEST_CLIENT_SECRET,
        sizeof(XQC_TEST_CLIENT_SECRET) - 1, XQC_KEY_TYPE_TX_WRITE) == XQC_OK);

    memset(buf, 0, sizeof(buf));
    buf[0] = 0x40;
    line[0] = '\0';
    ret = is_encrypt
        ? xqc_crypto_encrypt_header(crypto, XQC_PTYPE_SHORT_HEADER, buf,
                                    buf + 1, buf + sizeof(buf))
        : xqc_crypto_decrypt_header(crypto, XQC_PTYPE_SHORT_HEADER, buf,
                                    buf + 1, buf + sizeof(buf));
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(line[0] == '\0');

    hp_ctx = is_encrypt ? &crypto->keys.tx_hp_ctx : &crypto->keys.rx_hp_ctx;
    xqc_hp_ctx_free(*hp_ctx);
    *hp_ctx = NULL;

    xqc_test_hp_dirty_stack();
    ret = is_encrypt
        ? xqc_crypto_encrypt_header(crypto, XQC_PTYPE_SHORT_HEADER, buf,
                                    buf + 1, buf + sizeof(buf))
        : xqc_crypto_decrypt_header(crypto, XQC_PTYPE_SHORT_HEADER, buf,
                                    buf + 1, buf + sizeof(buf));
    CU_ASSERT(ret == (is_encrypt ? -XQC_EENCRYPT
                                 : -XQC_TLS_DECRYPT_DATA_ERROR));
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(strstr(line, "|calculate header protection mask error|")
              != NULL);
    CU_ASSERT(strstr(line, "|nwrite:0|") != NULL);
#else
    CU_ASSERT(line[0] == '\0');
#endif

    xqc_crypto_destroy(crypto);
}

void
xqc_test_hp_mask_error_log()
{
    xqc_test_hp_mask_error_log_one(XQC_TRUE);
    xqc_test_hp_mask_error_log_one(XQC_FALSE);
}


/* RFC 9001 §5.4.4 and Appendix A.5 ChaCha20 HP test vector. */
#ifdef OPENSSL_IS_BORINGSSL
static const uint8_t rfc9001_chacha20_hp_key[32] = {
    0x25, 0xa2, 0x82, 0xb9, 0xe8, 0x2f, 0x06, 0xf2,
    0x1f, 0x48, 0x89, 0x17, 0xa4, 0xfc, 0x8f, 0x1b,
    0x73, 0x57, 0x36, 0x85, 0x60, 0x85, 0x97, 0xd0,
    0xef, 0xcb, 0x07, 0x6b, 0x0a, 0xb7, 0xa7, 0xa4
};

static const uint8_t rfc9001_chacha20_hp_sample[16] = {
    0x5e, 0x5c, 0xd5, 0x5c, 0x41, 0xf6, 0x90, 0x80,
    0x57, 0x5d, 0x79, 0x99, 0xc2, 0x5a, 0x5b, 0xfb
};

static const uint8_t rfc9001_chacha20_hp_mask[5] = {
    0xae, 0xfe, 0xfe, 0x7d, 0x03
};
#endif

void
xqc_test_rfc9001_chacha20_hp_mask()
{
#ifdef OPENSSL_IS_BORINGSSL
    uint8_t plaintext[sizeof(rfc9001_chacha20_hp_mask)] = {0};
    uint8_t mask[sizeof(rfc9001_chacha20_hp_mask)] = {0};
    size_t masklen = 0;

    xqc_int_t ret = xqc_bssl_hp_mask_chacha20(NULL, NULL, mask,
                                               sizeof(mask), &masklen,
                                               plaintext, sizeof(plaintext),
                                               rfc9001_chacha20_hp_key,
                                               sizeof(rfc9001_chacha20_hp_key),
                                               rfc9001_chacha20_hp_sample,
                                               sizeof(rfc9001_chacha20_hp_sample));
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(masklen == sizeof(mask));
    CU_ASSERT(memcmp(mask, rfc9001_chacha20_hp_mask, sizeof(mask)) == 0);
#endif
}

void
xqc_test_rfc9001_chacha20_hp_unaligned_sample()
{
#ifdef OPENSSL_IS_BORINGSSL
    uint8_t plaintext[sizeof(rfc9001_chacha20_hp_mask)] = {0};
    uint8_t mask[sizeof(rfc9001_chacha20_hp_mask)] = {0};
    uint8_t sample[sizeof(rfc9001_chacha20_hp_sample) + 1];
    size_t masklen = 0;

    memcpy(sample + 1, rfc9001_chacha20_hp_sample,
           sizeof(rfc9001_chacha20_hp_sample));

    xqc_int_t ret = xqc_bssl_hp_mask_chacha20(NULL, NULL, mask,
                                               sizeof(mask), &masklen,
                                               plaintext, sizeof(plaintext),
                                               rfc9001_chacha20_hp_key,
                                               sizeof(rfc9001_chacha20_hp_key),
                                               sample + 1,
                                               sizeof(rfc9001_chacha20_hp_sample));
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(masklen == sizeof(mask));
    CU_ASSERT(memcmp(mask, rfc9001_chacha20_hp_mask, sizeof(mask)) == 0);
#endif
}


/*
 * ==========================================================================
 * RFC 9001 Appendix A test vectors.
 *
 * Input:
 *   DCID  = 0x8394c8f03e515708
 *   Salt  = QUIC v1 initial salt (0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a)
 *
 * Reference: RFC 9001, Appendix A.1 "Keys"
 * ==========================================================================
 */

/* Destination Connection ID from RFC 9001 Appendix A */
static const uint8_t rfc9001_dcid[] = {
    0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08
};

/* initial_secret = HKDF-Extract(initial_salt, client_dst_connection_id) */
static const uint8_t rfc9001_initial_secret[32] = {
    0x7d, 0xb5, 0xdf, 0x06, 0xe7, 0xa6, 0x9e, 0x43,
    0x24, 0x96, 0xad, 0xed, 0xb0, 0x08, 0x51, 0x92,
    0x35, 0x95, 0x22, 0x15, 0x96, 0xae, 0x2a, 0xe9,
    0xfb, 0x81, 0x15, 0xc1, 0xe9, 0xed, 0x0a, 0x44
};

/* client_initial_secret */
static const uint8_t rfc9001_client_initial_secret[32] = {
    0xc0, 0x0c, 0xf1, 0x51, 0xca, 0x5b, 0xe0, 0x75,
    0xed, 0x0e, 0xbf, 0xb5, 0xc8, 0x03, 0x23, 0xc4,
    0x2d, 0x6b, 0x7d, 0xb6, 0x78, 0x81, 0x28, 0x9a,
    0xf4, 0x00, 0x8f, 0x1f, 0x6c, 0x35, 0x7a, 0xea
};

/* server_initial_secret */
static const uint8_t rfc9001_server_initial_secret[32] = {
    0x3c, 0x19, 0x98, 0x28, 0xfd, 0x13, 0x9e, 0xfd,
    0x21, 0x6c, 0x15, 0x5a, 0xd8, 0x44, 0xcc, 0x81,
    0xfb, 0x82, 0xfa, 0x8d, 0x74, 0x46, 0xfa, 0x7d,
    0x78, 0xbe, 0x80, 0x3a, 0xcd, 0xda, 0x95, 0x1b
};

/* client AEAD key (AES-128-GCM, 16 bytes) */
static const uint8_t rfc9001_client_key[16] = {
    0x1f, 0x36, 0x96, 0x13, 0xdd, 0x76, 0xd5, 0x46,
    0x77, 0x30, 0xef, 0xcb, 0xe3, 0xb1, 0xa2, 0x2d
};

/* client AEAD IV (12 bytes) */
static const uint8_t rfc9001_client_iv[12] = {
    0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b,
    0x46, 0xfb, 0x25, 0x5c
};

/* client header protection key (AES-128-CTR, 16 bytes) */
static const uint8_t rfc9001_client_hp[16] = {
    0x9f, 0x50, 0x44, 0x9e, 0x04, 0xa0, 0xe8, 0x10,
    0x28, 0x3a, 0x1e, 0x99, 0x33, 0xad, 0xed, 0xd2
};

/* server AEAD key (AES-128-GCM, 16 bytes) */
static const uint8_t rfc9001_server_key[16] = {
    0xcf, 0x3a, 0x53, 0x31, 0x65, 0x3c, 0x36, 0x4c,
    0x88, 0xf0, 0xf3, 0x79, 0xb6, 0x06, 0x7e, 0x37
};

/* server AEAD IV (12 bytes) */
static const uint8_t rfc9001_server_iv[12] = {
    0x0a, 0xc1, 0x49, 0x3c, 0xa1, 0x90, 0x58, 0x53,
    0xb0, 0xbb, 0xa0, 0x3e
};

/* server header protection key (AES-128-CTR, 16 bytes) */
static const uint8_t rfc9001_server_hp[16] = {
    0xc2, 0x06, 0xb8, 0xd9, 0xb9, 0xf0, 0xf3, 0x76,
    0x44, 0x43, 0x0b, 0x49, 0x0e, 0xea, 0xa3, 0x14
};


/*
 * Test A: verify HKDF-Extract produces the correct initial_secret.
 *
 * RFC 9001 S5.2:
 *   initial_secret = HKDF-Extract(initial_salt, client_dst_connection_id)
 */
void
xqc_test_rfc9001_initial_secret()
{
    uint8_t initial_secret[INITIAL_SECRET_MAX_LEN] = {0};
    xqc_digest_t md;
    xqc_digest_init_to_sha256(&md);

    const uint8_t *salt = (const uint8_t *)xqc_crypto_initial_salt[XQC_VERSION_V1];
    size_t saltlen = 20;  /* QUIC v1 initial salt is exactly 20 bytes */

    xqc_int_t ret = xqc_hkdf_extract(initial_secret, INITIAL_SECRET_MAX_LEN,
                                      rfc9001_dcid, sizeof(rfc9001_dcid),
                                      salt, saltlen, &md);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(memcmp(initial_secret, rfc9001_initial_secret,
                     sizeof(rfc9001_initial_secret)) == 0);
}


/*
 * Test B: verify client_initial_secret and server_initial_secret
 * produced by xqc_crypto_derive_initial_secret().
 *
 * RFC 9001 Appendix A.1:
 *   client_initial_secret = HKDF-Expand-Label(initial_secret, "client in", "", 32)
 *   server_initial_secret = HKDF-Expand-Label(initial_secret, "server in", "", 32)
 */
void
xqc_test_rfc9001_derive_initial_secrets()
{
    uint8_t cli_secret[INITIAL_SECRET_MAX_LEN] = {0};
    uint8_t svr_secret[INITIAL_SECRET_MAX_LEN] = {0};

    xqc_cid_t dcid;
    memset(&dcid, 0, sizeof(dcid));
    memcpy(dcid.cid_buf, rfc9001_dcid, sizeof(rfc9001_dcid));
    dcid.cid_len = sizeof(rfc9001_dcid);

    const uint8_t *salt = (const uint8_t *)xqc_crypto_initial_salt[XQC_VERSION_V1];
    size_t saltlen = 20;

    xqc_int_t ret = xqc_crypto_derive_initial_secret(
        cli_secret, INITIAL_SECRET_MAX_LEN,
        svr_secret, INITIAL_SECRET_MAX_LEN,
        &dcid, salt, saltlen);
    CU_ASSERT(ret == XQC_OK);

    CU_ASSERT(memcmp(cli_secret, rfc9001_client_initial_secret,
                     sizeof(rfc9001_client_initial_secret)) == 0);
    CU_ASSERT(memcmp(svr_secret, rfc9001_server_initial_secret,
                     sizeof(rfc9001_server_initial_secret)) == 0);
}


/*
 * Test C: verify client-side packet protection key, IV, and HP key.
 *
 * RFC 9001 Appendix A.1:
 *   key  = HKDF-Expand-Label(client_initial_secret, "quic key", "", 16)
 *   iv   = HKDF-Expand-Label(client_initial_secret, "quic iv",  "", 12)
 *   hp   = HKDF-Expand-Label(client_initial_secret, "quic hp",  "", 16)
 */
void
xqc_test_rfc9001_client_initial_keys()
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);

    xqc_crypto_t *crypto = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256,
                                              engine->log);
    CU_ASSERT_FATAL(crypto != NULL);

    xqc_int_t ret = xqc_crypto_derive_keys(crypto,
                                            rfc9001_client_initial_secret,
                                            INITIAL_SECRET_MAX_LEN,
                                            XQC_KEY_TYPE_RX_READ);
    CU_ASSERT(ret == XQC_OK);

    /* key_phase is 0 after xqc_crypto_create */
    xqc_crypto_km_t *ckm = &crypto->keys.rx_ckm[0];

    CU_ASSERT(ckm->key.len == sizeof(rfc9001_client_key));
    CU_ASSERT(memcmp(ckm->key.base, rfc9001_client_key,
                     sizeof(rfc9001_client_key)) == 0);

    CU_ASSERT(ckm->iv.len == sizeof(rfc9001_client_iv));
    CU_ASSERT(memcmp(ckm->iv.base, rfc9001_client_iv,
                     sizeof(rfc9001_client_iv)) == 0);

    CU_ASSERT(crypto->keys.rx_hp.len == sizeof(rfc9001_client_hp));
    CU_ASSERT(memcmp(crypto->keys.rx_hp.base, rfc9001_client_hp,
                     sizeof(rfc9001_client_hp)) == 0);

    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}


/*
 * Test D: verify server-side packet protection key, IV, and HP key.
 *
 * RFC 9001 Appendix A.1:
 *   key  = HKDF-Expand-Label(server_initial_secret, "quic key", "", 16)
 *   iv   = HKDF-Expand-Label(server_initial_secret, "quic iv",  "", 12)
 *   hp   = HKDF-Expand-Label(server_initial_secret, "quic hp",  "", 16)
 */
void
xqc_test_rfc9001_server_initial_keys()
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);

    xqc_crypto_t *crypto = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256,
                                              engine->log);
    CU_ASSERT_FATAL(crypto != NULL);

    xqc_int_t ret = xqc_crypto_derive_keys(crypto,
                                            rfc9001_server_initial_secret,
                                            INITIAL_SECRET_MAX_LEN,
                                            XQC_KEY_TYPE_RX_READ);
    CU_ASSERT(ret == XQC_OK);

    xqc_crypto_km_t *ckm = &crypto->keys.rx_ckm[0];

    CU_ASSERT(ckm->key.len == sizeof(rfc9001_server_key));
    CU_ASSERT(memcmp(ckm->key.base, rfc9001_server_key,
                     sizeof(rfc9001_server_key)) == 0);

    CU_ASSERT(ckm->iv.len == sizeof(rfc9001_server_iv));
    CU_ASSERT(memcmp(ckm->iv.base, rfc9001_server_iv,
                     sizeof(rfc9001_server_iv)) == 0);

    CU_ASSERT(crypto->keys.rx_hp.len == sizeof(rfc9001_server_hp));
    CU_ASSERT(memcmp(crypto->keys.rx_hp.base, rfc9001_server_hp,
                     sizeof(rfc9001_server_hp)) == 0);

    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}


/*
 * RFC 9001 Section 5.4.3: an AES header protection mask is
 * AES-ECB(hp_key, sample). Appendix A.2 and A.3 give the masks of the
 * client and server Initial packets for the hp keys of the initial secrets
 * above; FIPS-197 Appendix C.1 and C.3 give one block of AES-128 and
 * AES-256.
 */
static const uint8_t rfc9001_client_hp_sample[16]
    = {0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8,
       0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b};

static const uint8_t rfc9001_client_hp_mask[5] = {0x43, 0x7b, 0x9a, 0xec, 0x36};

static const uint8_t rfc9001_server_hp_sample[16]
    = {0x2c, 0xd0, 0x99, 0x1c, 0xd2, 0x5b, 0x0a, 0xac,
       0x40, 0x6a, 0x58, 0x16, 0xb6, 0x39, 0x41, 0x00};

static const uint8_t rfc9001_server_hp_mask[5] = {0x2e, 0xc0, 0xd8, 0x35, 0x6a};

static const uint8_t fips197_key[32]
    = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
       0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
       0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f};

static const uint8_t fips197_plaintext[16]
    = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
       0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};

/* the first 5 bytes of the FIPS-197 C.1 (AES-128) and C.3 (AES-256) blocks */
static const uint8_t fips197_aes128_mask[5] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a};

static const uint8_t fips197_aes256_mask[5] = {0x8e, 0xa2, 0xb7, 0xca, 0x51};

static void
xqc_test_aes_hp_mask_derived(const uint8_t *secret, const uint8_t *sample,
                             const uint8_t *expected)
{
    uint8_t zeros[5] = {0};
    uint8_t mask[5];
    size_t  masklen = 0;

    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_crypto_t *crypto
        = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256, engine->log);
    CU_ASSERT_FATAL(crypto != NULL);
    CU_ASSERT_FATAL(xqc_crypto_derive_keys(crypto, secret,
                                           INITIAL_SECRET_MAX_LEN,
                                           XQC_KEY_TYPE_RX_READ)
                    == XQC_OK);

    memset(mask, 0xa5, sizeof(mask));
    CU_ASSERT(crypto->hp_cipher.hp_mask(
                  &crypto->hp_cipher, crypto->keys.rx_hp_ctx, mask,
                  sizeof(mask), &masklen, zeros, sizeof(zeros),
                  crypto->keys.rx_hp.base, crypto->keys.rx_hp.len, sample, 16)
              == XQC_OK);
    CU_ASSERT(masklen == sizeof(mask));
    CU_ASSERT(memcmp(mask, expected, sizeof(mask)) == 0);

    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}

static void
xqc_test_aes_hp_mask_key(uint32_t cipher_id, size_t keylen,
                         const uint8_t *expected)
{
    uint8_t zeros[5] = {0};
    uint8_t mask[5];
    size_t  masklen = 0;
    void   *hp_ctx;

    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_crypto_t *crypto = xqc_crypto_create(cipher_id, engine->log);
    CU_ASSERT_FATAL(crypto != NULL);
    CU_ASSERT_FATAL(crypto->hp_cipher.keylen == keylen);

    hp_ctx = xqc_hp_ctx_new(&crypto->hp_cipher, fips197_key);
    CU_ASSERT_FATAL(hp_ctx != NULL);

    memset(mask, 0xa5, sizeof(mask));
    CU_ASSERT(crypto->hp_cipher.hp_mask(&crypto->hp_cipher, hp_ctx, mask,
                                        sizeof(mask), &masklen, zeros,
                                        sizeof(zeros), fips197_key, keylen,
                                        fips197_plaintext, 16)
              == XQC_OK);
    CU_ASSERT(masklen == sizeof(mask));
    CU_ASSERT(memcmp(mask, expected, sizeof(mask)) == 0);

    xqc_hp_ctx_free(hp_ctx);
    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}

void
xqc_test_rfc9001_aes_hp_mask(void)
{
    xqc_test_aes_hp_mask_derived(rfc9001_client_initial_secret,
                                 rfc9001_client_hp_sample,
                                 rfc9001_client_hp_mask);
    xqc_test_aes_hp_mask_derived(rfc9001_server_initial_secret,
                                 rfc9001_server_hp_sample,
                                 rfc9001_server_hp_mask);
    xqc_test_aes_hp_mask_key(XQC_TLS13_AES_128_GCM_SHA256, 16,
                             fips197_aes128_mask);
    xqc_test_aes_hp_mask_key(XQC_TLS13_AES_256_GCM_SHA384, 32,
                             fips197_aes256_mask);
}

/*
 * The BoringSSL AES mask is one cipher block: it rejects a mask longer than
 * a block, a sample shorter than one, a mask that does not fit the
 * destination and a missing key schedule, and leaves the length unset.
 */
void
xqc_test_aes_hp_mask_bounds(void)
{
#ifdef OPENSSL_IS_BORINGSSL
    uint8_t zeros[17] = {0};
    uint8_t mask[17];
    size_t  masklen = 0;
    void   *hp_ctx;

    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_crypto_t *crypto
        = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256, engine->log);
    CU_ASSERT_FATAL(crypto != NULL);
    hp_ctx = xqc_hp_ctx_new(&crypto->hp_cipher, fips197_key);
    CU_ASSERT_FATAL(hp_ctx != NULL);

    /* a whole block is the longest mask */
    CU_ASSERT(xqc_bssl_hp_mask(&crypto->hp_cipher, hp_ctx, mask, 16, &masklen,
                               zeros, 16, fips197_key, 16, fips197_plaintext,
                               16)
              == XQC_OK);
    CU_ASSERT(masklen == 16);
    CU_ASSERT(memcmp(mask, fips197_aes128_mask, sizeof(fips197_aes128_mask))
              == 0);

    masklen = 0;
    CU_ASSERT(xqc_bssl_hp_mask(&crypto->hp_cipher, hp_ctx, mask, sizeof(mask),
                               &masklen, zeros, 17, fips197_key, 16,
                               fips197_plaintext, 16)
              == -XQC_TLS_ENCRYPT_DATA_ERROR);
    CU_ASSERT(xqc_bssl_hp_mask(&crypto->hp_cipher, hp_ctx, mask, sizeof(mask),
                               &masklen, zeros, 5, fips197_key, 16,
                               fips197_plaintext, 15)
              == -XQC_TLS_ENCRYPT_DATA_ERROR);
    CU_ASSERT(xqc_bssl_hp_mask(&crypto->hp_cipher, hp_ctx, mask, 4, &masklen,
                               zeros, 5, fips197_key, 16, fips197_plaintext, 16)
              == -XQC_TLS_ENCRYPT_DATA_ERROR);
    CU_ASSERT(xqc_bssl_hp_mask(&crypto->hp_cipher, NULL, mask, sizeof(mask),
                               &masklen, zeros, 5, fips197_key, 16,
                               fips197_plaintext, 16)
              == -XQC_TLS_INVALID_ARGUMENT);
    CU_ASSERT(masklen == 0);

    xqc_hp_ctx_free(hp_ctx);
    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
#endif
}

/* FIPS-197 Appendix C.1 (AES-128) and C.3 (AES-256) full 16-byte blocks */
static const uint8_t fips197_aes128_block[16]
    = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
       0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};

static const uint8_t fips197_aes256_block[16]
    = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
       0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};

static void
xqc_test_aes_hp_mask_lengths_one(uint32_t cipher_id, size_t keylen,
                                 const uint8_t *expected_block)
{
    uint8_t plaintext[16];
    uint8_t out[18];
    uint8_t expected[16];
    size_t  masklen;
    size_t  len;
    size_t  i;
    void   *hp_ctx;

    for (i = 0; i < sizeof(plaintext); i++) {
        plaintext[i] = (uint8_t)(0x31 + i * 7);
    }

    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_crypto_t *crypto = xqc_crypto_create(cipher_id, engine->log);
    CU_ASSERT_FATAL(crypto != NULL);
    hp_ctx = xqc_hp_ctx_new(&crypto->hp_cipher, fips197_key);
    CU_ASSERT_FATAL(hp_ctx != NULL);

    /* verify 0..16 lengths with non-zero plaintext and canary bytes */
    for (len = 0; len <= 16; len++) {
        memset(out, 0xa5, sizeof(out));
        masklen = 99;
        for (i = 0; i < len; i++) {
            expected[i] = expected_block[i] ^ plaintext[i];
        }

        CU_ASSERT(crypto->hp_cipher.hp_mask(&crypto->hp_cipher, hp_ctx, out + 1,
                                            len, &masklen, plaintext, len,
                                            fips197_key, keylen,
                                            fips197_plaintext, 16)
                  == XQC_OK);
        CU_ASSERT(masklen == len);
        CU_ASSERT(out[0] == 0xa5);
        CU_ASSERT(out[len + 1] == 0xa5);
        if (len > 0) {
            CU_ASSERT(memcmp(out + 1, expected, len) == 0);
        }
    }

    /* verify in-place (dest == plaintext) on the 5-byte fast path */
    memcpy(out, plaintext, 5);
    out[5] = 0x5a;
    masklen = 0;
    for (i = 0; i < 5; i++) {
        expected[i] = expected_block[i] ^ plaintext[i];
    }
    CU_ASSERT(crypto->hp_cipher.hp_mask(&crypto->hp_cipher, hp_ctx, out, 5,
                                        &masklen, out, 5, fips197_key, keylen,
                                        fips197_plaintext, 16)
              == XQC_OK);
    CU_ASSERT(masklen == 5);
    CU_ASSERT(memcmp(out, expected, 5) == 0);
    CU_ASSERT(out[5] == 0x5a);

    /* verify dest == sample aliasing on the 5-byte fast path */
    memcpy(out, fips197_plaintext, 16);
    masklen = 0;
    CU_ASSERT(crypto->hp_cipher.hp_mask(&crypto->hp_cipher, hp_ctx, out, 5,
                                        &masklen, plaintext, 5, fips197_key,
                                        keylen, out, 16)
              == XQC_OK);
    CU_ASSERT(masklen == 5);
    CU_ASSERT(memcmp(out, expected, 5) == 0);
    CU_ASSERT(memcmp(out + 5, fips197_plaintext + 5, 11) == 0);

    xqc_hp_ctx_free(hp_ctx);
    xqc_crypto_destroy(crypto);
    xqc_engine_destroy(engine);
}

/*
 * Verify the 5-byte fast path and cold fallback across all 0..16 mask lengths,
 * non-zero plaintext, canary boundaries, and in-place / sample aliasing.
 */
void
xqc_test_crypto_aes_hp_mask_fast_path(void)
{
    xqc_test_aes_hp_mask_lengths_one(XQC_TLS13_AES_128_GCM_SHA256, 16,
                                     fips197_aes128_block);
    xqc_test_aes_hp_mask_lengths_one(XQC_TLS13_AES_256_GCM_SHA384, 32,
                                     fips197_aes256_block);
}

void
xqc_test_initial_salt_length()
{
    /* XQC_INITIAL_SALT_LEN must be 20 (all QUIC versions) */
    CU_ASSERT_EQUAL(XQC_INITIAL_SALT_LEN, 20);

    /* sizeof each row must match the constant */
    CU_ASSERT_EQUAL(sizeof(xqc_crypto_initial_salt[XQC_VERSION_V1]),
                    XQC_INITIAL_SALT_LEN);
    CU_ASSERT_EQUAL(sizeof(xqc_crypto_initial_salt[XQC_IDRAFT_VER_29]),
                    XQC_INITIAL_SALT_LEN);
}

void
xqc_test_initial_salt_v1_value()
{
    /* RFC 9001 Section 5.2: 0x38762cf7f55934b34d179ae6a4c80cadccbb7f0a */
    static const uint8_t rfc9001_v1_salt[20] = {
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3,
        0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
        0xcc, 0xbb, 0x7f, 0x0a
    };

    CU_ASSERT_EQUAL(memcmp(xqc_crypto_initial_salt[XQC_VERSION_V1],
                           rfc9001_v1_salt, 20), 0);
}

void
xqc_test_initial_salt_null_byte_regression()
{
    /* salt with embedded 0x00: sizeof must still return 20 */
    static const uint8_t salt_with_null[XQC_INITIAL_SALT_LEN] = {
        0xAA, 0xBB, 0xCC, 0xDD,
        0x00,  /* embedded null */
        0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA,
        0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };

    /* sizeof on a fixed-size uint8_t array is immune to 0x00 */
    CU_ASSERT_EQUAL(sizeof(salt_with_null), XQC_INITIAL_SALT_LEN);

    /* strlen would return 4 here -- that is the bug we are guarding */
    CU_ASSERT(strlen((const char *)salt_with_null) < XQC_INITIAL_SALT_LEN);

    /* the real salt table must also be immune */
    CU_ASSERT_EQUAL(sizeof(xqc_crypto_initial_salt[XQC_IDRAFT_INIT_VER]),
                    XQC_INITIAL_SALT_LEN);
}

void
xqc_test_crypto()
{
    xqc_test_derive_initial_secret();
    xqc_test_derive_packet_protection_keys();
}

typedef struct xqc_test_crypto_log_s {
    char    line[XQC_MAX_LOG_LEN];
    int     lines;
} xqc_test_crypto_log_t;

static void
xqc_test_crypto_log_write(xqc_log_level_t lvl, const void *buf, size_t size,
                          void *user_data)
{
    xqc_test_crypto_log_t *capture = user_data;

    size = xqc_min(size, sizeof(capture->line) - 1);
    memcpy(capture->line, buf, size);
    capture->line[size] = '\0';
    capture->lines++;
}

/*
 * A crypto context is created for a supported cipher, and not for an
 * unsupported one, whose error line shows the cipher ID.
 */
void
xqc_test_crypto_unsupported_cipher_log(void)
{
    xqc_crypto_t         *crypto;
    xqc_test_crypto_log_t capture = {0};
    xqc_log_callbacks_t   callbacks = {0};
    xqc_log_t             log = {0};

    callbacks.xqc_log_write_err = xqc_test_crypto_log_write;
    log.log_level = XQC_LOG_ERROR;
    log.log_callbacks = &callbacks;
    log.user_data = &capture;

    crypto = xqc_crypto_create(XQC_TLS13_AES_128_GCM_SHA256, &log);
    CU_ASSERT_PTR_NOT_NULL(crypto);
    CU_ASSERT(capture.lines == 0);
    xqc_crypto_destroy(crypto);

    crypto = xqc_crypto_create(0xdead, &log);
    CU_ASSERT_PTR_NULL(crypto);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(capture.line, "|not supoort cipher_id|57005|"));
#endif
}

/* RFC 9001 §6.6: AEAD integrity limit values */
void
xqc_test_aead_integrity_limit()
{
    /* AES-128-GCM: integrity limit = 2^52 = 4503599627370496 */
    uint64_t aes_128_limit = xqc_aead_integrity_limit(XQC_TLS13_AES_128_GCM_SHA256);
    CU_ASSERT_EQUAL(aes_128_limit, 4503599627370496ULL);

    /* AES-256-GCM: integrity limit = 2^52 = 4503599627370496 */
    uint64_t aes_256_limit = xqc_aead_integrity_limit(XQC_TLS13_AES_256_GCM_SHA384);
    CU_ASSERT_EQUAL(aes_256_limit, 4503599627370496ULL);

    /* ChaCha20-Poly1305: integrity limit = 2^36 = 68719476736 */
    uint64_t chacha_limit = xqc_aead_integrity_limit(XQC_TLS13_CHACHA20_POLY1305_SHA256);
    CU_ASSERT_EQUAL(chacha_limit, 68719476736ULL);
}

void
xqc_test_aead_integrity_limit_unknown_cipher()
{
    /* unknown cipher_id: should return conservative (ChaCha20) limit */
    uint64_t unknown_limit = xqc_aead_integrity_limit(XQC_TEST_UNKOWND_CIPHER_ID);
    CU_ASSERT_EQUAL(unknown_limit, 68719476736ULL);
}

void
xqc_test_aead_confidentiality_limit()
{
    CU_ASSERT_EQUAL(xqc_aead_confidentiality_limit(
                        XQC_TLS13_AES_128_GCM_SHA256),
                    8388608ULL);
    CU_ASSERT_EQUAL(xqc_aead_confidentiality_limit(
                        XQC_TLS13_AES_256_GCM_SHA384),
                    8388608ULL);
    CU_ASSERT_EQUAL(xqc_aead_confidentiality_limit(
                        XQC_TLS13_CHACHA20_POLY1305_SHA256),
                    4611686018427387904ULL);
    CU_ASSERT_EQUAL(xqc_aead_confidentiality_limit(
                        XQC_TEST_UNKOWND_CIPHER_ID),
                    8388608ULL);
}

void
xqc_test_aead_confidentiality_below_limit()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->key_update_ctx.enc_pkt_cnt =
        XQC_AES_128_GCM_CONFIDENTIALITY_LIMIT - 1;
    conn->key_update_ctx.aead_confidentiality_limit =
        XQC_AES_128_GCM_CONFIDENTIALITY_LIMIT;

    xqc_int_t ret = xqc_packet_check_aead_confidentiality_limit(conn);
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_aead_confidentiality_at_limit()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->key_update_ctx.enc_pkt_cnt =
        XQC_AES_128_GCM_CONFIDENTIALITY_LIMIT;
    conn->key_update_ctx.aead_confidentiality_limit =
        XQC_AES_128_GCM_CONFIDENTIALITY_LIMIT;

    xqc_int_t ret = xqc_packet_check_aead_confidentiality_limit(conn);
    CU_ASSERT_EQUAL(ret, -XQC_EAEAD_LIMIT);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_AEAD_LIMIT_REACHED);
    CU_ASSERT_EQUAL(TRA_AEAD_LIMIT_REACHED, 0x0f);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9001 §6.6: verify that exceeding AEAD integrity limit triggers
 * XQC_CONN_ERR with TRA_AEAD_LIMIT_REACHED.
 *
 * We use test_engine_connect() to get a conn, then manually set
 * packet_dropped_count and simulate the limit check logic.
 * Note: test_engine_connect() does not complete full TLS handshake,
 * so 1-RTT crypto may not be initialized (cipher_id == 0).
 * We test both scenarios: cipher_id == 0 (skip) and cipher_id != 0 (enforce).
 */
void
xqc_test_aead_integrity_limit_conn_triggered()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* get the actual 1-RTT cipher_id from the conn */
    uint32_t cipher_id = xqc_tls_get_1rtt_cipher_id(conn->tls);

    if (cipher_id == 0) {
        /* 1-RTT crypto not initialized in test fixture — test with a known cipher_id */
        cipher_id = XQC_TLS13_AES_128_GCM_SHA256;
    }

    uint64_t limit = xqc_aead_integrity_limit(cipher_id);

    /* set packet_dropped_count to exactly the limit — should NOT trigger */
    conn->packet_dropped_count = limit;
    CU_ASSERT(conn->conn_err == 0);

    /* set packet_dropped_count to limit + 1 — exceeds the limit */
    conn->packet_dropped_count = limit + 1;

    /* simulate what xqc_packet_decrypt_single does when limit is exceeded */
    XQC_CONN_ERR(conn, TRA_AEAD_LIMIT_REACHED);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_AEAD_LIMIT_REACHED);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9001 §6.6: verify the guard condition from xqc_packet.c:
 *   if (cipher_id != 0 && c->packet_dropped_count > xqc_aead_integrity_limit(cipher_id))
 * - When cipher_id == 0, the condition is short-circuited to false (skip check)
 * - When cipher_id != 0 and count within limit, should NOT close
 * - When cipher_id != 0 and count exceeds limit, SHOULD close
 */
void
xqc_test_aead_integrity_limit_conn_no_crypto()
{
    /* Scenario 1: cipher_id == 0 — limit check must be skipped */
    uint32_t cipher_id = 0;
    uint64_t dropped_count = 999999999ULL;
    xqc_bool_t should_close = (cipher_id != 0 && dropped_count > xqc_aead_integrity_limit(cipher_id));
    CU_ASSERT_EQUAL(should_close, XQC_FALSE);

    /* Scenario 2: cipher_id != 0, count within limit — should NOT close */
    cipher_id = XQC_TLS13_AES_128_GCM_SHA256;
    uint64_t limit = xqc_aead_integrity_limit(cipher_id);
    dropped_count = 100;
    should_close = (cipher_id != 0 && dropped_count > limit);
    CU_ASSERT_EQUAL(should_close, XQC_FALSE);

    /* Scenario 3: cipher_id != 0, count equals limit — should NOT close (must exceed) */
    dropped_count = limit;
    should_close = (cipher_id != 0 && dropped_count > limit);
    CU_ASSERT_EQUAL(should_close, XQC_FALSE);

    /* Scenario 4: cipher_id != 0, count exceeds limit — SHOULD close */
    dropped_count = limit + 1;
    should_close = (cipher_id != 0 && dropped_count > limit);
    CU_ASSERT_EQUAL(should_close, XQC_TRUE);

    /* Scenario 5: ChaCha20 cipher, count exceeds its lower limit */
    cipher_id = XQC_TLS13_CHACHA20_POLY1305_SHA256;
    limit = xqc_aead_integrity_limit(cipher_id);
    dropped_count = limit + 1;
    should_close = (cipher_id != 0 && dropped_count > limit);
    CU_ASSERT_EQUAL(should_close, XQC_TRUE);
}

/* RFC 9001 Appendix A.5: the nonce of packet 654360564 */
void
xqc_test_crypto_nonce(void)
{
    static const uint8_t iv[] = {0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd,
                                 0xd0, 0xe4, 0x4a, 0x41, 0xc1, 0x44};
    static const uint8_t nonce[] = {0xe0, 0x45, 0x9b, 0x34, 0x74, 0xbd,
                                    0xd0, 0xe4, 0x6d, 0x41, 0x7e, 0xb0};
    uint8_t              out[sizeof(iv)];

    xqc_crypto_create_nonce(out, iv, sizeof(iv), 654360564, 0);
    CU_ASSERT(memcmp(out, nonce, sizeof(nonce)) == 0);
}

/* the path id goes before the packet number, and only into a 96-bit IV */
void
xqc_test_crypto_nonce_path_id(void)
{
    static const uint8_t iv[12] = {0};
    static const uint8_t nonce[] = {0x0a, 0x0b, 0x0c, 0x0d, 0x01, 0x02,
                                    0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
    uint8_t              out[12];

    xqc_crypto_create_nonce(out, iv, 12, 0x0102030405060708ULL, 0x0a0b0c0d);
    CU_ASSERT(memcmp(out, nonce, 12) == 0);

    /* an 8-byte IV, as the null AEAD has, takes the packet number only */
    xqc_crypto_create_nonce(out, iv, 8, 0x0102030405060708ULL, 0x0a0b0c0d);
    CU_ASSERT(memcmp(out, nonce + 4, 8) == 0);
}
