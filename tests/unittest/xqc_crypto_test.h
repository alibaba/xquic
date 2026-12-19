/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_CRYPTO_TEST_INCLUDE_
#define _XQC_CRYPTO_TEST_INCLUDE_

void xqc_test_crypto();
void xqc_test_crypto_unsupported_cipher_log(void);
void xqc_test_hp_sample_boundary();
void xqc_test_hp_mask_error_log();
void xqc_test_rfc9001_chacha20_hp_mask();
void xqc_test_rfc9001_chacha20_hp_unaligned_sample();
void xqc_test_crypto_nonce(void);
void xqc_test_crypto_nonce_path_id(void);
void xqc_test_initial_salt_length();
void xqc_test_initial_salt_v1_value();
void xqc_test_initial_salt_null_byte_regression();

/* RFC 9001 Appendix A test vector verification */
void xqc_test_rfc9001_initial_secret();
void xqc_test_rfc9001_derive_initial_secrets();
void xqc_test_rfc9001_client_initial_keys();
void xqc_test_rfc9001_server_initial_keys();
void xqc_test_rfc9001_aes_hp_mask(void);
void xqc_test_aes_hp_mask_bounds(void);
void xqc_test_crypto_aes_hp_mask_fast_path(void);

/* RFC 9001 §6.6 AEAD integrity limit */
void xqc_test_aead_integrity_limit();
void xqc_test_aead_integrity_limit_unknown_cipher();
void xqc_test_aead_integrity_limit_conn_triggered();
void xqc_test_aead_integrity_limit_conn_no_crypto();

/* RFC 9001 Section 6.6 AEAD confidentiality limit */
void xqc_test_aead_confidentiality_limit();
void xqc_test_aead_confidentiality_below_limit();
void xqc_test_aead_confidentiality_at_limit();

#endif
