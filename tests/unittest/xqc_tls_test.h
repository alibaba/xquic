/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_TLS_TEST_INCLUDE_
#define _XQC_TLS_TEST_INCLUDE_

void xqc_test_tls(void);
#ifdef XQC_TEST_WRAP_TRUST_PATHS
void xqc_test_client_trust_store_failure(void);
#endif
void xqc_test_tls_default_ca_trusted(void);
void xqc_test_tls_default_ca_unknown(void);
void xqc_test_tls_default_ca_hostname_mismatch(void);
void xqc_test_tls_default_cert_with_sni(void);
void xqc_test_tls_default_cert_without_sni(void);
void xqc_test_tls_session_ticket_timeout(void);
void xqc_test_tls_ctx_alpn_list(void);
void xqc_test_tls_client_session_ticket(void);
void xqc_test_tls_key_update_discards_retired_keys(void);
void xqc_test_tls_key_update_keeps_retired_keys(void);
void xqc_test_tls_key_update_responder_keeps_retired_keys(void);
void xqc_test_tls_key_update_forged_key_phase(void);
void xqc_test_tls_key_update_old_keys_after_newer(void);
void xqc_test_tls_key_update_on_second_path(void);
void xqc_test_tls_key_update_on_created_path(void);

#endif
