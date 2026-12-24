/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_TP_TEST_H_
#define _XQC_TP_TEST_H_

void xqc_test_transport_params();
void xqc_test_retry_scid_decode_role(void);
void xqc_test_max_ack_delay_default_when_absent(void);
void xqc_test_max_ack_delay_valid_boundary(void);
void xqc_test_max_ack_delay_invalid_boundary(void);
void xqc_test_max_udp_payload_size_valid_boundary(void);
void xqc_test_max_udp_payload_size_invalid_boundary(void);
void xqc_test_tp_value_not_longer_than_len(void);
void xqc_test_tp_len_past_end(void);
void xqc_test_tp_value_matches_len_decodes(void);
void xqc_test_tp_receive_timestamps_exponent(void);
void xqc_test_tp_receive_timestamps_exponent_truncated(void);
void xqc_test_tp_fec_schemes(void);
void xqc_test_tp_fec_schemes_truncated(void);
void xqc_test_tp_cid_overflow();
void xqc_test_active_cid_limit_minimum();
void xqc_test_check_transport_params_cids();
void xqc_test_init_max_path_id_valid_boundary(void);
void xqc_test_init_max_path_id_invalid_boundary(void);
void xqc_test_init_max_path_id_local_settings(void);
void xqc_test_mp_max_path_id_invalid(void);
void xqc_test_mp_max_path_id_valid(void);
void xqc_test_init_max_path_id_zero(void);

void xqc_test_max_receive_timestamps_per_ack_large(void);
void xqc_test_max_receive_timestamps_per_ack_trailing_byte(void);

#endif
