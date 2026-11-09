/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_PROCESS_FRAME_TEST_H_INCLUDED_
#define _XQC_PROCESS_FRAME_TEST_H_INCLUDED_

void xqc_test_process_frame();

/* CWE-770: PATH_CHALLENGE flood response amplification */
void xqc_test_path_response_coalescing_single_datagram(void);
void xqc_test_path_response_coalescing_spill_boundary(void);
void xqc_test_path_response_single_challenge_unchanged(void);
void xqc_test_path_response_no_coalesce_into_probe_packet(void);
void xqc_test_path_response_no_coalesce_across_paths(void);
void xqc_test_path_response_scan_limit_bounded(void);
void xqc_test_path_response_budget_exhausted_drops(void);
void xqc_test_path_response_budget_allows_coalesce(void);
void xqc_test_path_challenge_stream_tail_normal(void);
void xqc_test_path_challenge_stream_tail_budget_full(void);
void xqc_test_path_challenge_truncated_tail_budget_full(void);

void xqc_test_multipath_frames_require_negotiation(void);

void xqc_test_multipath_version_requires_negotiation(void);

void xqc_test_negotiated_multipath_frozen_frame(void);

void xqc_test_mp_server_delays_path_without_peer_cid(void);

void xqc_test_mp_server_path_cid_after_challenge(void);

void xqc_test_mp_server_path_frames_after_challenge(void);

void xqc_test_mp_server_ignores_abandoned_path_id(void);

void xqc_test_mp_server_path_limit_keeps_connection(void);

void xqc_test_mp_server_path_alloc_failure_delays(void);

void xqc_test_mp_path_create_result(void);

void xqc_test_mp_server_path_without_challenge(void);

void xqc_test_mp_server_path_without_challenge_refused(void);

void xqc_test_parse_padding_frame();

#ifdef XQC_PING_ATTACK_PROTECT
void xqc_test_initial_ping_before_crypto_accepted(void);

void xqc_test_initial_ping_without_crypto_rejected(void);
#endif

void xqc_test_large_ack_frame();

void xqc_test_ack_range_zero_boundary(void);

void xqc_test_ack_range_negative_rejected(void);
void xqc_test_ack_frame_64_bit_ranges(void);
void xqc_test_ack_delay_saturates(void);

void xqc_test_stream_frame_offset_overflow();

void xqc_test_crypto_frame_previous_level_boundary();

void xqc_test_crypto_frame_previous_level_extension();

void xqc_test_crypto_frame_initial_at_0rtt_boundary();

void xqc_test_crypto_frame_initial_0rtt_reordering();

void xqc_test_crypto_frame_initial_at_0rtt_extension();

void xqc_test_crypto_frame_in_0rtt_rejected();

void xqc_test_crypto_frame_in_initial_accepted();

void xqc_test_crypto_frame_in_handshake_accepted();

void xqc_test_crypto_frame_in_short_header_accepted();

void xqc_test_crypto_frame_dispatched_via_xqc_process_frame();

void xqc_test_crypto_in_0rtt_emits_connection_close();

void xqc_test_ack_ecn_normal_parse();

void xqc_test_ack_plain_regression();

void xqc_test_ack_ecn_truncated();

void xqc_test_ack_ecn_followed_by_ping();

void xqc_test_new_conn_id_zero_len_cid(void);

void xqc_test_gen_new_conn_id_frame_min_cid(void);

void xqc_test_gen_new_conn_id_frame_zero_cid(void);

void xqc_test_new_conn_id_active_limit_accept(void);

void xqc_test_new_conn_id_active_limit_exceeded(void);

void xqc_test_frame_event_log_fields(void);

void xqc_test_conn_close_application_error_type(void);

void xqc_test_conn_close_transport_error_type_overlap(void);

void xqc_test_new_token_frame_qlog(void);

void xqc_test_new_token_frame_saved(void);

void xqc_test_new_token_frame_without_save_token(void);

void xqc_test_conn_close_reason_truncated(void);

void xqc_test_conn_close_valid_packet_types(void);

void xqc_test_conn_close_app_error_in_handshake_rejected(void);

void xqc_test_peer_key_update_error_not_0rtt(void);

/* RFC 9000 stream directionality checks */
void xqc_test_reset_stream_on_send_only_stream(void);

void xqc_test_reset_stream_on_send_only_stream_server(void);

void xqc_test_reset_stream_on_recv_only_stream_accepted(void);

void xqc_test_process_reset_stream_on_bidirectional_stream(void);

void xqc_test_process_reset_stream_on_recv_only_stream(void);

void xqc_test_stream_close_send_only(void);

void xqc_test_stream_close_recv_only(void);

void xqc_test_stream_close_bidirectional(void);

void xqc_test_stream_close_after_data_recvd(void);

void xqc_test_stream_close_data_recvd_bidirectional(void);

void xqc_test_reset_stream_final_size_accepted(void);

void xqc_test_reset_stream_final_size_too_small(void);

void xqc_test_stop_sending_on_recv_only_stream(void);

void xqc_test_stop_sending_on_recv_only_stream_server(void);

void xqc_test_stop_sending_on_send_only_stream_accepted(void);

void xqc_test_max_stream_data_on_recv_only_stream(void);

void xqc_test_max_stream_data_on_recv_only_stream_server(void);

void xqc_test_max_stream_data_on_send_only_stream(void);

void xqc_test_stream_frame_on_send_only_stream(void);

void xqc_test_stream_frame_on_send_only_stream_server(void);

void xqc_test_stream_frame_on_recv_only_stream_accepted(void);

void xqc_test_stream_frame_on_local_uncreated_stream(void);

void xqc_test_stream_frame_on_local_closed_stream_tolerated(void);

#endif /* _XQC_PROCESS_FRAME_TEST_H_INCLUDED_ */
