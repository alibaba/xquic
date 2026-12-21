/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_CONN_TEST_H
#define XQC_CONN_TEST_H

void xqc_test_conn_create();
void xqc_test_conn_destroy_stats_null_safety(void);
void xqc_test_engine_destroy_live_conn_requeue_guard(void);
void xqc_test_conn_destroy_null_log_cleanup(void);
void xqc_test_conn_client_peer_addr(void);
void xqc_test_conn_client_peer_addr_too_long(void);
void xqc_test_datagram_transport_param_65536(void);
void xqc_test_datagram_transport_param_varint_max(void);
void xqc_test_conn_idle_timeout();
void xqc_test_conn_next_wakeup_path_timers(void);
void xqc_test_conn_pmtud_deferred_until_handshake();
void xqc_test_conn_pmtud_starts_after_handshake();
void xqc_test_conn_addr_str_full_text(void);
void xqc_test_path_addr_str_full_text(void);
void xqc_test_conn_pmtud_force_enable();
void xqc_test_conn_pmtud_legacy_compatibility();
void xqc_test_conn_public_local_trans_settings(void);
void xqc_test_conn_public_local_trans_settings_no_conn(void);
void xqc_test_conn_early_data_reject();
void xqc_test_conn_early_data_reject_flow_ctl();
void xqc_test_high_pri_stream_data_limited_by_cwnd(void);
void xqc_test_high_pri_stream_data_within_cwnd(void);
void xqc_test_high_pri_control_limited_by_cwnd(void);
void xqc_test_high_pri_send_held_back(void);
void xqc_test_high_pri_send_batch_held_back(void);
void xqc_test_key_update_old_key_retention();
void xqc_test_conn_closed_path_perf_class(void);
void xqc_test_conn_open_path_perf_class(void);
void xqc_test_conn_sched_min_srtt_of_active_paths(void);
void xqc_test_conn_sched_min_srtt_skips_inactive_paths(void);

/* RFC 9000 §20.1 CRYPTO_ERROR dynamic construction */
void xqc_test_conn_tls_error_cb_constructs_crypto_error();
void xqc_test_conn_crypto_error_base_value();
void xqc_test_burst_qlog_parameters(void);
void xqc_test_burst_pacing_charges_in_flight_only(void);
void xqc_test_transport_error_code_passthrough(void);
void xqc_test_0rtt_error_wire_codes(void);
void xqc_test_conn_close_transport_crypto_namespace(void);
void xqc_test_conn_session_ticket_saved(void);
void xqc_test_conn_session_ticket_without_save_session_cb(void);
void xqc_test_conn_close_application_namespace(void);
void xqc_test_conn_linger_close_extended_by_ack(void);
void xqc_test_conn_linger_close_not_shortened(void);
void xqc_test_conn_linger_close_timeout_kept(void);
void xqc_test_conn_close_reason_phrase(void);
void xqc_test_conn_close_reason_no_space(void);
void xqc_test_conn_close_reason_too_long(void);
void xqc_test_conn_closing_state_from_close_sent(void);
void xqc_test_conn_close_sent_after_closing_period(void);
void xqc_test_conn_close_blocked_until_sent(void);
void xqc_test_conn_close_blocked_then_peer_close(void);
void xqc_test_conn_close_blocked_then_reset(void);
void xqc_test_conn_close_blocked_idle_timeout(void);
void xqc_test_conn_peer_close_draining(void);
void xqc_test_conn_stateless_reset_draining(void);
void xqc_test_conn_tls_error_first_writer_wins();
void xqc_test_conn_cert_verify_by_application(void);
void xqc_test_conn_cert_verify_without_callback(void);
void xqc_test_conn_tls_error_cb_alert_zero();
void xqc_test_conn_tls_error_cb_max_alert();

/* 0-RTT transport parameter validation (issue #717, RFC 9000 Section 7.4.1) */
void xqc_test_0rtt_params_all_equal(void);
void xqc_test_0rtt_params_all_increased(void);
void xqc_test_0rtt_params_each_reduced(void);

/* RFC 9000 §7.4.1: forbidden remembered fields must be reset (issue #672) */
void xqc_test_early_params_forbidden_fields_reset(void);

/* issue #672 computation-level coverage: ungated consumers of remote settings */
void xqc_test_0rtt_calc_pto_ignores_stale_max_ack_delay(void);
void xqc_test_0rtt_persistent_congestion_default_max_ack_delay(void);
void xqc_test_pto_space_no_max_ack_delay_before_confirm(void);
void xqc_test_0rtt_ack_delay_exponent_default_in_parse(void);
void xqc_test_0rtt_remote_mad_timeline(void);

/* ALPN negotiation tests (issue #709) */
void xqc_test_alpn_error_code_value(void);
void xqc_test_alpn_server_cb_propagates_error(void);
void xqc_test_alpn_client_handshake_no_alpn(void);
void xqc_test_ack_delay_from_largest_packet(void);
void xqc_test_ack_delay_after_ranges_pruned(void);

#endif
