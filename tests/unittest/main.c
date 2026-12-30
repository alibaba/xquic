/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <stdio.h>
#include <string.h>
#include <CUnit/Basic.h>
#include <CUnit/CUnit.h>

#include <xquic/xqc_configure.h>
#ifdef XQC_ENABLE_WEBTRANSPORT
#include "xqc_webtransport_h3_stream_test.h"
#include "xqc_webtransport_test.h"
#include "xqc_webtransport_msg_test.h"
#include "xqc_webtransport_version_test.h"
#endif

#include "xqc_random_test.h"
#include "xqc_test_log_test.h"
#include "xqc_reliable_reset_test.h"
#include "xqc_reset_stream_frame_test.h"
#include "xqc_pq_test.h"
#include "xqc_conn_test.h"
#include "xqc_engine_test.h"
#include "xqc_common_test.h"
#include "xqc_vint_test.h"
#ifdef XQC_ENABLE_MOQ
#include "xqc_loc_msf_test.h"
#include "xqc_moqt_codec_test.h"
#include "xqc_moqt_interop_test.h"
#include "xqc_moqt_quic_test.h"
#include "xqc_moqt_session_test.h"
#include "xqc_moqt_relay_test.h"
#ifdef XQC_ENABLE_WEBTRANSPORT
#include "xqc_moqt_webtransport_test.h"
#endif
#endif
#include "xqc_recv_record_test.h"
#include "xqc_reno_test.h"
#include "xqc_cubic_test.h"
#include "xqc_bbr_test.h"
#include "xqc_bbr2_test.h"
#include "xqc_packet_test.h"
#include "xqc_stream_frame_test.h"
#include "xqc_process_frame_test.h"
#include "xqc_tp_test.h"
#include "xqc_tls_test.h"
#include "xqc_crypto_test.h"
#include "xqc_h3_test.h"
#include "xqc_hq_test.h"
#include "xqc_stable_test.h"
#include "xqc_dtable_test.h"
#include "utils/xqc_2d_hash_table_test.h"
#include "utils/xqc_ring_array_test.h"
#include "utils/xqc_ring_mem_test.h"
#include "utils/xqc_huffman_test.h"
#include "xqc_encoder_test.h"
#include "xqc_qpack_test.h"
#include "xqc_prefixed_str_test.h"
#include "xqc_cid_test.h"
#include "xqc_alloc_fail_test.h"
#include "xqc_id_hash_test.h"
#include "xqc_retry_test.h"
#include "xqc_datagram_test.h"
#include "xqc_h3_ext_test.h"
#include "xqc_galois_test.h"
#include "xqc_fec_scheme_test.h"
#include "xqc_fec_test.h"
#ifdef XQC_TEST_MOQ
#include "xqc_moq_test.h"
#endif
#include "xqc_ack_with_timestamp_test.h"
#include "xqc_crypto_frame_test.h"
#include "xqc_send_ctl_test.h"
#include "xqc_multipath_test.h"
#include "xqc_vn_test.h"
#include "xqc_frame_type_bit_test.h"
#include "xqc_flow_ctl_test.h"
#include "xqc_preferred_addr_test.h"

static int xqc_init_suite(void) { return 0; }
static int xqc_clean_suite(void) { return 0; }

int
main(int argc, char *argv[])
{
    CU_pSuite pSuite = NULL;
    CU_pTest pTest = NULL;
    unsigned int failed_tests_count;

    if (argc > 2) {
        fprintf(stderr, "usage: %s [test-name]\n", argv[0]);
        return 2;
    }

    if (CU_initialize_registry() != CUE_SUCCESS) {
        printf("CU_initialize error\n");
        return (int)CU_get_error();
    }

    pSuite = CU_add_suite("libxquic_TestSuite", xqc_init_suite, xqc_clean_suite);
    if (NULL == pSuite) {
        CU_cleanup_registry();
        return (int)CU_get_error();
    }

    if (!CU_add_test(pSuite, "xqc_cid_test", xqc_test_cid)
        || !CU_add_test(pSuite, "xqc_test_log_write_text",
                        xqc_test_log_write_text)
        || !CU_add_test(pSuite, "xqc_test_log_write_binary",
                        xqc_test_log_write_binary)
        || !CU_add_test(pSuite, "xqc_test_log_write_errors",
                        xqc_test_log_write_errors)
        || !CU_add_test(pSuite, "xqc_test_conn_create_alloc_failures",
                        xqc_test_conn_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_engine_create_alloc_failures",
                        xqc_test_engine_create_alloc_failures)
#ifdef XQC_TEST_WRAP_TRUST_PATHS
        || !CU_add_test(pSuite, "xqc_test_client_trust_store_failure",
                        xqc_test_client_trust_store_failure)
#endif
        || !CU_add_test(pSuite, "xqc_test_conn_create_recv_ts_alloc_failures",
                        xqc_test_conn_create_recv_ts_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_conn_destroy_frees_crypto_data",
                        xqc_test_conn_destroy_frees_crypto_data)
        || !CU_add_test(pSuite, "xqc_test_client_connect_active_queue_full",
                        xqc_test_client_connect_active_queue_full)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_frame_notify_last",
                        xqc_test_reset_stream_frame_notify_last)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_frame_final_size_checks",
                        xqc_test_reset_stream_frame_final_size_checks)
        || !CU_add_test(pSuite,
                        "xqc_test_reset_stream_frame_closing_destroys_stream",
                        xqc_test_reset_stream_frame_closing_destroys_stream)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_frame_duplicate",
                        xqc_test_reset_stream_frame_duplicate)
        || !CU_add_test(pSuite, "xqc_test_h3_optional_frame_accepted",
                        xqc_test_h3_optional_frame_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_optional_frame_errors",
                        xqc_test_h3_optional_frame_errors)
#ifdef XQC_ENABLE_WEBTRANSPORT
        || !CU_add_test(pSuite, "xqc_test_wt_connect_headers",
                        xqc_test_wt_connect_headers)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_headers_errors",
                        xqc_test_wt_connect_headers_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_headers_send_error",
                        xqc_test_wt_connect_headers_send_error)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_send", xqc_test_wt_msg_send)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_receive",
                        xqc_test_wt_msg_receive)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_backpressure",
                        xqc_test_wt_msg_backpressure)
        || !CU_add_test(pSuite, "xqc_test_wt_msg_errors",
                        xqc_test_wt_msg_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_demux",
                        xqc_test_wt_h3_stream_demux)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_server_bidi",
                        xqc_test_wt_h3_server_bidi)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_passthrough",
                        xqc_test_wt_h3_stream_passthrough)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_prefix_errors",
                        xqc_test_wt_h3_stream_prefix_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_backpressure",
                        xqc_test_wt_h3_stream_backpressure)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_buffer_limit",
                        xqc_test_wt_h3_stream_buffer_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_session_admission",
                        xqc_test_wt_pending_session_admission)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_eviction_resume",
                        xqc_test_wt_pending_eviction_resume)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_fragmented_prefix",
                        xqc_test_wt_pending_fragmented_prefix)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_reliable_reset",
                        xqc_test_wt_h3_stream_reliable_reset)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_conn_close_cleanup",
                        xqc_test_wt_h3_stream_conn_close_cleanup)
#ifdef XQC_TEST_ALLOC_WRAP
        || !CU_add_test(pSuite,
                        "xqc_test_wt_h3_stream_create_failure_keeps_stream_id",
                        xqc_test_wt_h3_stream_create_failure_keeps_stream_id)
#endif
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_reset_after_detach",
                        xqc_test_wt_h3_stream_reset_after_detach)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_goaway",
                        xqc_test_wt_h3_stream_goaway)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_stop_sending",
                        xqc_test_wt_h3_stream_stop_sending)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_recv_reset_error",
                        xqc_test_wt_h3_stream_recv_reset_error)
        || !CU_add_test(pSuite, "xqc_test_wt_callback_close_iteration",
                        xqc_test_wt_callback_close_iteration)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_closed_session",
                        xqc_test_wt_h3_stream_closed_session)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_stream_frame_position",
                        xqc_test_wt_h3_stream_frame_position)
        || !CU_add_test(pSuite, "xqc_test_wt_session_id_wire",
                        xqc_test_wt_session_id_wire)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_reset_flow_accounting",
                        xqc_test_wt_h3_reset_flow_accounting)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_data_after_stop",
                        xqc_test_wt_h3_data_after_stop)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_reset_credit",
                        xqc_test_wt_h3_reset_credit)
        || !CU_add_test(pSuite, "xqc_test_wt_h3_reset_after_short_read",
                        xqc_test_wt_h3_reset_after_short_read)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_reset_dispatch",
                        xqc_test_wt_draft07_reset_dispatch)
        || !CU_add_test(pSuite, "xqc_test_wt_draft2_reset_dispatch",
                        xqc_test_wt_draft2_reset_dispatch)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_stream_rules",
                        xqc_test_wt_draft07_stream_rules)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_retirement",
                        xqc_test_wt_datagram_retirement)
        || !CU_add_test(pSuite, "xqc_test_wt_transport_mss_notify",
                        xqc_test_wt_transport_mss_notify)
        || !CU_add_test(pSuite, "xqc_test_wt_demo_echo_backpressure",
                        xqc_test_wt_demo_echo_backpressure)
        || !CU_add_test(pSuite, "xqc_test_wt_demo_datagram_retry",
                        xqc_test_wt_demo_datagram_retry)
        || !CU_add_test(pSuite, "xqc_test_wt_transport_bounds",
                        xqc_test_wt_transport_bounds)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_quota",
                        xqc_test_wt_datagram_quota)
        || !CU_add_test(pSuite, "xqc_test_wt_server_response_status",
                        xqc_test_wt_server_response_status)
        || !CU_add_test(pSuite, "xqc_test_wt_session_user_data",
                        xqc_test_wt_session_user_data)
        || !CU_add_test(pSuite, "xqc_test_wt_session_user_data_failures",
                        xqc_test_wt_session_user_data_failures)
        || !CU_add_test(pSuite, "xqc_test_wt_pending_session_limit",
                        xqc_test_wt_pending_session_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_tracking",
                        xqc_test_wt_datagram_tracking)
        || !CU_add_test(pSuite, "xqc_test_wt_stream_index",
                        xqc_test_wt_stream_index)
        || !CU_add_test(pSuite, "xqc_test_wt_settings_capacity",
                        xqc_test_wt_settings_capacity)
        || !CU_add_test(pSuite, "xqc_test_wt_capsule_header_bounds",
                        xqc_test_wt_capsule_header_bounds)
        || !CU_add_test(pSuite, "xqc_test_wt_handshake_request_result",
                        xqc_test_wt_handshake_request_result)
        || !CU_add_test(pSuite, "xqc_test_wt_context", xqc_test_wt_context)
        || !CU_add_test(pSuite, "xqc_test_wt_context_errors",
                        xqc_test_wt_context_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_stream_io", xqc_test_wt_stream_io)
        || !CU_add_test(pSuite, "xqc_test_wt_stream_errors",
                        xqc_test_wt_stream_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_pooled_stream_credit",
                        xqc_test_wt_pooled_stream_credit)
        || !CU_add_test(pSuite, "xqc_test_wt_capsules", xqc_test_wt_capsules)
        || !CU_add_test(pSuite, "xqc_test_wt_capsule_errors",
                        xqc_test_wt_capsule_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_association",
                        xqc_test_wt_datagram_association)
        || !CU_add_test(pSuite, "xqc_test_wt_datagram_send_errors",
                        xqc_test_wt_datagram_send_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_extension_settings",
                        xqc_test_wt_extension_settings)
        || !CU_add_test(pSuite, "xqc_test_wt_close_error_retained",
                        xqc_test_wt_close_error_retained)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_accept",
                        xqc_test_wt_connect_accept)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_reject",
                        xqc_test_wt_connect_reject)
        || !CU_add_test(pSuite, "xqc_test_wt_request_passthrough",
                        xqc_test_wt_request_passthrough)
        || !CU_add_test(pSuite, "xqc_test_wt_request_incomplete",
                        xqc_test_wt_request_incomplete)
        || !CU_add_test(pSuite, "xqc_test_wt_session_limit",
                        xqc_test_wt_session_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_protocol_selection",
                        xqc_test_wt_protocol_selection)
        || !CU_add_test(pSuite, "xqc_test_wt_protocol_selection_errors",
                        xqc_test_wt_protocol_selection_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_protocol_selection_inputs",
                        xqc_test_wt_protocol_selection_inputs)
        || !CU_add_test(pSuite, "xqc_test_wt_version_negotiation",
                        xqc_test_wt_version_negotiation)
        || !CU_add_test(pSuite, "xqc_test_wt_version_legacy",
                        xqc_test_wt_version_legacy)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_session_limits",
                        xqc_test_wt_draft07_session_limits)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_protocol_requirement",
                        xqc_test_wt_draft07_protocol_requirement)
        || !CU_add_test(pSuite, "xqc_test_wt_version_prerequisites",
                        xqc_test_wt_version_prerequisites)
        || !CU_add_test(pSuite, "xqc_test_wt_version_settings_errors",
                        xqc_test_wt_version_settings_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_version_advertisement",
                        xqc_test_wt_version_advertisement)
        || !CU_add_test(pSuite, "xqc_test_wt_version_connect_tokens",
                        xqc_test_wt_version_connect_tokens)
        || !CU_add_test(pSuite, "xqc_test_wt_highest_version_precedence",
                        xqc_test_wt_highest_version_precedence)
        || !CU_add_test(pSuite, "xqc_test_wt_draft2_config_rejected",
                        xqc_test_wt_draft2_config_rejected)
        || !CU_add_test(pSuite, "xqc_test_wt_draft2_fallback_local_support",
                        xqc_test_wt_draft2_fallback_local_support)
        || !CU_add_test(pSuite, "xqc_test_wt_standard_draft2_close_capsule",
                        xqc_test_wt_standard_draft2_close_capsule)
        || !CU_add_test(pSuite, "xqc_test_wt_standard_draft2_handshake_headers",
                        xqc_test_wt_standard_draft2_handshake_headers)
        || !CU_add_test(pSuite,
                        "xqc_test_wt_standard_draft2_version_header_injection",
                        xqc_test_wt_standard_draft2_version_header_injection)
        || !CU_add_test(pSuite, "xqc_test_wt_response_hit_flags",
                        xqc_test_wt_response_hit_flags)
        || !CU_add_test(pSuite, "xqc_test_wt_response_hit_flags_errors",
                        xqc_test_wt_response_hit_flags_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_response_mixed_case_version",
                        xqc_test_wt_response_mixed_case_version)
        || !CU_add_test(pSuite, "xqc_test_wt_connect_pseudo_headers",
                        xqc_test_wt_connect_pseudo_headers)
        || !CU_add_test(pSuite, "xqc_test_wt_response_pseudo_headers",
                        xqc_test_wt_response_pseudo_headers)
        || !CU_add_test(pSuite, "xqc_test_wt_client_session_response",
                        xqc_test_wt_client_session_response)
        || !CU_add_test(pSuite, "xqc_test_wt_client_session_rejected",
                        xqc_test_wt_client_session_rejected)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_close_utf8",
                        xqc_test_wt_draft16_close_utf8)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_peer_close_response",
                        xqc_test_wt_draft16_peer_close_response)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_close_utf8_errors",
                        xqc_test_wt_draft16_close_utf8_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_drain_streams",
                        xqc_test_wt_draft16_drain_streams)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_session_limit",
                        xqc_test_wt_draft16_session_limit)
        || !CU_add_test(pSuite, "xqc_test_wt_configured_session_limit",
                        xqc_test_wt_configured_session_limit)
        || !CU_add_test(pSuite,
                        "xqc_test_wt_request_failure_after_transport_close",
                        xqc_test_wt_request_failure_after_transport_close)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_pooled_sessions",
                        xqc_test_wt_draft16_pooled_sessions)
        || !CU_add_test(pSuite,
                        "xqc_test_wt_draft16_pooling_requires_flow_control",
                        xqc_test_wt_draft16_pooling_requires_flow_control)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_flow_capsules",
                        xqc_test_wt_draft16_flow_capsules)
        || !CU_add_test(pSuite, "xqc_test_wt_draft16_credit_renewal",
                        xqc_test_wt_draft16_credit_renewal)
        || !CU_add_test(pSuite, "xqc_test_wt_application_protocol",
                        xqc_test_wt_application_protocol)
        || !CU_add_test(pSuite, "xqc_test_wt_application_protocol_errors",
                        xqc_test_wt_application_protocol_errors)
        || !CU_add_test(pSuite, "xqc_test_wt_application_protocol_inputs",
                        xqc_test_wt_application_protocol_inputs)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_protocol_compat",
                        xqc_test_wt_draft07_protocol_compat)
        || !CU_add_test(pSuite, "xqc_test_wt_draft07_protocol_compat_errors",
                        xqc_test_wt_draft07_protocol_compat_errors)
#endif
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_transport_params",
                        xqc_test_reliable_reset_transport_params)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_receive_order",
                        xqc_test_reliable_reset_receive_order)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_receive_errors",
                        xqc_test_reliable_reset_receive_errors)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_ack_order",
                        xqc_test_reliable_reset_ack_order)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_stop_sending",
                        xqc_test_reliable_reset_stop_sending)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_send_errors",
                        xqc_test_reliable_reset_send_errors)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_direction_error",
                        xqc_test_reliable_reset_direction_error)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_peer_reset_send",
                        xqc_test_reliable_reset_peer_reset_send)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_peer_reset_terminal",
                        xqc_test_reliable_reset_peer_reset_terminal)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_peer_reset_pending",
                        xqc_test_reliable_reset_peer_reset_pending)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_zero_fin",
                        xqc_test_reliable_reset_zero_fin)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_zero_close",
                        xqc_test_reliable_reset_zero_close)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_close",
                        xqc_test_reliable_reset_close)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_late_ack",
                        xqc_test_reliable_reset_late_ack)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_retry",
                        xqc_test_reliable_reset_retry)
        || !CU_add_test(pSuite, "xqc_test_reliable_reset_zero_validation",
                        xqc_test_reliable_reset_zero_validation)
        || !CU_add_test(pSuite, "xqc_test_hq_request_recv",
                        xqc_test_hq_request_recv)
        || !CU_add_test(pSuite, "xqc_test_hq_request_recv_errors",
                        xqc_test_hq_request_recv_errors)
        || !CU_add_test(pSuite, "xqc_test_hq_request_send_rsp_fin",
                        xqc_test_hq_request_send_rsp_fin)
        || !CU_add_test(pSuite, "xqc_test_hq_request_send_rsp_pending",
                        xqc_test_hq_request_send_rsp_pending)
        || !CU_add_test(pSuite,
                        "xqc_test_hq_request_write_notify_sends_request",
                        xqc_test_hq_request_write_notify_sends_request)
        || !CU_add_test(pSuite,
                        "xqc_test_hq_request_write_notify_without_request",
                        xqc_test_hq_request_write_notify_without_request)
        || !CU_add_test(pSuite, "xqc_test_cid_active_limit",
                        xqc_test_cid_active_limit)
        || !CU_add_test(pSuite, "xqc_test_cid_handshake_exclusion",
                        xqc_test_cid_handshake_exclusion)
        || !CU_add_test(pSuite, "xqc_test_cid_mark_original_idempotent",
                        xqc_test_cid_mark_original_idempotent)
        || !CU_add_test(pSuite, "xqc_test_cid_delete_original",
                        xqc_test_cid_delete_original)
        || !CU_add_test(pSuite, "xqc_test_cid_random_retry",
                        xqc_test_cid_random_retry)
        || !CU_add_test(pSuite, "xqc_test_mp_cid_random_retry",
                        xqc_test_mp_cid_random_retry)
        || !CU_add_test(pSuite, "xqc_test_mp_cid_retirement_retry",
                        xqc_test_mp_cid_retirement_retry)
        || !CU_add_test(pSuite, "xqc_test_new_cid_log_token",
                        xqc_test_new_cid_log_token)
        || !CU_add_test(pSuite, "xqc_test_mp_new_cid_log_token",
                        xqc_test_mp_new_cid_log_token)
        || !CU_add_test(pSuite,
                        "xqc_test_new_conn_id_insert_failure_hash_rollback",
                        xqc_test_new_conn_id_insert_failure_hash_rollback)
        || !CU_add_test(pSuite, "xqc_test_retired_scid_cleanup",
                        xqc_test_retired_scid_cleanup)
        || !CU_add_test(pSuite, "xqc_test_retired_scid_batch_cleanup",
                        xqc_test_retired_scid_batch_cleanup)
        || !CU_add_test(pSuite, "xqc_test_removed_scid_safety_net",
                        xqc_test_removed_scid_safety_net)
        || !CU_add_test(pSuite, "xqc_test_conns_hash_remove_owned_entry",
                        xqc_test_conns_hash_remove_owned_entry)
        || !CU_add_test(pSuite, "xqc_test_conns_hash_reject_non_owner",
                        xqc_test_conns_hash_reject_non_owner)
        || !CU_add_test(pSuite, "xqc_test_mp_new_cid_above_curr_max_path_id",
                        xqc_test_mp_new_cid_above_curr_max_path_id)
        || !CU_add_test(pSuite, "xqc_test_mp_new_cid_rejected_without_cid_set",
                        xqc_test_mp_new_cid_rejected_without_cid_set)
        || !CU_add_test(pSuite, "xqc_test_mp_abandon_above_curr_max_path_id",
                        xqc_test_mp_abandon_above_curr_max_path_id)
        || !CU_add_test(pSuite, "xqc_test_mp_abandon_rejected_without_cid_set",
                        xqc_test_mp_abandon_rejected_without_cid_set)
        || !CU_add_test(pSuite, "xqc_test_mp_retire_cid_without_cid_set",
                        xqc_test_mp_retire_cid_without_cid_set)
        || !CU_add_test(pSuite, "xqc_test_cid_set_lookup_error",
                        xqc_test_cid_set_lookup_error)
        || !CU_add_test(pSuite, "xqc_test_get_random", xqc_test_get_random)
        || !CU_add_test(pSuite, "xqc_test_reset_packet_random_error",
                        xqc_test_reset_packet_random_error)
        || !CU_add_test(pSuite, "xqc_test_engine_create_random_error",
                        xqc_test_engine_create_random_error)
        || !CU_add_test(pSuite, "xqc_test_engine_create",
                        xqc_test_engine_create)
        || !CU_add_test(pSuite, "xqc_test_engine_unregister_alpn",
                        xqc_test_engine_unregister_alpn)
        || !CU_add_test(pSuite, "xqc_test_engine_drop_small_initial",
                        xqc_test_engine_drop_small_initial)
        || !CU_add_test(pSuite, "xqc_test_engine_drop_small_unknown_0rtt",
                        xqc_test_engine_drop_small_unknown_0rtt)
        || !CU_add_test(pSuite, "xqc_test_engine_min_initial_not_pre_dropped",
                        xqc_test_engine_min_initial_not_pre_dropped)
        || !CU_add_test(pSuite,
                        "xqc_test_engine_min_unknown_0rtt_not_pre_dropped",
                        xqc_test_engine_min_unknown_0rtt_not_pre_dropped)
        || !CU_add_test(pSuite, "xqc_test_engine_lb_cid_encryption",
                        xqc_test_engine_lb_cid_encryption)
        || !CU_add_test(pSuite, "xqc_test_rebinding_candidate_budget_limit",
                        xqc_test_rebinding_candidate_budget_limit)
        || !CU_add_test(pSuite, "xqc_test_rebinding_no_padding_flag",
                        xqc_test_rebinding_no_padding_flag)
        || !CU_add_test(pSuite, "xqc_test_rebinding_min_padding_flag",
                        xqc_test_rebinding_min_padding_flag)
        || !CU_add_test(pSuite, "xqc_test_rebinding_response_state_transition",
                        xqc_test_rebinding_response_state_transition)
        || !CU_add_test(pSuite, "xqc_test_rebinding_clear",
                        xqc_test_rebinding_clear)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_ignores_unauthenticated_packet",
                        xqc_test_rebinding_ignores_unauthenticated_packet)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_path_challenge_requires_confirmed",
                        xqc_test_rebinding_path_challenge_requires_confirmed)
        || !CU_add_test(pSuite, "xqc_test_rebinding_timeout_retry_limit",
                        xqc_test_rebinding_timeout_retry_limit)
        || !CU_add_test(pSuite, "xqc_test_rebinding_new_ip_resets_cubic",
                        xqc_test_rebinding_new_ip_resets_cubic)
        || !CU_add_test(pSuite, "xqc_test_rebinding_new_ip_resets_bbr",
                        xqc_test_rebinding_new_ip_resets_bbr)
        || !CU_add_test(pSuite, "xqc_test_rebinding_new_port_keeps_cc",
                        xqc_test_rebinding_new_port_keeps_cc)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_response_mismatch_preserves_state",
                        xqc_test_rebinding_response_mismatch_preserves_state)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_sender_error_clears_candidate",
                        xqc_test_rebinding_sender_error_clears_candidate)
        || !CU_add_test(pSuite, "xqc_test_rebinding_earlier_mtu_probe_response",
                        xqc_test_rebinding_earlier_mtu_probe_response)
        || !CU_add_test(pSuite,
                        "xqc_test_rebinding_mtu_probe_response_mismatch",
                        xqc_test_rebinding_mtu_probe_response_mismatch)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_store",
                        xqc_test_preferred_addr_store)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_ipv6",
                        xqc_test_preferred_addr_ipv6)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_none_usable",
                        xqc_test_preferred_addr_none_usable)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_cid_in_use",
                        xqc_test_preferred_addr_cid_in_use)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_migrate",
                        xqc_test_preferred_addr_migrate)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_migrate_new_ip",
                        xqc_test_preferred_addr_migrate_new_ip)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_wrong_response",
                        xqc_test_preferred_addr_wrong_response)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_timeout",
                        xqc_test_preferred_addr_timeout)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_wait_for_cid",
                        xqc_test_preferred_addr_wait_for_cid)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_disabled",
                        xqc_test_preferred_addr_disabled)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_challenge_path",
                        xqc_test_preferred_addr_challenge_path)
        || !CU_add_test(pSuite,
                        "xqc_test_preferred_addr_response_and_challenge",
                        xqc_test_preferred_addr_response_and_challenge)
        || !CU_add_test(pSuite, "xqc_test_preferred_addr_transport_params",
                        xqc_test_preferred_addr_transport_params)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_offer",
                        xqc_test_server_preferred_addr_offer)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_not_offered",
                        xqc_test_server_preferred_addr_not_offered)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_migrate",
                        xqc_test_server_preferred_addr_migrate)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_order",
                        xqc_test_server_preferred_addr_order)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_no_cid",
                        xqc_test_server_preferred_addr_no_cid)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_give_up",
                        xqc_test_server_preferred_addr_give_up)
        || !CU_add_test(pSuite,
                        "xqc_test_server_preferred_addr_new_client_addr",
                        xqc_test_server_preferred_addr_new_client_addr)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_restart",
                        xqc_test_server_preferred_addr_restart)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_spoofed",
                        xqc_test_server_preferred_addr_spoofed)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_padding",
                        xqc_test_server_preferred_addr_padding)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_multipath",
                        xqc_test_server_preferred_addr_multipath)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_give_up_idle",
                        xqc_test_server_preferred_addr_give_up_idle)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_validated_idle",
                        xqc_test_server_preferred_addr_validated_idle)
        || !CU_add_test(pSuite, "xqc_test_server_preferred_addr_closing_idle",
                        xqc_test_server_preferred_addr_closing_idle)
        || !CU_add_test(pSuite, "xqc_test_conn_create", xqc_test_conn_create)
        || !CU_add_test(pSuite, "xqc_test_conn_destroy_stats_null_safety",
                        xqc_test_conn_destroy_stats_null_safety)
        || !CU_add_test(pSuite,
                        "xqc_test_engine_destroy_live_conn_requeue_guard",
                        xqc_test_engine_destroy_live_conn_requeue_guard)
        || !CU_add_test(pSuite, "xqc_test_conn_destroy_null_log_cleanup",
                        xqc_test_conn_destroy_null_log_cleanup)
        || !CU_add_test(pSuite, "xqc_test_conn_client_peer_addr",
                        xqc_test_conn_client_peer_addr)
        || !CU_add_test(pSuite, "xqc_test_conn_client_peer_addr_too_long",
                        xqc_test_conn_client_peer_addr_too_long)
        || !CU_add_test(pSuite, "xqc_test_datagram_transport_param_65536",
                        xqc_test_datagram_transport_param_65536)
        || !CU_add_test(pSuite, "xqc_test_conn_public_local_trans_settings",
                        xqc_test_conn_public_local_trans_settings)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_public_local_trans_settings_no_conn",
                        xqc_test_conn_public_local_trans_settings_no_conn)
        || !CU_add_test(pSuite, "xqc_test_datagram_transport_param_varint_max",
                        xqc_test_datagram_transport_param_varint_max)
        || !CU_add_test(pSuite, "xqc_test_conn_idle_timeout",
                        xqc_test_conn_idle_timeout)
        || !CU_add_test(pSuite, "xqc_test_conn_next_wakeup_path_timers",
                        xqc_test_conn_next_wakeup_path_timers)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_deferred_until_handshake",
                        xqc_test_conn_pmtud_deferred_until_handshake)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_starts_after_handshake",
                        xqc_test_conn_pmtud_starts_after_handshake)
        || !CU_add_test(pSuite, "xqc_test_conn_addr_str_full_text",
                        xqc_test_conn_addr_str_full_text)
        || !CU_add_test(pSuite, "xqc_test_path_addr_str_full_text",
                        xqc_test_path_addr_str_full_text)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_force_enable",
                        xqc_test_conn_pmtud_force_enable)
        || !CU_add_test(pSuite, "xqc_test_conn_pmtud_legacy_compatibility",
                        xqc_test_conn_pmtud_legacy_compatibility)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject",
                        xqc_test_conn_early_data_reject)
        || !CU_add_test(pSuite, "xqc_test_conn_early_data_reject_flow_ctl",
                        xqc_test_conn_early_data_reject_flow_ctl)
        || !CU_add_test(pSuite, "xqc_test_key_update_old_key_retention",
                        xqc_test_key_update_old_key_retention)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_discards_retired_keys",
                        xqc_test_tls_key_update_discards_retired_keys)
        || !CU_add_test(pSuite, "xqc_test_tls_key_update_keeps_retired_keys",
                        xqc_test_tls_key_update_keeps_retired_keys)
        || !CU_add_test(pSuite,
                        "xqc_test_tls_key_update_responder_keeps_retired_keys",
                        xqc_test_tls_key_update_responder_keeps_retired_keys)
        || !CU_add_test(pSuite, "xqc_test_conn_closed_path_perf_class",
                        xqc_test_conn_closed_path_perf_class)
        || !CU_add_test(pSuite, "xqc_test_conn_open_path_perf_class",
                        xqc_test_conn_open_path_perf_class)
        || !CU_add_test(pSuite, "xqc_test_conn_sched_min_srtt_of_active_paths",
                        xqc_test_conn_sched_min_srtt_of_active_paths)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_sched_min_srtt_skips_inactive_paths",
                        xqc_test_conn_sched_min_srtt_skips_inactive_paths)
        /* RFC 9000 §20.1 CRYPTO_ERROR dynamic construction */
        || !CU_add_test(pSuite,
                        "xqc_test_conn_tls_error_cb_constructs_crypto_error",
                        xqc_test_conn_tls_error_cb_constructs_crypto_error)
        || !CU_add_test(pSuite, "xqc_test_conn_crypto_error_base_value",
                        xqc_test_conn_crypto_error_base_value)
#ifdef XQC_ENABLE_EVENT_LOG
        || !CU_add_test(pSuite, "xqc_test_burst_qlog_parameters",
                        xqc_test_burst_qlog_parameters)
#endif
        || !CU_add_test(pSuite, "xqc_test_burst_pacing_charges_in_flight_only",
                        xqc_test_burst_pacing_charges_in_flight_only)
        || !CU_add_test(pSuite, "xqc_test_transport_error_code_passthrough",
                        xqc_test_transport_error_code_passthrough)
        || !CU_add_test(pSuite, "xqc_test_0rtt_error_wire_codes",
                        xqc_test_0rtt_error_wire_codes)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_close_transport_crypto_namespace",
                        xqc_test_conn_close_transport_crypto_namespace)
        || !CU_add_test(pSuite, "xqc_test_conn_session_ticket_saved",
                        xqc_test_conn_session_ticket_saved)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_session_ticket_without_save_session_cb",
                        xqc_test_conn_session_ticket_without_save_session_cb)
        || !CU_add_test(pSuite, "xqc_test_conn_close_application_namespace",
                        xqc_test_conn_close_application_namespace)
        || !CU_add_test(pSuite, "xqc_test_conn_linger_close_extended_by_ack",
                        xqc_test_conn_linger_close_extended_by_ack)
        || !CU_add_test(pSuite, "xqc_test_conn_linger_close_not_shortened",
                        xqc_test_conn_linger_close_not_shortened)
        || !CU_add_test(pSuite, "xqc_test_conn_linger_close_timeout_kept",
                        xqc_test_conn_linger_close_timeout_kept)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_phrase",
                        xqc_test_conn_close_reason_phrase)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_no_space",
                        xqc_test_conn_close_reason_no_space)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_too_long",
                        xqc_test_conn_close_reason_too_long)
        || !CU_add_test(pSuite, "xqc_test_conn_closing_state_from_close_sent",
                        xqc_test_conn_closing_state_from_close_sent)
        || !CU_add_test(pSuite, "xqc_test_conn_close_sent_after_closing_period",
                        xqc_test_conn_close_sent_after_closing_period)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_until_sent",
                        xqc_test_conn_close_blocked_until_sent)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_then_peer_close",
                        xqc_test_conn_close_blocked_then_peer_close)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_then_reset",
                        xqc_test_conn_close_blocked_then_reset)
        || !CU_add_test(pSuite, "xqc_test_conn_close_blocked_idle_timeout",
                        xqc_test_conn_close_blocked_idle_timeout)
        || !CU_add_test(pSuite, "xqc_test_conn_peer_close_draining",
                        xqc_test_conn_peer_close_draining)
        || !CU_add_test(pSuite, "xqc_test_conn_stateless_reset_draining",
                        xqc_test_conn_stateless_reset_draining)
        || !CU_add_test(pSuite, "xqc_test_conn_tls_error_first_writer_wins",
                        xqc_test_conn_tls_error_first_writer_wins)
        || !CU_add_test(pSuite, "xqc_test_conn_cert_verify_by_application",
                        xqc_test_conn_cert_verify_by_application)
        || !CU_add_test(pSuite, "xqc_test_conn_cert_verify_without_callback",
                        xqc_test_conn_cert_verify_without_callback)
        || !CU_add_test(pSuite, "xqc_test_conn_tls_error_cb_alert_zero",
                        xqc_test_conn_tls_error_cb_alert_zero)
        || !CU_add_test(pSuite, "xqc_test_conn_tls_error_cb_max_alert",
                        xqc_test_conn_tls_error_cb_max_alert)
        || !CU_add_test(pSuite, "xqc_test_pq", xqc_test_pq)
        || !CU_add_test(pSuite, "xqc_test_metrics_updated_log_bbr",
                        xqc_test_metrics_updated_log_bbr)
        || !CU_add_test(pSuite, "xqc_test_metrics_updated_log_no_bbr",
                        xqc_test_metrics_updated_log_no_bbr)
        || !CU_add_test(pSuite, "xqc_test_connection_closed_log_no_error",
                        xqc_test_connection_closed_log_no_error)
        || !CU_add_test(pSuite, "xqc_test_connection_closed_log_with_error",
                        xqc_test_connection_closed_log_with_error)
        || !CU_add_test(pSuite, "xqc_test_alpn_information_log_negotiated",
                        xqc_test_alpn_information_log_negotiated)
        || !CU_add_test(pSuite, "xqc_test_alpn_information_log_truncated",
                        xqc_test_alpn_information_log_truncated)
        || !CU_add_test(pSuite, "xqc_test_multipath_qlog",
                        xqc_test_multipath_qlog)
        || !CU_add_test(pSuite, "xqc_test_packets_acked_log",
                        xqc_test_packets_acked_log)
        || !CU_add_test(pSuite, "xqc_test_stream_state_updated_log",
                        xqc_test_stream_state_updated_log)
        || !CU_add_test(pSuite, "xqc_test_parameters_set_log",
                        xqc_test_parameters_set_log)
        || !CU_add_test(pSuite, "xqc_test_packet_lost_log",
                        xqc_test_packet_lost_log)
        || !CU_add_test(pSuite, "xqc_test_addr_str_full_address",
                        xqc_test_addr_str_full_address)
        || !CU_add_test(pSuite, "xqc_test_addr_str_no_address",
                        xqc_test_addr_str_no_address)
        || !CU_add_test(pSuite, "xqc_test_common", xqc_test_common)
        || !CU_add_test(pSuite, "xqc_test_memory_pool_large_alignment",
                        xqc_test_memory_pool_large_alignment)
        || !CU_add_test(pSuite, "xqc_test_murmur_hash2", xqc_test_murmur_hash2)
        || !CU_add_test(pSuite, "xqc_test_murmur_hash2_high_bytes",
                        xqc_test_murmur_hash2_high_bytes)
        || !CU_add_test(pSuite, "xqc_test_sprintf_counted_string",
                        xqc_test_sprintf_counted_string)
        || !CU_add_test(pSuite, "xqc_test_vint", xqc_test_vint)
#ifdef XQC_ENABLE_MOQ
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_discovery_updates",
                        xqc_test_moqt_relay_discovery_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_budget_rollback",
                        xqc_test_moqt_relay_budget_rollback)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_late_response",
                        xqc_test_moqt_relay_late_response)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_fill_boundaries",
                        xqc_test_moqt_relay_fill_boundaries)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_config",
                        xqc_test_moqt_relay_config)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_routes",
                        xqc_test_moqt_relay_routes)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_errors",
                        xqc_test_moqt_relay_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_delivery",
                        xqc_test_moqt_relay_delivery)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_history",
                        xqc_test_moqt_relay_history)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_direct_status",
                        xqc_test_moqt_relay_direct_status)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_updates",
                        xqc_test_moqt_relay_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_limits",
                        xqc_test_moqt_relay_limits)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks",
                        xqc_test_moqt_relay_tracks)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks_forward",
                        xqc_test_moqt_relay_tracks_forward)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks_forward_errors",
                        xqc_test_moqt_relay_tracks_forward_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_rendezvous_tracks",
                        xqc_test_moqt_relay_rendezvous_tracks)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_tracks_errors",
                        xqc_test_moqt_relay_tracks_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_relay_fill",
                        xqc_test_moqt_relay_fill)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fixture",
                        xqc_test_moqt_interop_fixture)
        || !CU_add_test(pSuite, "xqc_test_moqt_early_request",
                        xqc_test_moqt_early_request)
        || !CU_add_test(pSuite, "xqc_test_moqt_early_request_errors",
                        xqc_test_moqt_early_request_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_startup_pipeline",
                        xqc_test_moqt_startup_pipeline)
        || !CU_add_test(pSuite, "xqc_test_moqt_startup_pipeline_errors",
                        xqc_test_moqt_startup_pipeline_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_publish_early",
                        xqc_test_moqt_publish_early)
        || !CU_add_test(pSuite, "xqc_test_moqt_publish_early_errors",
                        xqc_test_moqt_publish_early_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fixture_errors",
                        xqc_test_moqt_interop_fixture_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_validator",
                        xqc_test_moqt_interop_validator)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_validator_errors",
                        xqc_test_moqt_interop_validator_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fragmentation",
                        xqc_test_moqt_interop_fragmentation)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_fragmentation_errors",
                        xqc_test_moqt_interop_fragmentation_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_large_id",
                        xqc_test_moqt_interop_large_id)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_large_id_errors",
                        xqc_test_moqt_interop_large_id_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_properties",
                        xqc_test_moqt_interop_properties)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_properties_errors",
                        xqc_test_moqt_interop_properties_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_catalog",
                        xqc_test_moqt_interop_catalog)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_catalog_errors",
                        xqc_test_moqt_interop_catalog_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_media",
                        xqc_test_moqt_interop_media)
        || !CU_add_test(pSuite, "xqc_test_moqt_interop_media_errors",
                        xqc_test_moqt_interop_media_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_errors",
                        xqc_test_moqt_fill_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_parameters",
                        xqc_test_moqt_fill_parameters)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_counted",
                        xqc_test_moqt_fill_counted)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_counted_errors",
                        xqc_test_moqt_fill_counted_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_snapshots",
                        xqc_test_moqt_fill_snapshots)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_suppressed",
                        xqc_test_moqt_fill_suppressed)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_lifecycle",
                        xqc_test_moqt_fill_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_codec",
                        xqc_test_moqt_tracks_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_overlap",
                        xqc_test_moqt_tracks_overlap)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_publish",
                        xqc_test_moqt_tracks_publish)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_skipped",
                        xqc_test_moqt_tracks_skipped)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_skipped_receive",
                        xqc_test_moqt_tracks_skipped_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_exclusion",
                        xqc_test_moqt_tracks_exclusion)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks_budget",
                        xqc_test_moqt_tracks_budget)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_update_races",
                        xqc_test_moqt_namespace_update_races)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_codec",
                        xqc_test_moqt_namespace_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_codec_errors",
                        xqc_test_moqt_namespace_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_discovery",
                        xqc_test_moqt_namespace_discovery)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_overlap",
                        xqc_test_moqt_namespace_overlap)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_lifecycle",
                        xqc_test_moqt_namespace_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_errors",
                        xqc_test_moqt_namespace_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_namespace_budget",
                        xqc_test_moqt_namespace_budget)
        || !CU_add_test(pSuite, "xqc_test_moqt_track_status",
                        xqc_test_moqt_track_status)
        || !CU_add_test(pSuite, "xqc_test_moqt_track_status_errors",
                        xqc_test_moqt_track_status_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fill_scheduling",
                        xqc_test_moqt_fill_scheduling)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_codec",
                        xqc_test_moqt_fetch_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_codec_errors",
                        xqc_test_moqt_fetch_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_receive",
                        xqc_test_moqt_fetch_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_send",
                        xqc_test_moqt_fetch_send)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_lifecycle",
                        xqc_test_moqt_fetch_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_track_error",
                        xqc_test_moqt_fetch_track_error)
        || !CU_add_test(pSuite, "xqc_test_moqt_fetch_errors",
                        xqc_test_moqt_fetch_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_codec",
                        xqc_test_moqt_subgroup_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_codec_errors",
                        xqc_test_moqt_subgroup_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_send",
                        xqc_test_moqt_subgroup_send)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_shared",
                        xqc_test_moqt_subgroup_shared)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_lifecycle",
                        xqc_test_moqt_subgroup_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_scheduling",
                        xqc_test_moqt_subgroup_scheduling)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_policy",
                        xqc_test_moqt_delivery_policy)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_done",
                        xqc_test_moqt_delivery_done)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_counts",
                        xqc_test_moqt_delivery_counts)
        || !CU_add_test(pSuite, "xqc_test_moqt_delivery_timeout",
                        xqc_test_moqt_delivery_timeout)
        || !CU_add_test(pSuite, "xqc_test_moqt_object_expiry",
                        xqc_test_moqt_object_expiry)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_limits",
                        xqc_test_moqt_subgroup_limits)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_receive",
                        xqc_test_moqt_subgroup_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_subgroup_errors",
                        xqc_test_moqt_subgroup_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_codec",
                        xqc_test_moqt_datagram_codec)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_codec_errors",
                        xqc_test_moqt_datagram_codec_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_receive",
                        xqc_test_moqt_datagram_receive)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_properties",
                        xqc_test_moqt_datagram_properties)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_boundaries",
                        xqc_test_moqt_datagram_boundaries)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_send",
                        xqc_test_moqt_datagram_send)
        || !CU_add_test(pSuite, "xqc_test_moqt_datagram_lifecycle",
                        xqc_test_moqt_datagram_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_tracks", xqc_test_moqt_tracks)
        || !CU_add_test(pSuite, "xqc_test_moqt_track_errors",
                        xqc_test_moqt_track_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_subscription_filters",
                        xqc_test_moqt_subscription_filters)
        || !CU_add_test(pSuite, "xqc_test_moqt_subscription_updates",
                        xqc_test_moqt_subscription_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_subscription_boundaries",
                        xqc_test_moqt_subscription_boundaries)
        || !CU_add_test(pSuite, "xqc_test_moqt_setup_validation",
                        xqc_test_moqt_setup_validation)
        || !CU_add_test(pSuite, "xqc_test_moqt_session_lifecycle",
                        xqc_test_moqt_session_lifecycle)
#ifdef XQC_ENABLE_WEBTRANSPORT
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport",
                        xqc_test_moqt_webtransport)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_errors",
                        xqc_test_moqt_webtransport_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_compat",
                        xqc_test_moqt_webtransport_compat)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_compat_errors",
                        xqc_test_moqt_webtransport_compat_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_demo_origin",
                        xqc_test_moqt_demo_origin)
        || !CU_add_test(pSuite, "xqc_test_moqt_demo_origin_errors",
                        xqc_test_moqt_demo_origin_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_streams",
                        xqc_test_moqt_webtransport_streams)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_session_gone",
                        xqc_test_moqt_webtransport_session_gone)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_control_reset",
                        xqc_test_moqt_webtransport_control_reset)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_close_reentrancy",
                        xqc_test_moqt_webtransport_close_reentrancy)
        || !CU_add_test(pSuite,
                        "xqc_test_moqt_webtransport_close_reentrancy_errors",
                        xqc_test_moqt_webtransport_close_reentrancy_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_setup_errors",
                        xqc_test_moqt_webtransport_setup_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_relay",
                        xqc_test_moqt_webtransport_relay)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_relay_errors",
                        xqc_test_moqt_webtransport_relay_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_webtransport_relay_compat",
                        xqc_test_moqt_webtransport_relay_compat)
        || !CU_add_test(pSuite,
                        "xqc_test_moqt_webtransport_relay_compat_errors",
                        xqc_test_moqt_webtransport_relay_compat_errors)
#endif
        || !CU_add_test(pSuite, "xqc_test_moqt_padding_and_goaway_errors",
                        xqc_test_moqt_padding_and_goaway_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_messages",
                        xqc_test_moqt_messages)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_ids",
                        xqc_test_moqt_request_ids)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_updates",
                        xqc_test_moqt_request_updates)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_errors",
                        xqc_test_moqt_request_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_lifecycle",
                        xqc_test_moqt_request_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_moqt_request_validation",
                        xqc_test_moqt_request_validation)
        || !CU_add_test(pSuite, "xqc_test_moqt_setup", xqc_test_moqt_setup)
        || !CU_add_test(pSuite, "xqc_test_moqt_setup_errors",
                        xqc_test_moqt_setup_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_session_limits",
                        xqc_test_moqt_session_limits)
        || !CU_add_test(pSuite, "xqc_test_moqt_goaway", xqc_test_moqt_goaway)
        || !CU_add_test(pSuite, "xqc_test_moqt_config", xqc_test_moqt_config)
        || !CU_add_test(pSuite, "xqc_test_moqt_alpn", xqc_test_moqt_alpn)
        || !CU_add_test(pSuite, "xqc_test_moqt_connect", xqc_test_moqt_connect)
        || !CU_add_test(pSuite, "xqc_test_moqt_frames", xqc_test_moqt_frames)
        || !CU_add_test(pSuite, "xqc_test_loc_properties",
                        xqc_test_loc_properties)
        || !CU_add_test(pSuite, "xqc_test_loc_errors", xqc_test_loc_errors)
        || !CU_add_test(pSuite, "xqc_test_msf_catalog", xqc_test_msf_catalog)
        || !CU_add_test(pSuite, "xqc_test_msf_errors", xqc_test_msf_errors)
        || !CU_add_test(pSuite, "xqc_test_loc_msf_objects",
                        xqc_test_loc_msf_objects)
        || !CU_add_test(pSuite, "xqc_test_moqt_frame_errors",
                        xqc_test_moqt_frame_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_names", xqc_test_moqt_names)
        || !CU_add_test(pSuite, "xqc_test_moqt_name_errors",
                        xqc_test_moqt_name_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_kv", xqc_test_moqt_kv)
        || !CU_add_test(pSuite, "xqc_test_moqt_kv_errors",
                        xqc_test_moqt_kv_errors)
        || !CU_add_test(pSuite, "xqc_test_moqt_vi64_vectors",
                        xqc_test_moqt_vi64_vectors)
        || !CU_add_test(pSuite, "xqc_test_moqt_vi64_bounds",
                        xqc_test_moqt_vi64_bounds)
        || !CU_add_test(pSuite, "xqc_test_moqt_vi64_nonminimal",
                        xqc_test_moqt_vi64_nonminimal)
#endif
        || !CU_add_test(pSuite, "xqc_test_vint_put_uint_be",
                        xqc_test_vint_put_uint_be)
        || !CU_add_test(pSuite, "xqc_test_vint_rfc9000_samples",
                        xqc_test_vint_rfc9000_samples)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_clamp_boundary",
                        xqc_test_flow_ctl_clamp_boundary)
        || !CU_add_test(pSuite, "xqc_test_stream_flow_ctl_clamp",
                        xqc_test_stream_flow_ctl_clamp)
        || !CU_add_test(pSuite, "xqc_test_conn_flow_ctl_clamp",
                        xqc_test_conn_flow_ctl_clamp)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_normal_no_clamp",
                        xqc_test_flow_ctl_normal_no_clamp)
        || !CU_add_test(pSuite, "xqc_test_uni_stream_credit_exhausted",
                        xqc_test_uni_stream_credit_exhausted)
        || !CU_add_test(pSuite, "xqc_test_uni_stream_credit_not_exhausted",
                        xqc_test_uni_stream_credit_not_exhausted)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_fin_without_credit",
                        xqc_test_flow_ctl_fin_without_credit)
        || !CU_add_test(pSuite, "xqc_test_flow_ctl_fin_blocked",
                        xqc_test_flow_ctl_fin_blocked)
        || !CU_add_test(pSuite, "xqc_test_recv_record", xqc_test_recv_record)
        || !CU_add_test(pSuite, "xqc_test_recv_timestamps_range_flag",
                        xqc_test_recv_timestamps_range_flag)
        || !CU_add_test(pSuite, "xqc_test_ack_timer_late_event_loop",
                        xqc_test_ack_timer_late_event_loop)
        || !CU_add_test(pSuite, "xqc_test_ack_timer_small_max_ack_delay",
                        xqc_test_ack_timer_small_max_ack_delay)
        || !CU_add_test(pSuite, "xqc_test_reno", xqc_test_reno)
        || !CU_add_test(pSuite, "xqc_test_reno_loss_ssthresh",
                        xqc_test_reno_loss_ssthresh)
        || !CU_add_test(pSuite, "xqc_test_reno_loss_ssthresh_large_window",
                        xqc_test_reno_loss_ssthresh_large_window)
        || !CU_add_test(pSuite, "xqc_test_reno_loss_ssthresh_min_clamp",
                        xqc_test_reno_loss_ssthresh_min_clamp)
        || !CU_add_test(pSuite, "xqc_test_reno_init_cwnd",
                        xqc_test_reno_init_cwnd)
        || !CU_add_test(pSuite, "xqc_test_reno_init_cwnd_override",
                        xqc_test_reno_init_cwnd_override)
        || !CU_add_test(pSuite, "xqc_test_reno_recovery_exit",
                        xqc_test_reno_recovery_exit)
        || !CU_add_test(pSuite, "xqc_test_reno_reordered_ack",
                        xqc_test_reno_reordered_ack)
        || !CU_add_test(pSuite, "xqc_test_cubic", xqc_test_cubic)
        || !CU_add_test(pSuite, "xqc_test_cubic_loss_ssthresh",
                        xqc_test_cubic_loss_ssthresh)
        || !CU_add_test(pSuite, "xqc_test_cubic_loss_ssthresh_min_clamp",
                        xqc_test_cubic_loss_ssthresh_min_clamp)
        || !CU_add_test(pSuite, "xqc_test_cubic_init_cwnd",
                        xqc_test_cubic_init_cwnd)
        || !CU_add_test(pSuite, "xqc_test_cubic_persistent_congestion_reset",
                        xqc_test_cubic_persistent_congestion_reset)
        || !CU_add_test(pSuite, "xqc_test_cubic_reordered_ack_in_recovery",
                        xqc_test_cubic_reordered_ack_in_recovery)
        || !CU_add_test(pSuite, "xqc_test_bbr_init_cwnd",
                        xqc_test_bbr_init_cwnd)
        || !CU_add_test(pSuite, "xqc_test_bbr_init_cwnd_override",
                        xqc_test_bbr_init_cwnd_override)
        || !CU_add_test(pSuite, "xqc_test_bbr2_probe_wait_fast_convergence",
                        xqc_test_bbr2_probe_wait_fast_convergence)
        || !CU_add_test(pSuite, "xqc_test_bbr2_probe_wait_bounds",
                        xqc_test_bbr2_probe_wait_bounds)
        || !CU_add_test(pSuite, "xqc_test_bbr2_probe_up_log",
                        xqc_test_bbr2_probe_up_log)
        || !CU_add_test(pSuite, "xqc_test_short_header_parse_cid",
                        xqc_test_short_header_packet_parse_cid)
        || !CU_add_test(pSuite, "xqc_test_long_header_parse_cid",
                        xqc_test_long_header_packet_parse_cid)
        || !CU_add_test(pSuite, "xqc_test_client_discards_received_zero_rtt",
                        xqc_test_client_discards_received_zero_rtt)
        || !CU_add_test(pSuite, "xqc_test_server_buffers_received_zero_rtt",
                        xqc_test_server_buffers_received_zero_rtt)
        || !CU_add_test(pSuite, "xqc_test_client_initial_writes_token",
                        xqc_test_client_initial_writes_token)
        || !CU_add_test(pSuite, "xqc_test_server_initial_omits_token",
                        xqc_test_server_initial_omits_token)
        || !CU_add_test(pSuite, "xqc_test_packet_out_remained_size",
                        xqc_test_packet_out_remained_size)
        || !CU_add_test(pSuite, "xqc_test_packet_out_copy_buffer_fields",
                        xqc_test_packet_out_copy_buffer_fields)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_flood",
                        xqc_test_crypto_frame_flood)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_bytes_limit",
                        xqc_test_crypto_frame_bytes_limit)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_recycle",
                        xqc_test_crypto_frame_recycle)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_offset_overflow",
                        xqc_test_stream_frame_offset_overflow)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_previous_level_boundary",
                        xqc_test_crypto_frame_previous_level_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_previous_level_extension",
                        xqc_test_crypto_frame_previous_level_extension)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_initial_at_0rtt_boundary",
                        xqc_test_crypto_frame_initial_at_0rtt_boundary)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_initial_0rtt_reordering",
                        xqc_test_crypto_frame_initial_0rtt_reordering)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_initial_at_0rtt_extension",
                        xqc_test_crypto_frame_initial_at_0rtt_extension)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_in_0rtt_rejected",
                        xqc_test_crypto_frame_in_0rtt_rejected)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_in_initial_accepted",
                        xqc_test_crypto_frame_in_initial_accepted)
        || !CU_add_test(pSuite, "xqc_test_crypto_frame_in_handshake_accepted",
                        xqc_test_crypto_frame_in_handshake_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_frame_in_short_header_accepted",
                        xqc_test_crypto_frame_in_short_header_accepted)
        || !CU_add_test(
            pSuite, "xqc_test_crypto_frame_dispatched_via_xqc_process_frame",
            xqc_test_crypto_frame_dispatched_via_xqc_process_frame)
        || !CU_add_test(pSuite,
                        "xqc_test_crypto_in_0rtt_emits_connection_close",
                        xqc_test_crypto_in_0rtt_emits_connection_close)
        || !CU_add_test(pSuite, "xqc_test_crypto", xqc_test_crypto)
        || !CU_add_test(pSuite, "xqc_test_hp_sample_boundary",
                        xqc_test_hp_sample_boundary)
        || !CU_add_test(pSuite, "xqc_test_hp_mask_error_log",
                        xqc_test_hp_mask_error_log)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_chacha20_hp_mask",
                        xqc_test_rfc9001_chacha20_hp_mask)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_chacha20_hp_unaligned_sample",
                        xqc_test_rfc9001_chacha20_hp_unaligned_sample)
        || !CU_add_test(pSuite, "xqc_test_crypto_nonce", xqc_test_crypto_nonce)
        || !CU_add_test(pSuite, "xqc_test_crypto_nonce_path_id",
                        xqc_test_crypto_nonce_path_id)
        || !CU_add_test(pSuite, "xqc_test_packet_encrypt_hp_sample_boundary",
                        xqc_test_packet_encrypt_hp_sample_boundary)
        || !CU_add_test(pSuite, "xqc_test_empty_pkt", xqc_test_empty_pkt)
        || !CU_add_test(pSuite, "xqc_test_stateless_reset_parse_boundary",
                        xqc_test_stateless_reset_parse_boundary)
        || !CU_add_test(pSuite, "xqc_test_coalesced_matching_dcid_processed",
                        xqc_test_coalesced_matching_dcid_processed)
        || !CU_add_test(pSuite, "xqc_test_coalesced_mismatching_dcid_ignored",
                        xqc_test_coalesced_mismatching_dcid_ignored)
        || !CU_add_test(pSuite, "xqc_test_coalesced_initial_datagram_minimum",
                        xqc_test_coalesced_initial_datagram_minimum)
        || !CU_add_test(pSuite, "xqc_test_coalesced_initial_datagram_too_small",
                        xqc_test_coalesced_initial_datagram_too_small)
        || !CU_add_test(pSuite, "xqc_test_parse_uint32_high_bytes",
                        xqc_test_parse_uint32_high_bytes)
        || !CU_add_test(pSuite, "xqc_test_transport_params",
                        xqc_test_transport_params)
        || !CU_add_test(pSuite, "xqc_test_retry_scid_decode_role",
                        xqc_test_retry_scid_decode_role)
        || !CU_add_test(pSuite, "xqc_test_max_ack_delay_default_when_absent",
                        xqc_test_max_ack_delay_default_when_absent)
        || !CU_add_test(pSuite, "xqc_test_max_ack_delay_valid_boundary",
                        xqc_test_max_ack_delay_valid_boundary)
        || !CU_add_test(pSuite, "xqc_test_max_ack_delay_invalid_boundary",
                        xqc_test_max_ack_delay_invalid_boundary)
        || !CU_add_test(pSuite, "xqc_test_max_receive_timestamps_per_ack_large",
                        xqc_test_max_receive_timestamps_per_ack_large)
        || !CU_add_test(pSuite,
                        "xqc_test_max_receive_timestamps_per_ack_trailing_byte",
                        xqc_test_max_receive_timestamps_per_ack_trailing_byte)
        || !CU_add_test(pSuite, "xqc_test_max_udp_payload_size_valid_boundary",
                        xqc_test_max_udp_payload_size_valid_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_max_udp_payload_size_invalid_boundary",
                        xqc_test_max_udp_payload_size_invalid_boundary)
        || !CU_add_test(pSuite, "xqc_test_tp_value_not_longer_than_len",
                        xqc_test_tp_value_not_longer_than_len)
        || !CU_add_test(pSuite, "xqc_test_tp_len_past_end",
                        xqc_test_tp_len_past_end)
        || !CU_add_test(pSuite, "xqc_test_tp_value_matches_len_decodes",
                        xqc_test_tp_value_matches_len_decodes)
        || !CU_add_test(pSuite, "xqc_test_tp_receive_timestamps_exponent",
                        xqc_test_tp_receive_timestamps_exponent)
        || !CU_add_test(pSuite,
                        "xqc_test_tp_receive_timestamps_exponent_truncated",
                        xqc_test_tp_receive_timestamps_exponent_truncated)
#ifdef XQC_ENABLE_FEC
        || !CU_add_test(pSuite, "xqc_test_tp_fec_schemes",
                        xqc_test_tp_fec_schemes)
        || !CU_add_test(pSuite, "xqc_test_tp_fec_schemes_truncated",
                        xqc_test_tp_fec_schemes_truncated)
#endif
        || !CU_add_test(pSuite, "xqc_test_tp_cid_overflow",
                        xqc_test_tp_cid_overflow)
        || !CU_add_test(pSuite, "xqc_test_active_cid_limit_minimum",
                        xqc_test_active_cid_limit_minimum)
        || !CU_add_test(pSuite, "xqc_test_check_transport_params_cids",
                        xqc_test_check_transport_params_cids)
        || !CU_add_test(pSuite, "xqc_test_tp_remembered_values_above_32_bits",
                        xqc_test_tp_remembered_values_above_32_bits)
        || !CU_add_test(pSuite, "xqc_test_engine_packet_process",
                        xqc_test_engine_packet_process)
        || !CU_add_test(pSuite, "xqc_test_stream_frame", xqc_test_stream_frame)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_buffered_limit",
                        xqc_test_stream_frame_buffered_limit)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_count",
                        xqc_test_conn_buffered_frame_count)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_limit",
                        xqc_test_conn_buffered_frame_limit)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_reset_release",
                        xqc_test_conn_buffered_frame_reset_release)
        || !CU_add_test(pSuite, "xqc_test_conn_buffered_frame_config",
                        xqc_test_conn_buffered_frame_config)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_final_size",
                        xqc_test_stream_frame_final_size)
        || !CU_add_test(pSuite,
                        "xqc_test_stop_sending_drops_queued_stream_packets",
                        xqc_test_stop_sending_drops_queued_stream_packets)
        || !CU_add_test(pSuite, "xqc_test_stop_sending_spares_other_streams",
                        xqc_test_stop_sending_spares_other_streams)
        || !CU_add_test(pSuite, "xqc_test_conn_full_budget_duplicate",
                        xqc_test_conn_full_budget_duplicate)
        || !CU_add_test(pSuite, "xqc_test_conn_full_budget_new_frame",
                        xqc_test_conn_full_budget_new_frame)
        || !CU_add_test(pSuite, "xqc_test_stream_full_budget_duplicate",
                        xqc_test_stream_full_budget_duplicate)
        || !CU_add_test(pSuite, "xqc_test_stream_full_budget_new_frame",
                        xqc_test_stream_full_budget_new_frame)
        || !CU_add_test(pSuite, "xqc_test_process_frame",
                        xqc_test_process_frame)
        /* CWE-770: PATH_CHALLENGE flood response amplification */
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_coalescing_single_datagram",
                        xqc_test_path_response_coalescing_single_datagram)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_coalescing_spill_boundary",
                        xqc_test_path_response_coalescing_spill_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_single_challenge_unchanged",
                        xqc_test_path_response_single_challenge_unchanged)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_no_coalesce_into_probe_packet",
                        xqc_test_path_response_no_coalesce_into_probe_packet)
        || !CU_add_test(pSuite,
                        "xqc_test_path_response_no_coalesce_across_paths",
                        xqc_test_path_response_no_coalesce_across_paths)
        || !CU_add_test(pSuite, "xqc_test_path_response_scan_limit_bounded",
                        xqc_test_path_response_scan_limit_bounded)
        || !CU_add_test(pSuite, "xqc_test_path_response_budget_exhausted_drops",
                        xqc_test_path_response_budget_exhausted_drops)
        || !CU_add_test(pSuite, "xqc_test_path_response_budget_allows_coalesce",
                        xqc_test_path_response_budget_allows_coalesce)
        || !CU_add_test(pSuite, "xqc_test_path_challenge_stream_tail_normal",
                        xqc_test_path_challenge_stream_tail_normal)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_stream_tail_budget_full",
                        xqc_test_path_challenge_stream_tail_budget_full)
        || !CU_add_test(pSuite,
                        "xqc_test_path_challenge_truncated_tail_budget_full",
                        xqc_test_path_challenge_truncated_tail_budget_full)
        || !CU_add_test(pSuite, "xqc_test_multipath_frames_require_negotiation",
                        xqc_test_multipath_frames_require_negotiation)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_version_requires_negotiation",
                        xqc_test_multipath_version_requires_negotiation)
        || !CU_add_test(pSuite, "xqc_test_negotiated_multipath_frozen_frame",
                        xqc_test_negotiated_multipath_frozen_frame)
        || !CU_add_test(pSuite, "xqc_test_parse_padding_frame",
                        xqc_test_parse_padding_frame)
#ifdef XQC_PING_ATTACK_PROTECT
        || !CU_add_test(pSuite, "xqc_test_initial_ping_before_crypto_accepted",
                        xqc_test_initial_ping_before_crypto_accepted)
        || !CU_add_test(pSuite, "xqc_test_initial_ping_without_crypto_rejected",
                        xqc_test_initial_ping_without_crypto_rejected)
#endif
        || !CU_add_test(pSuite, "xqc_test_large_ack_frame",
                        xqc_test_large_ack_frame)
        /* RFC 9000 Section 19.3.1 ACK packet-number boundaries */
        || !CU_add_test(pSuite, "xqc_test_ack_range_zero_boundary",
                        xqc_test_ack_range_zero_boundary)
        || !CU_add_test(pSuite, "xqc_test_ack_range_negative_rejected",
                        xqc_test_ack_range_negative_rejected)
        || !CU_add_test(pSuite, "xqc_test_ack_mp_range_zero_boundary",
                        xqc_test_ack_mp_range_zero_boundary)
        || !CU_add_test(pSuite, "xqc_test_ack_mp_range_negative_rejected",
                        xqc_test_ack_mp_range_negative_rejected)
        || !CU_add_test(pSuite, "xqc_test_ack_frame_64_bit_ranges",
                        xqc_test_ack_frame_64_bit_ranges)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_saturates",
                        xqc_test_ack_delay_saturates)
        /* issue #632: ACK_ECN frame parsing (RFC 9000 19.3) */
        || !CU_add_test(pSuite, "xqc_test_ack_ecn_normal_parse",
                        xqc_test_ack_ecn_normal_parse)
        || !CU_add_test(pSuite, "xqc_test_ack_plain_regression",
                        xqc_test_ack_plain_regression)
        || !CU_add_test(pSuite, "xqc_test_ack_ecn_truncated",
                        xqc_test_ack_ecn_truncated)
        || !CU_add_test(pSuite, "xqc_test_ack_ecn_followed_by_ping",
                        xqc_test_ack_ecn_followed_by_ping)
        || !CU_add_test(pSuite, "xqc_test_new_conn_id_zero_len_cid",
                        xqc_test_new_conn_id_zero_len_cid)
        || !CU_add_test(pSuite, "xqc_test_gen_new_conn_id_frame_min_cid",
                        xqc_test_gen_new_conn_id_frame_min_cid)
        || !CU_add_test(pSuite, "xqc_test_gen_new_conn_id_frame_zero_cid",
                        xqc_test_gen_new_conn_id_frame_zero_cid)
        || !CU_add_test(pSuite, "xqc_test_new_conn_id_active_limit_accept",
                        xqc_test_new_conn_id_active_limit_accept)
        || !CU_add_test(pSuite, "xqc_test_new_conn_id_active_limit_exceeded",
                        xqc_test_new_conn_id_active_limit_exceeded)
        || !CU_add_test(pSuite, "xqc_test_frame_event_log_fields",
                        xqc_test_frame_event_log_fields)
        || !CU_add_test(pSuite, "xqc_test_conn_close_application_error_type",
                        xqc_test_conn_close_application_error_type)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_close_transport_error_type_overlap",
                        xqc_test_conn_close_transport_error_type_overlap)
        || !CU_add_test(pSuite, "xqc_test_new_token_frame_qlog",
                        xqc_test_new_token_frame_qlog)
        || !CU_add_test(pSuite, "xqc_test_new_token_frame_saved",
                        xqc_test_new_token_frame_saved)
        || !CU_add_test(pSuite, "xqc_test_new_token_frame_without_save_token",
                        xqc_test_new_token_frame_without_save_token)
        || !CU_add_test(pSuite, "xqc_test_conn_close_reason_truncated",
                        xqc_test_conn_close_reason_truncated)
        || !CU_add_test(pSuite, "xqc_test_conn_close_valid_packet_types",
                        xqc_test_conn_close_valid_packet_types)
        || !CU_add_test(pSuite,
                        "xqc_test_conn_close_app_error_in_handshake_rejected",
                        xqc_test_conn_close_app_error_in_handshake_rejected)
        || !CU_add_test(pSuite, "xqc_test_peer_key_update_error_not_0rtt",
                        xqc_test_peer_key_update_error_not_0rtt)
        /* RFC 9000 stream directionality checks */
        || !CU_add_test(pSuite, "xqc_test_reset_stream_on_send_only_stream",
                        xqc_test_reset_stream_on_send_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_reset_stream_on_send_only_stream_server",
                        xqc_test_reset_stream_on_send_only_stream_server)
        || !CU_add_test(pSuite,
                        "xqc_test_reset_stream_on_recv_only_stream_accepted",
                        xqc_test_reset_stream_on_recv_only_stream_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_process_reset_stream_on_bidirectional_stream",
                        xqc_test_process_reset_stream_on_bidirectional_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_process_reset_stream_on_recv_only_stream",
                        xqc_test_process_reset_stream_on_recv_only_stream)
        || !CU_add_test(pSuite, "xqc_test_stream_close_send_only",
                        xqc_test_stream_close_send_only)
        || !CU_add_test(pSuite, "xqc_test_stream_close_recv_only",
                        xqc_test_stream_close_recv_only)
        || !CU_add_test(pSuite, "xqc_test_stream_close_bidirectional",
                        xqc_test_stream_close_bidirectional)
        || !CU_add_test(pSuite, "xqc_test_stream_close_after_data_recvd",
                        xqc_test_stream_close_after_data_recvd)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_close_data_recvd_bidirectional",
                        xqc_test_stream_close_data_recvd_bidirectional)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_final_size_accepted",
                        xqc_test_reset_stream_final_size_accepted)
        || !CU_add_test(pSuite, "xqc_test_reset_stream_final_size_too_small",
                        xqc_test_reset_stream_final_size_too_small)
        || !CU_add_test(pSuite, "xqc_test_stop_sending_on_recv_only_stream",
                        xqc_test_stop_sending_on_recv_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_stop_sending_on_recv_only_stream_server",
                        xqc_test_stop_sending_on_recv_only_stream_server)
        || !CU_add_test(pSuite,
                        "xqc_test_stop_sending_on_send_only_stream_accepted",
                        xqc_test_stop_sending_on_send_only_stream_accepted)
        || !CU_add_test(pSuite, "xqc_test_max_stream_data_on_recv_only_stream",
                        xqc_test_max_stream_data_on_recv_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_max_stream_data_on_recv_only_stream_server",
                        xqc_test_max_stream_data_on_recv_only_stream_server)
        || !CU_add_test(pSuite, "xqc_test_max_stream_data_on_send_only_stream",
                        xqc_test_max_stream_data_on_send_only_stream)
        || !CU_add_test(pSuite, "xqc_test_stream_frame_on_send_only_stream",
                        xqc_test_stream_frame_on_send_only_stream)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_frame_on_send_only_stream_server",
                        xqc_test_stream_frame_on_send_only_stream_server)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_frame_on_recv_only_stream_accepted",
                        xqc_test_stream_frame_on_recv_only_stream_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_stream_frame_on_local_uncreated_stream",
                        xqc_test_stream_frame_on_local_uncreated_stream)
        || !CU_add_test(
            pSuite, "xqc_test_stream_frame_on_local_closed_stream_tolerated",
            xqc_test_stream_frame_on_local_closed_stream_tolerated)
        || !CU_add_test(pSuite, "xqc_test_h3_frame", xqc_test_frame)
        || !CU_add_test(pSuite, "xqc_test_h3_single_vint_frame_valid",
                        xqc_test_h3_single_vint_frame_valid)
        || !CU_add_test(pSuite, "xqc_test_h3_single_vint_frame_length_error",
                        xqc_test_h3_single_vint_frame_length_error)
        || !CU_add_test(pSuite, "xqc_test_tls_default_ca_trusted",
                        xqc_test_tls_default_ca_trusted)
        || !CU_add_test(pSuite, "xqc_test_tls_default_ca_unknown",
                        xqc_test_tls_default_ca_unknown)
        || !CU_add_test(pSuite, "xqc_test_tls_default_ca_hostname_mismatch",
                        xqc_test_tls_default_ca_hostname_mismatch)
        || !CU_add_test(pSuite, "xqc_test_tls_default_cert_with_sni",
                        xqc_test_tls_default_cert_with_sni)
        || !CU_add_test(pSuite, "xqc_test_tls_default_cert_without_sni",
                        xqc_test_tls_default_cert_without_sni)
        || !CU_add_test(pSuite, "xqc_test_tls_session_ticket_timeout",
                        xqc_test_tls_session_ticket_timeout)
        || !CU_add_test(pSuite, "xqc_test_tls_ctx_alpn_list",
                        xqc_test_tls_ctx_alpn_list)
        || !CU_add_test(pSuite, "xqc_test_tls_client_session_ticket",
                        xqc_test_tls_client_session_ticket)
        || !CU_add_test(pSuite, "xqc_test_tls_client_hello_legacy_session_id",
                        xqc_test_tls_client_hello_legacy_session_id)
        || !CU_add_test(pSuite, "xqc_test_tls", xqc_test_tls)
        || !CU_add_test(pSuite, "xqc_test_h3_stream", xqc_test_stream)
        || !CU_add_test(pSuite, "xqc_test_h3_critical_stream_close",
                        xqc_test_h3_critical_stream_close)
        || !CU_add_test(pSuite, "xqc_test_h3_second_control_stream_rejected",
                        xqc_test_h3_second_control_stream_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_reserved_uni_stream_accepted",
                        xqc_test_h3_reserved_uni_stream_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_push_stream_error_codes",
                        xqc_test_h3_push_stream_error_codes)
        || !CU_add_test(pSuite, "xqc_test_h3_max_push_id_valid",
                        xqc_test_h3_max_push_id_valid)
        || !CU_add_test(pSuite, "xqc_test_h3_max_push_id_errors",
                        xqc_test_h3_max_push_id_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_goaway_id_valid",
                        xqc_test_h3_goaway_id_valid)
        || !CU_add_test(pSuite, "xqc_test_h3_goaway_id_increase_rejected",
                        xqc_test_h3_goaway_id_increase_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_accepted",
                        xqc_test_h3_settings_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_registered_settings",
                        xqc_test_h3_registered_settings)
        || !CU_add_test(pSuite, "xqc_test_h3_registered_settings_errors",
                        xqc_test_h3_registered_settings_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_validation_log",
                        xqc_test_h3_settings_validation_log)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_validation_log_errors",
                        xqc_test_h3_settings_validation_log_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_stream_send_buf_error_log",
                        xqc_test_h3_stream_send_buf_error_log)
        || !CU_add_test(pSuite, "xqc_test_h3_frame_created_log_headers",
                        xqc_test_h3_frame_created_log_headers)
        || !CU_add_test(pSuite, "xqc_test_h3_frame_created_log_no_headers",
                        xqc_test_h3_frame_created_log_no_headers)
        || !CU_add_test(pSuite, "xqc_test_h3_frame_created_log_truncated",
                        xqc_test_h3_frame_created_log_truncated)
        || !CU_add_test(pSuite, "xqc_test_h3_parse_priority_bounds",
                        xqc_test_h3_parse_priority_bounds)
        || !CU_add_test(pSuite, "xqc_test_h3_peer_settings_batch",
                        xqc_test_h3_peer_settings_batch)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_frame_boundaries",
                        xqc_test_h3_settings_frame_boundaries)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_fragmented",
                        xqc_test_h3_settings_fragmented)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_fragmented_errors",
                        xqc_test_h3_settings_fragmented_errors)
        || !CU_add_test(pSuite, "xqc_test_h3_reserved_h2_settings_rejected",
                        xqc_test_h3_reserved_h2_settings_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_reserved_control_frame_accepted",
                        xqc_test_h3_reserved_control_frame_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_h2_reserved_frames_rejected",
                        xqc_test_h3_h2_reserved_frames_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_cancel_push_rejected",
                        xqc_test_h3_cancel_push_rejected)
        /* RFC 9114 §4.2.2 field-section-size 32B overhead (issue 751) */
        || !CU_add_test(pSuite, "xqc_test_h3_uncompressed_fields_size",
                        xqc_test_h3_uncompressed_fields_size)
        || !CU_add_test(pSuite, "xqc_test_h3_headers_total_len_lifecycle",
                        xqc_test_h3_headers_total_len_lifecycle)
        || !CU_add_test(pSuite, "xqc_test_h3_recv_header_field_section_size",
                        xqc_test_h3_recv_header_field_section_size)
        || !CU_add_test(pSuite, "xqc_test_h3_send_headers_size",
                        xqc_test_h3_send_headers_size)
        || !CU_add_test(pSuite, "xqc_test_h3_send_headers_size_exceeded",
                        xqc_test_h3_send_headers_size_exceeded)
        /* issue #744: RFC 9114 §4.1.2 / §8.1 H3_MESSAGE_ERROR + INTERNAL split */
        || !CU_add_test(pSuite, "xqc_test_h3_message_error_code_value",
                        xqc_test_h3_message_error_code_value)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_malformed_headers_uses_message_error",
                        xqc_test_h3_malformed_headers_uses_message_error)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_headers_capacity_uses_internal_error",
                        xqc_test_h3_headers_capacity_uses_internal_error)
        || !CU_add_test(pSuite, "xqc_test_h3_valid_headers_smoke",
                        xqc_test_h3_valid_headers_smoke)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_stream_reject_after_close",
                        xqc_test_h3_blocked_stream_reject_after_close)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_stream_limit_leak",
                        xqc_test_h3_blocked_stream_limit_leak)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_qpack_duplicate_uses_excessive_load",
                        xqc_test_h3_qpack_duplicate_uses_excessive_load)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_frame_parse_error_uses_frame_error",
                        xqc_test_h3_frame_parse_error_uses_frame_error)
        || !CU_add_test(pSuite, "xqc_test_h3_settings_frame_size_limit",
                        xqc_test_h3_settings_frame_size_limit)
        || !CU_add_test(pSuite, "xqc_test_h3_control_frame_unexpected",
                        xqc_test_h3_control_frame_unexpected)
        || !CU_add_test(pSuite, "xqc_test_h3_missing_settings",
                        xqc_test_h3_missing_settings)
        || !CU_add_test(pSuite, "xqc_test_h3_request_frame_unexpected",
                        xqc_test_h3_request_frame_unexpected)
        || !CU_add_test(pSuite, "xqc_test_h3_data_after_headers_accepted",
                        xqc_test_h3_data_after_headers_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_data_before_headers_rejected",
                        xqc_test_h3_data_before_headers_rejected)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_server_reserved_request_frame_accepted",
                        xqc_test_h3_server_reserved_request_frame_accepted)
        || !CU_add_test(pSuite, "xqc_test_h3_server_push_promise_rejected",
                        xqc_test_h3_server_push_promise_rejected)
        /* issue #746: RFC 9114 §4.2 forbidden connection-specific headers */
        || !CU_add_test(pSuite, "xqc_test_h3_message_error_enum",
                        xqc_test_h3_message_error_enum)
        || !CU_add_test(pSuite, "xqc_test_h3_forbidden_headers_rejected",
                        xqc_test_h3_forbidden_headers_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_allowed_headers_pass",
                        xqc_test_h3_allowed_headers_pass)
        || !CU_add_test(pSuite, "xqc_test_h3_blocked_stream_limit_uses_local",
                        xqc_test_h3_blocked_stream_limit_uses_local)
        /* issue #748: RFC 9114 §4.2 uppercase field name rejection */
        || !CU_add_test(pSuite, "xqc_test_h3_field_name_uppercase_rejection",
                        xqc_test_h3_field_name_uppercase_rejection)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_lowercase_field_name_stream_accepted",
                        xqc_test_h3_lowercase_field_name_stream_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_uppercase_field_name_stream_rejected",
                        xqc_test_h3_uppercase_field_name_stream_rejected)
        /* RFC 9114 §4.3 pseudo-header field ordering */
        || !CU_add_test(pSuite, "xqc_test_h3_pseudo_header_order_accepted",
                        xqc_test_h3_pseudo_header_order_accepted)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_pseudo_header_after_regular_rejected",
                        xqc_test_h3_pseudo_header_after_regular_rejected)
        || !CU_add_test(pSuite, "xqc_test_h3_empty_data_fin",
                        xqc_test_h3_empty_data_fin)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_ext_bytestream_refused_keeps_stream_id",
                        xqc_test_h3_ext_bytestream_refused_keeps_stream_id)
#ifdef XQC_TEST_ALLOC_WRAP
        || !CU_add_test(pSuite, "xqc_test_h3_request_create_alloc_failures",
                        xqc_test_h3_request_create_alloc_failures)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_request_create_failure_keeps_stream_id",
                        xqc_test_h3_request_create_failure_keeps_stream_id)
        || !CU_add_test(
            pSuite, "xqc_test_h3_ext_bytestream_create_failure_keeps_stream_id",
            xqc_test_h3_ext_bytestream_create_failure_keeps_stream_id)
#endif
        || !CU_add_test(pSuite, "xqc_test_stable", xqc_test_stable)
        || !CU_add_test(pSuite, "xqc_test_dtable_insert_alloc_failure",
                        xqc_test_dtable_insert_alloc_failure)
        || !CU_add_test(pSuite, "xqc_test_dtable", xqc_test_dtable)
        || !CU_add_test(pSuite, "xqc_test_dtable_capacity_raise_lookup",
                        xqc_test_dtable_capacity_raise_lookup)
        || !CU_add_test(pSuite, "xqc_test_dtable_capacity_raise_evicted",
                        xqc_test_dtable_capacity_raise_evicted)
        || !CU_add_test(pSuite, "xqc_test_dtable_evicted_entries",
                        xqc_test_dtable_evicted_entries)
        || !CU_add_test(pSuite, "test_2d_hash_table", test_2d_hash_table)
        || !CU_add_test(pSuite, "test_ring_array", test_ring_array)
        || !CU_add_test(pSuite, "xqc_test_ring_mem", xqc_test_ring_mem)
        || !CU_add_test(pSuite, "xqc_test_ring_mem_resize_empty",
                        xqc_test_ring_mem_resize_empty)
        || !CU_add_test(pSuite, "xqc_test_ring_mem_resize_below_used",
                        xqc_test_ring_mem_resize_below_used)
        || !CU_add_test(pSuite, "xqc_test_huffman", xqc_test_huffman)
        || !CU_add_test(pSuite, "xqc_test_encoder", xqc_test_encoder)
        || !CU_add_test(pSuite, "xqc_test_h3_ins", xqc_test_ins)
        || !CU_add_test(pSuite, "xqc_test_h3_rep", xqc_test_rep)
        || !CU_add_test(pSuite, "xqc_qpack_test", xqc_qpack_test)
        || !CU_add_test(pSuite, "xqc_test_qpack_enc_ins_alloc_failures",
                        xqc_test_qpack_enc_ins_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_create_alloc_failures",
                        xqc_test_qpack_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_dtable_cap_raises",
                        xqc_test_qpack_dtable_cap_raises)
        || !CU_add_test(pSuite, "xqc_test_qpack_dtable_cap_above_max",
                        xqc_test_qpack_dtable_cap_above_max)
        || !CU_add_test(pSuite, "xqc_test_qpack_h3_conn_create_alloc_failures",
                        xqc_test_qpack_h3_conn_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_dec_headers_alloc_failures",
                        xqc_test_qpack_dec_headers_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_qpack_decoder_ins_log",
                        xqc_test_qpack_decoder_ins_log)
        || !CU_add_test(pSuite, "xqc_test_qpack_encoder_ins_log",
                        xqc_test_qpack_encoder_ins_log)
        || !CU_add_test(pSuite, "xqc_test_qpack_state_updated_log",
                        xqc_test_qpack_state_updated_log)
        || !CU_add_test(pSuite, "xqc_test_qpack_dtable_duplicate_log",
                        xqc_test_qpack_dtable_duplicate_log)
        || !CU_add_test(pSuite, "xqc_test_prefixed_str", xqc_test_prefixed_str)
        || !CU_add_test(pSuite, "xqc_test_id_hash", xqc_test_id_hash)
        || !CU_add_test(pSuite, "xqc_test_str_hash_release",
                        xqc_test_str_hash_release)
        || !CU_add_test(pSuite, "xqc_test_str_hash_release_after_add_failure",
                        xqc_test_str_hash_release_after_add_failure)
        || !CU_add_test(pSuite, "xqc_test_retry", xqc_test_retry)
        || !CU_add_test(pSuite, "xqc_test_retry_pseudo_packet_size",
                        xqc_test_retry_pseudo_packet_size)
        || !CU_add_test(pSuite, "xqc_test_retry_same_length_dcid",
                        xqc_test_retry_same_length_dcid)
        || !CU_add_test(pSuite, "xqc_test_retry_invalid_token_close",
                        xqc_test_retry_invalid_token_close)
        || !CU_add_test(pSuite,
                        "xqc_test_retry_invalid_token_ignore_original_dcid",
                        xqc_test_retry_invalid_token_ignore_original_dcid)
        || !CU_add_test(pSuite, "xqc_test_retry_valid_tag_token",
                        xqc_test_retry_valid_tag_token)
        || !CU_add_test(pSuite, "xqc_test_retry_invalid_tag_token",
                        xqc_test_retry_invalid_tag_token)
        || !CU_add_test(pSuite, "xqc_test_token_lifetime",
                        xqc_test_token_lifetime)
        || !CU_add_test(pSuite, "xqc_test_token_address_mismatch",
                        xqc_test_token_address_mismatch)
        || !CU_add_test(pSuite, "xqc_test_receive_invalid_dgram",
                        xqc_test_receive_invalid_dgram)
        || !CU_add_test(pSuite,
                        "xqc_test_receive_dgram_at_valid_encryption_level",
                        xqc_test_receive_dgram_at_valid_encryption_level)
        || !CU_add_test(pSuite,
                        "xqc_test_reject_dgram_at_invalid_encryption_level",
                        xqc_test_reject_dgram_at_invalid_encryption_level)
        || !CU_add_test(pSuite, "xqc_test_dgram_mss_zero_notified_once",
                        xqc_test_dgram_mss_zero_notified_once)
        || !CU_add_test(pSuite, "xqc_test_h3_ext_frame", xqc_test_h3_ext_frame)
        || !CU_add_test(pSuite,
                        "xqc_test_h3_ext_bytestream_read_frees_message",
                        xqc_test_h3_ext_bytestream_read_frees_message)
#ifdef XQC_TEST_MOQ
        || !CU_add_test(pSuite, "xqc_test_moq_loc_video_timestamp",
                        xqc_test_moq_loc_video_timestamp)
        || !CU_add_test(pSuite, "xqc_test_moq_loc_audio_timestamp",
                        xqc_test_moq_loc_audio_timestamp)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_params_decoded",
                        xqc_test_moq_msg_params_decoded)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_params_over_limit",
                        xqc_test_moq_msg_params_over_limit)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_strings_split",
                        xqc_test_moq_msg_strings_split)
        || !CU_add_test(pSuite, "xqc_test_moq_msg_empty_string_split",
                        xqc_test_moq_msg_empty_string_split)
#endif
#ifdef XQC_ENABLE_FEC
        || !CU_add_test(pSuite, "xqc_test_galois_calculation",
                        xqc_test_galois_calculation)
        || !CU_add_test(pSuite, "xqc_test_fec_scheme", xqc_test_fec_scheme)
        || !CU_add_test(pSuite, "xqc_test_fec_final_scheme",
                        xqc_test_fec_final_scheme)
        || !CU_add_test(pSuite, "xqc_test_fec_final_scheme_out_of_range",
                        xqc_test_fec_final_scheme_out_of_range)
        || !CU_add_test(pSuite, "xqc_test_fec_cc_decoder_symbol_size",
                        xqc_test_fec_cc_decoder_symbol_size)
        || !CU_add_test(pSuite, "xqc_test_fec_cc_decoder_max_symbol_size",
                        xqc_test_fec_cc_decoder_max_symbol_size)
        || !CU_add_test(pSuite, "xqc_test_fec", xqc_test_fec)
#endif
        || !CU_add_test(pSuite, "xqc_test_ack_with_timestamp",
                        xqc_test_ack_with_timestamp)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_params",
                        xqc_test_ack_timestamps_params)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_wire",
                        xqc_test_ack_timestamps_wire)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_limits",
                        xqc_test_ack_timestamps_limits)
        || !CU_add_test(pSuite, "xqc_test_ack_timestamps_errors",
                        xqc_test_ack_timestamps_errors)
        || !CU_add_test(pSuite, "xqc_test_pto_uses_remote_max_ack_delay",
                        xqc_test_pto_uses_remote_max_ack_delay)
        || !CU_add_test(pSuite, "xqc_test_pto_remote_default_when_unset",
                        xqc_test_pto_remote_default_when_unset)
        || !CU_add_test(pSuite, "xqc_test_pn_ctl_create_alloc_failures",
                        xqc_test_pn_ctl_create_alloc_failures)
        || !CU_add_test(pSuite, "xqc_test_path_validation_timeout_initial_rtt",
                        xqc_test_path_validation_timeout_initial_rtt)
        || !CU_add_test(pSuite,
                        "xqc_test_path_validation_timeout_"
                        "current_pto_dominates",
                        xqc_test_path_validation_timeout_current_pto_dominates)
        || !CU_add_test(pSuite,
                        "xqc_test_path_validation_timeout_"
                        "new_path_pto_dominates",
                        xqc_test_path_validation_timeout_new_path_pto_dominates)
        || !CU_add_test(pSuite,
                        "xqc_test_path_validation_timer_not_extended_by_packet",
                        xqc_test_path_validation_timer_not_extended_by_packet)
        || !CU_add_test(pSuite, "xqc_test_multipath_mark_path_wakes_conn",
                        xqc_test_multipath_mark_path_wakes_conn)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_mark_path_refused_no_wakeup",
                        xqc_test_multipath_mark_path_refused_no_wakeup)
        || !CU_add_test(pSuite, "xqc_test_multipath_mark_at_round_end_sent",
                        xqc_test_multipath_mark_at_round_end_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_mark_at_round_end_unchanged",
                        xqc_test_multipath_mark_at_round_end_unchanged)
        || !CU_add_test(pSuite, "xqc_test_multipath_mark_in_destroy_refused",
                        xqc_test_multipath_mark_in_destroy_refused)
#ifdef XQC_ENABLE_EVENT_LOG
        || !CU_add_test(pSuite, "xqc_test_multipath_qlog_frames",
                        xqc_test_multipath_qlog_frames)
        || !CU_add_test(pSuite, "xqc_test_multipath_qlog_loss",
                        xqc_test_multipath_qlog_loss)
        || !CU_add_test(pSuite, "xqc_test_multipath_path_events",
                        xqc_test_multipath_path_events)
#endif
        || !CU_add_test(pSuite, "xqc_test_multipath_challenge_retry",
                        xqc_test_multipath_challenge_retry)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_close_path_at_round_end_sent",
                        xqc_test_multipath_close_path_at_round_end_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_close_path_at_round_end_closing",
                        xqc_test_multipath_close_path_at_round_end_closing)
        || !CU_add_test(pSuite, "xqc_test_multipath_ping_at_round_end_sent",
                        xqc_test_multipath_ping_at_round_end_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_multipath_ping_at_round_end_conn_closing",
                        xqc_test_multipath_ping_at_round_end_conn_closing)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_update_rtt_ack_delay_cap",
                        xqc_test_send_ctl_update_rtt_ack_delay_cap)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt",
                        xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_update_rtt_rejects_below_min_rtt",
                        xqc_test_send_ctl_update_rtt_rejects_below_min_rtt)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_granularity_marks_at_boundary",
                        xqc_test_send_ctl_granularity_marks_at_boundary)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_granularity_defers_before_boundary",
                        xqc_test_send_ctl_granularity_defers_before_boundary)
        /* issue #739: persistent-congestion RTT reset (RFC 9002 §5.2) */
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_persistent_congestion_resets_rtt",
                        xqc_test_send_ctl_persistent_congestion_resets_rtt)
        || !CU_add_test(
            pSuite,
            "xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_"
            "sample",
            xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_sample)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_single_loss_does_not_reset_rtt",
                        xqc_test_send_ctl_single_loss_does_not_reset_rtt)
        || !CU_add_test(
            pSuite,
            "xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_"
            "return",
            xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_return)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_lost_interval_log",
                        xqc_test_send_ctl_lost_interval_log)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pto_log",
                        xqc_test_send_ctl_pto_log)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_obsolete_lost_copy_not_scheduled",
                        xqc_test_send_ctl_obsolete_lost_copy_not_scheduled)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_obsolete_scheduled_copy_dropped",
                        xqc_test_send_ctl_obsolete_scheduled_copy_dropped)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_frozen_path_obsolete_copies_dropped",
                        xqc_test_send_ctl_frozen_path_obsolete_copies_dropped)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_lost_batches_no_stall",
                        xqc_test_send_ctl_lost_batches_no_stall)
        /* RFC 9000 14.4: no congestion reaction to a lost PMTU probe */
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction",
                        xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_lost_packet_cc_reaction",
                        xqc_test_send_ctl_lost_packet_cc_reaction)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_indirect_ack_or_drop_releases",
                        xqc_test_send_ctl_indirect_ack_or_drop_releases)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_indirect_ack_or_drop_keeps",
                        xqc_test_send_ctl_indirect_ack_or_drop_keeps)
        || !CU_add_test(pSuite, "xqc_test_pto_backoff_doubles",
                        xqc_test_pto_backoff_doubles)
        || !CU_add_test(pSuite, "xqc_test_pto_backoff_capped_after_30_ptos",
                        xqc_test_pto_backoff_capped_after_30_ptos)
        || !CU_add_test(pSuite,
                        "xqc_test_send_ctl_small_clock_marks_at_loss_delay",
                        xqc_test_send_ctl_small_clock_marks_at_loss_delay)
        || !CU_add_test(
            pSuite, "xqc_test_send_ctl_small_clock_defers_before_loss_delay",
            xqc_test_send_ctl_small_clock_defers_before_loss_delay)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_rtt_sample",
                        xqc_test_send_ctl_rtt_sample)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_rtt_clock_backwards",
                        xqc_test_send_ctl_rtt_clock_backwards)
        || !CU_add_test(
            pSuite, "xqc_test_send_ctl_persistent_congestion_clock_backwards",
            xqc_test_send_ctl_persistent_congestion_clock_backwards)
        || !CU_add_test(pSuite, "xqc_test_ack_delay", xqc_test_ack_delay)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_clock_backwards",
                        xqc_test_ack_delay_clock_backwards)
        || !CU_add_test(pSuite, "xqc_test_cubic_clock_backwards",
                        xqc_test_cubic_clock_backwards)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pto_rearm",
                        xqc_test_send_ctl_pto_rearm)
        || !CU_add_test(pSuite, "xqc_test_send_ctl_pto_rearm_past_deadline",
                        xqc_test_send_ctl_pto_rearm_past_deadline)
        /* RFC 9000 §6.2 Version Negotiation abort suite */
        || !CU_add_test(pSuite, "xqc_test_vn_abort_on_unsupported_version",
                        xqc_test_vn_abort_on_unsupported_version)
        || !CU_add_test(pSuite,
                        "xqc_test_vn_downgrade_protection_when_version_matches",
                        xqc_test_vn_downgrade_protection_when_version_matches)
        || !CU_add_test(pSuite, "xqc_test_vn_reject_when_dcid_mismatch",
                        xqc_test_vn_reject_when_dcid_mismatch)
        || !CU_add_test(pSuite, "xqc_test_vn_reject_when_scid_mismatch",
                        xqc_test_vn_reject_when_scid_mismatch)
        || !CU_add_test(pSuite,
                        "xqc_test_vn_reject_when_state_not_initial_sent",
                        xqc_test_vn_reject_when_state_not_initial_sent)
        || !CU_add_test(pSuite,
                        "xqc_test_vn_abort_on_multi_unsupported_versions",
                        xqc_test_vn_abort_on_multi_unsupported_versions)
        || !CU_add_test(pSuite, "xqc_test_vn_send_lists_versions",
                        xqc_test_vn_send_lists_versions)
        || !CU_add_test(pSuite, "xqc_test_vn_send_truncates_versions",
                        xqc_test_vn_send_truncates_versions)
        /* issue #534: xqc_frame_type_bit_t 64-bit overflow fix */
        || !CU_add_test(pSuite, "xqc_test_frame_type_enum_ordinals",
                        xqc_test_frame_type_enum_ordinals)
        || !CU_add_test(pSuite, "xqc_test_frame_bit_high_values_nonzero",
                        xqc_test_frame_bit_high_values_nonzero)
        || !CU_add_test(pSuite, "xqc_test_frame_type_bit_sizeof",
                        xqc_test_frame_type_bit_sizeof)
        || !CU_add_test(pSuite, "xqc_test_frame_bit_or_high_low",
                        xqc_test_frame_bit_or_high_low)
        || !CU_add_test(pSuite, "xqc_test_need_repair_with_high_bit",
                        xqc_test_need_repair_with_high_bit)
        || !CU_add_test(pSuite, "xqc_test_ack_eliciting_with_high_bit",
                        xqc_test_ack_eliciting_with_high_bit)
        || !CU_add_test(pSuite, "xqc_test_can_in_flight_with_high_bit",
                        xqc_test_can_in_flight_with_high_bit)
        || !CU_add_test(pSuite, "xqc_test_frame_type_2_str_high_bit",
                        xqc_test_frame_type_2_str_high_bit)
        || !CU_add_test(pSuite, "xqc_test_packet_frame_types_64bit_storage",
                        xqc_test_packet_frame_types_64bit_storage)
        || !CU_add_test(
            pSuite, "xqc_test_frame_bit_all_constants_correct",
            xqc_test_frame_bit_all_constants_have_correct_bit_position)
        || !CU_add_test(pSuite, "xqc_test_frame_bit_32bit_boundary",
                        xqc_test_frame_bit_32bit_boundary)
        || !CU_add_test(pSuite, "xqc_test_frame_type_bit_roundtrip",
                        xqc_test_frame_type_bit_roundtrip)
        /* RFC 9001 Appendix A test vector verification (#719) */
        || !CU_add_test(pSuite, "xqc_test_rfc9001_initial_secret",
                        xqc_test_rfc9001_initial_secret)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_derive_initial_secrets",
                        xqc_test_rfc9001_derive_initial_secrets)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_client_initial_keys",
                        xqc_test_rfc9001_client_initial_keys)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_server_initial_keys",
                        xqc_test_rfc9001_server_initial_keys)
        || !CU_add_test(pSuite, "xqc_test_rfc9001_aes_hp_mask",
                        xqc_test_rfc9001_aes_hp_mask)
        || !CU_add_test(pSuite, "xqc_test_aes_hp_mask_bounds",
                        xqc_test_aes_hp_mask_bounds)
        || !CU_add_test(pSuite, "xqc_test_crypto_aes_hp_mask_fast_path",
                        xqc_test_crypto_aes_hp_mask_fast_path)
        /* issue #695: initial salt strlen fix */
        || !CU_add_test(pSuite, "xqc_test_initial_salt_length",
                        xqc_test_initial_salt_length)
        || !CU_add_test(pSuite, "xqc_test_initial_salt_v1_value",
                        xqc_test_initial_salt_v1_value)
        || !CU_add_test(pSuite, "xqc_test_initial_salt_null_byte_regression",
                        xqc_test_initial_salt_null_byte_regression)
        /* issue #717: 0-RTT transport parameter validation (RFC 9000 Section 7.4.1) */
        || !CU_add_test(pSuite, "xqc_test_0rtt_params_all_equal",
                        xqc_test_0rtt_params_all_equal)
        || !CU_add_test(pSuite, "xqc_test_0rtt_params_all_increased",
                        xqc_test_0rtt_params_all_increased)
        || !CU_add_test(pSuite, "xqc_test_0rtt_params_each_reduced",
                        xqc_test_0rtt_params_each_reduced)
        || !CU_add_test(pSuite, "xqc_test_early_params_forbidden_fields_reset",
                        xqc_test_early_params_forbidden_fields_reset)
        || !CU_add_test(pSuite,
                        "xqc_test_0rtt_calc_pto_ignores_stale_max_ack_delay",
                        xqc_test_0rtt_calc_pto_ignores_stale_max_ack_delay)
        || !CU_add_test(
            pSuite, "xqc_test_0rtt_persistent_congestion_default_max_ack_delay",
            xqc_test_0rtt_persistent_congestion_default_max_ack_delay)
        || !CU_add_test(pSuite,
                        "xqc_test_pto_space_no_max_ack_delay_before_confirm",
                        xqc_test_pto_space_no_max_ack_delay_before_confirm)
        || !CU_add_test(pSuite,
                        "xqc_test_0rtt_ack_delay_exponent_default_in_parse",
                        xqc_test_0rtt_ack_delay_exponent_default_in_parse)
        || !CU_add_test(pSuite, "xqc_test_0rtt_remote_mad_timeline",
                        xqc_test_0rtt_remote_mad_timeline)
        /* issue #704: AEAD integrity limit per RFC 9001 §6.6 */
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit",
                        xqc_test_aead_integrity_limit)
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit_unknown_cipher",
                        xqc_test_aead_integrity_limit_unknown_cipher)
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit_conn_triggered",
                        xqc_test_aead_integrity_limit_conn_triggered)
        || !CU_add_test(pSuite, "xqc_test_aead_integrity_limit_conn_no_crypto",
                        xqc_test_aead_integrity_limit_conn_no_crypto)
        /* issue #703: AEAD confidentiality limit, RFC 9001 Section 6.6 */
        || !CU_add_test(pSuite, "xqc_test_aead_confidentiality_limit",
                        xqc_test_aead_confidentiality_limit)
        || !CU_add_test(pSuite, "xqc_test_aead_confidentiality_below_limit",
                        xqc_test_aead_confidentiality_below_limit)
        || !CU_add_test(pSuite, "xqc_test_aead_confidentiality_at_limit",
                        xqc_test_aead_confidentiality_at_limit)
        /* ALPN negotiation tests (issue #709) */
        || !CU_add_test(pSuite, "xqc_test_alpn_error_code_value",
                        xqc_test_alpn_error_code_value)
        || !CU_add_test(pSuite, "xqc_test_alpn_server_cb_propagates_error",
                        xqc_test_alpn_server_cb_propagates_error)
        || !CU_add_test(pSuite, "xqc_test_alpn_client_handshake_no_alpn",
                        xqc_test_alpn_client_handshake_no_alpn)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_from_largest_packet",
                        xqc_test_ack_delay_from_largest_packet)
        || !CU_add_test(pSuite, "xqc_test_ack_delay_after_ranges_pruned",
                        xqc_test_ack_delay_after_ranges_pruned)
        /* ADD TESTS HERE */)
    {
        CU_cleanup_registry();
        return (int)CU_get_error();
    }

    CU_basic_set_mode(CU_BRM_VERBOSE);
    if (argc == 2) {
        pTest = CU_get_test_by_name(argv[1], pSuite);
        if (pTest == NULL) {
            fprintf(stderr, "unknown test: %s\n", argv[1]);
            CU_cleanup_registry();
            return 2;
        }

        CU_basic_run_test(pSuite, pTest);

    } else {
        CU_basic_run_tests();
    }

    failed_tests_count = CU_get_number_of_tests_failed();

    CU_cleanup_registry();
    if (CU_get_error() == CUE_SUCCESS) {
        return (int)failed_tests_count;
    } else {
        printf("CUnit Error: %s\n", CU_get_error_msg());
        return (int)CU_get_error();
    }
}
