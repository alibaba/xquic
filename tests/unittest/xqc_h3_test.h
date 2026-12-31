/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQUIC_XQC_H3_TEST_H
#define XQUIC_XQC_H3_TEST_H

void xqc_test_frame();
void xqc_test_h3_optional_frame_accepted(void);
void xqc_test_h3_optional_frame_errors(void);
void xqc_test_h3_single_vint_frame_valid();
void xqc_test_h3_single_vint_frame_length_error();
void xqc_test_stream();
void xqc_test_ins();
void xqc_test_rep();
void xqc_test_h3_critical_stream_close();
void xqc_test_h3_second_control_stream_rejected();
void xqc_test_h3_reserved_uni_stream_accepted();
void xqc_test_h3_push_stream_error_codes();
void xqc_test_h3_max_push_id_valid();
void xqc_test_h3_max_push_id_errors();
void xqc_test_h3_goaway_id_valid();
void xqc_test_h3_goaway_id_increase_rejected();
void xqc_test_h3_settings_accepted();
void xqc_test_h3_registered_settings(void);
void xqc_test_h3_registered_settings_errors(void);
void xqc_test_h3_settings_validation_log(void);
void xqc_test_h3_settings_validation_log_errors(void);
void xqc_test_h3_stream_send_buf_error_log(void);
void xqc_test_h3_frame_created_log_headers(void);
void xqc_test_h3_frame_created_log_no_headers(void);
void xqc_test_h3_frame_created_log_truncated(void);
/* RFC 9218 Section 4: a Priority field value is the bytes given */
void xqc_test_h3_parse_priority_bounds(void);
void xqc_test_h3_peer_settings_batch(void);
void xqc_test_h3_settings_frame_boundaries(void);
void xqc_test_h3_settings_fragmented(void);
void xqc_test_h3_settings_fragmented_errors(void);
void xqc_test_h3_reserved_h2_settings_rejected();
void xqc_test_h3_reserved_control_frame_accepted();
void xqc_test_h3_h2_reserved_frames_rejected();
void xqc_test_h3_cancel_push_rejected();
void xqc_test_h3_uncompressed_fields_size();
void xqc_test_h3_headers_total_len_lifecycle();
void xqc_test_h3_recv_header_field_section_size();
void xqc_test_h3_send_headers_size(void);
void xqc_test_h3_send_headers_size_exceeded(void);

/* issue #744: RFC 9114 §4.1.2 / §8.1 H3_MESSAGE_ERROR + INTERNAL split */
void xqc_test_h3_message_error_code_value();
void xqc_test_h3_malformed_headers_uses_message_error();
void xqc_test_h3_headers_capacity_uses_internal_error();
void xqc_test_h3_valid_headers_smoke();
/* transport stream closed while QPACK-blocked, then oversized HEADERS rejected */
void xqc_test_h3_blocked_stream_reject_after_close();
/* a stream blocked beyond the limit is destroyed, not leaked, on close */
void xqc_test_h3_blocked_stream_limit_leak();
/* unblocking one stream frees a sibling's record mid-walk (use-after-free) */
void xqc_test_h3_blocked_stream_walk_uaf(void);
/* a stream blocked with no field line byte buffered is unblocked */
void xqc_test_h3_blocked_stream_unblock_no_bytes(void);
/* a stream resumed blocks again on its trailer section, then resumes */
void xqc_test_h3_blocked_stream_reblock(void);
/* a resumed stream kept for a delayed destroy fails: it is destroyed */
void xqc_test_h3_blocked_stream_unblock_error(void);
void xqc_test_h3_qpack_duplicate_uses_excessive_load();
void xqc_test_h3_frame_parse_error_uses_frame_error();
void xqc_test_h3_control_frame_unexpected();
void xqc_test_h3_missing_settings();

/* issue #609: RFC 9114 §7.2 control-only frames on request stream */
void xqc_test_h3_request_frame_unexpected();

/* issue #742: RFC 9114 §4.1 request-stream frame sequence */
void xqc_test_h3_data_after_headers_accepted();
void xqc_test_h3_data_before_headers_rejected();

/* RFC 9204 Sections 2.2.2.1 and 4.5.1: the end of a field section */
void xqc_test_h3_qpack_section_ack(void);
/* RFC 9204 Section 2.2.1: unblocked once the Insert Count is reached */
void xqc_test_h3_qpack_blocked_resume(void);
void xqc_test_h3_qpack_blocked_again(void);
void xqc_test_h3_qpack_section_cut_short(void);
void xqc_test_h3_qpack_section_cut_short_after_close(void);

/* issue #849: RFC 9114 §7.2.5 PUSH_PROMISE sender role */
void xqc_test_h3_server_reserved_request_frame_accepted();
void xqc_test_h3_server_push_promise_rejected();

/* issue #746: RFC 9114 §4.2 forbidden connection-specific headers */
void xqc_test_h3_message_error_enum();
void xqc_test_h3_forbidden_headers_rejected();
void xqc_test_h3_allowed_headers_pass();

/* vul 42057008: blocked stream limit must use local settings (RFC 9204 §2.1.2) */
void xqc_test_h3_blocked_stream_limit_uses_local();
/* ALIBABA-2026-42073004: SETTINGS frame size limit */
void xqc_test_h3_settings_frame_size_limit();

/* issue #748: RFC 9114 §4.2 uppercase field name rejection */
void xqc_test_h3_field_name_uppercase_rejection();
void xqc_test_h3_lowercase_field_name_stream_accepted();
void xqc_test_h3_uppercase_field_name_stream_rejected();

/* RFC 9114 §4.3 pseudo-header field ordering */
void xqc_test_h3_pseudo_header_order_accepted();
void xqc_test_h3_pseudo_header_after_regular_rejected();

/* RFC 9114 §4.1: final empty DATA ends the message */
void xqc_test_h3_empty_data_fin();

/* xqc_h3_request_create() failures, made through xqc_alloc_wrap.h */
#ifdef XQC_TEST_ALLOC_WRAP
void xqc_test_h3_request_create_alloc_failures(void);
void xqc_test_h3_request_create_failure_keeps_stream_id(void);
#endif

/* stream IDs of xqc_h3_ext_bytestream_create() failures */
void xqc_test_h3_ext_bytestream_refused_keeps_stream_id(void);
#ifdef XQC_TEST_ALLOC_WRAP
void xqc_test_h3_ext_bytestream_create_failure_keeps_stream_id(void);
#endif

#endif //XQUIC_XQC_H3_TEST_H
