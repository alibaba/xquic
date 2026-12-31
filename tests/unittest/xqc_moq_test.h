/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#ifndef XQC_MOQ_TEST_H
#define XQC_MOQ_TEST_H

void xqc_test_moq_loc_video_timestamp(void);
void xqc_test_moq_loc_audio_timestamp(void);
void xqc_test_moq_msg_params_decoded(void);
void xqc_test_moq_msg_params_over_limit(void);
void xqc_test_moq_msg_strings_split(void);
void xqc_test_moq_msg_empty_string_split(void);
void xqc_test_moq_session_create_alloc_failures(void);
void xqc_test_moq_track_create_alloc_failures(void);
void xqc_test_moq_subscribe_alloc_failures(void);
void xqc_test_moq_frame_write_alloc_failures(void);
void xqc_test_moq_catalog_write_alloc_failures(void);
void xqc_test_moq_session_destroy_early(void);

#endif
