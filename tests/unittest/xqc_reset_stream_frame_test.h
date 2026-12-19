/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_RESET_STREAM_FRAME_TEST_H_INCLUDED_
#define _XQC_RESET_STREAM_FRAME_TEST_H_INCLUDED_

void xqc_test_reset_stream_frame_notify_last();

void xqc_test_reset_stream_frame_closing_destroys_stream();

void xqc_test_reset_stream_frame_duplicate();
void xqc_test_reset_stream_frame_peer_stream(void);
void xqc_test_reset_stream_frame_refused_stream(void);
void xqc_test_reset_stream_frame_refused_uni_stream_closes(void);
void xqc_test_reset_stream_at_frame_refused_uni_stream_closes(void);
void xqc_test_stop_sending_frame_peer_stream(void);
void xqc_test_stop_sending_frame_refused_stream(void);

void xqc_test_reset_stream_frame_final_size_checks(void);

#endif /* _XQC_RESET_STREAM_FRAME_TEST_H_INCLUDED_ */
