/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_STREAM_FRAME_TEST_H_INCLUDED_
#define _XQC_STREAM_FRAME_TEST_H_INCLUDED_

void  xqc_test_stream_frame();
void  xqc_test_stream_frame_buffered_limit();
void  xqc_test_conn_buffered_frame_count();
void  xqc_test_conn_buffered_frame_limit();
void  xqc_test_conn_buffered_frame_reset_release();
void  xqc_test_conn_buffered_frame_config();
void  xqc_test_conn_full_budget_duplicate(void);
void  xqc_test_conn_full_budget_new_frame(void);
void  xqc_test_stream_full_budget_duplicate(void);
void  xqc_test_stream_full_budget_new_frame(void);
void  xqc_test_stream_frame_final_size(void);

void  xqc_test_stop_sending_drops_queued_stream_packets();
void  xqc_test_stop_sending_spares_other_streams();

void xqc_test_stream_send_data_and_fin(void);
void xqc_test_stream_send_nothing(void);
void xqc_test_stream_buff_fin_only(void);

#endif /* _XQC_STREAM_FRAME_TEST_H_INCLUDED_ */
