/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_MULTIPATH_TEST_H
#define XQC_MULTIPATH_TEST_H

void xqc_test_multipath_mark_path_wakes_conn(void);
void xqc_test_multipath_mark_path_refused_no_wakeup(void);
void xqc_test_multipath_mark_at_round_end_sent(void);
void xqc_test_multipath_mark_at_round_end_unchanged(void);
void xqc_test_multipath_mark_in_destroy_refused(void);
void xqc_test_multipath_qlog_frames(void);
void xqc_test_multipath_qlog_loss(void);
void xqc_test_multipath_path_events(void);
void xqc_test_multipath_challenge_retry(void);
void xqc_test_multipath_close_path_at_round_end_sent(void);
void xqc_test_multipath_close_path_at_round_end_closing(void);
void xqc_test_multipath_ping_at_round_end_sent(void);
void xqc_test_multipath_ping_at_round_end_conn_closing(void);
void xqc_test_multipath_draining_keeps_validating_path(void);
void xqc_test_multipath_closing_keeps_validating_path(void);
void xqc_test_multipath_validation_deadline_abandons(void);
void xqc_test_multipath_closing_path_idle_stopped(void);

#endif
