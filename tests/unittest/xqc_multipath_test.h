/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_MULTIPATH_TEST_H
#define XQC_MULTIPATH_TEST_H

void xqc_test_multipath_mark_idle_conn_sent(void);
void xqc_test_multipath_mark_refused_not_sent(void);
void xqc_test_multipath_mark_at_round_end_sent(void);
void xqc_test_multipath_mark_at_round_end_unchanged(void);
void xqc_test_multipath_mark_in_destroy_refused(void);

#endif
