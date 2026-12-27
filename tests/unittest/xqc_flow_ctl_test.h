/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_TEST_FLOW_CTL_H_INCLUDED_
#define _XQC_TEST_FLOW_CTL_H_INCLUDED_

void xqc_test_flow_ctl_clamp_boundary(void);
void xqc_test_stream_flow_ctl_clamp(void);
void xqc_test_conn_flow_ctl_clamp(void);
void xqc_test_flow_ctl_normal_no_clamp(void);
void xqc_test_flow_ctl_read_opens_window(void);
void xqc_test_flow_ctl_closing_read_opens_no_window(void);
void xqc_test_flow_ctl_draining_read_opens_no_window(void);
void xqc_test_flow_ctl_rate_opens_window(void);
void xqc_test_flow_ctl_closing_rate_opens_no_window(void);
void xqc_test_uni_stream_credit_exhausted(void);
void xqc_test_uni_stream_credit_not_exhausted(void);
void xqc_test_flow_ctl_fin_without_credit(void);
void xqc_test_flow_ctl_fin_blocked(void);

#endif /* _XQC_TEST_FLOW_CTL_H_INCLUDED_ */
