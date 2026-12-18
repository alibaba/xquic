/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_TEST_FLOW_CTL_H_INCLUDED_
#define _XQC_TEST_FLOW_CTL_H_INCLUDED_

void xqc_test_flow_ctl_clamp_boundary(void);
void xqc_test_stream_flow_ctl_clamp(void);
void xqc_test_conn_flow_ctl_clamp(void);
void xqc_test_flow_ctl_normal_no_clamp(void);
void xqc_test_uni_stream_credit_exhausted(void);
void xqc_test_uni_stream_credit_not_exhausted(void);
void xqc_test_flow_ctl_fin_without_credit(void);
void xqc_test_flow_ctl_fin_blocked(void);

/* flow-control frames are deferred until 1RTT packets can be sent */
void xqc_test_flow_ctrl_frames_deferred_before_1rtt(void);

void xqc_test_flow_ctrl_frames_immediate_after_1rtt(void);

#ifdef XQC_TEST_ALLOC_WRAP
void xqc_test_flow_ctrl_release_alloc_failure(void);
#endif

#endif /* _XQC_TEST_FLOW_CTL_H_INCLUDED_ */
