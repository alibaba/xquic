/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_BBR_TEST_H_INCLUDED_
#define _XQC_BBR_TEST_H_INCLUDED_

void xqc_test_bbr_init_cwnd ();
void xqc_test_bbr_min_rtt_delayed_ack(void);
void xqc_test_bbr_min_rtt_rise_ack_delay(void);
void xqc_test_bbr_min_rtt_ack_only_largest(void);
void xqc_test_bbr_min_rtt_fall_ack_delay(void);
void xqc_test_bbr_min_rtt_steady_ack_delay(void);
void xqc_test_bbr_init_cwnd_override ();

#endif /* _XQC_BBR_TEST_H_INCLUDED_ */
