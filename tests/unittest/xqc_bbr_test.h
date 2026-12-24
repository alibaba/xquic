/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_BBR_TEST_H_INCLUDED_
#define _XQC_BBR_TEST_H_INCLUDED_

void xqc_test_bbr_init_cwnd ();
void xqc_test_bbr_init_cwnd_override ();
void xqc_test_bbr_rttvar_compensation_slow_path(void);
void xqc_test_bbr_rttvar_compensation_own_queue(void);

#endif /* _XQC_BBR_TEST_H_INCLUDED_ */
