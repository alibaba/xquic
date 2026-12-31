/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_FEC_TEST_H_INCLUDED_
#define _XQC_FEC_TEST_H_INCLUDED_

void xqc_test_fec();
void xqc_test_fec_final_scheme(void);
void xqc_test_fec_repair_timer_sends_ahead(void);
void xqc_test_fec_repair_timer_closing_sends_nothing(void);
void xqc_test_fec_repair_timer_draining_sends_nothing(void);
void xqc_test_fec_final_scheme_out_of_range(void);

#endif 
