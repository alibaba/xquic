/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_FEC_TEST_H_INCLUDED_
#define _XQC_FEC_TEST_H_INCLUDED_

void xqc_test_fec();
void xqc_test_fec_block_number_wrap(void);
void xqc_test_fec_block_number_wrap_late_block(void);
void xqc_test_fec_block_number_wrap_window(void);
void xqc_test_fec_block_number_wrap_stale_block(void);
void xqc_test_fec_block_number_out_of_range(void);
void xqc_test_fec_block_number_wrap_pm(void);
void xqc_test_fec_block_number_wrap_pm_stale_repair(void);
void xqc_test_fec_final_scheme(void);
void xqc_test_fec_final_scheme_out_of_range(void);

#endif 
