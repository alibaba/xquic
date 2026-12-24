/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQUIC_XQC_H3_EXT_TEST_H
#define XQUIC_XQC_H3_EXT_TEST_H

void xqc_test_h3_ext_frame();
void xqc_test_h3_ext_bytestream_read_frees_message(void);
void xqc_test_h3_ext_bytestream_fin_inside_frame(void);
void xqc_test_h3_ext_first_frame_cut_by_fin(void);

#endif //XQUIC_XQC_H3_EXT_TEST_H
