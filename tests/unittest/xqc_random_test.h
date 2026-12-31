/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_RANDOM_TEST_H
#define XQC_RANDOM_TEST_H

#include "src/common/xqc_random.h"
#include "src/common/xqc_common.h"

void xqc_test_get_random();
void xqc_test_get_random_dev_urandom(void);
void xqc_test_random_source_ends(xqc_random_generator_t *rand_gen);
void xqc_test_reset_packet_random_error(void);
void xqc_test_engine_create_random_error(void);

#endif
