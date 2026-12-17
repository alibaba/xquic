/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#ifndef XQC_HQ_TEST_H
#define XQC_HQ_TEST_H

void xqc_test_hq_request_recv(void);
void xqc_test_hq_request_recv_errors(void);
void xqc_test_hq_request_send_rsp_fin(void);
void xqc_test_hq_request_send_rsp_pending(void);
void xqc_test_hq_request_write_notify_sends_request(void);
void xqc_test_hq_request_write_notify_without_request(void);

#endif
