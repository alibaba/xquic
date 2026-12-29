/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_ECN_TEST_H
#define XQC_ECN_TEST_H

/* RFC 9000 Sections 13.4 and 19.3.2, RFC 9002 Section 7.1: ECN */
void xqc_test_ecn_recv_counts(void);
void xqc_test_ecn_ack_frame_counts(void);
void xqc_test_ecn_ack_mp_frame_counts(void);
void xqc_test_ecn_marking(void);
void xqc_test_ecn_write_socket(void);
void xqc_test_ecn_validation(void);
void xqc_test_ecn_validation_on_ack(void);
void xqc_test_ecn_validation_acked_again(void);
void xqc_test_ecn_ce_congestion_event(void);
void xqc_test_ecn_rebinding_validation_fails(void);
void xqc_test_ecn_rebinding_revalidates(void);

/* write_mmsg_ecn, lost testing packets, ACK_EXTENDED ECN Counts */
void xqc_test_ecn_write_mmsg(void);
void xqc_test_ecn_burst_flags(void);
void xqc_test_ecn_testing_lost(void);
void xqc_test_ecn_rebinding_burst_budget(void);
void xqc_test_ecn_rebinding_burst_failed(void);
void xqc_test_ecn_rebinding_lost_before_move(void);
void xqc_test_ecn_rebinding_lost_after_move(void);
void xqc_test_ecn_rebinding_old_acks(void);
void xqc_test_ecn_ack_ext_negotiation(void);
void xqc_test_ecn_ack_ext_frame_counts(void);

#endif /* XQC_ECN_TEST_H */
