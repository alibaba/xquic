/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_RECV_RECORD_TEST_H_INCLUDED_
#define _XQC_RECV_RECORD_TEST_H_INCLUDED_

void xqc_test_recv_record ();
void xqc_test_recv_timestamps_range_flag();

/*
 * RFC 9000 Section 18.2: the delayed ACK timer leaves room for a timer
 * that fires late within the advertised max_ack_delay.
 */
void xqc_test_ack_timer_late_event_loop(void);
void xqc_test_ack_timer_small_max_ack_delay(void);

/*
 * RFC 9001 Section 4.9: an endpoint acknowledges the packets of a space in
 * that space until it discards the keys of the space, and sends no packet
 * of it, not even an acknowledgment, afterwards.
 */
void xqc_test_ack_initial_before_discard(void);
void xqc_test_ack_initial_after_discard(void);
void xqc_test_ack_handshake_after_discard(void);

/*
 * RFC 9000 Section 10.2.3: before it confirms the handshake, an endpoint
 * sends its CONNECTION_CLOSE in both Handshake and 1-RTT packets.
 */
void xqc_test_ack_close_before_confirmed(void);

/*
 * RFC 9001 Section 4.9: once an endpoint discards the keys of a space, it
 * drops the packets of the space unread (#345), and only them: those
 * coalesced after them are processed (RFC 9000 Section 12.2).
 */
void xqc_test_ack_initial_dropped_after_discard(void);
void xqc_test_ack_handshake_dropped_after_discard(void);
void xqc_test_ack_coalesced_after_discarded(void);

/*
 * RFC 9001 Section 4.9.1: a client discards its Initial keys when it first
 * sends a Handshake packet, and sends no Initial packet after it.
 */
void xqc_test_ack_initial_kept_until_first_handshake(void);
void xqc_test_ack_no_initial_after_first_handshake(void);
void xqc_test_ack_initial_discarded_on_handshake_probe(void);
void xqc_test_ack_initial_acked_with_first_handshake(void);

#endif /* _XQC_RECV_RECORD_TEST_H_INCLUDED_ */
