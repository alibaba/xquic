/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_SEND_CTL_TEST_H
#define XQC_SEND_CTL_TEST_H

/*
 * Regression tests for issue #599 (RFC 9002 6.2.1):
 * xqc_send_ctl_calc_pto must use peer-reported max_ack_delay
 * (remote_settings), not local_settings.
 */
void xqc_test_pto_uses_remote_max_ack_delay(void);
void xqc_test_pto_remote_default_when_unset(void);

/*
 * xqc_pn_ctl_create() frees the rings of sent ACKs that it already
 * allocated when a later allocation fails.
 */
void xqc_test_pn_ctl_create_alloc_failures(void);

/* RFC 9000 Section 8.2.4 path-validation timeout behavior. */
void xqc_test_path_validation_timeout_initial_rtt(void);
void xqc_test_path_validation_timeout_current_pto_dominates(void);
void xqc_test_path_validation_timeout_new_path_pto_dominates(void);
void xqc_test_path_validation_timer_not_extended_by_packet(void);

/*
 * Regression test for issue #724 (RFC 9002 5.3):
 * xqc_send_ctl_update_rtt must cap ack_delay by max_ack_delay
 * before subtracting it from latest_rtt, using the default 25ms
 * cap until the handshake is confirmed.
 */
void xqc_test_send_ctl_update_rtt_ack_delay_cap(void);

/*
 * RFC 9002 Section 5.3 permits subtracting ack_delay when the result is
 * exactly min_rtt, but forbids subtraction when the result is smaller.
 */
void xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt(void);
void xqc_test_send_ctl_update_rtt_rejects_below_min_rtt(void);

/*
 * RFC 9002 Section 6.1.2 recommends a 1 ms timer granularity. Verify that
 * time-threshold loss detection fires at that boundary, but not before it.
 */
void xqc_test_send_ctl_granularity_marks_at_boundary(void);
void xqc_test_send_ctl_granularity_defers_before_boundary(void);

/*
 * Regression tests for issue #739 (RFC 9002 5.2):
 * After persistent congestion is detected the RTT estimator on the
 * affected path must be reset, and the next RTT sample must re-seed
 * the estimator via the first-sample branch of update_rtt.
 *
 * - resets_rtt: persistent congestion clears min_rtt/srtt/rttvar
 *   and first_rtt_sample_time, and resets cwnd.
 * - rtt_reseeds_from_new_sample: after reset, the very next sample
 *   becomes the new srtt/min_rtt directly (not smoothed with the
 *   stale srtt that triggered the reset).
 * - single_loss_does_not_reset_rtt: ordinary loss that fails the
 *   persistent-congestion predicate must leave RTT state untouched.
 * - no_rtt_sample_early_return: when no RTT sample has been taken
 *   yet, detect_lost returns before the persistent-congestion check
 *   and must not mutate RTT state.
 */
void xqc_test_send_ctl_persistent_congestion_resets_rtt(void);
void xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_sample(void);
void xqc_test_send_ctl_single_loss_does_not_reset_rtt(void);
void xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_return(void);

/*
 * Loss detection logs a statistics line at most once per record interval,
 * with a value for each of its fields.
 */
void xqc_test_send_ctl_lost_interval_log(void);

/*
 * The PTO line logs its 64-bit values, and the peer's max_ack_delay after
 * them, in full.
 */
void xqc_test_send_ctl_pto_log(void);

/*
 * A copy queued for retransmission whose original was acknowledged since
 * takes no congestion window from the data still to send, whether it is
 * queued or scheduled on a path already.
 */
void xqc_test_send_ctl_obsolete_lost_copy_not_scheduled(void);
void xqc_test_send_ctl_obsolete_scheduled_copy_dropped(void);

/*
 * The copies that freezing a path returns to the send queue, whose
 * originals were acknowledged since, take no congestion window from the
 * data still to send on the active path, which the round sends.
 */
void xqc_test_send_ctl_frozen_path_obsolete_copies_dropped(void);

/*
 * A transfer that loses its bursts and acknowledgments never ends up with
 * data to send, nothing in flight and no timer armed.
 */
void xqc_test_send_ctl_lost_batches_no_stall(void);

/*
 * RFC 9000 14.4: a lost PMTU probe is dropped without a congestion
 * reaction or a loss sample, while an ordinary lost packet still gets
 * both.
 */
void xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction(void);
void xqc_test_send_ctl_lost_packet_cc_reaction(void);

/*
 * Loss detection releases a copy acknowledged through its original and a
 * dropped datagram, and keeps a packet still waiting for its acknowledgment.
 */
void xqc_test_send_ctl_indirect_ack_or_drop_releases(void);
void xqc_test_send_ctl_indirect_ack_or_drop_keeps(void);

/*
 * RFC 9002 Section 6.2.1 requires the PTO period to double on each expiry.
 * XQUIC caps the backoff multiplier at 2^16.
 */
void xqc_test_pto_backoff_doubles(void);
void xqc_test_pto_backoff_capped_after_30_ptos(void);

/*
 * RFC 9002 Appendix A.10: time threshold loss detection with a clock that
 * started less than loss_delay ago.
 */
void xqc_test_send_ctl_small_clock_marks_at_loss_delay(void);
void xqc_test_send_ctl_small_clock_defers_before_loss_delay(void);

/*
 * A clock that goes backwards (gettimeofday() stepped back) gives no RTT
 * sample, no persistent congestion and an ACK Delay of 0.
 */
void xqc_test_send_ctl_rtt_sample(void);
void xqc_test_send_ctl_rtt_clock_backwards(void);
void xqc_test_send_ctl_persistent_congestion_clock_backwards(void);
void xqc_test_ack_delay(void);
void xqc_test_ack_delay_clock_backwards(void);

/*
 * RFC 9000 14.2: once the path MTU went down, a lost packet that no longer
 * fits is resent in packets that do, while one that fits, or one with a
 * DATAGRAM frame, is copied; the copies of a split packet are dropped
 * without their data taken as acknowledged; a PTO probes with packets that
 * fit, or PINGs; the packet size follows the smallest open path, down too.
 */
void xqc_test_send_ctl_split_lost_stream_packet(void);
void xqc_test_send_ctl_split_lost_packet_copied(void);
void xqc_test_send_ctl_split_keeps_other_frames(void);
void xqc_test_send_ctl_split_copy_not_acked(void);
void xqc_test_send_ctl_pto_pings_when_none_fits(void);
void xqc_test_send_ctl_pto_probes_packet_that_fits(void);
void xqc_test_send_ctl_mss_follows_smallest_path(void);
void xqc_test_send_ctl_split_converted_0rtt_packet(void);
void xqc_test_send_ctl_split_0rtt_packet_after_retry(void);
void xqc_test_send_ctl_split_drops_scheduled_copy(void);

/*
 * RFC 9002 Appendix A.9: a PTO re-arms the loss detection timer, also when
 * the deadline it computes has already passed.
 */
void xqc_test_send_ctl_pto_rearm(void);
void xqc_test_send_ctl_pto_rearm_past_deadline(void);

#endif
