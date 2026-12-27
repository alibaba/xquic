/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <xquic/xquic.h>
#include "src/congestion_control/xqc_new_reno.h"
#include "src/common/xqc_config.h"
#include "src/common/xqc_time.h"
#include "src/transport/xqc_packet.h"

/* https://www.rfc-editor.org/rfc/rfc9002.html#appendix-B */

#define XQC_kMaxDatagramSize XQC_MSS
#define XQC_kMinimumWindow (2 * XQC_kMaxDatagramSize)

/*
 * RFC 9002 Section 7.2: endpoints SHOULD use an initial congestion
 * window of ten times the maximum datagram size, while limiting the
 * window to the larger of 14720 bytes or twice the maximum datagram
 * size. That is:
 *
 *     IW = min(10 * kMaxDatagramSize,
 *              max(2 * kMaxDatagramSize, 14720))
 *
 * With the default XQC_MSS the 14720-byte ceiling is not binding, but
 * a deployment built with a larger maximum datagram size (for example,
 * jumbo frames) would otherwise compute an initial window well above
 * the value the RFC permits.
 */
#define XQC_kInitialWindowMinBytes 14720
#define XQC_kInitialWindow                                                    \
    xqc_min(10 * XQC_kMaxDatagramSize,                                        \
            xqc_max(2 * XQC_kMaxDatagramSize, XQC_kInitialWindowMinBytes))

/*
 * kLossReductionFactor = 0.5 (RFC 9002 Section 7.3.2), as a divisor: a
 * float product keeps only the 24 high bits of a window of 16 MiB or more.
 */
#define XQC_kLossReductionDivisor 2

/*
 * Bounds for cc_params.init_cwnd overrides. Kept consistent with Cubic
 * (XQC_CUBIC_MIN_WIN / XQC_CUBIC_MAX_INIT_WIN) and BBR so that operators
 * can reason about a single packet range across CCAs. Values outside the
 * range fall back to the RFC 9002 default rather than being clamped, to
 * surface configuration mistakes instead of silently rewriting them.
 */
#define XQC_RENO_MIN_INIT_WIN (4 * XQC_kMaxDatagramSize)
#define XQC_RENO_MAX_INIT_WIN (100 * XQC_kMaxDatagramSize)

size_t
xqc_reno_size(void)
{
    return sizeof(xqc_new_reno_t);
}

static void
xqc_reno_init(void *cong_ctl, xqc_send_ctl_t *ctl_ctx, xqc_cc_params_t cc_params)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);

    reno->reno_congestion_window = XQC_kInitialWindow;
    reno->reno_ssthresh = 0xffffffff;
    reno->reno_recovery_start_time = 0;
    reno->reno_in_recovery = XQC_FALSE;
    reno->ctl_ctx = ctl_ctx;

    /*
     * Honor caller-provided init_cwnd override (in packets) the same way
     * Cubic/BBR/Copa do. Without this block the customize_on path is a
     * no-op on NewReno and the application silently keeps the default
     * 10 * MSS window. Out-of-range values fall back to the default;
     * the RFC 9002 Section 7.2 cap is already enforced by the
     * XQC_kInitialWindow formula above.
     */
    if (cc_params.customize_on) {
        uint32_t init_cwnd_bytes = cc_params.init_cwnd * XQC_kMaxDatagramSize;
        if (init_cwnd_bytes >= XQC_RENO_MIN_INIT_WIN
            && init_cwnd_bytes <= XQC_RENO_MAX_INIT_WIN)
        {
            reno->reno_congestion_window = init_cwnd_bytes;
        }
    }
}

/**
 * InRecovery
 */
static int
xqc_reno_was_pkt_sent_in_recovery(void *cong_ctl, xqc_usec_t sent_time)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);
    return sent_time <= reno->reno_recovery_start_time;
}

static void
xqc_reno_on_lost(void *cong_ctl, xqc_usec_t lost_sent_time)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);

    /*
     * Start a new congestion event if the sent time is larger
     * than the start time of the previous recovery epoch.
     */
    if (!xqc_reno_was_pkt_sent_in_recovery(cong_ctl, lost_sent_time)) {
        reno->reno_recovery_start_time = xqc_monotonic_timestamp();
        reno->reno_in_recovery = XQC_TRUE;
        /* RFC 9002 Appendix B.6 preserves the pre-clamp reduction. */
        reno->reno_ssthresh =
            reno->reno_congestion_window / XQC_kLossReductionDivisor;
        reno->reno_congestion_window =
            xqc_max(reno->reno_ssthresh, XQC_kMinimumWindow);
    }
}

static void
xqc_reno_on_ack(void *cong_ctl, xqc_packet_out_t *po, xqc_usec_t now)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);
    xqc_usec_t sent_time = po->po_sent_time;
    uint32_t acked_bytes = po->po_used_size;
    if (xqc_reno_was_pkt_sent_in_recovery(cong_ctl, sent_time)) {
        /* Do not increase congestion window in recovery period. */
        return;
    }

    /*
     * RFC 9002 Appendix B.5 retains the recovery start time so reordered
     * acknowledgments for older packets cannot increase the window.
     */
    if (reno->reno_in_recovery) {
        reno->reno_in_recovery = XQC_FALSE;
    }

    if (reno->ctl_ctx && !xqc_send_ctl_is_cwnd_limited(reno->ctl_ctx)) {
        return;
    }

    if (reno->reno_congestion_window < reno->reno_ssthresh) {
        /* Slow start. */
        reno->reno_congestion_window += acked_bytes;
    }
    else {
        /* Congestion avoidance. */
        reno->reno_congestion_window += XQC_kMaxDatagramSize * acked_bytes / reno->reno_congestion_window;
    }
}

uint64_t
xqc_reno_get_cwnd(void *cong_ctl)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);
    return reno->reno_congestion_window;
}

void
xqc_reno_reset_cwnd(void *cong_ctl)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);
    reno->reno_congestion_window = XQC_kMinimumWindow;
    reno->reno_recovery_start_time = 0;
    reno->reno_in_recovery = XQC_FALSE;
}

int
xqc_reno_in_slow_start(void *cong_ctl)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);
    return reno->reno_congestion_window < reno->reno_ssthresh ? 1 : 0;
}

void
xqc_reno_restart_from_idle(void *cong_ctl, uint64_t arg) {
    return;
}

static int
xqc_reno_in_recovery(void *cong_ctl)
{
    xqc_new_reno_t *reno = (xqc_new_reno_t*)(cong_ctl);
    return reno->reno_in_recovery;
}

const xqc_cong_ctrl_callback_t xqc_reno_cb = {
    .xqc_cong_ctl_size              = xqc_reno_size,
    .xqc_cong_ctl_init              = xqc_reno_init,
    .xqc_cong_ctl_on_lost           = xqc_reno_on_lost,
    .xqc_cong_ctl_on_ack            = xqc_reno_on_ack,
    .xqc_cong_ctl_get_cwnd          = xqc_reno_get_cwnd,
    .xqc_cong_ctl_reset_cwnd        = xqc_reno_reset_cwnd,
    .xqc_cong_ctl_in_slow_start     = xqc_reno_in_slow_start,
    .xqc_cong_ctl_restart_from_idle = xqc_reno_restart_from_idle,
    .xqc_cong_ctl_in_recovery       = xqc_reno_in_recovery,
};
