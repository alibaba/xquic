/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_cubic_test.h"
#include "src/congestion_control/xqc_cubic.h"
#include "src/transport/xqc_packet.h"
#include <CUnit/CUnit.h>
#include <stdio.h>
#include <string.h>
#include "src/common/xqc_time.h"

/*
 * Mirror the private constants of xqc_cubic.c so the assertions
 * below stay readable without exposing them in the public header.
 * If xqc_cubic.c ever diverges from these numbers, the assertions
 * here are expected to be updated in the same commit.
 */
#define XQC_CUBIC_TEST_MSS              XQC_MSS
#define XQC_CUBIC_TEST_DEFAULT_INIT_WIN (10 * XQC_CUBIC_TEST_MSS)
#define XQC_CUBIC_TEST_MIN_WIN          (4 * XQC_CUBIC_TEST_MSS)
#define XQC_CUBIC_TEST_MAX_INIT_WIN     (100 * XQC_CUBIC_TEST_MSS)
#define XQC_CUBIC_TEST_BETA             718
#define XQC_CUBIC_TEST_BETA_SCALE       1024

void
print_cubic(xqc_cubic_t *cubic)
{

#ifdef DEBUG_PRINT
    printf("cwnd:%llu, tcp_cwnd:%llu, last_max_cwnd:%llu, ssthresh:%llu, epoch_start:%llu, bic_origin_point:%llu\n",
           cubic->cwnd, cubic->tcp_cwnd, cubic->last_max_cwnd, cubic->ssthresh, cubic->epoch_start, cubic->bic_origin_point);
#endif
}

void
xqc_test_cubic()
{
    xqc_msec_t now = xqc_monotonic_timestamp();

    xqc_cubic_t cubic;
    xqc_msec_t delay = 100;
    xqc_cc_params_t params = {.init_cwnd = 10};
    memset(&cubic, 0, sizeof(cubic));
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);

    print_cubic(&cubic);

    /* slow start */
    for (int i = 0; i < 10; ++i) {
        xqc_packet_out_t po;
        po.po_sent_time = now;
        po.po_used_size = 1000;
        xqc_cubic_cb.xqc_cong_ctl_on_ack(&cubic, &po, now + delay);
        now += 1000000;
        print_cubic(&cubic);
    }

    /* lost */
    xqc_cubic_cb.xqc_cong_ctl_on_lost(&cubic, now);
    print_cubic(&cubic);

    /* congestion avoid */
    for (int i = 0; i < 10; ++i) {
        xqc_packet_out_t po;
        po.po_sent_time = now;
        po.po_used_size = 1000;
        xqc_cubic_cb.xqc_cong_ctl_on_ack(&cubic, &po, now + delay);
        now += 1000000;
        print_cubic(&cubic);
    }

    xqc_cubic_cb.xqc_cong_ctl_reset_cwnd(&cubic);
    print_cubic(&cubic);

}

void
xqc_test_cubic_loss_ssthresh()
{
    xqc_cubic_t     cubic;
    xqc_cc_params_t params = {0};
    uint64_t        expected_ssthresh;

    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    expected_ssthresh = cubic.cwnd * XQC_CUBIC_TEST_BETA
                        / XQC_CUBIC_TEST_BETA_SCALE;
    xqc_cubic_cb.xqc_cong_ctl_on_lost(&cubic, 1);

    CU_ASSERT_EQUAL(cubic.ssthresh, expected_ssthresh);
    CU_ASSERT_EQUAL(cubic.cwnd, expected_ssthresh);
    CU_ASSERT_EQUAL(cubic.tcp_cwnd, expected_ssthresh);
}

void
xqc_test_cubic_loss_ssthresh_min_clamp()
{
    xqc_cubic_t     cubic;
    xqc_cc_params_t params = {0};
    uint64_t        expected_ssthresh;

    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    cubic.cwnd = 5 * XQC_CUBIC_TEST_MSS;
    expected_ssthresh = cubic.cwnd * XQC_CUBIC_TEST_BETA
                        / XQC_CUBIC_TEST_BETA_SCALE;
    xqc_cubic_cb.xqc_cong_ctl_on_lost(&cubic, 1);

    CU_ASSERT_EQUAL(cubic.ssthresh, expected_ssthresh);
    CU_ASSERT_EQUAL(cubic.cwnd, XQC_CUBIC_TEST_MIN_WIN);
    CU_ASSERT_EQUAL(cubic.tcp_cwnd, XQC_CUBIC_TEST_MIN_WIN);
    CU_ASSERT_TRUE(cubic.cwnd > cubic.ssthresh);
}

/*
 * Regression guard for issue #728. CUBIC's default initial congestion
 * window must match RFC 9002 Section 7.2 (10 * MSS with XQC_MSS = 1436),
 * and the customize_on path must clamp caller-supplied values into
 * [XQC_CUBIC_MIN_WIN/MSS, XQC_CUBIC_MAX_INIT_WIN/MSS], falling back to
 * the default outside that range.
 */
void
xqc_test_cubic_init_cwnd()
{
    xqc_cubic_t     cubic;
    xqc_cc_params_t params;

    /* Case 1: no customization, default IW. */
    memset(&params, 0, sizeof(params));
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    CU_ASSERT_EQUAL(cubic.init_cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);
    CU_ASSERT_EQUAL(cubic.cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);
    CU_ASSERT_EQUAL(cubic.tcp_cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);
    CU_ASSERT_EQUAL(cubic.last_max_cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);

    /*
     * Case 2: customize_on with a value inside the [4, 100] packet
     * range. The init_cwnd field is documented in packets and the
     * CCA scales by MSS internally.
     */
    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = 20;
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    CU_ASSERT_EQUAL(cubic.init_cwnd, 20 * XQC_CUBIC_TEST_MSS);
    CU_ASSERT_EQUAL(cubic.cwnd, 20 * XQC_CUBIC_TEST_MSS);

    /* Case 3: customize_on above the 100-packet cap falls back. */
    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = 200;
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    CU_ASSERT_EQUAL(cubic.init_cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);
    CU_ASSERT_EQUAL(cubic.cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);

    /* Case 4: customize_on below the 4-packet floor falls back. */
    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = 1;
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    CU_ASSERT_EQUAL(cubic.init_cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);
    CU_ASSERT_EQUAL(cubic.cwnd, XQC_CUBIC_TEST_DEFAULT_INIT_WIN);

    /* Case 5: customize_on exactly at the cap is accepted. */
    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = 100;
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);
    CU_ASSERT_EQUAL(cubic.init_cwnd, XQC_CUBIC_TEST_MAX_INIT_WIN);
    CU_ASSERT_EQUAL(cubic.cwnd, XQC_CUBIC_TEST_MAX_INIT_WIN);
}


void
xqc_test_cubic_persistent_congestion_reset()
{
    xqc_cubic_t       cubic;
    xqc_cc_params_t   params;
    xqc_packet_out_t  po;
    xqc_usec_t        lost_sent_time;
    xqc_usec_t        recovery_start;
    uint64_t          cwnd;

    memset(&cubic, 0, sizeof(cubic));
    memset(&params, 0, sizeof(params));
    memset(&po, 0, sizeof(po));
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);

    lost_sent_time = xqc_monotonic_timestamp() + 1;
    xqc_cubic_cb.xqc_cong_ctl_on_lost(&cubic, lost_sent_time);
    CU_ASSERT_FATAL(cubic.congestion_recovery_start_time != 0);

    recovery_start = cubic.congestion_recovery_start_time;
    xqc_cubic_cb.xqc_cong_ctl_reset_cwnd(&cubic);

    CU_ASSERT_EQUAL(cubic.congestion_recovery_start_time, 0);
    CU_ASSERT_EQUAL(cubic.cwnd, cubic.min_cwnd);

    cwnd = cubic.cwnd;
    po.po_sent_time = recovery_start;
    po.po_used_size = 1000;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(&cubic, &po, recovery_start + 1);

    CU_ASSERT(cubic.cwnd > cwnd);
}


void
xqc_test_cubic_reordered_ack_in_recovery()
{
    xqc_cubic_t       cubic;
    xqc_cc_params_t   params;
    xqc_packet_out_t  po;
    xqc_usec_t        lost_sent_time;
    uint64_t          cwnd;

    memset(&cubic, 0, sizeof(cubic));
    memset(&params, 0, sizeof(params));
    memset(&po, 0, sizeof(po));
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);

    lost_sent_time = xqc_monotonic_timestamp() + 1;
    xqc_cubic_cb.xqc_cong_ctl_on_lost(&cubic, lost_sent_time);
    CU_ASSERT_FATAL(cubic.congestion_recovery_start_time != 0);

    cwnd = cubic.cwnd;
    po.po_sent_time = cubic.congestion_recovery_start_time;
    po.po_used_size = 1000;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(
        &cubic, &po, cubic.congestion_recovery_start_time + 1);

    CU_ASSERT_EQUAL(cubic.cwnd, cwnd);
}

/*
 * A clock that goes backwards (gettimeofday() stepped back): a packet
 * acknowledged before the time it was sent gives no RTT, and an ACK whose
 * time is before the start of the epoch leaves both windows as they are.
 */
void
xqc_test_cubic_clock_backwards(void)
{
    xqc_cubic_t      cubic;
    xqc_cc_params_t  params;
    xqc_packet_out_t po;
    xqc_usec_t       rs;
    uint64_t         cwnd, tcp_cwnd, tcp_cwnd_cnt;

    /* zeroed like a path's congestion controller: init leaves min_rtt */
    memset(&cubic, 0, sizeof(cubic));
    memset(&params, 0, sizeof(params));
    memset(&po, 0, sizeof(po));
    xqc_cubic_cb.xqc_cong_ctl_init(&cubic, NULL, params);

    po.po_sent_time = 2000;
    po.po_used_size = 1000;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(&cubic, &po, 1000);
    CU_ASSERT_EQUAL(cubic.min_rtt, 0);

    /* congestion avoidance, epoch started by an ACK 1 ms after the loss */
    xqc_cubic_cb.xqc_cong_ctl_on_lost(&cubic, 1);
    rs = cubic.congestion_recovery_start_time;
    CU_ASSERT_FATAL(rs != 0);
    po.po_sent_time = rs + 1;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(&cubic, &po, rs + 1000);
    CU_ASSERT_FATAL(cubic.epoch_start == rs + 1000);

    /* an ACK at a time 1 s before the epoch started */
    cwnd = cubic.cwnd;
    tcp_cwnd = cubic.tcp_cwnd;
    tcp_cwnd_cnt = cubic.tcp_cwnd_cnt;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(&cubic, &po, rs + 1000 - 1000000);
    CU_ASSERT_EQUAL(cubic.cwnd, cwnd);
    CU_ASSERT_EQUAL(cubic.tcp_cwnd, tcp_cwnd);
    CU_ASSERT_EQUAL(cubic.tcp_cwnd_cnt, tcp_cwnd_cnt);
}

/*
 * Congestion avoidance from a loss at time 0, with an ACK every 1 ms up to
 * 290 s. Then returns the window after one ACK at elapsed time `elapsed`.
 */
static uint64_t
xqc_test_cubic_epoch_cwnd(xqc_cubic_t *cubic, xqc_usec_t elapsed)
{
    xqc_cc_params_t   params;
    xqc_packet_out_t  po;
    xqc_usec_t        t0;

    /*
     * zeroed like a path's congestion controller, as init leaves min_rtt,
     * and so that a run inherits nothing from the previous one
     */
    memset(cubic, 0, sizeof(*cubic));
    memset(&params, 0, sizeof(params));
    memset(&po, 0, sizeof(po));
    xqc_cubic_cb.xqc_cong_ctl_init(cubic, NULL, params);

    /* a loss starts congestion avoidance; the next ACK starts the epoch */
    xqc_cubic_cb.xqc_cong_ctl_on_lost(cubic, 1);
    CU_ASSERT_FATAL(cubic->congestion_recovery_start_time != 0);
    t0 = cubic->congestion_recovery_start_time + 1000;

    po.po_sent_time = t0 - 1000 + 1;
    po.po_used_size = XQC_CUBIC_TEST_MSS;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(cubic, &po, t0);
    CU_ASSERT_FATAL(cubic->epoch_start == t0);

    for (xqc_usec_t t = 1000; t <= 290000000; t += 1000) {
        po.po_sent_time = t0 + t - 1000;
        xqc_cubic_cb.xqc_cong_ctl_on_ack(cubic, &po, t0 + t);
    }

    uint64_t cwnd = cubic->cwnd;
    po.po_sent_time = t0 + elapsed - 1000;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(cubic, &po, t0 + elapsed);
    CU_ASSERT(cubic->cwnd >= cwnd);
    return cubic->cwnd;
}

/* Within 347 s of K, W_cubic(t) keeps the window growing. */
void
xqc_test_cubic_epoch_growth(void)
{
    xqc_cubic_t cubic;
    uint64_t    cwnd = xqc_test_cubic_epoch_cwnd(&cubic, 300000000);

    CU_ASSERT(cwnd > 100 * XQC_CUBIC_TEST_MSS);
}

/*
 * Past 347 s, C * |t - K|^3 must not wrap and drop the target back to the
 * origin point: the window keeps growing at every elapsed time.
 */
void
xqc_test_cubic_epoch_past_347s(void)
{
    xqc_cubic_t cubic;
    xqc_usec_t  k, elapsed;
    uint64_t    cwnd_300s = xqc_test_cubic_epoch_cwnd(&cubic, 300000000);

    /* the first ACKs past |t - K| = 355668, where the cube wraps */
    k = cubic.bic_K;
    elapsed = ((k + 355669) * 1000000 + 1023) / 1024 - cubic.min_rtt;
    for (int i = 0; i < 3; i++) {
        uint64_t cwnd = xqc_test_cubic_epoch_cwnd(&cubic, elapsed + i * 1000);
        CU_ASSERT(cwnd >= cwnd_300s);
    }

    /* and long after it */
    CU_ASSERT(xqc_test_cubic_epoch_cwnd(&cubic, 1000000000ULL) >= cwnd_300s);
}
