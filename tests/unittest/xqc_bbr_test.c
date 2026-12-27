/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_bbr_test.h"
#include "xqc_test_clock.h"
#include "src/congestion_control/xqc_bbr.h"
#include "src/congestion_control/xqc_sample.h"
#include "src/congestion_control/xqc_window_filter.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet.h"
#include "src/transport/xqc_send_ctl.h"
#include "xqc_common_test.h"
#include <CUnit/CUnit.h>
#include <string.h>

#define XQC_BBR_TEST_MIN_INIT_WIN_PKTS 4
#define XQC_BBR_TEST_MAX_INIT_WIN_PKTS 100

static uint32_t
xqc_test_bbr_expected_iw(uint32_t mss)
{
    uint32_t ten_mss = 10 * mss;
    uint32_t two_mss = 2 * mss;
    uint32_t limit = two_mss > 14720 ? two_mss : 14720;

    return ten_mss < limit ? ten_mss : limit;
}

static void
xqc_test_bbr_init(xqc_bbr_t *bbr, xqc_cc_params_t params)
{
    xqc_sample_t sampler;

    memset(&sampler, 0, sizeof(sampler));
    xqc_bbr_cb.xqc_cong_ctl_init_bbr(bbr, &sampler, params);
}

/* the path's RTT, then the RTT it rises to, and the peer's ACK timer */
#define XQC_BBR_TEST_PATH_RTT 10000
#define XQC_BBR_TEST_RISEN_RTT 40000
#define XQC_BBR_TEST_ACK_TIMER 24000
#define XQC_BBR_TEST_SEC 1000000

/*
 * Sparse traffic after a transfer: lone packets, every 50 ms, whose ACK the
 * peer holds for its ACK timer and reports so in the ACK Delay field. Less
 * that delay, their samples are the path's RTT, and min_rtt keeps it past
 * the end of the 10 s window of probe_rtt_min_us rather than take the RTT
 * plus the peer's 24 ms. After the path's RTT rose to 40 ms, the samples of
 * the same delayed ACKs take min_rtt there when the window ends, and a
 * sample below the filter still lowers it.
 */
void
xqc_test_bbr_min_rtt_delayed_ack(void)
{
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 24000, 2,
                            XQC_BBR_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);

    xqc_test_cc_path_bursts(&p, 11 * XQC_BBR_TEST_SEC, 50000, 1,
                            XQC_BBR_TEST_PATH_RTT, XQC_BBR_TEST_ACK_TIMER);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);

    xqc_test_cc_path_bursts(&p, 11 * XQC_BBR_TEST_SEC, 50000, 1,
                            XQC_BBR_TEST_RISEN_RTT, XQC_BBR_TEST_ACK_TIMER);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_RISEN_RTT);

    xqc_test_cc_path_bursts(&p, 1, 50000, 1, 5000, 2000);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), 7000);
    xqc_test_cc_path_free(&p);
}

/*
 * The window of probe_rtt_min_us expires on a queue, and then the path's
 * RTT falls back to 10 ms under lone packets whose ACK the peer holds for
 * its timer. Their samples, 34 ms, less the 24 ms that the peer held them,
 * are the path's RTT, below the filter, which takes them: a filter of 60 ms,
 * which the whole samples are below as well, and one of 33 ms, which they
 * are not.
 */
void
xqc_test_bbr_min_rtt_fall_ack_delay(void)
{
    static const xqc_usec_t queued[] = {60000, 33000};
    xqc_test_cc_path_t      p;
    size_t                  i;

    for (i = 0; i < sizeof(queued) / sizeof(queued[0]); i++) {
        CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr_cb), XQC_OK);
        xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 24000, 2,
                                XQC_BBR_TEST_PATH_RTT, 0);
        xqc_test_cc_path_bursts(&p, 11 * XQC_BBR_TEST_SEC, 24000, 2, queued[i],
                                0);
        CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), queued[i]);

        xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 100000, 1,
                                XQC_BBR_TEST_PATH_RTT, XQC_BBR_TEST_ACK_TIMER);
        CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);
        xqc_test_cc_path_free(&p);
    }
}

/*
 * Two packets every 5 ms, acknowledged at once, and then for longer than the
 * 10 s window with an ACK Delay of 1 ms: less that delay, the samples are the
 * path's RTT, at the filter, and refresh its window, so BBR does not probe
 * the RTT when the window would have ended.
 */
void
xqc_test_bbr_min_rtt_steady_ack_delay(void)
{
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 5000, 2,
                            XQC_BBR_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);

    p.modes = 0;
    xqc_test_cc_path_bursts(&p, 11 * XQC_BBR_TEST_SEC, 5000, 2,
                            XQC_BBR_TEST_PATH_RTT, 1000);
    CU_ASSERT_FALSE(p.modes & (1u << BBR_PROBE_RTT));
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);
    xqc_test_cc_path_free(&p);
}

/*
 * Lone packets every 50 ms, each followed 24 ms later by an ACK-only packet,
 * as the sender acknowledges a packet of the peer; one ACK frame of both
 * comes as the peer's ACK timer for the first fires, and its ACK Delay is
 * the hold of the second, none. Less the 24 ms between the two packets, the
 * sample is the path's RTT, and min_rtt keeps it past the end of the 10 s
 * window rather than take the first's 34 ms.
 */
void
xqc_test_bbr_min_rtt_ack_only_largest(void)
{
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 24000, 2,
                            XQC_BBR_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);

    xqc_test_cc_path_lone_and_ack_only(&p, 11 * XQC_BBR_TEST_SEC, 50000,
                                       XQC_BBR_TEST_PATH_RTT,
                                       XQC_BBR_TEST_ACK_TIMER);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);
    xqc_test_cc_path_free(&p);
}

/*
 * Two packets every 24 ms, acknowledged together with an ACK Delay of 2 ms,
 * while the path's RTT rises from 10 to 40 ms: when the window ends, min_rtt
 * takes their sample less those 2 ms, the path's 40 ms, rather than keep
 * 10 ms with a BDP a quarter of the path's.
 */
void
xqc_test_bbr_min_rtt_rise_ack_delay(void)
{
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 24000, 2,
                            XQC_BBR_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);

    /* the window of probe_rtt_min_us has not ended yet */
    xqc_test_cc_path_bursts(&p, 9 * XQC_BBR_TEST_SEC + 500000, 24000, 2,
                            XQC_BBR_TEST_RISEN_RTT, 2000);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_PATH_RTT);

    xqc_test_cc_path_bursts(&p, XQC_BBR_TEST_SEC, 24000, 2,
                            XQC_BBR_TEST_RISEN_RTT, 2000);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR_TEST_RISEN_RTT);
    xqc_test_cc_path_free(&p);
}

/*
 * RFC 9002 Section 7.2 RECOMMENDS an initial congestion window of
 * min(10 * max_datagram_size, max(2 * max_datagram_size, 14720)).
 */
void
xqc_test_bbr_init_cwnd()
{
    xqc_bbr_t       bbr;
    xqc_cc_params_t params;
    uint32_t        expected_iw = xqc_test_bbr_expected_iw(XQC_MSS);

    memset(&params, 0, sizeof(params));
    xqc_test_bbr_init(&bbr, params);

    CU_ASSERT_EQUAL(bbr.initial_congestion_window, expected_iw);
    CU_ASSERT_EQUAL(bbr.congestion_window, expected_iw);
    CU_ASSERT_EQUAL(xqc_bbr_cb.xqc_cong_ctl_get_cwnd(&bbr), expected_iw);

    CU_ASSERT_EQUAL(xqc_test_bbr_expected_iw(1200), 12000);
    CU_ASSERT_EQUAL(xqc_test_bbr_expected_iw(1436), 14360);
    CU_ASSERT_EQUAL(xqc_test_bbr_expected_iw(1500), 14720);
    CU_ASSERT_EQUAL(xqc_test_bbr_expected_iw(9000), 18000);
}

/*
 * The explicit override remains valid within [4, 100] packets. Invalid
 * boundary values fall back to the RFC 9002 default.
 */
void
xqc_test_bbr_init_cwnd_override()
{
    xqc_bbr_t       bbr;
    xqc_cc_params_t params;
    uint32_t        expected_iw = xqc_test_bbr_expected_iw(XQC_MSS);

    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = 20;
    xqc_test_bbr_init(&bbr, params);
    CU_ASSERT_EQUAL(bbr.initial_congestion_window, 20 * XQC_MSS);
    CU_ASSERT_EQUAL(bbr.congestion_window, 20 * XQC_MSS);

    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = XQC_BBR_TEST_MIN_INIT_WIN_PKTS;
    xqc_test_bbr_init(&bbr, params);
    CU_ASSERT_EQUAL(bbr.initial_congestion_window,
                    XQC_BBR_TEST_MIN_INIT_WIN_PKTS * XQC_MSS);

    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = XQC_BBR_TEST_MAX_INIT_WIN_PKTS;
    xqc_test_bbr_init(&bbr, params);
    CU_ASSERT_EQUAL(bbr.initial_congestion_window,
                    XQC_BBR_TEST_MAX_INIT_WIN_PKTS * XQC_MSS);

    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = XQC_BBR_TEST_MIN_INIT_WIN_PKTS - 1;
    xqc_test_bbr_init(&bbr, params);
    CU_ASSERT_EQUAL(bbr.initial_congestion_window, expected_iw);
    CU_ASSERT_EQUAL(bbr.congestion_window, expected_iw);

    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = XQC_BBR_TEST_MAX_INIT_WIN_PKTS + 1;
    xqc_test_bbr_init(&bbr, params);
    CU_ASSERT_EQUAL(bbr.initial_congestion_window, expected_iw);
    CU_ASSERT_EQUAL(bbr.congestion_window, expected_iw);

    memset(&params, 0, sizeof(params));
    params.customize_on = 1;
    params.init_cwnd = 0;
    xqc_test_bbr_init(&bbr, params);
    CU_ASSERT_EQUAL(bbr.initial_congestion_window, expected_iw);
    CU_ASSERT_EQUAL(bbr.congestion_window, expected_iw);
}
