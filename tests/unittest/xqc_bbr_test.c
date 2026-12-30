/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_bbr_test.h"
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

#if XQC_BBR_RTTVAR_COMPENSATION_ENABLED

/* A 100 Mbit/s bottleneck and a 10 ms min_rtt: a BDP of 125000 bytes */
#define XQC_BBR_TEST_PATH_BW 12500000
#define XQC_BBR_TEST_PATH_MIN_RTT_US 10000
#define XQC_BBR_TEST_PATH_BDP 125000
/*
 * ACKs per round trip, each for an equal share of the flight: a few packets,
 * as delayed ACKs acknowledge, which keeps the ACK aggregation allowance
 * (twice the most data acknowledged beyond what the bandwidth estimate
 * predicts) small next to the queue that the gain allows.
 */
#define XQC_BBR_TEST_PATH_ACKS 100
#define XQC_BBR_TEST_PATH_ROUNDS 12

typedef struct {
    xqc_engine_t   *engine;
    xqc_send_ctl_t *ctl;
    xqc_bbr_t      *bbr;
    xqc_usec_t      now;
    uint64_t        delivered;
} bbr_test_path_t;

static void       bbr_test_path_init(bbr_test_path_t *p, uint32_t cc_flags);
static xqc_usec_t bbr_test_path_round(bbr_test_path_t *p,
                                      xqc_usec_t       path_rtt_us);

/*
 * A client connection whose BBR leaves DRAIN on an ACK with nothing in
 * flight, with XQC_BBR_TEST_PATH_BW as its bandwidth estimate and
 * XQC_BBR_TEST_PATH_MIN_RTT_US as its min_rtt, and the cwnd of 2.5 x BDP that
 * the PROBE_BW cwnd gain gives it without compensation.
 */
static void
bbr_test_path_init(bbr_test_path_t *p, uint32_t cc_flags)
{
    xqc_conn_settings_t   settings;
    xqc_conn_ssl_config_t ssl_config;
    xqc_connection_t     *conn;
    xqc_sample_t          sampler;
    const xqc_cid_t      *cid;

    memset(p, 0, sizeof(*p));
    p->engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(p->engine);

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.cong_ctrl_callback = xqc_bbr_cb;
    settings.cc_params.cc_optimization_flags = cc_flags;

    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(p->engine, &settings, NULL, 0, "", 0, &ssl_config, NULL,
                      0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(p->engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    p->ctl = conn->conn_initial_path->path_send_ctl;
    p->bbr = (xqc_bbr_t *)p->ctl->ctl_cong;
    p->now = xqc_monotonic_timestamp();

    p->bbr->mode = BBR_DRAIN;
    p->bbr->full_bandwidth_reached = TRUE;
    xqc_win_filter_reset(&p->bbr->bandwidth, p->bbr->round_cnt,
                         XQC_BBR_TEST_PATH_BW);
    p->bbr->min_rtt = XQC_BBR_TEST_PATH_MIN_RTT_US;
    p->bbr->min_rtt_stamp = p->now;
    p->bbr->probe_rtt_min_us = XQC_BBR_TEST_PATH_MIN_RTT_US;
    p->bbr->probe_rtt_min_us_stamp = p->now;

    memset(&sampler, 0, sizeof(sampler));
    sampler.send_ctl = p->ctl;
    sampler.now = p->now;
    /* after recovery_start_time: not a recovery ACK */
    sampler.po_sent_time = p->now - XQC_BBR_TEST_PATH_MIN_RTT_US;
    sampler.rtt = XQC_BBR_TEST_PATH_MIN_RTT_US;
    sampler.srtt = XQC_BBR_TEST_PATH_MIN_RTT_US;
    xqc_bbr_cb.xqc_cong_ctl_on_ack_multiple_pkts(p->bbr, &sampler);

    CU_ASSERT_EQUAL(p->bbr->mode, BBR_PROBE_BW);
    p->bbr->congestion_window = 5 * XQC_BBR_TEST_PATH_BDP / 2;
}

/*
 * One round trip of a sender that keeps its whole cwnd in flight, on a path
 * whose RTT without that sender's own queue is path_rtt_us: what the
 * bottleneck cannot carry within path_rtt_us waits in its queue, so the
 * RTT is the longer of path_rtt_us and cwnd / XQC_BBR_TEST_PATH_BW. The flight
 * is acknowledged by XQC_BBR_TEST_PATH_ACKS evenly spaced ACKs, and every RTT
 * sample and the srtt equal that RTT, which is returned.
 */
static xqc_usec_t
bbr_test_path_round(bbr_test_path_t *p, xqc_usec_t path_rtt_us)
{
    xqc_sample_t sampler;
    uint32_t     flight, acked;
    uint64_t     round_delivered;
    xqc_usec_t   rtt;
    int          i;

    flight = p->bbr->congestion_window;
    acked = flight / XQC_BBR_TEST_PATH_ACKS;
    round_delivered = p->delivered;
    rtt = xqc_max(path_rtt_us,
                  (uint64_t)flight * 1000000 / XQC_BBR_TEST_PATH_BW);

    for (i = 0; i < XQC_BBR_TEST_PATH_ACKS; i++) {
        p->now += rtt / XQC_BBR_TEST_PATH_ACKS;
        p->delivered += acked;

        memset(&sampler, 0, sizeof(sampler));
        sampler.send_ctl = p->ctl;
        sampler.now = p->now;
        sampler.po_sent_time = p->now - rtt;
        sampler.prior_delivered = round_delivered;
        sampler.total_acked = p->delivered;
        sampler.acked = acked;
        sampler.delivered = flight;
        sampler.interval = rtt;
        sampler.rtt = rtt;
        sampler.srtt = rtt;
        sampler.prior_inflight = flight;
        sampler.bytes_inflight = flight;
        sampler.tx_in_flight = flight;
        xqc_bbr_cb.xqc_cong_ctl_on_ack_multiple_pkts(p->bbr, &sampler);
    }

    return rtt;
}

#endif

/*
 * A path whose RTT is 50 ms, five times its min_rtt, whatever the sender
 * does (radio-link retransmissions, jitter): the cwnd that gain 2.5 gives,
 * 2.5 x bw x min_rtt, holds the sender to half of the bottleneck. From the
 * third round trip on, the compensation keeps the path full, and the queue
 * the sender builds on top of the path's RTT within what gain 2.5 allows
 * anywhere else.
 */
void
xqc_test_bbr_rttvar_compensation_slow_path(void)
{
#if XQC_BBR_RTTVAR_COMPENSATION_ENABLED
    bbr_test_path_t p;
    xqc_usec_t      path_rtt = 5 * XQC_BBR_TEST_PATH_MIN_RTT_US;
    xqc_usec_t      rtt, max_rtt = 0;
    uint32_t        min_cwnd = UINT32_MAX;
    int             i;

    bbr_test_path_init(&p, XQC_BBR_FLAG_RTTVAR_COMPENSATION);
    for (i = 0; i < XQC_BBR_TEST_PATH_ROUNDS; i++) {
        rtt = bbr_test_path_round(&p, path_rtt);
        if (i >= 2) {
            max_rtt = xqc_max(max_rtt, rtt);
            min_cwnd = xqc_min(min_cwnd, p.bbr->congestion_window);
        }
    }
    CU_ASSERT(min_cwnd >= (uint64_t)XQC_BBR_TEST_PATH_BW * path_rtt / 1000000);
    CU_ASSERT(max_rtt <= path_rtt + 2 * XQC_BBR_TEST_PATH_MIN_RTT_US);
    xqc_engine_destroy(p.engine);

    bbr_test_path_init(&p, XQC_BBR_FLAG_NONE);
    for (i = 0; i < XQC_BBR_TEST_PATH_ROUNDS; i++) {
        bbr_test_path_round(&p, path_rtt);
    }
    CU_ASSERT(p.bbr->congestion_window
              < (uint64_t)XQC_BBR_TEST_PATH_BW * path_rtt / 1000000);
    xqc_engine_destroy(p.engine);
#endif
}

/*
 * A path without RTT variation: its RTT above min_rtt is only the queue of
 * the sender itself, cwnd / bw - min_rtt. Compensating the cwnd for that
 * queue lets the next round queue that much more, round after round,
 * until the bottleneck's buffer is full. The queue must stay within what
 * gain 2.5 allows.
 */
void
xqc_test_bbr_rttvar_compensation_own_queue(void)
{
#if XQC_BBR_RTTVAR_COMPENSATION_ENABLED
    bbr_test_path_t p;
    xqc_usec_t      rtt, max_rtt = 0;
    uint32_t        max_cwnd = 0;
    int             i;

    bbr_test_path_init(&p, XQC_BBR_FLAG_RTTVAR_COMPENSATION);
    for (i = 0; i < XQC_BBR_TEST_PATH_ROUNDS; i++) {
        rtt = bbr_test_path_round(&p, XQC_BBR_TEST_PATH_MIN_RTT_US);
        max_rtt = xqc_max(max_rtt, rtt);
        max_cwnd = xqc_max(max_cwnd, p.bbr->congestion_window);
    }
    CU_ASSERT(max_rtt <= 3 * XQC_BBR_TEST_PATH_MIN_RTT_US);
    CU_ASSERT(max_cwnd <= 3 * XQC_BBR_TEST_PATH_BDP);
    xqc_engine_destroy(p.engine);
#endif
}
