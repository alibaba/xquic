/*
 * BBRv2 PROBE_BW wait, picked when a connection's BBRv2 leaves DRAIN.
 */

#include <CUnit/CUnit.h>
#include <string.h>

#include "xquic/xquic.h"
#include "src/congestion_control/xqc_bbr2.h"
#include "src/congestion_control/xqc_sample.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_send_ctl.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"
#include "xqc_bbr2_test.h"

#ifdef XQC_ENABLE_BBR2

/*
 * Mirror the private constants of xqc_bbr2.c: the default wait is
 * xqc_bbr2_bw_probe_base_us plus up to xqc_bbr2_bw_probe_rand_us, and fast
 * convergence waits 1 + xqc_bbr2_fast_convergence_probe_round_base plus up
 * to xqc_bbr2_fast_convergence_probe_round_rand - 1 round trips.
 */
#define XQC_BBR2_TEST_PROBE_BASE_US     2000000
#define XQC_BBR2_TEST_PROBE_RAND_US     1000000
#define XQC_BBR2_TEST_FC_MIN_ROUNDS     5
#define XQC_BBR2_TEST_FC_MAX_ROUNDS     8

static uint32_t bbr2_test_probe_wait(uint32_t cc_flags,
    xqc_usec_t min_rtt_us);

/*
 * Leave DRAIN on one ACK, nothing in flight, of a client connection whose
 * BBRv2 has min_rtt_us as its minimum RTT; return the PROBE_BW wait.
 */
static uint32_t
bbr2_test_probe_wait(uint32_t cc_flags, xqc_usec_t min_rtt_us)
{
    xqc_conn_settings_t    settings;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_engine_t          *engine;
    xqc_connection_t      *conn;
    xqc_send_ctl_t        *ctl;
    xqc_bbr2_t            *bbr2;
    xqc_sample_t           sampler;
    const xqc_cid_t       *cid;
    xqc_usec_t             now;
    uint32_t               wait;

    engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.cong_ctrl_callback = xqc_bbr2_cb;
    settings.cc_params.cc_optimization_flags = cc_flags;

    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    ctl = conn->conn_initial_path->path_send_ctl;
    bbr2 = (xqc_bbr2_t *)ctl->ctl_cong;
    now = xqc_monotonic_timestamp();

    bbr2->mode = BBR2_DRAIN;
    bbr2->full_bandwidth_reached = TRUE;
    bbr2->bw_hi[0] = 1250000;
    bbr2->min_rtt = min_rtt_us;
    bbr2->min_rtt_stamp = now;
    bbr2->probe_rtt_min_us = min_rtt_us;
    bbr2->probe_rtt_min_us_stamp = now;

    memset(&sampler, 0, sizeof(sampler));
    sampler.send_ctl = ctl;
    sampler.now = now;
    sampler.rtt = 20000;
    sampler.srtt = 20000;
    xqc_bbr2_cb.xqc_cong_ctl_on_ack_multiple_pkts(bbr2, &sampler);

    CU_ASSERT_EQUAL(bbr2->mode, BBR2_PROBE_BW);
    wait = bbr2->probe_wait_us;
    xqc_engine_destroy(engine);
    return wait;
}

typedef struct bbr2_test_log_s {
    char    line[XQC_MAX_LOG_LEN];
    int     lines;
} bbr2_test_log_t;

/* keep the debug lines of the PROBE_UP checks */
static void
bbr2_test_log_write(xqc_log_level_t lvl, const void *buf, size_t size,
    void *user_data)
{
    bbr2_test_log_t  *capture = user_data;
    char              line[XQC_MAX_LOG_LEN];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';

    if (strstr(line, "|PROBE_UP_GO|") != NULL) {
        memcpy(capture->line, line, size + 1);
        capture->lines++;
    }
}

/*
 * Give one ACK to the BBRv2 of a client connection in the PROBE_UP phase of
 * PROBE_BW, at its start or, to find a queue, after more than a min_rtt with
 * a large inflight; check the PROBE_UP_GO debug line.
 */
static void
bbr2_test_probe_up_log(xqc_bool_t queuing, const char *expected)
{
    xqc_conn_settings_t    settings;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_engine_t          *engine;
    xqc_connection_t      *conn;
    xqc_send_ctl_t        *ctl;
    xqc_bbr2_t            *bbr2;
    xqc_sample_t           sampler;
    const xqc_cid_t       *cid;
    xqc_usec_t             now;
    xqc_log_callbacks_t   *log_callbacks;
    void                  *log_user_data;
    xqc_log_callbacks_t    callbacks = {0};
    bbr2_test_log_t        capture = {0};

    engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.cong_ctrl_callback = xqc_bbr2_cb;

    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    ctl = conn->conn_initial_path->path_send_ctl;
    bbr2 = (xqc_bbr2_t *)ctl->ctl_cong;
    now = xqc_monotonic_timestamp();

    bbr2->mode = BBR2_PROBE_BW;
    bbr2->cycle_idx = BBR2_BW_PROBE_UP;
    bbr2->cycle_start_stamp = queuing ? now - 40000 : now;
    bbr2->full_bandwidth_reached = TRUE;
    bbr2->bw_hi[0] = 1250000;
    bbr2->min_rtt = 20000;
    bbr2->min_rtt_stamp = now;
    bbr2->probe_rtt_min_us = 20000;
    bbr2->probe_rtt_min_us_stamp = now;

    memset(&sampler, 0, sizeof(sampler));
    sampler.send_ctl = ctl;
    sampler.now = now;
    sampler.rtt = 20000;
    sampler.srtt = 20000;
    sampler.prior_inflight = queuing ? 1000000 : 0;

    callbacks.xqc_log_write_err = bbr2_test_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;

    xqc_bbr2_cb.xqc_cong_ctl_on_ack_multiple_pkts(bbr2, &sampler);

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;

#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
#else
    /* the debug line is compiled out */
    CU_ASSERT(capture.lines == 0);
#endif
    CU_ASSERT_EQUAL(bbr2->cycle_idx,
                    queuing ? BBR2_BW_PROBE_DOWN : BBR2_BW_PROBE_UP);
    xqc_engine_destroy(engine);
}

#endif

/* the path's RTT, then the RTT it rises to, and the peer's ACK timer */
#define XQC_BBR2_TEST_PATH_RTT 10000
#define XQC_BBR2_TEST_RISEN_RTT 40000
#define XQC_BBR2_TEST_ACK_TIMER 24000
#define XQC_BBR2_TEST_SEC 1000000

/*
 * Sparse traffic after a transfer: lone packets, every 50 ms, whose ACK the
 * peer holds for its ACK timer and reports so in the ACK Delay field. Less
 * that delay, their samples are the path's RTT, and min_rtt keeps it past
 * the end of the 2.5 s window of probe_rtt_min_us rather than take the RTT
 * plus the peer's 24 ms. After the path's RTT rose to 40 ms, the samples of
 * the same delayed ACKs take min_rtt there when the window ends, and a
 * sample below the filter still lowers it.
 */
void
xqc_test_bbr2_min_rtt_delayed_ack(void)
{
#ifdef XQC_ENABLE_BBR2
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr2_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 24000, 2,
                            XQC_BBR2_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);

    xqc_test_cc_path_bursts(&p, 3 * XQC_BBR2_TEST_SEC, 50000, 1,
                            XQC_BBR2_TEST_PATH_RTT, XQC_BBR2_TEST_ACK_TIMER);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);

    xqc_test_cc_path_bursts(&p, 3 * XQC_BBR2_TEST_SEC, 50000, 1,
                            XQC_BBR2_TEST_RISEN_RTT, XQC_BBR2_TEST_ACK_TIMER);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_RISEN_RTT);

    xqc_test_cc_path_bursts(&p, 1, 50000, 1, 5000, 2000);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), 7000);
    xqc_test_cc_path_free(&p);
#endif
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
xqc_test_bbr2_min_rtt_fall_ack_delay(void)
{
#ifdef XQC_ENABLE_BBR2
    static const xqc_usec_t queued[] = {60000, 33000};
    xqc_test_cc_path_t      p;
    size_t                  i;

    for (i = 0; i < sizeof(queued) / sizeof(queued[0]); i++) {
        CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr2_cb), XQC_OK);
        xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 24000, 2,
                                XQC_BBR2_TEST_PATH_RTT, 0);
        xqc_test_cc_path_bursts(&p, 3 * XQC_BBR2_TEST_SEC, 24000, 2, queued[i],
                                0);
        CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), queued[i]);

        xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 100000, 1,
                                XQC_BBR2_TEST_PATH_RTT,
                                XQC_BBR2_TEST_ACK_TIMER);
        CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);
        xqc_test_cc_path_free(&p);
    }
#endif
}

/*
 * Two packets every 5 ms, acknowledged at once, and then for longer than the
 * 2.5 s window with an ACK Delay of 1 ms: less that delay, the samples are the
 * path's RTT, at the filter, and refresh its window, so BBR does not probe
 * the RTT when the window would have ended.
 */
void
xqc_test_bbr2_min_rtt_steady_ack_delay(void)
{
#ifdef XQC_ENABLE_BBR2
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr2_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 5000, 2,
                            XQC_BBR2_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);

    p.modes = 0;
    xqc_test_cc_path_bursts(&p, 3 * XQC_BBR2_TEST_SEC, 5000, 2,
                            XQC_BBR2_TEST_PATH_RTT, 1000);
    CU_ASSERT_FALSE(p.modes & (1u << BBR2_PROBE_RTT));
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);
    xqc_test_cc_path_free(&p);
#endif
}

/*
 * Lone packets every 50 ms, each followed 24 ms later by an ACK-only packet,
 * as the sender acknowledges a packet of the peer; one ACK frame of both
 * comes as the peer's ACK timer for the first fires, and its ACK Delay is
 * the hold of the second, none. Less the 24 ms between the two packets, the
 * sample is the path's RTT, and min_rtt keeps it past the end of the 2.5 s
 * window rather than take the first's 34 ms.
 */
void
xqc_test_bbr2_min_rtt_ack_only_largest(void)
{
#ifdef XQC_ENABLE_BBR2
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr2_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 24000, 2,
                            XQC_BBR2_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);

    xqc_test_cc_path_lone_and_ack_only(&p, 3 * XQC_BBR2_TEST_SEC, 50000,
                                       XQC_BBR2_TEST_PATH_RTT,
                                       XQC_BBR2_TEST_ACK_TIMER);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);
    xqc_test_cc_path_free(&p);
#endif
}

/*
 * Two packets every 24 ms, acknowledged together with an ACK Delay of 2 ms,
 * while the path's RTT rises from 10 to 40 ms: when the window ends, min_rtt
 * takes their sample less those 2 ms, the path's 40 ms, rather than keep
 * 10 ms with a BDP a quarter of the path's.
 */
void
xqc_test_bbr2_min_rtt_rise_ack_delay(void)
{
#ifdef XQC_ENABLE_BBR2
    xqc_test_cc_path_t p;

    CU_ASSERT_EQUAL_FATAL(xqc_test_cc_path_init(&p, &xqc_bbr2_cb), XQC_OK);
    xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 24000, 2,
                            XQC_BBR2_TEST_PATH_RTT, 0);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);

    /* the window of probe_rtt_min_us has not ended yet */
    xqc_test_cc_path_bursts(&p, 2 * XQC_BBR2_TEST_SEC, 24000, 2,
                            XQC_BBR2_TEST_RISEN_RTT, 2000);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_PATH_RTT);

    xqc_test_cc_path_bursts(&p, XQC_BBR2_TEST_SEC, 24000, 2,
                            XQC_BBR2_TEST_RISEN_RTT, 2000);
    CU_ASSERT_EQUAL(xqc_test_cc_path_min_rtt(&p), XQC_BBR2_TEST_RISEN_RTT);
    xqc_test_cc_path_free(&p);
#endif
}

/*
 * Fast convergence probes again after a few round trips. The wait was
 * computed and dropped, so it stayed 0 and PROBE_BW went back to REFILL
 * on the next ACK.
 */
void
xqc_test_bbr2_probe_wait_fast_convergence(void)
{
#if defined(XQC_ENABLE_BBR2) && XQC_BBR2_PLUS_ENABLED
    for (int i = 0; i < 16; i++) {
        uint32_t wait = bbr2_test_probe_wait(XQC_BBR2_FLAG_FAST_CONVERGENCE,
                                             20000);
        CU_ASSERT(wait >= XQC_BBR2_TEST_FC_MIN_ROUNDS * 20000);
        CU_ASSERT(wait <= XQC_BBR2_TEST_FC_MAX_ROUNDS * 20000);
    }
#endif
}

/*
 * A long min_rtt caps the fast-convergence wait at the default base, and
 * without fast convergence the default wait is kept.
 */
void
xqc_test_bbr2_probe_wait_bounds(void)
{
#ifdef XQC_ENABLE_BBR2
    uint32_t wait;

#if XQC_BBR2_PLUS_ENABLED
    wait = bbr2_test_probe_wait(XQC_BBR2_FLAG_FAST_CONVERGENCE, 600000);
    CU_ASSERT_EQUAL(wait, XQC_BBR2_TEST_PROBE_BASE_US);
#endif

    wait = bbr2_test_probe_wait(XQC_BBR2_FLAG_NONE, 20000);
    CU_ASSERT(wait >= XQC_BBR2_TEST_PROBE_BASE_US);
    CU_ASSERT(wait < XQC_BBR2_TEST_PROBE_BASE_US + XQC_BBR2_TEST_PROBE_RAND_US);
#endif
}

/*
 * The PROBE_UP_GO debug line shows whether a queue was found, and the
 * bandwidth.
 */
void
xqc_test_bbr2_probe_up_log(void)
{
#ifdef XQC_ENABLE_BBR2
    bbr2_test_probe_up_log(XQC_FALSE, "|queuing:0|bw:1250000|");
    bbr2_test_probe_up_log(XQC_TRUE, "|queuing:1|bw:1250000|");
#endif
}
