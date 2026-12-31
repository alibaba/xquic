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
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_pacing.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_timer.h"
#include "xqc_common_test.h"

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
 * RFC 9002 Section 7.8, RFC 9438 Sections 4.2 and 5.8: CUBIC grows its
 * window only while the sender uses it, and the time the sender does not
 * is left out of t. A connection's path drives the CUBIC instance, as
 * xqc_send_ctl_is_cwnd_limited() decides from its send state.
 */
static void
xqc_test_cubic_set_cwnd_limited(xqc_send_ctl_t *send_ctl, xqc_bool_t limited)
{
    send_ctl->ctl_is_cwnd_limited = limited;
    send_ctl->ctl_max_bytes_in_flight = limited ? 0x7fffffff : 0;
}

static void
xqc_test_cubic_ack(xqc_cubic_t *cubic, xqc_usec_t sent_time, xqc_usec_t now)
{
    xqc_packet_out_t po;

    memset(&po, 0, sizeof(po));
    po.po_sent_time = sent_time;
    po.po_used_size = 1000;
    xqc_cubic_cb.xqc_cong_ctl_on_ack(cubic, &po, now);
}

static void
xqc_test_cubic_slow_start_case(xqc_bool_t cwnd_limited, uint64_t growth)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_cubic_t    *cubic = send_ctl->ctl_cong;
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback == &xqc_cubic_cb);

    uint64_t cwnd = cubic->cwnd;
    xqc_test_cubic_set_cwnd_limited(send_ctl, cwnd_limited);
    xqc_test_cubic_ack(cubic, 1, 1001);
    CU_ASSERT_EQUAL(cubic->cwnd, cwnd + growth);

    xqc_engine_destroy(conn->engine);
}

/* slow start with the window in use: + acked bytes */
void
xqc_test_cubic_slow_start_cwnd_limited(void)
{
    xqc_test_cubic_slow_start_case(XQC_TRUE, 1000);
}

/* slow start with nothing ever in flight: no growth */
void
xqc_test_cubic_slow_start_app_limited(void)
{
    xqc_test_cubic_slow_start_case(XQC_FALSE, 0);
}

/*
 * Congestion avoidance: an epoch starts with an ACK at E. One sender does
 * not use its window from an ACK at E + 1 ms until one at E + 100.009 s,
 * the other acknowledges at E + 1 ms with its window in use. Without those
 * 100.008 s both are 1 ms into the epoch and end with the same window.
 */
static uint64_t
xqc_test_cubic_epoch_case(xqc_bool_t idle)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_cubic_t    *cubic = send_ctl->ctl_cong;
    xqc_usec_t      rs, e;
    uint64_t        cwnd, ret;

    xqc_cubic_cb.xqc_cong_ctl_on_lost(cubic, 1);
    rs = cubic->congestion_recovery_start_time;
    CU_ASSERT_FATAL(rs != 0);
    e = rs + 1000;

    xqc_test_cubic_set_cwnd_limited(send_ctl, XQC_TRUE);
    xqc_test_cubic_ack(cubic, rs + 1, e);
    CU_ASSERT_FATAL(cubic->epoch_start == e);

    if (idle) {
        xqc_test_cubic_set_cwnd_limited(send_ctl, XQC_FALSE);
        cwnd = cubic->cwnd;
        xqc_test_cubic_ack(cubic, rs + 1, e + 1000);
        xqc_test_cubic_ack(cubic, rs + 1, e + 100000000);
        CU_ASSERT_EQUAL(cubic->cwnd, cwnd);
        xqc_test_cubic_set_cwnd_limited(send_ctl, XQC_TRUE);
        xqc_test_cubic_ack(cubic, rs + 1, e + 100009000);
        CU_ASSERT_EQUAL(cubic->epoch_start, e + 100008000);

    } else {
        xqc_test_cubic_ack(cubic, rs + 1, e + 1000);
    }

    ret = cubic->cwnd;
    xqc_engine_destroy(conn->engine);
    return ret;
}

void
xqc_test_cubic_epoch_skips_app_limited_time(void)
{
    CU_ASSERT_EQUAL(xqc_test_cubic_epoch_case(XQC_TRUE),
                    xqc_test_cubic_epoch_case(XQC_FALSE));
}

/*
 * RFC 9002 Section 7.8: "A sender SHOULD NOT consider itself application
 * limited if it would have fully utilized the congestion window without
 * pacing delay." The cases below pace a connection's packets on a clock
 * that moves only when they move it. The window starts at 40 MSS, 57440
 * bytes, and a loss leaves 40275 of it. 1000-byte packets are queued, the
 * scheduler puts on the path those the window allows, and they go out as
 * xqc_path_send_packets() sends them, without encryption or socket.
 */
static xqc_usec_t xqc_test_cubic_now;

static xqc_usec_t
xqc_test_cubic_clock(void)
{
    return xqc_test_cubic_now;
}

typedef struct {
    xqc_timestamp_pt  clock;
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_send_ctl_t   *send_ctl;
    xqc_cubic_t      *cubic;
} xqc_test_cubic_paced_t;

/* A connection pacing its packets, in slow start or after a loss */
static xqc_bool_t
xqc_test_cubic_paced_setup(xqc_test_cubic_paced_t *t, xqc_bool_t loss)
{
    xqc_conn_settings_t   settings;
    xqc_conn_ssl_config_t ssl_config;
    const xqc_cid_t      *cid;
    xqc_engine_t         *engine;

    memset(t, 0, sizeof(*t));
    t->clock = xqc_monotonic_timestamp;
    xqc_test_cubic_now = 1000000;
    xqc_monotonic_timestamp = xqc_test_cubic_clock;

    engine = test_create_engine();
    CU_ASSERT(engine != NULL);
    if (engine == NULL) {
        return XQC_FALSE;
    }

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.pacing_on = 1;
    settings.cc_params.customize_on = 1;
    settings.cc_params.init_cwnd = 40;
    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config, NULL, 0,
                      "transport", NULL);
    if (cid != NULL) {
        t->conn = xqc_engine_conns_hash_find(engine, cid, 's');
    }
    CU_ASSERT(t->conn != NULL);
    if (t->conn == NULL) {
        xqc_engine_destroy(engine);
        return XQC_FALSE;
    }

    t->path = t->conn->conn_initial_path;
    t->send_ctl = t->path->path_send_ctl;
    t->cubic = t->send_ctl->ctl_cong;
    CU_ASSERT(t->send_ctl->ctl_cong_callback == &xqc_cubic_cb);
    if (t->send_ctl->ctl_cong_callback != &xqc_cubic_cb) {
        return XQC_FALSE;
    }

    /*
     * The ClientHello went out on connect. Once the Initial packets are
     * discarded, a round trip later, nothing is in flight and the pacer
     * has a whole burst again.
     */
    xqc_send_queue_drop_initial_packets(t->conn);
    xqc_test_cubic_now += 250000;
    CU_ASSERT_EQUAL(t->send_ctl->ctl_bytes_in_flight, 0);

    if (loss) {
        xqc_cubic_cb.xqc_cong_ctl_on_lost(t->cubic, xqc_test_cubic_now);
        CU_ASSERT_EQUAL(t->cubic->cwnd, 40275);
    }
    xqc_test_cubic_now++;
    return XQC_TRUE;
}

static void
xqc_test_cubic_paced_teardown(xqc_test_cubic_paced_t *t)
{
    if (t->conn != NULL) {
        xqc_engine_destroy(t->conn->engine);
    }
    xqc_monotonic_timestamp = t->clock;
}

/*
 * Queue n packets, and let the scheduler put on the path those the window
 * allows: as in xqc_conn_schedule_packets(), the first one it refuses and
 * the ones after it stay queued.
 */
static void
xqc_test_cubic_paced_queue(xqc_test_cubic_paced_t *t, int n)
{
    xqc_send_queue_t *sq = t->conn->conn_send_queue;
    xqc_path_ctx_t   *path = t->path;
    xqc_packet_out_t *po;
    xqc_bool_t        cc_blocked;

    for (int i = 0; i < n; i++) {
        po = xqc_packet_out_get(sq);
        CU_ASSERT(po != NULL);
        if (po == NULL) {
            return;
        }

        po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
        po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
        po->po_frame_types = XQC_FRAME_BIT_PING;
        po->po_used_size = 1000;
        xqc_send_queue_insert_send(po, &sq->sndq_send_packets, sq);

        if (path != NULL) {
            path = t->conn->scheduler_callback->xqc_scheduler_get_path(
                t->conn->scheduler, t->conn, po, XQC_TRUE, 0, &cc_blocked);
        }
        if (path != NULL) {
            xqc_path_send_buffer_append(
                path, po, &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL]);
        }
    }
}

/*
 * Send what is scheduled on the path as xqc_path_send_packets() does,
 * without encryption and socket, until the window or the pacer stops it.
 */
static int
xqc_test_cubic_paced_send(xqc_test_cubic_paced_t *t)
{
    xqc_connection_t *conn = t->conn;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_pn_ctl_t     *pn_ctl = xqc_get_pn_ctl(conn, t->path);
    xqc_list_head_t  *head = &t->path->path_schedule_buf[XQC_SEND_TYPE_NORMAL];
    xqc_packet_out_t *po;
    xqc_usec_t        now = xqc_test_cubic_now;
    int               sent = 0;

    while (!xqc_list_empty(head)) {
        po = xqc_list_entry(head->next, xqc_packet_out_t, po_list);
        if (!xqc_send_packet_check_cc(t->send_ctl, po, 0, now)) {
            break;
        }

        xqc_send_ctl_set_next_pn_for_packet(conn, pn_ctl, po, now);
        po->po_sent_time = now;
        xqc_send_ctl_on_packet_sent(t->send_ctl, pn_ctl, po, now);
        xqc_pacing_on_packet_sent(&t->send_ctl->ctl_pacing, po->po_used_size);
        xqc_path_send_buffer_remove(t->path, po);
        xqc_send_queue_insert_unacked(
            po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
        sent++;
    }

    return sent;
}

/* The pacer, not the window, holds back the next packet on the path */
static xqc_bool_t
xqc_test_cubic_paced_deferred(xqc_test_cubic_paced_t *t)
{
    xqc_list_head_t  *head = &t->path->path_schedule_buf[XQC_SEND_TYPE_NORMAL];
    xqc_packet_out_t *po;

    if (xqc_list_empty(head)
        || !xqc_timer_is_set(&t->send_ctl->path_timer_manager,
                             XQC_TIMER_PACING))
    {
        return XQC_FALSE;
    }

    po = xqc_list_entry(head->next, xqc_packet_out_t, po_list);
    return xqc_send_packet_cwnd_allows(t->send_ctl, po, 0, xqc_test_cubic_now);
}

/* Acknowledge the oldest packet in flight, now */
static void
xqc_test_cubic_paced_ack(xqc_test_cubic_paced_t *t)
{
    xqc_send_queue_t *sq = t->conn->conn_send_queue;
    xqc_list_head_t  *head = &sq->sndq_unacked_packets[XQC_PNS_APP_DATA];
    xqc_packet_out_t *po;
    xqc_ack_info_t    ack_info;
    int               ret;

    CU_ASSERT(!xqc_list_empty(head));
    if (xqc_list_empty(head)) {
        return;
    }

    po = xqc_list_entry(head->next, xqc_packet_out_t, po_list);
    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = po->po_pkt.pkt_num;
    ack_info.ranges[0].high = po->po_pkt.pkt_num;
    ret = xqc_send_ctl_on_ack_received(t->send_ctl,
                                       xqc_get_pn_ctl(t->conn, t->path), sq,
                                       &ack_info, xqc_test_cubic_now, XQC_TRUE);
    CU_ASSERT_EQUAL(ret, XQC_OK);
}

/*
 * Slow start: 64 packets are queued and the window lets 57 on the path. The
 * pacer sends 14 and defers the next one, which the window allows. The
 * first one is acknowledged before the pacing timer fires: without the
 * pacing delay the sender would have filled the window, so the ACK adds the
 * acknowledged bytes to it, although no more than 14 packets were ever in
 * flight.
 */
void
xqc_test_cubic_paced_slow_start_grows(void)
{
    xqc_test_cubic_paced_t t;
    uint64_t               cwnd;

    if (xqc_test_cubic_paced_setup(&t, XQC_FALSE)) {
        xqc_test_cubic_paced_queue(&t, 64);
        CU_ASSERT_EQUAL(xqc_test_cubic_paced_send(&t), 14);
        CU_ASSERT(xqc_test_cubic_paced_deferred(&t));

        cwnd = t.cubic->cwnd;
        xqc_test_cubic_now += 1000;
        xqc_test_cubic_paced_ack(&t);
        CU_ASSERT_EQUAL(t.cubic->cwnd, cwnd + 1000);
    }
    xqc_test_cubic_paced_teardown(&t);
}

/*
 * After the loss, 64 packets are queued and the window lets 40 on the path.
 * The pacer sends 14 and defers the next one, which the window allows. The
 * first one is acknowledged before the pacing timer fires: without the
 * pacing delay the sender would have filled the window, so the ACK starts
 * an epoch and grows the window.
 */
void
xqc_test_cubic_paced_backlog_grows(void)
{
    xqc_test_cubic_paced_t t;
    uint64_t               cwnd;

    if (xqc_test_cubic_paced_setup(&t, XQC_TRUE)) {
        xqc_test_cubic_paced_queue(&t, 64);
        CU_ASSERT_EQUAL(xqc_test_cubic_paced_send(&t), 14);
        CU_ASSERT(xqc_test_cubic_paced_deferred(&t));

        cwnd = t.cubic->cwnd;
        xqc_test_cubic_now += 1000;
        xqc_test_cubic_paced_ack(&t);
        CU_ASSERT_EQUAL(t.cubic->epoch_start, xqc_test_cubic_now);
        CU_ASSERT(t.cubic->cwnd > cwnd);
    }
    xqc_test_cubic_paced_teardown(&t);
}

/*
 * After the loss, 20 packets are queued, all on the path. The pacer sends 14
 * and defers the next one, but the 20 would not have filled the window
 * without the pacing delay: the sender is application limited, and the ACK
 * changes nothing.
 */
void
xqc_test_cubic_paced_short_backlog_app_limited(void)
{
    xqc_test_cubic_paced_t t;
    uint64_t               cwnd;

    if (xqc_test_cubic_paced_setup(&t, XQC_TRUE)) {
        xqc_test_cubic_paced_queue(&t, 20);
        CU_ASSERT_EQUAL(xqc_test_cubic_paced_send(&t), 14);
        CU_ASSERT(xqc_test_cubic_paced_deferred(&t));

        cwnd = t.cubic->cwnd;
        xqc_test_cubic_now += 1000;
        xqc_test_cubic_paced_ack(&t);
        CU_ASSERT_EQUAL(t.cubic->epoch_start, 0);
        CU_ASSERT_EQUAL(t.cubic->cwnd, cwnd);
    }
    xqc_test_cubic_paced_teardown(&t);
}

/*
 * After the loss, a window of 40 packets is queued. Once an ACK has grown
 * the window while the pacer held packets back, the pacing timer fires and
 * the pacer sends the rest. Nothing is held back any more and the window
 * has room left: the next ACK does not grow it.
 */
void
xqc_test_cubic_paced_backlog_sent_app_limited(void)
{
    xqc_test_cubic_paced_t t;
    uint64_t               cwnd;

    if (xqc_test_cubic_paced_setup(&t, XQC_TRUE)) {
        xqc_test_cubic_paced_queue(&t, 40);
        CU_ASSERT_EQUAL(xqc_test_cubic_paced_send(&t), 14);
        xqc_test_cubic_now += 1000;
        xqc_test_cubic_paced_ack(&t);

        xqc_test_cubic_now += 10000;
        xqc_timer_expire(&t.send_ctl->path_timer_manager, xqc_test_cubic_now);
        CU_ASSERT_EQUAL(xqc_test_cubic_paced_send(&t), 26);
        cwnd = t.cubic->cwnd;
        CU_ASSERT(t.send_ctl->ctl_bytes_in_flight + xqc_conn_get_mss(t.conn)
                  <= cwnd);

        xqc_test_cubic_now += 1000;
        xqc_test_cubic_paced_ack(&t);
        CU_ASSERT_EQUAL(t.cubic->cwnd, cwnd);
    }
    xqc_test_cubic_paced_teardown(&t);
}
