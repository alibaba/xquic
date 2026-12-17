/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <xquic/xquic_typedef.h>

#include "xqc_send_ctl_test.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"
#include "xqc_alloc_wrap.h"
#include "xqc_test_clock.h"

#include "src/common/xqc_malloc.h"
#include "src/common/xqc_random.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_reinjection.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_transport_params.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/congestion_control/xqc_cubic.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_recv_record.h"

/*
 * Issue #599 regression test.
 *
 * RFC 9002 6.2.1 requires PTO to be computed from the peer-reported
 * max_ack_delay. Pre-fix, xqc_send_ctl_calc_pto used local_settings,
 * which collapsed to the right value only when both endpoints happened
 * to advertise the same delay. This test sets local and remote to
 * distinct values and asserts the formula consumes remote_settings.
 *
 * Formula (xqc_send_ctl.h):
 *   pto = srtt + max(4*rttvar, kGranularity*1000)
 *       + remote_settings.max_ack_delay * 1000
 *
 * We pin srtt and rttvar so the floor term collapses to
 * XQC_kGranularity * 1000, isolating the max_ack_delay contribution.
 */
void
xqc_test_pto_uses_remote_max_ack_delay(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    /* Pin RTT terms so floor = XQC_kGranularity * 1000. */
    send_ctl->ctl_srtt   = 1000; /* 1 ms in usec */
    send_ctl->ctl_rttvar = 0;    /* 4*rttvar = 0 -> floor wins */

    /* Distinct local vs remote so a wrong source is observable. */
    conn->local_settings.max_ack_delay  = 25;
    conn->remote_settings.max_ack_delay = 100;

    xqc_usec_t got = xqc_send_ctl_calc_pto(send_ctl);

    xqc_usec_t expected_remote = 1000
        + XQC_kGranularity * 1000
        + conn->remote_settings.max_ack_delay * 1000;
    xqc_usec_t expected_local_bug = 1000
        + XQC_kGranularity * 1000
        + conn->local_settings.max_ack_delay * 1000;

    /* Positive assertion: matches RFC 9002 6.2.1 formula with remote. */
    CU_ASSERT_EQUAL(got, expected_remote);

    /* Negative control: must NOT equal the buggy local-based formula.
     * Difference is (remote - local) * 1000 = 75000 usec. */
    CU_ASSERT_NOT_EQUAL(got, expected_local_bug);

    xqc_engine_destroy(conn->engine);
}


/*
 * Defensive guard: even when the peer has not yet advertised transport
 * parameters, remote_settings.max_ack_delay is initialized to
 * XQC_DEFAULT_MAX_ACK_DELAY (25) by xqc_conn_set_default_settings. The
 * formula must yield a sane positive value with no UB.
 */
void
xqc_test_pto_remote_default_when_unset(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    /* Do NOT touch remote_settings: keep the default from conn create. */
    CU_ASSERT_EQUAL(conn->remote_settings.max_ack_delay,
                    XQC_DEFAULT_MAX_ACK_DELAY);

    send_ctl->ctl_srtt   = 1000;
    send_ctl->ctl_rttvar = 0;

    xqc_usec_t got = xqc_send_ctl_calc_pto(send_ctl);
    xqc_usec_t expected = 1000
        + XQC_kGranularity * 1000
        + XQC_DEFAULT_MAX_ACK_DELAY * 1000;

    CU_ASSERT_EQUAL(got, expected);
    CU_ASSERT(got > 0);

    xqc_engine_destroy(conn->engine);
}


#ifdef XQC_TEST_ALLOC_WRAP

/*
 * xqc_pn_ctl_create() allocates a ring of sent ACKs for each packet number
 * space. Each of its allocations fails in turn (xqc_alloc_wrap.h): the
 * creation fails, and once the engine is destroyed, nothing allocated since
 * the engine was created is left. The sweep ends with a run in which
 * nothing fails and the packet number control is created.
 */
void
xqc_test_pn_ctl_create_alloc_failures(void)
{
    long n;

    /* the first connection makes the allocations made once per process */
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_engine_destroy(conn->engine);

    for (n = 1; n < 100000; n++) {
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        xqc_pn_ctl_t *pn_ctl = xqc_pn_ctl_create(conn);
        xqc_test_alloc_count = -1;
        CU_ASSERT((pn_ctl == NULL) == xqc_test_alloc_failed);
        if (pn_ctl != NULL) {
            xqc_pn_ctl_destroy(pn_ctl);
        }

        xqc_engine_destroy(conn->engine);
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);

        if (!xqc_test_alloc_failed) {
            /* nothing failed: the packet number control was created */
            break;
        }
    }
    CU_ASSERT(n > 1);
}

#else

void
xqc_test_pn_ctl_create_alloc_failures(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

#endif


static xqc_path_ctx_t *
xqc_test_path_validation_create_path(xqc_connection_t *conn)
{
    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    if (path == NULL) {
        return NULL;
    }

    path->parent_conn = conn;
    path->path_id = 1;
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    path->path_send_ctl = xqc_send_ctl_create(path);
    if (path->path_send_ctl == NULL) {
        xqc_free(path);
        return NULL;
    }

    return path;
}


static void
xqc_test_path_validation_destroy_path(xqc_path_ctx_t *path)
{
    xqc_send_ctl_destroy(path->path_send_ctl);
    xqc_free(path);
}


/*
 * A path whose peer address changed, as after a NAT rebinding, keeps the RTT
 * of the old address. The new address is still validated within three times
 * the PTO of a new path, from the initial RTT, when that PTO is the larger.
 */
void
xqc_test_path_validation_timeout_initial_rtt(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    CU_ASSERT_FATAL(path != NULL);

    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.initial_rtt = 250000;

    /* the RTT of the old address: 10 ms */
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 5000;

    xqc_usec_t current_pto = 10000 + 4 * 5000 + 25 * 1000;
    xqc_usec_t new_path_pto = 250000 + 4 * 125000 + 25 * 1000;
    CU_ASSERT(new_path_pto > current_pto);
    CU_ASSERT_EQUAL(xqc_path_get_validation_timeout(path), 3 * new_path_pto);

    /* the server validates the MTU of the client's new address */
    struct sockaddr_in addr;
    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    CU_ASSERT_EQUAL(xqc_memcpy_with_cap(path->rebinding.addr,
                                        sizeof(path->rebinding.addr), &addr,
                                        sizeof(addr)),
                    XQC_OK);
    path->rebinding.addrlen = sizeof(addr);
    path->rebinding.recv_bytes = 400;
    path->rebinding.state = XQC_REBINDING_MTU_VALIDATING;

    xqc_usec_t now = xqc_test_clock_now();
    xqc_path_rebinding_on_timeout(conn, path, now);
    xqc_timer_t *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_NAT_REBINDING];
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time, now + 3 * new_path_pto);

    /* a current PTO above that of a new path still sets the window */
    send_ctl->ctl_srtt = 2000000;
    current_pto = 2000000 + 4 * 5000 + 25 * 1000;
    CU_ASSERT_EQUAL(xqc_path_get_validation_timeout(path), 3 * current_pto);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

void
xqc_test_path_validation_timeout_current_pto_dominates(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.initial_rtt = 100000;

    xqc_send_ctl_t *current = conn->conn_initial_path->path_send_ctl;
    current->ctl_srtt = 400000;
    current->ctl_rttvar = 50000;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_usec_t current_pto = 400000 + 4 * 50000 + 25 * 1000;
    xqc_usec_t new_path_pto = 100000 + 4 * 50000 + 25 * 1000;
    CU_ASSERT(current_pto > new_path_pto);

    xqc_usec_t before = xqc_test_clock_now();
    xqc_int_t ret = xqc_path_init(path, conn);
    xqc_usec_t after = xqc_test_clock_now();
    CU_ASSERT_EQUAL(ret, XQC_OK);

    xqc_timer_t *timer = &path->path_send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_IDLE];
    xqc_usec_t expected = 3 * current_pto;
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time >= before + expected);
    CU_ASSERT(timer->expire_time <= after + expected);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}


void
xqc_test_path_validation_timeout_new_path_pto_dominates(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.initial_rtt = 400000;

    xqc_send_ctl_t *current = conn->conn_initial_path->path_send_ctl;
    current->ctl_srtt = 10000;
    current->ctl_rttvar = 0;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_usec_t current_pto = 10000 + XQC_kGranularity * 1000
                             + 25 * 1000;
    xqc_usec_t new_path_pto = 400000 + 4 * 200000 + 25 * 1000;
    CU_ASSERT(new_path_pto > current_pto);

    xqc_usec_t before = xqc_test_clock_now();
    xqc_int_t ret = xqc_path_init(path, conn);
    xqc_usec_t after = xqc_test_clock_now();
    CU_ASSERT_EQUAL(ret, XQC_OK);

    xqc_timer_t *timer = &path->path_send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_IDLE];
    xqc_usec_t expected = 3 * new_path_pto;
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time >= before + expected);
    CU_ASSERT(timer->expire_time <= after + expected);

    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}


void
xqc_test_path_validation_timer_not_extended_by_packet(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    conn->enable_multipath = XQC_TRUE;
    xqc_path_ctx_t *path = conn->conn_initial_path;
    CU_ASSERT_FATAL(xqc_conn_find_path_by_scid(conn, &path->path_scid)
                    == path);

    path->path_state = XQC_PATH_STATE_VALIDATING;
    xqc_timer_t *timer = &path->path_send_ctl->path_timer_manager
                          .timer[XQC_TIMER_PATH_IDLE];
    timer->timer_is_set = XQC_TRUE;
    timer->expire_time = 123456789;

    xqc_conn_process_packet_recved_path(conn, &path->path_scid, 1200,
                                        200000000);
    CU_ASSERT_EQUAL(timer->expire_time, 123456789);

    xqc_usec_t before = xqc_test_clock_now();
    xqc_path_validate(path);
    xqc_usec_t after = xqc_test_clock_now();
    xqc_usec_t idle = xqc_path_get_idle_timeout(path) * 1000;
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
    CU_ASSERT(timer->expire_time >= before + idle);
    CU_ASSERT(timer->expire_time <= after + idle);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}


/* the queued PATH_CHALLENGE of a path that no acknowledgment covered yet */
static xqc_packet_out_t *
xqc_test_path_challenge_unacked(xqc_connection_t *conn, uint64_t path_id)
{
    xqc_list_head_t  *pos;
    xqc_packet_out_t *po;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if ((po->po_frame_types & XQC_FRAME_BIT_PATH_CHALLENGE)
            && po->po_path_id == path_id && !po->po_acked)
        {
            return po;
        }
    }

    return NULL;
}

/*
 * From here on, the engine's random generator, which gives PATH_CHALLENGE
 * frames their data, draws from a fixed stream (xorshift64* from a fixed
 * seed) instead of /dev/urandom: the data of successive PATH_CHALLENGEs are
 * the same in every run, and different from each other.
 */
static void
xqc_test_path_challenge_fixed_random(xqc_engine_t *engine)
{
    xqc_random_generator_t *gen = engine->rand_generator;
    uint64_t                x = 0x9e3779b97f4a7c15ULL;
    size_t                  i;

    for (i = 0; i < gen->rand_buf_size; i++) {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        gen->rand_buf.data[i]
            = (unsigned char)((x * 0x2545f4914f6cdd1dULL) >> 56);
    }
    gen->rand_buf.len = gen->rand_buf_size;
    gen->rand_buf_offset = 0;
}

static void
xqc_test_path_challenge_ack(xqc_send_ctl_t *send_ctl, xqc_packet_out_t *po,
                            xqc_usec_t now)
{
    po->po_flag |= XQC_POF_IN_FLIGHT;
    xqc_send_ctl_on_packet_acked(send_ctl, po, now, 0);
}

/*
 * RFC 9000 Sections 8.2.2 and 8.2.4: the peer answers a PATH_CHALLENGE with a
 * single PATH_RESPONSE, so a PATH_CHALLENGE acknowledged while its path is
 * still validating is followed a PTO later by another one, with a new payload
 * (Section 13.3), and after a doubled interval when that one is acknowledged
 * unanswered too, until a PATH_RESPONSE validates the path.
 */
void
xqc_test_path_challenge_resent_after_unanswered_ack(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_test_path_challenge_fixed_random(conn->engine);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    CU_ASSERT_FATAL(xqc_path_init(path, conn) == XQC_OK);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t    *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    CU_ASSERT(!timer->timer_is_set);

    /* the path already has an RTT sample */
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 5000;
    xqc_usec_t pto = 10000 + 4 * 5000 + 25 * 1000;

    xqc_usec_t now = xqc_test_clock_now();
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time, now + pto);
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);

    /* the acknowledgment of a copy of it leaves the timer alone */
    xqc_test_path_challenge_ack(send_ctl, challenge, now + 1000);
    CU_ASSERT_EQUAL(timer->expire_time, now + pto);

    /* a PTO later, a PATH_CHALLENGE with a new payload is sent */
    unsigned char first_data[XQC_PATH_CHALLENGE_DATA_LEN];
    memcpy(first_data, path->path_challenge_data, sizeof(first_data));
    timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                      timer->user_data);
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PATH_CHALLENGE);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);
    challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    CU_ASSERT_FATAL(challenge->po_payload != NULL);
    CU_ASSERT_EQUAL(challenge->po_payload[0], 0x1a);
    CU_ASSERT(memcmp(challenge->po_payload + 1, path->path_challenge_data,
                     XQC_PATH_CHALLENGE_DATA_LEN)
              == 0);
    CU_ASSERT(memcmp(first_data, path->path_challenge_data,
                     XQC_PATH_CHALLENGE_DATA_LEN)
              != 0);

    /* acknowledged unanswered again: the interval doubles */
    now = xqc_test_clock_now();
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time, now + 2 * pto);

    /* a PATH_RESPONSE validates the path and stops the challenges */
    xqc_path_validate(path);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
    CU_ASSERT(!timer->timer_is_set);

    xqc_list_del_init(&path->path_list);
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * An ACK yields its RTT sample once the packets it acknowledges are
 * processed. When the ACK of the first PATH_CHALLENGE of a path, its
 * PATH_RESPONSE lost, gives the path its first RTT sample, the next
 * PATH_CHALLENGE comes a PTO computed with that sample later, not a PTO of
 * the initial RTT (RFC 9002 Sections 5.3 and 6.2.1).
 */
void
xqc_test_path_challenge_resent_after_rtt_sample(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.disable_pn_skipping = 1;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    path->path_pn_ctl = xqc_pn_ctl_create(conn);
    CU_ASSERT_FATAL(path->path_pn_ctl != NULL);
    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    CU_ASSERT_FATAL(xqc_path_init(path, conn) == XQC_OK);

    xqc_send_ctl_t   *send_ctl = path->path_send_ctl;
    xqc_send_queue_t *send_queue = conn->conn_send_queue;
    xqc_timer_t      *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_CHALLENGE];

    /* the PATH_CHALLENGE leaves as packet 0 of the path */
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    xqc_send_queue_remove_send(&challenge->po_list);
    xqc_usec_t sent = xqc_test_clock_now();
    challenge->po_pkt.pkt_num = 0;
    challenge->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    challenge->po_sent_time = sent;
    challenge->po_flag |= XQC_POF_IN_FLIGHT;
    path->path_pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 0;
    xqc_send_queue_insert_unacked(
        challenge, &send_queue->sndq_unacked_packets[XQC_PNS_APP_DATA],
        send_queue);

    /* it is acknowledged on its path 10ms later */
    xqc_ack_info_t ack_info;
    xqc_memzero(&ack_info, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = 1;
    ack_info.n_ranges = 1;
    xqc_usec_t ack_time = sent + 10000;
    CU_ASSERT(xqc_send_ctl_on_ack_received(send_ctl, path->path_pn_ctl,
                                           send_queue, &ack_info, ack_time,
                                           XQC_TRUE)
              == XQC_OK);

    /* first sample: smoothed RTT 10ms, RTT variation 5ms */
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, 5000);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT_EQUAL(timer->expire_time,
                    ack_time + 10000 + 4 * 5000 + 25 * 1000);

    /* the sample of a later ACK leaves that interval alone */
    xqc_usec_t expire = timer->expire_time;
    xqc_path_on_challenge_rtt_sample(path, ack_time + 1000);
    CU_ASSERT_EQUAL(timer->expire_time, expire);

    xqc_list_del_init(&path->path_list);
    xqc_pn_ctl_destroy(path->path_pn_ctl);
    path->path_pn_ctl = NULL;
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * A PATH_CHALLENGE is not sent again once a PATH_RESPONSE validated its path,
 * when its acknowledgment comes after that response, nor while the path or
 * the connection is closing.
 */
void
xqc_test_path_challenge_not_resent_once_answered(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    conn->enable_multipath = XQC_TRUE;

    xqc_path_ctx_t *path = xqc_test_path_validation_create_path(conn);
    CU_ASSERT_FATAL(path != NULL);
    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    CU_ASSERT_FATAL(xqc_path_init(path, conn) == XQC_OK);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t    *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    xqc_usec_t now = xqc_test_clock_now();

    /* the connection closes while the path validates */
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(timer->timer_is_set);
    xqc_conn_state_t state = conn->conn_state;
    conn->conn_state = XQC_CONN_STATE_CLOSING;
    timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                      timer->user_data);
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PATH_CHALLENGE);
    conn->conn_state = state;
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 0);

    /* the PATH_RESPONSE arrives before a late acknowledgment */
    xqc_path_resend_challenge(path);
    challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    xqc_path_validate(path);
    xqc_test_path_challenge_ack(send_ctl, challenge, now);
    CU_ASSERT(!timer->timer_is_set);

    /* a timer armed before the validation sends nothing */
    xqc_path_resend_challenge(path);
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);

    /* a path abandoned while validating is not challenged again */
    path->path_state = XQC_PATH_STATE_CLOSING;
    xqc_path_on_challenge_acked(path, now);
    CU_ASSERT(!timer->timer_is_set);
    xqc_path_resend_challenge(path);
    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);

    xqc_list_del_init(&path->path_list);
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* path 1 of a connection, validating, its first PATH_CHALLENGE queued */
static xqc_path_ctx_t *
xqc_test_path_challenge_validating_path(xqc_connection_t *conn)
{
    xqc_path_ctx_t *path;

    xqc_test_path_challenge_fixed_random(conn->engine);
    conn->enable_multipath = XQC_TRUE;
    conn->remote_settings.max_ack_delay = 25;

    path = xqc_test_path_validation_create_path(conn);
    if (path == NULL) {
        return NULL;
    }

    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    if (xqc_path_init(path, conn) != XQC_OK) {
        xqc_list_del_init(&path->path_list);
        xqc_test_path_validation_destroy_path(path);
        return NULL;
    }

    return path;
}

static void
xqc_test_path_challenge_destroy(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_list_del_init(&path->path_list);
    xqc_test_path_validation_destroy_path(path);
    xqc_engine_destroy(conn->engine);
}

/* a PATH_RESPONSE frame echoing data, received on path 1 */
static xqc_int_t
xqc_test_path_response_recv(xqc_connection_t *conn, const unsigned char *data)
{
    unsigned char   frame[1 + XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_packet_in_t packet_in;

    frame[0] = 0x1b;
    memcpy(frame + 1, data, XQC_PATH_CHALLENGE_DATA_LEN);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pi_path_id = 1;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    return xqc_process_path_response_frame(conn, &packet_in);
}

/*
 * Path 1 sends n PATH_CHALLENGE frames after its first one, each once the
 * previous one was acknowledged without a PATH_RESPONSE. data[i] receives the
 * payload of PATH_CHALLENGE i, 0 being the first one.
 */
static void
xqc_test_path_challenge_resend_unanswered(
    xqc_connection_t *conn, xqc_path_ctx_t *path, uint32_t n,
    unsigned char data[][XQC_PATH_CHALLENGE_DATA_LEN])
{
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t    *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge;
    uint32_t          i;

    memcpy(data[0], path->path_challenge_data, XQC_PATH_CHALLENGE_DATA_LEN);
    for (i = 1; i <= n; i++) {
        challenge = xqc_test_path_challenge_unacked(conn, 1);
        CU_ASSERT_FATAL(challenge != NULL);
        xqc_test_path_challenge_ack(send_ctl, challenge, xqc_test_clock_now());
        CU_ASSERT_FATAL(timer->timer_is_set);
        timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                          timer->user_data);
        xqc_timer_unset(&send_ctl->path_timer_manager,
                        XQC_TIMER_PATH_CHALLENGE);
        CU_ASSERT_FATAL(path->path_challenge_resends == i);
        memcpy(data[i], path->path_challenge_data, XQC_PATH_CHALLENGE_DATA_LEN);
    }
}

/*
 * A copy of a PATH_CHALLENGE packet, still in flight when the packet was
 * acknowledged, is acknowledged through it later, by loss detection, a PTO
 * probe or a closing path (xqc_send_ctl_indirectly_ack_or_drop_po()), which
 * pass no time. After the next PATH_CHALLENGE, that arms the timer a doubled
 * PTO from now, and no PATH_CHALLENGE is sent at once.
 */
void
xqc_test_path_challenge_not_resent_at_once(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = xqc_test_path_challenge_validating_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_send_ctl_t      *send_ctl = path->path_send_ctl;
    xqc_timer_manager_t *timers = &send_ctl->path_timer_manager;
    xqc_timer_t         *timer = &timers->timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t    *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);

    /* a PTO probe copies the PATH_CHALLENGE, and the copy is sent */
    xqc_send_queue_copy_to_probe(challenge, conn->conn_send_queue, path);
    xqc_packet_out_t *copy
        = xqc_list_entry(conn->conn_send_queue->sndq_pto_probe_packets.prev,
                         xqc_packet_out_t, po_list);
    CU_ASSERT_FATAL(copy->po_origin == challenge);
    copy->po_flag |= XQC_POF_IN_FLIGHT;

    /* the PATH_CHALLENGE is acknowledged unanswered and sent again */
    xqc_test_path_challenge_ack(send_ctl, challenge, xqc_test_clock_now());
    CU_ASSERT_FATAL(timer->timer_is_set);
    xqc_timer_expire(timers, timer->expire_time);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);
    CU_ASSERT(!timer->timer_is_set);

    /* then the copy is acknowledged through it */
    xqc_usec_t now = xqc_test_clock_now();
    xqc_usec_t interval = xqc_send_ctl_calc_pto(send_ctl) << 1;
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time >= now + interval);

    xqc_timer_expire(timers, xqc_test_clock_now());
    CU_ASSERT_EQUAL(path->path_challenge_resends, 1);

    xqc_test_path_challenge_destroy(conn, path);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 8.2.3: a PATH_RESPONSE echoing an earlier PATH_CHALLENGE
 * of the validation, delayed past the next ones, validates the path until
 * more than XQC_PATH_CHALLENGE_PREV_N were sent after it. One echoing data
 * that no PATH_CHALLENGE carried does not.
 */
void
xqc_test_path_challenge_earlier_response_validates(void)
{
    unsigned char data[XQC_PATH_CHALLENGE_PREV_N + 2]
                      [XQC_PATH_CHALLENGE_DATA_LEN];
    unsigned char     other[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    int               answered;

    xqc_test_clock_start();

    /* the response to the first or the second of three PATH_CHALLENGEs */
    for (answered = 0; answered < 2; answered++) {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        path = xqc_test_path_challenge_validating_path(conn);
        CU_ASSERT_FATAL(path != NULL);
        xqc_test_path_challenge_resend_unanswered(conn, path, 2, data);

        memcpy(other, data[answered], sizeof(other));
        other[0] ^= 0xff;
        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, other), XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, data[answered]),
                        XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
        xqc_test_path_challenge_destroy(conn, path);
    }

    /*
     * XQC_PATH_CHALLENGE_PREV_N + 1 PATH_CHALLENGEs after the first one, the
     * first one no longer matches, and each later one does
     */
    for (answered = 1; answered <= XQC_PATH_CHALLENGE_PREV_N + 1; answered++) {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        path = xqc_test_path_challenge_validating_path(conn);
        CU_ASSERT_FATAL(path != NULL);
        xqc_test_path_challenge_resend_unanswered(
            conn, path, XQC_PATH_CHALLENGE_PREV_N + 1, data);

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, data[0]), XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);

        CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, data[answered]),
                        XQC_OK);
        CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);
        xqc_test_path_challenge_destroy(conn, path);
    }

    xqc_test_clock_stop();
}

/*
 * A PATH_CHALLENGE that cannot be written leaves the payload of the last one
 * sent, whose PATH_RESPONSE still validates the path.
 */
void
xqc_test_path_challenge_write_error_keeps_payload(void)
{
    unsigned char sent[XQC_PATH_CHALLENGE_DATA_LEN];

    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = xqc_test_path_challenge_validating_path(conn);
    CU_ASSERT_FATAL(path != NULL);

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t    *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_CHALLENGE];
    xqc_packet_out_t *challenge = xqc_test_path_challenge_unacked(conn, 1);
    CU_ASSERT_FATAL(challenge != NULL);
    memcpy(sent, path->path_challenge_data, sizeof(sent));

    xqc_test_path_challenge_ack(send_ctl, challenge, xqc_test_clock_now());
    CU_ASSERT_FATAL(timer->timer_is_set);

    /* packet header construction fails when the timer fires */
    size_t pkt_out_size = conn->pkt_out_size;
    conn->pkt_out_size = 0;
    timer->timeout_cb(XQC_TIMER_PATH_CHALLENGE, timer->expire_time,
                      timer->user_data);
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PATH_CHALLENGE);
    conn->pkt_out_size = pkt_out_size;

    CU_ASSERT(xqc_test_path_challenge_unacked(conn, 1) == NULL);
    CU_ASSERT_EQUAL(path->path_challenge_resends, 0);
    CU_ASSERT(memcmp(path->path_challenge_data, sent, sizeof(sent)) == 0);

    CU_ASSERT_EQUAL(xqc_test_path_response_recv(conn, sent), XQC_OK);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_ACTIVE);

    xqc_test_path_challenge_destroy(conn, path);
    xqc_test_clock_stop();
}

typedef struct xqc_rtt_case_s {
    const char     *name;
    xqc_bool_t      hsk_confirmed;
    xqc_bool_t      first_sample;
    uint64_t        remote_max_ack_delay_ms;
    xqc_usec_t      input_ack_delay;
    xqc_usec_t      latest_rtt;
    xqc_usec_t      pre_minrtt;
    xqc_usec_t      pre_srtt;
    xqc_usec_t      pre_rttvar;
    xqc_usec_t      expected_srtt;
    xqc_usec_t      expected_rttvar;
    xqc_usec_t      expected_minrtt;
} xqc_rtt_case_t;


static void
xqc_test_send_ctl_run_rtt_case(xqc_connection_t *conn, xqc_path_ctx_t *path,
    const xqc_rtt_case_t *tc)
{
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;

    send_ctl->ctl_conn  = conn;
    send_ctl->ctl_srtt  = tc->pre_srtt;
    send_ctl->ctl_rttvar = tc->pre_rttvar;
    send_ctl->ctl_minrtt = tc->pre_minrtt;
    send_ctl->ctl_first_rtt_sample_time = tc->first_sample ? 0 : 1;

    if (tc->hsk_confirmed) {
        conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;

    } else {
        conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    }
    conn->remote_settings.max_ack_delay = tc->remote_max_ack_delay_ms;

    xqc_usec_t latest = tc->latest_rtt;
    xqc_send_ctl_update_rtt(send_ctl, &latest, tc->input_ack_delay);

    if (send_ctl->ctl_srtt != tc->expected_srtt
        || send_ctl->ctl_rttvar != tc->expected_rttvar
        || send_ctl->ctl_minrtt != tc->expected_minrtt)
    {
        fprintf(stderr,
                "case [%s] mismatch: srtt got=%llu want=%llu, "
                "rttvar got=%llu want=%llu, minrtt got=%llu want=%llu\n",
                tc->name,
                (unsigned long long) send_ctl->ctl_srtt,
                (unsigned long long) tc->expected_srtt,
                (unsigned long long) send_ctl->ctl_rttvar,
                (unsigned long long) tc->expected_rttvar,
                (unsigned long long) send_ctl->ctl_minrtt,
                (unsigned long long) tc->expected_minrtt);
    }

    CU_ASSERT(send_ctl->ctl_srtt == tc->expected_srtt);
    CU_ASSERT(send_ctl->ctl_rttvar == tc->expected_rttvar);
    CU_ASSERT(send_ctl->ctl_minrtt == tc->expected_minrtt);
}


void
xqc_test_send_ctl_update_rtt_subtracts_at_min_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_rtt_case_t tc = {
        .name = "subtracts_at_min_rtt",
        .hsk_confirmed = XQC_FALSE,
        .first_sample  = XQC_FALSE,
        .remote_max_ack_delay_ms = 100,
        .input_ack_delay = 10000,
        .latest_rtt      = 20000,
        .pre_minrtt      = 10000,
        .pre_srtt        = 20000,
        .pre_rttvar      = 1000,
        .expected_srtt   = 18750,
        .expected_rttvar = 3250,
        .expected_minrtt = 10000,
    };

    xqc_test_send_ctl_run_rtt_case(conn, conn->conn_initial_path, &tc);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_update_rtt_rejects_below_min_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_rtt_case_t tc = {
        .name = "rejects_below_min_rtt",
        .hsk_confirmed = XQC_FALSE,
        .first_sample  = XQC_FALSE,
        .remote_max_ack_delay_ms = 100,
        .input_ack_delay = 10000,
        .latest_rtt      = 19999,
        .pre_minrtt      = 10000,
        .pre_srtt        = 20000,
        .pre_rttvar      = 1000,
        .expected_srtt   = 19999,
        .expected_rttvar = 750,
        .expected_minrtt = 10000,
    };

    xqc_test_send_ctl_run_rtt_case(conn, conn->conn_initial_path, &tc);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_update_rtt_ack_delay_cap(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    CU_ASSERT_FATAL(path != NULL);
    path->path_send_ctl = xqc_calloc(1, sizeof(xqc_send_ctl_t));
    CU_ASSERT_FATAL(path->path_send_ctl != NULL);

    conn->conn_initial_path = path;

    /*
     * Pre-condition: srtt=200ms, rttvar=50ms, minrtt=10ms, second-or-later
     * sample. The handshake-not-confirmed cap is 25ms regardless of the
     * negotiated max_ack_delay; after confirmation it is the negotiated
     * value clamped per RFC 9000 18.2.
     */
    xqc_rtt_case_t cases[] = {
        {
            .name = "hsk_not_confirmed_large_ack_delay",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 200000,
            .latest_rtt      = 250000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* ack_delay capped to 25ms; adjusted = 225ms */
            .expected_srtt   = 203125,
            .expected_rttvar = 43750,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_confirmed_large_ack_delay",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 200000,
            .latest_rtt      = 250000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* ack_delay capped to negotiated 100ms; adjusted = 150ms */
            .expected_srtt   = 193750,
            .expected_rttvar = 50000,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_not_confirmed_small_ack_delay",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 10000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* 10ms < 25ms cap, unchanged; adjusted = 40ms */
            .expected_srtt   = 180000,
            .expected_rttvar = 77500,
            .expected_minrtt = 10000,
        },
        {
            .name = "hsk_confirmed_remote_smaller_than_default",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 5,
            .input_ack_delay = 30000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* capped to negotiated 5ms; adjusted = 45ms */
            .expected_srtt   = 180625,
            .expected_rttvar = 76250,
            .expected_minrtt = 10000,
        },
        {
            .name = "first_sample_skips_ack_delay_cap",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_TRUE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 200000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 0,
            .pre_srtt        = 0,
            .pre_rttvar      = 0,
            /* first sample: srtt = latest_rtt, rttvar = latest_rtt/2 */
            .expected_srtt   = 50000,
            .expected_rttvar = 25000,
            .expected_minrtt = 50000,
        },
        {
            .name = "ack_delay_zero",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 0,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* cap path harmless; adjusted = 50ms */
            .expected_srtt   = 181250,
            .expected_rttvar = 75000,
            .expected_minrtt = 10000,
        },
        {
            .name = "plausibility_blocks_subtraction",
            .hsk_confirmed = XQC_FALSE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 100,
            .input_ack_delay = 10000,
            .latest_rtt      = 12000,
            .pre_minrtt      = 11000,
            .pre_srtt        = 12000,
            .pre_rttvar      = 1000,
            /*
             * latest_rtt = 12000us is below minrtt + ack_delay = 21000us,
             * so ack_delay is not subtracted.
             */
            .expected_srtt   = 12000,
            .expected_rttvar = 750,
            .expected_minrtt = 11000,
        },
        {
            .name = "hsk_confirmed_remote_zero_cap",
            .hsk_confirmed = XQC_TRUE,
            .first_sample  = XQC_FALSE,
            .remote_max_ack_delay_ms = 0,
            .input_ack_delay = 50000,
            .latest_rtt      = 50000,
            .pre_minrtt      = 10000,
            .pre_srtt        = 200000,
            .pre_rttvar      = 50000,
            /* cap to 0 forces ack_delay to 0; adjusted = 50ms */
            .expected_srtt   = 181250,
            .expected_rttvar = 75000,
            .expected_minrtt = 10000,
        },
    };

    size_t n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        xqc_test_send_ctl_run_rtt_case(conn, path, &cases[i]);
    }

    xqc_engine_destroy(conn->engine);
    xqc_free(path->path_send_ctl);
    xqc_free(path);
}


/*
 * Issue #739 regression tests.
 *
 * Pre-fix, xqc_send_ctl_detect_lost only reset cwnd on persistent
 * congestion; min_rtt/srtt/rttvar were left at their pre-disruption
 * values. After a major path event that triggers persistent
 * congestion, the stale (smaller) srtt and rttvar made every
 * downstream PTO and persistent-congestion duration computation use
 * RTT that no longer reflects the path, repeatedly mis-triggering
 * loss detection. RFC 9002 5.2 SHOULD reset min_rtt to the newest
 * sample; ngtcp2 (lib/ngtcp2_rtb.c persistent_congestion path)
 * additionally resets srtt/rttvar to initial and clears the
 * first-sample timestamp so the next sample re-seeds the estimator.
 *
 * The fix in xqc_send_ctl_detect_lost performs exactly that reset.
 * These tests pin its observable effects and guard against
 * regressions in two directions:
 *   - that the reset is *not* applied to ordinary loss
 *   - that the early-return guard for "no RTT sample yet" still
 *     short-circuits before any reset can fire
 */


/*
 * Seed a single in-flight, ack-eliciting packet on the connection's
 * initial path. po_sent_time/pkt_num are caller-supplied so the
 * caller controls the persistent-congestion duration arithmetic.
 *
 * po_used_size is left at 0 so xqc_send_ctl_decrease_inflight is a
 * no-op on inflight bookkeeping; we only need the packet to be on
 * the unacked list and on the right path so detect_lost picks it up.
 */
static xqc_packet_out_t *
xqc_test_send_ctl_seed_lost_packet(xqc_connection_t *conn,
    xqc_packet_number_t pkt_num, xqc_usec_t po_sent_time)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    xqc_packet_out_t *po = xqc_packet_out_get(sq);
    if (po == NULL) {
        return NULL;
    }

    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns  = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num  = pkt_num;
    po->po_path_id      = send_ctl->ctl_path->path_id;
    po->po_sent_time    = po_sent_time;
    po->po_flag         = XQC_POF_IN_FLIGHT;
    /* PING is ack-eliciting and is not in XQC_NEED_REPAIR. */
    po->po_frame_types  = XQC_FRAME_BIT_PING;
    po->po_used_size    = 0;

    xqc_send_queue_insert_unacked(po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
    return po;
}


void
xqc_test_send_ctl_granularity_marks_at_boundary(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    send_ctl->ctl_srtt = 0;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 99, 1);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1001);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, 1);
    CU_ASSERT_EQUAL(send_ctl->sampler.loss, 1);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_granularity_defers_before_boundary(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    send_ctl->ctl_srtt = 0;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 99, 1);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, 0);
    CU_ASSERT_EQUAL(send_ctl->sampler.loss, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_loss_time[XQC_PNS_APP_DATA], 1001);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9002 Appendix A.10: a packet is lost by time once loss_delay has
 * passed since it was sent, also with a clock that started less than
 * loss_delay ago (loss_delay is kGranularity, 1 ms, here).
 */
static void
xqc_test_send_ctl_small_clock_case(xqc_usec_t now, uint64_t expected_lost,
                                   xqc_usec_t expected_loss_time)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    send_ctl->ctl_srtt = 0;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 99, 0);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue, XQC_PNS_APP_DATA,
                             now);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, expected_lost);
    CU_ASSERT_EQUAL(send_ctl->ctl_loss_time[XQC_PNS_APP_DATA],
                    expected_loss_time);

    xqc_engine_destroy(conn->engine);
}

/* sent at 0, 1 ms ago: lost */
void
xqc_test_send_ctl_small_clock_marks_at_loss_delay(void)
{
    xqc_test_send_ctl_small_clock_case(1000, 1, 0);
}

/* sent at 0, 0.5 ms ago: not lost yet, the loss timer waits for 1 ms */
void
xqc_test_send_ctl_small_clock_defers_before_loss_delay(void)
{
    xqc_test_send_ctl_small_clock_case(500, 0, 1000);
}

/*
 * A clock that goes backwards, as gettimeofday() does when the system time
 * is stepped back: a packet acknowledged before the time it was sent gives
 * no RTT sample (RFC 9002 Section 5.1 measures ack_time - send_time).
 */
static void
xqc_test_send_ctl_ack_case(xqc_usec_t sent_time, xqc_usec_t ack_time,
                           xqc_usec_t expected_srtt, xqc_usec_t expected_latest)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_pn_ctl_t   *pn_ctl = conn->conn_initial_path->path_pn_ctl;
    xqc_ack_info_t  ack_info;

    send_ctl->ctl_srtt = 100000;
    send_ctl->ctl_rttvar = 50000;
    send_ctl->ctl_minrtt = 80000;
    send_ctl->ctl_latest_rtt = 90000;
    send_ctl->ctl_first_rtt_sample_time = 1;

    xqc_packet_out_t *po
        = xqc_test_send_ctl_seed_lost_packet(conn, 5, sent_time);
    CU_ASSERT_FATAL(po != NULL);
    pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 5;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 5;
    ack_info.ranges[0].high = 5;
    ack_info.largest_acked = 5;
    CU_ASSERT_EQUAL(xqc_send_ctl_on_ack_received(send_ctl, pn_ctl,
                                                 conn->conn_send_queue,
                                                 &ack_info, ack_time, XQC_TRUE),
                    XQC_OK);

    CU_ASSERT_EQUAL(send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA], 5);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, expected_srtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_latest_rtt, expected_latest);

    xqc_engine_destroy(conn->engine);
}

/* acknowledged 60 ms after it was sent: srtt = 7/8 * 100 + 1/8 * 60 ms */
void
xqc_test_send_ctl_rtt_sample(void)
{
    xqc_test_send_ctl_ack_case(1000000000, 1000060000, 95000, 60000);
}

/* acknowledged at a time 1 s before it was sent: the estimate is kept */
void
xqc_test_send_ctl_rtt_clock_backwards(void)
{
    xqc_test_send_ctl_ack_case(1000000000, 999000000, 100000, 90000);
}

/*
 * RFC 9002 Section 7.6: persistent congestion needs the lost packets to
 * span the persistent congestion duration; with the clock gone back before
 * the time the lost packet was sent, no time has elapsed.
 */
void
xqc_test_send_ctl_persistent_congestion_clock_backwards(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    conn->remote_settings.max_ack_delay = 25;

    /* srtt 10 ms, rttvar 2 ms, pto_count 2, largest acknowledged 10 */
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 2000;
    send_ctl->ctl_minrtt = 8000;
    send_ctl->ctl_latest_rtt = 10000;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_pto_count = XQC_CONSECUTIVE_PTO_THRESH;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 10;

    /* lost by the packet threshold, at a time before it was sent */
    xqc_packet_out_t *po
        = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1000000000);
    CU_ASSERT_FATAL(po != NULL);
    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue, XQC_PNS_APP_DATA,
                             999999999);

    CU_ASSERT_EQUAL(conn->detected_loss_cnt, 1);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 8000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9000 Section 13.2.5: the ACK Delay is the time since the largest
 * acknowledged packet was received; 0 when the clock went back since.
 */
static void
xqc_test_ack_delay_case(xqc_usec_t now, xqc_usec_t recv_time,
                        xqc_usec_t expected_delay)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_recv_record_t   record;
    xqc_packet_in_t     packet_in;
    xqc_ack_info_t      ack_info;
    xqc_packet_number_t largest = 0;
    int                 has_gap = 0;

    memset(&record, 0, sizeof(record));
    xqc_init_list_head(&record.list_head);
    xqc_recv_record_add(&record, 5);

    xqc_packet_out_t *po = xqc_packet_out_get(conn->conn_send_queue);
    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;

    ssize_t len = xqc_gen_ack_frame(conn, po, now, 3, &record, recv_time,
                                    &has_gap, &largest);
    CU_ASSERT_FATAL(len > 0);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = po->po_buf;
    packet_in.last = po->po_buf + len;
    packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    memset(&ack_info, 0, sizeof(ack_info));
    conn->remote_settings.ack_delay_exponent = 3;
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&packet_in, conn, &ack_info), XQC_OK);
    CU_ASSERT_EQUAL(ack_info.largest_acked, 5);
    CU_ASSERT_EQUAL(ack_info.ack_delay, expected_delay);

    xqc_recv_record_destroy(&record);
    xqc_send_queue_insert_free(po, &conn->conn_send_queue->sndq_free_packets,
                               conn->conn_send_queue);
    xqc_engine_destroy(conn->engine);
}

/* acknowledged 8 ms after receipt */
void
xqc_test_ack_delay(void)
{
    xqc_test_ack_delay_case(1008000, 1000000, 8000);
}

/* acknowledged at a time 1 s before receipt */
void
xqc_test_ack_delay_clock_backwards(void)
{
    xqc_test_ack_delay_case(1000000, 2000000, 0);
}

/*
 * Build a send_ctl state that satisfies xqc_send_ctl_in_persistent_congestion:
 *   - pto_count == XQC_CONSECUTIVE_PTO_THRESH
 *   - srtt/rttvar small so duration is bounded and easy to exceed
 *   - first_rtt_sample_time non-zero so detect_lost doesn't early-return
 *   - largest_acked[APP_DATA] >= our packet's pkt_num so the loop considers it
 */
static void
xqc_test_send_ctl_arm_pc_state(xqc_send_ctl_t *send_ctl,
    xqc_usec_t srtt, xqc_usec_t rttvar, xqc_usec_t minrtt,
    xqc_packet_number_t largest_acked)
{
    send_ctl->ctl_srtt    = srtt;
    send_ctl->ctl_rttvar  = rttvar;
    send_ctl->ctl_minrtt  = minrtt;
    send_ctl->ctl_latest_rtt = srtt;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_pto_count = XQC_CONSECUTIVE_PTO_THRESH;
    send_ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = largest_acked;
}


void
xqc_test_send_ctl_persistent_congestion_resets_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_reset_cwnd != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd != NULL);

    /* initial_rtt is the post-reset srtt; assert it is non-zero so the
     * test does not silently accept an unintended 0/0 outcome. */
    CU_ASSERT_FATAL(conn->conn_settings.initial_rtt > 0);
    conn->remote_settings.max_ack_delay = 25; /* ms */

    /* Pin RTT estimator at a small, converged value. With srtt=10ms,
     * rttvar=2ms, max_ack_delay=25ms, the persistent-congestion
     * duration is (10 + max(8,2) + 25)ms * 3 = 129ms. Setting
     * po_sent_time = 1us and now = 1s leaves a 999ms gap, well past
     * the 129ms threshold. */
    xqc_test_send_ctl_arm_pc_state(send_ctl,
                                   /* srtt   */ 10000,
                                   /* rttvar */  2000,
                                   /* minrtt */  8000,
                                   /* largest_acked */ 1);

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);

    uint64_t cwnd_before = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    /* Cubic default init_cwnd = 10*MSS, which must exceed min_cwnd (4*MSS).
     * If this invariant ever flips, the cwnd-reset assertion below would
     * become a tautology, so guard it explicitly. */
    CU_ASSERT_FATAL(cwnd_before > 0);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    /* min_rtt resets to the xquic sentinel (XQC_MAX_UINT32_VALUE), not
     * UINT64_MAX, to stay consistent with xqc_send_ctl_create. */
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_MAX_UINT32_VALUE);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, conn->conn_settings.initial_rtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, conn->conn_settings.initial_rtt / 2);
    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);

    uint64_t cwnd_after = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    /* Cubic reset_cwnd collapses cwnd to min_cwnd; cubic_init sets
     * cwnd = init_cwnd > min_cwnd. So cwnd must strictly shrink. */
    CU_ASSERT(cwnd_after < cwnd_before);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_persistent_congestion_rtt_reseeds_from_new_sample(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    CU_ASSERT_FATAL(conn->conn_settings.initial_rtt > 0);
    conn->remote_settings.max_ack_delay = 25;

    /* Drive the persistent-congestion path identically to Test A so the
     * state on entry to update_rtt is exactly what the fix produces. */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 1);
    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);
    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    CU_ASSERT_FATAL(send_ctl->ctl_first_rtt_sample_time == 0);

    /* Inject a new RTT sample that is orders of magnitude larger than
     * the pre-reset estimator (8ms minrtt -> 300ms latest_rtt). Without
     * the first_rtt_sample_time clear, the existing min(latest, minrtt)
     * code in update_rtt would have left minrtt pegged at 8ms — the
     * exact bug. With the clear, the first-sample branch takes the
     * value directly. */
    xqc_usec_t latest = 300000;
    xqc_send_ctl_update_rtt(send_ctl, &latest, 0);

    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 300000);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt,   300000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, 150000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_single_loss_does_not_reset_rtt(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    conn->remote_settings.max_ack_delay = 25;

    /* Same RTT state and same packet timing as Test A, but pto_count
     * is below XQC_CONSECUTIVE_PTO_THRESH so the persistent-congestion
     * predicate fails. The packet is still marked lost (single loss),
     * but the RTT estimator must remain untouched. */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 1);
    send_ctl->ctl_pto_count = 0;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    /* All four RTT fields must equal their pre-call values. */
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt,   10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar,  2000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt,  8000);
    CU_ASSERT(send_ctl->ctl_first_rtt_sample_time != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_persistent_congestion_no_rtt_sample_early_return(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);
    conn->remote_settings.max_ack_delay = 25;

    /* Arm a state where the duration check WOULD pass if reached, then
     * clear first_rtt_sample_time so the guard at the top of the
     * OnPacketsLost block returns before the persistent-congestion
     * branch can fire. This pins existing behavior: the fix must not
     * change what happens before RTT has been measured. */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 1);
    send_ctl->ctl_first_rtt_sample_time = 0;

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);

    xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue,
                             XQC_PNS_APP_DATA, 1000000);

    /* No mutation, including first_rtt_sample_time itself. */
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt,   10000);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar,  2000);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt,  8000);
    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);

    xqc_engine_destroy(conn->engine);
}


typedef struct xqc_test_send_ctl_log_s {
    char    line[XQC_MAX_LOG_LEN];
    int     lines;
    const char *match;
} xqc_test_send_ctl_log_t;


/* keep the lines that contain the match of the capture */
static void
xqc_test_send_ctl_log_write(xqc_log_level_t lvl, const void *buf,
    size_t size, void *user_data)
{
    xqc_test_send_ctl_log_t  *capture = user_data;
    char                      line[XQC_MAX_LOG_LEN];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';

    if (strstr(line, capture->match) != NULL) {
        memcpy(capture->line, line, size + 1);
        capture->lines++;
    }
}


/*
 * Loss detection logs a statistics line at most once per record interval;
 * its last fields are the detection time and the time of that record.
 */
void
xqc_test_send_ctl_lost_interval_log(void)
{
    xqc_connection_t         *conn = test_engine_connect();
    xqc_test_send_ctl_log_t   capture = {0};
    xqc_log_callbacks_t       callbacks = {0};
    xqc_log_callbacks_t      *log_callbacks;
    void                     *log_user_data;
    char                      expected[64];
    int                       lines;

    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    CU_ASSERT_FATAL(send_ctl != NULL);
    conn->remote_settings.max_ack_delay = 25;

    capture.match = "|lost interval:";
    callbacks.xqc_log_write_err = xqc_test_send_ctl_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;

    /* an RTT sample, but no persistent congestion, which would clear it */
    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 2);
    send_ctl->ctl_pto_count = 0;

    /* a congestion window that stays above 32 bits after the loss */
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback == &xqc_cubic_cb);
    ((xqc_cubic_t *) send_ctl->ctl_cong)->cwnd = 0x300000000ULL;

    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 1, 1) != NULL);
    xqc_send_ctl_detect_lost(send_ctl, sq, XQC_PNS_APP_DATA, 1000000);
    CU_ASSERT(send_ctl->ctl_info.last_lost_time == 1000000);

    uint64_t cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    CU_ASSERT(cwnd > 0xffffffffULL);
    snprintf(expected, sizeof(expected), "|cwnd:%llu|bw:0|",
             (unsigned long long) cwnd);
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line,
                                  "|now:1000000|last_lost_time:1000000|"));
#else
    /* the statistics line is compiled out */
    CU_ASSERT(capture.lines == 0);
#endif

    /* a loss within the record interval is not recorded, and adds no line */
    lines = capture.lines;
    CU_ASSERT_FATAL(xqc_test_send_ctl_seed_lost_packet(conn, 2, 2) != NULL);
    xqc_send_ctl_detect_lost(send_ctl, sq, XQC_PNS_APP_DATA, 1000001);
    CU_ASSERT(xqc_list_empty(&sq->sndq_unacked_packets[XQC_PNS_APP_DATA]));
    CU_ASSERT(send_ctl->ctl_info.last_lost_time == 1000000);
    CU_ASSERT(capture.lines == lines);

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;
    xqc_engine_destroy(conn->engine);
}


#define XQC_TEST_SEND_CTL_PKT_SIZE 1200

/*
 * A packet of XQC_TEST_SEND_CTL_PKT_SIZE bytes counted by congestion
 * control, on the initial path.
 */
static void
xqc_test_send_ctl_sized_packet(xqc_connection_t *conn, xqc_packet_out_t *po,
                               xqc_packet_number_t pkt_num)
{
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = pkt_num;
    po->po_path_id = conn->conn_initial_path->path_id;
    po->po_frame_types = XQC_FRAME_BIT_PING;
    po->po_used_size = XQC_TEST_SEND_CTL_PKT_SIZE;
}

/* Return a queued retransmission while its original is still unacked. */
static xqc_packet_out_t *
xqc_test_send_ctl_lost_copy(xqc_connection_t *conn)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *origin, *copy;

    origin = xqc_packet_out_get(sq);
    CU_ASSERT_FATAL(origin != NULL);
    xqc_test_send_ctl_sized_packet(conn, origin, 1);
    origin->po_sent_time = 1;
    xqc_send_queue_insert_unacked(
        origin, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);

    xqc_send_queue_copy_to_lost(origin, sq, XQC_TRUE);
    CU_ASSERT_FATAL(!xqc_list_empty(&sq->sndq_lost_packets));
    copy
        = xqc_list_entry(sq->sndq_lost_packets.next, xqc_packet_out_t, po_list);
    CU_ASSERT_FATAL(copy->po_origin == origin);
    CU_ASSERT_FATAL(origin->po_origin_ref_cnt == 1);

    return copy;
}

/*
 * Data still to send, and a congestion window with room left for exactly
 * one packet of it. Returns the packet.
 */
static xqc_packet_out_t *
xqc_test_send_ctl_one_packet_room(xqc_connection_t *conn)
{
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_packet_out_t *fresh;
    uint64_t          cwnd;

    fresh = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_FATAL(fresh != NULL);
    xqc_test_send_ctl_sized_packet(conn, fresh, 2);

    cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    CU_ASSERT_FATAL(cwnd > XQC_TEST_SEND_CTL_PKT_SIZE);
    send_ctl->ctl_bytes_in_flight = cwnd - XQC_TEST_SEND_CTL_PKT_SIZE;
    return fresh;
}

/* fresh is the only packet scheduled on the path, the copy is gone */
static void
xqc_test_send_ctl_check_fresh_scheduled(xqc_connection_t *conn,
                                        xqc_packet_out_t *fresh)
{
    xqc_path_ctx_t   *path = conn->conn_initial_path;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_list_head_t  *normal = &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL];

    CU_ASSERT(xqc_list_empty(&path->path_schedule_buf[XQC_SEND_TYPE_RETRANS]));
    CU_ASSERT(xqc_list_empty(&sq->sndq_lost_packets));
    CU_ASSERT(xqc_list_empty(&sq->sndq_send_packets));
    CU_ASSERT(!xqc_list_empty(normal)
              && xqc_list_entry(normal->next, xqc_packet_out_t, po_list)
                     == fresh);
    CU_ASSERT(path->path_schedule_bytes == XQC_TEST_SEND_CTL_PKT_SIZE);
    CU_ASSERT(xqc_list_empty(&sq->sndq_unacked_packets[XQC_PNS_APP_DATA]));
}

/*
 * A copy queued for retransmission whose original was acknowledged since
 * is not scheduled: the send loops drop it unsent, so counting it against
 * the congestion window would keep the data still to send from going out.
 * With room for one packet, the data is scheduled and the copy dropped;
 * before, the copy took the room, the round sent nothing, and with
 * nothing in flight no timer started another round.
 */
void
xqc_test_send_ctl_obsolete_lost_copy_not_scheduled(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *fresh;

    CU_ASSERT_FATAL(conn != NULL);
    xqc_test_send_ctl_lost_copy(conn)->po_origin->po_acked = 1;
    fresh = xqc_test_send_ctl_one_packet_room(conn);

    xqc_conn_schedule_packets_to_paths(conn);

    xqc_test_send_ctl_check_fresh_scheduled(conn, fresh);
    xqc_engine_destroy(conn->engine);
}

/*
 * The same with the copy scheduled already, in a round that could not
 * send it, when the acknowledgment comes: the next round drops it before
 * scheduling the data still to send.
 */
void
xqc_test_send_ctl_obsolete_scheduled_copy_dropped(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t   *path;
    xqc_packet_out_t *copy, *fresh;

    CU_ASSERT_FATAL(conn != NULL);
    path = conn->conn_initial_path;
    copy = xqc_test_send_ctl_lost_copy(conn);
    fresh = xqc_test_send_ctl_one_packet_room(conn);

    /* The live copy occupies the last slot until its original is ACKed. */
    xqc_conn_schedule_packets_to_paths(conn);
    CU_ASSERT_FATAL(path->path_schedule_copies == 1);
    CU_ASSERT_FATAL(path->path_schedule_buf[XQC_SEND_TYPE_RETRANS].next
                    == &copy->po_list);
    CU_ASSERT(path->path_schedule_bytes == XQC_TEST_SEND_CTL_PKT_SIZE);
    CU_ASSERT(!xqc_list_empty(&conn->conn_send_queue->sndq_send_packets));

    copy->po_origin->po_acked = 1;
    xqc_conn_schedule_packets_to_paths(conn);

    CU_ASSERT(path->path_schedule_copies == 0);
    xqc_test_send_ctl_check_fresh_scheduled(conn, fresh);

    /* A further round with only the unsent fresh packet keeps its slot. */
    xqc_conn_schedule_packets_to_paths(conn);
    xqc_test_send_ctl_check_fresh_scheduled(conn, fresh);
    xqc_engine_destroy(conn->engine);
}

/* the stale copies of the frozen path test, and their first packet number */
#define XQC_TEST_SEND_CTL_STALE_COPIES 2
#define XQC_TEST_SEND_CTL_STALE_PN ((xqc_packet_number_t)1 << 40)

/*
 * A client connected to a server in memory, with a second active path:
 * its packets are encrypted and sent. No packet of the tests leaves on
 * path 1, which is validated without the server.
 */
static xqc_test_pair_t *
xqc_test_send_ctl_two_path_pair(void)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;
    xqc_connection_t   *conn;
    xqc_path_ctx_t     *path;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.enable_multipath = 1;
    settings.multipath_version = XQC_MULTIPATH_10;
    settings.init_max_path_id = 1;

    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    conn = pair->client.conn;
    CU_ASSERT_FATAL(conn->enable_multipath == XQC_CONN_MP_ENABLED);

    path = xqc_conn_create_path_inner(conn, NULL, NULL,
                                      XQC_APP_PATH_STATUS_AVAILABLE, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    xqc_path_validate(path);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_ACTIVE);
    CU_ASSERT_FATAL(conn->active_path_count == 2);
    return pair;
}

/* a packet of new data, a PING then padding up to its size */
static xqc_packet_out_t *
xqc_test_send_ctl_fresh_packet(xqc_connection_t *conn)
{
    xqc_packet_out_t *po;
    ssize_t           ret;

    po = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_FATAL(po != NULL);
    ret = xqc_gen_ping_frame(po);
    CU_ASSERT_FATAL(ret > 0);
    po->po_used_size += ret;
    CU_ASSERT_FATAL(po->po_used_size + xqc_get_po_remained_size(po)
                    >= XQC_TEST_SEND_CTL_PKT_SIZE);
    memset(po->po_buf + po->po_used_size, 0,
           XQC_TEST_SEND_CTL_PKT_SIZE - po->po_used_size);
    po->po_used_size = XQC_TEST_SEND_CTL_PKT_SIZE;
    po->po_frame_types |= XQC_FRAME_BIT_PADDING;
    return po;
}

/* the bytes that the ack-eliciting packets of a queue count in flight */
static uint64_t
xqc_test_send_ctl_queued_bytes(xqc_list_head_t *head)
{
    xqc_list_head_t  *pos;
    xqc_packet_out_t *po;
    uint64_t          bytes = 0;

    xqc_list_for_each(pos, head)
    {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (XQC_IS_ACK_ELICITING(po->po_frame_types)) {
            bytes += po->po_used_size;
        }
    }
    return bytes;
}

/*
 * Freezing a path returns its unsent copies, such as those reinjection
 * scheduled on it, to the normal send queue. Once their originals are
 * acknowledged, they hold nothing left to deliver and reserve no window
 * on the active path: with room for the packets queued before the normal
 * ones and for one packet more, the round sends the fresh packet there.
 * Before, the copies took that room, the round sent nothing new, and with
 * nothing in flight nothing started another round.
 */
void
xqc_test_send_ctl_frozen_path_obsolete_copies_dropped(void)
{
    xqc_test_pair_t  *pair = xqc_test_send_ctl_two_path_pair();
    xqc_connection_t *conn = pair->client.conn;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_path_ctx_t   *active = conn->conn_initial_path;
    xqc_path_ctx_t   *frozen = xqc_conn_find_path_by_path_id(conn, 1);
    xqc_send_ctl_t   *send_ctl = active->path_send_ctl;
    xqc_packet_out_t *origin[XQC_TEST_SEND_CTL_STALE_COPIES];
    xqc_packet_out_t *fresh;
    uint64_t          cwnd, room;
    size_t            i;

    /* packets sent on the active path, reinjected on the other one */
    for (i = 0; i < XQC_TEST_SEND_CTL_STALE_COPIES; i++) {
        origin[i] = xqc_packet_out_get(sq);
        CU_ASSERT_FATAL(origin[i] != NULL);
        xqc_test_send_ctl_sized_packet(conn, origin[i],
                                       XQC_TEST_SEND_CTL_STALE_PN + i);
        origin[i]->po_sent_time = 1;
        xqc_send_queue_insert_unacked(
            origin[i], &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
        CU_ASSERT_FATAL(xqc_conn_try_reinject_packet(conn, origin[i])
                        == XQC_OK);
    }
    xqc_list_splice_tail_init(&frozen->path_reinj_tmp_buf,
                              &frozen->path_schedule_buf[XQC_SEND_TYPE_NORMAL]);
    CU_ASSERT_FATAL(frozen->path_schedule_bytes
                    == XQC_TEST_SEND_CTL_STALE_COPIES
                           * XQC_TEST_SEND_CTL_PKT_SIZE);
    CU_ASSERT(frozen->path_schedule_copies == XQC_TEST_SEND_CTL_STALE_COPIES);

    /* the freeze, then the acknowledgment of the originals */
    CU_ASSERT_FATAL(xqc_set_application_path_status(
                        frozen, XQC_APP_PATH_STATUS_FROZEN, XQC_TRUE)
                    == XQC_OK);
    CU_ASSERT_FATAL(
        xqc_list_empty(&frozen->path_schedule_buf[XQC_SEND_TYPE_NORMAL]));
    CU_ASSERT(frozen->path_schedule_copies == 0);
    for (i = 0; i < XQC_TEST_SEND_CTL_STALE_COPIES; i++) {
        origin[i]->po_acked = 1;
    }

    fresh = xqc_test_send_ctl_fresh_packet(conn);
    room = xqc_test_send_ctl_queued_bytes(&sq->sndq_pto_probe_packets)
           + xqc_test_send_ctl_queued_bytes(&sq->sndq_lost_packets)
           + xqc_test_send_ctl_queued_bytes(&sq->sndq_send_packets_high_pri)
           + XQC_TEST_SEND_CTL_PKT_SIZE + XQC_TEST_SEND_CTL_PKT_SIZE / 2;
    cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    CU_ASSERT_FATAL(send_ctl->ctl_bytes_in_flight + room <= cwnd);
    send_ctl->ctl_bytes_in_flight = cwnd - room;
    pair->client.out_cnt = 0;

    /* a round, as the engine schedules and sends after its timers */
    xqc_conn_schedule_packets_to_paths(conn);
    xqc_conn_send_packets(conn);

    CU_ASSERT(fresh->po_flag & XQC_POF_IN_FLIGHT);
    CU_ASSERT(fresh->po_path_id == active->path_id);
    CU_ASSERT(pair->client.out_cnt > 0);
    CU_ASSERT(frozen->path_schedule_bytes == 0);

    xqc_test_pair_destroy(pair);
}

/*
 * The lossy transfer: each burst that the client writes is lost whole with
 * the probability below (per mille), as test_client drops a whole sendmmsg
 * batch with -x 20 and -d, and each datagram of the server on its own.
 * Every datagram that gets through takes the one-way delay (microseconds).
 * Each seed gives a run of the losses.
 */
#define XQC_TEST_SEND_CTL_LOSSY_DATA (256 * 1024)
#define XQC_TEST_SEND_CTL_LOSSY_PERMILLE 300
#define XQC_TEST_SEND_CTL_LOSSY_DELAY 500
#define XQC_TEST_SEND_CTL_LOSSY_SEEDS 64
#define XQC_TEST_SEND_CTL_LOSSY_STEPS 64
/* the window cap: a burst fits in what the pair keeps between deliveries */
#define XQC_TEST_SEND_CTL_LOSSY_MAX_BURST                                      \
    ((XQC_TEST_PAIR_MAX_DGRAMS / 2) * XQC_CONN_MAX_UDP_PAYLOAD_SIZE)
/* a wakeup further away than this ends a run: the PTO backed off */
#define XQC_TEST_SEND_CTL_LOSSY_MAX_WAIT (30 * 1000000)

/* the server of the lossy-transfer test reads and drops the stream data */
static int
xqc_test_send_ctl_drain_stream(xqc_stream_t *stream, void *user_data)
{
    unsigned char buf[4096];
    uint8_t       fin = 0;

    while (xqc_stream_recv(stream, buf, sizeof(buf), &fin) > 0) {
    }
    return 0;
}

/* whether the next datagram or burst is lost, from a xorshift state */
static xqc_bool_t
xqc_test_send_ctl_lossy_drop(uint64_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state % 1000 < XQC_TEST_SEND_CTL_LOSSY_PERMILLE;
}

/*
 * Packets to send, none in flight, and no timer that would start another
 * round: nothing will ever send them.
 */
static xqc_bool_t
xqc_test_send_ctl_send_stalled(xqc_connection_t *conn)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;

    return (!xqc_list_empty(&sq->sndq_send_packets)
            || !xqc_list_empty(&sq->sndq_lost_packets))
           && send_ctl->ctl_bytes_in_flight == 0
           && !xqc_timer_is_set(&send_ctl->path_timer_manager,
                                XQC_TIMER_LOSS_DETECTION);
}

/*
 * One run of the lossy transfer, from its seed: whether a round left the
 * client stalled.
 */
static xqc_bool_t
xqc_test_send_ctl_lossy_transfer_stalls(uint64_t seed)
{
    static unsigned char data[XQC_TEST_SEND_CTL_LOSSY_DATA];
    xqc_conn_settings_t  settings;
    xqc_test_pair_t     *pair;
    xqc_connection_t    *conn;
    xqc_stream_t        *stream;
    xqc_bool_t           stalled = XQC_FALSE;
    uint64_t             state;
    size_t               i, kept;
    int                  step;

    /* a nonzero xorshift state, spread out from the seed */
    state = seed * 2654435761u + 88172645463325252ull;
    xqc_test_clock_start();
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.cong_ctrl_callback = xqc_cubic_cb;
    settings.so_sndbuf = XQC_TEST_SEND_CTL_LOSSY_MAX_BURST;
    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    conn = pair->client.conn;
    pair->server.conn->app_proto_cbs.stream_cbs.stream_read_notify
        = xqc_test_send_ctl_drain_stream;
    stream = xqc_stream_create(pair->client.engine, &conn->scid_set.user_scid,
                               NULL, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT_FATAL(xqc_stream_send(stream, data, sizeof(data), 1)
                    == (ssize_t)sizeof(data));
    xqc_engine_main_logic(pair->client.engine);

    for (step = 0; step < XQC_TEST_SEND_CTL_LOSSY_STEPS && !stalled; step++) {
        if (pair->client.out_cnt > 0) {
            if (xqc_test_send_ctl_lossy_drop(&state)) {
                pair->client.out_cnt = 0;

            } else {
                xqc_test_clock_advance(XQC_TEST_SEND_CTL_LOSSY_DELAY);
                xqc_test_pair_deliver(&pair->client, &pair->server);
            }
        }

        if (pair->server.out_cnt > 0) {
            kept = 0;
            for (i = 0; i < pair->server.out_cnt; i++) {
                if (!xqc_test_send_ctl_lossy_drop(&state)) {
                    pair->server.out[kept++] = pair->server.out[i];
                }
            }
            pair->server.out_cnt = kept;
            xqc_test_clock_advance(XQC_TEST_SEND_CTL_LOSSY_DELAY);
            xqc_test_pair_deliver(&pair->server, &pair->client);
        }

        CU_ASSERT_FATAL(pair->client.conn != NULL && pair->server.conn != NULL);
        stalled = xqc_test_send_ctl_send_stalled(conn);

        /* nothing on the way: the next timer, a PTO or a delayed ACK */
        if (!stalled && pair->client.out_cnt == 0 && pair->server.out_cnt == 0)
        {
            if (pair->client.wake_after == 0
                || pair->client.wake_after > XQC_TEST_SEND_CTL_LOSSY_MAX_WAIT)
            {
                break;
            }
            xqc_test_clock_advance(pair->client.wake_after);
            xqc_engine_main_logic(pair->client.engine);
            xqc_engine_main_logic(pair->server.engine);
        }
    }

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
    return stalled;
}

/*
 * A transfer whose bursts and acknowledgments get lost never ends up with
 * data to send, nothing in flight and no timer armed. When the bursts of
 * data are lost and the PTO probes acknowledged, the copies queued for
 * retransmission of the packets that the probes got acknowledged hold
 * nothing left to send. Were they to take the congestion window, at its
 * minimum after the losses, the round would drop them unsent, send nothing
 * else and arm no timer, and the connection would wait for its idle
 * timeout.
 */
void
xqc_test_send_ctl_lost_batches_no_stall(void)
{
    uint64_t seed;

    for (seed = 0; seed < XQC_TEST_SEND_CTL_LOSSY_SEEDS; seed++) {
        CU_ASSERT(!xqc_test_send_ctl_lossy_transfer_stalls(seed));
    }
}

/*
 * The PTO line logs the RTT estimates and the PTO duration, all 64-bit
 * values, and the peer's max_ack_delay after them, each in full.
 */
void
xqc_test_send_ctl_pto_log(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_test_send_ctl_log_t capture = {.match = "|pto_duration:"};
    xqc_log_callbacks_t callbacks = {0};
    xqc_log_callbacks_t *log_callbacks;
    void *log_user_data;
    xqc_pkt_num_space_t pns;
    char expected[128];

    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl != NULL);

    callbacks.xqc_log_write_err = xqc_test_send_ctl_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;

    /* RTT estimates above 32 bits, no backoff */
    send_ctl->ctl_srtt = 0x100000001ULL;
    send_ctl->ctl_rttvar = 0x100000002ULL;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_pto_count = 0;
    conn->remote_settings.max_ack_delay = 25;

    xqc_send_ctl_get_pto_time_and_space(send_ctl, 0, &pns);

    /* the PTO duration is srtt + 4 * rttvar */
    snprintf(expected, sizeof(expected),
             "|srtt:%llu|rtt_var:%llu|pto_duration:%llu|",
             (unsigned long long)send_ctl->ctl_srtt,
             (unsigned long long)send_ctl->ctl_rttvar,
             (unsigned long long)(send_ctl->ctl_srtt
                                  + 4 * send_ctl->ctl_rttvar));
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
    CU_ASSERT_PTR_NOT_NULL(
        strstr(capture.line, "|pto_cnt:0|max_ack_delay:25|"));
#else
    /* the PTO line is compiled out */
    CU_ASSERT(capture.lines == 0);
#endif

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9000 14.4: the loss of a PMTU probe "SHOULD NOT trigger a congestion
 * control reaction" (also RFC 8899 3, item 7). Both tests arm the
 * persistent-congestion state, so a probe counted as a loss would also
 * collapse cwnd and reset the RTT estimator.
 */
static void
xqc_test_send_ctl_lost_packet_cc(xqc_bool_t pmtud_probe)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    CU_ASSERT_FATAL(send_ctl != NULL);
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd != NULL);
    conn->remote_settings.max_ack_delay = 25;

    xqc_test_send_ctl_arm_pc_state(send_ctl, 10000, 2000, 8000, 1);

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);
    if (pmtud_probe) {
        po->po_flag |= XQC_POF_PMTUD_PROBING;
    }

    uint64_t cwnd_before = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    uint64_t lost_before = send_ctl->ctl_lost_pkts_number;
    uint64_t detected_before = conn->detected_loss_cnt;

    xqc_send_ctl_detect_lost(send_ctl, sq, XQC_PNS_APP_DATA, 1000000);

    uint64_t cwnd_after = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);

    /* Either way the packet leaves the unacked list. */
    CU_ASSERT(xqc_list_empty(&sq->sndq_unacked_packets[XQC_PNS_APP_DATA]));

    if (pmtud_probe) {
        CU_ASSERT_EQUAL(cwnd_after, cwnd_before);
        CU_ASSERT_EQUAL(send_ctl->sampler.loss, 0);
        CU_ASSERT_EQUAL(send_ctl->ctl_lost_pkts_number, lost_before);
        CU_ASSERT_EQUAL(conn->detected_loss_cnt, detected_before);
        CU_ASSERT_EQUAL(send_ctl->ctl_srtt, 10000);
        CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, 8000);

    } else {
        CU_ASSERT(cwnd_after < cwnd_before);
        CU_ASSERT_EQUAL(send_ctl->sampler.loss, 1);
        CU_ASSERT_EQUAL(send_ctl->ctl_lost_pkts_number, lost_before + 1);
        CU_ASSERT_EQUAL(conn->detected_loss_cnt, detected_before + 1);
    }

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_send_ctl_lost_pmtud_probe_no_cc_reaction(void)
{
    xqc_test_send_ctl_lost_packet_cc(XQC_TRUE);
}


void
xqc_test_send_ctl_lost_packet_cc_reaction(void)
{
    xqc_test_send_ctl_lost_packet_cc(XQC_FALSE);
}


static xqc_bool_t
xqc_test_send_ctl_is_unacked(xqc_connection_t *conn, xqc_packet_out_t *po)
{
    xqc_list_head_t *head, *pos;

    head = &conn->conn_send_queue->sndq_unacked_packets[XQC_PNS_APP_DATA];
    xqc_list_for_each(pos, head) {
        if (xqc_list_entry(pos, xqc_packet_out_t, po_list) == po) {
            return XQC_TRUE;
        }
    }

    return XQC_FALSE;
}

/* A copy of a lost packet, sent again and still in flight. */
static xqc_packet_out_t *
xqc_test_send_ctl_sent_copy(xqc_connection_t *conn, xqc_packet_out_t *origin)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *copy = xqc_packet_out_get(sq);
    if (copy == NULL) {
        return NULL;
    }

    xqc_packet_out_copy(copy, origin);
    copy->po_flag |= XQC_POF_IN_FLIGHT;
    xqc_send_queue_insert_unacked(copy,
                                  &sq->sndq_unacked_packets[XQC_PNS_APP_DATA],
                                  sq);
    return copy;
}

/*
 * Loss detection walks the unacked packets of every path, and first asks
 * xqc_send_ctl_indirectly_ack_or_drop_po() whether a packet is done with:
 * a copy whose original was acknowledged, and a datagram that was dropped,
 * or whose original was, leave the unacked list. An acknowledged original
 * that a copy still refers to is done with too, and leaves with the copy.
 */
void
xqc_test_send_ctl_indirect_ack_or_drop_releases(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_packet_out_t *origin = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    xqc_packet_out_t *copy = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy != NULL);
    origin->po_acked = 1;

    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, origin));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, origin));
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, origin));

    xqc_packet_out_t *dgram = xqc_test_send_ctl_seed_lost_packet(conn, 3, 1);
    CU_ASSERT_FATAL(dgram != NULL);
    dgram->po_frame_types = XQC_FRAME_BIT_DATAGRAM;
    dgram->po_flag |= XQC_POF_DROPPED_DGRAM;
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, dgram));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, dgram));

    origin = xqc_test_send_ctl_seed_lost_packet(conn, 4, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_frame_types = XQC_FRAME_BIT_DATAGRAM;
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    copy = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy != NULL);
    origin->po_flag |= XQC_POF_DROPPED_DGRAM;
    CU_ASSERT(xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, copy));
    CU_ASSERT(!xqc_test_send_ctl_is_unacked(conn, origin));

    xqc_engine_destroy(conn->engine);
}

/*
 * A packet that still waits for its acknowledgment stays, and so does one
 * acknowledged through a copy on a path the connection does not have.
 */
void
xqc_test_send_ctl_indirect_ack_or_drop_keeps(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_packet_out_t *po = xqc_test_send_ctl_seed_lost_packet(conn, 1, 1);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT(!xqc_send_ctl_indirectly_ack_or_drop_po(conn, po));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, po));
    CU_ASSERT(po->po_flag & XQC_POF_IN_FLIGHT);

    xqc_packet_out_t *dgram = xqc_test_send_ctl_seed_lost_packet(conn, 2, 1);
    CU_ASSERT_FATAL(dgram != NULL);
    dgram->po_frame_types = XQC_FRAME_BIT_DATAGRAM;
    CU_ASSERT(!xqc_send_ctl_indirectly_ack_or_drop_po(conn, dgram));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, dgram));
    CU_ASSERT(dgram->po_flag & XQC_POF_IN_FLIGHT);

    xqc_packet_out_t *origin = xqc_test_send_ctl_seed_lost_packet(conn, 3, 1);
    CU_ASSERT_FATAL(origin != NULL);
    origin->po_flag &= ~XQC_POF_IN_FLIGHT;
    xqc_packet_out_t *copy = xqc_test_send_ctl_sent_copy(conn, origin);
    CU_ASSERT_FATAL(copy != NULL);
    copy->po_path_id = 7;
    origin->po_acked = 1;
    CU_ASSERT(xqc_conn_find_path_by_path_id(conn, 7) == NULL);
    CU_ASSERT(!xqc_send_ctl_indirectly_ack_or_drop_po(conn, copy));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, copy));
    CU_ASSERT(xqc_test_send_ctl_is_unacked(conn, origin));

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9002 Section 6.2.1: each PTO expiry doubles the PTO period. xquic caps
 * the backoff at 2^16, and pto_count keeps growing while no acknowledgment
 * arrives, so the period stays at the cap however many PTOs expire.
 */
static xqc_usec_t
xqc_test_pto_deadline(xqc_send_ctl_t *send_ctl, unsigned pto_count)
{
    xqc_pkt_num_space_t pns = XQC_PNS_N;

    send_ctl->ctl_pto_count = pto_count;
    xqc_usec_t t = xqc_send_ctl_get_pto_time_and_space(send_ctl, 0, &pns);
    CU_ASSERT_EQUAL(pns, XQC_PNS_APP_DATA);
    return t;
}

static xqc_connection_t *
xqc_test_pto_backoff_conn(xqc_usec_t last_sent)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    /* PTO period without backoff: 30 + max(4 * 5, 1) + 25 = 75 ms */
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->remote_settings.max_ack_delay = 25;
    conn->conn_settings.pto_backoff_factor = 2.0;
    send_ctl->ctl_srtt = 30000;
    send_ctl->ctl_rttvar = 5000;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_bytes_in_flight = 1200;
    /*
     * the connect left the ClientHello in flight in the Initial space, and
     * its PTO would come first under a clock before last_sent: isolate the
     * Application Data branch
     */
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_INIT] = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_HSK] = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 1200;
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[XQC_PNS_APP_DATA]
        = last_sent;
    return conn;
}

static void
xqc_test_pto_backoff_conn_destroy(xqc_connection_t *conn)
{
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    send_ctl->ctl_bytes_in_flight = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 0;
    send_ctl->ctl_pto_count = 0;
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_pto_backoff_doubles(void)
{
    xqc_usec_t        last_sent = 1000000000;
    xqc_connection_t *conn = xqc_test_pto_backoff_conn(last_sent);
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;

    CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, 0), last_sent + 75000);
    CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, 1), last_sent + 2 * 75000);
    CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, 16),
                    last_sent + 65536 * 75000ULL);

    xqc_test_pto_backoff_conn_destroy(conn);
}

void
xqc_test_pto_backoff_capped_after_30_ptos(void)
{
    xqc_usec_t        last_sent = 1000000000;
    xqc_connection_t *conn = xqc_test_pto_backoff_conn(last_sent);
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_usec_t        capped = last_sent + 65536 * 75000ULL;
    unsigned          counts[] = {17, 30, 31, 32, 33, 64, 1000, 0xffffffff};

    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        CU_ASSERT_EQUAL(xqc_test_pto_deadline(send_ctl, counts[i]), capped);
    }

    xqc_test_pto_backoff_conn_destroy(conn);
}

/*
 * RFC 9002 Appendix A.9: OnLossDetectionTimeout ends with
 * SetLossDetectionTimer(), which keeps a timer armed while ack-eliciting
 * packets are in flight, also when their PTO deadline has already passed.
 * The caller runs on the virtual clock (xqc_test_clock.h).
 */
static void
xqc_test_send_ctl_ld_timer_case(xqc_usec_t sent_ago, unsigned expected_pto)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_timer_t      *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_LOSS_DETECTION];

    /* PTO period: 20 + max(4 * 10, 1) + 25 = 85 ms */
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->remote_settings.max_ack_delay = 25;
    send_ctl->ctl_srtt = 20000;
    send_ctl->ctl_rttvar = 10000;
    send_ctl->ctl_first_rtt_sample_time = 1;

    xqc_packet_out_t *po = xqc_packet_out_get(sq);
    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = 1;
    po->po_path_id = send_ctl->ctl_path->path_id;
    po->po_frame_types = XQC_FRAME_BIT_PING;
    po->po_used_size = 100;
    po->po_sent_time = xqc_test_clock_now() - sent_ago;
    po->po_flag = XQC_POF_IN_FLIGHT;
    send_ctl->ctl_bytes_in_flight = 100;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 100;
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[XQC_PNS_APP_DATA]
        = po->po_sent_time;
    xqc_send_queue_insert_unacked(
        po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);

    xqc_send_ctl_set_loss_detection_timer(send_ctl);
    CU_ASSERT_FATAL(timer->timer_is_set);

    /* the PTO fires at its deadline and re-arms the timer */
    xqc_test_clock_set(xqc_max(timer->expire_time, xqc_test_clock_now()));
    xqc_timer_expire(&send_ctl->path_timer_manager, xqc_test_clock_now());
    CU_ASSERT_EQUAL(send_ctl->ctl_pto_count, expected_pto);
    CU_ASSERT(timer->timer_is_set);
    CU_ASSERT(timer->expire_time > xqc_test_clock_now());

    xqc_engine_destroy(conn->engine);
}

/* a PTO deadline ahead of now: the timer is re-armed at the doubled period */
void
xqc_test_send_ctl_pto_rearm(void)
{
    xqc_test_clock_start();
    xqc_test_send_ctl_ld_timer_case(0, 1);
    xqc_test_clock_stop();
}

/* the packet left 10 s ago: the re-armed deadline has passed too */
void
xqc_test_send_ctl_pto_rearm_past_deadline(void)
{
    xqc_test_clock_start();
    xqc_test_send_ctl_ld_timer_case(10000000, 1);
    xqc_test_clock_stop();
}
