/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_multipath_test.h"
#include <CUnit/CUnit.h>
#include <string.h>
#include "src/common/xqc_priority_q.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"

/* the highest path ID of the test connection */
#define XQC_TEST_MP_MAX_PATH_ID 1
/* the event timer that an engine sets for a connection due at once, in us */
#define XQC_TEST_MP_AT_ONCE 1
/*
 * A connection whose engine has nothing to do for this long, in us, is
 * idle: only its idle timeout, two minutes, is left. Its loss recovery
 * timers are due sooner.
 */
#define XQC_TEST_MP_IDLE_AFTER 1000000
/* the timer runs that a test pair gets to become idle */
#define XQC_TEST_MP_SETTLE_RUNS 64

#define XQC_TEST_MP_STATUS_FRAMES                                              \
    (XQC_FRAME_BIT_PATH_STANDBY | XQC_FRAME_BIT_PATH_AVAILABLE                 \
     | XQC_FRAME_BIT_PATH_FROZEN)

typedef xqc_int_t (*xqc_test_multipath_mark_pt)(xqc_engine_t    *engine,
                                                const xqc_cid_t *cid,
                                                uint64_t         path_id);

/* the calls that mark a path status */
static const xqc_test_multipath_mark_pt xqc_test_multipath_marks[] = {
    xqc_conn_mark_path_standby,
    xqc_conn_mark_path_frozen,
    xqc_conn_mark_path_available,
};

#define XQC_TEST_MP_MARKS                                                      \
    (sizeof(xqc_test_multipath_marks) / sizeof(xqc_test_multipath_marks[0]))

/* the frame types of the packets queued to send with high priority */
static xqc_frame_type_bit_t
xqc_test_multipath_queued_frames(xqc_connection_t *conn)
{
    xqc_send_queue_t    *sq = conn->conn_send_queue;
    xqc_list_head_t     *pos;
    xqc_packet_out_t    *po;
    xqc_frame_type_bit_t types = 0;

    xqc_list_for_each(pos, &sq->sndq_send_packets_high_pri)
    {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        types |= po->po_frame_types;
    }
    return types;
}

/*
 * The mark that the scheduler of the test pair makes at the end of the
 * next round of a connection, once, and what the mark returned.
 */
static xqc_connection_t          *xqc_test_mp_round_end_conn;
static xqc_test_multipath_mark_pt xqc_test_mp_round_end_mark;
static xqc_int_t                  xqc_test_mp_round_end_ret;

static void
xqc_test_multipath_mark_at_round_end(void *scheduler, xqc_connection_t *conn,
                                     xqc_scheduler_conn_event_t event,
                                     void                      *event_arg)
{
    xqc_test_multipath_mark_pt mark = xqc_test_mp_round_end_mark;

    if (event != XQC_SCHED_EVENT_CONN_ROUND_FIN
        || conn != xqc_test_mp_round_end_conn || mark == NULL)
    {
        return;
    }

    xqc_test_mp_round_end_mark = NULL;
    xqc_test_mp_round_end_ret
        = mark(conn->engine, &conn->scid_set.user_scid, XQC_INITIAL_PATH_ID);
}

/* arms the mark of the next round end of conn */
static void
xqc_test_multipath_arm_round_end(xqc_connection_t          *conn,
                                 xqc_test_multipath_mark_pt mark)
{
    xqc_test_mp_round_end_conn = conn;
    xqc_test_mp_round_end_mark = mark;
    xqc_test_mp_round_end_ret = XQC_ERROR;
}

/*
 * A client connected to a server in memory, multipath negotiated, whose
 * scheduler makes the armed mark at the end of a round. The engines run on
 * the virtual clock until xqc_test_multipath_pair_destroy().
 */
static xqc_test_pair_t *
xqc_test_multipath_pair(void)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;

    xqc_test_clock_start();
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.enable_multipath = 1;
    settings.multipath_version = XQC_MULTIPATH_10;
    settings.init_max_path_id = XQC_TEST_MP_MAX_PATH_ID;
    settings.scheduler_callback = xqc_minrtt_scheduler_cb;
    settings.scheduler_callback.xqc_scheduler_handle_conn_event
        = xqc_test_multipath_mark_at_round_end;

    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    CU_ASSERT_FATAL(pair->client.conn->enable_multipath == XQC_CONN_MP_ENABLED
                    && pair->server.conn->enable_multipath
                           == XQC_CONN_MP_ENABLED);
    return pair;
}

static void
xqc_test_multipath_pair_destroy(xqc_test_pair_t *pair)
{
    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * Runs the engines of the pair when their timers go off, and moves their
 * datagrams, until neither has anything to do before XQC_TEST_MP_IDLE_AFTER:
 * the handshake is over and its packets are acknowledged.
 */
static void
xqc_test_multipath_settle(xqc_test_pair_t *pair)
{
    xqc_usec_t next;
    int        run;

    for (run = 0; run < XQC_TEST_MP_SETTLE_RUNS; run++) {
        next = xqc_min(pair->client.wake_after, pair->server.wake_after);
        if (next >= XQC_TEST_MP_IDLE_AFTER) {
            return;
        }

        xqc_test_clock_advance(next);
        xqc_engine_main_logic(pair->client.engine);
        xqc_engine_main_logic(pair->server.engine);
        xqc_test_pair_exchange(pair);
    }

    CU_FAIL("the test pair did not become idle");
}

/*
 * The application marks a path status on an idle connection, outside of
 * the engine: the call sends the status frame, and the engine then waits
 * for the loss recovery of its packet, not for the idle timeout that the
 * connection waited for before. Lost, the frame is sent again when the
 * client's event timer goes off, and the server applies the status. A mark
 * that arrives applies at once.
 */
void
xqc_test_multipath_mark_idle_conn_sent(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *conn;
    xqc_path_ctx_t   *server_path;
    xqc_usec_t        lost_at;

    pair = xqc_test_multipath_pair();
    conn = pair->client.conn;
    server_path = pair->server.conn->conn_initial_path;
    xqc_test_multipath_settle(pair);

    CU_ASSERT(xqc_conn_mark_path_standby(pair->client.engine,
                                         &conn->scid_set.user_scid,
                                         XQC_INITIAL_PATH_ID)
              == XQC_OK);
    CU_ASSERT(pair->client.out_cnt > 0);

    /* the datagrams of the call are lost */
    pair->client.out_cnt = 0;
    lost_at = xqc_test_clock_now();
    while (server_path->app_path_status != XQC_APP_PATH_STATUS_STANDBY
           && xqc_test_clock_now() - lost_at + pair->client.wake_after
                  < XQC_TEST_MP_IDLE_AFTER)
    {
        xqc_test_clock_advance(pair->client.wake_after);
        xqc_engine_main_logic(pair->client.engine);
        xqc_test_pair_exchange(pair);
    }
    CU_ASSERT(server_path->app_path_status == XQC_APP_PATH_STATUS_STANDBY);

    CU_ASSERT(xqc_conn_mark_path_available(pair->client.engine,
                                           &conn->scid_set.user_scid,
                                           XQC_INITIAL_PATH_ID)
              == XQC_OK);
    CU_ASSERT(pair->client.out_cnt > 0);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT(server_path->app_path_status == XQC_APP_PATH_STATUS_AVAILABLE);

    xqc_test_multipath_pair_destroy(pair);
}

/*
 * A refused mark sends nothing and leaves the status: the only active path
 * cannot be frozen, and a closing connection sends no status. The server
 * gets the CONNECTION_CLOSE alone.
 */
void
xqc_test_multipath_mark_refused_not_sent(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *conn;
    const xqc_cid_t  *cid;
    size_t            i;

    pair = xqc_test_multipath_pair();
    conn = pair->client.conn;
    cid = &conn->scid_set.user_scid;
    xqc_test_multipath_settle(pair);

    CU_ASSERT(
        xqc_conn_mark_path_frozen(pair->client.engine, cid, XQC_INITIAL_PATH_ID)
        == -XQC_EMP_NO_ACTIVE_PATH);
    CU_ASSERT(pair->client.out_cnt == 0);

    CU_ASSERT(xqc_conn_close(pair->client.engine, cid) == XQC_OK);
    for (i = 0; i < XQC_TEST_MP_MARKS; i++) {
        CU_ASSERT(xqc_test_multipath_marks[i](pair->client.engine, cid,
                                              XQC_INITIAL_PATH_ID)
                  == -XQC_CLOSING);
    }
    CU_ASSERT(pair->client.out_cnt == 0);
    CU_ASSERT(conn->conn_initial_path->app_path_status
              == XQC_APP_PATH_STATUS_AVAILABLE);
    CU_ASSERT(
        (xqc_test_multipath_queued_frames(conn) & XQC_TEST_MP_STATUS_FRAMES)
        == 0);

    /* the event timer goes off: the engine sends the CONNECTION_CLOSE */
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT(pair->client.out_cnt > 0);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT(pair->server.conn->conn_state >= XQC_CONN_STATE_DRAINING);
    CU_ASSERT(pair->server.conn->conn_initial_path->app_path_status
              == XQC_APP_PATH_STATUS_AVAILABLE);

    xqc_test_multipath_pair_destroy(pair);
}

/*
 * A path status that the application marks from the scheduler at the end
 * of a round comes after the round scheduled its packets. The engine sets
 * its event timer to go off at once, for another pass that sends the
 * status frame: the server applies the status, with no packet from it and
 * no timer of the connection. Before, the frame waited for the next one.
 */
void
xqc_test_multipath_mark_at_round_end_sent(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;

    xqc_test_multipath_arm_round_end(conn, xqc_conn_mark_path_standby);
    CU_ASSERT(
        xqc_conn_continue_send(pair->client.engine, &conn->scid_set.user_scid)
        == XQC_OK);
    CU_ASSERT(xqc_test_mp_round_end_mark == NULL);
    CU_ASSERT(xqc_test_mp_round_end_ret == XQC_OK);
    CU_ASSERT(pair->client.wake_after == XQC_TEST_MP_AT_ONCE);

    /* the event timer goes off */
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT(pair->server.conn->conn_initial_path->app_path_status
              == XQC_APP_PATH_STATUS_STANDBY);

    xqc_test_multipath_pair_destroy(pair);
}

/*
 * Marking at the end of a round the status that the path has already sends
 * nothing and asks for no other pass, so that a scheduler marking at each
 * round end does not keep the engine running.
 */
void
xqc_test_multipath_mark_at_round_end_unchanged(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;

    CU_ASSERT(conn->conn_initial_path->app_path_status
              == XQC_APP_PATH_STATUS_AVAILABLE);
    xqc_test_multipath_arm_round_end(conn, xqc_conn_mark_path_available);
    CU_ASSERT(
        xqc_conn_continue_send(pair->client.engine, &conn->scid_set.user_scid)
        == XQC_OK);
    CU_ASSERT(xqc_test_mp_round_end_mark == NULL);
    CU_ASSERT(xqc_test_mp_round_end_ret == XQC_OK);
    CU_ASSERT(
        (xqc_test_multipath_queued_frames(conn) & XQC_TEST_MP_STATUS_FRAMES)
        == 0);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_NEED_RUN));

    xqc_test_multipath_pair_destroy(pair);
}

static int       xqc_test_mp_closes;
static xqc_int_t xqc_test_mp_close_rets[XQC_TEST_MP_MARKS];

/* the application marks each status of path 0 when its connection closes */
static void
xqc_test_multipath_mark_on_close(xqc_test_endpoint_t *ep)
{
    xqc_connection_t *conn = ep->conn;
    size_t            i;

    xqc_test_mp_closes++;
    for (i = 0; i < XQC_TEST_MP_MARKS; i++) {
        xqc_test_mp_close_rets[i] = xqc_test_multipath_marks[i](
            conn->engine, &conn->scid_set.user_scid, XQC_INITIAL_PATH_ID);
    }
}

/*
 * xqc_engine_destroy() takes each connection out of its queues and destroys
 * it, open or not, and the application learns of it while the connection
 * ID still finds the connection. A path status that it marks then is
 * refused: the connection is closed already. Neither engine queue takes
 * the connection back, which the engine would keep once it is freed, and
 * nothing is sent from it.
 */
void
xqc_test_multipath_mark_in_destroy_refused(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_engine_t     *engine = pair->client.engine;
    xqc_connection_t *conn = pair->client.conn;
    size_t            i;

    CU_ASSERT(conn->conn_state < XQC_CONN_STATE_CLOSING);
    CU_ASSERT_FATAL(conn->conn_flag & XQC_CONN_FLAG_WAIT_WAKEUP);
    xqc_test_mp_closes = 0;
    pair->client.on_close = xqc_test_multipath_mark_on_close;
    pair->client.out_cnt = 0;

    /* as xqc_engine_destroy() destroys a connection of its wakeup queue */
    xqc_engine_remove_wakeup_queue(engine, conn);
    xqc_conn_destroy(conn);

    CU_ASSERT(xqc_test_mp_closes == 1);
    for (i = 0; i < XQC_TEST_MP_MARKS; i++) {
        CU_ASSERT(xqc_test_mp_close_rets[i] == -XQC_CLOSING);
    }
    CU_ASSERT(pair->client.out_cnt == 0);
    CU_ASSERT_FATAL(xqc_pq_empty(engine->conns_active_pq));
    CU_ASSERT_FATAL(xqc_pq_empty(engine->conns_wait_wakeup_pq));

    xqc_test_multipath_pair_destroy(pair);
}
