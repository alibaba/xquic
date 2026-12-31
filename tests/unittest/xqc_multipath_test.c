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
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_reinjection.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_stream.h"
#include "xqc_common_test.h"
#include "xqc_random_test.h"
#include "xqc_test_clock.h"

/* the highest path ID of the test connection */
#define XQC_TEST_MP_MAX_PATH_ID 1
/* the active_connection_id_limit of the connection IDs of path 1 */
#define XQC_TEST_MP_CID_LIMIT 8
/* when an idle connection is due: its idle timeout, far away */
#define XQC_TEST_MP_IDLE_WAKEUP ((xqc_usec_t)1 << 62)
/* the engine queues a connection can be in */
#define XQC_TEST_MP_QUEUES (XQC_CONN_FLAG_TICKING | XQC_CONN_FLAG_WAIT_WAKEUP)
/* the event timer that an engine sets for a connection due at once, in us */
#define XQC_TEST_MP_AT_ONCE 1

#define XQC_TEST_MP_STATUS_FRAMES                                              \
    (XQC_FRAME_BIT_PATH_STANDBY | XQC_FRAME_BIT_PATH_AVAILABLE                 \
     | XQC_FRAME_BIT_PATH_FROZEN)

typedef xqc_int_t (*xqc_test_multipath_mark_pt)(xqc_engine_t    *engine,
                                                const xqc_cid_t *cid,
                                                uint64_t         path_id);

typedef struct xqc_test_multipath_mark_s {
    xqc_test_multipath_mark_pt mark;
    xqc_app_path_status_t      status;
    xqc_frame_type_bit_t       frame;
} xqc_test_multipath_mark_t;

static const xqc_test_multipath_mark_t xqc_test_multipath_marks[] = {
    {xqc_conn_mark_path_standby, XQC_APP_PATH_STATUS_STANDBY,
     XQC_FRAME_BIT_PATH_STANDBY},
    {xqc_conn_mark_path_frozen, XQC_APP_PATH_STATUS_FROZEN,
     XQC_FRAME_BIT_PATH_FROZEN},
    {xqc_conn_mark_path_available, XQC_APP_PATH_STATUS_AVAILABLE,
     XQC_FRAME_BIT_PATH_AVAILABLE},
};

#define XQC_TEST_MP_MARKS                                                      \
    (sizeof(xqc_test_multipath_marks) / sizeof(xqc_test_multipath_marks[0]))

/* a client connection with multipath, whose only path is its initial one */
static xqc_connection_t *
xqc_test_multipath_conn(void)
{
    xqc_connection_t *conn = test_engine_connect();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->enable_multipath = XQC_CONN_MP_ENABLED;
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->local_max_path_id = XQC_TEST_MP_MAX_PATH_ID;
    conn->remote_max_path_id = XQC_TEST_MP_MAX_PATH_ID;
    conn->curr_max_path_id = XQC_TEST_MP_MAX_PATH_ID;
    CU_ASSERT_FATAL(conn->active_path_count == 1);
    return conn;
}

/* path 1, validated: the connection has two active paths */
static xqc_path_ctx_t *
xqc_test_multipath_add_path(xqc_connection_t *conn)
{
    xqc_cid_t       ours, peers;
    xqc_path_ctx_t *path;

    CU_ASSERT_FATAL(xqc_conn_add_path_cid_sets(conn, 1, XQC_TEST_MP_MAX_PATH_ID)
                    == XQC_OK);
    xqc_memzero(&ours, sizeof(ours));
    xqc_memzero(&peers, sizeof(peers));
    ours.cid_len = XQC_DEFAULT_CID_LEN;
    peers.cid_len = XQC_DEFAULT_CID_LEN;
    memset(ours.cid_buf, 0x51, XQC_DEFAULT_CID_LEN);
    memset(peers.cid_buf, 0x61, XQC_DEFAULT_CID_LEN);
    CU_ASSERT_FATAL(xqc_cid_set_insert_cid(&conn->scid_set, &ours,
                                           XQC_CID_UNUSED,
                                           XQC_TEST_MP_CID_LIMIT, 1)
                    == XQC_OK);
    CU_ASSERT_FATAL(xqc_cid_set_insert_cid(&conn->dcid_set, &peers,
                                           XQC_CID_UNUSED,
                                           XQC_TEST_MP_CID_LIMIT, 1)
                    == XQC_OK);

    path = xqc_conn_create_path_inner(conn, NULL, NULL,
                                      XQC_APP_PATH_STATUS_AVAILABLE, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    xqc_path_validate(path);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_ACTIVE);
    CU_ASSERT_FATAL(conn->active_path_count == 2);
    return path;
}

/* an idle connection: in the engine's wakeup queue, due far away */
static void
xqc_test_multipath_conn_idle(xqc_connection_t *conn)
{
    xqc_engine_remove_active_queue(conn->engine, conn);
    xqc_engine_remove_wakeup_queue(conn->engine, conn);
    conn->next_tick_time = XQC_TEST_MP_IDLE_WAKEUP;
    CU_ASSERT_FATAL(xqc_engine_add_wakeup_queue(conn->engine, conn) == XQC_OK);
}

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

/* a refused mark left the path's status, the send queue and the engine */
static void
xqc_test_multipath_check_unchanged(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_frame_type_bit_t frames = xqc_test_multipath_queued_frames(conn);

    CU_ASSERT(path->app_path_status == XQC_APP_PATH_STATUS_AVAILABLE);
    CU_ASSERT((frames & XQC_TEST_MP_STATUS_FRAMES) == 0);
    CU_ASSERT((conn->conn_flag & XQC_TEST_MP_QUEUES)
              == XQC_CONN_FLAG_WAIT_WAKEUP);
}

/*
 * Marking the status of an active path queues its status frame and moves
 * the connection from the wakeup queue to the active queue, as closing a
 * path does for its PATH_ABANDON. Otherwise the frame waits for the next
 * packet or timer, and an idle connection may have neither before its
 * idle timeout. The engine runs here, as when the application marks from
 * one of its callbacks, so that the connection stays in the active queue
 * for the running engine; outside a run, the call processes it at once.
 */
void
xqc_test_multipath_mark_path_wakes_conn(void)
{
    xqc_connection_t    *conn = xqc_test_multipath_conn();
    xqc_engine_t        *engine = conn->engine;
    const xqc_cid_t     *cid = &conn->scid_set.user_scid;
    xqc_path_ctx_t      *path = xqc_test_multipath_add_path(conn);
    xqc_frame_type_bit_t frames;
    size_t               i;

    engine->eng_flag |= XQC_ENG_FLAG_RUNNING;
    for (i = 0; i < XQC_TEST_MP_MARKS; i++) {
        const xqc_test_multipath_mark_t *m = &xqc_test_multipath_marks[i];

        xqc_test_multipath_conn_idle(conn);
        CU_ASSERT(m->mark(engine, cid, path->path_id) == XQC_OK);
        frames = xqc_test_multipath_queued_frames(conn);
        CU_ASSERT(path->app_path_status == m->status);
        CU_ASSERT((frames & m->frame) != 0);
        CU_ASSERT((conn->conn_flag & XQC_TEST_MP_QUEUES)
                  == XQC_CONN_FLAG_TICKING);
    }
    engine->eng_flag &= ~XQC_ENG_FLAG_RUNNING;

    xqc_engine_destroy(engine);
}

/*
 * A refused mark queues no status frame and leaves the connection waiting.
 * The only active path cannot be frozen, and a closing connection sends no
 * status: queuing it again could leave a connection in its destruction in
 * the engine's queues.
 */
void
xqc_test_multipath_mark_path_refused_no_wakeup(void)
{
    xqc_connection_t *conn = xqc_test_multipath_conn();
    xqc_engine_t     *engine = conn->engine;
    const xqc_cid_t  *cid = &conn->scid_set.user_scid;
    xqc_path_ctx_t   *path = conn->conn_initial_path;
    xqc_int_t         ret;
    size_t            i;

    engine->eng_flag |= XQC_ENG_FLAG_RUNNING;
    xqc_test_multipath_conn_idle(conn);

    ret = xqc_conn_mark_path_frozen(engine, cid, path->path_id);
    CU_ASSERT(ret == -XQC_EMP_NO_ACTIVE_PATH);
    xqc_test_multipath_check_unchanged(conn, path);

    conn->conn_state = XQC_CONN_STATE_CLOSING;
    for (i = 0; i < XQC_TEST_MP_MARKS; i++) {
        ret = xqc_test_multipath_marks[i].mark(engine, cid, path->path_id);
        CU_ASSERT(ret == -XQC_CLOSING);
        xqc_test_multipath_check_unchanged(conn, path);
    }
    engine->eng_flag &= ~XQC_ENG_FLAG_RUNNING;

    xqc_engine_destroy(engine);
}

/*
 * The mark that the scheduler of the test pair makes on a path at the end
 * of the next round of a connection, once, and what the mark returned.
 */
static xqc_connection_t          *xqc_test_mp_round_end_conn;
static xqc_test_multipath_mark_pt xqc_test_mp_round_end_mark;
static uint64_t                   xqc_test_mp_round_end_path_id;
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
    xqc_test_mp_round_end_ret = mark(conn->engine, &conn->scid_set.user_scid,
                                     xqc_test_mp_round_end_path_id);
}

/* arms the mark of path_id at the next round end of conn */
static void
xqc_test_multipath_arm_round_end_on_path(xqc_connection_t          *conn,
                                         xqc_test_multipath_mark_pt mark,
                                         uint64_t                   path_id)
{
    xqc_test_mp_round_end_conn = conn;
    xqc_test_mp_round_end_mark = mark;
    xqc_test_mp_round_end_path_id = path_id;
    xqc_test_mp_round_end_ret = XQC_ERROR;
}

/* arms the mark of path 0 at the next round end of conn */
static void
xqc_test_multipath_arm_round_end(xqc_connection_t          *conn,
                                 xqc_test_multipath_mark_pt mark)
{
    xqc_test_multipath_arm_round_end_on_path(conn, mark, XQC_INITIAL_PATH_ID);
}

/*
 * A client connected to a server in memory, multipath negotiated, whose
 * scheduler makes the armed mark at the end of a round.
 */
static xqc_test_pair_t *
xqc_test_multipath_pair(void)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.enable_multipath = 1;
    settings.multipath_version = XQC_MULTIPATH_10;
    settings.init_max_path_id = XQC_TEST_MP_MAX_PATH_ID;
    /* no acknowledgment waits for a timer: those of the pair never fire */
    settings.ack_frequency = 1;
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

    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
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

    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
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
        xqc_test_mp_close_rets[i] = xqc_test_multipath_marks[i].mark(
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

    xqc_test_pair_destroy(pair);
}

/*
 * Path 1 of the test pair, which the client creates and both sides
 * validate: the client has two active paths.
 */
static uint64_t
xqc_test_multipath_pair_add_path(xqc_test_pair_t *pair)
{
    xqc_connection_t *conn = pair->client.conn;
    xqc_path_ctx_t   *path;
    uint64_t          path_id;

    CU_ASSERT_FATAL(xqc_conn_create_path(pair->client.engine,
                                         &conn->scid_set.user_scid, &path_id,
                                         XQC_APP_PATH_STATUS_AVAILABLE)
                    == XQC_OK);
    path = xqc_conn_find_path_by_path_id(conn, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT(path->path_state == XQC_PATH_STATE_VALIDATING);
    CU_ASSERT(xqc_test_multipath_queued_frames(conn)
              & XQC_FRAME_BIT_PATH_CHALLENGE);

    /* the event timer that the call sets goes off: PATH_CHALLENGE leaves */
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_pair_exchange(pair);

    path = xqc_conn_find_path_by_path_id(conn, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_ACTIVE);
    CU_ASSERT_FATAL(conn->active_path_count == 2);
    path = xqc_conn_find_path_by_path_id(pair->server.conn, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_ACTIVE);
    return path_id;
}

#ifdef XQC_ENABLE_EVENT_LOG
typedef struct {
    unsigned int updates;
    unsigned int abandoned;
    unsigned int created;
    unsigned int acked;
    unsigned int ranges;
    unsigned int lost;
    unsigned int retransmit;
    unsigned int resent;
    char         frame[XQC_MAX_LOG_LEN];
} xqc_test_path_events_t;

static void
xqc_test_path_event(qlog_event_importance_t importance, const void *buf,
                    size_t size, void *user_data)
{
    xqc_test_path_events_t *events = user_data;
    char                    line[XQC_MAX_LOG_LEN];

    if (size >= sizeof(line)) {
        return;
    }
    memcpy(line, buf, size);
    line[size] = '\0';
    if (strstr(line, "[mp_frame]")) {
        CU_ASSERT(importance == EVENT_IMPORTANCE_EXTRA);
        CU_ASSERT_PTR_NULL(strstr(line, "sr_token"));
        memcpy(events->frame, line, size + 1);
        events->ranges += strstr(line, "|op:range|") != NULL;
        events->retransmit += strstr(line, "|retransmit:1|") != NULL;
    } else if (strstr(line, "[packet_lost]") && strstr(line, "|pkt_num:21|")) {
        CU_ASSERT_PTR_NOT_NULL(strstr(line, "|event_path_id:1|"));
        CU_ASSERT_PTR_NULL(strstr(line, "|mp_frame_id:"));
        events->lost++;
    } else if (strstr(line, "[packet_sent]") && strstr(line, "|pkt_num:46|")) {
        CU_ASSERT_PTR_NOT_NULL(strstr(line, "|event_path_id:0|"));
        CU_ASSERT_PTR_NOT_NULL(strstr(line, "|mp_frame_id:"));
        events->resent++;
    } else if (strstr(line, "[packets_acked]") && strstr(line, "|pkt_num:37|"))
    {
        CU_ASSERT_PTR_NOT_NULL(strstr(line, "|event_path_id:1|"));
        events->acked++;
    } else if (strstr(line, "[path_status_updated]")) {
        events->updates++;
    } else if (strstr(line, "[path_abandoned]")) {
        events->abandoned++;
    } else if (strstr(line, "[path_created]")) {
        events->created++;
    }
}

static void
xqc_test_capture_path_events(xqc_log_t *log, xqc_test_path_events_t *events)
{
    static xqc_log_callbacks_t callbacks
        = {.xqc_qlog_event_write = xqc_test_path_event};

    memset(events, 0, sizeof(*events));
    log->log_callbacks = &callbacks;
    log->user_data = events;
    log->log_level_name = 1;
}

static void
xqc_test_cross_path_ack(xqc_connection_t *conn, uint64_t path_id,
                        xqc_test_path_events_t *events)
{
    xqc_send_queue_t *queue = conn->conn_send_queue;
    xqc_path_ctx_t   *path = xqc_conn_find_path_by_path_id(conn, path_id);
    xqc_pn_ctl_t     *pn_ctl = xqc_get_pn_ctl(conn, path);
    xqc_ack_info_t    ack = {0};
    xqc_usec_t        now = xqc_monotonic_timestamp();

    for (uint64_t id = 0; id <= 1; ++id) {
        xqc_packet_out_t *po = xqc_packet_out_get(queue);
        CU_ASSERT_PTR_NOT_NULL_FATAL(po);
        po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
        po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
        po->po_pkt.pkt_num = 37;
        po->po_path_id = id;
        po->po_sent_time = now;
        po->po_flag = XQC_POF_IN_FLIGHT;
        po->po_frame_types = XQC_FRAME_BIT_PING;
        xqc_send_queue_insert_unacked(
            po, &queue->sndq_unacked_packets[XQC_PNS_APP_DATA], queue);
    }
    pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 37;
    ack.pns = XQC_PNS_APP_DATA;
    ack.n_ranges = 1;
    ack.ranges[0].low = 37;
    ack.ranges[0].high = 37;
    ack.largest_acked = 37;
    for (int i = 0; i < 2; ++i) {
        CU_ASSERT(xqc_send_ctl_on_ack_received(path->path_send_ctl, pn_ctl,
                                               queue, &ack, now + 1000,
                                               XQC_FALSE)
                  == XQC_OK);
    }
    CU_ASSERT(events->acked == 1);
}

void
xqc_test_multipath_qlog_frames(void)
{
    xqc_test_pair_t       *pair = xqc_test_multipath_pair();
    xqc_connection_t      *conn = pair->client.conn;
    xqc_test_path_events_t events;
    xqc_packet_out_t      *po = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    xqc_packet_in_t        pi = {0};
    xqc_recv_record_t      ranges = {0};
    xqc_ack_info_t         ack = {0};
    uint64_t               path_id, largest;
    int                    gap;
    ssize_t                len;

    CU_ASSERT_PTR_NOT_NULL_FATAL(po);
    po->po_pkt.pkt_type = pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    xqc_test_capture_path_events(conn->log, &events);
    conn->remote_settings.ack_delay_exponent = 3;
    xqc_init_list_head(&ranges.list_head);
    xqc_recv_record_add(&ranges, 11);

    /* The same ACK on path 0 names path 1. The wire delay loses 7 us. */
    for (int i = 0; i < 2; ++i) {
        if (i) {
            for (int pn = 5; pn <= 7; ++pn) {
                xqc_recv_record_add(&ranges, pn);
            }
        }
        len = xqc_gen_ack_mp_frame(conn, 1, po, 2007, 3, &ranges, 1000, &gap,
                                   &largest);
        CU_ASSERT_FATAL(len > 0);
        CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|ack_delay_us:1000|"));
        CU_ASSERT_PTR_NOT_NULL(
            strstr(events.frame, i ? "|range_count:2|" : "|range_count:1|"));
        pi.pos = po->po_buf;
        pi.last = pi.pos + len;
        CU_ASSERT(xqc_parse_ack_mp_frame(&pi, conn, &path_id, &ack) == XQC_OK);
        CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|event_path_id:0|"));
        CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|frame_path_id:1|"));
        CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|ack_delay_us:1000|"));
    }
    CU_ASSERT(events.ranges == 6);
    xqc_recv_record_destroy(&ranges);
    uint64_t tail = pi.pi_qlog_frame;
    pi.pos = po->po_buf;
    pi.last--;
    CU_ASSERT(xqc_parse_ack_mp_frame(&pi, conn, &path_id, &ack) != XQC_OK);
    CU_ASSERT(pi.pi_qlog_frame == tail);
    xqc_packet_in_init(&pi, po->po_buf, len, NULL, 0, 0);
    CU_ASSERT(pi.pi_qlog_frame == 0);

    uint64_t max_seq = (1ULL << 62) - 1;
    CU_ASSERT(xqc_gen_path_status_frame(conn, po, 1, max_seq,
                                        XQC_APP_PATH_STATUS_STANDBY)
              > 0);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(events.frame, "|sequence_number:4611686018427387903|"));
    tail = po->po_qlog_frame;
    CU_ASSERT(
        xqc_gen_path_status_frame(conn, po, 1, 0, XQC_APP_PATH_STATUS_FROZEN)
        > 0);
    CU_ASSERT(po->po_qlog_frame == tail);
    CU_ASSERT(
        xqc_gen_path_status_frame(conn, po, 1, 1, XQC_APP_PATH_STATUS_AVAILABLE)
        > 0);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(events.frame, "|frame_type:path_status_available|"));
    CU_ASSERT(xqc_gen_path_abandon_frame(conn, po, 1, 62) > 0);
    CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|error_code:62|"));
    for (uint64_t id = 0; id < 2; ++id) {
        CU_ASSERT(xqc_write_mp_retire_conn_id_frame_to_packet(conn, 3, id)
                  == XQC_OK);
        CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, id ? "|frame_path_id:1|"
                                                       : "|frame_path_id:0|"));
        CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|sequence_number:3|"));
    }
    CU_ASSERT(xqc_write_max_path_id_to_packet(conn, 9) == XQC_OK);
    CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|maximum:9|"));

    /* Reusing a packet must never link it back to its old frames. */
    xqc_send_queue_t *queue = conn->conn_send_queue;
    xqc_list_add(&po->po_list, &queue->sndq_free_packets);
    queue->sndq_packets_free++;
    xqc_packet_out_t *reused = xqc_packet_out_get(queue);
    CU_ASSERT_PTR_EQUAL_FATAL(reused, po);
    CU_ASSERT(reused->po_qlog_frame == 0);
    xqc_packet_out_destroy(reused);
    xqc_test_pair_destroy(pair);
}

void
xqc_test_multipath_qlog_loss(void)
{
    xqc_test_pair_t       *pair = xqc_test_multipath_pair();
    xqc_connection_t      *conn = pair->client.conn;
    xqc_send_queue_t      *queue = conn->conn_send_queue;
    xqc_test_path_events_t events;
    xqc_stream_t           stream = {.stream_conn = conn, .stream_id = 4};
    size_t                 written;
    xqc_usec_t             now = xqc_monotonic_timestamp();
    uint64_t               id = xqc_test_multipath_pair_add_path(pair);
    xqc_path_ctx_t        *path = xqc_conn_find_path_by_path_id(conn, id);
    xqc_send_ctl_t        *ctl = path->path_send_ctl;

    xqc_test_capture_path_events(conn->log, &events);
    CU_ASSERT_FATAL(xqc_write_stream_frame_to_packet(
                        conn, &stream, XQC_PTYPE_SHORT_HEADER, 1,
                        (const unsigned char *)"xyz", 3, &written)
                    == XQC_OK);
    xqc_packet_out_t *po = xqc_list_entry(queue->sndq_send_packets.prev,
                                          xqc_packet_out_t, po_list);
    CU_ASSERT_FATAL(po->po_qlog_frame != 0);
    CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|frame_type:stream|"));
    CU_ASSERT_PTR_NULL(strstr(events.frame, "xyz"));
    xqc_pn_ctl_t *pn = xqc_get_pn_ctl(conn, path);
    xqc_recv_record_add(&pn->ctl_recv_record[XQC_PNS_APP_DATA], 37);
    CU_ASSERT_FATAL(
        xqc_write_ack_mp_to_one_packet(conn, path, po, XQC_PNS_APP_DATA)
        == XQC_OK);
    CU_ASSERT(po->po_frame_types & XQC_FRAME_BIT_ACK_MP);
    xqc_send_queue_remove_send(&po->po_list);
    po->po_pkt.pkt_num = 21;
    po->po_sent_time = now;
    po->po_flag |= XQC_POF_IN_FLIGHT;
    xqc_send_queue_insert_unacked(
        po, &queue->sndq_unacked_packets[XQC_PNS_APP_DATA], queue);
    ctl->ctl_largest_acked[XQC_PNS_APP_DATA] = 30;
    ctl->ctl_bytes_in_flight += po->po_used_size;
    xqc_send_ctl_detect_lost(ctl, queue, XQC_PNS_APP_DATA, now);
    CU_ASSERT_FATAL(events.lost == 1 && events.retransmit == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|event_path_id:1|"));
    CU_ASSERT_FATAL(!xqc_list_empty(&queue->sndq_lost_packets));
    xqc_packet_out_t *copy = xqc_list_entry(queue->sndq_lost_packets.prev,
                                            xqc_packet_out_t, po_list);
    CU_ASSERT(copy->po_qlog_frame != po->po_qlog_frame);
    CU_ASSERT(copy->po_used_size == po->po_ack_offset);
    CU_ASSERT(copy->po_frame_types == XQC_FRAME_BIT_STREAM);
    copy->po_pkt.pkt_num = 46;
    xqc_log_event(conn->log, TRA_PACKET_SENT, conn, copy,
                  conn->conn_initial_path, now, copy->po_used_size, XQC_FALSE);
    CU_ASSERT(events.resent == 1);
    xqc_send_queue_copy_to_probe(po, queue, conn->conn_initial_path);
    CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|retransmit:0|"));
    CU_ASSERT(xqc_conn_try_reinject_packet(conn, po) == XQC_OK);
    CU_ASSERT_PTR_NOT_NULL(strstr(events.frame, "|retransmit:0|"));
    CU_ASSERT(events.retransmit == 1);
    xqc_list_splice_tail_init(
        &conn->conn_initial_path->path_reinj_tmp_buf,
        &conn->conn_initial_path->path_schedule_buf[XQC_SEND_TYPE_NORMAL]);
    xqc_test_pair_destroy(pair);
}

void
xqc_test_multipath_path_events(void)
{
    xqc_test_pair_t       *pair = xqc_test_multipath_pair();
    xqc_connection_t      *conn = pair->client.conn;
    xqc_connection_t      *peer = pair->server.conn;
    xqc_test_path_events_t local, remote;
    unsigned char          buf[64];
    xqc_packet_out_t       out = {.po_buf = buf, .po_buf_size = sizeof(buf)};
    xqc_packet_in_t        in = {0};
    const uint64_t         seq[] = {1, 1, 3, 2, 4};
    ssize_t                len;

    CU_ASSERT(conn->log->mp_ready && peer->log->mp_ready);
    CU_ASSERT(conn->conn_initial_path->qlog_created);
    CU_ASSERT(peer->conn_initial_path->qlog_created);
    xqc_test_capture_path_events(conn->log, &local);
    xqc_test_capture_path_events(peer->log, &remote);

    /* An encoding failure rolls back the preference without announcing it. */
    conn->conn_settings.multipath_version = XQC_ERR_MULTIPATH_VERSION;
    CU_ASSERT(xqc_conn_mark_path_standby(pair->client.engine,
                                         &conn->scid_set.user_scid, 0)
              != XQC_OK);
    CU_ASSERT(conn->conn_initial_path->app_path_status
              == XQC_APP_PATH_STATUS_AVAILABLE);
    CU_ASSERT(local.updates == 0);
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;

    /* A repeated preference advances the sequence but emits no update. */
    for (size_t i = 0; i < sizeof(seq) / sizeof(seq[0]); ++i) {
        len = xqc_gen_path_status_frame(conn, &out, 0, seq[i],
                                        i < 3 ? XQC_APP_PATH_STATUS_STANDBY
                                              : XQC_APP_PATH_STATUS_AVAILABLE);
        CU_ASSERT_FATAL(len > 0);
        in.pos = buf;
        in.last = buf + len;
        CU_ASSERT(xqc_process_path_status_frame(peer, &in) == XQC_OK);
        CU_ASSERT(remote.updates == (i == 4 ? 2 : 1));
    }

    /* Abandon a reserved ID without ever creating the path. */
    len = xqc_gen_path_abandon_frame(conn, &out, 1, 62);
    CU_ASSERT_FATAL(len > 0);
    for (int i = 0; i < 2; ++i) {
        in.pos = buf;
        in.last = buf + len;
        CU_ASSERT(xqc_process_path_abandon_frame(peer, &in) == XQC_OK);
    }
    CU_ASSERT(remote.abandoned == 1 && remote.created == 0);
    xqc_test_pair_destroy(pair);

    pair = xqc_test_multipath_pair();
    conn = pair->client.conn;
    peer = pair->server.conn;
    xqc_test_capture_path_events(conn->log, &local);
    xqc_test_capture_path_events(peer->log, &remote);

    uint64_t path_id;
    CU_ASSERT_FATAL(xqc_conn_create_path(pair->client.engine,
                                         &conn->scid_set.user_scid, &path_id,
                                         XQC_APP_PATH_STATUS_STANDBY)
                    == XQC_OK);
    CU_ASSERT(local.created == 1 && local.updates == 1);
    CU_ASSERT(remote.created == 0);
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_pair_exchange(pair);
    CU_ASSERT(remote.created == 1 && remote.updates == 1);
    xqc_test_cross_path_ack(conn, path_id, &local);
    CU_ASSERT_FATAL(xqc_conn_close_path(pair->client.engine,
                                        &conn->scid_set.user_scid, path_id)
                    == XQC_OK);
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_pair_exchange(pair);
    CU_ASSERT(local.abandoned == 1 && remote.abandoned == 1);
    xqc_test_pair_destroy(pair);
}
#endif

static void
xqc_test_multipath_unexpected_removal(const xqc_cid_t *scid, uint64_t path_id,
                                      void *user_data)
{
    CU_FAIL("path removal during path creation");
}

/*
 * A local failure before PATH_CHALLENGE leaves the only spare path ID
 * unused. Once validation starts, draft-ietf-quic-multipath-10 Section 3.1
 * consumes the ID even if validation fails.
 */
void
xqc_test_multipath_challenge_retry(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;
    uint64_t          path_id = 99;
    uint64_t          available;
    int64_t           scids, dcids;
    xqc_int_t         ret;

    CU_ASSERT_FATAL(xqc_conn_get_available_path_id(conn, &available) == XQC_OK);
    CU_ASSERT_FATAL(available == 1);
    scids = xqc_cid_set_get_unused_cnt(&conn->scid_set, 1);
    dcids = xqc_cid_set_get_unused_cnt(&conn->dcid_set, 1);
    conn->transport_cbs.path_removed_notify
        = xqc_test_multipath_unexpected_removal;

    xqc_test_random_source_ends(pair->client.engine->rand_generator);
    ret = xqc_conn_create_path(pair->client.engine, &conn->scid_set.user_scid,
                               &path_id, XQC_APP_PATH_STATUS_AVAILABLE);
    CU_ASSERT(ret == -XQC_EMP_CREATE_PATH);
    CU_ASSERT(path_id == 99);
    CU_ASSERT(conn->create_path_count == 1);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 1));
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->scid_set, 1) == scids);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->dcid_set, 1) == dcids);
    CU_ASSERT(!(xqc_test_multipath_queued_frames(conn)
                & (XQC_FRAME_BIT_PATH_CHALLENGE | XQC_FRAME_BIT_PATH_ABANDON)));
    CU_ASSERT(pair->client.out_cnt == 0);

    CU_ASSERT(xqc_test_multipath_pair_add_path(pair) == 1);
    xqc_test_pair_destroy(pair);
}

/*
 * A path that the application closes from the scheduler at the end of a
 * round is closed after the round scheduled its packets. The engine sets
 * its event timer to go off at once, for another pass that sends
 * PATH_ABANDON: the server closes the path, with no packet from it and no
 * timer of the connection. Before, the frame waited for the next one.
 */
void
xqc_test_multipath_close_path_at_round_end_sent(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;
    uint64_t          path_id = xqc_test_multipath_pair_add_path(pair);
    xqc_path_ctx_t   *peer_path;

    xqc_test_multipath_arm_round_end_on_path(conn, xqc_conn_close_path,
                                             path_id);
    CU_ASSERT(
        xqc_conn_continue_send(pair->client.engine, &conn->scid_set.user_scid)
        == XQC_OK);
    CU_ASSERT(xqc_test_mp_round_end_mark == NULL);
    CU_ASSERT(xqc_test_mp_round_end_ret == XQC_OK);
    CU_ASSERT(pair->client.wake_after == XQC_TEST_MP_AT_ONCE);

    /* the event timer goes off */
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    peer_path = xqc_conn_find_path_by_path_id(pair->server.conn, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(peer_path);
    CU_ASSERT(peer_path->path_state >= XQC_PATH_STATE_CLOSING);

    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
}

/*
 * Closing at the end of a round a path that is closing already queues
 * nothing and asks for no other pass, so that a scheduler closing it at
 * each round end does not keep the engine running.
 */
void
xqc_test_multipath_close_path_at_round_end_closing(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;
    const xqc_cid_t  *cid = &conn->scid_set.user_scid;
    uint64_t          path_id = xqc_test_multipath_pair_add_path(pair);

    /* closed outside the engine, the path sends PATH_ABANDON at once */
    CU_ASSERT(xqc_conn_close_path(pair->client.engine, cid, path_id) == XQC_OK);
    CU_ASSERT(
        (xqc_test_multipath_queued_frames(conn) & XQC_FRAME_BIT_PATH_ABANDON)
        == 0);

    xqc_test_multipath_arm_round_end_on_path(conn, xqc_conn_close_path,
                                             path_id);
    CU_ASSERT(xqc_conn_continue_send(pair->client.engine, cid) == XQC_OK);
    CU_ASSERT(xqc_test_mp_round_end_mark == NULL);
    CU_ASSERT(xqc_test_mp_round_end_ret == XQC_OK);
    CU_ASSERT(
        (xqc_test_multipath_queued_frames(conn) & XQC_FRAME_BIT_PATH_ABANDON)
        == 0);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_NEED_RUN));

    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
}

/* the user data of the PING that a test sends */
static int xqc_test_mp_ping;

/* sends the PING of the test, as a mark: a PING takes no path ID */
static xqc_int_t
xqc_test_multipath_send_ping(xqc_engine_t *engine, const xqc_cid_t *cid,
                             uint64_t path_id)
{
    return xqc_conn_send_ping(engine, cid, &xqc_test_mp_ping);
}

/*
 * A PING that the application sends from the scheduler at the end of a
 * round is queued after the round scheduled its packets. The engine sets
 * its event timer to go off at once, for another pass that sends the
 * PING, with no packet from the server and no timer of the connection:
 * the server acknowledges it. Before, the PING waited for the next one.
 */
void
xqc_test_multipath_ping_at_round_end_sent(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;

    xqc_test_multipath_arm_round_end(conn, xqc_test_multipath_send_ping);
    CU_ASSERT(
        xqc_conn_continue_send(pair->client.engine, &conn->scid_set.user_scid)
        == XQC_OK);
    CU_ASSERT(xqc_test_mp_round_end_mark == NULL);
    CU_ASSERT(xqc_test_mp_round_end_ret == XQC_OK);
    CU_ASSERT(pair->client.wake_after == XQC_TEST_MP_AT_ONCE);

    /* the event timer goes off */
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_pair_exchange(pair);
    CU_ASSERT(pair->client.ping_acked == &xqc_test_mp_ping);

    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
}

/*
 * A closing connection sends no PING: one that the application sends at
 * the end of a round of the connection is not queued, and asks for no
 * other pass.
 */
void
xqc_test_multipath_ping_at_round_end_conn_closing(void)
{
    xqc_test_pair_t  *pair = xqc_test_multipath_pair();
    xqc_connection_t *conn = pair->client.conn;

    xqc_test_multipath_arm_round_end(conn, xqc_test_multipath_send_ping);
    CU_ASSERT(xqc_conn_close(pair->client.engine, &conn->scid_set.user_scid)
              == XQC_OK);
    CU_ASSERT(conn->conn_state == XQC_CONN_STATE_CLOSING);

    /* the event timer that the close sets goes off */
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT(xqc_test_mp_round_end_mark == NULL);
    CU_ASSERT((xqc_test_multipath_queued_frames(conn) & XQC_FRAME_BIT_PING)
              == 0);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_NEED_RUN));

    xqc_test_mp_round_end_conn = NULL;
    xqc_test_pair_destroy(pair);
}

/* the datagrams that ep wrote on path_id are lost */
static void
xqc_test_multipath_lose(xqc_test_endpoint_t *ep, uint64_t path_id)
{
    size_t i, kept = 0;

    for (i = 0; i < ep->out_cnt; i++) {
        if (ep->out[i].path_id == path_id) {
            continue;
        }
        if (kept != i) {
            ep->out[kept] = ep->out[i];
        }
        kept++;
    }
    ep->out_cnt = kept;
}

/*
 * Both sides of the test pair run their timers on the virtual clock, a
 * millisecond at a time, and exchange their datagrams, but those of
 * lost_path, until the clock reads until.
 */
static void
xqc_test_multipath_run_until(xqc_test_pair_t *pair, xqc_usec_t until,
                             uint64_t lost_path)
{
    int round;

    while (xqc_test_clock_now() < until) {
        xqc_test_clock_advance(xqc_min(1000, until - xqc_test_clock_now()));
        xqc_engine_main_logic(pair->client.engine);
        xqc_engine_main_logic(pair->server.engine);
        for (round = 0; round < 32; round++) {
            xqc_test_multipath_lose(&pair->client, lost_path);
            xqc_test_multipath_lose(&pair->server, lost_path);
            if (pair->client.out_cnt == 0 && pair->server.out_cnt == 0) {
                break;
            }
            xqc_test_pair_deliver(&pair->client, &pair->server);
            xqc_test_pair_deliver(&pair->server, &pair->client);
        }
    }
}

/*
 * Path 1 of the test pair, which the client creates and starts validating
 * on the virtual clock: the datagrams of path 1 are lost, its
 * PATH_CHALLENGE first. deadline is when the client gives the validation
 * up (RFC 9000 Section 8.2.4).
 */
static uint64_t
xqc_test_multipath_pair_lost_path(xqc_test_pair_t *pair, xqc_usec_t *deadline)
{
    xqc_connection_t *conn = pair->client.conn;
    xqc_path_ctx_t   *path;
    xqc_timer_t      *timer;
    uint64_t          path_id;

    CU_ASSERT_FATAL(xqc_conn_create_path(pair->client.engine,
                                         &conn->scid_set.user_scid, &path_id,
                                         XQC_APP_PATH_STATUS_AVAILABLE)
                    == XQC_OK);
    xqc_engine_main_logic(pair->client.engine);
    xqc_test_multipath_lose(&pair->client, path_id);
    path = xqc_conn_find_path_by_path_id(conn, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_VALIDATING);
    timer = &path->path_send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_IDLE];
    CU_ASSERT_FATAL(timer->timer_is_set);
    *deadline = timer->expire_time;
    return path_id;
}

/*
 * The client runs its timers on the virtual clock, a millisecond at a
 * time, without receiving anything, until its connection is destroyed,
 * at the end of its closing or draining period: end, which is after the
 * validation deadline of path_id. It sends nothing, and path_id stays as
 * it was, VALIDATING.
 */
static void
xqc_test_multipath_client_ends(xqc_test_pair_t *pair, uint64_t path_id,
                               xqc_usec_t deadline)
{
    xqc_connection_t *conn = pair->client.conn;
    xqc_path_ctx_t   *path = xqc_conn_find_path_by_path_id(conn, path_id);
    xqc_usec_t        end;

    end = conn->conn_timer_manager.timer[XQC_TIMER_CONN_DRAINING].expire_time;
    CU_ASSERT_FATAL(deadline < end);

    while (pair->client.conn != NULL && xqc_test_clock_now() <= end + 1000) {
        xqc_test_clock_advance(1000);
        xqc_engine_main_logic(pair->client.engine);
        CU_ASSERT_EQUAL(pair->client.out_cnt, 0);
        pair->client.out_cnt = 0;
        if (pair->client.conn != NULL) {
            CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);
        }
    }
    CU_ASSERT_PTR_NULL(pair->client.conn);
}

/*
 * RFC 9000 Section 10.2.2: "An endpoint that is draining MUST NOT send any
 * packets." The server closes the connection a millisecond before the
 * validation deadline of path 1 of the client, whose datagrams are lost:
 * the client drains past that deadline, and neither abandons path 1 nor
 * sends anything more, PATH_ABANDON included, until its draining period
 * ends.
 */
void
xqc_test_multipath_draining_keeps_validating_path(void)
{
    xqc_test_pair_t *pair;
    xqc_usec_t       deadline;
    uint64_t         path_id;

    xqc_test_clock_start();
    pair = xqc_test_multipath_pair();
    path_id = xqc_test_multipath_pair_lost_path(pair, &deadline);
    xqc_test_multipath_run_until(pair, deadline - 1000, path_id);

    /*
     * The CONNECTION_CLOSE of the server reaches the client, which answers
     * with the single packet containing a CONNECTION_CLOSE that RFC 9000
     * Section 10.2.2 allows before entering the draining state.
     */
    CU_ASSERT(xqc_conn_close(pair->server.engine,
                             &pair->server.conn->scid_set.user_scid)
              == XQC_OK);
    xqc_engine_main_logic(pair->server.engine);
    CU_ASSERT_EQUAL(pair->server.out_cnt, 1);
    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT_FATAL(pair->client.conn->conn_state == XQC_CONN_STATE_DRAINING);
    CU_ASSERT_EQUAL(pair->client.conn->conn_close_count, 1);
    CU_ASSERT_EQUAL(pair->client.out_cnt, 1);
    pair->client.out_cnt = 0;

    xqc_test_multipath_client_ends(pair, path_id, deadline);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 10.2.1: a closing endpoint sends only CONNECTION_CLOSE.
 * The client closes the connection a millisecond before the validation
 * deadline of its path 1, whose datagrams are lost: past that deadline, it
 * sends nothing but the CONNECTION_CLOSE of the close, and does not abandon
 * path 1, until its closing period ends.
 */
void
xqc_test_multipath_closing_keeps_validating_path(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *client;
    xqc_usec_t        deadline;
    uint64_t          path_id;

    xqc_test_clock_start();
    pair = xqc_test_multipath_pair();
    client = pair->client.conn;
    path_id = xqc_test_multipath_pair_lost_path(pair, &deadline);
    xqc_test_multipath_run_until(pair, deadline - 1000, path_id);

    CU_ASSERT(xqc_conn_close(pair->client.engine, &client->scid_set.user_scid)
              == XQC_OK);
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT_FATAL(client->conn_state == XQC_CONN_STATE_CLOSING);
    CU_ASSERT_EQUAL(pair->client.out_cnt, 1);
    pair->client.out_cnt = 0;

    xqc_test_multipath_client_ends(pair, path_id, deadline);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * On an open connection, the validation deadline of path 1, whose
 * datagrams are lost, abandons the path (RFC 9000 Section 8.2.4): the
 * client sends its PATH_ABANDON.
 */
void
xqc_test_multipath_validation_deadline_abandons(void)
{
    xqc_test_pair_t *pair;
    xqc_path_ctx_t  *path;
    xqc_usec_t       deadline;
    uint64_t         path_id;

    xqc_test_clock_start();
    pair = xqc_test_multipath_pair();
    path_id = xqc_test_multipath_pair_lost_path(pair, &deadline);
    path = xqc_conn_find_path_by_path_id(pair->client.conn, path_id);
    xqc_test_multipath_run_until(pair, deadline - 1000, path_id);
    CU_ASSERT_FATAL(path->path_state == XQC_PATH_STATE_VALIDATING);

    xqc_test_clock_set(deadline);
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT(path->path_state >= XQC_PATH_STATE_CLOSING);
    CU_ASSERT(pair->client.out_cnt >= 1);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/* the server sends a PING on path_id, which the client receives */
static void
xqc_test_multipath_server_ping(xqc_test_pair_t *pair, uint64_t path_id)
{
    xqc_connection_t *server = pair->server.conn;

    CU_ASSERT_FATAL(xqc_path_send_ping_to_probe(
                        xqc_conn_find_path_by_path_id(server, path_id),
                        XQC_PNS_APP_DATA, XQC_PATH_SPECIFIED_BY_PTO)
                    == XQC_OK);
    CU_ASSERT(
        xqc_conn_continue_send(pair->server.engine, &server->scid_set.user_scid)
        == XQC_OK);
    CU_ASSERT_FATAL(pair->server.out_cnt >= 1);
    xqc_test_pair_deliver(&pair->server, &pair->client);
}

/*
 * A packet that the client receives on its path 1 restarts the idle timer
 * of the path while the connection is open. Once the client closes the
 * connection, its paths have no idle timer, and a packet received on path
 * 1 restarts none, as it does not restart the idle timer of the connection
 * (RFC 9000 Section 10.1): the closing period ends the connection.
 */
void
xqc_test_multipath_closing_path_idle_stopped(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *client;
    xqc_path_ctx_t   *path;
    xqc_timer_t      *idle;
    xqc_usec_t        expire;
    uint64_t          path_id;

    xqc_test_clock_start();
    pair = xqc_test_multipath_pair();
    client = pair->client.conn;
    path_id = xqc_test_multipath_pair_add_path(pair);
    path = xqc_conn_find_path_by_path_id(client, path_id);
    idle = &path->path_send_ctl->path_timer_manager.timer[XQC_TIMER_PATH_IDLE];
    CU_ASSERT_FATAL(idle->timer_is_set);

    /* open: a packet on path 1 restarts its idle timer */
    expire = idle->expire_time;
    xqc_test_clock_advance(10000);
    xqc_test_multipath_server_ping(pair, path_id);
    CU_ASSERT(idle->timer_is_set);
    CU_ASSERT_EQUAL(idle->expire_time, expire + 10000);
    pair->client.out_cnt = 0;

    /* closing: the close stops it, and a packet on path 1 restarts none */
    CU_ASSERT(xqc_conn_close(pair->client.engine, &client->scid_set.user_scid)
              == XQC_OK);
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT_FATAL(client->conn_state == XQC_CONN_STATE_CLOSING);
    CU_ASSERT(!idle->timer_is_set);
    pair->client.out_cnt = 0;
    xqc_test_clock_advance(1000);
    xqc_test_multipath_server_ping(pair, path_id);
    CU_ASSERT(!idle->timer_is_set);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}
