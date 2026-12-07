/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_multipath_test.h"
#include <CUnit/CUnit.h>
#include <string.h>
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "xqc_common_test.h"

/* the highest path ID of the test connection */
#define XQC_TEST_MP_MAX_PATH_ID 1
/* the active_connection_id_limit of the connection IDs of path 1 */
#define XQC_TEST_MP_CID_LIMIT 8
/* when an idle connection is due: its idle timeout, far away */
#define XQC_TEST_MP_IDLE_WAKEUP ((xqc_usec_t)1 << 62)
/* the engine queues a connection can be in */
#define XQC_TEST_MP_QUEUES (XQC_CONN_FLAG_TICKING | XQC_CONN_FLAG_WAIT_WAKEUP)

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
