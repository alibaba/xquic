/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include "xqc_cid_test.h"
#include "xqc_common_test.h"
#include "xqc_random_test.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_utils.h"
#include "src/common/xqc_str_hash.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"

#define XQC_TEST_CID_1 "xquictestconnid1"
#define XQC_TEST_CID_2 "xquictestconnid2"

void
xqc_test_cid_basic()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_cid_t test_scid, test_dcid;

    ret = xqc_generate_cid(conn->engine, NULL, &test_scid, 1);
    CU_ASSERT(ret == XQC_OK);

    ret = xqc_cid_set_insert_cid(&conn->scid_set, &test_scid, XQC_CID_UNUSED, conn->remote_settings.active_connection_id_limit, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &test_scid, 0) != NULL);

    ret = xqc_get_unused_cid(&conn->scid_set, &test_scid, 0);
    CU_ASSERT(ret == XQC_OK);

    ret = xqc_cid_set_delete_cid(&conn->scid_set, &test_scid, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &test_scid, 0) == NULL);


    ret = xqc_generate_cid(conn->engine, NULL, &test_dcid, 1);
    CU_ASSERT(ret == XQC_OK);

    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &test_dcid, XQC_CID_UNUSED, conn->local_settings.active_connection_id_limit, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_cid_in_cid_set(&conn->dcid_set, &test_dcid, 0) != NULL);

    ret = xqc_get_unused_cid(&conn->dcid_set, &test_dcid, 0);
    CU_ASSERT(ret == XQC_OK);

    ret = xqc_cid_set_delete_cid(&conn->dcid_set, &test_dcid, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_cid_in_cid_set(&conn->dcid_set, &test_dcid, 0) == NULL);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_new_cid()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_cid_t test_scid;

    /* New Conn ID */
    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->scid_set, 0) == 1);

    ret = xqc_get_unused_cid(&conn->scid_set, &test_scid, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->scid_set, 0) == 0);

    xqc_engine_destroy(conn->engine);
}

typedef struct xqc_test_cid_log_s {
    char    line[XQC_MAX_LOG_LEN];
    int     lines;
} xqc_test_cid_log_t;

/* keep the log lines that show a stateless reset token */
static void
xqc_test_cid_log_write(xqc_log_level_t lvl, const void *buf, size_t size,
    void *user_data)
{
    xqc_test_cid_log_t  *capture = user_data;
    char                 line[XQC_MAX_LOG_LEN];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';

    if (strstr(line, "|sr_token:") != NULL) {
        memcpy(capture->line, line, size + 1);
        capture->lines++;
    }
}

static xqc_packet_out_t *
xqc_test_cid_find_packet_with_frame(xqc_connection_t *conn,
    xqc_frame_type_bit_t frame_bit)
{
    xqc_list_head_t    *pos;
    xqc_packet_out_t   *packet_out;
    xqc_send_queue_t   *send_queue = conn->conn_send_queue;

    xqc_list_for_each(pos, &send_queue->sndq_send_packets_high_pri) {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (packet_out->po_frame_types & frame_bit) {
            return packet_out;
        }
    }

    return NULL;
}

/*
 * Send a NEW_CONNECTION_ID or an MP_NEW_CONNECTION_ID frame and check that
 * its debug log shows the stateless reset token that the frame carries.
 */
static void
xqc_test_cid_new_cid_log_token(xqc_bool_t mp)
{
    xqc_int_t               ret;
    xqc_connection_t       *conn;
    xqc_packet_out_t       *packet_out;
    xqc_log_callbacks_t    *log_callbacks;
    void                   *log_user_data;
    xqc_log_callbacks_t     callbacks = {0};
    xqc_test_cid_log_t      capture = {0};
    unsigned char           token[XQC_STATELESS_RESET_TOKENLEN * 2 + 1];
    char                    expected[64];

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    callbacks.xqc_log_write_err = xqc_test_cid_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;

    if (mp) {
        ret = xqc_write_mp_new_conn_id_frame_to_packet(conn, 0,
                                                       XQC_INITIAL_PATH_ID);

    } else {
        ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    }

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;

    CU_ASSERT(ret == XQC_OK);
    packet_out = xqc_test_cid_find_packet_with_frame(conn,
        mp ? XQC_FRAME_BIT_MP_NEW_CONNECTION_ID
           : XQC_FRAME_BIT_NEW_CONNECTION_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);

    /* the token ends the frame, the last one written to the packet */
    xqc_hex_dump(token, packet_out->po_buf + packet_out->po_used_size
                 - XQC_STATELESS_RESET_TOKENLEN, XQC_STATELESS_RESET_TOKENLEN);
    token[XQC_STATELESS_RESET_TOKENLEN * 2] = '\0';
    snprintf(expected, sizeof(expected), "|sr_token:%s|", token);

#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(capture.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
#else
    /* the debug line is compiled out */
    CU_ASSERT(capture.lines == 0);
#endif

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_new_cid_log_token()
{
    xqc_test_cid_new_cid_log_token(XQC_FALSE);
}

void
xqc_test_mp_new_cid_log_token()
{
    xqc_test_cid_new_cid_log_token(XQC_TRUE);
}

void
xqc_test_retire_cid()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_cid_t test_dcid;
    memset(&test_dcid, 0, sizeof(test_dcid));

    /* Retire Conn ID */
    ret = xqc_write_retire_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == -XQC_ECONN_NO_AVAIL_CID);

    ret = xqc_generate_cid(conn->engine, NULL, &test_dcid, 1);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &test_dcid, XQC_CID_UNUSED, conn->local_settings.active_connection_id_limit, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_write_retire_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_recv_retire_cid()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_cid_t test_scid, test_dcid;

    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_get_unused_cid(&conn->scid_set, &test_scid, 0);
    CU_ASSERT(ret == XQC_OK);

    xqc_cid_t ori_cid;
    xqc_cid_copy(&ori_cid, &conn->scid_set.user_scid);

    /* Recv Retire_CID Frame */
    char XQC_RETIRE_CID_FRAME[] = {0x19,       /* type */
                                   0x00,       /* Sequence Number */};
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(xqc_packet_in_t));
    packet_in.pos = XQC_RETIRE_CID_FRAME;
    packet_in.last = packet_in.pos + sizeof(XQC_RETIRE_CID_FRAME);

    ret = xqc_process_frames(conn, &packet_in);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(packet_in.pi_frame_types == XQC_FRAME_BIT_RETIRE_CONNECTION_ID);

    /* ori_scid retired */
    xqc_cid_inner_t *ori_inner_cid = xqc_cid_in_cid_set(&conn->scid_set, &ori_cid, 0);
    CU_ASSERT(ori_inner_cid != NULL);
    CU_ASSERT(ori_inner_cid->state == XQC_CID_RETIRED);

    /* user_scid updated */
    CU_ASSERT(xqc_cid_is_equal(&conn->scid_set.user_scid, &test_scid) == XQC_OK);

    /* retired timer */
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID));

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_retire_cid_with_odcid_in_set()
{
    /*
     * interop: xquic & quic-go
     * if odcid in scid_set, and then retire user_scid, the user_scid will switch to odcid.
     * so don't insert odcid into scid_set, especially when the length of odcid is different.
     */

    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    /* generate odcid with different cid_len:20 */
    xqc_cid_t test_odcid;
    conn->engine->config->cid_len = XQC_MAX_CID_LEN;

    ret = xqc_generate_cid(conn->engine, NULL, &test_odcid, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_set_insert_cid(&conn->scid_set, &test_odcid, XQC_CID_USED, conn->remote_settings.active_connection_id_limit, 0);
    CU_ASSERT(ret == XQC_OK);

    /* generate new cid with default cid_len:8 */
    xqc_cid_t test_scid;
    conn->engine->config->cid_len = XQC_DEFAULT_CID_LEN;
    conn->remote_settings.active_connection_id_limit = XQC_CONN_ACTIVE_CID_LIMIT;

    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_get_unused_cid(&conn->scid_set, &test_scid, 0);
    CU_ASSERT(ret == XQC_OK);

    /* retire user_scid */
    char XQC_RETIRE_CID_FRAME[] = {0x19,       /* type */
                                   0x00,       /* Sequence Number */};
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(xqc_packet_in_t));
    packet_in.pos = XQC_RETIRE_CID_FRAME;
    packet_in.last = packet_in.pos + sizeof(XQC_RETIRE_CID_FRAME);

    ret = xqc_process_frames(conn, &packet_in);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(packet_in.pi_frame_types == XQC_FRAME_BIT_RETIRE_CONNECTION_ID);

    /* user_scid updated to odcid */
    CU_ASSERT(xqc_cid_is_equal(&conn->scid_set.user_scid, &test_scid) != XQC_OK);
    CU_ASSERT(xqc_cid_is_equal(&conn->scid_set.user_scid, &test_odcid) == XQC_OK);
    /* cid_len changed */
    CU_ASSERT(conn->scid_set.user_scid.cid_len == XQC_MAX_CID_LEN);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_cid()
{
    xqc_test_cid_basic();
    xqc_test_new_cid();
    xqc_test_retire_cid();
    xqc_test_recv_retire_cid();
    xqc_test_retire_cid_with_odcid_in_set();
}

/*
 * Helper: snapshot the current "countable" CID count of cid_set on the
 * initial path.  Per RFC 9000 §5.1.1, handshake (original) CIDs are excluded
 * from the active_connection_id_limit.  This helper returns the count that
 * is actually compared against the limit, i.e. (UNUSED + USED - original).
 */
static uint64_t
xqc_test_cid_active_count(xqc_cid_set_t *cid_set)
{
    int64_t unused = xqc_cid_set_get_unused_cnt(cid_set, XQC_INITIAL_PATH_ID);
    int64_t used   = xqc_cid_set_get_used_cnt(cid_set, XQC_INITIAL_PATH_ID);
    xqc_cid_set_inner_t *inner = xqc_get_path_cid_set(cid_set, XQC_INITIAL_PATH_ID);
    uint64_t original = inner ? inner->original_cid_cnt : 0;
    if (unused < 0) {
        unused = 0;
    }
    if (used < 0) {
        used = 0;
    }
    uint64_t active = (uint64_t)(unused + used);
    return (active > original) ? (active - original) : 0;
}

/*
 * Helper: insert one fresh UNUSED CID into cid_set with the given limit and
 * a unique seq number. Returns the value of xqc_cid_set_insert_cid (so callers
 * can assert XQC_OK or -XQC_EACTIVE_CID_LIMIT depending on the boundary case).
 */
static xqc_int_t
xqc_test_cid_insert_one(xqc_connection_t *conn, xqc_cid_set_t *cid_set,
    xqc_cid_state_t state, uint64_t limit, uint64_t seq_num)
{
    xqc_cid_t cid;
    xqc_int_t ret;

    memset(&cid, 0, sizeof(cid));
    ret = xqc_generate_cid(conn->engine, NULL, &cid, seq_num);
    if (ret != XQC_OK) {
        return ret;
    }
    return xqc_cid_set_insert_cid(cid_set, &cid, state, limit,
                                  XQC_INITIAL_PATH_ID);
}

/*
 * Issue #585 — off-by-one regression test for xqc_cid_set_insert_cid.
 *
 * RFC 9000 Section 5.1.1: "An endpoint MUST NOT provide more connection IDs
 * than the peer's active_connection_id_limit." Active count = UNUSED + USED;
 * RETIRED CIDs are no longer active.
 *
 * Coverage matrix (all cases compute "limit" relative to the baseline active
 * count produced by test_engine_connect(), so the test is robust against
 * future changes to the handshake fixture):
 *   #1 scid: count == limit-1, insert succeeds       -> XQC_OK
 *   #2 scid: count == limit,   insert MUST be denied -> -XQC_EACTIVE_CID_LIMIT
 *   #3 dcid: count == limit-1, insert succeeds       -> XQC_OK
 *   #4 dcid: count == limit,   insert MUST be denied -> -XQC_EACTIVE_CID_LIMIT
 *   #5 mixed UNUSED + USED summing to limit -> next insert denied
 *   #6 RETIRED CIDs are excluded from active count   -> insert succeeds
 *   #7 limit == baseline + 1: second insert past baseline MUST be denied
 *
 * Pre-fix behavior (count > limit) allowed (limit + 1) active CIDs, so cases
 * #2/#4/#5/#7 would incorrectly return XQC_OK. Post-fix (count >= limit), all
 * four are denied.
 */
void
xqc_test_cid_active_limit()
{
    xqc_int_t           ret;
    xqc_connection_t   *conn;

    /* ---- Cases #1 & #2: SCID side ---- */
    {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        uint64_t base  = xqc_test_cid_active_count(&conn->scid_set);
        uint64_t limit = base + 2;  /* room for exactly 2 more inserts */

        /* the (base + 1)-th insert (== limit-1 -> limit) must succeed */
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 1001);
        CU_ASSERT(ret == XQC_OK);

        /* the (base + 2)-th insert (== limit) -- last allowed one */
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 1002);
        CU_ASSERT(ret == XQC_OK);

        /* the (base + 3)-th insert pushes count past limit -> MUST be denied */
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 1003);
        CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

        xqc_engine_destroy(conn->engine);
    }

    /* ---- Cases #3 & #4: DCID side ---- */
    {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        uint64_t base  = xqc_test_cid_active_count(&conn->dcid_set);
        uint64_t limit = base + 2;

        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_UNUSED, limit, 2001);
        CU_ASSERT(ret == XQC_OK);

        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_UNUSED, limit, 2002);
        CU_ASSERT(ret == XQC_OK);

        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_UNUSED, limit, 2003);
        CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

        xqc_engine_destroy(conn->engine);
    }

    /* ---- Case #5: mixed UNUSED + USED summing to limit ---- */
    {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        uint64_t base  = xqc_test_cid_active_count(&conn->dcid_set);
        uint64_t limit = base + 2;

        /* one UNUSED, one USED -> total active grows by 2 -> equals limit */
        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_UNUSED, limit, 3001);
        CU_ASSERT(ret == XQC_OK);

        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_USED, limit, 3002);
        CU_ASSERT(ret == XQC_OK);

        /* unused_cnt + used_cnt == limit -> next insert MUST be denied */
        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_UNUSED, limit, 3003);
        CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

        xqc_engine_destroy(conn->engine);
    }

    /* ---- Case #6: RETIRED CIDs are excluded from the active count ---- */
    {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        uint64_t base  = xqc_test_cid_active_count(&conn->scid_set);
        uint64_t limit = base + 2;

        /* fill up to the limit with two fresh UNUSED CIDs */
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 4001);
        CU_ASSERT(ret == XQC_OK);
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 4002);
        CU_ASSERT(ret == XQC_OK);

        /* sanity: at limit, next insert is denied */
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 4003);
        CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

        /* retire one of our inserted UNUSED CIDs via state transition */
        xqc_cid_inner_t *inner = xqc_get_inner_cid_by_seq(&conn->scid_set, 4001,
                                                          XQC_INITIAL_PATH_ID);
        CU_ASSERT_FATAL(inner != NULL);
        ret = xqc_cid_switch_to_next_state(&conn->scid_set, inner,
                                           XQC_CID_RETIRED,
                                           XQC_INITIAL_PATH_ID);
        CU_ASSERT(ret == XQC_OK);

        /* active count drops by 1 (RETIRED is excluded) -> insert succeeds */
        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 4004);
        CU_ASSERT(ret == XQC_OK);

        xqc_engine_destroy(conn->engine);
    }

    /* ---- Case #7: tight limit (baseline + 1), second insert MUST be denied ---- */
    {
        conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);

        uint64_t base  = xqc_test_cid_active_count(&conn->scid_set);
        uint64_t limit = base + 1;  /* room for exactly 1 more insert */

        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 5001);
        CU_ASSERT(ret == XQC_OK);

        ret = xqc_test_cid_insert_one(conn, &conn->scid_set,
                                      XQC_CID_UNUSED, limit, 5002);
        CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

        xqc_engine_destroy(conn->engine);
    }
}

/*
 * Issue #820 — RFC 9000 §18.2: active_connection_id_limit is "the maximum
 * number of connection IDs from the peer that an endpoint is willing to store.
 * This value includes the connection ID received during the handshake."
 *
 * Only the client's self-generated initial DCID is NOT from the peer and is
 * excluded from the count (original_cid_cnt = 1).  The server's SCID from
 * the Initial response IS from the peer and must count toward the limit.
 * The initial SCID (in scid_set) IS sent to the peer during the handshake
 * and must also count toward the peer's limit.
 *
 * Reproduces the nginx interop scenario: with active_connection_id_limit = 8,
 * the dcid_set has 1 self-generated CID (excluded) + 1 peer handshake CID
 * (counted) = countable 1.  So 7 more NEW_CONNECTION_IDs can be accepted
 * (1 + 7 = 8 == limit), and the 8th is rejected.
 */
void
xqc_test_cid_handshake_exclusion()
{
    xqc_int_t           ret;
    xqc_connection_t   *conn;
    uint64_t            i;

    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /*
     * After test_engine_connect, dcid_set has 1 USED CID (the client's
     * self-generated initial DCID), marked as original.  original_cid_cnt
     * = 1, so countable = (unused + used) - 1.
     *
     * scid_set also has 1 USED CID (the initial SCID), but it is NOT
     * marked as original — it IS sent to the peer during the handshake
     * and counts toward remote_settings.active_connection_id_limit.
     */

    /* verify scid_set: initial SCID is NOT original (sent to peer, counts toward limit) */
    {
        xqc_cid_set_inner_t *s = xqc_get_path_cid_set(&conn->scid_set,
                                                       XQC_INITIAL_PATH_ID);
        CU_ASSERT_FATAL(s != NULL);
        CU_ASSERT(s->original_cid_cnt == 0);
    }

    /*
     * Simulate the server SCID arrival (peer handshake CID).
     * Unlike the client's self-generated DCID, this CID IS from the
     * peer and must NOT be marked as original — it counts toward the
     * limit per RFC 9000 §18.2.
     */
    xqc_cid_t server_scid;
    memset(&server_scid, 0, sizeof(server_scid));
    ret = xqc_generate_cid(conn->engine, NULL, &server_scid, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &server_scid, XQC_CID_USED,
                                 conn->local_settings.active_connection_id_limit,
                                 XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    /* Do NOT mark server_scid as original — it is from the peer */

    /* verify: 2 used CIDs total, but only 1 original (self-generated) */
    CU_ASSERT(xqc_cid_set_get_used_cnt(&conn->dcid_set, XQC_INITIAL_PATH_ID) == 2);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->dcid_set, XQC_INITIAL_PATH_ID) == 0);
    {
        xqc_cid_set_inner_t *s = xqc_get_path_cid_set(&conn->dcid_set,
                                                       XQC_INITIAL_PATH_ID);
        CU_ASSERT_FATAL(s != NULL);
        CU_ASSERT(s->original_cid_cnt == 1);  /* only client's self-generated */
    }

    /*
     * Per RFC 9000 §18.2, active_connection_id_limit = 8 applies to
     * peer-supplied CIDs.  Currently countable = (0 + 2) - 1 = 1
     * (1 self-generated excluded, 1 peer handshake included).
     * So (8 - 1) = 7 more NEW_CONNECTION_IDs can be accepted.
     */
    uint64_t limit = conn->local_settings.active_connection_id_limit;  /* 8 */
    CU_ASSERT(limit == 8);

    /* 7 NEW_CONNECTION_IDs fill the remaining slots: countable = 1 + 7 = 8 */
    for (i = 1; i <= 7; i++) {
        ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                      XQC_CID_UNUSED, limit, 100 + i);
        CU_ASSERT(ret == XQC_OK);
    }

    /* 8th is rejected: countable = 1 (peer handshake) + 7 (NCID) = 8 >= 8 */
    ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                  XQC_CID_UNUSED, limit, 108);
    CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

    /*
     * Verify that retiring the self-generated CID does NOT free a slot
     * (it was already excluded from the count).
     */
    xqc_cid_inner_t *orig = xqc_cid_in_cid_set(&conn->dcid_set,
                                                &conn->dcid_set.current_dcid,
                                                XQC_INITIAL_PATH_ID);
    /* if not found via current_dcid, find the original directly */
    if (orig == NULL) {
        /* fallback: find any original CID */
        xqc_list_head_t *pos;
        xqc_cid_set_inner_t *inner_set = xqc_get_path_cid_set(&conn->dcid_set,
                                                               XQC_INITIAL_PATH_ID);
        xqc_list_for_each(pos, &inner_set->cid_list) {
            xqc_cid_inner_t *tmp = xqc_list_entry(pos, xqc_cid_inner_t, list);
            if (tmp->is_original) {
                orig = tmp;
                break;
            }
        }
    }
    CU_ASSERT_FATAL(orig != NULL);
    ret = xqc_cid_switch_to_next_state(&conn->dcid_set, orig,
                                       XQC_CID_RETIRED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);

    /* original_cid_cnt decreased, but countable unchanged since it was
     * already excluded.  Still at limit. */
    ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                  XQC_CID_UNUSED, limit, 109);
    CU_ASSERT(ret == -XQC_EACTIVE_CID_LIMIT);

    /* retire a peer NCID CID to free a slot */
    xqc_cid_inner_t *ncid = xqc_get_inner_cid_by_seq(&conn->dcid_set, 101,
                                                      XQC_INITIAL_PATH_ID);
    CU_ASSERT_FATAL(ncid != NULL);
    ret = xqc_cid_switch_to_next_state(&conn->dcid_set, ncid,
                                       XQC_CID_RETIRED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);

    /* countable = (1 peer handshake + 6 NCID) - 0 original = 7 < 8, succeeds */
    ret = xqc_test_cid_insert_one(conn, &conn->dcid_set,
                                  XQC_CID_UNUSED, limit, 110);
    CU_ASSERT(ret == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

/*
 * Test mark_original idempotency: calling xqc_cid_set_mark_original twice
 * on the same CID must not inflate original_cid_cnt.
 */
void
xqc_test_cid_mark_original_idempotent()
{
    xqc_int_t         ret;
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* test_engine_connect already marks initial DCID as original (cnt=1) */
    xqc_cid_set_inner_t *inner_set = xqc_get_path_cid_set(&conn->dcid_set,
                                                           XQC_INITIAL_PATH_ID);
    CU_ASSERT_FATAL(inner_set != NULL);
    uint64_t cnt_before = inner_set->original_cid_cnt;

    /* call mark_original again on the same CID — must be a no-op */
    xqc_cid_set_mark_original(&conn->dcid_set,
                              &conn->dcid_set.current_dcid,
                              XQC_INITIAL_PATH_ID);
    CU_ASSERT(inner_set->original_cid_cnt == cnt_before);

    /* call a third time for good measure */
    xqc_cid_set_mark_original(&conn->dcid_set,
                              &conn->dcid_set.current_dcid,
                              XQC_INITIAL_PATH_ID);
    CU_ASSERT(inner_set->original_cid_cnt == cnt_before);

    xqc_engine_destroy(conn->engine);
}

/*
 * Test that xqc_cid_set_delete_cid correctly decrements original_cid_cnt
 * when an original CID is deleted (rather than state-transitioned).
 */
void
xqc_test_cid_delete_original()
{
    xqc_int_t         ret;
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* insert a new CID and mark it as original */
    xqc_cid_t extra_cid;
    ret = xqc_generate_cid(conn->engine, NULL, &extra_cid, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &extra_cid, XQC_CID_USED,
                                 conn->local_settings.active_connection_id_limit,
                                 XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    xqc_cid_set_mark_original(&conn->dcid_set, &extra_cid, XQC_INITIAL_PATH_ID);

    xqc_cid_set_inner_t *inner_set = xqc_get_path_cid_set(&conn->dcid_set,
                                                           XQC_INITIAL_PATH_ID);
    CU_ASSERT_FATAL(inner_set != NULL);
    uint64_t cnt_before = inner_set->original_cid_cnt;
    CU_ASSERT(cnt_before >= 2);

    /* delete the extra original CID — original_cid_cnt must decrease */
    ret = xqc_cid_set_delete_cid(&conn->dcid_set, &extra_cid,
                                 XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(inner_set->original_cid_cnt == cnt_before - 1);

    /* delete a non-original CID — original_cid_cnt must NOT change */
    xqc_cid_t normal_cid;
    ret = xqc_generate_cid(conn->engine, NULL, &normal_cid, 200);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &normal_cid, XQC_CID_UNUSED,
                                 conn->local_settings.active_connection_id_limit,
                                 XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);

    uint64_t cnt_after_insert = inner_set->original_cid_cnt;
    ret = xqc_cid_set_delete_cid(&conn->dcid_set, &normal_cid,
                                 XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(inner_set->original_cid_cnt == cnt_after_insert);

    xqc_engine_destroy(conn->engine);
}


static xqc_engine_t *
xqc_test_create_hash_engine(void)
{
    xqc_engine_t *engine = test_create_engine();

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    return engine;
}


void
xqc_test_conns_hash_remove_owned_entry()
{
    xqc_engine_t      *engine = xqc_test_create_hash_engine();
    xqc_connection_t   conn_a;
    xqc_connection_t   conn_b;
    unsigned char      cid[] = {0x43, 0x49, 0x44, 0x2d,
                                0x6f, 0x77, 0x6e, 0x65};

    if (engine == NULL) {
        return;
    }

    xqc_memzero(&conn_a, sizeof(conn_a));
    xqc_memzero(&conn_b, sizeof(conn_b));
    conn_a.log = engine->log;
    conn_b.log = engine->log;

    CU_ASSERT(xqc_insert_conns_hash(engine->conns_hash_dcid, &conn_a,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_insert_conns_hash(engine->conns_hash_dcid, &conn_b,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_find_conns_hash(engine->conns_hash_dcid, &conn_a,
                                  cid, sizeof(cid)) == &conn_b);

    CU_ASSERT(xqc_remove_conns_hash(engine->conns_hash_dcid, &conn_a,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_find_conns_hash(engine->conns_hash_dcid, &conn_b,
                                  cid, sizeof(cid)) == &conn_b);

    CU_ASSERT(xqc_remove_conns_hash(engine->conns_hash_dcid, &conn_b,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_find_conns_hash(engine->conns_hash_dcid, &conn_b,
                                  cid, sizeof(cid)) == NULL);
    xqc_engine_destroy(engine);
}


void
xqc_test_conns_hash_reject_non_owner()
{
    xqc_engine_t      *engine = xqc_test_create_hash_engine();
    xqc_connection_t   conn_a;
    xqc_connection_t   conn_b;
    xqc_connection_t   conn_c;
    unsigned char      cid[] = {0x43, 0x49, 0x44, 0x2d,
                                0x6f, 0x77, 0x6e, 0x65};

    if (engine == NULL) {
        return;
    }

    xqc_memzero(&conn_a, sizeof(conn_a));
    xqc_memzero(&conn_b, sizeof(conn_b));
    xqc_memzero(&conn_c, sizeof(conn_c));
    conn_a.log = engine->log;
    conn_b.log = engine->log;
    conn_c.log = engine->log;

    CU_ASSERT(xqc_insert_conns_hash(engine->conns_hash_dcid, &conn_a,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_insert_conns_hash(engine->conns_hash_dcid, &conn_b,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_remove_conns_hash(engine->conns_hash_dcid, &conn_c,
                                    cid, sizeof(cid)) == -XQC_ECONN_NFOUND);
    CU_ASSERT(xqc_find_conns_hash(engine->conns_hash_dcid, &conn_c,
                                  cid, sizeof(cid)) == &conn_b);

    CU_ASSERT(xqc_remove_conns_hash(engine->conns_hash_dcid, &conn_b,
                                    cid, sizeof(cid)) == XQC_OK);
    CU_ASSERT(xqc_remove_conns_hash(engine->conns_hash_dcid, &conn_a,
                                    cid, sizeof(cid)) == XQC_OK);
    xqc_engine_destroy(engine);
}


void
xqc_test_new_conn_id_insert_failure_hash_rollback()
{
    xqc_int_t         ret;
    xqc_connection_t *conn;
    unsigned char     frame_buf[64];
    unsigned char    *p = frame_buf;
    unsigned char     cid[] = {'h', 'a', 's', 'h', 'r', 'b', '0', '1'};
    unsigned char     sr_token[XQC_STATELESS_RESET_TOKENLEN];
    xqc_cid_t         rejected_cid;
    xqc_cid_t         peer_cid;

    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /*
     * Insert one peer-supplied CID so the countable active number is not 0.
     * The initial DCID from test_engine_connect() is locally generated and
     * marked original, so it does not count into active_connection_id_limit.
     */
    memset(&peer_cid, 0, sizeof(peer_cid));
    ret = xqc_generate_cid(conn->engine, NULL, &peer_cid, 1);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &peer_cid, XQC_CID_USED,
                                 conn->local_settings.active_connection_id_limit,
                                 XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);

    /* Clamp the limit to the current active count so the next insert fails. */
    conn->local_settings.active_connection_id_limit =
        xqc_test_cid_active_count(&conn->dcid_set);
    CU_ASSERT(conn->local_settings.active_connection_id_limit > 0);

    for (size_t i = 0; i < XQC_STATELESS_RESET_TOKENLEN; i++) {
        sr_token[i] = (unsigned char)(0xa0 + i);
    }

    memset(&rejected_cid, 0, sizeof(rejected_cid));
    rejected_cid.cid_seq_num = 8;
    rejected_cid.cid_len = sizeof(cid);
    memcpy(rejected_cid.cid_buf, cid, sizeof(cid));
    memcpy(rejected_cid.sr_token, sr_token, sizeof(sr_token));

    *p++ = 0x18;  /* NEW_CONNECTION_ID */
    *p++ = 0x08;  /* sequence number */
    *p++ = 0x00;  /* retire prior to */
    *p++ = sizeof(cid);
    memcpy(p, cid, sizeof(cid));
    p += sizeof(cid);
    memcpy(p, sr_token, sizeof(sr_token));
    p += sizeof(sr_token);

    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash_dcid, conn,
                                  cid, sizeof(cid)) == NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash_sr_token, conn,
                                  sr_token, XQC_STATELESS_RESET_TOKENLEN) == NULL);

    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pos = frame_buf;
    packet_in.last = p;

    ret = xqc_process_frames(conn, &packet_in);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    /* The rejected CID must not linger in dcid_set or engine hash tables. */
    CU_ASSERT(xqc_cid_in_cid_set(&conn->dcid_set, &rejected_cid,
                                 XQC_INITIAL_PATH_ID) == NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash_dcid, conn,
                                  cid, sizeof(cid)) == NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash_sr_token, conn,
                                  sr_token, XQC_STATELESS_RESET_TOKENLEN) == NULL);

    xqc_engine_destroy(conn->engine);
}


/*
 * Verify the two-phase retirement cleanup of an expired SCID:
 *   Phase 1 (timer N):   the expired RETIRED CID transitions to REMOVED;
 *                        the node is still physically present.
 *   Phase 2 (timer N+1): the REMOVED CID is purged from scid_set and
 *                        engine->conns_hash.
 */
void
xqc_test_retired_scid_cleanup()
{
    xqc_int_t ret;
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);

    xqc_cid_inner_t *inner_cid = NULL;
    xqc_cid_t retired_cid;
    xqc_cid_set_inner_t *inner_set = xqc_get_path_cid_set(&conn->scid_set,
                                                           XQC_INITIAL_PATH_ID);
    CU_ASSERT_FATAL(inner_set != NULL);

    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &inner_set->cid_list) {
        xqc_cid_inner_t *tmp = xqc_list_entry(pos, xqc_cid_inner_t, list);
        if (tmp->state == XQC_CID_UNUSED) {
            inner_cid = tmp;
            break;
        }
    }
    CU_ASSERT_FATAL(inner_cid != NULL);
    xqc_cid_copy(&retired_cid, &inner_cid->cid);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  retired_cid.cid_buf, retired_cid.cid_len) == conn);

    ret = xqc_cid_switch_to_next_state(&conn->scid_set, inner_cid,
                                       XQC_CID_RETIRED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(inner_set->retired_cnt == 1);
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &retired_cid,
                                 XQC_INITIAL_PATH_ID) != NULL);

    xqc_usec_t now = xqc_monotonic_timestamp();
    inner_cid->retired_ts = now - 1;
    xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID, now - 1, 0);
    xqc_conn_timer_expire(conn, now);

    /* Phase 1: state machine marks REMOVED and decrements retired_cnt;
     * the node is still physically present in scid_set and conns_hash. */
    xqc_cid_inner_t *removed_inner = xqc_cid_in_cid_set(&conn->scid_set, &retired_cid,
                                                          XQC_INITIAL_PATH_ID);
    CU_ASSERT(removed_inner != NULL);
    CU_ASSERT(removed_inner->state == XQC_CID_REMOVED);
    CU_ASSERT(inner_set->retired_cnt == 0);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                   retired_cid.cid_buf, retired_cid.cid_len) == conn);

    /* Phase 2: fire timer again; the REMOVED branch purges the node. */
    now = xqc_monotonic_timestamp();
    xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID, now - 1, 0);
    xqc_conn_timer_expire(conn, now);

    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &retired_cid,
                                 XQC_INITIAL_PATH_ID) == NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  retired_cid.cid_buf, retired_cid.cid_len) == NULL);
    CU_ASSERT(inner_set->retired_cnt == 0);

    xqc_engine_destroy(conn->engine);
}


/*
 * Verify the two-phase RETIRED CID cleanup:
 *   Phase 1 (timer N):   expired RETIRED CIDs are transitioned to REMOVED;
 *                         non-expired ones stay RETIRED and re-arm the timer.
 *   Phase 2 (timer N+1): REMOVED CIDs from phase 1 are physically purged
 *                         from scid_set and conns_hash.
 */
void
xqc_test_retired_scid_batch_cleanup()
{
    xqc_int_t ret;
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* Create two additional SCIDs so both end up UNUSED in scid_set + conns_hash.
     * Raise the remote limit first to allow multiple NEW_CONNECTION_ID frames. */
    conn->remote_settings.active_connection_id_limit = XQC_CONN_ACTIVE_CID_LIMIT;
    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);

    xqc_cid_set_inner_t *inner_set = xqc_get_path_cid_set(&conn->scid_set,
                                                           XQC_INITIAL_PATH_ID);
    CU_ASSERT_FATAL(inner_set != NULL);

    /* Collect the two UNUSED CIDs */
    xqc_cid_inner_t *cid1 = NULL, *cid2 = NULL;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &inner_set->cid_list) {
        xqc_cid_inner_t *tmp = xqc_list_entry(pos, xqc_cid_inner_t, list);
        if (tmp->state == XQC_CID_UNUSED) {
            if (cid1 == NULL) {
                cid1 = tmp;
            } else {
                cid2 = tmp;
                break;
            }
        }
    }
    CU_ASSERT_FATAL(cid1 != NULL);
    CU_ASSERT_FATAL(cid2 != NULL);

    xqc_cid_t scid1, scid2;
    xqc_cid_copy(&scid1, &cid1->cid);
    xqc_cid_copy(&scid2, &cid2->cid);

    /* Retire both */
    ret = xqc_cid_switch_to_next_state(&conn->scid_set, cid1,
                                       XQC_CID_RETIRED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_switch_to_next_state(&conn->scid_set, cid2,
                                       XQC_CID_RETIRED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(inner_set->retired_cnt == 2);

    xqc_usec_t now = xqc_monotonic_timestamp();
    cid1->retired_ts = now - 1;                  /* already expired        */
    cid2->retired_ts = now + 10000000000ULL;     /* expires far in future  */

    /* Phase 1: timer transitions expired CIDs to REMOVED; non-expired stay RETIRED. */
    xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID, now - 1, 0);
    xqc_conn_timer_expire(conn, now);

    /* cid1 (expired): transitioned to REMOVED, still physically in scid_set and hash */
    xqc_cid_inner_t *cid1_removed = xqc_cid_in_cid_set(&conn->scid_set, &scid1,
                                                         XQC_INITIAL_PATH_ID);
    CU_ASSERT(cid1_removed != NULL);
    CU_ASSERT(cid1_removed->state == XQC_CID_REMOVED);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  scid1.cid_buf, scid1.cid_len) != NULL);

    /* cid2 (not yet expired): still RETIRED, present in both */
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &scid2, XQC_INITIAL_PATH_ID) != NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  scid2.cid_buf, scid2.cid_len) != NULL);

    /* retired_cnt: cid1 decremented (now REMOVED), cid2 still RETIRED */
    CU_ASSERT(inner_set->retired_cnt == 1);

    /* Timer must be re-armed to handle cid2 when it eventually expires */
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID));

    /* Phase 2: fire timer again; the REMOVED branch purges cid1. */
    now = xqc_monotonic_timestamp();
    xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID, now - 1, 0);
    xqc_conn_timer_expire(conn, now);

    /* cid1: now completely gone */
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &scid1, XQC_INITIAL_PATH_ID) == NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  scid1.cid_buf, scid1.cid_len) == NULL);

    /* cid2: still RETIRED (not yet expired), timer still re-armed */
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &scid2, XQC_INITIAL_PATH_ID) != NULL);
    CU_ASSERT(inner_set->retired_cnt == 1);
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID));

    xqc_engine_destroy(conn->engine);
}


/*
 * Verify the REMOVED-state safety-net branch in xqc_timer_retire_cid_timeout.
 *
 * Simulate the pre-fix scenario: a CID is driven into XQC_CID_REMOVED by the
 * old state machine path (UNUSED -> RETIRED -> REMOVED) but is NOT physically
 * freed.  When the timer fires, the REMOVED branch must purge the node from
 * both scid_set and conns_hash.
 */
void
xqc_test_removed_scid_safety_net()
{
    xqc_int_t ret;
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    ret = xqc_write_new_conn_id_frame_to_packet(conn, 0);
    CU_ASSERT(ret == XQC_OK);

    xqc_cid_set_inner_t *inner_set = xqc_get_path_cid_set(&conn->scid_set,
                                                           XQC_INITIAL_PATH_ID);
    CU_ASSERT_FATAL(inner_set != NULL);

    xqc_cid_inner_t *inner_cid = NULL;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &inner_set->cid_list) {
        xqc_cid_inner_t *tmp = xqc_list_entry(pos, xqc_cid_inner_t, list);
        if (tmp->state == XQC_CID_UNUSED) {
            inner_cid = tmp;
            break;
        }
    }
    CU_ASSERT_FATAL(inner_cid != NULL);

    xqc_cid_t removed_cid;
    xqc_cid_copy(&removed_cid, &inner_cid->cid);

    /* Reproduce old behavior: drive the CID all the way to REMOVED via the
     * state machine, but intentionally skip physical cleanup. */
    ret = xqc_cid_switch_to_next_state(&conn->scid_set, inner_cid,
                                       XQC_CID_RETIRED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_cid_switch_to_next_state(&conn->scid_set, inner_cid,
                                       XQC_CID_REMOVED, XQC_INITIAL_PATH_ID);
    CU_ASSERT(ret == XQC_OK);

    /* State is REMOVED; retired_cnt already decremented by state machine */
    CU_ASSERT(inner_cid->state == XQC_CID_REMOVED);
    CU_ASSERT(inner_set->retired_cnt == 0);

    /* Node is still physically present in scid_set and conns_hash (the bug) */
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &removed_cid,
                                  XQC_INITIAL_PATH_ID) != NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  removed_cid.cid_buf, removed_cid.cid_len) == conn);

    /* Fire the timer; the safety-net REMOVED branch should purge it */
    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID, now - 1, 0);
    xqc_conn_timer_expire(conn, now);

    /* Node must now be physically gone from both structures */
    CU_ASSERT(xqc_cid_in_cid_set(&conn->scid_set, &removed_cid,
                                  XQC_INITIAL_PATH_ID) == NULL);
    CU_ASSERT(xqc_find_conns_hash(conn->engine->conns_hash, conn,
                                  removed_cid.cid_buf, removed_cid.cid_len) == NULL);

    xqc_engine_destroy(conn->engine);
}


/*
 * A multipath connection whose own limit is local_max_path_id and whose peer
 * announced remote_max_path_id, with the connection ID sets of the path IDs
 * that both limits allow.
 */
static xqc_connection_t *
xqc_test_mp_cid_conn(uint64_t local_max_path_id, uint64_t remote_max_path_id)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->enable_multipath = XQC_CONN_MP_ENABLED;
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->local_max_path_id = local_max_path_id;
    conn->remote_max_path_id = remote_max_path_id;
    conn->curr_max_path_id = xqc_min(local_max_path_id, remote_max_path_id);
    CU_ASSERT_FATAL(xqc_conn_add_path_cid_sets(conn, XQC_INITIAL_PATH_ID + 1,
                                               conn->curr_max_path_id)
                    == XQC_OK);

    return conn;
}

static xqc_int_t xqc_test_cid_issue(xqc_connection_t *conn, uint64_t path_id);
static void      xqc_test_cid_retry(xqc_connection_t *conn, uint64_t path_id,
                                    uint64_t expected_seq);

static void xqc_test_cid_check_frame(xqc_connection_t *conn,
                                     xqc_packet_out_t *out, uint64_t path_id,
                                     uint64_t expected_seq);
static void xqc_test_mp_cid_retry_retired(uint64_t issued, xqc_bool_t expire);

static xqc_int_t
xqc_test_cid_issue(xqc_connection_t *conn, uint64_t path_id)
{
    if (conn->enable_multipath == XQC_CONN_MP_ENABLED) {
        return xqc_write_mp_new_conn_id_frame_to_packet(conn, 0, path_id);
    }

    return xqc_write_new_conn_id_frame_to_packet(conn, 0);
}

/*
 * RFC 9000 Section 5.1.1 and draft-ietf-quic-multipath-10 Section 7.5
 * count issued CIDs per path. A failed attempt consumes no sequence number.
 */
static void
xqc_test_cid_retry(xqc_connection_t *conn, uint64_t path_id,
                   uint64_t expected_seq)
{
    xqc_cid_set_inner_t *set = xqc_get_path_cid_set(&conn->scid_set, path_id);
    xqc_list_head_t     *queue;
    xqc_list_head_t     *tail;
    xqc_packet_out_t    *out;
    uint64_t             unused;

    CU_ASSERT_PTR_NOT_NULL_FATAL(set);
    queue = &conn->conn_send_queue->sndq_send_packets_high_pri;
    tail = queue->prev;
    unused = set->unused_cnt;
    CU_ASSERT_EQUAL(set->largest_scid_seq_num, 0);

    xqc_test_random_source_ends(conn->engine->rand_generator);
    CU_ASSERT_EQUAL(xqc_test_cid_issue(conn, path_id), -XQC_EGENERATE_CID);
    CU_ASSERT_EQUAL(set->largest_scid_seq_num, 0);
    CU_ASSERT_EQUAL(set->unused_cnt, unused);
    CU_ASSERT_PTR_EQUAL(queue->prev, tail);

    CU_ASSERT_EQUAL_FATAL(xqc_test_cid_issue(conn, path_id), XQC_OK);
    CU_ASSERT_EQUAL(set->largest_scid_seq_num, expected_seq);
    CU_ASSERT_EQUAL(set->unused_cnt, unused + 1);
    CU_ASSERT_PTR_NOT_EQUAL_FATAL(queue->prev, tail);
    out = xqc_list_entry(queue->prev, xqc_packet_out_t, po_list);
    xqc_test_cid_check_frame(conn, out, path_id, expected_seq);
}

static void
xqc_test_cid_check_frame(xqc_connection_t *conn, xqc_packet_out_t *out,
                         uint64_t path_id, uint64_t expected_seq)
{
    xqc_packet_in_t in = {0};
    xqc_cid_t       cid;
    uint64_t        retire_prior_to, parsed_path;
    xqc_int_t       ret;

    in.pos = out->po_payload;
    in.last = out->po_buf + out->po_used_size;
    if (conn->enable_multipath == XQC_CONN_MP_ENABLED) {
        CU_ASSERT_FATAL(out->po_frame_types
                        & XQC_FRAME_BIT_MP_NEW_CONNECTION_ID);
        ret = xqc_parse_mp_new_conn_id_frame(&in, &cid, &retire_prior_to,
                                             &parsed_path, conn);
        CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
        CU_ASSERT_EQUAL(parsed_path, path_id);

    } else {
        CU_ASSERT_FATAL(out->po_frame_types & XQC_FRAME_BIT_NEW_CONNECTION_ID);
        ret = xqc_parse_new_conn_id_frame(&in, &cid, &retire_prior_to, conn);
        CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
    }
    CU_ASSERT_EQUAL(cid.cid_seq_num, expected_seq);
}

void
xqc_test_cid_random_retry(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_cid_retry(conn, XQC_INITIAL_PATH_ID, 1);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_mp_cid_random_retry(void)
{
    xqc_connection_t *conn = xqc_test_mp_cid_conn(1, 1);
    xqc_test_cid_retry(conn, XQC_INITIAL_PATH_ID, 1);
    xqc_test_cid_retry(conn, 1, 0);
    xqc_test_cid_retry(conn, 1, 1);
    xqc_engine_destroy(conn->engine);
}

static xqc_int_t
xqc_test_cid_recv_frame(xqc_connection_t *conn, unsigned char *frame,
    unsigned char *end)
{
    xqc_packet_in_t packet_in;

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pos = frame;
    packet_in.last = end;

    return xqc_process_frames(conn, &packet_in);
}


/*
 * Write a connection ID and a stateless reset token that are unique to
 * path_id and seq_num, as a NEW_CONNECTION_ID frame carries them.
 */
static unsigned char *
xqc_test_cid_put_new_cid(unsigned char *p, uint64_t path_id,
    uint64_t seq_num)
{
    *p++ = XQC_DEFAULT_CID_LEN;
    memset(p, 0x6d, XQC_DEFAULT_CID_LEN);
    p[0] = (unsigned char) path_id;
    p[1] = (unsigned char) seq_num;
    p += XQC_DEFAULT_CID_LEN;

    memset(p, 0xa5, XQC_STATELESS_RESET_TOKENLEN);
    p[0] = (unsigned char) path_id;
    p[1] = (unsigned char) seq_num;
    return p + XQC_STATELESS_RESET_TOKENLEN;
}


static xqc_int_t
xqc_test_cid_recv_mp_new_cid(xqc_connection_t *conn, uint64_t path_id,
    uint64_t seq_num, uint64_t retire_prior_to)
{
    unsigned char  frame[64];
    unsigned char *p = frame;

    p = xqc_put_varint(p, XQC_TRANS_FRAME_TYPE_MP_NEW_CONN_ID);
    p = xqc_put_varint(p, path_id);
    p = xqc_put_varint(p, seq_num);
    p = xqc_put_varint(p, retire_prior_to);
    p = xqc_test_cid_put_new_cid(p, path_id, seq_num);

    return xqc_test_cid_recv_frame(conn, frame, p);
}


static xqc_int_t
xqc_test_cid_recv_mp_retire_cid(xqc_connection_t *conn, uint64_t path_id,
    uint64_t seq_num)
{
    unsigned char  frame[16];
    unsigned char *p = frame;

    p = xqc_put_varint(p, XQC_TRANS_FRAME_TYPE_MP_RETIRE_CONN_ID);
    p = xqc_put_varint(p, path_id);
    p = xqc_put_varint(p, seq_num);

    return xqc_test_cid_recv_frame(conn, frame, p);
}

static void
xqc_test_mp_cid_retry_retired(uint64_t issued, xqc_bool_t expire)
{
    xqc_connection_t    *conn = xqc_test_mp_cid_conn(1, 1);
    xqc_cid_set_inner_t *set = xqc_get_path_cid_set(&conn->scid_set, 1);
    xqc_list_head_t     *queue, *pos;
    xqc_cid_inner_t     *cid;
    xqc_usec_t           deadline = 0;
    uint64_t             seq;

    CU_ASSERT_PTR_NOT_NULL_FATAL(set);
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->remote_settings.active_connection_id_limit = 2;
    /* Fill path 0 so that only path 1 needs replenishing. */
    CU_ASSERT_EQUAL_FATAL(xqc_test_cid_issue(conn, 0), XQC_OK);
    for (seq = 0; seq < issued; seq++) {
        CU_ASSERT_EQUAL_FATAL(xqc_test_cid_issue(conn, 1), XQC_OK);
    }

    for (seq = 0; seq < issued; seq++) {
        CU_ASSERT_EQUAL_FATAL(xqc_test_cid_recv_mp_retire_cid(conn, 1, seq),
                              XQC_OK);
        cid = xqc_get_inner_cid_by_seq(&conn->scid_set, seq, 1);
        CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
        CU_ASSERT_EQUAL(cid->state, XQC_CID_RETIRED);
        deadline = xqc_max(deadline, cid->retired_ts);
    }

    xqc_test_random_source_ends(conn->engine->rand_generator);
    CU_ASSERT_EQUAL(xqc_conn_try_add_new_conn_id(conn, 0), -XQC_EGENERATE_CID);
    CU_ASSERT_EQUAL(set->largest_scid_seq_num, issued - 1);
    CU_ASSERT_EQUAL(set->retired_cnt, issued);
    if (expire) {
        xqc_conn_timer_expire(conn, deadline + 1);
        CU_ASSERT_EQUAL(set->retired_cnt, 0);
    }

    CU_ASSERT_EQUAL(set->unused_cnt, 0);
    CU_ASSERT_EQUAL(set->used_cnt, 0);
    queue = &conn->conn_send_queue->sndq_send_packets_high_pri;
    pos = queue->prev;
    CU_ASSERT_EQUAL_FATAL(xqc_conn_try_add_new_conn_id(conn, 0), XQC_OK);
    CU_ASSERT_EQUAL(set->largest_scid_seq_num, issued + 1);
    CU_ASSERT_EQUAL(set->unused_cnt, 2);
    for (seq = issued; seq < issued + 2; seq++) {
        pos = pos->next;
        CU_ASSERT_PTR_NOT_EQUAL_FATAL(pos, queue);
        xqc_test_cid_check_frame(
            conn, xqc_list_entry(pos, xqc_packet_out_t, po_list), 1, seq);
    }

    CU_ASSERT_EQUAL(xqc_test_cid_recv_mp_retire_cid(conn, 1, issued), XQC_OK);
    CU_ASSERT_EQUAL(set->unused_cnt, 1);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_mp_cid_retirement_retry(void)
{
    xqc_test_mp_cid_retry_retired(2, XQC_FALSE);
    xqc_test_mp_cid_retry_retired(2, XQC_TRUE);
    /* A largest sequence of zero can also mean CID 0 was retired. */
    xqc_test_mp_cid_retry_retired(1, XQC_TRUE);
}

static xqc_int_t
xqc_test_cid_recv_max_path_id(xqc_connection_t *conn, uint64_t max_path_id)
{
    unsigned char  frame[16];
    unsigned char *p = frame;

    p = xqc_put_varint(p, XQC_TRANS_FRAME_TYPE_MAX_PATH_ID);
    p = xqc_put_varint(p, max_path_id);

    return xqc_test_cid_recv_frame(conn, frame, p);
}


static xqc_int_t
xqc_test_cid_recv_path_abandon(xqc_connection_t *conn, uint64_t path_id)
{
    unsigned char  frame[16];
    unsigned char *p = frame;

    p = xqc_put_varint(p, XQC_TRANS_FRAME_TYPE_MP_ABANDON);
    p = xqc_put_varint(p, path_id);
    p = xqc_put_varint(p, 0);  /* error code */
    p = xqc_put_varint(p, 0);  /* reason phrase length */

    return xqc_test_cid_recv_frame(conn, frame, p);
}


/* the number of packets queued for sending that carry frame_bit */
static int
xqc_test_cid_packets_with_frame(xqc_connection_t *conn,
    xqc_frame_type_bit_t frame_bit)
{
    int                 count = 0;
    xqc_list_head_t    *pos;
    xqc_packet_out_t   *packet_out;
    xqc_send_queue_t   *send_queue = conn->conn_send_queue;

    xqc_list_for_each(pos, &send_queue->sndq_send_packets) {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (packet_out->po_frame_types & frame_bit) {
            count++;
        }
    }

    xqc_list_for_each(pos, &send_queue->sndq_send_packets_high_pri) {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (packet_out->po_frame_types & frame_bit) {
            count++;
        }
    }

    return count;
}


/*
 * draft-ietf-quic-multipath-10 Section 3.5: the peer may issue connection IDs
 * for any path ID up to our limit, and they can arrive before the MAX_PATH_ID
 * that raises the peer's own limit. With our limit at 8 and the peer's at 2,
 * the connection IDs that the peer issues for path IDs 3 and 8 are kept, not
 * retired, and none of ours is issued for them. The peer's MAX_PATH_ID then
 * adds the remaining connection ID sets and keeps the stored connection IDs.
 */
void
xqc_test_mp_new_cid_above_curr_max_path_id()
{
    uint64_t            seq_num;
    xqc_int_t           ret;
    xqc_connection_t   *conn;

    conn = xqc_test_mp_cid_conn(8, 2);
    CU_ASSERT(xqc_get_path_cid_set(&conn->dcid_set, 3) == NULL);

    /* successive connection IDs for path ID 3 */
    for (seq_num = 0; seq_num < 3; seq_num++) {
        ret = xqc_test_cid_recv_mp_new_cid(conn, 3, seq_num, 0);
        CU_ASSERT(ret == XQC_OK);
    }
    ret = xqc_test_cid_recv_mp_new_cid(conn, 8, 0, 0);
    CU_ASSERT(ret == XQC_OK);

    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_cid_packets_with_frame(conn,
                  XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID) == 0);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->dcid_set, 3) == 3);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->dcid_set, 8) == 1);
    CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 3) == NULL);
    CU_ASSERT(conn->curr_max_path_id == 2);

    ret = xqc_test_cid_recv_max_path_id(conn, 8);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->curr_max_path_id == 8);
    CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 3) != NULL);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->dcid_set, 3) == 3);
    CU_ASSERT(xqc_cid_set_get_unused_cnt(&conn->dcid_set, 8) == 1);

    xqc_engine_destroy(conn->engine);
}


/*
 * A connection ID for a path ID above our limit is still a connection error
 * (draft-ietf-quic-multipath-10 Section 7), and neither it nor a malformed
 * frame for a path ID within the limit leaves a connection ID set behind.
 */
void
xqc_test_mp_new_cid_rejected_without_cid_set()
{
    xqc_int_t           ret;
    xqc_connection_t   *conn;

    conn = xqc_test_mp_cid_conn(8, 2);
    ret = xqc_test_cid_recv_mp_new_cid(conn, 9, 0, 0);
    CU_ASSERT(ret == -XQC_EILLEGAL_FRAME);
    CU_ASSERT(conn->conn_err == TRA_MP_PROTOCOL_VIOLATION);
    CU_ASSERT(xqc_get_path_cid_set(&conn->dcid_set, 9) == NULL);
    CU_ASSERT(xqc_test_cid_packets_with_frame(conn,
                  XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID) == 0);
    xqc_engine_destroy(conn->engine);

    /* RFC 9000 Section 19.15: Retire Prior To above the Sequence Number */
    conn = xqc_test_mp_cid_conn(8, 2);
    ret = xqc_test_cid_recv_mp_new_cid(conn, 3, 0, 1);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FRAME_ENCODING_ERROR);
    CU_ASSERT(xqc_get_path_cid_set(&conn->dcid_set, 3) == NULL);
    xqc_engine_destroy(conn->engine);
}


/*
 * draft-ietf-quic-multipath-10 Section 3.3: an abandoned path ID MUST NOT be
 * reused, and Section 3.3.4 lets the peer abandon a path ID that no path
 * used. With our limit at 8 and the peer's at 0, the peer abandons path ID 1
 * before or after the connection ID it issued for it arrives. Once its
 * MAX_PATH_ID allows path IDs up to 8, path ID 1 stays abandoned, and path
 * ID 2 is the next one to get our connection IDs and to open a path.
 */
void
xqc_test_mp_abandon_above_curr_max_path_id()
{
    int                     abandon_first;
    uint64_t                path_id;
    xqc_int_t               ret;
    xqc_connection_t       *conn;
    xqc_cid_set_inner_t    *inner_set;

    for (abandon_first = 0; abandon_first <= 1; abandon_first++) {
        conn = xqc_test_mp_cid_conn(8, 0);

        if (abandon_first) {
            ret = xqc_test_cid_recv_path_abandon(conn, 1);
            CU_ASSERT(ret == XQC_OK);
        }
        ret = xqc_test_cid_recv_mp_new_cid(conn, 1, 0, 0);
        CU_ASSERT(ret == XQC_OK);
        ret = xqc_test_cid_recv_mp_new_cid(conn, 2, 0, 0);
        CU_ASSERT(ret == XQC_OK);
        if (!abandon_first) {
            ret = xqc_test_cid_recv_path_abandon(conn, 1);
            CU_ASSERT(ret == XQC_OK);
        }

        ret = xqc_test_cid_recv_max_path_id(conn, 8);
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(conn->conn_err == 0);
        CU_ASSERT(conn->curr_max_path_id == 8);

        inner_set = xqc_get_path_cid_set(&conn->dcid_set, 1);
        CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
        CU_ASSERT(inner_set->set_state == XQC_CID_SET_ABANDONED);
        inner_set = xqc_get_path_cid_set(&conn->scid_set, 1);
        CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
        CU_ASSERT(inner_set->set_state == XQC_CID_SET_ABANDONED);

        inner_set = xqc_get_next_unused_path_cid_set(&conn->scid_set);
        CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
        CU_ASSERT(inner_set->path_id == 2);

        ret = xqc_write_mp_new_conn_id_frame_to_packet(conn, 0, 2);
        CU_ASSERT(ret == XQC_OK);
        xqc_cid_set_on_cid_acked(&conn->scid_set, 2, 0);
        ret = xqc_conn_get_available_path_id(conn, &path_id);
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(path_id == 2);

        xqc_engine_destroy(conn->engine);
    }
}


/*
 * A PATH_ABANDON frame for a path ID above our limit is a connection error
 * (draft-ietf-quic-multipath-10 Section 7), and neither it nor a truncated
 * frame adds connection ID sets.
 */
void
xqc_test_mp_abandon_rejected_without_cid_set()
{
    unsigned char       frame[16];
    unsigned char      *p;
    xqc_int_t           ret;
    xqc_connection_t   *conn;

    conn = xqc_test_mp_cid_conn(8, 0);
    ret = xqc_test_cid_recv_path_abandon(conn, 9);
    CU_ASSERT(ret == -XQC_EILLEGAL_FRAME);
    CU_ASSERT(conn->conn_err == TRA_MP_PROTOCOL_VIOLATION);
    CU_ASSERT(xqc_get_path_cid_set(&conn->dcid_set, 9) == NULL);
    CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 9) == NULL);
    xqc_engine_destroy(conn->engine);

    /* the frame ends before its Error Code */
    conn = xqc_test_mp_cid_conn(8, 0);
    p = frame;
    p = xqc_put_varint(p, XQC_TRANS_FRAME_TYPE_MP_ABANDON);
    p = xqc_put_varint(p, 1);
    ret = xqc_test_cid_recv_frame(conn, frame, p);
    CU_ASSERT(ret != XQC_OK);
    CU_ASSERT(xqc_get_path_cid_set(&conn->dcid_set, 1) == NULL);
    CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 1) == NULL);
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9000 Section 19.16, applied per path by draft-ietf-quic-multipath-10
 * Section 7.6: retiring a sequence number greater than any sent is a
 * PROTOCOL_VIOLATION. A connection ID issued for path ID 1 is retired, while
 * path ID 3, within our limit but above the peer's, has none of ours.
 */
void
xqc_test_mp_retire_cid_without_cid_set()
{
    xqc_int_t           ret;
    xqc_cid_inner_t    *inner_cid;
    xqc_connection_t   *conn;

    conn = xqc_test_mp_cid_conn(8, 2);

    ret = xqc_write_mp_new_conn_id_frame_to_packet(conn, 0, 1);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_test_cid_recv_mp_retire_cid(conn, 1, 0);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    inner_cid = xqc_get_inner_cid_by_seq(&conn->scid_set, 0, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_cid);
    CU_ASSERT(inner_cid->state == XQC_CID_RETIRED);

    ret = xqc_test_cid_recv_mp_retire_cid(conn, 3, 0);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_PROTOCOL_VIOLATION);

    xqc_engine_destroy(conn->engine);
}


/*
 * A failed connection ID set lookup is an internal error. It must neither
 * retire the connection ID of a NEW_CONNECTION_ID frame nor accept a
 * RETIRE_CONNECTION_ID frame. The sets of path ID 0 exist for the whole
 * connection, so they are unlinked to make the lookups fail.
 */
void
xqc_test_cid_set_lookup_error()
{
    xqc_int_t               ret;
    unsigned char           frame[64];
    unsigned char          *p;
    xqc_connection_t       *conn;
    xqc_cid_set_inner_t    *inner_set;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    inner_set = xqc_get_path_cid_set(&conn->dcid_set, XQC_INITIAL_PATH_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
    xqc_list_del_init(&inner_set->next);

    p = frame;
    *p++ = 0x18;  /* NEW_CONNECTION_ID */
    *p++ = 0x01;  /* sequence number */
    *p++ = 0x00;  /* retire prior to */
    p = xqc_test_cid_put_new_cid(p, XQC_INITIAL_PATH_ID, 1);
    ret = xqc_test_cid_recv_frame(conn, frame, p);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_INTERNAL_ERROR);
    CU_ASSERT(xqc_test_cid_packets_with_frame(conn,
                  XQC_FRAME_BIT_RETIRE_CONNECTION_ID) == 0);

    xqc_list_add_tail(&inner_set->next, &conn->dcid_set.cid_set_list);
    xqc_engine_destroy(conn->engine);

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    inner_set = xqc_get_path_cid_set(&conn->scid_set, XQC_INITIAL_PATH_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
    xqc_list_del_init(&inner_set->next);

    p = frame;
    *p++ = 0x19;  /* RETIRE_CONNECTION_ID */
    *p++ = 0x00;  /* sequence number */
    ret = xqc_test_cid_recv_frame(conn, frame, p);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_INTERNAL_ERROR);

    xqc_list_add_tail(&inner_set->next, &conn->scid_set.cid_set_list);
    xqc_engine_destroy(conn->engine);
}

/* a NEW_CONNECTION_ID frame (path ID 0) from the server */
static xqc_int_t
xqc_test_cid_recv_new_cid0(xqc_connection_t *conn, uint64_t seq_num,
                           uint64_t retire_prior_to)
{
    unsigned char  frame[64];
    unsigned char *p = frame;

    p = xqc_put_varint(p, 0x18);
    p = xqc_put_varint(p, seq_num);
    p = xqc_put_varint(p, retire_prior_to);
    p = xqc_test_cid_put_new_cid(p, XQC_INITIAL_PATH_ID, seq_num);

    return xqc_test_cid_recv_frame(conn, frame, p);
}

/*
 * RFC 9000 Section 7.2: once the server's Initial gives its connection ID,
 * the client sends with it and forgets the one it chose for its first
 * Initial, which the server never issued (Section 5.1.1). Only the server's
 * handshake connection ID stays, counted toward active_connection_id_limit
 * (Section 18.2): at a limit of 2, one more connection ID fits.
 */
void
xqc_test_cid_confirm_drops_client_first_dcid(void)
{
    xqc_cid_t            first_dcid;
    xqc_packet_t         pkt;
    xqc_connection_t    *conn;
    xqc_cid_set_inner_t *inner_set;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->local_settings.active_connection_id_limit = 2;
    xqc_cid_copy(&first_dcid, &conn->original_dcid);

    memset(&pkt, 0, sizeof(pkt));
    pkt.pkt_scid.cid_len = XQC_DEFAULT_CID_LEN;
    memset(pkt.pkt_scid.cid_buf, 0x5c, XQC_DEFAULT_CID_LEN);
    CU_ASSERT(xqc_conn_confirm_cid(conn, &pkt) == XQC_OK);

    inner_set = xqc_get_path_cid_set(&conn->dcid_set, XQC_INITIAL_PATH_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
    CU_ASSERT(inner_set->used_cnt == 1);
    CU_ASSERT(inner_set->original_cid_cnt == 0);
    CU_ASSERT(
        xqc_cid_in_cid_set(&conn->dcid_set, &first_dcid, XQC_INITIAL_PATH_ID)
        == NULL);
    CU_ASSERT(xqc_cid_is_equal(&conn->dcid_set.current_dcid, &pkt.pkt_scid)
              == XQC_OK);

    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 1, 0) == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * A server may keep as its own the connection ID that the client chose for
 * its first Initial (RFC 9000 Section 7.2): it is then the server's handshake
 * connection ID, which active_connection_id_limit counts (Section 18.2). At
 * a limit of 2, the second connection ID from NEW_CONNECTION_ID frames is one
 * too many, a CONNECTION_ID_LIMIT_ERROR (Section 5.1.1); the client used to
 * leave that connection ID out of the count, and accepted it.
 */
void
xqc_test_cid_confirm_server_keeps_client_first_dcid(void)
{
    xqc_packet_t         pkt;
    xqc_connection_t    *conn;
    xqc_cid_set_inner_t *inner_set;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->local_settings.active_connection_id_limit = 2;

    memset(&pkt, 0, sizeof(pkt));
    xqc_cid_copy(&pkt.pkt_scid, &conn->original_dcid);
    CU_ASSERT(xqc_conn_confirm_cid(conn, &pkt) == XQC_OK);

    inner_set = xqc_get_path_cid_set(&conn->dcid_set, XQC_INITIAL_PATH_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
    CU_ASSERT(inner_set->used_cnt == 1);
    CU_ASSERT(inner_set->original_cid_cnt == 0);

    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 1, 0) == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 2, 0) == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    xqc_engine_destroy(conn->engine);
}

/*
 * conn, a client connection, gets an active_connection_id_limit of limit and
 * the server's first Initial, which gives the server's connection ID: a new
 * one or, with keep_first_dcid, the one that the client chose for its first
 * Initial, which a server may keep as its own (RFC 9000 Section 7.2).
 */
static void
xqc_test_cid_confirm(xqc_connection_t *conn, xqc_bool_t keep_first_dcid,
                     uint64_t limit)
{
    xqc_packet_t pkt;

    conn->local_settings.active_connection_id_limit = limit;

    memset(&pkt, 0, sizeof(pkt));
    if (keep_first_dcid) {
        xqc_cid_copy(&pkt.pkt_scid, &conn->original_dcid);

    } else {
        pkt.pkt_scid.cid_len = XQC_DEFAULT_CID_LEN;
        memset(pkt.pkt_scid.cid_buf, 0x5c, XQC_DEFAULT_CID_LEN);
    }
    CU_ASSERT_FATAL(xqc_conn_confirm_cid(conn, &pkt) == XQC_OK);
}

/* a client connection that xqc_test_cid_confirm() set up */
static xqc_connection_t *
xqc_test_cid_confirmed_conn(xqc_bool_t keep_first_dcid, uint64_t limit)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_cid_confirm(conn, keep_first_dcid, limit);

    return conn;
}

/* the same with multipath draft-10 negotiated, for path IDs 0 and 1 */
static xqc_connection_t *
xqc_test_cid_mp_confirmed_conn(xqc_bool_t keep_first_dcid, uint64_t limit)
{
    xqc_connection_t *conn;

    conn = xqc_test_mp_cid_conn(1, 1);
    xqc_test_cid_confirm(conn, keep_first_dcid, limit);

    return conn;
}

/*
 * a NEW_CONNECTION_ID frame or, with mp, an MP_NEW_CONNECTION_ID frame for
 * path ID 0, which draft-ietf-quic-multipath-10 Section 3.5 both allows
 */
static xqc_int_t
xqc_test_cid_recv_path0_new_cid(xqc_connection_t *conn, xqc_bool_t mp,
                                uint64_t seq_num, uint64_t retire_prior_to)
{
    if (mp) {
        return xqc_test_cid_recv_mp_new_cid(conn, XQC_INITIAL_PATH_ID, seq_num,
                                            retire_prior_to);
    }

    return xqc_test_cid_recv_new_cid0(conn, seq_num, retire_prior_to);
}

/*
 * RFC 9000 Section 5.1.1: at the limit, with the handshake connection ID
 * (sequence number 0) and the next ones stored, a NEW_CONNECTION_ID frame
 * with the next sequence number and a Retire Prior To of 1 replaces the
 * handshake connection ID, retired before the new one is added (Section
 * 5.1.2): the client switches to sequence number 1, sends one
 * RETIRE_CONNECTION_ID frame and keeps the connection. One more connection
 * ID that retires nothing is still a CONNECTION_ID_LIMIT_ERROR. With mp, the
 * frames are MP_NEW_CONNECTION_ID and MP_RETIRE_CONNECTION_ID frames for
 * path ID 0, whose Retire Prior To applies to the connection IDs of path
 * ID 0 (draft-ietf-quic-multipath-10 Section 7.5).
 */
static void
xqc_test_cid_replace_path0_at_limit(xqc_connection_t *conn, xqc_bool_t mp,
                                    uint64_t limit)
{
    uint64_t seq_num;

    for (seq_num = 1; seq_num < limit; seq_num++) {
        CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, seq_num, 0)
                  == XQC_OK);
    }

    CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, limit, 1) == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num == 1);
    CU_ASSERT(xqc_test_cid_packets_with_frame(
                  conn, mp ? XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID
                           : XQC_FRAME_BIT_RETIRE_CONNECTION_ID)
              == 1);

    CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, limit + 1, 1)
              == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    xqc_engine_destroy(conn->engine);
}

/* without multipath */
static void
xqc_test_cid_replace_at_limit(xqc_bool_t keep_first_dcid, uint64_t limit)
{
    xqc_test_cid_replace_path0_at_limit(
        xqc_test_cid_confirmed_conn(keep_first_dcid, limit), XQC_FALSE, limit);
}

/* the server's own handshake connection ID, at a limit of 2 and of 8 */
void
xqc_test_cid_replace_handshake_cid_at_limit(void)
{
    xqc_test_cid_replace_at_limit(XQC_FALSE, 2);
    xqc_test_cid_replace_at_limit(XQC_FALSE, XQC_CONN_ACTIVE_CID_LIMIT);
}

/* the same when the server kept the client's first DCID as its own */
void
xqc_test_cid_replace_kept_first_dcid_at_limit(void)
{
    xqc_test_cid_replace_at_limit(XQC_TRUE, 2);
    xqc_test_cid_replace_at_limit(XQC_TRUE, XQC_CONN_ACTIVE_CID_LIMIT);
}

/*
 * With multipath negotiated, NEW_CONNECTION_ID and MP_NEW_CONNECTION_ID
 * frames for path ID 0 replace the handshake connection ID at the limit
 * alike (draft-ietf-quic-multipath-10 Section 3.5).
 */
static void
xqc_test_cid_mp_replace_at_limit(xqc_bool_t keep_first_dcid, uint64_t limit)
{
    xqc_test_cid_replace_path0_at_limit(
        xqc_test_cid_mp_confirmed_conn(keep_first_dcid, limit), XQC_FALSE,
        limit);
    xqc_test_cid_replace_path0_at_limit(
        xqc_test_cid_mp_confirmed_conn(keep_first_dcid, limit), XQC_TRUE,
        limit);
}

/* the server's own handshake connection ID, at a limit of 2 and of 8 */
void
xqc_test_cid_mp_replace_handshake_cid_at_limit(void)
{
    xqc_test_cid_mp_replace_at_limit(XQC_FALSE, 2);
    xqc_test_cid_mp_replace_at_limit(XQC_FALSE, XQC_CONN_ACTIVE_CID_LIMIT);
}

/* the same when the server kept the client's first DCID as its own */
void
xqc_test_cid_mp_replace_kept_first_dcid_at_limit(void)
{
    xqc_test_cid_mp_replace_at_limit(XQC_TRUE, 2);
    xqc_test_cid_mp_replace_at_limit(XQC_TRUE, XQC_CONN_ACTIVE_CID_LIMIT);
}

/* the number of connection IDs path_id has in cid_set, in any state */
static size_t
xqc_test_cid_stored(xqc_cid_set_t *cid_set, uint64_t path_id)
{
    size_t               n = 0;
    xqc_list_head_t     *pos;
    xqc_cid_set_inner_t *inner_set;

    inner_set = xqc_get_path_cid_set(cid_set, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_set);
    xqc_list_for_each(pos, &inner_set->cid_list)
    {
        n++;
    }
    return n;
}

/* the number of entries conn has in hash_tab, one of the engine's hashes */
static size_t
xqc_test_cid_hashed(xqc_str_hash_table_t *hash_tab, xqc_connection_t *conn)
{
    size_t               i, n = 0;
    xqc_str_hash_node_t *node;

    for (i = 0; i < hash_tab->count; i++) {
        for (node = hash_tab->list[i]; node != NULL; node = node->next) {
            if (node->element.value == conn) {
                n++;
            }
        }
    }
    return n;
}

/*
 * the peer acknowledges the (MP_)RETIRE_CONNECTION_ID frames conn has
 * queued
 */
static void
xqc_test_cid_ack_retire_frames(xqc_connection_t *conn)
{
    xqc_list_head_t  *pos;
    xqc_packet_out_t *packet_out;
    xqc_send_queue_t *send_queue = conn->conn_send_queue;

    xqc_list_for_each(pos, &send_queue->sndq_send_packets_high_pri)
    {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if ((packet_out->po_frame_types
             & (XQC_FRAME_BIT_RETIRE_CONNECTION_ID
                | XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID))
            && !packet_out->po_acked)
        {
            xqc_send_ctl_on_packet_acked(conn->conn_initial_path->path_send_ctl,
                                         packet_out, 0, 0);
        }
    }
}

/*
 * the peer acknowledges the packet whose MP_RETIRE_CONNECTION_ID frame
 * retires sequence number seq_num of path_id
 */
static void
xqc_test_cid_ack_mp_retire_frame(xqc_connection_t *conn, uint64_t path_id,
                                 uint64_t seq_num)
{
    int               acked = 0;
    uint64_t          frame_seq_num, frame_path_id;
    xqc_list_head_t  *pos;
    xqc_packet_in_t   packet_in;
    xqc_packet_out_t *packet_out;
    xqc_send_queue_t *send_queue = conn->conn_send_queue;

    xqc_list_for_each(pos, &send_queue->sndq_send_packets_high_pri)
    {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (!(packet_out->po_frame_types
              & XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID))
        {
            continue;
        }

        memset(&packet_in, 0, sizeof(packet_in));
        packet_in.pos = packet_out->po_payload;
        packet_in.last = packet_out->po_buf + packet_out->po_used_size;
        CU_ASSERT_FATAL(xqc_parse_mp_retire_conn_id_frame(
                            &packet_in, &frame_seq_num, &frame_path_id)
                        == XQC_OK);
        if (frame_path_id == path_id && frame_seq_num == seq_num) {
            xqc_send_ctl_on_packet_acked(conn->conn_initial_path->path_send_ctl,
                                         packet_out, 0, 0);
            acked++;
        }
    }

    CU_ASSERT(acked == 1);
}

/* the state of the peer's connection ID of path_id with sequence seq_num */
static xqc_cid_state_t
xqc_test_cid_state(xqc_connection_t *conn, uint64_t path_id, uint64_t seq_num)
{
    xqc_cid_inner_t *inner_cid;

    inner_cid = xqc_get_inner_cid_by_seq(&conn->dcid_set, seq_num, path_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_cid);
    return inner_cid->state;
}

#define XQC_TEST_CID_ROTATIONS 100

/*
 * A server may rotate its connection IDs with each NEW_CONNECTION_ID frame:
 * at a limit of 2, sequence number n with Retire Prior To n - 1, which the
 * client follows by switching to the spare one. Each retired connection ID
 * is forgotten once the RETIRE_CONNECTION_ID frame retiring it is
 * acknowledged, with its entries in the engine's DCID and stateless reset
 * token hashes: two connection IDs stay, whatever the number of rotations.
 */
void
xqc_test_cid_retired_freed_when_acked(void)
{
    uint64_t          n;
    xqc_engine_t     *engine;
    xqc_connection_t *conn;

    conn = xqc_test_cid_confirmed_conn(XQC_FALSE, 2);
    engine = conn->engine;
    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 1, 0) == XQC_OK);

    for (n = 2; n <= XQC_TEST_CID_ROTATIONS + 1; n++) {
        CU_ASSERT_FATAL(xqc_test_cid_recv_new_cid0(conn, n, n - 1) == XQC_OK);
        xqc_test_cid_ack_retire_frames(conn);
    }

    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num
              == XQC_TEST_CID_ROTATIONS);
    CU_ASSERT(xqc_test_cid_stored(&conn->dcid_set, XQC_INITIAL_PATH_ID) == 2);
    CU_ASSERT(xqc_test_cid_hashed(engine->conns_hash_dcid, conn) == 2);
    CU_ASSERT(xqc_test_cid_hashed(engine->conns_hash_sr_token, conn) == 2);

    xqc_engine_destroy(engine);
}

/*
 * RFC 9000 Section 5.1.2: "An endpoint SHOULD limit the number of
 * connection IDs it has retired locally for which RETIRE_CONNECTION_ID
 * frames have not yet been acknowledged", allowing "at least twice the
 * value of the active_connection_id_limit", and MAY close the connection
 * with CONNECTION_ID_LIMIT_ERROR past it. At a limit of 2, a server that
 * rotates its connection IDs but acknowledges none of these frames gets
 * four retirements, each with its frame, then that error.
 */
void
xqc_test_cid_retired_unacked_limit(void)
{
    uint64_t          n;
    xqc_connection_t *conn;

    conn = xqc_test_cid_confirmed_conn(XQC_FALSE, 2);
    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 1, 0) == XQC_OK);

    for (n = 2; n <= 5; n++) {
        CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, n, n - 1) == XQC_OK);
    }
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_cid_packets_with_frame(
                  conn, XQC_FRAME_BIT_RETIRE_CONNECTION_ID)
              == 4);

    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 6, 5) == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9000 Section 10.3.1: "An endpoint MUST NOT check for any stateless
 * reset tokens associated with connection IDs it has not used or for
 * connection IDs that have been retired." Once Retire Prior To retires
 * sequence number 1, a stateless reset with its token leaves the
 * connection open; one with the token of sequence number 2, in use, ends
 * it.
 */
void
xqc_test_cid_retired_reset_token_ignored(void)
{
    uint8_t           retired[XQC_STATELESS_RESET_TOKENLEN];
    uint8_t           in_use[XQC_STATELESS_RESET_TOKENLEN];
    xqc_cid_inner_t  *inner_cid;
    xqc_connection_t *conn;

    conn = xqc_test_cid_confirmed_conn(XQC_FALSE, 2);
    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 1, 0) == XQC_OK);
    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 2, 1) == XQC_OK);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num == 1);

    inner_cid
        = xqc_get_inner_cid_by_seq(&conn->dcid_set, 1, XQC_INITIAL_PATH_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_cid);
    memcpy(retired, inner_cid->cid.sr_token, sizeof(retired));
    inner_cid
        = xqc_get_inner_cid_by_seq(&conn->dcid_set, 2, XQC_INITIAL_PATH_ID);
    CU_ASSERT_PTR_NOT_NULL_FATAL(inner_cid);
    memcpy(in_use, inner_cid->cid.sr_token, sizeof(in_use));

    CU_ASSERT(xqc_test_cid_recv_new_cid0(conn, 3, 2) == XQC_OK);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num == 2);

    CU_ASSERT(xqc_conn_handle_stateless_reset(conn, retired) == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(conn->conn_state < XQC_CONN_STATE_DRAINING);

    CU_ASSERT(xqc_conn_handle_stateless_reset(conn, in_use) == XQC_OK);
    CU_ASSERT(conn->conn_err == XQC_ESTATELESS_RESET);

    xqc_engine_destroy(conn->engine);
}

/*
 * With multipath negotiated, a server may issue the connection IDs of path
 * ID 0 with NEW_CONNECTION_ID and MP_NEW_CONNECTION_ID frames alike
 * (draft-ietf-quic-multipath-10 Section 3.5), and the client retires them
 * with the RETIRE_CONNECTION_ID or MP_RETIRE_CONNECTION_ID frame for path
 * ID 0 that matches the frame raising Retire Prior To. The server fills the
 * limit, then rotates its connection IDs: sequence number n with Retire
 * Prior To n - limit + 1. It switches frame type every limit frames, so that
 * each connection ID it retires was issued with a frame of the other type.
 * Each retired connection ID is forgotten once the frame retiring it is
 * acknowledged, with its entries in the engine's hashes: limit connection
 * IDs stay, whatever the number of rotations, and one more connection ID
 * that retires nothing is CONNECTION_ID_LIMIT_ERROR (RFC 9000 Section
 * 5.1.1).
 */
static void
xqc_test_cid_mp_mixed_rotation(uint64_t limit)
{
    uint64_t          n, retire_prior_to = 0;
    xqc_bool_t        mp;
    xqc_engine_t     *engine;
    xqc_connection_t *conn;

    conn = xqc_test_cid_mp_confirmed_conn(XQC_TRUE, limit);
    engine = conn->engine;
    for (n = 1; n < limit + XQC_TEST_CID_ROTATIONS; n++) {
        mp = (n / limit) % 2 == 1;
        if (n >= limit) {
            retire_prior_to = n - limit + 1;
        }
        CU_ASSERT_FATAL(
            xqc_test_cid_recv_path0_new_cid(conn, mp, n, retire_prior_to)
            == XQC_OK);
        xqc_test_cid_ack_retire_frames(conn);
    }

    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num
              == XQC_TEST_CID_ROTATIONS);
    CU_ASSERT(xqc_test_cid_stored(&conn->dcid_set, XQC_INITIAL_PATH_ID)
              == limit);
    CU_ASSERT(xqc_test_cid_hashed(engine->conns_hash_dcid, conn) == limit);
    CU_ASSERT(xqc_test_cid_hashed(engine->conns_hash_sr_token, conn) == limit);

    mp = (n / limit) % 2 == 1;
    CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, n, retire_prior_to)
              == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    xqc_engine_destroy(engine);
}

/* at a limit of 2 and of 8 */
void
xqc_test_cid_mp_mixed_rotation_at_limit(void)
{
    xqc_test_cid_mp_mixed_rotation(2);
    xqc_test_cid_mp_mixed_rotation(XQC_CONN_ACTIVE_CID_LIMIT);
}

/*
 * draft-ietf-quic-multipath-10 Section 7.6: sequence numbers are per path
 * ID, and "The MP_RETIRE_CONNECTION_ID frame retires the Connection ID with
 * the specified Path ID and sequence number." With sequence number 0
 * retired on path IDs 0 and 1, the acknowledgment of the frame retiring one
 * of them forgets that one only, whichever path ID comes first.
 */
void
xqc_test_cid_mp_retired_freed_by_path_id(void)
{
    uint64_t          first, other;
    xqc_connection_t *conn;

    for (first = 0; first <= 1; first++) {
        other = 1 - first;

        conn = xqc_test_cid_mp_confirmed_conn(XQC_TRUE, 2);
        CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 0, 1, 0) == XQC_OK);
        CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 1, 0, 0) == XQC_OK);
        CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 1, 1, 0) == XQC_OK);
        CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 0, 2, 1) == XQC_OK);
        CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 1, 2, 1) == XQC_OK);
        CU_ASSERT(conn->conn_err == 0);

        xqc_test_cid_ack_mp_retire_frame(conn, first, 0);
        CU_ASSERT(xqc_get_inner_cid_by_seq(&conn->dcid_set, 0, first) == NULL);
        CU_ASSERT(xqc_test_cid_state(conn, other, 0) == XQC_CID_RETIRED);

        xqc_test_cid_ack_mp_retire_frame(conn, other, 0);
        CU_ASSERT(xqc_get_inner_cid_by_seq(&conn->dcid_set, 0, other) == NULL);
        CU_ASSERT(xqc_test_cid_stored(&conn->dcid_set, 0) == 2);
        CU_ASSERT(xqc_test_cid_stored(&conn->dcid_set, 1) == 2);

        xqc_engine_destroy(conn->engine);
    }
}

/*
 * The limit on connection IDs retired and awaiting the acknowledgment of
 * their frames (RFC 9000 Section 5.1.2) applies to MP_RETIRE_CONNECTION_ID
 * frames too: at a limit of 2, a server that rotates the connection IDs of
 * path ID 0 with MP_NEW_CONNECTION_ID frames but acknowledges none of the
 * MP_RETIRE_CONNECTION_ID frames gets four retirements, each with its frame,
 * then CONNECTION_ID_LIMIT_ERROR.
 */
void
xqc_test_cid_mp_retired_unacked_limit(void)
{
    uint64_t          n;
    xqc_connection_t *conn;

    conn = xqc_test_cid_mp_confirmed_conn(XQC_TRUE, 2);
    CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 0, 1, 0) == XQC_OK);

    for (n = 2; n <= 5; n++) {
        CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 0, n, n - 1) == XQC_OK);
    }
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_cid_packets_with_frame(
                  conn, XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID)
              == 4);

    CU_ASSERT(xqc_test_cid_recv_mp_new_cid(conn, 0, 6, 5) == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9000 Section 5.1.2: the connection IDs below an increased Retire Prior
 * To are retired "before adding the newly provided connection ID to the set
 * of active connection IDs. This ordering allows an endpoint to replace all
 * active connection IDs without the possibility of a peer having no available
 * connection IDs". At the limit, a NEW_CONNECTION_ID frame with sequence
 * number limit and Retire Prior To limit retires all of them, the handshake
 * connection ID in use included: the client sends with the new one, sends one
 * RETIRE_CONNECTION_ID frame for each retired one, and keeps the connection.
 * With mp, multipath is negotiated and the frames are MP_NEW_CONNECTION_ID
 * and MP_RETIRE_CONNECTION_ID frames for path ID 0, which the initial path
 * uses.
 */
static void
xqc_test_cid_replace_all_at_limit(xqc_bool_t mp, uint64_t limit)
{
    uint64_t          seq_num;
    xqc_connection_t *conn;

    if (mp) {
        conn = xqc_test_cid_mp_confirmed_conn(XQC_FALSE, limit);

    } else {
        conn = xqc_test_cid_confirmed_conn(XQC_FALSE, limit);
    }

    for (seq_num = 1; seq_num < limit; seq_num++) {
        CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, seq_num, 0)
                  == XQC_OK);
    }

    CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, limit, limit)
              == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    for (seq_num = 0; seq_num < limit; seq_num++) {
        CU_ASSERT(xqc_test_cid_state(conn, XQC_INITIAL_PATH_ID, seq_num)
                  == XQC_CID_RETIRED);
    }
    CU_ASSERT(xqc_test_cid_state(conn, XQC_INITIAL_PATH_ID, limit)
              == XQC_CID_USED);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num == limit);
    CU_ASSERT(xqc_test_cid_packets_with_frame(
                  conn, mp ? XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID
                           : XQC_FRAME_BIT_RETIRE_CONNECTION_ID)
              == (int)limit);

    xqc_engine_destroy(conn->engine);
}

/* at a limit of 2 and of 8 */
void
xqc_test_retire_prior_to_full_set(void)
{
    xqc_test_cid_replace_all_at_limit(XQC_FALSE, 2);
    xqc_test_cid_replace_all_at_limit(XQC_FALSE, XQC_CONN_ACTIVE_CID_LIMIT);
}

/* the same with MP_NEW_CONNECTION_ID frames for path ID 0 */
void
xqc_test_mp_retire_prior_to_full_set(void)
{
    xqc_test_cid_replace_all_at_limit(XQC_TRUE, 2);
    xqc_test_cid_replace_all_at_limit(XQC_TRUE, XQC_CONN_ACTIVE_CID_LIMIT);
}

/*
 * A frame may repeat a stored connection ID with an increased Retire Prior
 * To, as when the peer sends it again with its current one. The connection
 * IDs below it are retired all the same: at a limit of 2, the frame of
 * sequence number 1 comes again with a Retire Prior To of 1, and the client
 * sends the retirement frame of sequence number 0 and switches to 1.
 */
static void
xqc_test_cid_repeated_new_cid_retires(xqc_bool_t mp)
{
    xqc_connection_t *conn;

    if (mp) {
        conn = xqc_test_cid_mp_confirmed_conn(XQC_FALSE, 2);

    } else {
        conn = xqc_test_cid_confirmed_conn(XQC_FALSE, 2);
    }

    CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, 1, 0) == XQC_OK);
    CU_ASSERT(xqc_test_cid_recv_path0_new_cid(conn, mp, 1, 1) == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_cid_state(conn, XQC_INITIAL_PATH_ID, 0)
              == XQC_CID_RETIRED);
    CU_ASSERT(conn->conn_initial_path->path_dcid.cid_seq_num == 1);
    CU_ASSERT(xqc_test_cid_packets_with_frame(
                  conn, mp ? XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID
                           : XQC_FRAME_BIT_RETIRE_CONNECTION_ID)
              == 1);

    xqc_engine_destroy(conn->engine);
}

/* NEW_CONNECTION_ID, and MP_NEW_CONNECTION_ID frames for path ID 0 */
void
xqc_test_retire_prior_to_repeated_cid(void)
{
    xqc_test_cid_repeated_new_cid_retires(XQC_FALSE);
    xqc_test_cid_repeated_new_cid_retires(XQC_TRUE);
}
