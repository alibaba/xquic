/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_flow_ctl_test.h"
#include <CUnit/CUnit.h>
#include <stdint.h>
#include <string.h>
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_timer.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"

/*
 * Place the receive limit less than one window below the bound so a single
 * growth step has to cross it.
 */
#define XQC_TEST_FC_NEAR_LIMIT (XQC_MAX_FLOW_CONTROL_WINDOW - 100)

#define XQC_TEST_FC_CREDIT (1024 * 1024)

static xqc_stream_t *xqc_test_flow_ctl_send_stream(uint64_t stream_credit,
                                                   uint64_t conn_credit);

static const xqc_po_stream_frame_t *
xqc_test_flow_ctl_queued_fin(xqc_stream_t *stream);

static xqc_bool_t xqc_test_flow_ctl_queued_blocked(xqc_connection_t *conn);

/**
 * Test: xqc_clamp_to_max_flow_ctl bounds every input at the RFC 9000
 * variable-length integer maximum and leaves smaller values untouched.
 */
void
xqc_test_flow_ctl_clamp_boundary(void)
{
    CU_ASSERT_EQUAL(XQC_MAX_FLOW_CONTROL_WINDOW, ((uint64_t)1 << 62) - 1);

    /* below the bound passes through unchanged */
    CU_ASSERT_EQUAL(xqc_clamp_to_max_flow_ctl(0), 0);
    CU_ASSERT_EQUAL(xqc_clamp_to_max_flow_ctl(XQC_MAX_RECV_WINDOW), XQC_MAX_RECV_WINDOW);
    CU_ASSERT_EQUAL(xqc_clamp_to_max_flow_ctl(XQC_MAX_FLOW_CONTROL_WINDOW - 1),
                    XQC_MAX_FLOW_CONTROL_WINDOW - 1);

    /* exactly at the bound passes through unchanged */
    CU_ASSERT_EQUAL(xqc_clamp_to_max_flow_ctl(XQC_MAX_FLOW_CONTROL_WINDOW),
                    XQC_MAX_FLOW_CONTROL_WINDOW);

    /* one above the bound, and far above it, are clamped */
    CU_ASSERT_EQUAL(xqc_clamp_to_max_flow_ctl(XQC_MAX_FLOW_CONTROL_WINDOW + 1),
                    XQC_MAX_FLOW_CONTROL_WINDOW);
    CU_ASSERT_EQUAL(xqc_clamp_to_max_flow_ctl(UINT64_MAX), XQC_MAX_FLOW_CONTROL_WINDOW);
}


/**
 * Test: the stream-level growth path in xqc_stream_do_recv_flow_ctl stops at
 * the variable-length integer maximum instead of advertising a larger
 * MAX_STREAM_DATA value.
 */
void
xqc_test_stream_flow_ctl_clamp(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    /* keep the window-sizing branches deterministic */
    stream->recv_rate_bytes_per_sec = 0;
    stream->stream_flow_ctl.fc_last_window_update_time = 0;

    /* the whole window has been consumed, so growth is due */
    stream->stream_flow_ctl.fc_max_stream_data_can_recv = XQC_TEST_FC_NEAR_LIMIT;
    stream->stream_data_in.next_read_offset = XQC_TEST_FC_NEAR_LIMIT;
    stream->stream_flow_ctl.fc_stream_recv_window_size = XQC_MAX_RECV_WINDOW;

    CU_ASSERT_EQUAL(xqc_stream_do_recv_flow_ctl(stream), XQC_OK);

    CU_ASSERT_EQUAL(stream->stream_flow_ctl.fc_max_stream_data_can_recv,
                    XQC_MAX_FLOW_CONTROL_WINDOW);

    xqc_engine_destroy(conn->engine);
}


/**
 * Test: the connection-level growth path in xqc_stream_do_recv_flow_ctl stops
 * at the variable-length integer maximum instead of advertising a larger
 * MAX_DATA value.
 */
void
xqc_test_conn_flow_ctl_clamp(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    /* leave the stream window fully free so only the connection level grows */
    stream->recv_rate_bytes_per_sec = 0;
    stream->stream_flow_ctl.fc_stream_recv_window_size = XQC_MAX_RECV_WINDOW;
    stream->stream_flow_ctl.fc_max_stream_data_can_recv = XQC_MAX_RECV_WINDOW;
    stream->stream_data_in.next_read_offset = 0;

    conn->conn_settings.recv_rate_bytes_per_sec = 0;
    conn->conn_flow_ctl.fc_last_window_update_time = 0;
    conn->conn_flow_ctl.fc_max_data_can_recv = XQC_TEST_FC_NEAR_LIMIT;
    conn->conn_flow_ctl.fc_data_read = XQC_TEST_FC_NEAR_LIMIT;
    conn->conn_flow_ctl.fc_recv_windows_size = XQC_MAX_RECV_WINDOW;

    CU_ASSERT_EQUAL(xqc_stream_do_recv_flow_ctl(stream), XQC_OK);

    /* the stream level stayed put, so the assertion below observes the
       connection-level clamp on its own */
    CU_ASSERT_EQUAL(stream->stream_flow_ctl.fc_max_stream_data_can_recv, XQC_MAX_RECV_WINDOW);
    CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_max_data_can_recv, XQC_MAX_FLOW_CONTROL_WINDOW);

    xqc_engine_destroy(conn->engine);
}


/**
 * Control test: a limit far below the bound still grows by the full window, so
 * the assertions above observe the clamp rather than a saturated no-op.
 */
void
xqc_test_flow_ctl_normal_no_clamp(void)
{
    uint64_t expected;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    stream->recv_rate_bytes_per_sec = 0;
    stream->stream_flow_ctl.fc_last_window_update_time = 0;

    stream->stream_flow_ctl.fc_max_stream_data_can_recv = 1024 * 1024;
    stream->stream_data_in.next_read_offset = 1024 * 1024;
    stream->stream_flow_ctl.fc_stream_recv_window_size = XQC_MAX_RECV_WINDOW;

    expected = stream->stream_flow_ctl.fc_max_stream_data_can_recv + XQC_MAX_RECV_WINDOW;

    CU_ASSERT_EQUAL(xqc_stream_do_recv_flow_ctl(stream), XQC_OK);

    CU_ASSERT_EQUAL(stream->stream_flow_ctl.fc_max_stream_data_can_recv, expected);
    CU_ASSERT(stream->stream_flow_ctl.fc_max_stream_data_can_recv < XQC_MAX_FLOW_CONTROL_WINDOW);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_uni_stream_credit_exhausted(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->local_settings.max_streams_uni = 4;
    conn->conn_flow_ctl.fc_max_streams_uni_can_recv = 4;
    conn->conn_flow_ctl.fc_max_streams_uni_recv_wind = 4;
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;

    /* RFC 9000 Section 4.6: replenish credit without STREAMS_BLOCKED. */
    for (unsigned batch = 0; batch < 3; ++batch) {
        xqc_stream_t *streams[4];
        uint64_t limit = 4 * (batch + 1);
        for (unsigned i = 0; i < 4; ++i) {
            xqc_stream_id_t id = 4 * (4 * batch + i) + XQC_SVR_UNI;
            streams[i] = xqc_passive_create_stream(conn, id, NULL);
            CU_ASSERT_PTR_NOT_NULL_FATAL(streams[i]);
        }
        CU_ASSERT_EQUAL(conn->max_stream_id_uni_remote + 1, limit);
        CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_max_streams_uni_can_recv,
                        limit);

        /* Exhaust the limit before any stream is destroyed. */
        xqc_destroy_stream(streams[0]);
        CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_max_streams_uni_can_recv,
                        limit + 1);
        for (unsigned i = 1; i < 4; ++i) {
            xqc_destroy_stream(streams[i]);
        }
        CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_max_streams_uni_recv_wind,
                        limit + 4);
        if (conn->conn_flow_ctl.fc_max_streams_uni_can_recv != limit + 1) {
            break;
        }
    }

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_uni_stream_credit_not_exhausted(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->local_settings.max_streams_uni = 4;
    conn->conn_flow_ctl.fc_max_streams_uni_can_recv = 4;
    conn->conn_flow_ctl.fc_max_streams_uni_recv_wind = 4;

    xqc_stream_id_t stream_id = (0ULL << 2) | XQC_SVR_UNI;
    xqc_stream_t *stream = xqc_passive_create_stream(conn, stream_id, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    xqc_destroy_stream(stream);
    CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_max_streams_uni_recv_wind, 5);
    CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_max_streams_uni_can_recv, 4);

    xqc_engine_destroy(conn->engine);
}

/*
 * A stream of a connection that can send 1-RTT packets, with the stream and
 * connection send credit given.
 */
static xqc_stream_t *
xqc_test_flow_ctl_send_stream(uint64_t stream_credit, uint64_t conn_credit)
{
    xqc_connection_t *conn = test_engine_connect();
    if (conn == NULL) {
        return NULL;
    }

    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    conn->conn_flow_ctl.fc_max_data_can_send = conn_credit;
    xqc_stream_t *stream
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    if (stream == NULL) {
        xqc_engine_destroy(conn->engine);
        return NULL;
    }

    stream->stream_flow_ctl.fc_max_stream_data_can_send = stream_credit;
    return stream;
}

static const xqc_po_stream_frame_t *
xqc_test_flow_ctl_queued_fin(xqc_stream_t *stream)
{
    xqc_list_head_t *pos;

    xqc_list_for_each(pos,
                      &stream->stream_conn->conn_send_queue->sndq_send_packets)
    {
        xqc_packet_out_t *packet
            = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        for (unsigned i = 0; i < packet->po_stream_frames_idx; i++) {
            const xqc_po_stream_frame_t *frame = &packet->po_stream_frames[i];
            if (frame->ps_is_used && frame->ps_has_fin
                && frame->ps_stream_id == stream->stream_id)
            {
                return frame;
            }
        }
    }

    return NULL;
}

static xqc_bool_t
xqc_test_flow_ctl_queued_blocked(xqc_connection_t *conn)
{
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets)
    {
        xqc_packet_out_t *packet
            = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (packet->po_frame_types
            & (XQC_FRAME_BIT_DATA_BLOCKED | XQC_FRAME_BIT_STREAM_DATA_BLOCKED))
        {
            return XQC_TRUE;
        }
    }

    return XQC_FALSE;
}

/*
 * RFC 9000 Section 4.5: a FIN without data has the current offset as its
 * final size, so it goes out without stream or connection credit.
 */
void
xqc_test_flow_ctl_fin_without_credit(void)
{
    const uint64_t credits[][2] = {
        {0, XQC_TEST_FC_CREDIT},
        {XQC_TEST_FC_CREDIT, 0},
    };

    for (size_t i = 0; i < sizeof(credits) / sizeof(credits[0]); i++) {
        xqc_stream_t *stream
            = xqc_test_flow_ctl_send_stream(credits[i][0], credits[i][1]);
        CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
        xqc_connection_t *conn = stream->stream_conn;

        CU_ASSERT_EQUAL(xqc_stream_send(stream, (unsigned char *)"", 0, 1), 0);
        CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
        const xqc_po_stream_frame_t *frame
            = xqc_test_flow_ctl_queued_fin(stream);
        CU_ASSERT_PTR_NOT_NULL_FATAL(frame);
        CU_ASSERT_EQUAL(frame->ps_offset, 0);
        CU_ASSERT_EQUAL(frame->ps_length, 0);
        CU_ASSERT_EQUAL(stream->stream_send_offset, 0);
        CU_ASSERT_EQUAL(conn->conn_flow_ctl.fc_data_sent, 0);
        CU_ASSERT_FALSE(stream->stream_flag & XQC_STREAM_FLAG_DATA_BLOCKED);
        CU_ASSERT_FALSE(conn->conn_flag & XQC_CONN_FLAG_DATA_BLOCKED);
        CU_ASSERT_FALSE(xqc_test_flow_ctl_queued_blocked(conn));

        xqc_engine_destroy(conn->engine);
    }
}

/*
 * Data still waits for stream credit, and a FIN without data waits for room
 * in the send queue.
 */
void
xqc_test_flow_ctl_fin_blocked(void)
{
    xqc_stream_t *stream = xqc_test_flow_ctl_send_stream(0, XQC_TEST_FC_CREDIT);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    CU_ASSERT_EQUAL(xqc_stream_send(stream, (unsigned char *)"x", 1, 1),
                    -XQC_EAGAIN);
    CU_ASSERT_FALSE(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_DATA_BLOCKED);
    CU_ASSERT_PTR_NULL(xqc_test_flow_ctl_queued_fin(stream));
    xqc_engine_destroy(stream->stream_conn->engine);

    stream
        = xqc_test_flow_ctl_send_stream(XQC_TEST_FC_CREDIT, XQC_TEST_FC_CREDIT);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    xqc_send_queue_t *send_queue = stream->stream_conn->conn_send_queue;
    uint64_t          used = send_queue->sndq_packets_used;

    send_queue->sndq_packets_used = send_queue->sndq_packets_used_max;
    CU_ASSERT_EQUAL(xqc_stream_send(stream, (unsigned char *)"", 0, 1),
                    -XQC_EAGAIN);
    CU_ASSERT_FALSE(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_READY_TO_WRITE);
    CU_ASSERT_PTR_NULL(xqc_test_flow_ctl_queued_fin(stream));

    send_queue->sndq_packets_used = used;
    CU_ASSERT_EQUAL(xqc_stream_send(stream, (unsigned char *)"", 0, 1), 0);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    CU_ASSERT_PTR_NOT_NULL(xqc_test_flow_ctl_queued_fin(stream));
    xqc_engine_destroy(stream->stream_conn->engine);
}

/* how the connection of the stream close tests goes on */
typedef enum {
    XQC_TEST_FC_OPEN,        /* it stays open */
    XQC_TEST_FC_PEER_CLOSE,  /* the client closes it: the server drains */
    XQC_TEST_FC_LOCAL_CLOSE, /* the server closes it */
} xqc_test_fc_close_t;

/*
 * Both sides of the test pair run their engines on the virtual clock, a
 * millisecond at a time, and exchange their datagrams, until the clock
 * reads until or, with stop set, until stop finds the server's stream of
 * stream_id.
 */
static void
xqc_test_flow_ctl_pair_run(xqc_test_pair_t *pair, xqc_usec_t until,
                           xqc_bool_t (*stop)(xqc_connection_t *, uint64_t),
                           uint64_t stream_id)
{
    while (xqc_test_clock_now() < until) {
        if (stop != NULL && stop(pair->server.conn, stream_id)) {
            return;
        }
        xqc_test_clock_advance(1000);
        xqc_engine_main_logic(pair->client.engine);
        xqc_engine_main_logic(pair->server.engine);
        xqc_test_pair_exchange(pair);
    }
}

/* the stream callbacks of the stream close tests: nothing to write */
static xqc_int_t
xqc_test_flow_ctl_stream_notify(xqc_stream_t *stream, void *user_data)
{
    return XQC_OK;
}

/*
 * Each side reads its streams to their end, as an application does in its
 * read callback, and the server ends a client's bidirectional stream with
 * one byte and its FIN once it has read the client's FIN.
 */
static xqc_int_t
xqc_test_flow_ctl_stream_read(xqc_stream_t *stream, void *user_data)
{
    unsigned char buf[16];
    uint8_t       fin = 0;

    while (!fin && xqc_stream_recv(stream, buf, sizeof(buf), &fin) > 0) {
    }
    if (fin && stream->stream_type == XQC_CLI_BID
        && stream->stream_conn->conn_type == XQC_CONN_TYPE_SERVER)
    {
        CU_ASSERT(xqc_stream_send(stream, (unsigned char *)"y", 1, 1) == 1);
    }
    return XQC_OK;
}

/* the stream close timer of the server's stream of stream_id is pending */
static xqc_bool_t
xqc_test_flow_ctl_close_pending(xqc_connection_t *server, uint64_t stream_id)
{
    xqc_stream_t *stream
        = xqc_find_stream_by_id(stream_id, server->streams_hash);

    return stream != NULL && (stream->stream_flag & XQC_STREAM_FLAG_NEED_CLOSE)
           && server->conn_timer_manager.timer[XQC_TIMER_STREAM_CLOSE]
                  .timer_is_set;
}

/* the advertised limit of the server for the client streams of dir */
static uint64_t
xqc_test_flow_ctl_streams_can_recv(xqc_connection_t      *server,
                                   xqc_stream_direction_t dir)
{
    return dir == XQC_STREAM_BIDI
               ? server->conn_flow_ctl.fc_max_streams_bidi_can_recv
               : server->conn_flow_ctl.fc_max_streams_uni_can_recv;
}

/*
 * The server of a test pair on the virtual clock takes two streams of dir
 * from the client, which opens two of them, of index 0 and 1 (streams 0
 * and 4, or 2 and 6), before either is destroyed. The first one completes:
 * the server reads it to its end and, for a bidirectional stream, sends
 * its FIN, which the client acknowledges, and its stream close timer is
 * pending; the second stays open. The connection then goes on as how says,
 * 10 ms later, and the server runs on its own until a millisecond after
 * the close time of the first stream, which comes before the end of the
 * closing or draining period. Returns the number of datagrams that the
 * server wrote then.
 */
static size_t
xqc_test_flow_ctl_close_first_stream(xqc_stream_direction_t dir,
                                     xqc_test_fc_close_t    how)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;
    xqc_connection_t   *server;
    xqc_stream_t       *streams[2];
    xqc_stream_t       *first;
    xqc_usec_t          close_time;
    size_t              written = 0;
    uint64_t            first_id = dir == XQC_STREAM_BIDI ? 0 : 2;

    xqc_test_clock_start();
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.max_streams_bidi = 2;
    settings.max_streams_uni = 2;
    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    server = pair->server.conn;
    CU_ASSERT_FATAL(xqc_test_flow_ctl_streams_can_recv(server, dir) == 2);
    for (int i = 0; i < 2; i++) {
        xqc_stream_callbacks_t *cbs
            = &(i == 0 ? server : pair->client.conn)->app_proto_cbs.stream_cbs;

        cbs->stream_read_notify = xqc_test_flow_ctl_stream_read;
        cbs->stream_write_notify = xqc_test_flow_ctl_stream_notify;
    }

    for (int i = 0; i < 2; i++) {
        streams[i]
            = xqc_stream_create_with_direction(pair->client.conn, dir, NULL);
        CU_ASSERT_PTR_NOT_NULL_FATAL(streams[i]);
        CU_ASSERT_EQUAL_FATAL(streams[i]->stream_id, first_id + 4 * i);
        CU_ASSERT_FATAL(
            xqc_stream_send(streams[i], (unsigned char *)"x", 1, i == 0) == 1);
    }
    xqc_test_pair_exchange(pair);
    CU_ASSERT_PTR_NOT_NULL_FATAL(
        xqc_find_stream_by_id(first_id + 4, server->streams_hash));
    first = xqc_find_stream_by_id(first_id, server->streams_hash);
    CU_ASSERT_PTR_NOT_NULL_FATAL(first);
    xqc_test_flow_ctl_pair_run(pair, xqc_test_clock_now() + 1000000,
                               xqc_test_flow_ctl_close_pending, first_id);
    CU_ASSERT_FATAL(xqc_test_flow_ctl_close_pending(server, first_id));
    close_time = first->stream_close_time;

    xqc_test_clock_advance(10000);
    if (how == XQC_TEST_FC_PEER_CLOSE) {
        CU_ASSERT_FATAL(xqc_conn_close(pair->client.engine,
                                       &pair->client.conn->scid_set.user_scid)
                        == XQC_OK);
        xqc_engine_main_logic(pair->client.engine);
        CU_ASSERT_FATAL(pair->client.out_cnt >= 1);
        xqc_test_pair_deliver(&pair->client, &pair->server);
        CU_ASSERT_FATAL(server->conn_state == XQC_CONN_STATE_DRAINING);
        /*
         * RFC 9000 Section 10.2.2: the single packet containing a
         * CONNECTION_CLOSE that a draining endpoint may send first
         */
        xqc_engine_main_logic(pair->server.engine);
        CU_ASSERT(pair->server.out_cnt <= 1);

    } else if (how == XQC_TEST_FC_LOCAL_CLOSE) {
        CU_ASSERT_FATAL(
            xqc_conn_close(pair->server.engine, &server->scid_set.user_scid)
            == XQC_OK);
        xqc_engine_main_logic(pair->server.engine);
        CU_ASSERT_FATAL(server->conn_state == XQC_CONN_STATE_CLOSING);
        CU_ASSERT_EQUAL(pair->server.out_cnt, 1);
    }
    pair->server.out_cnt = 0;
    pair->client.out_cnt = 0;
    if (how != XQC_TEST_FC_OPEN) {
        CU_ASSERT_FATAL(
            server->conn_timer_manager.timer[XQC_TIMER_CONN_DRAINING]
                .expire_time
            > close_time + 1000);
    }

    /* the server runs alone: the stream close timer goes off */
    while (xqc_test_clock_now() <= close_time) {
        xqc_test_clock_advance(1000);
        xqc_engine_main_logic(pair->server.engine);
        written += pair->server.out_cnt;
        if (how == XQC_TEST_FC_OPEN) {
            xqc_test_pair_deliver(&pair->server, &pair->client);
        }
        pair->server.out_cnt = 0;
    }
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair->server.conn);
    CU_ASSERT_PTR_NULL(xqc_find_stream_by_id(first_id, server->streams_hash));
    CU_ASSERT_PTR_NOT_NULL(
        xqc_find_stream_by_id(first_id + 4, server->streams_hash));

    if (how == XQC_TEST_FC_OPEN) {
        /* the stream of index 2 can come */
        CU_ASSERT_EQUAL(xqc_test_flow_ctl_streams_can_recv(server, dir), 3);
        CU_ASSERT_EQUAL(
            dir == XQC_STREAM_BIDI
                ? pair->client.conn->conn_flow_ctl.fc_max_streams_bidi_can_send
                : pair->client.conn->conn_flow_ctl.fc_max_streams_uni_can_send,
            3);

    } else {
        CU_ASSERT_EQUAL(xqc_test_flow_ctl_streams_can_recv(server, dir), 2);
    }

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
    return written;
}

/*
 * On an open connection, the stream close timer of a client stream that
 * the server has done with gives the client its credit back: the server
 * raises its limit, which the client had reached, by one and sends
 * MAX_STREAMS (RFC 9000 Section 4.6), for bidirectional and
 * unidirectional streams.
 */
void
xqc_test_flow_ctl_stream_close_raises_limit(void)
{
    CU_ASSERT(
        xqc_test_flow_ctl_close_first_stream(XQC_STREAM_BIDI, XQC_TEST_FC_OPEN)
        > 0);
    CU_ASSERT(
        xqc_test_flow_ctl_close_first_stream(XQC_STREAM_UNI, XQC_TEST_FC_OPEN)
        > 0);
}

/*
 * RFC 9000 Section 10.2.2: "An endpoint that is draining MUST NOT send any
 * packets." The client closes the connection between the time the server
 * has done with one of its streams and the close time of that stream: when
 * the stream close timer of the draining server goes off, it destroys the
 * stream but neither raises the limit of the client streams nor sends
 * MAX_STREAMS, for bidirectional and unidirectional streams.
 */
void
xqc_test_flow_ctl_draining_stream_close_sends_nothing(void)
{
    CU_ASSERT_EQUAL(xqc_test_flow_ctl_close_first_stream(
                        XQC_STREAM_BIDI, XQC_TEST_FC_PEER_CLOSE),
                    0);
    CU_ASSERT_EQUAL(xqc_test_flow_ctl_close_first_stream(
                        XQC_STREAM_UNI, XQC_TEST_FC_PEER_CLOSE),
                    0);
}

/*
 * RFC 9000 Section 10.2.1: a closing endpoint sends only CONNECTION_CLOSE.
 * The server closes the connection before the close time of a client
 * stream that it has done with: the stream close timer destroys the stream
 * without sending MAX_STREAMS or raising the limit.
 */
void
xqc_test_flow_ctl_closing_stream_close_sends_nothing(void)
{
    CU_ASSERT_EQUAL(xqc_test_flow_ctl_close_first_stream(
                        XQC_STREAM_BIDI, XQC_TEST_FC_LOCAL_CLOSE),
                    0);
    CU_ASSERT_EQUAL(xqc_test_flow_ctl_close_first_stream(
                        XQC_STREAM_UNI, XQC_TEST_FC_LOCAL_CLOSE),
                    0);
}
