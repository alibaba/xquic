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
#include "xqc_common_test.h"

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


/* how the connection of the read window tests goes on */
typedef enum {
    XQC_TEST_FC_READ_OPEN,        /* it stays open */
    XQC_TEST_FC_READ_LOCAL_CLOSE, /* the server closes it */
    XQC_TEST_FC_READ_PEER_CLOSE,  /* the client closes it: the server drains */
} xqc_test_fc_read_close_t;

/* the bytes that the client sends in the read window tests */
#define XQC_TEST_FC_READ_LEN 2000

/* the stream callbacks of the read window tests: nothing to do */
static xqc_int_t
xqc_test_flow_ctl_read_notify(xqc_stream_t *stream, void *user_data)
{
    return XQC_OK;
}

/* a MAX_DATA or MAX_STREAM_DATA frame is queued on conn */
static xqc_bool_t
xqc_test_flow_ctl_queued_window(xqc_connection_t *conn)
{
    xqc_send_queue_t *send_queue = conn->conn_send_queue;
    xqc_list_head_t  *heads[] = {&send_queue->sndq_send_packets_high_pri,
                                 &send_queue->sndq_send_packets};
    xqc_list_head_t  *pos;

    for (size_t i = 0; i < sizeof(heads) / sizeof(heads[0]); i++) {
        xqc_list_for_each(pos, heads[i])
        {
            xqc_packet_out_t *packet
                = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (packet->po_frame_types
                & (XQC_FRAME_BIT_MAX_DATA | XQC_FRAME_BIT_MAX_STREAM_DATA))
            {
                return XQC_TRUE;
            }
        }
    }

    return XQC_FALSE;
}

/*
 * The client of a test pair sends XQC_TEST_FC_READ_LEN bytes on a stream,
 * which the server leaves unread; its stream and connection windows are
 * then set so that reading the bytes leaves less than half of each. The
 * connection goes on as how says: the server closes it, its
 * CONNECTION_CLOSE lost, or drains once the client closes it. The server
 * then reads the bytes outside of its callbacks or, with rate, sets a
 * receive rate for the stream instead, which xqc_stream_update_settings()
 * turns into a window larger than the one left, and the next datagram of
 * the client, a PING, or the CONNECTION_CLOSE again, makes it run. Returns
 * the number of datagrams that the server wrote then, and in queued
 * whether the read or the rate queued MAX_DATA or MAX_STREAM_DATA.
 */
static size_t
xqc_test_flow_ctl_read_window(xqc_test_fc_read_close_t how, xqc_bool_t rate,
                              xqc_bool_t *queued)
{
    xqc_conn_settings_t   settings;
    xqc_test_pair_t      *pair;
    xqc_connection_t     *client;
    xqc_connection_t     *server;
    xqc_stream_t         *stream;
    xqc_test_dgram_t      close_dgram;
    xqc_stream_settings_t stream_settings;
    unsigned char         data[XQC_TEST_FC_READ_LEN];
    uint8_t               fin = 0;
    size_t                written;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.enable_stream_rate_limit = rate;
    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    client = pair->client.conn;
    server = pair->server.conn;
    for (int i = 0; i < 2; i++) {
        xqc_stream_callbacks_t *cbs
            = &(i == 0 ? client : server)->app_proto_cbs.stream_cbs;

        cbs->stream_read_notify = xqc_test_flow_ctl_read_notify;
        cbs->stream_write_notify = xqc_test_flow_ctl_read_notify;
    }

    stream = xqc_stream_create_with_direction(client, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    memset(data, 'x', sizeof(data));
    CU_ASSERT_EQUAL_FATAL(xqc_stream_send(stream, data, sizeof(data), 0),
                          (ssize_t)sizeof(data));
    xqc_test_pair_exchange(pair);
    stream = xqc_find_stream_by_id(stream->stream_id, server->streams_hash);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT_EQUAL_FATAL(stream->stream_max_recv_offset, sizeof(data));

    stream->stream_flow_ctl.fc_stream_recv_window_size = 2 * sizeof(data);
    stream->stream_flow_ctl.fc_max_stream_data_can_recv
        = sizeof(data) + sizeof(data) / 2;
    server->conn_flow_ctl.fc_recv_windows_size = 2 * sizeof(data);
    server->conn_flow_ctl.fc_max_data_can_recv
        = server->conn_flow_ctl.fc_data_read + sizeof(data) + sizeof(data) / 2;

    if (how == XQC_TEST_FC_READ_LOCAL_CLOSE) {
        CU_ASSERT_FATAL(
            xqc_conn_close(pair->server.engine, &server->scid_set.user_scid)
            == XQC_OK);
        xqc_engine_main_logic(pair->server.engine);
        CU_ASSERT_FATAL(server->conn_state == XQC_CONN_STATE_CLOSING);
        CU_ASSERT_FATAL(pair->server.out_cnt == 1);

    } else if (how == XQC_TEST_FC_READ_PEER_CLOSE) {
        CU_ASSERT_FATAL(
            xqc_conn_close(pair->client.engine, &client->scid_set.user_scid)
            == XQC_OK);
        xqc_engine_main_logic(pair->client.engine);
        CU_ASSERT_FATAL(pair->client.out_cnt == 1);
        close_dgram = pair->client.out[0];
        xqc_test_pair_deliver(&pair->client, &pair->server);
        CU_ASSERT_FATAL(server->conn_state == XQC_CONN_STATE_DRAINING);
    }
    pair->server.out_cnt = 0;

    if (rate) {
        memset(&stream_settings, 0, sizeof(stream_settings));
        stream_settings.recv_rate_bytes_per_sec = 1000000;
        CU_ASSERT_EQUAL(xqc_stream_update_settings(stream, &stream_settings),
                        XQC_OK);

    } else {
        CU_ASSERT_EQUAL(xqc_stream_recv(stream, data, sizeof(data), &fin),
                        (ssize_t)sizeof(data));
    }
    *queued = xqc_test_flow_ctl_queued_window(server);

    if (how == XQC_TEST_FC_READ_PEER_CLOSE) {
        pair->client.out[0] = close_dgram;
        pair->client.out_cnt = 1;

    } else {
        CU_ASSERT_FATAL(xqc_conn_send_ping(pair->client.engine,
                                           &client->scid_set.user_scid, NULL)
                        == XQC_OK);
    }
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair->server.conn);
    written = pair->server.out_cnt;

    xqc_test_pair_destroy(pair);
    return written;
}

/*
 * RFC 9000 Section 4.2: the bytes that the application reads open the
 * windows of the stream and of the connection, which the receiver
 * advertises with MAX_STREAM_DATA and MAX_DATA, also when it reads outside
 * of its callbacks: the next run of the connection sends them.
 */
void
xqc_test_flow_ctl_read_opens_window(void)
{
    xqc_bool_t queued = XQC_FALSE;

    CU_ASSERT(
        xqc_test_flow_ctl_read_window(XQC_TEST_FC_READ_OPEN, XQC_FALSE, &queued)
        >= 1);
    CU_ASSERT_TRUE(queued);
}

/*
 * RFC 9000 Section 10.2.1: a closing endpoint sends only CONNECTION_CLOSE.
 * What the application of a closing server reads queues no MAX_STREAM_DATA
 * or MAX_DATA, and the server answers the next packet of the client with
 * one more CONNECTION_CLOSE only.
 */
void
xqc_test_flow_ctl_closing_read_opens_no_window(void)
{
    xqc_bool_t queued = XQC_TRUE;

    CU_ASSERT_EQUAL(xqc_test_flow_ctl_read_window(XQC_TEST_FC_READ_LOCAL_CLOSE,
                                                  XQC_FALSE, &queued),
                    1);
    CU_ASSERT_FALSE(queued);
}

/*
 * RFC 9000 Section 10.2.2: "an endpoint in the draining state MUST NOT send
 * any packets." What the application of a draining server reads queues no
 * MAX_STREAM_DATA or MAX_DATA, and the server sends nothing when the
 * CONNECTION_CLOSE of the client comes again.
 */
void
xqc_test_flow_ctl_draining_read_opens_no_window(void)
{
    xqc_bool_t queued = XQC_TRUE;

    CU_ASSERT_EQUAL(xqc_test_flow_ctl_read_window(XQC_TEST_FC_READ_PEER_CLOSE,
                                                  XQC_FALSE, &queued),
                    0);
    CU_ASSERT_FALSE(queued);
}

/*
 * A receive rate set for a stream raises its window to what the rate needs
 * in a round trip, which MAX_STREAM_DATA advertises: on an open connection,
 * not on a closing one (RFC 9000 Section 10.2.1).
 */
void
xqc_test_flow_ctl_rate_opens_window(void)
{
    xqc_bool_t queued = XQC_FALSE;

    CU_ASSERT(
        xqc_test_flow_ctl_read_window(XQC_TEST_FC_READ_OPEN, XQC_TRUE, &queued)
        >= 1);
    CU_ASSERT_TRUE(queued);
}

void
xqc_test_flow_ctl_closing_rate_opens_no_window(void)
{
    xqc_bool_t queued = XQC_TRUE;

    CU_ASSERT_EQUAL(xqc_test_flow_ctl_read_window(XQC_TEST_FC_READ_LOCAL_CLOSE,
                                                  XQC_TRUE, &queued),
                    1);
    CU_ASSERT_FALSE(queued);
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
