/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_flow_ctl_test.h"
#include <CUnit/CUnit.h>
#include <stdint.h>
#include <string.h>
#include "xqc_test_clock.h"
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

/* when the event timers of the two sides of a test pair go off */
typedef struct xqc_test_fc_timers_s {
    xqc_usec_t client;
    xqc_usec_t server;
} xqc_test_fc_timers_t;

/* the event timer of ep goes off when its engine last set it to, if it did */
static void
xqc_test_flow_ctl_timer_update(xqc_test_endpoint_t *ep, xqc_usec_t *timer)
{
    if (ep->wake_after != 0) {
        *timer = xqc_test_clock_now() + ep->wake_after;
        ep->wake_after = 0;
    }
}

/*
 * Both sides of a test pair run on the virtual clock as their event loops
 * would run them: the clock goes to the earliest event timer, whose engine
 * runs, and the sides exchange their datagrams, until done(pair) or until
 * the clock would pass until.
 */
static void
xqc_test_flow_ctl_event_loop(xqc_test_pair_t *pair, xqc_test_fc_timers_t *t,
                             xqc_usec_t until,
                             xqc_bool_t (*done)(xqc_test_pair_t *))
{
    xqc_usec_t next;

    while (done == NULL || !done(pair)) {
        next = xqc_min(t->client, t->server);
        if (next > until) {
            xqc_test_clock_set(xqc_max(xqc_test_clock_now(), until));
            return;
        }
        xqc_test_clock_set(xqc_max(xqc_test_clock_now(), next));
        if (t->client <= next) {
            t->client = XQC_MAX_UINT64_VALUE;
            xqc_engine_main_logic(pair->client.engine);
        }
        if (t->server <= next) {
            t->server = XQC_MAX_UINT64_VALUE;
            xqc_engine_main_logic(pair->server.engine);
        }
        xqc_test_pair_exchange(pair);
        xqc_test_flow_ctl_timer_update(&pair->client, &t->client);
        xqc_test_flow_ctl_timer_update(&pair->server, &t->server);
    }
}

/* the close time of the stream that the read callback read to its end */
static xqc_usec_t xqc_test_fc_read_close_time;

/* the read callback of the server of the stream close time tests */
static xqc_int_t
xqc_test_flow_ctl_read_to_end(xqc_stream_t *stream, void *user_data)
{
    unsigned char buf[16];
    uint8_t       fin = 0;

    while (!fin && xqc_stream_recv(stream, buf, sizeof(buf), &fin) > 0) {
    }
    if (fin) {
        xqc_test_fc_read_close_time = stream->stream_close_time;
    }
    return XQC_OK;
}

/* the stream callbacks of the stream close time tests: nothing to do */
static xqc_int_t
xqc_test_flow_ctl_no_read(xqc_stream_t *stream, void *user_data)
{
    return XQC_OK;
}

/* the client of a stream close time test has its stream credit back */
static xqc_bool_t
xqc_test_flow_ctl_uni_credit_back(xqc_test_pair_t *pair)
{
    return pair->client.conn->conn_flow_ctl.fc_max_streams_uni_can_send > 1;
}

/*
 * The client of a test pair on the virtual clock, at the server's limit of
 * one unidirectional stream, sends a byte and the FIN on its stream 2,
 * which the server reads to its end: in its read callback with
 * in_callback, or else outside of its callbacks, once the server has no
 * timer to wait for before three PTOs. Both sides then run as their event
 * loops would until a millisecond after the close time of the stream.
 * Returns whether the server destroyed the stream and the client got its
 * stream credit back, with MAX_STREAMS (RFC 9000 Section 4.6), by then.
 */
static xqc_bool_t
xqc_test_flow_ctl_read_close_on_time(xqc_bool_t in_callback)
{
    xqc_conn_settings_t  settings;
    xqc_test_pair_t     *pair;
    xqc_connection_t    *server;
    xqc_stream_t        *stream;
    xqc_test_fc_timers_t t = {XQC_MAX_UINT64_VALUE, XQC_MAX_UINT64_VALUE};
    unsigned char        buf[16];
    uint8_t              fin = 0;
    xqc_bool_t           on_time;

    xqc_test_clock_start();
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.max_streams_uni = 1;
    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    server = pair->server.conn;
    xqc_test_flow_ctl_timer_update(&pair->client, &t.client);
    xqc_test_flow_ctl_timer_update(&pair->server, &t.server);
    pair->client.conn->app_proto_cbs.stream_cbs.stream_read_notify
        = xqc_test_flow_ctl_no_read;
    pair->client.conn->app_proto_cbs.stream_cbs.stream_write_notify
        = xqc_test_flow_ctl_no_read;
    server->app_proto_cbs.stream_cbs.stream_read_notify
        = in_callback ? xqc_test_flow_ctl_read_to_end
                      : xqc_test_flow_ctl_no_read;
    server->app_proto_cbs.stream_cbs.stream_write_notify
        = xqc_test_flow_ctl_no_read;
    CU_ASSERT_EQUAL_FATAL(
        pair->client.conn->conn_flow_ctl.fc_max_streams_uni_can_send, 1);

    xqc_test_fc_read_close_time = 0;
    stream = xqc_stream_create_with_direction(pair->client.conn, XQC_STREAM_UNI,
                                              NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT_EQUAL_FATAL(stream->stream_id, 2);
    CU_ASSERT_FATAL(xqc_stream_send(stream, (unsigned char *)"x", 1, 1) == 1);
    xqc_test_flow_ctl_timer_update(&pair->client, &t.client);
    xqc_test_pair_exchange(pair);
    xqc_test_flow_ctl_timer_update(&pair->client, &t.client);
    xqc_test_flow_ctl_timer_update(&pair->server, &t.server);
    stream = xqc_find_stream_by_id(2, server->streams_hash);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    if (!in_callback) {
        xqc_test_flow_ctl_event_loop(pair, &t, xqc_test_clock_now() + 100000,
                                     NULL);
        CU_ASSERT_FATAL(stream->stream_state_recv
                        == XQC_RECV_STREAM_ST_DATA_RECVD);
        CU_ASSERT_FATAL(t.server > xqc_test_clock_now()
                                       + 3 * xqc_conn_get_max_pto(server)
                                       + 1000);
        CU_ASSERT_EQUAL(xqc_stream_recv(stream, buf, sizeof(buf), &fin), 1);
        CU_ASSERT_FATAL(fin == 1);
        xqc_test_fc_read_close_time = stream->stream_close_time;
        xqc_test_flow_ctl_timer_update(&pair->server, &t.server);
    }
    CU_ASSERT_FATAL(xqc_test_fc_read_close_time > xqc_test_clock_now());

    xqc_test_flow_ctl_event_loop(pair, &t, xqc_test_fc_read_close_time + 1000,
                                 xqc_test_flow_ctl_uni_credit_back);
    on_time = xqc_test_clock_now() <= xqc_test_fc_read_close_time + 1000
              && xqc_find_stream_by_id(2, server->streams_hash) == NULL
              && xqc_test_flow_ctl_uni_credit_back(pair);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
    return on_time;
}

/*
 * A stream that the server reads to its end in its read callback is
 * destroyed at its close time, three PTOs later, which gives the client
 * its stream credit back.
 */
void
xqc_test_flow_ctl_callback_read_closes_on_time(void)
{
    CU_ASSERT_TRUE(xqc_test_flow_ctl_read_close_on_time(XQC_TRUE));
}

/*
 * The same when the server reads the stream outside of its callbacks, at a
 * time when its engine has no timer to wait for before the close time of
 * the stream: the read wakes the engine up, which sets its event timer for
 * the stream close timer.
 */
void
xqc_test_flow_ctl_late_read_closes_on_time(void)
{
    CU_ASSERT_TRUE(xqc_test_flow_ctl_read_close_on_time(XQC_FALSE));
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
