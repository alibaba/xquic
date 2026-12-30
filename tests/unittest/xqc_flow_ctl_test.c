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
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "xqc_common_test.h"
#ifdef XQC_TEST_ALLOC_WRAP
#include "xqc_alloc_wrap.h"
#endif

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

/* ---- flow-control frames are deferred until 1RTT packets can be sent ---- */

static int
xqc_test_count_packets(xqc_list_head_t *head)
{
    int              n = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, head)
    {
        n++;
    }
    return n;
}

static int
xqc_test_count_packets_with_frame(xqc_list_head_t     *head,
                                  xqc_frame_type_bit_t bit)
{
    int              n = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, head)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (po->po_frame_types & bit) {
            n++;
        }
    }
    return n;
}

static int
xqc_test_count_short_header_packets(xqc_list_head_t *head)
{
    int              n = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, head)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (po->po_pkt.pkt_type == XQC_PTYPE_SHORT_HEADER
            && (po->po_flag & XQC_POF_DCID_NOT_DONE) == 0)
        {
            n++;
        }
    }
    return n;
}

/* RFC 9000 Section 16 variable-length integer, independent of the library */
static size_t
xqc_test_vint_encode(unsigned char *dst, uint64_t val)
{
    if (val < 64) {
        dst[0] = (unsigned char)val;
        return 1;
    }
    if (val < 16384) {
        dst[0] = (unsigned char)(0x40 | (val >> 8));
        dst[1] = (unsigned char)val;
        return 2;
    }
    dst[0] = (unsigned char)(0x80 | (val >> 24));
    dst[1] = (unsigned char)(val >> 16);
    dst[2] = (unsigned char)(val >> 8);
    dst[3] = (unsigned char)val;
    return 4;
}

/* each released packet carries exactly one frame, so it ends at po_used_size */
static int
xqc_test_count_packets_ending_with(xqc_list_head_t     *head,
                                   xqc_frame_type_bit_t bit,
                                   const unsigned char *frame, size_t len)
{
    int              n = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, head)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if ((po->po_frame_types & bit) && po->po_used_size >= len
            && memcmp(po->po_buf + po->po_used_size - len, frame, len) == 0)
        {
            n++;
        }
    }
    return n;
}

/*
 * A flow-control frame requested before the 1RTT keys are ready or the DCID
 * is confirmed must not be built: a 0RTT packet would be lost when early data
 * is rejected, and a buffered short header would carry a DCID of stale length.
 */
void
xqc_test_flow_ctrl_frames_deferred_before_1rtt(void)
{
    xqc_connection_t *conn;
    xqc_send_queue_t *sq;
    xqc_stream_t     *stream;
    int               n_send, n_high, n_buff, n;
    unsigned char     frame[16];

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    sq = conn->conn_send_queue;
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    conn->conn_flag &= ~(XQC_CONN_FLAG_CAN_SEND_1RTT | XQC_CONN_FLAG_DCID_OK);
    conn->conn_flag &= ~XQC_CONN_FLAG_PENDING_FLOW_CTRL;
    stream->stream_flag &= ~XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING;
    n_send = xqc_test_count_packets(&sq->sndq_send_packets);
    n_high = xqc_test_count_packets(&sq->sndq_send_packets_high_pri);
    n_buff = xqc_test_count_packets(&sq->sndq_buff_1rtt_packets);

    /* an invalid limit is still rejected, without becoming pending */
    CU_ASSERT_EQUAL(
        xqc_write_max_streams_to_packet(conn, XQC_MAX_STREAMS + 1, 1),
        -XQC_EPARAM);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL, 0);

    /* unknown stream: nothing to advertise later */
    CU_ASSERT_EQUAL(xqc_write_max_stream_data_to_packet(conn, 0x40000000,
                                                        0x40000, XQC_PTYPE_NUM),
                    XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL, 0);

    CU_ASSERT_EQUAL(xqc_write_max_stream_data_to_packet(conn, stream->stream_id,
                                                        0x40000, XQC_PTYPE_NUM),
                    XQC_OK);
    CU_ASSERT_EQUAL(xqc_write_max_streams_to_packet(conn, 100, 1), XQC_OK);
    CU_ASSERT_EQUAL(xqc_write_max_streams_to_packet(conn, 100, 0), XQC_OK);
    CU_ASSERT_EQUAL(xqc_write_streams_blocked_to_packet(conn, 100, 1), XQC_OK);
    CU_ASSERT_EQUAL(xqc_write_streams_blocked_to_packet(conn, 100, 0), XQC_OK);

    /* only pending flags are set: no 0RTT packet and no buffered packet */
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL,
                    XQC_CONN_FLAG_PENDING_FLOW_CTRL);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets), n_send);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_buff_1rtt_packets),
                    n_buff);

    /* 1RTT keys alone are not enough while the DCID is unconfirmed */
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    xqc_conn_write_pending_flow_ctrl_frames(conn);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL,
                    XQC_CONN_FLAG_PENDING_FLOW_CTRL);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high);

    /*
     * the peer's limits and the local window moved on while the frames
     * waited
     */
    conn->conn_flow_ctl.fc_max_streams_bidi_can_recv = 0x1234;
    conn->conn_flow_ctl.fc_max_streams_uni_can_recv = 0x2345;
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 0x3456;
    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 0x4567;
    stream->stream_flow_ctl.fc_max_stream_data_can_recv = 0x5678;

    conn->conn_flag |= XQC_CONN_FLAG_DCID_OK;
    xqc_conn_write_pending_flow_ctrl_frames(conn);

    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL, 0);
    CU_ASSERT_EQUAL(
        stream->stream_flag & XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING, 0);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets), n_send);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_buff_1rtt_packets),
                    n_buff);
    CU_ASSERT_EQUAL(
        xqc_test_count_packets_with_frame(&sq->sndq_send_packets_high_pri,
                                          XQC_FRAME_BIT_MAX_STREAM_DATA),
        1);
    CU_ASSERT_EQUAL(
        xqc_test_count_packets_with_frame(&sq->sndq_send_packets_high_pri,
                                          XQC_FRAME_BIT_MAX_STREAMS),
        2);
    CU_ASSERT_EQUAL(
        xqc_test_count_packets_with_frame(&sq->sndq_send_packets_high_pri,
                                          XQC_FRAME_BIT_STREAMS_BLOCKED),
        2);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high + 5);
    CU_ASSERT_EQUAL(
        xqc_test_count_short_header_packets(&sq->sndq_send_packets_high_pri),
        n_high + 5);

    /*
     * released frames carry the credit current at release time, not at
     * request time
     */
    struct {
        unsigned char        type;
        xqc_frame_type_bit_t bit;
        uint64_t             value;
    } limits[] = {
        {0x12, XQC_FRAME_BIT_MAX_STREAMS, 0x1234},
        {0x13, XQC_FRAME_BIT_MAX_STREAMS, 0x2345},
        {0x16, XQC_FRAME_BIT_STREAMS_BLOCKED, 0x3456},
        {0x17, XQC_FRAME_BIT_STREAMS_BLOCKED, 0x4567},
    };

    for (n = 0; n < (int)(sizeof(limits) / sizeof(limits[0])); n++) {
        frame[0] = limits[n].type;
        CU_ASSERT_EQUAL(
            xqc_test_count_packets_ending_with(
                &sq->sndq_send_packets_high_pri, limits[n].bit, frame,
                1 + xqc_test_vint_encode(frame + 1, limits[n].value)),
            1);
    }

    /* MAX_STREAM_DATA: type, stream id, max data */
    frame[0] = 0x11;
    n = (int)xqc_test_vint_encode(frame + 1, stream->stream_id);
    n += (int)xqc_test_vint_encode(frame + 1 + n, 0x5678);
    CU_ASSERT_EQUAL(xqc_test_count_packets_ending_with(
                        &sq->sndq_send_packets_high_pri,
                        XQC_FRAME_BIT_MAX_STREAM_DATA, frame, n + 1),
                    1);

    /* releasing again neither duplicates frames nor leaves flags behind */
    xqc_conn_write_pending_flow_ctrl_frames(conn);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high + 5);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_flow_ctrl_frames_immediate_after_1rtt(void)
{
    xqc_connection_t *conn;
    xqc_send_queue_t *sq;
    xqc_stream_t     *stream;
    int               n_high;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT | XQC_CONN_FLAG_DCID_OK;
    CU_ASSERT(xqc_conn_can_write_flow_ctrl(conn));

    sq = conn->conn_send_queue;
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    conn->conn_flag &= ~XQC_CONN_FLAG_PENDING_FLOW_CTRL;
    stream->stream_flag &= ~XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING;
    n_high = xqc_test_count_packets(&sq->sndq_send_packets_high_pri);

    CU_ASSERT_EQUAL(xqc_write_max_stream_data_to_packet(conn, stream->stream_id,
                                                        0x40000, XQC_PTYPE_NUM),
                    XQC_OK);
    CU_ASSERT_EQUAL(xqc_write_max_streams_to_packet(conn, 100, 1), XQC_OK);
    CU_ASSERT_EQUAL(xqc_write_streams_blocked_to_packet(conn, 100, 0), XQC_OK);

    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL, 0);
    CU_ASSERT_EQUAL(
        stream->stream_flag & XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING, 0);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high + 3);
    CU_ASSERT_EQUAL(
        xqc_test_count_short_header_packets(&sq->sndq_send_packets_high_pri),
        n_high + 3);
    CU_ASSERT_TRUE(xqc_list_empty(&sq->sndq_buff_1rtt_packets));

    xqc_conn_write_pending_flow_ctrl_frames(conn);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high + 3);

    xqc_engine_destroy(conn->engine);
}

#ifdef XQC_TEST_ALLOC_WRAP
/*
 * A packet that cannot be built must not consume the pending request: the
 * request stays pending and the next release writes the frame with the credit
 * current at that time.
 */
void
xqc_test_flow_ctrl_release_alloc_failure(void)
{
    xqc_connection_t *conn;
    xqc_send_queue_t *sq;
    xqc_stream_t     *stream;
    int               n_high;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT | XQC_CONN_FLAG_DCID_OK;
    sq = conn->conn_send_queue;
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    conn->conn_flag &= ~XQC_CONN_FLAG_PENDING_FLOW_CTRL;
    stream->stream_flag &= ~XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING;
    n_high = xqc_test_count_packets(&sq->sndq_send_packets_high_pri);

    /* the packet allocation of MAX_STREAMS fails */
    conn->conn_flag |= XQC_CONN_FLAG_PENDING_MAX_STREAMS_BIDI;
    xqc_test_alloc_failed = 0;
    xqc_test_alloc_fail_at = 1;
    xqc_test_alloc_count = 0;
    xqc_conn_write_pending_flow_ctrl_frames(conn);
    xqc_test_alloc_count = -1;
    CU_ASSERT(xqc_test_alloc_failed);

    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL,
                    XQC_CONN_FLAG_PENDING_MAX_STREAMS_BIDI);

    /* the next release writes the frame and clears the request */
    xqc_conn_write_pending_flow_ctrl_frames(conn);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL, 0);
    CU_ASSERT_EQUAL(
        xqc_test_count_packets_with_frame(&sq->sndq_send_packets_high_pri,
                                          XQC_FRAME_BIT_MAX_STREAMS),
        1);

    /* the same for MAX_STREAM_DATA, which is pending on the stream */
    conn->conn_flag |= XQC_CONN_FLAG_PENDING_MAX_STREAM_DATA;
    stream->stream_flag |= XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING;
    xqc_test_alloc_failed = 0;
    xqc_test_alloc_fail_at = 1;
    xqc_test_alloc_count = 0;
    xqc_conn_write_pending_flow_ctrl_frames(conn);
    xqc_test_alloc_count = -1;
    CU_ASSERT(xqc_test_alloc_failed);

    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high + 1);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL,
                    XQC_CONN_FLAG_PENDING_MAX_STREAM_DATA);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING);

    xqc_conn_write_pending_flow_ctrl_frames(conn);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_PENDING_FLOW_CTRL, 0);
    CU_ASSERT_EQUAL(
        stream->stream_flag & XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING, 0);
    CU_ASSERT_EQUAL(
        xqc_test_count_packets_with_frame(&sq->sndq_send_packets_high_pri,
                                          XQC_FRAME_BIT_MAX_STREAM_DATA),
        1);
    CU_ASSERT_EQUAL(xqc_test_count_packets(&sq->sndq_send_packets_high_pri),
                    n_high + 2);

    xqc_engine_destroy(conn->engine);
}
#endif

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
