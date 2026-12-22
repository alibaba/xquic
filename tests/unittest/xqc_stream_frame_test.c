/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_stream_frame_test.h"
#include <CUnit/CUnit.h>
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "xqc_common_test.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"

void
xqc_test_stream_frame()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);

    char payload[100];
    xqc_stream_frame_t *frame[10];
    memset(frame, 0, sizeof(frame));

    for (int i = 0; i < 10; i++) {
        frame[i] = xqc_malloc(sizeof(xqc_stream_frame_t));
        memset(frame[i], 0, sizeof(*frame[i]));
        frame[i]->data_length = 10;
        frame[i]->data_offset = i * 10;
        memset(payload + i * 10, i, 10);
        frame[i]->data = xqc_malloc(10);
        memcpy(frame[i]->data, payload + i * 10, 10);
    }

    ret = xqc_insert_stream_frame(conn, stream, frame[1]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 0);

    ret = xqc_insert_stream_frame(conn, stream, frame[2]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 0);

    ret = xqc_insert_stream_frame(conn, stream, frame[0]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 30);

    ret = xqc_insert_stream_frame(conn, stream, frame[3]);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.merged_offset_end == 40);

    xqc_list_head_t *pos;
    xqc_stream_frame_t *pframe;
    uint64_t offset = 0;
    xqc_list_for_each(pos, &stream->stream_data_in.frames_tailq) {
        pframe = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);
        CU_ASSERT(pframe->data_offset == offset);
        offset += 10;
    }

    char recv_buf[16];
    unsigned recv_buf_size = 16;
    unsigned char fin;
    offset = 0;
    do {
        ret = xqc_stream_recv(stream, recv_buf, recv_buf_size, &fin);
        CU_ASSERT(ret >= 0 || ret == -XQC_EAGAIN);
        if (ret > 0) {
            CU_ASSERT(memcmp(payload + offset, recv_buf, ret) == 0);
        }
        offset += ret;
    } while (ret > 0);

    xqc_stream_frame_t *empty_fin = xqc_calloc(1, sizeof(*empty_fin));
    CU_ASSERT_PTR_NOT_NULL(empty_fin);
    if (empty_fin != NULL) {
        empty_fin->data_offset = 40;
        empty_fin->fin = 1;
        ret = xqc_insert_stream_frame(conn, stream, empty_fin);
        CU_ASSERT_EQUAL(ret, XQC_OK);
        if (ret == XQC_OK) {
            stream->stream_data_in.stream_determined = XQC_TRUE;
            stream->stream_data_in.stream_length = 40;
            stream->stream_state_recv = XQC_RECV_STREAM_ST_DATA_RECVD;
            fin = 0;
            ret = xqc_stream_recv(stream, recv_buf, recv_buf_size, &fin);
            CU_ASSERT_EQUAL(ret, 0);
            CU_ASSERT_EQUAL(fin, 1);
        } else {
            xqc_free(empty_fin);
        }
    }

    for (int i = 4; i < 10; i++) {
        xqc_destroy_stream_frame(frame[i]);
    }

    xqc_engine_destroy(conn->engine);
}


/**
 * Test buffered_frame_count limit (CWE-770 mitigation for stream fragmentation attack)
 */
void
xqc_test_stream_frame_buffered_limit()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    xqc_stream_t *stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT(stream != NULL);
    if (stream == NULL) { xqc_engine_destroy(conn->engine); return; }

    xqc_stream_frame_t *frame1 = xqc_malloc(sizeof(xqc_stream_frame_t));
    memset(frame1, 0, sizeof(*frame1));
    frame1->data_length = 1;
    frame1->data_offset = 99999;  /* out-of-order offset */
    frame1->data = xqc_malloc(1);
    frame1->data[0] = 'A';

    /* Simulate count at limit: should reject */
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT;
    ret = xqc_insert_stream_frame(conn, stream, frame1);
    CU_ASSERT(ret == -XQC_ELIMIT);

    /* Simulate count at limit - 1: should accept */
    stream->stream_data_in.buffered_frame_count = XQC_MAX_STREAM_FRAME_BUFFERED_COUNT - 1;
    ret = xqc_insert_stream_frame(conn, stream, frame1);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == XQC_MAX_STREAM_FRAME_BUFFERED_COUNT);

    /* Next insert should be rejected (count == limit now) */
    xqc_stream_frame_t *frame2 = xqc_malloc(sizeof(xqc_stream_frame_t));
    memset(frame2, 0, sizeof(*frame2));
    frame2->data_length = 1;
    frame2->data_offset = 199999;
    frame2->data = xqc_malloc(1);
    frame2->data[0] = 'B';

    ret = xqc_insert_stream_frame(conn, stream, frame2);
    CU_ASSERT(ret == -XQC_ELIMIT);

    /* cleanup: frame2 was rejected so we free it manually */
    xqc_free(frame2->data);
    xqc_free(frame2);

    xqc_engine_destroy(conn->engine);
}


/* Count packets carrying a STREAM frame for stream_id. */
static int
test_ss_count_stream_packets(xqc_connection_t *conn, xqc_stream_id_t sid)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_list_head_t  *queues[4];
    xqc_list_head_t  *pos, *next;
    xqc_packet_out_t *po;
    int               n = 0;
    int               q, i;

    queues[0] = &sq->sndq_send_packets;
    queues[1] = &sq->sndq_unacked_packets[XQC_PNS_APP_DATA];
    queues[2] = &sq->sndq_lost_packets;
    queues[3] = &sq->sndq_pto_probe_packets;

    for (q = 0; q < 4; q++) {
        xqc_list_for_each_safe(pos, next, queues[q]) {
            po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (!(po->po_frame_types & XQC_FRAME_BIT_STREAM)) {
                continue;
            }
            for (i = 0; i < XQC_MAX_STREAM_FRAME_IN_PO; i++) {
                if (po->po_stream_frames[i].ps_is_used == 0) {
                    break;
                }
                if (po->po_stream_frames[i].ps_stream_id == sid
                    && !po->po_stream_frames[i].ps_is_reset)
                {
                    n++;
                    break;
                }
            }
        }
    }

    return n;
}

/* Count packets carrying a RESET_STREAM frame for stream_id. */
static int
test_ss_count_reset_packets(xqc_connection_t *conn, xqc_stream_id_t sid)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_list_head_t  *queues[4];
    xqc_list_head_t  *pos, *next;
    xqc_packet_out_t *po;
    int               n = 0;
    int               q, i;

    queues[0] = &sq->sndq_send_packets;
    queues[1] = &sq->sndq_unacked_packets[XQC_PNS_APP_DATA];
    queues[2] = &sq->sndq_lost_packets;
    queues[3] = &sq->sndq_pto_probe_packets;

    for (q = 0; q < 4; q++) {
        xqc_list_for_each_safe(pos, next, queues[q]) {
            po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (!(po->po_frame_types & XQC_FRAME_BIT_RESET_STREAM)) {
                continue;
            }
            for (i = 0; i < XQC_MAX_STREAM_FRAME_IN_PO; i++) {
                if (po->po_stream_frames[i].ps_is_used == 0) {
                    break;
                }
                if (po->po_stream_frames[i].ps_stream_id == sid
                    && po->po_stream_frames[i].ps_is_reset)
                {
                    n++;
                    break;
                }
            }
        }
    }

    return n;
}

/* Build one STOP_SENDING frame: type 0x05, stream id, error code. */
static size_t
test_ss_put_stop_sending(unsigned char *out, uint64_t stream_id, uint64_t err)
{
    out[0] = 0x05;
    out[1] = (unsigned char) stream_id;
    out[2] = (unsigned char) err;
    return 3;
}

void
xqc_test_stop_sending_drops_queued_stream_packets()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_stream_t     *stream;
    xqc_packet_in_t   pi;
    unsigned char     frame[8];
    unsigned char     payload[1024];
    size_t            written = 0;
    int               queued_before, i, ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    /* the frame below encodes the stream id as a one-byte varint */
    CU_ASSERT_FATAL(stream->stream_id < 64);

    /* enough credit that flow control is not what stops the writes */
    stream->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    conn->conn_flow_ctl.fc_max_data_can_send = 8 * 1024 * 1024;
    /* without this the RESET_STREAM goes to sndq_buff_1rtt_packets */
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;

    memset(payload, 'z', sizeof(payload));
    for (i = 0; i < 8; i++) {
        written = 0;
        ret = xqc_write_stream_frame_to_packet(conn, stream,
                                               XQC_PTYPE_SHORT_HEADER, 0,
                                               payload, sizeof(payload),
                                               &written);
        if (ret < 0) {
            break;
        }
    }

    queued_before = test_ss_count_stream_packets(conn, stream->stream_id);
    CU_ASSERT_FATAL(queued_before > 0);
    CU_ASSERT_EQUAL(test_ss_count_reset_packets(conn, stream->stream_id), 0);
    CU_ASSERT(stream->stream_state_send < XQC_SEND_STREAM_ST_RESET_SENT);

    /* the peer asks us to stop */
    memset(&pi, 0, sizeof(pi));
    pi.pos = frame;
    pi.last = frame + test_ss_put_stop_sending(frame, stream->stream_id, 0x02);

    CU_ASSERT_EQUAL(xqc_process_stop_sending_frame(conn, &pi), XQC_OK);

    /* RESET_STREAM is written */
    CU_ASSERT(test_ss_count_reset_packets(conn, stream->stream_id) > 0);

    /* and the queued STREAM packets for that stream are gone */
    CU_ASSERT_EQUAL(test_ss_count_stream_packets(conn, stream->stream_id), 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stop_sending_spares_other_streams()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_stream_t     *victim, *bystander;
    xqc_packet_in_t   pi;
    unsigned char     frame[8];
    unsigned char     payload[1024];
    size_t            written = 0;
    int               bystander_before, i, ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    victim = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    bystander = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(victim);
    CU_ASSERT_PTR_NOT_NULL_FATAL(bystander);
    CU_ASSERT_FATAL(victim->stream_id < 64);

    victim->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    bystander->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    conn->conn_flow_ctl.fc_max_data_can_send = 8 * 1024 * 1024;
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;

    memset(payload, 'z', sizeof(payload));
    for (i = 0; i < 6; i++) {
        written = 0;
        ret = xqc_write_stream_frame_to_packet(conn, victim,
                                               XQC_PTYPE_SHORT_HEADER, 0,
                                               payload, sizeof(payload),
                                               &written);
        if (ret < 0) {
            break;
        }
        written = 0;
        ret = xqc_write_stream_frame_to_packet(conn, bystander,
                                               XQC_PTYPE_SHORT_HEADER, 0,
                                               payload, sizeof(payload),
                                               &written);
        if (ret < 0) {
            break;
        }
    }

    bystander_before = test_ss_count_stream_packets(conn,
                                                    bystander->stream_id);
    CU_ASSERT_FATAL(bystander_before > 0);
    CU_ASSERT_FATAL(test_ss_count_stream_packets(conn, victim->stream_id) > 0);

    memset(&pi, 0, sizeof(pi));
    pi.pos = frame;
    pi.last = frame + test_ss_put_stop_sending(frame, victim->stream_id, 0x02);
    CU_ASSERT_EQUAL(xqc_process_stop_sending_frame(conn, &pi), XQC_OK);

    CU_ASSERT_EQUAL(test_ss_count_stream_packets(conn, victim->stream_id), 0);
    /* the bystander keeps every one of its packets */
    CU_ASSERT_EQUAL(test_ss_count_stream_packets(conn, bystander->stream_id),
                    bystander_before);

    xqc_engine_destroy(conn->engine);
}

/* Allocate a 1-byte STREAM frame at the given offset. */
static xqc_stream_frame_t *
xqc_test_alloc_byte_frame(uint64_t offset)
{
    xqc_stream_frame_t *frame = xqc_malloc(sizeof(xqc_stream_frame_t));
    memset(frame, 0, sizeof(*frame));
    frame->data_length = 1;
    frame->data_offset = offset;
    frame->data = xqc_malloc(1);
    frame->data[0] = 'x';
    return frame;
}

static void
xqc_test_free_byte_frame(xqc_stream_frame_t *frame)
{
    xqc_free(frame->data);
    xqc_free(frame);
}

/**
 * Connection-level buffered frame counter: tracks inserts, duplicates,
 * read-side consumption and stream destruction (XQ-02, RFC 9000 §21.7).
 */
void
xqc_test_conn_buffered_frame_count(void)
{
    xqc_int_t     ret;
    unsigned char fin;
    char          recv_buf[4];

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    /* default budget comes from the settings fallback chain */
    CU_ASSERT(conn->conn_settings.max_buffered_stream_frames
              == XQC_DEFAULT_CONN_STREAM_FRAME_BUFFERED_COUNT);
    CU_ASSERT(conn->buffered_stream_frame_count == 0);

    /* out-of-order inserts stay buffered and count against the connection */
    CU_ASSERT(
        xqc_insert_stream_frame(conn, stream, xqc_test_alloc_byte_frame(10))
        == XQC_OK);
    CU_ASSERT(
        xqc_insert_stream_frame(conn, stream, xqc_test_alloc_byte_frame(20))
        == XQC_OK);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 2);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    /* a duplicate neither inserts nor counts */
    xqc_stream_frame_t *dup = xqc_test_alloc_byte_frame(10);
    ret = xqc_insert_stream_frame(conn, stream, dup);
    CU_ASSERT(ret == -XQC_EDUP_FRAME);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);
    xqc_test_free_byte_frame(dup);

    /* reading releases budget once frames become contiguous */
    CU_ASSERT(
        xqc_insert_stream_frame(conn, stream, xqc_test_alloc_byte_frame(0))
        == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 3);
    ret = xqc_stream_recv(stream, recv_buf, sizeof(recv_buf), &fin);
    CU_ASSERT(ret == 1);
    CU_ASSERT(stream->stream_data_in.buffered_frame_count == 2);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    /* destroying the stream returns the remaining budget */
    xqc_destroy_stream(stream);
    CU_ASSERT(conn->buffered_stream_frame_count == 0);

    xqc_engine_destroy(conn->engine);
}

/**
 * Connection-level cap: buffered fragments across streams are rejected once
 * the aggregate budget is exhausted; released budget is usable again
 * (XQ-02, CWE-770).
 */
void
xqc_test_conn_buffered_frame_limit(void)
{
    unsigned char fin;
    char          recv_buf[4];

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *s1
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    xqc_stream_t *s2
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s2);

    /* shrink the budget to keep the test small */
    conn->conn_settings.max_buffered_stream_frames = 2;

    /* the per-stream cap is untouched, aggregation is connection-wide */
    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(xqc_insert_stream_frame(conn, s2, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    xqc_stream_frame_t *f = xqc_test_alloc_byte_frame(3);
    CU_ASSERT(xqc_insert_stream_frame(conn, s1, f) == -XQC_ELIMIT);
    CU_ASSERT(xqc_insert_stream_frame(conn, s2, f) == -XQC_ELIMIT);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);
    xqc_test_free_byte_frame(f);

    /* destroying a stream returns its share of the budget */
    xqc_destroy_stream(s2);
    CU_ASSERT(conn->buffered_stream_frame_count == 1);

    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(0))
              == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 2);

    /* reading contiguous data frees the budget again */
    CU_ASSERT(xqc_stream_recv(s1, recv_buf, sizeof(recv_buf), &fin) == 2);
    CU_ASSERT(conn->buffered_stream_frame_count == 0);

    xqc_engine_destroy(conn->engine);
}

/**
 * A completed stream reset must return the stream's buffered frames to the
 * connection budget (XQ-02).
 */
void
xqc_test_conn_buffered_frame_reset_release(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *s1
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    xqc_stream_t *s2
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(s2);

    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(xqc_insert_stream_frame(conn, s1, xqc_test_alloc_byte_frame(3))
              == XQC_OK);
    CU_ASSERT(xqc_insert_stream_frame(conn, s2, xqc_test_alloc_byte_frame(1))
              == XQC_OK);
    CU_ASSERT(conn->buffered_stream_frame_count == 3);

    xqc_stream_complete_recv_reset(s1, 0, 4, XQC_FALSE);
    CU_ASSERT(s1->stream_data_in.buffered_frame_count == 0);
    CU_ASSERT(conn->buffered_stream_frame_count == 1);

    xqc_engine_destroy(conn->engine);
}

static xqc_int_t
xqc_test_receive_byte_frame(xqc_connection_t *conn, xqc_stream_t *stream,
                            uint64_t offset)
{
    unsigned char buf[32], *p = buf;
    *p++ = 0x0e;
    p = xqc_put_varint(p, stream->stream_id);
    p = xqc_put_varint(p, offset);
    *p++ = 1;
    *p++ = 'x';
    xqc_packet_in_t pi = {0};
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pos = buf;
    pi.last = p;
    xqc_int_t ret = xqc_process_frames(conn, &pi);
    CU_ASSERT_PTR_EQUAL(pi.pos, pi.last);
    return ret;
}

static void
xqc_test_full_frame_budget(int per_stream, int duplicate)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    uint64_t count = per_stream ? XQC_MAX_STREAM_FRAME_BUFFERED_COUNT : 2;
    conn->conn_settings.max_buffered_stream_frames
        = per_stream ? count + 1 : count;
    for (uint64_t i = 0; i < count; i++) {
        CU_ASSERT_EQUAL_FATAL(
            xqc_test_receive_byte_frame(conn, stream, 2 * i + 1), XQC_OK);
    }
    CU_ASSERT_EQUAL(stream->stream_data_in.merged_offset_end, 0);
    xqc_list_head_t *first = stream->stream_data_in.frames_tailq.next;
    xqc_list_head_t *last = stream->stream_data_in.frames_tailq.prev;
    CU_ASSERT_EQUAL(
        xqc_test_receive_byte_frame(conn, stream, duplicate ? 1 : 0),
        duplicate ? XQC_OK : -XQC_ELIMIT);
    if (!duplicate) {
        CU_ASSERT_EQUAL(
            xqc_test_receive_byte_frame(conn, stream, 2 * count + 1),
            -XQC_ELIMIT);
    }
    CU_ASSERT_PTR_EQUAL(stream->stream_data_in.frames_tailq.next, first);
    CU_ASSERT_PTR_EQUAL(stream->stream_data_in.frames_tailq.prev, last);
    CU_ASSERT_EQUAL(stream->stream_data_in.buffered_frame_count, count);
    CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, count);
    CU_ASSERT_EQUAL(stream->stream_data_in.merged_offset_end, 0);
    CU_ASSERT_EQUAL(XQC_CONN_ERR_CODE(conn->conn_err),
                    !duplicate && !per_stream ? TRA_INTERNAL_ERROR : 0);
    uint64_t         nodes = 0;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &stream->stream_data_in.frames_tailq)
    {
        xqc_stream_frame_t *frame
            = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);
        CU_ASSERT_EQUAL(frame->data_offset, 2 * nodes + 1);
        CU_ASSERT_EQUAL(frame->data_length, 1);
        CU_ASSERT_EQUAL(frame->data[0], 'x');
        nodes++;
    }
    CU_ASSERT_EQUAL(nodes, count);
    xqc_destroy_stream(stream);
    CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, 0);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_full_budget_duplicate(void)
{
    xqc_test_full_frame_budget(0, 1);
}

void
xqc_test_conn_full_budget_new_frame(void)
{
    xqc_test_full_frame_budget(0, 0);
}

void
xqc_test_stream_full_budget_duplicate(void)
{
    xqc_test_full_frame_budget(1, 1);
}

void
xqc_test_stream_full_budget_new_frame(void)
{
    xqc_test_full_frame_budget(1, 0);
}

/**
 * max_buffered_stream_frames propagates: an explicit value is honoured,
 * zero falls back to the internal default (XQ-02).
 */
void
xqc_test_conn_buffered_frame_config(void)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);

    xqc_conn_settings_t conn_settings;
    memset(&conn_settings, 0, sizeof(xqc_conn_settings_t));
    conn_settings.proto_version = XQC_VERSION_V1;
    conn_settings.max_buffered_stream_frames = 7;

    xqc_conn_ssl_config_t conn_ssl_config;
    memset(&conn_ssl_config, 0, sizeof(conn_ssl_config));

    const xqc_cid_t *cid
        = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    xqc_connection_t *conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT(conn->conn_settings.max_buffered_stream_frames == 7);
    xqc_engine_destroy(engine);

    /* zero means: take the default budget */
    engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    memset(&conn_settings, 0, sizeof(xqc_conn_settings_t));
    conn_settings.proto_version = XQC_VERSION_V1;
    cid = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT(conn->conn_settings.max_buffered_stream_frames
              == XQC_DEFAULT_CONN_STREAM_FRAME_BUFFERED_COUNT);
    xqc_engine_destroy(engine);
}

static xqc_int_t
xqc_test_process_stream_bytes(xqc_connection_t *conn, unsigned char *frame,
                              size_t len)
{
    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pos = frame;
    pi.last = frame + len;
    return xqc_process_stream_frame(conn, &pi);
}

void
xqc_test_stream_close_credit(void)
{
    unsigned char data[] = {0x0b, 0, 4, 'a', 'b', 'c', 'd'};
    unsigned char byte, fin;

    for (int partial = 0; partial <= 1; partial++) {
        xqc_connection_t *conn = test_engine_connect();
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_stream_t *stream
            = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
        CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
        conn->conn_flow_ctl.fc_max_data_can_recv = 4;
        conn->conn_flow_ctl.fc_recv_windows_size = 4;
        CU_ASSERT_FATAL(xqc_test_process_stream_bytes(conn, data, sizeof(data))
                        == XQC_OK);
        if (partial) {
            CU_ASSERT(xqc_stream_recv(stream, &byte, 1, &fin) == 1);
            CU_ASSERT(!fin);
        }
        CU_ASSERT(conn->conn_flow_ctl.fc_data_read == partial);
        CU_ASSERT(conn->conn_flow_ctl.fc_max_data_can_recv == 4);
        CU_ASSERT(xqc_stream_close(stream) == XQC_OK);
        CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_DATA_READ);
        CU_ASSERT(!(stream->stream_flag & XQC_STREAM_FLAG_READY_TO_READ));
        CU_ASSERT(xqc_list_empty(&stream->stream_data_in.frames_tailq));
        CU_ASSERT(conn->buffered_stream_frame_count == 0);
        CU_ASSERT(stream->stream_data_in.buffered_data_bytes == 0);
        CU_ASSERT(conn->conn_flow_ctl.fc_max_data_can_recv > 4);
        CU_ASSERT(xqc_stream_close(stream) == XQC_OK);
        CU_ASSERT(conn->conn_flow_ctl.fc_data_recved == 4);
        CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 4);
        xqc_engine_destroy(conn->engine);
    }
}

typedef struct {
    xqc_stream_t *next;
    unsigned      calls;
} xqc_test_read_queue_t;

static xqc_int_t xqc_test_close_next_readable(xqc_stream_t *stream,
                                              void         *user_data);

static xqc_int_t
xqc_test_close_next_readable(xqc_stream_t *stream, void *user_data)
{
    xqc_test_read_queue_t *queue = user_data;
    unsigned char          byte, fin;

    if (queue->calls++ == 0) {
        CU_ASSERT(stream->stream_id + 4 == queue->next->stream_id);
        CU_ASSERT(xqc_stream_close(queue->next) == XQC_OK);
        CU_ASSERT(xqc_stream_close(queue->next) == XQC_OK);
        CU_ASSERT(stream->stream_conn->conn_flow_ctl.fc_data_read == 1);
    } else {
        CU_ASSERT(stream->stream_id == queue->next->stream_id + 4);
    }
    CU_ASSERT(xqc_stream_recv(stream, &byte, 1, &fin) == 1);
    CU_ASSERT(fin == 1);
    return XQC_OK;
}

void
xqc_test_stream_close_next_readable(void)
{
    for (int bidi = 0; bidi <= 1; bidi++) {
        xqc_connection_t *conn = test_engine_connect();
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_test_read_queue_t queue = {0};
        conn->app_proto_cbs.stream_cbs.stream_read_notify
            = xqc_test_close_next_readable;
        for (int i = 0; i < 3; i++) {
            unsigned char id = (bidi ? 0 : 3) + i * 4;
            unsigned char data[] = {0x0b, id, 1, 'a'};
            xqc_stream_t *stream
                = bidi ? xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI,
                                                          NULL)
                       : xqc_passive_create_stream(conn, id, NULL);
            CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
            stream->user_data = &queue;
            if (i == 1) {
                queue.next = stream;
            }
            CU_ASSERT_FATAL(
                xqc_test_process_stream_bytes(conn, data, sizeof(data))
                == XQC_OK);
        }
        conn->engine->eng_flag |= XQC_ENG_FLAG_RUNNING;
        xqc_process_read_streams(conn);
        conn->engine->eng_flag &= ~XQC_ENG_FLAG_RUNNING;
        CU_ASSERT(queue.calls == 2);
        CU_ASSERT(conn->conn_err == 0);
        CU_ASSERT(xqc_list_empty(&conn->conn_read_streams));
        CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 3);
        CU_ASSERT(conn->buffered_stream_frame_count == 0);
        xqc_engine_destroy(conn->engine);
    }
}

void
xqc_test_stream_discard_credit(void)
{
    unsigned char   tail[] = {0x0e, 0, 3, 1, 'd'};
    unsigned char   head[] = {0x0a, 0, 1, 'a'};
    unsigned char   reset[] = {0x04, 0, 1, 5};
    xqc_packet_in_t pi = {0};

    for (int limit = 0; limit < 3; limit++) {
        xqc_connection_t *conn = test_engine_connect();
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_stream_t *stream
            = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
        CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
        stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
        conn->conn_flow_ctl.fc_max_data_can_recv = limit == 1 ? 3 : 4;
        conn->conn_flow_ctl.fc_recv_windows_size = 4;
        stream->stream_flow_ctl.fc_max_stream_data_can_recv
            = limit == 2 ? 3 : 8;
        int ret = xqc_test_process_stream_bytes(conn, tail, sizeof(tail));
        if (limit) {
            CU_ASSERT(ret == -XQC_EPROTO);
            CU_ASSERT(conn->conn_err == TRA_FLOW_CONTROL_ERROR);
            CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 0);
            xqc_engine_destroy(conn->engine);
            continue;
        }
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(xqc_test_process_stream_bytes(conn, tail, sizeof(tail))
                  == XQC_OK);
        CU_ASSERT(xqc_test_process_stream_bytes(conn, head, sizeof(head))
                  == XQC_OK);
        CU_ASSERT(conn->conn_flow_ctl.fc_data_recved == 4);
        CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 4);
        CU_ASSERT(conn->conn_flow_ctl.fc_max_data_can_recv > 4);
        CU_ASSERT(conn->buffered_stream_frame_count == 0);
        pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
        pi.pos = reset;
        pi.last = reset + sizeof(reset);
        CU_ASSERT(xqc_process_reset_stream_frame(conn, &pi) == XQC_OK);
        CU_ASSERT(conn->conn_flow_ctl.fc_data_recved == 5);
        CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 5);
        xqc_engine_destroy(conn->engine);
    }
}

/*
 * RFC 9000 Section 4.5 and Section 20: a STREAM frame with FIN cannot end
 * the stream below data already received, nor change a final size that is
 * already known, even when all of its data was received before.
 */
void
xqc_test_stream_frame_final_size(void)
{
    /* stream 0, LEN: 10 bytes */
    unsigned char data10[3 + 10] = {0x0a, 0x00, 0x0a};
    /* stream 0, LEN and FIN: 5 bytes, final size 5 */
    unsigned char fin5[3 + 5] = {0x0b, 0x00, 0x05};
    /* stream 0, LEN and FIN: 10 bytes, final size 10 */
    unsigned char     fin10[3 + 10] = {0x0b, 0x00, 0x0a};
    xqc_connection_t *conn;
    xqc_stream_t     *stream;

    /* a FIN below the 10 bytes received */
    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT(stream->stream_id == 0);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, data10, sizeof(data10))
              == XQC_OK);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin5, sizeof(fin5))
              == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FINAL_SIZE_ERROR);
    CU_ASSERT(!stream->stream_data_in.stream_determined);
    xqc_engine_destroy(conn->engine);

    /* a FIN that moves the final size of 10 into data received before */
    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin10, sizeof(fin10))
              == XQC_OK);
    CU_ASSERT(stream->stream_data_in.stream_length == 10);
    /* a retransmission of the same FIN is accepted */
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin10, sizeof(fin10))
              == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_test_process_stream_bytes(conn, fin5, sizeof(fin5))
              == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FINAL_SIZE_ERROR);
    CU_ASSERT(stream->stream_data_in.stream_length == 10);
    xqc_engine_destroy(conn->engine);
}
