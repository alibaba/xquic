/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include "xqc_hq_test.h"
#include "xqc_common_test.h"
#include "demo/xqc_hq_conn.h"
#include "demo/xqc_hq_request.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_stream.h"

static xqc_stream_t *xqc_test_hq_stream(xqc_hq_conn_t *hqc);
static int xqc_test_hq_input(xqc_stream_t *stream, const char *data,
    uint8_t fin);

static int xqc_test_hq_on_write(xqc_hq_request_t *hqr, void *user_data);

/* the write notifies that the application received */
static int xqc_test_hq_write_notified;

static xqc_stream_t *
xqc_test_hq_stream(xqc_hq_conn_t *hqc)
{
    xqc_connection_t *conn = test_engine_connect();
    if (conn == NULL) {
        return NULL;
    }

    hqc->conn = conn;
    xqc_conn_set_alp_user_data(conn, hqc);
    conn->app_proto_cbs.stream_cbs = hq_stream_callbacks;
    xqc_stream_t *stream = xqc_stream_create_with_direction(conn,
                                                           XQC_STREAM_BIDI,
                                                           NULL);
    if (stream == NULL || stream->user_data == NULL) {
        xqc_engine_destroy(conn->engine);
        return NULL;
    }

    return stream;
}


static int
xqc_test_hq_input(xqc_stream_t *stream, const char *data, uint8_t fin)
{
    size_t len = strlen(data);
    xqc_stream_frame_t *frame = xqc_calloc(1, sizeof(*frame));
    if (frame == NULL) {
        return -XQC_EMALLOC;
    }
    frame->data = xqc_malloc(len + 1);
    if (frame->data == NULL) {
        xqc_free(frame);
        return -XQC_EMALLOC;
    }

    memcpy(frame->data, data, len + 1);
    frame->data_length = len;
    frame->data_offset = stream->stream_data_in.merged_offset_end;
    frame->fin = fin;
    int ret = xqc_insert_stream_frame(stream->stream_conn, stream, frame);
    if (ret != XQC_OK) {
        xqc_destroy_stream_frame(frame);

    } else if (fin) {
        stream->stream_data_in.stream_determined = 1;
        stream->stream_data_in.stream_length = frame->data_offset + len;
        stream->stream_state_recv = XQC_RECV_STREAM_ST_DATA_RECVD;
    }
    return ret;
}


void
xqc_test_hq_request_recv(void)
{
    const char *requests[] = {"GET /path\r\n", "GET /path", "ET /path\r\n"};
    char buf[16];
    uint8_t fin;

    for (size_t i = 0; i < 3; i++) {
        xqc_hq_conn_t hqc = {0};
        xqc_stream_t *stream = xqc_test_hq_stream(&hqc);
        CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
        xqc_hq_request_t *hqr = stream->user_data;

        if (i == 2) {
            /* RFC 9000 Section 2.2: frame boundaries do not delimit data. */
            CU_ASSERT_EQUAL(xqc_test_hq_input(stream, "G", 0), XQC_OK);
            fin = 1;
            CU_ASSERT_EQUAL(xqc_hq_request_recv_req(hqr, buf, sizeof(buf),
                                                   &fin), 0);
            CU_ASSERT_EQUAL(fin, 0);
        }
        CU_ASSERT_EQUAL(xqc_test_hq_input(stream, requests[i], i != 2), XQC_OK);
        memset(buf, '!', sizeof(buf));
        ssize_t read = xqc_hq_request_recv_req(hqr, buf, sizeof(buf), &fin);
        CU_ASSERT_EQUAL(read, strlen("/path"));
        CU_ASSERT_EQUAL(memcmp(buf, "/path", sizeof("/path")), 0);
        CU_ASSERT_EQUAL(fin, 1);

        fin = 1;
        read = xqc_hq_request_recv_req(hqr, buf, sizeof(buf), &fin);
        CU_ASSERT_EQUAL(read, 0);
        CU_ASSERT_EQUAL(fin, 0);
        if (i == 2) {
            CU_ASSERT_EQUAL(xqc_test_hq_input(stream, "", 1), XQC_OK);
            fin = 1;
            read = xqc_hq_request_recv_req(hqr, buf, sizeof(buf), &fin);
            CU_ASSERT_EQUAL(read, 0);
            CU_ASSERT_EQUAL(fin, 0);
            CU_ASSERT_EQUAL(stream->stream_state_recv,
                            XQC_RECV_STREAM_ST_DATA_READ);
        }
        xqc_engine_destroy(stream->stream_conn->engine);
    }
}


void
xqc_test_hq_request_recv_errors(void)
{
    xqc_hq_conn_t hqc = {0};
    xqc_stream_t *stream = xqc_test_hq_stream(&hqc);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    xqc_hq_request_t *hqr = stream->user_data;
    char buf[8];
    uint8_t fin;
    ssize_t read;

    CU_ASSERT_EQUAL(xqc_test_hq_input(stream, "GET /abcdef\r\n", 0), XQC_OK);
    for (size_t capacity = 0; capacity <= 1; capacity++) {
        memset(buf, '!', sizeof(buf));
        fin = 1;
        read = xqc_hq_request_recv_req(hqr, buf, capacity, &fin);
        CU_ASSERT_EQUAL(read, -XQC_ENOBUF);
        CU_ASSERT_EQUAL(fin, 0);
        CU_ASSERT_EQUAL(buf[capacity], '!');
    }

    const char *parts[] = {"/ab", "cde", "f"};
    for (size_t i = 0; i < 3; i++) {
        memset(buf, '!', sizeof(buf));
        fin = 1;
        read = xqc_hq_request_recv_req(hqr, buf, 4, &fin);
        CU_ASSERT_EQUAL(read, strlen(parts[i]));
        CU_ASSERT_EQUAL(memcmp(buf, parts[i], strlen(parts[i]) + 1), 0);
        CU_ASSERT_EQUAL(buf[4], '!');
        CU_ASSERT_EQUAL(fin, i == 2);
    }

    stream->stream_state_recv = XQC_RECV_STREAM_ST_RESET_RECVD;
    fin = 1;
    read = xqc_hq_request_recv_req(hqr, buf, sizeof(buf), &fin);
    CU_ASSERT_EQUAL(read, -XQC_ESTREAM_RESET);
    CU_ASSERT_EQUAL(fin, 0);
    xqc_engine_destroy(stream->stream_conn->engine);

    stream = xqc_test_hq_stream(&hqc);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT_EQUAL(xqc_test_hq_input(stream, "GET", 1), XQC_OK);
    fin = 1;
    read = xqc_hq_request_recv_req(stream->user_data, buf, sizeof(buf), &fin);
    CU_ASSERT_EQUAL(read, -XQC_EPROTO);
    CU_ASSERT_EQUAL(fin, 0);
    xqc_engine_destroy(stream->stream_conn->engine);
}

/*
 * RFC 9000 Section 4.5: a response that a FIN alone ends uses no stream
 * credit, so it ends even when the peer has granted none.
 */
void
xqc_test_hq_request_send_rsp_fin(void)
{
    xqc_hq_conn_t hqc = {0};
    xqc_stream_t *stream = xqc_test_hq_stream(&hqc);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    xqc_hq_request_t *hqr = stream->user_data;

    stream->stream_conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    stream->stream_conn->conn_flow_ctl.fc_max_data_can_send = 1024 * 1024;
    stream->stream_flow_ctl.fc_max_stream_data_can_send = 0;

    CU_ASSERT_EQUAL(xqc_hq_request_send_rsp(hqr, (const uint8_t *)"", 0, 1), 0);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    CU_ASSERT_FALSE(stream->stream_flag & XQC_STREAM_FLAG_DATA_BLOCKED);
    xqc_engine_destroy(stream->stream_conn->engine);
}

/*
 * A FIN alone that the send queue cannot take yet stays pending: the
 * wrapper reports -XQC_EAGAIN rather than the 0 of a sent FIN, while data
 * that waits still reports 0 bytes.
 */
void
xqc_test_hq_request_send_rsp_pending(void)
{
    xqc_hq_conn_t hqc = {0};
    xqc_stream_t *stream = xqc_test_hq_stream(&hqc);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    xqc_hq_request_t *hqr = stream->user_data;
    xqc_send_queue_t *send_queue = stream->stream_conn->conn_send_queue;
    uint64_t          used = send_queue->sndq_packets_used;

    stream->stream_conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    stream->stream_conn->conn_flow_ctl.fc_max_data_can_send = 1024 * 1024;
    stream->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;

    send_queue->sndq_packets_used = send_queue->sndq_packets_used_max;
    CU_ASSERT_EQUAL(xqc_hq_request_send_rsp(hqr, (const uint8_t *)"x", 1, 1),
                    0);
    CU_ASSERT_EQUAL(xqc_hq_request_send_rsp(hqr, (const uint8_t *)"", 0, 1),
                    -XQC_EAGAIN);
    CU_ASSERT_FALSE(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);

    send_queue->sndq_packets_used = used;
    CU_ASSERT_EQUAL(xqc_hq_request_send_rsp(hqr, (const uint8_t *)"", 0, 1), 0);
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    xqc_engine_destroy(stream->stream_conn->engine);
}

static int
xqc_test_hq_on_write(xqc_hq_request_t *hqr, void *user_data)
{
    xqc_test_hq_write_notified++;
    return XQC_OK;
}

/*
 * A stream write notify sends what is left of a client's request line, then
 * hands the notify to the application.
 */
void
xqc_test_hq_request_write_notify_sends_request(void)
{
    xqc_hq_conn_t hqc = {0};
    hqc.hqr_cbs.req_write_notify = xqc_test_hq_on_write;
    xqc_stream_t *stream = xqc_test_hq_stream(&hqc);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    xqc_connection_t *conn = stream->stream_conn;
    /* leave the engine's connection logic out of the sends below */
    stream->stream_flag |= XQC_STREAM_FLAG_HAS_H3;

    /* the request line waits for the handshake */
    CU_ASSERT_EQUAL(xqc_hq_request_send_req(stream->user_data, "/a"),
                    strlen("/a"));
    CU_ASSERT_EQUAL(stream->stream_send_offset, 0);

    conn->conn_flag
        |= XQC_CONN_FLAG_CAN_SEND_1RTT | XQC_CONN_FLAG_TLS_HSK_COMPLETED;
    conn->conn_flow_ctl.fc_max_data_can_send = 1024 * 1024;
    stream->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
    xqc_test_hq_write_notified = 0;
    CU_ASSERT_EQUAL(
        hq_stream_callbacks.stream_write_notify(stream, stream->user_data),
        XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_hq_write_notified, 1);
    CU_ASSERT_EQUAL(stream->stream_send_offset, strlen("GET /a\r\n"));
    CU_ASSERT(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    xqc_engine_destroy(conn->engine);
}

/*
 * A request that the server created has no request line, and its send
 * buffer is NULL: its stream write notify sends nothing, without adding an
 * offset to the NULL pointer, which is undefined (UBSan pointer-overflow),
 * and hands the notify to the application.
 */
void
xqc_test_hq_request_write_notify_without_request(void)
{
    xqc_hq_conn_t hqc = {0};
    hqc.hqr_cbs.req_write_notify = xqc_test_hq_on_write;
    xqc_stream_t *stream = xqc_test_hq_stream(&hqc);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    xqc_test_hq_write_notified = 0;
    CU_ASSERT_EQUAL(
        hq_stream_callbacks.stream_write_notify(stream, stream->user_data),
        XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_hq_write_notified, 1);
    CU_ASSERT_EQUAL(stream->stream_send_offset, 0);
    CU_ASSERT(!(stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE));
    xqc_engine_destroy(stream->stream_conn->engine);
}
