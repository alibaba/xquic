/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>
#include "src/common/xqc_time.h"
#include "src/http3/frame/xqc_h3_frame.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/http3/xqc_h3_ext_bytestream.h"

#include "xqc_alloc_wrap.h"
#include "xqc_test_clock.h"
#include "xqc_common_test.h"
#include "xqc_test_prng.h"

ssize_t
xqc_test_h3_ext_frame_parse(xqc_test_prng_t *prng, const char *p, size_t sz,
                            xqc_h3_frame_pctx_t *state)
{
    ssize_t offset = 0;
    while (offset < sz) {
        ssize_t len = xqc_test_prng_next(prng) % sz + 1;
        ssize_t ret = xqc_h3_frm_parse(p + offset, len, state, NULL);
        if (ret < 0) {
            return ret;
        }
        if (ret == 0) {
            return offset;
        }
        offset += ret;
        if (state->state == XQC_H3_FRM_STATE_END) {
            return offset;
        }
    }
    return XQC_ERROR;
}

void
xqc_test_h3_ext_frame()
{
    uint64_t push_id = 10;
    xqc_h3_ext_frame_bidi_stream_type_t stream_type;

    xqc_list_head_t send_buf;
    xqc_init_list_head(&send_buf);

    xqc_h3_frame_pctx_t pctx;
    memset(&pctx, 0, sizeof(xqc_h3_frame_pctx_t));
    ssize_t processed;
    xqc_test_prng_t prng = {1};

    /* write */
    /* write bidi_stream_type frame */
    xqc_int_t ret = xqc_h3_ext_frm_write_bidi_stream_type(&send_buf, XQC_H3_BIDI_STREAM_TYPE_REQUEST, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write bidi_stream_type frame */
    ret = xqc_h3_ext_frm_write_bidi_stream_type(&send_buf, XQC_H3_BIDI_STREAM_TYPE_BYTESTREAM, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);

    xqc_var_buf_t *buf = xqc_var_buf_create(XQC_VAR_BUF_INIT_SIZE);
    xqc_list_head_t *pos, *next;
    xqc_list_for_each_safe(pos, next, &send_buf) {
        xqc_list_buf_t *list_buf = xqc_list_entry(pos, xqc_list_buf_t, list_head);
        xqc_var_buf_t *data_buf = list_buf->buf;
        xqc_var_buf_save_data(buf, data_buf->data, data_buf->data_len);

        xqc_list_del(&list_buf->list_head);
        xqc_var_buf_free(data_buf);
        xqc_free(list_buf);
    }

    /* parse */
    /* parse bidi_stream_type frame */
    processed
        = xqc_test_h3_ext_frame_parse(&prng, buf->data + buf->consumed_len,
                                      buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(pctx.frame.frame_payload.stream_type.stream_type.vi == XQC_H3_BIDI_STREAM_TYPE_REQUEST);
    buf->consumed_len += processed;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse bidi_stream_type frame */
    processed
        = xqc_test_h3_ext_frame_parse(&prng, buf->data + buf->consumed_len,
                                      buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(pctx.frame.frame_payload.stream_type.stream_type.vi == XQC_H3_BIDI_STREAM_TYPE_BYTESTREAM);
    buf->consumed_len += processed;
    xqc_h3_frm_reset_pctx(&pctx);

    xqc_var_buf_free(buf);
}


static int    xqc_test_bs_read_cnt;
static size_t xqc_test_bs_read_len;
static int    xqc_test_bs_read_ret;

static int
xqc_test_h3_ext_bytestream_read(xqc_h3_ext_bytestream_t *h3_ext_bs,
    const void *data, size_t data_len, uint8_t fin, void *bs_user_data,
    uint64_t data_recv_time)
{
    xqc_test_bs_read_cnt++;
    xqc_test_bs_read_len += data_len;
    return xqc_test_bs_read_ret;
}

/* queue a received message of the given segments, all of it received */
static void
xqc_test_h3_ext_bytestream_queue_msg(xqc_h3_ext_bytestream_t *bs,
    const char **segs, size_t seg_cnt)
{
    xqc_h3_frame_pctx_t pctx;
    xqc_h3_ext_bytestream_data_buf_t *buf;
    size_t i, len = 0;

    for (i = 0; i < seg_cnt; i++) {
        len += strlen(segs[i]);
    }

    memset(&pctx, 0, sizeof(pctx));
    pctx.frame.len = len;
    buf = xqc_h3_ext_bytestream_get_last_data_buf(bs, &pctx);
    CU_ASSERT_FATAL(buf != NULL);

    for (i = 0; i < seg_cnt; i++) {
        CU_ASSERT(xqc_h3_ext_bytestream_save_data_to_buf(buf,
            (const uint8_t *)segs[i], strlen(segs[i])) == XQC_OK);
    }
    buf->end_time = xqc_monotonic_timestamp();
}

/*
 * One read of a message of one segment, which is handed over in its own
 * buffer, and of one of two segments, merged into a new buffer, with the
 * read callback succeeding or failing
 */
static void
xqc_test_h3_ext_bytestream_read_run(int fail)
{
    const char *one[] = {"hello"};
    const char *two[] = {"wor", "ld!"};

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* the h3 connection takes its callbacks from the ALPN's context */
    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
                                                       XQC_UNDEFINE_STREAM_ID,
                                                       XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);
    h3c->h3_ext_bs_callbacks.bs_read_notify = xqc_test_h3_ext_bytestream_read;

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
                                                XQC_H3_STREAM_TYPE_BYTESTEAM,
                                                NULL);
    CU_ASSERT_FATAL(h3s != NULL);

    xqc_h3_ext_bytestream_t *bs = xqc_h3_ext_bytestream_create_passive(h3c, h3s,
                                                                       NULL);
    CU_ASSERT_FATAL(bs != NULL);

    xqc_test_h3_ext_bytestream_queue_msg(bs, one, 1);
    xqc_test_h3_ext_bytestream_queue_msg(bs, two, 2);

    xqc_test_bs_read_cnt = 0;
    xqc_test_bs_read_len = 0;
    xqc_test_bs_read_ret = fail ? -XQC_EPARAM : 0;

    xqc_int_t ret = xqc_h3_ext_bytestream_notify_read(bs);
    if (fail) {
        /* the first message fails the read: the second one stays */
        CU_ASSERT(ret == -XQC_EPARAM);
        CU_ASSERT(xqc_test_bs_read_cnt == 1);
        CU_ASSERT(xqc_test_bs_read_len == 5);

    } else {
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(xqc_test_bs_read_cnt == 2);
        CU_ASSERT(xqc_test_bs_read_len == 11);
    }

    xqc_h3_stream_destroy(h3s);
    xqc_h3_conn_destroy(h3c);
    xqc_destroy_stream(stream);
    xqc_engine_destroy(conn->engine);
}

/*
 * xqc_h3_ext_bytestream_notify_read() hands each received message to the
 * application, then frees it, whether the read callback succeeds or fails:
 * once the engine of a run is destroyed, nothing allocated during the run
 * is left (xqc_alloc_wrap.h). LeakSanitizer reports the messages too if
 * they are not freed.
 */
void
xqc_test_h3_ext_bytestream_read_frees_message(void)
{
    int fail;

    /* the first run makes the allocations made once per process */
    xqc_test_h3_ext_bytestream_read_run(0);

    for (fail = 0; fail <= 1; fail++) {
#ifdef XQC_TEST_ALLOC_WRAP
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
#endif
        xqc_test_h3_ext_bytestream_read_run(fail);
#ifdef XQC_TEST_ALLOC_WRAP
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);
#endif
    }
}

/* the connection, streams and bytestream of a send test */
typedef struct xqc_test_h3_ext_bs_send_s {
    xqc_connection_t        *conn;
    xqc_stream_t            *stream;
    xqc_h3_conn_t           *h3c;
    xqc_h3_stream_t         *h3s;
    xqc_h3_ext_bytestream_t *bs;
} xqc_test_h3_ext_bs_send_t;

static void
xqc_test_h3_ext_bytestream_send_open(xqc_test_h3_ext_bs_send_t *t)
{
    t->conn = test_engine_connect();
    CU_ASSERT_FATAL(t->conn != NULL);

    /* the h3 connection takes its callbacks from the ALPN's context */
    if (t->conn->alpn) {
        xqc_free(t->conn->alpn);
    }
    t->conn->alpn_len = strlen(XQC_ALPN_H3);
    t->conn->alpn = xqc_calloc(1, t->conn->alpn_len + 1);
    xqc_memcpy(t->conn->alpn, XQC_ALPN_H3, t->conn->alpn_len);

    /* leave the engine's connection logic out of the sends */
    t->conn->engine->config->manually_triggered_send = 1;

    t->stream = xqc_create_stream_with_conn(t->conn, XQC_UNDEFINE_STREAM_ID,
                                            XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(t->stream != NULL);
    t->h3c = xqc_h3_conn_create(t->conn, NULL);
    CU_ASSERT_FATAL(t->h3c != NULL);
    t->h3s = xqc_h3_stream_create(t->h3c, t->stream,
                                  XQC_H3_STREAM_TYPE_BYTESTEAM, NULL);
    CU_ASSERT_FATAL(t->h3s != NULL);
    t->bs = xqc_h3_ext_bytestream_create_passive(t->h3c, t->h3s, NULL);
    CU_ASSERT_FATAL(t->bs != NULL);
}

/* complete the handshake and open the flow control windows */
static void
xqc_test_h3_ext_bytestream_send_unblock(xqc_test_h3_ext_bs_send_t *t)
{
    t->conn->conn_flag
        |= XQC_CONN_FLAG_CAN_SEND_1RTT | XQC_CONN_FLAG_TLS_HSK_COMPLETED;
    t->conn->conn_flow_ctl.fc_max_data_can_send = 1024 * 1024;
    t->stream->stream_flow_ctl.fc_max_stream_data_can_send = 1024 * 1024;
}

static void
xqc_test_h3_ext_bytestream_send_close(xqc_test_h3_ext_bs_send_t *t)
{
    xqc_h3_stream_destroy(t->h3s);
    xqc_h3_conn_destroy(t->h3c);
    xqc_destroy_stream(t->stream);
    xqc_engine_destroy(t->conn->engine);
}

/*
 * A bytestream finished without data writes its FIN on the stream at once
 * when the stream can send.
 */
void
xqc_test_h3_ext_bytestream_finish(void)
{
    xqc_test_h3_ext_bs_send_t t;

    xqc_test_clock_start();
    xqc_test_h3_ext_bytestream_send_open(&t);
    xqc_test_h3_ext_bytestream_send_unblock(&t);

    CU_ASSERT_EQUAL(xqc_h3_ext_bytestream_finish(t.bs), 0);
    CU_ASSERT(t.stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    CU_ASSERT_EQUAL(xqc_h3_ext_bytestream_get_stats(t.bs).fin_sent_time,
                    XQC_TEST_CLOCK_EPOCH);

    xqc_test_h3_ext_bytestream_send_close(&t);
    xqc_test_clock_stop();
}

/*
 * A bytestream finished without data before its stream can send keeps the
 * FIN and writes it when the stream can send. The FIN comes with no data
 * and a NULL data pointer, to which nothing may be added, not even 0
 * (UBSan pointer-overflow).
 */
void
xqc_test_h3_ext_bytestream_finish_blocked(void)
{
    xqc_test_h3_ext_bs_send_t t;

    xqc_test_clock_start();
    xqc_test_h3_ext_bytestream_send_open(&t);

    /* the handshake is not complete: the FIN waits */
    CU_ASSERT_EQUAL(xqc_h3_ext_bytestream_finish(t.bs), 0);
    CU_ASSERT(!(t.stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE));
    CU_ASSERT_EQUAL(xqc_h3_ext_bytestream_get_stats(t.bs).fin_sent_time, 0);

    /* and goes out when the stream can send */
    xqc_test_clock_advance(1000);
    xqc_test_h3_ext_bytestream_send_unblock(&t);
    CU_ASSERT_EQUAL(xqc_h3_ext_bytestream_notify_write(t.bs), XQC_OK);
    CU_ASSERT(t.stream->stream_flag & XQC_STREAM_FLAG_FIN_WRITE);
    CU_ASSERT_EQUAL(xqc_h3_ext_bytestream_get_stats(t.bs).fin_sent_time,
                    XQC_TEST_CLOCK_EPOCH + 1000);

    xqc_test_h3_ext_bytestream_send_close(&t);
    xqc_test_clock_stop();
}
