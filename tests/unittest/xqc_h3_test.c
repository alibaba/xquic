/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include "xquic/xquic.h"
#include "xquic/xqc_errno.h"
#include "src/http3/frame/xqc_h3_frame.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/http3/xqc_h3_request.h"
#include "src/http3/xqc_h3_header.h"
#include "src/http3/qpack/xqc_qpack.h"
#include "src/common/xqc_time.h"
#include "src/common/xqc_log_event_callback.h"
#include "src/transport/xqc_stream.h"
#include "src/http3/qpack/stable/xqc_stable.h"

#include "xqc_common_test.h"
#include "xqc_test_prng.h"
#include "xqc_h3_test.h"
#include "xqc_alloc_wrap.h"

ssize_t xqc_h3_stream_write_data_to_buffer(xqc_h3_stream_t *h3s, unsigned char *data, uint64_t data_size, uint8_t fin);
xqc_int_t xqc_decoder_copy_header(xqc_http_header_t *hdr, xqc_var_buf_t *name, xqc_var_buf_t *value);
/* not exposed in xqc_h3_stream.h, but stable file-scope entry used by tests */
xqc_int_t xqc_h3_stream_process_in(xqc_h3_stream_t *h3s, unsigned char *data, size_t data_len, xqc_bool_t fin_flag);
xqc_int_t xqc_h3_stream_process_blocked_data(xqc_stream_t    *stream,
                                             xqc_h3_stream_t *h3s,
                                             xqc_bool_t      *fin);

void
xqc_test_h3_optional_frame_accepted(void)
{
    xqc_h3_conn_t h3c = {0};
    xqc_h3_frame_pctx_t pctx = {0};
    unsigned char frame[] = {0x40, 0x41, 0x01, 0xff};

    /* RFC 9114 Section 9: unnegotiated extension frames are ignored. */
    CU_ASSERT(xqc_h3_frm_parse(frame, 1, &pctx, &h3c) == 1);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_TYPE);
    CU_ASSERT(xqc_h3_frm_parse(frame + 1, 2, &pctx, &h3c) == 2);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
    CU_ASSERT(xqc_h3_frm_parse(frame + 3, 1, &pctx, &h3c) == 1);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    xqc_h3_frm_reset_pctx(&pctx);

#ifdef XQC_ENABLE_WEBTRANSPORT
    h3c.flags |= XQC_H3_CONN_FLAG_WEBTRANSPORT;
#endif
    frame[1] = 0x42;
    CU_ASSERT(xqc_h3_frm_parse(frame, sizeof(frame), &pctx, &h3c)
              == sizeof(frame));
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    xqc_h3_frm_reset_pctx(&pctx);
}


void
xqc_test_h3_optional_frame_errors(void)
{
    xqc_h3_conn_t h3c = {0};
    xqc_h3_frame_pctx_t pctx = {0};
    unsigned char reserved[] = {0x02};

    /* RFC 9114 Section 7.2.8: H2-reserved frames are always rejected. */
    CU_ASSERT(xqc_h3_frm_parse(reserved, sizeof(reserved), &pctx, &h3c)
              == -XQC_H3_RESERVED_FRAME_UNEXPECTED);
    xqc_h3_frm_reset_pctx(&pctx);

#ifdef XQC_ENABLE_WEBTRANSPORT
    /* draft-ietf-webtrans-http3-16 Section 4.3: not an H3 frame. */
    unsigned char wt_type[] = {0x40, 0x41};
    h3c.flags |= XQC_H3_CONN_FLAG_WEBTRANSPORT;
    CU_ASSERT(xqc_h3_frm_parse(wt_type, 1, &pctx, &h3c) == 1);
    CU_ASSERT(xqc_h3_frm_parse(wt_type + 1, 1, &pctx, &h3c)
              == -XQC_H3_INVALID_FRAME_TYPE);
    xqc_h3_frm_reset_pctx(&pctx);
#endif
}

ssize_t
xqc_test_frame_parse(xqc_test_prng_t *prng, const char *p, size_t sz,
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
xqc_test_frame()
{
    uint64_t push_id = 10;
    char data[] = {"sdfjldksjf ldsjflkejwrfmmsldfpodsjcdsl;ml;fdsl;fkdlk"};
    uint64_t size = strlen(data);
    xqc_var_buf_t *header = xqc_var_buf_create(size);
    xqc_var_buf_save_data(header, data, size);
    xqc_var_buf_t *push_promise = xqc_var_buf_create(size);
    xqc_var_buf_save_data(push_promise, data, size);

    xqc_h3_conn_settings_t settings = {0};
    settings.max_field_section_size = 10;
    settings.max_pushes = 20;
    settings.qpack_blocked_streams = 30;
    settings.qpack_enc_max_table_capacity = 40;
    settings.qpack_dec_max_table_capacity = 40;

    xqc_list_head_t send_buf;
    xqc_init_list_head(&send_buf);

    xqc_h3_frame_pctx_t pctx;
    memset(&pctx, 0, sizeof(xqc_h3_frame_pctx_t));
    ssize_t processed;
    xqc_test_prng_t prng = {1};

    /* write */
    /* write cancel_push frame */
    xqc_int_t ret = xqc_h3_frm_write_cancel_push(&send_buf, push_id, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write headers frame */
    ret = xqc_h3_frm_write_headers(&send_buf, header, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write data frame */
    ret = xqc_h3_frm_write_data(&send_buf, data, size, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write push_promise frame */
    ret = xqc_h3_frm_write_push_promise(&send_buf, push_id, push_promise, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write goaway frame */
    ret = xqc_h3_frm_write_goaway(&send_buf, push_id, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write max_push_id frame */
    ret = xqc_h3_frm_write_max_push_id(&send_buf, push_id, XQC_TRUE);
    CU_ASSERT(ret == XQC_OK);
    /* write settings frame */
    ret = xqc_h3_frm_write_settings(&send_buf, &settings, XQC_TRUE);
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
    /* parse cancel_push frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(pctx.frame.frame_payload.cancel_push.push_id.vi == push_id);
    buf->consumed_len += processed;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse headers frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
    buf->consumed_len += processed + pctx.frame.len;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse data frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
    buf->consumed_len += processed + pctx.frame.len;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse push_promise frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(pctx.frame.frame_payload.push_promise.push_id.vi == push_id);
    CU_ASSERT(pctx.frame.frame_payload.push_promise.encoded_field_section != NULL);
    if (pctx.frame.frame_payload.push_promise.encoded_field_section != NULL) {
        for (int i = 0; i < strlen(data); i++) {
            CU_ASSERT(data[i] == pctx.frame.frame_payload.push_promise.encoded_field_section->data[i]);
        }
    }
    buf->consumed_len += processed;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse goaway frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(pctx.frame.frame_payload.goaway.stream_id.vi == push_id);
    buf->consumed_len += processed;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse max_push_id frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(pctx.frame.frame_payload.max_push_id.push_id.vi == push_id);
    buf->consumed_len += processed;
    xqc_h3_frm_reset_pctx(&pctx);
    /* parse settings frame */
    processed = xqc_test_frame_parse(&prng, buf->data + buf->consumed_len,
                                     buf->data_len - buf->consumed_len, &pctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    buf->consumed_len += processed;
    CU_ASSERT(buf->consumed_len == buf->data_len);
    xqc_h3_frm_reset_pctx(&pctx);

    /* reserved frame type with 10 bytes */
    char reserved_frame[] = "\xcf\x25\x7c\x52\x89\x59\xd7\xba\x0a\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff";
    size_t reserved_frame_len = sizeof(reserved_frame) - 1;
    size_t reserved_consumed_len = 0;
    for (size_t i = 0; i < reserved_frame_len; i++) {
        processed = xqc_h3_frm_parse(
            reserved_frame + reserved_consumed_len, 1, &pctx, NULL);
        CU_ASSERT(processed > 0);
        reserved_consumed_len += processed;
    }
    CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
    CU_ASSERT(reserved_consumed_len == reserved_frame_len);
    CU_ASSERT(pctx.frame.type == 0xf257c528959d7ba)
    xqc_h3_frm_reset_pctx(&pctx);

    xqc_var_buf_free(buf);
}


void
xqc_test_h3_single_vint_frame_valid()
{
    const unsigned char frames[][4] = {
        { XQC_H3_FRM_CANCEL_PUSH, 0x02, 0x40, 0x01 },
        { XQC_H3_FRM_GOAWAY, 0x02, 0x40, 0x04 },
        { XQC_H3_FRM_MAX_PUSH_ID, 0x02, 0x40, 0x01 },
    };
    const uint64_t types[] = {
        XQC_H3_FRM_CANCEL_PUSH,
        XQC_H3_FRM_GOAWAY,
        XQC_H3_FRM_MAX_PUSH_ID,
    };

    for (size_t i = 0; i < sizeof(frames) / sizeof(frames[0]); i++) {
        xqc_h3_frame_pctx_t pctx;
        memset(&pctx, 0, sizeof(pctx));

        ssize_t processed = xqc_h3_frm_parse(frames[i], 3, &pctx, NULL);
        CU_ASSERT(processed == 3);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
        CU_ASSERT(pctx.frame.consumed_len == 1);

        processed = xqc_h3_frm_parse(frames[i] + 3, 1, &pctx, NULL);
        CU_ASSERT(processed == 1);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
        CU_ASSERT(pctx.frame.type == types[i]);
        CU_ASSERT(pctx.frame.len == 2);
        CU_ASSERT(pctx.frame.consumed_len == 2);

        xqc_h3_frm_reset_pctx(&pctx);
    }
}


void
xqc_test_h3_single_vint_frame_length_error()
{
    const unsigned char overlong[][7] = {
        { XQC_H3_FRM_CANCEL_PUSH, 0x05, 0x40, 0x01, 0x21, 0x01, 0x00 },
        { XQC_H3_FRM_GOAWAY, 0x05, 0x40, 0x04, 0x21, 0x01, 0x00 },
        { XQC_H3_FRM_MAX_PUSH_ID, 0x05, 0x40, 0x01, 0x21, 0x01, 0x00 },
    };
    const unsigned char short_payload[][4] = {
        { XQC_H3_FRM_CANCEL_PUSH, 0x01, 0x40, 0x01 },
        { XQC_H3_FRM_GOAWAY, 0x01, 0x40, 0x04 },
        { XQC_H3_FRM_MAX_PUSH_ID, 0x01, 0x40, 0x01 },
    };

    for (size_t i = 0; i < sizeof(overlong) / sizeof(overlong[0]); i++) {
        xqc_h3_frame_pctx_t pctx;
        memset(&pctx, 0, sizeof(pctx));

        ssize_t processed = xqc_h3_frm_parse(overlong[i], 3, &pctx, NULL);
        CU_ASSERT(processed == 3);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
        CU_ASSERT(pctx.frame.consumed_len == 1);

        processed = xqc_h3_frm_parse(overlong[i] + 3,
                                     sizeof(overlong[i]) - 3, &pctx, NULL);
        CU_ASSERT(processed == -XQC_H3_DECODE_ERROR);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
        CU_ASSERT(pctx.frame.consumed_len == 2);

        xqc_h3_frm_reset_pctx(&pctx);
    }

    for (size_t i = 0;
         i < sizeof(short_payload) / sizeof(short_payload[0]); i++)
    {
        xqc_h3_frame_pctx_t pctx;
        memset(&pctx, 0, sizeof(pctx));

        ssize_t processed = xqc_h3_frm_parse(
            short_payload[i], sizeof(short_payload[i]), &pctx, NULL);
        CU_ASSERT(processed == -XQC_H3_DECODE_ERROR);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_PAYLOAD);
        CU_ASSERT(pctx.frame.consumed_len == 2);

        xqc_h3_frm_reset_pctx(&pctx);
    }
}


void
xqc_test_ins()
{
    xqc_int_t ret;
    ssize_t processed;
    xqc_flag_t t = 1;
    uint64_t index = 100;
    uint64_t stream_id = 3;
    uint64_t increment = 4;
    char name[] = {"test_name"};
    char value[] = {"test_value"};

    xqc_ins_enc_ctx_t *enc_ctx = xqc_ins_encoder_ctx_create();
    xqc_ins_dec_ctx_t *dec_ctx = xqc_ins_decoder_ctx_create();
    xqc_var_buf_t *buf = xqc_var_buf_create(XQC_VAR_BUF_INIT_SIZE);

    /* write Set Dynamic Table Capacity */
    uint64_t capacity = 50;
    ret = xqc_ins_write_set_dtable_cap(buf, capacity);
    CU_ASSERT(ret == XQC_OK);
    /* write Insert With Name Reference */
    ret = xqc_ins_write_insert_name_ref(buf, t, index, value, strlen(value));
    CU_ASSERT(ret == XQC_OK);
    /* write Insert With Literal Name */
    ret = xqc_ins_write_insert_literal_name(buf, name, strlen(name), value, strlen(value));
    CU_ASSERT(ret == XQC_OK);
    /* write Duplicate */
    ret = xqc_ins_write_dup(buf, index);
    CU_ASSERT(ret == XQC_OK);
    /* write Section Acknowledgement */
    ret = xqc_ins_write_section_ack(buf, stream_id);
    CU_ASSERT(ret == XQC_OK);
    /* write Stream Cancellation */
    ret = xqc_ins_write_stream_cancel(buf, stream_id);
    CU_ASSERT(ret == XQC_OK);
    /* write Insert Count Increment */
    ret = xqc_ins_write_icnt_increment(buf, increment);
    CU_ASSERT(ret == XQC_OK);

    /* parse Set Dynamic Table Capacity */
    processed = xqc_ins_parse_encoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, enc_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(enc_ctx->type == XQC_INS_TYPE_ENC_SET_DTABLE_CAP);
    CU_ASSERT(capacity == enc_ctx->capacity.value);
    buf->consumed_len += processed;
    /* parse Insert With Name Reference */
    processed = xqc_ins_parse_encoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, enc_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(enc_ctx->type == XQC_INS_TYPE_ENC_INSERT_NAME_REF);
    CU_ASSERT(index == enc_ctx->name_index.value);
    CU_ASSERT(strlen(value) == enc_ctx->value->value->data_len);
    for (int i = 0; i < strlen(value); i++) {
        CU_ASSERT(value[i] == enc_ctx->value->value->data[i]);
    }
    buf->consumed_len += processed;
    /* parse Insert With Literal Name */
    processed = xqc_ins_parse_encoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, enc_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(enc_ctx->type == XQC_INS_TYPE_ENC_INSERT_LITERAL);
    CU_ASSERT(strlen(name) == enc_ctx->name->value->data_len);
    for (int i = 0; i < strlen(name); i++) {
        CU_ASSERT(name[i] == enc_ctx->name->value->data[i]);
    }
    CU_ASSERT(strlen(value) == enc_ctx->value->value->data_len);
    for (int i = 0; i < strlen(value); i++) {
        CU_ASSERT(value[i] == enc_ctx->value->value->data[i]);
    }
    buf->consumed_len += processed;
    /* parse Duplicate */
    processed = xqc_ins_parse_encoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, enc_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(enc_ctx->type == XQC_INS_TYPE_ENC_DUP);
    CU_ASSERT(index == enc_ctx->name_index.value);
    buf->consumed_len += processed;
    /* parse Section Acknowledgement */
    processed = xqc_ins_parse_decoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, dec_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(dec_ctx->type == XQC_INS_TYPE_DEC_SECTION_ACK);
    CU_ASSERT(dec_ctx->stream_id.value == stream_id);
    buf->consumed_len += processed;
    /* parse Stream Cancellation */
    processed = xqc_ins_parse_decoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, dec_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(dec_ctx->type == XQC_INS_TYPE_DEC_STREAM_CANCEL);
    CU_ASSERT(dec_ctx->stream_id.value == stream_id);
    buf->consumed_len += processed;
    /* parse Insert Count Increment */
    processed = xqc_ins_parse_decoder(buf->data + buf->consumed_len, buf->data_len - buf->consumed_len, dec_ctx);
    CU_ASSERT(processed > 0);
    CU_ASSERT(dec_ctx->type == XQC_INS_TYPE_DEC_INSERT_CNT_INC);
    CU_ASSERT(dec_ctx->increment.value == increment);
    buf->consumed_len += processed;
    CU_ASSERT(buf->consumed_len == buf->data_len);

    xqc_var_buf_free(buf);
    xqc_ins_encoder_ctx_free(enc_ctx);
    xqc_ins_decoder_ctx_free(dec_ctx);
}

void
xqc_test_rep()
{
    xqc_var_buf_t *buf = xqc_var_buf_create(XQC_VAR_BUF_INIT_SIZE);
    char name[] = {"test_name"};
    char value[] = {"test_value"};
    uint64_t max_entries = 110;
    uint64_t ric = 102;
    uint64_t insert_count = 100;
    uint64_t base = 101;
    uint64_t index_1 = 102;
    uint64_t index_2 = 0;
    uint64_t index_3 = 5;
    xqc_rep_ctx_t *ctx = xqc_rep_ctx_create(0);

    /* ric >= base */
    ssize_t ret = xqc_rep_write_prefix(buf, max_entries, ric, base);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_indexed_pb(buf, xqc_abs2pbrel(base, index_1));
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_indexed(buf, XQC_DTABLE_FLAG, xqc_abs2brel(base, index_2));
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_indexed(buf, XQC_STABLE_FLAG, index_3);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_literal_name_value(buf, 1, strlen(name), name, strlen(value), value);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_literal_with_pb_name_ref(buf, 1, xqc_abs2pbrel(base, index_1), strlen(value), value);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_literal_with_name_ref(buf, 1, XQC_DTABLE_FLAG, xqc_abs2brel(base, index_2), strlen(value), value);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_rep_write_literal_with_name_ref(buf, 1, XQC_STABLE_FLAG, index_3, strlen(value), value);
    CU_ASSERT(ret == XQC_OK);

    ssize_t processed = xqc_rep_decode_prefix(ctx, max_entries, insert_count,  buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_OPCODE);
    CU_ASSERT(ctx->sign > 0);
    CU_ASSERT(ctx->ric.value == ric);
    CU_ASSERT(ctx->base.value == base);
    buf->consumed_len += processed;

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_POST_BASE_INDEXED);
    CU_ASSERT(ctx->table == XQC_DTABLE_FLAG);
    CU_ASSERT(ctx->index.value == index_1);
    buf->consumed_len += processed;
    xqc_rep_ctx_clear_rep(ctx);

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_INDEXED);
    CU_ASSERT(ctx->table == XQC_DTABLE_FLAG);
    CU_ASSERT(ctx->index.value == index_2);
    buf->consumed_len += processed;
    xqc_rep_ctx_clear_rep(ctx);

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_INDEXED);
    CU_ASSERT(ctx->table == XQC_STABLE_FLAG);
    CU_ASSERT(ctx->index.value == index_3);
    buf->consumed_len += processed;
    xqc_rep_ctx_clear_rep(ctx);

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_LITERAL);
    CU_ASSERT(ctx->name->value->data_len == strlen(name));
    for (int i = 0; i < strlen(name); i++) {
        CU_ASSERT(name[i] == ctx->name->value->data[i]);
    }
    CU_ASSERT(ctx->value->value->data_len == strlen(value));
    for (int i = 0; i < strlen(value); i++) {
        CU_ASSERT(value[i] == ctx->value->value->data[i]);
    }
    buf->consumed_len += processed;

    xqc_http_header_t header;
    ret = xqc_decoder_copy_header(&header, ctx->name->value, ctx->value->value);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(ctx->name->value->data == NULL);
    CU_ASSERT(ctx->value->value->data == NULL);
    xqc_rep_ctx_clear_rep(ctx);
    CU_ASSERT(header.name.iov_len == strlen(name));
    for (int i = 0; i < header.name.iov_len; i++) {
        CU_ASSERT(name[i] == ((char *) header.name.iov_base)[i]);
    }
    CU_ASSERT(header.value.iov_len == strlen(value));
    for (int i = 0; i < header.value.iov_len; i++) {
        CU_ASSERT(value[i] == ((char *) header.value.iov_base)[i]);
    }
    /* the header took over the buffers of the decoded strings */
    xqc_free(header.name.iov_base);
    xqc_free(header.value.iov_base);

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_POST_BASE_NAME_REFERENCE);
    CU_ASSERT(ctx->index.value == index_1);
    CU_ASSERT(ctx->value->value->data_len == strlen(value));
    for (int i = 0; i < strlen(value); i++) {
        CU_ASSERT(value[i] == ctx->value->value->data[i]);
    }
    buf->consumed_len += processed;
    xqc_rep_ctx_clear_rep(ctx);

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_NAME_REFERENCE);
    CU_ASSERT(ctx->table == XQC_DTABLE_FLAG);
    CU_ASSERT(ctx->index.value == index_2);
    CU_ASSERT(ctx->value->value->data_len == strlen(value));
    for (int i = 0; i < strlen(value); i++) {
        CU_ASSERT(value[i] == ctx->value->value->data[i]);
    }
    buf->consumed_len += processed;
    xqc_rep_ctx_clear_rep(ctx);

    processed = xqc_rep_decode_field_line(ctx, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->state == XQC_REP_DECODE_STATE_FINISH);
    CU_ASSERT(ctx->type == XQC_REP_TYPE_NAME_REFERENCE);
    CU_ASSERT(ctx->table == XQC_STABLE_FLAG);
    CU_ASSERT(ctx->index.value == index_3);
    CU_ASSERT(ctx->value->value->data_len == strlen(value));
    for (int i = 0; i < strlen(value); i++) {
        CU_ASSERT(value[i] == ctx->value->value->data[i]);
    }
    buf->consumed_len += processed;
    xqc_rep_ctx_clear_rep(ctx);

    /* ric < base */
    base = 102;
    xqc_rep_ctx_clear(ctx);
    ret = xqc_rep_write_prefix(buf, max_entries, ric, base);
    CU_ASSERT(ret == XQC_OK);
    processed = xqc_rep_decode_prefix(ctx, max_entries, insert_count, buf->data + buf->consumed_len, buf->data_len - buf->consumed_len);
    CU_ASSERT(processed > 0);
    CU_ASSERT(ctx->sign == 0);
    CU_ASSERT(ctx->ric.value == ric);
    CU_ASSERT(ctx->base.value == base);
    buf->consumed_len += processed;
    CU_ASSERT(buf->consumed_len == buf->data_len);

    xqc_var_buf_free(buf);
    xqc_rep_ctx_free(ctx);
}

void
xqc_test_stream()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    /* set alpn to H3 */
    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID, XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT(stream != NULL);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT(h3c != NULL);

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream, XQC_H3_STREAM_TYPE_CONTROL, NULL);
    CU_ASSERT(h3s != NULL);

    char data[] = {"sdfjldksjf ldsjflkejwrfmmsldfpodsjcdsl;ml;fdsl;fkdlk"};
    size_t data_size = strlen(data);

    ssize_t n_write = xqc_h3_stream_write_data_to_buffer(h3s, data, data_size, XQC_TRUE);
    CU_ASSERT(n_write == data_size);

    xqc_h3_stream_destroy(h3s);
    xqc_h3_conn_destroy(h3c);
    xqc_destroy_stream(stream);
    xqc_engine_destroy(conn->engine);
}


extern int xqc_h3_stream_close_notify(xqc_stream_t *stream, void *user_data);

/*
 * Drive xqc_h3_stream_close_notify against the matrix of stream types and
 * teardown guards required by RFC 9114 6.2.1 and RFC 9204 4.2. Each case
 * builds a fresh transport stream + h3 stream so the close_notify path runs
 * end-to-end. The h3 stream is forced into the QPACK-blocked + READ_EOF
 * branch so the function returns before destroying h3s, which lets the test
 * own teardown and inspect conn->conn_err / conn->conn_flag.
 */

typedef struct {
    const char     *name;
    uint64_t        stream_type;
    xqc_bool_t      set_closing_notify;
    xqc_bool_t      set_state_closing;
    uint64_t        pre_conn_err;
    uint64_t        expected_conn_err;
    xqc_bool_t      expect_error_flag;
} xqc_h3_critical_close_case_t;

static void
xqc_h3_critical_run_case(xqc_connection_t *conn, xqc_h3_conn_t *h3c,
    const xqc_h3_critical_close_case_t *tc)
{
    /*
     * reset just enough connection state for this case. the stream must
     * be allocated while conn_state < CLOSING (xqc_create_stream_with_conn
     * rejects otherwise), so the CLOSING-state guard is applied AFTER
     * the stream is up.
     */
    conn->conn_err   = tc->pre_conn_err;
    conn->conn_flag &= ~(XQC_CONN_FLAG_ERROR | XQC_CONN_FLAG_CLOSING_NOTIFY);
    conn->conn_state = XQC_CONN_STATE_ESTABED;

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                       XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
                                                (xqc_h3_stream_type_t)tc->stream_type,
                                                NULL);
    CU_ASSERT_FATAL(h3s != NULL);

    /* now apply the per-case teardown guards so the close_notify path
     * sees the same state a real teardown would expose. */
    if (tc->set_closing_notify) {
        conn->conn_flag |= XQC_CONN_FLAG_CLOSING_NOTIFY;
    }
    if (tc->set_state_closing) {
        conn->conn_state = XQC_CONN_STATE_CLOSING;
    }

    /*
     * make close_notify return before destroying h3s so the test owns
     * teardown; this branch needs READ_EOF + QPACK_DECODE_BLOCKED and no
     * ACTIVELY_CLOSED.
     */
    h3s->flags |= XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED
                | XQC_HTTP3_STREAM_FLAG_READ_EOF;

    int ret = xqc_h3_stream_close_notify(stream, h3s);
    CU_ASSERT(ret == XQC_OK);

    if (tc->expected_conn_err == H3_CLOSED_CRITICAL_STREAM) {
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err)
                  == H3_CLOSED_CRITICAL_STREAM);
    } else {
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err)
                  == tc->expected_conn_err);
    }

    if (tc->expect_error_flag) {
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    } else {
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    }

    /*
     * close_notify nulled h3s->stream and the test owns teardown from here.
     * Mark the transport stream as DISCARDED so xqc_destroy_stream does
     * not redrive stream_close_notify on the soon-to-be-freed h3s.
     */
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);
}

void
xqc_test_h3_critical_stream_close()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    /* lift the local uni-stream send limit so all cases can create a stream */
    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 1024;

    xqc_h3_critical_close_case_t cases[] = {
        /* control stream peer-close on a healthy connection */
        { "control_running",        XQC_H3_STREAM_TYPE_CONTROL,
          XQC_FALSE, XQC_FALSE, 0, H3_CLOSED_CRITICAL_STREAM, XQC_TRUE },
        /* qpack encoder stream peer-close on a healthy connection */
        { "qpack_encoder_running",  XQC_H3_STREAM_TYPE_QPACK_ENCODER,
          XQC_FALSE, XQC_FALSE, 0, H3_CLOSED_CRITICAL_STREAM, XQC_TRUE },
        /* qpack decoder stream peer-close on a healthy connection */
        { "qpack_decoder_running",  XQC_H3_STREAM_TYPE_QPACK_DECODER,
          XQC_FALSE, XQC_FALSE, 0, H3_CLOSED_CRITICAL_STREAM, XQC_TRUE },
        /* request stream close must not raise the critical-stream error */
        { "request_running",        XQC_H3_STREAM_TYPE_REQUEST,
          XQC_FALSE, XQC_FALSE, 0, 0, XQC_FALSE },
        /* push stream close must not raise the critical-stream error */
        { "push_running",           XQC_H3_STREAM_TYPE_PUSH,
          XQC_FALSE, XQC_FALSE, 0, 0, XQC_FALSE },
        /* unknown stream type must not raise the critical-stream error */
        { "unknown_running",        XQC_H3_STREAM_TYPE_UNKNOWN,
          XQC_FALSE, XQC_FALSE, 0, 0, XQC_FALSE },
        /* connection already issued CONNECTION_CLOSE - report is suppressed */
        { "control_closing_notify", XQC_H3_STREAM_TYPE_CONTROL,
          XQC_TRUE, XQC_FALSE, 0, 0, XQC_FALSE },
        /* connection state already CLOSING - report is suppressed */
        { "control_state_closing",  XQC_H3_STREAM_TYPE_CONTROL,
          XQC_FALSE, XQC_TRUE, 0, 0, XQC_FALSE },
        /* a previous conn_err must win (XQC_H3_CONN_ERR is first-write-wins) */
        { "control_preserve_err",   XQC_H3_STREAM_TYPE_CONTROL,
          XQC_FALSE, XQC_FALSE, 0xdead, 0xdead, XQC_FALSE },
    };

    size_t n = sizeof(cases) / sizeof(cases[0]);
    for (size_t i = 0; i < n; i++) {
        xqc_h3_critical_run_case(conn, h3c, &cases[i]);
    }

    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}


/*
 * Tests for issue #608: RFC 9114 Section 6.2.1 + RFC 9204 Section 4.2
 * single-instance unidirectional stream duplicate detection.
 *
 * xqc_h3_conn_on_uni_stream_created must:
 *   - Accept first CONTROL/QPACK_ENCODER/QPACK_DECODER (set creation flag)
 *   - Reject second instance with H3_STREAM_CREATION_ERROR (0x103)
 *
 * Each sub-case uses a fresh test_engine_connect() for state isolation.
 */

static void
xqc_test_h3_second_stream_one(uint64_t stype, uint64_t expected_err_second)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    /* baseline: no error */
    CU_ASSERT(conn->conn_err == 0);

    /* first instance: should be accepted */
    xqc_int_t ret = xqc_h3_conn_on_uni_stream_created(h3c, stype);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    /* second instance: must be rejected */
    ret = xqc_h3_conn_on_uni_stream_created(h3c, stype);
    CU_ASSERT(ret == -XQC_H3_INVALID_STREAM);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == expected_err_second);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == 0x103);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

static void
xqc_test_h3_push_stream_rejected(xqc_conn_type_t conn_type,
    uint64_t expected_err)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_type = conn_type;

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    CU_ASSERT(conn->conn_err == 0);

    xqc_int_t ret = xqc_h3_conn_on_uni_stream_created(h3c,
            XQC_H3_STREAM_TYPE_PUSH);
    CU_ASSERT(ret == -XQC_H3_INVALID_STREAM);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == expected_err);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_h3_second_control_stream_rejected()
{
    /* Case 1: second CONTROL stream -> H3_STREAM_CREATION_ERROR
     * per RFC 9114 Section 6.2.1 */
    xqc_test_h3_second_stream_one(XQC_H3_STREAM_TYPE_CONTROL,
            H3_STREAM_CREATION_ERROR);

    /* Case 2: second QPACK_ENCODER stream -> H3_STREAM_CREATION_ERROR
     * per RFC 9204 Section 4.2 */
    xqc_test_h3_second_stream_one(XQC_H3_STREAM_TYPE_QPACK_ENCODER,
            H3_STREAM_CREATION_ERROR);

    /* Case 3: second QPACK_DECODER stream -> H3_STREAM_CREATION_ERROR
     * per RFC 9204 Section 4.2 */
    xqc_test_h3_second_stream_one(XQC_H3_STREAM_TYPE_QPACK_DECODER,
            H3_STREAM_CREATION_ERROR);
}


void
xqc_test_h3_reserved_uni_stream_accepted()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    /* RFC 9114 Section 6.2.3 requires reserved stream types to be ignored. */
    xqc_int_t ret = xqc_h3_conn_on_uni_stream_created(h3c, 0x21);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_h3_push_stream_error_codes()
{
    /*
     * RFC 9114 Section 4.6: a client that has not sent MAX_PUSH_ID must
     * close the connection with H3_ID_ERROR upon receiving any push stream.
     * XQUIC has no production path that sends MAX_PUSH_ID.
     */
    xqc_test_h3_push_stream_rejected(XQC_CONN_TYPE_CLIENT, H3_ID_ERROR);

    /*
     * RFC 9114 Section 6.2.2: a server rejects a client-initiated push
     * stream with H3_STREAM_CREATION_ERROR.
     */
    xqc_test_h3_push_stream_rejected(XQC_CONN_TYPE_SERVER,
            H3_STREAM_CREATION_ERROR);
}


/*
 * RFC 9114 Section 4.2.2: the size of a field list is the sum of the
 * uncompressed name and value lengths plus 32 bytes per field.
 */
void
xqc_test_h3_uncompressed_fields_size()
{
    xqc_http_headers_t hdrs;
    hdrs.headers  = NULL;
    hdrs.capacity = 0;

    /* empty list */
    hdrs.count     = 0;
    hdrs.total_len = 0;
    CU_ASSERT_EQUAL(xqc_h3_uncompressed_fields_size(&hdrs), 0);

    /* zero-length fields still cost 32B each */
    hdrs.count     = 3;
    hdrs.total_len = 0;
    CU_ASSERT_EQUAL(xqc_h3_uncompressed_fields_size(&hdrs), 96);

    /* single field */
    hdrs.count     = 1;
    hdrs.total_len = 10;
    CU_ASSERT_EQUAL(xqc_h3_uncompressed_fields_size(&hdrs), 42);

    /* many fields */
    hdrs.count     = 5;
    hdrs.total_len = 100;
    CU_ASSERT_EQUAL(xqc_h3_uncompressed_fields_size(&hdrs), 260);

    /*
     * Issue 751 regression: total_len <= limit but the per-field 32B
     * overhead pushes the field-section size above the limit. The pre-fix
     * receive path compared total_len only and would have accepted this.
     */
    hdrs.count     = 1;
    hdrs.total_len = 80;
    CU_ASSERT(hdrs.total_len <= 100);
    CU_ASSERT(xqc_h3_uncompressed_fields_size(&hdrs) > 100);
}


void
xqc_test_h3_headers_total_len_lifecycle()
{
    xqc_http_headers_t headers;

    memset(&headers, 0xa5, sizeof(headers));
    CU_ASSERT_EQUAL(xqc_h3_headers_create_buf(&headers, 1), XQC_OK);
    CU_ASSERT_EQUAL(headers.count, 0);
    CU_ASSERT_EQUAL(headers.total_len, 0);

    headers.total_len = 42;
    xqc_h3_headers_clear(&headers);
    CU_ASSERT_EQUAL(headers.count, 0);
    CU_ASSERT_EQUAL(headers.total_len, 0);

    headers.total_len = 42;
    xqc_h3_headers_free(&headers);
    CU_ASSERT_PTR_NULL(headers.headers);
    CU_ASSERT_EQUAL(headers.capacity, 0);
    CU_ASSERT_EQUAL(headers.total_len, 0);

    memset(&headers, 0xa5, sizeof(headers));
    xqc_h3_headers_initial(&headers);
    CU_ASSERT_PTR_NULL(headers.headers);
    CU_ASSERT_EQUAL(headers.count, 0);
    CU_ASSERT_EQUAL(headers.capacity, 0);
    CU_ASSERT_EQUAL(headers.total_len, 0);
}


/*
 * Send a field section on a new client request whose peer limits field
 * sections to max_field_section_size. Return what
 * xqc_h3_request_send_headers() returns, and store the size of the field
 * lines that the request counts as sent.
 */
static ssize_t
xqc_h3_test_send_limited_headers(xqc_http_header_t *hdrs, size_t count,
                                 uint64_t  max_field_section_size,
                                 uint64_t *sent_size)
{
    ssize_t               ret;
    xqc_engine_t         *engine;
    const xqc_cid_t      *cid;
    xqc_h3_request_t     *h3r;
    xqc_http_headers_t    headers;
    xqc_conn_settings_t   settings;
    xqc_conn_ssl_config_t conn_ssl;

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&conn_ssl, 0, sizeof(conn_ssl));
    cid = xqc_h3_connect(engine, &settings, NULL, 0, "", 0, &conn_ssl, NULL, 0,
                         NULL);
    CU_ASSERT_FATAL(cid != NULL);
    h3r = xqc_h3_request_create(engine, cid, NULL, NULL);
    CU_ASSERT_FATAL(h3r != NULL);
    h3r->h3_stream->h3c->peer_h3_conn_settings.max_field_section_size
        = max_field_section_size;

    memset(&headers, 0, sizeof(headers));
    headers.headers = hdrs;
    headers.count = count;
    headers.capacity = count;
    ret = xqc_h3_request_send_headers(h3r, &headers, 1);
    *sent_size = xqc_h3_request_get_stats(h3r).send_header_size;

    xqc_engine_destroy(engine);
    return ret;
}

/*
 * RFC 9114 Section 4.2.2: the size of the field section that a request
 * sends is the sum of the name and value lengths of its field lines, plus
 * 32 bytes for each. xqc_h3_request_send_headers() sends no field line
 * with an empty name, so such an entry counts for nothing, not in the
 * place of a field line that is sent.
 */
void
xqc_test_h3_send_headers_size(void)
{
    char              value[300];
    uint64_t          sent_size;
    xqc_http_header_t hdrs[2];

    memset(value, 'v', sizeof(value));
    memset(hdrs, 0, sizeof(hdrs));
    hdrs[0].value.iov_base = value;
    hdrs[0].value.iov_len = sizeof(value);
    hdrs[1].name.iov_base = ":method";
    hdrs[1].name.iov_len = 7;
    hdrs[1].value.iov_base = "GET";
    hdrs[1].value.iov_len = 3;

    /* ":method: GET" is the only field line sent: 7 + 3 + 32 bytes */
    CU_ASSERT(xqc_h3_test_send_limited_headers(hdrs, 2, 42, &sent_size) > 0);
    CU_ASSERT(sent_size == 10);
}

void
xqc_test_h3_send_headers_size_exceeded(void)
{
    char              value[200];
    uint64_t          sent_size;
    xqc_http_header_t hdrs[3];

    memset(value, 'v', sizeof(value));
    memset(hdrs, 0, sizeof(hdrs));
    hdrs[1].name.iov_base = ":method";
    hdrs[1].name.iov_len = 7;
    hdrs[1].value.iov_base = "GET";
    hdrs[1].value.iov_len = 3;
    hdrs[2].name.iov_base = "x-large";
    hdrs[2].name.iov_len = 7;
    hdrs[2].value.iov_base = value;
    hdrs[2].value.iov_len = sizeof(value);

    /*
     * The two field lines make a section of 10 + 207 + 2 * 32 = 281 bytes,
     * one more than the peer accepts: nothing is sent.
     */
    CU_ASSERT(xqc_h3_test_send_limited_headers(hdrs, 3, 280, &sent_size)
              == -XQC_H3_INVALID_HEADER);
    CU_ASSERT(sent_size == 0);

    CU_ASSERT(xqc_h3_test_send_limited_headers(hdrs, 3, 281, &sent_size) > 0);
    CU_ASSERT(sent_size == 217);
}

/*
 * Drive xqc_h3_request_on_recv_header against the
 * SETTINGS_MAX_FIELD_SECTION_SIZE check to prove it now uses
 * total_len + count*32 (RFC 9114 4.2.2) symmetrically with the send side.
 */
void
xqc_test_h3_recv_header_field_section_size()
{
    xqc_int_t ret;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    /* override the default 32K limit so boundaries are easy to reason about */
    h3c->local_h3_conn_settings.max_field_section_size = 100;

    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 16;

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
                                                       XQC_UNDEFINE_STREAM_ID,
                                                       XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    /* CONTROL stream type avoids xqc_h3_stream_destroy walking into the
       request-only h3r teardown path on cleanup. */
    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
                                                XQC_H3_STREAM_TYPE_CONTROL,
                                                NULL);
    CU_ASSERT_FATAL(h3s != NULL);

    xqc_h3_request_t *h3r = xqc_calloc(1, sizeof(xqc_h3_request_t));
    CU_ASSERT_FATAL(h3r != NULL);
    h3r->h3_stream  = h3s;
    h3r->request_if = &h3c->h3_request_callbacks;
    xqc_init_list_head(&h3r->body_buf);

    xqc_http_headers_t *hdr = &h3r->h3_header[0];
    xqc_http_header_t fake_hdrs[2] = {
        {
            .name = {.iov_base = (void *)"x", .iov_len = 1},
            .value = {.iov_base = (void *)"v", .iov_len = 1},
        },
        {
            .name = {.iov_base = (void *)"y", .iov_len = 1},
            .value = {.iov_base = (void *)"v", .iov_len = 1},
        },
    };
    hdr->headers  = fake_hdrs;
    hdr->capacity = 2;

    /* regression for issue 751: total_len < limit but
       total_len + count*32 > limit. Pre-fix this would have been accepted. */
    hdr->count     = 1;
    hdr->total_len = 80;
    h3r->completed_header_count = 0;
    h3r->read_flag      = 0;
    ret = xqc_h3_request_on_recv_header(h3r);
    CU_ASSERT_EQUAL(ret, -XQC_H3_INVALID_HEADER);

    /* exact-equal-to-limit must be accepted (check is strictly greater) */
    hdr->count     = 2;
    hdr->total_len = 36;
    h3r->completed_header_count = 0;
    h3r->read_flag      = 0;
    ret = xqc_h3_request_on_recv_header(h3r);
    CU_ASSERT_EQUAL(ret, XQC_OK);

    /* one byte over the limit must be rejected */
    hdr->count     = 2;
    hdr->total_len = 37;
    h3r->completed_header_count = 0;
    h3r->read_flag      = 0;
    ret = xqc_h3_request_on_recv_header(h3r);
    CU_ASSERT_EQUAL(ret, -XQC_H3_INVALID_HEADER);

    /* zero-field headers under the limit are accepted */
    hdr->count     = 0;
    hdr->total_len = 50;
    h3r->completed_header_count = 0;
    h3r->read_flag      = 0;
    ret = xqc_h3_request_on_recv_header(h3r);
    CU_ASSERT_EQUAL(ret, XQC_OK);

    hdr->headers = NULL;
    for (size_t i = 0; i < XQC_H3_REQUEST_MAX_HEADERS_CNT; i++) {
        xqc_h3_headers_free(&h3r->h3_header[i]);
    }
    xqc_list_buf_list_free(&h3r->body_buf);
    xqc_free(h3r);

    h3s->h3r = NULL;
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);

    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}


/*
 * Tests for issue #744: RFC 9114 §4.1.2 / §8.1
 *
 * The fix changes two H3 error-code mappings in xqc_h3_stream.c:
 *   1. xqc_h3_stream_process_in: when the bidi pipeline surfaces
 *      -XQC_H3_INVALID_HEADER (header section too large, third HEADERS
 *      frame, ...), the wire-level code must be H3_MESSAGE_ERROR
 *      (0x10E), not the generic H3_GENERAL_PROTOCOL_ERROR (0x101).
 *      RFC 9114 §4.1.2 requires "malformed request or response"
 *      to be treated as H3_MESSAGE_ERROR.
 *   2. xqc_h3_stream_process_request: when our request-side header
 *      buffer slot count (XQC_H3_REQUEST_MAX_HEADERS_CNT = 2) is
 *      exhausted, that's an implementation limit, not malformed
 *      peer input, so the wire-level code must be H3_INTERNAL_ERROR
 *      (0x102) per RFC 9114 §8.1.
 *
 * Helpers below build a request-bidi h3 stream with no transport I/O
 * so the tests can call xqc_h3_stream_process_in directly.
 */

/* Minimal valid QPACK encoded field section wrapped in a HEADERS frame:
 *   01     HEADERS frame type        (varint)
 *   03     payload length 3          (varint)
 *   00     Required Insert Count 0   (QPACK prefix, 8-bit)
 *   00     S=0, Delta Base 0         (QPACK prefix, 7-bit)
 *   c0     Indexed Field Line, static table idx 0 (":authority","")
 *           decoded section length = 10 (name) + 0 (value) = 10 bytes
 */
static const unsigned char xqc_h3_msgerr_valid_headers[] = {
    0x01, 0x03, 0x00, 0x00, 0xC0
};


static xqc_h3_stream_t *
xqc_h3_msgerr_setup(xqc_connection_t **out_conn, xqc_h3_conn_t **out_h3c)
{
    xqc_connection_t *conn = test_engine_connect();
    if (conn == NULL) {
        return NULL;
    }

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    /* allow stream creation without negotiated peer limits */
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 1024;
    conn->conn_state = XQC_CONN_STATE_ESTABED;

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    if (h3c == NULL) {
        return NULL;
    }

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
            XQC_UNDEFINE_STREAM_ID, XQC_CLI_BID, NULL, NULL);
    if (stream == NULL) {
        return NULL;
    }

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
            XQC_H3_STREAM_TYPE_REQUEST, NULL);
    if (h3s == NULL) {
        return NULL;
    }

    /* eagerly create the request so tests can manipulate completed_header_count
     * before feeding bytes through process_in. */
    h3s->h3r = xqc_h3_request_create_inner(h3c, h3s, NULL);
    if (h3s->h3r == NULL) {
        return NULL;
    }

    *out_conn = conn;
    *out_h3c = h3c;
    return h3s;
}

static void
xqc_h3_msgerr_teardown(xqc_h3_stream_t *h3s, xqc_h3_conn_t *h3c,
    xqc_connection_t *conn)
{
    xqc_stream_t *stream = h3s->stream;
    /* h3 stream owns h3r lifetime; mark stream DISCARDED so destroy
     * does not redrive close_notify on the soon-to-be-freed h3s. */
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_h3_message_error_enum()
{
    CU_ASSERT(H3_MESSAGE_ERROR == 0x10E);
}


void
xqc_test_h3_message_error_code_value()
{
    /*
     * IANA-registered HTTP/3 error code points (RFC 9114 §8.1 Table 2).
     * The wire format is frozen by these literal values; any drift
     * breaks interoperability. Lock the relevant entries plus the
     * two adjacent code points so an accidental table reorder fails.
     */
    CU_ASSERT(H3_GENERAL_PROTOCOL_ERROR == 0x101);
    CU_ASSERT(H3_INTERNAL_ERROR         == 0x102);
    CU_ASSERT(H3_REQUEST_INCOMPLETE     == 0x10D);
    CU_ASSERT(H3_MESSAGE_ERROR          == 0x10E);
    CU_ASSERT(H3_CONNECT_ERROR          == 0x10F);
}


void
xqc_test_h3_forbidden_headers_rejected()
{
    /* transfer-encoding: always forbidden */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"transfer-encoding", 17,
        (const unsigned char *)"chunked", 7) == XQC_TRUE);

    /* keep-alive: always forbidden */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"keep-alive", 10,
        (const unsigned char *)"timeout=5", 9) == XQC_TRUE);

    /* proxy-connection: always forbidden */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"proxy-connection", 16,
        (const unsigned char *)"keep-alive", 10) == XQC_TRUE);

    /* te with non-trailers value: forbidden */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"te", 2,
        (const unsigned char *)"chunked", 7) == XQC_TRUE);

    /* te with non-trailers value in mixed case: still forbidden */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"te", 2,
        (const unsigned char *)"Chunked", 7) == XQC_TRUE);
}


void
xqc_test_h3_malformed_headers_uses_message_error()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /*
     * Shrink the locally advertised SETTINGS_MAX_FIELD_SECTION_SIZE so
     * the decoded :authority header section (10 bytes) trips the
     * "header section too large" path in xqc_h3_request_on_recv_header
     * (xqc_h3_request.c:821). That returns -XQC_H3_INVALID_HEADER up
     * to process_in, which must map it to H3_MESSAGE_ERROR per
     * RFC 9114 §4.1.2. Pre-fix this raised H3_GENERAL_PROTOCOL_ERROR.
     */
    h3c->local_h3_conn_settings.max_field_section_size = 1;

    CU_ASSERT(conn->conn_err == 0);

    unsigned char buf[sizeof(xqc_h3_msgerr_valid_headers)];
    xqc_memcpy(buf, xqc_h3_msgerr_valid_headers, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
            XQC_TRUE);

    /*
     * RFC 9114 Section 4.1.2 makes this a stream error. process_in
     * consumes the handled parse failure after scheduling RESET_STREAM.
     */
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(h3s->stream->stream_err == H3_MESSAGE_ERROR);
    CU_ASSERT(h3s->stream->stream_err == 0x10E);
    CU_ASSERT(h3s->stream->stream_state_send
              == XQC_SEND_STREAM_ST_RESET_SENT);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_headers_capacity_uses_internal_error()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /*
     * Simulate two prior HEADERS sections (request + trailer) by
     * jumping completed_header_count to the cap. A third HEADERS frame then
     * makes xqc_h3_request_get_writing_headers return NULL inside
     * xqc_h3_stream_process_request (xqc_h3_stream.c:920), which is
     * an implementation-side capacity exhaustion. Post-fix this must
     * be H3_INTERNAL_ERROR (0x102), not the previous
     * H3_GENERAL_PROTOCOL_ERROR (0x101). XQC_H3_CONN_ERR is
     * first-write-wins so the outer process_in mapping at line 1521
     * does not overwrite it.
     */
    h3s->h3r->completed_header_count = XQC_H3_REQUEST_MAX_HEADERS_CNT;

    CU_ASSERT(conn->conn_err == 0);

    unsigned char buf[sizeof(xqc_h3_msgerr_valid_headers)];
    xqc_memcpy(buf, xqc_h3_msgerr_valid_headers, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
            XQC_TRUE);

    CU_ASSERT(ret == -XQC_H3_EPROC_REQUEST);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_INTERNAL_ERROR);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == 0x102);
    CU_ASSERT(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_valid_headers_smoke()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /* Default max_field_section_size leaves a 10-byte section well
     * under cap; no error code must be set. Guards against the fix
     * accidentally tagging the happy path. */
    CU_ASSERT(conn->conn_err == 0);

    unsigned char buf[sizeof(xqc_h3_msgerr_valid_headers)];
    xqc_memcpy(buf, xqc_h3_msgerr_valid_headers, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
            XQC_TRUE);

    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    CU_ASSERT(h3s->stream->stream_err == 0);
    CU_ASSERT(h3s->stream->stream_state_send
              < XQC_SEND_STREAM_ST_RESET_SENT);
    /* the HEADERS frame should have advanced the request to 1 section */
    CU_ASSERT(h3s->h3r->completed_header_count == 1);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


/*
 * Regression test: the transport stream is passively closed while the h3
 * stream still waits for QPACK encoder-stream insertions (blocked with FIN
 * received), so the h3 stream survives with h3s->stream == NULL. When the
 * buffered HEADERS is later reprocessed and rejected for exceeding the
 * field-section limit, the reject path must not dereference the dead
 * transport stream in xqc_stream_close_with_error; it must destroy the h3
 * stream to finish the deferred cleanup.
 */
void
xqc_test_h3_blocked_stream_reject_after_close()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);
    xqc_stream_t *stream = h3s->stream;

    /* the 10-byte :authority section trips the field-section limit */
    h3c->local_h3_conn_settings.max_field_section_size = 4;

    /* buffer the HEADERS frame as if decode had blocked on the dynamic table */
    xqc_var_buf_t *buf = xqc_var_buf_create(sizeof(xqc_h3_msgerr_valid_headers));
    CU_ASSERT_FATAL(buf != NULL);
    CU_ASSERT(xqc_var_buf_save_data(buf, (unsigned char *)xqc_h3_msgerr_valid_headers,
                                    sizeof(xqc_h3_msgerr_valid_headers)) == XQC_OK);
    buf->fin_flag = 1;
    CU_ASSERT(xqc_list_buf_to_tail(&h3s->blocked_buf, buf) == XQC_OK);
    h3s->blocked_buf_size += sizeof(xqc_h3_msgerr_valid_headers);
    h3c->total_blocked_buf_size += sizeof(xqc_h3_msgerr_valid_headers);

    h3s->flags |= XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED
                | XQC_HTTP3_STREAM_FLAG_READ_EOF;
    h3s->blocked_stream = xqc_h3_conn_add_blocked_stream(h3c, h3s, 0);
    CU_ASSERT_FATAL(h3s->blocked_stream != NULL);

    /* passive transport close while blocked: h3s survives with stream == NULL */
    CU_ASSERT(xqc_h3_stream_close_notify(stream, h3s) == XQC_OK);
    CU_ASSERT(h3s->stream == NULL);
    CU_ASSERT(h3s->flags & XQC_HTTP3_STREAM_FLAG_CLOSED);

    /*
     * An encoder-stream insertion arrives and the blocked h3 stream is
     * reprocessed; the oversized field section is rejected. Pre-fix this
     * dereferenced h3s->stream (NULL); post-fix the h3 stream is destroyed
     * and the blocked bookkeeping is drained.
     */
    CU_ASSERT(xqc_h3_conn_process_blocked_stream(h3c) == XQC_OK);
    CU_ASSERT(xqc_list_empty(&h3c->block_stream_head));
    CU_ASSERT(h3c->total_blocked_buf_size == 0);

    /* h3s was destroyed above; tear down the rest without touching it */
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}


/*
 * A request stream is blocked by QPACK beyond the decoder's
 * SETTINGS_QPACK_BLOCKED_STREAMS limit, so it is not recorded as blocked.
 * Its FIN was read with its bytes, and then its transport stream closes.
 * The h3 stream must be destroyed at once: with no record, a stream left
 * flagged as blocked is never destroyed, so it leaks with its request and
 * buffers for the lifetime of the connection and beyond. The request's
 * close callback counts the destruction.
 */
static int xqc_h3_limit_leak_closed;

static int
xqc_h3_limit_leak_close_notify(xqc_h3_request_t *h3_request, void *user_data)
{
    xqc_h3_limit_leak_closed++;
    return 0;
}

void
xqc_test_h3_blocked_stream_limit_leak()
{
    /* HEADERS: Required Insert Count 1, Base 1, dynamic index 0 — blocks */
    static const unsigned char frame[] = { 0x01, 0x03, 0x02, 0x00, 0x80 };
    unsigned char buf[sizeof(frame)];

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    CU_ASSERT_FATAL(conn->alpn != NULL);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 16;
    conn->conn_state = XQC_CONN_STATE_ESTABED;

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    /* the decoder admits no blocked stream: the stream exceeds the limit */
    h3c->local_h3_conn_settings.qpack_blocked_streams = 0;
    /* observe the destruction of the rejected request */
    xqc_h3_limit_leak_closed = 0;
    h3c->h3_request_callbacks.h3_request_close_notify =
        xqc_h3_limit_leak_close_notify;

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
            XQC_UNDEFINE_STREAM_ID, XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);
    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
            XQC_H3_STREAM_TYPE_REQUEST, NULL);
    CU_ASSERT_FATAL(h3s != NULL);

    /* the request's FIN was read with its bytes */
    h3s->flags |= XQC_HTTP3_STREAM_FLAG_READ_EOF;

    memcpy(buf, frame, sizeof(frame));
    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf), XQC_TRUE);
    CU_ASSERT(ret < 0);

    /* the stream was not recorded, and must not stay flagged as blocked */
    CU_ASSERT(h3c->block_stream_count == 0);
    CU_ASSERT(h3s->blocked_stream == NULL);
    CU_ASSERT(!(h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED));

    /* the transport stream closes: the h3 stream is destroyed, not kept */
    CU_ASSERT(xqc_h3_stream_close_notify(stream, h3s) == XQC_OK);
    CU_ASSERT(xqc_h3_limit_leak_closed == 1);
    CU_ASSERT(xqc_list_empty(&h3c->block_stream_head));

    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

/*
 * A use-after-free in the blocked-stream walk. Two request streams are
 * blocked. The second (B) had its FIN read and its transport stream then
 * closed, so it is kept for a delayed destroy (FLAG_CLOSED, stream == NULL)
 * with its record still in the connection's list, right after the first
 * (A). When an insertion unblocks the list,
 * xqc_h3_conn_process_blocked_stream() processes A, whose header callback
 * closes request B: B is destroyed at once and its record freed. A walk
 * that cached B as the next record then reads freed memory. The walk must
 * not follow a record that a callback freed.
 */
static xqc_h3_request_t *xqc_h3_walk_uaf_sibling;
static int               xqc_h3_walk_uaf_closed;
static int               xqc_h3_walk_uaf_destroyed;

static int
xqc_h3_walk_uaf_on_headers(xqc_h3_request_t         *h3_request,
                           xqc_request_notify_flag_t flag, void *user_data)
{
    /* the application abandons the sibling request from this callback */
    if (xqc_h3_walk_uaf_sibling != NULL) {
        xqc_h3_request_close(xqc_h3_walk_uaf_sibling);
        xqc_h3_walk_uaf_sibling = NULL;
        xqc_h3_walk_uaf_closed++;
    }
    return 0;
}

static int
xqc_h3_walk_uaf_on_close(xqc_h3_request_t *h3_request, void *user_data)
{
    xqc_h3_walk_uaf_destroyed++;
    return 0;
}

void
xqc_test_h3_blocked_stream_walk_uaf(void)
{
    /* HEADERS: Insert Count 0, Base 0, Indexed static 0: does not block */
    static const unsigned char headers[] = {0x01, 0x03, 0x00, 0x00, 0xC0};

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    CU_ASSERT_FATAL(conn->alpn != NULL);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 16;
    conn->conn_state = XQC_CONN_STATE_ESTABED;

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);
    xqc_h3_walk_uaf_sibling = NULL;
    xqc_h3_walk_uaf_closed = 0;
    xqc_h3_walk_uaf_destroyed = 0;
    h3c->h3_request_callbacks.h3_request_read_notify
        = xqc_h3_walk_uaf_on_headers;
    h3c->h3_request_callbacks.h3_request_close_notify
        = xqc_h3_walk_uaf_on_close;

    /* stream A: blocked, with a buffered field section that decodes now */
    xqc_stream_t *sa = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                   XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(sa != NULL);
    xqc_h3_stream_t *a
        = xqc_h3_stream_create(h3c, sa, XQC_H3_STREAM_TYPE_REQUEST, NULL);
    CU_ASSERT_FATAL(a != NULL);
    a->h3r = xqc_h3_request_create_inner(h3c, a, NULL);
    CU_ASSERT_FATAL(a->h3r != NULL);

    /* stream B: blocked, FIN read, transport stream about to close */
    xqc_stream_t *sb = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                   XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(sb != NULL);
    xqc_h3_stream_t *b
        = xqc_h3_stream_create(h3c, sb, XQC_H3_STREAM_TYPE_REQUEST, NULL);
    CU_ASSERT_FATAL(b != NULL);
    b->h3r = xqc_h3_request_create_inner(h3c, b, NULL);
    CU_ASSERT_FATAL(b->h3r != NULL);

    /* record A first, then B, so B is the record cached after A */
    a->flags |= XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED;
    a->blocked_stream = xqc_h3_conn_add_blocked_stream(h3c, a, 0);
    CU_ASSERT_FATAL(a->blocked_stream != NULL);

    b->flags |= XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED
                | XQC_HTTP3_STREAM_FLAG_READ_EOF;
    b->blocked_stream = xqc_h3_conn_add_blocked_stream(h3c, b, 0);
    CU_ASSERT_FATAL(b->blocked_stream != NULL);
    CU_ASSERT(h3c->block_stream_count == 2);

    /* A's buffered field section */
    xqc_var_buf_t *buf = xqc_var_buf_create(sizeof(headers));
    CU_ASSERT_FATAL(buf != NULL);
    CU_ASSERT(
        xqc_var_buf_save_data(buf, (unsigned char *)headers, sizeof(headers))
        == XQC_OK);
    buf->fin_flag = 0;
    CU_ASSERT(xqc_list_buf_to_tail(&a->blocked_buf, buf) == XQC_OK);
    a->blocked_buf_size += sizeof(headers);
    h3c->total_blocked_buf_size += sizeof(headers);

    /* B's transport stream closes while blocked with FIN read: B is kept */
    CU_ASSERT(xqc_h3_stream_close_notify(sb, b) == XQC_OK);
    CU_ASSERT(b->stream == NULL);
    CU_ASSERT(b->flags & XQC_HTTP3_STREAM_FLAG_CLOSED);
    CU_ASSERT(h3c->block_stream_count == 2);

    /* unblocking A closes request B from A's header callback */
    xqc_h3_walk_uaf_sibling = b->h3r;
    CU_ASSERT(xqc_h3_conn_process_blocked_stream(h3c) == XQC_OK);

    /* B was abandoned and destroyed; the walk did not follow its record */
    CU_ASSERT(xqc_h3_walk_uaf_closed == 1);
    CU_ASSERT(xqc_h3_walk_uaf_destroyed == 1);
    CU_ASSERT(xqc_list_empty(&h3c->block_stream_head));
    CU_ASSERT(h3c->block_stream_count == 0);

    /* A is still open: close it so its h3 stream is destroyed too */
    CU_ASSERT(xqc_h3_stream_close_notify(sa, a) == XQC_OK);
    sa->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_destroy_stream(sa);
    /* B's h3 stream was destroyed during the walk; neutralize its stream */
    sb->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_destroy_stream(sb);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9204 Sections 2.2.2.1 and 4.5.1: the end of a HEADERS frame ends its
 * encoded field section. The decoder then acknowledges a complete field
 * section that refers to the dynamic table, and the HTTP/3 layer rejects
 * one that the frame cuts inside its prefix or a field line. Our QPACK
 * decoder stream keeps its instructions in its send buffer: the test
 * connection cannot send 1-RTT data.
 */
enum {
    XQC_H3_SECTION_OWN_DEC,
    XQC_H3_SECTION_PEER_ENC,
    XQC_H3_SECTION_REQUEST,   /* stream 0 */
    XQC_H3_SECTION_REQUEST_2, /* stream 4 */
    XQC_H3_SECTION_STREAMS,
};

typedef struct {
    xqc_connection_t *conn;
    xqc_h3_conn_t    *h3c;
    xqc_stream_t     *stream[XQC_H3_SECTION_STREAMS];
    xqc_h3_stream_t  *h3s[XQC_H3_SECTION_STREAMS];
} xqc_h3_section_ctx_t;

/* HEADERS: Required Insert Count 1 (encoded as 2), Base 1, dynamic 0 */
static const unsigned char xqc_h3_section_dyn[]
    = {0x01, 0x03, 0x02, 0x00, 0x80};

static xqc_int_t xqc_h3_section_setup(xqc_h3_section_ctx_t *ctx);
static void      xqc_h3_section_teardown(xqc_h3_section_ctx_t *ctx);
static xqc_int_t xqc_h3_section_insert(xqc_h3_section_ctx_t *ctx);
static xqc_int_t xqc_h3_section_feed(xqc_h3_section_ctx_t *ctx, int i,
                                     const unsigned char *data, size_t len,
                                     size_t piece);
static void      xqc_h3_section_check_dec(xqc_h3_section_ctx_t *ctx,
                                          const unsigned char *ins, size_t len);
static void xqc_h3_section_check_err(xqc_h3_section_ctx_t *ctx, xqc_int_t ret,
                                     uint64_t err);

static xqc_int_t
xqc_h3_section_setup(xqc_h3_section_ctx_t *ctx)
{
    static const xqc_h3_stream_type_t type[XQC_H3_SECTION_STREAMS] = {
        XQC_H3_STREAM_TYPE_QPACK_DECODER,
        XQC_H3_STREAM_TYPE_QPACK_ENCODER,
        XQC_H3_STREAM_TYPE_REQUEST,
        XQC_H3_STREAM_TYPE_REQUEST,
    };
    xqc_stream_type_t stream_type;

    memset(ctx, 0, sizeof(*ctx));
    ctx->conn = test_engine_connect();
    if (ctx->conn == NULL) {
        return -XQC_EMALLOC;
    }

    if (ctx->conn->alpn) {
        xqc_free(ctx->conn->alpn);
    }
    ctx->conn->alpn_len = strlen(XQC_ALPN_H3);
    ctx->conn->alpn = xqc_calloc(1, ctx->conn->alpn_len + 1);
    if (ctx->conn->alpn == NULL) {
        return -XQC_EMALLOC;
    }
    xqc_memcpy(ctx->conn->alpn, XQC_ALPN_H3, ctx->conn->alpn_len);
    ctx->conn->conn_state = XQC_CONN_STATE_ESTABED;
    ctx->conn->conn_flow_ctl.fc_max_streams_uni_can_send = 16;
    ctx->conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 16;

    ctx->h3c = xqc_h3_conn_create(ctx->conn, NULL);
    if (ctx->h3c == NULL) {
        return -XQC_EMALLOC;
    }

    for (int i = 0; i < XQC_H3_SECTION_STREAMS; i++) {
        stream_type
            = type[i] == XQC_H3_STREAM_TYPE_REQUEST ? XQC_CLI_BID : XQC_CLI_UNI;
        ctx->stream[i] = xqc_create_stream_with_conn(
            ctx->conn, XQC_UNDEFINE_STREAM_ID, stream_type, NULL, NULL);
        if (ctx->stream[i] == NULL) {
            return -XQC_EMALLOC;
        }

        ctx->h3s[i]
            = xqc_h3_stream_create(ctx->h3c, ctx->stream[i], type[i], NULL);
        if (ctx->h3s[i] == NULL) {
            return -XQC_EMALLOC;
        }
    }

    ctx->h3c->qdec_stream = ctx->h3s[XQC_H3_SECTION_OWN_DEC];
    ctx->h3s[XQC_H3_SECTION_PEER_ENC]->flags
        |= XQC_HTTP3_STREAM_FLAG_TYPE_IDENTIFIED;

    return XQC_OK;
}

static void
xqc_h3_section_teardown(xqc_h3_section_ctx_t *ctx)
{
    for (int i = XQC_H3_SECTION_STREAMS - 1; i >= 0; i--) {
        if (ctx->stream[i] == NULL) {
            continue;
        }

        ctx->stream[i]->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
        if (ctx->h3s[i] != NULL) {
            xqc_h3_stream_destroy(ctx->h3s[i]);
        }
        xqc_destroy_stream(ctx->stream[i]);
    }

    if (ctx->h3c != NULL) {
        xqc_h3_conn_destroy(ctx->h3c);
    }

    if (ctx->conn != NULL) {
        xqc_engine_destroy(ctx->conn->engine);
    }
}

/* the peer's encoder sets a capacity of 256 and inserts x-one: 1 */
static xqc_int_t
xqc_h3_section_insert(xqc_h3_section_ctx_t *ctx)
{
    xqc_var_buf_t *ins = xqc_var_buf_create(64);
    xqc_int_t      ret;

    if (ins == NULL) {
        return -XQC_EMALLOC;
    }

    ret = xqc_ins_write_set_dtable_cap(ins, 256);
    if (ret == XQC_OK) {
        ret = xqc_ins_write_insert_literal_name(ins, (unsigned char *)"x-one",
                                                5, (unsigned char *)"1", 1);
    }
    if (ret == XQC_OK) {
        ret = xqc_h3_stream_process_in(ctx->h3s[XQC_H3_SECTION_PEER_ENC],
                                       ins->data, ins->data_len, XQC_FALSE);
    }

    xqc_var_buf_free(ins);
    return ret;
}

/* feed bytes to request stream i, in pieces of at most piece bytes */
static xqc_int_t
xqc_h3_section_feed(xqc_h3_section_ctx_t *ctx, int i, const unsigned char *data,
                    size_t len, size_t piece)
{
    unsigned char buf[32];
    size_t        off, n;
    xqc_int_t     ret = XQC_OK;

    if (len > sizeof(buf)) {
        return -XQC_EPARAM;
    }

    memcpy(buf, data, len);
    for (off = 0; off < len && ret == XQC_OK; off += n) {
        n = xqc_min(piece, len - off);
        ret = xqc_h3_stream_process_in(ctx->h3s[i], buf + off, n, XQC_FALSE);
    }

    return ret;
}

/* our decoder stream holds exactly the instructions ins */
static void
xqc_h3_section_check_dec(xqc_h3_section_ctx_t *ctx, const unsigned char *ins,
                         size_t len)
{
    xqc_h3_stream_t *h3s = ctx->h3s[XQC_H3_SECTION_OWN_DEC];
    unsigned char    buf[32];
    size_t           n = 0;
    xqc_list_head_t *pos;

    CU_ASSERT(h3s->stream->stream_send_offset == 0);
    xqc_list_for_each(pos, &h3s->send_buf)
    {
        xqc_list_buf_t *lb = xqc_list_entry(pos, xqc_list_buf_t, list_head);
        size_t          pending = lb->buf->data_len - lb->buf->consumed_len;

        CU_ASSERT_FATAL(n + pending <= sizeof(buf));
        memcpy(buf + n, lb->buf->data + lb->buf->consumed_len, pending);
        n += pending;
    }

    CU_ASSERT(n == len);
    CU_ASSERT(n != len || len == 0 || memcmp(buf, ins, len) == 0);
}

/* the bytes were accepted (err 0), or closed the connection with err */
static void
xqc_h3_section_check_err(xqc_h3_section_ctx_t *ctx, xqc_int_t ret, uint64_t err)
{
    if (err == 0) {
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(ctx->conn->conn_err == 0);
        CU_ASSERT((ctx->conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
        return;
    }

    CU_ASSERT(ret < 0);
    CU_ASSERT(XQC_CONN_ERR_CODE(ctx->conn->conn_err) == err);
    CU_ASSERT(XQC_CONN_ERR_IS_APPLICATION(ctx->conn->conn_err));
    CU_ASSERT((ctx->conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
}

/*
 * A field section with a dynamic table reference is acknowledged once its
 * HEADERS frame ends: after the Insert Count Increment of its entry, in one
 * piece or in single bytes, once unblocked, and for each of the header and
 * trailer sections of a stream. One without any is not acknowledged.
 */
void
xqc_test_h3_qpack_section_ack(void)
{
    /* Required Insert Count 0, Base 0, static index 0 (:authority) */
    static const unsigned char static_only[] = {0x01, 0x03, 0x00, 0x00, 0xc0};
    static const unsigned char ici[] = {0x01};
    static const unsigned char ack_0[] = {0x01, 0x80};
    static const unsigned char ack_4[] = {0x01, 0x84, 0x84};
    size_t                     len = sizeof(xqc_h3_section_dyn);
    xqc_h3_section_ctx_t       ctx;
    xqc_http_headers_t        *hdrs;
    xqc_int_t                  ret;

    /* in one piece, and in single bytes: not before the frame ends */
    for (size_t piece = len; piece > 0; piece = piece > 1 ? 1 : 0) {
        CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
        CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
        xqc_h3_section_check_dec(&ctx, ici, sizeof(ici));

        for (size_t off = 0; off < len; off += piece) {
            ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST,
                                      xqc_h3_section_dyn + off, piece, piece);
            xqc_h3_section_check_err(&ctx, ret, 0);
            if (off + piece < len) {
                xqc_h3_section_check_dec(&ctx, ici, sizeof(ici));
            }
        }
        xqc_h3_section_check_dec(&ctx, ack_0, sizeof(ack_0));

        hdrs = &ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r->h3_header[0];
        CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r->completed_header_count
                  == 1);
        CU_ASSERT(hdrs->count == 1 && hdrs->headers[0].name.iov_len == 5
                  && memcmp(hdrs->headers[0].name.iov_base, "x-one", 5) == 0
                  && hdrs->headers[0].value.iov_len == 1
                  && memcmp(hdrs->headers[0].value.iov_base, "1", 1) == 0);
        xqc_h3_section_teardown(&ctx);
    }

    /* blocked: acknowledged once the insertion unblocks it */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST]->flags
              & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    xqc_h3_section_check_dec(&ctx, NULL, 0);

    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, ici, sizeof(ici));
    CU_ASSERT(xqc_h3_conn_process_blocked_stream(ctx.h3c) == XQC_OK);
    xqc_h3_section_check_err(&ctx, XQC_OK, 0);
    xqc_h3_section_check_dec(&ctx, ack_0, sizeof(ack_0));
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r->completed_header_count
              == 1);
    xqc_h3_section_teardown(&ctx);

    /* a header and a trailer section on stream 4: one acknowledgment each */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    for (int i = 0; i < 2; i++) {
        ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST_2,
                                  xqc_h3_section_dyn,
                                  sizeof(xqc_h3_section_dyn), 32);
        xqc_h3_section_check_err(&ctx, ret, 0);
    }
    xqc_h3_section_check_dec(&ctx, ack_4, sizeof(ack_4));
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST_2]->h3r->completed_header_count
              == 2);
    xqc_h3_section_teardown(&ctx);

    /* no reference to the dynamic table: no acknowledgment */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, static_only,
                              sizeof(static_only), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, ici, sizeof(ici));
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r->completed_header_count
              == 1);
    xqc_h3_section_teardown(&ctx);
}

/*
 * A HEADERS frame that ends inside the prefix or a field line of its field
 * section, an empty one included, closes the connection with
 * QPACK_DECOMPRESSION_FAILED, and the field section is neither delivered
 * nor acknowledged. One that ends between two field lines carries a
 * shorter field section.
 */
void
xqc_test_h3_qpack_section_cut_short(void)
{
    /*
     * Required Insert Count 0 and Base 0; :path /ab (Literal Field Line
     * With Name Reference to static index 1); ab: c (Literal Field Line
     * With Literal Name); static index 98, on two bytes
     */
    static const unsigned char section[] = {
        0x00, 0x00, 0x51, 0x03, '/', 'a',  'b',
        0x22, 'a',  'b',  0x01, 'c', 0xff, 0x23,
    };
    /* the field lines that end before each length, -1 inside one */
    static const int lines[sizeof(section) + 1] = {
        -1, -1, 0, -1, -1, -1, -1, 1, -1, -1, -1, -1, 2, -1, 3,
    };
    /* Required Insert Count 1, Base 1, a dynamic index cut in its prefix */
    static const unsigned char dyn_cut[] = {0x01, 0x03, 0x02, 0x00, 0xbf};
    static const unsigned char ici[] = {0x01};
    static const unsigned char ack_0[] = {0x01, 0x80};
    unsigned char              frame[2 + sizeof(section)];
    xqc_h3_section_ctx_t       ctx;
    xqc_h3_request_t          *h3r;
    xqc_int_t                  ret;

    /* every length of the field section, in one piece and in single bytes */
    for (size_t len = 0; len <= sizeof(section); len++) {
        frame[0] = 0x01;
        frame[1] = (unsigned char)len;
        memcpy(frame + 2, section, len);

        for (size_t piece = 32; piece > 0; piece = piece > 1 ? 1 : 0) {
            CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
            ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, frame,
                                      2 + len, piece);
            h3r = ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r;

            if (lines[len] < 0) {
                xqc_h3_section_check_err(&ctx, ret, QPACK_DECOMPRESSION_FAILED);
                CU_ASSERT(h3r->completed_header_count == 0);

            } else {
                xqc_h3_section_check_err(&ctx, ret, 0);
                CU_ASSERT(h3r->completed_header_count == 1);
                CU_ASSERT(h3r->h3_header[0].count == (size_t)lines[len]);
            }
            xqc_h3_section_teardown(&ctx);
        }
    }

    /* a dynamic reference cut short: no acknowledgment */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, dyn_cut,
                              sizeof(dyn_cut), 32);
    xqc_h3_section_check_err(&ctx, ret, QPACK_DECOMPRESSION_FAILED);
    xqc_h3_section_check_dec(&ctx, ici, sizeof(ici));
    xqc_h3_section_teardown(&ctx);

    /* the same, once the insertion unblocks it */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, dyn_cut,
                              sizeof(dyn_cut), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, QPACK_DECOMPRESSION_FAILED);
    xqc_h3_section_check_dec(&ctx, ici, sizeof(ici));
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r->completed_header_count
              == 0);
    xqc_h3_section_teardown(&ctx);

    /* a trailer section cut short, after an acknowledged header section */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, dyn_cut,
                              sizeof(dyn_cut), 32);
    xqc_h3_section_check_err(&ctx, ret, QPACK_DECOMPRESSION_FAILED);
    xqc_h3_section_check_dec(&ctx, ack_0, sizeof(ack_0));
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST]->h3r->completed_header_count
              == 1);
    xqc_h3_section_teardown(&ctx);
}

/* count the allocations not freed yet, where the linker's --wrap does */
static void
xqc_h3_section_track(void)
{
#ifdef XQC_TEST_ALLOC_WRAP
    xqc_test_alloc_live = 0;
    xqc_test_alloc_tracking = 1;
#endif
}

static long
xqc_h3_section_left(void)
{
#ifdef XQC_TEST_ALLOC_WRAP
    xqc_test_alloc_tracking = 0;
    return xqc_test_alloc_live;
#else
    return 0;
#endif
}

/*
 * The request stream receives frame with its FIN, and its field section
 * blocks; its transport stream closes; the peer's encoder inserts the entry,
 * and the blocked streams are resumed, as xqc_h3_stream_process_data() does
 * once the Insert Count grew. Returns the allocations left once the streams,
 * the h3 connection and the engine are destroyed.
 */
static long
xqc_h3_section_after_close(const unsigned char *frame, size_t len, uint64_t err)
{
    static const unsigned char ici[] = {0x01};
    static const unsigned char ack_0[] = {0x01, 0x80};
    unsigned char              buf[32];
    xqc_h3_section_ctx_t       ctx;
    xqc_h3_stream_t           *h3s;
    xqc_int_t                  ret;

    CU_ASSERT_FATAL(len <= sizeof(buf));
    xqc_h3_section_track();
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];

    /* xqc_h3_stream_process_data() read the FIN with the frame */
    h3s->flags |= XQC_HTTP3_STREAM_FLAG_READ_EOF;
    memcpy(buf, frame, len);
    ret = xqc_h3_stream_process_in(h3s, buf, len, XQC_TRUE);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->blocked_stream != NULL);

    /* the h3 stream waits for the insertion: the library owns it now */
    CU_ASSERT(
        xqc_h3_stream_close_notify(ctx.stream[XQC_H3_SECTION_REQUEST], h3s)
        == XQC_OK);
    CU_ASSERT(h3s->stream == NULL);
    ctx.h3s[XQC_H3_SECTION_REQUEST] = NULL;

    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, err);
    xqc_h3_section_check_dec(&ctx, err == 0 ? ack_0 : ici,
                             err == 0 ? sizeof(ack_0) : sizeof(ici));

    /* the h3 stream was destroyed */
    CU_ASSERT(ctx.h3c->block_stream_count == 0);
    CU_ASSERT(xqc_list_empty(&ctx.h3c->block_stream_head));
    CU_ASSERT(ctx.h3c->total_blocked_buf_size == 0);

    xqc_h3_section_teardown(&ctx);
    return xqc_h3_section_left();
}

/*
 * The setup of xqc_test_h3_blocked_stream_reject_after_close: frame and its
 * FIN are buffered as if the field section had blocked, the transport stream
 * closes, and the buffered frame is processed again. Returns the allocations
 * left once the stream, the h3 connection and the engine are destroyed.
 */
static long
xqc_h3_section_buffered_after_close(const unsigned char *frame, size_t len,
                                    uint64_t err)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t    *h3c = NULL;
    xqc_h3_stream_t  *h3s;
    xqc_stream_t     *stream;
    xqc_engine_t     *engine;
    xqc_var_buf_t    *buf;
    xqc_int_t         ret;

    xqc_h3_section_track();
    h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);
    stream = h3s->stream;
    engine = conn->engine;

    buf = xqc_var_buf_create(len);
    CU_ASSERT_FATAL(buf != NULL);
    CU_ASSERT(xqc_var_buf_save_data(buf, (unsigned char *)frame, len)
              == XQC_OK);
    buf->fin_flag = 1;
    CU_ASSERT(xqc_list_buf_to_tail(&h3s->blocked_buf, buf) == XQC_OK);
    h3s->blocked_buf_size += len;
    h3c->total_blocked_buf_size += len;

    h3s->flags |= XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED
                  | XQC_HTTP3_STREAM_FLAG_READ_EOF;
    h3s->blocked_stream = xqc_h3_conn_add_blocked_stream(h3c, h3s, 0);
    CU_ASSERT_FATAL(h3s->blocked_stream != NULL);

    CU_ASSERT(xqc_h3_stream_close_notify(stream, h3s) == XQC_OK);
    CU_ASSERT(h3s->stream == NULL);

    ret = xqc_h3_conn_process_blocked_stream(h3c);
    if (err == 0) {
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(conn->conn_err == 0);

    } else {
        CU_ASSERT(ret < 0);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == err);
        CU_ASSERT(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    }

    /* the h3 stream was destroyed */
    CU_ASSERT(h3c->block_stream_count == 0);
    CU_ASSERT(xqc_list_empty(&h3c->block_stream_head));
    CU_ASSERT(h3c->total_blocked_buf_size == 0);

    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(engine);
    return xqc_h3_section_left();
}

/*
 * A request stream whose transport stream closed while its field section
 * was blocked waits for the insertion before it is destroyed. A field
 * section cut short is then rejected with QPACK_DECOMPRESSION_FAILED, and
 * the h3 stream is destroyed with its request and buffers, as it is once a
 * complete field section is decoded. Also with a HEADERS frame buffered as
 * if it had blocked.
 */
void
xqc_test_h3_qpack_section_cut_short_after_close(void)
{
    /* xqc_h3_section_dyn, then :path (static 1) with 1 of its 3 bytes */
    static const unsigned char dyn_cut[]
        = {0x01, 0x06, 0x02, 0x00, 0x80, 0x51, 0x03, 0x61};
    /* the same field lines after xqc_h3_msgerr_valid_headers' line */
    static const unsigned char static_cut[]
        = {0x01, 0x06, 0x00, 0x00, 0xc0, 0x51, 0x03, 0x61};

    /* the first run also makes the allocations made once in a process */
    (void)xqc_h3_section_after_close(xqc_h3_section_dyn,
                                     sizeof(xqc_h3_section_dyn), 0);

    CU_ASSERT(xqc_h3_section_after_close(xqc_h3_section_dyn,
                                         sizeof(xqc_h3_section_dyn), 0)
              == 0);
    CU_ASSERT(xqc_h3_section_after_close(dyn_cut, sizeof(dyn_cut),
                                         QPACK_DECOMPRESSION_FAILED)
              == 0);
    CU_ASSERT(
        xqc_h3_section_buffered_after_close(
            xqc_h3_msgerr_valid_headers, sizeof(xqc_h3_msgerr_valid_headers), 0)
        == 0);
    CU_ASSERT(xqc_h3_section_buffered_after_close(
                  static_cut, sizeof(static_cut), QPACK_DECOMPRESSION_FAILED)
              == 0);
}

/*
 * A request stream blocked by QPACK and unblocked by the insertions of the
 * peer's encoder (RFC 9204 Section 2.2.1). Our QPACK decoder stream takes
 * the Insert Count Increments; the test connection cannot send, so it
 * keeps them.
 */
typedef struct {
    xqc_connection_t *conn;
    xqc_h3_conn_t    *h3c;
    xqc_stream_t     *stream;
    xqc_h3_stream_t  *h3s;
    xqc_stream_t     *dec_stream;
} xqc_h3_unblock_ctx_t;

static int xqc_h3_unblock_closed;

static int
xqc_h3_unblock_on_close(xqc_h3_request_t *h3_request, void *user_data)
{
    xqc_h3_unblock_closed++;
    return 0;
}

static xqc_int_t
xqc_h3_unblock_setup(xqc_h3_unblock_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->h3s = xqc_h3_msgerr_setup(&ctx->conn, &ctx->h3c);
    if (ctx->h3s == NULL) {
        return -XQC_EMALLOC;
    }
    ctx->stream = ctx->h3s->stream;

    xqc_h3_unblock_closed = 0;
    ctx->h3c->h3_request_callbacks.h3_request_close_notify
        = xqc_h3_unblock_on_close;

    ctx->conn->conn_flow_ctl.fc_max_streams_uni_can_send = 16;
    ctx->dec_stream = xqc_create_stream_with_conn(
        ctx->conn, XQC_UNDEFINE_STREAM_ID, XQC_CLI_UNI, NULL, NULL);
    if (ctx->dec_stream == NULL) {
        return -XQC_EMALLOC;
    }

    ctx->h3c->qdec_stream = xqc_h3_stream_create(
        ctx->h3c, ctx->dec_stream, XQC_H3_STREAM_TYPE_QPACK_DECODER, NULL);
    if (ctx->h3c->qdec_stream == NULL) {
        return -XQC_EMALLOC;
    }

    return XQC_OK;
}

/* ctx->h3s is NULL once the request's h3 stream was destroyed */
static void
xqc_h3_unblock_teardown(xqc_h3_unblock_ctx_t *ctx)
{
    ctx->stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    if (ctx->h3s != NULL) {
        xqc_h3_stream_destroy(ctx->h3s);
    }
    xqc_destroy_stream(ctx->stream);

    ctx->dec_stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(ctx->h3c->qdec_stream);
    ctx->h3c->qdec_stream = NULL;
    xqc_destroy_stream(ctx->dec_stream);

    xqc_h3_conn_destroy(ctx->h3c);
    xqc_engine_destroy(ctx->conn->engine);
}

/* the peer's encoder sets a table capacity, then inserts name: 1 */
static xqc_int_t
xqc_h3_unblock_insert(xqc_h3_unblock_ctx_t *ctx, const char *name)
{
    xqc_var_buf_t *ins = xqc_var_buf_create(64);
    xqc_int_t      ret;
    ssize_t        read;

    if (ins == NULL) {
        return -XQC_EMALLOC;
    }

    ret = xqc_ins_write_set_dtable_cap(ins, 256);
    if (ret == XQC_OK) {
        ret = xqc_ins_write_insert_literal_name(
            ins, (unsigned char *)name, strlen(name), (unsigned char *)"1", 1);
    }
    if (ret == XQC_OK) {
        read = xqc_qpack_process_encoder(ctx->h3c->qpack, ins->data,
                                         ins->data_len);
        ret = read == (ssize_t)ins->data_len ? XQC_OK : -XQC_EPARAM;
    }

    xqc_var_buf_free(ins);
    return ret;
}

/* field section n of the request is the single field line name: 1 */
static void
xqc_h3_unblock_check(xqc_h3_unblock_ctx_t *ctx, int n, const char *name)
{
    xqc_h3_request_t   *h3r = ctx->h3s->h3r;
    xqc_http_headers_t *hdrs = &h3r->h3_header[n];

    CU_ASSERT(h3r->completed_header_count == n + 1);
    CU_ASSERT_FATAL(hdrs->count == 1);
    CU_ASSERT(hdrs->headers[0].name.iov_len == strlen(name)
              && memcmp(hdrs->headers[0].name.iov_base, name, strlen(name))
                     == 0);
    CU_ASSERT(hdrs->headers[0].value.iov_len == 1
              && memcmp(hdrs->headers[0].value.iov_base, "1", 1) == 0);
}

/*
 * The bytes received on a request stream end with the prefix of its field
 * section, which refers to an entry not inserted yet: the stream blocks
 * with no field line byte buffered, in no buffer at all, or in an empty one
 * once it reads its transport stream again and finds nothing new. The
 * insertion unblocks it: the walk returns, the stream is no longer blocked
 * nor recorded, and the field line that arrives next is decoded on the
 * normal receive path.
 */
void
xqc_test_h3_blocked_stream_unblock_no_bytes(void)
{
    /* HEADERS: Required Insert Count 1 (encoded as 2), Base 1 */
    static const unsigned char prefix[] = {0x01, 0x03, 0x02, 0x00};
    /* Indexed Field Line, dynamic, relative index 0 */
    static const unsigned char line[] = {0x80};
    unsigned char              buf[sizeof(prefix)];
    xqc_h3_unblock_ctx_t       ctx;
    xqc_bool_t                 fin;
    int                        empty_buf;

    for (empty_buf = 0; empty_buf <= 1; empty_buf++) {
        CU_ASSERT_FATAL(xqc_h3_unblock_setup(&ctx) == XQC_OK);

        memcpy(buf, prefix, sizeof(prefix));
        CU_ASSERT(
            xqc_h3_stream_process_in(ctx.h3s, buf, sizeof(prefix), XQC_FALSE)
            == XQC_OK);
        CU_ASSERT(ctx.h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
        CU_ASSERT(ctx.h3c->block_stream_count == 1);
        CU_ASSERT(xqc_list_empty(&ctx.h3s->blocked_buf));

        if (empty_buf) {
            fin = XQC_FALSE;
            CU_ASSERT(
                xqc_h3_stream_process_blocked_data(ctx.stream, ctx.h3s, &fin)
                == XQC_OK);
            CU_ASSERT(!xqc_list_empty(&ctx.h3s->blocked_buf));
            CU_ASSERT(ctx.h3s->blocked_buf_size == 0);
        }

        CU_ASSERT(xqc_h3_unblock_insert(&ctx, "x-one") == XQC_OK);
        CU_ASSERT(xqc_h3_conn_process_blocked_stream(ctx.h3c) == XQC_OK);
        CU_ASSERT(
            !(ctx.h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED));
        CU_ASSERT(ctx.h3s->blocked_stream == NULL);
        CU_ASSERT(xqc_list_empty(&ctx.h3c->block_stream_head));
        CU_ASSERT(ctx.h3c->block_stream_count == 0);
        CU_ASSERT(xqc_list_empty(&ctx.h3s->blocked_buf));

        memcpy(buf, line, sizeof(line));
        CU_ASSERT(
            xqc_h3_stream_process_in(ctx.h3s, buf, sizeof(line), XQC_FALSE)
            == XQC_OK);
        xqc_h3_unblock_check(&ctx, 0, "x-one");
        CU_ASSERT(ctx.h3c->total_blocked_buf_size == 0);

        xqc_h3_unblock_teardown(&ctx);
    }
}

/*
 * The bytes buffered while a header section was blocked hold its field
 * line and the prefix of a trailer section that refers to the next entry.
 * The first insertion resumes the stream: the header section is decoded,
 * and the trailer section blocks the stream again, recorded with its own
 * Required Insert Count, above the Insert Count, so the walk does not
 * resume it twice. The second insertion resumes it with no byte left, and
 * the trailer's field line that arrives next is decoded.
 */
void
xqc_test_h3_blocked_stream_reblock(void)
{
    /* the header section, on entry 0, then the trailer section's prefix */
    static const unsigned char first[] = {
        0x01, 0x03, 0x02, 0x00, 0x80, 0x01, 0x03, 0x03, 0x00,
    };
    static const unsigned char line[] = {0x80};
    unsigned char              buf[sizeof(first)];
    xqc_h3_unblock_ctx_t       ctx;

    CU_ASSERT_FATAL(xqc_h3_unblock_setup(&ctx) == XQC_OK);

    memcpy(buf, first, sizeof(first));
    CU_ASSERT(xqc_h3_stream_process_in(ctx.h3s, buf, sizeof(first), XQC_FALSE)
              == XQC_OK);
    CU_ASSERT(ctx.h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    CU_ASSERT(ctx.h3s->blocked_buf_size == sizeof(first) - 4);

    CU_ASSERT(xqc_h3_unblock_insert(&ctx, "x-one") == XQC_OK);
    CU_ASSERT(xqc_h3_conn_process_blocked_stream(ctx.h3c) == XQC_OK);
    xqc_h3_unblock_check(&ctx, 0, "x-one");
    CU_ASSERT(ctx.h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    CU_ASSERT(ctx.h3s->blocked_stream != NULL);
    CU_ASSERT(ctx.h3c->block_stream_count == 1);
    CU_ASSERT(ctx.h3c->total_blocked_buf_size == 0);

    CU_ASSERT(xqc_h3_unblock_insert(&ctx, "x-two") == XQC_OK);
    CU_ASSERT(xqc_h3_conn_process_blocked_stream(ctx.h3c) == XQC_OK);
    CU_ASSERT(!(ctx.h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED));
    CU_ASSERT(xqc_list_empty(&ctx.h3c->block_stream_head));
    CU_ASSERT(ctx.h3c->block_stream_count == 0);

    memcpy(buf, line, sizeof(line));
    CU_ASSERT(xqc_h3_stream_process_in(ctx.h3s, buf, sizeof(line), XQC_FALSE)
              == XQC_OK);
    xqc_h3_unblock_check(&ctx, 1, "x-two");

    xqc_h3_unblock_teardown(&ctx);
}

/*
 * The FIN of a blocked request was read with its bytes, and its transport
 * stream closed, so its h3 stream is kept for a delayed destroy. The
 * insertion resumes it, and its buffered field line fails to decode (a
 * static index beyond the table): the walk returns the error, and the h3
 * stream, no longer recorded as blocked, must be destroyed then, as
 * nothing else would destroy it.
 */
void
xqc_test_h3_blocked_stream_unblock_error(void)
{
    /* HEADERS: Required Insert Count 1, Base 1, Indexed static 99 */
    static const unsigned char frame[] = {0x01, 0x04, 0x02, 0x00, 0xff, 0x24};
    unsigned char              buf[sizeof(frame)];
    xqc_h3_unblock_ctx_t       ctx;

    CU_ASSERT_FATAL(xqc_h3_unblock_setup(&ctx) == XQC_OK);

    ctx.h3s->flags |= XQC_HTTP3_STREAM_FLAG_READ_EOF;
    memcpy(buf, frame, sizeof(frame));
    CU_ASSERT(xqc_h3_stream_process_in(ctx.h3s, buf, sizeof(frame), XQC_TRUE)
              == XQC_OK);
    CU_ASSERT(ctx.h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    CU_ASSERT(ctx.h3s->blocked_buf_size == 2);

    CU_ASSERT(xqc_h3_stream_close_notify(ctx.stream, ctx.h3s) == XQC_OK);
    CU_ASSERT(ctx.h3s->stream == NULL);
    CU_ASSERT(xqc_h3_unblock_closed == 0);

    CU_ASSERT(xqc_h3_unblock_insert(&ctx, "x-one") == XQC_OK);
    CU_ASSERT(xqc_h3_conn_process_blocked_stream(ctx.h3c) < 0);
    CU_ASSERT(xqc_h3_unblock_closed == 1);
    CU_ASSERT(xqc_list_empty(&ctx.h3c->block_stream_head));
    CU_ASSERT(ctx.h3c->block_stream_count == 0);
    CU_ASSERT(ctx.h3c->total_blocked_buf_size == 0);

    /* the h3 stream was destroyed: the teardown must not destroy it again */
    if (xqc_h3_unblock_closed == 1) {
        ctx.h3s = NULL;
    }
    xqc_h3_unblock_teardown(&ctx);
    CU_ASSERT(xqc_h3_unblock_closed == 1);
}

static xqc_int_t xqc_h3_cancel_setup(xqc_h3_section_ctx_t *ctx);
static xqc_int_t xqc_h3_cancel_insert(xqc_h3_section_ctx_t *ctx,
                                      const char           *name);
static xqc_int_t xqc_h3_cancel_reset(xqc_h3_section_ctx_t *ctx);
static int       xqc_h3_cancel_on_headers(xqc_h3_request_t         *h3r,
                                          xqc_request_notify_flag_t flag,
                                          void                     *user_data);
static int       xqc_h3_cancel_on_body(xqc_h3_request_t         *h3r,
                                       xqc_request_notify_flag_t flag,
                                       void                     *user_data);
static int       xqc_h3_cancel_closed(xqc_h3_request_t *h3r, void *user_data);
static xqc_int_t xqc_h3_cancel_buffer(xqc_h3_section_ctx_t *ctx,
                                      const unsigned char *data, size_t len);

/* the streams of xqc_h3_section_setup(), with the request on stream 0 sent */
static xqc_int_t
xqc_h3_cancel_setup(xqc_h3_section_ctx_t *ctx)
{
    xqc_int_t ret = xqc_h3_section_setup(ctx);

    if (ret == XQC_OK) {
        ctx->stream[XQC_H3_SECTION_REQUEST]->stream_send_offset = 1;
    }

    return ret;
}

/* the peer's encoder sets a capacity of 256 and inserts name: 1 */
static xqc_int_t
xqc_h3_cancel_insert(xqc_h3_section_ctx_t *ctx, const char *name)
{
    xqc_var_buf_t *ins = xqc_var_buf_create(64);
    xqc_int_t      ret;

    if (ins == NULL) {
        return -XQC_EMALLOC;
    }

    ret = xqc_ins_write_set_dtable_cap(ins, 256);
    if (ret == XQC_OK) {
        ret = xqc_ins_write_insert_literal_name(
            ins, (unsigned char *)name, strlen(name), (unsigned char *)"1", 1);
    }
    if (ret == XQC_OK) {
        ret = xqc_h3_stream_process_in(ctx->h3s[XQC_H3_SECTION_PEER_ENC],
                                       ins->data, ins->data_len, XQC_FALSE);
    }

    xqc_var_buf_free(ins);
    return ret;
}

/* the peer resets stream 0: its transport stream tells the h3 stream */
static xqc_int_t
xqc_h3_cancel_reset(xqc_h3_section_ctx_t *ctx)
{
    xqc_stream_t *stream = ctx->stream[XQC_H3_SECTION_REQUEST];

    stream->stream_state_recv = XQC_RECV_STREAM_ST_RESET_RECVD;
    return h3_stream_callbacks.stream_read_notify(
        stream, ctx->h3s[XQC_H3_SECTION_REQUEST]);
}

/*
 * once it reads the header section of a request, the application closes
 * the request given as user_data, or else that one
 */
static int
xqc_h3_cancel_on_headers(xqc_h3_request_t *h3r, xqc_request_notify_flag_t flag,
                         void *user_data)
{
    if (!(flag & XQC_REQ_NOTIFY_READ_HEADER)) {
        return XQC_OK;
    }

    return xqc_h3_request_close(user_data != NULL ? user_data : h3r);
}

/* once told of body bytes, the application closes the request */
static int
xqc_h3_cancel_on_body(xqc_h3_request_t *h3r, xqc_request_notify_flag_t flag,
                      void *user_data)
{
    if (!(flag & XQC_REQ_NOTIFY_READ_BODY)) {
        return XQC_OK;
    }

    return xqc_h3_request_close(h3r);
}

/* the request was destroyed: count it in user_data */
static int
xqc_h3_cancel_closed(xqc_h3_request_t *h3r, void *user_data)
{
    (*(int *)user_data)++;
    return XQC_OK;
}

/*
 * the transport read path buffers the last bytes of blocked stream 0, with
 * the end of the stream
 */
static xqc_int_t
xqc_h3_cancel_buffer(xqc_h3_section_ctx_t *ctx, const unsigned char *data,
                     size_t len)
{
    xqc_h3_stream_t *h3s = ctx->h3s[XQC_H3_SECTION_REQUEST];
    xqc_var_buf_t   *buf = xqc_var_buf_create(XQC_DATA_BUF_SIZE_4K);
    xqc_int_t        ret;

    if (buf == NULL) {
        return -XQC_EMALLOC;
    }

    ret = xqc_var_buf_save_data(buf, data, len);
    if (ret == XQC_OK) {
        ret = xqc_list_buf_to_tail(&h3s->blocked_buf, buf);
    }
    if (ret != XQC_OK) {
        xqc_var_buf_free(buf);
        return ret;
    }

    buf->fin_flag = 1;
    h3s->blocked_buf_size += len;
    ctx->h3c->total_blocked_buf_size += len;
    h3s->flags |= XQC_HTTP3_STREAM_FLAG_READ_EOF;
    return XQC_OK;
}

/*
 * RFC 9204 Sections 2.2.2.2 and 4.4.2: a request stream that is reset, or
 * whose reading is abandoned, before its end gets a Stream Cancellation on
 * our decoder stream, after the instructions written before it, and then
 * decodes no field section: the peer's encoder may have recorded field
 * sections that our decoder never received. Stream 0 carries the client's
 * request, and here the bytes of the response.
 */
void
xqc_test_h3_qpack_stream_cancel(void)
{
    /* Required Insert Count 0, Base 0, then a field line not received */
    static const unsigned char static_cut[] = {0x01, 0x03, 0x00, 0x00};
    /* Stream Cancellation of stream 0, then Insert Count Increment 1 */
    static const unsigned char cancel_ici[] = {0x40, 0x01};
    /*
     * Insert Count Increment 1, then Section Acknowledgment and Stream
     * Cancellation of stream 0
     */
    static const unsigned char ici_ack_cancel[] = {0x01, 0x80, 0x40};
    /* the same, with the Stream Cancellation of stream 4 */
    static const unsigned char ici_ack_cancel_4[] = {0x01, 0x80, 0x44};
    /* Stream Cancellation of stream 8 */
    static const unsigned char cancel_8[] = {0x48};
    /*
     * a header section on entry 0, a DATA frame, then the prefix of a
     * trailer section on entry 1
     */
    static const unsigned char body_trailer[] = {
        0x01, 0x03, 0x02, 0x00, 0x80, 0x00, 0x01, 0x61, 0x01, 0x03, 0x03, 0x00,
    };
    unsigned char              two[2 * sizeof(xqc_h3_section_dyn) - 1];
    xqc_h3_request_callbacks_t callbacks;
    xqc_h3_section_ctx_t       ctx;
    xqc_h3_stream_t           *h3s;
    xqc_stream_t              *stream;
    xqc_int_t                  ret;
    int                        closed;

    /* blocked, then reset: no acknowledgment once the entry is inserted */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    CU_ASSERT(ctx.h3c->block_stream_count == 1);
    CU_ASSERT(xqc_h3_cancel_reset(&ctx) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, cancel_ici, 1);
    CU_ASSERT(!(h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED));
    CU_ASSERT(ctx.h3c->block_stream_count == 0);

    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, cancel_ici, sizeof(cancel_ici));
    CU_ASSERT(h3s->h3r->completed_header_count == 0);
    xqc_h3_section_teardown(&ctx);

    /* a field section without dynamic reference, cut short by a reset */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, static_cut,
                              sizeof(static_cut), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(xqc_h3_cancel_reset(&ctx) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, cancel_ici, 1);
    xqc_h3_section_teardown(&ctx);

    /*
     * the application abandons the stream after a field section that was
     * acknowledged: a trailer section that arrives later is not decoded
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(xqc_h3_stream_close(h3s) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel, sizeof(ici_ack_cancel));
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel, sizeof(ici_ack_cancel));
    CU_ASSERT(h3s->h3r->completed_header_count == 1);
    xqc_h3_section_teardown(&ctx);

    /*
     * the same from the callback of the header section, with the trailer
     * section in the same piece
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              1, 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT_FATAL(h3s->h3r != NULL);
    callbacks = *h3s->h3r->request_if;
    callbacks.h3_request_read_notify = xqc_h3_cancel_on_headers;
    h3s->h3r->request_if = &callbacks;
    memcpy(two, xqc_h3_section_dyn + 1, sizeof(xqc_h3_section_dyn) - 1);
    memcpy(two + sizeof(xqc_h3_section_dyn) - 1, xqc_h3_section_dyn,
           sizeof(xqc_h3_section_dyn));
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, two, sizeof(two),
                              32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel, sizeof(ici_ack_cancel));
    CU_ASSERT(h3s->h3r->completed_header_count == 1);
    xqc_h3_section_teardown(&ctx);

    /*
     * the callback of stream 0, which the insertion unblocks, closes the
     * request of stream 4, blocked on the same entry: while the blocked
     * streams are walked, stream 4 is cancelled, and not unblocked
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    ctx.stream[XQC_H3_SECTION_REQUEST_2]->stream_send_offset = 1;
    for (int i = XQC_H3_SECTION_REQUEST; i <= XQC_H3_SECTION_REQUEST_2; i++) {
        ret = xqc_h3_section_feed(&ctx, i, xqc_h3_section_dyn,
                                  sizeof(xqc_h3_section_dyn), 32);
        xqc_h3_section_check_err(&ctx, ret, 0);
    }
    CU_ASSERT(ctx.h3c->block_stream_count == 2);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    callbacks = *h3s->h3r->request_if;
    callbacks.h3_request_read_notify = xqc_h3_cancel_on_headers;
    h3s->h3r->request_if = &callbacks;
    h3s->h3r->user_data = ctx.h3s[XQC_H3_SECTION_REQUEST_2]->h3r;
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel_4, sizeof(ici_ack_cancel_4));
    CU_ASSERT(h3s->h3r->completed_header_count == 1);
    CU_ASSERT(ctx.h3s[XQC_H3_SECTION_REQUEST_2]->h3r->completed_header_count
              == 0);
    CU_ASSERT(ctx.h3c->block_stream_count == 0);
    xqc_h3_section_teardown(&ctx);

    /*
     * a malformed message (RFC 9114 Section 4.1.2), here an uppercase name:
     * its stream is reset and its reading abandoned, after the field
     * section was acknowledged
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    CU_ASSERT(xqc_h3_cancel_insert(&ctx, "X-one") == XQC_OK);
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->stream->stream_err == H3_MESSAGE_ERROR);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel, sizeof(ici_ack_cancel));
    xqc_h3_section_teardown(&ctx);

    /* the same message on a blocked stream, rejected once resumed */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    CU_ASSERT(xqc_h3_cancel_insert(&ctx, "X-one") == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->stream->stream_err == H3_MESSAGE_ERROR);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel, sizeof(ici_ack_cancel));
    CU_ASSERT(ctx.h3c->block_stream_count == 0);
    xqc_h3_section_teardown(&ctx);

    /*
     * the peer's GOAWAY covers the blocked stream, which stops reading it,
     * once even if told twice: no acknowledgment once the entry is inserted
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    ctx.h3c->flags |= XQC_H3_CONN_FLAG_GOAWAY_RECVD;
    ctx.h3c->goaway_stream_id = 0;
    for (int i = 0; i < 2; i++) {
        CU_ASSERT(h3_stream_callbacks.stream_read_notify(
                      ctx.stream[XQC_H3_SECTION_REQUEST], h3s)
                  == XQC_OK);
    }
    xqc_h3_section_check_dec(&ctx, cancel_ici, 1);
    CU_ASSERT(ctx.h3c->block_stream_count == 0);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, cancel_ici, sizeof(cancel_ici));
    CU_ASSERT(h3s->h3r->completed_header_count == 0);
    xqc_h3_section_teardown(&ctx);

    /*
     * at a server, a request stream that the peer resets before any byte
     * gave it a type
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    stream = xqc_create_stream_with_conn(ctx.conn, XQC_UNDEFINE_STREAM_ID,
                                         XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL && stream->stream_id == 8);
    h3s = xqc_h3_stream_create(ctx.h3c, stream, XQC_H3_STREAM_TYPE_UNKNOWN,
                               NULL);
    CU_ASSERT_FATAL(h3s != NULL);
    ctx.conn->conn_type = XQC_CONN_TYPE_SERVER;
    stream->stream_state_recv = XQC_RECV_STREAM_ST_RESET_RECVD;
    CU_ASSERT(h3_stream_callbacks.stream_read_notify(stream, h3s) == XQC_OK);
    ctx.conn->conn_type = XQC_CONN_TYPE_CLIENT;
    xqc_h3_section_check_dec(&ctx, cancel_8, sizeof(cancel_8));
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);
    xqc_h3_section_teardown(&ctx);

    /*
     * the transport stream closed while the stream was blocked, with all
     * its bytes: once resumed, the stream blocks again on the prefix of its
     * trailer section, and the application, told of the body, closes the
     * request. The cancelled stream is not resumed any more: it is
     * destroyed at once.
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, body_trailer,
                              sizeof(body_trailer), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    callbacks = *h3s->h3r->request_if;
    callbacks.h3_request_read_notify = xqc_h3_cancel_on_body;
    callbacks.h3_request_close_notify = xqc_h3_cancel_closed;
    h3s->h3r->request_if = &callbacks;
    closed = 0;
    h3s->h3r->user_data = &closed;
    h3s->flags |= XQC_HTTP3_STREAM_FLAG_READ_EOF;
    CU_ASSERT(h3_stream_callbacks.stream_close_notify(
                  ctx.stream[XQC_H3_SECTION_REQUEST], h3s)
              == XQC_OK);
    CU_ASSERT_FATAL(h3s->stream == NULL);
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, 0);
    xqc_h3_section_check_dec(&ctx, ici_ack_cancel, sizeof(ici_ack_cancel));
    CU_ASSERT(closed == 1);
    CU_ASSERT(xqc_list_empty(&ctx.h3c->block_stream_head));
    CU_ASSERT(ctx.h3c->block_stream_count == 0);
    CU_ASSERT(ctx.h3c->total_blocked_buf_size == 0);
    if (closed == 1) {
        ctx.h3s[XQC_H3_SECTION_REQUEST] = NULL;
    }
    xqc_h3_section_teardown(&ctx);
}

/*
 * No Stream Cancellation when the stream's end was processed, when our
 * decoder has no dynamic table (RFC 9204 Section 2.2.2.2 allows to omit
 * it), when the client did not send its request, or a second time.
 */
void
xqc_test_h3_qpack_stream_cancel_omitted(void)
{
    static const unsigned char static_cut[] = {0x01, 0x03, 0x00, 0x00};
    static const unsigned char ici_ack[] = {0x01, 0x80};
    static const unsigned char cancel[] = {0x40};
    unsigned char              buf[sizeof(xqc_h3_section_dyn)];
    xqc_h3_request_callbacks_t callbacks;
    xqc_h3_section_ctx_t       ctx;
    xqc_h3_stream_t           *h3s;
    xqc_int_t                  ret;

    /* a field section and the end of the stream, then a close */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    memcpy(buf, xqc_h3_section_dyn, sizeof(buf));
    ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf), XQC_TRUE);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->h3r->fin_flag);
    CU_ASSERT(xqc_h3_stream_close(h3s) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, ici_ack, sizeof(ici_ack));
    xqc_h3_section_teardown(&ctx);

    /*
     * the same, blocked on the prefix, the rest buffered with the end of the
     * stream: once resumed, the application closes the request from the
     * callback of its header section, the last bytes of the stream
     */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, xqc_h3_section_dyn,
                              sizeof(xqc_h3_section_dyn) - 1, 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->flags & XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED);
    CU_ASSERT(xqc_h3_cancel_buffer(&ctx, xqc_h3_section_dyn + 4, 1) == XQC_OK);
    callbacks = *h3s->h3r->request_if;
    callbacks.h3_request_read_notify = xqc_h3_cancel_on_headers;
    h3s->h3r->request_if = &callbacks;
    CU_ASSERT(xqc_h3_section_insert(&ctx) == XQC_OK);
    ret = xqc_h3_conn_process_blocked_stream(ctx.h3c);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(h3s->h3r->fin_flag);
    CU_ASSERT(h3s->h3r->completed_header_count == 1);
    xqc_h3_section_check_dec(&ctx, ici_ack, sizeof(ici_ack));
    xqc_h3_section_teardown(&ctx);

    /* no dynamic table */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    ctx.h3c->local_h3_conn_settings.qpack_dec_max_table_capacity = 0;
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, static_cut,
                              sizeof(static_cut), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(xqc_h3_cancel_reset(&ctx) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, NULL, 0);
    xqc_h3_section_teardown(&ctx);

    /* the client closes a request it did not send */
    CU_ASSERT_FATAL(xqc_h3_section_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    CU_ASSERT(xqc_h3_stream_close(h3s) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, NULL, 0);
    xqc_h3_section_teardown(&ctx);

    /* reset, then closed: one Stream Cancellation */
    CU_ASSERT_FATAL(xqc_h3_cancel_setup(&ctx) == XQC_OK);
    h3s = ctx.h3s[XQC_H3_SECTION_REQUEST];
    ret = xqc_h3_section_feed(&ctx, XQC_H3_SECTION_REQUEST, static_cut,
                              sizeof(static_cut), 32);
    xqc_h3_section_check_err(&ctx, ret, 0);
    CU_ASSERT(xqc_h3_cancel_reset(&ctx) == XQC_OK);
    CU_ASSERT(xqc_h3_stream_close(h3s) == XQC_OK);
    xqc_h3_section_check_dec(&ctx, cancel, sizeof(cancel));
    xqc_h3_section_teardown(&ctx);
}

static xqc_usec_t xqc_h3_test_duplicate_now;


static xqc_usec_t
xqc_h3_test_duplicate_timestamp(void)
{
    return xqc_h3_test_duplicate_now;
}


/*
 * A peer QPACK encoder-stream Duplicate may be syntactically valid while
 * exceeding one second's bounded work budget. It must close the H3 connection
 * with H3_EXCESSIVE_LOAD instead of the generic encoder-stream H3_FRAME_ERROR.
 */
void
xqc_test_h3_qpack_duplicate_uses_excessive_load()
{
    unsigned char name[100];
    xqc_connection_t *conn = test_engine_connect();
    xqc_h3_conn_t *h3c;
    xqc_stream_t *qdec_stream;
    xqc_stream_t *qenc_stream;
    xqc_h3_stream_t *qdec_h3s;
    xqc_h3_stream_t *qenc_h3s;
    xqc_var_buf_t *enc_ins;
    xqc_timestamp_pt saved_timestamp;
    xqc_int_t ret;

    CU_ASSERT_FATAL(conn != NULL);
    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    CU_ASSERT_FATAL(conn->alpn != NULL);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);
    conn->conn_state = XQC_CONN_STATE_ESTABED;
    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 16;

    xqc_h3_engine_set_max_dtable_capacity(conn->engine, 512);
    h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    /* The decoder's Insert Count Increment needs its outbound stream. */
    qdec_stream = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                               XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT_FATAL(qdec_stream != NULL);
    qdec_h3s = xqc_h3_stream_create(h3c, qdec_stream,
                                     XQC_H3_STREAM_TYPE_QPACK_DECODER, NULL);
    CU_ASSERT_FATAL(qdec_h3s != NULL);
    h3c->qdec_stream = qdec_h3s;

    qenc_stream = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                               XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT_FATAL(qenc_stream != NULL);
    qenc_h3s = xqc_h3_stream_create(h3c, qenc_stream,
                                     XQC_H3_STREAM_TYPE_QPACK_ENCODER, NULL);
    CU_ASSERT_FATAL(qenc_h3s != NULL);
    qenc_h3s->flags |= XQC_HTTP3_STREAM_FLAG_TYPE_IDENTIFIED;

    enc_ins = xqc_var_buf_create(256);
    CU_ASSERT_FATAL(enc_ins != NULL);
    xqc_h3_test_duplicate_now = 1000000;
    saved_timestamp = xqc_monotonic_timestamp;
    xqc_monotonic_timestamp = xqc_h3_test_duplicate_timestamp;
    memset(name, 'a', sizeof(name));
    CU_ASSERT(xqc_ins_write_set_dtable_cap(enc_ins, 512) == XQC_OK);
    CU_ASSERT(xqc_ins_write_insert_literal_name(enc_ins, name, sizeof(name),
                                                NULL, 0) == XQC_OK);
    ret = xqc_h3_stream_process_in(qenc_h3s, enc_ins->data, enc_ins->data_len,
                                   XQC_FALSE);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_qpack_get_dec_insert_count(h3c->qpack) == 1);

    for (int i = 0; i < 15; i++) {
        xqc_var_buf_clear(enc_ins);
        CU_ASSERT(xqc_ins_write_dup(enc_ins, 0) == XQC_OK);
        ret = xqc_h3_stream_process_in(qenc_h3s, enc_ins->data, enc_ins->data_len,
                                       XQC_FALSE);
        CU_ASSERT(ret == XQC_OK);
    }
    CU_ASSERT(xqc_qpack_get_dec_insert_count(h3c->qpack) == 16);

    xqc_var_buf_clear(enc_ins);
    CU_ASSERT(xqc_ins_write_dup(enc_ins, 0) == XQC_OK);
    ret = xqc_h3_stream_process_in(qenc_h3s, enc_ins->data, enc_ins->data_len,
                                   XQC_FALSE);
    CU_ASSERT(ret == -XQC_QPACK_DYNAMIC_TABLE_EXCESSIVE_LOAD);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_EXCESSIVE_LOAD);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == 0x107);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(xqc_qpack_get_dec_insert_count(h3c->qpack) == 16);

    xqc_var_buf_free(enc_ins);
    qenc_stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(qenc_h3s);
    xqc_destroy_stream(qenc_stream);
    qdec_stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(qdec_h3s);
    xqc_destroy_stream(qdec_stream);
    xqc_h3_conn_destroy(h3c);

    xqc_monotonic_timestamp = saved_timestamp;
    xqc_h3_engine_set_max_dtable_capacity(conn->engine,
                                          XQC_QPACK_MAX_TABLE_CAPACITY);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_h3_frame_parse_error_uses_frame_error()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /*
     * Feed a HEADERS frame whose QPACK payload references static
     * table index 99 (out of range, valid is 0..98). The QPACK
     * decoder fails with -XQC_QPACK_SAVE_HEADERS_ERROR (not
     * -XQC_H3_INVALID_HEADER), so process_in must keep the wire
     * code as H3_FRAME_ERROR. This is the line 1524 "else" branch
     * the PR does NOT change - regression guard against the fix
     * accidentally widening H3_MESSAGE_ERROR to non-header errors.
     *
     *   01           HEADERS frame type
     *   04           payload length 4
     *   00           Required Insert Count 0       (QPACK prefix, 8-bit)
     *   00           S=0, Delta Base 0             (QPACK prefix, 7-bit)
     *   ff 24        Indexed Field Line, T=1 (static), 6-bit prefix
     *                with continuation: idx = 63 + 36 = 99 (out of range)
     */
    const unsigned char malformed[] = { 0x01, 0x04, 0x00, 0x00, 0xFF, 0x24 };
    unsigned char buf[sizeof(malformed)];
    xqc_memcpy(buf, malformed, sizeof(buf));

    CU_ASSERT(conn->conn_err == 0);

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
            XQC_TRUE);

    CU_ASSERT(ret < 0);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_ERROR);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) != H3_MESSAGE_ERROR);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


/*
 * Issue #612: RFC 9114 §7.2.1/§7.2.5 — DATA, HEADERS, PUSH_PROMISE on
 * the control stream MUST be rejected with H3_FRAME_UNEXPECTED.
 *
 * The frame parser does not consume payload for DATA/HEADERS (state stays
 * at PAYLOAD, never reaches END), so the rejection guard must fire before
 * the state==END dispatch.  PUSH_PROMISE payload IS consumed to END but
 * was previously swallowed by the default: branch.
 */

static xqc_h3_stream_t *
xqc_h3_ctrl_test_setup(xqc_connection_t **out_conn, xqc_h3_conn_t **out_h3c)
{
    xqc_connection_t *conn = test_engine_connect();
    if (conn == NULL) {
        return NULL;
    }

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 1024;
    conn->conn_state = XQC_CONN_STATE_ESTABED;

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    if (h3c == NULL) {
        return NULL;
    }

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
            XQC_UNDEFINE_STREAM_ID, XQC_CLI_UNI, NULL, NULL);
    if (stream == NULL) {
        return NULL;
    }

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
            XQC_H3_STREAM_TYPE_CONTROL, NULL);
    if (h3s == NULL) {
        return NULL;
    }

    *out_conn = conn;
    *out_h3c = h3c;
    return h3s;
}

static void
xqc_h3_ctrl_test_teardown(xqc_h3_stream_t *h3s, xqc_h3_conn_t *h3c,
    xqc_connection_t *conn)
{
    xqc_stream_t *stream = h3s->stream;
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

/*
 * Feed a valid SETTINGS frame so subsequent tests start from a state
 * where SETTINGS_RECVED is set.
 * SETTINGS: type=0x04, len=0x02, entry=[id=0x06(MAX_FIELD_SECTION_SIZE), val=0x00]
 */
static ssize_t
xqc_h3_ctrl_feed_settings(xqc_h3_stream_t *h3s)
{
    unsigned char settings[] = { 0x04, 0x02, 0x06, 0x00 };
    return xqc_h3_stream_process_control(h3s, settings, sizeof(settings));
}


static ssize_t
xqc_h3_ctrl_feed_setting(xqc_h3_stream_t *h3s, unsigned char identifier,
    unsigned char value)
{
    unsigned char settings[] = {
        XQC_H3_FRM_SETTINGS, 0x02, identifier, value
    };
    return xqc_h3_stream_process_control(h3s, settings, sizeof(settings));
}


#define XQC_H3_TEST_CAPTURED_SETTINGS 32

typedef struct {
    size_t                    calls;
    size_t                    count;
    xqc_h3_setting_t          settings[XQC_H3_TEST_CAPTURED_SETTINGS];
    xqc_h3_settings_result_t  result;
} xqc_h3_test_settings_capture_t;


static xqc_h3_settings_result_t
xqc_h3_test_settings_notify(xqc_h3_conn_t *h3c,
    const xqc_h3_setting_t *settings, size_t settings_count,
    void *user_data)
{
    (void)h3c;
    xqc_h3_test_settings_capture_t *capture =
        (xqc_h3_test_settings_capture_t *)user_data;
    capture->calls++;
    capture->count = settings_count;
    CU_ASSERT(settings_count <= XQC_H3_TEST_CAPTURED_SETTINGS);
    for (size_t i = 0;
         i < settings_count && i < XQC_H3_TEST_CAPTURED_SETTINGS; i++)
    {
        capture->settings[i] = settings[i];
    }
    return capture->result;
}


void
xqc_test_h3_settings_accepted()
{
    const xqc_conn_type_t roles[] = {
        XQC_CONN_TYPE_CLIENT, XQC_CONN_TYPE_SERVER
    };
    const unsigned char identifiers[] = {
        XQC_H3_SETTINGS_MAX_FIELD_SECTION_SIZE,
        0x08,
        0x21,
    };

    for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); i++) {
        for (size_t j = 0;
             j < sizeof(identifiers) / sizeof(identifiers[0]); j++)
        {
            xqc_connection_t *conn = NULL;
            xqc_h3_conn_t *h3c = NULL;
            xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
            CU_ASSERT_FATAL(h3s != NULL);

            xqc_h3_test_settings_capture_t capture = {
                .result = XQC_H3_SETTINGS_ACCEPT,
            };
            h3c->user_data = &capture;
            h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
                xqc_h3_test_settings_notify;

            conn->conn_type = roles[i];
            ssize_t processed = xqc_h3_ctrl_feed_setting(
                h3s, identifiers[j], 1);

            CU_ASSERT(processed == 4);
            CU_ASSERT(conn->conn_err == 0);
            CU_ASSERT(h3c->flags & XQC_H3_CONN_FLAG_SETTINGS_RECVED);
            CU_ASSERT(capture.calls == 1);
            CU_ASSERT(capture.count == (identifiers[j] == 0x08 ? 1 : 0));
            if (capture.count == 1) {
                CU_ASSERT(capture.settings[0].identifier == 0x08);
                CU_ASSERT(capture.settings[0].value == 1);
            }
            if (identifiers[j]
                == XQC_H3_SETTINGS_MAX_FIELD_SECTION_SIZE)
            {
                CU_ASSERT(h3c->peer_h3_conn_settings.max_field_section_size
                          == 1);
            }

            xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
        }
    }
}


void
xqc_test_h3_registered_settings(void)
{
    xqc_h3_conn_settings_t settings = {0};
    /* Default-only SETTINGS keeps the original three entries and order. */
    {
        xqc_list_head_t buffers;
        xqc_init_list_head(&buffers);
        CU_ASSERT(xqc_h3_frm_write_settings(&buffers, &settings, 0) == XQC_OK);
        CU_ASSERT_FATAL(!xqc_list_empty(&buffers));
        xqc_list_buf_t *item = xqc_list_entry(buffers.next,
            xqc_list_buf_t, list_head);
        const unsigned char expected[] = {4, 6, 6, 0, 1, 0, 7, 0};
        CU_ASSERT_FATAL(item->buf->data_len == sizeof(expected));
        CU_ASSERT(memcmp(item->buf->data, expected, sizeof(expected)) == 0);
        CU_ASSERT(settings.extern_settings_count == 0);
        xqc_list_buf_list_free(&buffers);
    }

    uint64_t value = 7;
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&settings, 0x08, value)
              == XQC_OK);
    value = 9;
    CU_ASSERT(settings.extern_settings[0].value == 7);
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&settings, 0x08, value)
              == XQC_OK);
    CU_ASSERT(settings.extern_settings_count == 1);
    uint64_t max_varint = XQC_VINT_MAX;
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&settings, max_varint, max_varint)
              == XQC_OK);
    CU_ASSERT(settings.extern_settings_count == 2);

    xqc_h3_conn_settings_t inherited = settings;
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&inherited, 0x08, 11) == XQC_OK);
    CU_ASSERT(inherited.extern_settings[0].value == 11);
    CU_ASSERT(settings.extern_settings[0].value == 9);

    xqc_list_head_t buffers;
    xqc_init_list_head(&buffers);
    CU_ASSERT(xqc_h3_frm_write_settings(&buffers, &settings, 0) == XQC_OK);
    CU_ASSERT_FATAL(!xqc_list_empty(&buffers));
    xqc_list_buf_t *item = xqc_list_entry(buffers.next,
        xqc_list_buf_t, list_head);
    /* RFC 9114 Section 7.2.4: each identifier appears once in SETTINGS. */
    unsigned char prefix[] = {4, 24, 6, 0, 1, 0, 7, 0, 0x08, 9};
    CU_ASSERT_FATAL(item->buf->data_len == sizeof(prefix) + 16);
    CU_ASSERT(memcmp(item->buf->data, prefix, sizeof(prefix)) == 0);
    for (size_t i = sizeof(prefix); i < item->buf->data_len; i++) {
        CU_ASSERT(item->buf->data[i] == 0xff);
    }
    CU_ASSERT(item->list_head.next == &buffers);
    xqc_list_buf_list_free(&buffers);
}


void
xqc_test_h3_registered_settings_errors(void)
{
    xqc_h3_conn_settings_t local = {
        .max_field_section_size = 17,
        .qpack_dec_max_table_capacity = 64,
        .qpack_blocked_streams = 3,
    };
    CU_ASSERT(xqc_h3_conn_settings_add_extern(NULL, 0x21, 1) == -XQC_EPARAM);
    for (uint64_t id = 0; id <= 7; id++) {
        CU_ASSERT(xqc_h3_conn_settings_add_extern(&local, id, 1)
              == -XQC_EPARAM);
    }
    CU_ASSERT(local.max_field_section_size == 17);
    CU_ASSERT(local.qpack_dec_max_table_capacity == 64);
    CU_ASSERT(local.qpack_blocked_streams == 3);
    uint64_t overflow = XQC_VINT_MAX + 1;
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&local, overflow, 1)
              == -XQC_EPARAM);
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&local, 0x21, overflow)
              == -XQC_EPARAM);
    CU_ASSERT(local.extern_settings_count == 0);
    for (size_t i = 0; i < XQC_H3_MAX_EXTERN_SETTINGS; i++) {
        CU_ASSERT(xqc_h3_conn_settings_add_extern(&local, 0x100 + i, i)
              == XQC_OK);
    }
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&local, 0x100, 99) == XQC_OK);
    CU_ASSERT(local.extern_settings[0].value == 99);
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&local, 0x200, 1) == -XQC_EPARAM);
    CU_ASSERT(local.extern_settings_count == XQC_H3_MAX_EXTERN_SETTINGS);

    xqc_h3_conn_settings_t invalid = {0};
    invalid.extern_settings_count = XQC_H3_MAX_EXTERN_SETTINGS + 1;
    xqc_list_head_t buffers;
    xqc_init_list_head(&buffers);
    CU_ASSERT(xqc_h3_frm_write_settings(&buffers, &invalid, 0)
              == -XQC_EPARAM);
    CU_ASSERT(xqc_list_empty(&buffers));
    invalid.extern_settings_count = 2;
    invalid.extern_settings[0].identifier = 0x08;
    invalid.extern_settings[1].identifier = 0x08;
    CU_ASSERT(xqc_h3_frm_write_settings(&buffers, &invalid, 0)
              == -XQC_EPARAM);
    CU_ASSERT(xqc_list_empty(&buffers));

    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&h3c->local_h3_conn_settings,
              0x08, 1) == XQC_OK);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_CAN_SEND_1RTT;
    CU_ASSERT(xqc_h3_stream_send_setting(h3s, &h3c->local_h3_conn_settings, 0)
              == XQC_OK);
    CU_ASSERT(h3c->flags & XQC_H3_CONN_FLAG_SETTINGS_QUEUED);
    CU_ASSERT(!xqc_list_empty(&h3s->send_buf));
    CU_ASSERT(xqc_h3_stream_send_setting(h3s,
              &h3c->local_h3_conn_settings, 0) == -XQC_ESTATE);
    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


typedef struct {
    char             message[XQC_MAX_LOG_LEN];
    size_t           calls;
    xqc_log_level_t  level;
} xqc_h3_test_validation_log_t;


static void
xqc_h3_test_validation_log(xqc_log_level_t level, const void *buf,
    size_t size, void *user_data)
{
    xqc_h3_test_validation_log_t *capture = user_data;
    size = xqc_min(size, sizeof(capture->message) - 1);
    memcpy(capture->message, buf, size);
    capture->message[size] = '\0';
    capture->level = level;
    capture->calls++;
}


static void
xqc_h3_test_validate_local_settings(const xqc_h3_conn_settings_t *settings,
    const char *error)
{
    xqc_h3_test_validation_log_t capture;
    memset(&capture, 0, sizeof(capture));
    xqc_log_callbacks_t callbacks = {
        .xqc_log_write_err = xqc_h3_test_validation_log,
    };
    xqc_log_t log = {
        .log_level = XQC_LOG_ERROR,
        .log_callbacks = &callbacks,
        .user_data = &capture,
    };
    xqc_h3_conn_settings_t before;
    if (settings != NULL) {
        memcpy(&before, settings, sizeof(before));
    }

    xqc_int_t expected = error == NULL ? XQC_OK : -XQC_EPARAM;
    CU_ASSERT(xqc_h3_conn_settings_validate(settings, &log) == expected);
    CU_ASSERT(xqc_h3_conn_settings_validate(settings, NULL) == expected);
    if (settings != NULL) {
        CU_ASSERT(memcmp(&before, settings, sizeof(before)) == 0);
    }
#ifndef XQC_DISABLE_LOG
    if (error != NULL) {
        CU_ASSERT(capture.calls == 1);
        CU_ASSERT(capture.level == XQC_LOG_ERROR);
        CU_ASSERT_PTR_NOT_NULL(strstr(capture.message,
            "|invalid local HTTP/3 settings|"));
        CU_ASSERT_PTR_NOT_NULL(strstr(capture.message, error));

    } else {
        CU_ASSERT(capture.calls == 0);
    }
#endif
}


void
xqc_test_h3_settings_validation_log(void)
{
    xqc_h3_conn_settings_t settings = {0};
    xqc_h3_test_validate_local_settings(&settings, NULL);

    uint64_t max_varint = XQC_VINT_MAX;
    settings.max_field_section_size = max_varint;
    settings.qpack_dec_max_table_capacity = max_varint;
    settings.qpack_blocked_streams = max_varint;
    CU_ASSERT(xqc_h3_conn_settings_add_extern(&settings, max_varint, max_varint)
              == XQC_OK);
    xqc_h3_test_validate_local_settings(&settings, NULL);
}


void
xqc_test_h3_settings_validation_log_errors(void)
{
    xqc_h3_test_validate_local_settings(NULL, "|reason:null_settings|");

    xqc_h3_conn_settings_t settings = {0};
    settings.extern_settings_count = XQC_H3_MAX_EXTERN_SETTINGS + 1;
    xqc_h3_test_validate_local_settings(&settings,
        "|reason:count_exceeds_limit|count:17|limit:16|");
    settings.extern_settings_count = 0;

    uint64_t overflow = XQC_VINT_MAX + 1;
    settings.max_field_section_size = overflow;
    xqc_h3_test_validate_local_settings(&settings,
        "|field:max_field_section_size|value:4611686018427387904|");
    settings.max_field_section_size = 0;
    settings.qpack_dec_max_table_capacity = overflow;
    xqc_h3_test_validate_local_settings(&settings,
        "|field:qpack_dec_max_table_capacity|value:4611686018427387904|");
    settings.qpack_dec_max_table_capacity = 0;
    settings.qpack_blocked_streams = overflow;
    xqc_h3_test_validate_local_settings(&settings,
        "|field:qpack_blocked_streams|value:4611686018427387904|");
    settings.qpack_blocked_streams = 0;

    settings.extern_settings_count = 1;
    settings.extern_settings[0].identifier = overflow;
    settings.extern_settings[0].value = 11;
    xqc_h3_test_validate_local_settings(&settings,
        "|reason:invalid_identifier|index:0|"
        "identifier:4611686018427387904|value:11|");
    for (uint64_t id = 0; id <= 7; id++) {
        char context[128];
        snprintf(context, sizeof(context),
            "|reason:invalid_identifier|index:0|identifier:%llu|value:11|",
            (unsigned long long)id);
        settings.extern_settings[0].identifier = id;
        xqc_h3_test_validate_local_settings(&settings, context);
    }
    settings.extern_settings[0].identifier = 0x08;
    settings.extern_settings[0].value = overflow;
    xqc_h3_test_validate_local_settings(&settings,
        "|reason:value_out_of_range|field:extern_settings|index:0|"
        "identifier:8|value:4611686018427387904|");

    settings.extern_settings[0].value = 1;
    settings.extern_settings[1] = settings.extern_settings[0];
    settings.extern_settings[1].value = 2;
    settings.extern_settings_count = 2;
    xqc_h3_test_validate_local_settings(&settings,
        "|reason:duplicate_identifier|index:1|previous_index:0|"
        "identifier:8|value:2|");
}


/*
 * The write notification of an h3 stream fails when its transport stream
 * is gone, and the error line prints the negative int it returns as such.
 */
void
xqc_test_h3_stream_send_buf_error_log(void)
{
    int                             ret;
    xqc_log_t                      *h3s_log;
    xqc_stream_t                   *stream;
    xqc_engine_t                   *engine;
    const xqc_cid_t                *cid;
    xqc_h3_request_t               *h3r;
    xqc_h3_stream_t                *h3s;
    xqc_conn_settings_t             settings;
    xqc_conn_ssl_config_t           conn_ssl;
    xqc_h3_test_validation_log_t    capture;
    xqc_log_callbacks_t             callbacks = {
        .xqc_log_write_err = xqc_h3_test_validation_log,
    };
    xqc_log_t                       log = {
        .log_level = XQC_LOG_ERROR,
        .log_callbacks = &callbacks,
        .user_data = &capture,
    };

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&conn_ssl, 0, sizeof(conn_ssl));
    cid = xqc_h3_connect(engine, &settings, NULL, 0, "", 0, &conn_ssl,
                         NULL, 0, NULL);
    CU_ASSERT_FATAL(cid != NULL);
    h3r = xqc_h3_request_create(engine, cid, NULL, NULL);
    CU_ASSERT_FATAL(h3r != NULL);
    h3s = h3r->h3_stream;

    memset(&capture, 0, sizeof(capture));
    h3s_log = h3s->log;
    h3s->log = &log;
    stream = h3s->stream;
    h3s->stream = NULL;

    ret = h3_stream_callbacks.stream_write_notify(stream, h3s);

    h3s->stream = stream;
    h3s->log = h3s_log;
    CU_ASSERT(ret == -XQC_ESTATE);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(capture.calls == 2);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.message, "|send buf error|-612|"));
#endif

    xqc_engine_destroy(engine);
}


/*
 * Fill the stack below the caller with non-zero bytes, so that a formatter
 * called next finds them, not a zero left there by chance, if it reads its
 * buffer past what it wrote.
 */
static void xqc_h3_test_dirty_stack(void) __attribute__((noinline));

static void
xqc_h3_test_dirty_stack(void)
{
    volatile unsigned char  stack[XQC_MAX_LOG_LEN * 4];
    size_t                  i;

    for (i = 0; i < sizeof(stack); i++) {
        stack[i] = 'X';
    }
}


static void
xqc_h3_test_frame_created_log(xqc_h3_test_validation_log_t *capture,
    xqc_http_header_t *headers, size_t count)
{
    xqc_http_headers_t   list = {0};
    xqc_h3_stream_t      h3s = {0};
    xqc_log_callbacks_t  callbacks = {
        .xqc_log_write_err = xqc_h3_test_validation_log,
    };
    xqc_log_t            log = {
        .log_level = XQC_LOG_DEBUG,
        .log_event = 1,
        .qlog_importance = EVENT_IMPORTANCE_SELECTED,
        .log_callbacks = &callbacks,
        .user_data = capture,
    };

    list.headers = headers;
    list.count = count;
    h3s.stream_id = 4;
    memset(capture, 0, sizeof(*capture));

    xqc_h3_test_dirty_stack();
    xqc_log_HTTP_FRAME_CREATED_callback(&log, "xqc_test", &h3s,
                                        XQC_H3_FRM_HEADERS, &list);
}


void
xqc_test_h3_frame_created_log_headers(void)
{
    xqc_http_header_t             headers[2];
    xqc_h3_test_validation_log_t  capture;

    memset(headers, 0, sizeof(headers));
    headers[0].name.iov_base = ":method";
    headers[0].name.iov_len = 7;
    headers[0].value.iov_base = "GET";
    headers[0].value.iov_len = 3;
    headers[1].name.iov_base = "x-empty";
    headers[1].name.iov_len = 7;

    xqc_h3_test_frame_created_log(&capture, headers, 2);

    CU_ASSERT(capture.calls == 1);
    CU_ASSERT_STRING_EQUAL(capture.message,
                           "|xqc_test|stream_id:4|type:1|"
                           "{name::method} {value:GET}|{name:x-empty}|");
}


void
xqc_test_h3_frame_created_log_no_headers(void)
{
    xqc_h3_test_validation_log_t  capture;

    xqc_h3_test_frame_created_log(&capture, NULL, 0);

    CU_ASSERT(capture.calls == 1);
    CU_ASSERT_STRING_EQUAL(capture.message, "|xqc_test|stream_id:4|type:1|");
}


void
xqc_test_h3_frame_created_log_truncated(void)
{
    char                          values[8][255];
    char                          expected[XQC_MAX_LOG_LEN * 2];
    xqc_http_header_t             headers[8];
    xqc_h3_test_validation_log_t  capture;
    size_t                        i, len;

    memset(headers, 0, sizeof(headers));
    len = 0;
    memcpy(expected, "|xqc_test|stream_id:4|type:1|", 29);
    len += 29;
    for (i = 0; i < 8; i++) {
        memset(values[i], 'a' + i, sizeof(values[i]));
        headers[i].name.iov_base = "x";
        headers[i].name.iov_len = 1;
        headers[i].value.iov_base = values[i];
        headers[i].value.iov_len = sizeof(values[i]);
        memcpy(expected + len, "{name:x} {value:", 16);
        len += 16;
        memcpy(expected + len, values[i], sizeof(values[i]));
        len += sizeof(values[i]);
        memcpy(expected + len, "}|", 2);
        len += 2;
    }
    expected[len] = '\0';

    /* the headers take more than a log line: it is cut at its limit */
    expected[XQC_MAX_LOG_LEN - 1] = '\0';

    xqc_h3_test_frame_created_log(&capture, headers, 8);

    CU_ASSERT(capture.calls == 1);
    CU_ASSERT_STRING_EQUAL(capture.message, expected);
}


/*
 * Parse the len bytes of value with xqc_parse_http_priority() from a heap
 * copy that ends with them, with no NUL after them.
 */
static xqc_int_t
xqc_h3_test_parse_priority(const char *value, size_t len,
    xqc_h3_priority_t *prio)
{
    uint8_t *buf = xqc_malloc(len > 0 ? len : 1);
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(buf);
    memcpy(buf, value, len);
    ret = xqc_parse_http_priority(prio, buf, len);
    xqc_free(buf);
    return ret;
}


static void
xqc_h3_test_priority_equal(const xqc_h3_priority_t *a,
    const xqc_h3_priority_t *b)
{
    CU_ASSERT_EQUAL(a->urgency, b->urgency);
    CU_ASSERT_EQUAL(a->incremental, b->incremental);
    CU_ASSERT_EQUAL(a->schedule, b->schedule);
    CU_ASSERT_EQUAL(a->reinject, b->reinject);
    CU_ASSERT_EQUAL(a->fec, b->fec);
    CU_ASSERT_EQUAL(a->fastpath, b->fastpath);
}


/* RFC 9218 Section 4: the Priority field value is the len bytes given */
void
xqc_test_h3_parse_priority_bounds(void)
{
    xqc_h3_priority_t written, prio, defaults;
    uint8_t buf[64];
    size_t len;

    xqc_h3_priority_init(&defaults);

    /* a value that xqc_write_http_priority() wrote, with no NUL after it */
    xqc_h3_priority_init(&written);
    written.urgency = 5;
    written.incremental = XQC_TRUE;
    written.schedule = 1;
    written.reinject = 2;
    written.fec = XQC_FEC_NORMAL;
    written.fastpath = 1;
    len = xqc_write_http_priority(&written, buf, sizeof(buf));
    CU_ASSERT_FATAL(len > 0 && len <= sizeof(buf));
    CU_ASSERT_EQUAL(xqc_h3_test_parse_priority((const char *) buf, len,
                                               &prio), XQC_OK);
    xqc_h3_test_priority_equal(&prio, &written);

    /* the bytes after the value are not part of it */
    CU_ASSERT_EQUAL(xqc_h3_test_parse_priority("u=12", 3, &prio), XQC_OK);
    CU_ASSERT_EQUAL(prio.urgency, 1);

    CU_ASSERT_EQUAL(xqc_h3_test_parse_priority("u=4, i=?0", 6, &prio),
                    XQC_OK);
    CU_ASSERT_EQUAL(prio.urgency, 4);
    CU_ASSERT_EQUAL(prio.incremental, XQC_TRUE);

    CU_ASSERT_EQUAL(xqc_h3_test_parse_priority("f=1234", 6, &prio), XQC_OK);
    CU_ASSERT_EQUAL(prio.fec, XQC_FEC_CLOSE);

    /* an empty value keeps the defaults */
    CU_ASSERT_EQUAL(xqc_h3_test_parse_priority("", 0, &prio), XQC_OK);
    xqc_h3_test_priority_equal(&prio, &defaults);

    CU_ASSERT_EQUAL(xqc_h3_test_parse_priority("  ", 2, &prio), XQC_OK);
    xqc_h3_test_priority_equal(&prio, &defaults);
}


static void
xqc_h3_test_invalid_settings(const unsigned char *frame, size_t frame_size,
    uint64_t error)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);

    xqc_h3_test_settings_capture_t capture = {
        .result = XQC_H3_SETTINGS_ACCEPT,
    };
    h3c->user_data = &capture;
    h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
        xqc_h3_test_settings_notify;

    CU_ASSERT(xqc_h3_stream_process_control(h3s,
              (unsigned char *)frame, frame_size) == -(ssize_t)error);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == error);
    CU_ASSERT(capture.calls == 0);
    CU_ASSERT(h3c->peer_h3_conn_settings.max_field_section_size
              == XQC_H3_SETTINGS_UNSET);
    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_peer_settings_batch(void)
{
    const unsigned char truncated_id[] = { 0x04, 0x01, 0x40 };
    const unsigned char truncated_value[] = { 0x04, 0x02, 0x08, 0x40 };
    const unsigned char duplicate[] = { 0x04, 0x04, 0x08, 1, 0x08, 2 };
    const unsigned char reserved_tail[] = { 0x04, 0x04, 0x06, 1, 0x02, 0 };
    /* RFC 9114 Section 7.1: missing fields are frame errors. */
    xqc_h3_test_invalid_settings(truncated_id, sizeof(truncated_id),
                                 H3_FRAME_ERROR);
    xqc_h3_test_invalid_settings(truncated_value, sizeof(truncated_value),
                                 H3_FRAME_ERROR);
    xqc_h3_test_invalid_settings(duplicate, sizeof(duplicate),
                                 H3_SETTINGS_ERROR);
    xqc_h3_test_invalid_settings(reserved_tail, sizeof(reserved_tail),
                                 H3_SETTINGS_ERROR);

    const xqc_h3_settings_result_t results[] = {
        XQC_H3_SETTINGS_REJECT,
        XQC_H3_SETTINGS_INTERNAL_ERROR,
    };
    const uint64_t errors[] = { H3_SETTINGS_ERROR, H3_INTERNAL_ERROR };
    const unsigned char custom[] = { 0x04, 0x02, 0x08, 1 };
    for (size_t i = 0; i < sizeof(results) / sizeof(results[0]); i++) {
        xqc_connection_t *conn = NULL;
        xqc_h3_conn_t *h3c = NULL;
        xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
        xqc_h3_test_settings_capture_t capture = { .result = results[i] };
        h3c->user_data = &capture;
        h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
            xqc_h3_test_settings_notify;

        CU_ASSERT(xqc_h3_stream_process_control(h3s,
                  (unsigned char *)custom, sizeof(custom))
                  == -(xqc_int_t)errors[i]);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == errors[i]);
        CU_ASSERT(capture.calls == 1);
        CU_ASSERT(capture.count == 1);
        xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
    }

    /* A core SETTINGS failure must happen before extension notification. */
    {
        xqc_connection_t *conn = NULL;
        xqc_h3_conn_t *h3c = NULL;
        xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
        xqc_h3_test_settings_capture_t capture = {
            .result = XQC_H3_SETTINGS_ACCEPT,
        };
        h3c->user_data = &capture;
        h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
            xqc_h3_test_settings_notify;

        const unsigned char core_failure[] = {
            XQC_H3_FRM_SETTINGS, 0x04, 0x08, 1,
            XQC_H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY, 0,
        };
        CU_ASSERT(xqc_h3_stream_process_control(h3s,
                  (unsigned char *)core_failure, sizeof(core_failure))
                  == -H3_INTERNAL_ERROR);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_INTERNAL_ERROR);
        CU_ASSERT(capture.calls == 0);
        CU_ASSERT((h3c->flags & XQC_H3_CONN_FLAG_SETTINGS_RECVED) == 0);
        xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
    }

    unsigned char many[2 + 2 * 17] = { XQC_H3_FRM_SETTINGS, 2 * 17 };
    for (size_t i = 0; i < 17; i++) {
        many[2 + 2 * i] = 0x08 + i;
        many[3 + 2 * i] = i;
    }

    const unsigned char empty[] = { XQC_H3_FRM_SETTINGS, 0 };
    const unsigned char *valid_frames[] = { empty, many };
    const size_t valid_sizes[] = { sizeof(empty), sizeof(many) };
    const size_t expected_counts[] = { 0, 17 };
    for (size_t i = 0; i < sizeof(valid_frames) / sizeof(valid_frames[0]); i++) {
        xqc_connection_t *conn = NULL;
        xqc_h3_conn_t *h3c = NULL;
        xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
        xqc_h3_test_settings_capture_t capture = {
            .result = XQC_H3_SETTINGS_ACCEPT,
        };
        h3c->user_data = &capture;
        h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
            xqc_h3_test_settings_notify;

        CU_ASSERT(xqc_h3_stream_process_control(h3s,
                  (unsigned char *)valid_frames[i], valid_sizes[i])
                  == (ssize_t)valid_sizes[i]);
        CU_ASSERT(conn->conn_err == 0);
        CU_ASSERT(capture.calls == 1);
        CU_ASSERT(capture.count == expected_counts[i]);
        CU_ASSERT(h3c->peer_h3_conn_settings.extern_settings_count == 0);
        xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
    }

    const uint64_t webtransport_ids[] = {
        0x08, 0x33, 0x2c7cf000, 0x2b61, 0x2b64, 0x2b65,
    };
    xqc_h3_conn_settings_t webtransport = default_local_h3_conn_settings;
    for (size_t i = 0;
         i < sizeof(webtransport_ids) / sizeof(webtransport_ids[0]); i++)
    {
        CU_ASSERT(xqc_h3_conn_settings_add_extern(&webtransport,
                  webtransport_ids[i], 1) == XQC_OK);
    }
    CU_ASSERT(webtransport.extern_settings_count
              == sizeof(webtransport_ids) / sizeof(webtransport_ids[0]));
    size_t payload_len = 0;
    for (size_t i = 0; i < webtransport.extern_settings_count; i++) {
        payload_len += xqc_put_varint_len(webtransport_ids[i]);
        payload_len += xqc_put_varint_len(1);
    }
    unsigned char frame[64];
    unsigned char *frame_pos = frame;
    frame_pos = xqc_put_varint(frame_pos, XQC_H3_FRM_SETTINGS);
    frame_pos = xqc_put_varint(frame_pos, payload_len);
    for (size_t i = 0; i < webtransport.extern_settings_count; i++) {
        frame_pos = xqc_put_varint(frame_pos, webtransport_ids[i]);
        frame_pos = xqc_put_varint(frame_pos, 1);
    }
    size_t frame_len = frame_pos - frame;
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
    xqc_h3_test_settings_capture_t capture = {
        .result = XQC_H3_SETTINGS_ACCEPT,
    };
    h3c->user_data = &capture;
    h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
        xqc_h3_test_settings_notify;
    ssize_t processed = xqc_h3_stream_process_control(h3s, frame, frame_len);
    CU_ASSERT(processed >= 0);
    CU_ASSERT(processed == (ssize_t)frame_len);
    CU_ASSERT(capture.calls == 1);
    CU_ASSERT(capture.count
              == sizeof(webtransport_ids) / sizeof(webtransport_ids[0]));
    for (size_t i = 0; i < capture.count; i++) {
        CU_ASSERT(capture.settings[i].identifier == webtransport_ids[i]);
        CU_ASSERT(capture.settings[i].value == 1);
    }
    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_settings_frame_boundaries(void)
{
    const uint64_t structured[] = {
        XQC_H3_FRM_CANCEL_PUSH, XQC_H3_FRM_GOAWAY,
        XQC_H3_FRM_MAX_PUSH_ID, XQC_H3_FRM_PUSH_PROMISE,
        XQC_H3_EXT_FRM_BIDI_STREAM_TYPE,
    };
    /* RFC 9114 Section 7.1: zero length cannot supply a required varint. */
    for (size_t i = 0; i < sizeof(structured) / sizeof(structured[0]); i++) {
        unsigned char frame[16];
        unsigned char *end = xqc_put_varint(frame, structured[i]);
        end = xqc_put_varint(end, 0);
        xqc_h3_frame_pctx_t pctx = {0};
        CU_ASSERT(xqc_h3_frm_parse(frame, end - frame, &pctx, NULL)
                  == -XQC_H3_DECODE_ERROR);
        CU_ASSERT(pctx.state != XQC_H3_FRM_STATE_END);
        xqc_h3_frm_reset_pctx(&pctx);
    }

    const unsigned char empty[][2] = {
        { XQC_H3_FRM_SETTINGS, 0 }, { XQC_H3_FRM_DATA, 0 },
        { XQC_H3_FRM_HEADERS, 0 }, { 0x21, 0 },
    };
    for (size_t i = 0; i < sizeof(empty) / sizeof(empty[0]); i++) {
        xqc_h3_frame_pctx_t pctx = {0};
        CU_ASSERT(xqc_h3_frm_parse(empty[i], 1, &pctx, NULL) == 1);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_LEN);
        CU_ASSERT(xqc_h3_frm_parse(empty[i] + 1, 1, &pctx, NULL) == 1);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_END);
        xqc_h3_frm_reset_pctx(&pctx);
    }

    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
    xqc_h3_test_settings_capture_t capture = {
        .result = XQC_H3_SETTINGS_ACCEPT,
    };
    h3c->user_data = &capture;
    h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
        xqc_h3_test_settings_notify;
    unsigned char mixed[] = {
        XQC_H3_FRM_SETTINGS, 10,
        0x33, 1, XQC_H3_SETTINGS_MAX_FIELD_SECTION_SIZE, 9,
        0x21, 0, 0x08, 1, 0x09, 2,
    };
    for (size_t i = 0; i < sizeof(mixed); i++) {
        CU_ASSERT(xqc_h3_stream_process_control(h3s, mixed + i, 1) == 1);
        CU_ASSERT(capture.calls == (i + 1 == sizeof(mixed) ? 1 : 0));
    }
    CU_ASSERT(capture.count == 3);
    CU_ASSERT(capture.settings[0].identifier == 0x33);
    CU_ASSERT(capture.settings[1].identifier == 0x08);
    CU_ASSERT(capture.settings[2].identifier == 0x09);
    CU_ASSERT(capture.settings[2].value == 2);
    CU_ASSERT(h3c->peer_h3_conn_settings.max_field_section_size == 9);
#ifndef XQC_ONLY_CLIENT_LIB
    CU_ASSERT_STRING_EQUAL(h3c->h3_settings_params, "6:9");
#endif
    /* RFC 9114 Section 7.2.4: a second SETTINGS is a frame-type error. */
    CU_ASSERT(xqc_h3_stream_process_control(h3s, mixed, sizeof(mixed))
              == -H3_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT(capture.calls == 1);
    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


static void
xqc_h3_test_fragmented_settings(xqc_bool_t invalid_tail)
{
    /* RFC 9000 Section 16 permits the two-byte payload-length encoding. */
    unsigned char frame[] = {
        XQC_H3_FRM_SETTINGS, 0x40, 0x10,
        XQC_H3_SETTINGS_MAX_FIELD_SECTION_SIZE, 9,
        0x80, 0x00, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0x08, 1,
    };
    const size_t header_size = 3;
    const xqc_conn_type_t roles[] = {
        XQC_CONN_TYPE_CLIENT, XQC_CONN_TYPE_SERVER
    };
    if (invalid_tail) {
        /* RFC 9114 Section 7.1: complete payload, incomplete final value. */
        frame[sizeof(frame) - 1] = 0x40;
    }

    for (size_t role = 0; role < sizeof(roles) / sizeof(roles[0]); role++) {
        for (size_t chunk = 1; chunk < sizeof(frame); chunk++) {
            xqc_connection_t *conn = NULL;
            xqc_h3_conn_t *h3c = NULL;
            xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
            CU_ASSERT_PTR_NOT_NULL_FATAL(h3s);
            conn->conn_type = roles[role];
            xqc_h3_test_settings_capture_t capture = {
                .result = XQC_H3_SETTINGS_ACCEPT,
            };
            h3c->user_data = &capture;
            h3c->h3_conn_callbacks.h3_conn_peer_extern_settings_notify =
                xqc_h3_test_settings_notify;

            for (size_t offset = 0; offset < sizeof(frame); offset += chunk) {
                size_t len = xqc_min(chunk, sizeof(frame) - offset);
                ssize_t ret = xqc_h3_stream_process_control(h3s,
                    frame + offset, len);
                if (offset + len == sizeof(frame)) {
                    CU_ASSERT(ret == (invalid_tail
                        ? -H3_FRAME_ERROR : (ssize_t)len));
                    break;
                }

                CU_ASSERT(ret == (ssize_t)len);
                CU_ASSERT(conn->conn_err == 0);
                CU_ASSERT(capture.calls == 0);
                CU_ASSERT(!(h3c->flags & XQC_H3_CONN_FLAG_SETTINGS_RECVED));
                CU_ASSERT(h3c->peer_h3_conn_settings.max_field_section_size
                          == XQC_H3_SETTINGS_UNSET);
                if (offset + len > header_size) {
                    xqc_var_buf_t *buffer = h3s->pctx.frame_pctx.frame
                        .frame_payload.settings.setting;
                    CU_ASSERT_PTR_NOT_NULL_FATAL(buffer);
                    CU_ASSERT(buffer->data_len == offset + len - header_size);
                    CU_ASSERT(buffer->consumed_len == 0);
                }
            }

            CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);
            if (invalid_tail) {
                CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_ERROR);
                CU_ASSERT(capture.calls == 0);
                CU_ASSERT(!(h3c->flags & XQC_H3_CONN_FLAG_SETTINGS_RECVED));
                CU_ASSERT(h3c->peer_h3_conn_settings.max_field_section_size
                          == XQC_H3_SETTINGS_UNSET);

            } else {
                CU_ASSERT(conn->conn_err == 0);
                CU_ASSERT(h3c->flags & XQC_H3_CONN_FLAG_SETTINGS_RECVED);
                CU_ASSERT(capture.calls == 1);
                CU_ASSERT(capture.count == 2);
                CU_ASSERT(capture.settings[0].identifier == 0xffff);
                CU_ASSERT(capture.settings[0].value
                          == XQC_VINT_MAX);
                CU_ASSERT(capture.settings[1].identifier == 0x08);
                CU_ASSERT(capture.settings[1].value == 1);
                CU_ASSERT(h3c->peer_h3_conn_settings.max_field_section_size
                          == 9);
            }
            xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
        }
    }
}


void
xqc_test_h3_settings_fragmented(void)
{
    xqc_h3_test_fragmented_settings(XQC_FALSE);
}


void
xqc_test_h3_settings_fragmented_errors(void)
{
    xqc_h3_test_fragmented_settings(XQC_TRUE);
}


void
xqc_test_h3_reserved_h2_settings_rejected()
{
    const xqc_conn_type_t roles[] = {
        XQC_CONN_TYPE_CLIENT, XQC_CONN_TYPE_SERVER
    };
    const unsigned char identifiers[] = {
        XQC_H3_SETTINGS_H2_ENABLE_PUSH,
        XQC_H3_SETTINGS_H2_MAX_CONCURRENT_STREAMS,
        XQC_H3_SETTINGS_H2_INITIAL_WINDOW_SIZE,
        XQC_H3_SETTINGS_H2_MAX_FRAME_SIZE,
    };

    for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); i++) {
        for (size_t j = 0;
             j < sizeof(identifiers) / sizeof(identifiers[0]); j++)
        {
            xqc_connection_t *conn = NULL;
            xqc_h3_conn_t *h3c = NULL;
            xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
            CU_ASSERT_FATAL(h3s != NULL);

            conn->conn_type = roles[i];
            ssize_t processed = xqc_h3_ctrl_feed_setting(
                h3s, identifiers[j], 0);

            CU_ASSERT(processed == -H3_SETTINGS_ERROR);
            CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err)
                      == H3_SETTINGS_ERROR);
            CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_ERROR);

            xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
        }
    }
}


static ssize_t
xqc_h3_ctrl_feed_max_push_id(xqc_h3_stream_t *h3s, unsigned char push_id)
{
    unsigned char frame[] = { XQC_H3_FRM_MAX_PUSH_ID, 0x01, push_id };
    return xqc_h3_stream_process_control(h3s, frame, sizeof(frame));
}


static ssize_t
xqc_h3_ctrl_feed_cancel_push(xqc_h3_stream_t *h3s, unsigned char push_id)
{
    unsigned char frame[] = { XQC_H3_FRM_CANCEL_PUSH, 0x01, push_id };
    return xqc_h3_stream_process_control(h3s, frame, sizeof(frame));
}


static ssize_t
xqc_h3_ctrl_feed_goaway(xqc_h3_stream_t *h3s, unsigned char identifier)
{
    unsigned char frame[] = { XQC_H3_FRM_GOAWAY, 0x01, identifier };
    return xqc_h3_stream_process_control(h3s, frame, sizeof(frame));
}


void
xqc_test_h3_goaway_id_valid()
{
    const xqc_conn_type_t roles[] = {
        XQC_CONN_TYPE_CLIENT, XQC_CONN_TYPE_SERVER
    };

    for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); i++) {
        xqc_connection_t *conn = NULL;
        xqc_h3_conn_t *h3c = NULL;
        xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
        CU_ASSERT_FATAL(h3s != NULL);

        conn->conn_type = roles[i];
        CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);

        /* RFC 9114 Section 5.2 permits equal and decreasing IDs. */
        CU_ASSERT(xqc_h3_ctrl_feed_goaway(h3s, 8) == 3);
        CU_ASSERT(xqc_h3_ctrl_feed_goaway(h3s, 4) == 3);
        CU_ASSERT(xqc_h3_ctrl_feed_goaway(h3s, 4) == 3);
        CU_ASSERT(h3c->goaway_stream_id == 4);
        CU_ASSERT(conn->conn_err == 0);
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

        xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
    }
}


void
xqc_test_h3_goaway_id_increase_rejected()
{
    const xqc_conn_type_t roles[] = {
        XQC_CONN_TYPE_CLIENT, XQC_CONN_TYPE_SERVER
    };

    for (size_t i = 0; i < sizeof(roles) / sizeof(roles[0]); i++) {
        xqc_connection_t *conn = NULL;
        xqc_h3_conn_t *h3c = NULL;
        xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
        CU_ASSERT_FATAL(h3s != NULL);

        conn->conn_type = roles[i];
        CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);
        CU_ASSERT_FATAL(xqc_h3_ctrl_feed_goaway(h3s, 4) == 3);

        /* A later larger ID is an H3_ID_ERROR and cannot replace the cutoff. */
        CU_ASSERT(xqc_h3_ctrl_feed_goaway(h3s, 8)
                  == -XQC_H3_INVALID_GOAWAY_ID);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_ID_ERROR);
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
        CU_ASSERT(h3c->goaway_stream_id == 4);
        CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

        xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
    }
}


void
xqc_test_h3_reserved_control_frame_accepted()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);

    /*
     * RFC 9114 Section 9: the CANCEL_PUSH rejection must remain narrow;
     * an unknown reserved control frame is ignored.
     */
    unsigned char reserved[] = { 0x21, 0x01, 0x00 };
    CU_ASSERT(xqc_h3_stream_process_control(h3s, reserved,
              sizeof(reserved)) == sizeof(reserved));
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_h2_reserved_frames_rejected()
{
    const unsigned char frame_types[] = {
        XQC_H3_FRM_RESERVED_PRIORITY,
        XQC_H3_FRM_RESERVED_PING,
        XQC_H3_FRM_RESERVED_WINDOW_UPDATE,
        XQC_H3_FRM_RESERVED_CONTINUATION,
    };

    for (size_t i = 0; i < sizeof(frame_types); ++i) {
        unsigned char frame[] = { frame_types[i], 0x00 };
        xqc_h3_frame_pctx_t pctx = {0};
        xqc_h3_frm_reset_pctx(&pctx);
        CU_ASSERT(xqc_h3_frm_parse(frame, sizeof(frame), &pctx, NULL)
                  == -XQC_H3_RESERVED_FRAME_UNEXPECTED);
        CU_ASSERT(pctx.frame.type == frame_types[i]);
        CU_ASSERT(pctx.state == XQC_H3_FRM_STATE_LEN);

        xqc_connection_t *conn = NULL;
        xqc_h3_conn_t *h3c = NULL;
        xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
        CU_ASSERT_FATAL(h3s != NULL);
        CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);

        CU_ASSERT(xqc_h3_stream_process_control(h3s, frame, sizeof(frame))
                  == -XQC_H3_RESERVED_FRAME_UNEXPECTED);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
        CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);
        xqc_h3_ctrl_test_teardown(h3s, h3c, conn);

        conn = NULL;
        h3c = NULL;
        h3s = xqc_h3_msgerr_setup(&conn, &h3c);
        CU_ASSERT_FATAL(h3s != NULL);
        conn->conn_type = XQC_CONN_TYPE_SERVER;

        CU_ASSERT(xqc_h3_stream_process_in(h3s, frame, sizeof(frame),
                  XQC_FALSE) == -XQC_H3_EPROC_REQUEST);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
        CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);
        xqc_h3_msgerr_teardown(h3s, h3c, conn);
    }

    CU_ASSERT(xqc_h3_frm_is_h2_reserved(0x21) == XQC_FALSE);
}


void
xqc_test_h3_cancel_push_rejected()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    CU_ASSERT_FATAL(conn->conn_type == XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);

    /*
     * RFC 9114 Sections 4.6 and 7.2.3: XQUIC has no production path that
     * sends MAX_PUSH_ID, so even push ID zero exceeds the unset maximum.
     */
    CU_ASSERT(xqc_h3_ctrl_feed_cancel_push(h3s, 0)
              == -XQC_H3_INVALID_CANCEL_PUSH_ID);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_ID_ERROR);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);

    conn = NULL;
    h3c = NULL;
    h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_max_push_id(h3s, 5) == 3);

    /*
     * XQUIC never sends PUSH_PROMISE in production. A cancellation from the
     * client is therefore for an unmentioned push ID, even when the ID is
     * within the received MAX_PUSH_ID range.
     */
    CU_ASSERT(xqc_h3_ctrl_feed_cancel_push(h3s, 0)
              == -XQC_H3_INVALID_CANCEL_PUSH_ID);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_ID_ERROR);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_max_push_id_valid()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);

    /*
     * RFC 9114 Section 7.2.7: a server accepts MAX_PUSH_ID from a client,
     * including the first value zero, later increases, and equal values.
     */
    CU_ASSERT(xqc_h3_ctrl_feed_max_push_id(h3s, 0) == 3);
    CU_ASSERT(h3c->max_stream_id_recvd == 0);
    CU_ASSERT(xqc_h3_ctrl_feed_max_push_id(h3s, 5) == 3);
    CU_ASSERT(h3c->max_stream_id_recvd == 5);
    CU_ASSERT(xqc_h3_ctrl_feed_max_push_id(h3s, 5) == 3);
    CU_ASSERT(h3c->max_stream_id_recvd == 5);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_max_push_id_errors()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    CU_ASSERT_FATAL(conn->conn_type == XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);

    /* A client cannot receive MAX_PUSH_ID from a server. */
    CU_ASSERT(xqc_h3_ctrl_feed_max_push_id(h3s, 1)
              == -XQC_H3_INVALID_MAX_PUSH_ID);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3c->max_stream_id_recvd == 0);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);

    conn = NULL;
    h3c = NULL;
    h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_settings(h3s) > 0);
    CU_ASSERT_FATAL(xqc_h3_ctrl_feed_max_push_id(h3s, 5) == 3);

    /* A decreasing value is H3_ID_ERROR and cannot replace the maximum. */
    CU_ASSERT(xqc_h3_ctrl_feed_max_push_id(h3s, 4)
              == -XQC_H3_INVALID_MAX_PUSH_ID);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_ID_ERROR);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3c->max_stream_id_recvd == 5);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}


/* Case 1: DATA frame (with payload) rejected on control stream */
static void
xqc_test_h3_ctrl_reject_data(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /* DATA frame: type=0x00, len=0x03, payload="abc" */
    unsigned char data_frame[] = { 0x00, 0x03, 0x61, 0x62, 0x63 };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, data_frame,
            sizeof(data_frame));

    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/* Case 2: zero-length DATA frame rejected on control stream */
static void
xqc_test_h3_ctrl_reject_zero_len_data(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /* DATA frame: type=0x00, len=0x00 (zero-length) */
    unsigned char zero_data[] = { 0x00, 0x00 };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, zero_data,
            sizeof(zero_data));

    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/* Case 3: HEADERS frame rejected on control stream */
static void
xqc_test_h3_ctrl_reject_headers(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /* HEADERS frame: type=0x01, len=0x02, payload=0x00 0x00 */
    unsigned char headers_frame[] = { 0x01, 0x02, 0x00, 0x00 };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, headers_frame,
            sizeof(headers_frame));

    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/* Case 4: PUSH_PROMISE frame rejected on control stream (RFC 9114 §7.2.5) */
static void
xqc_test_h3_ctrl_reject_push_promise(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /* PUSH_PROMISE: type=0x05, len=0x02, push_id=0x00, field_section=0x00 */
    unsigned char push_promise[] = { 0x05, 0x02, 0x00, 0x00 };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, push_promise,
            sizeof(push_promise));

    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/*
 * Case 5: DATA without SETTINGS_RECVED — the illegal-frame guard takes
 * precedence over the SETTINGS-first guard.
 */
static void
xqc_test_h3_ctrl_reject_data_before_settings(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /* Do NOT feed SETTINGS — SETTINGS_RECVED flag stays unset */
    unsigned char data_frame[] = { 0x00, 0x02, 0xAA, 0xBB };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, data_frame,
            sizeof(data_frame));

    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/*
 * Case 6: GOAWAY || DATA in one buffer — GOAWAY side effects land first,
 * then DATA is still rejected.
 */
static void
xqc_test_h3_ctrl_goaway_then_data(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /*
     * GOAWAY: type=0x07, len=0x01, stream_id=0x04
     * DATA:   type=0x00, len=0x01, payload=0xFF
     */
    unsigned char buf[] = { 0x07, 0x01, 0x04, 0x00, 0x01, 0xFF };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, buf, sizeof(buf));

    /* GOAWAY side effects must have landed */
    CU_ASSERT((h3c->flags & XQC_H3_CONN_FLAG_GOAWAY_RECVD) != 0);
    CU_ASSERT(h3c->goaway_stream_id == 4);

    /* DATA must be rejected */
    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/*
 * Case 7: partial feed — type byte in first call, length in second.
 * Verifies multi-call parse continuity still rejects correctly.
 */
static void
xqc_test_h3_ctrl_reject_partial_feed(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /* Feed only the type byte of a DATA frame */
    unsigned char type_byte[] = { 0x00 };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, type_byte,
            sizeof(type_byte));
    /* Parser consumed the type byte, state is LEN, no error yet */
    CU_ASSERT(processed == 1);
    CU_ASSERT(conn->conn_err == 0);

    /* Feed the length byte — parser enters PAYLOAD and guard fires */
    unsigned char len_byte[] = { 0x02 };
    processed = xqc_h3_stream_process_control(h3s, len_byte, sizeof(len_byte));

    CU_ASSERT(processed == -XQC_H3_CONTROL_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/* Case 8: GOAWAY regression — valid GOAWAY still works after the fix */
static void
xqc_test_h3_ctrl_goaway_regression(void)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_ctrl_test_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    ssize_t ret = xqc_h3_ctrl_feed_settings(h3s);
    CU_ASSERT_FATAL(ret > 0);

    /* GOAWAY: type=0x07, len=0x01, stream_id=0x08 */
    unsigned char goaway[] = { 0x07, 0x01, 0x08 };
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    ssize_t processed = xqc_h3_stream_process_control(h3s, goaway,
            sizeof(goaway));

    CU_ASSERT(processed == (ssize_t)sizeof(goaway));
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((h3c->flags & XQC_H3_CONN_FLAG_GOAWAY_RECVD) != 0);
    CU_ASSERT(h3c->goaway_stream_id == 8);

    xqc_h3_ctrl_test_teardown(h3s, h3c, conn);
}

/* Public entry point that runs all sub-cases */
void
xqc_test_h3_control_frame_unexpected(void)
{
    xqc_test_h3_ctrl_reject_data();
    xqc_test_h3_ctrl_reject_zero_len_data();
    xqc_test_h3_ctrl_reject_headers();
    xqc_test_h3_ctrl_reject_push_promise();
    xqc_test_h3_ctrl_reject_data_before_settings();
    xqc_test_h3_ctrl_goaway_then_data();
    xqc_test_h3_ctrl_reject_partial_feed();
    xqc_test_h3_ctrl_goaway_regression();
}



/*
 * Issue #607 - RFC 9114 §6.2.1: "If the first frame of the control stream
 * is any other frame type, this MUST be treated as a connection error of
 * type H3_MISSING_SETTINGS."
 *
 * Note: DATA/HEADERS/PUSH_PROMISE are caught earlier by the §7.2.1/§7.2.5
 * guard (issue #612) with H3_FRAME_UNEXPECTED, so this test covers only
 * the frame types that reach the SETTINGS-first gate: CANCEL_PUSH, GOAWAY,
 * MAX_PUSH_ID, and reserved/grease types.
 */
static void
xqc_test_h3_missing_settings_one(uint64_t frame_type)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
            XQC_UNDEFINE_STREAM_ID, XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
            XQC_H3_STREAM_TYPE_CONTROL, NULL);
    CU_ASSERT_FATAL(h3s != NULL);

    /* ensure SETTINGS_RECVED is NOT set */
    h3c->flags &= ~XQC_H3_CONN_FLAG_SETTINGS_RECVED;
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    /*
     * A structured frame declares its required varint, but supplies only
     * the header: the type alone must trigger the SETTINGS-first rule.
     */
    unsigned char frame_buf[2];
    frame_buf[0] = (unsigned char)(frame_type & 0x3F);  /* 1-byte varint */
    frame_buf[1] = frame_type == 0x21 ? 0 : 1;

    ssize_t processed = xqc_h3_stream_process_control(h3s, frame_buf,
            sizeof(frame_buf));

    CU_ASSERT(processed == -XQC_H3_MISSING_SETTINGS);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_MISSING_SETTINGS);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_h3_missing_settings()
{
    /* CANCEL_PUSH (0x03) */
    xqc_test_h3_missing_settings_one(XQC_H3_FRM_CANCEL_PUSH);

    /* GOAWAY (0x07) */
    xqc_test_h3_missing_settings_one(XQC_H3_FRM_GOAWAY);

    /* MAX_PUSH_ID (0x0d) */
    xqc_test_h3_missing_settings_one(XQC_H3_FRM_MAX_PUSH_ID);

    /* reserved/grease type (0x21) */
    xqc_test_h3_missing_settings_one(0x21);
}


/*
 * Tests for issue #609: RFC 9114 Section 7.2.3/7.2.4/7.2.6/7.2.7
 *
 * Control-only frames (SETTINGS, CANCEL_PUSH, GOAWAY, MAX_PUSH_ID)
 * received on an HTTP/3 request stream MUST be rejected with
 * H3_FRAME_UNEXPECTED (0x0105) connection error.
 *
 * The fix adds an explicit case block in xqc_h3_stream_process_request
 * (xqc_h3_stream.c) that catches these four frame types and returns
 * -XQC_H3_REQUEST_FRAME_UNEXPECTED after setting the connection error
 * via XQC_H3_CONN_ERR.
 *
 * Each sub-case builds a fresh request-bidi h3 stream, feeds a minimal
 * frame header, and checks the result before its payload is received.
 */

static void
xqc_test_h3_request_frame_unexpected_one(uint64_t frame_type,
    xqc_bool_t expect_reject)
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /* baseline: clean connection state */
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    /*
     * Keep the declared layout valid to isolate the wrong-stream error
     * from a missing-field error. The header alone identifies the type.
     */
    unsigned char frame_buf[2];
    frame_buf[0] = (unsigned char)(frame_type & 0x3F);
    frame_buf[1] = (frame_type == XQC_H3_FRM_CANCEL_PUSH
                   || frame_type == XQC_H3_FRM_GOAWAY
                   || frame_type == XQC_H3_FRM_MAX_PUSH_ID) ? 1 : 0;

    ssize_t processed = xqc_h3_stream_process_request(h3s, frame_buf,
            sizeof(frame_buf), XQC_FALSE);

    if (expect_reject) {
        /* must return the new internal error code */
        CU_ASSERT(processed == -XQC_H3_REQUEST_FRAME_UNEXPECTED);
        /* must set the wire-level H3_FRAME_UNEXPECTED (0x0105) */
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == 0x0105);
        /* must set the error flag so CONNECTION_CLOSE is sent */
        CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    } else {
        /* must NOT return the frame-unexpected error */
        CU_ASSERT(processed != -XQC_H3_REQUEST_FRAME_UNEXPECTED);
        /* must NOT set H3_FRAME_UNEXPECTED */
        CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err)
                  != H3_FRAME_UNEXPECTED);
    }

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_request_frame_unexpected()
{
    /*
     * ===== Positive cases: control-only frames MUST be rejected =====
     *
     * RFC 9114 Section 7.2.4: SETTINGS on request stream
     * RFC 9114 Section 7.2.3: CANCEL_PUSH on request stream
     * RFC 9114 Section 7.2.6: GOAWAY on request stream
     * RFC 9114 Section 7.2.7: MAX_PUSH_ID on request stream
     */

    /* Case 1: SETTINGS (0x04) on request stream */
    xqc_test_h3_request_frame_unexpected_one(XQC_H3_FRM_SETTINGS, XQC_TRUE);
    CU_ASSERT(XQC_H3_FRM_SETTINGS == 0x04);

    /* Case 2: CANCEL_PUSH (0x03) on request stream */
    xqc_test_h3_request_frame_unexpected_one(XQC_H3_FRM_CANCEL_PUSH, XQC_TRUE);
    CU_ASSERT(XQC_H3_FRM_CANCEL_PUSH == 0x03);

    /* Case 3: GOAWAY (0x07) on request stream */
    xqc_test_h3_request_frame_unexpected_one(XQC_H3_FRM_GOAWAY, XQC_TRUE);
    CU_ASSERT(XQC_H3_FRM_GOAWAY == 0x07);

    /* Case 4: MAX_PUSH_ID (0x0D) on request stream */
    xqc_test_h3_request_frame_unexpected_one(XQC_H3_FRM_MAX_PUSH_ID, XQC_TRUE);
    CU_ASSERT(XQC_H3_FRM_MAX_PUSH_ID == 0x0D);


    /* HEADERS is valid on request streams. DATA validity depends on the
     * HTTP message sequence and is covered by dedicated tests below. */
    xqc_test_h3_request_frame_unexpected_one(XQC_H3_FRM_HEADERS, XQC_FALSE);


    /*
     * ===== Edge case: unknown frame type =====
     *
     * RFC 9114 Section 9: "Implementations MUST ignore... frames
     * having a type that is not yet defined." An unknown frame on a
     * request stream must be silently ignored, NOT rejected.
     *
     * Type 0x15 is not assigned in the H3 frame type registry.
     */

    /* Case 7: Unknown frame type (0x15) on request stream -- must be ignored */
    xqc_test_h3_request_frame_unexpected_one(0x15, XQC_FALSE);


    /*
     * ===== Wire-level error code value lock =====
     *
     * IANA HTTP/3 error code registry (RFC 9114 Section 8.1 Table 2).
     * H3_FRAME_UNEXPECTED = 0x0105 is frozen; any drift breaks interop.
     */
    CU_ASSERT(H3_FRAME_UNEXPECTED == 0x0105);

    /*
     * Internal error code lock: XQC_H3_REQUEST_FRAME_UNEXPECTED = 833
     * must be in the H3 error range (>= XQC_H3_EMALLOC = 800) for
     * XQC_H3_CONN_ERR to fire.
     */
    CU_ASSERT(XQC_H3_REQUEST_FRAME_UNEXPECTED == 835);
    CU_ASSERT(XQC_H3_REQUEST_FRAME_UNEXPECTED >= XQC_H3_EMALLOC);
}


void
xqc_test_h3_data_after_headers_accepted()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    unsigned char headers[sizeof(xqc_h3_msgerr_valid_headers)];
    xqc_memcpy(headers, xqc_h3_msgerr_valid_headers, sizeof(headers));
    unsigned char data[] = { XQC_H3_FRM_DATA, 0x01, 0x2a };

    ssize_t processed = xqc_h3_stream_process_request(h3s, headers,
            sizeof(headers), XQC_FALSE);
    CU_ASSERT(processed == (ssize_t)sizeof(headers));
    CU_ASSERT(h3s->h3r->completed_header_count == 1);

    processed = xqc_h3_stream_process_request(h3s, data, sizeof(data),
            XQC_FALSE);
    CU_ASSERT(processed == (ssize_t)sizeof(data));
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    CU_ASSERT(h3s->h3r->body_buf_count == 1);
    CU_ASSERT(!xqc_list_empty(&h3s->h3r->body_buf));

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_data_before_headers_rejected()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    /* RFC 9114 Section 4.1 requires H3_FRAME_UNEXPECTED for this sequence. */
    unsigned char data[] = { XQC_H3_FRM_DATA, 0x01, 0x2a };
    ssize_t processed = xqc_h3_stream_process_request(h3s, data,
            sizeof(data), XQC_FALSE);

    CU_ASSERT(processed == -XQC_H3_REQUEST_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->h3r->completed_header_count == 0);
    CU_ASSERT(h3s->h3r->body_buf_count == 0);
    CU_ASSERT(xqc_list_empty(&h3s->h3r->body_buf));
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);

    /*
     * A peer-created bidi stream is initially type-unknown when extensions
     * are enabled. Exercise a complete zero-length DATA frame, which the
     * unknown-type dispatcher consumes before request-stream processing.
     */
    conn = NULL;
    h3c = NULL;
    h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);
    xqc_h3_request_destroy(h3s->h3r);
    h3s->h3r = NULL;
    h3s->type = XQC_H3_STREAM_TYPE_UNKNOWN;
    h3c->flags |= XQC_H3_CONN_FLAG_EXT_ENABLED;

    unsigned char empty_data[] = { XQC_H3_FRM_DATA, 0x00 };
    processed = xqc_h3_stream_process_in(h3s, empty_data,
            sizeof(empty_data), XQC_FALSE);

    CU_ASSERT(processed == -XQC_H3_EPROC_REQUEST);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT(h3s->h3r == NULL);
    CU_ASSERT(h3s->pctx.frame_pctx.state == XQC_H3_FRM_STATE_TYPE);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_server_reserved_request_frame_accepted()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;

    /*
     * RFC 9114 Section 9 requires unknown frame types, including the
     * reserved type 0x21, to be ignored.
     */
    unsigned char reserved_frame[] = { 0x21, 0x00 };
    ssize_t processed = xqc_h3_stream_process_request(h3s, reserved_frame,
            sizeof(reserved_frame), XQC_FALSE);

    CU_ASSERT(processed == sizeof(reserved_frame));
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_server_push_promise_rejected()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;

    /*
     * RFC 9114 Section 7.2.5: a server that receives PUSH_PROMISE from a
     * client must close the connection with H3_FRAME_UNEXPECTED.
     */
    unsigned char push_promise[] = { 0x05, 0x02, 0x00, 0x00 };
    ssize_t processed = xqc_h3_stream_process_request(h3s, push_promise,
            sizeof(push_promise), XQC_FALSE);

    CU_ASSERT(processed == -XQC_H3_REQUEST_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == 0x0105);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);

    /*
     * Cover a PUSH_PROMISE as the first frame on a peer-created bidi
     * stream. The unknown-type dispatcher parses that first frame before
     * request-stream processing, so it must enforce the same rule.
     */
    conn = NULL;
    h3c = NULL;
    h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    xqc_h3_request_destroy(h3s->h3r);
    h3s->h3r = NULL;
    h3s->type = XQC_H3_STREAM_TYPE_UNKNOWN;

    processed = xqc_h3_stream_process_in(h3s, push_promise,
            sizeof(push_promise), XQC_FALSE);

    CU_ASSERT(processed == -XQC_H3_EPROC_REQUEST);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == H3_FRAME_UNEXPECTED);
    CU_ASSERT(XQC_CONN_ERR_CODE(conn->conn_err) == 0x0105);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_allowed_headers_pass()
{
    /* content-type: normal header, never forbidden */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"content-type", 12,
        (const unsigned char *)"text/html", 9) == XQC_FALSE);

    /* te with value "trailers": RFC exception, allowed */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"te", 2,
        (const unsigned char *)"trailers", 8) == XQC_FALSE);

    /* te with value "Trailers" (mixed case): QPACK sends lowercase, reject non-exact */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"te", 2,
        (const unsigned char *)"Trailers", 8) == XQC_TRUE);

    /* te with value "TRAILERS" (all caps): same reasoning */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"te", 2,
        (const unsigned char *)"TRAILERS", 8) == XQC_TRUE);

    /* connection: allowed for WebSocket-over-HTTP/3 (Connection: Upgrade) */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"connection", 10,
        (const unsigned char *)"Upgrade", 7) == XQC_FALSE);

    /* upgrade: allowed for WebSocket-over-HTTP/3 (Upgrade: websocket) */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"upgrade", 7,
        (const unsigned char *)"websocket", 9) == XQC_FALSE);

    /* host: normal header */
    CU_ASSERT(xqc_h3_hdr_is_forbidden(
        (const unsigned char *)"host", 4,
        (const unsigned char *)"example.com", 11) == XQC_FALSE);
}


/**
 * Test that blocked stream limit uses local settings, not peer's (CVE: CWE-770)
 * RFC 9204 Section 2.1.2: decoder enforces its own SETTINGS_QPACK_BLOCKED_STREAMS
 */
void
xqc_test_h3_blocked_stream_limit_uses_local()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) return;

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 1024;
    conn->conn_state = XQC_CONN_STATE_ESTABED;

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT(h3c != NULL);
    if (h3c == NULL) { xqc_engine_destroy(conn->engine); return; }

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
            XQC_UNDEFINE_STREAM_ID, XQC_CLI_BID, NULL, NULL);
    CU_ASSERT(stream != NULL);

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
            XQC_H3_STREAM_TYPE_REQUEST, NULL);
    CU_ASSERT(h3s != NULL);

    /* Set local limit to 2, peer to UINT64_MAX (simulating attacker) */
    h3c->local_h3_conn_settings.qpack_blocked_streams = 2;
    h3c->peer_h3_conn_settings.qpack_blocked_streams = XQC_H3_SETTINGS_UNSET;  /* UINT64_MAX */

    /* count == 0, local limit == 2: should succeed (count becomes 1) */
    h3c->block_stream_count = 0;
    xqc_h3_blocked_stream_t *bs1 = xqc_h3_conn_add_blocked_stream(h3c, h3s, 1);
    CU_ASSERT(bs1 != NULL);

    /* count == 1, local limit == 2: should succeed (count becomes 2) */
    xqc_h3_blocked_stream_t *bs2 = xqc_h3_conn_add_blocked_stream(h3c, h3s, 2);
    CU_ASSERT(bs2 != NULL);

    /* count == 2, local limit == 2: should be rejected (== limit) */
    xqc_h3_blocked_stream_t *bs3 = xqc_h3_conn_add_blocked_stream(h3c, h3s, 3);
    CU_ASSERT(bs3 == NULL);

    /* Verify peer setting is UINT64_MAX (would have allowed if bug present) */
    CU_ASSERT(h3c->peer_h3_conn_settings.qpack_blocked_streams == XQC_H3_SETTINGS_UNSET);

    /* the records point at h3s, and the test owns h3s and h3c */
    if (bs1 != NULL) {
        xqc_h3_conn_remove_blocked_stream(h3c, bs1);
    }
    if (bs2 != NULL) {
        xqc_h3_conn_remove_blocked_stream(h3c, bs2);
    }
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);
    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}

/*
 * Test that oversized SETTINGS frame is rejected to prevent memory exhaustion.
 * ALIBABA-2026-42073004: xqc_h3_frm_parse_settings must reject frame->len > 1024.
 */
void
xqc_test_h3_settings_frame_size_limit()
{
    xqc_h3_frame_pctx_t pctx;
    ssize_t ret;

    /* Construct a SETTINGS frame with frame->len = 8192 (> 4096 limit)
     * Type: 0x04 (SETTINGS, 1-byte varint)
     * Length: 8192 = 0x2000 (2-byte varint: 0x6000)
     * Payload: 1 byte dummy (just to trigger parsing)
     */
    unsigned char oversized_settings[] = { 0x04, 0x60, 0x00, 0x00 };

    memset(&pctx, 0, sizeof(xqc_h3_frame_pctx_t));
    ret = xqc_h3_frm_parse(oversized_settings, sizeof(oversized_settings),
                           &pctx, NULL);
    /* frame parser should return negative error for oversized SETTINGS */
    CU_ASSERT(ret < 0);

    /* Construct a normal-sized SETTINGS frame (len=4, well under 1024 limit)
     * Type: 0x04 (SETTINGS)
     * Length: 4 (1-byte varint: 0x04)
     * Payload: two varint pairs (id=0x06, value=0x00) = 2 bytes each
     */
    unsigned char normal_settings[] = { 0x04, 0x04, 0x06, 0x00, 0x01, 0x00 };

    memset(&pctx, 0, sizeof(xqc_h3_frame_pctx_t));
    ret = xqc_h3_frm_parse(normal_settings, sizeof(normal_settings),
                           &pctx, NULL);
    /* normal-sized SETTINGS frame should parse successfully */
    CU_ASSERT(ret >= 0);
    xqc_h3_frm_reset_pctx(&pctx);
}


/*
 * Issue #748 regression test.
 *
 * RFC 9114 4.2 says any request or response containing uppercase
 * characters in field names MUST be treated as malformed, and 4.1.2
 * routes malformed messages to a stream error of type H3_MESSAGE_ERROR.
 * The xquic encoder already silently lowercases on send, but the
 * receiver had no check at all -- xqc_qpack_dec_headers handed any
 * decoded header straight to the application without validating the
 * name was lowercase. This test exercises the new helper that powers
 * the receive-side guard.
 *
 * The helper is a pure byte scan, so the test drives it directly
 * with stack-allocated names rather than going through QPACK encoding.
 * Pseudo-header names (which start with ':') go through the same
 * scan: ':' is 0x3A which sits below 'A' = 0x41, so a pseudo-header
 * name like ":Method" is caught on the 'M', exactly the same path
 * as a regular field.
 */
void
xqc_test_h3_field_name_uppercase_rejection()
{
    /* all-lowercase regular field name -> accepted */
    const unsigned char ua_lc[] = "user-agent";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(ua_lc, sizeof(ua_lc) - 1)
              == XQC_FALSE);

    /* mixed case regular field name -> rejected */
    const unsigned char ua_mc[] = "User-Agent";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(ua_mc, sizeof(ua_mc) - 1)
              == XQC_TRUE);

    /* single uppercase byte -> rejected */
    const unsigned char single_u[] = "X";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(single_u, sizeof(single_u) - 1)
              == XQC_TRUE);

    /* all-uppercase -> rejected */
    const unsigned char all_u[] = "ACCEPT";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(all_u, sizeof(all_u) - 1)
              == XQC_TRUE);

    /* empty name -> accepted (the helper is name-only; empty-name
     * malformed handling lives elsewhere) */
    CU_ASSERT(xqc_qpack_field_name_has_uppercase((const unsigned char *)"", 0)
              == XQC_FALSE);

    /* lowercase pseudo-header -> accepted */
    const unsigned char pseudo_lc[] = ":method";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(pseudo_lc, sizeof(pseudo_lc) - 1)
              == XQC_FALSE);

    /* uppercase in pseudo-header -> rejected (RFC 9114 4.3 routes
     * this through "undefined pseudo-header" but the byte scan
     * catches it first) */
    const unsigned char pseudo_uc[] = ":Method";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(pseudo_uc, sizeof(pseudo_uc) - 1)
              == XQC_TRUE);

    /* boundary characters around A-Z -> not flagged */
    const unsigned char at_sign[] = "@";  /* 0x40, just below 'A' */
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(at_sign, sizeof(at_sign) - 1)
              == XQC_FALSE);
    const unsigned char open_bracket[] = "[";  /* 0x5B, just above 'Z' */
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(open_bracket,
                                                 sizeof(open_bracket) - 1)
              == XQC_FALSE);

    /* high-bit byte (0xff) -> not flagged. Such a byte is invalid in
     * an HTTP/3 field name per RFC 9110 token rules, but that is a
     * separate validation -- the helper is scoped to A-Z. */
    const unsigned char high_bit[] = { 0xff, 0x00 };
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(high_bit, 1) == XQC_FALSE);

    /* uppercase deep inside an otherwise lowercase name -> rejected.
     * Catches the off-by-one of an early-exit-only-on-first-byte loop. */
    const unsigned char trailing_uc[] = "x-forwarded-For";
    CU_ASSERT(xqc_qpack_field_name_has_uppercase(trailing_uc,
                                                 sizeof(trailing_uc) - 1)
              == XQC_TRUE);

    /*
     * Drive xqc_h3_request_on_recv_header with fake header data containing
     * an uppercase field name.  This exercises the full error propagation
     * path (helper -> H3_MESSAGE_ERROR -> -XQC_H3_EMALFORMED_HEADER)
     * without touching the sender path or requiring a real wire exchange.
     */
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    if (conn->alpn) {
        xqc_free(conn->alpn);
    }
    conn->alpn_len = strlen(XQC_ALPN_H3);
    conn->alpn = xqc_calloc(1, conn->alpn_len + 1);
    xqc_memcpy(conn->alpn, XQC_ALPN_H3, conn->alpn_len);

    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_FATAL(h3c != NULL);

    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 16;

    xqc_stream_t *stream = xqc_create_stream_with_conn(conn,
                                                       XQC_UNDEFINE_STREAM_ID,
                                                       XQC_CLI_UNI, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    xqc_h3_stream_t *h3s = xqc_h3_stream_create(h3c, stream,
                                                XQC_H3_STREAM_TYPE_CONTROL,
                                                NULL);
    CU_ASSERT_FATAL(h3s != NULL);

    xqc_h3_request_t *h3r = xqc_calloc(1, sizeof(xqc_h3_request_t));
    CU_ASSERT_FATAL(h3r != NULL);
    h3r->h3_stream  = h3s;
    h3r->request_if = &h3c->h3_request_callbacks;
    xqc_init_list_head(&h3r->body_buf);

    xqc_http_header_t fake_hdrs[1];
    fake_hdrs[0].name.iov_base  = (void *)"X-Bad-Name";
    fake_hdrs[0].name.iov_len   = 10;
    fake_hdrs[0].value.iov_base = (void *)"ok";
    fake_hdrs[0].value.iov_len  = 2;
    fake_hdrs[0].flags          = 0;

    xqc_http_headers_t *hdr = &h3r->h3_header[0];
    hdr->headers   = fake_hdrs;
    hdr->count     = 1;
    hdr->total_len = 12;
    hdr->capacity  = 1;

    h3r->completed_header_count = 0;
    h3r->read_flag      = 0;
    xqc_int_t ret = xqc_h3_request_on_recv_header(h3r);
    CU_ASSERT_EQUAL(ret, -XQC_H3_EMALFORMED_HEADER);

    /* all-lowercase header passes the check */
    fake_hdrs[0].name.iov_base = (void *)"x-good-name";
    fake_hdrs[0].name.iov_len  = 11;
    hdr->total_len = 13;
    h3r->completed_header_count = 0;
    h3r->read_flag      = 0;
    ret = xqc_h3_request_on_recv_header(h3r);
    CU_ASSERT_EQUAL(ret, XQC_OK);

    hdr->headers = NULL;
    for (size_t i = 0; i < XQC_H3_REQUEST_MAX_HEADERS_CNT; i++) {
        xqc_h3_headers_free(&h3r->h3_header[i]);
    }
    xqc_list_buf_list_free(&h3r->body_buf);
    xqc_free(h3r);

    h3s->h3r = NULL;
    stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
    xqc_h3_stream_destroy(h3s);
    xqc_destroy_stream(stream);

    xqc_h3_conn_destroy(h3c);
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9114 Sections 4.2 and 4.1.2: lowercase field names remain valid,
 * while an uppercase field name resets only the malformed request stream.
 * These QPACK literals exercise the request-stream parser and error
 * propagation instead of only testing the byte-scanning helper.
 */
void
xqc_test_h3_lowercase_field_name_stream_accepted()
{
    const unsigned char lowercase[] = {
        0x01, 0x06, 0x00, 0x00, 0x21, 0x78, 0x01, 0x76
    };
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    unsigned char buf[sizeof(lowercase)];
    xqc_memcpy(buf, lowercase, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
                                             XQC_TRUE);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_h3_stream_get_err(h3s), 0);
    CU_ASSERT_EQUAL(h3s->stream->stream_err, 0);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_uppercase_field_name_stream_rejected()
{
    const unsigned char uppercase[] = {
        0x01, 0x06, 0x00, 0x00, 0x21, 0x58, 0x01, 0x76
    };
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    unsigned char buf[sizeof(uppercase)];
    xqc_memcpy(buf, uppercase, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
                                             XQC_TRUE);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_h3_stream_get_err(h3s), H3_MESSAGE_ERROR);
    CU_ASSERT_EQUAL(h3s->stream->stream_err, H3_MESSAGE_ERROR);
    CU_ASSERT(h3s->stream->stream_state_send
              >= XQC_SEND_STREAM_ST_RESET_SENT);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


/*
 * RFC 9114 Section 4.3 requires pseudo-header fields to precede regular
 * fields. These field sections contain the same otherwise valid request
 * fields and differ only in the position of :authority relative to x: v.
 */
void
xqc_test_h3_pseudo_header_order_accepted()
{
    const unsigned char pseudo_before_regular[] = {
        0x01, 0x0a, 0x00, 0x00, 0xd1, 0xd7,
        0xc1, 0xc0, 0x21, 0x78, 0x01, 0x76
    };
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    unsigned char buf[sizeof(pseudo_before_regular)];
    xqc_memcpy(buf, pseudo_before_regular, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
                                             XQC_TRUE);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_h3_stream_get_err(h3s), 0);
    CU_ASSERT_EQUAL(h3s->stream->stream_err, 0);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    CU_ASSERT_EQUAL(h3s->h3r->completed_header_count, 1);
    CU_ASSERT(h3s->h3r->read_flag & XQC_REQ_NOTIFY_READ_HEADER);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


void
xqc_test_h3_pseudo_header_after_regular_rejected()
{
    const unsigned char pseudo_after_regular[] = {
        0x01, 0x0a, 0x00, 0x00, 0xd1, 0xd7,
        0xc1, 0x21, 0x78, 0x01, 0x76, 0xc0
    };
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    unsigned char buf[sizeof(pseudo_after_regular)];
    xqc_memcpy(buf, pseudo_after_regular, sizeof(buf));

    xqc_int_t ret = xqc_h3_stream_process_in(h3s, buf, sizeof(buf),
                                             XQC_TRUE);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_h3_stream_get_err(h3s), H3_MESSAGE_ERROR);
    CU_ASSERT_EQUAL(h3s->stream->stream_err, H3_MESSAGE_ERROR);
    CU_ASSERT(h3s->stream->stream_state_send
              >= XQC_SEND_STREAM_ST_RESET_SENT);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    CU_ASSERT_EQUAL(h3s->h3r->completed_header_count, 0);
    CU_ASSERT_EQUAL(h3s->h3r->read_flag, 0);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}


typedef struct {
    size_t          calls;
    ssize_t         nread;
    uint8_t         fin;
    unsigned char   body[4];
} xqc_h3_empty_data_test_ctx_t;


static int
xqc_h3_empty_data_read_notify(xqc_h3_request_t *h3r,
    xqc_request_notify_flag_t flag, void *user_data)
{
    xqc_h3_empty_data_test_ctx_t *ctx = user_data;

    CU_ASSERT_EQUAL(flag, XQC_REQ_NOTIFY_READ_BODY);
    ctx->calls++;
    ctx->nread = xqc_h3_request_recv_body(h3r, ctx->body,
                                        sizeof(ctx->body), &ctx->fin);
    return XQC_OK;
}


/* RFC 9114 Section 4.1: a final empty DATA frame ends the HTTP message */
void
xqc_test_h3_empty_data_fin()
{
    xqc_connection_t *conn = NULL;
    xqc_h3_conn_t *h3c = NULL;
    xqc_h3_stream_t *h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    unsigned char headers[sizeof(xqc_h3_msgerr_valid_headers)];
    xqc_memcpy(headers, xqc_h3_msgerr_valid_headers, sizeof(headers));
    CU_ASSERT_EQUAL(xqc_h3_stream_process_request(h3s, headers,
                    sizeof(headers), XQC_FALSE), sizeof(headers));
    uint8_t fin = XQC_FALSE;
    CU_ASSERT_PTR_NOT_NULL(xqc_h3_request_recv_headers(h3s->h3r, &fin));
    CU_ASSERT_EQUAL(fin, XQC_FALSE);
    CU_ASSERT_EQUAL(h3s->h3r->read_flag, XQC_REQ_NOTIFY_READ_NULL);

    xqc_h3_empty_data_test_ctx_t ctx = {0};
    h3s->h3r->user_data = &ctx;
    h3c->h3_request_callbacks.h3_request_read_notify =
        xqc_h3_empty_data_read_notify;

    unsigned char body_frame[] = {0x00, 0x04, 0x01, 0x02, 0x03, 0x04};
    CU_ASSERT_EQUAL(xqc_h3_stream_process_request(h3s, body_frame,
                    sizeof(body_frame), XQC_FALSE), sizeof(body_frame));
    CU_ASSERT_EQUAL(xqc_h3_request_on_recv_body(h3s->h3r), XQC_OK);
    CU_ASSERT_EQUAL(ctx.calls, 1);
    CU_ASSERT_EQUAL(ctx.nread, sizeof(ctx.body));
    CU_ASSERT_EQUAL(memcmp(ctx.body, body_frame + 2, sizeof(ctx.body)), 0);
    CU_ASSERT_EQUAL(ctx.fin, XQC_FALSE);
    CU_ASSERT_EQUAL(h3s->h3r->read_flag, XQC_REQ_NOTIFY_READ_NULL);
    CU_ASSERT_EQUAL(h3s->h3r->h3r_end_time, 0);

    /* final empty DATA carrying stream FIN reports application EOF */
    unsigned char empty_data_frame[] = {0x00, 0x00};
    CU_ASSERT_EQUAL(xqc_h3_stream_process_request(h3s, empty_data_frame,
                    sizeof(empty_data_frame), XQC_TRUE),
                    sizeof(empty_data_frame));
    CU_ASSERT_EQUAL(xqc_h3_request_on_recv_body(h3s->h3r), XQC_OK);
    CU_ASSERT_EQUAL(ctx.calls, 2);
    CU_ASSERT_EQUAL(ctx.nread, 0);
    CU_ASSERT_EQUAL(ctx.fin, XQC_TRUE);
    CU_ASSERT(h3s->h3r->h3r_end_time > 0);
    CU_ASSERT_EQUAL(h3s->h3r->body_recvd_final_size, sizeof(ctx.body));
    CU_ASSERT_EQUAL(h3s->h3r->body_buf_count, 0);
    CU_ASSERT(xqc_list_empty(&h3s->h3r->body_buf));
    CU_ASSERT_EQUAL(h3s->h3r->read_flag, XQC_REQ_NOTIFY_READ_NULL);

    CU_ASSERT_EQUAL(xqc_h3_request_on_recv_body(h3s->h3r), XQC_OK);
    CU_ASSERT_EQUAL(ctx.calls, 2);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);

    /* A DATA header without its payload is not a final empty DATA frame. */
    conn = NULL;
    h3c = NULL;
    h3s = xqc_h3_msgerr_setup(&conn, &h3c);
    CU_ASSERT_FATAL(h3s != NULL);

    xqc_memcpy(headers, xqc_h3_msgerr_valid_headers, sizeof(headers));
    CU_ASSERT_EQUAL(xqc_h3_stream_process_request(h3s, headers,
                    sizeof(headers), XQC_FALSE), sizeof(headers));
    fin = XQC_FALSE;
    CU_ASSERT_PTR_NOT_NULL(xqc_h3_request_recv_headers(h3s->h3r, &fin));
    CU_ASSERT_EQUAL(fin, XQC_FALSE);

    unsigned char incomplete_data_frame[] = {0x00, 0x01};
    CU_ASSERT_EQUAL(xqc_h3_stream_process_request(h3s, incomplete_data_frame,
                    sizeof(incomplete_data_frame), XQC_TRUE),
                    sizeof(incomplete_data_frame));
    CU_ASSERT_EQUAL(h3s->h3r->body_buf_count, 0);
    CU_ASSERT_EQUAL(h3s->h3r->fin_flag, XQC_FALSE);

    xqc_h3_msgerr_teardown(h3s, h3c, conn);
}

#ifdef XQC_TEST_ALLOC_WRAP

static int g_h3r_created, g_h3r_closed;

static ssize_t
xqc_test_h3r_write(const unsigned char *buf, size_t size,
                   const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                   void *user_data)
{
    return size;
}

static void
xqc_test_h3r_set_timer(xqc_msec_t wake_after, void *user_data)
{
}

static int
xqc_test_h3r_create_notify(xqc_h3_request_t *h3_request, void *user_data)
{
    g_h3r_created++;
    return 0;
}

static int
xqc_test_h3r_close_notify(xqc_h3_request_t *h3_request, void *user_data)
{
    g_h3r_closed++;
    return 0;
}

static int
xqc_test_h3r_conn_streams(xqc_connection_t *conn)
{
    int              n = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_all_streams)
    {
        n++;
    }
    return n;
}

/* an engine with an h3 client connection, whose CID is set in *cid */
static xqc_engine_t *
xqc_test_h3r_connect(const xqc_cid_t **cid)
{
    xqc_engine_t           *engine;
    xqc_h3_callbacks_t      h3_cbs;
    xqc_conn_settings_t     settings;
    xqc_conn_ssl_config_t   conn_ssl;
    xqc_engine_ssl_config_t ssl;

    xqc_engine_callback_t cb = {
        .log_callbacks = xqc_null_log_cb,
        .set_event_timer = xqc_test_h3r_set_timer,
    };
    xqc_transport_callbacks_t tcbs = {
        .write_socket = xqc_test_h3r_write,
    };

    memset(&ssl, 0, sizeof(ssl));
    ssl.ciphers = XQC_TLS_CIPHERS;
    ssl.groups = XQC_TLS_GROUPS;
    engine = xqc_engine_create(XQC_ENGINE_CLIENT, NULL, &ssl, &cb, &tcbs, NULL);
    CU_ASSERT_FATAL(engine != NULL);

    memset(&h3_cbs, 0, sizeof(h3_cbs));
    h3_cbs.h3r_cbs.h3_request_create_notify = xqc_test_h3r_create_notify;
    h3_cbs.h3r_cbs.h3_request_close_notify = xqc_test_h3r_close_notify;
    CU_ASSERT_FATAL(xqc_h3_ctx_init(engine, &h3_cbs) == XQC_OK);

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&conn_ssl, 0, sizeof(conn_ssl));
    *cid = xqc_h3_connect(engine, &settings, NULL, 0, "", 0, &conn_ssl, NULL, 0,
                          NULL);
    CU_ASSERT_FATAL(*cid != NULL);
    return engine;
}

/*
 * Each allocation that xqc_h3_request_create() makes on an h3 client
 * connection fails in turn (xqc_alloc_wrap.h). A creation that fails frees
 * what it allocated, the transport stream it created included, and notifies
 * the application of nothing: the connection is left with the streams it
 * had. The sweep ends with a run in which nothing fails and the request is
 * created on a new stream.
 */
void
xqc_test_h3_request_create_alloc_failures(void)
{
    long              n;
    int               initial, streams;
    const xqc_cid_t  *cid;
    xqc_engine_t     *engine;
    xqc_connection_t *conn;
    xqc_h3_request_t *h3r;

    engine = xqc_test_h3r_connect(&cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_FATAL(conn != NULL);

    initial = xqc_test_h3r_conn_streams(conn);
    g_h3r_created = 0;
    g_h3r_closed = 0;
    for (n = 1; n < 1000; n++) {
        streams = xqc_test_h3r_conn_streams(conn);
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        h3r = xqc_h3_request_create(engine, cid, NULL, NULL);
        xqc_test_alloc_count = -1;
        xqc_test_alloc_tracking = 0;

        if (h3r == NULL) {
            CU_ASSERT(xqc_test_alloc_failed);
            CU_ASSERT(xqc_test_h3r_conn_streams(conn) == streams);
            CU_ASSERT(xqc_test_alloc_live == 0);
            continue;
        }

        CU_ASSERT(xqc_test_h3r_conn_streams(conn) == streams + 1);
        CU_ASSERT(h3r->h3_stream->stream->user_data == h3r->h3_stream);
        if (!xqc_test_alloc_failed) {
            /* nothing failed: the request was created */
            break;
        }
    }
    CU_ASSERT(n > 1);
    CU_ASSERT(g_h3r_created == xqc_test_h3r_conn_streams(conn) - initial);
    CU_ASSERT(g_h3r_closed == 0);

    xqc_engine_destroy(engine);
    CU_ASSERT(g_h3r_closed == g_h3r_created);
}

/*
 * A request whose creation fails leaves its stream ID to the next request:
 * nothing was sent on its stream, so the peer did not see the ID (RFC 9000
 * Section 3.1), and its stream limit (Section 4.6) is not used up. Each
 * allocation that xqc_h3_request_create() makes fails in turn on a new
 * connection that allows one bidirectional stream. After a failure, the
 * next request is created on stream 0, and the limit refuses one more.
 */
void
xqc_test_h3_request_create_failure_keeps_stream_id(void)
{
    long              n;
    int               created;
    const xqc_cid_t  *cid;
    xqc_engine_t     *engine;
    xqc_connection_t *conn;
    xqc_h3_request_t *h3r;

    for (n = 1; n < 1000; n++) {
        engine = xqc_test_h3r_connect(&cid);
        conn = xqc_engine_conns_hash_find(engine, cid, 's');
        CU_ASSERT_FATAL(conn != NULL);
        conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 1;

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        h3r = xqc_h3_request_create(engine, cid, NULL, NULL);
        xqc_test_alloc_count = -1;
        created = h3r != NULL && !xqc_test_alloc_failed;

        if (h3r == NULL) {
            h3r = xqc_h3_request_create(engine, cid, NULL, NULL);
            CU_ASSERT(h3r != NULL && xqc_h3_stream_id(h3r) == 0);
            CU_ASSERT(xqc_h3_request_create(engine, cid, NULL, NULL) == NULL);
        }

        xqc_engine_destroy(engine);
        if (created) {
            /* nothing failed: the sweep is over */
            break;
        }
    }
    CU_ASSERT(n > 1 && n < 1000);
}

#endif

/* an h3 client connection, with the h3 extension if h3_ext is set */
static xqc_connection_t *
xqc_test_h3bs_connect(xqc_bool_t h3_ext, const xqc_cid_t **cid)
{
    xqc_engine_t         *engine;
    xqc_connection_t     *conn;
    xqc_conn_settings_t   settings;
    xqc_conn_ssl_config_t conn_ssl;

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    /* an h3 connection takes enable_h3_ext from its engine's config */
    engine->config->enable_h3_ext = h3_ext;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&conn_ssl, 0, sizeof(conn_ssl));
    *cid = xqc_h3_connect(engine, &settings, NULL, 0, "", 0, &conn_ssl, NULL, 0,
                          NULL);
    CU_ASSERT_FATAL(*cid != NULL);
    conn = xqc_engine_conns_hash_find(engine, *cid, 's');
    CU_ASSERT_FATAL(conn != NULL);
    return conn;
}

/*
 * A byte stream refused on a connection without the h3 extension leaves
 * its stream ID to the next stream: nothing was sent on its stream (RFC
 * 9000 Section 3.1), and the peer's stream limit (Section 4.6) is not used
 * up. On a connection that allows one bidirectional stream, the request
 * after the refused byte stream is created on stream 0, and the limit
 * refuses one more.
 */
void
xqc_test_h3_ext_bytestream_refused_keeps_stream_id(void)
{
    const xqc_cid_t  *cid;
    xqc_connection_t *conn;
    xqc_h3_request_t *h3r;

    conn = xqc_test_h3bs_connect(XQC_FALSE, &cid);
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 1;

    CU_ASSERT(xqc_h3_ext_bytestream_create(conn->engine, cid, NULL) == NULL);
    h3r = xqc_h3_request_create(conn->engine, cid, NULL, NULL);
    CU_ASSERT(h3r != NULL && xqc_h3_stream_id(h3r) == 0);
    CU_ASSERT(xqc_h3_request_create(conn->engine, cid, NULL, NULL) == NULL);

    xqc_engine_destroy(conn->engine);
}

#ifdef XQC_TEST_ALLOC_WRAP

/*
 * A byte stream whose creation fails leaves its stream ID to the next
 * stream. Each allocation that xqc_h3_ext_bytestream_create() makes fails
 * in turn, on a new connection with the h3 extension that allows one
 * bidirectional stream. After a failure, the next byte stream is created on
 * stream 0, and the limit refuses one more.
 */
void
xqc_test_h3_ext_bytestream_create_failure_keeps_stream_id(void)
{
    long                     n;
    int                      created;
    const xqc_cid_t         *cid;
    xqc_connection_t        *conn;
    xqc_h3_ext_bytestream_t *bs;

    for (n = 1; n < 1000; n++) {
        conn = xqc_test_h3bs_connect(XQC_TRUE, &cid);
        conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 1;

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        bs = xqc_h3_ext_bytestream_create(conn->engine, cid, NULL);
        xqc_test_alloc_count = -1;
        created = bs != NULL && !xqc_test_alloc_failed;

        if (bs == NULL) {
            bs = xqc_h3_ext_bytestream_create(conn->engine, cid, NULL);
            CU_ASSERT(bs != NULL && xqc_h3_ext_bytestream_id(bs) == 0);
            CU_ASSERT(xqc_h3_ext_bytestream_create(conn->engine, cid, NULL)
                      == NULL);
        }

        xqc_engine_destroy(conn->engine);
        if (created) {
            /* nothing failed: the sweep is over */
            break;
        }
    }
    CU_ASSERT(n > 1 && n < 1000);
}

#endif
