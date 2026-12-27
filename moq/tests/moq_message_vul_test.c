/*
 * Regression tests for the MoQ object decoder's peer-controlled
 * Object Payload Length handling: an advertised length must be bounded by
 * XQC_MOQ_MAX_OBJECT_LEN before a buffer is sized, and an allocator result
 * must never be used unchecked.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "moq/moq_transport/xqc_moq_message.h"
#include "moq/moq_transport/xqc_moq_session.h"
#include "moq/moq_transport/xqc_moq_stream.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_stream.h"

#define require_int(cond, msg)                                                 \
    do {                                                                       \
        if (!(cond)) {                                                         \
            printf("moq message vul test failed: %s\n", msg);                  \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

/*
 * Group ID 1, Object ID 1, an Object Payload Length varint of
 * 0x1d03030261627738, then two payload bytes.
 */
static uint8_t test_oversized_obj_body[]
    = {0x01, 0x01, 0xdd, 0x03, 0x03, 0x02, 0x61, 0x62, 0x77, 0x38, 0x7b, 0x7d};

typedef struct {
    xqc_moq_session_t session;
    xqc_stream_t      quic_stream;
    xqc_connection_t  conn;
    xqc_log_t         log;
    xqc_moq_stream_t *stream;
} test_track_stream_fixture_t;

static xqc_stream_t *
test_bound_quic_stream(void *stream)
{
    return (xqc_stream_t *)stream;
}

static void
test_track_stream_fixture_init(test_track_stream_fixture_t *fixture)
{
    memset(fixture, 0, sizeof(*fixture));
    fixture->session.transport_type = XQC_MOQ_TRANSPORT_QUIC;
    fixture->session.log = &fixture->log;
    fixture->session.quic_conn = &fixture->conn;
    xqc_init_list_head(&fixture->session.local_subscribe_list);
    xqc_init_list_head(&fixture->session.peer_subscribe_list);
    xqc_init_list_head(&fixture->session.track_list_for_pub);
    xqc_init_list_head(&fixture->session.track_list_for_sub);
    fixture->quic_stream.stream_conn = &fixture->conn;
    fixture->stream = xqc_moq_stream_create(&fixture->session);
    require_int(fixture->stream != NULL, "create track stream fixture");
    fixture->stream->trans_stream = &fixture->quic_stream;
    fixture->stream->trans_ops.quic_stream = test_bound_quic_stream;
}

static void
test_track_stream_fixture_cleanup(test_track_stream_fixture_t *fixture)
{
    xqc_moq_stream_destroy(fixture->stream);
}

/*
 * Encodes Group ID, Object ID, Object Payload Length and payload_bytes
 * trailing payload bytes, and returns the encoded length.
 */
static size_t
test_encode_obj_body(uint8_t *buf, uint64_t payload_len, size_t payload_bytes)
{
    uint8_t *p = buf;
    size_t   i;

    p = xqc_put_varint(p, 1);
    p = xqc_put_varint(p, 1);
    p = xqc_put_varint(p, payload_len);
    for (i = 0; i < payload_bytes; i++) {
        *p++ = (uint8_t)(0xa0 + i);
    }
    return (size_t)(p - buf);
}

static void
test_track_stream_obj_payload_len_rejected(void)
{
    xqc_moq_track_stream_obj_msg_t object;
    xqc_moq_decode_msg_ctx_t       ctx;
    xqc_int_t                      finish, wait_more_data, ret;
    uint8_t                        buf[32];
    size_t                         len;

    memset(&object, 0, sizeof(object));
    memset(&ctx, 0, sizeof(ctx));
    xqc_moq_msg_track_stream_obj_init_handler(&object.msg_base);
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_track_stream_obj(
        test_oversized_obj_body, sizeof(test_oversized_obj_body), 0, &ctx,
        &object.msg_base, &finish, &wait_more_data);
    require_int(ret == -XQC_ELIMIT, "oversized payload length is rejected");
    require_int(object.payload == NULL,
                "rejected payload length allocates nothing");
    require_int(finish == 0 && wait_more_data == 0,
                "rejected payload length neither finishes nor waits");
    xqc_free(object.payload);

    memset(&object, 0, sizeof(object));
    memset(&ctx, 0, sizeof(ctx));
    xqc_moq_msg_track_stream_obj_init_handler(&object.msg_base);
    len = test_encode_obj_body(buf, XQC_MOQ_MAX_OBJECT_LEN + 1, 1);
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_track_stream_obj(
        buf, len, 0, &ctx, &object.msg_base, &finish, &wait_more_data);
    require_int(ret == -XQC_ELIMIT, "object limit plus one is rejected");
    require_int(object.payload == NULL,
                "object limit plus one allocates nothing");
    xqc_free(object.payload);
}

static void
test_track_stream_obj_payload_len_rejected_on_stream(void)
{
    test_track_stream_fixture_t       fixture;
    xqc_moq_stream_header_track_msg_t header;
    uint8_t                           wire[64];
    xqc_int_t                         written, ret;

    test_track_stream_fixture_init(&fixture);
    memset(&header, 0, sizeof(header));
    xqc_moq_msg_track_header_init_handler(&header.msg_base);
    written
        = xqc_moq_msg_encode_track_header(&header.msg_base, wire, sizeof(wire));
    require_int(written > 0
                    && (size_t)written + sizeof(test_oversized_obj_body)
                           <= sizeof(wire),
                "encode track stream header with room for the object body");
    memcpy(wire + written, test_oversized_obj_body,
           sizeof(test_oversized_obj_body));
    written += (xqc_int_t)sizeof(test_oversized_obj_body);

    ret = xqc_moq_stream_process(fixture.stream, wire, (size_t)written, 0);
    require_int(ret < 0, "stream rejects an oversized object payload length");

    test_track_stream_fixture_cleanup(&fixture);
}

static void
test_track_stream_obj_payload_within_limit(void)
{
    xqc_moq_track_stream_obj_msg_t object;
    xqc_moq_decode_msg_ctx_t       ctx;
    uint8_t                        wire[64];
    uint8_t                       *p;
    xqc_int_t                      finish, wait_more_data, ret;
    size_t                         len;

    /*
     * Exactly the declared limit stays legal and its payload may still arrive
     * on later reads.
     */
    memset(&object, 0, sizeof(object));
    memset(&ctx, 0, sizeof(ctx));
    xqc_moq_msg_track_stream_obj_init_handler(&object.msg_base);
    len = test_encode_obj_body(wire, XQC_MOQ_MAX_OBJECT_LEN, 1);
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_track_stream_obj(
        wire, len, 0, &ctx, &object.msg_base, &finish, &wait_more_data);
    require_int(ret == (xqc_int_t)len && wait_more_data == 1 && finish == 0,
                "object limit exactly is accepted and waits for the payload");
    require_int(object.payload != NULL,
                "object limit exactly allocates its buffer");
    require_int(ctx.payload_processed == 1,
                "first payload byte is buffered for the later reads");
    xqc_free(object.payload);

    /*
     * A zero Object Payload Length keeps the Object Status path and must not
     * be mistaken for an over-limit length.
     */
    memset(&object, 0, sizeof(object));
    memset(&ctx, 0, sizeof(ctx));
    xqc_moq_msg_track_stream_obj_init_handler(&object.msg_base);
    p = wire;
    p = xqc_put_varint(p, 1);
    p = xqc_put_varint(p, 1);
    p = xqc_put_varint(p, 0);
    p = xqc_put_varint(p, 3);
    len = (size_t)(p - wire);
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_track_stream_obj(
        wire, len, 0, &ctx, &object.msg_base, &finish, &wait_more_data);
    require_int(ret == (xqc_int_t)len && finish == 1,
                "zero-length payload completes with the object status");
    require_int(object.payload == NULL && object.status == 3,
                "zero-length payload allocates nothing and keeps the status");
    xqc_free(object.payload);
}

#ifdef XQC_TEST_ALLOC_FAILURE
static int g_fail_realloc;

void *__real_realloc(void *ptr, size_t size);

void *
__wrap_realloc(void *ptr, size_t size)
{
    if (g_fail_realloc) {
        g_fail_realloc = 0;
        return NULL;
    }
    return __real_realloc(ptr, size);
}

static void
test_object_payload_alloc_failure(void)
{
    xqc_moq_track_stream_obj_msg_t track_object;
    xqc_moq_object_stream_msg_t    stream_object;
    xqc_moq_decode_msg_ctx_t       ctx;
    xqc_moq_decode_params_ctx_t    params_ctx;
    xqc_moq_message_parameter_t   *params;
    uint8_t                        buf[32];
    uint8_t                       *kept;
    uint8_t                       *p;
    xqc_int_t                      finish, wait_more_data, ret;
    size_t                         len;

    /*
     * A legal length whose allocation fails must be reported instead of being
     * copied through a NULL buffer.
     */
    memset(&track_object, 0, sizeof(track_object));
    memset(&ctx, 0, sizeof(ctx));
    xqc_moq_msg_track_stream_obj_init_handler(&track_object.msg_base);
    len = test_encode_obj_body(buf, 16, 1);
    g_fail_realloc = 1;
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_track_stream_obj(
        buf, len, 0, &ctx, &track_object.msg_base, &finish, &wait_more_data);
    require_int(ret == -XQC_EMALLOC && !g_fail_realloc,
                "track-stream payload allocation failure is reported");
    require_int(track_object.payload == NULL,
                "failed track-stream payload stays unassigned");
    xqc_free(track_object.payload);

    /*
     * The object-stream buffer is regrown on every read, so a failure must
     * leave the bytes already received intact rather than dropping them.
     */
    memset(&stream_object, 0, sizeof(stream_object));
    memset(&ctx, 0, sizeof(ctx));
    xqc_moq_msg_object_stream_init_handler(&stream_object.msg_base);
    kept = xqc_malloc(4);
    require_int(kept != NULL, "allocate the already-received object payload");
    memcpy(kept, "abcd", 4);
    stream_object.payload = kept;
    ctx.cur_field_idx = 6;
    ctx.payload_processed = 4;
    buf[0] = 'e';
    buf[1] = 'f';
    g_fail_realloc = 1;
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_object_stream(
        buf, 2, 0, &ctx, &stream_object.msg_base, &finish, &wait_more_data);
    require_int(ret == -XQC_EMALLOC && !g_fail_realloc,
                "object-stream payload allocation failure is reported");
    require_int(stream_object.payload == kept
                    && memcmp(stream_object.payload, "abcd", 4) == 0,
                "failed regrow keeps the bytes already received");
    xqc_free(stream_object.payload);

    params = xqc_moq_msg_alloc_params(1);
    require_int(params != NULL, "allocate the parameter array");
    memset(&params_ctx, 0, sizeof(params_ctx));
    p = buf;
    p = xqc_put_varint(p, XQC_MOQ_PARAM_ROLE);
    p = xqc_put_varint(p, 4);
    g_fail_realloc = 1;
    finish = wait_more_data = 0;
    ret = xqc_moq_msg_decode_params(buf, (size_t)(p - buf), &params_ctx, params,
                                    1, &finish, &wait_more_data);
    require_int(ret == -XQC_EMALLOC && !g_fail_realloc,
                "parameter value allocation failure is reported");
    require_int(params[0].value == NULL,
                "failed parameter value stays unassigned");
    xqc_moq_msg_free_params(params, 1);
}
#endif

int
main(void)
{
    test_track_stream_obj_payload_len_rejected();
    test_track_stream_obj_payload_len_rejected_on_stream();
    test_track_stream_obj_payload_within_limit();
#ifdef XQC_TEST_ALLOC_FAILURE
    test_object_payload_alloc_failure();
#endif
    printf("moq message vul tests passed\n");
    return 0;
}
