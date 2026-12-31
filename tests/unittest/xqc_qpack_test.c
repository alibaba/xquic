/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <arpa/inet.h>
#include "xqc_qpack_test.h"
#include "src/http3/xqc_h3_header.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/http3/xqc_h3_request.h"
#include "src/http3/qpack/xqc_qpack.h"
#include "src/http3/qpack/xqc_ins.h"
#include "src/http3/qpack/dtable/xqc_dtable.h"
#include "src/common/xqc_time.h"
#include <inttypes.h>
#include <stdlib.h>

#include "tests/unittest/xqc_common_test.h"
#include "tests/unittest/xqc_alloc_wrap.h"
#include "tests/unittest/xqc_test_prng.h"

#define XQC_TEST_ENCODER_MAX_HEADERS 128

typedef struct xqc_ins_buf_s {
    xqc_var_buf_t *enc_ins;
    xqc_var_buf_t *dec_ins;
} xqc_ins_buf_t;


xqc_var_buf_t *
xqc_qpk_test_get_ins_buf(xqc_qpack_ins_type_t type, void *user_data)
{
    xqc_ins_buf_t *ins_buf = ((xqc_ins_buf_t *)user_data);
    if (type == XQC_INS_TYPE_ENCODER) {
        return ins_buf->enc_ins;
    } else {
        return ins_buf->dec_ins;
    }
}

ssize_t 
xqc_qpk_test_write_ins(xqc_qpack_ins_type_t type, xqc_var_buf_t *buf,
    void *user_data)
{
    return buf->data_len;
}

xqc_qpack_ins_cb_t ins_cb = {
    xqc_qpk_test_get_ins_buf,
    xqc_qpk_test_write_ins
};

void
xqc_qpack_test_basic()
{
    xqc_int_t ret = XQC_OK;
    xqc_var_buf_t *efs_buf_client = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_client = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_client = xqc_var_buf_create(16384);
    xqc_ins_buf_t ins_buf_client = {enc_ins_buf_client, dec_ins_buf_client};

    xqc_var_buf_t *efs_buf_server = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_server = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_server = xqc_var_buf_create(16384);
    xqc_ins_buf_t ins_buf_server = {enc_ins_buf_server, dec_ins_buf_server};
    xqc_bool_t blocked = XQC_FALSE;

    xqc_http_header_t header_in[XQC_TEST_ENCODER_MAX_HEADERS] = {
        {
            .name   = {.iov_base = ":method", .iov_len = 7},
            .value  = {.iov_base = "POST", .iov_len = 4},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "host", .iov_len = 4},
            .value  = {.iov_base = "test.xquic.com.cn", .iov_len = 17},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "host", .iov_len = 4},
            .value  = {.iov_base = "www.xquic.com.cn", .iov_len = 17},  /* Insert With Name Reference in dtable */
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "never_idx_hdr", .iov_len = 13},
            .value  = {.iov_base = "never_idx_hdr_value", .iov_len = 19},
            .flags  = XQC_HTTP_HEADER_FLAG_NEVER_INDEX
        },
        {
            .name   = {.iov_base = "never_idx_value_hdr", .iov_len = 19},
            .value  = {.iov_base = "never_idx_value_hdr_value", .iov_len = 25},
            .flags  = XQC_HTTP_HEADER_FLAG_NEVER_INDEX_VALUE
        },
        {
            .name   = {.iov_base = "cookie", .iov_len = 6},
            .value  = {.iov_base = "this_is_a_cookie_buf_pretending_to_be_long", .iov_len = 42},  /* Insert With Name Reference in stable */
        },
        {
            .name   = {.iov_base = "cookie", .iov_len = 6},
            .value  = {.iov_base = "this_is_a_cookie_buf_pretending_to_be_long", .iov_len = 2500},  /* fake length, Insert With Name Reference in stable */
        },
        {
            .name   = {.iov_base = "cookie", .iov_len = 6},
            .value  = {.iov_base = "short_cookie", .iov_len = 12},
        },
        {
            .name   = {.iov_base = ":authority", .iov_len = 10},
            .value  = {.iov_base = "authority_value", .iov_len = 15},   /* fake length */
        },
    };
    xqc_http_headers_t hdrs_in = {
        header_in, 6, XQC_TEST_ENCODER_MAX_HEADERS
    };


    xqc_http_header_t header_in2[XQC_TEST_ENCODER_MAX_HEADERS] = {
        {
            .name   = {.iov_base = ":method", .iov_len = 7},
            .value  = {.iov_base = "POST", .iov_len = 4},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_blocked_encoder", .iov_len = 20},
            .value  = {.iov_base = "test_blocked_encoder", .iov_len = 20},  /* fake length */
            .flags  = 0
        }
    };
    xqc_http_headers_t hdrs_in2 = {
        header_in2, 2, XQC_TEST_ENCODER_MAX_HEADERS
    };


    xqc_http_headers_t hdrs_out;
    xqc_h3_headers_create_buf(&hdrs_out, XQC_TEST_ENCODER_MAX_HEADERS);

    xqc_http_headers_t hdrs_out2;
    xqc_h3_headers_create_buf(&hdrs_out2, XQC_TEST_ENCODER_MAX_HEADERS);

    ssize_t read = 0;
    size_t recvd = 0;

    /* encoder side */
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT(engine != NULL);

    xqc_qpack_t *qpk_client = xqc_qpack_create(16384, 16384, engine->log, &ins_cb, &ins_buf_client);
    CU_ASSERT(qpk_client != NULL);

    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_client, 16 * 1024);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_client, 0.25, 0.75);
    /* set encoder's blocked streams, pretending it as SETTINGS from decoder */
    ret = xqc_qpack_set_max_blocked_stream(qpk_client, 1);
    CU_ASSERT(ret == XQC_OK);
    /* set encoder's dtable cap. pretending it as SETTINGS from decoder, and set dtable cap ins generated */
    ret = xqc_qpack_set_dtable_cap(qpk_client, 16384);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_client->data_len > 0);


    /* decoder side */
    xqc_qpack_t *qpk_server = xqc_qpack_create(16384, 16384, engine->log, &ins_cb, &ins_buf_server);

    CU_ASSERT(qpk_server != NULL);
    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_server, 16 * 1024);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_server, 0.25, 0.75);
    ret = xqc_qpack_set_max_blocked_stream(qpk_server, 1);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_qpack_set_dtable_cap(qpk_server, 16384);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_server->data_len > 0);


    /* server received Set Dynamic Table Capacity from client */
    read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT(read == enc_ins_buf_client->data_len);
    xqc_var_buf_clear(enc_ins_buf_client);

    /* client received Set Dynamic Table Capacity from server */
    read = xqc_qpack_process_encoder(qpk_client, enc_ins_buf_server->data, enc_ins_buf_server->data_len);
    CU_ASSERT(read == enc_ins_buf_server->data_len);
    xqc_var_buf_clear(enc_ins_buf_server);



    /* header encode */
    ret = xqc_qpack_enc_headers(qpk_client, 0, &hdrs_in, efs_buf_client);
    CU_ASSERT(ret == XQC_OK && efs_buf_client->data_len > 0 && enc_ins_buf_client->data_len > 0);

    /* exceed max blocked stream, shall send as literal or ref, no encoder ins generated */
    size_t old_enc_len = enc_ins_buf_client->data_len;
    ret = xqc_qpack_enc_headers(qpk_client, 1, &hdrs_in2, efs_buf_server);
    CU_ASSERT(ret == XQC_OK && efs_buf_client->data_len > 0 && enc_ins_buf_client->data_len == old_enc_len);

    /* decode stream 0, shall be blocked */
    void *req_ctx = xqc_qpack_create_req_ctx(0);
    read = xqc_qpack_dec_headers(qpk_server, req_ctx, efs_buf_client->data + efs_buf_client->consumed_len, efs_buf_client->data_len - efs_buf_client->consumed_len, &hdrs_out, XQC_H3_MAX_FIELD_SECTION_SIZE, 1, &blocked);
    CU_ASSERT(read > 0 && blocked == XQC_TRUE);
    efs_buf_client->consumed_len += read;

    /* try again will do nothing */
    read = xqc_qpack_dec_headers(qpk_server, req_ctx, efs_buf_client->data + efs_buf_client->consumed_len, efs_buf_client->data_len - efs_buf_client->consumed_len, &hdrs_out, XQC_H3_MAX_FIELD_SECTION_SIZE, 1, &blocked);
    CU_ASSERT(read == 0 && blocked == XQC_TRUE);
    efs_buf_client->consumed_len += read;


    /* decode stream 1, shall not be blocked */
    xqc_bool_t blocked2 = XQC_FALSE;
    void *req_ctx2 = xqc_qpack_create_req_ctx(1);
    while (efs_buf_server->consumed_len < efs_buf_server->data_len) {
        read = xqc_qpack_dec_headers(qpk_server, req_ctx2, efs_buf_server->data + efs_buf_server->consumed_len, 1, &hdrs_out2, XQC_H3_MAX_FIELD_SECTION_SIZE, 1, &blocked);

        CU_ASSERT(read == 1);
        efs_buf_server->consumed_len += read;
    }
    CU_ASSERT(efs_buf_server->data_len == efs_buf_server->data_len && blocked2 == XQC_FALSE);
    efs_buf_server->consumed_len += read;
    xqc_qpack_destroy_req_ctx(req_ctx2);

    /* input encoder instruction into decoder */
    while (enc_ins_buf_client->consumed_len < enc_ins_buf_client->data_len) {
        read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data + enc_ins_buf_client->consumed_len, 1);
        CU_ASSERT(read == 1);
        enc_ins_buf_client->consumed_len++;
    }
    CU_ASSERT(dec_ins_buf_server->data_len > 0);
    xqc_var_buf_clear(enc_ins_buf_client);


    /* decode blocked stream, shall finish */
    blocked = XQC_FALSE;
    read = xqc_qpack_dec_headers(qpk_server, req_ctx, efs_buf_client->data + efs_buf_client->consumed_len, efs_buf_client->data_len - efs_buf_client->consumed_len, &hdrs_out, XQC_H3_MAX_FIELD_SECTION_SIZE, 1, &blocked);
    CU_ASSERT(read > 0);
    efs_buf_client->consumed_len += read;
    CU_ASSERT(blocked == XQC_FALSE && (efs_buf_client->data_len == efs_buf_client->consumed_len));
    xqc_qpack_destroy_req_ctx(req_ctx);

    /* input decoder's instruction into encoder */
    while (dec_ins_buf_server->consumed_len < dec_ins_buf_server->data_len) {
        read = xqc_qpack_process_decoder(qpk_client, dec_ins_buf_server->data + dec_ins_buf_server->consumed_len, 1);
        CU_ASSERT(read == 1);
        dec_ins_buf_server->consumed_len++;
    }

    /* encode again, can insert into dtable again */
    xqc_var_buf_clear(enc_ins_buf_client);
    xqc_var_buf_clear(efs_buf_server);
    ret = xqc_qpack_enc_headers(qpk_client, 2, &hdrs_in2, efs_buf_server);
    CU_ASSERT(ret == XQC_OK && efs_buf_server->data_len > 0 && enc_ins_buf_client->data_len > 0);


    xqc_var_buf_free(efs_buf_client);
    xqc_var_buf_free(enc_ins_buf_client);
    xqc_var_buf_free(dec_ins_buf_client);
    xqc_var_buf_free(efs_buf_server);
    xqc_var_buf_free(enc_ins_buf_server);
    xqc_var_buf_free(dec_ins_buf_server);

    xqc_h3_headers_free(&hdrs_out);
    xqc_h3_headers_free(&hdrs_out2);

    xqc_qpack_destroy(qpk_client);
    xqc_qpack_destroy(qpk_server);

    xqc_engine_destroy(engine);
}


void
xqc_qpack_test_duplicate(size_t fallback_capacity)
{
    xqc_int_t ret = XQC_OK;
    xqc_var_buf_t *efs_buf_client = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_client = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_client = xqc_var_buf_create(16384);
    xqc_ins_buf_t buf_client = {enc_ins_buf_client, dec_ins_buf_client};

    xqc_var_buf_t *efs_buf_server = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_server = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_server = xqc_var_buf_create(16384);
    xqc_ins_buf_t buf_server = {enc_ins_buf_server, dec_ins_buf_server};

    // xqc_qpack_ins_cb_t ins_cb = {xqc_on_ins_enc_cb_normal, xqc_on_ins_dec_cb_normal};

    xqc_bool_t blocked = XQC_FALSE;

    xqc_http_header_t header_in[] = {
        {
            .name   = {.iov_base = "nm_00", .iov_len = 5},
            .value  = {.iov_base = "vlu_0", .iov_len = 5},  /* 42 */
        },
        {
            .name   = {.iov_base = "name_with_20b_000000", .iov_len = 20},
            .value  = {.iov_base = "value_with_360_b_1111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111111", .iov_len = 360},     /* 412, total to 454, exceed 448, make the first entry draining */
        }
    };
    size_t header_in_cnt = sizeof(header_in) / sizeof(header_in[0]);
    xqc_http_headers_t hdrs_in = {
        header_in, header_in_cnt, XQC_TEST_ENCODER_MAX_HEADERS
    };

    xqc_http_header_t header_draining[] = {
        {
            .name   = {.iov_base = "nm_00", .iov_len = 5},
            .value  = {.iov_base = "vlu_0", .iov_len = 5},  /* draining, shall trigger duplicate */
        }
    };

    xqc_http_headers_t hdrs_out;
    xqc_h3_headers_create_buf(&hdrs_out, XQC_TEST_ENCODER_MAX_HEADERS);

    xqc_http_headers_t hdrs_out_draining;
    xqc_h3_headers_create_buf(&hdrs_out_draining, XQC_TEST_ENCODER_MAX_HEADERS);


    ssize_t read = 0;



    /* encoder side */
    xqc_engine_t *engine = test_create_engine();

    xqc_qpack_t *qpk_client = xqc_qpack_create(512, 512, engine->log, &ins_cb, &buf_client);

    CU_ASSERT(qpk_client != NULL);
    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_client, 512);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_client, 0.25, 1);
    /* set encoder's blocked streams, pretending it as SETTINGS from decoder */
    ret = xqc_qpack_set_max_blocked_stream(qpk_client, 16);
    CU_ASSERT(ret == XQC_OK);
    /* set encoder's dtable cap. pretending it as SETTINGS from decoder, and set dtable cap ins generated */
    ret = xqc_qpack_set_dtable_cap(qpk_client, 512);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_client->data_len > 0);


    /* decoder side */
    xqc_qpack_t *qpk_server = xqc_qpack_create(512, 512, engine->log, &ins_cb, &buf_server);

    CU_ASSERT(qpk_server != NULL);
    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_server, 512);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_server, 0.25, 1);
    ret = xqc_qpack_set_max_blocked_stream(qpk_server, 16);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_qpack_set_dtable_cap(qpk_server, 512);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_server->data_len > 0);

    /* server received client's set max dynamic table capacity */
    read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT(read == enc_ins_buf_client->data_len);
    xqc_var_buf_clear(enc_ins_buf_client);

    /* client received server's set max dynamic table capacity */
    read = xqc_qpack_process_encoder(qpk_client, enc_ins_buf_server->data, enc_ins_buf_server->data_len);
    CU_ASSERT(read == enc_ins_buf_server->data_len);
    xqc_var_buf_clear(enc_ins_buf_server);

    /* encode header_in, 5 insert instructions generated */
    ret = xqc_qpack_enc_headers(qpk_client, 0, &hdrs_in, efs_buf_client);
    CU_ASSERT(ret == XQC_OK && efs_buf_client->data_len > 0 && enc_ins_buf_client->data_len > 0);

    /* server received client's encoder instructions, all bytes consumed, decoder instruction generated */
    read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT(read == enc_ins_buf_client->data_len && dec_ins_buf_server->data_len > 0);
    xqc_var_buf_clear(enc_ins_buf_client);

    /* server received headers frame */
    void *req_ctx_0 = xqc_qpack_create_req_ctx(0);
    read = xqc_qpack_dec_headers(qpk_server, req_ctx_0, efs_buf_client->data + efs_buf_client->consumed_len, efs_buf_client->data_len - efs_buf_client->consumed_len, &hdrs_out, XQC_H3_MAX_FIELD_SECTION_SIZE, 1, &blocked);
    CU_ASSERT(read == efs_buf_client->data_len && hdrs_out.count == header_in_cnt);
    efs_buf_client->consumed_len += read;
    for (size_t i = 0; i < header_in_cnt && i < hdrs_out.count; i++) {
        CU_ASSERT(memcmp(header_in[i].name.iov_base, hdrs_out.headers[i].name.iov_base,
                         header_in[i].name.iov_len) == 0);
        CU_ASSERT(memcmp(header_in[i].value.iov_base, hdrs_out.headers[i].value.iov_base, 
                         header_in[i].value.iov_len) == 0);
    }
    xqc_var_buf_clear(efs_buf_client);
    // xqc_h3_headers_free(&hdrs_out);
    xqc_qpack_destroy_req_ctx(req_ctx_0);

    /* client received server's decoder instructions */
    read = xqc_qpack_process_decoder(qpk_client, dec_ins_buf_server->data, dec_ins_buf_server->data_len);
    CU_ASSERT(read == dec_ins_buf_server->data_len);
    xqc_var_buf_clear(dec_ins_buf_server);

    if (fallback_capacity) {
        /*
         * The capacity instruction fills the three-byte buffer. The two
         * acknowledged entries use 454 bytes and the duplicate needs 42.
         */
        xqc_var_buf_free(enc_ins_buf_client);
        enc_ins_buf_client = xqc_var_buf_create_with_limit(3, 3);
        CU_ASSERT_PTR_NOT_NULL_FATAL(enc_ins_buf_client);
        buf_client.enc_ins = enc_ins_buf_client;
        ret = xqc_qpack_set_dtable_cap(qpk_client, fallback_capacity);
        CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
        CU_ASSERT_EQUAL_FATAL(enc_ins_buf_client->data_len, 3);
    }

    /* encode the draining entry (RFC 9204, Section 4.3.4) */
    hdrs_in.headers = (xqc_http_header_t *)&header_draining;
    hdrs_in.count = 1;
    ret = xqc_qpack_enc_headers(qpk_client, 1, &hdrs_in, efs_buf_client);
    CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
    CU_ASSERT_FATAL(efs_buf_client->data_len > 0);
    if (fallback_capacity) {
        CU_ASSERT_EQUAL(enc_ins_buf_client->data_len, 3);
        CU_ASSERT_EQUAL(efs_buf_client->data[0] == 0, fallback_capacity == 454);
    }

    /* process the pending encoder instructions */
    read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT_EQUAL(read, enc_ins_buf_client->data_len);
    CU_ASSERT_EQUAL(xqc_qpack_get_dec_insert_count(qpk_server),
                    fallback_capacity ? 2 : 3);
    xqc_var_buf_clear(enc_ins_buf_client);


    /* decode header */
    void *req_ctx_1 = xqc_qpack_create_req_ctx(1);
    read = xqc_qpack_dec_headers(qpk_server, req_ctx_1, efs_buf_client->data + efs_buf_client->consumed_len, efs_buf_client->data_len - efs_buf_client->consumed_len, &hdrs_out_draining, XQC_H3_MAX_FIELD_SECTION_SIZE, 1,
                                 &blocked);
    CU_ASSERT_EQUAL(read, efs_buf_client->data_len);
    CU_ASSERT_FALSE(blocked);
    CU_ASSERT_EQUAL_FATAL(hdrs_out_draining.count, 1);
    efs_buf_client->consumed_len += read;
    CU_ASSERT(memcmp(header_in[0].name.iov_base, hdrs_out_draining.headers[0].name.iov_base,
                        header_in[0].name.iov_len) == 0);
    CU_ASSERT(memcmp(header_in[0].value.iov_base, hdrs_out_draining.headers[0].value.iov_base,
                        header_in[0].value.iov_len) == 0);
    // xqc_h3_headers_free(&hdrs_out_draining);
    xqc_qpack_destroy_req_ctx(req_ctx_1);


    /* client received insert count increment and section ack */
    read = xqc_qpack_process_decoder(qpk_client, dec_ins_buf_server->data, dec_ins_buf_server->data_len);
    CU_ASSERT(read == dec_ins_buf_server->data_len);
    xqc_var_buf_clear(dec_ins_buf_server);

    /* all entries acked, dtable is able to set to be 0 */
    ret = xqc_qpack_set_dtable_cap(qpk_client, 0);
    CU_ASSERT(ret == XQC_OK);


    xqc_var_buf_free(efs_buf_client);
    xqc_var_buf_free(enc_ins_buf_client);
    xqc_var_buf_free(dec_ins_buf_client);
    xqc_var_buf_free(efs_buf_server);
    xqc_var_buf_free(enc_ins_buf_server);
    xqc_var_buf_free(dec_ins_buf_server);

    xqc_h3_headers_free(&hdrs_out);
    xqc_h3_headers_free(&hdrs_out_draining);

    xqc_qpack_destroy(qpk_client);
    xqc_qpack_destroy(qpk_server);
    xqc_engine_destroy(engine);
}



const unsigned char chars[] = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
void
xqc_gen_rand_str(xqc_test_prng_t *prng, char *dst, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        /* one of the 62 characters, not the terminating NUL */
        dst[i] = chars[xqc_test_prng_next(prng) % (sizeof(chars) - 1)];
    }
}

void
xqc_qpack_test_robust()
{
    xqc_int_t ret = XQC_OK;
    xqc_var_buf_t *efs_buf_client = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_client = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_client = xqc_var_buf_create(16384);
    xqc_ins_buf_t buf_client = {enc_ins_buf_client, dec_ins_buf_client};

    xqc_var_buf_t *efs_buf_server = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_server = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_server = xqc_var_buf_create(16384);
    xqc_ins_buf_t buf_server = {enc_ins_buf_server, dec_ins_buf_server};

    xqc_bool_t blocked = XQC_FALSE;

    xqc_test_prng_t prng = {1};

    xqc_http_header_t header_in[128];
    const size_t header_in_cnt = sizeof(header_in) / sizeof(header_in[0]);
    for (size_t i = 0; i < header_in_cnt; i++) {
        xqc_http_header_t *hdr = header_in + i;
        memset(hdr, 0, sizeof(*hdr));

        size_t nlen = (xqc_test_prng_next(&prng) & 255) + 1;
        hdr->name.iov_base = calloc(1, nlen + 1);
        hdr->name.iov_len = nlen;
        xqc_gen_rand_str(&prng, hdr->name.iov_base, nlen);

        size_t vlen = (xqc_test_prng_next(&prng) & 8191) + 1;
        hdr->value.iov_base = calloc(1, vlen + 1);
        hdr->value.iov_len = vlen;
        xqc_gen_rand_str(&prng, hdr->value.iov_base, vlen);
    }


    xqc_http_headers_t hdrs_in = {
        header_in, header_in_cnt, header_in_cnt
    };


    xqc_http_headers_t hdrs_out;
    xqc_h3_headers_create_buf(&hdrs_out, header_in_cnt);

    ssize_t read = 0;
    size_t recvd = 0;


    /* encoder side */
    xqc_engine_t *engine = test_create_engine();

    xqc_qpack_t *qpk_client = xqc_qpack_create(16*1024, 16*1024, engine->log, &ins_cb, &buf_client);

    CU_ASSERT(qpk_client != NULL);
    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_client, 16*1024);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_client, 0.25, 1);
    /* set encoder's blocked streams, pretending it as SETTINGS from decoder */
    ret = xqc_qpack_set_max_blocked_stream(qpk_client, 16);
    CU_ASSERT(ret == XQC_OK);
    /* set encoder's dtable cap. pretending it as SETTINGS from decoder, and set dtable cap ins generated */
    ret = xqc_qpack_set_dtable_cap(qpk_client, 16*1024);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_client->data_len > 0);


    /* decoder side */
    xqc_qpack_t *qpk_server = xqc_qpack_create(16*1024, 16*1024, engine->log, &ins_cb, &buf_server);

    CU_ASSERT(qpk_server != NULL);
    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_server, 16*1024);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_server, 0.25, 1);
    ret = xqc_qpack_set_max_blocked_stream(qpk_server, 16);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_qpack_set_dtable_cap(qpk_server, 16*1024);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_server->data_len > 0);

    /* server received client's set max dynamic table capacity */
    read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT(read == enc_ins_buf_client->data_len);
    xqc_var_buf_clear(enc_ins_buf_client);

    /* client received server's set max dynamic table capacity */
    read = xqc_qpack_process_encoder(qpk_client, enc_ins_buf_server->data, enc_ins_buf_server->data_len);
    CU_ASSERT(read == enc_ins_buf_server->data_len);
    xqc_var_buf_clear(enc_ins_buf_server);



    /* encode header_in */
    ret = xqc_qpack_enc_headers(qpk_client, 0, &hdrs_in, efs_buf_client);
    CU_ASSERT(ret == XQC_OK && efs_buf_client->data_len > 0 && enc_ins_buf_client->data_len > 0);

    /* decoder received encoder instruction */
    ret = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT(ret == enc_ins_buf_client->data_len && dec_ins_buf_server->data_len > 0);
    xqc_var_buf_clear(enc_ins_buf_client);

    /* server decode headers */
    void *req_ctx_0 = xqc_qpack_create_req_ctx(0);
    ret = xqc_qpack_dec_headers(qpk_server, req_ctx_0, efs_buf_client->data + efs_buf_client->consumed_len, efs_buf_client->data_len - efs_buf_client->consumed_len, &hdrs_out, UINT64_MAX, 1, &blocked);
    CU_ASSERT(ret == efs_buf_client->data_len && dec_ins_buf_server->data_len > 0
              && hdrs_out.count == hdrs_in.count);
    efs_buf_client->consumed_len += read;
    if (hdrs_out.count == hdrs_in.count)
    {
        for (int i = 0; i < hdrs_in.count; i++) {
            CU_ASSERT(memcmp(header_in[i].name.iov_base, hdrs_out.headers[i].name.iov_base,
                            header_in[i].name.iov_len) == 0);
            CU_ASSERT(memcmp(header_in[i].value.iov_base, hdrs_out.headers[i].value.iov_base, 
                            header_in[i].value.iov_len) == 0);
        }
    }
    xqc_var_buf_clear(efs_buf_client);
    xqc_qpack_destroy_req_ctx(req_ctx_0);

    /* client received server's decoder instruction */
    ret = xqc_qpack_process_decoder(qpk_client, dec_ins_buf_server->data, dec_ins_buf_server->data_len);
    CU_ASSERT(ret == dec_ins_buf_server->data_len);
    xqc_var_buf_clear(dec_ins_buf_server);


    xqc_var_buf_free(efs_buf_client);
    xqc_var_buf_free(enc_ins_buf_client);
    xqc_var_buf_free(dec_ins_buf_client);
    xqc_var_buf_free(efs_buf_server);
    xqc_var_buf_free(enc_ins_buf_server);
    xqc_var_buf_free(dec_ins_buf_server);

    xqc_h3_headers_clear(&hdrs_in);
    xqc_h3_headers_free(&hdrs_out);

    xqc_qpack_destroy(qpk_client);
    xqc_qpack_destroy(qpk_server);
    xqc_engine_destroy(engine);
}


void
xqc_test_min_ref()
{
    xqc_int_t ret = XQC_OK;
    xqc_var_buf_t *efs_buf_client = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *efs_buf_client2 = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_client = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_client = xqc_var_buf_create(16384);
    xqc_ins_buf_t ins_buf_client = {enc_ins_buf_client, dec_ins_buf_client};

    xqc_var_buf_t *efs_buf_server = xqc_var_buf_create(32*1024);
    xqc_var_buf_t *enc_ins_buf_server = xqc_var_buf_create(16384);
    xqc_var_buf_t *dec_ins_buf_server = xqc_var_buf_create(16384);
    xqc_ins_buf_t ins_buf_server = {enc_ins_buf_server, dec_ins_buf_server};
    xqc_bool_t blocked = XQC_FALSE;

    xqc_http_header_t header[XQC_TEST_ENCODER_MAX_HEADERS] = {
        {
            .name   = {.iov_base = "test_header_0001", .iov_len = 16},
            .value  = {.iov_base = "test_value_00001", .iov_len = 16},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_header_0002", .iov_len = 16},
            .value  = {.iov_base = "test_value_00002", .iov_len = 16},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_header_0003", .iov_len = 16},
            .value  = {.iov_base = "test_value_00003", .iov_len = 16},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_header_0004", .iov_len = 16},
            .value  = {.iov_base = "test_value_00004", .iov_len = 16},
            .flags  = 0,
        },
    };

    xqc_http_headers_t hdrs1 = {
        header, 4, XQC_TEST_ENCODER_MAX_HEADERS
    };

    xqc_http_header_t header2[XQC_TEST_ENCODER_MAX_HEADERS] = {
        {
            .name   = {.iov_base = "test_header_0002", .iov_len = 16},
            .value  = {.iov_base = "test_value_00002", .iov_len = 16},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_header_0003", .iov_len = 16},
            .value  = {.iov_base = "test_value_00003", .iov_len = 16},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_header_0004", .iov_len = 16},
            .value  = {.iov_base = "test_value_00004", .iov_len = 16},
            .flags  = 0,
        },
        {
            .name   = {.iov_base = "test_header_0005", .iov_len = 16},
            .value  = {.iov_base = "test_value_00005", .iov_len = 16},
            .flags  = 0,
        },
    };

    xqc_http_headers_t hdrs2 = {
        header2, 4, XQC_TEST_ENCODER_MAX_HEADERS
    };

    xqc_http_header_t header_out[XQC_TEST_ENCODER_MAX_HEADERS];
    xqc_http_headers_t hdrs_out = {
        header_out, 0, XQC_TEST_ENCODER_MAX_HEADERS
    };

    xqc_http_header_t header_out2[XQC_TEST_ENCODER_MAX_HEADERS];
    xqc_http_headers_t hdrs_out2 = {
        header_out2, 0, XQC_TEST_ENCODER_MAX_HEADERS
    };

    ssize_t read = 0;
    size_t recvd = 0;

    /* encoder side */
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT(engine != NULL);

    xqc_qpack_t *qpk_client = xqc_qpack_create(16384, 16384, engine->log, &ins_cb, &ins_buf_client);
    CU_ASSERT(qpk_client != NULL);

    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_client, 256);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_client, 0.25, 0.75);
    /* set encoder's blocked streams, pretending it as SETTINGS from decoder */
    ret = xqc_qpack_set_max_blocked_stream(qpk_client, 16);
    CU_ASSERT(ret == XQC_OK);
    /* set encoder's dtable cap. pretending it as SETTINGS from decoder, and set dtable cap ins generated */
    ret = xqc_qpack_set_dtable_cap(qpk_client, 256);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_client->data_len > 0);


    /* decoder side */
    xqc_qpack_t *qpk_server = xqc_qpack_create(16384, 16384, engine->log, &ins_cb, &ins_buf_server);
    CU_ASSERT(qpk_server != NULL);

    ret = xqc_qpack_set_enc_max_dtable_cap(qpk_server, 256);
    CU_ASSERT(ret == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk_server, 0.25, 0.75);
    ret = xqc_qpack_set_max_blocked_stream(qpk_server, 16);
    CU_ASSERT(ret == XQC_OK);
    ret = xqc_qpack_set_dtable_cap(qpk_server, 256);
    CU_ASSERT(ret == XQC_OK && enc_ins_buf_server->data_len > 0);


    /* server received Set Dynamic Table Capacity from client */
    read = xqc_qpack_process_encoder(qpk_server, enc_ins_buf_client->data, enc_ins_buf_client->data_len);
    CU_ASSERT(read == enc_ins_buf_client->data_len);
    xqc_var_buf_clear(enc_ins_buf_client);

    /* client received Set Dynamic Table Capacity from server */
    read = xqc_qpack_process_encoder(qpk_client, enc_ins_buf_server->data, enc_ins_buf_server->data_len);
    CU_ASSERT(read == enc_ins_buf_server->data_len);
    xqc_var_buf_clear(enc_ins_buf_server);


    /* header encode */
    ret = xqc_qpack_enc_headers(qpk_client, 0, &hdrs1, efs_buf_client);
    CU_ASSERT(ret == XQC_OK && efs_buf_client->data_len > 0 && enc_ins_buf_client->data_len > 0);

    /* header encode */
    ret = xqc_qpack_enc_headers(qpk_client, 4, &hdrs2, efs_buf_client2);
    CU_ASSERT(ret == XQC_OK && efs_buf_client2->data_len > 0 && enc_ins_buf_client->data_len > 0);


    ssize_t processed = xqc_qpack_process_encoder(qpk_server, ins_buf_client.enc_ins->data,
        ins_buf_client.enc_ins->data_len);
    CU_ASSERT(processed > 0);
    xqc_var_buf_clear(ins_buf_client.enc_ins);

    xqc_rep_ctx_t *rep_ctx1 = xqc_qpack_create_req_ctx(0);
    processed = xqc_qpack_dec_headers(qpk_server, rep_ctx1, efs_buf_client->data, efs_buf_client->data_len, &hdrs_out, XQC_H3_MAX_FIELD_SECTION_SIZE, XQC_TRUE, &blocked);
    CU_ASSERT(processed == efs_buf_client->data_len);


    xqc_rep_ctx_t *rep_ctx2 = xqc_qpack_create_req_ctx(4);
    processed = xqc_qpack_dec_headers(qpk_server, rep_ctx2, efs_buf_client2->data, efs_buf_client2->data_len, &hdrs_out2, XQC_H3_MAX_FIELD_SECTION_SIZE, XQC_TRUE, &blocked);
    CU_ASSERT(processed == efs_buf_client2->data_len);

    xqc_h3_headers_clear(&hdrs_out);
    xqc_h3_headers_clear(&hdrs_out2);

    xqc_qpack_destroy_req_ctx(rep_ctx1);
    xqc_qpack_destroy_req_ctx(rep_ctx2);

    xqc_var_buf_free(efs_buf_client);
    xqc_var_buf_free(efs_buf_client2);
    xqc_var_buf_free(enc_ins_buf_client);
    xqc_var_buf_free(dec_ins_buf_client);
    xqc_var_buf_free(efs_buf_server);
    xqc_var_buf_free(enc_ins_buf_server);
    xqc_var_buf_free(dec_ins_buf_server);

    xqc_qpack_destroy(qpk_client);
    xqc_qpack_destroy(qpk_server);

    xqc_engine_destroy(engine);

}


#if defined(XQC_ENABLE_EVENT_LOG) && !defined(XQC_DISABLE_LOG)

/* the instruction events of an encoder */
typedef struct xqc_qpack_test_events_s {
    char line[XQC_MAX_LOG_LEN];
    int lines;
} xqc_qpack_test_events_t;

static void
xqc_qpack_test_event_write(xqc_log_level_t lvl, const void *buf, size_t size,
                           void *user_data)
{
    xqc_qpack_test_events_t *events = user_data;
    char line[XQC_MAX_LOG_LEN];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';
    if (strstr(line, "|insert_without_name_reference|") != NULL) {
        memcpy(events->line, line, size + 1);
        events->lines++;
    }
}

#endif

/*
 * A header whose value must never be indexed, with a name of no static
 * table entry, is inserted by name only; the event of that insertion logs
 * the name and an empty value.
 */
static void
xqc_qpack_test_name_only_insert(void)
{
    xqc_var_buf_t *efs = xqc_var_buf_create(1024);
    xqc_var_buf_t *enc_ins = xqc_var_buf_create(1024);
    xqc_var_buf_t *dec_ins = xqc_var_buf_create(1024);
    xqc_ins_buf_t ins_buf = {enc_ins, dec_ins};
    xqc_http_header_t header = {
        .name = {.iov_base = "x-name-only", .iov_len = 11},
        .value = {.iov_base = "secret", .iov_len = 6},
        .flags = XQC_HTTP_HEADER_FLAG_NEVER_INDEX_VALUE,
    };
    xqc_http_headers_t hdrs = {&header, 1, 1};
    xqc_log_callbacks_t callbacks;
    xqc_log_t log;
    xqc_qpack_t *qpk;
#if defined(XQC_ENABLE_EVENT_LOG) && !defined(XQC_DISABLE_LOG)
    xqc_qpack_test_events_t events;

    memset(&events, 0, sizeof(events));
#endif

    memset(&callbacks, 0, sizeof(callbacks));
    memset(&log, 0, sizeof(log));
    log.log_level = XQC_LOG_DEBUG;
    log.log_callbacks = &callbacks;
#if defined(XQC_ENABLE_EVENT_LOG) && !defined(XQC_DISABLE_LOG)
    callbacks.xqc_log_write_err = xqc_qpack_test_event_write;
    log.log_event = 1;
    log.qlog_importance = EVENT_IMPORTANCE_SELECTED;
    log.user_data = &events;
#endif

    qpk = xqc_qpack_create(4096, 4096, &log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);
    CU_ASSERT(xqc_qpack_set_enc_max_dtable_cap(qpk, 4096) == XQC_OK);
    xqc_qpack_set_enc_insert_limit(qpk, 0.25, 0.75);
    CU_ASSERT(xqc_qpack_set_max_blocked_stream(qpk, 1) == XQC_OK);
    CU_ASSERT(xqc_qpack_set_dtable_cap(qpk, 4096) == XQC_OK);
    xqc_var_buf_clear(enc_ins);

    CU_ASSERT(xqc_qpack_enc_headers(qpk, 0, &hdrs, efs) == XQC_OK);
    /* the name went into the dynamic table */
    CU_ASSERT(enc_ins->data_len > 0);
#if defined(XQC_ENABLE_EVENT_LOG) && !defined(XQC_DISABLE_LOG)
    CU_ASSERT(events.lines == 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(events.line,
               "|insert_without_name_reference|name:x-name-only|value:|"));
#endif

    xqc_qpack_destroy(qpk);
    xqc_var_buf_free(efs);
    xqc_var_buf_free(enc_ins);
    xqc_var_buf_free(dec_ins);
}


static xqc_usec_t xqc_qpack_test_duplicate_now;


static xqc_usec_t
xqc_qpack_test_duplicate_timestamp(void)
{
    return xqc_qpack_test_duplicate_now;
}


static ssize_t
xqc_qpack_test_process_duplicate(xqc_qpack_t *qpk, xqc_var_buf_t *enc_ins)
{
    xqc_var_buf_clear(enc_ins);
    if (xqc_ins_write_dup(enc_ins, 0) != XQC_OK) {
        return XQC_ERROR;
    }

    return xqc_qpack_process_encoder(qpk, enc_ins->data, enc_ins->data_len);
}


static void
xqc_qpack_test_duplicate_work_limit()
{
    unsigned char name[100];
    xqc_var_buf_t *enc_ins = xqc_var_buf_create(1024);
    xqc_var_buf_t *dec_ins = xqc_var_buf_create(1024);
    xqc_ins_buf_t ins_buf = {enc_ins, dec_ins};
    xqc_engine_t *engine = test_create_engine();
    xqc_qpack_t *qpk = NULL;
    xqc_timestamp_pt saved_timestamp;
    ssize_t read;

    CU_ASSERT_FATAL(engine != NULL);
    CU_ASSERT_FATAL(enc_ins != NULL);
    CU_ASSERT_FATAL(dec_ins != NULL);
    memset(name, 'a', sizeof(name));

    qpk = xqc_qpack_create(528, 528, engine->log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);

    saved_timestamp = xqc_monotonic_timestamp;
    xqc_qpack_test_duplicate_now = 1000000;
    xqc_monotonic_timestamp = xqc_qpack_test_duplicate_timestamp;

    CU_ASSERT(xqc_ins_write_set_dtable_cap(enc_ins, 528) == XQC_OK);
    CU_ASSERT(xqc_ins_write_insert_literal_name(enc_ins, name, sizeof(name),
                                                NULL, 0) == XQC_OK);
    read = xqc_qpack_process_encoder(qpk, enc_ins->data, enc_ins->data_len);
    CU_ASSERT(read == enc_ins->data_len);
    CU_ASSERT(xqc_qpack_get_dec_insert_count(qpk) == 1);

    /* Seven 132-byte copies exceed one table capacity but remain below the hard limit. */
    for (int i = 0; i < 7; i++) {
        read = xqc_qpack_test_process_duplicate(qpk, enc_ins);
        CU_ASSERT(read == enc_ins->data_len);
    }
    CU_ASSERT(xqc_qpack_get_dec_insert_count(qpk) == 8);

    /* A new second clears the per-second duplicate-work accounting. */
    xqc_qpack_test_duplicate_now += 1000000;
    for (int i = 0; i < 7; i++) {
        read = xqc_qpack_test_process_duplicate(qpk, enc_ins);
        CU_ASSERT(read == enc_ins->data_len);
    }
    CU_ASSERT(xqc_qpack_get_dec_insert_count(qpk) == 15);

    xqc_qpack_test_duplicate_now += 1000000;
    /* Sixteen copies exactly reach 4 * 528 and must remain allowed. */
    for (int i = 0; i < 16; i++) {
        read = xqc_qpack_test_process_duplicate(qpk, enc_ins);
        CU_ASSERT(read == enc_ins->data_len);
    }
    read = xqc_qpack_test_process_duplicate(qpk, enc_ins);
    CU_ASSERT(read == -XQC_QPACK_DYNAMIC_TABLE_EXCESSIVE_LOAD);
    CU_ASSERT(xqc_qpack_get_dec_insert_count(qpk) == 31);

    xqc_monotonic_timestamp = saved_timestamp;
    xqc_qpack_destroy(qpk);
    xqc_var_buf_free(enc_ins);
    xqc_var_buf_free(dec_ins);
    xqc_engine_destroy(engine);
}


static void
xqc_qpack_test_field_section_limit()
{
    const unsigned char field_section[] = { 0x00, 0x00, 0xc0 };
    xqc_engine_t *engine = test_create_engine();
    xqc_ins_buf_t ins_buf = { NULL, NULL };
    xqc_qpack_t *qpk;
    xqc_http_headers_t headers;
    xqc_rep_ctx_t *req_ctx;
    xqc_bool_t blocked = XQC_FALSE;
    ssize_t processed;

    CU_ASSERT_FATAL(engine != NULL);
    qpk = xqc_qpack_create(0, 0, engine->log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);

    memset(&headers, 0, sizeof(headers));
    req_ctx = xqc_qpack_create_req_ctx(0);
    CU_ASSERT_FATAL(req_ctx != NULL);
    processed = xqc_qpack_dec_headers(qpk, req_ctx,
                                      (unsigned char *)field_section,
                                      sizeof(field_section), &headers, 42,
                                      XQC_FALSE, &blocked);
    CU_ASSERT_EQUAL(processed, sizeof(field_section));
    CU_ASSERT_EQUAL(headers.count, 1);
    CU_ASSERT_EQUAL(headers.total_len, 10);
    CU_ASSERT_EQUAL(blocked, XQC_FALSE);
    xqc_h3_headers_free(&headers);
    xqc_qpack_destroy_req_ctx(req_ctx);

    memset(&headers, 0, sizeof(headers));
    req_ctx = xqc_qpack_create_req_ctx(4);
    CU_ASSERT_FATAL(req_ctx != NULL);
    processed = xqc_qpack_dec_headers(qpk, req_ctx,
                                      (unsigned char *)field_section,
                                      sizeof(field_section), &headers, 41,
                                      XQC_FALSE, &blocked);
    CU_ASSERT_EQUAL(processed, -XQC_H3_INVALID_HEADER);
    CU_ASSERT_EQUAL(headers.count, 0);
    CU_ASSERT_PTR_NULL(headers.headers[0].name.iov_base);
    CU_ASSERT_PTR_NULL(headers.headers[0].value.iov_base);
    xqc_h3_headers_free(&headers);
    xqc_qpack_destroy_req_ctx(req_ctx);

    xqc_qpack_destroy(qpk);
    xqc_engine_destroy(engine);
}


/*
 * The decoder receives the Set Dynamic Table Capacity instruction that the
 * encoder wrote. Returns the capacity it carries.
 */
static uint64_t
xqc_qpack_test_peer_max_sdtc(xqc_qpack_t *dec, xqc_var_buf_t *enc_ins)
{
    xqc_ins_enc_ctx_t *ctx = xqc_ins_encoder_ctx_create();
    uint64_t           cap = UINT64_MAX;
    ssize_t            read;

    CU_ASSERT_FATAL(ctx != NULL);
    read = xqc_ins_parse_encoder(enc_ins->data, enc_ins->data_len, ctx);
    if (read == enc_ins->data_len && ctx->state == XQC_INS_ES_STATE_FINISH
        && ctx->type == XQC_INS_TYPE_ENC_SET_DTABLE_CAP)
    {
        cap = ctx->capacity.value;
    }
    xqc_ins_encoder_ctx_free(ctx);

    read = xqc_qpack_process_encoder(dec, enc_ins->data, enc_ins->data_len);
    CU_ASSERT(read == enc_ins->data_len);
    xqc_var_buf_clear(enc_ins);
    return cap;
}

/*
 * The decoder receives the encoder's instructions, then decodes the field
 * section of hdr. Returns its Required Insert Count.
 */
static uint64_t
xqc_qpack_test_peer_max_decode(xqc_qpack_t *dec, xqc_var_buf_t *enc_ins,
                               xqc_var_buf_t *efs, xqc_http_header_t *hdr)
{
    xqc_rep_ctx_t     *ctx = xqc_qpack_create_req_ctx(0);
    xqc_http_headers_t out;
    xqc_bool_t         blocked = XQC_FALSE;
    uint64_t           ricnt;
    ssize_t            read;

    CU_ASSERT_FATAL(ctx != NULL);
    read = xqc_qpack_process_encoder(dec, enc_ins->data, enc_ins->data_len);
    CU_ASSERT(read == enc_ins->data_len);
    xqc_var_buf_clear(enc_ins);

    memset(&out, 0, sizeof(out));
    read = xqc_qpack_dec_headers(dec, ctx, efs->data, efs->data_len, &out,
                                 XQC_H3_MAX_FIELD_SECTION_SIZE, XQC_TRUE,
                                 &blocked);
    CU_ASSERT(read == efs->data_len);
    CU_ASSERT(blocked == XQC_FALSE);
    CU_ASSERT(out.count == 1);
    if (out.count == 1) {
        CU_ASSERT(out.headers[0].value.iov_len == hdr->value.iov_len
                  && memcmp(out.headers[0].value.iov_base, hdr->value.iov_base,
                            hdr->value.iov_len)
                         == 0);
    }
    ricnt = xqc_qpack_get_req_rqrd_insert_cnt(ctx);

    xqc_h3_headers_free(&out);
    xqc_qpack_destroy_req_ctx(ctx);
    xqc_var_buf_clear(efs);
    return ricnt;
}

/*
 * RFC 9204 Section 3.2.3: the encoder MUST NOT set a dynamic table capacity
 * above the decoder's SETTINGS_QPACK_MAX_TABLE_CAPACITY, which is 0 until
 * the SETTINGS is received, and sends no encoder instruction while it is 0.
 * The decoder treats a capacity above its maximum as a connection error
 * (Section 4.3.1).
 */
static void
xqc_qpack_test_peer_max_dtable_cap()
{
    xqc_http_header_t hdr = {
        .name = {.iov_base = "x-peer-max", .iov_len = 10},
        .value = {.iov_base = "inserted", .iov_len = 8},
    };
    xqc_http_headers_t hdrs = {&hdr, 1, 1};
    xqc_engine_t      *engine = test_create_engine();
    xqc_var_buf_t     *enc_ins = xqc_var_buf_create(256);
    xqc_var_buf_t     *dec_ins = xqc_var_buf_create(256);
    xqc_var_buf_t     *efs = xqc_var_buf_create(256);
    xqc_ins_buf_t      ins_buf = {enc_ins, dec_ins};
    xqc_qpack_t       *enc, *dec;
    ssize_t            read;

    CU_ASSERT_FATAL(engine != NULL && enc_ins != NULL && dec_ins != NULL
                    && efs != NULL);

    /* the encoder may use 4096 bytes, and the decoder announces 256 */
    enc = xqc_qpack_create(4096, 4096, engine->log, &ins_cb, &ins_buf);
    dec = xqc_qpack_create(4096, 256, engine->log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(enc != NULL && dec != NULL);
    CU_ASSERT(xqc_qpack_set_max_blocked_stream(enc, 16) == XQC_OK);

    /* before the decoder's SETTINGS, its maximum is 0 */
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 4096) == -XQC_QPACK_STATE_ERROR);
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 0) == XQC_OK);
    CU_ASSERT(enc_ins->data_len == 0);
    read = xqc_qpack_process_encoder(dec, enc_ins->data, enc_ins->data_len);
    CU_ASSERT(read == enc_ins->data_len);
    xqc_var_buf_clear(enc_ins);

    /* the decoder's SETTINGS: a larger capacity is lowered to 256 */
    CU_ASSERT(xqc_qpack_set_enc_max_dtable_cap(enc, 256) == XQC_OK);
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 4096) == XQC_OK);
    CU_ASSERT(xqc_qpack_test_peer_max_sdtc(dec, enc_ins) == 256);
    CU_ASSERT(xqc_qpack_enc_headers(enc, 0, &hdrs, efs) == XQC_OK);
    CU_ASSERT(xqc_qpack_test_peer_max_decode(dec, enc_ins, efs, &hdr) == 1);

    /* a smaller capacity is kept, and the maximum is set only once */
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 128) == XQC_OK);
    CU_ASSERT(xqc_qpack_test_peer_max_sdtc(dec, enc_ins) == 128);
    CU_ASSERT(xqc_qpack_set_enc_max_dtable_cap(enc, 4096) != XQC_OK);
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 4096) == XQC_OK);
    CU_ASSERT(xqc_qpack_test_peer_max_sdtc(dec, enc_ins) == 256);
    xqc_qpack_destroy(enc);
    xqc_qpack_destroy(dec);

    /* the decoder's SETTINGS with a maximum of 0 */
    enc = xqc_qpack_create(4096, 4096, engine->log, &ins_cb, &ins_buf);
    dec = xqc_qpack_create(4096, 0, engine->log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(enc != NULL && dec != NULL);
    CU_ASSERT(xqc_qpack_set_max_blocked_stream(enc, 16) == XQC_OK);
    CU_ASSERT(xqc_qpack_set_enc_max_dtable_cap(enc, 0) == XQC_OK);

    /* the capacity that the SETTINGS sets, then one larger than 0 */
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 0) == XQC_OK);
    CU_ASSERT(xqc_qpack_set_dtable_cap(enc, 4096) == -XQC_QPACK_STATE_ERROR);
    CU_ASSERT(enc_ins->data_len == 0);
    CU_ASSERT(xqc_qpack_enc_headers(enc, 0, &hdrs, efs) == XQC_OK);
    CU_ASSERT(xqc_qpack_test_peer_max_decode(dec, enc_ins, efs, &hdr) == 0);

    xqc_qpack_destroy(enc);
    xqc_qpack_destroy(dec);
    xqc_var_buf_free(enc_ins);
    xqc_var_buf_free(dec_ins);
    xqc_var_buf_free(efs);
    xqc_engine_destroy(engine);
}

static void
xqc_qpack_test_blocked_field_section_limit()
{
    static const unsigned char encoder_ins[] = {
        0x3f, 0x61, 0x41, 'a', 0x01, 'b'
    };
    static const unsigned char field_section[] = {
        0x02, 0x00,
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
        0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80
    };
    xqc_engine_t *engine = test_create_engine();
    xqc_var_buf_t *dec_ins_buf = xqc_var_buf_create(128);
    xqc_ins_buf_t ins_buf = { NULL, dec_ins_buf };
    xqc_qpack_t *qpk;
    xqc_http_headers_t headers;
    xqc_rep_ctx_t *req_ctx;
    xqc_bool_t blocked = XQC_FALSE;
    ssize_t processed;

    CU_ASSERT_FATAL(engine != NULL);
    CU_ASSERT_FATAL(dec_ins_buf != NULL);
    qpk = xqc_qpack_create(0, 128, engine->log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);

    memset(&headers, 0, sizeof(headers));
    req_ctx = xqc_qpack_create_req_ctx(0);
    CU_ASSERT_FATAL(req_ctx != NULL);

    processed = xqc_qpack_dec_headers(qpk, req_ctx,
                                      (unsigned char *)field_section,
                                      sizeof(field_section), &headers, 512,
                                      XQC_FALSE, &blocked);
    CU_ASSERT_EQUAL(processed, 2);
    CU_ASSERT_EQUAL(blocked, XQC_TRUE);
    CU_ASSERT_EQUAL(headers.count, 0);

    processed = xqc_qpack_process_encoder(qpk, (unsigned char *)encoder_ins,
                                          sizeof(encoder_ins));
    CU_ASSERT_EQUAL(processed, sizeof(encoder_ins));

    blocked = XQC_FALSE;
    processed = xqc_qpack_dec_headers(qpk, req_ctx,
                                      (unsigned char *)field_section + 2,
                                      sizeof(field_section) - 2, &headers, 512,
                                      XQC_TRUE, &blocked);
    CU_ASSERT_EQUAL(processed, -XQC_H3_INVALID_HEADER);
    CU_ASSERT_EQUAL(blocked, XQC_FALSE);
    CU_ASSERT_EQUAL(headers.count, 15);
    CU_ASSERT_EQUAL(headers.total_len, 30);
    CU_ASSERT_PTR_NULL(headers.headers[15].name.iov_base);
    CU_ASSERT_PTR_NULL(headers.headers[15].value.iov_base);

    xqc_h3_headers_free(&headers);
    xqc_qpack_destroy_req_ctx(req_ctx);
    xqc_qpack_destroy(qpk);
    xqc_var_buf_free(dec_ins_buf);
    xqc_engine_destroy(engine);
}


#define XQC_QPACK_TEST_CAP 4096

/* a failure of the encoder's instruction callbacks */
typedef enum xqc_qpack_test_cap_fault_s {
    XQC_QPACK_TEST_CAP_NO_FAULT,

    /* get_buf_cb returns no buffer */
    XQC_QPACK_TEST_CAP_NO_BUF,

    /* get_buf_cb returns a full buffer, which cannot grow */
    XQC_QPACK_TEST_CAP_FULL_BUF,

    /* write_ins_cb returns an error */
    XQC_QPACK_TEST_CAP_WRITE_ERROR,
} xqc_qpack_test_cap_fault_t;

/*
 * An encoder and a decoder whose dynamic tables can hold up to 4096 bytes,
 * the encoder stream that carries the encoder's instructions, and the
 * decoder stream that carries the decoder's.
 */
typedef struct xqc_qpack_test_cap_peers_s {
    xqc_qpack_t                *enc;
    xqc_qpack_t                *dec;
    xqc_var_buf_t              *enc_ins;
    xqc_var_buf_t              *dec_ins;
    xqc_var_buf_t              *full_ins;
    xqc_qpack_test_cap_fault_t  fault;
} xqc_qpack_test_cap_peers_t;

static xqc_http_header_t g_qpack_test_cap_hdr = {
    .name   = {.iov_base = "x-cap-test", .iov_len = 10},
    .value  = {.iov_base = "inserted", .iov_len = 8},
};

static xqc_var_buf_t *
xqc_qpack_test_cap_get_buf(xqc_qpack_ins_type_t type, void *user_data)
{
    xqc_qpack_test_cap_peers_t *p = user_data;

    if (type == XQC_INS_TYPE_DECODER) {
        return p->dec_ins;
    }

    switch (p->fault) {
    case XQC_QPACK_TEST_CAP_NO_BUF:
        return NULL;

    case XQC_QPACK_TEST_CAP_FULL_BUF:
        return p->full_ins;

    default:
        return p->enc_ins;
    }
}

static ssize_t
xqc_qpack_test_cap_write_ins(xqc_qpack_ins_type_t type, xqc_var_buf_t *buf,
    void *user_data)
{
    xqc_qpack_test_cap_peers_t *p = user_data;

    if (type == XQC_INS_TYPE_ENCODER
        && p->fault == XQC_QPACK_TEST_CAP_WRITE_ERROR)
    {
        return -XQC_ESTATE;
    }

    return buf->data_len;
}

static const xqc_qpack_ins_cb_t xqc_qpack_test_cap_ins_cb = {
    xqc_qpack_test_cap_get_buf,
    xqc_qpack_test_cap_write_ins
};

static void
xqc_qpack_test_cap_peers_create(xqc_engine_t *engine,
    xqc_qpack_test_cap_peers_t *p)
{
    memset(p, 0, sizeof(*p));
    p->enc_ins = xqc_var_buf_create(1024);
    p->dec_ins = xqc_var_buf_create(1024);
    p->full_ins = xqc_var_buf_create_with_limit(1, 1);
    p->enc = xqc_qpack_create(XQC_QPACK_TEST_CAP, XQC_QPACK_TEST_CAP,
                              engine->log, &xqc_qpack_test_cap_ins_cb, p);
    p->dec = xqc_qpack_create(XQC_QPACK_TEST_CAP, XQC_QPACK_TEST_CAP,
                              engine->log, &xqc_qpack_test_cap_ins_cb, p);
    CU_ASSERT_FATAL(p->enc_ins != NULL && p->dec_ins != NULL
                    && p->full_ins != NULL && p->enc != NULL
                    && p->dec != NULL);
    CU_ASSERT(xqc_var_buf_save_data(p->full_ins, (const uint8_t *) "", 1)
              == XQC_OK);

    /* the decoder's SETTINGS */
    CU_ASSERT(xqc_qpack_set_enc_max_dtable_cap(p->enc, XQC_QPACK_TEST_CAP)
              == XQC_OK);
    CU_ASSERT(xqc_qpack_set_max_blocked_stream(p->enc, 16) == XQC_OK);
}

static void
xqc_qpack_test_cap_peers_destroy(xqc_qpack_test_cap_peers_t *p)
{
    xqc_qpack_destroy(p->enc);
    xqc_qpack_destroy(p->dec);
    xqc_var_buf_free(p->enc_ins);
    xqc_var_buf_free(p->dec_ins);
    xqc_var_buf_free(p->full_ins);
}

/*
 * The decoder receives the encoder stream, then decodes the field section
 * of the test's field line, without waiting, and the encoder receives the
 * decoder stream. Returns the Required Insert Count of the field section.
 */
static uint64_t
xqc_qpack_test_cap_decode(xqc_qpack_test_cap_peers_t *p, uint64_t stream_id,
    xqc_var_buf_t *efs)
{
    xqc_http_header_t  *hdr = &g_qpack_test_cap_hdr;
    xqc_http_header_t  *line;
    xqc_http_headers_t  out;
    xqc_bool_t          blocked = XQC_FALSE;
    xqc_rep_ctx_t      *ctx = xqc_qpack_create_req_ctx(stream_id);
    uint64_t            ricnt;
    ssize_t             read;

    CU_ASSERT_FATAL(ctx != NULL);
    read = xqc_qpack_process_encoder(p->dec, p->enc_ins->data,
                                     p->enc_ins->data_len);
    CU_ASSERT(read == p->enc_ins->data_len);
    xqc_var_buf_clear(p->enc_ins);

    memset(&out, 0, sizeof(out));
    read = xqc_qpack_dec_headers(p->dec, ctx, efs->data, efs->data_len, &out,
                                 XQC_H3_MAX_FIELD_SECTION_SIZE, XQC_TRUE,
                                 &blocked);
    CU_ASSERT(read == efs->data_len);
    CU_ASSERT(blocked == XQC_FALSE);
    CU_ASSERT(out.count == 1);
    if (out.count == 1) {
        line = &out.headers[0];
        CU_ASSERT(line->name.iov_len == hdr->name.iov_len
                  && memcmp(line->name.iov_base, hdr->name.iov_base,
                            hdr->name.iov_len) == 0);
        CU_ASSERT(line->value.iov_len == hdr->value.iov_len
                  && memcmp(line->value.iov_base, hdr->value.iov_base,
                            hdr->value.iov_len) == 0);
    }
    ricnt = xqc_qpack_get_req_rqrd_insert_cnt(ctx);

    read = xqc_qpack_process_decoder(p->enc, p->dec_ins->data,
                                     p->dec_ins->data_len);
    CU_ASSERT(read == p->dec_ins->data_len);
    xqc_var_buf_clear(p->dec_ins);

    xqc_h3_headers_free(&out);
    xqc_qpack_destroy_req_ctx(ctx);
    return ricnt;
}

/* the encoder encodes the test's field line, and the decoder decodes it */
static uint64_t
xqc_qpack_test_cap_exchange(xqc_qpack_test_cap_peers_t *p, uint64_t stream_id)
{
    xqc_http_headers_t  hdrs = {&g_qpack_test_cap_hdr, 1, 1};
    xqc_var_buf_t      *efs = xqc_var_buf_create(256);
    uint64_t            ricnt;

    CU_ASSERT_FATAL(efs != NULL);
    CU_ASSERT(xqc_qpack_enc_headers(p->enc, stream_id, &hdrs, efs)
              == XQC_OK);
    ricnt = xqc_qpack_test_cap_decode(p, stream_id, efs);
    xqc_var_buf_free(efs);
    return ricnt;
}

/*
 * The decoder changes its dynamic table capacity only on the Set Dynamic
 * Table Capacity instruction (RFC 9204 Section 4.3.1), so the encoder
 * changes its own only with that instruction. When the encoder's
 * instruction callbacks give no buffer, or a full buffer that cannot grow,
 * raising the capacity from zero or lowering it to zero fails, and both
 * sides keep the capacity they had: the test's field line then refers to
 * the dynamic table only if that capacity is not zero, and the decoder
 * decodes it. When the instruction is written but write_ins_cb fails,
 * both sides take the new capacity. Setting the capacity again succeeds.
 */
static void
xqc_qpack_test_set_dtable_cap_failures()
{
    static const xqc_qpack_test_cap_fault_t faults[] = {
        XQC_QPACK_TEST_CAP_NO_BUF,
        XQC_QPACK_TEST_CAP_FULL_BUF,
        XQC_QPACK_TEST_CAP_WRITE_ERROR,
    };
    xqc_http_headers_t          hdrs = {&g_qpack_test_cap_hdr, 1, 1};
    xqc_qpack_test_cap_peers_t  p;
    xqc_engine_t               *engine = test_create_engine();
    xqc_var_buf_t              *efs;
    xqc_bool_t                  taken;
    size_t                      i, ins_len, from, to;
    int                         lower;

    CU_ASSERT_FATAL(engine != NULL);

    for (i = 0; i < sizeof(faults) / sizeof(faults[0]); i++) {
        for (lower = 0; lower <= 1; lower++) {
            from = lower ? XQC_QPACK_TEST_CAP : 0;
            to = lower ? 0 : XQC_QPACK_TEST_CAP;
            xqc_qpack_test_cap_peers_create(engine, &p);
            if (lower) {
                /* the decoder has the entry of the test's field line */
                CU_ASSERT(xqc_qpack_set_dtable_cap(p.enc, from) == XQC_OK);
                CU_ASSERT(xqc_qpack_test_cap_exchange(&p, 0) > 0);
            }

            p.fault = faults[i];
            CU_ASSERT(xqc_qpack_set_dtable_cap(p.enc, to) != XQC_OK);
            p.fault = XQC_QPACK_TEST_CAP_NO_FAULT;

            taken = faults[i] == XQC_QPACK_TEST_CAP_WRITE_ERROR;
            CU_ASSERT((p.enc_ins->data_len > 0) == taken);
            CU_ASSERT((xqc_qpack_test_cap_exchange(&p, 4) > 0)
                      == ((taken ? to : from) > 0));

            CU_ASSERT(xqc_qpack_set_dtable_cap(p.enc, to) == XQC_OK);
            CU_ASSERT((xqc_qpack_test_cap_exchange(&p, 8) > 0) == (to > 0));
            xqc_qpack_test_cap_peers_destroy(&p);
        }
    }

    /*
     * An entry that a field section not acknowledged yet refers to is not
     * evictable (RFC 9204 Section 2.1.1): the encoder refuses a capacity of
     * zero, and the decoder gets no instruction for it.
     */
    xqc_qpack_test_cap_peers_create(engine, &p);
    efs = xqc_var_buf_create(256);
    CU_ASSERT_FATAL(efs != NULL);
    CU_ASSERT(xqc_qpack_set_dtable_cap(p.enc, XQC_QPACK_TEST_CAP) == XQC_OK);
    CU_ASSERT(xqc_qpack_enc_headers(p.enc, 0, &hdrs, efs) == XQC_OK);
    ins_len = p.enc_ins->data_len;
    CU_ASSERT(xqc_qpack_set_dtable_cap(p.enc, 0) != XQC_OK);
    CU_ASSERT(p.enc_ins->data_len == ins_len);
    CU_ASSERT(xqc_qpack_test_cap_decode(&p, 0, efs) > 0);
    CU_ASSERT(xqc_qpack_test_cap_exchange(&p, 4) > 0);

    /* acknowledged, the entry can be evicted */
    CU_ASSERT(xqc_qpack_set_dtable_cap(p.enc, 0) == XQC_OK);
    CU_ASSERT(xqc_qpack_test_cap_exchange(&p, 8) == 0);
    xqc_var_buf_free(efs);
    xqc_qpack_test_cap_peers_destroy(&p);

    xqc_engine_destroy(engine);
}


void
xqc_qpack_test()
{
    xqc_qpack_test_basic();
    xqc_qpack_test_duplicate(0);
    xqc_qpack_test_duplicate(512);
    xqc_qpack_test_duplicate(454);
    xqc_qpack_test_robust();
    xqc_test_min_ref();
    xqc_qpack_test_name_only_insert();
    xqc_qpack_test_duplicate_work_limit();
    xqc_qpack_test_field_section_limit();
    xqc_qpack_test_peer_max_dtable_cap();
    xqc_qpack_test_blocked_field_section_limit();
    xqc_qpack_test_set_dtable_cap_failures();
}


/* the log lines of a QPACK handler or dynamic table, one per line */
typedef struct xqc_qpack_test_log_s {
    char    buf[8192];
    size_t  len;
} xqc_qpack_test_log_t;

static void
xqc_qpack_test_log_write(xqc_log_level_t lvl, const void *buf, size_t count,
                         void *user_data)
{
    xqc_qpack_test_log_t *capture = user_data;

    if (capture->len + count + 2 <= sizeof(capture->buf)) {
        memcpy(capture->buf + capture->len, buf, count);
        capture->len += count;
        capture->buf[capture->len++] = '\n';
        capture->buf[capture->len] = '\0';
    }
}

static void
xqc_qpack_test_log_init(xqc_log_t *log, xqc_log_callbacks_t *callbacks,
                        xqc_qpack_test_log_t *capture)
{
    memset(log, 0, sizeof(*log));
    memset(callbacks, 0, sizeof(*callbacks));
    memset(capture, 0, sizeof(*capture));
    callbacks->xqc_log_write_err = xqc_qpack_test_log_write;
    log->log_level = XQC_LOG_DEBUG;
    log->log_callbacks = callbacks;
    log->user_data = capture;
}

/* feed one decoder instruction to a new QPACK handler logging to capture */
static ssize_t
xqc_qpack_test_decoder_ins(xqc_var_buf_t *ins, xqc_qpack_test_log_t *capture)
{
    ssize_t             processed;
    xqc_qpack_t        *qpk;
    xqc_log_t           log;
    xqc_log_callbacks_t callbacks;
    xqc_ins_buf_t       ins_buf = {NULL, NULL};

    xqc_qpack_test_log_init(&log, &callbacks, capture);
    qpk = xqc_qpack_create(4096, 4096, &log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);
    processed = xqc_qpack_process_decoder(qpk, ins->data, ins->data_len);
    xqc_qpack_destroy(qpk);
    ins->data_len = 0;
    return processed;
}

/*
 * Stream IDs and Insert Count Increments of decoder instructions (RFC 9204
 * Section 4.4) are 62-bit values: their log lines print them in full, and
 * the negative code of an instruction that fails, as a negative number.
 * The ID and the increment do not fit in 32 bits.
 */
void
xqc_test_qpack_decoder_ins_log(void)
{
    ssize_t              processed;
    xqc_var_buf_t       *ins = xqc_var_buf_create(64);
    xqc_qpack_test_log_t capture;

    CU_ASSERT_FATAL(ins != NULL);

    /* no section of the stream was sent: the acknowledgment fails */
    CU_ASSERT(xqc_ins_write_section_ack(ins, 0x100000004ULL) == XQC_OK);
    processed = xqc_qpack_test_decoder_ins(ins, &capture);
    CU_ASSERT(processed == -XQC_QPACK_ENCODER_ERROR);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(strstr(capture.buf,
                     "|on section ack error|ret:-1|stream_id:4294967300|\n")
              != NULL);
#endif
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(strstr(capture.buf, "|on section ack|stream_id:4294967300|\n")
              != NULL);
#endif

    /* a stream with nothing to cancel */
    CU_ASSERT(xqc_ins_write_stream_cancel(ins, 0x100000008ULL) == XQC_OK);
    processed = xqc_qpack_test_decoder_ins(ins, &capture);
    CU_ASSERT(processed > 0);
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(strstr(capture.buf, "|on stream cancel|stream_id:4294967304|\n")
              != NULL);
#endif

    /* more insertions acknowledged than made: the increment fails */
    CU_ASSERT(xqc_ins_write_icnt_increment(ins, 0x100000003ULL) == XQC_OK);
    processed = xqc_qpack_test_decoder_ins(ins, &capture);
    CU_ASSERT(processed == -XQC_QPACK_ENCODER_ERROR);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(strstr(capture.buf, "|on ici error|ret:-514|\n") != NULL);
    CU_ASSERT(QPACK_DECODER_STREAM_ERROR == 514);
#endif
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
    CU_ASSERT(strstr(capture.buf,
                     "|on insert count increment|increment:4294967299|\n")
              != NULL);
#endif

    xqc_var_buf_free(ins);
}

/*
 * The QPACK_STATE_UPDATED event of an encoder carries its known received
 * count, that of a decoder does not: each line names its side, and only
 * the encoder's reads a count.
 */
void
xqc_test_qpack_state_updated_log(void)
{
    uint64_t             idx;
    xqc_dtable_t        *dt;
    xqc_log_t            log;
    xqc_log_callbacks_t  callbacks;
    xqc_qpack_test_log_t capture;

    xqc_qpack_test_log_init(&log, &callbacks, &capture);
    callbacks.xqc_log_write_stat = xqc_qpack_test_log_write;
    dt = xqc_dtable_create(16, &log, 0);
    CU_ASSERT_FATAL(dt != NULL);
    CU_ASSERT_FATAL(xqc_dtable_set_capacity(dt, 4096) == XQC_OK);
    CU_ASSERT_FATAL(xqc_dtable_add(dt, (unsigned char *)"name", 4,
                                   (unsigned char *)"value", 5, &idx)
                    == XQC_OK);

    capture.len = 0;
    capture.buf[0] = '\0';
    xqc_log_QPACK_STATE_UPDATED_callback(&log, "xqc_test",
                                         XQC_LOG_DECODER_EVENT, dt);
    CU_ASSERT_STRING_EQUAL(capture.buf, "|xqc_test|decoder|dtable_cap:4096|"
                                        "dtable_size:41|insert_count:1|\n");

    capture.len = 0;
    capture.buf[0] = '\0';
    xqc_log_QPACK_STATE_UPDATED_callback(
        &log, "xqc_test", XQC_LOG_ENCODER_EVENT, dt, (uint64_t)1);
    CU_ASSERT_STRING_EQUAL(capture.buf, "|xqc_test|encoder|dtable_cap:4096|"
                                        "dtable_size:41|know_received_count:1|"
                                        "insert_count:1|\n");

    xqc_dtable_free(dt);
}

/*
 * A Set Dynamic Table Capacity instruction (RFC 9204 Section 4.3.1) above
 * the maximum is rejected, and the error line prints both values.
 */
void
xqc_test_qpack_encoder_ins_log(void)
{
    ssize_t              processed;
    xqc_qpack_t         *qpk;
    xqc_log_t            log;
    xqc_log_callbacks_t  callbacks;
    xqc_qpack_test_log_t capture;
    xqc_ins_buf_t        ins_buf = {NULL, NULL};
    xqc_var_buf_t       *ins = xqc_var_buf_create(64);

    CU_ASSERT_FATAL(ins != NULL);
    xqc_qpack_test_log_init(&log, &callbacks, &capture);
    qpk = xqc_qpack_create(4096, 4096, &log, &ins_cb, &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);

    /* a capacity within the maximum is set */
    CU_ASSERT(xqc_ins_write_set_dtable_cap(ins, 4096) == XQC_OK);
    processed = xqc_qpack_process_encoder(qpk, ins->data, ins->data_len);
    CU_ASSERT(processed == ins->data_len);
    CU_ASSERT(strstr(capture.buf, "set dtable capacity error") == NULL);

    ins->data_len = 0;
    CU_ASSERT(xqc_ins_write_set_dtable_cap(ins, 0x100000000ULL + 5000)
              == XQC_OK);
    processed = xqc_qpack_process_encoder(qpk, ins->data, ins->data_len);
    CU_ASSERT(processed == -XQC_QPACK_SET_DTABLE_CAP_ERROR);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(strstr(capture.buf,
                     "|set dtable capacity error|"
                     "capacity value:4294972296, max capacity:4096|\n")
              != NULL);
#endif

    xqc_qpack_destroy(qpk);
    xqc_var_buf_free(ins);
}

#ifdef XQC_TEST_ALLOC_WRAP

/*
 * Make the chunks that malloc hands out next hold garbage, as reused
 * memory does: a field the caller does not set is then not NULL.
 */
static void
xqc_qpack_test_dirty_heap(void)
{
    size_t  size;
    void   *chunk[64];

    for (size = 8; size <= 512; size += 8) {
        chunk[size / 8 - 1] = malloc(size);
        if (chunk[size / 8 - 1] != NULL) {
            memset(chunk[size / 8 - 1], 0xbe, size);
        }
    }

    for (size = 8; size <= 512; size += 8) {
        free(chunk[size / 8 - 1]);
    }
}

#define XQC_QPACK_TEST_PEERS_CAP        4096
#define XQC_QPACK_TEST_PEERS_ENTRIES    32

/*
 * An encoder whose dynamic table of 4096 bytes holds 32 entries, and a
 * decoder that received their instructions. The first entry, of 42 bytes,
 * is followed by 31 entries of 115 bytes, after which it is draining
 * (xqc_dtable_is_entry_draining()). The field section that refers to them
 * on stream 0 is not acknowledged: stream 0 is blocked already, and the
 * field sections encoded on it next add no blocked stream.
 */
typedef struct xqc_qpack_test_peers_s {
    xqc_qpack_t    *enc;
    xqc_ins_buf_t   enc_bufs;
    xqc_qpack_t    *dec;
    xqc_ins_buf_t   dec_bufs;
} xqc_qpack_test_peers_t;

static xqc_http_header_t g_qpack_test_draining = {
    .name   = {.iov_base = "nm_00", .iov_len = 5},
    .value  = {.iov_base = "vlu_0", .iov_len = 5},
};

static void
xqc_qpack_test_peers_create(xqc_engine_t *engine, xqc_qpack_test_peers_t *p)
{
    unsigned char       name[XQC_QPACK_TEST_PEERS_ENTRIES][3];
    unsigned char       value[80];
    xqc_http_header_t   hdr[XQC_QPACK_TEST_PEERS_ENTRIES];
    xqc_http_headers_t  hdrs = {hdr, XQC_QPACK_TEST_PEERS_ENTRIES,
                                XQC_QPACK_TEST_PEERS_ENTRIES};
    xqc_var_buf_t      *efs = xqc_var_buf_create(16384);
    xqc_var_buf_t      *ins;
    size_t              i;

    memset(hdr, 0, sizeof(hdr));
    memset(value, 'v', sizeof(value));
    hdr[0] = g_qpack_test_draining;
    for (i = 1; i < XQC_QPACK_TEST_PEERS_ENTRIES; i++) {
        name[i][0] = 'f';
        name[i][1] = '0' + i / 10;
        name[i][2] = '0' + i % 10;
        hdr[i].name.iov_base = name[i];
        hdr[i].name.iov_len = sizeof(name[i]);
        hdr[i].value.iov_base = value;
        hdr[i].value.iov_len = sizeof(value);
    }

    p->enc_bufs.enc_ins = xqc_var_buf_create(16384);
    p->enc_bufs.dec_ins = xqc_var_buf_create(16384);
    p->dec_bufs.enc_ins = xqc_var_buf_create(16384);
    p->dec_bufs.dec_ins = xqc_var_buf_create(16384);
    p->enc = xqc_qpack_create(XQC_QPACK_TEST_PEERS_CAP,
                              XQC_QPACK_TEST_PEERS_CAP, engine->log,
                              &ins_cb, &p->enc_bufs);
    p->dec = xqc_qpack_create(XQC_QPACK_TEST_PEERS_CAP,
                              XQC_QPACK_TEST_PEERS_CAP, engine->log,
                              &ins_cb, &p->dec_bufs);
    CU_ASSERT_FATAL(efs != NULL && p->enc != NULL && p->dec != NULL
                    && p->enc_bufs.enc_ins != NULL
                    && p->enc_bufs.dec_ins != NULL
                    && p->dec_bufs.enc_ins != NULL
                    && p->dec_bufs.dec_ins != NULL);

    /* the decoder's SETTINGS, and the encoder's dynamic table capacity */
    CU_ASSERT(xqc_qpack_set_enc_max_dtable_cap(p->enc,
                                               XQC_QPACK_TEST_PEERS_CAP)
              == XQC_OK);
    CU_ASSERT(xqc_qpack_set_max_blocked_stream(p->enc, 16) == XQC_OK);
    CU_ASSERT(xqc_qpack_set_dtable_cap(p->enc, XQC_QPACK_TEST_PEERS_CAP)
              == XQC_OK);

    CU_ASSERT(xqc_qpack_enc_headers(p->enc, 0, &hdrs, efs) == XQC_OK);
    ins = p->enc_bufs.enc_ins;
    CU_ASSERT(xqc_qpack_process_encoder(p->dec, ins->data, ins->data_len)
              == ins->data_len);
    CU_ASSERT(xqc_qpack_get_dec_insert_count(p->dec)
              == XQC_QPACK_TEST_PEERS_ENTRIES);
    xqc_var_buf_clear(ins);
    xqc_var_buf_free(efs);
}

static void
xqc_qpack_test_peers_destroy(xqc_qpack_test_peers_t *p)
{
    xqc_qpack_destroy(p->enc);
    xqc_qpack_destroy(p->dec);
    xqc_var_buf_free(p->enc_bufs.enc_ins);
    xqc_var_buf_free(p->enc_bufs.dec_ins);
    xqc_var_buf_free(p->dec_bufs.enc_ins);
    xqc_var_buf_free(p->dec_bufs.dec_ins);
}

/* the decoder decodes a field section of one field line, without waiting */
static void
xqc_qpack_test_peers_decode(xqc_qpack_test_peers_t *p, xqc_var_buf_t *efs,
    xqc_http_header_t *hdr)
{
    xqc_http_headers_t  out;
    xqc_http_header_t  *line;
    xqc_bool_t          blocked = XQC_FALSE;
    xqc_rep_ctx_t      *ctx = xqc_qpack_create_req_ctx(0);
    ssize_t             read;

    CU_ASSERT_FATAL(ctx != NULL);
    memset(&out, 0, sizeof(out));
    read = xqc_qpack_dec_headers(p->dec, ctx, efs->data, efs->data_len, &out,
                                 XQC_H3_MAX_FIELD_SECTION_SIZE, XQC_TRUE,
                                 &blocked);
    CU_ASSERT(read == efs->data_len);
    CU_ASSERT(blocked == XQC_FALSE);
    CU_ASSERT(out.count == 1);

    if (out.count == 1) {
        line = &out.headers[0];
        CU_ASSERT(line->name.iov_len == hdr->name.iov_len
                  && memcmp(line->name.iov_base, hdr->name.iov_base,
                            hdr->name.iov_len) == 0);
        CU_ASSERT(line->value.iov_len == hdr->value.iov_len
                  && memcmp(line->value.iov_base, hdr->value.iov_base,
                            hdr->value.iov_len) == 0);
    }

    xqc_h3_headers_free(&out);
    xqc_qpack_destroy_req_ctx(ctx);
}

/*
 * An entry that the encoder inserts, or duplicates, is in the decoder's
 * table once the decoder has every instruction the encoder wrote: field
 * lines that refer to an entry the decoder never inserts, or to a newer
 * one, would name another entry, or one the decoder waits for (RFC 9204
 * 3.2.4). On stream 0, the encoder encodes the field line into an
 * instruction buffer that every instruction outgrows: the Duplicate
 * instruction of the draining entry, 31 entries back, takes 2 bytes. Each
 * allocation of that encoding fails in turn, then the field line is
 * encoded again. The decoder receives every instruction, and decodes each
 * field section that was encoded.
 */
static void
xqc_qpack_test_enc_ins_sweep(xqc_engine_t *engine, xqc_http_header_t *hdr,
    xqc_bool_t compat)
{
    long                    n;
    int                     failed;
    xqc_int_t               ret;
    xqc_var_buf_t          *ins;
    xqc_var_buf_t          *efs;
    xqc_var_buf_t          *efs_again;
    xqc_http_headers_t      hdrs = {hdr, 1, 1};
    xqc_qpack_test_peers_t  p;

    for (n = 1; n < 100; n++) {
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        xqc_qpack_test_peers_create(engine, &p);
#ifdef XQC_COMPAT_DUPLICATE
        xqc_qpack_set_compat_dup(p.enc, compat);
#endif
        efs = xqc_var_buf_create(256);
        efs_again = xqc_var_buf_create(256);
        CU_ASSERT_FATAL(efs != NULL && efs_again != NULL);

        xqc_var_buf_free(p.enc_bufs.enc_ins);
        p.enc_bufs.enc_ins = xqc_var_buf_create(1);
        CU_ASSERT_FATAL(p.enc_bufs.enc_ins != NULL);

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        ret = xqc_qpack_enc_headers(p.enc, 0, &hdrs, efs);
        xqc_test_alloc_count = -1;
        failed = xqc_test_alloc_failed;

        CU_ASSERT(xqc_qpack_enc_headers(p.enc, 0, &hdrs, efs_again)
                  == XQC_OK);

        ins = p.enc_bufs.enc_ins;
        CU_ASSERT(xqc_qpack_process_encoder(p.dec, ins->data,
                                            ins->data_len)
                  == ins->data_len);
        if (ret == XQC_OK) {
            xqc_qpack_test_peers_decode(&p, efs, hdr);
        }
        xqc_qpack_test_peers_decode(&p, efs_again, hdr);

        xqc_var_buf_free(efs);
        xqc_var_buf_free(efs_again);
        xqc_qpack_test_peers_destroy(&p);
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);

        if (!failed) {
            /* nothing failed */
            break;
        }
    }
    CU_ASSERT(n > 1);
}

void
xqc_test_qpack_enc_ins_alloc_failures(void)
{
    xqc_http_header_t hdr[] = {
        /* Insert with Literal Name */
        {
            .name   = {.iov_base = "x-literal", .iov_len = 9},
            .value  = {.iov_base = "inserted", .iov_len = 8},
        },
        /* Insert with Name Reference, to the static table */
        {
            .name   = {.iov_base = "content-type", .iov_len = 12},
            .value  = {.iov_base = "text/inserted", .iov_len = 13},
        },
        /* Insert with Name Reference, to the dynamic table */
        {
            .name   = {.iov_base = "f01", .iov_len = 3},
            .value  = {.iov_base = "inserted", .iov_len = 8},
        },
        /* Insert with Literal Name, of the name only */
        {
            .name   = {.iov_base = "x-name-only", .iov_len = 11},
            .value  = {.iov_base = "never indexed", .iov_len = 13},
            .flags  = XQC_HTTP_HEADER_FLAG_NEVER_INDEX_VALUE,
        },
        /* Duplicate */
        g_qpack_test_draining,
    };
    xqc_engine_t *engine = test_create_engine();
    size_t i;

    CU_ASSERT_FATAL(engine != NULL);
    for (i = 0; i < sizeof(hdr) / sizeof(hdr[0]); i++) {
        xqc_qpack_test_enc_ins_sweep(engine, &hdr[i], XQC_FALSE);
    }
#ifdef XQC_COMPAT_DUPLICATE
    /* Duplicate, with the copy of xqc_dtable_duplicate_compat() */
    xqc_qpack_test_enc_ins_sweep(engine, &g_qpack_test_draining, XQC_TRUE);
#endif
    xqc_engine_destroy(engine);
}

/*
 * A client engine with the h3 ALPN. The allocations that its connections
 * make to create their h3 connection, up to and including the QPACK
 * context, are counted from the h3 ALPN's conn_create_notify, with the
 * heap dirtied first, to the application's h3_conn_create_notify; the one
 * numbered g_qpack_test_h3c_fail_at fails.
 */
static long g_qpack_test_h3c_fail_at;
static int  g_qpack_test_h3c_created;

static ssize_t
xqc_qpack_test_h3c_write(const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, void *user_data)
{
    return size;
}

static void
xqc_qpack_test_h3c_set_timer(xqc_msec_t wake_after, void *user_data)
{
}

static int
xqc_qpack_test_h3c_create_notify(xqc_h3_conn_t *h3_conn,
    const xqc_cid_t *cid, void *h3c_user_data)
{
    xqc_test_alloc_count = -1;
    g_qpack_test_h3c_created++;
    return 0;
}

static int
xqc_qpack_test_h3c_conn_create_notify(xqc_connection_t *conn,
    const xqc_cid_t *cid, void *conn_user_data, void *conn_proto_data)
{
    int ret;

    xqc_qpack_test_dirty_heap();
    xqc_test_alloc_failed = 0;
    xqc_test_alloc_fail_at = g_qpack_test_h3c_fail_at;
    xqc_test_alloc_count = 0;
    ret = h3_conn_callbacks.conn_create_notify(conn, cid, conn_user_data,
                                               conn_proto_data);
    xqc_test_alloc_count = -1;
    return ret;
}

static xqc_engine_t *
xqc_qpack_test_h3c_engine(void)
{
    xqc_engine_t               *engine;
    xqc_h3_callbacks_t          h3_cbs;
    xqc_app_proto_callbacks_t   ap_cbs;
    xqc_engine_ssl_config_t     ssl;
    xqc_engine_callback_t       cb = {
        .log_callbacks = xqc_null_log_cb,
        .set_event_timer = xqc_qpack_test_h3c_set_timer,
    };
    xqc_transport_callbacks_t   tcbs = {
        .write_socket = xqc_qpack_test_h3c_write,
    };

    memset(&ssl, 0, sizeof(ssl));
    ssl.ciphers = XQC_TLS_CIPHERS;
    ssl.groups = XQC_TLS_GROUPS;
    engine = xqc_engine_create(XQC_ENGINE_CLIENT, NULL, &ssl, &cb, &tcbs,
                               NULL);
    CU_ASSERT_FATAL(engine != NULL);

    memset(&h3_cbs, 0, sizeof(h3_cbs));
    h3_cbs.h3c_cbs.h3_conn_create_notify = xqc_qpack_test_h3c_create_notify;
    CU_ASSERT_FATAL(xqc_h3_ctx_init(engine, &h3_cbs) == XQC_OK);

    memset(&ap_cbs, 0, sizeof(ap_cbs));
    ap_cbs.conn_cbs = h3_conn_callbacks;
    ap_cbs.conn_cbs.conn_create_notify = xqc_qpack_test_h3c_conn_create_notify;
    ap_cbs.stream_cbs = h3_stream_callbacks;
    CU_ASSERT_FATAL(xqc_engine_register_alpn(engine, XQC_ALPN_H3,
        strlen(XQC_ALPN_H3), &ap_cbs,
        xqc_engine_get_alpn_ctx(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3)))
        == XQC_OK);
    return engine;
}

static const xqc_cid_t *
xqc_qpack_test_h3c_connect(xqc_engine_t *engine)
{
    xqc_conn_settings_t         settings;
    xqc_conn_ssl_config_t       conn_ssl;
    struct sockaddr_in          peer;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&conn_ssl, 0, sizeof(conn_ssl));
    memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET;
    peer.sin_port = htons(4433);
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_qpack_test_h3c_created = 0;
    return xqc_h3_connect(engine, &settings, NULL, 0, "", 0, &conn_ssl,
                          (struct sockaddr *)&peer, sizeof(peer), NULL);
}

/*
 * Each allocation that xqc_qpack_create() makes fails in turn
 * (xqc_alloc_wrap.h), with the heap dirtied first: the creation fails, and
 * it frees what it allocated, with nothing else. The sweep ends with a run
 * in which nothing fails and the QPACK handler is created.
 */
void
xqc_test_qpack_create_alloc_failures(void)
{
    long            n;
    xqc_qpack_t    *qpk;
    xqc_engine_t   *engine = xqc_qpack_test_h3c_engine();
    xqc_ins_buf_t   ins_buf = { NULL, NULL };

    CU_ASSERT_FATAL(engine != NULL);

    for (n = 1; n < 1000; n++) {
        xqc_qpack_test_dirty_heap();
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        qpk = xqc_qpack_create(16 * 1024, 16 * 1024, engine->log, &ins_cb,
                               &ins_buf);
        xqc_test_alloc_count = -1;
        CU_ASSERT((qpk == NULL) == xqc_test_alloc_failed);
        xqc_qpack_destroy(qpk);
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);

        if (!xqc_test_alloc_failed) {
            /* nothing failed: the QPACK handler was created */
            break;
        }
    }
    CU_ASSERT(n > 1);

    xqc_engine_destroy(engine);
}


/*
 * Each allocation that an h3 client connection makes to create its h3
 * connection, up to and including its QPACK context, fails in turn: the
 * h3 connection is not created, xqc_h3_connect() fails, and once the
 * engine is destroyed nothing allocated since it was created is left.
 * The sweep ends with a run in which nothing fails and the h3 connection
 * is created.
 */
void
xqc_test_qpack_h3_conn_create_alloc_failures(void)
{
    long                n;
    int                 failed;
    const xqc_cid_t    *cid;
    xqc_engine_t       *engine;

    /* the first run makes the allocations made once per process */
    g_qpack_test_h3c_fail_at = 0;
    engine = xqc_qpack_test_h3c_engine();
    CU_ASSERT_FATAL(xqc_qpack_test_h3c_connect(engine) != NULL);
    xqc_engine_destroy(engine);

    for (n = 1; n < 1000; n++) {
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        engine = xqc_qpack_test_h3c_engine();
        g_qpack_test_h3c_fail_at = n;
        cid = xqc_qpack_test_h3c_connect(engine);
        g_qpack_test_h3c_fail_at = 0;
        failed = xqc_test_alloc_failed;
        CU_ASSERT((cid == NULL) == failed);
        CU_ASSERT(g_qpack_test_h3c_created == !failed);
        xqc_engine_destroy(engine);
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);

        if (!failed) {
            /* nothing failed: the h3 connection was created */
            break;
        }
    }
    CU_ASSERT(n > 1);
}

/*
 * RFC 9204 Section 4.3.1: the peer's encoder raises the capacity of the
 * empty dynamic table step by step up to SETTINGS_QPACK_MAX_TABLE_CAPACITY.
 * Each raise grows the decoder's table, and once the QPACK handler is
 * destroyed nothing that the raises allocated is left.
 */
void
xqc_test_qpack_dtable_cap_raises(void)
{
    uint64_t cap;
    xqc_qpack_t *qpk;
    xqc_engine_t *engine = xqc_qpack_test_h3c_engine();
    xqc_var_buf_t *ins = xqc_var_buf_create(32);
    xqc_ins_buf_t ins_buf = {NULL, NULL};

    CU_ASSERT_FATAL(engine != NULL && ins != NULL);

    xqc_test_alloc_live = 0;
    xqc_test_alloc_tracking = 1;
    qpk = xqc_qpack_create(16 * 1024, 16 * 1024, engine->log, &ins_cb,
                           &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);

    for (cap = 1; cap <= 16 * 1024; cap *= 2) {
        xqc_var_buf_clear(ins);
        CU_ASSERT(xqc_ins_write_set_dtable_cap(ins, cap) == XQC_OK);
        CU_ASSERT(xqc_qpack_process_encoder(qpk, ins->data, ins->data_len)
                  == ins->data_len);
    }

    xqc_qpack_destroy(qpk);
    xqc_test_alloc_tracking = 0;
    CU_ASSERT(xqc_test_alloc_live == 0);

    xqc_var_buf_free(ins);
    xqc_engine_destroy(engine);
}

/*
 * A capacity above SETTINGS_QPACK_MAX_TABLE_CAPACITY is an encoder stream
 * error (RFC 9204 Section 4.3.1), after raises that left the table empty,
 * and destroying the QPACK handler leaves nothing allocated.
 */
void
xqc_test_qpack_dtable_cap_above_max(void)
{
    xqc_qpack_t *qpk;
    xqc_engine_t *engine = xqc_qpack_test_h3c_engine();
    xqc_var_buf_t *ins = xqc_var_buf_create(32);
    xqc_ins_buf_t ins_buf = {NULL, NULL};

    CU_ASSERT_FATAL(engine != NULL && ins != NULL);

    xqc_test_alloc_live = 0;
    xqc_test_alloc_tracking = 1;
    qpk = xqc_qpack_create(16 * 1024, 16 * 1024, engine->log, &ins_cb,
                           &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);

    CU_ASSERT(xqc_ins_write_set_dtable_cap(ins, 64) == XQC_OK);
    CU_ASSERT(xqc_ins_write_set_dtable_cap(ins, 1024) == XQC_OK);
    CU_ASSERT(xqc_qpack_process_encoder(qpk, ins->data, ins->data_len)
              == ins->data_len);

    xqc_var_buf_clear(ins);
    CU_ASSERT(xqc_ins_write_set_dtable_cap(ins, 16 * 1024 + 1) == XQC_OK);
    CU_ASSERT(xqc_qpack_process_encoder(qpk, ins->data, ins->data_len) < 0);

    xqc_qpack_destroy(qpk);
    xqc_test_alloc_tracking = 0;
    CU_ASSERT(xqc_test_alloc_live == 0);

    xqc_var_buf_free(ins);
    xqc_engine_destroy(engine);
}

/*
 * Each allocation that xqc_dtable_duplicate() makes fails in turn, on a
 * new dynamic table holding one entry. When the insertion of the copy
 * fails, the error line prints the code that the duplication returns. The
 * sweep ends with a run in which nothing fails and the entry is copied.
 */
void
xqc_test_qpack_dtable_duplicate_log(void)
{
    long                 n;
    int                  logged = 0;
    char                *line;
    uint64_t             idx, new_idx;
    xqc_int_t            ret;
    xqc_dtable_t        *dt;
    xqc_log_t            log;
    xqc_log_callbacks_t  callbacks;
    xqc_qpack_test_log_t capture;
    const char          *prefix = "|duplicate error|ret:";

    for (n = 1; n < 1000; n++) {
        xqc_qpack_test_log_init(&log, &callbacks, &capture);
        dt = xqc_dtable_create(16, &log, 1);
        CU_ASSERT_FATAL(dt != NULL);
        CU_ASSERT_FATAL(xqc_dtable_set_capacity(dt, 4096) == XQC_OK);
        CU_ASSERT_FATAL(xqc_dtable_add(dt, (unsigned char *)"name", 4,
                                       (unsigned char *)"value", 5, &idx)
                        == XQC_OK);
        capture.len = 0;
        capture.buf[0] = '\0';

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        ret = xqc_dtable_duplicate(dt, idx, &new_idx);
        xqc_test_alloc_count = -1;

        line = strstr(capture.buf, prefix);
        if (line != NULL) {
            logged++;
            CU_ASSERT(ret != XQC_OK);
            CU_ASSERT(strtol(line + strlen(prefix), NULL, 10) == ret);
        }
        xqc_dtable_free(dt);

        if (!xqc_test_alloc_failed) {
            /* nothing failed: the entry was copied */
            CU_ASSERT(ret == XQC_OK && new_idx == idx + 1);
            CU_ASSERT(line == NULL);
            break;
        }
    }
    CU_ASSERT(n > 1);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT(logged > 0);
#endif
}

/* more field lines than an empty header array first holds */
#define XQC_QPACK_TEST_LINES (XQC_H3_REQUEST_INITIAL_HEADERS_CAPACITY + 8)

/*
 * Each allocation that xqc_qpack_dec_headers() makes while it decodes a
 * field section into an empty header array fails in turn, those of the
 * array and of its growth included: the decoding fails, no header is
 * written beyond the array, and freeing the headers and the decoding
 * context leaves nothing allocated. The sweep ends with a run that decodes
 * every line.
 */
void
xqc_test_qpack_dec_headers_alloc_failures(void)
{
    /*
     * RFC 9204 Section 4.3: Set Dynamic Table Capacity to 4096, then
     * Insert with Literal Name "x-a" and an empty value. Copying an empty
     * value from the dynamic table allocates its terminator after the name.
     */
    unsigned char      ins[] = {0x3f, 0xe1, 0x1f, 0x43, 'x', '-', 'a', 0x00};
    unsigned char      section[2 + XQC_QPACK_TEST_LINES];
    xqc_var_buf_t     *enc_ins = xqc_var_buf_create(16384);
    xqc_var_buf_t     *dec_ins = xqc_var_buf_create(16384);
    xqc_ins_buf_t      ins_buf = {enc_ins, dec_ins};
    xqc_engine_t      *engine = xqc_qpack_test_h3c_engine();
    xqc_qpack_t       *qpk;
    xqc_rep_ctx_t     *req_ctx;
    xqc_http_headers_t headers;
    xqc_bool_t         blocked;
    ssize_t            read;
    long               n;

    CU_ASSERT_FATAL(engine != NULL && enc_ins != NULL && dec_ins != NULL);
    qpk = xqc_qpack_create(16 * 1024, 16 * 1024, engine->log, &ins_cb,
                           &ins_buf);
    CU_ASSERT_FATAL(qpk != NULL);
    CU_ASSERT_FATAL(xqc_qpack_process_encoder(qpk, ins, sizeof(ins))
                    == sizeof(ins));

    /*
     * Section 4.5.1: an encoded Required Insert Count of 2 (one entry, with
     * at most 512 entries) and a Delta Base of 0; then Section 4.5.2
     * Indexed Field Lines of relative index 0, the entry inserted.
     */
    section[0] = 0x02;
    section[1] = 0x00;
    memset(section + 2, 0x80, XQC_QPACK_TEST_LINES);

    for (n = 1; n < 1000; n++) {
        xqc_test_alloc_live = 0;
        xqc_test_alloc_tracking = 1;
        xqc_h3_headers_initial(&headers);
        req_ctx = xqc_qpack_create_req_ctx(0);
        CU_ASSERT_FATAL(req_ctx != NULL);
        blocked = XQC_FALSE;

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = n;
        xqc_test_alloc_count = 0;
        read = xqc_qpack_dec_headers(qpk, req_ctx, section, sizeof(section),
                                     &headers, XQC_H3_MAX_FIELD_SECTION_SIZE,
                                     XQC_FALSE, &blocked);
        xqc_test_alloc_count = -1;
        CU_ASSERT(headers.count <= headers.capacity);
        CU_ASSERT((read == sizeof(section)) == !xqc_test_alloc_failed);
        CU_ASSERT(xqc_test_alloc_failed
                  || headers.count == XQC_QPACK_TEST_LINES);
        CU_ASSERT(!blocked);

        xqc_h3_headers_free(&headers);
        xqc_qpack_destroy_req_ctx(req_ctx);
        xqc_test_alloc_tracking = 0;
        CU_ASSERT(xqc_test_alloc_live == 0);

        if (!xqc_test_alloc_failed) {
            /* nothing failed: every line was decoded */
            break;
        }
    }
    CU_ASSERT(n > XQC_QPACK_TEST_LINES);

    xqc_qpack_destroy(qpk);
    xqc_var_buf_free(enc_ins);
    xqc_var_buf_free(dec_ins);
    xqc_engine_destroy(engine);
}

#else

void
xqc_test_qpack_enc_ins_alloc_failures(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

void
xqc_test_qpack_create_alloc_failures(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

void
xqc_test_qpack_dtable_cap_raises(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

void
xqc_test_qpack_dtable_cap_above_max(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

void
xqc_test_qpack_h3_conn_create_alloc_failures(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

void
xqc_test_qpack_dtable_duplicate_log(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

void
xqc_test_qpack_dec_headers_alloc_failures(void)
{
    /* needs the linker's --wrap (see tests/CMakeLists.txt) */
}

#endif
