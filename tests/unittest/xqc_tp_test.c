/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_tp_test.h"
#include "src/tls/xqc_tls_common.h"
#include "xqc_common_test.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_transport_params.h"

#include <CUnit/CUnit.h>

/* transport parameter from server */
#define XQC_TEST_DECODE_TP_BUF "\x44\xd4\x08\x8c\x46\xe0\xc9\x1b\x81\x88\x22\x05"                 \
                               "\x04\x80\x08\x00\x00\x06\x04\x80\x08\x00\x00\x07\x04\x80\x08\x00" \
                               "\x00\x04\x04\x80\x0c\x00\x00\x08\x02\x40\x64\x09\x02\x40\x64\x01" \
                               "\x04\x80\x00\x75\x30\x03\x02\x45\xac\x0b\x01\x1a\x0c\x00\x02\x10" \
                               "\xeb\x46\xd4\xff\xd2\x14\x26\xe4\xea\x6f\x84\xd8\xcd\x6b\xf5\xa1" \
                               "\x00\x08\x0b\xf7\xbe\xf4\x06\x7a\xa1\xb7\x0e\x01\x04\x0f\x04\xec" \
                               "\x86\xa2\xa7\x20\x01\x00"

char test_encode_tp_buf[XQC_MAX_TRANSPORT_PARAM_BUF_LEN];

void
xqc_test_encode_transport_params()
{
    xqc_int_t ret = XQC_OK;
    size_t nwrite = 0;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_transport_params_t params;
    memset(&params, 0, sizeof(xqc_transport_params_t));

    ret = xqc_conn_get_local_transport_params(conn, &params);
    CU_ASSERT(ret == XQC_OK);

    ret = xqc_encode_transport_params(&params, XQC_TP_TYPE_CLIENT_HELLO, test_encode_tp_buf,
                                      XQC_MAX_TRANSPORT_PARAM_BUF_LEN, &nwrite);
    CU_ASSERT(ret == XQC_OK && nwrite > 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_decode_transport_params()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_transport_params_t params;
    memset(&params, 0, sizeof(xqc_transport_params_t));

    xqc_int_t ret = xqc_decode_transport_params(&params,
                                                XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                                XQC_TEST_DECODE_TP_BUF,
                                                sizeof(XQC_TEST_DECODE_TP_BUF) - 1);
    CU_ASSERT(ret == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_encrypted_extensions()
{
    xqc_engine_t *engine = test_create_engine_server();
    CU_ASSERT(engine != NULL);

    xqc_transport_params_t params;
    memset(&params, 0, sizeof(xqc_transport_params_t));

    uint8_t test_stateless_reset_token[XQC_STATELESS_RESET_TOKENLEN] = {0};
    xqc_cid_t test_odcid, test_iscid, test_rscid, test_pacid;
    xqc_generate_cid(engine, NULL, &test_odcid, 0);
    xqc_generate_cid(engine, NULL, &test_iscid, 0);
    xqc_generate_cid(engine, NULL, &test_rscid, 0);
    xqc_generate_cid(engine, NULL, &test_pacid, 0);

    params.initial_max_stream_data_bidi_local = 16 * 1024 * 1024;
    params.initial_max_stream_data_bidi_remote = 16 * 1024 * 1024;
    params.initial_max_stream_data_uni = 16 * 1024 * 1024;
    params.initial_max_data = 16 * 1024 * 1024 * 2;
    params.initial_max_streams_bidi = 1024;
    params.initial_max_streams_uni = 1024;
    params.max_idle_timeout = XQC_CONN_DEFAULT_IDLE_TIMEOUT - 1;
    params.max_udp_payload_size = XQC_CONN_MAX_UDP_PAYLOAD_SIZE - 1;

    params.stateless_reset_token_present = 1;
    memcpy(params.stateless_reset_token, test_stateless_reset_token, sizeof(params.stateless_reset_token));

    params.ack_delay_exponent = XQC_DEFAULT_ACK_DELAY_EXPONENT + 1;
    params.disable_active_migration = 1;
    params.max_ack_delay = XQC_DEFAULT_MAX_ACK_DELAY + 1;
    params.active_connection_id_limit = XQC_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT + 1;
    params.no_crypto = 1;
    params.enable_multipath = 1;

    xqc_cid_set(&params.preferred_address.cid, test_pacid.cid_buf, test_pacid.cid_len);
    memcpy(params.preferred_address.stateless_reset_token, test_stateless_reset_token, sizeof(params.stateless_reset_token));
    params.preferred_address_present = 1;

    xqc_cid_set(&params.original_dest_connection_id, test_odcid.cid_buf, test_odcid.cid_len);
    params.original_dest_connection_id_present = 1;

    xqc_cid_set(&params.initial_source_connection_id, test_iscid.cid_buf, test_iscid.cid_len);
    params.initial_source_connection_id_present = 1;

    xqc_cid_set(&params.retry_source_connection_id, test_rscid.cid_buf, test_rscid.cid_len);
    params.retry_source_connection_id_present = 1;

    xqc_int_t ret = XQC_OK;
    size_t nwrite = 0;

    ret = xqc_encode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS, test_encode_tp_buf,
                                      XQC_MAX_TRANSPORT_PARAM_BUF_LEN, &nwrite);
    CU_ASSERT(ret == XQC_OK && nwrite > 0);

    xqc_transport_params_t dec_params;
    memset(&dec_params, 0, sizeof(xqc_transport_params_t));

    ret = xqc_decode_transport_params(&dec_params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                     test_encode_tp_buf, nwrite);
    CU_ASSERT(ret == XQC_OK);

    xqc_engine_destroy(engine);
}

void
xqc_test_transport_params()
{
    xqc_test_encode_transport_params();
    xqc_test_decode_transport_params();

    xqc_test_encrypted_extensions();
}

/* RFC 9000 Section 18.2: retry_source_connection_id is server-only. */
void
xqc_test_retry_scid_decode_role(void)
{
    uint8_t tp[] = {
        XQC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID, 0x01, 0xab
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.retry_source_connection_id_present, 1);
    CU_ASSERT_EQUAL(params.retry_source_connection_id.cid_len, 1);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_CLIENT_HELLO,
                                      tp, sizeof(tp));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/* RFC 9000 Section 18.2: absent max_ack_delay defaults to 25 milliseconds. */
void
xqc_test_max_ack_delay_default_when_absent(void)
{
    uint8_t tp[] = {
        XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION, 0x00
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.disable_active_migration, 1);
    CU_ASSERT_EQUAL(params.max_ack_delay, XQC_DEFAULT_MAX_ACK_DELAY);
}

/* RFC 9000 Section 18.2: max_ack_delay values below 2^14 are valid. */
void
xqc_test_max_ack_delay_valid_boundary(void)
{
    uint8_t tp[] = {
        XQC_TRANSPORT_PARAM_MAX_ACK_DELAY, 0x02, 0x7f, 0xff
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.max_ack_delay, 16383);
}

/* RFC 9000 Section 18.2: max_ack_delay values of 2^14 or more are invalid. */
void
xqc_test_max_ack_delay_invalid_boundary(void)
{
    uint8_t tp[] = {
        XQC_TRANSPORT_PARAM_MAX_ACK_DELAY, 0x04,
        0x80, 0x00, 0x40, 0x00
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));

    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/* RFC 9000 Section 18.2: max_udp_payload_size is at least 1200. */
void
xqc_test_max_udp_payload_size_valid_boundary(void)
{
    uint8_t tp_absent[] = {
        XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION, 0x00
    };
    uint8_t tp_minimum[] = {
        XQC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE, 0x02, 0x44, 0xb0
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_absent, sizeof(tp_absent));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.max_udp_payload_size,
                    XQC_DEFAULT_MAX_UDP_PAYLOAD_SIZE);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_minimum, sizeof(tp_minimum));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.max_udp_payload_size,
                    XQC_MIN_UDP_PAYLOAD_SIZE);
}

/* RFC 9000 Section 18.2: max_udp_payload_size below 1200 is invalid. */
void
xqc_test_max_udp_payload_size_invalid_boundary(void)
{
    uint8_t tp_below_minimum[] = {
        XQC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE, 0x02, 0x44, 0xaf
    };
    uint8_t tp_zero[] = {
        XQC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE, 0x01, 0x00
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_below_minimum,
                                      sizeof(tp_below_minimum));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_zero, sizeof(tp_zero));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/*
 * ============================================================================
 * Tests for xqc_conn_check_transport_params (RFC 9000 Section 7.3)
 *
 * Coverage matrix (server / client x ISCID / ODCID / RSCID x present / value):
 *   1  server: client did not send ISCID                  -> reject
 *   2  server: client sent ISCID with wrong value          -> reject
 *   3  server: client sent ISCID with correct value        -> accept
 *   4  server: client illegally sent server-only ODCID     -> reject
 *   5  client: server did not send ISCID                   -> reject
 *   6  client: server sent ISCID with wrong value          -> reject
 *   7  client: server did not send ODCID                   -> reject
 *   8  client: server sent ODCID with wrong value          -> reject
 *   9  client: ISCID + ODCID correct, no Retry             -> accept
 *  10  client: Retry happened, server omitted RSCID        -> reject
 *  11  client: Retry happened, RSCID value mismatched      -> reject
 *  12  client: Retry happened, all three CIDs correct      -> accept
 *  13  client: no Retry, but server illegally sent RSCID   -> reject
 * ============================================================================
 */

/* Build a minimally-valid baseline transport-parameter struct that already
 * satisfies the unrelated `parameters MUST NOT be larger than 2^60` check,
 * leaving each test case free to mutate only the CID-related fields. */
static void
xqc_tp_test_init_baseline(xqc_transport_params_t *params)
{
    memset(params, 0, sizeof(*params));
    params->initial_max_streams_bidi = 1024;
    params->initial_max_streams_uni = 1024;
    params->initial_max_stream_data_bidi_local = 16 * 1024;
    params->initial_max_stream_data_bidi_remote = 16 * 1024;
    params->initial_max_stream_data_uni = 16 * 1024;
}

/* ----------------------------------------------------------------------
 * Test fixture helpers
 *
 * `xqc_conn_check_transport_params` only reads the following connection
 * fields: conn_type, conn_flag, original_dcid, dcid_set.current_dcid,
 * retry_scid, log, engine. It is therefore safe to reuse a client-side
 * connection produced by test_engine_connect() and merely flip conn_type
 * to XQC_CONN_TYPE_SERVER for server-side cases — this avoids dragging in
 * the heavy xqc_conn_server_create() handshake-state machinery.
 * ---------------------------------------------------------------------- */

static xqc_connection_t *
xqc_tp_test_make_conn(xqc_conn_type_t role, xqc_cid_t *out_peer_scid)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* normalise the connection role for the test */
    conn->conn_type = role;
    conn->conn_flag &= ~XQC_CONN_FLAG_RETRY_RECVD;
    conn->retry_scid.cid_len = 0;

    /* deterministic peer SCID so tests can construct the matching ISCID */
    xqc_cid_t peer_scid;
    xqc_generate_cid(conn->engine, NULL, &peer_scid, 0);

    if (role == XQC_CONN_TYPE_SERVER) {
        /* on a real server, conn->dcid_set.current_dcid holds the client's
         * SCID (xqc_packet_parse_cid reverses pkt SCID→endpoint dcid,
         * then xqc_conn_create stores it as current_dcid). Populate it
         * here so that an ISCID echoed back by the (simulated) client can
         * be compared against it. */
        xqc_cid_copy(&conn->dcid_set.current_dcid, &peer_scid);
    } else {
        /* on a real client, conn->dcid_set.current_dcid stores the SCID of
         * the server's first Initial after xqc_conn_confirm_cid runs. */
        xqc_cid_copy(&conn->dcid_set.current_dcid, &peer_scid);
    }

    if (out_peer_scid) {
        xqc_cid_copy(out_peer_scid, &peer_scid);
    }
    return conn;
}

/* ---------- server-side cases (1..4) ---------- */

static void
xqc_tp_test_check_server_iscid_absent(void)
{
    xqc_cid_t peer_scid;
    xqc_connection_t *conn = xqc_tp_test_make_conn(XQC_CONN_TYPE_SERVER, &peer_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    /* leave initial_source_connection_id_present = 0 */
    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_server_iscid_mismatch(void)
{
    xqc_cid_t peer_scid, wrong_iscid;
    xqc_connection_t *conn = xqc_tp_test_make_conn(XQC_CONN_TYPE_SERVER, &peer_scid);
    xqc_generate_cid(conn->engine, NULL, &wrong_iscid, 0);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, wrong_iscid.cid_buf, wrong_iscid.cid_len);
    params.initial_source_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_server_iscid_match(void)
{
    xqc_cid_t peer_scid;
    xqc_connection_t *conn = xqc_tp_test_make_conn(XQC_CONN_TYPE_SERVER, &peer_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, peer_scid.cid_buf, peer_scid.cid_len);
    params.initial_source_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_server_rejects_server_only_param(void)
{
    xqc_cid_t peer_scid, leaked_odcid;
    xqc_connection_t *conn = xqc_tp_test_make_conn(XQC_CONN_TYPE_SERVER, &peer_scid);
    xqc_generate_cid(conn->engine, NULL, &leaked_odcid, 0);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, peer_scid.cid_buf, peer_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    /* client illegally sends a server-only parameter */
    xqc_cid_set(&params.original_dest_connection_id, leaked_odcid.cid_buf, leaked_odcid.cid_len);
    params.original_dest_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

/* shorthand for the client-side helper */
static xqc_connection_t *
xqc_tp_test_make_client_conn(xqc_cid_t *out_server_scid)
{
    return xqc_tp_test_make_conn(XQC_CONN_TYPE_CLIENT, out_server_scid);
}

/* ---------- client-side cases (5..13) ---------- */

static void
xqc_tp_test_check_client_iscid_absent(void)
{
    xqc_cid_t server_scid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    /* leave initial_source_connection_id_present = 0 */
    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_iscid_mismatch(void)
{
    xqc_cid_t server_scid, wrong_iscid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);
    xqc_generate_cid(conn->engine, NULL, &wrong_iscid, 0);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, wrong_iscid.cid_buf, wrong_iscid.cid_len);
    params.initial_source_connection_id_present = 1;
    /* even if ODCID is correct, ISCID mismatch must reject */
    xqc_cid_set(&params.original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params.original_dest_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_odcid_absent(void)
{
    xqc_cid_t server_scid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    /* leave original_dest_connection_id_present = 0 */

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_odcid_mismatch(void)
{
    xqc_cid_t server_scid, wrong_odcid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);
    xqc_generate_cid(conn->engine, NULL, &wrong_odcid, 0);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    xqc_cid_set(&params.original_dest_connection_id, wrong_odcid.cid_buf, wrong_odcid.cid_len);
    params.original_dest_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_all_match_no_retry(void)
{
    xqc_cid_t server_scid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    xqc_cid_set(&params.original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params.original_dest_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_retry_rscid_absent(void)
{
    xqc_cid_t server_scid, retry_scid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);
    xqc_generate_cid(conn->engine, NULL, &retry_scid, 0);

    /* simulate having received a Retry: set the flag and retry_scid */
    conn->conn_flag |= XQC_CONN_FLAG_RETRY_RECVD;
    xqc_cid_copy(&conn->retry_scid, &retry_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    xqc_cid_set(&params.original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params.original_dest_connection_id_present = 1;
    /* server omitted retry_source_connection_id */

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_retry_rscid_mismatch(void)
{
    xqc_cid_t server_scid, retry_scid, wrong_rscid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);
    xqc_generate_cid(conn->engine, NULL, &retry_scid, 0);
    xqc_generate_cid(conn->engine, NULL, &wrong_rscid, 0);

    conn->conn_flag |= XQC_CONN_FLAG_RETRY_RECVD;
    xqc_cid_copy(&conn->retry_scid, &retry_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    xqc_cid_set(&params.original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params.original_dest_connection_id_present = 1;
    xqc_cid_set(&params.retry_source_connection_id, wrong_rscid.cid_buf, wrong_rscid.cid_len);
    params.retry_source_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_retry_all_match(void)
{
    xqc_cid_t server_scid, retry_scid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);
    xqc_generate_cid(conn->engine, NULL, &retry_scid, 0);

    conn->conn_flag |= XQC_CONN_FLAG_RETRY_RECVD;
    xqc_cid_copy(&conn->retry_scid, &retry_scid);

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    xqc_cid_set(&params.original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params.original_dest_connection_id_present = 1;
    xqc_cid_set(&params.retry_source_connection_id, retry_scid.cid_buf, retry_scid.cid_len);
    params.retry_source_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == XQC_OK);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_tp_test_check_client_no_retry_but_rscid_present(void)
{
    xqc_cid_t server_scid, ghost_rscid;
    xqc_connection_t *conn = xqc_tp_test_make_client_conn(&server_scid);
    xqc_generate_cid(conn->engine, NULL, &ghost_rscid, 0);

    /* deliberately do NOT set XQC_CONN_FLAG_RETRY_RECVD */

    xqc_transport_params_t params;
    xqc_tp_test_init_baseline(&params);
    xqc_cid_set(&params.initial_source_connection_id, server_scid.cid_buf, server_scid.cid_len);
    params.initial_source_connection_id_present = 1;
    xqc_cid_set(&params.original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params.original_dest_connection_id_present = 1;
    /* server illegally attaches retry_source_connection_id without sending Retry */
    xqc_cid_set(&params.retry_source_connection_id, ghost_rscid.cid_buf, ghost_rscid.cid_len);
    params.retry_source_connection_id_present = 1;

    CU_ASSERT(xqc_conn_check_transport_params(conn, &params) == -XQC_TLS_TRANSPORT_PARAM);

    xqc_engine_destroy(conn->engine);
}

/*
 * Test: reject TP CID fields exceeding XQC_MAX_CID_LEN (20 bytes).
 * Constructs raw TP buffers with oversized CID to trigger the length check.
 */
void
xqc_test_tp_cid_overflow(void)
{
    xqc_transport_params_t params;
    xqc_int_t ret;

    /*
     * TP wire format: varint(param_type) + varint(param_len) + data[param_len]
     * initial_source_connection_id = 0x0f, length = 21 (exceeds XQC_MAX_CID_LEN=20)
     */
    uint8_t tp_iscid_overflow[] = {
        0x0f,                                       /* param_type = initial_source_connection_id */
        0x15,                                       /* param_len = 21 (> 20) */
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,  /* 21 bytes of fake CID data */
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_iscid_overflow, sizeof(tp_iscid_overflow));
    CU_ASSERT(ret != XQC_OK);

    /*
     * original_destination_connection_id = 0x00, length = 21
     */
    uint8_t tp_odcid_overflow[] = {
        0x00,                                       /* param_type = original_dest_connection_id */
        0x15,                                       /* param_len = 21 */
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_odcid_overflow, sizeof(tp_odcid_overflow));
    CU_ASSERT(ret != XQC_OK);

    /*
     * retry_source_connection_id = 0x10, length = 21
     * 0x10 as varint: two-byte encoding 0x40 0x10
     */
    uint8_t tp_rscid_overflow[] = {
        0x40, 0x10,                                 /* param_type = retry_source_connection_id (2-byte varint) */
        0x15,                                       /* param_len = 21 */
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_rscid_overflow, sizeof(tp_rscid_overflow));
    CU_ASSERT(ret != XQC_OK);

    /* Boundary: exactly 20 bytes should succeed (initial_source_connection_id) */
    uint8_t tp_iscid_boundary[] = {
        0x0f,                                       /* param_type = initial_source_connection_id */
        0x14,                                       /* param_len = 20 (== XQC_MAX_CID_LEN) */
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_iscid_boundary, sizeof(tp_iscid_boundary));
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(params.initial_source_connection_id.cid_len == 20);
}

/*
 * RFC 9000 §18.2: active_connection_id_limit MUST be at least 2.
 * Verify that decoding a value of 0 or 1 returns an error.
 */
void
xqc_test_active_cid_limit_minimum(void)
{
    xqc_transport_params_t params;
    xqc_int_t ret;

    /*
     * Construct a minimal ENCRYPTED_EXTENSIONS transport parameter buffer
     * containing only active_connection_id_limit = 1 (varint encoded).
     *   param_type  = 0x0e (XQC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT)
     *   param_len   = 0x01
     *   param_value = 0x01 (varint for 1)
     */
    uint8_t tp_acl_one[] = {
        0x0e,   /* param_type = active_connection_id_limit */
        0x01,   /* param_len = 1 */
        0x01    /* value = 1 */
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_acl_one, sizeof(tp_acl_one));
    CU_ASSERT(ret != XQC_OK);

    /* Also verify value = 0 is rejected */
    uint8_t tp_acl_zero[] = {
        0x0e,   /* param_type = active_connection_id_limit */
        0x01,   /* param_len = 1 */
        0x00    /* value = 0 */
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_acl_zero, sizeof(tp_acl_zero));
    CU_ASSERT(ret != XQC_OK);

    /* Boundary: value = 2 should succeed */
    uint8_t tp_acl_two[] = {
        0x0e,   /* param_type = active_connection_id_limit */
        0x01,   /* param_len = 1 */
        0x02    /* value = 2 */
    };

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp_acl_two, sizeof(tp_acl_two));
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(params.active_connection_id_limit == 2);
}

void
xqc_test_check_transport_params_cids(void)
{
    /* server-side */
    xqc_tp_test_check_server_iscid_absent();
    xqc_tp_test_check_server_iscid_mismatch();
    xqc_tp_test_check_server_iscid_match();
    xqc_tp_test_check_server_rejects_server_only_param();

    /* client-side */
    xqc_tp_test_check_client_iscid_absent();
    xqc_tp_test_check_client_iscid_mismatch();
    xqc_tp_test_check_client_odcid_absent();
    xqc_tp_test_check_client_odcid_mismatch();
    xqc_tp_test_check_client_all_match_no_retry();
    xqc_tp_test_check_client_retry_rscid_absent();
    xqc_tp_test_check_client_retry_rscid_mismatch();
    xqc_tp_test_check_client_retry_all_match();
    xqc_tp_test_check_client_no_retry_but_rscid_present();
}

/* draft-smith-quic-receive-ts: receive_timestamps_exponent is at most 20. */
void
xqc_test_tp_receive_timestamps_exponent(void)
{
    uint8_t tp[] = {
        0x8f, 0xf0, 0xa0, 0x03, 0x01, 0x14 /* 0xff0a003 = 20 */
    };
    uint8_t too_large[] = {
        0x8f, 0xf0, 0xa0, 0x03, 0x01, 0x15 /* 0xff0a003 = 21 */
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.legacy_ts_exponent, 20);
    CU_ASSERT_EQUAL(params.receive_timestamps_exponent, 0);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      too_large, sizeof(too_large));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/* A receive_timestamps_exponent value that ends inside its varint. */
void
xqc_test_tp_receive_timestamps_exponent_truncated(void)
{
    uint8_t empty[] = {0x8f, 0xf0, 0xa0, 0x03, 0x00};
    /* 0x40 starts a two-byte varint, but the value is one byte long */
    uint8_t                cut[] = {0x8f, 0xf0, 0xa0, 0x03, 0x01, 0x40};
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      empty, sizeof(empty));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      cut, sizeof(cut));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

#ifdef XQC_ENABLE_FEC
/* A FEC scheme list: its length, then each scheme, unknown ones skipped. */
void
xqc_test_tp_fec_schemes(void)
{
    /* encoder schemes: XOR, the unknown 7, Reed-Solomon */
    uint8_t encoder[] = {0x80, 0xfe, 0xce, 0x01, 0x04, 0x03, 0x0b, 0x07, 0x08};
    /* decoder schemes: packet mask */
    uint8_t decoder[] = {0x80, 0xfe, 0xcd, 0x02, 0x02, 0x01, 0x0c};
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      encoder, sizeof(encoder));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.enable_encode_fec, 1);
    CU_ASSERT_EQUAL(params.fec_encoder_schemes_num, 2);
    CU_ASSERT_EQUAL(params.fec_encoder_schemes[0], XQC_XOR_CODE);
    CU_ASSERT_EQUAL(params.fec_encoder_schemes[1], XQC_REED_SOLOMON_CODE);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      decoder, sizeof(decoder));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.enable_decode_fec, 1);
    CU_ASSERT_EQUAL(params.fec_decoder_schemes_num, 1);
    CU_ASSERT_EQUAL(params.fec_decoder_schemes[0], XQC_PACKET_MASK_CODE);
}

/* FEC scheme lists that end before their length or a scheme does. */
void
xqc_test_tp_fec_schemes_truncated(void)
{
    uint8_t no_length[] = {0x80, 0xfe, 0xce, 0x01, 0x00};
    /* two encoder schemes announced, one present */
    uint8_t short_encoder[] = {0x80, 0xfe, 0xce, 0x01, 0x02, 0x02, 0x0b};
    /* two decoder schemes announced, one present */
    uint8_t short_decoder[] = {0x80, 0xfe, 0xcd, 0x02, 0x02, 0x02, 0x08};
    /* 0x40 starts a two-byte scheme that the value cuts */
    uint8_t  cut_scheme[] = {0x80, 0xfe, 0xce, 0x01, 0x02, 0x01, 0x40};
    uint8_t *cases[] = {no_length, short_encoder, short_decoder, cut_scheme};
    size_t   lens[] = {sizeof(no_length), sizeof(short_encoder),
                       sizeof(short_decoder), sizeof(cut_scheme)};
    xqc_transport_params_t params;
    size_t                 i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(&params, 0, sizeof(params));
        CU_ASSERT_EQUAL(
            xqc_decode_transport_params(
                &params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS, cases[i], lens[i]),
            -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
    }
}
#endif

/*
 * RFC 9000 Section 18: the Transport Parameter Length field gives the length
 * of the value in bytes, so a value whose own encoding is longer than the
 * declared length is malformed. The decoder is confined to the declared
 * length, so such a value cannot borrow bytes from the following parameter;
 * it is refused with TRANSPORT_PARAMETER_ERROR instead.
 */
void
xqc_test_tp_value_not_longer_than_len(void)
{
    /* initial_max_data declares one value byte, but 0x40 begins a two-byte
     * varint, which would borrow the following 0x1f. */
    uint8_t spill[] = {
        XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA, 0x01, 0x40, 0x1f
    };
    /* the spill would also make 0x04 serve as the next parameter's id. */
    uint8_t spill_desync[] = {
        XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA, 0x01, 0x40,
        XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA, 0x01, 0x05
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      spill, sizeof(spill));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      spill_desync, sizeof(spill_desync));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/*
 * RFC 9000 Section 18: a Transport Parameter Length that runs past the end of
 * the extension is malformed, however large it is. 2^32 and 2^32 + 1 wrap a
 * 32-bit pointer back to the value itself, so these cases also check that the
 * length is compared with the bytes left rather than added to a pointer. A
 * length of exactly the bytes left is accepted.
 */
void
xqc_test_tp_len_past_end(void)
{
    /* a reserved parameter (31 * N + 27) of length 2^32 with no value */
    uint8_t unknown[] = {
        0x1b, 0xc0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 /* 2^32 */
    };
    /* initial_max_data (0x04) of length 2^32 + 1 with a one-byte value */
    uint8_t known[] = {
        0x04, 0xc0, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x05 /* value */
    };
    /* the largest length a varint can hold, 2^62 - 1 */
    uint8_t largest[] = {
        0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff /* 2^62 - 1 */
    };
    /* a reserved parameter whose length is exactly the bytes left */
    uint8_t exact[] = {0x1b, 0x02, 0xaa, 0xbb};

    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_CLIENT_HELLO, exact,
                                      sizeof(exact));
    CU_ASSERT_EQUAL(ret, XQC_OK);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_CLIENT_HELLO,
                                      unknown, sizeof(unknown));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_CLIENT_HELLO, known,
                                      sizeof(known));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      largest, sizeof(largest));
    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/*
 * A well-formed value whose varint length equals the declared length decodes
 * correctly, including when it is the last parameter in the buffer (confining
 * the decode to the declared length must not truncate a legitimate value).
 */
void
xqc_test_tp_value_matches_len_decodes(void)
{
    /* a two-byte varint (0x40 0x1f = 31) with a matching declared length,
     * followed by, then preceded by, another parameter. */
    uint8_t first[] = {
        XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA, 0x02, 0x40, 0x1f,
        XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION, 0x00
    };
    uint8_t last[] = {
        XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION, 0x00,
        XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA, 0x02, 0x40, 0x1f
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      first, sizeof(first));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.initial_max_data, 31);
    CU_ASSERT_EQUAL(params.disable_active_migration, 1);

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params,
                                      XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      last, sizeof(last));
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.initial_max_data, 31);
    CU_ASSERT_EQUAL(params.disable_active_migration, 1);
}

/*
 * draft-smith-quic-receive-ts-01 Section 6: max_receive_timestamps_per_ack
 * has no upper bound; a peer asking for more timestamps than xquic writes
 * in a frame is no transport parameter error.
 */
void
xqc_test_max_receive_timestamps_per_ack_large(void)
{
    uint8_t tp[] = {
        0x8f, 0xf0, 0xa0, 0x04, 0x01, 0x02, /* extended_ack_features: 2 */
        0x8f, 0xf0, 0xa0, 0x02, 0x02, 0x41,
        0x00 /* max_receive_timestamps_per_ack: 256 */
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(params.extended_ack_features, 2);
    CU_ASSERT_EQUAL(params.legacy_max_timestamps, 256);
    CU_ASSERT_EQUAL(params.max_receive_timestamps_per_ack, 0);
}

/*
 * draft-smith-quic-receive-ts-01 Section 6: max_receive_timestamps_per_ack
 * is one variable-length integer. The 256 above followed by one more byte
 * of the declared length is refused with TRANSPORT_PARAMETER_ERROR instead
 * of being read as 256 with that byte skipped.
 */
void
xqc_test_max_receive_timestamps_per_ack_trailing_byte(void)
{
    uint8_t tp[] = {
        0x8f, 0xf0, 0xa0, 0x04, 0x01, 0x02, /* extended_ack_features: 2 */
        0x8f, 0xf0, 0xa0, 0x02, 0x03, 0x41,
        0x00, /* max_receive_timestamps_per_ack: 256 */
        0x00  /* a trailing byte within the declared length */
    };
    xqc_transport_params_t params;
    xqc_int_t              ret;

    memset(&params, 0, sizeof(params));
    ret = xqc_decode_transport_params(&params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS,
                                      tp, sizeof(tp));

    CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);
}

/* an initial_max_path_id transport parameter holding value */
static size_t
xqc_test_tp_init_max_path_id(uint8_t *buf, uint64_t value)
{
    uint8_t *p = buf;

    p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_INIT_MAX_PATH_ID_V10);
    p = xqc_put_varint(p, xqc_put_varint_len(value));
    p = xqc_put_varint(p, value);
    return p - buf;
}

/*
 * draft-ietf-quic-multipath-10 Section 2: initial_max_path_id MUST NOT
 * exceed 2^32-1. Values up to that limit, 0 included, are accepted.
 */
void
xqc_test_init_max_path_id_valid_boundary(void)
{
    static const uint64_t  values[] = {0, 8, XQC_PATH_ID_MAX_VALUE};
    uint8_t                tp[32];
    size_t                 len, i;
    xqc_transport_params_t params;
    xqc_int_t              ret;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        len = xqc_test_tp_init_max_path_id(tp, values[i]);
        memset(&params, 0, sizeof(params));
        ret = xqc_decode_transport_params(
            &params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS, tp, len);
        CU_ASSERT_EQUAL(ret, XQC_OK);
        CU_ASSERT_EQUAL(params.enable_multipath, 1);
        CU_ASSERT_EQUAL(params.multipath_version, XQC_MULTIPATH_10);
        CU_ASSERT_EQUAL(params.init_max_path_id, values[i]);
    }
}

/*
 * A value above 2^32-1 is invalid, and RFC 9000 Section 7.4 makes that a
 * connection error of type TRANSPORT_PARAMETER_ERROR.
 */
void
xqc_test_init_max_path_id_invalid_boundary(void)
{
    static const uint64_t  values[] = {XQC_PATH_ID_MAX_VALUE + 1, XQC_VINT_MAX};
    uint8_t                tp[32];
    size_t                 len, i;
    xqc_transport_params_t params;
    xqc_connection_t      *conn;
    xqc_int_t              ret;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        len = xqc_test_tp_init_max_path_id(tp, values[i]);
        memset(&params, 0, sizeof(params));
        ret = xqc_decode_transport_params(
            &params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS, tp, len);
        CU_ASSERT_EQUAL(ret, -XQC_TLS_MALFORMED_TRANSPORT_PARAM);

        /* the server's transport parameters close the client's connection */
        conn = test_engine_connect();
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_conn_tls_cbs.tp_cb(tp, len, conn);
        CU_ASSERT_EQUAL(conn->conn_err, TRA_TRANSPORT_PARAMETER_ERROR);
        CU_ASSERT_EQUAL(conn->remote_settings.enable_multipath, 0);
        xqc_engine_destroy(conn->engine);
    }
}

/* the init_max_path_id that a client connection made with settings uses */
static uint64_t
xqc_test_conn_init_max_path_id(const xqc_conn_settings_t *settings)
{
    xqc_engine_t          *engine;
    xqc_connection_t      *conn;
    const xqc_cid_t       *cid;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_transport_params_t params;
    uint64_t               value;

    engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(engine, settings, NULL, 0, "", 0, &ssl_config, NULL, 0,
                      "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    value = conn->conn_settings.init_max_path_id;
    memset(&params, 0, sizeof(params));
    CU_ASSERT_EQUAL(xqc_conn_get_local_transport_params(conn, &params), XQC_OK);
    CU_ASSERT_EQUAL(params.init_max_path_id, value);

    xqc_engine_destroy(engine);
    return value;
}

/*
 * The init_max_path_id of the settings is advertised as is up to 2^32-1, 0
 * selects the default, and a larger value is reduced to 2^32-1, for client
 * connections and for the server's default settings.
 */
void
xqc_test_init_max_path_id_local_settings(void)
{
    static const struct {
        uint64_t            configured;
        uint64_t            advertised;
    } cases[] = {
        {0, XQC_DEFAULT_INIT_MAX_PATH_ID},
        {1, 1},
        {XQC_PATH_ID_MAX_VALUE, XQC_PATH_ID_MAX_VALUE},
        {XQC_PATH_ID_MAX_VALUE + 1, XQC_PATH_ID_MAX_VALUE},
        {UINT64_MAX, XQC_PATH_ID_MAX_VALUE},
    };
    xqc_conn_settings_t settings;
    xqc_engine_t       *engine;
    size_t              i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(&settings, 0, sizeof(settings));
        settings.proto_version = XQC_VERSION_V1;
        settings.enable_multipath = 1;
        settings.init_max_path_id = cases[i].configured;
        CU_ASSERT_EQUAL(xqc_test_conn_init_max_path_id(&settings),
                        cases[i].advertised);

        engine = test_create_engine_server();
        CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
        xqc_server_set_conn_settings(engine, &settings);
        CU_ASSERT_EQUAL(engine->default_conn_settings.init_max_path_id,
                        cases[i].advertised);
        xqc_engine_destroy(engine);
    }
}

/*
 * A connection that negotiated draft-ietf-quic-multipath-10, with a path ID
 * limit of 8 here and of 2 at the peer, its initial_max_path_id.
 */
static xqc_connection_t *
xqc_test_tp_mp_conn(void)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->enable_multipath = XQC_CONN_MP_ENABLED;
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->remote_settings.init_max_path_id = 2;
    conn->local_max_path_id = 8;
    conn->remote_max_path_id = 2;
    conn->curr_max_path_id = 2;
    CU_ASSERT_FATAL(xqc_conn_add_path_cid_sets(conn, XQC_INITIAL_PATH_ID + 1,
                                               conn->curr_max_path_id)
                    == XQC_OK);

    return conn;
}

static xqc_int_t
xqc_test_tp_recv_max_path_id(xqc_connection_t *conn, uint64_t max_path_id)
{
    unsigned char   frame[16];
    unsigned char  *p = frame;
    xqc_packet_in_t packet_in;

    p = xqc_put_varint(p, XQC_TRANS_FRAME_TYPE_MAX_PATH_ID);
    p = xqc_put_varint(p, max_path_id);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pos = frame;
    packet_in.last = p;

    return xqc_process_frames(conn, &packet_in);
}

/*
 * draft-ietf-quic-multipath-10 Section 7.7: a Maximum Path Identifier above
 * 2^32-1, or below the initial_max_path_id of the peer, 2 here, is a
 * connection error of type MP_PROTOCOL_VIOLATION that leaves the limits
 * unchanged.
 */
void
xqc_test_mp_max_path_id_invalid(void)
{
    static const uint64_t values[]
        = {XQC_PATH_ID_MAX_VALUE + 1, XQC_VINT_MAX, 1, 0};
    size_t            i;
    xqc_int_t         ret;
    xqc_connection_t *conn;

    for (i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        conn = xqc_test_tp_mp_conn();

        ret = xqc_test_tp_recv_max_path_id(conn, values[i]);
        CU_ASSERT(ret == -XQC_EILLEGAL_FRAME);
        CU_ASSERT(conn->conn_err == TRA_MP_PROTOCOL_VIOLATION);
        CU_ASSERT(conn->remote_max_path_id == 2);
        CU_ASSERT(conn->curr_max_path_id == 2);
        CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 3) == NULL);

        xqc_engine_destroy(conn->engine);
    }
}

/*
 * Valid values: 2^32-1 raises the peer's limit, our own limit of 8 still
 * bounds the path IDs in use, and values that do not raise the limit, the
 * initial one included, are ignored.
 */
void
xqc_test_mp_max_path_id_valid(void)
{
    xqc_int_t         ret;
    xqc_connection_t *conn;

    conn = xqc_test_tp_mp_conn();

    ret = xqc_test_tp_recv_max_path_id(conn, 2);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->remote_max_path_id == 2);

    ret = xqc_test_tp_recv_max_path_id(conn, 5);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->remote_max_path_id == 5);
    CU_ASSERT(conn->curr_max_path_id == 5);

    ret = xqc_test_tp_recv_max_path_id(conn, 4);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->remote_max_path_id == 5);

    ret = xqc_test_tp_recv_max_path_id(conn, XQC_PATH_ID_MAX_VALUE);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->remote_max_path_id == XQC_PATH_ID_MAX_VALUE);
    CU_ASSERT(conn->curr_max_path_id == 8);
    CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 8) != NULL);
    CU_ASSERT(xqc_get_path_cid_set(&conn->scid_set, 9) == NULL);

    CU_ASSERT(conn->conn_err == 0);
    xqc_engine_destroy(conn->engine);
}

/*
 * draft-ietf-quic-multipath-10 Section 2: an initial_max_path_id of 0
 * enables multipath without allowing any path but the initial one yet.
 * init_max_path_id_explicit advertises the configured value as it is, 0
 * included, while an init_max_path_id of 0 alone still selects the default.
 */
void
xqc_test_init_max_path_id_zero(void)
{
    static const struct {
        xqc_bool_t          explicit_value;
        uint64_t            configured;
        uint64_t            advertised;
    } cases[] = {
        {XQC_FALSE, 0, XQC_DEFAULT_INIT_MAX_PATH_ID},
        {XQC_TRUE, 0, 0},
        {XQC_TRUE, 3, 3},
        {XQC_TRUE, UINT64_MAX, XQC_PATH_ID_MAX_VALUE},
    };
    uint8_t                tp[XQC_MAX_TRANSPORT_PARAM_BUF_LEN];
    size_t                 i, len;
    xqc_conn_settings_t    settings;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_transport_params_t params;
    xqc_engine_t          *engine;
    xqc_connection_t      *conn;
    const xqc_cid_t       *cid;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memset(&settings, 0, sizeof(settings));
        settings.proto_version = XQC_VERSION_V1;
        settings.enable_multipath = 1;
        settings.init_max_path_id = cases[i].configured;
        settings.init_max_path_id_explicit = cases[i].explicit_value;
        CU_ASSERT_EQUAL(xqc_test_conn_init_max_path_id(&settings),
                        cases[i].advertised);

        engine = test_create_engine_server();
        CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
        xqc_server_set_conn_settings(engine, &settings);
        CU_ASSERT_EQUAL(engine->default_conn_settings.init_max_path_id,
                        cases[i].advertised);
        xqc_engine_destroy(engine);
    }

    /* the peer receives 0, and so does the connection's own limit */
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.enable_multipath = 1;
    settings.init_max_path_id_explicit = XQC_TRUE;
    engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config, NULL, 0,
                      "transport", NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&params, 0, sizeof(params));
    CU_ASSERT_EQUAL(xqc_conn_get_local_transport_params(conn, &params), XQC_OK);
    CU_ASSERT_EQUAL(xqc_encode_transport_params(&params,
                                                XQC_TP_TYPE_CLIENT_HELLO, tp,
                                                sizeof(tp), &len),
                    XQC_OK);
    memset(&params, 0, sizeof(params));
    CU_ASSERT_EQUAL(
        xqc_decode_transport_params(&params, XQC_TP_TYPE_CLIENT_HELLO, tp, len),
        XQC_OK);
    CU_ASSERT_EQUAL(params.enable_multipath, 1);
    CU_ASSERT_EQUAL(params.init_max_path_id, 0);

    conn->remote_settings.enable_multipath = 1;
    conn->remote_settings.init_max_path_id = XQC_DEFAULT_INIT_MAX_PATH_ID;
    CU_ASSERT_EQUAL(xqc_conn_enable_multipath(conn), XQC_CONN_MP_ENABLED);
    CU_ASSERT_EQUAL(conn->local_max_path_id, 0);
    CU_ASSERT_EQUAL(conn->curr_max_path_id, 0);
    xqc_engine_destroy(engine);
}
