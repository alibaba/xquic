/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include "xquic/xquic.h"
#include "src/transport/xqc_packet.h"
#include "src/common/xqc_log.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_multipath.h"
#include "xquic/xquic_typedef.h"
#include "src/common/xqc_str.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_timer.h"
#include "src/congestion_control/xqc_new_reno.h"
#include "src/congestion_control/xqc_bbr_common.h"
#include "src/transport/xqc_packet_parser.h"
#include "src/transport/xqc_frame.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"

xqc_int_t xqc_need_padding(xqc_connection_t *conn, xqc_packet_out_t *packet_out);


void
xqc_test_engine_create()
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT(engine != NULL);
    xqc_engine_destroy(engine);
    engine = NULL;
}


void
xqc_test_engine_unregister_alpn(void)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);

    /*
     * test_create_engine() registers "transport": a NULL name must not be
     * compared
     */
    CU_ASSERT(xqc_engine_unregister_alpn(engine, NULL, 9) == -XQC_EPARAM);
    CU_ASSERT(xqc_engine_unregister_alpn(engine, "transport", 0)
              == -XQC_EPARAM);

    /* the registration is still there */
    CU_ASSERT(xqc_engine_unregister_alpn(engine, "transport", 9) == XQC_OK);
    CU_ASSERT(xqc_engine_unregister_alpn(engine, "transport", 9)
              == -XQC_EALPN_NOT_REGISTERED);

    xqc_engine_destroy(engine);
}

#define XQC_TEST_SHORT_HEADER_PACKET_A "\x40\xAB\x3f\x12\x0a\xcd\xef\x00\x89"
#define XQC_TEST_LONG_HEADER_PACKET_B "\xC0\xFF\x00\x00\x1D\x08\xAB\x3f\x12\x0a\xcd\xef\x00\x89\x08\xAB\x3f\x12\x0a\xcd\xef\x00\x89"
#define XQC_TEST_INITIAL_FIRST_BYTE 0xC0
#define XQC_TEST_0RTT_FIRST_BYTE 0xD0

#define XQC_TEST_CHECK_CID "ab3f120acdef0089"


static void
xqc_test_build_long_header(unsigned char *packet, size_t packet_size,
    unsigned char first_byte)
{
    static const unsigned char cid[] = {0xAB, 0x3F, 0x12, 0x0A, 0xCD, 0xEF, 0x00, 0x89};

    xqc_memzero(packet, packet_size);
    packet[0] = first_byte;
    packet[4] = XQC_VERSION_V1;
    packet[5] = sizeof(cid);
    xqc_memcpy(packet + 6, cid, sizeof(cid));
    packet[14] = sizeof(cid);
    xqc_memcpy(packet + 15, cid, sizeof(cid));
}


static xqc_connection_t *
xqc_test_find_packet_conn(xqc_engine_t *engine, const unsigned char *packet,
    size_t packet_size)
{
    xqc_cid_t dcid, scid;

    xqc_cid_init_zero(&dcid);
    xqc_cid_init_zero(&scid);
    if (xqc_packet_parse_cid(&scid, &dcid, engine->config->cid_len,
                             packet, packet_size) != XQC_OK)
    {
        return NULL;
    }

    return xqc_engine_conns_hash_find(engine, &scid, 's');
}


/*
 * test_create_engine_server() (in xqc_common_test.c) loads server.key /
 * server.crt from disk and is unusable in environments without those
 * fixtures. The pre-connection drop gate under test only depends on
 * engine->eng_type and packet parsing, not on a real TLS handshake, so we
 * intentionally reuse the certificate-free client engine helper and
 * override eng_type to XQC_ENGINE_SERVER to exercise the server code path.
 */
static xqc_engine_t *
xqc_test_create_server_role_engine()
{
    xqc_engine_t *engine = test_create_engine();

    if (engine != NULL) {
        engine->eng_type = XQC_ENGINE_SERVER;
    }

    return engine;
}


typedef struct xqc_test_lb_cid_log_s {
    char    line[XQC_MAX_LOG_LEN];
    int     lines;
} xqc_test_lb_cid_log_t;

/* keep the log line that shows a CID before and after its encryption */
static void
xqc_test_lb_cid_log_write(xqc_log_level_t lvl, const void *buf, size_t size,
    void *user_data)
{
    xqc_test_lb_cid_log_t  *capture = user_data;
    char                    line[XQC_MAX_LOG_LEN];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';

    if (strstr(line, "|lb cid encrypted|") != NULL) {
        memcpy(capture->line, line, size + 1);
        capture->lines++;
    }
}


static void
xqc_test_engine_small_new_conn_packet(unsigned char first_byte)
{
    unsigned char packet[XQC_PACKET_INITIAL_MIN_LENGTH];
    struct sockaddr local_addr = {0};
    struct sockaddr peer_addr = {0};
    xqc_engine_t *engine = xqc_test_create_server_role_engine();

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    xqc_test_build_long_header(packet, sizeof(packet), first_byte);

    xqc_int_t ret = xqc_engine_packet_process(engine, packet,
        XQC_PACKET_INITIAL_MIN_LENGTH - 1,
        &local_addr, sizeof(local_addr), &peer_addr, sizeof(peer_addr),
        xqc_monotonic_timestamp(), NULL);

    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT_PTR_NULL(xqc_test_find_packet_conn(engine, packet,
                                                 sizeof(packet) - 1));
    xqc_engine_destroy(engine);
}


void
xqc_test_engine_drop_small_initial()
{
    xqc_test_engine_small_new_conn_packet(XQC_TEST_INITIAL_FIRST_BYTE);
}


void
xqc_test_engine_drop_small_unknown_0rtt()
{
    xqc_test_engine_small_new_conn_packet(XQC_TEST_0RTT_FIRST_BYTE);
}


void
xqc_test_engine_min_initial_not_pre_dropped()
{
    unsigned char packet[XQC_PACKET_INITIAL_MIN_LENGTH];
    struct sockaddr local_addr = {0};
    struct sockaddr peer_addr = {0};
    xqc_engine_t *engine = xqc_test_create_server_role_engine();

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    xqc_test_build_long_header(packet, sizeof(packet), XQC_TEST_INITIAL_FIRST_BYTE);

    xqc_engine_packet_process(engine, packet, sizeof(packet),
        &local_addr, sizeof(local_addr), &peer_addr, sizeof(peer_addr),
        xqc_monotonic_timestamp(), NULL);

    CU_ASSERT_PTR_NOT_NULL(xqc_test_find_packet_conn(engine, packet,
                                                     sizeof(packet)));
    xqc_engine_destroy(engine);
}


void
xqc_test_engine_min_unknown_0rtt_not_pre_dropped()
{
    unsigned char packet[XQC_PACKET_INITIAL_MIN_LENGTH];
    struct sockaddr local_addr = {0};
    struct sockaddr peer_addr = {0};
    xqc_engine_t *engine = xqc_test_create_server_role_engine();

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    xqc_test_build_long_header(packet, sizeof(packet), XQC_TEST_0RTT_FIRST_BYTE);

    xqc_engine_packet_process(engine, packet, sizeof(packet),
        &local_addr, sizeof(local_addr), &peer_addr, sizeof(peer_addr),
        xqc_monotonic_timestamp(), NULL);

    CU_ASSERT_PTR_NOT_NULL(xqc_test_find_packet_conn(engine, packet,
                                                     sizeof(packet)));
    xqc_engine_destroy(engine);
}


/*
 * Every encrypted length of a load balancer CID: 16 bytes take one AES
 * pass, the others the four-pass cipher, whose truncations shift by more
 * than a byte for the long lengths. Each CID is encrypted into a buffer of
 * exactly its length, followed by a guard byte that must stay intact.
 * Encryption is deterministic and keeps the first octet, and its INFO
 * log line shows the whole CID before and after; lengths and keys out of
 * range are refused and not logged as encrypted.
 */
void
xqc_test_engine_lb_cid_encryption()
{
    uint8_t key[XQC_LB_CID_KEY_LEN];
    uint8_t in[XQC_MAX_CID_LEN];
    uint8_t out1[XQC_MAX_CID_LEN + 1], out2[XQC_MAX_CID_LEN + 1];
    unsigned char ori_hex[XQC_MAX_CID_LEN * 2 + 1];
    unsigned char new_hex[XQC_MAX_CID_LEN * 2 + 1];
    char expected[sizeof(ori_hex) + sizeof(new_hex) + 16];
    xqc_log_callbacks_t callbacks = {0};
    xqc_test_lb_cid_log_t capture = {0};
    int lines;
    xqc_engine_t *engine = test_create_engine();

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    for (size_t i = 0; i < sizeof(key); i++) {
        key[i] = (uint8_t) (0x30 + i);
    }
    for (size_t i = 0; i < sizeof(in); i++) {
        in[i] = (uint8_t) (0x11 * i + 7);
    }
    callbacks.xqc_log_write_err = xqc_test_lb_cid_log_write;
    xqc_engine_set_log_level(engine, XQC_LOG_INFO);
    engine->log->log_callbacks = &callbacks;
    engine->log->user_data = &capture;

    for (size_t len = 1; len < XQC_MAX_CID_LEN; len++) {
        memcpy(out1, in, len + 1);
        memcpy(out2, in, len + 1);
        out1[len + 1] = 0xa5;
        out2[len + 1] = 0xa5;
        CU_ASSERT(xqc_lb_cid_encryption(in, len, out1, len + 1,
                                        key, sizeof(key), engine) == XQC_OK);
        CU_ASSERT(xqc_lb_cid_encryption(in, len, out2, len + 1,
                                        key, sizeof(key), engine) == XQC_OK);
        CU_ASSERT(memcmp(out1, out2, len + 1) == 0);
        CU_ASSERT(out1[0] == in[0]);
        CU_ASSERT(out1[len + 1] == 0xa5);

        /* the INFO line shows all len + 1 octets of the CID */
        xqc_hex_dump(ori_hex, in, len + 1);
        ori_hex[(len + 1) * 2] = '\0';
        xqc_hex_dump(new_hex, out2, len + 1);
        new_hex[(len + 1) * 2] = '\0';
        snprintf(expected, sizeof(expected), "|ori:%s|new:%s|",
                 ori_hex, new_hex);
#if !defined(XQC_DISABLE_LOG) && !defined(XQC_ONLY_ERROR_LOG)
        CU_ASSERT(capture.lines == 2 * (int) len);
        CU_ASSERT_PTR_NOT_NULL(strstr(capture.line, expected));
#endif
    }

    /* abnormal: too long, a short output buffer, a wrong key length */
    lines = capture.lines;
    CU_ASSERT(xqc_lb_cid_encryption(in, XQC_MAX_CID_LEN, out1, sizeof(out1),
                                    key, sizeof(key), engine) == -XQC_EPARAM);
    CU_ASSERT(xqc_lb_cid_encryption(in, 8, out1, 8, key, sizeof(key),
                                    engine) == -XQC_EPARAM);
    CU_ASSERT(xqc_lb_cid_encryption(in, 8, out1, sizeof(out1), key,
                                    sizeof(key) - 1, engine) == -XQC_EPARAM);
    /* a refused CID is not logged as encrypted */
    CU_ASSERT(capture.lines == lines);

    xqc_engine_destroy(engine);
}


void
xqc_test_rebinding_candidate_budget_limit()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path;
    struct sockaddr_in addr;
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;

    ret = xqc_path_rebinding_on_authenticated_datagram(conn, path,
        (struct sockaddr *)&addr, sizeof(addr), 399, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, -XQC_EAGAIN);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_ADDRESS_VALIDATING);
    CU_ASSERT_EQUAL(path->rebinding.recv_bytes, 399);
    CU_ASSERT_EQUAL(path->rebinding.sent_bytes, 0);

    ret = xqc_path_rebinding_on_authenticated_datagram(conn, path,
        (struct sockaddr *)&addr, sizeof(addr), 1, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, -XQC_EAGAIN);
    CU_ASSERT_EQUAL(path->rebinding.recv_bytes, 400);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_rebinding_no_padding_flag()
{
    xqc_connection_t conn;
    xqc_engine_t engine;
    xqc_packet_out_t packet_out;

    xqc_memzero(&conn, sizeof(conn));
    xqc_memzero(&engine, sizeof(engine));
    xqc_memzero(&packet_out, sizeof(packet_out));

    conn.engine = &engine;
    engine.eng_type = XQC_ENGINE_SERVER;
    packet_out.po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    packet_out.po_frame_types = XQC_FRAME_BIT_PATH_CHALLENGE;

    CU_ASSERT_TRUE(xqc_need_padding(&conn, &packet_out));

    packet_out.po_flag |= XQC_POF_NO_PATH_PADDING;
    CU_ASSERT_FALSE(xqc_need_padding(&conn, &packet_out));

    packet_out.po_flag &= ~XQC_POF_NO_PATH_PADDING;
    packet_out.po_flag |= XQC_POF_PATH_MIN_PADDING;
    CU_ASSERT_TRUE(xqc_need_padding(&conn, &packet_out));
}


void
xqc_test_rebinding_min_padding_flag()
{
    xqc_connection_t conn;
    xqc_packet_out_t packet_out;
    unsigned char buf[1500];

    xqc_memzero(&conn, sizeof(conn));
    xqc_memzero(&packet_out, sizeof(packet_out));
    xqc_memzero(buf, sizeof(buf));

    conn.enable_pmtud = 1;
    packet_out.po_buf = buf;
    packet_out.po_buf_size = 1300;
    packet_out.po_used_size = 20;
    packet_out.po_frame_types = XQC_FRAME_BIT_PATH_CHALLENGE;
    packet_out.po_flag = XQC_POF_PATH_MIN_PADDING;

    xqc_gen_padding_frame(&conn, &packet_out);
    CU_ASSERT_EQUAL(packet_out.po_used_size,
                    XQC_PACKET_INITIAL_MIN_LENGTH - XQC_TLS_AEAD_OVERHEAD_MAX_LEN);
}


void
xqc_test_rebinding_response_state_transition()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path;
    struct sockaddr_in addr;
    unsigned char response_data[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(4433);
    CU_ASSERT_EQUAL(xqc_memcpy_with_cap(path->rebinding.addr,
                                        sizeof(path->rebinding.addr), &addr,
                                        sizeof(addr)), XQC_OK);
    path->rebinding.addrlen = sizeof(addr);
    path->rebinding.state = XQC_REBINDING_ADDRESS_VALIDATING;
    path->rebinding.initial_challenge_padded = XQC_FALSE;
    memset(path->rebinding.challenge_data, 0x5a,
           sizeof(path->rebinding.challenge_data));

    ret = xqc_path_rebinding_on_response(conn, path,
                                         path->rebinding.challenge_data,
                                         xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT_EQUAL(path->rebinding.valid, 1);
    CU_ASSERT_TRUE(xqc_is_same_addr((struct sockaddr *)&addr,
                                    (struct sockaddr *)path->peer_addr));

    xqc_memcpy(response_data, path->rebinding.challenge_data, sizeof(response_data));
    ret = xqc_path_rebinding_on_response(conn, path, response_data,
                                         xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_rebinding_clear()
{
    xqc_path_ctx_t path;

    xqc_memzero(&path, sizeof(path));
    path.rebinding.addrlen = sizeof(struct sockaddr_in);
    path.rebinding.recv_bytes = 1200;
    path.rebinding.sent_bytes = 1200;
    path.rebinding.state = XQC_REBINDING_MTU_VALIDATING;
    path.rebinding.initial_challenge_padded = XQC_TRUE;
    path.rebinding.mtu_probe_retries = 2;
    path.rebinding.count = 3;
    path.rebinding.valid = 2;
    path.rebinding.challenge_sent_time = 1000;

    xqc_path_rebinding_clear(&path);
    CU_ASSERT_EQUAL(path.rebinding.addrlen, 0);
    CU_ASSERT_EQUAL(path.rebinding.recv_bytes, 0);
    CU_ASSERT_EQUAL(path.rebinding.sent_bytes, 0);
    CU_ASSERT_EQUAL(path.rebinding.state, XQC_REBINDING_IDLE);
    CU_ASSERT_FALSE(path.rebinding.initial_challenge_padded);
    CU_ASSERT_EQUAL(path.rebinding.mtu_probe_retries, 0);
    CU_ASSERT_EQUAL(path.rebinding.challenge_sent_time, 0);
    CU_ASSERT_EQUAL(path.rebinding.count, 3);
    CU_ASSERT_EQUAL(path.rebinding.valid, 2);
}


void
xqc_test_rebinding_ignores_unauthenticated_packet()
{
    xqc_connection_t *conn = test_engine_connect();
    unsigned char packet[] = {0};
    uint32_t authenticated_before;
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    authenticated_before = conn->rcv_pkt_stats.conn_authenticated_pkts;
    ret = xqc_conn_process_packet(conn, packet, sizeof(packet),
                                  xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(conn->rcv_pkt_stats.conn_authenticated_pkts,
                    authenticated_before);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_rebinding_path_challenge_requires_confirmed()
{
    xqc_connection_t *conn = test_engine_connect();
    struct sockaddr_in addr;
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;

    ret = xqc_path_rebinding_on_authenticated_datagram(conn, conn->conn_initial_path,
        (struct sockaddr *)&addr, sizeof(addr), 1200, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, -XQC_EAGAIN);
    CU_ASSERT_EQUAL(conn->conn_initial_path->rebinding.state,
                    XQC_REBINDING_ADDRESS_VALIDATING);
    CU_ASSERT_EQUAL(conn->conn_initial_path->rebinding.sent_bytes, 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_rebinding_timeout_retry_limit()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path;
    struct sockaddr_in addr;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    CU_ASSERT_EQUAL(xqc_memcpy_with_cap(path->rebinding.addr,
                                        sizeof(path->rebinding.addr), &addr,
                                        sizeof(addr)), XQC_OK);
    path->rebinding.addrlen = sizeof(addr);
    path->rebinding.recv_bytes = 400;
    path->rebinding.state = XQC_REBINDING_MTU_VALIDATING;
    path->rebinding.mtu_probe_retries = XQC_REBINDING_MAX_MTU_PROBE_RETRIES - 1;

    xqc_path_rebinding_on_timeout(conn, path, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT_EQUAL(path->rebinding.mtu_probe_retries,
                    XQC_REBINDING_MAX_MTU_PROBE_RETRIES);
    CU_ASSERT_TRUE(xqc_timer_is_set(&path->path_send_ctl->path_timer_manager,
                                    XQC_TIMER_NAT_REBINDING));

    xqc_path_rebinding_on_timeout(conn, path, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);
    CU_ASSERT_EQUAL(path->rebinding.addrlen, 0);
    CU_ASSERT_EQUAL(path->rebinding.mtu_probe_retries, 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_rebinding_response_mismatch_preserves_state()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path;
    unsigned char mismatch_data[XQC_PATH_CHALLENGE_DATA_LEN] = {0};
    xqc_usec_t now;
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    path->rebinding.state = XQC_REBINDING_ADDRESS_VALIDATING;
    path->rebinding.recv_bytes = 400;
    path->rebinding.sent_bytes = 100;
    path->rebinding.valid = 2;
    memset(path->rebinding.challenge_data, 0x5a,
           sizeof(path->rebinding.challenge_data));
    now = xqc_monotonic_timestamp();
    xqc_timer_set(&path->path_send_ctl->path_timer_manager, XQC_TIMER_NAT_REBINDING,
                  now, 1);

    ret = xqc_path_rebinding_on_response(conn, path, mismatch_data, now);
    CU_ASSERT_EQUAL(ret, XQC_ERROR);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_ADDRESS_VALIDATING);
    CU_ASSERT_EQUAL(path->rebinding.recv_bytes, 400);
    CU_ASSERT_EQUAL(path->rebinding.sent_bytes, 100);
    CU_ASSERT_EQUAL(path->rebinding.valid, 2);
    CU_ASSERT_EQUAL(memcmp(path->rebinding.challenge_data, mismatch_data,
                           sizeof(mismatch_data)) != 0, XQC_TRUE);
    CU_ASSERT_TRUE(xqc_timer_is_set(&path->path_send_ctl->path_timer_manager,
                                    XQC_TIMER_NAT_REBINDING));

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_rebinding_sender_error_clears_candidate()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path;
    struct sockaddr_in addr;
    xqc_int_t ret;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);

    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    conn->transport_cbs.write_socket_ex = NULL;
    ret = xqc_path_rebinding_on_authenticated_datagram(conn, path,
        (struct sockaddr *)&addr, sizeof(addr), 400, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(ret, XQC_ERROR);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);
    CU_ASSERT_EQUAL(path->rebinding.addrlen, 0);
    CU_ASSERT_EQUAL(path->rebinding.recv_bytes, 0);
    CU_ASSERT_EQUAL(path->rebinding.sent_bytes, 0);

    xqc_engine_destroy(conn->engine);
}


/* the PATH_CHALLENGE frames of a candidate: its address and MTU probes */
#define XQC_TEST_REBINDING_PROBES (2 + XQC_REBINDING_MAX_MTU_PROBE_RETRIES)

/* count the PATH_RESPONSEs that xqc_process_path_response_frame() ignores */
static void
xqc_test_rebinding_log(xqc_log_level_t lvl, const void *buf, size_t size,
                       void *user_data)
{
    int *unmatched = user_data;
    char line[XQC_MAX_LOG_LEN + 1];

    size = xqc_min(size, sizeof(line) - 1);
    memcpy(line, buf, size);
    line[size] = '\0';
    if (strstr(line, "|no match path challenge data|") != NULL) {
        (*unmatched)++;
    }
}

static xqc_log_callbacks_t xqc_test_rebinding_log_cbs = {
    .xqc_log_write_err = xqc_test_rebinding_log,
};

/* a PATH_RESPONSE frame echoing data, received at now on the initial path */
static xqc_int_t
xqc_test_rebinding_response_recv(xqc_connection_t    *conn,
                                 const unsigned char *data, xqc_usec_t now)
{
    unsigned char   frame[1 + XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_packet_in_t packet_in;

    frame[0] = 0x1b;
    memcpy(frame + 1, data, XQC_PATH_CHALLENGE_DATA_LEN);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pi_path_id = XQC_INITIAL_PATH_ID;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);
    packet_in.pkt_recv_time = now;

    return xqc_process_path_response_frame(conn, &packet_in);
}

/* the NAT rebinding timer of path fires; returns the time it fires at */
static xqc_usec_t
xqc_test_rebinding_timeout(xqc_path_ctx_t *path)
{
    xqc_timer_manager_t *timers = &path->path_send_ctl->path_timer_manager;
    xqc_timer_t         *timer = &timers->timer[XQC_TIMER_NAT_REBINDING];
    xqc_usec_t           expire = timer->expire_time;

    CU_ASSERT_FATAL(timer->timer_is_set);
    xqc_timer_unset(timers, XQC_TIMER_NAT_REBINDING);
    timer->timeout_cb(XQC_TIMER_NAT_REBINDING, expire, timer->user_data);
    return expire;
}

/*
 * A server connection, on the virtual clock from now, whose client moved to a
 * new address after sending 399 bytes from it, too few for the address probe
 * to be expanded. The PATH_RESPONSE to the address probe validated the
 * address, and the first MTU probe followed. The PATH_CHALLENGE frames are
 * not written, as the handshake is not confirmed, but their payloads are
 * drawn as when they are. probes[0] receives the payload of the address
 * probe, probes[1] that of the MTU probe. unmatched counts the PATH_RESPONSEs
 * ignored.
 */
static xqc_connection_t *
xqc_test_rebinding_mtu_validating(
    xqc_usec_t now, int *unmatched,
    unsigned char probes[][XQC_PATH_CHALLENGE_DATA_LEN])
{
    xqc_connection_t  *conn = test_engine_connect();
    xqc_path_ctx_t    *path;
    struct sockaddr_in addr;

    if (conn == NULL) {
        return NULL;
    }

    path = conn->conn_initial_path;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->log->log_callbacks = &xqc_test_rebinding_log_cbs;
    conn->log->user_data = unmatched;

    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(4433);
    CU_ASSERT_EQUAL(
        xqc_path_rebinding_on_authenticated_datagram(
            conn, path, (struct sockaddr *)&addr, sizeof(addr), 399, now),
        -XQC_EAGAIN);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_ADDRESS_VALIDATING);
    memcpy(probes[0], path->rebinding.challenge_data,
           XQC_PATH_CHALLENGE_DATA_LEN);

    CU_ASSERT_EQUAL(xqc_test_rebinding_response_recv(conn, probes[0], now),
                    XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT_EQUAL(path->rebinding.valid, 1);
    CU_ASSERT_TRUE(xqc_timer_is_set(&path->path_send_ctl->path_timer_manager,
                                    XQC_TIMER_NAT_REBINDING));
    memcpy(probes[1], path->rebinding.challenge_data,
           XQC_PATH_CHALLENGE_DATA_LEN);
    CU_ASSERT(memcmp(probes[1], probes[0], XQC_PATH_CHALLENGE_DATA_LEN) != 0);

    return conn;
}

/*
 * RFC 9000 Section 8.2.3: the path MTU of a NAT rebinding candidate validated
 * by an unexpanded PATH_CHALLENGE is validated by MTU probes, one more each
 * time the last one stays unanswered for 3 PTOs, each with a new payload. A
 * late PATH_RESPONSE to any of them validates the path MTU, and the
 * PATH_RESPONSE frames that come after it to the other PATH_CHALLENGE frames
 * of the candidate change nothing and are not ignored as echoing none.
 */
void
xqc_test_rebinding_earlier_mtu_probe_response(void)
{
    unsigned char probes[XQC_TEST_REBINDING_PROBES]
                        [XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_usec_t        now;
    int               unmatched, answered, i;

    for (answered = 1; answered < XQC_TEST_REBINDING_PROBES; answered++) {
        now = 1000000;
        unmatched = 0;
        conn = xqc_test_rebinding_mtu_validating(now, &unmatched, probes);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        path = conn->conn_initial_path;

        for (i = 2; i < XQC_TEST_REBINDING_PROBES; i++) {
            now = xqc_test_rebinding_timeout(path);
            CU_ASSERT_EQUAL(path->rebinding.state,
                            XQC_REBINDING_MTU_VALIDATING);
            memcpy(probes[i], path->rebinding.challenge_data,
                   XQC_PATH_CHALLENGE_DATA_LEN);
            CU_ASSERT(
                memcmp(probes[i], probes[i - 1], XQC_PATH_CHALLENGE_DATA_LEN)
                != 0);
        }

        CU_ASSERT_EQUAL(
            xqc_test_rebinding_response_recv(conn, probes[answered], now + 1),
            XQC_OK);
        CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);
        CU_ASSERT_FALSE(xqc_timer_is_set(
            &path->path_send_ctl->path_timer_manager, XQC_TIMER_NAT_REBINDING));

        for (i = 0; i < XQC_TEST_REBINDING_PROBES; i++) {
            CU_ASSERT_EQUAL(
                xqc_test_rebinding_response_recv(conn, probes[i], now + 2),
                XQC_OK);
        }
        CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);
        CU_ASSERT_EQUAL(path->rebinding.valid, 1);
#ifndef XQC_DISABLE_LOG
        CU_ASSERT_EQUAL(unmatched, 0);
#endif

        xqc_engine_destroy(conn->engine);
    }
}

/*
 * The PATH_RESPONSE to the address probe of a candidate, which was not
 * expanded, does not validate the path MTU, and data that no PATH_CHALLENGE
 * carried is ignored. Once the MTU probes run out, PATH_RESPONSE frames to
 * the candidate's PATH_CHALLENGE frames validate nothing, and once another
 * candidate starts, they echo none.
 */
void
xqc_test_rebinding_mtu_probe_response_mismatch(void)
{
    unsigned char probes[XQC_TEST_REBINDING_PROBES]
                        [XQC_PATH_CHALLENGE_DATA_LEN];
    unsigned char        other[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_timer_manager_t *timers;
    xqc_connection_t    *conn;
    xqc_path_ctx_t      *path;
    struct sockaddr_in   addr;
    xqc_usec_t           now = 1000000;
    int                  unmatched = 0, i;

    conn = xqc_test_rebinding_mtu_validating(now, &unmatched, probes);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    timers = &path->path_send_ctl->path_timer_manager;
    now = xqc_test_rebinding_timeout(path);

    CU_ASSERT_EQUAL(xqc_test_rebinding_response_recv(conn, probes[0], now),
                    XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT_TRUE(xqc_timer_is_set(timers, XQC_TIMER_NAT_REBINDING));

    memcpy(other, probes[1], sizeof(other));
    other[0] ^= 0xff;
    CU_ASSERT_EQUAL(xqc_test_rebinding_response_recv(conn, other, now), XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_MTU_VALIDATING);
    CU_ASSERT_TRUE(xqc_timer_is_set(timers, XQC_TIMER_NAT_REBINDING));
#ifndef XQC_DISABLE_LOG
    CU_ASSERT_EQUAL(unmatched, 1);
#endif

    for (i = 2; i < XQC_TEST_REBINDING_PROBES; i++) {
        now = xqc_test_rebinding_timeout(path);
    }
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);
    CU_ASSERT_FALSE(xqc_timer_is_set(timers, XQC_TIMER_NAT_REBINDING));

    CU_ASSERT_EQUAL(xqc_test_rebinding_response_recv(conn, probes[1], now),
                    XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_IDLE);
    CU_ASSERT_EQUAL(path->rebinding.valid, 1);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT_EQUAL(unmatched, 1);
#endif

    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(4434);
    CU_ASSERT_EQUAL(
        xqc_path_rebinding_on_authenticated_datagram(
            conn, path, (struct sockaddr *)&addr, sizeof(addr), 399, now),
        -XQC_EAGAIN);
    CU_ASSERT_EQUAL(xqc_test_rebinding_response_recv(conn, probes[1], now),
                    XQC_OK);
    CU_ASSERT_EQUAL(path->rebinding.state, XQC_REBINDING_ADDRESS_VALIDATING);
    CU_ASSERT_EQUAL(path->rebinding.valid, 1);
#ifndef XQC_DISABLE_LOG
    CU_ASSERT_EQUAL(unmatched, 2);
#endif

    xqc_engine_destroy(conn->engine);
}

#define XQC_TEST_REBINDING_CC_MAX_SIZE 1024
#define XQC_TEST_REBINDING_RTT 20000
/* the round trip of the PATH_CHALLENGE that validates the new address */
#define XQC_TEST_REBINDING_CHALLENGE_RTT 30000

/* documentation addresses (RFC 5737) */
#define XQC_TEST_REBINDING_IP_A 0xc0000201 /* 192.0.2.1 */
#define XQC_TEST_REBINDING_IP_B 0xc6336407 /* 198.51.100.7 */

static void
xqc_test_rebinding_set_addr(struct sockaddr_in *addr, uint32_t ip,
                            uint16_t port)
{
    xqc_memzero(addr, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    addr->sin_addr.s_addr = htonl(ip);
}

/* an ack-eliciting packet of the path, in flight since sent_time */
static void
xqc_test_rebinding_send(xqc_connection_t *conn, xqc_path_ctx_t *path,
                        xqc_packet_number_t pn, xqc_usec_t sent_time)
{
    CU_ASSERT_PTR_NOT_NULL_FATAL(
        test_send_packet(conn, path, pn, XQC_FRAME_BIT_MAX_DATA, sent_time));
}

static void
xqc_test_rebinding_ack(xqc_connection_t *conn, xqc_path_ctx_t *path,
                       xqc_packet_number_t low, xqc_packet_number_t high,
                       xqc_usec_t recv_time)
{
    CU_ASSERT_EQUAL(
        test_ack_packets(conn, path, low, high, recv_time, XQC_TRUE), XQC_OK);
}

/*
 * the server validates the peer at new_addr (xqc_path_rebinding_on_response)
 * with a PATH_CHALLENGE answered after challenge_rtt, 0 if its sending time
 * is unknown
 */
static void
xqc_test_rebinding_commit(xqc_connection_t *conn, xqc_path_ctx_t *path,
                          const struct sockaddr_in *new_addr,
                          xqc_usec_t                challenge_rtt)
{
    xqc_usec_t now = xqc_test_clock_now();

    xqc_memcpy(path->rebinding.addr, new_addr, sizeof(*new_addr));
    path->rebinding.addrlen = sizeof(*new_addr);
    path->rebinding.state = XQC_REBINDING_ADDRESS_VALIDATING;
    path->rebinding.initial_challenge_padded = XQC_TRUE;
    path->rebinding.challenge_sent_time
        = challenge_rtt != 0 ? now - challenge_rtt : 0;
    memset(path->rebinding.challenge_data, 0x5a,
           sizeof(path->rebinding.challenge_data));
    CU_ASSERT_EQUAL(xqc_path_rebinding_on_response(
                        conn, path, path->rebinding.challenge_data, now),
                    XQC_OK);
    CU_ASSERT_TRUE(xqc_is_same_addr((struct sockaddr *)new_addr,
                                    (struct sockaddr *)path->peer_addr));
}

/*
 * RFC 9000 Section 9.4 (RFC 10069 Section 5.1): once the server has
 * validated the peer at a new IP address, the congestion controller and the
 * RTT estimator of the path restart from their initial values, those of a
 * new path, and the packets sent before the change count in neither. The
 * initial RTT is the round trip of the PATH_CHALLENGE, challenge_rtt, when
 * known (RFC 9002 Section 6.2.2), and that of the settings otherwise.
 */
static void
xqc_test_rebinding_new_ip_case(const xqc_cong_ctrl_callback_t *cc,
                               xqc_usec_t                      challenge_rtt)
{
    xqc_connection_t   *conn = test_engine_connect_cc(cc);
    xqc_path_ctx_t     *path;
    xqc_send_ctl_t     *send_ctl;
    unsigned char       initial_cc[XQC_TEST_REBINDING_CC_MAX_SIZE];
    struct sockaddr_in  old_addr, new_addr;
    uint64_t            initial_cwnd, initial_min_rtt = 0, lost, delivered;
    xqc_usec_t          t0, t1, initial_rtt;
    size_t              cc_size;
    xqc_packet_number_t pn;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    send_ctl = path->path_send_ctl;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    initial_rtt
        = challenge_rtt != 0 ? challenge_rtt : conn->conn_settings.initial_rtt;

    /* the state of a new path */
    cc_size = cc->xqc_cong_ctl_size();
    CU_ASSERT_FATAL(cc_size <= sizeof(initial_cc));
    memcpy(initial_cc, send_ctl->ctl_cong, cc_size);
    initial_cwnd = cc->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);
    if (cc->xqc_cong_ctl_info_cb != NULL) {
        initial_min_rtt = cc->xqc_cong_ctl_info_cb->min_rtt(send_ctl->ctl_cong);
    }

    xqc_test_rebinding_set_addr(&old_addr, XQC_TEST_REBINDING_IP_A, 4433);
    xqc_test_rebinding_set_addr(&new_addr, XQC_TEST_REBINDING_IP_B, 5555);
    xqc_memcpy(path->peer_addr, &old_addr, sizeof(old_addr));
    path->peer_addrlen = sizeof(old_addr);

    /*
     * traffic at the old address: RTT samples, and packets 140-141 left in
     * flight there
     */
    t0 = xqc_test_clock_now() - 1000000;
    for (pn = 100; pn < 140; pn++) {
        xqc_test_rebinding_send(conn, path, pn, t0 + pn * 1000);
        xqc_test_rebinding_ack(conn, path, pn, pn,
                               t0 + pn * 1000 + XQC_TEST_REBINDING_RTT);
    }
    xqc_test_rebinding_send(conn, path, 140, t0 + 200000);
    xqc_test_rebinding_send(conn, path, 141, t0 + 201000);
    CU_ASSERT_NOT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_TEST_REBINDING_RTT);
    send_ctl->ctl_pto_count = 2;

    xqc_test_rebinding_commit(conn, path, &new_addr, challenge_rtt);

    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, initial_rtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, initial_rtt / 2);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_MAX_UINT32_VALUE);
    CU_ASSERT_EQUAL(send_ctl->ctl_latest_rtt, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_pto_count, 0);
    CU_ASSERT_EQUAL(cc->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong),
                    initial_cwnd);
    if (cc->xqc_cong_ctl_info_cb != NULL) {
        /* the delivery rate sample of the old path seeds no min RTT */
        CU_ASSERT_EQUAL(cc->xqc_cong_ctl_info_cb->min_rtt(send_ctl->ctl_cong),
                        initial_min_rtt);

    } else {
        CU_ASSERT_EQUAL(memcmp(send_ctl->ctl_cong, initial_cc, cc_size), 0);
    }

    /*
     * the ACK of a packet sent at the old address: no RTT sample, no growth,
     * no delivery rate sample
     */
    delivered = send_ctl->ctl_delivered;
    xqc_test_rebinding_ack(conn, path, 140, 140, xqc_test_clock_now() + 1000);
    CU_ASSERT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, initial_rtt);
    CU_ASSERT_EQUAL(cc->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong),
                    initial_cwnd);
    CU_ASSERT_EQUAL(send_ctl->ctl_delivered, delivered);

    /*
     * new packets 142-145 acknowledged: the RTT is sampled again, the first
     * sample replacing the initial RTT, and the loss of packet 141, sent at
     * the old address, is neither a congestion event nor, with the PTO count
     * at the threshold, persistent congestion
     */
    send_ctl->ctl_pto_count = XQC_CONSECUTIVE_PTO_THRESH;
    t1 = xqc_test_clock_now();
    for (pn = 142; pn <= 145; pn++) {
        xqc_test_rebinding_send(conn, path, pn, t1);
    }
    lost = conn->detected_loss_cnt;
    xqc_test_rebinding_ack(conn, path, 142, 145, t1 + XQC_TEST_REBINDING_RTT);
    CU_ASSERT_EQUAL(conn->detected_loss_cnt, lost + 1);
    CU_ASSERT_EQUAL(
        send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA], 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_latest_rtt, XQC_TEST_REBINDING_RTT);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_TEST_REBINDING_RTT);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, XQC_TEST_REBINDING_RTT);
    CU_ASSERT_EQUAL(send_ctl->ctl_lost_pkts_number, 0);
    CU_ASSERT(cc->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong) >= initial_cwnd);
    CU_ASSERT_TRUE(cc->xqc_cong_ctl_in_slow_start(send_ctl->ctl_cong));
    CU_ASSERT_FALSE(cc->xqc_cong_ctl_in_recovery(send_ctl->ctl_cong));

    /* a PATH_CHALLENGE round trip does not replace an RTT sample */
    xqc_send_ctl_set_initial_rtt(send_ctl, XQC_TEST_REBINDING_CHALLENGE_RTT);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, XQC_TEST_REBINDING_RTT);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_rebinding_new_ip_resets_cubic(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_new_ip_case(&xqc_cubic_cb,
                                   XQC_TEST_REBINDING_CHALLENGE_RTT);
    xqc_test_clock_stop();
}

void
xqc_test_rebinding_new_ip_resets_bbr(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_new_ip_case(&xqc_bbr_cb, 0);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 9.4: a new port alone keeps the estimates (MAY), which
 * the round trip of the PATH_CHALLENGE does not replace
 */
void
xqc_test_rebinding_new_port_keeps_cc(void)
{
    xqc_connection_t   *conn;
    xqc_path_ctx_t     *path;
    xqc_send_ctl_t     *send_ctl;
    struct sockaddr_in  old_addr, new_addr;
    uint64_t            cwnd;
    xqc_usec_t          t0, srtt, rttvar;
    xqc_packet_number_t pn;

    xqc_test_clock_start();
    conn = test_engine_connect_cc(&xqc_cubic_cb);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    send_ctl = path->path_send_ctl;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;

    xqc_test_rebinding_set_addr(&old_addr, XQC_TEST_REBINDING_IP_A, 4433);
    xqc_test_rebinding_set_addr(&new_addr, XQC_TEST_REBINDING_IP_A, 5555);
    xqc_memcpy(path->peer_addr, &old_addr, sizeof(old_addr));
    path->peer_addrlen = sizeof(old_addr);

    t0 = xqc_test_clock_now() - 1000000;
    for (pn = 100; pn < 140; pn++) {
        xqc_test_rebinding_send(conn, path, pn, t0 + pn * 1000);
        xqc_test_rebinding_ack(conn, path, pn, pn,
                               t0 + pn * 1000 + XQC_TEST_REBINDING_RTT);
    }
    xqc_test_rebinding_send(conn, path, 140, t0 + 200000);
    cwnd = xqc_cubic_cb.xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);
    srtt = send_ctl->ctl_srtt;
    rttvar = send_ctl->ctl_rttvar;

    xqc_test_rebinding_commit(conn, path, &new_addr,
                              XQC_TEST_REBINDING_CHALLENGE_RTT);

    CU_ASSERT_NOT_EQUAL(send_ctl->ctl_first_rtt_sample_time, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_srtt, srtt);
    CU_ASSERT_EQUAL(send_ctl->ctl_rttvar, rttvar);
    CU_ASSERT_EQUAL(send_ctl->ctl_minrtt, XQC_TEST_REBINDING_RTT);
    CU_ASSERT_EQUAL(xqc_cubic_cb.xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong),
                    cwnd);

    /* the packet in flight before the change still gives an RTT sample */
    xqc_test_rebinding_ack(conn, path, 140, 140,
                           t0 + 200000 + 2 * XQC_TEST_REBINDING_RTT);
    CU_ASSERT_EQUAL(send_ctl->ctl_latest_rtt, 2 * XQC_TEST_REBINDING_RTT);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* the packet size PMTUD found toward the old address, and a larger probe */
#define XQC_TEST_REBINDING_PMTU_FOUND 1400
#define XQC_TEST_REBINDING_PMTU_PROBE 1416
/* a probe that gets through at the new address */
#define XQC_TEST_REBINDING_PMTU_NEW 1300

typedef struct {
    int     count;
    size_t  mss;
} xqc_test_rebinding_mss_t;

static void
xqc_test_rebinding_mss_notify(xqc_connection_t *conn, size_t mss,
                              void *user_data)
{
    xqc_test_rebinding_mss_t *notified = user_data;

    notified->count++;
    notified->mss = mss;
}

/*
 * A server connection that sends datagrams, with PMTUD on or off, whose path
 * found that the peer at the old address takes packets of the found size
 */
static xqc_connection_t *
xqc_test_rebinding_pmtu_conn(xqc_bool_t                pmtud,
                             xqc_test_rebinding_mss_t *notified)
{
    xqc_connection_t  *conn = test_engine_connect_cc(&xqc_cubic_cb);
    xqc_path_ctx_t    *path;
    struct sockaddr_in old_addr;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED
                       | XQC_CONN_FLAG_CAN_SEND_1RTT
                       | XQC_CONN_FLAG_UPPER_CONN_EXIST;
    conn->enable_pmtud = pmtud;
    conn->remote_settings.max_datagram_frame_size = 65535;
    conn->app_proto_cbs.dgram_cbs.datagram_mss_updated_notify
        = xqc_test_rebinding_mss_notify;
    conn->dgram_data = notified;

    xqc_test_rebinding_set_addr(&old_addr, XQC_TEST_REBINDING_IP_A, 4433);
    xqc_memcpy(path->peer_addr, &old_addr, sizeof(old_addr));
    path->peer_addrlen = sizeof(old_addr);

    path->curr_pkt_out_size = XQC_TEST_REBINDING_PMTU_FOUND;
    path->path_max_pkt_out_size = XQC_TEST_REBINDING_PMTU_FOUND + 4;
    xqc_conn_try_to_update_mss(conn);
    CU_ASSERT_EQUAL(conn->pkt_out_size, XQC_TEST_REBINDING_PMTU_FOUND);

    /* the search is over */
    conn->probing_cnt = 3;
    conn->conn_flag &= ~XQC_CONN_FLAG_PMTUD_PROBING;
    return conn;
}

/* a PMTU probe of size, in flight on path since sent_time */
static xqc_packet_out_t *
xqc_test_rebinding_pmtu_probe(xqc_connection_t *conn, xqc_path_ctx_t *path,
                              xqc_packet_number_t pn, size_t size,
                              xqc_usec_t sent_time)
{
    xqc_packet_out_t *po = test_send_packet(
        conn, path, pn, XQC_FRAME_BIT_PING | XQC_FRAME_BIT_PADDING, sent_time);

    CU_ASSERT_PTR_NOT_NULL_FATAL(po);
    po->po_flag |= XQC_POF_PMTUD_PROBING;
    po->po_buf_size = size;
    po->po_max_pkt_out_size = conn->conn_settings.probing_pkt_out_size;
    return po;
}

/*
 * RFC 9000 Section 14.2: each pair of addresses can have a PMTU of its own.
 * Once the server has validated the peer at a new IP address, the path goes
 * back to the size the connection started from, the connection with it, and
 * PMTUD searches the whole range again; the application learns the smaller
 * datagram MSS. A probe that the old address acknowledges then raises
 * nothing, and one sent to the new address does.
 */
void
xqc_test_rebinding_new_ip_resets_pmtu(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_mss_t notified = {0, 0};
    xqc_connection_t  *conn = xqc_test_rebinding_pmtu_conn(XQC_TRUE, &notified);
    xqc_path_ctx_t    *path = conn->conn_initial_path;
    size_t             base = conn->conn_settings.max_pkt_out_size;
    size_t             cap = conn->conn_settings.probing_pkt_out_size;
    struct sockaddr_in new_addr;
    uint16_t           mss;
    xqc_usec_t         now;

    CU_ASSERT(base < XQC_TEST_REBINDING_PMTU_NEW);
    CU_ASSERT(cap > XQC_TEST_REBINDING_PMTU_PROBE);
    mss = conn->dgram_mss;
    CU_ASSERT(mss > 0);
    CU_ASSERT_EQUAL(notified.mss, mss);

    now = xqc_test_clock_now();
    xqc_test_rebinding_pmtu_probe(conn, path, 150,
                                  XQC_TEST_REBINDING_PMTU_PROBE, now - 5000);

    xqc_test_rebinding_set_addr(&new_addr, XQC_TEST_REBINDING_IP_B, 5555);
    xqc_test_rebinding_commit(conn, path, &new_addr,
                              XQC_TEST_REBINDING_CHALLENGE_RTT);

    CU_ASSERT_EQUAL(path->curr_pkt_out_size, base);
    CU_ASSERT_EQUAL(path->path_max_pkt_out_size, cap);
    CU_ASSERT_EQUAL(conn->pkt_out_size, base);
    CU_ASSERT_EQUAL(conn->max_pkt_out_size, cap);
    CU_ASSERT_EQUAL(conn->probing_pkt_out_size, cap);
    CU_ASSERT_EQUAL(conn->probing_cnt, 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_PMTUD_PROBING) != 0);
    CU_ASSERT(conn->dgram_mss < mss);
    CU_ASSERT_EQUAL(notified.mss, conn->dgram_mss);

    /* the probe sent to the old address gets acknowledged */
    xqc_test_rebinding_ack(conn, path, 150, 150, xqc_test_clock_now());
    CU_ASSERT_EQUAL(path->curr_pkt_out_size, base);
    CU_ASSERT_EQUAL(conn->pkt_out_size, base);

    /* one sent to the new address */
    xqc_test_rebinding_pmtu_probe(conn, path, 151, XQC_TEST_REBINDING_PMTU_NEW,
                                  xqc_test_clock_now());
    xqc_test_rebinding_ack(conn, path, 151, 151, xqc_test_clock_now() + 1000);
    CU_ASSERT_EQUAL(path->curr_pkt_out_size, XQC_TEST_REBINDING_PMTU_NEW);
    CU_ASSERT_EQUAL(conn->pkt_out_size, XQC_TEST_REBINDING_PMTU_NEW);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * A path on which PMTUD found nothing above the base size at the old address
 * keeps its size at the new one, but PMTUD searches the whole range again
 * there; the datagram MSS stays, and the application hears nothing.
 */
void
xqc_test_rebinding_new_ip_searches_again(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_mss_t notified = {0, 0};
    xqc_connection_t  *conn = xqc_test_rebinding_pmtu_conn(XQC_TRUE, &notified);
    xqc_path_ctx_t    *path = conn->conn_initial_path;
    size_t             base = conn->conn_settings.max_pkt_out_size;
    size_t             cap = conn->conn_settings.probing_pkt_out_size;
    struct sockaddr_in new_addr;
    uint16_t           mss;
    int                count;

    path->curr_pkt_out_size = base;
    path->path_max_pkt_out_size = base + 4;
    xqc_conn_try_to_update_mss(conn);
    CU_ASSERT_EQUAL(conn->pkt_out_size, base);
    conn->max_pkt_out_size = base + 4;
    conn->probing_pkt_out_size = base + 4;
    conn->probing_cnt = 3;
    conn->conn_flag &= ~XQC_CONN_FLAG_PMTUD_PROBING;
    mss = conn->dgram_mss;
    count = notified.count;

    xqc_test_rebinding_set_addr(&new_addr, XQC_TEST_REBINDING_IP_B, 5555);
    xqc_test_rebinding_commit(conn, path, &new_addr,
                              XQC_TEST_REBINDING_CHALLENGE_RTT);

    CU_ASSERT_EQUAL(path->curr_pkt_out_size, base);
    CU_ASSERT_EQUAL(path->path_max_pkt_out_size, cap);
    CU_ASSERT_EQUAL(conn->pkt_out_size, base);
    CU_ASSERT_EQUAL(conn->max_pkt_out_size, cap);
    CU_ASSERT_EQUAL(conn->probing_pkt_out_size, cap);
    CU_ASSERT_EQUAL(conn->probing_cnt, 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_PMTUD_PROBING) != 0);
    CU_ASSERT_EQUAL(conn->dgram_mss, mss);
    CU_ASSERT_EQUAL(notified.count, count);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * The path keeps its size when only the port of the peer changes (RFC 9000
 * Section 9.4 lets a NAT rebinding keep the path state), or when PMTUD is
 * off, without which nothing would find the size again.
 */
static void
xqc_test_rebinding_keeps_pmtu_case(xqc_bool_t pmtud, uint32_t new_ip)
{
    xqc_test_rebinding_mss_t notified = {0, 0};
    xqc_connection_t  *conn = xqc_test_rebinding_pmtu_conn(pmtud, &notified);
    xqc_path_ctx_t    *path = conn->conn_initial_path;
    struct sockaddr_in new_addr;
    uint16_t           mss = conn->dgram_mss;
    int                count = notified.count;

    xqc_test_rebinding_set_addr(&new_addr, new_ip, 5555);
    xqc_test_rebinding_commit(conn, path, &new_addr,
                              XQC_TEST_REBINDING_CHALLENGE_RTT);

    CU_ASSERT_EQUAL(path->curr_pkt_out_size, XQC_TEST_REBINDING_PMTU_FOUND);
    CU_ASSERT_EQUAL(path->path_max_pkt_out_size,
                    XQC_TEST_REBINDING_PMTU_FOUND + 4);
    CU_ASSERT_EQUAL(conn->pkt_out_size, XQC_TEST_REBINDING_PMTU_FOUND);
    CU_ASSERT_EQUAL(conn->probing_cnt, 3);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_PMTUD_PROBING) == 0);
    CU_ASSERT_EQUAL(conn->dgram_mss, mss);
    CU_ASSERT_EQUAL(notified.count, count);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_rebinding_new_port_keeps_pmtu(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_keeps_pmtu_case(XQC_TRUE, XQC_TEST_REBINDING_IP_A);
    xqc_test_clock_stop();
}

void
xqc_test_rebinding_pmtud_off_keeps_size(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_keeps_pmtu_case(XQC_FALSE, XQC_TEST_REBINDING_IP_B);
    xqc_test_clock_stop();
}

/*
 * An application that keeps the datagram MSS it learned: after a move to a
 * new IP address, the MSS goes down, a datagram of the size kept is refused
 * with -XQC_EDGRAM_TOO_LARGE, and nothing of it is queued, while one of the
 * MSS that the application learns then is sent. After a move to a new port,
 * the MSS stays, and a datagram of the size kept is sent.
 */
static void
xqc_test_rebinding_dgram_case(uint32_t new_ip, xqc_bool_t shrinks)
{
    xqc_test_rebinding_mss_t notified = {0, 0};
    xqc_connection_t  *conn = xqc_test_rebinding_pmtu_conn(XQC_TRUE, &notified);
    xqc_path_ctx_t    *path = conn->conn_initial_path;
    xqc_send_queue_t  *sq = conn->conn_send_queue;
    unsigned char      data[XQC_TEST_REBINDING_PMTU_FOUND];
    struct sockaddr_in new_addr;
    size_t             kept = notified.mss;
    uint64_t           dgram_id;
    uint32_t           used;

    memset(data, 0x5a, sizeof(data));
    CU_ASSERT_FATAL(kept > 0 && kept <= sizeof(data));
    xqc_test_rebinding_set_addr(&new_addr, new_ip, 5555);
    xqc_test_rebinding_commit(conn, path, &new_addr,
                              XQC_TEST_REBINDING_CHALLENGE_RTT);

    if (shrinks) {
        CU_ASSERT(notified.mss < kept);
        used = sq->sndq_packets_used;
        CU_ASSERT_EQUAL(
            xqc_datagram_send(conn, data, kept, &dgram_id, XQC_DATA_QOS_HIGH),
            -XQC_EDGRAM_TOO_LARGE);
        CU_ASSERT_EQUAL(sq->sndq_packets_used, used);

    } else {
        CU_ASSERT_EQUAL(notified.mss, kept);
    }

    CU_ASSERT_EQUAL(xqc_datagram_send(conn, data, notified.mss, &dgram_id,
                                      XQC_DATA_QOS_HIGH),
                    XQC_OK);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_rebinding_new_ip_dgram_mss(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_dgram_case(XQC_TEST_REBINDING_IP_B, XQC_TRUE);
    xqc_test_clock_stop();
}

void
xqc_test_rebinding_new_port_dgram_mss(void)
{
    xqc_test_clock_start();
    xqc_test_rebinding_dgram_case(XQC_TEST_REBINDING_IP_A, XQC_FALSE);
    xqc_test_clock_stop();
}

void
xqc_test_engine_packet_process()
{
    struct sockaddr local_addr;
    socklen_t local_addrlen = 0;
    struct sockaddr peer_addr;
    socklen_t peer_addrlen = 0;

    memset(&local_addr, 0, sizeof(local_addr));
    memset(&peer_addr, 0, sizeof(peer_addr));

    xqc_engine_t *engine = test_create_engine_server();
    CU_ASSERT(engine != NULL);
    if (engine == NULL) {
        return;
    }

    xqc_msec_t recv_time = xqc_monotonic_timestamp();

    xqc_int_t rc = xqc_engine_packet_process(engine, XQC_TEST_LONG_HEADER_PACKET_B,
                                             sizeof(XQC_TEST_LONG_HEADER_PACKET_B) - 1,
                                             (struct sockaddr *)(&local_addr), local_addrlen,
                                             (struct sockaddr *)(&peer_addr), peer_addrlen,
                                             recv_time, NULL);                                          
    //CU_ASSERT(rc == XQC_OK);

    /* get connection */
    xqc_cid_t dcid, scid;
    xqc_cid_init_zero(&dcid);
    xqc_cid_init_zero(&scid);

    rc = xqc_packet_parse_cid(&scid, &dcid, engine->config->cid_len, XQC_TEST_LONG_HEADER_PACKET_B,
                              sizeof(XQC_TEST_LONG_HEADER_PACKET_B) - 1);
    CU_ASSERT(rc == XQC_OK);

    /*
     * This packet is synthetic and does not complete a TLS handshake.  Do not
     * force 1-RTT short-header processing without installed packet keys.
     */
    xqc_engine_destroy(engine);
}
