/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include "xquic/xquic.h"
#include "xquic/xqc_errno.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_client.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_timer.h"
#include "xquic/xquic_typedef.h"
#include "src/common/xqc_str.h"
#include "src/common/xqc_list.h"
#include "src/common/xqc_time.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/congestion_control/xqc_new_reno.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_transport_params.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_recv_record.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"

extern void xqc_conn_tls_error_cb(xqc_int_t tls_err, void *user_data);
extern xqc_int_t xqc_conn_set_remote_transport_params(
    xqc_connection_t *conn, const xqc_transport_params_t *params,
    xqc_transport_params_type_t exttype);

/* forward-declare: defined in xqc_conn.c, exposed via xqc_conn_tls_cbs */
xqc_int_t xqc_conn_tls_alpn_select_cb(const char *alpn,
    size_t alpn_len, void *user_data);

static xqc_packet_out_t *xqc_test_get_conn_close_packet(
    xqc_connection_t *conn);
static void xqc_test_conn_close_packet_value(xqc_connection_t *conn,
    xqc_pkt_type_t pkt_type, unsigned char frame_type, uint64_t err_code);
static void xqc_test_conn_close_packet_reason(xqc_connection_t *conn,
    unsigned char frame_type, const unsigned char *expected,
    size_t expected_len);


static xqc_packet_out_t *
xqc_test_get_conn_close_packet(xqc_connection_t *conn)
{
    xqc_list_head_t *head;

    head = &conn->conn_send_queue->sndq_send_packets_high_pri;
    if (xqc_list_empty(head)) {
        return NULL;
    }

    return xqc_list_entry(head->prev, xqc_packet_out_t, po_list);
}


static void
xqc_test_conn_close_packet_value(xqc_connection_t *conn,
    xqc_pkt_type_t pkt_type, unsigned char frame_type, uint64_t err_code)
{
    xqc_packet_out_t *packet_out;
    unsigned char *pos;
    uint64_t parsed_err_code;
    ssize_t len;

    packet_out = xqc_test_get_conn_close_packet(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);
    CU_ASSERT_EQUAL(packet_out->po_pkt.pkt_type, pkt_type);

    pos = packet_out->po_payload;
    CU_ASSERT_FATAL(pos < packet_out->po_buf + packet_out->po_used_size);
    CU_ASSERT_EQUAL(*pos, frame_type);

    len = xqc_vint_read(pos + 1,
                        packet_out->po_buf + packet_out->po_used_size,
                        &parsed_err_code);
    CU_ASSERT(len > 0);
    if (len > 0) {
        CU_ASSERT_EQUAL(parsed_err_code, err_code);
    }
}


static void
xqc_test_conn_close_packet_reason(xqc_connection_t *conn,
    unsigned char frame_type, const unsigned char *expected,
    size_t expected_len)
{
    xqc_packet_out_t *packet_out;
    unsigned char *pos;
    const unsigned char *end;
    uint64_t value;
    ssize_t len;

    packet_out = xqc_test_get_conn_close_packet(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);

    pos = packet_out->po_payload;
    end = packet_out->po_buf + packet_out->po_used_size;
    CU_ASSERT_FATAL(pos < end);
    CU_ASSERT_EQUAL(*pos++, frame_type);

    len = xqc_vint_read(pos, end, &value);
    CU_ASSERT(len > 0);
    if (len <= 0) {
        return;
    }
    pos += len;

    if (frame_type == 0x1c) {
        len = xqc_vint_read(pos, end, &value);
        CU_ASSERT(len > 0);
        if (len <= 0) {
            return;
        }
        pos += len;
    }

    len = xqc_vint_read(pos, end, &value);
    CU_ASSERT(len > 0);
    if (len <= 0) {
        return;
    }
    pos += len;

    CU_ASSERT_EQUAL(value, expected_len);
    CU_ASSERT((uint64_t) (end - pos) >= value);
    if ((uint64_t) (end - pos) < value) {
        return;
    }

    if (expected_len > 0) {
        CU_ASSERT_PTR_NOT_NULL_FATAL(expected);
        CU_ASSERT_EQUAL(memcmp(pos, expected, expected_len), 0);
    }
}

void
xqc_test_conn_create()
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT(engine != NULL);

    const xqc_cid_t *cid = test_cid_connect(engine);
    CU_ASSERT_NOT_EQUAL(cid, NULL);

    xqc_engine_destroy(engine);
}

typedef struct {
    xqc_connection_t *sibling;
    unsigned          stream_closes;
    unsigned          conn_closes;
    unsigned          timers;
} xqc_test_destroy_ctx_t;

static void          xqc_test_destroy_timer(xqc_usec_t delay, void *data);
static void          xqc_test_destroy_reenter(xqc_connection_t *conn);
static xqc_int_t     xqc_test_destroy_stream_close(xqc_stream_t *stream,
                                                   void         *data);
static xqc_int_t     xqc_test_destroy_close(xqc_connection_t *conn,
                                            const xqc_cid_t *cid, void *data,
                                            void *proto_data);
static xqc_stream_t *xqc_test_destroy_stream(xqc_connection_t       *conn,
                                             xqc_test_destroy_ctx_t *ctx);

static void
xqc_test_destroy_timer(xqc_usec_t delay, void *data)
{
    xqc_test_destroy_ctx_t *ctx = data;
    ctx->timers++;
}

static void
xqc_test_destroy_reenter(xqc_connection_t *conn)
{
    xqc_engine_t *engine = conn->engine;

    CU_ASSERT_EQUAL(conn->conn_state, XQC_CONN_STATE_CLOSED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_DESTROYING) != 0);
    CU_ASSERT_EQUAL(xqc_conn_close(engine, &conn->scid_set.user_scid), XQC_OK);
    xqc_engine_add_active_queue(engine, conn);
    xqc_engine_add_wakeup_queue(engine, conn);
    xqc_conn_continue_send_by_conn(conn);
    xqc_engine_conn_logic(engine, conn);
    CU_ASSERT_FALSE(conn->conn_flag & XQC_CONN_FLAG_TICKING);
    CU_ASSERT_FALSE(conn->conn_flag & XQC_CONN_FLAG_WAIT_WAKEUP);
    xqc_conn_destroy(conn);
}

static xqc_int_t
xqc_test_destroy_stream_close(xqc_stream_t *stream, void *data)
{
    xqc_test_destroy_ctx_t *ctx = data;
    ctx->stream_closes++;
    xqc_test_destroy_reenter(stream->stream_conn);
    return XQC_OK;
}

static xqc_int_t
xqc_test_destroy_close(xqc_connection_t *conn, const xqc_cid_t *cid, void *data,
                       void *proto_data)
{
    xqc_test_destroy_ctx_t *ctx = proto_data;
    xqc_conn_stats_t        stats = xqc_conn_get_stats(conn->engine, cid);

    ctx->conn_closes++;
    CU_ASSERT_EQUAL(ctx->stream_closes, ctx->conn_closes);
    CU_ASSERT_STRING_EQUAL(stats.alpn, "-1");
    xqc_test_destroy_reenter(conn);
    if (conn->engine->eng_flag & XQC_ENG_FLAG_DESTROYING) {
        xqc_engine_finish_send(conn->engine);
        CU_ASSERT_PTR_NULL(test_cid_connect(conn->engine));
    }

    if (ctx->sibling != NULL) {
        xqc_connection_t *sibling = ctx->sibling;
        ctx->sibling = NULL;
        CU_ASSERT_PTR_NOT_EQUAL(conn, sibling);
        CU_ASSERT(sibling->conn_flag & XQC_CONN_FLAG_WAIT_WAKEUP);
        xqc_conn_close(conn->engine, &sibling->scid_set.user_scid);
        CU_ASSERT(sibling->conn_flag & XQC_CONN_FLAG_TICKING);
    }
    return XQC_OK;
}

static xqc_stream_t *
xqc_test_destroy_stream(xqc_connection_t *conn, xqc_test_destroy_ctx_t *ctx)
{
    conn->app_proto_cbs.conn_cbs.conn_close_notify = xqc_test_destroy_close;
    conn->app_proto_cbs.stream_cbs.stream_close_notify
        = xqc_test_destroy_stream_close;
    conn->proto_data = ctx;
    conn->conn_flag |= XQC_CONN_FLAG_UPPER_CONN_EXIST;
    return xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                       XQC_CLI_BID, NULL, ctx);
}

void
xqc_test_conn_destroy_stats_null_safety(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path->path_send_ctl);
    xqc_test_destroy_ctx_t ctx = {0};
    xqc_stream_t          *stream = xqc_test_destroy_stream(conn, &ctx);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);

    xqc_path_info_t     info;
    xqc_h3_stream_t     h3 = {0};
    xqc_request_stats_t request = {0};
    xqc_conn_stats_t    stats = {0};
    char                metrics[512] = {0};
    const char         *alpn = "stale";
    size_t              len = SIZE_MAX;

    conn->enable_multipath = 1;
    path->path_send_ctl->ctl_bytes_send = 1234;
    path->path_send_ctl->ctl_bytes_recv = 5678;
    path->path_send_ctl->ctl_srtt = 90;
    xqc_path_record_info(path, &info);
    CU_ASSERT_EQUAL(info.path_bytes_send, 1234);
    CU_ASSERT_EQUAL(info.path_bytes_recv, 5678);
    xqc_request_path_metrics_print(conn, &h3, &request);
    CU_ASSERT_EQUAL(h3.paths_info[0].path_srtt, 90);
    xqc_stream_path_metrics_print(conn, stream, metrics, sizeof(metrics));
    CU_ASSERT_EQUAL(metrics[0], '#');

    xqc_tls_get_selected_alpn(conn->tls, &alpn, &len);
    CU_ASSERT_EQUAL(len, 0);
    alpn = "stale";
    len = SIZE_MAX;
    xqc_tls_get_selected_alpn(NULL, &alpn, &len);
    CU_ASSERT_PTR_NULL(alpn);
    CU_ASSERT_EQUAL(len, 0);
    len = SIZE_MAX;
    xqc_tls_get_selected_alpn(conn->tls, NULL, &len);
    CU_ASSERT_EQUAL(len, 0);

    xqc_send_ctl_destroy(path->path_send_ctl);
    path->path_send_ctl = NULL;
    xqc_tls_destroy(conn->tls);
    conn->tls = NULL;
    xqc_path_record_info(path, &info);
    CU_ASSERT_EQUAL(info.path_id, path->path_id);
    CU_ASSERT_EQUAL(info.path_bytes_send, 0);
    CU_ASSERT_EQUAL(info.path_bytes_recv, 0);
    xqc_request_path_metrics_print(conn, &h3, &request);
    CU_ASSERT_EQUAL(h3.paths_info[0].path_srtt, 0);
    metrics[0] = '\0';
    xqc_stream_path_metrics_print(conn, stream, metrics, sizeof(metrics));
    CU_ASSERT_EQUAL(metrics[0], '\0');
    xqc_conn_get_stats_internal(conn, &stats);
    CU_ASSERT_STRING_EQUAL(stats.alpn, "-1");
    CU_ASSERT(stats.conn_info[0] != '\0');

    xqc_engine_destroy(conn->engine);
    CU_ASSERT_EQUAL(ctx.stream_closes, 1);
    CU_ASSERT_EQUAL(ctx.conn_closes, 1);
}

void
xqc_test_engine_destroy_live_conn_requeue_guard(void)
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    xqc_test_destroy_ctx_t ctx = {0};

    /*
     * The first wakeup callback moves the second connection to the active
     * queue after the engine has already drained it.
     */
    for (unsigned i = 0; i < 2; i++) {
        const xqc_cid_t *cid = test_cid_connect(engine);
        CU_ASSERT_PTR_NOT_NULL_FATAL(cid);
        xqc_connection_t *conn = xqc_engine_get_conn_by_scid(engine, cid);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        conn->conn_state = XQC_CONN_STATE_ESTABED;
        CU_ASSERT_PTR_NOT_NULL_FATAL(xqc_test_destroy_stream(conn, &ctx));
        xqc_engine_remove_wakeup_queue(engine, conn);
        xqc_engine_remove_active_queue(engine, conn);
        conn->next_tick_time = i + 1;
        CU_ASSERT_EQUAL(xqc_engine_add_wakeup_queue(engine, conn), XQC_OK);
        if (i == 1) {
            ctx.sibling = conn;
        }
    }

    engine->eng_callback.set_event_timer = xqc_test_destroy_timer;
    engine->user_data = &ctx;
    xqc_engine_destroy(engine);
    CU_ASSERT_EQUAL(ctx.stream_closes, 2);
    CU_ASSERT_EQUAL(ctx.conn_closes, 2);
    CU_ASSERT_EQUAL(ctx.timers, 0);
}

void
xqc_test_conn_destroy_null_log_cleanup(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_engine_t          *engine = conn->engine;
    xqc_test_destroy_ctx_t ctx = {0};
    CU_ASSERT_PTR_NOT_NULL_FATAL(xqc_test_destroy_stream(conn, &ctx));

    xqc_log_t *log = conn->log;
    conn->log = NULL;
    /* The writable stream keeps the connection active until the next tick. */
    CU_ASSERT_FATAL(conn->conn_flag & XQC_CONN_FLAG_TICKING);
    xqc_conn_destroy(conn);
    CU_ASSERT_EQUAL(ctx.conn_closes, 0);
    CU_ASSERT_EQUAL(conn->conn_state, XQC_CONN_STATE_CLOSED);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_DESTROYING) == 0);
    xqc_engine_main_logic(engine);
    xqc_log_release(log);
    CU_ASSERT_EQUAL(ctx.stream_closes, 1);
    CU_ASSERT_EQUAL(ctx.conn_closes, 1);
    CU_ASSERT_PTR_NOT_NULL(test_cid_connect(engine));
    xqc_engine_destroy(engine);
}

/* xqc_connect() to peer, with a client SCID of id followed by zeros */
static const xqc_cid_t *
xqc_test_conn_connect_peer(xqc_engine_t *engine, uint8_t id,
    const struct sockaddr *peer, socklen_t peer_len)
{
    xqc_conn_settings_t settings;
    xqc_conn_ssl_config_t ssl;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.specify_client_scid = 1;
    settings.client_scid[0] = id;
    memset(&ssl, 0, sizeof(ssl));
    return xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl, peer,
                       peer_len, "transport", NULL);
}

/* a client connection keeps the IPv4 or IPv6 peer address given to it */
void
xqc_test_conn_client_peer_addr(void)
{
    struct sockaddr_in sa4;
    struct sockaddr_in6 sa6;
    struct sockaddr_storage addr;
    socklen_t addr_len;
    xqc_connection_t *conn;
    const xqc_cid_t *cid;
    xqc_engine_t *engine;

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);

    memset(&sa4, 0, sizeof(sa4));
    sa4.sin_family = AF_INET;
    sa4.sin_port = htons(4433);
    sa4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    cid = xqc_test_conn_connect_peer(engine, 1, (struct sockaddr *)&sa4,
                                     sizeof(sa4));
    CU_ASSERT_FATAL(cid != NULL);
    conn = xqc_engine_get_conn_by_scid(engine, cid);
    CU_ASSERT_FATAL(conn != NULL);
    addr_len = 0;
    CU_ASSERT(xqc_conn_get_peer_addr(conn, (struct sockaddr *)&addr,
                                     sizeof(addr), &addr_len) == XQC_OK);
    CU_ASSERT(addr_len == sizeof(sa4));
    CU_ASSERT(memcmp(&addr, &sa4, sizeof(sa4)) == 0);

    memset(&sa6, 0, sizeof(sa6));
    sa6.sin6_family = AF_INET6;
    sa6.sin6_port = htons(4433);
    sa6.sin6_addr = in6addr_loopback;
    cid = xqc_test_conn_connect_peer(engine, 2, (struct sockaddr *)&sa6,
                                     sizeof(sa6));
    CU_ASSERT_FATAL(cid != NULL);
    conn = xqc_engine_get_conn_by_scid(engine, cid);
    CU_ASSERT_FATAL(conn != NULL);
    addr_len = 0;
    CU_ASSERT(xqc_conn_get_peer_addr(conn, (struct sockaddr *)&addr,
                                     sizeof(addr), &addr_len) == XQC_OK);
    CU_ASSERT(addr_len == sizeof(sa6));
    CU_ASSERT(memcmp(&addr, &sa6, sizeof(sa6)) == 0);

    xqc_engine_destroy(engine);
}

/*
 * A connection keeps a peer address of up to sizeof(struct sockaddr_in6)
 * bytes. xqc_connect() refuses a longer one, such as the length of a struct
 * sockaddr_storage, and creates no connection for it.
 */
void
xqc_test_conn_client_peer_addr_too_long(void)
{
    struct sockaddr_storage peer;
    struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&peer;
    struct sockaddr *sa = (struct sockaddr *)&peer;
    xqc_cid_t scid;
    xqc_engine_t *engine;

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);

    memset(&peer, 0, sizeof(peer));
    sa6->sin6_family = AF_INET6;
    sa6->sin6_port = htons(4433);
    sa6->sin6_addr = in6addr_loopback;
    memset(&scid, 0, sizeof(scid));
    scid.cid_len = xqc_engine_config_get_cid_len(engine);

    scid.cid_buf[0] = 1;
    CU_ASSERT(xqc_test_conn_connect_peer(engine, 1, sa,
                                         sizeof(struct sockaddr_in6) + 1)
              == NULL);
    CU_ASSERT(xqc_engine_get_conn_by_scid(engine, &scid) == NULL);

    scid.cid_buf[0] = 2;
    CU_ASSERT(xqc_test_conn_connect_peer(engine, 2, sa, sizeof(peer)) == NULL);
    CU_ASSERT(xqc_engine_get_conn_by_scid(engine, &scid) == NULL);

    /* the same address at its own length */
    CU_ASSERT(xqc_test_conn_connect_peer(engine, 3, sa,
                                         sizeof(struct sockaddr_in6))
              != NULL);

    xqc_engine_destroy(engine);
}


void
xqc_test_datagram_transport_param_65536(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_transport_params_t params;
    xqc_init_transport_params(&params);
    params.max_datagram_frame_size = 65536;

    CU_ASSERT_EQUAL(xqc_conn_set_remote_transport_params(
                        conn, &params, XQC_TP_TYPE_ENCRYPTED_EXTENSIONS),
                    XQC_OK);
    CU_ASSERT_EQUAL(conn->remote_settings.max_datagram_frame_size, 65536);

    xqc_conn_public_remote_trans_settings_t public_settings;
    public_settings = xqc_conn_get_public_remote_trans_settings(conn);
    CU_ASSERT_EQUAL(public_settings.max_datagram_frame_size, 65536);

    xqc_engine_destroy(conn->engine);

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_EQUAL(
        xqc_conn_set_early_remote_transport_params(conn, &params), XQC_OK);
    CU_ASSERT_EQUAL(conn->remote_settings.max_datagram_frame_size, 65536);

    xqc_engine_destroy(conn->engine);
}


/* the public local settings carry both of their fields */
void
xqc_test_conn_public_local_trans_settings(void)
{
    xqc_connection_t                      *conn = test_engine_connect();
    xqc_conn_public_local_trans_settings_t settings;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->local_settings.max_datagram_frame_size = 1200;
    conn->conn_settings.datagram_redundancy = 2;

    xqc_test_dirty_stack();
    settings = xqc_conn_get_public_local_trans_settings(conn);
    CU_ASSERT_EQUAL(settings.max_datagram_frame_size, 1200);
    CU_ASSERT_EQUAL(settings.datagram_redundancy, 2);

    xqc_engine_destroy(conn->engine);
}

/* without a connection, the public local settings are all zero */
void
xqc_test_conn_public_local_trans_settings_no_conn(void)
{
    xqc_conn_public_local_trans_settings_t settings;

    settings = xqc_conn_get_public_local_trans_settings(NULL);
    CU_ASSERT_EQUAL(settings.max_datagram_frame_size, 0);
    CU_ASSERT_EQUAL(settings.datagram_redundancy, 0);
}

void
xqc_test_datagram_transport_param_varint_max(void)
{
    const uint64_t varint_max = (1ULL << 62) - 1;
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_transport_params_t remote_params;
    xqc_init_transport_params(&remote_params);
    remote_params.max_datagram_frame_size = varint_max;

    CU_ASSERT_EQUAL(
        xqc_conn_set_early_remote_transport_params(conn, &remote_params),
        XQC_OK);
    CU_ASSERT_EQUAL(conn->remote_settings.max_datagram_frame_size,
                    varint_max);

    xqc_conn_public_local_trans_settings_t public_settings = {0};
    public_settings.max_datagram_frame_size = varint_max;
    xqc_conn_set_public_local_trans_settings(conn, &public_settings);

    xqc_transport_params_t local_params;
    xqc_init_transport_params(&local_params);
    CU_ASSERT_EQUAL(xqc_conn_get_local_transport_params(conn, &local_params),
                    XQC_OK);
    CU_ASSERT_EQUAL(local_params.max_datagram_frame_size, varint_max);

    xqc_engine_destroy(conn->engine);
}

/* -------------------------------------------------------------------------
 * Idle-timeout negotiation tests for issue #559.
 *
 * Coverage matrix (post-handshake unless noted):
 *   1. local=30000, remote=5000   -> 5000   (min wins)
 *   2. local=5000,  remote=30000  -> 5000   (min wins, swapped)
 *   3. local=0,     remote=30000  -> 30000  (0 means "no limit", take peer)
 *   4. local=30000, remote=0      -> 30000  (peer disabled, keep local)
 *   5. local=0,     remote=0      -> XQC_CONN_DEFAULT_IDLE_TIMEOUT (safety fallback)
 *   6. local=30000, remote=5000, pre-handshake, client -> 30000 (remote not authoritative yet)
 *   7. pre-handshake server                              -> conn_settings.init_idle_time_out
 *   8. local=10000, remote=10000  -> 10000 (equal values)
 *   9. local=UINT64_MAX, remote=1 -> 1     (no overflow in min)
 *
 * The connection object is reused across cases by mutating the relevant
 * fields directly; xqc_conn_get_idle_timeout() only reads conn_type,
 * conn_flag, conn_settings.init_idle_time_out, local_settings.max_idle_timeout
 * and remote_settings.max_idle_timeout, so this is safe.
 * ------------------------------------------------------------------------- */

static void
xqc_idle_to_set(xqc_connection_t *conn, xqc_conn_type_t role,
    xqc_msec_t local_to, xqc_msec_t remote_to,
    int handshake_done, xqc_msec_t init_to)
{
    conn->conn_type = role;
    conn->local_settings.max_idle_timeout = local_to;
    conn->remote_settings.max_idle_timeout = remote_to;
    conn->conn_settings.init_idle_time_out = init_to;

    if (handshake_done) {
        conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_COMPLETED;
    } else {
        conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_COMPLETED;
    }
}

void
xqc_test_conn_idle_timeout()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_msec_t got;

    /* Case 1: post-handshake client, local > remote -> remote wins */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 30000, 5000, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 5000);

    /* Case 2: post-handshake client, local < remote -> local wins */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 5000, 30000, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 5000);

    /* Case 3: post-handshake client, local=0 -> take remote */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 0, 30000, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 30000);

    /* Case 4: post-handshake client, remote=0 -> keep local */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 30000, 0, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 30000);

    /* Case 5: post-handshake client, both 0 -> safety fallback to default */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 0, 0, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == XQC_CONN_DEFAULT_IDLE_TIMEOUT);

    /* Case 6: pre-handshake client -> stays on local, remote ignored */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 30000, 5000, 0, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 30000);

    /* Case 7a: pre-handshake server with init_idle_time_out configured -> uses init */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_SERVER, 30000, 5000, 0, 7000);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 7000);

    /* Case 7b: pre-handshake server with init_idle_time_out=0 -> uses XQC_CONN_INITIAL_IDLE_TIMEOUT */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_SERVER, 30000, 5000, 0, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == XQC_CONN_INITIAL_IDLE_TIMEOUT);

    /* Case 8: post-handshake client, equal values -> that value */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, 10000, 10000, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 10000);

    /* Case 9: post-handshake client, very large local vs tiny remote -> remote (no overflow) */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_CLIENT, (xqc_msec_t)UINT64_MAX, 1, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 1);

    /* Case 10: post-handshake server, mirror of Case 1 to confirm role does
     * not affect post-handshake path */
    xqc_idle_to_set(conn, XQC_CONN_TYPE_SERVER, 30000, 5000, 1, 0);
    got = xqc_conn_get_idle_timeout(conn);
    CU_ASSERT(got == 5000);

    xqc_engine_destroy(conn->engine);
}


static void
xqc_pmtud_case_set(xqc_connection_t *conn, xqc_conn_type_t role,
    uint64_t local_flags, uint64_t remote_flags)
{
    conn->conn_type = role;
    conn->local_settings.enable_pmtud = local_flags;
    conn->remote_settings.enable_pmtud = remote_flags;
    conn->enable_pmtud = 0;
    xqc_timer_unset(&conn->conn_timer_manager, XQC_TIMER_PMTUD_PROBING);
}

void
xqc_test_conn_next_wakeup_path_timers(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_path_ctx_t *path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    xqc_path_state_t saved_state = path->path_state;
    xqc_timer_manager_t *path_tm = &path->path_send_ctl->path_timer_manager;
    xqc_list_head_t *pos, *next;
    xqc_gp_timer_t *gp_timer;

    /* leave the path's validation deadline as the only armed timer */
    for (xqc_timer_type_t type = 0; type < XQC_TIMER_N; ++type) {
        conn->conn_timer_manager.timer[type].timer_is_set = 0;
        path_tm->timer[type].timer_is_set = 0;
    }
    xqc_list_for_each_safe(pos, next,
                           &conn->conn_timer_manager.gp_timer_list)
    {
        gp_timer = xqc_list_entry(pos, xqc_gp_timer_t, list);
        gp_timer->timer_is_set = XQC_FALSE;
    }
    path_tm->timer[XQC_TIMER_PATH_IDLE].timer_is_set = 1;
    path_tm->timer[XQC_TIMER_PATH_IDLE].expire_time = 12345;

    /* RFC 9000 Section 8.2.4: the deadline armed while validating must wake
     * the engine, as must a closing path's draining timer */
    path->path_state = XQC_PATH_STATE_VALIDATING;
    CU_ASSERT(xqc_conn_next_wakeup_time(conn) == 12345);
    path->path_state = XQC_PATH_STATE_CLOSING;
    CU_ASSERT(xqc_conn_next_wakeup_time(conn) == 12345);
    path->path_state = XQC_PATH_STATE_ACTIVE;
    CU_ASSERT(xqc_conn_next_wakeup_time(conn) == 12345);

    /* a CLOSED path is no longer serviced, so its timers are skipped */
    path->path_state = XQC_PATH_STATE_CLOSED;
    CU_ASSERT(xqc_conn_next_wakeup_time(conn) == 0);

    path->path_state = saved_state;
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_pmtud_deferred_until_handshake()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_pmtud_case_set(conn, XQC_CONN_TYPE_CLIENT,
                       XQC_PMTUD_FORCE_ENABLE, XQC_PMTUD_DISABLE);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED));

    xqc_conn_try_to_enable_pmtud(conn);

    CU_ASSERT(conn->enable_pmtud == 1);
    CU_ASSERT(!xqc_timer_is_set(&conn->conn_timer_manager,
                                XQC_TIMER_PMTUD_PROBING));

    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    xqc_conn_ptmud_probing(conn);
    CU_ASSERT(conn->probing_cnt == 0);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_HAS_0RTT));

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_pmtud_starts_after_handshake()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *packet_out;
    xqc_list_head_t *head;
    CU_ASSERT_FATAL(conn != NULL);

    xqc_pmtud_case_set(conn, XQC_CONN_TYPE_SERVER,
                       XQC_PMTUD_FORCE_ENABLE, XQC_PMTUD_DISABLE);
    conn->conn_flag |= XQC_CONN_FLAG_TOKEN_OK;
    xqc_conn_try_to_enable_pmtud(conn);
    CU_ASSERT(!xqc_timer_is_set(&conn->conn_timer_manager,
                                XQC_TIMER_PMTUD_PROBING));

    CU_ASSERT(xqc_conn_handshake_complete(conn) == XQC_OK);
    CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager,
                               XQC_TIMER_PMTUD_PROBING));

    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    xqc_conn_ptmud_probing(conn);
    head = &conn->conn_send_queue->sndq_send_packets_high_pri;
    CU_ASSERT(!xqc_list_empty(head));
    packet_out = xqc_list_entry(head->prev, xqc_packet_out_t, po_list);
    CU_ASSERT(packet_out->po_pkt.pkt_type == XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT(packet_out->po_flag & XQC_POF_PMTUD_PROBING);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_HAS_0RTT));

    xqc_engine_destroy(conn->engine);
}

/*
 * The address text of a connection or a path with two IPv6 addresses of 39
 * characters (eight groups of 4 hex digits), 5-digit ports and two CIDs of
 * XQC_MAX_CID_LEN bytes, 2 hex digits per byte: 177 characters.
 */
#define XQC_TEST_ADDR_STR_LOCAL     "fd12:3456:789a:bcde:f012:3456:789a:bcde"
#define XQC_TEST_ADDR_STR_PEER      "2001:abcd:aaaa:bbbb:cccc:dddd:eeee:ffff"
#define XQC_TEST_ADDR_STR_SCID      "1111111111111111111111111111111111111111"
#define XQC_TEST_ADDR_STR_DCID      "2222222222222222222222222222222222222222"
#define XQC_TEST_ADDR_STR_EXPECTED                                          \
    "l-" XQC_TEST_ADDR_STR_LOCAL "-49152-" XQC_TEST_ADDR_STR_SCID           \
    " p-" XQC_TEST_ADDR_STR_PEER "-65535-" XQC_TEST_ADDR_STR_DCID

static void
xqc_test_addr_str_set(unsigned char *local_addr, socklen_t *local_addrlen,
    unsigned char *peer_addr, socklen_t *peer_addrlen, xqc_cid_t *scid,
    xqc_cid_t *dcid)
{
    struct sockaddr_in6 sa;

    memset(&sa, 0, sizeof(sa));
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(49152);
    CU_ASSERT(inet_pton(AF_INET6, XQC_TEST_ADDR_STR_LOCAL, &sa.sin6_addr) == 1);
    memcpy(local_addr, &sa, sizeof(sa));
    *local_addrlen = sizeof(sa);

    sa.sin6_port = htons(65535);
    CU_ASSERT(inet_pton(AF_INET6, XQC_TEST_ADDR_STR_PEER, &sa.sin6_addr) == 1);
    memcpy(peer_addr, &sa, sizeof(sa));
    *peer_addrlen = sizeof(sa);

    scid->cid_len = XQC_MAX_CID_LEN;
    memset(scid->cid_buf, 0x11, XQC_MAX_CID_LEN);
    dcid->cid_len = XQC_MAX_CID_LEN;
    memset(dcid->cid_buf, 0x22, XQC_MAX_CID_LEN);
}

/* the address text of a connection holds both addresses and CIDs in full */
void
xqc_test_conn_addr_str_full_text(void)
{
    xqc_engine_t *engine = test_create_engine();
    xqc_connection_t *conn;

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    conn = xqc_calloc(1, sizeof(xqc_connection_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->engine = engine;
    xqc_test_addr_str_set(conn->local_addr, &conn->local_addrlen,
                          conn->peer_addr, &conn->peer_addrlen,
                          &conn->scid_set.user_scid,
                          &conn->dcid_set.current_dcid);

    CU_ASSERT_STRING_EQUAL(xqc_conn_addr_str(conn),
                           XQC_TEST_ADDR_STR_EXPECTED);

    xqc_free(conn);
    xqc_engine_destroy(engine);
}

/* the address text of a path holds both addresses and CIDs in full */
void
xqc_test_path_addr_str_full_text(void)
{
    xqc_engine_t *engine = test_create_engine();
    xqc_connection_t *conn;
    xqc_path_ctx_t *path;

    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    conn = xqc_calloc(1, sizeof(xqc_connection_t));
    path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    conn->engine = engine;
    path->parent_conn = conn;
    xqc_test_addr_str_set(path->local_addr, &path->local_addrlen,
                          path->peer_addr, &path->peer_addrlen,
                          &path->path_scid, &path->path_dcid);

    CU_ASSERT_STRING_EQUAL(xqc_path_addr_str(path),
                           XQC_TEST_ADDR_STR_EXPECTED);

    xqc_free(path);
    xqc_free(conn);
    xqc_engine_destroy(engine);
}

void
xqc_test_conn_pmtud_force_enable()
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_transport_params_t params = {0};
    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_COMPLETED;

    xqc_pmtud_case_set(conn, XQC_CONN_TYPE_CLIENT,
                       XQC_PMTUD_FORCE_ENABLE, XQC_PMTUD_DISABLE);
    xqc_conn_try_to_enable_pmtud(conn);
    CU_ASSERT(conn->enable_pmtud == 1);
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager,
                               XQC_TIMER_PMTUD_PROBING));

    xqc_pmtud_case_set(conn, XQC_CONN_TYPE_SERVER,
                       XQC_PMTUD_FORCE_ENABLE, XQC_PMTUD_DISABLE);
    xqc_conn_try_to_enable_pmtud(conn);
    CU_ASSERT(conn->enable_pmtud == 1);
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager,
                               XQC_TIMER_PMTUD_PROBING));

    conn->local_settings.enable_pmtud = XQC_PMTUD_FORCE_ENABLE
                                        | XQC_PMTUD_ENABLE_SERVER;
    CU_ASSERT(xqc_conn_get_local_transport_params(conn, &params) == XQC_OK);
    CU_ASSERT(params.enable_pmtud == XQC_PMTUD_ENABLE_SERVER);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_pmtud_legacy_compatibility()
{
    static const xqc_conn_type_t roles[] = {
        XQC_CONN_TYPE_CLIENT,
        XQC_CONN_TYPE_SERVER,
    };
    static const uint8_t role_bits[] = {
        XQC_PMTUD_ENABLE_CLIENT,
        XQC_PMTUD_ENABLE_SERVER,
    };
    xqc_connection_t *conn = test_engine_connect();
    xqc_transport_params_t params;
    size_t role_idx;
    uint8_t local_flags, remote_flags, expected;

    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_COMPLETED;

    CU_ASSERT_EQUAL(XQC_PMTUD_DISABLE, 0x0);
    CU_ASSERT_EQUAL(XQC_PMTUD_ENABLE_CLIENT, 0x1);
    CU_ASSERT_EQUAL(XQC_PMTUD_ENABLE_SERVER, 0x2);
    CU_ASSERT_EQUAL(XQC_PMTUD_ENABLE_MASK, 0x3);

    for (role_idx = 0; role_idx < sizeof(roles) / sizeof(roles[0]);
         role_idx++)
    {
        for (local_flags = XQC_PMTUD_DISABLE;
             local_flags <= XQC_PMTUD_ENABLE_MASK; local_flags++)
        {
            for (remote_flags = XQC_PMTUD_DISABLE;
                 remote_flags <= XQC_PMTUD_ENABLE_MASK; remote_flags++)
            {
                expected = (local_flags & remote_flags
                            & role_bits[role_idx]) != 0;
                xqc_pmtud_case_set(conn, roles[role_idx], local_flags,
                                   remote_flags);
                xqc_conn_try_to_enable_pmtud(conn);
                CU_ASSERT_EQUAL(conn->enable_pmtud, expected);
                CU_ASSERT_EQUAL(xqc_timer_is_set(&conn->conn_timer_manager,
                                                 XQC_TIMER_PMTUD_PROBING),
                                expected);
            }
        }
    }

    for (local_flags = XQC_PMTUD_DISABLE;
         local_flags <= XQC_PMTUD_ENABLE_MASK; local_flags++)
    {
        xqc_memzero(&params, sizeof(params));
        conn->local_settings.enable_pmtud = local_flags;
        CU_ASSERT_EQUAL(xqc_conn_get_local_transport_params(conn, &params),
                        XQC_OK);
        CU_ASSERT_EQUAL(params.enable_pmtud, local_flags);
    }

    xqc_engine_destroy(conn->engine);
}


/*
 * Regression guard for issue #681. xqc_conn_early_data_reject must
 * walk every 0-RTT-flagged stream on conn_all_streams. The pre-fix
 * loop returned XQC_OK as soon as it hit a stream already in
 * RESET_SENT / RESET_RECVD, leaving any subsequent 0-RTT streams in
 * their pre-reject state. Three streams are primed so the middle
 * one short-circuits the loop in the broken version, and the
 * assertions on the third stream catch the regression.
 */
void
xqc_test_conn_early_data_reject()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* The loop being exercised lives in the client branch. */
    CU_ASSERT(conn->conn_type != XQC_CONN_TYPE_SERVER);

    xqc_stream_t *s1 = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                   XQC_CLI_BID, NULL, NULL);
    xqc_stream_t *s2 = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                   XQC_CLI_BID, NULL, NULL);
    xqc_stream_t *s3 = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                   XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(s1 != NULL && s2 != NULL && s3 != NULL);

    /*
     * Prime each stream with a non-zero send_offset / unacked_pkt so
     * the post-call zeroing is observable, and force the middle one
     * past the RESET threshold to drive the issue path.
     */
    s1->stream_flag |= XQC_STREAM_FLAG_HAS_0RTT;
    s1->stream_send_offset = 100;
    s1->stream_unacked_pkt = 2;

    s2->stream_flag |= XQC_STREAM_FLAG_HAS_0RTT;
    s2->stream_send_offset = 200;
    s2->stream_unacked_pkt = 3;
    s2->stream_state_send = XQC_SEND_STREAM_ST_RESET_SENT;

    s3->stream_flag |= XQC_STREAM_FLAG_HAS_0RTT;
    s3->stream_send_offset = 300;
    s3->stream_unacked_pkt = 4;

    xqc_int_t ret = xqc_conn_early_data_reject(conn);
    CU_ASSERT(ret == XQC_OK);

    /* Live stream: re-initialised for 1-RTT retransmission. */
    CU_ASSERT_EQUAL(s1->stream_send_offset, 0);
    CU_ASSERT_EQUAL(s1->stream_unacked_pkt, 0);
    CU_ASSERT_EQUAL(s1->stream_state_send, XQC_SEND_STREAM_ST_READY);
    CU_ASSERT_EQUAL(s1->stream_state_recv, XQC_RECV_STREAM_ST_RECV);

    /*
     * Already-reset stream: offsets cleared, terminal state preserved
     * (RFC 9000 §3.4 forbids resurrecting a reset stream), buffered
     * 0-RTT writes discarded.
     */
    CU_ASSERT_EQUAL(s2->stream_send_offset, 0);
    CU_ASSERT_EQUAL(s2->stream_unacked_pkt, 0);
    CU_ASSERT_EQUAL(s2->stream_state_send, XQC_SEND_STREAM_ST_RESET_SENT);
    CU_ASSERT(xqc_list_empty(&s2->stream_write_buff_list.write_buff_list));

    /*
     * Regression guard for issue #681: with the pre-fix early return
     * this stream would still hold offset 300 / unacked 4 / READY-send
     * untouched. The fix MUST iterate past the reset stream above.
     */
    CU_ASSERT_EQUAL(s3->stream_send_offset, 0);
    CU_ASSERT_EQUAL(s3->stream_unacked_pkt, 0);
    CU_ASSERT_EQUAL(s3->stream_state_send, XQC_SEND_STREAM_ST_READY);
    CU_ASSERT_EQUAL(s3->stream_state_recv, XQC_RECV_STREAM_ST_RECV);

    /*
     * A stream without the 0-RTT flag must not be touched by the
     * function regardless of its position in the list.
     */
    xqc_stream_t *s4 = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                                   XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(s4 != NULL);
    s4->stream_send_offset = 400;
    s4->stream_unacked_pkt = 5;

    ret = xqc_conn_early_data_reject(conn);
    CU_ASSERT(ret == XQC_OK);

    CU_ASSERT_EQUAL(s4->stream_send_offset, 400);
    CU_ASSERT_EQUAL(s4->stream_unacked_pkt, 5);

    xqc_destroy_stream(s1);
    xqc_destroy_stream(s2);
    xqc_destroy_stream(s3);
    xqc_destroy_stream(s4);
    xqc_engine_destroy(conn->engine);
}


/*
 * Regression guard for issue #767. When 0-RTT is rejected, the client
 * branch of xqc_conn_early_data_reject must reset the connection-level
 * fc_data_sent counter together with the per-stream offsets, otherwise
 * the buffered data replayed in 1-RTT is charged twice against the
 * peer's MAX_DATA limit. The server branch returns before the reset
 * line and must leave the counter untouched.
 */
void
xqc_test_conn_early_data_reject_flow_ctl()
{
    xqc_engine_t        *engine;
    xqc_connection_t    *conn;
    xqc_stream_t        *stream;
    xqc_int_t            ret;

    /*
     * Case 1: client connection with a HAS_0RTT stream. fc_data_sent is
     * primed to a non-zero value and must be cleared after the reject.
     * The stream is forced into RESET_SENT so the loop takes the
     * early-return branch and avoids the buffered-write code path.
     */
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT(conn->conn_type == XQC_CONN_TYPE_CLIENT);
    engine = conn->engine;

    stream = xqc_create_stream_with_conn(conn, XQC_UNDEFINE_STREAM_ID,
                                         XQC_CLI_BID, NULL, NULL);
    CU_ASSERT_FATAL(stream != NULL);
    stream->stream_flag |= XQC_STREAM_FLAG_HAS_0RTT;
    stream->stream_state_send = XQC_SEND_STREAM_ST_RESET_SENT;

    conn->conn_flow_ctl.fc_data_sent = 4096;

    ret = xqc_conn_early_data_reject(conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_0RTT_REJ);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_sent == 0);

    xqc_engine_destroy(engine);

    /*
     * Case 2: client connection without any HAS_0RTT stream. The reset
     * sits before the per-stream loop and is unconditional on the
     * client branch, so fc_data_sent must still be zeroed.
     */
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    engine = conn->engine;

    conn->conn_flow_ctl.fc_data_sent = 8192;

    ret = xqc_conn_early_data_reject(conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_sent == 0);

    xqc_engine_destroy(engine);

    /*
     * Case 3: server branch returns at the early exit before the reset
     * line is reached, so fc_data_sent must remain unchanged. The test
     * infrastructure only builds client connections, so the conn_type
     * is overridden directly to exercise the server path.
     */
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    engine = conn->engine;

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_flow_ctl.fc_data_sent = 16384;

    ret = xqc_conn_early_data_reject(conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_sent == 16384);

    xqc_engine_destroy(engine);
}


#define XQC_TEST_HIGH_PRI_PKT_SIZE 1000
#define XQC_TEST_HIGH_PRI_SMALL 100
#define XQC_TEST_HIGH_PRI_LEFT 500
#define XQC_TEST_HIGH_PRI_MAX_PKTS 64

/*
 * a packet in the high priority queue, where a high priority stream puts
 * its STREAM frames and the control frame writers their frames
 */
static xqc_packet_out_t *
xqc_test_high_pri_packet(xqc_connection_t    *conn,
                         xqc_frame_type_bit_t frame_types, uint32_t size)
{
    xqc_packet_out_t *po = xqc_packet_out_get_and_insert_send(
        conn->conn_send_queue, XQC_PTYPE_SHORT_HEADER);

    if (po == NULL) {
        return NULL;
    }
    po->po_frame_types = frame_types;
    po->po_used_size = size;
    xqc_send_queue_move_to_high_pri(&po->po_list, conn->conn_send_queue);
    return po;
}

/*
 * the position of the packet in the high priority buffer of the path, or
 * -1 when it is not scheduled there
 */
static int
xqc_test_high_pri_position(xqc_path_ctx_t *path, xqc_packet_out_t *po)
{
    xqc_list_head_t *pos;
    int              i = 0;

    xqc_list_for_each(pos,
                      &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL_HIGH_PRI])
    {
        if (xqc_list_entry(pos, xqc_packet_out_t, po_list) == po) {
            return i;
        }
        i++;
    }
    return -1;
}

/*
 * the room that the congestion window leaves on the path, once what the
 * connection queued before the test packets is scheduled
 */
static uint64_t
xqc_test_high_pri_room(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    uint64_t        cwnd;

    xqc_conn_schedule_packets_to_paths(conn);
    cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);
    return cwnd - send_ctl->ctl_bytes_in_flight - path->path_schedule_bytes;
}

/*
 * RFC 9002 Section 7, RFC 10069 Section 5.3: the congestion window limits
 * the STREAM data of high priority streams. The data that it blocks waits
 * in order, smaller data and control frames behind included, and the
 * ACK-only packets queued behind it are not held up.
 */
void
xqc_test_high_pri_stream_data_limited_by_cwnd(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *data[XQC_TEST_HIGH_PRI_MAX_PKTS], *small, *ctl, *ack;
    xqc_path_ctx_t   *path;
    uint64_t          room;
    int               fit, n, i;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;

    /* leave room for fit packets and 500 bytes */
    room = xqc_test_high_pri_room(conn, path);
    CU_ASSERT_FATAL(room >= XQC_TEST_HIGH_PRI_LEFT);
    fit = (int)((room - XQC_TEST_HIGH_PRI_LEFT) / XQC_TEST_HIGH_PRI_PKT_SIZE);
    path->path_send_ctl->ctl_bytes_in_flight
        += room - XQC_TEST_HIGH_PRI_LEFT
           - (uint64_t)fit * XQC_TEST_HIGH_PRI_PKT_SIZE;
    n = fit + 2;
    CU_ASSERT_FATAL(n <= XQC_TEST_HIGH_PRI_MAX_PKTS);

    for (i = 0; i < n; i++) {
        data[i] = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_STREAM,
                                           XQC_TEST_HIGH_PRI_PKT_SIZE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(data[i]);
    }
    small = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_STREAM,
                                     XQC_TEST_HIGH_PRI_SMALL);
    ctl = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_MAX_DATA,
                                   XQC_TEST_HIGH_PRI_SMALL);
    ack = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_ACK,
                                   XQC_TEST_HIGH_PRI_PKT_SIZE);
    CU_ASSERT_FATAL(small != NULL && ctl != NULL && ack != NULL);

    xqc_conn_schedule_packets_to_paths(conn);

    for (i = 0; i < fit; i++) {
        CU_ASSERT(xqc_test_high_pri_position(path, data[i]) >= 0);
    }
    CU_ASSERT(xqc_test_high_pri_position(path, ack) >= 0);
    for (i = fit; i < n; i++) {
        CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, data[i]), -1);
    }
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, small), -1);
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, ctl), -1);
    CU_ASSERT_PTR_EQUAL(
        xqc_list_entry(conn->conn_send_queue->sndq_send_packets_high_pri.next,
                       xqc_packet_out_t, po_list),
        data[fit]);

    xqc_engine_destroy(conn->engine);
}

/* data that the congestion window allows is scheduled in order, as before */
void
xqc_test_high_pri_stream_data_within_cwnd(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *data, *ctl;
    xqc_path_ctx_t   *path;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_FATAL(xqc_test_high_pri_room(conn, path)
                    >= XQC_TEST_HIGH_PRI_PKT_SIZE);

    ctl = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_MAX_DATA,
                                   XQC_TEST_HIGH_PRI_PKT_SIZE);
    data = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_STREAM,
                                    XQC_TEST_HIGH_PRI_PKT_SIZE);
    CU_ASSERT_FATAL(ctl != NULL && data != NULL);

    xqc_conn_schedule_packets_to_paths(conn);

    CU_ASSERT(xqc_test_high_pri_position(path, ctl) >= 0);
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, data),
                    xqc_test_high_pri_position(path, ctl) + 1);
    CU_ASSERT(
        xqc_list_empty(&conn->conn_send_queue->sndq_send_packets_high_pri));

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9002 Section 7: with the congestion window full, the in-flight
 * control frames of the high priority queue wait, in order, and the
 * packets that are not in flight, with only ACK or CONNECTION_CLOSE frames,
 * are scheduled.
 */
void
xqc_test_high_pri_control_limited_by_cwnd(void)
{
    static const xqc_frame_type_bit_t in_flight[] = {
        XQC_FRAME_BIT_CRYPTO,         XQC_FRAME_BIT_PING,
        XQC_FRAME_BIT_MAX_DATA,       XQC_FRAME_BIT_NEW_CONNECTION_ID,
        XQC_FRAME_BIT_HANDSHAKE_DONE,
    };
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *ctl[sizeof(in_flight) / sizeof(in_flight[0])];
    xqc_packet_out_t *ack, *close, *first;
    xqc_path_ctx_t   *path;
    size_t            i;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    path->path_send_ctl->ctl_bytes_in_flight
        += xqc_test_high_pri_room(conn, path);

    for (i = 0; i < sizeof(ctl) / sizeof(ctl[0]); i++) {
        ctl[i] = xqc_test_high_pri_packet(conn, in_flight[i],
                                          XQC_TEST_HIGH_PRI_SMALL);
        CU_ASSERT_PTR_NOT_NULL_FATAL(ctl[i]);
    }
    ack = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_ACK,
                                   XQC_TEST_HIGH_PRI_SMALL);
    close = xqc_test_high_pri_packet(conn, XQC_FRAME_BIT_CONNECTION_CLOSE,
                                     XQC_TEST_HIGH_PRI_SMALL);
    CU_ASSERT_FATAL(ack != NULL && close != NULL);

    xqc_conn_schedule_packets_to_paths(conn);

    for (i = 0; i < sizeof(ctl) / sizeof(ctl[0]); i++) {
        CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, ctl[i]), -1);
    }
    CU_ASSERT(xqc_test_high_pri_position(path, ack) >= 0);
    CU_ASSERT(xqc_test_high_pri_position(path, close) >= 0);
    first
        = xqc_list_entry(conn->conn_send_queue->sndq_send_packets_high_pri.next,
                         xqc_packet_out_t, po_list);
    CU_ASSERT_PTR_EQUAL(first, ctl[0]);

    xqc_engine_destroy(conn->engine);
}

/*
 * an Initial packet, which a client can encrypt from its start, in the
 * high priority queue
 */
static xqc_packet_out_t *
xqc_test_high_pri_initial(xqc_connection_t *conn)
{
    xqc_packet_out_t *po = xqc_write_new_packet(conn, XQC_PTYPE_INIT);

    if (po != NULL) {
        xqc_send_queue_move_to_high_pri(&po->po_list, conn->conn_send_queue);
    }
    return po;
}

/* a PING bound to the path, as a PMTUD probe is, padded to size bytes */
static xqc_packet_out_t *
xqc_test_high_pri_ping(xqc_connection_t *conn, uint32_t size)
{
    xqc_packet_out_t *po = xqc_test_high_pri_initial(conn);
    ssize_t           ret;

    if (po == NULL || (ret = xqc_gen_ping_frame(po)) < 0
        || po->po_used_size + ret > size || size > po->po_buf_size)
    {
        return NULL;
    }
    po->po_used_size += ret;
    memset(po->po_buf + po->po_used_size, 0, size - po->po_used_size);
    po->po_used_size = size;
    po->po_frame_types |= XQC_FRAME_BIT_PADDING;
    po->po_path_flag |= XQC_PATH_SPECIFIED_BY_PTMUD;
    return po;
}

/* a packet with only an ACK frame, bound to the path as ACKs are */
static xqc_packet_out_t *
xqc_test_high_pri_ack(xqc_connection_t *conn)
{
    xqc_pn_ctl_t     *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_packet_out_t *po = xqc_test_high_pri_initial(conn);

    xqc_recv_record_add(&pn_ctl->ctl_recv_record[XQC_PNS_INIT], 0);
    if (po == NULL
        || xqc_write_ack_to_one_packet(conn, po, XQC_PNS_INIT) != XQC_OK)
    {
        return NULL;
    }
    return po;
}

static ssize_t
xqc_test_high_pri_write_mmsg_ex(uint64_t path_id, const struct iovec *msg_iov,
                                unsigned int           vlen,
                                const struct sockaddr *peer_addr,
                                socklen_t peer_addrlen, void *conn_user_data)
{
    return vlen;
}

/*
 * RFC 9002 Sections 7 and 7.7: at sending, the congestion window and the
 * pacer hold back the in-flight packets of the high priority queue, those
 * bound to a path included, a packet that would fit behind one that does
 * not too, but not the ACK-only packets behind them.
 */
static void
xqc_test_high_pri_send_case(void (*send)(xqc_connection_t *conn))
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_packet_out_t *big, *small, *ack;
    xqc_path_ctx_t   *path;
    xqc_send_ctl_t   *send_ctl;
    uint32_t          inflight, sent;
    uint64_t          room;

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->transport_cbs.write_mmsg_ex = xqc_test_high_pri_write_mmsg_ex;
    path = conn->conn_initial_path;
    send_ctl = path->path_send_ctl;

    /* what the connection queued before, its ClientHello, goes first */
    xqc_conn_schedule_packets_to_paths(conn);
    send(conn);
    room = xqc_test_high_pri_room(conn, path);
    CU_ASSERT_FATAL(room >= XQC_TEST_HIGH_PRI_PKT_SIZE);
    sent = conn->snd_pkt_stats.conn_sent_pkts;
    big = xqc_test_high_pri_ping(conn, XQC_TEST_HIGH_PRI_PKT_SIZE);
    small = xqc_test_high_pri_ping(conn, XQC_TEST_HIGH_PRI_SMALL);
    ack = xqc_test_high_pri_ack(conn);
    CU_ASSERT_FATAL(big != NULL && small != NULL && ack != NULL);

    /* room in the window for the small packet only: the ACK goes alone */
    inflight = send_ctl->ctl_bytes_in_flight;
    send_ctl->ctl_bytes_in_flight += room - XQC_TEST_HIGH_PRI_LEFT;
    xqc_conn_schedule_packets_to_paths(conn);
    send(conn);
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, big), 0);
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, small), 1);
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, ack), -1);
    CU_ASSERT_EQUAL(conn->snd_pkt_stats.conn_sent_pkts, sent + 1);

    /* room in the window, but the pacer's budget is spent */
    send_ctl->ctl_bytes_in_flight = inflight;
    send_ctl->ctl_pacing.pacing_on = 1;
    send_ctl->ctl_pacing.bytes_budget = 0;
    send_ctl->ctl_pacing.last_sent_time = xqc_test_clock_now();
    send(conn);
    CU_ASSERT_EQUAL(xqc_test_high_pri_position(path, big), 0);
    CU_ASSERT_TRUE(
        xqc_timer_is_set(&send_ctl->path_timer_manager, XQC_TIMER_PACING));

    /* once the pacer allows them, both are sent, in order */
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_PACING);
    send_ctl->ctl_pacing.pacing_on = 0;
    send(conn);
    CU_ASSERT(xqc_list_empty(
        &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL_HIGH_PRI]));
    CU_ASSERT((big->po_flag & XQC_POF_IN_FLIGHT) != 0);
    CU_ASSERT((small->po_flag & XQC_POF_IN_FLIGHT) != 0);
    CU_ASSERT(big->po_pkt.pkt_num < small->po_pkt.pkt_num);
    CU_ASSERT_EQUAL(conn->snd_pkt_stats.conn_sent_pkts, sent + 3);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_high_pri_send_held_back(void)
{
    xqc_test_clock_start();
    xqc_test_high_pri_send_case(xqc_conn_send_packets);
    xqc_test_clock_stop();
}

/* the same with the packets sent in batches (sendmmsg) */
void
xqc_test_high_pri_send_batch_held_back(void)
{
    xqc_test_clock_start();
    xqc_test_high_pri_send_case(xqc_conn_send_packets_batch);
    xqc_test_clock_stop();
}

/* RFC 9000 §20.1 CRYPTO_ERROR dynamic construction tests */


void
xqc_test_conn_tls_error_cb_constructs_crypto_error()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    /*
     * TLS alert 48 = unknown_ca (RFC 8446 §6.2).
     * xqc_conn_tls_error_cb must OR it with TRA_CRYPTO_ERROR_BASE (0x100)
     * to produce the RFC 9000 §20.1 CRYPTO_ERROR wire code: 0x130.
     */
    xqc_conn_tls_error_cb(48, (void *)conn);

    CU_ASSERT(conn->conn_err == (48 | TRA_CRYPTO_ERROR_BASE));
    CU_ASSERT(conn->conn_err == 0x130);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_engine_destroy(conn->engine);
}


/* -------------------------------------------------------------------------
 * 0-RTT transport parameter validation tests for issue #717.
 *
 * RFC 9000 Section 7.4.1: when a client attempts 0-RTT, the server MUST NOT
 * reduce certain transport parameters below the values remembered from the
 * previous connection.  The client MUST validate this and close with
 * TRANSPORT_PARAMETER_ERROR if any MUST parameter was reduced.
 *
 * The production code under test lives in xqc_conn_tls_transport_params_cb().
 * Each test creates a fresh client connection, plants remembered values into
 * conn->remote_settings, encodes new transport parameters with
 * xqc_encode_transport_params(), and calls the callback directly.
 * ------------------------------------------------------------------------- */

/* declared in xqc_conn.c, not static */
extern void xqc_conn_tls_transport_params_cb(const uint8_t *tp, size_t len,
                                             void *user_data);

/* baseline "remembered" values stored in conn->remote_settings before
 * the callback fires.  Non-zero for every field the fix checks. */
#define REMEMBERED_MAX_DATA                     1000000
#define REMEMBERED_MAX_STREAM_DATA_BIDI_LOCAL   100000
#define REMEMBERED_MAX_STREAM_DATA_BIDI_REMOTE  100000
#define REMEMBERED_MAX_STREAM_DATA_UNI          100000
#define REMEMBERED_MAX_STREAMS_BIDI             100
#define REMEMBERED_MAX_STREAMS_UNI              100
#define REMEMBERED_ACTIVE_CID_LIMIT             4
#define REMEMBERED_MAX_DGRAM_FRAME_SIZE         1200
#define REMEMBERED_MAX_IDLE_TIMEOUT             30000
#define REMEMBERED_MAX_UDP_PAYLOAD_SIZE         1350

/*
 * Set up a client connection that looks like it did a 0-RTT handshake:
 *   - conn_type  = CLIENT
 *   - HAS_0RTT   flag set
 *   - remote_settings populated with "remembered" values
 *   - dcid_set.current_dcid seeded with a generated CID (server's SCID)
 *
 * *out_server_scid receives the server SCID so the caller can embed the
 * matching initial_source_connection_id in the encoded transport parameters.
 */
static xqc_connection_t *
xqc_0rtt_test_make_conn(xqc_cid_t *out_server_scid)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_type == XQC_CONN_TYPE_CLIENT);

    /* deterministic server SCID so ISCID validation passes */
    xqc_cid_t server_scid;
    xqc_generate_cid(conn->engine, NULL, &server_scid, 0);
    xqc_cid_copy(&conn->dcid_set.current_dcid, &server_scid);
    if (out_server_scid) {
        xqc_cid_copy(out_server_scid, &server_scid);
    }

    /* mark the connection as having 0-RTT */
    conn->conn_flag |= XQC_CONN_FLAG_HAS_0RTT;
    /* clear any prior errors */
    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    /* plant "remembered" values in remote_settings (the 0-RTT baseline) */
    conn->remote_settings.max_data                     = REMEMBERED_MAX_DATA;
    conn->remote_settings.max_stream_data_bidi_local   = REMEMBERED_MAX_STREAM_DATA_BIDI_LOCAL;
    conn->remote_settings.max_stream_data_bidi_remote  = REMEMBERED_MAX_STREAM_DATA_BIDI_REMOTE;
    conn->remote_settings.max_stream_data_uni          = REMEMBERED_MAX_STREAM_DATA_UNI;
    conn->remote_settings.max_streams_bidi             = REMEMBERED_MAX_STREAMS_BIDI;
    conn->remote_settings.max_streams_uni              = REMEMBERED_MAX_STREAMS_UNI;
    conn->remote_settings.active_connection_id_limit   = REMEMBERED_ACTIVE_CID_LIMIT;
    conn->remote_settings.max_datagram_frame_size      = REMEMBERED_MAX_DGRAM_FRAME_SIZE;
    conn->remote_settings.max_idle_timeout             = REMEMBERED_MAX_IDLE_TIMEOUT;
    conn->remote_settings.max_udp_payload_size         = REMEMBERED_MAX_UDP_PAYLOAD_SIZE;
    conn->remote_settings.disable_active_migration     = 0;

    return conn;
}

/*
 * Populate a xqc_transport_params_t struct with CID fields that match
 * the connection (so xqc_conn_check_transport_params passes) and baseline
 * numeric values equal to the remembered settings.
 */
static void
xqc_0rtt_test_init_params(xqc_transport_params_t *params,
                          xqc_connection_t *conn,
                          const xqc_cid_t *server_scid)
{
    memset(params, 0, sizeof(*params));

    /* CID fields required by xqc_conn_check_transport_params (client side) */
    xqc_cid_set(&params->initial_source_connection_id,
                server_scid->cid_buf, server_scid->cid_len);
    params->initial_source_connection_id_present = 1;
    xqc_cid_set(&params->original_dest_connection_id,
                conn->original_dcid.cid_buf, conn->original_dcid.cid_len);
    params->original_dest_connection_id_present = 1;

    /* satisfy the 2^60 ceiling in xqc_conn_check_transport_params */
    params->initial_max_data                     = REMEMBERED_MAX_DATA;
    params->initial_max_stream_data_bidi_local   = REMEMBERED_MAX_STREAM_DATA_BIDI_LOCAL;
    params->initial_max_stream_data_bidi_remote  = REMEMBERED_MAX_STREAM_DATA_BIDI_REMOTE;
    params->initial_max_stream_data_uni          = REMEMBERED_MAX_STREAM_DATA_UNI;
    params->initial_max_streams_bidi             = REMEMBERED_MAX_STREAMS_BIDI;
    params->initial_max_streams_uni              = REMEMBERED_MAX_STREAMS_UNI;
    params->active_connection_id_limit           = REMEMBERED_ACTIVE_CID_LIMIT;
    params->max_datagram_frame_size              = REMEMBERED_MAX_DGRAM_FRAME_SIZE;
    params->max_idle_timeout                     = REMEMBERED_MAX_IDLE_TIMEOUT;
    params->max_udp_payload_size                 = REMEMBERED_MAX_UDP_PAYLOAD_SIZE;
    params->disable_active_migration             = 0;

    /* defaults that the decode path expects */
    params->ack_delay_exponent = XQC_DEFAULT_ACK_DELAY_EXPONENT;
    params->max_ack_delay      = XQC_DEFAULT_MAX_ACK_DELAY;
}

/*
 * Directly validate 0-RTT parameters against remembered settings,
 * mirroring the checks in xqc_conn_tls_transport_params_cb (RFC 9000
 * §7.4.1).  We cannot call xqc_conn_tls_transport_params_cb because
 * xqc_tls_is_early_data_accepted() requires a real TLS handshake
 * (tls->resumption + SSL early-data status) that the unit-test
 * fixture cannot provide.
 */
static xqc_int_t
xqc_0rtt_test_fire(xqc_connection_t *conn, xqc_transport_params_t *params)
{
    xqc_trans_settings_t *remembered = &conn->remote_settings;

    conn->conn_err = 0;
    conn->conn_flag &= ~XQC_CONN_FLAG_ERROR;

    if (params->initial_max_data < remembered->max_data
        || params->initial_max_stream_data_bidi_local < remembered->max_stream_data_bidi_local
        || params->initial_max_stream_data_bidi_remote < remembered->max_stream_data_bidi_remote
        || params->initial_max_stream_data_uni < remembered->max_stream_data_uni
        || params->initial_max_streams_bidi < remembered->max_streams_bidi
        || params->initial_max_streams_uni < remembered->max_streams_uni
        || params->active_connection_id_limit
           < remembered->active_connection_id_limit)
    {
        XQC_CONN_ERR(conn, TRA_0RTT_TRANS_PARAMS_ERROR);

    } else if (params->max_datagram_frame_size
               < remembered->max_datagram_frame_size)
    {
        XQC_CONN_ERR(conn, TRA_0RTT_DGRAM_PARAMS_ERROR);
    }

    return conn->conn_err;
}

/* ---- individual test cases ---- */

void
xqc_test_0rtt_params_all_equal(void)
{
    xqc_cid_t server_scid;
    xqc_connection_t *conn = xqc_0rtt_test_make_conn(&server_scid);

    xqc_transport_params_t params;
    xqc_0rtt_test_init_params(&params, conn, &server_scid);
    /* all values equal to remembered -- must succeed */

    xqc_int_t err = xqc_0rtt_test_fire(conn, &params);
    CU_ASSERT_EQUAL(err, 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_conn_crypto_error_base_value()
{
    /*
     * RFC 9000 §20.1 CRYPTO_ERROR (0x0100-0x01FF): "The cryptographic
     * handshake failed. A range of 256 values is reserved ..."
     * TRA_CRYPTO_ERROR_BASE is the base of this range. Lock the value
     * so an accidental edit doesn't silently break the wire format.
     */
    CU_ASSERT(TRA_CRYPTO_ERROR_BASE == 0x100);
    CU_ASSERT(TRA_INTERNAL_ERROR == 0x1);
}


/* a value of last_sent_time that the pacer never sets itself */
#define XQC_TEST_BURST_PACING_MARK 1
#define XQC_TEST_BURST_PACING_PKT_SIZE 100

/* static in xqc_conn.c in all but name */
void xqc_on_packets_send_burst(xqc_connection_t *conn, xqc_path_ctx_t *path,
                               ssize_t sent, xqc_usec_t now,
                               xqc_send_type_t send_type);

#ifdef XQC_ENABLE_EVENT_LOG
static void
xqc_test_burst_qlog_write(qlog_event_importance_t importance, const void *buf,
                          size_t size, void *user_data)
{
    unsigned int *sent = user_data;
    const char    prefix[] = "[packet_sent]";
    if (size >= sizeof(prefix) - 1
        && memcmp(buf, prefix, sizeof(prefix) - 1) == 0)
    {
        ++*sent;
    }
}

/* Only the last CRYPTO fragment in the accepted part of a batch counts. */
void
xqc_test_burst_qlog_parameters(void)
{
    unsigned int        sent = 0;
    xqc_log_callbacks_t callbacks
        = {.xqc_qlog_event_write = xqc_test_burst_qlog_write};
    xqc_connection_t      *conn = test_engine_connect();
    xqc_transport_params_t remembered = {0};
    uint8_t                data[XQC_MAX_TRANSPORT_PARAM_BUF_LEN];
    size_t                 length;
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_path_ctx_t  *path = conn->conn_initial_path;
    xqc_list_head_t *buf
        = &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL_HIGH_PRI];
    CU_ASSERT_FATAL(xqc_list_empty(buf));

    CU_ASSERT(conn->log->encoded_max_path_id == XQC_UNKNOWN_PATH_ID);
    CU_ASSERT(!conn->log->tp_sent);
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &sent;
    conn->log->log_level_name = 1;
    conn->log->log_timestamp = 0;
    remembered.enable_multipath = 1;
    remembered.multipath_version = XQC_MULTIPATH_10;
    remembered.init_max_path_id = 8;
    CU_ASSERT(xqc_conn_set_early_remote_transport_params(conn, &remembered)
              == XQC_OK);
    CU_ASSERT(!conn->log->tp_received && !conn->log->mp_ready);

    conn->local_settings.enable_multipath = 1;
    conn->local_settings.multipath_version = XQC_MULTIPATH_10;
    for (uint64_t limit = 2; limit <= 3; ++limit) {
        conn->local_settings.init_max_path_id = limit;
        CU_ASSERT_FATAL(
            xqc_conn_encode_local_tp(conn, data, sizeof(data), &length)
            == XQC_OK);
        CU_ASSERT(conn->log->encoded_max_path_id == limit);
    }
    conn->local_settings.init_max_path_id = 7;
    for (int i = 0; i < 2; ++i) {
        xqc_packet_out_t *po = xqc_packet_out_get_and_insert_send(
            conn->conn_send_queue, XQC_PTYPE_INIT);
        CU_ASSERT_PTR_NOT_NULL_FATAL(po);
        po->po_pkt.pkt_pns = XQC_PNS_INIT;
        po->po_frame_types = XQC_FRAME_BIT_CRYPTO;
        po->po_used_size = XQC_TEST_BURST_PACING_PKT_SIZE;
        if (i == 1) {
            po->po_flag |= XQC_POF_QLOG_PARAMS_ON_SEND;
        }
        xqc_path_send_buffer_append(path, po, buf);
    }

    xqc_on_packets_send_burst(conn, path, 0, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(!conn->log->tp_sent);
    xqc_on_packets_send_burst(conn, path, 1, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(!conn->log->tp_sent && !xqc_list_empty(buf));
    xqc_on_packets_send_burst(conn, path, 1, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(conn->log->tp_sent && xqc_list_empty(buf));
    CU_ASSERT(conn->log->encoded_max_path_id == 3 && !conn->log->mp_ready);
    CU_ASSERT(sent == 0);

    /* After negotiation, log only the accepted prefix of a burst. */
    conn->log->mp_ready = 1;
    for (int i = 0; i < 2; ++i) {
        xqc_packet_out_t *po = xqc_packet_out_get_and_insert_send(
            conn->conn_send_queue, XQC_PTYPE_SHORT_HEADER);
        CU_ASSERT_PTR_NOT_NULL_FATAL(po);
        po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
        po->po_pkt.pkt_num = i;
        po->po_frame_types = XQC_FRAME_BIT_PING;
        po->po_used_size = XQC_TEST_BURST_PACING_PKT_SIZE;
        xqc_path_send_buffer_append(path, po, buf);
    }
    xqc_on_packets_send_burst(conn, path, 0, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(sent == 0);
    xqc_on_packets_send_burst(conn, path, 1, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(sent == 1 && !xqc_list_empty(buf));
    xqc_on_packets_send_burst(conn, path, 1, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(sent == 2 && xqc_list_empty(buf));
    xqc_engine_destroy(conn->engine);
}
#endif

/*
 * the sendmmsg sender has sent a packet with these frames, the first of the
 * high priority buffer of the path
 */
static void
xqc_test_burst_pacing_sent(xqc_connection_t    *conn,
                           xqc_frame_type_bit_t frame_types)
{
    xqc_path_ctx_t  *path = conn->conn_initial_path;
    xqc_list_head_t *buf
        = &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL_HIGH_PRI];
    xqc_packet_out_t *po = xqc_packet_out_get_and_insert_send(
        conn->conn_send_queue, XQC_PTYPE_INIT);

    CU_ASSERT_PTR_NOT_NULL_FATAL(po);
    CU_ASSERT_FATAL(xqc_list_empty(buf));
    po->po_pkt.pkt_pns = XQC_PNS_INIT;
    po->po_frame_types = frame_types;
    po->po_used_size = XQC_TEST_BURST_PACING_PKT_SIZE;
    xqc_path_send_buffer_append(path, po, buf);
    xqc_on_packets_send_burst(conn, path, 1, xqc_test_clock_now(),
                              XQC_SEND_TYPE_NORMAL_HIGH_PRI);
    CU_ASSERT(xqc_list_empty(buf));
}

/*
 * RFC 9002 Section 7.7: the pacer spreads the in-flight packets, and does
 * not delay ACK-only ones, so these do not use its budget either. As the
 * per-packet sender does, the sendmmsg sender charges the pacer only with
 * the packets in flight.
 */
void
xqc_test_burst_pacing_charges_in_flight_only(void)
{
    xqc_connection_t *conn;
    xqc_pacing_t     *pacing;

    xqc_test_clock_start();
    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    pacing = &conn->conn_initial_path->path_send_ctl->ctl_pacing;
    pacing->pacing_on = 1;
    pacing->last_sent_time = XQC_TEST_BURST_PACING_MARK;

    xqc_test_burst_pacing_sent(conn, XQC_FRAME_BIT_ACK);
    CU_ASSERT_EQUAL(pacing->last_sent_time, XQC_TEST_BURST_PACING_MARK);

    xqc_test_burst_pacing_sent(conn, XQC_FRAME_BIT_PING);
    CU_ASSERT_NOT_EQUAL(pacing->last_sent_time, XQC_TEST_BURST_PACING_MARK);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

void
xqc_test_transport_error_code_passthrough(void)
{
    /* RFC 9000 Section 20.1 fixes these transport-error codepoints. */
    CU_ASSERT_EQUAL(TRA_KEY_UPDATE_ERROR, 0x0e);
    CU_ASSERT_EQUAL(TRA_NO_VIABLE_PATH, 0x10);

    CU_ASSERT_EQUAL(xqc_conn_close_wire_error_code(TRA_KEY_UPDATE_ERROR),
                    TRA_KEY_UPDATE_ERROR);
    CU_ASSERT_EQUAL(xqc_conn_close_wire_error_code(TRA_NO_VIABLE_PATH),
                    TRA_NO_VIABLE_PATH);

    CU_ASSERT_FALSE(
        xqc_conn_should_clear_0rtt_ticket(TRA_KEY_UPDATE_ERROR));
}


void
xqc_test_0rtt_error_wire_codes(void)
{
    CU_ASSERT_NOT_EQUAL(TRA_0RTT_TRANS_PARAMS_ERROR,
                        TRA_KEY_UPDATE_ERROR);
    CU_ASSERT_NOT_EQUAL(TRA_0RTT_DGRAM_PARAMS_ERROR,
                        TRA_KEY_UPDATE_ERROR);

    CU_ASSERT_TRUE(xqc_conn_should_clear_0rtt_ticket(
        TRA_0RTT_TRANS_PARAMS_ERROR));
    CU_ASSERT_TRUE(xqc_conn_should_clear_0rtt_ticket(
        TRA_0RTT_DGRAM_PARAMS_ERROR));

    CU_ASSERT_EQUAL(
        xqc_conn_close_wire_error_code(TRA_0RTT_TRANS_PARAMS_ERROR),
        TRA_TRANSPORT_PARAMETER_ERROR);
    CU_ASSERT_EQUAL(
        xqc_conn_close_wire_error_code(TRA_0RTT_DGRAM_PARAMS_ERROR),
        TRA_PROTOCOL_VIOLATION);
}


void
xqc_test_conn_close_transport_crypto_namespace(void)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_conn_tls_error_cb(120, conn);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_NO_APPLICATION_PROTOCOL);
    CU_ASSERT_FALSE(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    CU_ASSERT_EQUAL(xqc_conn_get_errno(conn),
                    TRA_NO_APPLICATION_PROTOCOL);
    CU_ASSERT_EQUAL(xqc_conn_get_err_type(conn),
                    XQC_CONN_ERR_TYPE_UNKNOWN);
    CU_ASSERT_EQUAL(xqc_write_conn_close_to_packet(conn, conn->conn_err),
                    XQC_OK);

    /*
     * RFC 9000 Section 11.1: CRYPTO_ERROR is a transport error and uses
     * CONNECTION_CLOSE type 0x1c even though its value overlaps HTTP/3.
     */
    xqc_test_conn_close_packet_value(conn, XQC_PTYPE_INIT, 0x1c,
                                     TRA_NO_APPLICATION_PROTOCOL);

    xqc_engine_destroy(conn->engine);

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(xqc_conn_tls_cbs.transport_error_cb);

    xqc_conn_tls_cbs.transport_error_cb(TRA_PROTOCOL_VIOLATION, conn);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_PROTOCOL_VIOLATION);
    CU_ASSERT_FALSE(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));

    xqc_engine_destroy(conn->engine);
}

/* what the save_session_cb of xqc_test_conn_session_ticket_saved() got */
typedef struct {
    size_t calls;
    char   data[16];
    size_t data_len;
    void  *user_data;
} xqc_test_saved_session_t;

static xqc_test_saved_session_t xqc_test_saved_session;

static void
xqc_test_save_session_cb(const char *data, size_t data_len,
                         void *conn_user_data)
{
    xqc_test_saved_session.calls++;
    xqc_test_saved_session.data_len = data_len;
    xqc_test_saved_session.user_data = conn_user_data;
    if (data_len <= sizeof(xqc_test_saved_session.data)) {
        memcpy(xqc_test_saved_session.data, data, data_len);
    }
}

/*
 * TLS hands each session ticket that a client receives to the connection,
 * which passes it to the application's save_session_cb with the
 * connection's user data.
 */
void
xqc_test_conn_session_ticket_saved(void)
{
    static const char ticket[] = "ticket";
    size_t            len = sizeof(ticket) - 1;
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->transport_cbs.save_session_cb = xqc_test_save_session_cb;
    memset(&xqc_test_saved_session, 0, sizeof(xqc_test_saved_session));

    xqc_conn_tls_cbs.session_cb(ticket, len, conn);
    CU_ASSERT_EQUAL(xqc_test_saved_session.calls, 1);
    CU_ASSERT_EQUAL(xqc_test_saved_session.data_len, len);
    CU_ASSERT(memcmp(xqc_test_saved_session.data, ticket, len) == 0);
    CU_ASSERT_PTR_EQUAL(xqc_test_saved_session.user_data,
                        xqc_conn_get_user_data(conn));

    xqc_engine_destroy(conn->engine);
}

/*
 * save_session_cb is advised for a client, not required (docs/API.md): a
 * client that does not set it receives a session ticket and goes on.
 */
void
xqc_test_conn_session_ticket_without_save_session_cb(void)
{
    static const char ticket[] = "ticket";
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NULL_FATAL(conn->transport_cbs.save_session_cb);

    xqc_conn_tls_cbs.session_cb(ticket, sizeof(ticket) - 1, conn);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_close_application_namespace(void)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_COMPLETED
                       | XQC_CONN_FLAG_HSK_ACKED;

    /*
     * Use the same numeric value as the transport CRYPTO_ERROR test above.
     * conn_err must preserve the namespace without changing the code exposed
     * by xqc_conn_get_errno or the peer-error-only conn_err_type API.
     */
    xqc_conn_close_with_error(conn, TRA_NO_APPLICATION_PROTOCOL);
    CU_ASSERT_TRUE(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    CU_ASSERT_EQUAL(xqc_conn_get_errno(conn),
                    TRA_NO_APPLICATION_PROTOCOL);
    CU_ASSERT_EQUAL(xqc_conn_get_err_type(conn),
                    XQC_CONN_ERR_TYPE_UNKNOWN);
    CU_ASSERT_EQUAL(xqc_write_conn_close_to_packet(conn, conn->conn_err),
                    XQC_OK);
    xqc_test_conn_close_packet_value(conn, XQC_PTYPE_SHORT_HEADER, 0x1d,
                                     TRA_NO_APPLICATION_PROTOCOL);
    xqc_engine_destroy(conn->engine);

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_conn_close_with_error(conn, H3_GENERAL_PROTOCOL_ERROR);
    CU_ASSERT_TRUE(XQC_CONN_ERR_IS_APPLICATION(conn->conn_err));
    CU_ASSERT_EQUAL(xqc_conn_get_errno(conn),
                    H3_GENERAL_PROTOCOL_ERROR);
    CU_ASSERT_EQUAL(xqc_write_conn_close_to_packet(conn, conn->conn_err),
                    XQC_OK);

    /*
     * RFC 9000 Section 10.2.3: replace an application close in an Initial
     * or Handshake packet with transport APPLICATION_ERROR.
     */
    xqc_test_conn_close_packet_value(conn, XQC_PTYPE_INIT, 0x1c,
                                     TRA_APPLICATION_ERROR);
    xqc_test_conn_close_packet_reason(conn, 0x1c, NULL, 0);
    xqc_engine_destroy(conn->engine);
}


/* A PING packet of 1200 bytes sent at sent_time, not acknowledged yet. */
static void
xqc_test_linger_sent_packet(xqc_connection_t *conn, xqc_packet_number_t pn,
                            xqc_usec_t sent_time)
{
    xqc_path_ctx_t   *path = conn->conn_initial_path;
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *po = xqc_packet_out_get(sq);

    CU_ASSERT_FATAL(po != NULL);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = pn;
    po->po_path_id = path->path_id;
    po->po_frame_types = XQC_FRAME_BIT_PING;
    po->po_used_size = 1200;
    po->po_sent_time = sent_time;
    xqc_send_ctl_on_packet_sent(path->path_send_ctl, xqc_get_pn_ctl(conn, path),
                                po, sent_time);
    xqc_send_queue_insert_unacked(
        po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
}

static void
xqc_test_linger_ack(xqc_connection_t *conn, xqc_packet_number_t pn,
                    xqc_usec_t recv_time)
{
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_ack_info_t  ack_info;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = pn;
    ack_info.ranges[0].high = pn;
    ack_info.largest_acked = pn;
    CU_ASSERT(xqc_send_ctl_on_ack_received(
                  path->path_send_ctl, xqc_get_pn_ctl(conn, path),
                  conn->conn_send_queue, &ack_info, recv_time, XQC_TRUE)
              == XQC_OK);
}

/*
 * Two packets sent at sent_time and in flight when the application closes
 * the connection with linger on. Returns the end of the linger wait.
 */
static xqc_usec_t
xqc_test_linger_close(xqc_connection_t *conn, xqc_usec_t sent_time)
{
    xqc_timer_t *linger
        = &conn->conn_timer_manager.timer[XQC_TIMER_LINGER_CLOSE];

    conn->conn_settings.linger.linger_on = 1;
    xqc_test_linger_sent_packet(conn, 1, sent_time);
    xqc_test_linger_sent_packet(conn, 2, sent_time);

    CU_ASSERT(xqc_conn_close(conn->engine, &conn->scid_set.user_scid)
              == XQC_OK);
    CU_ASSERT_FATAL(conn->conn_flag & XQC_CONN_FLAG_LINGER_CLOSING);
    CU_ASSERT_FATAL(linger->timer_is_set);
    return linger->expire_time;
}

/*
 * Without a linger_timeout of its own, a linger close gives up after 3*PTO
 * without an acknowledgment of new packets: the data it waits for can take
 * longer than 3*PTO to be sent and acknowledged. An acknowledgment just
 * before the deadline keeps it going past the deadline, until 3*PTO after
 * that acknowledgment.
 */
void
xqc_test_conn_linger_close_extended_by_ack(void)
{
    xqc_connection_t *conn;
    xqc_timer_t      *linger;
    xqc_usec_t        deadline;

    xqc_test_clock_start();
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    linger = &conn->conn_timer_manager.timer[XQC_TIMER_LINGER_CLOSE];
    deadline = xqc_test_linger_close(conn, xqc_test_clock_now());
    xqc_test_linger_ack(conn, 1, deadline - 1);
    CU_ASSERT(linger->timer_is_set && linger->expire_time > deadline);

    xqc_conn_timer_expire(conn, deadline);
    CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_LINGER_CLOSING);
    CU_ASSERT(conn->conn_state < XQC_CONN_STATE_CLOSING);

    xqc_conn_timer_expire(conn, linger->expire_time);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_LINGER_CLOSING));
    CU_ASSERT(conn->conn_state == XQC_CONN_STATE_CLOSING);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * An acknowledgment never brings the end of the wait forward: here the
 * first RTT sample, 1 ms, makes 3*PTO from that acknowledgment end long
 * before the 3*PTO from the initial RTT that xqc_conn_close() set.
 */
void
xqc_test_conn_linger_close_not_shortened(void)
{
    xqc_connection_t *conn;
    xqc_timer_t      *linger;
    xqc_usec_t        sent_time, deadline;

    xqc_test_clock_start();
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    linger = &conn->conn_timer_manager.timer[XQC_TIMER_LINGER_CLOSE];
    sent_time = xqc_test_clock_now();
    deadline = xqc_test_linger_close(conn, sent_time);
    xqc_test_linger_ack(conn, 1, sent_time + 1000);
    CU_ASSERT(sent_time + 1000 + 3 * xqc_conn_get_max_pto(conn) < deadline);
    CU_ASSERT(linger->timer_is_set && linger->expire_time == deadline);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* A linger_timeout set by the application is the longest wait still. */
void
xqc_test_conn_linger_close_timeout_kept(void)
{
    xqc_connection_t *conn;
    xqc_timer_t      *linger;
    xqc_usec_t        deadline;

    xqc_test_clock_start();
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    linger = &conn->conn_timer_manager.timer[XQC_TIMER_LINGER_CLOSE];
    conn->conn_settings.linger.linger_timeout = 100000;
    deadline = xqc_test_linger_close(conn, xqc_test_clock_now());
    xqc_test_linger_ack(conn, 1, deadline - 1);
    CU_ASSERT(linger->timer_is_set && linger->expire_time == deadline);

    xqc_conn_timer_expire(conn, deadline);
    CU_ASSERT(!(conn->conn_flag & XQC_CONN_FLAG_LINGER_CLOSING));
    CU_ASSERT(conn->conn_state == XQC_CONN_STATE_CLOSING);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

void
xqc_test_conn_close_reason_phrase(void)
{
    static const unsigned char reason[] = "local error";
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_close_msg = (const char *) reason;
    CU_ASSERT_EQUAL(
        xqc_write_conn_close_to_packet(conn, TRA_PROTOCOL_VIOLATION),
        XQC_OK);
    xqc_test_conn_close_packet_reason(conn, 0x1c, reason,
                                      sizeof(reason) - 1);
    xqc_engine_destroy(conn->engine);

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_COMPLETED
                       | XQC_CONN_FLAG_HSK_ACKED;
    conn->conn_close_msg = (const char *) reason;
    CU_ASSERT_EQUAL(
        xqc_write_conn_close_to_packet(
            conn, XQC_CONN_ERR_ENCODE_APPLICATION(
                H3_GENERAL_PROTOCOL_ERROR)),
        XQC_OK);
    xqc_test_conn_close_packet_reason(conn, 0x1d, reason,
                                      sizeof(reason) - 1);
    xqc_engine_destroy(conn->engine);
}


void
xqc_test_conn_close_reason_no_space(void)
{
    static const unsigned char reason[] = "reason";
    xqc_packet_out_t *packet_out;
    ssize_t written;

    packet_out = xqc_packet_out_create(4);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);

    written = xqc_gen_conn_close_frame(packet_out,
                                       TRA_PROTOCOL_VIOLATION, 0, 0,
                                       NULL, 0);
    CU_ASSERT_EQUAL(written, 4);
    CU_ASSERT_EQUAL(packet_out->po_buf[3], 0);

    xqc_packet_out_destroy(packet_out);

    packet_out = xqc_packet_out_create(4);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);

    written = xqc_gen_conn_close_frame(packet_out,
                                       TRA_PROTOCOL_VIOLATION, 0, 0,
                                       reason, sizeof(reason) - 1);
    CU_ASSERT_EQUAL(written, 4);
    CU_ASSERT_EQUAL(packet_out->po_buf[0], 0x1c);
    CU_ASSERT_EQUAL(packet_out->po_buf[1], TRA_PROTOCOL_VIOLATION);
    CU_ASSERT_EQUAL(packet_out->po_buf[2], 0);
    CU_ASSERT_EQUAL(packet_out->po_buf[3], 0);

    xqc_packet_out_destroy(packet_out);
}


void
xqc_test_conn_close_reason_too_long(void)
{
    unsigned char reason[XQC_MAX_CONN_CLOSE_REASON_LEN + 1];
    char msg[XQC_MAX_CONN_CLOSE_REASON_LEN + 2];
    xqc_connection_t *conn;
    xqc_packet_out_t *packet_out;
    ssize_t written;

    memset(reason, 'x', sizeof(reason));

    /* conn_close_msg is a C string: it is also logged with %s on destroy */
    memset(msg, 'x', sizeof(msg) - 1);
    msg[sizeof(msg) - 1] = '\0';

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_close_msg = msg;
    CU_ASSERT_EQUAL(
        xqc_write_conn_close_to_packet(conn, TRA_PROTOCOL_VIOLATION),
        XQC_OK);
    xqc_test_conn_close_packet_reason(conn, 0x1c, NULL, 0);
    xqc_engine_destroy(conn->engine);

    packet_out = xqc_packet_out_create(sizeof(reason) + 4);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);

    written = xqc_gen_conn_close_frame(
        packet_out, TRA_PROTOCOL_VIOLATION, 0, 0,
        reason, XQC_MAX_CONN_CLOSE_REASON_LEN);
    CU_ASSERT_EQUAL(written, sizeof(reason) + 4);
    CU_ASSERT_EQUAL(
        memcmp(packet_out->po_buf + 5, reason,
               XQC_MAX_CONN_CLOSE_REASON_LEN), 0);

    xqc_packet_out_destroy(packet_out);

    packet_out = xqc_packet_out_create(sizeof(reason) + 4);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);

    written = xqc_gen_conn_close_frame(packet_out,
                                       TRA_PROTOCOL_VIOLATION, 0, 0,
                                       reason, sizeof(reason));
    CU_ASSERT_EQUAL(written, 4);
    CU_ASSERT_EQUAL(packet_out->po_buf[3], 0);

    xqc_packet_out_destroy(packet_out);
}


/* the datagrams written by the connections of the closing state tests */
static int xqc_test_closing_datagrams;

static ssize_t
xqc_test_closing_write(uint64_t path_id, const unsigned char *buf, size_t size,
                       const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                       void *conn_user_data)
{
    xqc_test_closing_datagrams++;
    return size;
}

static ssize_t
xqc_test_closing_write_blocked(uint64_t path_id, const unsigned char *buf,
                               size_t size, const struct sockaddr *peer_addr,
                               socklen_t peer_addrlen, void *conn_user_data)
{
    return XQC_SOCKET_EAGAIN;
}

/*
 * A client connection on the virtual clock, whose datagrams are written by
 * write. Returns its engine, or NULL with the clock stopped.
 */
static xqc_engine_t *
xqc_test_closing_conn(xqc_socket_write_ex_pt write, xqc_cid_t *cid,
                      xqc_usec_t *pto)
{
    xqc_connection_t *conn;

    xqc_test_clock_start();
    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (conn == NULL) {
        xqc_test_clock_stop();
        return NULL;
    }

    conn->transport_cbs.write_socket_ex = write;
    xqc_cid_copy(cid, &conn->scid_set.user_scid);
    *pto = xqc_conn_get_max_pto(conn);
    CU_ASSERT(*pto > 0);
    xqc_test_closing_datagrams = 0;
    return conn->engine;
}

/*
 * The connection sent its CONNECTION_CLOSE at the current time, and stays
 * in its closing state for three PTOs, without sending anything else.
 */
static void
xqc_test_closing_state_from_now(xqc_engine_t *engine, const xqc_cid_t *cid,
                                xqc_usec_t pto)
{
    xqc_connection_t *conn;
    xqc_usec_t        sent = xqc_test_clock_now();

    CU_ASSERT(xqc_test_closing_datagrams == 1);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (conn == NULL) {
        return;
    }
    CU_ASSERT(conn->conn_state == XQC_CONN_STATE_CLOSING);
    CU_ASSERT(conn->conn_close_send_time == sent);

    xqc_test_clock_set(sent + 3 * pto - 1);
    xqc_engine_main_logic(engine);
    CU_ASSERT_PTR_NOT_NULL(xqc_engine_conns_hash_find(engine, cid, 's'));

    xqc_test_clock_set(sent + 3 * pto);
    xqc_engine_main_logic(engine);
    CU_ASSERT_PTR_NULL(xqc_engine_conns_hash_find(engine, cid, 's'));
    CU_ASSERT(xqc_test_closing_datagrams == 1);
}

/*
 * RFC 9000 Section 10.2: an endpoint enters the closing state after sending
 * CONNECTION_CLOSE, and that state lasts three times the PTO. The
 * application closes the connection outside of the engine's run: the
 * engine sends the CONNECTION_CLOSE when it runs next, here one PTO later,
 * and the closing state lasts three PTOs from then.
 */
void
xqc_test_conn_closing_state_from_close_sent(void)
{
    xqc_engine_t *engine;
    xqc_cid_t     cid;
    xqc_usec_t    pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    CU_ASSERT(xqc_conn_close(engine, &cid) == XQC_OK);
    xqc_test_clock_advance(pto);
    xqc_engine_main_logic(engine);
    xqc_test_closing_state_from_now(engine, &cid, pto);

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/*
 * The engine runs only once three PTOs have passed since xqc_conn_close():
 * that run still sends the CONNECTION_CLOSE, so that the peer does not keep
 * the connection until its idle timeout, and the closing state starts then.
 */
void
xqc_test_conn_close_sent_after_closing_period(void)
{
    xqc_engine_t *engine;
    xqc_cid_t     cid;
    xqc_usec_t    pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    CU_ASSERT(xqc_conn_close(engine, &cid) == XQC_OK);
    xqc_test_clock_advance(3 * pto + 1);
    xqc_engine_main_logic(engine);
    xqc_test_closing_state_from_now(engine, &cid, pto);

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/*
 * The socket refuses the CONNECTION_CLOSE (EAGAIN): three PTOs later, the
 * connection is still there to send it. The application continues sending
 * once the socket can take it, and the closing state starts then.
 */
void
xqc_test_conn_close_blocked_until_sent(void)
{
    xqc_connection_t *conn;
    xqc_engine_t     *engine;
    xqc_cid_t         cid;
    xqc_usec_t        pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write_blocked, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    CU_ASSERT(xqc_conn_close(engine, &cid) == XQC_OK);
    xqc_engine_main_logic(engine);
    xqc_test_clock_advance(3 * pto);
    xqc_engine_main_logic(engine);

    conn = xqc_engine_conns_hash_find(engine, &cid, 's');
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (conn != NULL) {
        CU_ASSERT(conn->conn_close_send_time == 0);
        conn->transport_cbs.write_socket_ex = xqc_test_closing_write;
        xqc_test_clock_advance(pto);
        CU_ASSERT(xqc_conn_continue_send(engine, &cid) == XQC_OK);
        xqc_test_closing_state_from_now(engine, &cid, pto);
    }

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/* the time between the packets that a closing connection receives, in us */
#define XQC_TEST_CLOSING_RECV_INTERVAL 10000000

/*
 * The connection is destroyed at end, and not before: it is due then, and
 * the engine runs at every timer of the connection until then.
 */
static void
xqc_test_closing_ends_at(xqc_engine_t *engine, const xqc_cid_t *cid,
                         xqc_usec_t end)
{
    xqc_test_clock_set(end - 1);
    xqc_engine_main_logic(engine);
    CU_ASSERT_PTR_NOT_NULL(xqc_engine_conns_hash_find(engine, cid, 's'));

    xqc_test_clock_set(end);
    xqc_engine_main_logic(engine);
    CU_ASSERT_PTR_NULL(xqc_engine_conns_hash_find(engine, cid, 's'));
}

/*
 * The application closes the connection, the socket refuses its
 * CONNECTION_CLOSE, and three PTOs pass: the connection is still closing,
 * to send it, and its closing timer has expired.
 */
static xqc_connection_t *
xqc_test_closing_blocked_past_timer(xqc_engine_t *engine, const xqc_cid_t *cid,
                                    xqc_usec_t pto)
{
    xqc_connection_t *conn;

    CU_ASSERT(xqc_conn_close(engine, cid) == XQC_OK);
    xqc_engine_main_logic(engine);
    xqc_test_clock_advance(3 * pto);
    xqc_engine_main_logic(engine);

    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (conn != NULL) {
        CU_ASSERT(conn->conn_state == XQC_CONN_STATE_CLOSING);
        CU_ASSERT(conn->conn_close_send_time == 0);
    }
    return conn;
}

/*
 * The peer's CONNECTION_CLOSE (NO_ERROR, in an Initial packet) arrives now.
 * xqc_conn_continue_send() then has the engine process the connection, as
 * it does after a received packet.
 */
static void
xqc_test_closing_peer_close(xqc_engine_t *engine, xqc_connection_t *conn)
{
    unsigned char   frame[] = {0x1c, 0x00, 0x00, 0x00};
    xqc_packet_in_t packet_in;

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_INIT;
    packet_in.pi_pkt.pkt_pns = XQC_PNS_INIT;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);
    CU_ASSERT(xqc_process_frames(conn, &packet_in) == XQC_OK);
    CU_ASSERT(conn->conn_state == XQC_CONN_STATE_DRAINING);
    CU_ASSERT(xqc_conn_continue_send(engine, &conn->scid_set.user_scid)
              == XQC_OK);
}

/*
 * A stateless reset with the token of the connection ID that the
 * connection sends to arrives now (RFC 9000 Section 10.3.1), then the
 * engine processes the connection.
 */
static void
xqc_test_closing_stateless_reset(xqc_engine_t *engine, xqc_connection_t *conn)
{
    CU_ASSERT(xqc_conn_handle_stateless_reset(
                  conn, conn->dcid_set.current_dcid.sr_token)
              == XQC_OK);
    CU_ASSERT(conn->conn_state == XQC_CONN_STATE_DRAINING);
    CU_ASSERT(xqc_conn_continue_send(engine, &conn->scid_set.user_scid)
              == XQC_OK);
}

/*
 * A short header packet that the connection cannot decrypt arrives now, as
 * from a sender that knows no more than the connection ID.
 */
static void
xqc_test_closing_undecryptable(xqc_engine_t *engine, const xqc_cid_t *cid)
{
    unsigned char      datagram[64];
    struct sockaddr_in addr;

    memset(datagram, 0, sizeof(datagram));
    datagram[0] = 0x40;
    memcpy(datagram + 1, cid->cid_buf, cid->cid_len);
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(4433);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    xqc_engine_packet_process(engine, datagram, sizeof(datagram),
                              (struct sockaddr *)&addr, sizeof(addr),
                              (struct sockaddr *)&addr, sizeof(addr),
                              xqc_test_clock_now(), NULL);
    xqc_engine_finish_recv(engine);
}

/*
 * RFC 9000 Section 10.2.2: the draining state lasts three times the PTO. A
 * connection whose closing timer expired before the socket took its
 * CONNECTION_CLOSE has no timer left but its idle timer: the peer's
 * CONNECTION_CLOSE that moves it to draining starts the timer again, and
 * the connection ends three PTOs later.
 */
void
xqc_test_conn_close_blocked_then_peer_close(void)
{
    xqc_connection_t *conn;
    xqc_engine_t     *engine;
    xqc_cid_t         cid;
    xqc_usec_t        pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write_blocked, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    conn = xqc_test_closing_blocked_past_timer(engine, &cid, pto);
    if (conn != NULL) {
        xqc_test_clock_advance(pto);
        xqc_test_closing_peer_close(engine, conn);
        xqc_test_closing_ends_at(engine, &cid, xqc_test_clock_now() + 3 * pto);
    }

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/* The same with a stateless reset, which moves the connection to draining. */
void
xqc_test_conn_close_blocked_then_reset(void)
{
    xqc_connection_t *conn;
    xqc_engine_t     *engine;
    xqc_cid_t         cid;
    xqc_usec_t        pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write_blocked, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    conn = xqc_test_closing_blocked_past_timer(engine, &cid, pto);
    if (conn != NULL) {
        xqc_test_clock_advance(pto);
        xqc_test_closing_stateless_reset(engine, conn);
        xqc_test_closing_ends_at(engine, &cid, xqc_test_clock_now() + 3 * pto);
    }

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/*
 * While the socket refuses its CONNECTION_CLOSE, the idle timeout bounds a
 * closing connection, from the last packet received before it closed. The
 * packets that it receives once closing do not restart it: a sender that
 * knows the connection ID could keep it for ever.
 */
void
xqc_test_conn_close_blocked_idle_timeout(void)
{
    xqc_connection_t *conn;
    xqc_engine_t     *engine;
    xqc_cid_t         cid;
    xqc_usec_t        pto, idle_end, t;

    engine = xqc_test_closing_conn(xqc_test_closing_write_blocked, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    /* the connection has received nothing since it started */
    conn = xqc_engine_conns_hash_find(engine, &cid, 's');
    idle_end = xqc_test_clock_now()
               + (xqc_usec_t)xqc_conn_get_idle_timeout(conn) * 1000;

    conn = xqc_test_closing_blocked_past_timer(engine, &cid, pto);
    if (conn != NULL) {
        for (t = xqc_test_clock_now() + XQC_TEST_CLOSING_RECV_INTERVAL;
             t + XQC_TEST_CLOSING_RECV_INTERVAL < idle_end;
             t += XQC_TEST_CLOSING_RECV_INTERVAL)
        {
            xqc_test_clock_set(t);
            xqc_test_closing_undecryptable(engine, &cid);
        }
        xqc_test_closing_ends_at(engine, &cid, idle_end);
    }

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 10.2.2: an open connection that receives the peer's
 * CONNECTION_CLOSE drains for three PTOs from then. Its own CONNECTION_CLOSE
 * in reply does not start them again.
 */
void
xqc_test_conn_peer_close_draining(void)
{
    xqc_connection_t *conn;
    xqc_engine_t     *engine;
    xqc_cid_t         cid;
    xqc_usec_t        pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    xqc_test_clock_advance(pto);
    conn = xqc_engine_conns_hash_find(engine, &cid, 's');
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (conn != NULL) {
        xqc_test_closing_peer_close(engine, conn);
        xqc_test_closing_ends_at(engine, &cid, xqc_test_clock_now() + 3 * pto);
    }

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 10.3.1: an open connection that receives a stateless
 * reset drains for three PTOs from then, and sends nothing.
 */
void
xqc_test_conn_stateless_reset_draining(void)
{
    xqc_connection_t *conn;
    xqc_engine_t     *engine;
    xqc_cid_t         cid;
    xqc_usec_t        pto;

    engine = xqc_test_closing_conn(xqc_test_closing_write, &cid, &pto);
    if (engine == NULL) {
        return;
    }

    xqc_test_clock_advance(pto);
    conn = xqc_engine_conns_hash_find(engine, &cid, 's');
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (conn != NULL) {
        xqc_test_closing_stateless_reset(engine, conn);
        xqc_test_closing_ends_at(engine, &cid, xqc_test_clock_now() + 3 * pto);
        CU_ASSERT(xqc_test_closing_datagrams == 0);
    }

    xqc_engine_destroy(engine);
    xqc_test_clock_stop();
}

void
xqc_test_conn_tls_error_first_writer_wins()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /*
     * Simulate the real sequence: TLS callback fires first with a specific
     * alert, then the crypto stream fallback path tries to stamp
     * TRA_INTERNAL_ERROR. The XQC_CONN_ERR macro is first-writer-wins
     * (guarded by conn_err == 0), so the second stamp must be a no-op.
     */
    xqc_conn_tls_error_cb(48, (void *)conn);
    CU_ASSERT(conn->conn_err == 0x130);

    XQC_CONN_ERR(conn, TRA_INTERNAL_ERROR);
    CU_ASSERT(conn->conn_err == 0x130);
    CU_ASSERT(conn->conn_err != TRA_INTERNAL_ERROR);

    xqc_engine_destroy(conn->engine);
}

/* what the cert_verify_cb of xqc_test_conn_cert_verify_by_application() got */
typedef struct {
    size_t                calls;
    const unsigned char **certs;
    const size_t         *cert_len;
    size_t                certs_len;
    void                 *user_data;
    int                   result;
} xqc_test_cert_verify_t;

static xqc_test_cert_verify_t xqc_test_cert_verify;

static int
xqc_test_cert_verify_cb(const unsigned char *certs[], const size_t cert_len[],
                        size_t certs_len, void *conn_user_data)
{
    xqc_test_cert_verify.calls++;
    xqc_test_cert_verify.certs = certs;
    xqc_test_cert_verify.cert_len = cert_len;
    xqc_test_cert_verify.certs_len = certs_len;
    xqc_test_cert_verify.user_data = conn_user_data;
    return xqc_test_cert_verify.result;
}

/*
 * TLS gives the connection a certificate chain that its verification
 * rejected with an error that the application may accept. The connection
 * passes the chain to cert_verify_cb with the connection's user data, and
 * the callback's result decides: 0 accepts the chain, -1 rejects it.
 */
void
xqc_test_conn_cert_verify_by_application(void)
{
    static const unsigned char leaf[] = {0x30, 0x01, 0x00};
    static const unsigned char root[] = {0x30, 0x02, 0x00, 0x00};
    const unsigned char       *certs[] = {leaf, root};
    const size_t               cert_len[] = {sizeof(leaf), sizeof(root)};
    int                        user_data;
    xqc_int_t                  ret;
    xqc_connection_t          *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->transport_cbs.cert_verify_cb = xqc_test_cert_verify_cb;
    xqc_conn_set_transport_user_data(conn, &user_data);
    memset(&xqc_test_cert_verify, 0, sizeof(xqc_test_cert_verify));

    xqc_test_cert_verify.result = 0;
    ret = xqc_conn_tls_cbs.cert_verify_cb(certs, cert_len, 2, conn);
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_cert_verify.calls, 1);
    CU_ASSERT_PTR_EQUAL(xqc_test_cert_verify.certs, certs);
    CU_ASSERT_PTR_EQUAL(xqc_test_cert_verify.cert_len, cert_len);
    CU_ASSERT_EQUAL(xqc_test_cert_verify.certs_len, 2);
    CU_ASSERT_PTR_EQUAL(xqc_test_cert_verify.user_data, &user_data);

    xqc_test_cert_verify.result = -1;
    ret = xqc_conn_tls_cbs.cert_verify_cb(certs, cert_len, 2, conn);
    CU_ASSERT_NOT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_cert_verify.calls, 2);

    xqc_engine_destroy(conn->engine);
}

/*
 * cert_verify_cb is optional (docs/API.md). Without it, nothing accepts a
 * chain that TLS verification rejected, so the chain stays rejected.
 */
void
xqc_test_conn_cert_verify_without_callback(void)
{
    static const unsigned char leaf[] = {0x30, 0x01, 0x00};
    const unsigned char       *certs[] = {leaf};
    const size_t               cert_len[] = {sizeof(leaf)};
    xqc_int_t                  ret;
    xqc_connection_t          *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NULL_FATAL(conn->transport_cbs.cert_verify_cb);

    ret = xqc_conn_tls_cbs.cert_verify_cb(certs, cert_len, 1, conn);
    CU_ASSERT_NOT_EQUAL(ret, XQC_OK);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_0rtt_params_all_increased(void)
{
    xqc_cid_t server_scid;
    xqc_connection_t *conn = xqc_0rtt_test_make_conn(&server_scid);

    xqc_transport_params_t params;
    xqc_0rtt_test_init_params(&params, conn, &server_scid);

    /* increase every MUST parameter -- must succeed */
    params.initial_max_data                   *= 2;
    params.initial_max_stream_data_bidi_local *= 2;
    params.initial_max_stream_data_bidi_remote*= 2;
    params.initial_max_stream_data_uni        *= 2;
    params.initial_max_streams_bidi           *= 2;
    params.initial_max_streams_uni            *= 2;
    params.active_connection_id_limit         *= 2;
    params.max_datagram_frame_size            *= 2;

    xqc_int_t err = xqc_0rtt_test_fire(conn, &params);
    CU_ASSERT_EQUAL(err, 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_conn_tls_error_cb_alert_zero()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /*
     * Edge case: TLS alert 0 = close_notify. (0 | 0x100) = 0x100.
     * Pre-fix, xqc_conn_tls_crypto_data_cb's default branch used bare
     * TRA_CRYPTO_ERROR_BASE (0x100) for this case. The fix replaced it
     * with TRA_INTERNAL_ERROR (0x1). But xqc_conn_tls_error_cb (alert=0)
     * still correctly produces 0x100, which is a distinct code. Verify
     * both paths work.
     */
    xqc_conn_tls_error_cb(0, (void *)conn);
    CU_ASSERT(conn->conn_err == TRA_CRYPTO_ERROR_BASE);
    CU_ASSERT(conn->conn_err == 0x100);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_0rtt_params_each_reduced(void)
{
    /*
     * RFC 9000 Section 7.4.1 requires TRANSPORT_PARAMETER_ERROR for core
     * parameters; RFC 9221 Section 3 requires PROTOCOL_VIOLATION for the
     * DATAGRAM parameter. Local reasons keep both paths distinguishable.
     */
    struct {
        size_t   tp_offset;
        uint64_t remembered_val;
        xqc_int_t expected_err;
    } cases[] = {
        { offsetof(xqc_transport_params_t, initial_max_data),
          REMEMBERED_MAX_DATA, TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, initial_max_stream_data_bidi_local),
          REMEMBERED_MAX_STREAM_DATA_BIDI_LOCAL,
          TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, initial_max_stream_data_bidi_remote),
          REMEMBERED_MAX_STREAM_DATA_BIDI_REMOTE,
          TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, initial_max_stream_data_uni),
          REMEMBERED_MAX_STREAM_DATA_UNI, TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, initial_max_streams_bidi),
          REMEMBERED_MAX_STREAMS_BIDI, TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, initial_max_streams_uni),
          REMEMBERED_MAX_STREAMS_UNI, TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, active_connection_id_limit),
          REMEMBERED_ACTIVE_CID_LIMIT, TRA_0RTT_TRANS_PARAMS_ERROR },
        { offsetof(xqc_transport_params_t, max_datagram_frame_size),
          REMEMBERED_MAX_DGRAM_FRAME_SIZE,
          TRA_0RTT_DGRAM_PARAMS_ERROR },
    };
    size_t n = sizeof(cases) / sizeof(cases[0]);

    for (size_t i = 0; i < n; i++) {
        xqc_cid_t server_scid;
        xqc_connection_t *conn = xqc_0rtt_test_make_conn(&server_scid);

        xqc_transport_params_t params;
        xqc_0rtt_test_init_params(&params, conn, &server_scid);

        /* reduce exactly one field below remembered */
        uint64_t *field = (uint64_t *)((char *)&params + cases[i].tp_offset);
        *field = cases[i].remembered_val - 1;

        xqc_int_t err = xqc_0rtt_test_fire(conn, &params);
        CU_ASSERT_EQUAL(err, cases[i].expected_err);

        xqc_engine_destroy(conn->engine);
    }
}


/*
 * RFC 9000 §7.4.1: client MUST NOT use remembered values for max_ack_delay,
 * ack_delay_exponent, or stateless_reset_token.  Verify that
 * xqc_conn_set_early_remote_transport_params resets them to defaults.
 */
void
xqc_test_early_params_forbidden_fields_reset(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_transport_params_t params;
    memset(&params, 0, sizeof(params));

    /* set forbidden fields to non-default values */
    params.max_ack_delay = 100;  /* default is 25 */
    params.ack_delay_exponent = 10;  /* default is 3 */
    params.stateless_reset_token_present = 1;
    memset(params.stateless_reset_token, 0xAB, sizeof(params.stateless_reset_token));

    /* also set allowed fields */
    params.initial_max_data = 65536;
    params.initial_max_streams_bidi = 100;

    xqc_int_t ret = xqc_conn_set_early_remote_transport_params(conn, &params);
    CU_ASSERT_EQUAL(ret, XQC_OK);

    /* forbidden fields must be reset to defaults */
    CU_ASSERT_EQUAL(conn->remote_settings.max_ack_delay, XQC_DEFAULT_MAX_ACK_DELAY);
    CU_ASSERT_EQUAL(conn->remote_settings.ack_delay_exponent, XQC_DEFAULT_ACK_DELAY_EXPONENT);
    CU_ASSERT_EQUAL(conn->remote_settings.stateless_reset_token_present, 0);

    /* allowed fields must be preserved */
    CU_ASSERT_EQUAL(conn->remote_settings.max_data, 65536);
    CU_ASSERT_EQUAL(conn->remote_settings.max_streams_bidi, 100);

    xqc_engine_destroy(conn->engine);
}


/* shared setup for the computation-level cases: client conn with a stale
 * remembered max_ack_delay injected through the 0-RTT restore entry point */
static xqc_connection_t *
xqc_0rtt_stale_mad_conn(uint64_t stale_mad)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_transport_params_t params;
    memset(&params, 0, sizeof(params));
    params.max_ack_delay = stale_mad;
    params.ack_delay_exponent = 10;
    CU_ASSERT_EQUAL(xqc_conn_set_early_remote_transport_params(conn, &params), XQC_OK);
    return conn;
}


/*
 * issue #672 computation-level: xqc_send_ctl_calc_pto has no handshake gate,
 * so it is the path where a stale remembered max_ack_delay would actually be
 * consumed during 0-RTT. Verify it computes with the default, and that the
 * assertion really observes the formula (contrast sub-case).
 */
void
xqc_test_0rtt_calc_pto_ignores_stale_max_ack_delay(void)
{
    xqc_connection_t *conn = xqc_0rtt_stale_mad_conn(100);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 2000;

    /* srtt + max(4*rttvar, granularity) + default 25ms, not stale 100ms */
    CU_ASSERT_EQUAL(xqc_send_ctl_calc_pto(send_ctl), 10000 + 8000 + 25000);

    /* contrast: prove the formula consumes the field */
    conn->remote_settings.max_ack_delay = 100;
    CU_ASSERT_EQUAL(xqc_send_ctl_calc_pto(send_ctl), 10000 + 8000 + 100000);

    xqc_engine_destroy(conn->engine);
}


/*
 * issue #672 computation-level: persistent congestion duration is another
 * ungated consumer of remote_settings.max_ack_delay. Elapsed time 200ms sits
 * between duration(default 25ms)=129ms and duration(stale 100ms)=354ms, so
 * one boundary discriminates both behaviors.
 */
void
xqc_test_0rtt_persistent_congestion_default_max_ack_delay(void)
{
    xqc_connection_t *conn = xqc_0rtt_stale_mad_conn(100);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 2000;
    send_ctl->ctl_pto_count = XQC_CONSECUTIVE_PTO_THRESH;

    xqc_packet_out_t po;
    memset(&po, 0, sizeof(po));
    xqc_usec_t now = 1000000;
    po.po_sent_time = now - 200000;

    /* (18000 + 25000) * 3 = 129000 < 200000: persistent congestion */
    CU_ASSERT_EQUAL(xqc_send_ctl_in_persistent_congestion(send_ctl, &po, now), XQC_TRUE);

    /* stale 100ms would give (18000 + 100000) * 3 = 354000 > 200000 */
    conn->remote_settings.max_ack_delay = 100;
    CU_ASSERT_EQUAL(xqc_send_ctl_in_persistent_congestion(send_ctl, &po, now), XQC_FALSE);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9002 6.2.1: before handshake confirmation the APP_DATA PTO must not be
 * armed at all (max_ack_delay term unreachable); after confirmation the term
 * enters with the default value restored by the issue #672 fix.
 */
void
xqc_test_pto_space_no_max_ack_delay_before_confirm(void)
{
    xqc_connection_t *conn = xqc_0rtt_stale_mad_conn(100);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 2000;
    send_ctl->ctl_pto_count = 0;
    send_ctl->ctl_first_rtt_sample_time = 1;
    send_ctl->ctl_bytes_in_flight = 1000;
    /* fixture already sent Initial packets; isolate the APP_DATA branch */
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_INIT] = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_HSK] = 0;
    send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA] = 1000;
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[XQC_PNS_APP_DATA] = 500000;

    xqc_pkt_num_space_t pns_ret;

    /* not confirmed: APP_DATA skipped entirely, no PTO armed */
    xqc_usec_t t = xqc_send_ctl_get_pto_time_and_space(send_ctl, 400000, &pns_ret);
    CU_ASSERT_EQUAL(t, XQC_MAX_UINT64_VALUE);
    CU_ASSERT_EQUAL(pns_ret, XQC_PNS_INIT);

    /* confirmed: max_ack_delay term enters with default 25ms (backoff=1) */
    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    t = xqc_send_ctl_get_pto_time_and_space(send_ctl, 400000, &pns_ret);
    CU_ASSERT_EQUAL(pns_ret, XQC_PNS_APP_DATA);
    CU_ASSERT_EQUAL(t, 500000 + 18000 + 25000);

    xqc_engine_destroy(conn->engine);
}


/*
 * issue #672 computation-level: ACK delay scaling in xqc_parse_ack_frame is
 * ungated, so a stale remembered ack_delay_exponent would distort every RTT
 * sample. Verify parsing scales with the default exponent 3.
 */
void
xqc_test_0rtt_ack_delay_exponent_default_in_parse(void)
{
    xqc_connection_t *conn = xqc_0rtt_stale_mad_conn(100);

    /* ACK: type=0x02 largest=5 ack_delay=4 range_count=0 first_range=2 */
    unsigned char buf[] = {0x02, 0x05, 0x04, 0x00, 0x02};
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = buf;
    packet_in.last = buf + sizeof(buf);
    packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&packet_in, conn, &ack_info), XQC_OK);
    CU_ASSERT_EQUAL(ack_info.ack_delay, 4 << 3);  /* default exponent 3 */

    /* contrast: stale exponent 10 would inflate the delay 128x */
    conn->remote_settings.ack_delay_exponent = 10;
    packet_in.pos = buf;
    memset(&ack_info, 0, sizeof(ack_info));
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&packet_in, conn, &ack_info), XQC_OK);
    CU_ASSERT_EQUAL(ack_info.ack_delay, 4 << 10);

    xqc_engine_destroy(conn->engine);
}


/*
 * issue #672 timeline: on the client, remote max_ack_delay equals the
 * default at every externally observable instant -- at conn birth (before
 * 0-RTT restore) and right after restore returns. The stale value only
 * lives between the copy and the reset inside
 * xqc_conn_set_early_remote_transport_params (adjacent statements,
 * single-threaded engine), and the first PTO consumer runs only after
 * xqc_client_create_connection returns, so consumption always sees 25.
 */
void
xqc_test_0rtt_remote_mad_timeline(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /* T0-T2a: born with the default, before any restore happens */
    CU_ASSERT_EQUAL(conn->remote_settings.max_ack_delay, XQC_DEFAULT_MAX_ACK_DELAY);
    CU_ASSERT_EQUAL(conn->remote_settings.ack_delay_exponent, XQC_DEFAULT_ACK_DELAY_EXPONENT);

    /* T2: restore with a stale remembered value */
    xqc_transport_params_t params;
    memset(&params, 0, sizeof(params));
    params.max_ack_delay = 100;
    params.ack_delay_exponent = 10;
    CU_ASSERT_EQUAL(xqc_conn_set_early_remote_transport_params(conn, &params), XQC_OK);

    /* T2b onward: back to the default before the function even returns */
    CU_ASSERT_EQUAL(conn->remote_settings.max_ack_delay, XQC_DEFAULT_MAX_ACK_DELAY);
    CU_ASSERT_EQUAL(conn->remote_settings.ack_delay_exponent, XQC_DEFAULT_ACK_DELAY_EXPONENT);

    /* T4: the earliest PTO consumer computes with the default */
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 2000;
    CU_ASSERT_EQUAL(xqc_send_ctl_calc_pto(send_ctl), 10000 + 8000 + 25000);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_conn_tls_error_cb_max_alert()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    /*
     * RFC 9000 §20.1 reserves 0x0100..0x01FF for CRYPTO_ERROR.
     * TLS alerts are 0..255, so (0xFF | 0x100) = 0x1FF is the
     * maximum valid CRYPTO_ERROR code. This was the old
     * TRA_CRYPTO_ERROR's value, now only reachable through dynamic
     * construction with alert 255.
     */
    xqc_conn_tls_error_cb(0xFF, (void *)conn);
    CU_ASSERT(conn->conn_err == 0x1FF);
    CU_ASSERT(conn->conn_err == (0xFF | TRA_CRYPTO_ERROR_BASE));

    xqc_engine_destroy(conn->engine);
}


/* RFC 9001 Section 8.1 ALPN enforcement -- issue #709 */
void
xqc_test_alpn_error_code_value(void)
{
    CU_ASSERT_EQUAL(TRA_NO_APPLICATION_PROTOCOL, 0x178);

    /* also verify it sits inside the crypto-error range [0x100, 0x1FF] */
    CU_ASSERT(TRA_NO_APPLICATION_PROTOCOL >= TRA_CRYPTO_ERROR_BASE);
    CU_ASSERT(TRA_NO_APPLICATION_PROTOCOL <= 0x1FF);
}


/* verify xqc_conn_tls_alpn_select_cb propagates xqc_conn_server_on_alpn errors */
void
xqc_test_alpn_server_cb_propagates_error(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);

    xqc_engine_t *engine = conn->engine;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    /* a server has no ALPN before the select callback sets it */
    xqc_free(conn->alpn);
    conn->alpn = NULL;
    conn->alpn_len = 0;

    xqc_int_t ret;
    ret = xqc_conn_tls_alpn_select_cb("transport", 9, conn);
    CU_ASSERT_EQUAL(ret, XQC_OK);

    if (conn->alpn) {
        xqc_free(conn->alpn);
        conn->alpn = NULL;
        conn->alpn_len = 0;
    }

    /* unregistered ALPN must fail */
    ret = xqc_conn_tls_alpn_select_cb("bogus", 5, conn);
    CU_ASSERT(ret != XQC_OK);

    xqc_engine_destroy(engine);
}


/* client handshake without ALPN must close with 0x178 */
void
xqc_test_alpn_client_handshake_no_alpn(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT(conn->conn_type == XQC_CONN_TYPE_CLIENT);

    CU_ASSERT_EQUAL(conn->conn_err, 0);
    CU_ASSERT(
        !(conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED));

    xqc_int_t ret = xqc_conn_handshake_complete(conn);

    CU_ASSERT_EQUAL(ret, -XQC_EPROTO);
    CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);
    CU_ASSERT_EQUAL(conn->conn_err,
                    (uint64_t)TRA_NO_APPLICATION_PROTOCOL);
    CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_ERROR);

    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9001 Section 6.1: an endpoint MUST retain old read keys until it has
 * successfully unprotected a packet sent using the new keys. When the local
 * endpoint initiates a key update, xqc_conn_confirm_key_update(conn, TRUE)
 * records awaiting_peer_key_update and defers arming the 3*PTO old-key discard
 * timer; xqc_conn_confirm_peer_key_update arms it only once the peer's new-key
 * packet has been unprotected.
 *
 * The initiator entry point xqc_conn_confirm_key_update also drives the TLS
 * 1-RTT key phase, which requires a completed handshake, so the full initiator
 * path is covered by endpoint case 904. This unit test exercises the TLS-free
 * deferred-arming decision directly.
 */
void
xqc_test_key_update_old_key_retention(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    /*
     * Guard path: not awaiting a peer key update, confirmation is a no-op and
     * the old-key retention timer stays unarmed.
     */
    conn->key_update_ctx.awaiting_peer_key_update = XQC_FALSE;
    xqc_conn_confirm_peer_key_update(conn);
    CU_ASSERT(!xqc_timer_is_set(&conn->conn_timer_manager,
                                XQC_TIMER_KEY_UPDATE));

    /*
     * Happy path: awaiting the peer's new-key packet (the initiator state
     * after xqc_conn_confirm_key_update(conn, TRUE)). Confirming arms the
     * retention timer and clears the pending flag.
     */
    conn->key_update_ctx.awaiting_peer_key_update = XQC_TRUE;
    xqc_conn_confirm_peer_key_update(conn);
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager,
                               XQC_TIMER_KEY_UPDATE));
    CU_ASSERT(!conn->key_update_ctx.awaiting_peer_key_update);

    /* A repeated confirmation with the flag cleared must not disturb state. */
    xqc_conn_confirm_peer_key_update(conn);
    CU_ASSERT(!conn->key_update_ctx.awaiting_peer_key_update);
    CU_ASSERT(xqc_timer_is_set(&conn->conn_timer_manager,
                               XQC_TIMER_KEY_UPDATE));

    xqc_engine_destroy(conn->engine);
}


/*
 * A closing or closed path stays in conn_paths_list until the connection is
 * destroyed, and the minrtt, backup and backup_fec schedulers classify every
 * path for every packet before they skip the paths that are not ACTIVE.
 * A path that is no longer ACTIVE gets the lowest class without computing
 * it: the computation walks the whole path list again.
 */
static xqc_path_ctx_t *
xqc_test_conn_fast_path(xqc_connection_t *conn)
{
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;

    /* 10 ms srtt, no loss, cwnd / srtt well above bw_Bps_thr: HIGH */
    send_ctl->ctl_srtt = 10000;
    send_ctl->ctl_rttvar = 1000;
    send_ctl->ctl_first_rtt_sample_time = 1;
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    return path;
}

void
xqc_test_conn_closed_path_perf_class(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = xqc_test_conn_fast_path(conn);
    xqc_path_state_t state = path->path_state;

    path->path_state = XQC_PATH_STATE_CLOSING;
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path), XQC_PATH_CLASS_STANDBY_LOW);

    path->path_state = XQC_PATH_STATE_CLOSED;
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path), XQC_PATH_CLASS_STANDBY_LOW);

    path->path_state = state;
    xqc_engine_destroy(conn->engine);
}

/* Paths short of CLOSING are still classified from their measurements. */
void
xqc_test_conn_open_path_perf_class(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t *path = xqc_test_conn_fast_path(conn);
    xqc_path_state_t state = path->path_state;

    path->path_state = XQC_PATH_STATE_ACTIVE;
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path),
                    XQC_PATH_CLASS_AVAILABLE_HIGH);

    path->path_state = XQC_PATH_STATE_VALIDATING;
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path),
                    XQC_PATH_CLASS_AVAILABLE_HIGH);

    /* a measured but slow path is still LOW for its own reason */
    path->path_state = XQC_PATH_STATE_ACTIVE;
    path->path_send_ctl->ctl_srtt =
        conn->conn_settings.scheduler_params.rtt_us_thr_high + 1;
    CU_ASSERT_EQUAL(xqc_path_get_perf_class(path),
                    XQC_PATH_CLASS_AVAILABLE_LOW);

    path->path_state = state;
    xqc_engine_destroy(conn->engine);
}

/* xqc_path_create() has no prototype in a header. */
extern xqc_path_ctx_t *xqc_path_create(xqc_connection_t *conn, xqc_cid_t *scid,
                                       xqc_cid_t *dcid, uint64_t path_id);

static void
xqc_test_conn_sched_cid(xqc_cid_t *cid, uint64_t path_id, unsigned char side)
{
    memset(cid, 0, sizeof(*cid));
    cid->cid_len = XQC_DEFAULT_CID_LEN;
    cid->path_id = path_id;
    cid->cid_buf[0] = 0x5c;
    cid->cid_buf[1] = side;
    cid->cid_buf[2] = (unsigned char)path_id;
}

/*
 * A path besides the initial one, on connection IDs made up for its path ID,
 * with the given state, srtt and status.
 */
static xqc_path_ctx_t *
xqc_test_conn_sched_path(xqc_connection_t *conn, uint64_t path_id,
                         xqc_path_state_t state, xqc_usec_t srtt,
                         xqc_app_path_status_t status)
{
    xqc_cid_t       scid, dcid;
    xqc_path_ctx_t *path;

    xqc_test_conn_sched_cid(&scid, path_id, 's');
    xqc_test_conn_sched_cid(&dcid, path_id, 'd');
    if (xqc_cid_set_add_path(&conn->scid_set, path_id) != XQC_OK
        || xqc_cid_set_add_path(&conn->dcid_set, path_id) != XQC_OK
        || xqc_cid_set_insert_cid(&conn->scid_set, &scid, XQC_CID_UNUSED, 2,
                                  path_id)
               != XQC_OK
        || xqc_cid_set_insert_cid(&conn->dcid_set, &dcid, XQC_CID_UNUSED, 2,
                                  path_id)
               != XQC_OK)
    {
        return NULL;
    }

    path = xqc_path_create(conn, NULL, NULL, path_id);
    if (path == NULL) {
        return NULL;
    }

    xqc_set_path_state(path, state);
    path->app_path_status = status;
    path->path_send_ctl->ctl_srtt = srtt;
    return path;
}

/* The path that each scheduler classifying every path picks for a packet. */
static void
xqc_test_conn_sched_expect(xqc_connection_t *conn, xqc_path_ctx_t *expected)
{
    const xqc_scheduler_callback_t *schedulers[] = {
        &xqc_minrtt_scheduler_cb,
        &xqc_backup_scheduler_cb,
        &xqc_backup_fec_scheduler_cb,
    };
    xqc_packet_out_t po;
    xqc_bool_t       cc_blocked;
    size_t           i;

    memset(&po, 0, sizeof(po));
    po.po_frame_types = XQC_FRAME_BIT_STREAM;
    po.po_used_size = XQC_QUIC_MIN_MSS;

    for (i = 0; i < sizeof(schedulers) / sizeof(schedulers[0]); i++) {
        CU_ASSERT_PTR_EQUAL(schedulers[i]->xqc_scheduler_get_path(
                                NULL, conn, &po, 1, 0, &cc_blocked),
                            expected);
    }
}

/*
 * The minrtt, backup and backup_fec schedulers rank the paths by class, and
 * a path's class compares its srtt with the lowest srtt of the connection's
 * ACTIVE paths: an available path more than 3 times slower than that is MID,
 * and a standby path within 3 times is HIGH, so the standby path is used.
 * The default congestion window over these srtts is above bw_Bps_thr, so the
 * srtt alone decides.
 */
void
xqc_test_conn_sched_min_srtt_of_active_paths(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t  *slow = conn->conn_initial_path;
    xqc_path_state_t state = slow->path_state;
    xqc_set_path_state(slow, XQC_PATH_STATE_ACTIVE);
    slow->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    slow->path_send_ctl->ctl_srtt = 20000;

    xqc_path_ctx_t *fast = xqc_test_conn_sched_path(
        conn, 1, XQC_PATH_STATE_ACTIVE, 5000, XQC_APP_PATH_STATUS_STANDBY);
    CU_ASSERT_FATAL(fast != NULL);
    xqc_test_conn_sched_expect(conn, fast);

    /* a path that its congestion window blocks still sets the lowest srtt */
    xqc_send_ctl_t *ctl = fast->path_send_ctl;
    ctl->ctl_bytes_in_flight
        = ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(ctl->ctl_cong);
    xqc_path_ctx_t *standby = xqc_test_conn_sched_path(
        conn, 2, XQC_PATH_STATE_ACTIVE, 12000, XQC_APP_PATH_STATUS_STANDBY);
    CU_ASSERT_FATAL(standby != NULL);
    xqc_test_conn_sched_expect(conn, standby);

    ctl->ctl_bytes_in_flight = 0;
    xqc_set_path_state(slow, state);
    xqc_engine_destroy(conn->engine);
}

/* Paths that are not ACTIVE, however fast, do not set the lowest srtt. */
void
xqc_test_conn_sched_min_srtt_skips_inactive_paths(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    CU_ASSERT_FATAL(conn->conn_initial_path != NULL);

    xqc_path_ctx_t  *slow = conn->conn_initial_path;
    xqc_path_state_t state = slow->path_state;
    xqc_set_path_state(slow, XQC_PATH_STATE_ACTIVE);
    slow->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    slow->path_send_ctl->ctl_srtt = 20000;

    xqc_path_ctx_t *fast = xqc_test_conn_sched_path(
        conn, 1, XQC_PATH_STATE_ACTIVE, 5000, XQC_APP_PATH_STATUS_STANDBY);
    CU_ASSERT_FATAL(fast != NULL);
    CU_ASSERT_FATAL(xqc_test_conn_sched_path(conn, 2, XQC_PATH_STATE_VALIDATING,
                                             1000,
                                             XQC_APP_PATH_STATUS_AVAILABLE)
                    != NULL);
    CU_ASSERT_FATAL(xqc_test_conn_sched_path(conn, 3, XQC_PATH_STATE_CLOSING,
                                             1000,
                                             XQC_APP_PATH_STATUS_AVAILABLE)
                    != NULL);
    xqc_test_conn_sched_expect(conn, fast);

    xqc_set_path_state(slow, state);
    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 9000 Section 13.2.5: the ACK Delay counts from the receipt of the
 * packet with the largest packet number, the Largest Acknowledged, also
 * when that packet elicits no acknowledgment.
 */
void
xqc_test_ack_delay_from_largest_packet(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_pn_ctl_t   *pn_ctl = xqc_get_pn_ctl(conn, path);

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pi_path_id = path->path_id;

    /* packet 5 elicits an acknowledgment and arrives at 1000 us */
    pi.pi_pkt.pkt_num = 5;
    pi.pi_frame_types = XQC_FRAME_BIT_STREAM;
    pi.pkt_recv_time = 1000;
    xqc_conn_record_single(conn, &pi);

    /* packet 6 only acknowledges and arrives at 4000 us */
    pi.pi_pkt.pkt_num = 6;
    pi.pi_frame_types = XQC_FRAME_BIT_ACK;
    pi.pkt_recv_time = 4000;
    xqc_conn_record_single(conn, &pi);

    CU_ASSERT_EQUAL(send_ctl->ctl_largest_received[XQC_PNS_APP_DATA], 6);
    CU_ASSERT_EQUAL(send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA], 4000);

    /* the ACK frame sent at 10000 us acknowledges packet 6 after 6000 us */
    xqc_packet_out_t *packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);
    int                 has_gap = 0;
    xqc_packet_number_t largest_ack = 0;
    ssize_t             len = xqc_gen_ack_frame(
        conn, packet_out, 10000, 0, &pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA],
        send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA], &has_gap,
        &largest_ack);
    CU_ASSERT(len > 0);
    if (len > 0) {
        xqc_packet_in_t ack_in;
        xqc_ack_info_t  ack_info;
        memset(&ack_in, 0, sizeof(ack_in));
        memset(&ack_info, 0, sizeof(ack_info));
        ack_in.pos = packet_out->po_buf;
        ack_in.last = packet_out->po_buf + len;
        conn->remote_settings.ack_delay_exponent = 0;
        CU_ASSERT_EQUAL(xqc_parse_ack_frame(&ack_in, conn, &ack_info), XQC_OK);
        CU_ASSERT_EQUAL(ack_info.largest_acked, 6);
        CU_ASSERT_EQUAL(ack_info.ack_delay, 6000);
    }

    xqc_packet_out_destroy(packet_out);
    xqc_engine_destroy(conn->engine);
}

/* packet pkt_num of path, in the application data space, is recorded */
static void
xqc_test_ack_delay_recv(xqc_connection_t *conn, xqc_path_ctx_t *path,
                        xqc_packet_number_t pkt_num, uint64_t frame_types,
                        xqc_usec_t recv_time)
{
    xqc_packet_in_t pi;

    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pi_pkt.pkt_num = pkt_num;
    pi.pi_path_id = path->path_id;
    pi.pi_frame_types = frame_types;
    pi.pkt_recv_time = recv_time;
    xqc_conn_record_single(conn, &pi);
}

/*
 * An ACK_MP frame written at now into packet_out, for the application data
 * packets of path in ranges, the largest of them received at recv_time.
 */
static ssize_t
xqc_test_ack_delay_write_ack_mp(xqc_connection_t *conn, xqc_path_ctx_t *path,
                                xqc_recv_record_t *ranges, xqc_usec_t recv_time,
                                xqc_usec_t now, xqc_packet_out_t *packet_out,
                                xqc_packet_number_t *largest_ack)
{
    int has_gap = 0;

    packet_out->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    return xqc_gen_ack_mp_frame(conn, path->path_id, packet_out, now, 0, ranges,
                                recv_time, &has_gap, largest_ack);
}

/*
 * RFC 9000 Section 13.2.5: the ACK Delay counts from the receipt of the
 * largest packet in the ACK ranges, also when an acknowledged ACK frame
 * pruned the ranges below an earlier largest packet. Path A receives
 * packet 5, ack-eliciting, then packet 10, which only acknowledges, at
 * 4000 us, and A's packet 3 acknowledges both in an ACK_MP frame. The peer
 * acknowledges packet 3 on path B, which prunes A's ranges up to packet
 * 10, and packet 7, reordered, arrives on A at 8000 us. At 10000 us, A's
 * ACK_MP frame acknowledges packet 7 with an ACK Delay of 2000 us.
 */
void
xqc_test_ack_delay_after_ranges_pruned(void)
{
    xqc_connection_t   *conn;
    xqc_path_ctx_t     *a, *b;
    xqc_pn_ctl_t       *pn_ctl;
    xqc_send_ctl_t     *send_ctl;
    xqc_send_queue_t   *sq;
    xqc_recv_record_t  *ranges;
    xqc_recv_record_t   peer_ranges;
    xqc_packet_out_t   *sent, *frame;
    xqc_packet_in_t     pi;
    xqc_ack_info_t      ack_info;
    xqc_packet_number_t largest_ack;
    uint64_t            path_id;
    ssize_t             len;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->remote_settings.ack_delay_exponent = 0;
    a = conn->conn_initial_path;
    b = xqc_test_conn_sched_path(conn, 1, XQC_PATH_STATE_ACTIVE, 0,
                                 XQC_APP_PATH_STATUS_AVAILABLE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(b);
    pn_ctl = xqc_get_pn_ctl(conn, a);
    send_ctl = a->path_send_ctl;
    sq = conn->conn_send_queue;
    ranges = &pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA];

    xqc_test_ack_delay_recv(conn, a, 5, XQC_FRAME_BIT_STREAM, 1000);
    xqc_test_ack_delay_recv(conn, a, 10, XQC_FRAME_BIT_ACK_MP, 4000);

    /* A sends its packet 3, a PING and an ACK_MP frame for 5 and 10 */
    sent = xqc_packet_out_get(sq);
    CU_ASSERT_PTR_NOT_NULL_FATAL(sent);
    len = xqc_test_ack_delay_write_ack_mp(
        conn, a, ranges, send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA],
        5000, sent, &largest_ack);
    CU_ASSERT_FATAL(len > 0);
    CU_ASSERT_EQUAL(largest_ack, 10);
    sent->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    sent->po_pkt.pkt_num = 3;
    sent->po_path_id = a->path_id;
    sent->po_frame_types = XQC_FRAME_BIT_PING | XQC_FRAME_BIT_ACK_MP;
    sent->po_largest_ack = largest_ack;
    sent->po_sent_time = 5000;
    xqc_send_queue_insert_unacked(
        sent, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
    pn_ctl->ctl_largest_sent[XQC_PNS_APP_DATA] = 3;

    /* the peer acknowledges A's packet 3 in an ACK_MP frame on path B */
    memset(&peer_ranges, 0, sizeof(peer_ranges));
    xqc_init_list_head(&peer_ranges.list_head);
    CU_ASSERT_EQUAL(xqc_recv_record_add(&peer_ranges, 3), XQC_PKTRANGE_OK);
    frame = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    CU_ASSERT_PTR_NOT_NULL_FATAL(frame);
    len = xqc_test_ack_delay_write_ack_mp(conn, a, &peer_ranges, 6000, 6000,
                                          frame, &largest_ack);
    xqc_recv_record_destroy(&peer_ranges);
    CU_ASSERT_FATAL(len > 0);
    memset(&pi, 0, sizeof(pi));
    pi.pos = frame->po_buf;
    pi.last = frame->po_buf + len;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pi_path_id = b->path_id;
    pi.pkt_recv_time = 6000;
    CU_ASSERT_EQUAL(xqc_process_ack_mp_frame(conn, &pi), XQC_OK);

    /* packet 7, sent before packet 10, arrives on A at 8000 us */
    xqc_test_ack_delay_recv(conn, a, 7, XQC_FRAME_BIT_PING, 8000);

    /* the ACK_MP frame of A at 10000 us acknowledges 7 after 2000 us */
    len = xqc_test_ack_delay_write_ack_mp(
        conn, a, ranges, send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA],
        10000, frame, &largest_ack);
    CU_ASSERT_FATAL(len > 0);
    memset(&pi, 0, sizeof(pi));
    pi.pos = frame->po_buf;
    pi.last = frame->po_buf + len;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    memset(&ack_info, 0, sizeof(ack_info));
    CU_ASSERT_EQUAL(xqc_parse_ack_mp_frame(&pi, conn, &path_id, &ack_info),
                    XQC_OK);
    CU_ASSERT_EQUAL(path_id, a->path_id);
    /* the first ACK Range starts at the Largest Acknowledged */
    CU_ASSERT_EQUAL(ack_info.n_ranges, 1);
    CU_ASSERT_EQUAL(ack_info.ranges[0].high, 7);
    CU_ASSERT_EQUAL(ack_info.ack_delay, 2000);

    xqc_packet_out_destroy(frame);
    xqc_engine_destroy(conn->engine);
}
