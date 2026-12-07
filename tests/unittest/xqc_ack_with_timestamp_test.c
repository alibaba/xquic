#include <CUnit/CUnit.h>
#include <string.h>
#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>
#include "xqc_cid_test.h"
#include "xqc_common_test.h"
#include "src/common/xqc_malloc.h"
#include "src/transport/xqc_recv_timestamps_info.h"
#include "src/transport/xqc_packet_parser.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_frame.h"

#define test_pkt_num 13

void
xqc_test_ack_with_timestamp_normal()
{
    xqc_packet_out_t* packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    path->path_pn_ctl = xqc_calloc(1, sizeof(xqc_pn_ctl_t));
    // path->path_send_ctl->ctl_largest_recv_time[pns]
    path->path_send_ctl = xqc_calloc(1, sizeof(xqc_send_ctl_t));
    path->path_send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA] = 15000;
    xqc_init_list_head(&path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA].list_head);
    packet_out->po_used_size = 0;
    xqc_recv_timestamps_info_t *recv_timestamp_info = xqc_recv_timestamps_info_create();
    xqc_packet_number_t pkt_num_test_list[test_pkt_num] = {1, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15};
    xqc_usec_t recv_time_test_list[test_pkt_num] = {1000, 3000, 4000, 5000, 6000, 7000, 9000, 10000, 11000, 12000, 13000, 14000, 15000};
    for (int i = 0; i < test_pkt_num; i++) {
        xqc_recv_timestamps_info_add_pkt(recv_timestamp_info, pkt_num_test_list[i], recv_time_test_list[i]);
        xqc_recv_record_add(&path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA], pkt_num_test_list[i]);
    }
    CU_ASSERT(conn != NULL);
    conn->conn_settings.extended_ack_features = 2;
    conn->conn_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_settings.receive_timestamps_exponent = 0;

    conn->remote_settings.extended_ack_features = 2;
    conn->remote_settings.max_receive_timestamps_per_ack = 30;
    conn->remote_settings.receive_timestamps_exponent = 0;
    conn->local_settings.extended_ack_features = 2;
    conn->local_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_create_time = 0;

    packet_out->po_largest_ack = 15;
    conn->conn_create_time = 0;
    
    path->recv_ts_info = recv_timestamp_info;
    conn->conn_initial_path = path;

    int ret = xqc_write_ack_ext_to_one_packet(conn, packet_out, XQC_PNS_APP_DATA, 1);
    CU_ASSERT(ret == XQC_OK);
    packet_out->po_used_size += ret;

    xqc_packet_in_t* packet_in = xqc_calloc(1, sizeof(xqc_packet_in_t));
    packet_in->buf = packet_out->po_buf;
    packet_in->pos = packet_out->po_buf;
    packet_in->last = packet_out->po_buf + packet_out->po_used_size;
    xqc_ack_timestamp_info_t ack_timestamp;
    ack_timestamp.report_num = 0;
    xqc_ack_info_t ack_info;
    ret = xqc_parse_ack_ext_frame(packet_in, conn, &ack_info, &ack_timestamp);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(ack_timestamp.report_num == test_pkt_num);
    for (int i = 0; i < ack_timestamp.report_num; i++) {
        // printf("pkt_num:%lu, recv_ts:%lu\n", ack_timestamp.pkt_nums[i], ack_timestamp.recv_ts[i]);
        CU_ASSERT(ack_timestamp.recv_ts[i]
                  == recv_time_test_list[test_pkt_num - 1 - i]);
    }
    xqc_engine_destroy(conn->engine);
    xqc_packet_out_destroy(packet_out);
    xqc_recv_record_destroy(
        &path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA]);
    xqc_recv_timestamps_info_destroy(recv_timestamp_info);
    xqc_free(packet_in);
    xqc_free(path->path_pn_ctl);
    xqc_free(path->path_send_ctl);
    xqc_free(path);
}

void
xqc_test_ack_with_timestamp_no_buf_space()
{
    xqc_packet_out_t* packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    path->path_pn_ctl = xqc_calloc(1, sizeof(xqc_pn_ctl_t));
    // path->path_send_ctl->ctl_largest_recv_time[pns]
    path->path_send_ctl = xqc_calloc(1, sizeof(xqc_send_ctl_t));
    path->path_send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA] = 15000;
    xqc_init_list_head(&path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA].list_head);
    packet_out->po_used_size = 0;
    xqc_recv_timestamps_info_t *recv_timestamp_info = xqc_recv_timestamps_info_create();
    xqc_packet_number_t pkt_num_test_list[test_pkt_num] = {1, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15};
    xqc_usec_t recv_time_test_list[test_pkt_num] = {1000, 3000, 4000, 5000, 6000, 7000, 9000, 10000, 11000, 12000, 13000, 14000, 15000};
    for (int i = 0; i < test_pkt_num; i++) {
        xqc_recv_timestamps_info_add_pkt(recv_timestamp_info, pkt_num_test_list[i], recv_time_test_list[i]);
        xqc_recv_record_add(&path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA], pkt_num_test_list[i]);
    }
    CU_ASSERT(conn != NULL);
    conn->conn_settings.extended_ack_features = 2;
    conn->conn_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_settings.receive_timestamps_exponent = 0;

    conn->remote_settings.extended_ack_features = 2;
    conn->remote_settings.max_receive_timestamps_per_ack = 30;
    conn->remote_settings.receive_timestamps_exponent = 0;
    conn->local_settings.extended_ack_features = 2;
    conn->local_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_create_time = 0;

    packet_out->po_largest_ack = 15;
    conn->conn_create_time = 0;
    
    path->recv_ts_info = recv_timestamp_info;
    conn->conn_initial_path = path;
    packet_out->po_used_size = 1400;

    ssize_t ret;
    int has_gap;
    xqc_packet_number_t largest_ack;
    xqc_usec_t now = xqc_monotonic_timestamp();

    xqc_pn_ctl_t *pn_ctl = xqc_get_pn_ctl(conn, path);

    ret = xqc_gen_ack_ext_frame(conn, packet_out, now, conn->local_settings.ack_delay_exponent,
                            &pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA], path->path_send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA],
                            &has_gap, &largest_ack, path->recv_ts_info);

    CU_ASSERT(ret == -XQC_ENOBUF);
    xqc_engine_destroy(conn->engine);
    xqc_packet_out_destroy(packet_out);
    xqc_recv_record_destroy(
        &path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA]);
    xqc_recv_timestamps_info_destroy(recv_timestamp_info);
    xqc_free(path->path_pn_ctl);
    xqc_free(path->path_send_ctl);
    xqc_free(path);
}


void
xqc_test_ack_with_timestamp_partial_writing()
{
    xqc_packet_out_t* packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    xqc_connection_t *conn = test_engine_connect();
    xqc_path_ctx_t *path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    path->path_pn_ctl = xqc_calloc(1, sizeof(xqc_pn_ctl_t));
    // path->path_send_ctl->ctl_largest_recv_time[pns]
    path->path_send_ctl = xqc_calloc(1, sizeof(xqc_send_ctl_t));
    path->path_send_ctl->ctl_largest_recv_time[XQC_PNS_APP_DATA] = 15000;
    xqc_init_list_head(&path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA].list_head);
    packet_out->po_used_size = 0;
    xqc_recv_timestamps_info_t *recv_timestamp_info = xqc_recv_timestamps_info_create();
    xqc_packet_number_t pkt_num_test_list[test_pkt_num] = {1, 3, 4, 5, 6, 7, 9, 10, 11, 12, 13, 14, 15};
    xqc_usec_t recv_time_test_list[test_pkt_num] = {1000, 3000, 4000, 5000, 6000, 7000, 9000, 10000, 11000, 12000, 13000, 14000, 15000};
    for (int i = 0; i < test_pkt_num; i++) {
        xqc_recv_timestamps_info_add_pkt(recv_timestamp_info, pkt_num_test_list[i], recv_time_test_list[i]);
        xqc_recv_record_add(&path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA], pkt_num_test_list[i]);
    }
    CU_ASSERT(conn != NULL);
    conn->conn_settings.extended_ack_features = 2;
    conn->conn_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_settings.receive_timestamps_exponent = 0;

    conn->remote_settings.extended_ack_features = 2;
    conn->remote_settings.max_receive_timestamps_per_ack = 30;
    conn->remote_settings.receive_timestamps_exponent = 0;
    conn->local_settings.extended_ack_features = 2;
    conn->local_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_create_time = 0;

    packet_out->po_largest_ack = 15;
    conn->conn_create_time = 0;
    
    path->recv_ts_info = recv_timestamp_info;
    conn->conn_initial_path = path;
    int used_size = 1398;
    packet_out->po_used_size = used_size;

    int ret;
    int has_gap;
    xqc_packet_number_t largest_ack;
    xqc_usec_t now = xqc_monotonic_timestamp();

    xqc_pn_ctl_t *pn_ctl = xqc_get_pn_ctl(conn, path);

    ret = xqc_write_ack_ext_to_one_packet(conn, packet_out, XQC_PNS_APP_DATA, 1);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(recv_timestamp_info->nobuf_for_ts_in_last_ext_ack == 1);
    packet_out->po_used_size += ret;

    xqc_packet_in_t* packet_in = xqc_calloc(1, sizeof(xqc_packet_in_t));
    packet_in->buf = packet_out->po_buf;
    packet_in->pos = packet_out->po_buf + used_size;
    packet_in->last = packet_out->po_buf + packet_out->po_used_size;
    xqc_ack_timestamp_info_t ack_timestamp;
    ack_timestamp.report_num = 0;
    xqc_ack_info_t ack_info;
    ret = xqc_parse_ack_ext_frame(packet_in, conn, &ack_info, &ack_timestamp);
    CU_ASSERT(ack_info.n_ranges == 3);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(ack_timestamp.report_num == 0);
    xqc_engine_destroy(conn->engine);
    xqc_packet_out_destroy(packet_out);
    xqc_recv_record_destroy(
        &path->path_pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA]);
    xqc_recv_timestamps_info_destroy(recv_timestamp_info);
    xqc_free(packet_in);
    xqc_free(path->path_pn_ctl);
    xqc_free(path->path_send_ctl);
    xqc_free(path);
}

#define XQC_TEST_ACK_EXT_TS_CANARY 0x5A5A5A5A5A5A5A5AULL

typedef struct {
    uint64_t                 canary_before;
    xqc_ack_timestamp_info_t info;
    uint64_t                 canary_after;
} xqc_test_guarded_ts_info_t;

/*
 * Build an ACK_EXTENDED frame with receive timestamps for parser tests:
 * largest_acked=1000, ack_delay=0, one ACK range of 101 packets, feature
 * bit 1 set, then range_count timestamp ranges of the given lengths with
 * gap 0 and per-packet delta 1. Returns the frame length, or 0 if the
 * buffer is too small.
 */
static size_t
xqc_test_build_ack_ext_ts_frame(unsigned char *buf, size_t buf_size,
                                uint64_t        range_count,
                                const uint64_t *range_lengths)
{
    size_t need = 10 + range_count * 2;
    for (uint64_t i = 0; i < range_count; i++) {
        need += range_lengths[i];
    }
    if (buf_size < need) {
        return 0;
    }

    size_t pos = 0;
    buf[pos++] = 0x40; /* ACK_EXTENDED type 0xB1, 2-byte varint */
    buf[pos++] = 0xB1;
    buf[pos++] = 0x43; /* largest_acked = 1000, 2-byte varint */
    buf[pos++] = 0xE8;
    buf[pos++] = 0x00; /* ack_delay = 0 */
    buf[pos++] = 0x00; /* ack range count = 0 */
    buf[pos++] = 0x40; /* first_ack_range = 100, 2-byte varint */
    buf[pos++] = 0x64;
    buf[pos++] = 0x02; /* feature bit 1: receive timestamps */
    buf[pos++] = (unsigned char)range_count;
    for (uint64_t i = 0; i < range_count; i++) {
        buf[pos++] = 0x00; /* timestamp range gap = 0 */
        buf[pos++] = (unsigned char)range_lengths[i];
        for (uint64_t j = 0; j < range_lengths[i]; j++) {
            buf[pos++] = 0x01; /* timestamp delta = 1 */
        }
    }
    return pos;
}

static xqc_int_t
xqc_test_parse_ack_ext_ts(xqc_connection_t *conn, unsigned char *buf,
                          size_t len, xqc_ack_timestamp_info_t *info)
{
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.buf = buf;
    packet_in.pos = buf;
    packet_in.last = buf + len;
    xqc_ack_info_t ack_info;
    return xqc_parse_ack_ext_frame(&packet_in, conn, &ack_info, info);
}

void
xqc_test_ack_with_timestamp_capacity_guard()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) {
        return;
    }

    conn->local_settings.extended_ack_features = 2;
    /* bypass the settings clamp to exercise the parser capacity guard */
    conn->local_settings.max_receive_timestamps_per_ack = 64;
    conn->local_settings.receive_timestamps_exponent = 0;
    conn->conn_create_time = 0;

    unsigned char buf[256];
    uint64_t      range_lengths[2] = {63, 63};
    size_t        len
        = xqc_test_build_ack_ext_ts_frame(buf, sizeof(buf), 2, range_lengths);
    CU_ASSERT(len > 0);

    xqc_test_guarded_ts_info_t guarded;
    guarded.canary_before = XQC_TEST_ACK_EXT_TS_CANARY;
    guarded.canary_after = XQC_TEST_ACK_EXT_TS_CANARY;
    memset(&guarded.info, 0, sizeof(guarded.info));

    xqc_int_t ret = xqc_test_parse_ack_ext_ts(conn, buf, len, &guarded.info);
    CU_ASSERT(ret == -XQC_EACK_EXT_ABN_VAL);
    /* the 65th entry must be rejected before any write */
    CU_ASSERT(guarded.info.report_num == XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH);
    CU_ASSERT(guarded.canary_before == XQC_TEST_ACK_EXT_TS_CANARY);
    CU_ASSERT(guarded.canary_after == XQC_TEST_ACK_EXT_TS_CANARY);
    /* without the guard, pkt_nums[64] would overlap recv_ts[0] */
    CU_ASSERT(guarded.info.recv_ts[0] == 1);
    CU_ASSERT(guarded.info.pkt_nums[0] == 1000);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_ack_with_timestamp_capacity_boundary()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) {
        return;
    }

    conn->local_settings.extended_ack_features = 2;
    conn->local_settings.receive_timestamps_exponent = 0;
    conn->conn_create_time = 0;

    unsigned char              buf[256];
    uint64_t                   range_lengths[2];
    size_t                     len;
    xqc_int_t                  ret;
    xqc_test_guarded_ts_info_t guarded;

    /* exactly 64 entries fill the arrays without overflow */
    conn->local_settings.max_receive_timestamps_per_ack = 64;
    range_lengths[0] = 63;
    range_lengths[1] = 1;
    len = xqc_test_build_ack_ext_ts_frame(buf, sizeof(buf), 2, range_lengths);
    CU_ASSERT(len > 0);
    guarded.canary_before = XQC_TEST_ACK_EXT_TS_CANARY;
    guarded.canary_after = XQC_TEST_ACK_EXT_TS_CANARY;
    memset(&guarded.info, 0, sizeof(guarded.info));
    ret = xqc_test_parse_ack_ext_ts(conn, buf, len, &guarded.info);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(guarded.info.report_num == XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH);
    CU_ASSERT(guarded.canary_before == XQC_TEST_ACK_EXT_TS_CANARY);
    CU_ASSERT(guarded.canary_after == XQC_TEST_ACK_EXT_TS_CANARY);
    CU_ASSERT(guarded.info.pkt_nums[0] == 1000);
    /*
     * Gap 0: the second range starts two below 938, the smallest packet
     * number of the first (draft-smith-quic-receive-ts-01 Section 5.1)
     */
    CU_ASSERT(guarded.info.pkt_nums[63] == 936);

    /* 63 entries with the maximum legal setting */
    conn->local_settings.max_receive_timestamps_per_ack = 63;
    range_lengths[0] = 62;
    range_lengths[1] = 1;
    len = xqc_test_build_ack_ext_ts_frame(buf, sizeof(buf), 2, range_lengths);
    CU_ASSERT(len > 0);
    guarded.canary_before = XQC_TEST_ACK_EXT_TS_CANARY;
    guarded.canary_after = XQC_TEST_ACK_EXT_TS_CANARY;
    memset(&guarded.info, 0, sizeof(guarded.info));
    ret = xqc_test_parse_ack_ext_ts(conn, buf, len, &guarded.info);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(guarded.info.report_num == 63);
    CU_ASSERT(guarded.canary_before == XQC_TEST_ACK_EXT_TS_CANARY);
    CU_ASSERT(guarded.canary_after == XQC_TEST_ACK_EXT_TS_CANARY);
    CU_ASSERT(guarded.info.pkt_nums[62] == 937);

    /* 64 entries exceed the maximum legal setting */
    range_lengths[0] = 63;
    range_lengths[1] = 1;
    len = xqc_test_build_ack_ext_ts_frame(buf, sizeof(buf), 2, range_lengths);
    CU_ASSERT(len > 0);
    guarded.canary_before = XQC_TEST_ACK_EXT_TS_CANARY;
    guarded.canary_after = XQC_TEST_ACK_EXT_TS_CANARY;
    memset(&guarded.info, 0, sizeof(guarded.info));
    ret = xqc_test_parse_ack_ext_ts(conn, buf, len, &guarded.info);
    CU_ASSERT(ret == -XQC_EACK_EXT_ABN_VAL);
    CU_ASSERT(guarded.info.report_num == 64);
    CU_ASSERT(guarded.canary_before == XQC_TEST_ACK_EXT_TS_CANARY);
    CU_ASSERT(guarded.canary_after == XQC_TEST_ACK_EXT_TS_CANARY);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_ack_with_timestamp_settings_clamp()
{
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT(engine != NULL);
    if (engine == NULL) {
        return;
    }

    xqc_conn_settings_t   conn_settings;
    xqc_conn_ssl_config_t conn_ssl_config;
    memset(&conn_ssl_config, 0, sizeof(conn_ssl_config));

    /* an oversized setting is clamped for enforcement and advertisement */
    memset(&conn_settings, 0, sizeof(conn_settings));
    conn_settings.proto_version = XQC_VERSION_V1;
    conn_settings.extended_ack_features = 2;
    conn_settings.max_receive_timestamps_per_ack = 64;
    const xqc_cid_t *cid
        = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT(cid != NULL);
    xqc_connection_t *conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT(conn != NULL);
    if (conn != NULL) {
        CU_ASSERT(conn->local_settings.max_receive_timestamps_per_ack
                  == XQC_MAX_RECEIVE_TIMESTAMPS_PER_ACK);
        xqc_transport_params_t params;
        memset(&params, 0, sizeof(params));
        xqc_int_t ret = xqc_conn_get_local_transport_params(conn, &params);
        CU_ASSERT(ret == XQC_OK);
        CU_ASSERT(params.max_receive_timestamps_per_ack
                  == XQC_MAX_RECEIVE_TIMESTAMPS_PER_ACK);
    }

    /* a legal setting passes through unchanged */
    memset(&conn_settings, 0, sizeof(conn_settings));
    conn_settings.proto_version = XQC_VERSION_V1;
    conn_settings.extended_ack_features = 2;
    conn_settings.max_receive_timestamps_per_ack = 30;
    cid = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                      NULL, 0, "transport", NULL);
    CU_ASSERT(cid != NULL);
    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    CU_ASSERT(conn != NULL);
    if (conn != NULL) {
        CU_ASSERT(conn->local_settings.max_receive_timestamps_per_ack == 30);
    }

    xqc_engine_destroy(engine);
}

/*
 * More packets than the 64 slots of the timestamp ring arrive before an
 * ACK_EXTENDED frame is sent, as happens when they elicit no ACK: the
 * frame still carries the receive timestamps of the newest packets, in
 * descending packet number order.
 */
static void
xqc_test_ack_with_timestamp_ring_full(uint64_t npkts)
{
    const uint64_t    max_ts = 30;
    xqc_packet_out_t *packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_recv_record_t record;
    memset(&record, 0, sizeof(record));
    xqc_init_list_head(&record.list_head);
    xqc_recv_timestamps_info_t *ts_info = xqc_recv_timestamps_info_create();
    for (uint64_t pn = 1; pn <= npkts; pn++) {
        xqc_recv_timestamps_info_add_pkt(ts_info, pn, 1000 * pn);
        xqc_recv_record_add(&record, pn);
    }
    CU_ASSERT(xqc_recv_timestamps_info_length(ts_info)
              == XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH - 1);

    conn->conn_settings.extended_ack_features = 2;
    conn->conn_settings.max_receive_timestamps_per_ack = max_ts;
    conn->conn_settings.receive_timestamps_exponent = 0;
    conn->local_settings.extended_ack_features = 2;
    conn->local_settings.max_receive_timestamps_per_ack = max_ts;
    conn->local_settings.receive_timestamps_exponent = 0;
    conn->conn_create_time = 0;

    int                 has_gap;
    xqc_packet_number_t largest_ack;
    packet_out->po_used_size = 0;
    ssize_t len
        = xqc_gen_ack_ext_frame(conn, packet_out, 1000 * npkts, 0, &record,
                                1000 * npkts, &has_gap, &largest_ack, ts_info);
    CU_ASSERT(len > 0);
    if (len > 0) {
        xqc_packet_in_t packet_in;
        memset(&packet_in, 0, sizeof(packet_in));
        packet_in.buf = packet_out->po_buf;
        packet_in.pos = packet_out->po_buf;
        packet_in.last = packet_out->po_buf + len;
        packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
        xqc_ack_info_t           ack_info;
        xqc_ack_timestamp_info_t ack_ts;
        ack_ts.report_num = 0;
        CU_ASSERT(xqc_parse_ack_ext_frame(&packet_in, conn, &ack_info, &ack_ts)
                  == XQC_OK);
        CU_ASSERT(ack_ts.report_num == max_ts);
        for (uint64_t i = 0; i < ack_ts.report_num && i < max_ts; i++) {
            CU_ASSERT(ack_ts.pkt_nums[i] == npkts - i);
            CU_ASSERT(ack_ts.recv_ts[i] == 1000 * (npkts - i));
        }
    }

    xqc_engine_destroy(conn->engine);
    xqc_packet_out_destroy(packet_out);
    xqc_recv_record_destroy(&record);
    xqc_recv_timestamps_info_destroy(ts_info);
}

/*
 * draft-smith-quic-receive-ts-01 Section 5.1: the Gap of a later Timestamp
 * Range counts from the packet number two lower than the smallest one of
 * the previous range, and Timestamp Deltas are microseconds shifted by the
 * receive_timestamps_exponent. Packets 10 and 9 (received at 10 ms and
 * 9 ms) and packet 5 (at 5 ms) form two ranges, and the second one has
 * Gap 2.
 */
static void
xqc_test_ack_with_timestamp_draft_encoding()
{
    const unsigned char frame[] = {
        0x40, 0xb1,             /* ACK_EXTENDED */
        0x0a, 0x00, 0x01, 0x01, /* Largest 10, Delay 0, 1 more range, 10..9 */
        0x02, 0x00,             /* Gap 2, 5..5 */
        0x02,                   /* Extended Ack Features: timestamps */
        0x02,                   /* Timestamp Range Count */
        0x00, 0x02,             /* Gap 0 (10), 2 deltas */
        0x67, 0x10,             /* 10000 us after the basis */
        0x43, 0xe8,             /* 1000 us before packet 10 */
        0x02, 0x01,             /* Gap 2: 9 - 2 - 2 = 5, 1 delta */
        0x4f, 0xa0,             /* 4000 us before packet 9 */
    };
    const xqc_packet_number_t pkt_nums[] = {5, 9, 10};
    const xqc_usec_t          recv_times[] = {5000, 9000, 10000};

    xqc_packet_out_t *packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_recv_record_t record;
    memset(&record, 0, sizeof(record));
    xqc_init_list_head(&record.list_head);
    xqc_recv_timestamps_info_t *ts_info = xqc_recv_timestamps_info_create();
    for (int i = 0; i < 3; i++) {
        xqc_recv_record_add(&record, pkt_nums[i]);
        xqc_recv_timestamps_info_add_pkt(ts_info, pkt_nums[i], recv_times[i]);
    }
    conn->conn_settings.extended_ack_features = 2;
    conn->conn_settings.max_receive_timestamps_per_ack = 30;
    conn->conn_settings.receive_timestamps_exponent = 0;
    conn->local_settings.extended_ack_features = 2;
    conn->local_settings.max_receive_timestamps_per_ack = 30;
    conn->local_settings.receive_timestamps_exponent = 0;
    conn->conn_create_time = 0;

    /* the frame xquic writes */
    int                 has_gap;
    xqc_packet_number_t largest_ack;
    packet_out->po_used_size = 0;
    ssize_t len = xqc_gen_ack_ext_frame(conn, packet_out, 10000, 0, &record,
                                        10000, &has_gap, &largest_ack, ts_info);
    CU_ASSERT(len == sizeof(frame));
    CU_ASSERT(len == sizeof(frame)
              && memcmp(packet_out->po_buf, frame, sizeof(frame)) == 0);

    /* the frame xquic reads */
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.buf = (unsigned char *)frame;
    packet_in.pos = (unsigned char *)frame;
    packet_in.last = (unsigned char *)frame + sizeof(frame);
    packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    xqc_ack_info_t           ack_info;
    xqc_ack_timestamp_info_t ack_ts;
    ack_ts.report_num = 0;
    CU_ASSERT(xqc_parse_ack_ext_frame(&packet_in, conn, &ack_info, &ack_ts)
              == XQC_OK);
    CU_ASSERT(ack_ts.report_num == 3);
    for (int i = 0; i < 3 && i < ack_ts.report_num; i++) {
        CU_ASSERT(ack_ts.pkt_nums[i] == pkt_nums[2 - i]);
        CU_ASSERT(ack_ts.recv_ts[i] == recv_times[2 - i]);
    }

    xqc_engine_destroy(conn->engine);
    xqc_packet_out_destroy(packet_out);
    xqc_recv_record_destroy(&record);
    xqc_recv_timestamps_info_destroy(ts_info);
}

/*
 * xquic versions before this change counted the Gap of a later range from
 * the smallest packet number of the previous range and wrote milliseconds.
 * Read as the draft defines them, the ranges of such a frame for packets 3,
 * 2 and 0 reach below packet number 0: the frame is read up to its end and
 * reports no timestamp, and the connection stays open. Its 3 Timestamp
 * Deltas still count against max_receive_timestamps_per_ack.
 */
static void
xqc_test_ack_with_timestamp_below_zero()
{
    const unsigned char frame[] = {
        0x40, 0xb1,             /* ACK_EXTENDED */
        0x03, 0x00, 0x01, 0x01, /* Largest 3, Delay 0, 1 more range, 3..2 */
        0x00, 0x00,             /* Gap 0, 0..0 */
        0x02,                   /* Extended Ack Features: timestamps */
        0x02,                   /* Timestamp Range Count */
        0x00, 0x02,             /* Gap 0 (3), 2 deltas */
        0x03, 0x01,             /* 3 ms after the basis, 1 ms before packet 3 */
        0x02, 0x01,             /* Gap 2 from packet 2, 1 delta */
        0x01,                   /* 1 ms before packet 2 */
        0x01,                   /* PING, the next frame */
    };
    /* a limit of 3 Timestamp Deltas, and one of 2 that the frame exceeds */
    const uint64_t  limits[] = {3, 2};
    const xqc_int_t results[] = {XQC_OK, -XQC_EACK_EXT_ABN_VAL};

    for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); i++) {
        xqc_connection_t *conn = test_engine_connect();
        CU_ASSERT_FATAL(conn != NULL);
        conn->local_settings.extended_ack_features = 2;
        conn->local_settings.max_receive_timestamps_per_ack = limits[i];
        conn->local_settings.receive_timestamps_exponent = 0;

        xqc_packet_in_t packet_in;
        memset(&packet_in, 0, sizeof(packet_in));
        packet_in.buf = (unsigned char *)frame;
        packet_in.pos = (unsigned char *)frame;
        packet_in.last = (unsigned char *)frame + sizeof(frame);
        packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
        xqc_ack_info_t           ack_info;
        xqc_ack_timestamp_info_t ack_ts;
        ack_ts.report_num = 0;
        CU_ASSERT(xqc_parse_ack_ext_frame(&packet_in, conn, &ack_info, &ack_ts)
                  == results[i]);
        if (results[i] == XQC_OK) {
            CU_ASSERT(ack_info.n_ranges == 2);
            CU_ASSERT(ack_ts.report_num == 0);
            CU_ASSERT(packet_in.pos == frame + sizeof(frame) - 1);
            CU_ASSERT(conn->conn_err == 0);
        }

        xqc_engine_destroy(conn->engine);
    }
}

void
xqc_test_ack_with_timestamp()
{
    xqc_test_ack_with_timestamp_normal();
    xqc_test_ack_with_timestamp_no_buf_space();
    xqc_test_ack_with_timestamp_partial_writing();
    xqc_test_ack_with_timestamp_capacity_guard();
    xqc_test_ack_with_timestamp_capacity_boundary();
    xqc_test_ack_with_timestamp_settings_clamp();
    /* the ring just full, wrapped once, and wrapped many times over */
    xqc_test_ack_with_timestamp_ring_full(XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH);
    xqc_test_ack_with_timestamp_ring_full(70);
    xqc_test_ack_with_timestamp_ring_full(2000);
    xqc_test_ack_with_timestamp_draft_encoding();
    xqc_test_ack_with_timestamp_below_zero();
}

/*
 * ACK_EXTENDED frames (draft-smith-quic-receive-ts-01 Section 5) that
 * acknowledge packets 3 to 5: type, Largest Acknowledged 5, ACK Delay 0,
 * no ACK Range, First ACK Range 2, then Extended Ack Features and the
 * fields its bits announce.
 */

/* features 2: Receive Timestamps, one range of one timestamp */
static const unsigned char xqc_test_ack_ext_ts[] = {
    0x40, 0xb1, 0x05, 0x00, 0x00, 0x02, 0x02, 0x01, 0x00, 0x01, 0x0a,
};

/* features 3: ECN Counts 1, 0, 0, then the Receive Timestamps */
static const unsigned char xqc_test_ack_ext_ecn_ts[] = {
    0x40, 0xb1, 0x05, 0x00, 0x00, 0x02, 0x03,
    0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x0a,
};

/* features 0: the fields of an ACK frame only */
static const unsigned char xqc_test_ack_ext_none[] = {
    0x40, 0xb1, 0x05, 0x00, 0x00, 0x02, 0x00,
};

/* features 4: a bit that no feature is defined for */
static const unsigned char xqc_test_ack_ext_unknown[] = {
    0x40, 0xb1, 0x05, 0x00, 0x00, 0x02, 0x04,
};

static xqc_connection_t *
xqc_test_ack_ext_conn(uint64_t advertised)
{
    xqc_connection_t *conn = test_engine_connect();

    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    /* the features this endpoint sent in extended_ack_features */
    conn->local_settings.extended_ack_features = advertised;
    conn->local_settings.max_receive_timestamps_per_ack = 30;
    conn->local_settings.receive_timestamps_exponent = 0;
    return conn;
}

static xqc_int_t
xqc_test_ack_ext_parse(xqc_connection_t *conn, const unsigned char *frame,
                       size_t len, xqc_ack_timestamp_info_t *ts)
{
    unsigned char   buf[32];
    xqc_packet_in_t pi;
    xqc_ack_info_t  ack_info;
    xqc_int_t       ret;

    CU_ASSERT_FATAL(len <= sizeof(buf));
    memcpy(buf, frame, len);
    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.buf = buf;
    pi.pos = buf;
    pi.last = buf + len;
    memset(&ack_info, 0, sizeof(ack_info));
    ts->report_num = 0;

    ret = xqc_parse_ack_ext_frame(&pi, conn, &ack_info, ts);
    if (ret == XQC_OK) {
        CU_ASSERT_PTR_EQUAL(pi.pos, buf + len);
        CU_ASSERT_EQUAL(ack_info.n_ranges, 1);
        CU_ASSERT_EQUAL(ack_info.ranges[0].high, 5);
        CU_ASSERT_EQUAL(ack_info.ranges[0].low, 3);
    }
    return ret;
}

/*
 * draft-smith-quic-receive-ts-01 Section 6: an endpoint accepts the
 * ACK_EXTENDED features it included in its extended_ack_features
 * transport parameter, and a frame that announces no feature.
 */
void
xqc_test_ack_ext_advertised_features(void)
{
    xqc_connection_t        *conn;
    xqc_ack_timestamp_info_t ts;

    /* Receive Timestamps, advertised */
    conn = xqc_test_ack_ext_conn(XQC_ACK_EXT_FEATURE_BIT_RECV_TS);
    CU_ASSERT_EQUAL(xqc_test_ack_ext_parse(conn, xqc_test_ack_ext_ts,
                                           sizeof(xqc_test_ack_ext_ts), &ts),
                    XQC_OK);
    CU_ASSERT_EQUAL(ts.report_num, 1);
    CU_ASSERT_EQUAL(ts.pkt_nums[0], 5);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    /* no feature, with Receive Timestamps advertised */
    CU_ASSERT_EQUAL(xqc_test_ack_ext_parse(conn, xqc_test_ack_ext_none,
                                           sizeof(xqc_test_ack_ext_none), &ts),
                    XQC_OK);
    CU_ASSERT_EQUAL(ts.report_num, 0);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    xqc_engine_destroy(conn->engine);

    /* no feature, with nothing advertised */
    conn = xqc_test_ack_ext_conn(0);
    CU_ASSERT_EQUAL(xqc_test_ack_ext_parse(conn, xqc_test_ack_ext_none,
                                           sizeof(xqc_test_ack_ext_none), &ts),
                    XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    xqc_engine_destroy(conn->engine);
}

/*
 * draft-smith-quic-receive-ts-01 Section 6: "An endpoint receiving an
 * ACK_EXTENDED frame with features it did not include in the transport
 * parameter should terminate the connection with a PROTOCOL_VIOLATION
 * violation error." The fields of such a feature are not parsed.
 */
void
xqc_test_ack_ext_unadvertised_features(void)
{
    static const struct {
        uint64_t             advertised;
        const unsigned char *frame;
        size_t               len;
    } cases[] = {
        /* ECN Counts, not advertised */
        {XQC_ACK_EXT_FEATURE_BIT_RECV_TS, xqc_test_ack_ext_ecn_ts,
         sizeof(xqc_test_ack_ext_ecn_ts)},
        /* Receive Timestamps, with no feature advertised */
        {0, xqc_test_ack_ext_ts, sizeof(xqc_test_ack_ext_ts)},
        /* a bit that no feature is defined for */
        {XQC_ACK_EXT_FEATURE_BIT_RECV_TS, xqc_test_ack_ext_unknown,
         sizeof(xqc_test_ack_ext_unknown)},
    };
    xqc_connection_t        *conn;
    xqc_ack_timestamp_info_t ts;
    xqc_packet_in_t          pi;
    unsigned char            buf[32];
    size_t                   i, len;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        conn = xqc_test_ack_ext_conn(cases[i].advertised);
        CU_ASSERT_EQUAL(
            xqc_test_ack_ext_parse(conn, cases[i].frame, cases[i].len, &ts),
            -XQC_EPROTO);
        CU_ASSERT_EQUAL(ts.report_num, 0);
        CU_ASSERT_EQUAL(conn->conn_err, TRA_PROTOCOL_VIOLATION);
        CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_ERROR);
        xqc_engine_destroy(conn->engine);
    }

    /* in a 1-RTT packet, followed by a PING */
    conn = xqc_test_ack_ext_conn(XQC_ACK_EXT_FEATURE_BIT_RECV_TS);
    len = sizeof(xqc_test_ack_ext_ecn_ts);
    memcpy(buf, xqc_test_ack_ext_ecn_ts, len);
    buf[len++] = 0x01;
    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.buf = buf;
    pi.pos = buf;
    pi.last = buf + len;

    CU_ASSERT_EQUAL(xqc_process_frames(conn, &pi), -XQC_EPROTO);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_PROTOCOL_VIOLATION);
    CU_ASSERT(conn->conn_flag & XQC_CONN_FLAG_ERROR);
    xqc_engine_destroy(conn->engine);
}
