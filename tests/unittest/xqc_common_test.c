/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <arpa/inet.h>

#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>
#include "src/common/xqc_memory_pool.h"
#include "xqc_common_test.h"
#include "src/common/xqc_object_manager.h"
#include "src/common/xqc_rbtree.h"
#include "src/common/xqc_fifo.h"
#include "src/common/xqc_log_event_callback.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_send_queue.h"
#include "src/congestion_control/xqc_bbr_common.h"
#include "src/congestion_control/xqc_sample.h"
#include "xqc_test_clock.h"

typedef struct person_s {
    int age;
    char name[20];
    xqc_queue_t queue;
} person_t;

typedef struct xqc_item_s {
    xqc_object_id_t object_id;
    xqc_list_head_t list;
    int data;
} xqc_item_t;

typedef struct xqc_test_log_capture_s {
    unsigned char   buf[XQC_MAX_LOG_LEN];
    size_t          size;
    unsigned        writes;
} xqc_test_log_capture_t;

static void
xqc_test_qlog_write(qlog_event_importance_t imp, const void *buf, size_t size,
    void *user_data)
{
    xqc_test_log_capture_t  *capture = user_data;
    size_t                   copy_size;

    (void) imp;
    copy_size = xqc_min(size, sizeof(capture->buf) - 1);
    memcpy(capture->buf, buf, copy_size);
    capture->buf[copy_size] = '\0';
    capture->size = copy_size;
    capture->writes++;
}

/*
 * A congestion controller for the REC_METRICS_UPDATED event, whose 64-bit
 * values do not fit in 32 bits, so that a 32-bit conversion shows.
 */
static uint64_t
xqc_test_metrics_cwnd(void *cong)
{
    return 0x100000001ULL;
}

static void
xqc_test_metrics_init_bbr(void *cong, xqc_sample_t *sampler,
    xqc_cc_params_t cc_params)
{
}

static uint32_t
xqc_test_metrics_pacing_rate(void *cong)
{
    return 3000000;
}

static uint32_t
xqc_test_metrics_bandwidth(void *cong)
{
    return 2000000;
}

static uint8_t
xqc_test_metrics_mode(void *cong)
{
    return 2;
}

static uint64_t
xqc_test_metrics_min_rtt(void *cong)
{
    return 0x100000006ULL;
}

static void
xqc_test_metrics_updated_log(const xqc_cong_ctrl_callback_t *cc,
    const char *expected)
{
    xqc_test_log_capture_t  capture = {0};
    xqc_log_callbacks_t     callbacks = {0};
    xqc_log_t               log = {0};
    xqc_send_ctl_t          send_ctl = {0};

    callbacks.xqc_qlog_event_write = xqc_test_qlog_write;
    log.log_event = 1;
    log.qlog_importance = EVENT_IMPORTANCE_EXTRA;
    log.log_callbacks = &callbacks;
    log.user_data = &capture;

    send_ctl.ctl_cong_callback = cc;
    send_ctl.ctl_bytes_in_flight = 1200;
    send_ctl.ctl_app_limited = 0x100000002ULL;
    send_ctl.ctl_srtt = 0x100000003ULL;
    send_ctl.ctl_latest_rtt = 0x100000004ULL;
    send_ctl.ctl_rttvar = 0x100000005ULL;
    send_ctl.ctl_pto_count = 7;
    send_ctl.ctl_send_count = 8;
    send_ctl.ctl_lost_count = 9;
    send_ctl.ctl_tlp_count = 10;
    send_ctl.ctl_recv_count = 11;

    xqc_log_REC_METRICS_UPDATED_callback(&log, "xqc_test", &send_ctl);

    CU_ASSERT(capture.size > 0);
    CU_ASSERT_STRING_EQUAL(capture.buf, expected);
}

void
xqc_test_metrics_updated_log_bbr(void)
{
    xqc_bbr_info_interface_t  info = {0};
    xqc_cong_ctrl_callback_t  cc = {0};

    info.mode = xqc_test_metrics_mode;
    info.min_rtt = xqc_test_metrics_min_rtt;
    cc.xqc_cong_ctl_get_cwnd = xqc_test_metrics_cwnd;
    cc.xqc_cong_ctl_init_bbr = xqc_test_metrics_init_bbr;
    cc.xqc_cong_ctl_get_pacing_rate = xqc_test_metrics_pacing_rate;
    cc.xqc_cong_ctl_get_bandwidth_estimate = xqc_test_metrics_bandwidth;
    cc.xqc_cong_ctl_info_cb = &info;

    xqc_test_metrics_updated_log(&cc,
        "|xqc_test|cwnd:4294967297|inflight:1200|mode:2|applimit:4294967298|"
        "pacing_rate:3000000|bw:2000000|srtt:4294967299|"
        "latest_rtt:4294967300|ctl_rttvar:4294967301|pto_count:7|"
        "min_rtt:4294967302|send:8|lost:9|tlp:10|recv:11|");
}

void
xqc_test_metrics_updated_log_no_bbr(void)
{
    xqc_cong_ctrl_callback_t  cc = {0};

    cc.xqc_cong_ctl_get_cwnd = xqc_test_metrics_cwnd;

    xqc_test_metrics_updated_log(&cc,
        "|xqc_test|cwnd:4294967297|inflight:1200|applimit:4294967298|"
        "srtt:4294967299|latest_rtt:4294967300|pto_count:7|send:8|lost:9|"
        "tlp:10|recv:11|");
}

static void
xqc_test_connection_closed_log(xqc_connection_t *conn, const char *expected)
{
    xqc_test_log_capture_t  capture = {0};
    xqc_log_callbacks_t     callbacks = {0};
    xqc_log_t               log = {0};

    callbacks.xqc_qlog_event_write = xqc_test_qlog_write;
    log.log_event = 1;
    log.qlog_importance = EVENT_IMPORTANCE_BASE;
    log.log_callbacks = &callbacks;
    log.user_data = &capture;

    xqc_log_CON_CONNECTION_CLOSED_callback(&log, "xqc_test", conn);

    CU_ASSERT(capture.size > 0);
    CU_ASSERT_STRING_EQUAL(capture.buf, expected);
}

void
xqc_test_connection_closed_log_no_error(void)
{
    xqc_connection_t  conn = {0};

    conn.MTU_updated_count = 0xffffffffu;
    conn.packet_dropped_count = 0xffffffffffffffffULL;

    xqc_test_connection_closed_log(
        &conn,
        "|xqc_test|err_code:0|mtu_updatad_count:4294967295|"
        "pkt_dropped:18446744073709551615|");
}

void
xqc_test_connection_closed_log_with_error(void)
{
    xqc_connection_t  conn = {0};
    xqc_path_ctx_t     path = {0};
    xqc_send_ctl_t     send_ctl = {0};

    xqc_init_list_head(&conn.conn_paths_list);
    path.path_id = 7;
    path.path_send_ctl = &send_ctl;
    xqc_list_add_tail(&path.path_list, &conn.conn_paths_list);

    conn.conn_err = 0x100000002ULL;
    conn.MTU_updated_count = 0xffffffffu;
    conn.packet_dropped_count = 0x100000004ULL;

    xqc_test_connection_closed_log(
        &conn,
        "|xqc_test|err_code:4294967298|mtu_updatad_count:4294967295|"
        "pkt_dropped:4294967300|recent_congestion:<path:7, (0,0,0)>|");
}

/*
 * Fill the stack below the caller with non-zero bytes, so that a function
 * called next finds them, not a zero left there by chance, if it reads a
 * buffer past what it wrote or a variable it never set.
 */
void
xqc_test_dirty_stack(void)
{
    volatile unsigned char  stack[XQC_MAX_LOG_LEN * 4];
    size_t                  i;

    for (i = 0; i < sizeof(stack); i++) {
        stack[i] = 'X';
    }
}

static void
xqc_test_alpn_information_log(xqc_test_log_capture_t *capture,
    const unsigned char *client_alpn, unsigned int client_alpn_len)
{
    static const unsigned char  server_alpn[] = "\x09" "transport" "\x02" "h3";

    xqc_log_callbacks_t  callbacks = {0};
    xqc_log_t            log = {0};

    callbacks.xqc_qlog_event_write = xqc_test_qlog_write;
    log.log_event = 1;
    log.qlog_importance = EVENT_IMPORTANCE_CORE;
    log.log_callbacks = &callbacks;
    log.user_data = capture;

    xqc_test_dirty_stack();
    xqc_log_TRA_ALPN_INFORMATION_callback(&log, "xqc_test", server_alpn,
                                          sizeof(server_alpn) - 1,
                                          client_alpn, client_alpn_len,
                                          "h3", 2);
}

void
xqc_test_alpn_information_log_negotiated(void)
{
    static const unsigned char  client_alpn[] = "\x02" "h3" "\x05" "h3-29";

    xqc_test_log_capture_t  capture = {0};

    xqc_test_alpn_information_log(&capture, client_alpn,
                                  sizeof(client_alpn) - 1);

    CU_ASSERT_STRING_EQUAL(capture.buf,
                           "|xqc_test|client_alpn:h3 h3-29 "
                           "|server_alpn:transport h3 |selected_alpn:h3|");
}

void
xqc_test_alpn_information_log_truncated(void)
{
    static const char  prefix[] = "|xqc_test|client_alpn:";

    unsigned char           client_alpn[9 * 256];
    xqc_test_log_capture_t  capture = {0};
    size_t                  i, n;

    /* nine protocol names of 255 bytes: more than a log line holds */
    for (i = 0; i < 9; i++) {
        client_alpn[i * 256] = 255;
        memset(&client_alpn[i * 256 + 1], 'a' + i, 255);
    }

    xqc_test_alpn_information_log(&capture, client_alpn, sizeof(client_alpn));

    /* the line is the client list, cut at the log line limit */
    CU_ASSERT(capture.size == sizeof(capture.buf) - 1);
    CU_ASSERT(memcmp(capture.buf, prefix, sizeof(prefix) - 1) == 0);
    for (i = sizeof(prefix) - 1; i < capture.size; i++) {
        n = i - (sizeof(prefix) - 1);
        if (capture.buf[i] != (n % 256 == 255 ? ' ' : 'a' + n / 256)) {
            break;
        }
    }
    CU_ASSERT(i == capture.size);
}

/* a log that writes every qlog event into capture */
static void
xqc_test_qlog_init(xqc_log_t *log, xqc_log_callbacks_t *callbacks,
    xqc_test_log_capture_t *capture)
{
    memset(log, 0, sizeof(*log));
    memset(callbacks, 0, sizeof(*callbacks));
    memset(capture, 0, sizeof(*capture));
    callbacks->xqc_qlog_event_write = xqc_test_qlog_write;
    log->log_event = 1;
    log->qlog_importance = EVENT_IMPORTANCE_EXTRA;
    log->log_callbacks = callbacks;
    log->user_data = capture;
}

void
xqc_test_multipath_qlog(void)
{
    xqc_test_log_capture_t capture;
    xqc_log_callbacks_t    callbacks;
    xqc_log_t              log;
    xqc_connection_t       conn = {0};
    xqc_packet_out_t       packet = {0};
    xqc_ack_info_t         ack = {.pns = XQC_PNS_APP_DATA};
    xqc_path_ctx_t         path = {0};
    xqc_send_ctl_t         ctl = {0};
    char                  *line = (char *)capture.buf;

    xqc_test_qlog_init(&log, &callbacks, &capture);
    CU_ASSERT(xqc_qlog_event_2_level(TRA_PARAMETERS_ADVERTISED)
              == EVENT_IMPORTANCE_CORE);
    CU_ASSERT(xqc_qlog_event_2_level(CON_PATH_CREATED)
              == EVENT_IMPORTANCE_BASE);
    CU_ASSERT(xqc_qlog_event_2_level(CON_PATH_STATUS_UPDATED)
              == EVENT_IMPORTANCE_BASE);
    CU_ASSERT(xqc_qlog_event_2_level(CON_PATH_ABANDONED)
              == EVENT_IMPORTANCE_BASE);
    CU_ASSERT(xqc_qlog_event_2_level(TRA_PACKETS_ACKED)
              == EVENT_IMPORTANCE_EXTRA);
    CU_ASSERT(qlog_importance_2_log_level(CON_PATH_CREATED) == XQC_LOG_INFO);
    CU_ASSERT(qlog_importance_2_log_level(TRA_PACKETS_ACKED) == XQC_LOG_DEBUG);

    /* Ordinary connections keep the original event set and format. */
    log.encoded_max_path_id = XQC_UNKNOWN_PATH_ID;
    xqc_log_TRA_PARAMETERS_ADVERTISED_callback(&log, "tp", &conn,
                                               XQC_LOG_LOCAL_EVENT);
    xqc_log_TRA_PARAMETERS_ADVERTISED_callback(&log, "tp", &conn,
                                               XQC_LOG_REMOTE_EVENT);
    xqc_log_TRA_PACKETS_ACKED_callback(&log, "ack", &ack, &packet);
    CU_ASSERT(!log.tp_sent && !log.tp_received && capture.size == 0);
    ctl.ctl_path = &path;
    xqc_log_REC_CONGESTION_STATE_UPDATED_callback(&log, "cc", &ctl, "restart");
    CU_ASSERT_STRING_EQUAL(line, "|cc|new_state:restart|");
    xqc_timer_init(&ctl.path_timer_manager, &log, &ctl);
    xqc_log_REC_LOSS_TIMER_UPDATED_callback(
        &log, "timer", &ctl.path_timer_manager, 0, XQC_TIMER_LOSS_DETECTION,
        XQC_LOG_TIMER_CANCEL);
    CU_ASSERT_STRING_EQUAL(line,
                           "|timer|event_type:cancel|type:LOSS_DETECTION|");
    xqc_qlog_fields_t fields = {.path_id = 1, .frame_id = 42};
    xqc_qlog_implement_with_fields(&log, TRA_PACKET_SENT, "send", &fields,
                                   "|pkt_num:%ui|", (uint64_t)37);
    CU_ASSERT_STRING_EQUAL(line, "|send|pkt_num:37|");
    ctl.ctl_path = NULL;

    conn.enable_multipath = XQC_CONN_MP_ENABLED;
    log.encoded_max_path_id = 3;
    conn.remote_settings.enable_multipath = 1;
    conn.remote_settings.multipath_version = XQC_MULTIPATH_10;
    conn.remote_settings.init_max_path_id = 0;
    xqc_log_TRA_PARAMETERS_ADVERTISED_callback(&log, "tp", &conn,
                                               XQC_LOG_LOCAL_EVENT);
    CU_ASSERT_STRING_EQUAL(line, "|tp|initiator:local|initial_max_path_id:3|");
    CU_ASSERT(!log.mp_ready);
    capture.size = 0;
    xqc_log_TRA_PARAMETERS_ADVERTISED_callback(&log, "tp", &conn,
                                               XQC_LOG_LOCAL_EVENT);
    xqc_log_CON_PATH_CREATED_callback(&log, "create", &path);
    xqc_log_TRA_PACKETS_ACKED_callback(&log, "ack", &ack, &packet);
    CU_ASSERT(capture.size == 0 && !path.qlog_created);
    xqc_log_TRA_PARAMETERS_ADVERTISED_callback(&log, "tp", &conn,
                                               XQC_LOG_REMOTE_EVENT);
    CU_ASSERT_STRING_EQUAL(line, "|tp|initiator:remote|initial_max_path_id:0|");
    CU_ASSERT(log.mp_ready);
    fields.path_id = XQC_MAX_UINT32_VALUE;
    fields.frame_id = 0;
    xqc_qlog_implement_with_fields(&log, TRA_PACKET_SENT, "send", &fields,
                                   "|pkt_num:%ui|", (uint64_t)37);
    CU_ASSERT_STRING_EQUAL(
        line, "|send|mp_ready:1|event_path_id:4294967295|pkt_num:37|");
    fields.frame_id = 42;
    xqc_qlog_implement_with_fields(&log, TRA_PACKET_SENT, "send", &fields,
                                   "|pkt_num:%ui|", (uint64_t)37);
    CU_ASSERT_STRING_EQUAL(
        line, "|send|mp_ready:1|event_path_id:4294967295|mp_frame_id:42|"
              "pkt_num:37|");
    xqc_qlog_implement(&log, CON_MTU_UPDATED, "mtu", "|new:1350|");
    CU_ASSERT_STRING_EQUAL(line, "|mtu|new:1350|");
    fields.path_id++;
    xqc_qlog_implement_with_fields(&log, TRA_PACKET_SENT, "send", &fields,
                                   "|pkt_num:%ui|", (uint64_t)38);
    CU_ASSERT_STRING_EQUAL(line, "|send|pkt_num:38|");
    capture.size = 0;
    xqc_log_CON_PATH_ABANDONED_callback(&log, "close", fields.path_id,
                                        XQC_LOG_LOCAL_EVENT, 0);
    CU_ASSERT(capture.size == 0);
    xqc_log_CON_PATH_CREATED_callback(&log, "create", &path);
    CU_ASSERT_STRING_EQUAL(line, "|create|mp_ready:1|event_path_id:0|");
    capture.size = 0;
    xqc_log_CON_PATH_CREATED_callback(&log, "create", &path);
    CU_ASSERT(capture.size == 0);

    packet.po_pkt.pkt_num = 37;
    packet.po_pkt.pkt_type = XQC_PTYPE_0RTT;
    xqc_log_TRA_PACKETS_ACKED_callback(&log, "ack", &ack, &packet);
    CU_ASSERT_STRING_EQUAL(line, "|ack|pkt_type:1|pkt_num:37|");
    packet.po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet.po_path_id = 1;
    xqc_log_TRA_PACKETS_ACKED_callback(&log, "ack", &ack, &packet);
    CU_ASSERT_STRING_EQUAL(
        line, "|ack|mp_ready:1|event_path_id:1|pkt_type:4|pkt_num:37|");

    xqc_log_REC_CONGESTION_STATE_UPDATED_callback(&log, "cc", &ctl, "restart");
    CU_ASSERT_PTR_NULL(strstr(line, "event_path_id"));
    ctl.ctl_path = &path;
    xqc_log_REC_CONGESTION_STATE_UPDATED_callback(&log, "cc", &ctl, "restart");
    CU_ASSERT_PTR_NOT_NULL(strstr(line, "|event_path_id:0|"));
    xqc_log_REC_LOSS_TIMER_UPDATED_callback(
        &log, "timer", &ctl.path_timer_manager, 1000, XQC_TIMER_LOSS_DETECTION,
        XQC_LOG_TIMER_SET);
    CU_ASSERT_PTR_NOT_NULL(strstr(line, "|event_path_id:0|event_type:set|"));
    path.path_id = 1;
    xqc_log_REC_LOSS_TIMER_UPDATED_callback(
        &log, "timer", &ctl.path_timer_manager, 0, XQC_TIMER_LOSS_DETECTION,
        XQC_LOG_TIMER_EXPIRE);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(line, "|event_path_id:1|event_type:expired|"));
    ctl.ctl_path = NULL;
    xqc_log_REC_LOSS_TIMER_UPDATED_callback(
        &log, "timer", &ctl.path_timer_manager, 0, XQC_TIMER_LOSS_DETECTION,
        XQC_LOG_TIMER_CANCEL);
    CU_ASSERT_STRING_EQUAL(line,
                           "|timer|event_type:cancel|type:LOSS_DETECTION|");
    capture.size = 0;
    xqc_log_REC_LOSS_TIMER_UPDATED_callback(
        &log, "timer", &conn.conn_timer_manager, 0, XQC_TIMER_CONN_IDLE,
        XQC_LOG_TIMER_CANCEL);
    CU_ASSERT(capture.size == 0);

    xqc_log_CON_PATH_STATUS_UPDATED_callback(&log, "status", &path,
                                             XQC_LOG_LOCAL_EVENT,
                                             XQC_APP_PATH_STATUS_STANDBY, 1);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(line, "|initiator:local|sequence_number:1|new:backup|"));
    CU_ASSERT_PTR_NULL(strstr(line, "old:"));
    xqc_log_CON_PATH_STATUS_UPDATED_callback(&log, "status", &path,
                                             XQC_LOG_REMOTE_EVENT,
                                             XQC_APP_PATH_STATUS_STANDBY, 1);
    CU_ASSERT_PTR_NOT_NULL(strstr(line, "|initiator:remote|"));
    CU_ASSERT_PTR_NULL(strstr(line, "old:"));
    capture.size = 0;
    xqc_log_CON_PATH_STATUS_UPDATED_callback(&log, "status", &path,
                                             XQC_LOG_REMOTE_EVENT,
                                             XQC_APP_PATH_STATUS_STANDBY, 3);
    CU_ASSERT(capture.size == 0);
    xqc_log_CON_PATH_STATUS_UPDATED_callback(&log, "status", &path,
                                             XQC_LOG_REMOTE_EVENT,
                                             XQC_APP_PATH_STATUS_AVAILABLE, 4);
    CU_ASSERT_PTR_NOT_NULL(
        strstr(line, "|sequence_number:4|new:available|old:backup|"));
    xqc_log_CON_PATH_ABANDONED_callback(&log, "close", 1, XQC_LOG_LOCAL_EVENT,
                                        0);
    CU_ASSERT_STRING_EQUAL(
        line,
        "|close|mp_ready:1|event_path_id:1|initiator:local|error_code:0|");
}

/*
 * The packet numbers, stream IDs and transport parameters of these events
 * are 64-bit values: each is printed in full, here above 32 bits.
 */
void
xqc_test_packets_acked_log(void)
{
    xqc_test_log_capture_t  capture;
    xqc_log_callbacks_t     callbacks;
    xqc_log_t               log;

    xqc_ack_info_t ack = {
        .pns = XQC_PNS_APP_DATA,
        .path_id = 7,
        .n_ranges = 2,
        .ranges = {{.low = 0x100000010ULL, .high = 0x100000010ULL},
                   {.low = 0x100000001ULL, .high = 0x100000005ULL}},
    };

    xqc_test_qlog_init(&log, &callbacks, &capture);
    xqc_log_TRA_PACKETS_ACKED_callback(&log, "xqc_test", &ack, NULL);

    CU_ASSERT(capture.writes == 2);
    CU_ASSERT_STRING_EQUAL(capture.buf,
        "|xqc_test|pkt_space:2|high:4294967301|low:4294967297|path_id:7|");
}

void
xqc_test_stream_state_updated_log(void)
{
    xqc_test_log_capture_t  capture;
    xqc_log_callbacks_t     callbacks;
    xqc_log_t               log;
    xqc_stream_t            stream = {0};

    xqc_test_qlog_init(&log, &callbacks, &capture);
    stream.stream_id = 0x100000004ULL;
    stream.stream_state_send = XQC_SEND_STREAM_ST_SEND;
    stream.stream_state_recv = XQC_RECV_STREAM_ST_RECV;

    xqc_log_TRA_STREAM_STATE_UPDATED_callback(&log, "xqc_test", &stream,
        XQC_LOG_STREAM_SEND, XQC_SEND_STREAM_ST_DATA_SENT);
    CU_ASSERT_STRING_EQUAL(capture.buf,
        "|xqc_test|stream_id:4294967300|send_stream|old:1|new:2|");

    xqc_log_TRA_STREAM_STATE_UPDATED_callback(&log, "xqc_test", &stream,
        XQC_LOG_STREAM_RECV, XQC_RECV_STREAM_ST_SIZE_KNOWN);
    CU_ASSERT_STRING_EQUAL(capture.buf,
        "|xqc_test|stream_id:4294967300|recv_stream|old:0|new:1|");
}

void
xqc_test_parameters_set_log(void)
{
    xqc_test_log_capture_t  capture;
    xqc_log_callbacks_t     callbacks;
    xqc_log_t               log;
    xqc_connection_t        conn = {0};

    xqc_test_qlog_init(&log, &callbacks, &capture);
    conn.local_settings.disable_active_migration = 1;
    conn.local_settings.max_idle_timeout = 0x100000000ULL + 30000000;
    conn.local_settings.max_udp_payload_size = 1500;
    conn.local_settings.active_connection_id_limit = 8;
    conn.local_settings.max_data = 0x200000000ULL;
    conn.remote_settings.max_idle_timeout = 30000000;
    conn.remote_settings.max_udp_payload_size = 0x100000000ULL + 1350;
    conn.remote_settings.active_connection_id_limit = 0x100000002ULL;
    conn.remote_settings.max_data = 16 * 1024 * 1024;

    xqc_log_TRA_PARAMETERS_SET_callback(&log, "xqc_test", &conn,
                                        XQC_LOG_LOCAL_EVENT);
    CU_ASSERT_STRING_EQUAL(capture.buf,
        "|xqc_test|local|migration:1|max_idle_timeout:4324967296|"
        "max_udp_payload_size:1500|active_connection_id_limit:8|"
        "max_data:8589934592|");

    xqc_log_TRA_PARAMETERS_SET_callback(&log, "xqc_test", &conn,
                                        XQC_LOG_REMOTE_EVENT);
    CU_ASSERT_STRING_EQUAL(capture.buf,
        "|xqc_test|remote|migration:0|max_idle_timeout:30000000|"
        "max_udp_payload_size:4294968646|"
        "active_connection_id_limit:4294967298|max_data:16777216|");
}

/* The packet number comes before a string: on a 32-bit target a 32-bit
   conversion of it moved the string's pointer onto another argument. */
void
xqc_test_packet_lost_log(void)
{
    xqc_test_log_capture_t  capture;
    xqc_log_callbacks_t     callbacks;
    xqc_log_t               log;
    xqc_packet_out_t        packet_out = {0};
    xqc_engine_t           *engine;

    /* the event writes the frame types into the engine's buffer */
    engine = xqc_calloc(1, sizeof(xqc_engine_t));
    CU_ASSERT_FATAL(engine != NULL);
    xqc_test_qlog_init(&log, &callbacks, &capture);
    log.engine = engine;
    packet_out.po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    packet_out.po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_out.po_pkt.pkt_num = 0x100000009ULL;
    packet_out.po_sent_time = 0x10000000aULL;
    packet_out.po_frame_types = XQC_FRAME_BIT_PING;
    packet_out.po_path_id = 1;

    xqc_log_REC_PACKET_LOST_callback(&log, "xqc_test", &packet_out,
                                     0x10000000bULL, 0x10000000cULL,
                                     0x10000000dULL);
    CU_ASSERT_STRING_EQUAL(capture.buf,
        "|xqc_test|pkt_pns:2|pkt_type:4|pkt_num:4294967305|"
        "lost_pn:4294967307|po_sent_time:4294967306|"
        "lost_send_time:4294967308|loss_delay:4294967309|frame:PING |"
        "repair:0|path_id:1|");

    xqc_free(engine);
}

/* an IPv6 socket address, port 4433, of the address written as text */
static void
xqc_test_addr_str_sockaddr_in6(struct sockaddr_in6 *sa6, const char *text)
{
    memset(sa6, 0, sizeof(*sa6));
    sa6->sin6_family = AF_INET6;
    sa6->sin6_port = htons(4433);
    CU_ASSERT_FATAL(inet_pton(AF_INET6, text, &sa6->sin6_addr) == 1);
}

/*
 * The local and peer address strings of the logs show each address in full.
 * The text of an IPv6 address takes up to 39 characters, more than the size
 * of the struct sockaddr_in6 that comes with it.
 */
void
xqc_test_addr_str_full_address(void)
{
    static const char    local6[] = "fd12:3456:789a:bcde:f012:3456:789a:bcde";
    static const char    peer6[] = "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff";
    static const char    peer4[] = "192.168.100.200";
    struct sockaddr_in6  local_sa6, peer_sa6;
    struct sockaddr_in   peer_sa4;
    xqc_engine_t        *engine;
    char                *local, *peer;

    engine = xqc_calloc(1, sizeof(xqc_engine_t));
    CU_ASSERT_FATAL(engine != NULL);

    /* both for one log line, each in its own buffer */
    xqc_test_addr_str_sockaddr_in6(&local_sa6, local6);
    xqc_test_addr_str_sockaddr_in6(&peer_sa6, peer6);
    local = xqc_local_addr_str(engine, (struct sockaddr *)&local_sa6,
                               sizeof(local_sa6));
    peer = xqc_peer_addr_str(engine, (struct sockaddr *)&peer_sa6,
                             sizeof(peer_sa6));
    CU_ASSERT_STRING_EQUAL(local, local6);
    CU_ASSERT_STRING_EQUAL(peer, peer6);

    memset(&peer_sa4, 0, sizeof(peer_sa4));
    peer_sa4.sin_family = AF_INET;
    peer_sa4.sin_port = htons(4433);
    CU_ASSERT_FATAL(inet_pton(AF_INET, peer4, &peer_sa4.sin_addr) == 1);
    peer = xqc_peer_addr_str(engine, (struct sockaddr *)&peer_sa4,
                             sizeof(peer_sa4));
    CU_ASSERT_STRING_EQUAL(peer, peer4);

    xqc_free(engine);
}

/*
 * An address that is missing, or neither IPv4 nor IPv6, gives an empty
 * string in place of the previous one.
 */
void
xqc_test_addr_str_no_address(void)
{
    static const char    text[] = "2001:db8::1";
    struct sockaddr_in6  sa6;
    struct sockaddr     *sa = (struct sockaddr *)&sa6;
    xqc_engine_t        *engine;

    engine = xqc_calloc(1, sizeof(xqc_engine_t));
    CU_ASSERT_FATAL(engine != NULL);
    xqc_test_addr_str_sockaddr_in6(&sa6, text);

    CU_ASSERT_STRING_EQUAL(xqc_local_addr_str(engine, sa, sizeof(sa6)), text);
    CU_ASSERT_STRING_EQUAL(xqc_local_addr_str(engine, sa, 0), "");
    CU_ASSERT_STRING_EQUAL(xqc_peer_addr_str(engine, sa, sizeof(sa6)), text);
    CU_ASSERT_STRING_EQUAL(xqc_peer_addr_str(engine, NULL, sizeof(sa6)), "");

    CU_ASSERT_STRING_EQUAL(xqc_local_addr_str(engine, sa, sizeof(sa6)), text);
    CU_ASSERT_STRING_EQUAL(xqc_peer_addr_str(engine, sa, sizeof(sa6)), text);
    sa6.sin6_family = AF_UNSPEC;
    CU_ASSERT_STRING_EQUAL(xqc_local_addr_str(engine, sa, sizeof(sa6)), "");
    CU_ASSERT_STRING_EQUAL(xqc_peer_addr_str(engine, sa, sizeof(sa6)), "");

    xqc_free(engine);
}

static inline void
test_object_manager_cb(xqc_object_t *o)
{
    /*xqc_item_t* item = (xqc_item_t*)o;
    printf("id:%u, data:%d\n", item->object_id, item->data);*/
}

int
test_object_manager()
{
    xqc_object_manager_t *manager = xqc_object_manager_create(sizeof(xqc_item_t), 4, xqc_default_allocator);
    if (manager == NULL) {
        return 1;
    }

    xqc_item_t *item1 = (xqc_item_t*)xqc_object_manager_alloc(manager);
    if (item1) {
        item1->data = 1;
    }

    xqc_item_t *item2 = (xqc_item_t*)xqc_object_manager_alloc(manager);
    if (item2) {
        item2->data = 2;
        xqc_object_manager_free(manager, item2->object_id);
    }

    xqc_item_t *item3 = (xqc_item_t*)xqc_object_manager_alloc(manager);
    if (item3) {
        item3->data = 3;
    }

    xqc_object_manager_foreach(manager, test_object_manager_cb);

    CU_ASSERT(xqc_object_manager_used_count(manager) == 2);
    CU_ASSERT(xqc_object_manager_free_count(manager) == 2);

    xqc_object_manager_destroy(manager);

    return 0;
}

static inline void
rbtree_cb(xqc_rbtree_node_t* node)
{
    //printf("key=%lu\n", (unsigned long)node->key);
}

int
test_rbtree()
{
    xqc_rbtree_t rbtree;
    xqc_rbtree_init(&rbtree);

    xqc_rbtree_node_t list[] = {
        { 0, 0, 0, 5, xqc_rbtree_black },
        { 0, 0, 0, 1, xqc_rbtree_black },
        { 0, 0, 0, 4, xqc_rbtree_black },
        { 0, 0, 0, 7, xqc_rbtree_black },
        { 0, 0, 0, 8, xqc_rbtree_black },
        { 0, 0, 0, 9, xqc_rbtree_black },
        { 0, 0, 0, 2, xqc_rbtree_black },
        { 0, 0, 0, 0, xqc_rbtree_black },
        { 0, 0, 0, 3, xqc_rbtree_black },
        { 0, 0, 0, 6, xqc_rbtree_black },
    };

    for (size_t i = 0; i < sizeof(list)/sizeof(*list); ++i) {
        xqc_rbtree_insert(&rbtree, &list[i]);
    }

    xqc_rbtree_insert(&rbtree, &list[1]);

    xqc_rbtree_node_t* p = xqc_rbtree_find(&rbtree, 6);
    if (p) {
        //printf("found 6\n");
    }

    p = xqc_rbtree_find(&rbtree, 16);
    if (!p) {
        //printf("not found 16\n");
    }

    xqc_rbtree_delete(&rbtree, 7);
    xqc_rbtree_delete(&rbtree, 1);
    xqc_rbtree_delete(&rbtree, 9);

    CU_ASSERT(xqc_rbtree_count(&rbtree) == 7);

    xqc_rbtree_foreach(&rbtree, rbtree_cb);
    return 0;
}

void
xqc_test_common()
{
    /* test queue */
    xqc_queue_t q;
    xqc_queue_init(&q);
    person_t p1 = { 1, "a1", xqc_queue_initialize(p1.queue) };
    person_t p2 = { 2, "z2", xqc_queue_initialize(p2.queue) };
    person_t p3 = { 3, "s3", xqc_queue_initialize(p3.queue) };
    person_t p4 = { 4, "f4", xqc_queue_initialize(p4.queue) };

    xqc_queue_insert_head(&q, &p1.queue);
    xqc_queue_insert_tail(&q, &p2.queue);
    xqc_queue_insert_head(&q, &p3.queue);
    xqc_queue_insert_tail(&q, &p4.queue);
    xqc_queue_remove(&p3.queue);

    int a[4] = {1,2,4};
    int i = 0;

    xqc_queue_t *pos;
    xqc_queue_foreach(pos, &q) {
        person_t* p = xqc_queue_data(pos, person_t, queue);
        CU_ASSERT(p->age == a[i]);
        ++i;
    }

    /* test hash functions */
    xqc_md5_t ctx;
    xqc_md5_init(&ctx);
    unsigned char buf[] = "hello,world";
    xqc_md5_update(&ctx, buf, 11);

    unsigned char final[16] = {};
    xqc_md5_final(final, &ctx);

    uint32_t hash_value = xqc_murmur_hash2(buf, 11);

    test_object_manager();

    test_rbtree();

    /* test fifo */
    xqc_fifo_t fifo;
    memset(&fifo, 0, sizeof(fifo));
    xqc_fifo_init(&fifo, xqc_default_allocator, sizeof(int), 4);

    xqc_fifo_push_int(&fifo, 3);
    xqc_fifo_push_int(&fifo, 1);
    xqc_fifo_push_int(&fifo, 2);
    xqc_fifo_push_int(&fifo, 4);

    xqc_fifo_pop(&fifo);
    xqc_fifo_pop(&fifo);
    xqc_fifo_push_int(&fifo, 9);
    xqc_fifo_push_int(&fifo, 7);
    xqc_fifo_pop(&fifo);
    xqc_fifo_push_int(&fifo, 5);

    CU_ASSERT(xqc_fifo_length(&fifo) == 4);

    while (xqc_fifo_empty(&fifo) != XQC_TRUE) {
        int i = xqc_fifo_top_int(&fifo);
        //printf("%d, length:%d\n", i, xqc_fifo_length(&fifo));
        xqc_fifo_pop(&fifo);
    }

    xqc_fifo_release(&fifo);
}

void
xqc_test_memory_pool_large_alignment(void)
{
#ifdef XQC_PROTECT_POOL_MEM
    xqc_memory_pool_t *pool = xqc_create_pool(8192, XQC_FALSE);
#else
    xqc_memory_pool_t *pool = xqc_create_pool(8192);
#endif
    CU_ASSERT_PTR_NOT_NULL(pool);
    if (pool == NULL) {
        return;
    }

    void *allocation = xqc_palloc(pool, XQC_MAX_MALLOC_FROM_POOL);
    CU_ASSERT_PTR_NOT_NULL(allocation);
    if (allocation != NULL) {
        CU_ASSERT_EQUAL((uintptr_t)allocation % XQC_ALIGNMENT, 0);
        ((unsigned char *)allocation)[XQC_MAX_MALLOC_FROM_POOL - 1] = 0x5a;
    }

    CU_ASSERT_PTR_NULL(xqc_palloc(pool, SIZE_MAX));
    xqc_destroy_pool(pool);

#if defined(XQC_PROTECT_POOL_MEM) && !defined(XQC_SYS_WINDOWS)
    pool = xqc_create_pool(8192, XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL(pool);
    if (pool == NULL) {
        return;
    }

    allocation = xqc_palloc(pool, XQC_MAX_MALLOC_FROM_POOL);
    CU_ASSERT_PTR_NOT_NULL(allocation);
    if (allocation != NULL) {
        CU_ASSERT_EQUAL((uintptr_t)allocation % XQC_ALIGNMENT, 0);
        ((unsigned char *)allocation)[XQC_MAX_MALLOC_FROM_POOL - 1] = 0x5a;
    }

    const size_t overhead = sizeof(xqc_memory_large_t) + XQC_ALIGNMENT - 1;
    CU_ASSERT_PTR_NULL(xqc_palloc(pool, SIZE_MAX - overhead));
    xqc_destroy_pool(pool);
#endif
}


#define def_engine_ssl_config   \
xqc_engine_ssl_config_t  engine_ssl_config = {0};       \
engine_ssl_config.private_key_file = "./server.key";    \
engine_ssl_config.cert_file = "./server.crt";           \
engine_ssl_config.ciphers = XQC_TLS_CIPHERS;            \
engine_ssl_config.groups = XQC_TLS_GROUPS;              \
engine_ssl_config.session_ticket_key_len = 0;           \
engine_ssl_config.session_ticket_key_data = NULL;

static ssize_t
null_socket_write(const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *conn_user_data)
{
    return size;
}

static ssize_t
null_socket_write_ex(uint64_t path_id,
    const unsigned char *buf, size_t size,
    const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *conn_user_data)
{
    return size;
}

static void
null_set_event_timer(xqc_msec_t wake_after, void *engine_user_data)
{
    return;
}

void
xqc_write_log_default(xqc_log_level_t lvl, const void *buf, size_t count, void *user_data)
{
    return;
}

const xqc_log_callbacks_t xqc_null_log_cb = {
    .xqc_log_write_err = xqc_write_log_default,
};

xqc_engine_t *
test_create_engine()
{
    def_engine_ssl_config;
    xqc_engine_callback_t callback = {
        .log_callbacks = xqc_null_log_cb,
        .set_event_timer = null_set_event_timer,
    };
    xqc_transport_callbacks_t tcbs = {
        .write_socket = null_socket_write,
        .write_socket_ex = null_socket_write_ex,
    };

    xqc_conn_settings_t conn_settings;
    xqc_engine_t *engine = xqc_engine_create(XQC_ENGINE_CLIENT, NULL, &engine_ssl_config,
                                             &callback, &tcbs, NULL);

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs = {
            .h3_conn_create_notify = NULL,
            .h3_conn_close_notify = NULL,
            .h3_conn_handshake_finished = NULL,
        },
        .h3r_cbs = {
            .h3_request_create_notify = NULL,
            .h3_request_close_notify = NULL,
            .h3_request_read_notify = NULL,
            .h3_request_write_notify = NULL,
        }
    };

    /* init http3 context */
    int ret = xqc_h3_ctx_init(engine, &h3_cbs);
    if (ret != XQC_OK) {
        xqc_engine_destroy(engine);
        return NULL;
    }

    /* transport ALPN */
    xqc_app_proto_callbacks_t transport_cbs = {{NULL}, {NULL}};
    xqc_engine_register_alpn(engine, "transport", 9, &transport_cbs, NULL);

    return engine;
}

xqc_engine_t *
test_create_engine_server()
{
    def_engine_ssl_config;
    xqc_engine_callback_t callback = {
        .log_callbacks = xqc_null_log_cb,
        .set_event_timer = null_set_event_timer,
    };
    xqc_transport_callbacks_t tcbs = {
        .write_socket = null_socket_write,
    };

    xqc_conn_settings_t conn_settings;
    xqc_engine_t *engine = xqc_engine_create(XQC_ENGINE_SERVER, NULL, &engine_ssl_config,
                                             &callback, &tcbs, NULL);

    xqc_h3_callbacks_t h3_cbs = {
        .h3c_cbs = {
            .h3_conn_create_notify = NULL,
            .h3_conn_close_notify = NULL,
            .h3_conn_handshake_finished = NULL,
        },
        .h3r_cbs = {
            .h3_request_create_notify = NULL,
            .h3_request_close_notify = NULL,
            .h3_request_read_notify = NULL,
            .h3_request_write_notify = NULL,
        }
    };

    /* init http3 context */
    int ret = xqc_h3_ctx_init(engine, &h3_cbs);
    if (ret != XQC_OK) {
        xqc_engine_destroy(engine);
        return NULL;
    }

    /* transport ALPN */
    xqc_app_proto_callbacks_t transport_cbs = {{NULL}, {NULL}};
    xqc_engine_register_alpn(engine, "transport", 9, &transport_cbs, NULL);

    return engine;
}

const xqc_cid_t *
test_cid_connect(xqc_engine_t *engine)
{
    xqc_conn_settings_t conn_settings;
    memset(&conn_settings, 0, sizeof(xqc_conn_settings_t));
    conn_settings.proto_version = XQC_VERSION_V1;
    
    xqc_conn_ssl_config_t conn_ssl_config;
    memset(&conn_ssl_config, 0, sizeof(conn_ssl_config));
    const xqc_cid_t *cid = xqc_connect(engine, &conn_settings, NULL, 0, "", 0, &conn_ssl_config,
                                       NULL, 0, "transport", NULL);
    return cid;
}

static xqc_connection_t *
test_connect(xqc_engine_t *engine)
{
    const xqc_cid_t *cid = test_cid_connect(engine);
    if (cid == NULL) {
        return NULL;
    }
    return xqc_engine_conns_hash_find(engine, cid, 's');
}

xqc_connection_t *
test_engine_connect()
{
    xqc_engine_t *engine = test_create_engine();
    if (engine == NULL) {
        return NULL;
    }
    xqc_connection_t *conn = test_connect(engine);
    return conn;
}

void
xqc_test_murmur_hash2(void)
{
    unsigned char  text[] = "hello,world";

    CU_ASSERT_EQUAL(xqc_murmur_hash2(text, 11), 0xb28179afU);
}

/*
 * A byte of 0x80 or more in the top position of a 4-byte block must not be
 * shifted into the sign bit of an int, which is undefined behaviour.
 */
void
xqc_test_murmur_hash2_high_bytes(void)
{
    unsigned char  all[4] = {0xff, 0xff, 0xff, 0xff};
    unsigned char  high[4] = {0x00, 0x00, 0x00, 0x80};

    CU_ASSERT_EQUAL(xqc_murmur_hash2(all, 4), 0x14acb3daU);
    CU_ASSERT_EQUAL(xqc_murmur_hash2(high, 4), 0x26de7447U);
}

/*
 * "%*s" takes a length and a pointer, and an empty string may come with a
 * NULL pointer, which must not reach memcpy().
 */
void
xqc_test_sprintf_counted_string(void)
{
    unsigned char  buf[16];
    unsigned char *end;

    end = xqc_sprintf(buf, buf + sizeof(buf), "[%*s]",
                      (size_t) 0, (unsigned char *) NULL);
    CU_ASSERT(end - buf == 2 && memcmp(buf, "[]", 2) == 0);

    end = xqc_sprintf(buf, buf + sizeof(buf), "[%*s]",
                      (size_t) 3, (unsigned char *) "abcdef");
    CU_ASSERT(end - buf == 5 && memcmp(buf, "[abc]", 5) == 0);

    /* abnormal: a string longer than the buffer is cut at its end */
    end = xqc_sprintf(buf, buf + 4, "[%*s]",
                      (size_t) 6, (unsigned char *) "abcdef");
    CU_ASSERT(end - buf == 4 && memcmp(buf, "[abc", 4) == 0);
}

/* the ports of the two sides of a test pair, on the loopback address */
#define XQC_TEST_PAIR_CLIENT_PORT 5555
#define XQC_TEST_PAIR_SERVER_PORT 4433
/* the delivery rounds after which an exchange gives up */
#define XQC_TEST_PAIR_MAX_ROUNDS 32

static ssize_t
xqc_test_pair_write_ex(uint64_t path_id, const unsigned char *buf, size_t size,
                       const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                       void *conn_user_data)
{
    xqc_test_endpoint_t *ep = conn_user_data;
    xqc_test_dgram_t    *dgram;

    if (ep->out_cnt == XQC_TEST_PAIR_MAX_DGRAMS || size > sizeof(dgram->buf)) {
        CU_FAIL("a datagram of the test pair was dropped");
        return size;
    }

    dgram = &ep->out[ep->out_cnt++];
    memcpy(dgram->buf, buf, size);
    dgram->len = size;
    dgram->path_id = path_id;
    return size;
}

static ssize_t
xqc_test_pair_write(const unsigned char *buf, size_t size,
                    const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                    void *conn_user_data)
{
    return xqc_test_pair_write_ex(XQC_INITIAL_PATH_ID, buf, size, peer_addr,
                                  peer_addrlen, conn_user_data);
}

static void
xqc_test_pair_set_event_timer(xqc_usec_t wake_after, void *engine_user_data)
{
    xqc_test_endpoint_t *ep = engine_user_data;

    ep->wake_after = wake_after;
}

static int
xqc_test_pair_accept(xqc_engine_t *engine, xqc_connection_t *conn,
                     const xqc_cid_t *cid, void *user_data)
{
    return 0;
}

static void
xqc_test_pair_save_token(const unsigned char *token, uint32_t token_len,
                         void *conn_user_data)
{
}

static void
xqc_test_pair_save_session(const char *data, size_t data_len,
                           void *conn_user_data)
{
}

static int
xqc_test_pair_conn_create(xqc_connection_t *conn, const xqc_cid_t *cid,
                          void *user_data, void *conn_proto_data)
{
    xqc_test_endpoint_t *ep = user_data;

    ep->conn = conn;
    return 0;
}

static int
xqc_test_pair_conn_close(xqc_connection_t *conn, const xqc_cid_t *cid,
                         void *user_data, void *conn_proto_data)
{
    xqc_test_endpoint_t *ep = user_data;

    if (ep->on_close != NULL) {
        ep->on_close(ep);
    }
    ep->conn = NULL;
    return 0;
}

static void
xqc_test_pair_ping_acked(xqc_connection_t *conn, const xqc_cid_t *cid,
                         void *ping_user_data, void *conn_user_data,
                         void *conn_proto_data)
{
    xqc_test_endpoint_t *ep = conn_user_data;

    ep->ping_acked = ping_user_data;
}

static xqc_engine_t *
xqc_test_pair_engine(xqc_engine_type_t type, xqc_test_endpoint_t *ep)
{
    def_engine_ssl_config;
    xqc_engine_callback_t callback = {
        .log_callbacks = xqc_null_log_cb,
        .set_event_timer = xqc_test_pair_set_event_timer,
    };
    xqc_transport_callbacks_t tcbs = {
        .server_accept = xqc_test_pair_accept,
        .write_socket = xqc_test_pair_write,
        .write_socket_ex = xqc_test_pair_write_ex,
        .save_token = xqc_test_pair_save_token,
        .save_session_cb = xqc_test_pair_save_session,
    };
    xqc_app_proto_callbacks_t transport_cbs = {
        .conn_cbs = {
            .conn_create_notify = xqc_test_pair_conn_create,
            .conn_close_notify = xqc_test_pair_conn_close,
            .conn_ping_acked = xqc_test_pair_ping_acked,
        },
    };
    xqc_engine_t *engine;

    engine = xqc_engine_create(type, NULL, &engine_ssl_config, &callback, &tcbs,
                               ep);
    if (engine != NULL
        && xqc_engine_register_alpn(engine, "transport", 9, &transport_cbs,
                                    NULL)
               != XQC_OK)
    {
        xqc_engine_destroy(engine);
        engine = NULL;
    }
    return engine;
}

static void
xqc_test_pair_addr(struct sockaddr_in *addr, uint16_t port)
{
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

/*
 * A client and a server engine connected in memory with settings, both
 * done with the handshake, or NULL. Their engine timers never fire: a test
 * runs an engine when it wants to, and moves the datagrams itself.
 */
xqc_test_pair_t *
xqc_test_pair_connect(const xqc_conn_settings_t *settings)
{
    xqc_test_pair_t      *pair;
    xqc_conn_ssl_config_t conn_ssl_config;
    const xqc_cid_t      *cid;

    pair = xqc_calloc(1, sizeof(xqc_test_pair_t));
    if (pair == NULL) {
        return NULL;
    }

    xqc_test_pair_addr(&pair->client.addr, XQC_TEST_PAIR_CLIENT_PORT);
    xqc_test_pair_addr(&pair->server.addr, XQC_TEST_PAIR_SERVER_PORT);
    pair->client.engine
        = xqc_test_pair_engine(XQC_ENGINE_CLIENT, &pair->client);
    pair->server.engine
        = xqc_test_pair_engine(XQC_ENGINE_SERVER, &pair->server);
    if (pair->client.engine == NULL || pair->server.engine == NULL) {
        goto fail;
    }
    xqc_server_set_conn_settings(pair->server.engine, settings);

    memset(&conn_ssl_config, 0, sizeof(conn_ssl_config));
    cid = xqc_connect(pair->client.engine, settings, NULL, 0, "", 0,
                      &conn_ssl_config, (struct sockaddr *)&pair->server.addr,
                      sizeof(pair->server.addr), "transport", &pair->client);
    if (cid == NULL) {
        goto fail;
    }

    xqc_test_pair_exchange(pair);
    if (pair->client.conn == NULL || pair->server.conn == NULL
        || !(pair->client.conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_CONFIRMED)
        || !(pair->server.conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_CONFIRMED))
    {
        goto fail;
    }
    return pair;

fail:
    xqc_test_pair_destroy(pair);
    return NULL;
}

/* to receives the datagrams that from has written since its last delivery */
void
xqc_test_pair_deliver(xqc_test_endpoint_t *from, xqc_test_endpoint_t *to)
{
    size_t             cnt = from->out_cnt;
    size_t             i;
    struct sockaddr_in src;

    from->out_cnt = 0;
    for (i = 0; i < cnt; i++) {
        /* each path of the client sends from its own port */
        src = from->addr;
        if (from->engine->eng_type == XQC_ENGINE_CLIENT) {
            src.sin_port
                = htons(ntohs(src.sin_port) + (uint16_t)from->out[i].path_id);
        }
        xqc_engine_packet_process(to->engine, from->out[i].buf,
                                  from->out[i].len,
                                  (struct sockaddr *)&to->addr,
                                  sizeof(to->addr), (struct sockaddr *)&src,
                                  sizeof(src), xqc_monotonic_timestamp(), to);
    }

    if (cnt > 0) {
        xqc_engine_finish_recv(to->engine);
    }
}

/* deliver the datagrams of each side to the other until none is left */
void
xqc_test_pair_exchange(xqc_test_pair_t *pair)
{
    int round;

    for (round = 0; round < XQC_TEST_PAIR_MAX_ROUNDS; round++) {
        if (pair->client.out_cnt == 0 && pair->server.out_cnt == 0) {
            return;
        }
        xqc_test_pair_deliver(&pair->client, &pair->server);
        xqc_test_pair_deliver(&pair->server, &pair->client);
    }

    CU_FAIL("the test pair kept exchanging datagrams");
}

void
xqc_test_pair_destroy(xqc_test_pair_t *pair)
{
    if (pair == NULL) {
        return;
    }

    pair->client.on_close = NULL;
    pair->server.on_close = NULL;
    if (pair->client.engine != NULL) {
        xqc_engine_destroy(pair->client.engine);
    }
    if (pair->server.engine != NULL) {
        xqc_engine_destroy(pair->server.engine);
    }
    xqc_free(pair);
}

/* the first packet number of a congestion control test path */
#define XQC_TEST_CC_PATH_FIRST_PN 10

/* the ACK frames that the peer of a test path can have on the way */
#define XQC_TEST_CC_PATH_ACKS 64

xqc_int_t
xqc_test_cc_path_init(xqc_test_cc_path_t *p, const xqc_cong_ctrl_callback_t *cc)
{
    xqc_conn_settings_t   settings;
    xqc_conn_ssl_config_t ssl_config;
    const xqc_cid_t      *cid;

    memset(p, 0, sizeof(*p));
    xqc_test_clock_start();
    p->engine = test_create_engine();
    if (p->engine == NULL) {
        return -XQC_EMALLOC;
    }

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.cong_ctrl_callback = *cc;
    memset(&ssl_config, 0, sizeof(ssl_config));
    cid = xqc_connect(p->engine, &settings, NULL, 0, "", 0, &ssl_config, NULL,
                      0, "transport", NULL);
    if (cid == NULL) {
        return -XQC_ECREATE_CONN;
    }
    p->conn = xqc_engine_conns_hash_find(p->engine, cid, 's');
    if (p->conn == NULL) {
        return -XQC_ECONN_NFOUND;
    }

    /*
     * As after the handshake: its packets leave the flight, so that the
     * path can go idle, and the samples of the confirmed connection are
     * application-limited only when its packets are (xqc_update_sample()).
     */
    xqc_send_queue_drop_initial_packets(p->conn);
    xqc_send_queue_drop_handshake_packets(p->conn);
    p->conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    p->path = p->conn->conn_initial_path;
    p->ctl = p->path->path_send_ctl;
    p->next_pn = XQC_TEST_CC_PATH_FIRST_PN;
    return XQC_OK;
}

void
xqc_test_cc_path_free(xqc_test_cc_path_t *p)
{
    if (p->engine != NULL) {
        xqc_engine_destroy(p->engine);
    }
    xqc_test_clock_stop();
}

static xqc_packet_number_t
xqc_test_cc_path_send_frames(xqc_test_cc_path_t *p, uint64_t frame_types,
                             uint32_t size)
{
    xqc_send_queue_t *sq = p->conn->conn_send_queue;
    xqc_packet_out_t *po;
    xqc_usec_t        now = xqc_test_clock_now();

    po = xqc_packet_out_get(sq);
    CU_ASSERT_PTR_NOT_NULL_FATAL(po);
    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = p->next_pn;
    po->po_path_id = p->path->path_id;
    po->po_sent_time = now;
    po->po_frame_types = frame_types;
    po->po_used_size = size;
    xqc_send_ctl_on_packet_sent(p->ctl, p->path->path_pn_ctl, po, now);
    if (XQC_IS_ACK_ELICITING(frame_types)) {
        xqc_send_queue_insert_unacked(
            po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);

    } else {
        /* as xqc_conn_send_packet(), which keeps no such packet */
        xqc_send_queue_insert_free(po, &sq->sndq_free_packets, sq);
    }
    return p->next_pn++;
}

xqc_packet_number_t
xqc_test_cc_path_send(xqc_test_cc_path_t *p)
{
    return xqc_test_cc_path_send_frames(p, XQC_FRAME_BIT_PING,
                                        XQC_TEST_CC_PATH_PKT_SIZE);
}

xqc_packet_number_t
xqc_test_cc_path_send_ack_only(xqc_test_cc_path_t *p)
{
    return xqc_test_cc_path_send_frames(p, XQC_FRAME_BIT_ACK, 50);
}

xqc_int_t
xqc_test_cc_path_ack(xqc_test_cc_path_t *p, xqc_packet_number_t largest,
                     xqc_usec_t ack_delay)
{
    const xqc_cong_ctrl_callback_t *cc = p->ctl->ctl_cong_callback;
    xqc_ack_info_t                  ack_info;
    xqc_int_t                       ret;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.path_id = p->path->path_id;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = XQC_TEST_CC_PATH_FIRST_PN;
    ack_info.ranges[0].high = largest;
    ack_info.largest_acked = largest;
    ack_info.ack_delay = ack_delay;
    ret = xqc_send_ctl_on_ack_received(p->ctl, p->path->path_pn_ctl,
                                       p->conn->conn_send_queue, &ack_info,
                                       xqc_test_clock_now(), XQC_TRUE);
    if (cc->xqc_cong_ctl_info_cb != NULL) {
        p->modes |= 1u << cc->xqc_cong_ctl_info_cb->mode(p->ctl->ctl_cong);
    }
    return ret;
}

void
xqc_test_cc_path_bursts(xqc_test_cc_path_t *p, xqc_usec_t duration,
                        xqc_usec_t period, unsigned burst, xqc_usec_t rtt,
                        xqc_usec_t ack_delay)
{
    xqc_packet_number_t largest[XQC_TEST_CC_PATH_ACKS];
    xqc_usec_t          due[XQC_TEST_CC_PATH_ACKS];
    xqc_usec_t          next = xqc_test_clock_now();
    xqc_usec_t          end = next + duration;
    unsigned            head = 0, tail = 0, i;

    while (next < end || head != tail) {
        /* the ACK frames that arrive before the next burst leaves */
        if (head != tail
            && (next >= end || due[head % XQC_TEST_CC_PATH_ACKS] <= next))
        {
            xqc_test_clock_set(due[head % XQC_TEST_CC_PATH_ACKS]);
            CU_ASSERT_EQUAL(
                xqc_test_cc_path_ack(p, largest[head % XQC_TEST_CC_PATH_ACKS],
                                     ack_delay),
                XQC_OK);
            head++;
            continue;
        }

        CU_ASSERT_FATAL(tail - head < XQC_TEST_CC_PATH_ACKS);
        xqc_test_clock_set(next);
        /*
         * the application writes the burst with nothing else to send, which
         * xqc_conn_check_app_limit() finds as the frames are written
         */
        xqc_sample_check_app_limited(&p->ctl->sampler, p->ctl,
                                     p->conn->conn_send_queue);
        for (i = 0; i < burst; i++) {
            largest[tail % XQC_TEST_CC_PATH_ACKS] = xqc_test_cc_path_send(p);
        }
        due[tail % XQC_TEST_CC_PATH_ACKS] = next + rtt + ack_delay;
        tail++;
        next += period;
    }
}

void
xqc_test_cc_path_lone_and_ack_only(xqc_test_cc_path_t *p, xqc_usec_t duration,
                                   xqc_usec_t period, xqc_usec_t rtt,
                                   xqc_usec_t ack_only_after)
{
    xqc_usec_t          next = xqc_test_clock_now();
    xqc_usec_t          end = next + duration;
    xqc_packet_number_t ack_only;

    for (; next < end; next += period) {
        xqc_test_clock_set(next);
        xqc_sample_check_app_limited(&p->ctl->sampler, p->ctl,
                                     p->conn->conn_send_queue);
        xqc_test_cc_path_send(p);
        xqc_test_clock_set(next + ack_only_after);
        ack_only = xqc_test_cc_path_send_ack_only(p);
        xqc_test_clock_set(next + ack_only_after + rtt);
        CU_ASSERT_EQUAL(xqc_test_cc_path_ack(p, ack_only, 0), XQC_OK);
    }
}

uint64_t
xqc_test_cc_path_min_rtt(xqc_test_cc_path_t *p)
{
    return p->ctl->ctl_cong_callback->xqc_cong_ctl_info_cb->min_rtt(
        p->ctl->ctl_cong);
}
