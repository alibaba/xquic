/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <string.h>
#include <arpa/inet.h>
#include <CUnit/CUnit.h>

#include "xqc_ecn_test.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"

#include "src/common/xqc_time.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_send_queue.h"

/* not exposed in a header */
void    xqc_conn_record_single(xqc_connection_t *c, xqc_packet_in_t *packet_in);
ssize_t xqc_send(xqc_connection_t *conn, xqc_path_ctx_t *path,
                 unsigned char *data, unsigned int len);

/* record a received ack-eliciting 1-RTT packet that came with ecn */
static void
xqc_test_ecn_recv(xqc_connection_t *conn, xqc_packet_number_t pkt_num,
                  uint8_t ecn)
{
    xqc_packet_in_t pi;

    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pi_pkt.pkt_num = pkt_num;
    pi.pi_frame_types = XQC_FRAME_BIT_PING;
    pi.pi_path_id = conn->conn_initial_path->path_id;
    pi.pkt_recv_time = xqc_test_clock_now();
    pi.pi_ecn = ecn;
    xqc_conn_record_single(conn, &pi);
}

static xqc_bool_t
xqc_test_ecn_should_ack(xqc_connection_t *conn)
{
    return (conn->conn_initial_path->path_flag
            & (XQC_PATH_FLAG_SHOULD_ACK_INIT << XQC_PNS_APP_DATA))
           != 0;
}

static void
xqc_test_ecn_clear_ack(xqc_connection_t *conn)
{
    conn->conn_initial_path->path_flag
        &= ~(XQC_PATH_FLAG_SHOULD_ACK_INIT << XQC_PNS_APP_DATA);
    conn->conn_initial_path->path_send_ctl
        ->ctl_ack_eliciting_pkt[XQC_PNS_APP_DATA]
        = 0;
}

/*
 * RFC 9000 Section 13.4.1: count the codepoint of each packet that is not a
 * duplicate, per packet number space. Section 13.2.1: acknowledge a packet
 * marked CE immediately.
 */
void
xqc_test_ecn_recv_counts(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    xqc_pn_ctl_t     *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_ecn_counts_t *cnt = &pn_ctl->ctl_ecn_recv[XQC_PNS_APP_DATA];

    xqc_test_ecn_recv(conn, 1, XQC_ECN_ECT_0);
    xqc_test_ecn_recv(conn, 2, XQC_ECN_ECT_0);
    xqc_test_ecn_recv(conn, 3, XQC_ECN_ECT_1);
    xqc_test_ecn_recv(conn, 4, XQC_ECN_NOT_ECT);
    CU_ASSERT_EQUAL(cnt->ect0, 2);
    CU_ASSERT_EQUAL(cnt->ect1, 1);
    CU_ASSERT_EQUAL(cnt->ce, 0);

    /* a duplicate is not counted */
    xqc_test_ecn_recv(conn, 2, XQC_ECN_ECT_0);
    CU_ASSERT_EQUAL(cnt->ect0, 2);

    /* one in-order packet does not trigger an ACK by itself */
    xqc_test_ecn_clear_ack(conn);
    xqc_test_ecn_recv(conn, 5, XQC_ECN_ECT_0);
    CU_ASSERT_EQUAL(cnt->ect0, 3);
    CU_ASSERT(!xqc_test_ecn_should_ack(conn));

    /* the same with CE does */
    xqc_test_ecn_clear_ack(conn);
    xqc_test_ecn_recv(conn, 6, XQC_ECN_CE);
    CU_ASSERT_EQUAL(cnt->ce, 1);
    CU_ASSERT(xqc_test_ecn_should_ack(conn));

    /* other spaces keep their own counts */
    CU_ASSERT_EQUAL(pn_ctl->ctl_ecn_recv[XQC_PNS_INIT].ect0, 0);
    CU_ASSERT_EQUAL(pn_ctl->ctl_ecn_recv[XQC_PNS_HSK].ect0, 0);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* write an ACK frame of the 1-RTT space and parse it back */
static void
xqc_test_ecn_ack_roundtrip(xqc_connection_t       *conn,
                           const xqc_ecn_counts_t *counts, uint8_t expect_type,
                           xqc_ack_info_t *ack_info)
{
    xqc_pn_ctl_t     *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_packet_out_t *po = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_FATAL(po != NULL);

    int                 has_gap = 0;
    xqc_packet_number_t largest_ack = 0;
    xqc_usec_t          now = xqc_test_clock_now();
    size_t              off = po->po_used_size;

    ssize_t len = xqc_gen_ack_frame(conn, po, now, 3,
                                    &pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA],
                                    counts, now, &has_gap, &largest_ack);
    CU_ASSERT_FATAL(len > 0);
    CU_ASSERT_EQUAL(po->po_buf[off], expect_type);

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pos = po->po_buf + off;
    pi.last = pi.pos + len;
    memset(ack_info, 0xff, sizeof(*ack_info));
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&pi, conn, ack_info), XQC_OK);
    CU_ASSERT(pi.pos == pi.last);
    CU_ASSERT_EQUAL(ack_info->largest_acked, 9);
}

/* RFC 9000 Section 19.3.2: ACK frames of type 0x03 carry the counts */
void
xqc_test_ecn_ack_frame_counts(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_pn_ctl_t *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_recv_record_add(&pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA], 9);

    /* counts that need two-byte and one-byte variable-length integers */
    xqc_ecn_counts_t counts = {.ect0 = 300, .ect1 = 0, .ce = 2};
    xqc_ack_info_t   ack_info;
    xqc_test_ecn_ack_roundtrip(conn, &counts, 0x03, &ack_info);
    CU_ASSERT(ack_info.ecn_present);
    CU_ASSERT_EQUAL(ack_info.ecn.ect0, 300);
    CU_ASSERT_EQUAL(ack_info.ecn.ect1, 0);
    CU_ASSERT_EQUAL(ack_info.ecn.ce, 2);

    /* no codepoint received yet, or none known: a plain ACK frame */
    memset(&counts, 0, sizeof(counts));
    xqc_test_ecn_ack_roundtrip(conn, &counts, 0x02, &ack_info);
    CU_ASSERT(!ack_info.ecn_present);
    xqc_test_ecn_ack_roundtrip(conn, NULL, 0x02, &ack_info);
    CU_ASSERT(!ack_info.ecn_present);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * draft-ietf-quic-multipath-10 Section 7.1: an ACK_MP frame with ECN Counts
 * has the type 0x15228c01
 */
void
xqc_test_ecn_ack_mp_frame_counts(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    xqc_pn_ctl_t *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_recv_record_add(&pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA], 9);

    const xqc_ecn_counts_t counts = {.ect0 = 70, .ect1 = 0, .ce = 1};
    for (int with_ecn = 0; with_ecn <= 1; with_ecn++) {
        xqc_packet_out_t *po
            = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
        CU_ASSERT_FATAL(po != NULL);
        int                 has_gap = 0;
        xqc_packet_number_t largest_ack = 0;
        xqc_usec_t          now = xqc_test_clock_now();
        size_t              off = po->po_used_size;
        ssize_t             len = xqc_gen_ack_mp_frame(
            conn, 2, po, now, 3, &pn_ctl->ctl_recv_record[XQC_PNS_APP_DATA],
            with_ecn ? &counts : NULL, now, &has_gap, &largest_ack);
        CU_ASSERT_FATAL(len > 0);

        uint64_t type = 0;
        CU_ASSERT(xqc_vint_read(po->po_buf + off, po->po_buf + off + len, &type)
                  > 0);
        CU_ASSERT_EQUAL(type, with_ecn ? XQC_TRANS_FRAME_TYPE_MP_ACK1
                                       : XQC_TRANS_FRAME_TYPE_MP_ACK0);

        xqc_packet_in_t pi;
        xqc_ack_info_t  ack_info;
        uint64_t        path_id = 0;
        memset(&pi, 0, sizeof(pi));
        pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
        pi.pos = po->po_buf + off;
        pi.last = pi.pos + len;
        CU_ASSERT_EQUAL(xqc_parse_ack_mp_frame(&pi, conn, &path_id, &ack_info),
                        XQC_OK);
        CU_ASSERT(pi.pos == pi.last);
        CU_ASSERT_EQUAL(path_id, 2);
        CU_ASSERT_EQUAL(ack_info.largest_acked, 9);
        CU_ASSERT_EQUAL(ack_info.ecn_present, with_ecn);
        if (with_ecn) {
            CU_ASSERT_EQUAL(ack_info.ecn.ect0, 70);
            CU_ASSERT_EQUAL(ack_info.ecn.ect1, 0);
            CU_ASSERT_EQUAL(ack_info.ecn.ce, 1);
        }
    }

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

static int                 g_ecn_write_calls;
static xqc_ecn_codepoint_t g_ecn_written;

static ssize_t
xqc_test_ecn_write_cb(uint64_t path_id, const unsigned char *buf, size_t size,
                      const struct sockaddr *peer_addr, socklen_t peer_addrlen,
                      xqc_ecn_codepoint_t ecn, void *conn_user_data)
{
    g_ecn_write_calls++;
    g_ecn_written = ecn;
    return size;
}

/* a 1-RTT packet sent on the initial path after the last write */
static xqc_packet_out_t *
xqc_test_ecn_send(xqc_connection_t *conn, xqc_packet_number_t pkt_num)
{
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_packet_out_t *po = xqc_packet_out_get(sq);
    if (po == NULL) {
        return NULL;
    }

    po->po_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    po->po_pkt.pkt_pns = XQC_PNS_APP_DATA;
    po->po_pkt.pkt_num = pkt_num;
    po->po_path_id = send_ctl->ctl_path->path_id;
    po->po_frame_types = XQC_FRAME_BIT_PING;
    po->po_flag = XQC_POF_IN_FLIGHT;
    po->po_sent_time = xqc_test_clock_now();
    xqc_send_ctl_on_packet_sent(send_ctl,
                                xqc_get_pn_ctl(conn, conn->conn_initial_path),
                                po, po->po_sent_time);
    xqc_send_queue_insert_unacked(
        po, &sq->sndq_unacked_packets[XQC_PNS_APP_DATA], sq);
    return po;
}

/*
 * RFC 9000 Section 13.4.2 and Appendix A.4: mark the first packets of a
 * path ECT(0), stop until they are acknowledged, mark again once ECN is
 * validated, and stop for good when the validation fails.
 */
void
xqc_test_ecn_marking(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t     *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_packet_out_t   *po;
    xqc_packet_number_t pn = 0;

    /* a datagram not written with write_socket_ecn */
    send_ctl->ctl_ecn_last_write = XQC_ECN_NOT_ECT;
    po = xqc_test_ecn_send(conn, ++pn);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT((po->po_flag & XQC_POF_ECN_ECT0) == 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_NONE);

    /* testing: the first datagrams are marked */
    for (int i = 0; i < XQC_ECN_TESTING_PACKETS; i++) {
        CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_ECT_0);
        CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_TESTING);
        po = xqc_test_ecn_send(conn, ++pn);
        CU_ASSERT_FATAL(po != NULL);
        CU_ASSERT((po->po_flag & XQC_POF_ECN_ECT0) != 0);
    }
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_UNKNOWN);

    /* unknown: not marked until they are acknowledged */
    CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_NOT_ECT);
    po = xqc_test_ecn_send(conn, ++pn);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT((po->po_flag & XQC_POF_ECN_ECT0) == 0);

    /* validated: marked again */
    send_ctl->ctl_ecn_state = XQC_ECN_STATE_CAPABLE;
    CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_ECT_0);
    po = xqc_test_ecn_send(conn, ++pn);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT((po->po_flag & XQC_POF_ECN_ECT0) != 0);

    /* failed: not marked any more */
    send_ctl->ctl_ecn_state = XQC_ECN_STATE_FAILED;
    CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_NOT_ECT);
    po = xqc_test_ecn_send(conn, ++pn);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT((po->po_flag & XQC_POF_ECN_ECT0) == 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_FAILED);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* only connections with enable_ecn write with write_socket_ecn */
void
xqc_test_ecn_write_socket(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_path_ctx_t *path = conn->conn_initial_path;
    unsigned char   dgram[32] = {0};

    g_ecn_write_calls = 0;
    conn->transport_cbs.write_socket_ecn = xqc_test_ecn_write_cb;

    /* not enabled: the other callbacks write it, unmarked */
    conn->conn_settings.enable_ecn = 0;
    CU_ASSERT_EQUAL(xqc_send(conn, path, dgram, sizeof(dgram)), sizeof(dgram));
    CU_ASSERT_EQUAL(g_ecn_write_calls, 0);
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_ecn_last_write, XQC_ECN_NOT_ECT);
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_ecn_state, XQC_ECN_STATE_NONE);

    /* enabled: written with its codepoint */
    conn->conn_settings.enable_ecn = 1;
    CU_ASSERT_EQUAL(xqc_send(conn, path, dgram, sizeof(dgram)), sizeof(dgram));
    CU_ASSERT_EQUAL(g_ecn_write_calls, 1);
    CU_ASSERT_EQUAL(g_ecn_written, XQC_ECN_ECT_0);
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_ecn_last_write, XQC_ECN_ECT_0);
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_ecn_state, XQC_ECN_STATE_TESTING);

    path->path_send_ctl->ctl_ecn_state = XQC_ECN_STATE_FAILED;
    CU_ASSERT_EQUAL(xqc_send(conn, path, dgram, sizeof(dgram)), sizeof(dgram));
    CU_ASSERT_EQUAL(g_ecn_write_calls, 2);
    CU_ASSERT_EQUAL(g_ecn_written, XQC_ECN_NOT_ECT);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* validate an ACK frame of the 1-RTT space on a fresh path */
static xqc_ecn_state_t
xqc_test_ecn_validate(xqc_ecn_state_t state, xqc_ecn_counts_t last,
                      xqc_bool_t present, xqc_ecn_counts_t counts,
                      uint64_t acked_ect0, xqc_bool_t increased)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_ack_info_t  ack_info;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.ecn_present = present;
    ack_info.ecn = counts;
    send_ctl->ctl_ecn_state = state;
    send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA] = last;
    xqc_send_ctl_ecn_on_ack(send_ctl, &ack_info, acked_ect0, increased);

    xqc_ecn_state_t result = send_ctl->ctl_ecn_state;
    if (result != XQC_ECN_STATE_FAILED && present && increased
        && state != XQC_ECN_STATE_NONE && state != XQC_ECN_STATE_FAILED)
    {
        /* the counts of a valid frame are the base of the next one */
        CU_ASSERT_EQUAL(send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA].ect0,
                        counts.ect0);
        CU_ASSERT_EQUAL(send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA].ce,
                        counts.ce);
    }

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
    return result;
}

/* RFC 9000 Section 13.4.2.1 */
void
xqc_test_ecn_validation(void)
{
    const xqc_ecn_counts_t zero = {0, 0, 0};
    const xqc_ecn_counts_t five = {5, 0, 0};

    /* the marks of the packets acknowledged are reported */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_TESTING, zero, XQC_TRUE,
                                          (xqc_ecn_counts_t){3, 0, 0}, 3,
                                          XQC_TRUE),
                    XQC_ECN_STATE_CAPABLE);
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_UNKNOWN, zero, XQC_TRUE,
                                          (xqc_ecn_counts_t){10, 0, 0}, 10,
                                          XQC_TRUE),
                    XQC_ECN_STATE_CAPABLE);

    /* CE counts as a mark, and counts may exceed the packets acked */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_CAPABLE, five, XQC_TRUE,
                                          (xqc_ecn_counts_t){7, 0, 1}, 3,
                                          XQC_TRUE),
                    XQC_ECN_STATE_CAPABLE);

    /* no ECT(0) packet acknowledged yet: not validated, not failed */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_TESTING, zero,
                                          XQC_FALSE, zero, 0, XQC_TRUE),
                    XQC_ECN_STATE_TESTING);
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_TESTING, zero, XQC_TRUE,
                                          zero, 0, XQC_TRUE),
                    XQC_ECN_STATE_TESTING);

    /* the counts are missing */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_CAPABLE, five,
                                          XQC_FALSE, zero, 1, XQC_TRUE),
                    XQC_ECN_STATE_FAILED);

    /* fewer marks than packets acknowledged: bleached or remarked */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_TESTING, zero, XQC_TRUE,
                                          (xqc_ecn_counts_t){1, 0, 0}, 2,
                                          XQC_TRUE),
                    XQC_ECN_STATE_FAILED);

    /* a count decreased */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_CAPABLE, five, XQC_TRUE,
                                          (xqc_ecn_counts_t){4, 0, 2}, 1,
                                          XQC_TRUE),
                    XQC_ECN_STATE_FAILED);

    /* ECT(1), which is never sent */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_CAPABLE, five, XQC_TRUE,
                                          (xqc_ecn_counts_t){6, 1, 0}, 1,
                                          XQC_TRUE),
                    XQC_ECN_STATE_FAILED);

    /* an ACK frame that does not increase the largest acknowledged */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_CAPABLE, five,
                                          XQC_FALSE, zero, 1, XQC_FALSE),
                    XQC_ECN_STATE_CAPABLE);

    /* ECN not used, or already failed */
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_NONE, zero, XQC_FALSE,
                                          zero, 1, XQC_TRUE),
                    XQC_ECN_STATE_NONE);
    CU_ASSERT_EQUAL(xqc_test_ecn_validate(XQC_ECN_STATE_FAILED, zero, XQC_TRUE,
                                          (xqc_ecn_counts_t){1, 0, 0}, 1,
                                          XQC_TRUE),
                    XQC_ECN_STATE_FAILED);
}

/* acknowledge packets 1 to 3 of the 1-RTT space, all sent with ECT(0) */
static xqc_ecn_state_t
xqc_test_ecn_ack_three(xqc_bool_t present, uint64_t ect0)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_pn_ctl_t   *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);

    conn->conn_settings.disable_pn_skipping = 1;
    for (xqc_packet_number_t pn = 1; pn <= 3; pn++) {
        CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_ECT_0);
        CU_ASSERT_FATAL(xqc_test_ecn_send(conn, pn) != NULL);
    }
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_TESTING);

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 1;
    ack_info.ranges[0].high = 3;
    ack_info.largest_acked = 3;
    ack_info.ecn_present = present;
    ack_info.ecn.ect0 = ect0;
    CU_ASSERT_EQUAL(
        xqc_send_ctl_on_ack_received(send_ctl, pn_ctl, conn->conn_send_queue,
                                     &ack_info, xqc_test_clock_now(), XQC_TRUE),
        XQC_OK);

    xqc_ecn_state_t state = send_ctl->ctl_ecn_state;
    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
    return state;
}

/* the packets newly acknowledged by an ACK frame are checked */
void
xqc_test_ecn_validation_on_ack(void)
{
    CU_ASSERT_EQUAL(xqc_test_ecn_ack_three(XQC_TRUE, 3), XQC_ECN_STATE_CAPABLE);
    CU_ASSERT_EQUAL(xqc_test_ecn_ack_three(XQC_TRUE, 2), XQC_ECN_STATE_FAILED);
    CU_ASSERT_EQUAL(xqc_test_ecn_ack_three(XQC_FALSE, 0), XQC_ECN_STATE_FAILED);
}

/*
 * A packet acknowledged while a copy of it waits to be sent again stays in
 * the list of unacknowledged packets until the copy goes, and the next ACK
 * frames acknowledge it again: it counts once among the packets newly
 * acknowledged.
 */
void
xqc_test_ecn_validation_acked_again(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_pn_ctl_t     *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_send_queue_t *sq = conn->conn_send_queue;
    xqc_packet_out_t *po[4];

    conn->conn_settings.disable_pn_skipping = 1;
    for (int i = 0; i < 4; i++) {
        CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_ECT_0);
        po[i] = xqc_test_ecn_send(conn, i + 1);
        CU_ASSERT_FATAL(po[i] != NULL);
    }

    /* packet 2 is declared lost: its copy waits to be sent */
    xqc_send_queue_copy_to_lost(po[1], sq, XQC_TRUE);
    CU_ASSERT_EQUAL(po[1]->po_origin_ref_cnt, 1);

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = 1;
    ack_info.ranges[0].high = 2;
    ack_info.largest_acked = 2;
    ack_info.ecn_present = XQC_TRUE;
    ack_info.ecn.ect0 = 2;
    CU_ASSERT_EQUAL(
        xqc_send_ctl_on_ack_received(send_ctl, pn_ctl, sq, &ack_info,
                                     xqc_test_clock_now(), XQC_TRUE),
        XQC_OK);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_CAPABLE);
    CU_ASSERT(po[1]->po_flag & XQC_POF_IN_UNACK_LIST);

    /* packets 1 to 4, of which 3 and 4 are newly acknowledged */
    ack_info.ranges[0].high = 4;
    ack_info.largest_acked = 4;
    ack_info.ecn.ect0 = 4;
    CU_ASSERT_EQUAL(
        xqc_send_ctl_on_ack_received(send_ctl, pn_ctl, sq, &ack_info,
                                     xqc_test_clock_now(), XQC_TRUE),
        XQC_OK);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_CAPABLE);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA].ect0, 4);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* RFC 9002 Section 7.1: new CE marks are a congestion event */
void
xqc_test_ecn_ce_congestion_event(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    CU_ASSERT_FATAL(send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd != NULL);
    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.ecn_present = XQC_TRUE;

    send_ctl->ctl_ecn_state = XQC_ECN_STATE_CAPABLE;
    send_ctl->ctl_largest_acked_sent_time[XQC_PNS_APP_DATA]
        = xqc_test_clock_now();
    uint64_t cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(
        send_ctl->ctl_cong);

    /* no new CE mark */
    ack_info.ecn.ect0 = 2;
    xqc_send_ctl_ecn_on_ack(send_ctl, &ack_info, 2, XQC_TRUE);
    CU_ASSERT_EQUAL(
        send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong),
        cwnd);

    /* a new CE mark reduces the window */
    ack_info.ecn.ect0 = 3;
    ack_info.ecn.ce = 1;
    xqc_send_ctl_ecn_on_ack(send_ctl, &ack_info, 2, XQC_TRUE);
    CU_ASSERT(
        send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong)
        < cwnd);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_CAPABLE);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA].ce, 1);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* packets first to last of the 1-RTT space, each in a datagram of its own */
static void
xqc_test_ecn_send_marked(xqc_connection_t *conn, xqc_packet_number_t first,
                         xqc_packet_number_t last)
{
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;

    for (xqc_packet_number_t pn = first; pn <= last; pn++) {
        xqc_send_ctl_ecn_on_write(send_ctl);
        CU_ASSERT_FATAL(xqc_test_ecn_send(conn, pn) != NULL);
    }
}

/* an ACK frame of packets first to last, reporting the ECT(0) Count ect0 */
static void
xqc_test_ecn_ack_range(xqc_connection_t *conn, xqc_packet_number_t first,
                       xqc_packet_number_t last, uint64_t ect0)
{
    xqc_send_ctl_t *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_pn_ctl_t   *pn_ctl = xqc_get_pn_ctl(conn, conn->conn_initial_path);
    xqc_ack_info_t  ack_info;

    memset(&ack_info, 0, sizeof(ack_info));
    ack_info.pns = XQC_PNS_APP_DATA;
    ack_info.n_ranges = 1;
    ack_info.ranges[0].low = first;
    ack_info.ranges[0].high = last;
    ack_info.largest_acked = last;
    ack_info.ecn_present = XQC_TRUE;
    ack_info.ecn.ect0 = ect0;
    CU_ASSERT_EQUAL(
        xqc_send_ctl_on_ack_received(send_ctl, pn_ctl, conn->conn_send_queue,
                                     &ack_info, xqc_test_clock_now(), XQC_TRUE),
        XQC_OK);
}

/*
 * The client of the server connection conn moves to ip and port: the
 * PATH_RESPONSE to the PATH_CHALLENGE of the server validates the new
 * address (RFC 9000 Section 9.3), which the path takes; the validation of
 * its path MTU is left out.
 */
static void
xqc_test_ecn_rebind(xqc_connection_t *conn, uint32_t ip, uint16_t port)
{
    xqc_path_ctx_t    *path = conn->conn_initial_path;
    struct sockaddr_in addr;
    unsigned char      frame[1 + XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_packet_in_t    packet_in;

    xqc_memzero(&addr, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(ip);
    CU_ASSERT_EQUAL(xqc_path_rebinding_on_authenticated_datagram(
                        conn, path, (struct sockaddr *)&addr, sizeof(addr),
                        XQC_PACKET_INITIAL_MIN_LENGTH, xqc_test_clock_now()),
                    -XQC_EAGAIN);

    frame[0] = 0x1b; /* PATH_RESPONSE */
    memcpy(frame + 1, path->rebinding.challenge_data,
           XQC_PATH_CHALLENGE_DATA_LEN);
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pi_path_id = XQC_INITIAL_PATH_ID;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);
    packet_in.pkt_recv_time = xqc_test_clock_now();
    CU_ASSERT_EQUAL(xqc_process_path_response_frame(conn, &packet_in), XQC_OK);
    CU_ASSERT(xqc_is_same_addr((struct sockaddr *)&addr,
                               (struct sockaddr *)path->peer_addr));

    xqc_path_rebinding_clear(path);
    xqc_timer_unset(&path->path_send_ctl->path_timer_manager,
                    XQC_TIMER_NAT_REBINDING);
}

/*
 * A server connection on the virtual clock, its client at 192.0.2.1 port
 * 4433, whose packets of the 1-RTT space were sent with ECT(0) and
 * acknowledged with their marks: ECN is validated on the path.
 */
static xqc_connection_t *
xqc_test_ecn_server_capable(void)
{
    xqc_connection_t   *conn = test_engine_connect();
    xqc_path_ctx_t     *path;
    struct sockaddr_in *peer;

    CU_ASSERT_FATAL(conn != NULL);
    path = conn->conn_initial_path;
    conn->conn_type = XQC_CONN_TYPE_SERVER;
    /* the PATH_CHALLENGE frames are drawn but not written */
    conn->conn_flag &= ~XQC_CONN_FLAG_HANDSHAKE_CONFIRMED;
    conn->conn_settings.disable_pn_skipping = 1;

    peer = (struct sockaddr_in *)path->peer_addr;
    xqc_memzero(path->peer_addr, sizeof(path->peer_addr));
    peer->sin_family = AF_INET;
    peer->sin_port = htons(4433);
    peer->sin_addr.s_addr = htonl(0xc0000201);
    path->peer_addrlen = sizeof(*peer);

    xqc_test_ecn_send_marked(conn, 1, 3);
    xqc_test_ecn_ack_range(conn, 1, 3, 3);
    CU_ASSERT_EQUAL(path->path_send_ctl->ctl_ecn_state, XQC_ECN_STATE_CAPABLE);
    return conn;
}

/*
 * RFC 9000 Section 13.4.2: ECN is validated for each network path. A path
 * that moves to a new peer IP address is validated again: its datagrams are
 * marked ECT(0) as on a path not validated, and the ECN Counts already
 * acknowledged, cumulative, stay the reference. Here the new path clears
 * the marks: the next ACK frame reports no new one for the packets it
 * acknowledges, the validation fails, and the marking stops.
 */
void
xqc_test_ecn_rebinding_validation_fails(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = xqc_test_ecn_server_capable();
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;
    xqc_packet_out_t *po;

    /* 198.51.100.1, port 4433 */
    xqc_test_ecn_rebind(conn, 0xc6336401, 4433);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_TESTING);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_testing_sent, 0);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA].ect0, 3);

    xqc_test_ecn_send_marked(conn, 4, 6);
    xqc_test_ecn_ack_range(conn, 4, 6, 3);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_FAILED);

    CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_NOT_ECT);
    po = xqc_test_ecn_send(conn, 7);
    CU_ASSERT_FATAL(po != NULL);
    CU_ASSERT((po->po_flag & XQC_POF_ECN_ECT0) == 0);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/*
 * The same move with a new path that keeps the marks: the ECT(0) Count
 * grows by the packets marked on it, and ECN is validated again. A new
 * port alone, on the same network path, keeps the validation.
 */
void
xqc_test_ecn_rebinding_revalidates(void)
{
    xqc_test_clock_start();
    xqc_connection_t *conn = xqc_test_ecn_server_capable();
    xqc_send_ctl_t   *send_ctl = conn->conn_initial_path->path_send_ctl;

    /* 192.0.2.1, port 5555 */
    xqc_test_ecn_rebind(conn, 0xc0000201, 5555);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_CAPABLE);

    /* 198.51.100.1, port 4433 */
    xqc_test_ecn_rebind(conn, 0xc6336401, 4433);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_TESTING);

    xqc_test_ecn_send_marked(conn, 4, 6);
    xqc_test_ecn_ack_range(conn, 4, 6, 6);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_state, XQC_ECN_STATE_CAPABLE);
    CU_ASSERT_EQUAL(send_ctl->ctl_ecn_acked[XQC_PNS_APP_DATA].ect0, 6);
    CU_ASSERT_EQUAL(xqc_send_ctl_ecn_on_write(send_ctl), XQC_ECN_ECT_0);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}
