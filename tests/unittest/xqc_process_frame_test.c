/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include "xqc_process_frame_test.h"
#include "xqc_common_test.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_packet.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"
#include "src/transport/xqc_stream.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_recv_timestamps_info.h"
#include "src/common/xqc_malloc.h"
#include "src/transport/xqc_multipath.h"
#include "xquic/xqc_errno.h"
#include "xqc_alloc_wrap.h"

char XQC_TEST_ILL_FRAME_1[] = {0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
char XQC_TEST_ZERO_LEN_NEW_TOKEN_FRAME[] = {0x07, 0x00};
char XQC_TEST_STREAM_FRAME[] = {0x0a, 0x00, 0x01, 0x00};
/*
 * xqc_need_padding() is internal to xqc_conn.c and has no header declaration,
 * but the path response padding assertions below have to go through the same
 * production decision as the send path rather than calling the generator
 * unconditionally.
 */
xqc_int_t xqc_need_padding(xqc_connection_t *conn,
                           xqc_packet_out_t *packet_out);

static void xqc_test_conn_close_error_type(unsigned char *frame,
    size_t frame_len, xqc_conn_err_type_t expected_type);
static void xqc_test_conn_close_frame_accepted(unsigned char *frame,
    size_t frame_len, xqc_pkt_type_t pkt_type, xqc_conn_type_t conn_type,
    xqc_conn_err_type_t expected_type);
static void xqc_test_conn_close_app_error_rejected(xqc_pkt_type_t pkt_type);
static void xqc_test_ack_range_rejected(unsigned char *frame,
    size_t frame_len);


static xqc_int_t
xqc_test_parse_stream_frame_inner(unsigned char *frame_buf,
    size_t frame_buf_len,
    xqc_stream_frame_t *frame, xqc_stream_id_t *stream_id,
    xqc_connection_t **conn)
{
    xqc_packet_in_t pi;

    *conn = test_engine_connect();
    CU_ASSERT(*conn != NULL);
    if (*conn == NULL) {
        return XQC_ERROR;
    }

    memset(&pi, 0, sizeof(pi));
    memset(frame, 0, sizeof(*frame));
    pi.pos = frame_buf;
    pi.last = frame_buf + frame_buf_len;

    return xqc_parse_stream_frame(&pi, *conn, frame, stream_id);
}


void
xqc_test_process_frame()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    xqc_packet_in_t packet_in;
    packet_in.pos = XQC_TEST_ILL_FRAME_1;
    packet_in.last = packet_in.pos + sizeof(XQC_TEST_ILL_FRAME_1);
    int ret = xqc_process_frames(conn, &packet_in);
    CU_ASSERT(ret == -XQC_EIGNORE_PKT);

    packet_in.pos = XQC_TEST_ZERO_LEN_NEW_TOKEN_FRAME;
    packet_in.last = packet_in.pos + sizeof(XQC_TEST_ZERO_LEN_NEW_TOKEN_FRAME);
    ret = xqc_process_frames(conn, &packet_in);
    CU_ASSERT(ret == -XQC_EPROTO);

    xqc_packet_in_t pi_stream_init;
    memset(&pi_stream_init, 0, sizeof(xqc_packet_in_t));
    pi_stream_init.pi_pkt.pkt_type = XQC_PTYPE_INIT;
    pi_stream_init.pos = XQC_TEST_STREAM_FRAME;
    pi_stream_init.last = pi_stream_init.pos + sizeof(XQC_TEST_STREAM_FRAME);
    ret = xqc_process_frames(conn, &pi_stream_init);
    CU_ASSERT(ret == -XQC_EPROTO);

    xqc_engine_destroy(conn->engine);
}

/*
 * PATH_CHALLENGE flood coverage. RFC 9000 Section 19.17 requires one
 * PATH_RESPONSE per received challenge, while Section 8.2.2 constrains the
 * datagram rather than the frame count per datagram, so the responses to a
 * packed datagram must be coalesced instead of answered with one padded
 * 1200-byte datagram each.
 */

/*
 * Challenge data stays in [0xC0, 0xDF] so it never contains the 0x1b response
 * frame type, which lets an echoed response be located in the packet buffer
 * without assuming any frame alignment. The 32-bit (seed, idx) value is spread
 * over the 8 bytes in 5-bit chunks, which covers all 32 bits and therefore
 * keeps every (seed, idx) pair distinct.
 */
static void
xqc_test_path_challenge_data(unsigned char *data, unsigned char seed, int idx)
{
    uint64_t v = ((uint64_t)seed << 24) | (uint64_t)idx;
    int      j;

    for (j = 0; j < XQC_PATH_CHALLENGE_DATA_LEN; j++) {
        data[j] = (unsigned char)(0xC0 + ((v >> (j * 5)) & 0x1F));
    }
}

static size_t
xqc_test_build_path_challenges(unsigned char *buf, int cnt, unsigned char seed)
{
    size_t        off = 0;
    int           i, j;
    unsigned char data[XQC_PATH_CHALLENGE_DATA_LEN];

    for (i = 0; i < cnt; i++) {
        xqc_test_path_challenge_data(data, seed, i);
        buf[off++] = 0x1a;
        for (j = 0; j < XQC_PATH_CHALLENGE_DATA_LEN; j++) {
            buf[off++] = data[j];
        }
    }

    return off;
}

static void
xqc_test_run_path_challenges_on_path(xqc_connection_t *conn, unsigned char *buf,
                                     size_t len, uint64_t path_id,
                                     xqc_packet_in_t *pi, xqc_int_t *ret)
{
    memset(pi, 0, sizeof(xqc_packet_in_t));
    pi->pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi->pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi->pi_path_id = path_id;
    pi->pos = buf;
    pi->last = buf + len;

    *ret = xqc_process_frames(conn, pi);
}

static void
xqc_test_run_path_challenges(xqc_connection_t *conn, unsigned char *buf,
                             size_t len, xqc_packet_in_t *pi, xqc_int_t *ret)
{
    xqc_test_run_path_challenges_on_path(conn, buf, len, XQC_INITIAL_PATH_ID,
                                         pi, ret);
}

static int
xqc_test_count_path_response_packets(xqc_connection_t *conn)
{
    int              n = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE) {
            n++;
        }
    }

    return n;
}

static size_t
xqc_test_max_path_response_used_size(xqc_connection_t *conn)
{
    size_t           max_used = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if ((po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE)
            && po->po_used_size > max_used)
        {
            max_used = po->po_used_size;
        }
    }

    return max_used;
}

/*
 * How many PATH_RESPONSE frames echo data anywhere in the high priority queue.
 * Section 8.2.2 forbids answering one challenge with more than one response.
 *
 * The scan starts at offset 0 and so also covers the short header, which keeps
 * the assertion independent of the header encoding. A false positive would need
 * a 0x1b byte in the header followed by the exact eight data bytes; the data
 * generated by xqc_test_path_challenge_data() is confined to [0xC0, 0xDF] and
 * can therefore never appear inside a header whose bytes are a CID and a small
 * packet number.
 */
static int
xqc_test_count_echoed_response(xqc_connection_t    *conn,
                               const unsigned char *data)
{
    int              hits = 0;
    size_t           off;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);

        if (!(po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE)) {
            continue;
        }

        for (off = 0; off + 1 + XQC_PATH_CHALLENGE_DATA_LEN <= po->po_used_size;
             off++)
        {
            if (po->po_buf[off] == 0x1b
                && memcmp(po->po_buf + off + 1, data,
                          XQC_PATH_CHALLENGE_DATA_LEN)
                       == 0)
            {
                hits++;
            }
        }
    }

    return hits;
}

/*
 * po_path_id of the most recently queued PATH_RESPONSE packet, or -1 when there
 * is none. Forward walk, so the last match is the newest.
 */
static int64_t
xqc_test_newest_path_response_path_id(xqc_connection_t *conn)
{
    int64_t          path_id = -1;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE) {
            path_id = (int64_t)po->po_path_id;
        }
    }

    return path_id;
}

/*
 * Apply the production padding decision to every queued PATH_RESPONSE packet
 * and return the largest resulting payload size, which is what goes on the wire
 * once the AEAD tag is added. This mutates the packets, so callers must run it
 * after every other assertion on the queue.
 */
static size_t
xqc_test_pad_and_measure_path_response(xqc_connection_t *conn)
{
    size_t           max_used = 0;
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);

        if (!(po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE)) {
            continue;
        }

        if (xqc_need_padding(conn, po)) {
            xqc_gen_padding_frame(conn, po);
        }

        if (po->po_used_size > max_used) {
            max_used = po->po_used_size;
        }
    }

    return max_used;
}

/*
 * Responses that fit in one datagram, derived from an observed single-response
 * packet so the tests do not depend on the short header encoding.
 */
static size_t
xqc_test_path_response_capacity(xqc_connection_t *conn)
{
    xqc_list_head_t *pos;

    xqc_list_for_each(pos, &conn->conn_send_queue->sndq_send_packets_high_pri)
    {
        xqc_packet_out_t *po = xqc_list_entry(pos, xqc_packet_out_t, po_list);

        if (po->po_frame_types == XQC_FRAME_BIT_PATH_RESPONSE
            && po->po_used_size > 1 + XQC_PATH_CHALLENGE_DATA_LEN)
        {
            size_t hdr_len
                = po->po_used_size - (1 + XQC_PATH_CHALLENGE_DATA_LEN);
            return (XQC_PATH_RESPONSE_COALESCE_LIMIT - hdr_len)
                   / (1 + XQC_PATH_CHALLENGE_DATA_LEN);
        }
    }

    return 0;
}

void
xqc_test_path_response_coalescing_single_datagram(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[2048];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len, capacity;
    int               i;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    /* one challenge to learn how many responses one datagram carries */
    len = xqc_test_build_path_challenges(buf, 1, 0x11);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
    CU_ASSERT_EQUAL_FATAL(xqc_test_count_path_response_packets(conn), 1);

    capacity = xqc_test_path_response_capacity(conn);
    CU_ASSERT_TRUE_FATAL(capacity > 1);
    CU_ASSERT_TRUE_FATAL((capacity + 1) * (1 + XQC_PATH_CHALLENGE_DATA_LEN)
                         <= sizeof(buf));

    /* a second datagram packed with the remaining room must not allocate */
    len = xqc_test_build_path_challenges(buf, (int)capacity - 1, 0x22);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 1);
    CU_ASSERT(xqc_test_max_path_response_used_size(conn)
              <= XQC_PATH_RESPONSE_COALESCE_LIMIT);

    /* every challenge is still answered exactly once */
    xqc_test_path_challenge_data(data, 0x11, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    for (i = 0; i < (int)capacity - 1; i++) {
        xqc_test_path_challenge_data(data, 0x22, i);
        CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    }

    /*
     * RFC 9000 Section 8.2.2: the fully coalesced datagram is still expanded to
     * the whole 1200 bytes, so coalescing changes the frame count per datagram
     * and never the datagram size on the wire. Runs last because padding
     * mutates the queued packets.
     */
    CU_ASSERT_EQUAL(xqc_test_pad_and_measure_path_response(conn),
                    XQC_PATH_RESPONSE_COALESCE_LIMIT);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_response_coalescing_spill_boundary(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[4096];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len, capacity;
    int               i;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    len = xqc_test_build_path_challenges(buf, 1, 0x33);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);

    capacity = xqc_test_path_response_capacity(conn);
    CU_ASSERT_TRUE_FATAL(capacity > 1);
    CU_ASSERT_TRUE_FATAL((capacity + 2) * (1 + XQC_PATH_CHALLENGE_DATA_LEN)
                         <= sizeof(buf));

    /*
     * one frame past the datagram capacity must spill into a second packet
     * rather than grow the first one beyond the Section 8.2.2 target
     */
    len = xqc_test_build_path_challenges(buf, (int)capacity, 0x44);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 2);
    CU_ASSERT(xqc_test_max_path_response_used_size(conn)
              <= XQC_PATH_RESPONSE_COALESCE_LIMIT);

    /* no response is lost or duplicated across the spill */
    xqc_test_path_challenge_data(data, 0x33, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    for (i = 0; i < (int)capacity; i++) {
        xqc_test_path_challenge_data(data, 0x44, i);
        CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    }

    /*
     * both the full packet and the one-frame spill packet are expanded to the
     * same 1200-byte datagram, so the spill does not put a smaller probe on a
     * path that Section 8.2.2 requires to be validated at full size
     */
    CU_ASSERT_EQUAL(xqc_test_pad_and_measure_path_response(conn),
                    XQC_PATH_RESPONSE_COALESCE_LIMIT);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_response_single_challenge_unchanged(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[64];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len, used, hdr_len;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    /* the legitimate NAT rebinding shape: one challenge, one response packet */
    len = xqc_test_build_path_challenges(buf, 1, 0x55);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 1);

    xqc_test_path_challenge_data(data, 0x55, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);

    /*
     * exactly one response frame sits behind the short header, i.e. the packet
     * is unchanged from the pre-coalescing behaviour
     */
    used = xqc_test_max_path_response_used_size(conn);
    CU_ASSERT_TRUE_FATAL(used > 1 + XQC_PATH_CHALLENGE_DATA_LEN);
    hdr_len = used - (1 + XQC_PATH_CHALLENGE_DATA_LEN);
    CU_ASSERT_EQUAL(xqc_test_path_response_capacity(conn),
                    (XQC_PATH_RESPONSE_COALESCE_LIMIT - hdr_len)
                        / (1 + XQC_PATH_CHALLENGE_DATA_LEN));

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_response_no_coalesce_into_probe_packet(void)
{
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_packet_out_t *probe;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[64];
    unsigned char     challenge[XQC_PATH_CHALLENGE_DATA_LEN];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len, probe_used;
    uint32_t          probe_flag;
    uint64_t          probe_frames;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    /*
     * seed an unsent rebinding probe: PATH_CHALLENGE without path padding,
     * sharing XQC_PATH_SPECIFIED_BY_PCPR with the response path
     */
    memset(challenge, 0xA5, sizeof(challenge));
    probe = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_PTR_NOT_NULL_FATAL(probe);
    ret = xqc_gen_path_challenge_frame(probe, challenge);
    CU_ASSERT_TRUE_FATAL(ret > 0);
    probe->po_used_size += ret;
    probe->po_path_flag |= XQC_PATH_SPECIFIED_BY_PCPR;
    probe->po_path_id = path->path_id;
    probe->po_flag |= XQC_POF_NO_PATH_PADDING;
    xqc_send_queue_move_to_high_pri(&probe->po_list, conn->conn_send_queue);

    probe_used = probe->po_used_size;
    probe_flag = probe->po_flag;
    probe_frames = probe->po_frame_types;

    len = xqc_test_build_path_challenges(buf, 1, 0x66);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    /* a separate packet is allocated: the probe keeps its padding semantics */
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 1);
    CU_ASSERT_EQUAL(probe->po_used_size, probe_used);
    CU_ASSERT_EQUAL(probe->po_flag, probe_flag);
    CU_ASSERT_EQUAL(probe->po_frame_types, probe_frames);
    CU_ASSERT_EQUAL(probe->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE, 0);

    xqc_test_path_challenge_data(data, 0x66, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_response_no_coalesce_across_paths(void)
{
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path_a;
    xqc_path_ctx_t   *path_b;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[64];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len, a_used;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    path_a = conn->conn_initial_path;
    CU_ASSERT_PTR_NOT_NULL_FATAL(path_a);

    /*
     * A second path, hand built and linked into conn_paths_list the way
     * xqc_backup_reinj_test.c does, so the challenge is resolved to it through
     * the production xqc_conn_find_path_by_path_id() lookup rather than a stub.
     */
    path_b = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    CU_ASSERT_PTR_NOT_NULL_FATAL(path_b);
    path_b->path_id = path_a->path_id + 1;
    path_b->parent_conn = conn;
    xqc_list_add_tail(&path_b->path_list, &conn->conn_paths_list);
    conn->enable_multipath = XQC_CONN_MP_ENABLED;

    len = xqc_test_build_path_challenges(buf, 1, 0xAA);
    xqc_test_run_path_challenges_on_path(conn, buf, len, path_a->path_id, &pi,
                                         &ret);
    CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
    CU_ASSERT_EQUAL_FATAL(xqc_test_count_path_response_packets(conn), 1);
    CU_ASSERT_EQUAL(xqc_test_newest_path_response_path_id(conn),
                    (int64_t)path_a->path_id);
    a_used = xqc_test_max_path_response_used_size(conn);

    /*
     * RFC 9000 Section 8.2.2 sends the response back on the path where the
     * challenge arrived, so path B must not reuse path A's pending packet even
     * though that packet still has room for it.
     */
    len = xqc_test_build_path_challenges(buf, 1, 0xBB);
    xqc_test_run_path_challenges_on_path(conn, buf, len, path_b->path_id, &pi,
                                         &ret);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 2);
    CU_ASSERT_EQUAL(xqc_test_newest_path_response_path_id(conn),
                    (int64_t)path_b->path_id);
    /* neither packet grew, i.e. nothing was appended across paths */
    CU_ASSERT_EQUAL(xqc_test_max_path_response_used_size(conn), a_used);

    xqc_test_path_challenge_data(data, 0xAA, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    xqc_test_path_challenge_data(data, 0xBB, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);

    /*
     * detach before destroying the engine, as xqc_reinj_test_teardown does, so
     * connection teardown never walks the hand-built path
     */
    xqc_list_del(&path_b->path_list);
    xqc_init_list_head(&path_b->path_list);
    CU_ASSERT_TRUE(xqc_list_empty(&path_b->path_list));
    xqc_free(path_b);

    xqc_engine_destroy(conn->engine);
}

/*
 * Seed one unsent packet the reuse scan must skip: no frames written, so
 * po_frame_types stays 0 and none of the identity criteria match.
 */
static void
xqc_test_seed_unsent_packet(xqc_connection_t *conn)
{
    xqc_packet_out_t *po = xqc_write_new_packet(conn, XQC_PTYPE_SHORT_HEADER);
    CU_ASSERT_PTR_NOT_NULL_FATAL(po);
    xqc_send_queue_move_to_high_pri(&po->po_list, conn->conn_send_queue);
    CU_ASSERT_EQUAL(po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE, 0);
}

void
xqc_test_path_response_scan_limit_bounded(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[64];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len;
    int               i;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    /* the only matching packet sits at the tail of the high-pri queue */
    len = xqc_test_build_path_challenges(buf, 1, 0x77);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);
    CU_ASSERT_EQUAL_FATAL(xqc_test_count_path_response_packets(conn), 1);

    /*
     * LIMIT-1 newer non-matching packets: the scan still reaches the matching
     * packet and coalesces into it instead of allocating a new one
     */
    for (i = 0; i < XQC_PATH_RESPONSE_REUSE_SCAN_LIMIT - 1; i++) {
        xqc_test_seed_unsent_packet(conn);
    }
    len = xqc_test_build_path_challenges(buf, 1, 0x88);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 1);

    /*
     * one more non-matching packet puts the matching one beyond the scan
     * limit: the response takes the ordinary new-packet path
     */
    xqc_test_seed_unsent_packet(conn);
    len = xqc_test_build_path_challenges(buf, 1, 0x99);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 2);

    /* the scan limit never loses or duplicates a response */
    xqc_test_path_challenge_data(data, 0x77, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    xqc_test_path_challenge_data(data, 0x88, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);
    xqc_test_path_challenge_data(data, 0x99, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_response_budget_exhausted_drops(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[2048];
    size_t            len;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    /*
     * exhaust the same per-connection budget the stream and datagram write
     * paths already obey
     */
    conn->conn_send_queue->sndq_packets_used
        = conn->conn_send_queue->sndq_packets_used_max;
    CU_ASSERT_FALSE(xqc_send_queue_can_write(conn->conn_send_queue));

    len = xqc_test_build_path_challenges(buf, 130, 0x77);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);

    /*
     * the dropped response must not stop frame processing: consume the tail,
     * the unprocessed frames must still be seen (no early ACK)
     */
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(XQC_CONN_ERR_CODE(conn->conn_err), 0);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 0);
    CU_ASSERT_EQUAL(conn->conn_send_queue->sndq_packets_used,
                    conn->conn_send_queue->sndq_packets_used_max);
    CU_ASSERT_PTR_EQUAL(pi.pos, pi.last);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_response_budget_allows_coalesce(void)
{
    xqc_connection_t *conn;
    xqc_packet_in_t   pi;
    xqc_int_t         ret;
    unsigned char     buf[2048];
    unsigned char     data[XQC_PATH_CHALLENGE_DATA_LEN];
    size_t            len, capacity;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);
    conn->enable_multipath = XQC_CONN_MP_DISABLED;

    len = xqc_test_build_path_challenges(buf, 1, 0x88);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL_FATAL(ret, XQC_OK);

    capacity = xqc_test_path_response_capacity(conn);
    CU_ASSERT_TRUE_FATAL(capacity > 1);

    /*
     * the budget only gates allocation, never the response obligation: with a
     * reusable packet available the response is still sent
     */
    conn->conn_send_queue->sndq_packets_used
        = conn->conn_send_queue->sndq_packets_used_max;
    CU_ASSERT_FALSE(xqc_send_queue_can_write(conn->conn_send_queue));

    len = xqc_test_build_path_challenges(buf, (int)capacity - 1, 0x99);
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(XQC_CONN_ERR_CODE(conn->conn_err), 0);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn), 1);
    CU_ASSERT_PTR_EQUAL(pi.pos, pi.last);
    CU_ASSERT(xqc_test_max_path_response_used_size(conn)
              <= XQC_PATH_RESPONSE_COALESCE_LIMIT);

    xqc_test_path_challenge_data(data, 0x88, 0);
    CU_ASSERT_EQUAL(xqc_test_count_echoed_response(conn, data), 1);

    xqc_engine_destroy(conn->engine);
}

static void
xqc_test_path_challenge_stream_tail(int exhausted, int truncated)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_stream_t *stream
        = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT(stream->stream_id < 64);
    unsigned char buf[32];
    size_t        len = xqc_test_build_path_challenges(buf, 1, 0x55);
    buf[len++] = 0x0a;
    buf[len++] = (unsigned char)stream->stream_id;
    buf[len++] = truncated ? 2 : 1;
    buf[len++] = 'p';
    uint64_t used = conn->conn_send_queue->sndq_packets_used;
    if (exhausted) {
        conn->conn_send_queue->sndq_packets_used
            = conn->conn_send_queue->sndq_packets_used_max;
    }
    xqc_packet_in_t pi;
    xqc_int_t       ret;
    xqc_test_run_path_challenges(conn, buf, len, &pi, &ret);
    CU_ASSERT_EQUAL(ret, truncated ? -XQC_EILLEGAL_FRAME : XQC_OK);
    CU_ASSERT_EQUAL(XQC_CONN_ERR_CODE(conn->conn_err), 0);
    CU_ASSERT_EQUAL(xqc_test_count_path_response_packets(conn),
                    exhausted ? 0 : 1);
    if (truncated) {
        CU_ASSERT_PTR_EQUAL(pi.pos, buf + 9);
        CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, 0);
    } else {
        CU_ASSERT_PTR_EQUAL(pi.pos, pi.last);
        CU_ASSERT(pi.pi_frame_types & XQC_FRAME_BIT_STREAM);
        CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, 1);
        unsigned char data = 0, fin = 0;
        CU_ASSERT_EQUAL(xqc_stream_recv(stream, &data, 1, &fin), 1);
        CU_ASSERT_EQUAL(data, 'p');
        CU_ASSERT_EQUAL(fin, 0);
        CU_ASSERT_EQUAL(conn->buffered_stream_frame_count, 0);
    }
    if (exhausted) {
        conn->conn_send_queue->sndq_packets_used = used;
    }
    xqc_engine_destroy(conn->engine);
}

void
xqc_test_path_challenge_stream_tail_normal(void)
{
    xqc_test_path_challenge_stream_tail(0, 0);
}

void
xqc_test_path_challenge_stream_tail_budget_full(void)
{
    xqc_test_path_challenge_stream_tail(1, 0);
}

void
xqc_test_path_challenge_truncated_tail_budget_full(void)
{
    xqc_test_path_challenge_stream_tail(1, 1);
}

void
xqc_test_multipath_frames_require_negotiation(void)
{
    static const unsigned char mp_frames[][4] = {
        {0x95, 0x22, 0x8c, 0x00},
        {0x95, 0x22, 0x8c, 0x05},
        {0x95, 0x22, 0x8c, 0xff},
        {0x95, 0x22, 0x8c, 0x09},
        {0x95, 0x22, 0x8c, 0x0a},
        {0x95, 0x22, 0x8c, 0x0c},
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;
    size_t i;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->enable_multipath = XQC_CONN_MP_DISABLED;
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;

    /* draft-ietf-quic-multipath-10 Section 2 requires both endpoints to
     * advertise initial_max_path_id before using multipath mechanisms. */
    for (i = 0; i < sizeof(mp_frames) / sizeof(mp_frames[0]); i++) {
        memset(&packet_in, 0, sizeof(packet_in));
        packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
        packet_in.pos = (unsigned char *)mp_frames[i];
        packet_in.last = packet_in.pos + sizeof(mp_frames[i]);

        ret = xqc_process_frames(conn, &packet_in);
        CU_ASSERT_EQUAL(ret, -XQC_EMP_INVALID_MP_VERTION);
    }

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_multipath_version_requires_negotiation(void)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    conn->local_settings.enable_multipath = 0;
    conn->remote_settings.enable_multipath = 1;
    conn->local_settings.multipath_version = XQC_MULTIPATH_10;
    conn->remote_settings.multipath_version = XQC_MULTIPATH_10;
    CU_ASSERT_EQUAL(xqc_conn_multipath_version_negotiation(conn),
                    XQC_ERR_MULTIPATH_VERSION);

    conn->local_settings.enable_multipath = 1;
    CU_ASSERT_EQUAL(xqc_conn_multipath_version_negotiation(conn),
                    XQC_MULTIPATH_10);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_negotiated_multipath_frozen_frame(void)
{
    unsigned char frame[] = {0x95, 0x22, 0x8c, 0xff, 0x00, 0x01};
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn->conn_initial_path);

    conn->enable_multipath = XQC_CONN_MP_ENABLED;
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->conn_initial_path->path_state = XQC_PATH_STATE_ACTIVE;
    conn->conn_initial_path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pos = frame;
    packet_in.last = packet_in.pos + sizeof(frame);

    ret = xqc_process_frames(conn, &packet_in);
    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_initial_path->app_path_status,
                    XQC_APP_PATH_STATUS_FROZEN);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_parse_padding_frame()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    char XQC_PURE_PADDING_FRAME[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00};
    xqc_packet_in_t pi_padding;
    memset(&pi_padding, 0, sizeof(xqc_packet_in_t));
    pi_padding.pos = XQC_PURE_PADDING_FRAME;
    pi_padding.last = pi_padding.pos + sizeof(XQC_PURE_PADDING_FRAME);
    int ret = xqc_process_frames(conn, &pi_padding);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(pi_padding.pi_frame_types == XQC_FRAME_BIT_PADDING);

    /* MAX_DATA frame after PADDING frame */
    char XQC_MIXED_PADDING_FRAME[] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x3F};
    xqc_packet_in_t pi_padding_mix;
    memset(&pi_padding_mix, 0, sizeof(xqc_packet_in_t));
    pi_padding_mix.pos = XQC_MIXED_PADDING_FRAME;
    pi_padding_mix.last = pi_padding_mix.pos + sizeof(XQC_MIXED_PADDING_FRAME);
    ret = xqc_process_frames(conn, &pi_padding_mix);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(pi_padding_mix.pi_frame_types == (XQC_FRAME_BIT_PADDING | XQC_FRAME_BIT_MAX_DATA));

    xqc_engine_destroy(conn->engine);
}


#ifdef XQC_PING_ATTACK_PROTECT
static xqc_connection_t *xqc_test_server_initial_connection(void);


static xqc_connection_t *
xqc_test_server_initial_connection(void)
{
    xqc_connection_t *conn = test_engine_connect();

    CU_ASSERT(conn != NULL);
    if (conn == NULL) {
        return NULL;
    }

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->conn_state = XQC_CONN_STATE_SERVER_INIT;
    conn->conn_flag &= ~XQC_CONN_FLAG_INIT_RECVD;

    return conn;
}


void
xqc_test_initial_ping_before_crypto_accepted(void)
{
    unsigned char frames[] = {
        0x00,                   /* PADDING */
        0x01,                   /* PING */
        0x00,                   /* PADDING */
        0x06, 0x00, 0x00       /* CRYPTO, offset 0, length 0 */
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;

    conn = xqc_test_server_initial_connection();
    if (conn == NULL) {
        return;
    }

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_INIT;
    packet_in.pos = frames;
    packet_in.last = frames + sizeof(frames);

    ret = xqc_process_frames(conn, &packet_in);

    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(packet_in.pos == packet_in.last);
    CU_ASSERT((packet_in.pi_frame_types & XQC_FRAME_BIT_PING) != 0);
    CU_ASSERT((packet_in.pi_frame_types & XQC_FRAME_BIT_CRYPTO) != 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_INIT_RECVD) != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_initial_ping_without_crypto_rejected(void)
{
    unsigned char frames[] = {
        0x00,                   /* PADDING */
        0x01,                   /* PING */
        0x00                    /* PADDING */
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;

    conn = xqc_test_server_initial_connection();
    if (conn == NULL) {
        return;
    }

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_INIT;
    packet_in.pos = frames;
    packet_in.last = frames + sizeof(frames);

    ret = xqc_process_frames(conn, &packet_in);

    CU_ASSERT(ret == XQC_ERROR);
    CU_ASSERT(packet_in.pos == packet_in.last);
    CU_ASSERT((packet_in.pi_frame_types & XQC_FRAME_BIT_PING) != 0);
    CU_ASSERT((packet_in.pi_frame_types & XQC_FRAME_BIT_CRYPTO) == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_INIT_RECVD) == 0);

    xqc_engine_destroy(conn->engine);
}
#endif

static void
xqc_test_conn_close_error_type(unsigned char *frame, size_t frame_len,
    xqc_conn_err_type_t expected_type)
{
    unsigned char application_frame[] = {
        0x1d, 0x41, 0x02, 0x00
    };
    unsigned char transport_frame[] = {
        0x1c, 0x41, 0x02, 0x01, 0x00
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    unsigned char *second_frame;
    size_t second_frame_len;
    uint64_t err_code;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = frame;
    packet_in.last = frame + frame_len;

    CU_ASSERT(xqc_conn_get_err_type(conn) == XQC_CONN_ERR_TYPE_UNKNOWN);

    ret = xqc_parse_conn_close_frame(&packet_in, &err_code, conn);

    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(err_code == H3_INTERNAL_ERROR);
    CU_ASSERT(packet_in.pos == packet_in.last);
    CU_ASSERT(xqc_conn_get_err_type(conn) == expected_type);

    /*
     * CONNECTION_CLOSE can be retransmitted. Preserve the namespace of the
     * first received frame so it remains aligned with first-write-wins error
     * reporting.
     */
    if (expected_type == XQC_CONN_ERR_TYPE_APPLICATION) {
        second_frame = transport_frame;
        second_frame_len = sizeof(transport_frame);

    } else {
        second_frame = application_frame;
        second_frame_len = sizeof(application_frame);
    }

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = second_frame;
    packet_in.last = second_frame + second_frame_len;
    ret = xqc_parse_conn_close_frame(&packet_in, &err_code, conn);

    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(packet_in.pos == packet_in.last);
    CU_ASSERT(xqc_conn_get_err_type(conn) == expected_type);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_close_application_error_type(void)
{
    unsigned char frame[] = {
        0x1d, 0x41, 0x02, 0x00
    };

    xqc_test_conn_close_error_type(frame, sizeof(frame),
                                   XQC_CONN_ERR_TYPE_APPLICATION);
}

void
xqc_test_conn_close_transport_error_type_overlap(void)
{
    unsigned char frame[] = {
        0x1c, 0x41, 0x02, 0x01, 0x00
    };

    /*
     * 0x102 is both a transport CRYPTO_ERROR value and
     * H3_INTERNAL_ERROR. The 0x1c frame type is the only reliable
     * discriminator.
     */
    xqc_test_conn_close_error_type(frame, sizeof(frame),
                                   XQC_CONN_ERR_TYPE_TRANSPORT);
}


typedef struct {
    char             message[XQC_MAX_LOG_LEN];
    size_t           calls;
} xqc_test_frame_log_t;


static void
xqc_test_frame_log_write(xqc_log_level_t level, const void *buf, size_t size,
    void *user_data)
{
    xqc_test_frame_log_t *capture = user_data;

    size = xqc_min(size, sizeof(capture->message) - 1);
    memcpy(capture->message, buf, size);
    capture->message[size] = '\0';
    capture->calls++;
}


/* the qlog line of a NEW_TOKEN frame that carries value */
static void
xqc_test_new_token_qlog(const unsigned char *value, size_t len,
    xqc_test_frame_log_t *capture)
{
    xqc_log_callbacks_t callbacks = {
        .xqc_log_write_err = xqc_test_frame_log_write,
    };
    xqc_log_t log = {
        .log_level = XQC_LOG_DEBUG,
        .log_event = 1,
        .qlog_importance = EVENT_IMPORTANCE_SELECTED,
        .log_callbacks = &callbacks,
        .user_data = capture,
    };
    /* a token has no NUL after it */
    unsigned char *token = xqc_malloc(len);

    CU_ASSERT_PTR_NOT_NULL_FATAL(token);
    memcpy(token, value, len);
    memset(capture, 0, sizeof(*capture));

    xqc_log_TRA_FRAMES_PROCESSED_callback(&log, "xqc_test",
                                          XQC_FRAME_NEW_TOKEN,
                                          (uint64_t) len, token);
    xqc_free(token);
}


/*
 * The qlog of a NEW_TOKEN frame shows the token in hex: a token is binary,
 * may contain NUL bytes, and has none after it.
 */
void
xqc_test_new_token_frame_qlog(void)
{
    static const unsigned char text[] = {'t', 'k'};
    static const unsigned char binary[] = {0x00, 0x7f, 0xff};
    xqc_test_frame_log_t capture;
    char expected[XQC_MAX_LOG_LEN];

    xqc_test_new_token_qlog(text, sizeof(text), &capture);
    snprintf(expected, sizeof(expected),
             "|xqc_test|type:%d|token_length:2|token:746b|",
             XQC_FRAME_NEW_TOKEN);
    CU_ASSERT_EQUAL(capture.calls, 1);
    CU_ASSERT_STRING_EQUAL(capture.message, expected);

    xqc_test_new_token_qlog(binary, sizeof(binary), &capture);
    snprintf(expected, sizeof(expected),
             "|xqc_test|type:%d|token_length:3|token:007fff|",
             XQC_FRAME_NEW_TOKEN);
    CU_ASSERT_EQUAL(capture.calls, 1);
    CU_ASSERT_STRING_EQUAL(capture.message, expected);
}

/* what the save_token callback of xqc_test_new_token_frame_saved() got */
typedef struct {
    size_t        calls;
    unsigned char token[XQC_MAX_TOKEN_LEN];
    uint32_t      token_len;
    void         *user_data;
} xqc_test_nt_saved_t;

static xqc_test_nt_saved_t xqc_test_nt_saved;

static void
xqc_test_nt_save_token(const unsigned char *token, uint32_t token_len,
                       void *conn_user_data)
{
    xqc_test_nt_saved.calls++;
    xqc_test_nt_saved.token_len = token_len;
    xqc_test_nt_saved.user_data = conn_user_data;
    if (token_len <= sizeof(xqc_test_nt_saved.token)) {
        memcpy(xqc_test_nt_saved.token, token, token_len);
    }
}

/* the client conn receives a NEW_TOKEN frame with the token "tk" in 1-RTT */
static xqc_int_t
xqc_test_nt_receive(xqc_connection_t *conn)
{
    unsigned char   frame[] = {0x07, 0x02, 't', 'k'};
    xqc_packet_in_t packet_in;

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    return xqc_process_frames(conn, &packet_in);
}

/*
 * RFC 9000 Section 19.7: a server sends a client NEW_TOKEN frames, and the
 * client gives each token to its save_token callback with the connection's
 * user data.
 */
void
xqc_test_new_token_frame_saved(void)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->transport_cbs.save_token = xqc_test_nt_save_token;
    memset(&xqc_test_nt_saved, 0, sizeof(xqc_test_nt_saved));

    CU_ASSERT_EQUAL(xqc_test_nt_receive(conn), XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_nt_saved.calls, 1);
    CU_ASSERT_EQUAL(xqc_test_nt_saved.token_len, 2);
    CU_ASSERT(memcmp(xqc_test_nt_saved.token, "tk", 2) == 0);
    CU_ASSERT_PTR_EQUAL(xqc_test_nt_saved.user_data,
                        xqc_conn_get_user_data(conn));
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * save_token is advised for a client, not required (docs/API.md): a client
 * that does not set it processes a NEW_TOKEN frame and goes on.
 */
void
xqc_test_new_token_frame_without_save_token(void)
{
    xqc_connection_t *conn;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    CU_ASSERT_PTR_NULL_FATAL(conn->transport_cbs.save_token);

    CU_ASSERT_EQUAL(xqc_test_nt_receive(conn), XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_conn_close_reason_truncated(void)
{
    unsigned char frame[] = {
        0x1c, 0x0a, 0x00, 0x03, 'b', 'a'
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    uint64_t err_code;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    ret = xqc_parse_conn_close_frame(&packet_in, &err_code, conn);

    CU_ASSERT_EQUAL(ret, -XQC_EILLEGAL_FRAME);
    CU_ASSERT(packet_in.pos == frame);
    CU_ASSERT_EQUAL(xqc_conn_get_err_type(conn),
                    XQC_CONN_ERR_TYPE_UNKNOWN);

    xqc_engine_destroy(conn->engine);
}


static void
xqc_test_conn_close_frame_accepted(unsigned char *frame, size_t frame_len,
    xqc_pkt_type_t pkt_type, xqc_conn_type_t conn_type,
    xqc_conn_err_type_t expected_type)
{
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_type = conn_type;

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = pkt_type;
    packet_in.pos = frame;
    packet_in.last = frame + frame_len;

    ret = xqc_process_frames(conn, &packet_in);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT(packet_in.pos == packet_in.last);
    CU_ASSERT_EQUAL(packet_in.pi_frame_types,
                    XQC_FRAME_BIT_CONNECTION_CLOSE);
    CU_ASSERT_EQUAL(xqc_conn_get_err_type(conn), expected_type);
    CU_ASSERT_EQUAL(conn->conn_state, XQC_CONN_STATE_DRAINING);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_conn_close_valid_packet_types(void)
{
    unsigned char transport_frame[] = {0x1c, 0x00, 0x00, 0x00};
    unsigned char application_frame[] = {0x1d, 0x00, 0x00};
    unsigned char reason_frame[] = {
        0x1c, 0x00, 0x00, 0x03, 'b', 'y', 'e'
    };

    xqc_test_conn_close_frame_accepted(transport_frame,
        sizeof(transport_frame), XQC_PTYPE_INIT, XQC_CONN_TYPE_CLIENT,
        XQC_CONN_ERR_TYPE_TRANSPORT);
    xqc_test_conn_close_frame_accepted(transport_frame,
        sizeof(transport_frame), XQC_PTYPE_HSK, XQC_CONN_TYPE_CLIENT,
        XQC_CONN_ERR_TYPE_TRANSPORT);
    xqc_test_conn_close_frame_accepted(application_frame,
        sizeof(application_frame), XQC_PTYPE_0RTT, XQC_CONN_TYPE_SERVER,
        XQC_CONN_ERR_TYPE_APPLICATION);
    xqc_test_conn_close_frame_accepted(application_frame,
        sizeof(application_frame), XQC_PTYPE_SHORT_HEADER,
        XQC_CONN_TYPE_CLIENT, XQC_CONN_ERR_TYPE_APPLICATION);
    xqc_test_conn_close_frame_accepted(reason_frame,
        sizeof(reason_frame), XQC_PTYPE_SHORT_HEADER,
        XQC_CONN_TYPE_CLIENT, XQC_CONN_ERR_TYPE_TRANSPORT);
}


static void
xqc_test_conn_close_app_error_rejected(xqc_pkt_type_t pkt_type)
{
    unsigned char frame[] = {0x1d, 0x00, 0x00};
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = pkt_type;
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    ret = xqc_process_frames(conn, &packet_in);

    CU_ASSERT_EQUAL(ret, -XQC_EPROTO);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT_EQUAL(xqc_conn_get_err_type(conn), XQC_CONN_ERR_TYPE_UNKNOWN);
    CU_ASSERT_EQUAL(packet_in.pi_frame_types, 0);
    CU_ASSERT(packet_in.pos == frame);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_conn_close_app_error_in_handshake_rejected(void)
{
    xqc_test_conn_close_app_error_rejected(XQC_PTYPE_INIT);
    xqc_test_conn_close_app_error_rejected(XQC_PTYPE_HSK);
}


void
xqc_test_peer_key_update_error_not_0rtt(void)
{
    unsigned char frame[] = {
        0x1c, 0x0e, 0x00, 0x00
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    ret = xqc_process_conn_close_frame(conn, &packet_in);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_KEY_UPDATE_ERROR);
    CU_ASSERT_EQUAL(xqc_conn_get_err_type(conn),
                    XQC_CONN_ERR_TYPE_TRANSPORT);
    CU_ASSERT_FALSE(xqc_conn_should_clear_0rtt_ticket(conn->conn_err));

    xqc_engine_destroy(conn->engine);
}


/*
 * A multipath server facing a client that opens new paths. Path IDs 1 to
 * XQC_TEST_MP_SERVER_MAX_PATH_ID are allowed on both sides; the server has
 * issued one connection ID per path ID, the client none yet.
 */
#define XQC_TEST_MP_SERVER_MAX_PATH_ID 4
#define XQC_TEST_MP_CID_LEN 8
#define XQC_TEST_MP_SCID_BYTE 0x50
#define XQC_TEST_MP_DCID_BYTE 0x60

/* draft-ietf-quic-multipath-10 frame types, as 4-byte varints */
#define XQC_TEST_FT_MP_ABANDON 0x95, 0x22, 0x8c, 0x05
#define XQC_TEST_FT_MP_STANDBY 0x95, 0x22, 0x8c, 0x07
#define XQC_TEST_FT_MP_NEW_CONN_ID 0x95, 0x22, 0x8c, 0x09

#define XQC_TEST_PATH_CHALLENGE(...) 0x1a, __VA_ARGS__

static xqc_connection_t *xqc_test_mp_server_conn(void);
static void              xqc_test_mp_cid(xqc_cid_t *cid, unsigned char byte,
                                         uint64_t path_id);
static void      xqc_test_mp_add_scid(xqc_connection_t *conn, uint64_t path_id,
                                      xqc_cid_t *scid);
static void      xqc_test_mp_add_dcid(xqc_connection_t *conn, uint64_t path_id);
static xqc_int_t xqc_test_mp_feed(xqc_connection_t *conn, unsigned char *frames,
                                  size_t len, const xqc_cid_t *pkt_dcid);
static int       xqc_test_mp_queued_response(xqc_connection_t    *conn,
                                             const unsigned char *data);

static xqc_connection_t *
xqc_test_mp_server_conn(void)
{
    xqc_connection_t *conn = test_engine_connect();

    if (conn == NULL) {
        return NULL;
    }

    conn->conn_type = XQC_CONN_TYPE_SERVER;
    conn->enable_multipath = XQC_CONN_MP_ENABLED;
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->local_max_path_id = XQC_TEST_MP_SERVER_MAX_PATH_ID;
    conn->remote_max_path_id = XQC_TEST_MP_SERVER_MAX_PATH_ID;
    conn->curr_max_path_id = XQC_TEST_MP_SERVER_MAX_PATH_ID;
    if (xqc_conn_add_path_cid_sets(conn, XQC_INITIAL_PATH_ID + 1,
                                   XQC_TEST_MP_SERVER_MAX_PATH_ID)
        != XQC_OK)
    {
        xqc_engine_destroy(conn->engine);
        return NULL;
    }

    return conn;
}

static void
xqc_test_mp_cid(xqc_cid_t *cid, unsigned char byte, uint64_t path_id)
{
    memset(cid, 0, sizeof(*cid));
    cid->cid_len = XQC_TEST_MP_CID_LEN;
    memset(cid->cid_buf, byte + (unsigned char)path_id, XQC_TEST_MP_CID_LEN);
    cid->path_id = path_id;
}

/* a connection ID the server issued for path_id */
static void
xqc_test_mp_add_scid(xqc_connection_t *conn, uint64_t path_id, xqc_cid_t *scid)
{
    xqc_test_mp_cid(scid, XQC_TEST_MP_SCID_BYTE, path_id);
    CU_ASSERT_EQUAL(xqc_cid_set_insert_cid(&conn->scid_set, scid,
                                           XQC_CID_UNUSED,
                                           XQC_CONN_ACTIVE_CID_LIMIT, path_id),
                    XQC_OK);
}

/* a connection ID the client issued for path_id */
static void
xqc_test_mp_add_dcid(xqc_connection_t *conn, uint64_t path_id)
{
    xqc_cid_t dcid;

    xqc_test_mp_cid(&dcid, XQC_TEST_MP_DCID_BYTE, path_id);
    CU_ASSERT_EQUAL(xqc_cid_set_insert_cid(&conn->dcid_set, &dcid,
                                           XQC_CID_UNUSED,
                                           XQC_CONN_ACTIVE_CID_LIMIT, path_id),
                    XQC_OK);
}

/* a 1-RTT packet that came on the path ID of pkt_dcid */
static xqc_int_t
xqc_test_mp_feed(xqc_connection_t *conn, unsigned char *frames, size_t len,
                 const xqc_cid_t *pkt_dcid)
{
    xqc_packet_in_t pi;

    memset(&pi, 0, sizeof(pi));
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;
    pi.pi_pkt.pkt_dcid = *pkt_dcid;
    pi.pi_path_id = pkt_dcid->path_id;
    pi.pos = frames;
    pi.last = frames + len;

    return xqc_process_frames(conn, &pi);
}

/* number of queued PATH_RESPONSE frames echoing data */
static int
xqc_test_mp_queued_response(xqc_connection_t *conn, const unsigned char *data)
{
    xqc_list_head_t *queues[] = {
        &conn->conn_send_queue->sndq_send_packets_high_pri,
        &conn->conn_send_queue->sndq_send_packets,
    };
    xqc_list_head_t  *pos;
    xqc_packet_out_t *po;
    unsigned char    *p, *end;
    int               n = 0;

    for (size_t i = 0; i < sizeof(queues) / sizeof(queues[0]); i++) {
        xqc_list_for_each(pos, queues[i])
        {
            po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if (!(po->po_frame_types & XQC_FRAME_BIT_PATH_RESPONSE)) {
                continue;
            }

            end = po->po_buf + po->po_used_size;
            for (p = po->po_payload; p + 1 + XQC_PATH_CHALLENGE_DATA_LEN <= end;
                 p++)
            {
                if (p[0] == 0x1b
                    && memcmp(p + 1, data, XQC_PATH_CHALLENGE_DATA_LEN) == 0)
                {
                    n++;
                    break;
                }
            }
        }
    }

    return n;
}

/*
 * RFC 10069 Section 3.1: a server that has no connection ID of the client
 * for a new path ID yet "could delay sending the PATH_RESPONSE until
 * sufficient resources are available" (draft-ietf-quic-multipath-10
 * Section 3.1: such a PATH_CHALLENGE SHOULD be ignored). The connection
 * stays open, and the client's next PATH_CHALLENGE sets the path up once
 * the client's connection IDs have arrived.
 */
void
xqc_test_mp_server_delays_path_without_peer_cid(void)
{
    unsigned char  frames[] = {XQC_TEST_PATH_CHALLENGE(1, 2, 3, 4, 5, 6, 7, 8)};
    unsigned char *data = frames + 1;
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 1, &scid);

    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    CU_ASSERT_EQUAL(conn->conn_err, 0);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 1));
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, data), 0);
    CU_ASSERT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_RECV_NEW_PATH, 0);
    CU_ASSERT_EQUAL(conn->create_path_count, 1);

    /* the client's connection IDs arrive, then the PATH_CHALLENGE again */
    xqc_test_mp_add_dcid(conn, 1);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    path = xqc_conn_find_path_by_path_id(conn, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, data), 1);
    CU_ASSERT_NOT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_RECV_NEW_PATH, 0);
    CU_ASSERT_EQUAL(conn->validating_path_id, 1);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * draft-ietf-quic-multipath-10 Section 3.1: "the MP_NEW_CONNECTION_ID might
 * be sent in the same packet and in this case the PATH_CHALLENGE SHOULD be
 * processed", whatever the order of the two frames.
 */
void
xqc_test_mp_server_path_cid_after_challenge(void)
{
    unsigned char frames[] = {
        XQC_TEST_PATH_CHALLENGE(8, 7, 6, 5, 4, 3, 2, 1),
        /* path ID 2, sequence number 0, retire prior to 0 */
        XQC_TEST_FT_MP_NEW_CONN_ID,
        0x02,
        0x00,
        0x00,
        XQC_TEST_MP_CID_LEN,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0xa0,
        0xa1,
        0xa2,
        0xa3,
        0xa4,
        0xa5,
        0xa6,
        0xa7,
        0xa8,
        0xa9,
        0xaa,
        0xab,
        0xac,
        0xad,
        0xae,
        0xaf,
    };
    unsigned char    *data = frames + 1;
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 2, &scid);

    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    path = xqc_conn_find_path_by_path_id(conn, 2);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);
    CU_ASSERT_EQUAL(path->path_dcid.cid_buf[0], 0x62);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, data), 1);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * A PATH_STANDBY that the client sends with the PATH_CHALLENGE opening the
 * path applies to the new path (RFC 10069 Section 4.3), as does the second
 * of two PATH_CHALLENGE frames with the client's connection IDs between
 * them: each is answered on the one path.
 */
void
xqc_test_mp_server_path_frames_after_challenge(void)
{
    unsigned char frames[] = {
        XQC_TEST_PATH_CHALLENGE(1, 1, 1, 1, 1, 1, 1, 1),
        XQC_TEST_FT_MP_STANDBY,
        0x01,
        0x01,
    };
    unsigned char two[] = {
        XQC_TEST_PATH_CHALLENGE(2, 2, 2, 2, 2, 2, 2, 2),
        /* path ID 2, sequence number 0, retire prior to 0 */
        XQC_TEST_FT_MP_NEW_CONN_ID,
        0x02,
        0x00,
        0x00,
        XQC_TEST_MP_CID_LEN,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0x62,
        0xb0,
        0xb1,
        0xb2,
        0xb3,
        0xb4,
        0xb5,
        0xb6,
        0xb7,
        0xb8,
        0xb9,
        0xba,
        0xbb,
        0xbc,
        0xbd,
        0xbe,
        0xbf,
        XQC_TEST_PATH_CHALLENGE(9, 9, 9, 9, 9, 9, 9, 9),
    };
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 1, &scid);
    xqc_test_mp_add_dcid(conn, 1);

    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    path = xqc_conn_find_path_by_path_id(conn, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, frames + 1), 1);

    /* the PATH_STANDBY of the packet applies once the path is validated */
    xqc_path_validate(path);
    CU_ASSERT_EQUAL(path->app_path_status, XQC_APP_PATH_STATUS_STANDBY);

    xqc_test_mp_add_scid(conn, 2, &scid);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, two, sizeof(two), &scid), XQC_OK);
    CU_ASSERT_PTR_NOT_NULL(xqc_conn_find_path_by_path_id(conn, 2));
    CU_ASSERT_EQUAL(conn->create_path_count, 3);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, two + 1), 1);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(
                        conn, two + sizeof(two) - XQC_PATH_CHALLENGE_DATA_LEN),
                    1);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 10069 Section 3.4: "After a path is abandoned, the path ID MUST NOT be
 * reused for new paths"; Section 4: frames for a path ID that cannot be
 * processed anymore are silently ignored. The client abandons path 3 before
 * its PATH_CHALLENGE, delayed, arrives.
 */
void
xqc_test_mp_server_ignores_abandoned_path_id(void)
{
    unsigned char abandon[] = {XQC_TEST_FT_MP_ABANDON, 0x03, 0x00, 0x00};
    unsigned char frames[] = {XQC_TEST_PATH_CHALLENGE(3, 3, 3, 3, 3, 3, 3, 3)};
    xqc_connection_t *conn;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 3, &scid);
    xqc_test_mp_add_dcid(conn, 3);

    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, abandon, sizeof(abandon),
                                     &conn->scid_set.user_scid),
                    XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 3));
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, frames + 1), 0);
    CU_ASSERT_EQUAL(xqc_get_path_cid_set(&conn->scid_set, 3)->set_state,
                    XQC_CID_SET_ABANDONED);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * RFC 10069 Sections 3.1 and 4.2.1: a path the server lacks the resources
 * for is not set up, and the connection stays open. Here the connection has
 * created XQC_MAX_PATHS_COUNT paths.
 */
void
xqc_test_mp_server_path_limit_keeps_connection(void)
{
    unsigned char frames[] = {XQC_TEST_PATH_CHALLENGE(4, 4, 4, 4, 4, 4, 4, 4)};
    xqc_connection_t *conn;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 4, &scid);
    xqc_test_mp_add_dcid(conn, 4);
    conn->create_path_count = XQC_MAX_PATHS_COUNT;

    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 4));
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, frames + 1), 0);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/* an allocation failure while the path is set up only delays it */
void
xqc_test_mp_server_path_alloc_failure_delays(void)
{
#ifdef XQC_TEST_ALLOC_WRAP
    unsigned char frames[] = {XQC_TEST_PATH_CHALLENGE(5, 5, 5, 5, 5, 5, 5, 5)};
    xqc_connection_t *conn;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 1, &scid);
    xqc_test_mp_add_dcid(conn, 1);

    /* the first allocation, the path context, fails */
    xqc_test_alloc_failed = 0;
    xqc_test_alloc_fail_at = 1;
    xqc_test_alloc_count = 0;
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    xqc_test_alloc_count = -1;
    CU_ASSERT_EQUAL(xqc_test_alloc_failed, 1);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 1));
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    /* nothing was taken: the next PATH_CHALLENGE sets the path up */
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                    XQC_OK);
    CU_ASSERT_PTR_NOT_NULL(xqc_conn_find_path_by_path_id(conn, 1));
    CU_ASSERT_EQUAL(xqc_test_mp_queued_response(conn, frames + 1), 1);

    xqc_engine_destroy(conn->engine);

    /*
     * Each allocation of the setup fails in turn. One that fails before the
     * path is listed leaves no path and the connection open; once the path
     * is listed, a failure to initialize it closes the connection, which
     * keeps no half set-up path.
     */
    int before_listed = 0, after_listed = 0;
    for (long at = 1; at < 64; at++) {
        conn = xqc_test_mp_server_conn();
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_test_mp_add_scid(conn, 1, &scid);
        xqc_test_mp_add_dcid(conn, 1);

        xqc_test_alloc_failed = 0;
        xqc_test_alloc_fail_at = at;
        xqc_test_alloc_count = 0;
        CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, frames, sizeof(frames), &scid),
                        XQC_OK);
        xqc_test_alloc_count = -1;

        xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, 1);
        if (!xqc_test_alloc_failed) {
            /* the setup made fewer allocations: it succeeded */
            CU_ASSERT_PTR_NOT_NULL(path);
            CU_ASSERT_EQUAL(conn->conn_err, 0);
            xqc_engine_destroy(conn->engine);
            break;
        }

        if (path == NULL) {
            before_listed++;
            CU_ASSERT_EQUAL(conn->conn_err, 0);

        } else if (path->path_state == XQC_PATH_STATE_INIT) {
            after_listed++;
            CU_ASSERT_EQUAL(conn->conn_err, TRA_INTERNAL_ERROR);
        }
        xqc_engine_destroy(conn->engine);
    }
    CU_ASSERT(before_listed > 0);
    CU_ASSERT(after_listed > 0);
#endif
}

/*
 * no path is created on path_id, for the reason xqc_conn_check_new_path()
 * gives
 */
static void
xqc_test_mp_path_refused(xqc_connection_t *conn, xqc_cid_t *scid,
                         uint64_t path_id, xqc_path_create_result_t reason)
{
    CU_ASSERT_EQUAL(xqc_conn_check_new_path(conn, scid, NULL, path_id), reason);
    CU_ASSERT_PTR_NULL(xqc_conn_create_path_inner(
        conn, scid, NULL, XQC_APP_PATH_STATUS_AVAILABLE, path_id));
}

/* the reason xqc_conn_check_new_path() gives for each refusal */
void
xqc_test_mp_path_create_result(void)
{
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_cid_t         scid, unknown;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 1, &scid);

    /* no connection ID of the client for path ID 1 */
    xqc_test_mp_path_refused(conn, &scid, 1, XQC_PATH_CREATE_NO_PEER_CID);

    /* a connection ID that is not the endpoint's for path ID 1 */
    xqc_test_mp_add_dcid(conn, 1);
    xqc_test_mp_cid(&unknown, 0x70, 1);
    xqc_test_mp_path_refused(conn, &unknown, 1, XQC_PATH_CREATE_NO_LOCAL_CID);

    /* no unused connection ID of the endpoint for path ID 2 */
    xqc_test_mp_add_dcid(conn, 2);
    xqc_test_mp_path_refused(conn, NULL, 2, XQC_PATH_CREATE_NO_LOCAL_CID);

    /* too many paths */
    conn->create_path_count = XQC_MAX_PATHS_COUNT;
    xqc_test_mp_path_refused(conn, &scid, 1, XQC_PATH_CREATE_LIMIT_REACHED);
    conn->create_path_count = 1;

    /* created: the path ID is in use from now on */
    CU_ASSERT_EQUAL(xqc_conn_check_new_path(conn, &scid, NULL, 1),
                    XQC_PATH_CREATE_OK);
    path = xqc_conn_create_path_inner(conn, &scid, NULL,
                                      XQC_APP_PATH_STATUS_AVAILABLE, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    xqc_test_mp_add_dcid(conn, 1);
    xqc_test_mp_path_refused(conn, &scid, 1, XQC_PATH_CREATE_PATH_ID_IN_USE);

    /* a path ID the peer abandoned before it had a path */
    xqc_test_mp_add_scid(conn, 3, &scid);
    xqc_test_mp_add_dcid(conn, 3);
    xqc_cid_set_update_state(&conn->scid_set, 3, XQC_CID_SET_ABANDONED);
    xqc_cid_set_update_state(&conn->dcid_set, 3, XQC_CID_SET_ABANDONED);
    xqc_test_mp_path_refused(conn, &scid, 3, XQC_PATH_CREATE_PATH_ID_ABANDONED);

    CU_ASSERT_STRING_EQUAL(
        xqc_path_create_result_str(XQC_PATH_CREATE_NO_PEER_CID),
        "no peer CID for the path ID");
    CU_ASSERT_STRING_EQUAL(xqc_path_create_result_str(XQC_PATH_CREATE_RESULT_N),
                           "unknown");

    xqc_engine_destroy(conn->engine);
}

/* number of queued packets with a PATH_CHALLENGE on path_id */
static int
xqc_test_mp_queued_challenges(xqc_connection_t *conn, uint64_t path_id)
{
    xqc_list_head_t *queues[] = {
        &conn->conn_send_queue->sndq_send_packets_high_pri,
        &conn->conn_send_queue->sndq_send_packets,
    };
    xqc_list_head_t  *pos;
    xqc_packet_out_t *po;
    int               n = 0;

    for (size_t i = 0; i < sizeof(queues) / sizeof(queues[0]); i++) {
        xqc_list_for_each(pos, queues[i])
        {
            po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            if ((po->po_frame_types & XQC_FRAME_BIT_PATH_CHALLENGE)
                && po->po_path_id == path_id)
            {
                n++;
            }
        }
    }

    return n;
}

/*
 * RFC 10069 Section 3.1: "The server might receive packets for a yet unused
 * path ID that do not contain a PATH_CHALLENGE frame. Such packets are valid
 * if they can be properly decrypted given a valid connection ID." The first
 * such packet sets the path up, as a PATH_CHALLENGE would: the server
 * acknowledges it and challenges the client on the path.
 */
void
xqc_test_mp_server_path_without_challenge(void)
{
    unsigned char     ping[] = {0x01};
    xqc_connection_t *conn;
    xqc_path_ctx_t   *path;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_test_mp_add_scid(conn, 1, &scid);
    xqc_test_mp_add_dcid(conn, 1);

    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, ping, sizeof(ping), &scid), XQC_OK);
    path = xqc_conn_find_path_by_path_id(conn, 1);
    CU_ASSERT_PTR_NOT_NULL_FATAL(path);
    CU_ASSERT_EQUAL(path->path_state, XQC_PATH_STATE_VALIDATING);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_challenges(conn, 1), 1);
    CU_ASSERT_NOT_EQUAL(conn->conn_flag & XQC_CONN_FLAG_RECV_NEW_PATH, 0);
    CU_ASSERT_EQUAL(conn->validating_path_id, 1);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

/*
 * A packet without PATH_CHALLENGE sets no path up when it needs no
 * acknowledgment, when the client's connection IDs for its path ID have not
 * arrived, or when the path ID was abandoned (RFC 10069 Section 3.4); the
 * connection stays open.
 */
void
xqc_test_mp_server_path_without_challenge_refused(void)
{
    unsigned char     padding[] = {0x00, 0x00, 0x00};
    unsigned char     ping[] = {0x01};
    unsigned char     abandon[] = {XQC_TEST_FT_MP_ABANDON, 0x03, 0x00, 0x00};
    xqc_connection_t *conn;
    xqc_cid_t         scid;

    conn = xqc_test_mp_server_conn();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    /* not ack-eliciting */
    xqc_test_mp_add_scid(conn, 1, &scid);
    xqc_test_mp_add_dcid(conn, 1);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, padding, sizeof(padding), &scid),
                    XQC_OK);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 1));

    /* no connection ID of the client for path ID 2 */
    xqc_test_mp_add_scid(conn, 2, &scid);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, ping, sizeof(ping), &scid), XQC_OK);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 2));

    /* path ID 3 abandoned by the client before any of its packets came */
    xqc_test_mp_add_scid(conn, 3, &scid);
    xqc_test_mp_add_dcid(conn, 3);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, abandon, sizeof(abandon),
                                     &conn->scid_set.user_scid),
                    XQC_OK);
    CU_ASSERT_EQUAL(xqc_test_mp_feed(conn, ping, sizeof(ping), &scid), XQC_OK);
    CU_ASSERT_PTR_NULL(xqc_conn_find_path_by_path_id(conn, 3));

    CU_ASSERT_EQUAL(conn->create_path_count, 1);
    CU_ASSERT_EQUAL(xqc_test_mp_queued_challenges(conn, 1)
                        + xqc_test_mp_queued_challenges(conn, 2)
                        + xqc_test_mp_queued_challenges(conn, 3),
                    0);
    CU_ASSERT_EQUAL(conn->conn_err, 0);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_large_ack_frame()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    char XQC_ACK_FRAME[] = {0x02,       /* type */ 
                            0x40, 0xFF, /* Largest Acknowledged, 256 */
                            0x00,       /* ACK Delay */
                            0x40, 0x7F, /* ACK range count, 127 */
                            0x00,       /* first ack range */
                            0x00, 0x00, /* gap: 0, range: 0 */
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 
                            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    xqc_packet_in_t pi_ack;
    memset(&pi_ack, 0, sizeof(xqc_packet_in_t));
    pi_ack.pos = XQC_ACK_FRAME;
    pi_ack.last = pi_ack.pos + sizeof(XQC_ACK_FRAME);

    int ret = xqc_process_frames(conn, &pi_ack);
    CU_ASSERT(pi_ack.pi_frame_types == XQC_FRAME_BIT_ACK);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_ack_range_zero_boundary()
{
    unsigned char frame[] = {
        0x02,       /* ACK */
        0x0a,       /* largest acknowledged = 10 */
        0x00,       /* ACK delay */
        0x02,       /* ACK range count = 2 */
        0x02,       /* first ACK range: 10..8 */
        0x01, 0x02, /* gap = 1, ACK range: 5..3 */
        0x01, 0x00  /* gap = 1, ACK range: 0..0 */
    };
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_ack_info_t ack_info;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&packet_in, 0, sizeof(packet_in));
    memset(&ack_info, 0, sizeof(ack_info));
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);

    ret = xqc_parse_ack_frame(&packet_in, conn, &ack_info);

    CU_ASSERT_EQUAL(ret, XQC_OK);
    CU_ASSERT_EQUAL(ack_info.n_ranges, 3);
    CU_ASSERT_EQUAL(ack_info.ranges[0].high, 10);
    CU_ASSERT_EQUAL(ack_info.ranges[0].low, 8);
    CU_ASSERT_EQUAL(ack_info.ranges[1].high, 5);
    CU_ASSERT_EQUAL(ack_info.ranges[1].low, 3);
    CU_ASSERT_EQUAL(ack_info.ranges[2].high, 0);
    CU_ASSERT_EQUAL(ack_info.ranges[2].low, 0);
    CU_ASSERT(packet_in.pos == packet_in.last);
    CU_ASSERT((packet_in.pi_frame_types & XQC_FRAME_BIT_ACK) != 0);

    xqc_engine_destroy(conn->engine);
}


static void
xqc_test_ack_range_rejected(unsigned char *frame, size_t frame_len)
{
    xqc_connection_t *conn;
    xqc_packet_in_t packet_in;
    xqc_ack_info_t ack_info;
    xqc_int_t ret;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    memset(&packet_in, 0, sizeof(packet_in));
    memset(&ack_info, 0, sizeof(ack_info));
    packet_in.pos = frame;
    packet_in.last = frame + frame_len;

    ret = xqc_parse_ack_frame(&packet_in, conn, &ack_info);

    CU_ASSERT_EQUAL(ret, -XQC_EILLEGAL_FRAME);
    CU_ASSERT_EQUAL(conn->conn_err, TRA_FRAME_ENCODING_ERROR);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT_EQUAL(packet_in.pi_frame_types & XQC_FRAME_BIT_ACK, 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_ack_range_negative_rejected()
{
    unsigned char first_range[] = {
        0x02, 0x00, 0x00, 0x00, 0x01
    };
    unsigned char gap[] = {
        0x02, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00
    };
    unsigned char range[] = {
        0x02, 0x03, 0x00, 0x01, 0x00, 0x00, 0x02
    };
    unsigned char after_storage_limit[135];
    unsigned char *p;

    xqc_test_ack_range_rejected(first_range, sizeof(first_range));
    xqc_test_ack_range_rejected(gap, sizeof(gap));
    xqc_test_ack_range_rejected(range, sizeof(range));

    p = after_storage_limit;
    *p++ = 0x02;       /* ACK */
    *p++ = 0x40;
    *p++ = 0x7f;       /* largest acknowledged = 127 */
    *p++ = 0x00;       /* ACK delay */
    *p++ = 0x40;
    *p++ = 0x40;       /* ACK range count = 64 */
    *p++ = 0x00;       /* first ACK range */
    for (int i = 0; i < 64; ++i) {
        *p++ = 0x00;   /* gap */
        *p++ = 0x00;   /* ACK range length */
    }

    CU_ASSERT_EQUAL(p - after_storage_limit,
                    sizeof(after_storage_limit));
    xqc_test_ack_range_rejected(after_storage_limit,
                                sizeof(after_storage_limit));
}


/*
 * The fields of ACK frames are 62-bit integers: the ACK, ACK_MP and
 * ACK_EXTENDED generators write a First ACK Range and a Gap of 2^32
 * packet numbers or more whole, and the frames parse back to the
 * recorded ranges.
 */
void
xqc_test_ack_frame_64_bit_ranges(void)
{
    const xqc_pktno_range_t ranges[] = {
        { .low = 1ULL << 33, .high = (1ULL << 34) + 5 },
        { .low = 0, .high = 10 },
    };
    const size_t n_ranges = sizeof(ranges) / sizeof(ranges[0]);
    xqc_connection_t *conn;
    xqc_recv_record_t record;
    xqc_recv_timestamps_info_t *ts_info;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->conn_settings.multipath_version = XQC_MULTIPATH_10;
    conn->local_settings.extended_ack_features = 2;

    memset(&record, 0, sizeof(record));
    xqc_init_list_head(&record.list_head);
    for (size_t i = 0; i < n_ranges; i++) {
        xqc_pktno_range_node_t *node = xqc_calloc(1, sizeof(*node));
        CU_ASSERT_PTR_NOT_NULL_FATAL(node);
        node->pktno_range = ranges[i];
        xqc_list_add_tail(&node->list, &record.list_head);
        record.node_count++;
    }
    ts_info = xqc_recv_timestamps_info_create();
    CU_ASSERT_PTR_NOT_NULL_FATAL(ts_info);

    for (int kind = 0; kind < 3; kind++) {
        xqc_packet_out_t *packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
        CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);
        packet_out->po_pkt.pkt_pns = XQC_PNS_APP_DATA;

        int has_gap = 0;
        xqc_packet_number_t largest_ack = 0;
        ssize_t len;
        if (kind == 0) {
            len = xqc_gen_ack_frame(conn, packet_out, 1000, 0, &record, 1000,
                                    &has_gap, &largest_ack);
        } else if (kind == 1) {
            len = xqc_gen_ack_mp_frame(conn, 1, packet_out, 1000, 0, &record, 1000,
                                       &has_gap, &largest_ack);
        } else {
            len = xqc_gen_ack_ext_frame(conn, packet_out, 1000, 0, &record, 1000,
                                        &has_gap, &largest_ack, ts_info);
        }
        CU_ASSERT_FATAL(len > 0);
        CU_ASSERT_EQUAL(largest_ack, ranges[0].high);

        xqc_packet_in_t packet_in;
        xqc_ack_info_t ack_info;
        xqc_ack_timestamp_info_t ack_ts;
        uint64_t path_id = 0;
        xqc_int_t ret;
        memset(&packet_in, 0, sizeof(packet_in));
        memset(&ack_info, 0, sizeof(ack_info));
        ack_ts.report_num = 0;
        packet_in.pos = packet_out->po_buf;
        packet_in.last = packet_out->po_buf + len;
        packet_in.pi_pkt.pkt_pns = XQC_PNS_APP_DATA;

        if (kind == 0) {
            ret = xqc_parse_ack_frame(&packet_in, conn, &ack_info);
        } else if (kind == 1) {
            ret = xqc_parse_ack_mp_frame(&packet_in, conn, &path_id, &ack_info);
        } else {
            ret = xqc_parse_ack_ext_frame(&packet_in, conn, &ack_info, &ack_ts);
        }
        CU_ASSERT_EQUAL(ret, XQC_OK);
        CU_ASSERT(packet_in.pos == packet_in.last);
        CU_ASSERT_EQUAL(ack_info.n_ranges, n_ranges);
        for (size_t i = 0; i < n_ranges && i < ack_info.n_ranges; i++) {
            CU_ASSERT_EQUAL(ack_info.ranges[i].high, ranges[i].high);
            CU_ASSERT_EQUAL(ack_info.ranges[i].low, ranges[i].low);
        }

        xqc_packet_out_destroy(packet_out);
    }

    xqc_recv_timestamps_info_destroy(ts_info);
    xqc_recv_record_destroy(&record);
    xqc_engine_destroy(conn->engine);
}


/*
 * RFC 9000 Section 19.3: the ACK Delay field times 2^ack_delay_exponent can
 * exceed 64 bits; the decoded delay saturates instead of wrapping (2^44
 * shifted by 20 used to give 0).
 */
void
xqc_test_ack_delay_saturates(void)
{
    unsigned char frame[] = {
        0x02, /* ACK */
        0x0a, /* largest acknowledged = 10 */
        0xc0, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, /* ACK delay = 2^44 */
        0x00,                                           /* ACK range count */
        0x00                                            /* first ACK range */
    };
    unsigned char small[]
        = {0x02, 0x0a, 0x40, 0x64, 0x00, 0x00}; /* ACK delay = 100 */
    xqc_connection_t *conn;
    xqc_packet_in_t   packet_in;
    xqc_ack_info_t    ack_info;

    conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    conn->remote_settings.ack_delay_exponent = 20;

    memset(&packet_in, 0, sizeof(packet_in));
    memset(&ack_info, 0, sizeof(ack_info));
    packet_in.pos = frame;
    packet_in.last = frame + sizeof(frame);
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&packet_in, conn, &ack_info), XQC_OK);
    CU_ASSERT_EQUAL(ack_info.ack_delay, XQC_MAX_UINT64_VALUE);

    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pos = small;
    packet_in.last = small + sizeof(small);
    CU_ASSERT_EQUAL(xqc_parse_ack_frame(&packet_in, conn, &ack_info), XQC_OK);
    CU_ASSERT_EQUAL(ack_info.ack_delay, 100ULL << 20);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_offset_overflow()
{
    xqc_connection_t *conn;
    xqc_stream_frame_t frame;
    xqc_stream_id_t stream_id;
    int ret;

    /*
     * STREAM frame: first_byte=0x0e (OFF=1, LEN=1, FIN=0)
     * stream_id=0 (1-byte varint: 0x00)
     * offset = 8-byte varint
     * length = 1-byte varint
     * data = 1 byte (0x00)
     *
     * 8-byte varint: high 2 bits = 0xC0, remaining 62 bits = value
     * (1 << 62) - 1 is encoded as 0xFF FF FF FF FF FF FF FF
     * (1 << 62) - 2 is encoded as 0xFF FF FF FF FF FF FF FE
     */

    /* Case 1: offset=(1 << 62) - 1, length=1 exceeds 2^62 - 1. */
    unsigned char frame_overflow[] = {
        0x0e,                                           /* STREAM + OFF + LEN */
        0x00,                                           /* stream_id = 0 */
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, /* offset = (1<<62)-1 */
        0x01,                                           /* length = 1 */
        0x00                                            /* 1 byte data */
    };
    ret = xqc_test_parse_stream_frame_inner(frame_overflow,
                                            sizeof(frame_overflow), &frame,
                                            &stream_id, &conn);
    CU_ASSERT(ret == -XQC_EILLEGAL_FRAME);
    CU_ASSERT(conn->conn_err == TRA_FRAME_ENCODING_ERROR);
    xqc_engine_destroy(conn->engine);

    /* Case 2: offset=(1 << 62) - 2, length=1 reaches the boundary. */
    unsigned char frame_boundary[] = {
        0x0e,
        0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, /* offset = (1<<62)-2 */
        0x01,                                           /* length = 1 */
        0x00                                            /* 1 byte data */
    };
    ret = xqc_test_parse_stream_frame_inner(frame_boundary,
                                            sizeof(frame_boundary), &frame,
                                            &stream_id, &conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream_id == 0);
    CU_ASSERT(frame.data_offset == ((UINT64_C(1) << 62) - 2));
    CU_ASSERT(frame.data_length == 1);
    CU_ASSERT(conn->conn_err == 0);
    xqc_free(frame.data);
    xqc_engine_destroy(conn->engine);

    /* Case 3: offset=(1 << 62) - 1, length=0 reaches the boundary. */
    unsigned char frame_zero_len[] = {
        0x0e,
        0x00,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00,                                           /* length = 0 */
    };
    ret = xqc_test_parse_stream_frame_inner(frame_zero_len,
                                            sizeof(frame_zero_len), &frame,
                                            &stream_id, &conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream_id == 0);
    CU_ASSERT(frame.data_offset == ((UINT64_C(1) << 62) - 1));
    CU_ASSERT(frame.data_length == 0);
    CU_ASSERT(conn->conn_err == 0);
    xqc_engine_destroy(conn->engine);

    /* Case 4: implicit length can also reach the boundary. */
    unsigned char frame_implicit_boundary[] = {
        0x0c,                                           /* STREAM + OFF */
        0x00,                                           /* stream_id = 0 */
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0x00                                            /* 1 byte data */
    };
    ret = xqc_test_parse_stream_frame_inner(frame_implicit_boundary,
                                            sizeof(frame_implicit_boundary),
                                            &frame, &stream_id, &conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream_id == 0);
    CU_ASSERT(frame.data_offset == ((UINT64_C(1) << 62) - 2));
    CU_ASSERT(frame.data_length == 1);
    CU_ASSERT(conn->conn_err == 0);
    xqc_free(frame.data);
    xqc_engine_destroy(conn->engine);

    /* Case 5: implicit length, offset=(1 << 62) - 1, 1 byte data. */
    unsigned char frame_implicit_overflow[] = {
        0x0c,                                           /* STREAM + OFF */
        0x00,                                           /* stream_id = 0 */
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0x00                                            /* 1 byte data */
    };
    ret = xqc_test_parse_stream_frame_inner(frame_implicit_overflow,
                                            sizeof(frame_implicit_overflow),
                                            &frame, &stream_id, &conn);
    CU_ASSERT(ret == -XQC_EILLEGAL_FRAME);
    CU_ASSERT(conn->conn_err == TRA_FRAME_ENCODING_ERROR);
    xqc_engine_destroy(conn->engine);
}


/*
 * Helpers for the RFC 9001 8.3 CRYPTO-in-0-RTT regression tests.
 *
 * Each helper builds a fresh connection plus a packet_in that carries a
 * minimal but parseable CRYPTO frame body. The CRYPTO body is laid out so
 * that, when the new packet-type guard is bypassed (i.e. for INIT / HSK /
 * 1-RTT), xqc_parse_crypto_frame succeeds and any subsequent failures stem
 * from missing handshake state rather than from frame validation. That lets
 * us assert "guard not taken" without depending on full crypto-stream setup.
 *
 * CRYPTO frame layout (RFC 9000 19.6): type=0x06, offset=0, length=0.
 */
static unsigned char XQC_TEST_CRYPTO_FRAME_EMPTY[] = {0x06, 0x00, 0x00};


static void
xqc_test_crypto_frame_setup(xqc_connection_t **conn, xqc_packet_in_t *pi,
    xqc_pkt_type_t pkt_type)
{
    *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(*conn);

    memset(pi, 0, sizeof(*pi));
    pi->pi_pkt.pkt_type = pkt_type;
    pi->pos = XQC_TEST_CRYPTO_FRAME_EMPTY;
    pi->last = pi->pos + sizeof(XQC_TEST_CRYPTO_FRAME_EMPTY);
}


void
xqc_test_crypto_frame_previous_level_boundary()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_create_crypto_stream(
        conn, XQC_ENC_LEV_INIT, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    stream->stream_max_recv_offset = 64;

    xqc_stream_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.data_offset = 32;
    frame.data_length = 32;

    xqc_int_t ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_HSK);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    /* An empty frame contains no data and cannot extend the old flow. */
    frame.data_offset = 128;
    frame.data_length = 0;
    ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_HSK);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    /* The current receiving level remains free to extend its own flow. */
    frame.data_offset = 64;
    frame.data_length = 1;
    ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_INIT);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_previous_level_extension()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_create_crypto_stream(
        conn, XQC_ENC_LEV_HSK, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    stream->stream_max_recv_offset = 64;

    xqc_stream_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.data_offset = 64;
    frame.data_length = 1;

    xqc_int_t ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_1RTT);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_initial_at_0rtt_boundary()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_create_crypto_stream(
        conn, XQC_ENC_LEV_INIT, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    stream->stream_max_recv_offset = 64;

    xqc_stream_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.data_offset = 32;
    frame.data_length = 32;

    xqc_int_t ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_0RTT);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    /* Earlier duplicate data also stays within the received Initial flow. */
    frame.data_offset = 0;
    frame.data_length = 16;
    ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_0RTT);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    /* An empty frame cannot extend the old Initial flow. */
    frame.data_offset = 128;
    frame.data_length = 0;
    ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_0RTT);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_initial_0rtt_reordering()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    /*
     * Receive the tail of the Initial CRYPTO flow first while Initial is the
     * current TLS read level. The gap keeps the data from reaching TLS, but
     * the receive boundary must still include all bytes already received.
     */
    unsigned char frame_buf[35] = {0x06, 0x20, 0x20};
    xqc_packet_in_t packet_in;
    memset(&packet_in, 0, sizeof(packet_in));
    packet_in.pi_pkt.pkt_type = XQC_PTYPE_INIT;
    packet_in.pos = frame_buf;
    packet_in.last = frame_buf + sizeof(frame_buf);

    xqc_int_t ret = xqc_process_crypto_frame(conn, &packet_in);
    CU_ASSERT(ret == XQC_OK);

    xqc_stream_t *stream = conn->crypto_stream[XQC_ENC_LEV_INIT];
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    CU_ASSERT(stream->stream_max_recv_offset == 64);
    CU_ASSERT(stream->stream_data_in.next_read_offset == 0);

    /*
     * Model 0-RTT becoming the TLS read level before the missing leading
     * Initial fragment arrives. Filling the earlier gap does not extend the
     * previously received Initial flow and therefore remains valid.
     */
    xqc_stream_frame_t delayed_frame;
    memset(&delayed_frame, 0, sizeof(delayed_frame));
    delayed_frame.data_offset = 0;
    delayed_frame.data_length = 32;

    ret = xqc_check_crypto_frame_level(conn, stream, &delayed_frame,
                                       XQC_ENC_LEV_0RTT);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_initial_at_0rtt_extension()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);

    xqc_stream_t *stream = xqc_create_crypto_stream(
        conn, XQC_ENC_LEV_INIT, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(stream);
    stream->stream_max_recv_offset = 64;

    xqc_stream_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.data_offset = 64;
    frame.data_length = 1;

    xqc_int_t ret = xqc_check_crypto_frame_level(
        conn, stream, &frame, XQC_ENC_LEV_0RTT);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_in_0rtt_rejected()
{
    xqc_connection_t *conn;
    xqc_packet_in_t pi;
    xqc_int_t ret;

    xqc_test_crypto_frame_setup(&conn, &pi, XQC_PTYPE_0RTT);

    ret = xqc_process_crypto_frame(conn, &pi);

    /* RFC 9001 8.3: PROTOCOL_VIOLATION on CRYPTO in 0-RTT. */
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);

    /*
     * The guard MUST run before the frame-type bit is recorded, otherwise
     * a malformed 0-RTT packet could leave residual state behind.
     */
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_CRYPTO) == 0);

    /* Parser must not have advanced; the buffer is untouched. */
    CU_ASSERT(pi.pos == XQC_TEST_CRYPTO_FRAME_EMPTY);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_in_initial_accepted()
{
    xqc_connection_t *conn;
    xqc_packet_in_t pi;
    xqc_int_t ret;

    xqc_test_crypto_frame_setup(&conn, &pi, XQC_PTYPE_INIT);

    ret = xqc_process_crypto_frame(conn, &pi);

    /*
     * The guard must not fire for Initial packets. Whatever the rest of
     * xqc_process_crypto_frame does in unit-test isolation, it must NOT
     * short-circuit with PROTOCOL_VIOLATION and must NOT set FLAG_ERROR.
     */
    CU_ASSERT(ret != -XQC_EPROTO);
    CU_ASSERT(conn->conn_err != TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);

    /* The post-guard line that records the frame bit must have executed. */
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_CRYPTO) != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_in_handshake_accepted()
{
    xqc_connection_t *conn;
    xqc_packet_in_t pi;
    xqc_int_t ret;

    xqc_test_crypto_frame_setup(&conn, &pi, XQC_PTYPE_HSK);

    ret = xqc_process_crypto_frame(conn, &pi);

    CU_ASSERT(ret != -XQC_EPROTO);
    CU_ASSERT(conn->conn_err != TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_CRYPTO) != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_in_short_header_accepted()
{
    xqc_connection_t *conn;
    xqc_packet_in_t pi;
    xqc_int_t ret;

    /*
     * RFC 9001 4.1.3 explicitly permits CRYPTO frames in 1-RTT packets for
     * post-handshake key updates and NEW_SESSION_TICKET delivery. The guard
     * must therefore not fire for XQC_PTYPE_SHORT_HEADER.
     */
    xqc_test_crypto_frame_setup(&conn, &pi, XQC_PTYPE_SHORT_HEADER);

    ret = xqc_process_crypto_frame(conn, &pi);

    CU_ASSERT(ret != -XQC_EPROTO);
    CU_ASSERT(conn->conn_err != TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) == 0);
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_CRYPTO) != 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_frame_dispatched_via_xqc_process_frame()
{
    xqc_connection_t *conn;
    xqc_packet_in_t pi;
    xqc_int_t ret;

    /*
     * End-to-end check that the dispatcher path (xqc_process_frames ->
     * frame_type 0x06 case) also rejects, not just direct calls to
     * xqc_process_crypto_frame.
     */
    xqc_test_crypto_frame_setup(&conn, &pi, XQC_PTYPE_0RTT);

    ret = xqc_process_frames(conn, &pi);

    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_CRYPTO) == 0);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_crypto_in_0rtt_emits_connection_close()
{
    xqc_connection_t *conn;
    xqc_packet_in_t pi;
    xqc_int_t ret;

    xqc_test_crypto_frame_setup(&conn, &pi, XQC_PTYPE_0RTT);

    ret = xqc_process_crypto_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);

    /*
     * XQC_CONN_ERR is the canonical entry point for emitting CONNECTION_CLOSE
     * with a transport error. It must have:
     *   1. recorded conn_err = TRA_PROTOCOL_VIOLATION (0x0a)
     *   2. set XQC_CONN_FLAG_ERROR so the connection enters the immediate
     *      close path (XQC_CONN_IMMEDIATE_CLOSE_FLAGS includes FLAG_ERROR)
     *   3. driven the connection out of the normal (non-closing) state via
     *      xqc_conn_closing()
     *
     * That triple is the contract under which the engine emits a
     * CONNECTION_CLOSE frame on the next write opportunity.
     */
    CU_ASSERT(conn->conn_err == TRA_PROTOCOL_VIOLATION);
    CU_ASSERT((uint64_t)conn->conn_err == 0x0a);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_ERROR) != 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_IMMEDIATE_CLOSE_FLAGS) != 0);
    CU_ASSERT((conn->conn_flag & XQC_CONN_FLAG_CLOSING_NOTIFY) != 0);

    xqc_engine_destroy(conn->engine);
}


/*
 * ACK_ECN frame parsing tests for issue #632.
 *
 * RFC 9000 Section 19.3 defines ACK_ECN (type=0x03) as an ACK frame
 * followed by three additional varint fields: ECT(0) Count, ECT(1)
 * Count, and ECN-CE Count.  Before the fix, xqc_parse_ack_frame did
 * not consume these fields, so packet_in->pos pointed into the ECN
 * data rather than past it, corrupting subsequent frame parsing.
 *
 * All buffers below are hand-crafted byte sequences.  Single-byte
 * varints (value 0-63) are used everywhere for simplicity; the
 * varint encoding is already tested elsewhere.
 *
 * Minimal ACK / ACK_ECN layout used in these tests:
 *   type           : 1 byte  (0x02 or 0x03)
 *   largest_acked  : 1 byte  varint
 *   ack_delay      : 1 byte  varint
 *   ack_range_count: 1 byte  varint (0 = no additional ranges)
 *   first_ack_range: 1 byte  varint
 *   --- ACK_ECN only ---
 *   ect0_count     : 1 byte  varint
 *   ect1_count     : 1 byte  varint
 *   ecnce_count    : 1 byte  varint
 */


/*
 * Test A: ACK_ECN (type=0x03) with valid ECN fields parses correctly
 * and consumes the entire frame including the three ECN count fields.
 */
void
xqc_test_ack_ecn_normal_parse()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    /*
     * ACK_ECN frame:
     *   0x03  type = ACK_ECN
     *   0x0A  largest_acked = 10
     *   0x00  ack_delay = 0
     *   0x00  ack_range_count = 0
     *   0x05  first_ack_range = 5  (acks 10..5)
     *   0x03  ECT(0) count = 3
     *   0x02  ECT(1) count = 2
     *   0x01  ECN-CE count = 1
     */
    unsigned char buf[] = {
        0x03,
        0x0A, 0x00, 0x00, 0x05,
        0x03, 0x02, 0x01
    };

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = buf + sizeof(buf);

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));

    xqc_int_t ret = xqc_parse_ack_frame(&pi, conn, &ack_info);
    CU_ASSERT(ret == XQC_OK);

    /* parser must have consumed the entire buffer */
    CU_ASSERT(pi.pos == buf + sizeof(buf));

    /* verify ACK semantics are correct */
    CU_ASSERT(ack_info.n_ranges == 1);
    CU_ASSERT(ack_info.largest_acked == 10);
    CU_ASSERT(ack_info.ranges[0].high == 10);
    CU_ASSERT(ack_info.ranges[0].low == 5);

    /* frame type bit must be recorded */
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_ACK) != 0);

    xqc_engine_destroy(conn->engine);
}


/*
 * Test B: Plain ACK (type=0x02) must not read ECN fields -- regression.
 *
 * We append garbage bytes after the ACK body.  If the parser
 * incorrectly tried to read ECN fields for type 0x02, pos would
 * advance into the garbage and the consumed length would be wrong.
 */
void
xqc_test_ack_plain_regression()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    /*
     * ACK frame (type=0x02):
     *   0x02  type = ACK
     *   0x0A  largest_acked = 10
     *   0x00  ack_delay = 0
     *   0x00  ack_range_count = 0
     *   0x05  first_ack_range = 5
     * Followed by 3 bytes of trailing data (simulating a next frame).
     */
    unsigned char buf[] = {
        0x02,
        0x0A, 0x00, 0x00, 0x05,
        0xAA, 0xBB, 0xCC   /* trailing -- must NOT be consumed */
    };

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = buf + sizeof(buf);

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));

    xqc_int_t ret = xqc_parse_ack_frame(&pi, conn, &ack_info);
    CU_ASSERT(ret == XQC_OK);

    /* parser must stop right after the ACK body (5 bytes), not touch trailing */
    CU_ASSERT(pi.pos == buf + 5);

    CU_ASSERT(ack_info.n_ranges == 1);
    CU_ASSERT(ack_info.largest_acked == 10);
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_ACK) != 0);

    xqc_engine_destroy(conn->engine);
}


/*
 * Test C: ACK_ECN with truncated ECN fields must return error.
 *
 * Buffer holds a valid ACK body for type=0x03 but cuts off before
 * all three ECN count fields can be read.
 */
void
xqc_test_ack_ecn_truncated()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    /*
     * ACK_ECN frame, but only 1 of 3 ECN fields present:
     *   0x03  type = ACK_ECN
     *   0x0A  largest_acked = 10
     *   0x00  ack_delay = 0
     *   0x00  ack_range_count = 0
     *   0x05  first_ack_range = 5
     *   0x03  ECT(0) count = 3  -- present
     *          ECT(1) -- MISSING
     *          ECN-CE -- MISSING
     */
    unsigned char buf[] = {
        0x03,
        0x0A, 0x00, 0x00, 0x05,
        0x03
    };

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = buf + sizeof(buf);

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));

    xqc_int_t ret = xqc_parse_ack_frame(&pi, conn, &ack_info);
    CU_ASSERT(ret == -XQC_EVINTREAD);

    xqc_engine_destroy(conn->engine);
}


/*
 * Test D: ACK_ECN followed by a PING frame -- the core issue scenario.
 *
 * Before the fix, xqc_parse_ack_frame left pos pointing at the ECN
 * fields.  When xqc_process_frames continued to read the "next frame",
 * it would interpret ECN data as a frame type, resulting in garbage
 * parsing.  After the fix, pos must land exactly on the PING byte.
 */
void
xqc_test_ack_ecn_followed_by_ping()
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);

    /*
     * ACK_ECN frame + PING frame:
     *   0x03  type = ACK_ECN
     *   0x0A  largest_acked = 10
     *   0x00  ack_delay = 0
     *   0x00  ack_range_count = 0
     *   0x05  first_ack_range = 5
     *   0x03  ECT(0) count = 3
     *   0x02  ECT(1) count = 2
     *   0x01  ECN-CE count = 1
     *   0x01  PING frame (type=0x01)
     */
    unsigned char buf[] = {
        0x03,
        0x0A, 0x00, 0x00, 0x05,
        0x03, 0x02, 0x01,
        0x01   /* PING */
    };

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = buf + sizeof(buf);

    xqc_ack_info_t ack_info;
    memset(&ack_info, 0, sizeof(ack_info));

    xqc_int_t ret = xqc_parse_ack_frame(&pi, conn, &ack_info);
    CU_ASSERT(ret == XQC_OK);

    /* pos must point at the PING byte, i.e. buf + 8 */
    CU_ASSERT(pi.pos == buf + 8);

    /* verify the byte at pos is indeed PING type */
    CU_ASSERT(*pi.pos == 0x01);

    /* parse the remaining buffer via xqc_process_frames for full E2E check */
    int ret2 = xqc_process_frames(conn, &pi);
    CU_ASSERT(ret2 == XQC_OK);
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_ACK) != 0);
    CU_ASSERT((pi.pi_frame_types & XQC_FRAME_BIT_PING) != 0);

    /* pos must now be at the very end */
    CU_ASSERT(pi.pos == buf + sizeof(buf));

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_new_conn_id_zero_len_cid(void)
{
    /*
     * RFC 9000 §19.15: CID Length < 1 or > 20 MUST trigger
     * FRAME_ENCODING_ERROR.  Build a NEW_CONNECTION_ID frame
     * with Length = 0 and verify the parser rejects it.
     *
     * Frame layout:
     *   Type       = 0x18 (1 byte)
     *   SeqNum     = 0x01 (1 byte varint)
     *   RetirePT   = 0x00 (1 byte varint)
     *   Length     = 0x00 (1 byte — invalid!)
     *   CID        = (none, 0 bytes)
     *   SR Token   = 16 bytes of 0xAA
     */
    unsigned char frame_buf[64];
    unsigned char *p = frame_buf;
    *p++ = 0x18;  /* type */
    *p++ = 0x01;  /* sequence number = 1 */
    *p++ = 0x00;  /* retire prior to = 0 */
    *p++ = 0x00;  /* length = 0 (invalid) */
    /* no CID bytes */
    memset(p, 0xAA, 16);  /* stateless reset token */
    p += 16;

    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT(conn != NULL);
    if (conn == NULL) {
        return;
    }

    xqc_packet_in_t pi;
    memset(&pi, 0, sizeof(pi));
    pi.pos = frame_buf + 1;  /* skip type byte, parser starts after type */
    pi.last = p;
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;

    xqc_cid_t new_cid;
    uint64_t retire_prior_to = 0;
    xqc_int_t ret = xqc_parse_new_conn_id_frame(&pi, &new_cid, &retire_prior_to, conn);
    CU_ASSERT(ret != XQC_OK);
    CU_ASSERT(conn->conn_err == TRA_FRAME_ENCODING_ERROR);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_gen_new_conn_id_frame_min_cid(void)
{
    xqc_packet_out_t *packet_out;
    xqc_cid_t cid;
    uint8_t sr_token[XQC_STATELESS_RESET_TOKENLEN] = {0};
    ssize_t ret;

    packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    CU_ASSERT(packet_out != NULL);
    if (packet_out == NULL) {
        return;
    }

    memset(&cid, 0, sizeof(cid));
    cid.cid_len = 1;
    cid.cid_seq_num = 1;
    cid.cid_buf[0] = 0xa5;

    ret = xqc_gen_new_conn_id_frame(packet_out, &cid, 0, sr_token);

    CU_ASSERT(ret == 5 + XQC_STATELESS_RESET_TOKENLEN);
    CU_ASSERT(packet_out->po_buf[0] == 0x18);
    CU_ASSERT(packet_out->po_buf[1] == 0x01);
    CU_ASSERT(packet_out->po_buf[2] == 0x00);
    CU_ASSERT(packet_out->po_buf[3] == 0x01);
    CU_ASSERT(packet_out->po_buf[4] == 0xa5);
    CU_ASSERT(packet_out->po_frame_types
              == XQC_FRAME_BIT_NEW_CONNECTION_ID);

    xqc_packet_out_destroy(packet_out);
}


void
xqc_test_gen_new_conn_id_frame_zero_cid(void)
{
    xqc_packet_out_t *packet_out;
    xqc_cid_t cid;
    uint8_t sr_token[XQC_STATELESS_RESET_TOKENLEN] = {0};
    ssize_t ret;

    packet_out = xqc_packet_out_create(XQC_QUIC_MAX_MSS);
    CU_ASSERT(packet_out != NULL);
    if (packet_out == NULL) {
        return;
    }

    memset(&cid, 0, sizeof(cid));
    packet_out->po_buf[0] = 0xa5;
    packet_out->po_frame_types = XQC_FRAME_BIT_PING;

    ret = xqc_gen_new_conn_id_frame(packet_out, &cid, 0, sr_token);

    CU_ASSERT(ret == -XQC_EPARAM);
    CU_ASSERT(packet_out->po_buf[0] == 0xa5);
    CU_ASSERT(packet_out->po_frame_types == XQC_FRAME_BIT_PING);

    xqc_packet_out_destroy(packet_out);
}

static size_t
xqc_test_build_new_conn_id_frame(unsigned char *frame_buf, uint64_t seq_num)
{
    unsigned char *p = frame_buf;
    int i;

    *p++ = 0x18;                  /* NEW_CONNECTION_ID */
    *p++ = (unsigned char)seq_num; /* sequence number, 1-byte varint */
    *p++ = 0x00;                  /* retire prior to */
    *p++ = XQC_DEFAULT_CID_LEN;   /* cid length */

    for (i = 0; i < XQC_DEFAULT_CID_LEN; i++) {
        *p++ = (unsigned char)(0xA0 + seq_num + i);
    }

    for (i = 0; i < XQC_STATELESS_RESET_TOKENLEN; i++) {
        *p++ = (unsigned char)(0xC0 + seq_num + i);
    }

    return p - frame_buf;
}

static xqc_int_t
xqc_test_process_new_conn_id_frame_one(xqc_connection_t *conn,
    uint64_t seq_num)
{
    unsigned char frame_buf[64];
    size_t frame_len = xqc_test_build_new_conn_id_frame(frame_buf, seq_num);
    xqc_packet_in_t pi;

    memset(&pi, 0, sizeof(pi));
    pi.pos = frame_buf;
    pi.last = frame_buf + frame_len;
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;

    return xqc_process_frames(conn, &pi);
}

void
xqc_test_new_conn_id_active_limit_accept(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_cid_set_inner_t *inner_set;
    xqc_int_t ret;

    CU_ASSERT(conn != NULL);
    if (conn == NULL) {
        return;
    }

    conn->local_settings.active_connection_id_limit = 2;

    ret = xqc_test_process_new_conn_id_frame_one(conn, 1);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    inner_set = xqc_get_path_cid_set(&conn->dcid_set, XQC_INITIAL_PATH_ID);
    CU_ASSERT(inner_set != NULL);
    if (inner_set != NULL) {
        CU_ASSERT(xqc_cid_set_countable_cnt(inner_set) == 1);
    }

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_new_conn_id_active_limit_exceeded(void)
{
    xqc_connection_t *conn = test_engine_connect();
    xqc_cid_set_inner_t *inner_set;
    xqc_int_t ret;

    CU_ASSERT(conn != NULL);
    if (conn == NULL) {
        return;
    }

    conn->local_settings.active_connection_id_limit = 2;

    ret = xqc_test_process_new_conn_id_frame_one(conn, 1);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    ret = xqc_test_process_new_conn_id_frame_one(conn, 2);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    ret = xqc_test_process_new_conn_id_frame_one(conn, 3);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_CONNECTION_ID_LIMIT_ERROR);

    inner_set = xqc_get_path_cid_set(&conn->dcid_set, XQC_INITIAL_PATH_ID);
    CU_ASSERT(inner_set != NULL);
    if (inner_set != NULL) {
        CU_ASSERT(xqc_cid_set_countable_cnt(inner_set) == 2);
    }

    xqc_engine_destroy(conn->engine);
}


/* ---- RFC 9000 stream directionality checks (issues #565 / #566 / #567) ----
 *
 * RFC 9000 section 2.1: the two low bits of a stream ID carry the initiator and
 * the directionality, so with test_engine_connect() building a CLIENT
 * connection:
 *   stream_id 0 -> XQC_CLI_BID  client initiated, bidirectional
 *   stream_id 2 -> XQC_CLI_UNI  client initiated, unidirectional: send-only
 *                               for the client, recv-only for the server
 *   stream_id 3 -> XQC_SVR_UNI  server initiated, unidirectional: send-only
 *                               for the server, recv-only for the client
 *
 * The parser only reads conn->conn_type, so the server side of each check is
 * exercised by flipping that field rather than by building a server engine.
 */

static xqc_connection_t *
xqc_test_dir_make_conn(xqc_conn_type_t conn_type)
{
    xqc_connection_t *conn = test_engine_connect();
    if (conn == NULL) {
        return NULL;
    }

    conn->conn_type = conn_type;
    conn->conn_err = 0;
    return conn;
}

static void
xqc_test_dir_init_pi(xqc_packet_in_t *pi, unsigned char *buf, size_t len)
{
    memset(pi, 0, sizeof(*pi));
    pi->pos = buf;
    pi->last = buf + len;
    pi->pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
}


/* ---- issue #566: RESET_STREAM on a send-only stream ---- */

void
xqc_test_reset_stream_on_send_only_stream(void)
{
    /* client + CLI_UNI: the client is the sender, so RESET_STREAM is illegal */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    /* type(0x04) + stream_id(2) + err_code(0) + final_size(0) */
    unsigned char frame_buf[] = {0x04, 0x02, 0x00, 0x00};
    xqc_stream_id_t stream_id;
    uint64_t err_code, final_size;
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_parse_reset_stream_frame(&pi, &stream_id, &err_code, &final_size, conn);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_reset_stream_on_send_only_stream_server(void)
{
    /* server + SVR_UNI: the server is the sender, so RESET_STREAM is illegal */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_SERVER);
    CU_ASSERT_FATAL(conn != NULL);

    unsigned char frame_buf[] = {0x04, 0x03, 0x00, 0x00};
    xqc_stream_id_t stream_id;
    uint64_t err_code, final_size;
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_parse_reset_stream_frame(&pi, &stream_id, &err_code, &final_size, conn);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_reset_stream_on_recv_only_stream_accepted(void)
{
    /*
     * Control case: client + SVR_UNI is recv-only for the client, so the peer
     * resetting its own sending side is legal and MUST still be accepted.
     * Without this a check that rejected every unidirectional stream
     * regardless of conn_type would go unnoticed.
     */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    /* err_code 10 and final_size 5 so the parsed values can be asserted */
    unsigned char frame_buf[] = {0x04, 0x03, 0x0a, 0x05};
    xqc_stream_id_t stream_id;
    uint64_t err_code, final_size;
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_parse_reset_stream_frame(&pi, &stream_id, &err_code, &final_size, conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(stream_id == 3);
    CU_ASSERT(err_code == 10);
    CU_ASSERT(final_size == 5);
    CU_ASSERT(pi.pi_frame_types & XQC_FRAME_BIT_RESET_STREAM);
    CU_ASSERT(pi.pos == frame_buf + sizeof(frame_buf));

    xqc_engine_destroy(conn->engine);
}


static void
xqc_test_process_reset_stream_direction(xqc_stream_id_t stream_id,
    xqc_bool_t expect_local_reset)
{
    unsigned char frame_buf[] = {0x04, (unsigned char)stream_id, 0x00, 0x00};
    xqc_packet_in_t pi;
    xqc_connection_t *conn;
    xqc_stream_t *stream;
    uint64_t packets_used;
    xqc_int_t ret;

    conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    packets_used = conn->conn_send_queue->sndq_packets_used;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    ret = xqc_process_reset_stream_frame(conn, &pi);
    CU_ASSERT(ret == XQC_OK);

    stream = xqc_find_stream_by_id(stream_id, conn->streams_hash);
    CU_ASSERT_FATAL(stream != NULL);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_RESET_RECVD);

    if (expect_local_reset) {
        CU_ASSERT(conn->conn_send_queue->sndq_packets_used
                  == packets_used + 1);
        CU_ASSERT(stream->stream_state_send == XQC_SEND_STREAM_ST_RESET_SENT);

    } else {
        CU_ASSERT(conn->conn_send_queue->sndq_packets_used == packets_used);
        CU_ASSERT(stream->stream_state_send == XQC_SEND_STREAM_ST_READY);
    }

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_process_reset_stream_on_bidirectional_stream(void)
{
    /* Server-initiated bidirectional stream: the client has a sending part. */
    xqc_test_process_reset_stream_direction(1, XQC_TRUE);
}

void
xqc_test_process_reset_stream_on_recv_only_stream(void)
{
    /* RFC 9000 Section 3.3: the receiver cannot send RESET_STREAM. */
    xqc_test_process_reset_stream_direction(3, XQC_FALSE);
}


static int
xqc_test_count_frame_in_list(xqc_list_head_t *head,
    xqc_frame_type_bit_t frame_bit)
{
    xqc_list_head_t *pos;
    xqc_packet_out_t *packet_out;
    int count = 0;

    xqc_list_for_each(pos, head) {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        if (packet_out->po_frame_types & frame_bit) {
            count++;
        }
    }

    return count;
}


static int
xqc_test_count_queued_frame(xqc_connection_t *conn,
    xqc_frame_type_bit_t frame_bit)
{
    xqc_send_queue_t *send_queue = conn->conn_send_queue;
    int count = 0;
    int i;

    count += xqc_test_count_frame_in_list(&send_queue->sndq_send_packets,
                                          frame_bit);
    count += xqc_test_count_frame_in_list(
        &send_queue->sndq_send_packets_high_pri, frame_bit);
    count += xqc_test_count_frame_in_list(&send_queue->sndq_lost_packets,
                                          frame_bit);
    count += xqc_test_count_frame_in_list(
        &send_queue->sndq_buff_1rtt_packets, frame_bit);
    count += xqc_test_count_frame_in_list(&send_queue->sndq_pto_probe_packets,
                                          frame_bit);
    for (i = 0; i < XQC_PNS_N; i++) {
        count += xqc_test_count_frame_in_list(
            &send_queue->sndq_unacked_packets[i], frame_bit);
    }

    return count;
}


static void
xqc_test_stream_close_direction(xqc_conn_type_t conn_type,
    xqc_bool_t local_initiated, xqc_bool_t expect_reset,
    xqc_bool_t expect_stop)
{
    xqc_connection_t *conn;
    xqc_stream_t *stream;
    xqc_stream_id_t stream_id;
    int reset_before, reset_after;
    int stop_before, stop_after;
    xqc_int_t ret;

    conn = xqc_test_dir_make_conn(conn_type);
    CU_ASSERT_FATAL(conn != NULL);

    if (local_initiated) {
        stream = xqc_stream_create_with_direction(conn, XQC_STREAM_UNI,
                                                  NULL);

    } else {
        stream_id = conn_type == XQC_CONN_TYPE_CLIENT ? 3 : 2;
        stream = xqc_passive_create_stream(conn, stream_id, NULL);
    }
    CU_ASSERT_FATAL(stream != NULL);

    reset_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_RESET_STREAM);
    stop_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_STOP_SENDING);

    ret = xqc_stream_close(stream);
    CU_ASSERT(ret == XQC_OK);

    reset_after = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_RESET_STREAM);
    stop_after = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_STOP_SENDING);
    CU_ASSERT(reset_after - reset_before == expect_reset);
    CU_ASSERT(stop_after - stop_before == expect_stop);

    ret = xqc_stream_close(stream);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_RESET_STREAM) == reset_after);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_STOP_SENDING) == stop_after);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_stream_close_send_only(void)
{
    xqc_test_stream_close_direction(XQC_CONN_TYPE_CLIENT, XQC_TRUE,
                                    XQC_TRUE, XQC_FALSE);
    xqc_test_stream_close_direction(XQC_CONN_TYPE_SERVER, XQC_TRUE,
                                    XQC_TRUE, XQC_FALSE);
}


void
xqc_test_stream_close_recv_only(void)
{
    xqc_test_stream_close_direction(XQC_CONN_TYPE_CLIENT, XQC_FALSE,
                                    XQC_FALSE, XQC_TRUE);
    xqc_test_stream_close_direction(XQC_CONN_TYPE_SERVER, XQC_FALSE,
                                    XQC_FALSE, XQC_TRUE);
}


void
xqc_test_stream_close_bidirectional(void)
{
    xqc_connection_t *conn;
    xqc_stream_t *stream;
    int reset_before, stop_before;
    xqc_int_t ret;

    conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    reset_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_RESET_STREAM);
    stop_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_STOP_SENDING);

    ret = xqc_stream_close(stream);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_RESET_STREAM) == reset_before + 1);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_STOP_SENDING) == stop_before + 1);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_stream_close_after_data_recvd(void)
{
    xqc_connection_t *conn;
    xqc_stream_t *stream;
    int reset_before, stop_before;
    xqc_int_t ret;

    conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_UNI, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    xqc_stream_send_state_update(stream, XQC_SEND_STREAM_ST_DATA_RECVD);
    reset_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_RESET_STREAM);
    stop_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_STOP_SENDING);

    ret = xqc_write_reset_stream_to_packet(
        conn, stream, H3_REQUEST_CANCELLED, stream->stream_send_offset);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_RESET_STREAM) == reset_before);

    ret = xqc_stream_close(stream);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_state_send == XQC_SEND_STREAM_ST_DATA_RECVD);
    CU_ASSERT(stream->stream_err == H3_REQUEST_CANCELLED);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_RESET_STREAM) == reset_before);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_STOP_SENDING) == stop_before);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_stream_close_data_recvd_bidirectional(void)
{
    xqc_connection_t *conn;
    xqc_stream_t *stream;
    int reset_before, stop_before, stop_after;
    xqc_int_t ret;

    conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);
    stream = xqc_stream_create_with_direction(conn, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_FATAL(stream != NULL);

    xqc_stream_send_state_update(stream, XQC_SEND_STREAM_ST_DATA_RECVD);
    reset_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_RESET_STREAM);
    stop_before = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_STOP_SENDING);

    ret = xqc_stream_close(stream);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(stream->stream_state_send == XQC_SEND_STREAM_ST_DATA_RECVD);
    CU_ASSERT(stream->stream_err == H3_REQUEST_CANCELLED);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_RESET_STREAM) == reset_before);
    stop_after = xqc_test_count_queued_frame(
        conn, XQC_FRAME_BIT_STOP_SENDING);
    CU_ASSERT(stop_after == stop_before + 1);

    ret = xqc_stream_close(stream);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_RESET_STREAM) == reset_before);
    CU_ASSERT(xqc_test_count_queued_frame(
                  conn, XQC_FRAME_BIT_STOP_SENDING) == stop_after);

    xqc_engine_destroy(conn->engine);
}


static xqc_connection_t *
xqc_test_reset_stream_final_size_setup(xqc_stream_t **stream)
{
    xqc_connection_t *conn;

    conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    if (conn == NULL) {
        return NULL;
    }

    *stream = xqc_passive_create_stream(conn, 3, NULL);
    if (*stream == NULL) {
        xqc_engine_destroy(conn->engine);
        return NULL;
    }

    (*stream)->stream_max_recv_offset = 5;
    (*stream)->stream_data_in.next_read_offset = 2;
    conn->conn_flow_ctl.fc_data_recved = 5;
    conn->conn_flow_ctl.fc_data_read = 2;
    return conn;
}


void
xqc_test_reset_stream_final_size_accepted(void)
{
    unsigned char frame_buf[] = {0x04, 0x03, 0x00, 0x07};
    xqc_packet_in_t pi;
    xqc_connection_t *conn;
    xqc_stream_t *stream = NULL;
    xqc_int_t ret;

    conn = xqc_test_reset_stream_final_size_setup(&stream);
    CU_ASSERT_FATAL(conn != NULL);
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    ret = xqc_process_reset_stream_frame(conn, &pi);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_RESET_RECVD);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_recved == 7);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 7);

    xqc_engine_destroy(conn->engine);
}


void
xqc_test_reset_stream_final_size_too_small(void)
{
    unsigned char frame_buf[] = {0x04, 0x03, 0x00, 0x04};
    xqc_packet_in_t pi;
    xqc_connection_t *conn;
    xqc_stream_t *stream = NULL;
    xqc_int_t ret;

    conn = xqc_test_reset_stream_final_size_setup(&stream);
    CU_ASSERT_FATAL(conn != NULL);
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    ret = xqc_process_reset_stream_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_FINAL_SIZE_ERROR);
    CU_ASSERT(stream->stream_state_recv == XQC_RECV_STREAM_ST_RECV);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_recved == 5);
    CU_ASSERT(conn->conn_flow_ctl.fc_data_read == 2);

    xqc_engine_destroy(conn->engine);
}


/* ---- issue #567: STOP_SENDING on a recv-only stream ---- */

void
xqc_test_stop_sending_on_recv_only_stream(void)
{
    /* client + SVR_UNI: the client only receives, so STOP_SENDING is illegal */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    /* type(0x05) + stream_id(3) + err_code(0) */
    unsigned char frame_buf[] = {0x05, 0x03, 0x00};
    xqc_stream_id_t stream_id;
    uint64_t err_code;
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_parse_stop_sending_frame(&pi, &stream_id, &err_code, conn);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stop_sending_on_recv_only_stream_server(void)
{
    /* server + CLI_UNI: the server only receives, so STOP_SENDING is illegal */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_SERVER);
    CU_ASSERT_FATAL(conn != NULL);

    unsigned char frame_buf[] = {0x05, 0x02, 0x00};
    xqc_stream_id_t stream_id;
    uint64_t err_code;
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_parse_stop_sending_frame(&pi, &stream_id, &err_code, conn);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stop_sending_on_send_only_stream_accepted(void)
{
    /*
     * Control case: client + CLI_UNI is send-only for the client, so the peer
     * asking it to stop sending is legal and MUST still be accepted.  This is
     * the normal case for an HTTP/3 client control stream.
     */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    /* err_code 7 so the parsed value can be asserted */
    unsigned char frame_buf[] = {0x05, 0x02, 0x07};
    xqc_stream_id_t stream_id;
    uint64_t err_code;
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_parse_stop_sending_frame(&pi, &stream_id, &err_code, conn);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(stream_id == 2);
    CU_ASSERT(err_code == 7);
    CU_ASSERT(pi.pi_frame_types & XQC_FRAME_BIT_STOP_SENDING);
    CU_ASSERT(pi.pos == frame_buf + sizeof(frame_buf));

    xqc_engine_destroy(conn->engine);
}


/* ---- RFC 9000 Section 19.10 MAX_STREAM_DATA direction ---- */

void
xqc_test_max_stream_data_on_recv_only_stream(void)
{
    /* client + SVR_UNI: the client has no sending side on stream 3 */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    unsigned char frame_buf[] = {0x11, 0x03, 0x10};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_max_stream_data_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_max_stream_data_on_recv_only_stream_server(void)
{
    /* server + CLI_UNI: the server has no sending side on stream 2 */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_SERVER);
    CU_ASSERT_FATAL(conn != NULL);

    unsigned char frame_buf[] = {0x11, 0x02, 0x10};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_max_stream_data_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_max_stream_data_on_send_only_stream(void)
{
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    xqc_stream_t *stream = xqc_stream_create_with_direction(
        conn, XQC_STREAM_UNI, NULL);
    CU_ASSERT_FATAL(stream != NULL);
    CU_ASSERT(stream->stream_id == 2);

    stream->stream_flow_ctl.fc_max_stream_data_can_send = 0;
    stream->stream_flag |= XQC_STREAM_FLAG_DATA_BLOCKED;

    unsigned char frame_buf[] = {0x11, 0x02, 0x10};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_max_stream_data_frame(conn, &pi);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(stream->stream_flow_ctl.fc_max_stream_data_can_send == 16);
    CU_ASSERT(!(stream->stream_flag & XQC_STREAM_FLAG_DATA_BLOCKED));
    CU_ASSERT(pi.pi_frame_types & XQC_FRAME_BIT_MAX_STREAM_DATA);
    CU_ASSERT(pi.pos == frame_buf + sizeof(frame_buf));

    xqc_engine_destroy(conn->engine);
}


/* ---- issue #565: STREAM frame direction and locally initiated stream ---- */

void
xqc_test_stream_frame_on_send_only_stream(void)
{
    /*
     * RFC 9000 section 19.8 first MUST: client + CLI_UNI is send-only for the
     * client, so carrying stream data towards it is illegal.
     * xqc_process_stream_frame() expects pos at the type byte.
     */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    /* type(0x0a = STREAM|LEN) + stream_id(2) + len(1) + data */
    unsigned char frame_buf[] = {0x0a, 0x02, 0x01, 0x00};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_stream_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_on_send_only_stream_server(void)
{
    /* server + SVR_UNI is send-only for the server */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_SERVER);
    CU_ASSERT_FATAL(conn != NULL);

    unsigned char frame_buf[] = {0x0a, 0x03, 0x01, 0x00};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_stream_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_on_recv_only_stream_accepted(void)
{
    /*
     * Control case: client + SVR_UNI is recv-only for the client, so stream
     * data on it is legal.  The stream does not exist yet, so it must be
     * created passively rather than rejected.
     */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    unsigned char frame_buf[] = {0x0a, 0x03, 0x01, 0x00};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_stream_frame(conn, &pi);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);
    CU_ASSERT(xqc_find_stream_by_id(3, conn->streams_hash) != NULL);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_on_local_uncreated_stream(void)
{
    /*
     * RFC 9000 section 19.8 second MUST: a STREAM frame for a locally
     * initiated stream that has not yet been created must be rejected.
     *
     * client + CLI_BID stream_id 4 -> index 1.  With the local counter at 1 no
     * stream of index 1 has ever been created, so the frame is illegal.
     */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    conn->cur_stream_id_bidi_local = 1;

    unsigned char frame_buf[] = {0x0a, 0x04, 0x01, 0x00};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_stream_frame(conn, &pi);
    CU_ASSERT(ret == -XQC_EPROTO);
    CU_ASSERT(conn->conn_err == TRA_STREAM_STATE_ERROR);

    xqc_engine_destroy(conn->engine);
}

void
xqc_test_stream_frame_on_local_closed_stream_tolerated(void)
{
    /*
     * Control case for the above: same frame, same stream id, only the local
     * counter differs.  With the counter at 2 index 1 was created earlier and
     * has since been closed, so this is a retransmission and must still be
     * tolerated instead of killing the connection.
     */
    xqc_connection_t *conn = xqc_test_dir_make_conn(XQC_CONN_TYPE_CLIENT);
    CU_ASSERT_FATAL(conn != NULL);

    conn->cur_stream_id_bidi_local = 2;

    unsigned char frame_buf[] = {0x0a, 0x04, 0x01, 0x00};
    xqc_packet_in_t pi;
    xqc_test_dir_init_pi(&pi, frame_buf, sizeof(frame_buf));

    xqc_int_t ret = xqc_process_stream_frame(conn, &pi);
    CU_ASSERT(ret == XQC_OK);
    CU_ASSERT(conn->conn_err == 0);

    xqc_engine_destroy(conn->engine);
}


typedef struct xqc_test_event_log_s {
    char    text[4 * XQC_MAX_LOG_LEN];
    size_t  len;
} xqc_test_event_log_t;

static void
xqc_test_event_log_write(xqc_log_level_t lvl, const void *buf, size_t size,
    void *user_data)
{
    xqc_test_event_log_t  *capture = user_data;

    size = xqc_min(size, sizeof(capture->text) - capture->len - 1);
    memcpy(capture->text + capture->len, buf, size);
    capture->len += size;
    capture->text[capture->len] = '\0';
}

/*
 * The frames_processed events of NEW_CONNECTION_ID (RFC 9000 Section 19.15),
 * its multipath variant and MAX_STREAMS (Section 19.11) show the fields the
 * parsers read: Retire Prior To, not the address it was read into, up to
 * its largest value, and a MAX_STREAMS frame as such, not as
 * MAX_STREAM_DATA with its direction read as a 64-bit stream ID. A frame
 * that fails to parse logs no event.
 */
void
xqc_test_frame_event_log_fields(void)
{
    char                    expected[128];
    uint64_t                retire_prior_to, path_id, max_streams;
    xqc_int_t               ret;
    xqc_cid_t               new_cid;
    xqc_packet_in_t         pi;
    unsigned char           buf[64], *p;
    xqc_connection_t       *conn;
    xqc_log_callbacks_t    *log_callbacks;
    void                   *log_user_data;
    xqc_log_callbacks_t     callbacks = {0};
    xqc_test_event_log_t    capture = {0};
    int                     bidirectional;

    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    callbacks.xqc_log_write_err = xqc_test_event_log_write;
    log_callbacks = conn->log->log_callbacks;
    log_user_data = conn->log->user_data;
    conn->log->log_callbacks = &callbacks;
    conn->log->user_data = &capture;
    conn->log->log_level = XQC_LOG_DEBUG;
    conn->log->log_event = 1;
    conn->log->qlog_importance = EVENT_IMPORTANCE_SELECTED;

    /* NEW_CONNECTION_ID: sequence number 5, Retire Prior To 3 */
    p = buf;
    *p++ = 0x18;
    *p++ = 0x05;
    *p++ = 0x03;
    *p++ = 8;
    memset(p, 0x11, 8);
    p += 8;
    memset(p, 0xaa, XQC_STATELESS_RESET_TOKENLEN);
    p += XQC_STATELESS_RESET_TOKENLEN;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = p;
    ret = xqc_parse_new_conn_id_frame(&pi, &new_cid, &retire_prior_to, conn);
    CU_ASSERT(ret == XQC_OK && retire_prior_to == 3);

    /* MP_NEW_CONNECTION_ID: path ID 1, sequence number 6, RPT 4 */
    p = buf;
    xqc_vint_write(p, XQC_TRANS_FRAME_TYPE_MP_NEW_CONN_ID, 2, 4);
    p += 4;
    *p++ = 0x01;
    *p++ = 0x06;
    *p++ = 0x04;
    *p++ = 8;
    memset(p, 0x22, 8);
    p += 8;
    memset(p, 0xbb, XQC_STATELESS_RESET_TOKENLEN);
    p += XQC_STATELESS_RESET_TOKENLEN;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = p;
    ret = xqc_parse_mp_new_conn_id_frame(&pi, &new_cid, &retire_prior_to,
                                         &path_id, conn);
    CU_ASSERT(ret == XQC_OK && retire_prior_to == 4 && path_id == 1);

    /* boundary: the largest Retire Prior To, 2^62 - 1, logged in full */
    p = buf;
    *p++ = 0x18;
    memset(p, 0xff, 8);
    p += 8;
    memset(p, 0xff, 8);
    p += 8;
    *p++ = 8;
    memset(p, 0x33, 8);
    p += 8;
    memset(p, 0xcc, XQC_STATELESS_RESET_TOKENLEN);
    p += XQC_STATELESS_RESET_TOKENLEN;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = p;
    ret = xqc_parse_new_conn_id_frame(&pi, &new_cid, &retire_prior_to, conn);
    CU_ASSERT(ret == XQC_OK && retire_prior_to == 4611686018427387903ULL);

    /* abnormal: a frame cut in its token is rejected, and not logged */
    p = buf;
    *p++ = 0x18;
    *p++ = 0x07;
    *p++ = 0x01;
    *p++ = 8;
    memset(p, 0x44, 8);
    p += 8;
    memset(p, 0xdd, 4);
    p += 4;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = p;
    ret = xqc_parse_new_conn_id_frame(&pi, &new_cid, &retire_prior_to, conn);
    CU_ASSERT(ret == -XQC_EPROTO);

    /* MAX_STREAMS (bidirectional): 100, a 2-byte variable-length integer */
    buf[0] = 0x12;
    buf[1] = 0x40;
    buf[2] = 0x64;
    memset(&pi, 0, sizeof(pi));
    pi.pos = buf;
    pi.last = buf + 3;
    ret = xqc_parse_max_streams_frame(&pi, &max_streams, &bidirectional,
                                      conn);
    CU_ASSERT(ret == XQC_OK && max_streams == 100 && bidirectional == 1);

    conn->log->log_callbacks = log_callbacks;
    conn->log->user_data = log_user_data;

#if !defined(XQC_DISABLE_LOG) && defined(XQC_ENABLE_EVENT_LOG)
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.text,
        "|sequence_number:5|retire_prior_to:3|connection_id_length:8|"));
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.text,
        "|sequence_number:6|retire_prior_to:4|connection_id_length:8|"));
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.text,
        "|sequence_number:4611686018427387903|"
        "retire_prior_to:4611686018427387903|"));
    CU_ASSERT_PTR_NULL(strstr(capture.text, "|sequence_number:7|"));
    snprintf(expected, sizeof(expected),
             "|type:%d|stream_type:bidirectional|maximum:100|",
             (int) XQC_FRAME_MAX_STREAMS);
    CU_ASSERT_PTR_NOT_NULL(strstr(capture.text, expected));
#endif

    xqc_engine_destroy(conn->engine);
}
