/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <xquic/xquic_typedef.h>
#include "src/http3/xqc_h3_conn.h"
#include "src/common/xqc_log.h"
#include "src/transport/xqc_frame.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/transport/xqc_engine.h"
#include "src/common/xqc_log.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_utils.h"
#include "src/tls/xqc_tls.h"

/*
 * Whether stream_id denotes a locally initiated bidirectional stream that has
 * never been created.  xqc_gen_stream_id() assigns each locally initiated
 * stream its index by post-incrementing cur_stream_id_bidi_local, so indexes
 * [0, counter) have been created and anything at or above it has not.
 *
 * Only locally initiated bidirectional streams reach the caller: locally
 * initiated unidirectional streams are send-only and are already rejected
 * while parsing, and peer initiated streams are created passively.
 */
static inline xqc_int_t
xqc_stream_local_bidi_uncreated(xqc_connection_t *conn, xqc_stream_id_t stream_id)
{
    return (stream_id >> 2) >= conn->cur_stream_id_bidi_local;
}



static const char * const frame_type_2_str[XQC_FRAME_NUM] = {
    [XQC_FRAME_PADDING]              = "PADDING",
    [XQC_FRAME_PING]                 = "PING",
    [XQC_FRAME_ACK]                  = "ACK",
    [XQC_FRAME_RESET_STREAM]         = "RESET_STREAM",
    [XQC_FRAME_RESET_STREAM_AT]      = "RESET_STREAM_AT",
    [XQC_FRAME_STOP_SENDING]         = "STOP_SENDING",
    [XQC_FRAME_CRYPTO]               = "CRYPTO",
    [XQC_FRAME_NEW_TOKEN]            = "NEW_TOKEN",
    [XQC_FRAME_STREAM]               = "STREAM",
    [XQC_FRAME_MAX_DATA]             = "MAX_DATA",
    [XQC_FRAME_MAX_STREAM_DATA]      = "MAX_STREAM_DATA",
    [XQC_FRAME_MAX_STREAMS]          = "MAX_STREAMS",
    [XQC_FRAME_DATA_BLOCKED]         = "DATA_BLOCKED",
    [XQC_FRAME_STREAM_DATA_BLOCKED]  = "STREAM_DATA_BLOCKED",
    [XQC_FRAME_STREAMS_BLOCKED]      = "STREAMS_BLOCKED",
    [XQC_FRAME_NEW_CONNECTION_ID]    = "NEW_CONNECTION_ID",
    [XQC_FRAME_RETIRE_CONNECTION_ID] = "RETIRE_CONNECTION_ID",
    [XQC_FRAME_PATH_CHALLENGE]       = "PATH_CHALLENGE",
    [XQC_FRAME_PATH_RESPONSE]        = "PATH_RESPONSE",
    [XQC_FRAME_CONNECTION_CLOSE]     = "CONNECTION_CLOSE",
    [XQC_FRAME_HANDSHAKE_DONE]       = "HANDSHAKE_DONE",
    [XQC_FRAME_ACK_MP]               = "ACK_MP",
    [XQC_FRAME_PATH_ABANDON]         = "PATH_ABANDON",
    [XQC_FRAME_PATH_STATUS]          = "PATH_STATUS",
    [XQC_FRAME_PATH_AVAILABLE]       = "PATH_AVAILABLE",
    [XQC_FRAME_PATH_STANDBY]         = "PATH_STANDBY",
    [XQC_FRAME_MP_NEW_CONNECTION_ID] = "MP_NEW_CONN_ID",
    [XQC_FRAME_MP_RETIRE_CONNECTION_ID] = "MP_RETIRE_CONN_ID",
    [XQC_FRAME_MAX_PATH_ID]          = "MAX_PATH_ID",
    [XQC_FRAME_PATH_FROZEN]          = "PATH_FROZEN",
    [XQC_FRAME_DATAGRAM]             = "DATAGRAM",
    [XQC_FRAME_Extension]            = "Extension",
    [XQC_FRAME_SID]                  = "FEC_SID",
    [XQC_FRAME_REPAIR_SYMBOL]        = "FEC_REPAIR",
};

static void
xqc_rollback_new_conn_id_hash_entries(xqc_connection_t *conn,
    const xqc_cid_t *new_conn_cid, xqc_bool_t sr_token_inserted)
{
    if (xqc_find_conns_hash(conn->engine->conns_hash_dcid, conn,
                            new_conn_cid->cid_buf, new_conn_cid->cid_len) == conn)
    {
        xqc_remove_conns_hash(conn->engine->conns_hash_dcid, conn,
                              new_conn_cid->cid_buf, new_conn_cid->cid_len);
    }

    if (sr_token_inserted == XQC_TRUE
        && xqc_find_conns_hash(conn->engine->conns_hash_sr_token, conn,
                               new_conn_cid->sr_token,
                               XQC_STATELESS_RESET_TOKENLEN) == conn)
    {
        xqc_remove_conns_hash(conn->engine->conns_hash_sr_token, conn,
                              new_conn_cid->sr_token,
                              XQC_STATELESS_RESET_TOKENLEN);
    }
}

const char *
xqc_frame_type_2_str(xqc_engine_t *engine, xqc_frame_type_bit_t type_bit)
{
    engine->frame_type_buf[0] = '\0';
    size_t pos = 0;
    int wsize;
    for (int i = 0; i < XQC_FRAME_NUM; i++) {
        if (type_bit & 1ULL << i) {
            wsize = snprintf(engine->frame_type_buf + pos, sizeof(engine->frame_type_buf) - pos, "%s ",
                             frame_type_2_str[i]);
            if (wsize < 0 || wsize >= sizeof(engine->frame_type_buf) - pos) {
                break;
            }
            pos += wsize;
        }
    }
    return engine->frame_type_buf;
}

unsigned int
xqc_crypto_frame_header_size(uint64_t offset, size_t length)
{
    return 1 +
           xqc_vint_len_by_val(offset) +
           xqc_vint_len_by_val(length);

}

xqc_int_t
xqc_insert_stream_frame(xqc_connection_t *conn, xqc_stream_t *stream, xqc_stream_frame_t *new_frame)
{
    /*
     * Single reverse scan: detect an already buffered duplicate and locate the
     * insertion point in offset order. Budget checks run only after the scan,
     * right before the node is linked, so retransmitted data that adds no new
     * node is never rejected for capacity (RFC 9000 Section 21.7 bounds the
     * tracking structures, not retransmissions of already buffered data).
     */
    xqc_list_head_t    *insert_pos = &stream->stream_data_in.frames_tailq;
    xqc_list_head_t *pos;
    xqc_stream_frame_t *frame;

    xqc_list_for_each_reverse(pos, &stream->stream_data_in.frames_tailq) {
        frame = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);

        if (xqc_max(frame->data_offset, new_frame->data_offset) <
            xqc_min(frame->data_offset + frame->data_length, new_frame->data_offset + new_frame->data_length))
        {
            /*
             * overlap
             *      |-----------|   frame
             * |-----------|        new_frame
             *        |------------|new_frame
             *        |----|        new_frame  do not insert
             * |-------------------|new_frame
             */
            xqc_log(conn->log, XQC_LOG_INFO, "|is overlap|offset:%ui|new_offset:%ui|len:%ud|new_len:%ud|",
                    frame->data_offset, new_frame->data_offset, frame->data_length, new_frame->data_length);
        }

        if (new_frame->data_offset >= frame->data_offset && new_frame->data_length > 0
            && new_frame->data_offset + new_frame->data_length <= frame->data_offset + frame->data_length)
        {
            xqc_log(conn->log, XQC_LOG_INFO, "|already recvd|offset:%ui|new_offset:%ui|len:%ud|new_len:%ud|",
                    frame->data_offset, new_frame->data_offset, frame->data_length, new_frame->data_length);
            return -XQC_EDUP_FRAME;
        }

        if (new_frame->data_offset >= frame->data_offset) {
            insert_pos = pos;
            break;
        }
    }

    /*
     * CWE-770 mitigation: reject if buffered frame count exceeds cap
     * (RFC 9000 §21.7)
     */
    if (stream->stream_data_in.buffered_frame_count
        >= XQC_MAX_STREAM_FRAME_BUFFERED_COUNT)
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|stream frame buffered count "
                "exceed|stream_id:%ui|count:%ui|limit:%d|",
                stream->stream_id, stream->stream_data_in.buffered_frame_count,
                XQC_MAX_STREAM_FRAME_BUFFERED_COUNT);
        return -XQC_ELIMIT;
    }

    /*
     * CWE-770 mitigation: aggregate cap of buffered STREAM frame nodes across
     * all application streams of this connection (RFC 9000 §21.7). Each
     * buffered node costs much more memory than its payload, so sparse
     * fragments can amplify memory usage far beyond the flow-control credit
     * they consume; flow control alone cannot bound this.
     */
    if (conn->buffered_stream_frame_count
        >= conn->conn_settings.max_buffered_stream_frames)
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|conn buffered stream frame count "
                "exceed|stream_id:%ui|count:%ui|limit:%ud|",
                stream->stream_id, conn->buffered_stream_frame_count,
                conn->conn_settings.max_buffered_stream_frames);
        /*
         * RFC 9000 §11/§22.1: the frame itself is well-formed, so
         * FRAME_ENCODING_ERROR does not apply; fall back to the generic
         * INTERNAL_ERROR as permitted by Section 11
         */
        XQC_CONN_ERR(conn, TRA_INTERNAL_ERROR);
        return -XQC_ELIMIT;
    }

    xqc_list_add(&new_frame->sf_list, insert_pos);

    /*
     * can merge
     * |--------------|merged_offset_end
     *          |----------|
     *                |--------|
     */
    /* merge */
    if (stream->stream_data_in.merged_offset_end >= new_frame->data_offset
        && stream->stream_data_in.merged_offset_end < new_frame->data_offset + new_frame->data_length)
    {
        stream->stream_data_in.merged_offset_end = new_frame->data_offset + new_frame->data_length;
        xqc_log(conn->log, XQC_LOG_DEBUG, "|merge left|merged_offset_end:%ui|new_offset:%ui|new_len:%ud|",
                stream->stream_data_in.merged_offset_end, new_frame->data_offset, new_frame->data_length);

        pos = new_frame->sf_list.next;
        xqc_list_for_each_from(pos, &stream->stream_data_in.frames_tailq) {
            frame = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);
            if (stream->stream_data_in.merged_offset_end >= frame->data_offset) {
                stream->stream_data_in.merged_offset_end = xqc_max(frame->data_offset + frame->data_length, 
                                                                   stream->stream_data_in.merged_offset_end);
                xqc_log(conn->log, XQC_LOG_DEBUG, "|merge right|merged_offset_end:%ui|offset:%ui|len:%ud|",
                        stream->stream_data_in.merged_offset_end, frame->data_offset, frame->data_length);
            } else {
                /* There is a hole, break */
                break;
            }
        }
    }

    /* update buffered resource counters (per-stream and per-connection) */
    stream->stream_data_in.buffered_frame_count++;
    conn->buffered_stream_frame_count++;

    return XQC_OK;
}

/*
 * RFC 9000 Section 12.4 Table 3, for the frame types 0x00 to 0x1e: the packet
 * types that may carry each frame. The check runs for every frame received,
 * so it is two lookups rather than a chain of comparisons.
 */
#define XQC_FP_INIT (1u << XQC_PTYPE_INIT)
#define XQC_FP_0RTT (1u << XQC_PTYPE_0RTT)
#define XQC_FP_HSK (1u << XQC_PTYPE_HSK)
#define XQC_FP_1RTT (1u << XQC_PTYPE_SHORT_HEADER)

#define XQC_FP_IH01 (XQC_FP_INIT | XQC_FP_HSK | XQC_FP_0RTT | XQC_FP_1RTT)
#define XQC_FP_IH_1 (XQC_FP_INIT | XQC_FP_HSK | XQC_FP_1RTT)
#define XQC_FP___1 (XQC_FP_1RTT)
#define XQC_FP__01 (XQC_FP_0RTT | XQC_FP_1RTT)

/*
 * The packet types that carry frames, by xqc_pkt_type_t. RETRY and VERSION
 * NEGOTIATION packets never carry frames and are handled elsewhere; they admit
 * every frame type so that the check leaves them alone.
 */
static const uint8_t xqc_pkt_type_flags[XQC_PTYPE_NUM] = {
    [XQC_PTYPE_INIT] = XQC_FP_INIT,
    [XQC_PTYPE_0RTT] = XQC_FP_0RTT,
    [XQC_PTYPE_HSK] = XQC_FP_HSK,
    [XQC_PTYPE_RETRY] = XQC_FP_IH01,
    [XQC_PTYPE_SHORT_HEADER] = XQC_FP_1RTT,
    [XQC_PTYPE_VERSION_NEGOTIATION] = XQC_FP_IH01,
};

static const uint8_t xqc_frame_pkt_types[0x1f] = {
    [0x00] = XQC_FP_IH01, /* PADDING */
    [0x01] = XQC_FP_IH01, /* PING */
    [0x02] = XQC_FP_IH_1, /* ACK */
    [0x03] = XQC_FP_IH_1, /* ACK (ECN) */
    [0x04] = XQC_FP__01,  /* RESET_STREAM */
    [0x05] = XQC_FP__01,  /* STOP_SENDING */
    [0x06] = XQC_FP_IH_1, /* CRYPTO */
    [0x07] = XQC_FP___1,  /* NEW_TOKEN */
    [0x08] = XQC_FP__01,  /* STREAM */
    [0x09] = XQC_FP__01,  /* STREAM (FIN) */
    [0x0a] = XQC_FP__01,  /* STREAM (LEN) */
    [0x0b] = XQC_FP__01,  /* STREAM (LEN, FIN) */
    [0x0c] = XQC_FP__01,  /* STREAM (OFF) */
    [0x0d] = XQC_FP__01,  /* STREAM (OFF, FIN) */
    [0x0e] = XQC_FP__01,  /* STREAM (OFF, LEN) */
    [0x0f] = XQC_FP__01,  /* STREAM (OFF, LEN, FIN) */
    [0x10] = XQC_FP__01,  /* MAX_DATA */
    [0x11] = XQC_FP__01,  /* MAX_STREAM_DATA */
    [0x12] = XQC_FP__01,  /* MAX_STREAMS (bidirectional) */
    [0x13] = XQC_FP__01,  /* MAX_STREAMS (unidirectional) */
    [0x14] = XQC_FP__01,  /* DATA_BLOCKED */
    [0x15] = XQC_FP__01,  /* STREAM_DATA_BLOCKED */
    [0x16] = XQC_FP__01,  /* STREAMS_BLOCKED (bidirectional) */
    [0x17] = XQC_FP__01,  /* STREAMS_BLOCKED (unidirectional) */
    [0x18] = XQC_FP__01,  /* NEW_CONNECTION_ID */
    [0x19] = XQC_FP__01,  /* RETIRE_CONNECTION_ID */
    [0x1a] = XQC_FP__01,  /* PATH_CHALLENGE */
    [0x1b] = XQC_FP___1,  /* PATH_RESPONSE */
    [0x1c] = XQC_FP_IH01, /* CONNECTION_CLOSE (transport error) */
    [0x1d] = XQC_FP__01,  /* CONNECTION_CLOSE (application error) */
    [0x1e] = XQC_FP___1,  /* HANDSHAKE_DONE */
};

static xqc_int_t
xqc_validate_frame_type_in_pkt(xqc_connection_t *conn,
                               xqc_packet_in_t *packet_in, uint64_t frame_type)
{
    /*
     * RFC 9000 Section 12.4 Table 3 lists the packet types that may carry
     * each frame type. An endpoint MUST treat receipt of a frame in another
     * packet type as a connection error of type PROTOCOL_VIOLATION.
     */
    xqc_pkt_type_t pkt_type;

    /* FEC-recovered packets are processed as 1-RTT and bypass this check. */
    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        return XQC_OK;
    }

    /*
     * Frame types above 0x1e are extensions that follow their own rules, and
     * a packet type outside xqc_pkt_type_t carries no frames to check.
     */
    pkt_type = packet_in->pi_pkt.pkt_type;
    if (frame_type > 0x1e || pkt_type >= XQC_PTYPE_NUM
        || (xqc_frame_pkt_types[frame_type] & xqc_pkt_type_flags[pkt_type])
               != 0)
    {
        return XQC_OK;
    }

    xqc_log(conn->log, XQC_LOG_ERROR,
            "|illegal frame in packet type|frame_type:%xL|pkt_type:%s|",
            frame_type, xqc_pkt_type_2_str(pkt_type));
    XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
    return -XQC_EPROTO;
}

xqc_int_t
xqc_process_frames(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    unsigned char *last_pos = NULL;
    /*
     * Every frame type of RFC 9000 Section 12.4 Table 3 may travel in a 1RTT
     * packet, and a FEC recovered packet is processed as 1RTT, so only Initial,
     * Handshake and 0-RTT packets need the check, and they need it per frame.
     */
    xqc_bool_t check_frame_types
        = packet_in->pi_pkt.pkt_type != XQC_PTYPE_SHORT_HEADER
          && (packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) == 0;
#ifdef XQC_PING_ATTACK_PROTECT
    xqc_bool_t first_server_initial;

    first_server_initial =
        conn->conn_type == XQC_CONN_TYPE_SERVER
        && conn->conn_state == XQC_CONN_STATE_SERVER_INIT
        && packet_in->pi_pkt.pkt_type == XQC_PTYPE_INIT
        && !(conn->conn_flag & XQC_CONN_FLAG_INIT_RECVD);
#endif

    while (packet_in->pos < packet_in->last) {
        last_pos = packet_in->pos;

        unsigned char *pos = packet_in->pos;
        uint64_t       frame_type = *pos;
        if (frame_type > XQC_VINT_MASK) {
            uint64_t decoded_type;
            if (xqc_vint_read(pos, packet_in->last, &decoded_type) < 0) {
                return -XQC_EVINTREAD;
            }
            frame_type = decoded_type;
        }

        if (conn->conn_state == XQC_CONN_STATE_CLOSING) {
            xqc_log(conn->log, XQC_LOG_DEBUG, "|closing state|frame_type:%xL|",
                    frame_type);
            /* respond connection close when recv any packet except conn_close and ack / ack_mp */
            if (frame_type != 0x1c && frame_type != 0x1d
                && frame_type != XQC_TRANS_FRAME_TYPE_MP_ACK0
                && frame_type != XQC_TRANS_FRAME_TYPE_MP_ACK1
                && frame_type != XQC_TRANS_FRAME_TYPE_PATH_ACK_TS
                && frame_type != XQC_TRANS_FRAME_TYPE_PATH_ACK_TS_ECN)
            {
                xqc_conn_immediate_close(conn);
                packet_in->pos = packet_in->last;
                return XQC_OK;
            }

        } else if (conn->conn_state >= XQC_CONN_STATE_DRAINING) {
            xqc_log(conn->log, XQC_LOG_DEBUG, "|draining state, skip|");
            /* do not respond any packet */
            packet_in->pos = packet_in->last;
            return XQC_OK;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|frame_type:%xL|", frame_type);

        if (check_frame_types) {
            ret = xqc_validate_frame_type_in_pkt(conn, packet_in, frame_type);
            if (ret != XQC_OK) {
                return ret;
            }
        }

        switch (frame_type) {

        case 0x00:
            ret = xqc_process_padding_frame(conn, packet_in);
            break;
        case 0x01:
            ret = xqc_process_ping_frame(conn, packet_in);
            break;
        case 0x02:
        case 0x03:
            ret = xqc_process_ack_frame(conn, packet_in);
            break;
        case XQC_FRAME_TYPE_RESET_STREAM:
            ret = conn->local_settings.reset_stream_at
                ? xqc_process_reset_stream_with_reset_at(conn, packet_in)
                : xqc_process_reset_stream_frame(conn, packet_in);
            break;
        case XQC_FRAME_TYPE_RESET_STREAM_AT:
            ret = xqc_process_reset_stream_at_frame(conn, packet_in);
            break;
        case 0x05:
            ret = xqc_process_stop_sending_frame(conn, packet_in);
            break;
        case 0x06:
            ret = xqc_process_crypto_frame(conn, packet_in);
            break;
        case 0x07:
            ret = xqc_process_new_token_frame(conn, packet_in);
            break;
        case 0x08:
        case 0x09:
        case 0x0a:
        case 0x0b:
        case 0x0c:
        case 0x0d:
        case 0x0e:
        case 0x0f:
            ret = xqc_process_stream_frame(conn, packet_in);
            break;
        case 0x10:
            ret = xqc_process_max_data_frame(conn, packet_in);
            break;
        case 0x11:
            ret = xqc_process_max_stream_data_frame(conn, packet_in);
            break;
        case 0x12:
        case 0x13:
            ret = xqc_process_max_streams_frame(conn, packet_in);
            break;
        case 0x14:
            ret = xqc_process_data_blocked_frame(conn, packet_in);
            break;
        case 0x15:
            ret = xqc_process_stream_data_blocked_frame(conn, packet_in);
            break;
        case 0x16: 
        case 0x17:
            ret = xqc_process_streams_blocked_frame(conn, packet_in);
            break;
        case 0x18:
            ret = xqc_process_new_conn_id_frame(conn, packet_in);
            break;
        case 0x19:
            ret = xqc_process_retire_conn_id_frame(conn, packet_in);
            break;
        case 0x1a:
            ret = xqc_process_path_challenge_frame(conn, packet_in);
            break;
        case 0x1b:
            ret = xqc_process_path_response_frame(conn, packet_in);
            break;
        case 0x1c:
        case 0x1d:
            ret = xqc_process_conn_close_frame(conn, packet_in);
            break;
        case 0x1e:
            ret = xqc_process_handshake_done_frame(conn, packet_in);
            break;
        case 0x30:
        case 0x31:
            ret = xqc_process_datagram_frame(conn, packet_in);
            break;
        case XQC_TRANS_FRAME_TYPE_ACK_EXT:
        case XQC_TRANS_FRAME_TYPE_ACK_TS:
        case XQC_TRANS_FRAME_TYPE_ACK_TS_ECN:
        case XQC_TRANS_FRAME_TYPE_PATH_ACK_TS:
        case XQC_TRANS_FRAME_TYPE_PATH_ACK_TS_ECN:
            ret = xqc_process_ack_ext_frame(conn, packet_in, frame_type);
            break;
        case XQC_TRANS_FRAME_TYPE_MP_ACK0:
        case XQC_TRANS_FRAME_TYPE_MP_ACK1:
            if (conn->enable_multipath
                && conn->conn_settings.multipath_version >= XQC_MULTIPATH_10)
            {
                ret = xqc_process_ack_mp_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|mp_version error|enable_multipath:%d|v:%ud|f:%xL|",
                        conn->enable_multipath, conn->conn_settings.multipath_version, frame_type);
                ret = -XQC_EMP_INVALID_MP_VERTION;
            }
            break;
        case XQC_TRANS_FRAME_TYPE_MP_ABANDON:
            if (conn->enable_multipath
                && conn->conn_settings.multipath_version >= XQC_MULTIPATH_10)
            {
                ret = xqc_process_path_abandon_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|mp_version error|enable_multipath:%d|v:%ud|f:%xL|",
                        conn->enable_multipath, conn->conn_settings.multipath_version, frame_type);
                ret = -XQC_EMP_INVALID_MP_VERTION;
            }
            break;

        case XQC_TRANS_FRAME_TYPE_MP_STANDBY:
        case XQC_TRANS_FRAME_TYPE_MP_AVAILABLE:
        case XQC_TRANS_FRAME_TYPE_MP_FROZEN:
            if (conn->enable_multipath
                && conn->conn_settings.multipath_version >= XQC_MULTIPATH_10)
            {
                ret = xqc_process_path_status_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|mp_version error|enable_multipath:%d|v:%ud|f:%xL|",
                        conn->enable_multipath, conn->conn_settings.multipath_version, frame_type);
                ret = -XQC_EMP_INVALID_MP_VERTION;
            }
            break;

        case XQC_TRANS_FRAME_TYPE_MP_NEW_CONN_ID:
            if (conn->enable_multipath
                && conn->conn_settings.multipath_version >= XQC_MULTIPATH_10)
            {
                ret = xqc_process_mp_new_conn_id_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|mp_version error|enable_multipath:%d|v:%ud|f:%xL|",
                        conn->enable_multipath, conn->conn_settings.multipath_version, frame_type);
                ret = -XQC_EMP_INVALID_MP_VERTION;
            }
            break;
        case XQC_TRANS_FRAME_TYPE_MP_RETIRE_CONN_ID:
            if (conn->enable_multipath
                && conn->conn_settings.multipath_version >= XQC_MULTIPATH_10)
            {
                ret = xqc_process_mp_retire_conn_id_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|mp_version error|enable_multipath:%d|v:%ud|f:%xL|",
                        conn->enable_multipath, conn->conn_settings.multipath_version, frame_type);
                ret = -XQC_EMP_INVALID_MP_VERTION;
            }
            break;
        case XQC_TRANS_FRAME_TYPE_MAX_PATH_ID:
            if (conn->enable_multipath
                && conn->conn_settings.multipath_version >= XQC_MULTIPATH_10)
            {
                ret = xqc_process_max_path_id_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|mp_version error|enable_multipath:%d|v:%ud|f:%xL|",
                        conn->enable_multipath, conn->conn_settings.multipath_version, frame_type);
                ret = -XQC_EMP_INVALID_MP_VERTION;
            }
            break;

#ifdef XQC_ENABLE_FEC
        case 0xfec5:
            if (conn->conn_settings.enable_decode_fec
                && conn->conn_settings.fec_params.fec_decoder_scheme != 0)
            {
                ret = xqc_process_sid_frame(conn, packet_in);
            
            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|fec negotiation failed but still received fec packet.");
                return -XQC_EIGNORE_PKT;
            }
            break;

        case 0xfec6:
            if (conn->conn_settings.enable_decode_fec
                && conn->conn_settings.fec_params.fec_decoder_scheme != 0)
            {
                ret = xqc_process_repair_frame(conn, packet_in);

            } else {
                xqc_log(conn->log, XQC_LOG_ERROR, "|fec negotiation failed but still received fec packet.");
                return -XQC_EIGNORE_PKT;
            }
            break;
#endif
        default:
            xqc_log(conn->log, XQC_LOG_ERROR, "|unknown frame type|");
            return -XQC_EIGNORE_PKT;
        }

        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|process frame error|%d|", ret);
            return ret;
        }

        if (last_pos == packet_in->pos) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|pos not update|");
            return -XQC_ESYS;
        }
    }

#ifdef XQC_PING_ATTACK_PROTECT
    /*
     * RFC 9000 Section 17.2.2 permits PING in Initial packets and requires
     * the first client Initial to include CRYPTO.  Check the complete packet
     * so acceptance does not depend on the relative order of those frames.
     */
    if (first_server_initial
        && (packet_in->pi_frame_types & XQC_FRAME_BIT_PING)
        && !(packet_in->pi_frame_types & XQC_FRAME_BIT_CRYPTO))
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|first client Initial contains PING without CRYPTO|");
        return XQC_ERROR;
    }
#endif

    /*
     * An endpoint MUST treat receipt of a packet containing no frames as a
     * connection error of type PROTOCOL_VIOLATION
     */
    if (packet_in->pi_frame_types == 0) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|receive packet with no frame, close"
                "with PROTOCOL_VIOLATION|");
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
    }

    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, packet_in->pi_path_id);
    if (path != NULL 
        && (packet_in->pi_frame_types & XQC_FRAME_BIT_DATAGRAM)) 
    {
        path->path_send_ctl->ctl_dgram_recv_count++;
        if (packet_in->pi_flag & XQC_PIF_REINJECTED_REPLICA) {
            path->path_send_ctl->ctl_reinj_dgram_recv_count++;
        }
    }

    return XQC_OK;
}

xqc_int_t
xqc_process_padding_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;

    xqc_log(conn->log, XQC_LOG_DEBUG, "|process padding|");
    ret = xqc_parse_padding_frame(packet_in, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_padding_frame error|");
        return ret;
    }

    return XQC_OK;
}


xqc_int_t
xqc_process_stream_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t            ret;
    xqc_stream_id_t      stream_id;
    xqc_stream_type_t    stream_type;
    xqc_stream_t        *stream = NULL;
    xqc_stream_frame_t  *stream_frame;

    /*
     * Defense in depth: xqc_validate_frame_type_in_pkt() already rejects
     * this with PROTOCOL_VIOLATION before the frame is dispatched.
     */
    if (packet_in->pi_pkt.pkt_type == XQC_PTYPE_INIT
        || packet_in->pi_pkt.pkt_type == XQC_PTYPE_HSK)
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|illegal STREAM frame in %s packet, close with PROTOCOL_VIOLATION|",
                xqc_pkt_type_2_str(packet_in->pi_pkt.pkt_type));
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    stream_frame = xqc_calloc(1, sizeof(xqc_stream_frame_t));
    if (stream_frame == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_calloc error|");
        return -XQC_EMALLOC;
    }

    ret = xqc_parse_stream_frame(packet_in, conn, stream_frame, &stream_id);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_stream_frame error|ret:%d|stream_id:%ui|", ret, stream_id);
        goto error;
    }
    xqc_log_mp_frame(conn, NULL, packet_in, .type = XQC_FRAME_STREAM,
                     .stream_id = stream_id, .received = stream_frame);

    stream_type = xqc_get_stream_type(stream_id);

    xqc_log(conn->log, XQC_LOG_DEBUG, "|offset:%ui|data_length:%ud|fin:%ud|stream_id:%ui|path:%ui|",
            stream_frame->data_offset, stream_frame->data_length, stream_frame->fin, stream_id, packet_in->pi_path_id);


    stream = xqc_find_stream_by_id(stream_id, conn->streams_hash);
    if (!stream) {
        if ((conn->conn_type == XQC_CONN_TYPE_SERVER && (stream_type == XQC_CLI_BID || stream_type == XQC_CLI_UNI))
            || (conn->conn_type == XQC_CONN_TYPE_CLIENT && (stream_type == XQC_SVR_BID || stream_type == XQC_SVR_UNI)))
        {
            stream = xqc_passive_create_stream(conn, stream_id, NULL);
            if (!stream) {
                goto free;
            }

        } else if (xqc_stream_local_bidi_uncreated(conn, stream_id)) {
            /*
             * RFC 9000 19.8: receiving a STREAM frame for a locally initiated
             * stream that has not yet been created MUST be treated as a
             * connection error of type STREAM_STATE_ERROR.  A stream index
             * below the local counter was created earlier and has since been
             * closed, so a retransmitted frame for it is still tolerated below.
             */
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|STREAM frame on locally initiated uncreated stream|stream_id:%ui|",
                    stream_id);
            XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
            ret = -XQC_EPROTO;
            goto error;

        } else {
            xqc_log(conn->log, XQC_LOG_WARN, "|cannot find stream|stream_id:%ui|", stream_id);
            ret = XQC_OK; /* STREAM frame retransmitted after stream is closed. Ignore it. */
            goto error;
        }
    }

    packet_in->stream_id = stream_id;

    if (!stream->stream_stats.first_rcv_time) {
        if (packet_in->pkt_recv_time) {
            stream->stream_stats.first_rcv_time = packet_in->pkt_recv_time;

        } else {
            stream->stream_stats.first_rcv_time = xqc_monotonic_timestamp();
        }
    }

    conn->stream_stats.recv_bytes += stream_frame->data_length;

    if (packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) {
        stream->stream_stats.recov_pkt_cnt++;
        stream->stream_fec_ctl.enable_fec = 1;
        if (stream->stream_stats.fec_blk_lack_time == 0) {
            stream->stream_stats.fec_blk_lack_time = xqc_calc_delay(xqc_monotonic_timestamp(), packet_in->pi_fec_process_time);
        }
    }

    if (!(packet_in->pi_flag & XQC_PIF_FEC_RECOVERED)) {
        xqc_stream_path_metrics_on_recv(conn, stream, packet_in);
        if (packet_in->pi_path_id < XQC_MAX_PATHS_COUNT) {
            stream->paths_info[packet_in->pi_path_id].path_recv_bytes += stream_frame->data_length;
        }
    }

    /* -09 Section 5.2: AT(0) also fixes the final size of later FINs. */
    if ((stream->reset_at.recv_seen
            || stream->reset_at.recv_state != XQC_RESET_AT_RECV_NONE)
        && (stream_frame->data_offset + stream_frame->data_length
                > stream->stream_max_recv_offset
            || (stream_frame->fin
                && stream_frame->data_offset + stream_frame->data_length
                    != stream->stream_max_recv_offset)))
    {
        XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
        ret = -XQC_EPROTO;
        goto error;
    }
    if (stream->stream_state_recv >= XQC_RECV_STREAM_ST_RESET_RECVD) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|RESET_RECVD return|stream_id:%ui|", stream_id);
        ret = XQC_OK;
        goto free;
    }

    /*
     * RFC 9000 Section 4.5: a final size cannot change once known, and a FIN
     * cannot end the stream below data already received (FINAL_SIZE_ERROR,
     * Section 20). Check it before data received earlier is skipped.
     */
    if (stream_frame->fin
        && (stream->stream_data_in.stream_determined
                ? stream->stream_data_in.stream_length
                      != stream_frame->data_offset + stream_frame->data_length
                : stream_frame->data_offset + stream_frame->data_length
                      < stream->stream_max_recv_offset))
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|final size changed|stream_id:%ui|final_size:%ui|"
                "stream_length:%ui|max_recv_offset:%ui|",
                stream_id,
                stream_frame->data_offset + stream_frame->data_length,
                stream->stream_data_in.stream_length,
                stream->stream_max_recv_offset);
        XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
        ret = -XQC_EPROTO;
        goto error;
    }

    stream->stream_stats.final_packet_time = xqc_monotonic_timestamp();
    if (stream_frame->data_offset + stream_frame->data_length <= stream->stream_data_in.merged_offset_end) {
        if (!(stream_frame->fin && stream_frame->data_length == 0 && stream->stream_data_in.stream_length == 0)) {
            xqc_log(conn->log, XQC_LOG_DEBUG, "|already recvd|data_offset:%ui|data_length:%ud|merged_offset_end:%ui|",
                    stream_frame->data_offset, stream_frame->data_length, stream->stream_data_in.merged_offset_end);
            goto free;
        }
    }

    if (stream_frame->fin) {
        if (!stream->stream_stats.peer_fin_rcv_time) {
            stream->stream_stats.peer_fin_rcv_time = xqc_monotonic_timestamp();
        }

        stream->stream_data_in.stream_length = stream_frame->data_offset + stream_frame->data_length;
        stream->stream_data_in.stream_determined = XQC_TRUE;

        if (stream->stream_state_recv == XQC_RECV_STREAM_ST_RECV) {
            xqc_stream_recv_state_update(stream, XQC_RECV_STREAM_ST_SIZE_KNOWN);
        }
    }

    if (stream->stream_data_in.stream_determined
        && stream_frame->data_offset + stream_frame->data_length > stream->stream_data_in.stream_length)
    {
        xqc_log(conn->log, XQC_LOG_ERROR, "|exceed final size|stream_id:%ui|", stream_id);
        XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
        ret = -XQC_EPROTO;
        goto error;
    }

    /* if stream is discarded, drop all data */
    if (stream->stream_flag & XQC_STREAM_FLAG_DISCARDED) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|stream[%ui] data discarded|"
                "offset:%ui|len:%ui", stream->stream_id,
                stream_frame->data_offset,
                stream_frame->data_length);

        /* if all data is discarded, try to close the stream */
        if (stream_frame->fin) {
            xqc_stream_close_discarded_stream(stream);
        }

        goto free;
    }

    ret = xqc_insert_stream_frame(conn, stream, stream_frame);
    if (ret == -XQC_EDUP_FRAME) {
        ret = XQC_OK;
        goto free;

    } else if (ret) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_insert_stream_frame error|stream_id:%ui|", stream_id);
        goto error;
    }

    /* receiver flow control */
    if (stream->stream_max_recv_offset < stream_frame->data_offset + stream_frame->data_length) {
        conn->conn_flow_ctl.fc_data_recved += stream_frame->data_offset + stream_frame->data_length - stream->stream_max_recv_offset;
        stream->stream_max_recv_offset = stream_frame->data_offset + stream_frame->data_length;
    }

    if (conn->conn_flow_ctl.fc_data_recved > conn->conn_flow_ctl.fc_max_data_can_recv) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|exceed conn flow control|fc_data_recved:%ui|fc_max_data_can_recv:%ui|",
                conn->conn_flow_ctl.fc_data_recved, conn->conn_flow_ctl.fc_max_data_can_recv);
        XQC_CONN_ERR(conn, TRA_FLOW_CONTROL_ERROR);
        return -XQC_EPROTO;
    }

    if (stream->stream_max_recv_offset > stream->stream_flow_ctl.fc_max_stream_data_can_recv) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|exceed stream flow control|stream_max_recv_offset:%ui|fc_max_stream_data_can_recv:%ui|",
                stream->stream_max_recv_offset, stream->stream_flow_ctl.fc_max_stream_data_can_recv);
        XQC_CONN_ERR(conn, TRA_FLOW_CONTROL_ERROR);
        return -XQC_EPROTO;
    }

    if (stream->stream_data_in.stream_determined
        && (stream->reset_at.recv_state != XQC_RESET_AT_RECV_NONE
            ? stream->stream_data_in.merged_offset_end
                >= stream->reset_at.recv_size
            : stream->stream_data_in.stream_length == stream->stream_data_in.merged_offset_end))
    {
        if (stream->stream_state_recv == XQC_RECV_STREAM_ST_SIZE_KNOWN) {
            xqc_stream_recv_state_update(stream, XQC_RECV_STREAM_ST_DATA_RECVD);
        }
        xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_stream_ready_to_read all recvd|");
        if (stream->stream_stats.recov_pkt_cnt != 0) {
            stream->stream_stats.recv_time_with_fec = xqc_monotonic_timestamp();
        }
        stream->stream_stats.stream_recv_time = xqc_monotonic_timestamp();
        xqc_stream_ready_to_read(stream);
    }

    else if (stream->stream_data_in.next_read_offset < stream->stream_data_in.merged_offset_end) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_stream_ready_to_read part recvd|");
        xqc_stream_ready_to_read(stream);
    }

    if (!(packet_in->pi_flag & XQC_PIF_FEC_RECOVERED)
        && packet_in->pi_path_id < XQC_MAX_PATHS_COUNT)
    {
        stream->paths_info[packet_in->pi_path_id].path_recv_effective_bytes += stream_frame->data_length;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|stream_length:%ui|merged_offset_end:%ui|stream_id:%ui|",
            stream->stream_data_in.stream_length, stream->stream_data_in.merged_offset_end, stream_id);

    return XQC_OK;

error:
free:
    xqc_free(stream_frame->data);
    xqc_free(stream_frame);
    return ret;
}

xqc_int_t
xqc_check_crypto_frame_data_buffer_exceed(xqc_stream_t *stream, xqc_stream_frame_t *stream_frame, uint64_t threshold)
{
    if (stream_frame->data_offset + stream_frame->data_length > stream->stream_data_in.next_read_offset + threshold) {
        return -XQC_ELIMIT; 
    }

    return XQC_OK;
}


xqc_int_t
xqc_check_crypto_frame_level(xqc_connection_t *conn, xqc_stream_t *stream,
    xqc_stream_frame_t *stream_frame, xqc_encrypt_level_t current_level)
{
    uint64_t frame_end;

    if (stream_frame->data_length == 0
        || stream->stream_encrypt_level >= current_level)
    {
        return XQC_OK;
    }

    frame_end = stream_frame->data_offset + stream_frame->data_length;
    if (frame_end <= stream->stream_max_recv_offset) {
        return XQC_OK;
    }

    xqc_log(conn->log, XQC_LOG_ERROR,
            "|CRYPTO data extends previous encryption level|level:%d|"
            "current_level:%d|frame_end:%ui|received_end:%ui|",
            stream->stream_encrypt_level, current_level, frame_end,
            stream->stream_max_recv_offset);
    XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
    return -XQC_EPROTO;
}


xqc_int_t
xqc_insert_crypto_frame(xqc_connection_t *conn, xqc_stream_t *stream, xqc_stream_frame_t *stream_frame)
{
    unsigned char inserted = 0;
    xqc_list_head_t *pos;
    xqc_stream_frame_t *frame;
    xqc_int_t ret;
    ret = xqc_check_crypto_frame_data_buffer_exceed(stream, stream_frame, XQC_CONN_MAX_CRYPTO_DATA_TOTAL_LEN);
    if (ret != XQC_OK) {
        XQC_CONN_ERR(conn, TRA_CRYPTO_BUFFER_EXCEEDED);
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|crypto frame data buffer exceed|");
        return ret;
    }

    /* CWE-770 mitigation: reject if buffered frame count or data bytes exceed caps.
     * This prevents sparse out-of-order CRYPTO fragments from causing unbounded
     * memory allocation when next_read_offset is pinned by gaps. */
    if (stream->stream_data_in.buffered_frame_count >= XQC_MAX_CRYPTO_FRAME_BUFFERED_COUNT) {
        XQC_CONN_ERR(conn, TRA_CRYPTO_BUFFER_EXCEEDED);
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|crypto frame buffered count exceed|count:%ui|limit:%d|",
                stream->stream_data_in.buffered_frame_count,
                XQC_MAX_CRYPTO_FRAME_BUFFERED_COUNT);
        return -XQC_ELIMIT;
    }

    if (stream->stream_data_in.buffered_data_bytes + stream_frame->data_length
        > XQC_MAX_CRYPTO_FRAME_BUFFERED_BYTES)
    {
        XQC_CONN_ERR(conn, TRA_CRYPTO_BUFFER_EXCEEDED);
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|crypto frame buffered bytes exceed|bytes:%ui|new:%ud|limit:%d|",
                stream->stream_data_in.buffered_data_bytes,
                stream_frame->data_length,
                XQC_MAX_CRYPTO_FRAME_BUFFERED_BYTES);
        return -XQC_ELIMIT;
    }

    xqc_list_for_each_reverse(pos, &stream->stream_data_in.frames_tailq) {
        frame = xqc_list_entry(pos, xqc_stream_frame_t, sf_list);

        if (stream_frame->data_offset >= frame->data_offset ) {
            xqc_list_add(&stream_frame->sf_list, pos);
            inserted = 1;
            break;
        }
    }

    if (!inserted) {
        xqc_list_add(&stream_frame->sf_list, &stream->stream_data_in.frames_tailq);
    }

    /* update buffered resource counters */
    stream->stream_data_in.buffered_frame_count++;
    stream->stream_data_in.buffered_data_bytes += stream_frame->data_length;

    return XQC_OK;
}


xqc_int_t
xqc_process_crypto_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;

    /*
     * RFC 9001 Section 8.3: A server MUST treat receipt of a CRYPTO frame
     * in a 0-RTT packet as a connection error of type PROTOCOL_VIOLATION.
     * Reject before recording the frame type bit so a malformed packet does
     * not leave residual state.
     */
    if (packet_in->pi_pkt.pkt_type == XQC_PTYPE_0RTT) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|reject CRYPTO frame in 0-RTT packet|RFC 9001 8.3|");
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    /* ack even if the token check fail */
    packet_in->pi_frame_types |= XQC_FRAME_BIT_CRYPTO;

    if (conn->conn_state == XQC_CONN_STATE_SERVER_INIT 
        && !(conn->conn_flag & XQC_CONN_FLAG_INIT_RECVD))
    {
        conn->conn_flag |= XQC_CONN_FLAG_INIT_RECVD;

    } else if (conn->conn_state == XQC_CONN_STATE_CLIENT_INITIAL_SENT
               && !(conn->conn_flag & XQC_CONN_FLAG_INIT_RECVD))
    {
        conn->conn_flag |= XQC_CONN_FLAG_INIT_RECVD;
    }

    xqc_stream_frame_t *stream_frame = xqc_calloc(1, sizeof(xqc_stream_frame_t));
    if (stream_frame == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_calloc error|");
        return -XQC_EMALLOC;
    }

    ret = xqc_parse_crypto_frame(packet_in, conn, stream_frame);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_crypto_frame error|");
        xqc_destroy_stream_frame(stream_frame);
        return ret;
    }


    xqc_encrypt_level_t encrypt_level = xqc_packet_type_to_enc_level(packet_in->pi_pkt.pkt_type);
    if (conn->crypto_stream[encrypt_level] == NULL) {
        conn->crypto_stream[encrypt_level] = xqc_create_crypto_stream(conn, encrypt_level, NULL);
        if (conn->crypto_stream[encrypt_level] == NULL) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_create_crypto_stream error|");
            xqc_destroy_stream_frame(stream_frame);
            return -XQC_EMALLOC;
        }
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|level:%d|", encrypt_level);

    xqc_stream_t *stream = conn->crypto_stream[encrypt_level];
    xqc_encrypt_level_t current_level = xqc_tls_get_read_level(conn->tls);

    /*
     * RFC 9001 Section 4.1.3: data received at a previously installed
     * encryption level cannot extend that level's CRYPTO flow.
     */
    ret = xqc_check_crypto_frame_level(conn, stream, stream_frame,
                                       current_level);
    if (ret != XQC_OK) {
        xqc_destroy_stream_frame(stream_frame);
        return ret;
    }

    ret = xqc_insert_crypto_frame(conn, stream, stream_frame);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_insert_crypto_frame error|");
        xqc_destroy_stream_frame(stream_frame);
        return ret;
    }

    stream->stream_max_recv_offset =
        xqc_max(stream->stream_max_recv_offset,
                stream_frame->data_offset + stream_frame->data_length);

    ret = xqc_read_crypto_stream(stream);
    if (ret < 0) {
        return ret;
    }
    xqc_stream_ready_to_read(stream);


    if (conn->conn_type == XQC_CONN_TYPE_SERVER
        && encrypt_level == XQC_ENC_LEV_INIT && conn->crypto_stream[XQC_ENC_LEV_HSK] == NULL)
    {
        conn->crypto_stream[XQC_ENC_LEV_HSK] = xqc_create_crypto_stream(conn, XQC_ENC_LEV_HSK, NULL);
        xqc_log(conn->log, XQC_LOG_DEBUG, "|server create hsk stream|");
    }

    if (conn->conn_type == XQC_CONN_TYPE_SERVER
        && encrypt_level == XQC_ENC_LEV_HSK && conn->crypto_stream[XQC_ENC_LEV_1RTT] == NULL)
    {
        conn->crypto_stream[XQC_ENC_LEV_1RTT] = xqc_create_crypto_stream(conn, XQC_ENC_LEV_1RTT, NULL);
        xqc_log(conn->log, XQC_LOG_DEBUG, "|server create 1RTT stream|");
    }

    return XQC_OK;
}

static xqc_int_t
xqc_process_ack_info(xqc_connection_t *conn, xqc_packet_in_t *packet_in,
                     xqc_ack_info_t *ack, xqc_bool_t mp)
{
    if (packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) {
        return XQC_OK;
    }

    xqc_path_ctx_t *path = conn->conn_initial_path;
    if (mp) {
        if (ack->path_id > conn->local_max_path_id) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|path_id exceeds limit|path_id:%ui|limit:%ui|",
                    ack->path_id, conn->local_max_path_id);
            XQC_CONN_ERR(conn, TRA_MP_PROTOCOL_VIOLATION);
            return -XQC_EILLEGAL_FRAME;
        }
        path = xqc_conn_find_path_by_path_id(conn, ack->path_id);
        if (!path) {
            xqc_log(conn->log, XQC_LOG_INFO, "|ignore unknown path|path:%ui|",
                    ack->path_id);
            return XQC_OK;
        }
        if (path->path_id != packet_in->pi_path_id) {
            xqc_log(conn->log, XQC_LOG_DEBUG,
                    "|ACK_MP received on a different path|ack_path_id:%ui|"
                    "recv_path_id:%ui|",
                    path->path_id, packet_in->pi_path_id);
        }
    }

    xqc_log_event(conn->log, TRA_PACKETS_ACKED, ack, NULL);

    xqc_pn_ctl_t *pn_ctl = xqc_get_pn_ctl(conn, path);
    xqc_int_t     ret = xqc_send_ctl_on_ack_received(
        path->path_send_ctl, pn_ctl, conn->conn_send_queue, ack,
        packet_in->pkt_recv_time, packet_in->pi_path_id == path->path_id);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_send_ctl_on_ack_received error|");
    }
    return ret;
}

xqc_int_t
xqc_process_ack_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_ack_info_t ack;
    xqc_int_t      ret = xqc_parse_ack_frame(packet_in, conn, &ack);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_ack_frame error|");
        return ret;
    }
    return xqc_process_ack_info(conn, packet_in, &ack, XQC_FALSE);
}

xqc_int_t
xqc_process_ack_ext_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in,
                          uint64_t type)
{
    xqc_ack_info_t           ack;
    xqc_ack_timestamp_info_t timestamps;
    xqc_int_t                ret;

    if (type == XQC_TRANS_FRAME_TYPE_ACK_EXT) {
        timestamps.report_num = 0;
        ret = xqc_parse_ack_ext_frame(packet_in, conn, &ack, &timestamps);

    } else {
        ret = xqc_parse_ack_timestamps(packet_in, conn, &ack, &timestamps);
    }
    if (ret != XQC_OK) {
        return ret;
    }

    xqc_bool_t mp = type == XQC_TRANS_FRAME_TYPE_PATH_ACK_TS
                    || type == XQC_TRANS_FRAME_TYPE_PATH_ACK_TS_ECN;
    return xqc_process_ack_info(conn, packet_in, &ack, mp);
}

xqc_int_t
xqc_process_ping_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;

    ret = xqc_parse_ping_frame(packet_in, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_ping_frame error|");
        return ret;
    }

    return XQC_OK;
}


xqc_int_t
xqc_process_new_conn_id_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    xqc_cid_t new_conn_cid;
    uint64_t retire_prior_to, curr_rpi;
    int64_t largest_rpi;

    xqc_cid_inner_t *inner_cid;
    xqc_list_head_t *pos, *next;
    xqc_cid_set_inner_t *inner_set;
    xqc_bool_t sr_token_inserted = XQC_FALSE;

    ret = xqc_parse_new_conn_id_frame(packet_in, &new_conn_cid, &retire_prior_to, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_new_conn_id_frame error|");
        return ret;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|new_conn_id|%s|sr_token:%s",
            xqc_scid_str(conn->engine, &new_conn_cid), 
            xqc_sr_token_str(conn->engine, new_conn_cid.sr_token));

    if (retire_prior_to > new_conn_cid.cid_seq_num) {
        /*
         * The Retire Prior To field MUST be less than or equal to the Sequence Number field.
         * Receiving a value greater than the Sequence Number MUST be treated as a connection
         * error of type FRAME_ENCODING_ERROR.
         */
        xqc_log(conn->log, XQC_LOG_ERROR, "|retire_prior_to:%ui greater than seq_num:%ui|",
                retire_prior_to, new_conn_cid.cid_seq_num);
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return -XQC_EPROTO;
    }

    largest_rpi = xqc_cid_set_get_largest_seq_or_rpt(&conn->dcid_set,
                                                     XQC_INITIAL_PATH_ID);
    if (largest_rpi < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|current retire_prior_to error:%i|",
                largest_rpi);
        XQC_CONN_ERR(conn, TRA_INTERNAL_ERROR);
        return -XQC_EPROTO;
    }
    curr_rpi = largest_rpi;

    if (new_conn_cid.cid_seq_num < curr_rpi) {
        /*
         * An endpoint that receives a NEW_CONNECTION_ID frame with a sequence number smaller
         * than the Retire Prior To field of a previously received NEW_CONNECTION_ID frame
         * MUST send a corresponding RETIRE_CONNECTION_ID frame that retires the newly received
         * connection ID, unless it has already done so for that sequence number.
         */
        xqc_log(conn->log, XQC_LOG_DEBUG, "|seq_num:%ui smaller than largest_retire_prior_to:%ui|",
                new_conn_cid.cid_seq_num, curr_rpi);

        ret = xqc_write_retire_conn_id_frame_to_packet(conn, new_conn_cid.cid_seq_num);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_retire_conn_id_frame_to_packet error|");
            return ret;
        }

        return XQC_OK;
    }

    if (retire_prior_to > curr_rpi) {
        /*
         * Upon receipt of an increased Retire Prior To field, the peer MUST stop using the
         * corresponding connection IDs and retire them with RETIRE_CONNECTION_ID frames before
         * adding the newly provided connection ID to the set of active connection IDs.
         */
        inner_set = xqc_get_path_cid_set(&conn->dcid_set, XQC_INITIAL_PATH_ID);
        xqc_list_for_each_safe(pos, next, &inner_set->cid_list) {
            inner_cid = xqc_list_entry(pos, xqc_cid_inner_t, list);
            uint64_t seq_num = inner_cid->cid.cid_seq_num;
            if ((inner_cid->state == XQC_CID_UNUSED || inner_cid->state == XQC_CID_USED)
                 && (seq_num >= curr_rpi && seq_num < retire_prior_to))
            {
                ret = xqc_write_retire_conn_id_frame_to_packet(conn, seq_num);
                if (ret != XQC_OK) {
                    xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_retire_conn_id_frame_to_packet error|");
                    return ret;
                }
            }
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|retire_prior_to|%ui|increase to|%ui|",
                curr_rpi, retire_prior_to);
        xqc_cid_set_set_largest_seq_or_rpt(&conn->dcid_set, XQC_INITIAL_PATH_ID, retire_prior_to);
    }

    /* store dcid & add unused_dcid_count */
    if (xqc_cid_in_cid_set(&conn->dcid_set, &new_conn_cid, XQC_INITIAL_PATH_ID) != NULL) {
        return XQC_OK;
    }

    /* insert into dcid-connection hash, for processing the deprecated stateless
       reset packet */
    ret = xqc_insert_conns_hash(conn->engine->conns_hash_dcid, conn, 
                                new_conn_cid.cid_buf, new_conn_cid.cid_len);
    if (ret < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|insert new_cid into conns_hash_dcid failed|");
        return ret;
    }

    /* insert into sr_token-connection hash, for processing stateless reset
       packet */
    if (xqc_find_conns_hash(conn->engine->conns_hash_sr_token, conn,
        new_conn_cid.sr_token,
        XQC_STATELESS_RESET_TOKENLEN) == NULL) 
    {
        ret = xqc_insert_conns_hash(conn->engine->conns_hash_sr_token, conn,
                                    new_conn_cid.sr_token,
                                    XQC_STATELESS_RESET_TOKENLEN);
        if (ret == XQC_OK) {
            sr_token_inserted = XQC_TRUE;
        }
    } else {
        xqc_log(conn->log, XQC_LOG_ERROR, "|sr_token conflict:%s", xqc_sr_token_str(conn->engine, new_conn_cid.sr_token));
        /* ignore this error, as it is not fatal. */
        ret = XQC_OK;
    }

    if (ret < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|insert new_cid into conns_hash_sr_token failed|");
        xqc_rollback_new_conn_id_hash_entries(conn, &new_conn_cid, XQC_FALSE);
        return ret;
    }

    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &new_conn_cid, 
                                 XQC_CID_UNUSED, 
                                 conn->local_settings.active_connection_id_limit, 
                                 XQC_INITIAL_PATH_ID);
    if (ret != XQC_OK) {
        xqc_rollback_new_conn_id_hash_entries(conn, &new_conn_cid, sr_token_inserted);
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_cid_set_insert_cid error|limit:%ui|unused:%i|used:%i|",
                conn->local_settings.active_connection_id_limit, 
                xqc_cid_set_get_unused_cnt(&conn->dcid_set, XQC_INITIAL_PATH_ID), 
                xqc_cid_set_get_used_cnt(&conn->dcid_set, XQC_INITIAL_PATH_ID));
        if (ret == -XQC_EACTIVE_CID_LIMIT) {
            XQC_CONN_ERR(conn, TRA_CONNECTION_ID_LIMIT_ERROR);
            return -XQC_EPROTO;
        }
        return ret;
    }


    return XQC_OK;
}

xqc_int_t
xqc_process_retire_conn_id_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    uint64_t seq_num = 0, largest_scid_seq_num = 0;
    int64_t largest_seq;

    ret = xqc_parse_retire_conn_id_frame(packet_in, &seq_num);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_retire_conn_id_frame error|");
        return ret;
    }
    
    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        return XQC_OK;
    }

    largest_seq = xqc_cid_set_get_largest_seq_or_rpt(&conn->scid_set,
                                                     XQC_INITIAL_PATH_ID);
    if (largest_seq < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|current largest_scid_seq_num error:%i|",
                largest_seq);
        XQC_CONN_ERR(conn, TRA_INTERNAL_ERROR);
        return -XQC_EPROTO;
    }
    largest_scid_seq_num = largest_seq;

    if (seq_num > largest_scid_seq_num) {
        /* 
         * Receipt of a RETIRE_CONNECTION_ID frame containing a sequence number
         * greater than any previously sent to the peer MUST be treated as a
         * connection error of type PROTOCOL_VIOLATION.
         */
        xqc_log(conn->log, XQC_LOG_ERROR, "|no match seq_num|seq:%ui|", seq_num);
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    xqc_cid_inner_t *inner_cid = xqc_get_inner_cid_by_seq(&conn->scid_set, seq_num, XQC_INITIAL_PATH_ID);
    if (inner_cid == NULL) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|can't find scid with seq_num:%ui|", seq_num);
        return XQC_OK;
    }

    if (inner_cid->state >= XQC_CID_RETIRED) {
        return XQC_OK;
    }

    if (XQC_OK == xqc_cid_is_equal(&inner_cid->cid, &packet_in->pi_pkt.pkt_dcid)) {
        /* 
         * The sequence number specified in a RETIRE_CONNECTION_ID frame MUST NOT refer to
         * the Destination Connection ID field of the packet in which the frame is contained.
         * The peer MAY treat this as a connection error of type PROTOCOL_VIOLATION.
         */
        xqc_log(conn->log, XQC_LOG_ERROR, "|seq_num refer to pkt_dcid|");
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    ret = xqc_conn_set_cid_retired_ts(conn, inner_cid);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_conn_set_cid_retired_ts error|");
        return ret;
    }

    /* update SCID */
    if (XQC_OK == xqc_cid_is_equal(&conn->scid_set.user_scid, &inner_cid->cid)) {
        ret = xqc_conn_update_user_scid(conn);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|conn don't have other used scid, can't retire user_scid|");
            return ret;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|switch scid to %ui|", conn->scid_set.user_scid.cid_seq_num);
    }

    return XQC_OK;
}


xqc_int_t
xqc_process_conn_close_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t err_code;

    /*
     * RFC 9000 Section 12.5: an application CONNECTION_CLOSE frame (0x1d)
     * MUST only appear in the application data packet number space.
     */
    if (packet_in->pos[0] == 0x1d
        && (packet_in->pi_pkt.pkt_type == XQC_PTYPE_INIT
            || packet_in->pi_pkt.pkt_type == XQC_PTYPE_HSK))
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|illegal application CONNECTION_CLOSE in %s packet, close "
                "with PROTOCOL_VIOLATION|",
                xqc_pkt_type_2_str(packet_in->pi_pkt.pkt_type));
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    ret = xqc_parse_conn_close_frame(packet_in, &err_code, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_conn_close_frame error|");
        return ret;
    }

    if (conn->conn_close_recv_time == 0) {
        conn->conn_close_recv_time = xqc_monotonic_timestamp();
    }

    if (err_code) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|with err:0x%xi|", err_code);
        XQC_CONN_CLOSE_MSG(conn, "remote error");
        if (conn->conn_err_type == XQC_CONN_ERR_TYPE_APPLICATION) {
            XQC_CONN_APP_ERR(conn, err_code);

        } else {
            XQC_CONN_ERR(conn, err_code);
        }
    } else {
        XQC_CONN_CLOSE_MSG(conn, "remote close");
    }

    if (conn->conn_state < XQC_CONN_STATE_CLOSING) {
        ret = xqc_conn_immediate_close(conn);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|xqc_conn_immediate_close error|");
        }
    }

    /*
     * RFC 9000 Section 10.2.2: the draining state lasts three times the
     * PTO, and ends when the closing state would have when it follows it.
     * A closing connection whose CONNECTION_CLOSE was not sent before its
     * closing timer expired has no timer left to end it.
     */
    if (!xqc_timer_is_set(&conn->conn_timer_manager, XQC_TIMER_CONN_DRAINING)) {
        xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_CONN_DRAINING,
                      xqc_monotonic_timestamp(),
                      3 * xqc_conn_get_max_pto(conn));
    }
    conn->conn_state = XQC_CONN_STATE_DRAINING;
    xqc_log_event(conn->log, CON_CONNECTION_STATE_UPDATED, conn);
    xqc_conn_closing(conn);

    return XQC_OK;
}

static xqc_int_t
xqc_stream_account_reset_final_size(xqc_connection_t *conn,
    xqc_stream_t *stream, uint64_t final_size)
{
    if (final_size < stream->stream_max_recv_offset
        || (stream->stream_data_in.stream_determined
            && final_size != stream->stream_data_in.stream_length)
        || (stream->stream_state_recv >= XQC_RECV_STREAM_ST_RESET_RECVD
            && final_size != stream->stream_max_recv_offset))
    {
        XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
        return -XQC_EPROTO;
    }

    uint64_t increase = final_size - stream->stream_max_recv_offset;
    if (final_size > stream->stream_flow_ctl.fc_max_stream_data_can_recv
        || conn->conn_flow_ctl.fc_data_recved
            > conn->conn_flow_ctl.fc_max_data_can_recv
        || increase > conn->conn_flow_ctl.fc_max_data_can_recv
            - conn->conn_flow_ctl.fc_data_recved)
    {
        XQC_CONN_ERR(conn, TRA_FLOW_CONTROL_ERROR);
        return -XQC_EPROTO;
    }

    conn->conn_flow_ctl.fc_data_recved += increase;
    stream->stream_max_recv_offset = final_size;
    return XQC_OK;
}

static xqc_int_t
xqc_process_reset_stream_fields(xqc_connection_t *conn,
    xqc_stream_t *stream, xqc_stream_id_t stream_id, uint64_t err_code,
    uint64_t final_size)
{
    /* reliable-stream-reset-09 Section 5.2 also covers ordinary duplicates. */
    if (stream->reset_at.recv_state == XQC_RESET_AT_RECV_NONE
        && stream->stream_state_recv >= XQC_RECV_STREAM_ST_RESET_RECVD)
    {
        if (err_code != stream->reset_at.recv_error) {
            XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
            return -XQC_EPROTO;
        }
        if (final_size != stream->stream_max_recv_offset) {
            XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
            return -XQC_EPROTO;
        }
        xqc_stream_closing(stream, err_code);
        return XQC_OK;
    }

    if (stream->reset_at.recv_state != XQC_RESET_AT_RECV_NONE) {
        if (err_code != stream->reset_at.recv_error) {
            XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
            return -XQC_EPROTO;
        }
    }

    xqc_int_t ret = xqc_stream_account_reset_final_size(conn, stream,
                                                        final_size);
    if (ret != XQC_OK) {
        return ret;
    }

    if (!xqc_stream_is_recv_only(conn->conn_type, stream_id)
        && stream->reset_at.send_state != XQC_RESET_AT_SENT
        && stream->stream_state_send < XQC_SEND_STREAM_ST_DATA_RECVD)
    {
        ret = xqc_stream_do_reset(stream, err_code);
        if (ret == -XQC_EAGAIN) {
            /* Like STOP_SENDING, implicit reset cannot require more data. */
            stream->reset_at.send_size = 0;
            ret = xqc_stream_do_reset(stream, err_code);
        }
        if (ret != XQC_OK) {
            return ret;
        }
    }

    /* RFC 9000 Section 3.2: Data Read is terminal for the receive side. */
    if (stream->stream_state_recv == XQC_RECV_STREAM_ST_DATA_READ) {
        return XQC_OK;
    }

    if (stream->reset_at.recv_state != XQC_RESET_AT_RECV_NONE) {
        stream->reset_at.recv_size = 0;
        stream->reset_at.recv_error = err_code;
        stream->reset_at.recv_state = XQC_RESET_AT_ORDINARY;
        stream->stream_data_in.stream_length = final_size;
        stream->stream_data_in.stream_determined = XQC_TRUE;
    }

    /* RFC 9000 Section 2.4: local send resets can overwrite stream_err. */
    stream->reset_at.recv_error = err_code;
    XQC_STREAM_CLOSE_MSG(stream, "remote reset");
    xqc_log(conn->log, XQC_LOG_DEBUG,
            "|stream_id:%ui|stream_state_recv:%d|stream_state_send:%d|",
            stream->stream_id, stream->stream_state_recv,
            stream->stream_state_send);

    xqc_stream_complete_recv_reset(stream, err_code, final_size, XQC_FALSE);
    return XQC_OK;
}

/*
 * draft-ietf-quic-reliable-stream-reset-09 Section 5.2: an ordinary reset
 * can lower the reliable boundary to zero.
 */
xqc_int_t
xqc_process_reset_stream_with_reset_at(xqc_connection_t *conn,
    xqc_packet_in_t *packet_in)
{
    xqc_stream_id_t id;
    uint64_t error, final_size;
    xqc_int_t ret = xqc_parse_reset_stream_frame(packet_in, &id, &error,
                                                &final_size, conn);
    if (ret != XQC_OK) {
        return ret;
    }

    xqc_stream_t *stream = xqc_find_stream_by_id(id, conn->streams_hash);
    if (stream == NULL) {
        xqc_bool_t local = (id & 1) == (conn->conn_type == XQC_CONN_TYPE_SERVER);
        if (local) {
            return XQC_OK;
        }
        stream = xqc_passive_create_stream(conn, id, NULL);
        if (stream == NULL) {
            return XQC_OK;
        }
    }

    return xqc_process_reset_stream_fields(conn, stream, id, error,
                                           final_size);
}

xqc_int_t
xqc_process_reset_stream_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t err_code;
    xqc_stream_id_t stream_id;
    uint64_t final_size;
    xqc_stream_t *stream;

    ret = xqc_parse_reset_stream_frame(packet_in, &stream_id, &err_code, &final_size, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_reset_stream_frame error|");
        return ret;
    }
    xqc_stream_type_t stream_type = xqc_get_stream_type(stream_id);

    stream = xqc_find_stream_by_id(stream_id, conn->streams_hash);
    if (!stream) {
        if ((conn->conn_type == XQC_CONN_TYPE_SERVER && (stream_type == XQC_CLI_BID || stream_type == XQC_CLI_UNI))
            || (conn->conn_type == XQC_CONN_TYPE_CLIENT && (stream_type == XQC_SVR_BID || stream_type == XQC_SVR_UNI)))
        {
            stream = xqc_passive_create_stream(conn, stream_id, NULL);
            if (!stream) {
                return XQC_OK;
            }

        } else {
            xqc_log(conn->log, XQC_LOG_WARN, "|cannot find stream|stream_id:%ui|", stream_id);
            /* Packet retransmitted after stream is closed */
            return XQC_OK;
        }
    }

    /*
     * RFC 9000 Section 4.5: the final size cannot be smaller than the
     * largest offset of stream data already received.
     */
    if (stream->stream_state_recv < XQC_RECV_STREAM_ST_RESET_RECVD
        && final_size < stream->stream_max_recv_offset)
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|RESET_STREAM final size too small|stream_id:%ui|"
                "final_size:%ui|max_recv_offset:%ui|",
                stream_id, final_size, stream->stream_max_recv_offset);
        XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
        return -XQC_EPROTO;
    }

    if (stream->stream_state_recv < XQC_RECV_STREAM_ST_RESET_RECVD) {
        /* RFC 9000 Section 4.5: a final size cannot change once known */
        if (stream->stream_data_in.stream_determined
            && final_size != stream->stream_data_in.stream_length)
        {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|RESET_STREAM final size changed|stream_id:%ui|"
                    "final_size:%ui|stream_length:%ui|",
                    stream_id, final_size,
                    stream->stream_data_in.stream_length);
            XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
            return -XQC_EPROTO;
        }

        /*
         * RFC 9000 Sections 4.1 and 4.5: the final size consumes the flow
         * control credit of the stream and of the connection.
         */
        uint64_t increase = final_size - stream->stream_max_recv_offset;
        if (final_size > stream->stream_flow_ctl.fc_max_stream_data_can_recv
            || conn->conn_flow_ctl.fc_data_recved
                   > conn->conn_flow_ctl.fc_max_data_can_recv
            || increase > conn->conn_flow_ctl.fc_max_data_can_recv
                              - conn->conn_flow_ctl.fc_data_recved)
        {
            xqc_log(
                conn->log, XQC_LOG_ERROR,
                "|RESET_STREAM final size exceeds flow control|stream_id:%ui|"
                "final_size:%ui|max_stream_data:%ui|",
                stream_id, final_size,
                stream->stream_flow_ctl.fc_max_stream_data_can_recv);
            XQC_CONN_ERR(conn, TRA_FLOW_CONTROL_ERROR);
            return -XQC_EPROTO;
        }
    }

    stream->stream_err = err_code;

    XQC_STREAM_CLOSE_MSG(stream, "remote reset");

    xqc_log(conn->log, XQC_LOG_DEBUG, "|stream_id:%ui|stream_state_recv:%d|stream_state_send:%d|",
            stream->stream_id, stream->stream_state_recv, stream->stream_state_send);

    /*
     * Finish both directions of the local reset handling before notifying
     * the upper layer. xqc_stream_closing() runs application callbacks that
     * may send, close the stream, or otherwise re-enter the engine; a nested
     * engine pass can reap this stream through the STREAM_CLOSE timer, so
     * every access to `stream` must happen before that callback.
     */
    /* -09 Section 5.2: a peer reset cannot replace our committed reset. */
    if (!xqc_stream_is_recv_only(conn->conn_type, stream_id)
        && stream->reset_at.send_state != XQC_RESET_AT_SENT
        && stream->stream_state_send < XQC_SEND_STREAM_ST_DATA_RECVD)
    {
        xqc_send_queue_drop_stream_frame_packets(conn, stream_id);
        xqc_write_reset_stream_to_packet(conn, stream, err_code, stream->stream_send_offset);

        /* RFC 9000 Section 19.4: after sending a RESET_STREAM, an endpoint
         * ceases transmission and retransmission of STREAM frames. */
        if (stream->stream_state_send >= XQC_SEND_STREAM_ST_RESET_SENT) {
            xqc_stream_shutdown_write(stream);
        }
    }

    /* RFC 9000 Section 3.2: Data Read is terminal for the receive side. */
    if (stream->stream_state_recv == XQC_RECV_STREAM_ST_DATA_READ) {
        return XQC_OK;
    }

    if (stream->stream_state_recv < XQC_RECV_STREAM_ST_RESET_RECVD) {
        xqc_stream_recv_state_update(stream, XQC_RECV_STREAM_ST_RESET_RECVD);
        if (stream->stream_stats.peer_reset_time == 0) {
            stream->stream_stats.peer_reset_time = xqc_monotonic_timestamp(); 
        }
        conn->conn_flow_ctl.fc_data_recved += (int64_t)final_size - (int64_t)stream->stream_max_recv_offset;
        conn->conn_flow_ctl.fc_data_read += (int64_t)final_size - (int64_t)stream->stream_data_in.next_read_offset;
        xqc_destroy_frame_list(&stream->stream_data_in.frames_tailq);
        xqc_release_buffered_frames_budget(conn, stream);
        xqc_stream_ready_to_read(stream);
    }

    /*
     * MUST stay the last statement that uses `stream`: the notified
     * application may destroy this stream before the callback returns.
     */
    xqc_stream_closing(stream, err_code);

    return XQC_OK;
}

xqc_int_t
xqc_process_stop_sending_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t err_code;
    xqc_stream_id_t stream_id;
    xqc_stream_t *stream;

    ret = xqc_parse_stop_sending_frame(packet_in, &stream_id, &err_code, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_stop_sending_frame error|");
        return ret;
    }

    xqc_stream_type_t stream_type = xqc_get_stream_type(stream_id);

    stream = xqc_find_stream_by_id(stream_id, conn->streams_hash);
    if (!stream) {
        if ((conn->conn_type == XQC_CONN_TYPE_SERVER && (stream_type == XQC_CLI_BID || stream_type == XQC_CLI_UNI))
            || (conn->conn_type == XQC_CONN_TYPE_CLIENT && (stream_type == XQC_SVR_BID || stream_type == XQC_SVR_UNI)))
        {
            stream = xqc_passive_create_stream(conn, stream_id, NULL);
            if (!stream) {
                return XQC_OK;
            }

        } else {
            xqc_log(conn->log, XQC_LOG_WARN, "|cannot find stream|stream_id:%ui|", stream_id);
            /* Packet retransmitted after stream is closed */
            return XQC_OK;
        }
    }

#ifdef XQC_ENABLE_WEBTRANSPORT
    if (stream->stop_sending_prepare) {
        ret = stream->stop_sending_prepare(stream, err_code);
        if (ret != XQC_OK) {
            return ret == -XQC_EAGAIN ? XQC_OK : ret;
        }
    }
#endif

    /*
     * An endpoint that receives a STOP_SENDING frame
     * MUST send a RESET_STREAM frame if the stream is in the Ready or Send
     * state.
     */
    if (stream->reset_at.send_state != XQC_RESET_AT_SENT
        && stream->stream_state_send < XQC_SEND_STREAM_ST_RESET_SENT)
    {
        ret = xqc_stream_do_reset(stream, err_code);
        if (ret == -XQC_EAGAIN) {
            stream->reset_at.send_size = 0;
            ret = xqc_stream_do_reset(stream, err_code);
        }
        if (ret != XQC_OK) {
            return ret;
        }
    }

    if (stream->stream_if->stream_stop_sending_notify) {
        stream->stream_if->stream_stop_sending_notify(stream, err_code,
                                                      stream->user_data);
    }
    return XQC_OK;
}


xqc_int_t
xqc_process_data_blocked_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t data_limit, new_limit;

    ret = xqc_parse_data_blocked_frame(packet_in, &data_limit, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_data_blocked_frame error|");
        return ret;
    }

    if (conn->conn_flow_ctl.fc_data_read + conn->conn_flow_ctl.fc_recv_windows_size <= data_limit) {
        xqc_log(conn->log, XQC_LOG_INFO, "|cannot increase data_limit now|fc_max_data_can_recv:%ui|data_limit:%ui|fc_data_read:%ui|",
                conn->conn_flow_ctl.fc_max_data_can_recv, data_limit, conn->conn_flow_ctl.fc_data_read);
        return XQC_OK;
    }

    new_limit = xqc_clamp_to_max_flow_ctl(conn->conn_flow_ctl.fc_data_read + conn->conn_flow_ctl.fc_recv_windows_size);

    if (new_limit > conn->conn_flow_ctl.fc_max_data_can_recv) {
        conn->conn_flow_ctl.fc_max_data_can_recv = new_limit;
        ret = xqc_write_max_data_to_packet(conn, conn->conn_flow_ctl.fc_max_data_can_recv);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_max_data_to_packet error|");
            return ret;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|data_limit:%ui|new_limit:%ui|",
                data_limit, conn->conn_flow_ctl.fc_max_data_can_recv);
    }
    
    return XQC_OK;
}

xqc_int_t
xqc_process_stream_data_blocked_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t stream_data_limit, new_limit;
    xqc_stream_id_t stream_id;
    xqc_stream_t *stream;

    ret = xqc_parse_stream_data_blocked_frame(packet_in, &stream_id, &stream_data_limit, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_stream_data_blocked_frame error|");
        return ret;
    }

    xqc_stream_type_t stream_type = xqc_get_stream_type(stream_id);

    stream = xqc_find_stream_by_id(stream_id, conn->streams_hash);
    if (!stream) {
        if ((conn->conn_type == XQC_CONN_TYPE_SERVER && (stream_type == XQC_CLI_BID || stream_type == XQC_CLI_UNI))
            || (conn->conn_type == XQC_CONN_TYPE_CLIENT && (stream_type == XQC_SVR_BID || stream_type == XQC_SVR_UNI)))
        {
            stream = xqc_passive_create_stream(conn, stream_id, NULL);
            if (!stream) {
                return XQC_OK;
            }

        } else {
            xqc_log(conn->log, XQC_LOG_WARN, "|cannot find stream|stream_id:%ui|", stream_id);
            /* Packet retransmitted after stream is closed */
            return XQC_OK;
        }
    }

    if (stream->stream_data_in.next_read_offset + stream->stream_flow_ctl.fc_stream_recv_window_size <= stream_data_limit) {
        xqc_log(conn->log, XQC_LOG_INFO, "|cannot increase data_limit now|fc_max_stream_data_can_recv:%ui|stream_data_limit:%ui|next_read_offset:%ui|stream_max_recv_offset:%ui|",
                stream->stream_flow_ctl.fc_max_stream_data_can_recv, stream_data_limit, stream->stream_data_in.next_read_offset, stream->stream_max_recv_offset);
        return XQC_OK;
    }

    new_limit = xqc_clamp_to_max_flow_ctl(stream->stream_data_in.next_read_offset + stream->stream_flow_ctl.fc_stream_recv_window_size);

    if (new_limit > stream->stream_flow_ctl.fc_max_stream_data_can_recv) {
        stream->stream_flow_ctl.fc_max_stream_data_can_recv = new_limit;

        ret = xqc_write_max_stream_data_to_packet(conn, stream_id, stream->stream_flow_ctl.fc_max_stream_data_can_recv, XQC_PTYPE_SHORT_HEADER);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_max_stream_data_to_packet error|");
            return ret;
        }
    
        xqc_log(conn->log, XQC_LOG_DEBUG, "|stream_data_limit:%ui|new_limit:%ui|",
                stream_data_limit, stream->stream_flow_ctl.fc_max_stream_data_can_recv);
    }
    
    return XQC_OK;
}

xqc_int_t
xqc_process_streams_blocked_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t stream_limit;
    int bidirectional;

    ret = xqc_parse_streams_blocked_frame(packet_in, &stream_limit, &bidirectional, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_streams_blocked_frame error|");
        return ret;
    }

    uint64_t new_max_streams;
    if (bidirectional) {
        /* there is no need to increase MAX_STREAMS */
        if (stream_limit <= conn->conn_flow_ctl.fc_max_streams_bidi_can_recv
            && conn->conn_flow_ctl.fc_max_streams_bidi_can_recv == conn->conn_flow_ctl.fc_max_streams_bidi_recv_wind)
        {
            return XQC_OK;
        }
        if (stream_limit > conn->conn_flow_ctl.fc_max_streams_bidi_can_recv) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|xqc_process_streams_blocked_frame stream_limit invalid|stream_limit:%ui|",
                    stream_limit);
            return -XQC_EIGNORE_PKT;
        }

        new_max_streams = conn->conn_flow_ctl.fc_max_streams_bidi_recv_wind;
        conn->conn_flow_ctl.fc_max_streams_bidi_can_recv = new_max_streams;

    } else {
        /* there is no need to increase MAX_STREAMS */
        if (stream_limit <= conn->conn_flow_ctl.fc_max_streams_uni_can_recv
            && conn->conn_flow_ctl.fc_max_streams_uni_can_recv == conn->conn_flow_ctl.fc_max_streams_uni_recv_wind)
        {
            return XQC_OK;
        }

        if (stream_limit > conn->conn_flow_ctl.fc_max_streams_uni_can_recv) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|xqc_process_streams_blocked_frame stream_limit invalid|stream_limit:%ui|",
                    stream_limit);
            return -XQC_EIGNORE_PKT;
        }

        new_max_streams = conn->conn_flow_ctl.fc_max_streams_uni_recv_wind;
        conn->conn_flow_ctl.fc_max_streams_uni_can_recv = new_max_streams;
    }

    if (stream_limit < XQC_MAX_STREAMS && (new_max_streams > XQC_MAX_STREAMS)) {
        new_max_streams = XQC_MAX_STREAMS;
    }

    ret = xqc_write_max_streams_to_packet(conn, new_max_streams, bidirectional);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_write_max_streams_to_packet error|");
        return ret;
    }

    return XQC_OK;
}

xqc_int_t
xqc_process_max_data_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    uint64_t max_data;

    ret = xqc_parse_max_data_frame(packet_in, &max_data, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_max_data_frame error|");
        return ret;
    }

    if (max_data > conn->conn_flow_ctl.fc_max_data_can_send) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|max_data:%ui|max_data_old:%ui|",
                max_data, conn->conn_flow_ctl.fc_max_data_can_send);
        conn->conn_flow_ctl.fc_max_data_can_send = max_data;
        conn->conn_flag &= ~XQC_CONN_FLAG_DATA_BLOCKED;

    } else {
        xqc_log(conn->log, XQC_LOG_INFO, "|max_data too small|max_data:%ui|max_data_old:%ui|",
                max_data, conn->conn_flow_ctl.fc_max_data_can_send);
    }

    return XQC_OK;
}

xqc_int_t
xqc_process_max_stream_data_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    uint64_t max_stream_data;
    xqc_stream_id_t stream_id;
    xqc_stream_t *stream;

    ret = xqc_parse_max_stream_data_frame(packet_in, &stream_id, &max_stream_data, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_max_stream_data_frame error|");
        return ret;
    }

    xqc_stream_type_t stream_type = xqc_get_stream_type(stream_id);

    stream = xqc_find_stream_by_id(stream_id, conn->streams_hash);
    if (!stream) {
        if ((conn->conn_type == XQC_CONN_TYPE_SERVER && (stream_type == XQC_CLI_BID || stream_type == XQC_CLI_UNI))
            || (conn->conn_type == XQC_CONN_TYPE_CLIENT && (stream_type == XQC_SVR_BID || stream_type == XQC_SVR_UNI)))
        {
            stream = xqc_passive_create_stream(conn, stream_id, NULL);
            if (!stream) {
                return XQC_OK;
            }

        } else {
            xqc_log(conn->log, XQC_LOG_WARN, "|cannot find stream|stream_id:%ui|", stream_id);
            /* Packet retransmitted after stream is closed */
            return XQC_OK;
        }
    }

    if (max_stream_data > stream->stream_flow_ctl.fc_max_stream_data_can_send) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|max_stream_data=%ui|max_stream_data_old=%ui|",
                max_stream_data, stream->stream_flow_ctl.fc_max_stream_data_can_send);
        stream->stream_flow_ctl.fc_max_stream_data_can_send = max_stream_data;
        stream->stream_flag &= ~XQC_STREAM_FLAG_DATA_BLOCKED;

    } else {
        xqc_log(conn->log, XQC_LOG_INFO, "|max_stream_data too small|max_stream_data=%ui|max_stream_data_old=%ui|",
                max_stream_data, stream->stream_flow_ctl.fc_max_stream_data_can_send);
    }
    return XQC_OK;
}

xqc_int_t
xqc_process_max_streams_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    uint64_t max_streams;
    int bidirectional;

    ret = xqc_parse_max_streams_frame(packet_in, &max_streams, &bidirectional, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_max_streams_frame error|");
        return ret;
    }

    if (max_streams > XQC_MAX_STREAMS) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_process_max_streams_frame error|receive max_streams:%ui|", max_streams);
        return -XQC_EPROTO;
    }

    if (bidirectional) {
        if (max_streams > conn->conn_flow_ctl.fc_max_streams_bidi_can_send) {
            conn->conn_flow_ctl.fc_max_streams_bidi_can_send = max_streams;
            conn->conn_flow_ctl.fc_bidi_streams_blocked
                = XQC_STREAMS_BLOCKED_NONE;
            if (conn->cur_stream_id_bidi_local < max_streams) {
                conn->stream_credit_notify_mask
                    |= XQC_STREAM_CREDIT_NOTIFY_BIDI;
            }
        }

    } else {
        if (max_streams > conn->conn_flow_ctl.fc_max_streams_uni_can_send) {
            conn->conn_flow_ctl.fc_max_streams_uni_can_send = max_streams;
            conn->conn_flow_ctl.fc_uni_streams_blocked
                = XQC_STREAMS_BLOCKED_NONE;
            if (conn->cur_stream_id_uni_local < max_streams) {
                conn->stream_credit_notify_mask |= XQC_STREAM_CREDIT_NOTIFY_UNI;
            }
        }
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|fc_max_streams_bidi_can_send:%ui|fc_max_streams_uni_can_send:%ui|bidirectional:%d|max_streams:%ui|",
            conn->conn_flow_ctl.fc_max_streams_bidi_can_send, conn->conn_flow_ctl.fc_max_streams_uni_can_send, bidirectional, max_streams);
    return XQC_OK;
}

xqc_int_t
xqc_process_new_token_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;
    if (XQC_CONN_TYPE_SERVER == conn->conn_type) {
        return -XQC_EPROTO;
    }

    conn->conn_token_len = XQC_MAX_TOKEN_LEN;
    ret = xqc_parse_new_token_frame(packet_in, conn->conn_token, &conn->conn_token_len, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_new_token_frame error|");
        return ret;
    }

    if (conn->transport_cbs.save_token) {
        conn->transport_cbs.save_token(conn->conn_token, conn->conn_token_len,
                                       xqc_conn_get_user_data(conn));
    }

    return XQC_OK;
}

xqc_int_t
xqc_process_datagram_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    /* RFC 9221 Section 5 permits DATAGRAM only with 0-RTT or 1-RTT keys. */
    if (packet_in->pi_pkt.pkt_type != XQC_PTYPE_0RTT
        && packet_in->pi_pkt.pkt_type != XQC_PTYPE_SHORT_HEADER)
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|illegal DATAGRAM frame in %s packet, close with "
                "PROTOCOL_VIOLATION|",
                xqc_pkt_type_2_str(packet_in->pi_pkt.pkt_type));
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    /* does not support datagram */
    if (conn->local_settings.max_datagram_frame_size == 0) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|the endpoint does not support datagram but receives a DATAGRAM frame|");
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    unsigned char *data_buffer = NULL;
    size_t data_len = 0;

    xqc_int_t ret = xqc_parse_datagram_frame(packet_in, conn, &data_buffer, &data_len);
    if (ret == -XQC_EPROTO) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|the endpoint receives a DATAGRAM frame larger than max_datagram_frame_size|"
                "max_datagram_frame_size:%ui|frame_size:%uz|",
                conn->local_settings.max_datagram_frame_size,
                data_len + XQC_DATAGRAM_HEADER_BYTES);
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return ret;
    }
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_datagram_frame error|");
        return ret;
    }

    /* @TODO: datagram read callback */
    if (data_len > 0) {
        if (conn->app_proto_cbs.dgram_cbs.datagram_read_notify
            && (conn->conn_flag & XQC_CONN_FLAG_UPPER_CONN_EXIST))
        {
            conn->app_proto_cbs.dgram_cbs.datagram_read_notify(conn, conn->dgram_data, data_buffer, data_len, xqc_monotonic_timestamp() - packet_in->pkt_recv_time);
            xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_datagram_read|data_len:%z|", data_len);
        }
    }

    return ret;
}



xqc_int_t
xqc_process_handshake_done_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    if (XQC_CONN_TYPE_SERVER == conn->conn_type) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_process_handshake_done_frame error, server recv HANDSHAKE_DONE|");
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    xqc_int_t ret = xqc_parse_handshake_done_frame(packet_in, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_process_handshake_done_frame error|");
        return ret;
    }

    conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_DONE_RECVD;

    return ret;
}


xqc_int_t
xqc_process_path_challenge_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    unsigned char path_challenge_data[XQC_PATH_CHALLENGE_DATA_LEN];

    ret = xqc_parse_path_challenge_frame(packet_in, path_challenge_data);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_path_challenge_frame error|");
        return ret;
    }

    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        return XQC_OK;
    }

    xqc_path_ctx_t *path = NULL;
    if (conn->enable_multipath) {
        path = xqc_conn_find_path_by_path_id(conn, packet_in->pi_path_id);

    } else {
        path = conn->conn_initial_path;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|path_id=%ui|", packet_in->pi_path_id);
    
    if (path == NULL) {
        if (conn->conn_type == XQC_CONN_TYPE_SERVER) {
            /* try to create new path */
            path = xqc_conn_create_path_inner(conn, &packet_in->pi_pkt.pkt_dcid, NULL, XQC_APP_PATH_STATUS_AVAILABLE, packet_in->pi_path_id);
            if (path == NULL) {
                xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_conn_create_path_inner err|%ui|", packet_in->pi_path_id);
                return -XQC_EMP_CREATE_PATH;
            }
            conn->validating_path_id = path->path_id;
            conn->conn_flag |= XQC_CONN_FLAG_RECV_NEW_PATH;

        } else {
            xqc_log(conn->log, XQC_LOG_ERROR, 
                    "|no path to challenge|dcid:%s|path_id:%ui|", 
                    xqc_dcid_str(conn->engine, &packet_in->pi_pkt.pkt_dcid),
                    packet_in->pi_path_id);
            return XQC_OK;
        }
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, 
            "|path:%ui|state:%d|RECV path_challenge_data:%*s|cid:%s|",
            path->path_id, path->path_state, (size_t)XQC_PATH_CHALLENGE_DATA_LEN,
            path_challenge_data, xqc_dcid_str(conn->engine, &packet_in->pi_pkt.pkt_dcid));

    ret = xqc_write_path_response_frame_to_packet(conn, path, path_challenge_data);
    if (ret == -XQC_ELIMIT) {
        /*
         * The per-connection send queue budget is exhausted and this response
         * was already dropped and logged by the sender. Keep the parser cursor
         * where it is (past this PATH_CHALLENGE) so the remaining frames of
         * this packet are still processed: a packet MUST NOT be acknowledged
         * until all of its frames have been processed or accounted for
         * (RFC 9000 Section 13.1), and the datagram stays ack-eliciting
         * because of this PATH_CHALLENGE. The dropped response is recovered
         * by the peer's path validation timer (RFC 9000 Section 8.2.4).
         * The sender logs the drop at warn level; this consumer site logs it
         * at error level so the drop is visible on the parsing path too.
         */
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|path response dropped on budget exhaustion, keep parsing|"
                "path:%ui|",
                path->path_id);
        return XQC_OK;
    }

    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_path_response_frame_to_packet error|%d|", ret);
        return ret;
    }

    return XQC_OK;
}


xqc_int_t
xqc_process_path_response_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    unsigned char path_response_data[XQC_PATH_CHALLENGE_DATA_LEN];

    ret = xqc_parse_path_response_frame(packet_in, path_response_data);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_path_response_frame error|");
        return ret;
    }

    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        return XQC_OK;
    }

    if (conn->conn_type == XQC_CONN_TYPE_SERVER) {
        xqc_path_ctx_t *rebinding_path =
            xqc_path_rebinding_find_by_challenge(conn, path_response_data);
        if (rebinding_path != NULL) {
            /* RFC 9000 Section 8.2.2 permits the response on another path. */
            return xqc_path_rebinding_on_response(conn, rebinding_path,
                                                  path_response_data,
                                                  packet_in->pkt_recv_time);
        }
    }

    xqc_path_ctx_t *path = NULL;
    if (conn->enable_multipath) {
        path = xqc_conn_find_path_by_path_id(conn, packet_in->pi_path_id);
        if (path == NULL) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|ignore path response|pkt_dcid:%s|path_id:%ui|",
                    xqc_scid_str(conn->engine, &packet_in->pi_pkt.pkt_dcid),
                    packet_in->pi_path_id);
            return XQC_OK;
        }

    } else {
        path = conn->conn_initial_path;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|path:%ui|state:%d|RECV path_response_data:%*s|",
            path->path_id, path->path_state, XQC_PATH_CHALLENGE_DATA_LEN, path_response_data);

    /*
     * If the content of a PATH_RESPONSE frame does not match the content of
     * a PATH_CHALLENGE frame previously sent by the endpoint, the endpoint
     * MAY generate a connection error of type PROTOCOL_VIOLATION.
     */
    if (memcmp(path->path_challenge_data, path_response_data,
               (size_t)XQC_PATH_CHALLENGE_DATA_LEN) != 0)
    {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|path:%ui|ignore|no match path challenge data|", path->path_id);
        return XQC_OK;
    }

    xqc_path_validate(path);
    return XQC_OK;
}


xqc_int_t
xqc_process_ack_mp_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret;

    xqc_ack_info_t ack_info;
    uint64_t path_id = 0;
    ret = xqc_parse_ack_mp_frame(packet_in, conn, &path_id, &ack_info);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_ack_mp_frame error|");
        return ret;
    }

    return xqc_process_ack_info(conn, packet_in, &ack_info, XQC_TRUE);
}

xqc_int_t
xqc_process_path_abandon_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;

    uint64_t path_id = 0;
    uint64_t error_code;

    ret = xqc_parse_path_abandon_frame(packet_in, &path_id, &error_code);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_path_abandon_frame error|");
        return ret;
    }
    xqc_log_mp_frame(conn, NULL, packet_in, .type = XQC_FRAME_PATH_ABANDON,
                     .path_id = path_id, .error_code = error_code);

    xqc_log(conn->log, XQC_LOG_DEBUG, "|path abandon|path_id:%ui|", path_id);
    if (path_id > conn->local_max_path_id) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|path_id exceeds limit|path_id:%ui|limit:%ui|",
                path_id, conn->local_max_path_id);
        XQC_CONN_ERR(conn, TRA_MP_PROTOCOL_VIOLATION);
        return -XQC_EILLEGAL_FRAME;
    }

    //MPQUIC: path associated cid resources should be released and path id should be consumed anyway
    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        xqc_log(conn->log, XQC_LOG_WARN,
                "|no context for abandoned path|path_id:%ui|pi_path_id:%ui|",
                path_id, packet_in->pi_path_id);

        /*
         * draft-ietf-quic-multipath-10 Section 3.3: an abandoned path ID
         * MUST NOT be reused. A path ID above the peer's limit has no
         * connection ID sets yet, or only the one that keeps the peer's
         * connection IDs: add them, so that the path ID stays abandoned
         * when a MAX_PATH_ID allows it.
         */
        if (xqc_cid_set_add_path(&conn->dcid_set, path_id) != XQC_OK
            || xqc_cid_set_add_path(&conn->scid_set, path_id) != XQC_OK)
        {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|xqc_cid_set_add_path error|path:%ui|", path_id);
            return -XQC_EMALLOC;
        }

#ifdef XQC_ENABLE_EVENT_LOG
        /* draft-huitema-quic-qlog-multipath-00 Section 5.2, unused IDs. */
        xqc_cid_set_inner_t *set
            = xqc_get_path_cid_set(&conn->dcid_set, path_id);
        if (set && set->set_state != XQC_CID_SET_ABANDONED) {
            xqc_log_event(conn->log, CON_PATH_ABANDONED, path_id,
                          XQC_LOG_REMOTE_EVENT, error_code);
        }
#endif
        xqc_cid_set_update_state(&conn->dcid_set, path_id, XQC_CID_SET_ABANDONED);
        xqc_cid_set_update_state(&conn->scid_set, path_id, XQC_CID_SET_ABANDONED);
        return XQC_OK; /* ignore */
    }

    /* 
     * If a PATH_ABANDON frame is received for the only active path of a
     * QUIC connection, the receiving peer SHOULD send a CONNECTION_CLOSE
     * frame and enters the closing state.
     */
    if (conn->active_path_count < 2 && path->path_state == XQC_PATH_STATE_ACTIVE) {
        xqc_log(conn->log, XQC_LOG_WARN, "|abandon the only active path, close connection|");
        xqc_conn_immediate_close(conn);
        return XQC_OK;
    }

    if (path->path_state < XQC_PATH_STATE_CLOSING) {
        ret = xqc_path_abandon(path, XQC_LOG_REMOTE_EVENT, error_code);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_path_immediate_close error|ret:%d|", ret);
        }
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|path:%ui|state:%d|err_code:%ui|", path->path_id, path->path_state, error_code);

    return XQC_OK;
}

xqc_int_t 
xqc_process_path_status_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    uint64_t path_id = 0;
    uint64_t path_status_seq_num;
    uint64_t path_status;

    ret = xqc_parse_path_status_frame(packet_in, &path_id, &path_status_seq_num, &path_status);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_parse_path_status_frame error|");
        return ret;
    }
    xqc_log_mp_frame(conn, NULL, packet_in, .type = XQC_FRAME_PATH_STATUS,
                     .path_id = path_id, .sequence = path_status_seq_num,
                     .status = path_status);

    xqc_log(conn->log, XQC_LOG_DEBUG, "|path status:%ui|path_id:%ui|", path_status, path_id);

    if (path_id > conn->local_max_path_id) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|path_id exceeds limit|path_id:%ui|limit:%ui|",
                path_id, conn->local_max_path_id);
        XQC_CONN_ERR(conn, TRA_MP_PROTOCOL_VIOLATION);
        return -XQC_EILLEGAL_FRAME;
    }

    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, path_id);

    if (path == NULL) {
        xqc_log(conn->log, XQC_LOG_WARN,
                "|invalid path|path_id:%ui|pi_path_id:%ui|",
                path_id, packet_in->pi_path_id);
        return XQC_OK; /* ignore */
    }

    if (path_status_seq_num > path->app_path_status_recv_seq_num) {
        path->app_path_status_recv_seq_num = path_status_seq_num;
        xqc_log_event(conn->log, CON_PATH_STATUS_UPDATED, path,
                      XQC_LOG_REMOTE_EVENT, path_status, path_status_seq_num);
        path->next_app_path_state = path_status;

        if (path->path_state < XQC_PATH_STATE_ACTIVE) {
            path->path_flag |= XQC_PATH_FLAG_RECV_STATUS;

        } else {
            xqc_set_application_path_status(path, path->next_app_path_state, XQC_FALSE);
        }
    }

    return XQC_OK;
}


xqc_int_t
xqc_process_mp_new_conn_id_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    xqc_cid_t new_conn_cid;
    uint64_t retire_prior_to, curr_rpi;
    int64_t largest_rpi;

    xqc_cid_inner_t *inner_cid;
    xqc_list_head_t *pos, *next;
    xqc_cid_set_inner_t *inner_set;
    xqc_bool_t sr_token_inserted = XQC_FALSE;
    uint64_t path_id;

    ret = xqc_parse_mp_new_conn_id_frame(packet_in, &new_conn_cid, &retire_prior_to, &path_id, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_new_conn_id_frame error|");
        return ret;
    }
    xqc_log_mp_frame(conn, NULL, packet_in,
                     .type = XQC_FRAME_MP_NEW_CONNECTION_ID, .path_id = path_id,
                     .cid = &new_conn_cid, .retire_prior_to = retire_prior_to);

    if (path_id > conn->local_max_path_id) {
        xqc_log(conn->log, XQC_LOG_ERROR, 
                "|path_id exceeds limit|path_id:%ui|limit:%ui|",
                path_id, conn->local_max_path_id);
        XQC_CONN_ERR(conn, TRA_MP_PROTOCOL_VIOLATION);
        return -XQC_EILLEGAL_FRAME;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|new_conn_id|%s|sr_token:%s",
            xqc_scid_str(conn->engine, &new_conn_cid), 
            xqc_sr_token_str(conn->engine, new_conn_cid.sr_token));

    if (retire_prior_to > new_conn_cid.cid_seq_num) {
        /*
         * The Retire Prior To field MUST be less than or equal to the Sequence Number field.
         * Receiving a value greater than the Sequence Number MUST be treated as a connection
         * error of type FRAME_ENCODING_ERROR.
         */
        xqc_log(conn->log, XQC_LOG_ERROR, "|path:%ui|retire_prior_to:%ui greater than seq_num:%ui|",
                path_id, retire_prior_to, new_conn_cid.cid_seq_num);
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return -XQC_EPROTO;
    }

    /*
     * draft-ietf-quic-multipath-10 Section 3.5 only forbids the peer to issue
     * connection IDs for path IDs above our limit. Those above the peer's own
     * limit have no connection ID set yet, and can arrive before the
     * MAX_PATH_ID that raises it: keep them in a set of their own instead of
     * retiring them.
     */
    ret = xqc_cid_set_add_path(&conn->dcid_set, path_id);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_cid_set_add_path error|path:%ui|", path_id);
        return ret;
    }

    largest_rpi = xqc_cid_set_get_largest_seq_or_rpt(&conn->dcid_set, path_id);
    if (largest_rpi < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|current retire_prior_to error:%i|path:%ui|",
                largest_rpi, path_id);
        XQC_CONN_ERR(conn, TRA_INTERNAL_ERROR);
        return -XQC_EPROTO;
    }
    curr_rpi = largest_rpi;

    if (new_conn_cid.cid_seq_num < curr_rpi) {
        /*
         * An endpoint that receives a NEW_CONNECTION_ID frame with a sequence number smaller
         * than the Retire Prior To field of a previously received NEW_CONNECTION_ID frame
         * MUST send a corresponding RETIRE_CONNECTION_ID frame that retires the newly received
         * connection ID, unless it has already done so for that sequence number.
         */
        xqc_log(conn->log, XQC_LOG_DEBUG, "|seq_num:%ui smaller than largest_retire_prior_to:%ui|",
                new_conn_cid.cid_seq_num, curr_rpi);

        ret = xqc_write_mp_retire_conn_id_frame_to_packet(conn, new_conn_cid.cid_seq_num, path_id);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, 
                    "|path:%ui|xqc_write_mp_retire_conn_id_frame_to_packet error|", path_id);
            return ret;
        }

        return XQC_OK;
    }

    if (retire_prior_to > curr_rpi) {
        /*
         * Upon receipt of an increased Retire Prior To field, the peer MUST stop using the
         * corresponding connection IDs and retire them with RETIRE_CONNECTION_ID frames before
         * adding the newly provided connection ID to the set of active connection IDs.
         */
        inner_set = xqc_get_path_cid_set(&conn->dcid_set, path_id);
        xqc_list_for_each_safe(pos, next, &inner_set->cid_list) {
            inner_cid = xqc_list_entry(pos, xqc_cid_inner_t, list);
            uint64_t seq_num = inner_cid->cid.cid_seq_num;
            if ((inner_cid->state == XQC_CID_UNUSED || inner_cid->state == XQC_CID_USED)
                 && (seq_num >= curr_rpi && seq_num < retire_prior_to))
            {
                ret = xqc_write_mp_retire_conn_id_frame_to_packet(conn, seq_num, path_id);
                if (ret != XQC_OK) {
                    xqc_log(conn->log, XQC_LOG_ERROR, 
                            "|path_id:%ui|xqc_write_mp_retire_conn_id_frame_to_packet error|",
                            path_id);
                    return ret;
                }
            }
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|path:%ui|retire_prior_to|%ui|increase to|%ui|",
                path_id, curr_rpi, retire_prior_to);
        xqc_cid_set_set_largest_seq_or_rpt(&conn->dcid_set, path_id, retire_prior_to);
    }

    /* store dcid & add unused_dcid_count */
    if (xqc_cid_in_cid_set(&conn->dcid_set, &new_conn_cid, path_id) != NULL) {
        return XQC_OK;
    }

    /* insert into dcid-connection hash, for processing the deprecated stateless
       reset packet */
    ret = xqc_insert_conns_hash(conn->engine->conns_hash_dcid, conn, 
                                new_conn_cid.cid_buf, new_conn_cid.cid_len);
    if (ret < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|insert new_cid into conns_hash_dcid failed|");
        return ret;
    }

    /* insert into sr_token-connection hash, for processing stateless reset
       packet */
    if (xqc_find_conns_hash(conn->engine->conns_hash_sr_token, conn,
        new_conn_cid.sr_token,
        XQC_STATELESS_RESET_TOKENLEN) == NULL) 
    {
        ret = xqc_insert_conns_hash(conn->engine->conns_hash_sr_token, conn,
                                    new_conn_cid.sr_token,
                                    XQC_STATELESS_RESET_TOKENLEN);
        if (ret == XQC_OK) {
            sr_token_inserted = XQC_TRUE;
        }
    } else {
        xqc_log(conn->log, XQC_LOG_ERROR, "|sr_token conflict:%s", xqc_sr_token_str(conn->engine, new_conn_cid.sr_token));
        /* ignore this error, as it is not fatal. */
        ret = XQC_OK;
    }

    if (ret < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|insert new_cid into conns_hash_sr_token failed|");
        xqc_rollback_new_conn_id_hash_entries(conn, &new_conn_cid, XQC_FALSE);
        return ret;
    }

    ret = xqc_cid_set_insert_cid(&conn->dcid_set, &new_conn_cid, 
                                 XQC_CID_UNUSED, 
                                 conn->local_settings.active_connection_id_limit, 
                                 path_id);
    if (ret != XQC_OK) {
        xqc_rollback_new_conn_id_hash_entries(conn, &new_conn_cid, sr_token_inserted);
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_cid_set_insert_cid error|limit:%ui|unused:%i|used:%i|path:%ui|",
                conn->local_settings.active_connection_id_limit, 
                xqc_cid_set_get_unused_cnt(&conn->dcid_set, path_id), 
                xqc_cid_set_get_used_cnt(&conn->dcid_set, path_id),
                path_id);
        if (ret == -XQC_EACTIVE_CID_LIMIT) {
            XQC_CONN_ERR(conn, TRA_CONNECTION_ID_LIMIT_ERROR);
            return -XQC_EPROTO;
        }
        return ret;
    }

    return XQC_OK;
}

xqc_int_t
xqc_process_mp_retire_conn_id_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    uint64_t seq_num = 0, largest_scid_seq_num = 0, path_id;
    int64_t largest_seq;

    ret = xqc_parse_mp_retire_conn_id_frame(packet_in, &seq_num, &path_id);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_parse_retire_conn_id_frame error|");
        return ret;
    }
    xqc_log_mp_frame(conn, NULL, packet_in,
                     .type = XQC_FRAME_MP_RETIRE_CONNECTION_ID,
                     .path_id = path_id, .sequence = seq_num);

    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        return XQC_OK;
    }

    if (path_id > conn->local_max_path_id) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|path_id exceeds limit|path_id:%ui|limit:%ui|",
                path_id, conn->local_max_path_id);
        XQC_CONN_ERR(conn, TRA_MP_PROTOCOL_VIOLATION);
        return -XQC_EILLEGAL_FRAME;
    }

    largest_seq = xqc_cid_set_get_largest_seq_or_rpt(&conn->scid_set, path_id);
    if (largest_seq < 0) {
        /*
         * Connection IDs are issued only for path IDs with a connection ID
         * set, so none was sent for this one and any sequence number is
         * greater than any previously sent: RFC 9000 Section 19.16, applied
         * per path by draft-ietf-quic-multipath-10 Section 7.6.
         */
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|no scid issued for path|seq:%ui|path:%ui|", seq_num, path_id);
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }
    largest_scid_seq_num = largest_seq;

    if (seq_num > largest_scid_seq_num) {
        /* 
         * Receipt of a RETIRE_CONNECTION_ID frame containing a sequence number
         * greater than any previously sent to the peer MUST be treated as a
         * connection error of type PROTOCOL_VIOLATION.
         */
        xqc_log(conn->log, XQC_LOG_ERROR, "|no match seq_num|seq:%ui|path:%ui|", seq_num, path_id);
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    xqc_cid_inner_t *inner_cid = xqc_get_inner_cid_by_seq(&conn->scid_set, seq_num, path_id);
    if (inner_cid == NULL) {
        xqc_log(conn->log, XQC_LOG_DEBUG, 
                "|can't find scid with seq_num:%ui|path:%ui|", 
                seq_num, path_id);
        return XQC_OK;
    }

    if (inner_cid->state >= XQC_CID_RETIRED) {
        return XQC_OK;
    }

    if (XQC_OK == xqc_cid_is_equal(&inner_cid->cid, &packet_in->pi_pkt.pkt_dcid)) {
        /* 
         * The sequence number specified in a RETIRE_CONNECTION_ID frame MUST NOT refer to
         * the Destination Connection ID field of the packet in which the frame is contained.
         * The peer MAY treat this as a connection error of type PROTOCOL_VIOLATION.
         */
        xqc_log(conn->log, XQC_LOG_ERROR, "|seq_num refer to pkt_dcid|");
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    ret = xqc_conn_set_cid_retired_ts(conn, inner_cid);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_conn_set_cid_retired_ts error|");
        return ret;
    }

    /* update SCID */
    if (XQC_OK == xqc_cid_is_equal(&conn->scid_set.user_scid, &inner_cid->cid)) {
        ret = xqc_conn_update_user_scid(conn);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|conn don't have other used scid, can't retire user_scid|");
            return ret;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|switch scid to %ui|", conn->scid_set.user_scid.cid_seq_num);
    }

    return XQC_OK;
}

xqc_int_t
xqc_process_max_path_id_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_ERROR;
    uint64_t max_path_id, new_max_path_id;

    ret = xqc_parse_max_path_id_frame(packet_in, &max_path_id);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|xqc_process_max_paths_frame error|");
        return ret;
    }
    xqc_log_mp_frame(conn, NULL, packet_in, .type = XQC_FRAME_MAX_PATH_ID,
                     .maximum = max_path_id);

    xqc_log(conn->log, XQC_LOG_DEBUG,
            "|max_path_id:%ui|prev_max_path_id:%ui|", max_path_id, conn->remote_max_path_id);

    if (conn->remote_max_path_id < max_path_id) {
        conn->remote_max_path_id = max_path_id;
        new_max_path_id = xqc_min(conn->local_max_path_id, conn->remote_max_path_id);
        if (new_max_path_id > conn->curr_max_path_id) {
            if (xqc_conn_add_path_cid_sets(conn, conn->curr_max_path_id + 1, new_max_path_id) != XQC_OK) {
                xqc_log(conn->log, XQC_LOG_ERROR, "|add_path_cid_sets_error|");
                return -XQC_EMALLOC;
            }
            conn->curr_max_path_id = new_max_path_id;
        }
    }

    return ret;
}

#ifdef XQC_ENABLE_FEC

uint32_t
xqc_parse_block_number(uint64_t payload_id)
{
    return payload_id >> 8;
}

uint32_t
xqc_parse_symbol_number(uint64_t payload_id)
{
    return payload_id & 0xff;
}


xqc_int_t
xqc_process_sid_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    uint64_t src_payload_id, symbol_idx, block_id;
    xqc_int_t  ret, remain_frame_len, symbol_size;

    ret = xqc_parse_sid_frame(conn, packet_in, &src_payload_id, &symbol_size);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|xqc_parse_sid_frame err|ret:%d|", ret);
        return -XQC_EFEC_SYMBOL_ERROR;
    }
    // If current packet is fec recovered, should not be used in fec decoder
    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        return XQC_OK;
    }
    if (symbol_size > XQC_MAX_SYMBOL_SIZE) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|received source symbol size is too large");
        return XQC_OK;
    }

    block_id = xqc_parse_block_number(src_payload_id);
    symbol_idx = xqc_parse_symbol_number(src_payload_id);
    // update buffered symbols according to received symbol.
    ret = xqc_process_src_symbol(conn, block_id, symbol_idx, packet_in->decode_payload, symbol_size);
    if (ret != XQC_OK) {
        if (ret == -XQC_EFEC_TOLERABLE_ERROR) {
            return XQC_OK;

        } else {
            xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|process source symbol error");
            return ret;
        }
    }

    conn->fec_ctl->latest_stream_id[block_id % XQC_FEC_BLOCK_NUM] = packet_in->stream_id;

    xqc_try_process_fec_decode(conn, block_id);
    return XQC_OK;
}

xqc_int_t
xqc_process_repair_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in)
{
    uint8_t lack_syb_num, fst_lack_syb_id;
    xqc_int_t ret, block_mod, i;
    xqc_fec_rpr_syb_t tmp_rpr_syb;

    xqc_stream_t *stream = NULL;

    conn->fec_ctl->fec_recv_repair_num_total++;
    xqc_memset(&tmp_rpr_syb, 0, sizeof(xqc_fec_rpr_syb_t));
    block_mod = conn->conn_settings.fec_params.fec_blk_log_mod;

    ret = xqc_parse_repair_frame(conn, packet_in, &tmp_rpr_syb);
    if (ret != XQC_OK) {
        if (ret != -XQC_EFEC_TOLERABLE_ERROR) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|xqc_parse_repair_frame error|err:%d", ret);
            return ret;
        }
        return XQC_OK;
    }

    // update buffered symbols according to received symbol.
    ret = xqc_process_rpr_symbol(conn, &tmp_rpr_syb);
    if (ret != XQC_OK) {
        if (ret == -XQC_EFEC_TOLERABLE_ERROR) {
            return XQC_OK;
        }
        xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|xqc_parse_repair_frame error|err:%d", ret);
        return ret;
    }

    // temp log logic
    if (conn->conn_settings.fec_params.fec_log_on && tmp_rpr_syb.block_id % block_mod == 0) {
        xqc_fec_schemes_e fec_scheme = conn->conn_settings.fec_params.fec_decoder_scheme;
        if (fec_scheme == XQC_PACKET_MASK_CODE) {
            lack_syb_num = fst_lack_syb_id = 0;
            xqc_get_lack_src_syb(tmp_rpr_syb.repair_key, tmp_rpr_syb.recv_mask, tmp_rpr_syb.repair_key_size,
                                 &fst_lack_syb_id, &lack_syb_num);
            if (lack_syb_num > 1) {
                xqc_log(conn->log, XQC_LOG_REPORT, "|fec_stats|PM|current block: %d|lack %d src_syb|", tmp_rpr_syb.block_id, lack_syb_num - 1);
            }

        } else {
            xqc_int_t max_src_symbol_num = conn->remote_settings.fec_max_symbols_num;
            xqc_int_t recv_rpr_num = xqc_cnt_rpr_symbols_num(conn->fec_ctl, tmp_rpr_syb.block_id);
            xqc_int_t recv_src_num = xqc_cnt_src_symbols_num(conn->fec_ctl, tmp_rpr_syb.block_id);
            if (recv_rpr_num + recv_src_num < max_src_symbol_num && recv_src_num > 0) {
                // receive some repair symbols, but the received source symbol are too little to perform recover.
                lack_syb_num = max_src_symbol_num - recv_src_num - recv_rpr_num;
                xqc_log(conn->log, XQC_LOG_REPORT, "|fec_stats|XOR|current block: %d|lack %d src_syb|total_syb:%d", tmp_rpr_syb.block_id, max_src_symbol_num - recv_src_num - recv_rpr_num, max_src_symbol_num);
            }
        }
    }

    xqc_try_process_fec_decode(conn, tmp_rpr_syb.block_id);
    return XQC_OK;
}

#endif

xqc_int_t
xqc_process_reset_stream_at_frame(xqc_connection_t *conn,
    xqc_packet_in_t *packet_in)
{
    xqc_stream_id_t id;
    uint64_t error, final_size, reliable_size;
    if (!conn->local_settings.reset_stream_at
        || (packet_in->pi_pkt.pkt_type != XQC_PTYPE_SHORT_HEADER
            && packet_in->pi_pkt.pkt_type != XQC_PTYPE_0RTT))
    {
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }
    xqc_int_t ret = xqc_parse_reset_stream_at_frame(packet_in, &id, &error,
        &final_size, &reliable_size);
    if (ret != XQC_OK) {
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return ret;
    }
    if (xqc_stream_is_send_only(conn->conn_type, id)) {
        XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
        return -XQC_EPROTO;
    }
    xqc_stream_t *stream = xqc_find_stream_by_id(id, conn->streams_hash);
    if (stream == NULL) {
        xqc_bool_t local = (id & 1) == (conn->conn_type == XQC_CONN_TYPE_SERVER);
        if (local) {
            return XQC_OK;
        }
        stream = xqc_passive_create_stream(conn, id, NULL);
        if (stream == NULL) {
            return XQC_OK;
        }
    }
    /* reliable-stream-reset-09 Sections 4 and 5.2. */
    if (stream->stream_state_recv >= XQC_RECV_STREAM_ST_RESET_RECVD
        && stream->reset_at.recv_state == XQC_RESET_AT_RECV_NONE)
    {
        if (error != stream->reset_at.recv_error) {
            XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
            return -XQC_EPROTO;
        }
        if (final_size != stream->stream_max_recv_offset) {
            XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
            return -XQC_EPROTO;
        }
        stream->reset_at.recv_seen = XQC_TRUE;
        if (reliable_size == 0) {
            return xqc_process_reset_stream_fields(conn, stream, id, error,
                                                   final_size);
        }
        return XQC_OK;
    }
    if (stream->reset_at.recv_state != XQC_RESET_AT_RECV_NONE
        && error != stream->reset_at.recv_error)
    {
        XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
        return -XQC_EPROTO;
    }
    if (stream->reset_at.recv_state != XQC_RESET_AT_RECV_NONE
        && reliable_size >= stream->reset_at.recv_size)
    {
        if (final_size != stream->stream_data_in.stream_length) {
            XQC_CONN_ERR(conn, TRA_FINAL_SIZE_ERROR);
            return -XQC_EPROTO;
        }
        return XQC_OK;
    }

    ret = xqc_stream_account_reset_final_size(conn, stream, final_size);
    if (ret != XQC_OK) {
        return ret;
    }

    if (reliable_size == 0) {
        stream->reset_at.recv_seen = XQC_TRUE;
        stream->reset_at.recv_error = error;
        return xqc_process_reset_stream_fields(conn, stream, id, error,
                                               final_size);
    }

    if (stream->stream_state_recv == XQC_RECV_STREAM_ST_DATA_READ) {
        return XQC_OK;
    }
    if (stream->stream_state_recv >= XQC_RECV_STREAM_ST_RESET_RECVD) {
        return XQC_OK;
    }

    stream->stream_data_in.stream_length = final_size;
    stream->stream_data_in.stream_determined = XQC_TRUE;
    stream->reset_at.recv_state = XQC_RESET_AT_RELIABLE;
    stream->reset_at.recv_size = reliable_size;
    stream->reset_at.recv_error = error;
    stream->stream_stats.peer_reset_time = xqc_monotonic_timestamp();
    if (stream->stream_data_in.next_read_offset >= reliable_size) {
        xqc_stream_complete_recv_reset(stream, error, final_size, XQC_FALSE);
        return XQC_OK;
    }

    xqc_stream_recv_state_update(stream,
        stream->stream_data_in.merged_offset_end >= reliable_size
            ? XQC_RECV_STREAM_ST_DATA_RECVD
            : XQC_RECV_STREAM_ST_SIZE_KNOWN);
    xqc_stream_ready_to_read(stream);
    return XQC_OK;
}
