/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <xquic/xquic.h>
#include "src/transport/xqc_packet.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_conn.h"
#include "src/common/xqc_algorithm.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_packet_parser.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_utils.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/transport/xqc_engine.h"
#include "src/tls/xqc_tls.h"
#include "src/tls/xqc_crypto.h"


static const char * const pkt_type_2_str[XQC_PTYPE_NUM] = {
    [XQC_PTYPE_INIT]                = "INIT",
    [XQC_PTYPE_0RTT]                = "0RTT",
    [XQC_PTYPE_HSK]                 = "HSK",
    [XQC_PTYPE_RETRY]               = "RETRY",
    [XQC_PTYPE_SHORT_HEADER]        = "SHORT_HEADER",
    [XQC_PTYPE_VERSION_NEGOTIATION] = "VERSION_NEGOTIATION",
};

const char *
xqc_pkt_type_2_str(xqc_pkt_type_t pkt_type)
{
    return pkt_type_2_str[pkt_type];
}

xqc_encrypt_level_t
xqc_packet_type_to_enc_level(xqc_pkt_type_t pkt_type)
{
    switch (pkt_type) {
    case XQC_PTYPE_INIT:
        return XQC_ENC_LEV_INIT;
    case XQC_PTYPE_0RTT:
        return XQC_ENC_LEV_0RTT;
    case XQC_PTYPE_HSK:
        return XQC_ENC_LEV_HSK;
    case XQC_PTYPE_SHORT_HEADER:
        return XQC_ENC_LEV_1RTT;
    default:
        return XQC_ENC_LEV_INIT;
    }
}

xqc_pkt_num_space_t
xqc_packet_type_to_pns(xqc_pkt_type_t pkt_type)
{
    switch (pkt_type) {
    case XQC_PTYPE_INIT:
        return XQC_PNS_INIT;
    case XQC_PTYPE_0RTT:
        return XQC_PNS_APP_DATA;
    case XQC_PTYPE_HSK:
        return XQC_PNS_HSK;
    case XQC_PTYPE_SHORT_HEADER:
        return XQC_PNS_APP_DATA;
    default:
        return XQC_PNS_N;
    }
}

xqc_pkt_type_t
xqc_state_to_pkt_type(xqc_connection_t *conn)
{
    switch (conn->conn_state) {
    case XQC_CONN_STATE_CLIENT_INIT:
    case XQC_CONN_STATE_CLIENT_INITIAL_SENT:
    case XQC_CONN_STATE_CLIENT_INITIAL_RECVD:
    case XQC_CONN_STATE_SERVER_INIT:
    case XQC_CONN_STATE_SERVER_INITIAL_RECVD:
    case XQC_CONN_STATE_SERVER_INITIAL_SENT:
        return XQC_PTYPE_INIT;
    case XQC_CONN_STATE_CLIENT_HANDSHAKE_RECVD:
    case XQC_CONN_STATE_CLIENT_HANDSHAKE_SENT:
    case XQC_CONN_STATE_SERVER_HANDSHAKE_SENT:
    case XQC_CONN_STATE_SERVER_HANDSHAKE_RECVD:
        return XQC_PTYPE_HSK;
    default:
        return XQC_PTYPE_SHORT_HEADER;
    }
}

uint8_t
xqc_packet_need_decrypt(xqc_packet_t *pkt)
{
    /* packets don't need decryption */
    return xqc_has_packet_number(pkt);
}

/* 
 * a client MUST discard Initial keys when it first sends a Handshake packet 
 * and a server MUST discard Initial keys when it first successfully processes a Handshake packet
 * we should ignore initial packet if xqc_conn_check_initial_packet_from_cur_state return XQC_FALSE
 */
static inline xqc_int_t
xqc_conn_check_initial_packet_from_cur_state(xqc_conn_state_t cur_state)
{
    switch(cur_state) {
        case XQC_CONN_STATE_CLIENT_INIT:
        case XQC_CONN_STATE_CLIENT_INITIAL_SENT:
        case XQC_CONN_STATE_CLIENT_INITIAL_RECVD:
        case XQC_CONN_STATE_SERVER_INIT:
        case XQC_CONN_STATE_SERVER_INITIAL_RECVD:
        case XQC_CONN_STATE_SERVER_INITIAL_SENT:
        case XQC_CONN_STATE_SERVER_HANDSHAKE_SENT:
        case XQC_CONN_STATE_SERVER_HANDSHAKE_RECVD:
            return XQC_TRUE;
        default:
            return XQC_FALSE;

    }
    return XQC_TRUE;
}


xqc_int_t
xqc_packet_parse_single(xqc_connection_t *c, xqc_packet_in_t *packet_in)
{
    unsigned char *pos = packet_in->pos;
    xqc_int_t ret = XQC_ERROR;

    if (XQC_BUFF_LEFT_SIZE(pos, packet_in->last) == 0) {
        xqc_log(c->log, XQC_LOG_ERROR,
                "|xqc_packet_parse_short_header error:%d|", ret);
        return -XQC_EILLPKT;
    }

    /* short header */
    if (XQC_PACKET_IS_SHORT_HEADER(pos)) {
        ret = xqc_packet_parse_short_header(c, packet_in);
        if (ret != XQC_OK) {
            xqc_log(c->log, XQC_LOG_ERROR,
                    "|xqc_packet_parse_short_header error:%d|", ret);
            return ret;
        }

        /* check handshake */
        if (!xqc_conn_check_handshake_completed(c)) {
            /* handshake not completed, buffer packets */
            xqc_log(c->log, XQC_LOG_WARN,
                    "|delay|buff 1RTT packet before handshake completed|");
            xqc_conn_buff_undecrypt_packet_in(packet_in, c, XQC_ENC_LEV_1RTT);
            return -XQC_EWAITING;
        }

    } else if (XQC_PACKET_IS_LONG_HEADER(pos)) {    /* long header */
        /* buffer packets if key is not ready */
        if (XQC_PACKET_LONG_HEADER_GET_TYPE(packet_in->pos) == XQC_PTYPE_0RTT) {
            /*
             * RFC 9001 Section 5.6: a client MUST NOT attempt to decrypt a
             * received 0-RTT packet and MUST discard it.
             */
            if (c->conn_type == XQC_CONN_TYPE_CLIENT) {
                xqc_log(c->log, XQC_LOG_INFO,
                        "|discard 0-RTT packet received by client|"
                        "RFC 9001 5.6|");
                return -XQC_EIGNORE_PKT;
            }

            c->conn_flag |= XQC_CONN_FLAG_HAS_0RTT;

            if (!xqc_tls_is_key_ready(c->tls, XQC_ENC_LEV_0RTT, XQC_KEY_TYPE_RX_READ)) {
                /* buffer packets */
                xqc_log(c->log, XQC_LOG_INFO, "|delay|buff 0RTT before 0rtt_key_ready|");
                xqc_conn_buff_undecrypt_packet_in(packet_in, c, XQC_ENC_LEV_0RTT);
                return -XQC_EWAITING;
            }

        } else if (XQC_PACKET_LONG_HEADER_GET_TYPE(packet_in->pos) == XQC_PTYPE_HSK
                   && !xqc_tls_is_key_ready(c->tls, XQC_ENC_LEV_HSK, XQC_KEY_TYPE_RX_READ))
        {
            /* buffer packets */
            xqc_log(c->log, XQC_LOG_INFO, "|delay|buff HSK before hs_rx_key_ready|");
            xqc_conn_buff_undecrypt_packet_in(packet_in, c, XQC_ENC_LEV_HSK);
            return -XQC_EWAITING;
        } else if (XQC_PTYPE_INIT == XQC_PACKET_LONG_HEADER_GET_TYPE(packet_in->pos)) {
            if (XQC_UNLIKELY(xqc_conn_check_initial_packet_from_cur_state(c->conn_state) == XQC_FALSE)) {
                xqc_log(c->log, XQC_LOG_INFO, "|initial packet should be discarded"
                        "|curr_stat:%d|", c->conn_state);
                return -XQC_EIGNORE_PKT;
            }
        }

        /* parse packet */
        ret = xqc_packet_parse_long_header(c, packet_in);
        if (XQC_OK != ret) {
            xqc_log(c->log, XQC_LOG_ERROR,
                    "|xqc_packet_parse_long_header error:%d|", ret);
            return ret;
        }

        if (XQC_PTYPE_INIT == XQC_PACKET_LONG_HEADER_GET_TYPE(pos)) {
            if (c->conn_type == XQC_CONN_TYPE_SERVER && !(c->conn_flag & XQC_CONN_FLAG_SERVER_ACCEPT)) {
                return xqc_conn_server_accept(c, packet_in);
            }
        }

    } else {
        xqc_log(c->log, XQC_LOG_INFO, "unknown packet type, first byte[%d], "
                "skip all buf, skip length: %d", pos[0], packet_in->last - packet_in->pos);
        return -XQC_EIGNORE_PKT;
    }

    return ret;
}

#ifdef XQC_ENABLE_EVENT_LOG
static inline uint64_t xqc_packet_drop_path(const xqc_connection_t *conn,
                                            const xqc_packet_in_t  *packet);

static inline uint64_t
xqc_packet_drop_path(const xqc_connection_t *conn,
                     const xqc_packet_in_t  *packet)
{
    if (conn->enable_multipath
        && packet->pi_pkt.pkt_type == XQC_PTYPE_SHORT_HEADER)
    {
        return packet->pi_path_id;
    }
    return XQC_UNKNOWN_PATH_ID;
}
#endif

xqc_int_t
xqc_packet_decrypt_single(xqc_connection_t *c, xqc_packet_in_t *packet_in)
{
    xqc_int_t ret = XQC_OK;

    /* 
     * remember the last position of udp packet, as the last pointer
     * of packet_in will be changed during processing QUIC packets 
     */
    unsigned char *last = packet_in->last;

    /* decrypt packet */
    ret = xqc_packet_decrypt(c, packet_in);
    if (ret == XQC_OK) {
        /* process frames */
        xqc_log(c->log, XQC_LOG_DEBUG, "|pkt_type:%s|pkt_num:%ui|",
                xqc_pkt_type_2_str(packet_in->pi_pkt.pkt_type), packet_in->pi_pkt.pkt_num);
        ret = xqc_process_frames(c, packet_in);
        if (ret != XQC_OK) {
            xqc_log(c->log, XQC_LOG_ERROR, "|xqc_process_frames error|%d|", ret);
            return ret;
        }

    } else {
        if (ret == -XQC_TLS_DATA_REJECT) {
            xqc_log(c->log, XQC_LOG_DEBUG, "|decrypt early data reject, continue|");
            ret = -XQC_EIGNORE_PKT;

        } else {
            xqc_log_event(c->log, TRA_PACKET_DROPPED, "decrypt data error", ret,
                          xqc_pkt_type_2_str(packet_in->pi_pkt.pkt_type),
                          packet_in->pi_pkt.pkt_num,
                          xqc_packet_drop_path(c, packet_in));
            c->packet_dropped_count ++;

            /* RFC 9001 §6.6: close connection if AEAD integrity limit is reached */
            uint32_t cipher_id = xqc_tls_get_1rtt_cipher_id(c->tls);
            if (cipher_id != 0 && c->packet_dropped_count > xqc_aead_integrity_limit(cipher_id)) {
                xqc_log(c->log, XQC_LOG_ERROR, "|AEAD integrity limit reached|dropped:%ui|limit:%ui|",
                        c->packet_dropped_count, xqc_aead_integrity_limit(cipher_id));
                XQC_CONN_ERR(c, TRA_AEAD_LIMIT_REACHED);
                return -XQC_EAEAD_LIMIT;
            }

            ret = -XQC_EDECRYPT;
            /* don't close connection, just drop the packet */
        }
        return ret;
    }

    /* restore the udp packet's end */
    packet_in->last = last;
    return ret;
}

/*
 * RFC 9001 Section 4.9: the packets of a packet number space whose keys
 * are discarded are dropped as they arrive, before they are decrypted or
 * change any state. The Initial keys are not secret: anyone who saw the
 * client's first Initial could otherwise close the connection with an
 * Initial CONNECTION_CLOSE. The header is read only up to the Length
 * field, for the Destination Connection ID and the end of the packet, as
 * RFC 9000 Section 12.2 still has the packets coalesced after it
 * processed; a header that does not reach its Length field ends the
 * datagram, as a malformed packet does. Out of line: the caller tests the
 * header form first, and 1-RTT packets do not pay for its stack frame.
 */
xqc_int_t
xqc_packet_drop_discarded_pns(xqc_connection_t *c, xqc_packet_in_t *packet_in)
{
    unsigned char      *pos = packet_in->pos;
    unsigned char      *end = packet_in->last;
    xqc_cid_t          *dcid = &packet_in->pi_pkt.pkt_dcid;
    xqc_pkt_type_t      type;
    xqc_pkt_num_space_t pns;
    uint64_t            token_len;
    uint64_t            length;
    size_t              scid_len;
    int                 size;

    if (end - pos < XQC_PACKET_LONG_HEADER_PREFIX_LENGTH + 1
        || !XQC_PACKET_IS_LONG_HEADER(pos) || xqc_parse_uint32(pos + 1) == 0)
    {
        return XQC_OK;
    }
    type = XQC_PACKET_LONG_HEADER_GET_TYPE(pos);
    pns = type == XQC_PTYPE_INIT
              ? XQC_PNS_INIT
              : (type == XQC_PTYPE_HSK ? XQC_PNS_HSK : XQC_PNS_N);
    if (pns == XQC_PNS_N || !(c->discarded_pns & (1 << pns))) {
        return XQC_OK;
    }

    pos += XQC_PACKET_LONG_HEADER_PREFIX_LENGTH;
    dcid->cid_len = *pos++;
    if (dcid->cid_len > XQC_MAX_CID_LEN || end - pos < dcid->cid_len + 1) {
        return -XQC_EILLPKT;
    }
    xqc_memcpy(dcid->cid_buf, pos, dcid->cid_len);
    pos += dcid->cid_len;
    scid_len = *pos++;
    if ((size_t)(end - pos) < scid_len) {
        return -XQC_EILLPKT;
    }
    pos += scid_len;
    if (type == XQC_PTYPE_INIT) {
        size = xqc_vint_read(pos, end, &token_len);
        if (size < 0 || token_len > (uint64_t)(end - pos - size)) {
            return -XQC_EILLPKT;
        }
        pos += size + token_len;
    }
    size = xqc_vint_read(pos, end, &length);
    if (size < 0 || length > (uint64_t)(end - pos - size)) {
        return -XQC_EILLPKT;
    }

    packet_in->pi_pkt.pkt_type = type;
    packet_in->pi_pkt.pkt_pns = pns;
    packet_in->last = pos + size + length;
    packet_in->pos = packet_in->last;
    packet_in->pi_flag |= XQC_PIF_DISCARD;
    xqc_log(c->log, XQC_LOG_INFO,
            "|drop packet of discarded space|pkt_type:%s|",
            xqc_pkt_type_2_str(type));
    xqc_log_event(c->log, TRA_PACKET_DROPPED, "keys discarded",
                  -XQC_EIGNORE_PKT, xqc_pkt_type_2_str(type), 0,
                  xqc_packet_drop_path(c, packet_in));
    return -XQC_EIGNORE_PKT;
}

xqc_int_t
xqc_packet_process_single(xqc_connection_t *c,
    xqc_packet_in_t *packet_in, const xqc_cid_t *first_dcid,
    xqc_bool_t *dcid_mismatch)
{
    xqc_int_t ret = XQC_ERROR;

    if (first_dcid != NULL && dcid_mismatch == NULL) {
        return -XQC_EPARAM;
    }

    if (XQC_PACKET_IS_LONG_HEADER(packet_in->pos) && c->discarded_pns != 0) {
        ret = xqc_packet_drop_discarded_pns(c, packet_in);
        if (ret != XQC_OK) {
            return ret;
        }
    }

    /* parse packet */
    ret = xqc_packet_parse_single(c, packet_in);
    if (XQC_OK != ret) {
        return ret;
    }

    if (first_dcid != NULL) {
        ret = xqc_packet_check_coalesced_dcid(c, packet_in, first_dcid);
        if (ret != XQC_OK) {
            *dcid_mismatch = XQC_TRUE;
            return ret;
        }
    }

    /* those packets with no packet number, don't need to be decrypt or put into CC */
    if (!xqc_packet_need_decrypt(&packet_in->pi_pkt)) {
        return XQC_OK;
    }

    /* decrypt packet */
    ret = xqc_packet_decrypt_single(c, packet_in);
    if (ret != XQC_OK) {
        return ret;
    }

    return XQC_OK;
}


xqc_int_t
xqc_packet_check_coalesced_dcid(xqc_connection_t *c,
    xqc_packet_in_t *packet_in, const xqc_cid_t *first_dcid)
{
    if (first_dcid == NULL) {
        return -XQC_EPARAM;
    }

    if (xqc_cid_is_equal(first_dcid,
                         &packet_in->pi_pkt.pkt_dcid) == XQC_OK)
    {
        return XQC_OK;
    }

    /* RFC 9000 Section 12.2: ignore a later packet with another DCID. */
    xqc_log(c->log, XQC_LOG_WARN,
            "|ignore coalesced packet with different DCID|first:%s|current:%s|",
            xqc_dcid_str(c->engine, first_dcid),
            xqc_scid_str(c->engine, &packet_in->pi_pkt.pkt_dcid));
    xqc_log_event(c->log, TRA_PACKET_DROPPED,
                  "coalesced packet with different DCID", -XQC_EIGNORE_PKT,
                  xqc_pkt_type_2_str(packet_in->pi_pkt.pkt_type), 0,
                  xqc_packet_drop_path(c, packet_in));

    packet_in->pos = packet_in->last;
    return -XQC_EIGNORE_PKT;
}
