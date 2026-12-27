/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include <string.h>
#include <sys/types.h>
#include "src/transport/xqc_frame_parser.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/common/xqc_log.h"
#include "src/common/xqc_log_event_callback.h"
#include "src/common/xqc_str.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_packet_parser.h"
#include "src/transport/xqc_reinjection.h"
#include "src/transport/xqc_fec_scheme.h"

static size_t xqc_write_packet_receive_timestamps_into_buf(xqc_connection_t *conn, unsigned char *dst_buf, size_t dst_buf_len,
    xqc_recv_timestamps_info_t *recv_timestamps, uint64_t po_largest_ack);

/*
 * RFC 9000 Section 19.3: the ACK Delay field is multiplied by 2 to the power
 * of ack_delay_exponent. A 62-bit field shifted by up to 20 bits can exceed
 * 64 bits; saturate rather than keep the low 64 bits, so that the delay
 * stays at least as large as the peer reported and max_ack_delay limits it.
 */
static xqc_usec_t
xqc_decode_ack_delay(uint64_t ack_delay, uint64_t ack_delay_exponent)
{
    if (ack_delay > (XQC_MAX_UINT64_VALUE >> ack_delay_exponent)) {
        return XQC_MAX_UINT64_VALUE;
    }
    return ack_delay << ack_delay_exponent;
}

/*
 * The ACK frame types followed by ECN Counts: ACK_ECN (RFC 9000 Section
 * 19.3.2), ACK_MP with ECN (draft-ietf-quic-multipath-10 Section 7.1), and
 * the ACK and PATH_ACK frames with timestamps and ECN
 * (draft-ietf-quic-receive-ts-04 Section 4).
 */
static xqc_bool_t
xqc_ack_frame_has_ecn_counts(uint64_t frame_type)
{
    /* the ACK frames of RFC 9000, 0x02 and 0x03, first */
    if (frame_type <= XQC_FRAME_TYPE_ACK_ECN) {
        return frame_type == XQC_FRAME_TYPE_ACK_ECN;
    }

    return frame_type == XQC_TRANS_FRAME_TYPE_MP_ACK1
           || frame_type == XQC_TRANS_FRAME_TYPE_ACK_TS_ECN
           || frame_type == XQC_TRANS_FRAME_TYPE_PATH_ACK_TS_ECN;
}

/* RFC 9000 Section 19.3.2: ECT(0) Count, ECT(1) Count, ECN-CE Count */
static xqc_bool_t
xqc_parse_ecn_counts(unsigned char **pos, const unsigned char *end,
                     xqc_ecn_counts_t *ecn)
{
    uint64_t      *fields[] = {&ecn->ect0, &ecn->ect1, &ecn->ce};
    unsigned char *p = *pos;
    int            vlen;

    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        vlen = xqc_vint_read(p, end, fields[i]);
        if (vlen < 0) {
            return XQC_FALSE;
        }
        p += vlen;
    }

    *pos = p;
    return XQC_TRUE;
}

/* write the ECN Counts of RFC 9000 Section 19.3.2; NULL if they do not fit */
static unsigned char *
xqc_write_ecn_counts(unsigned char *p, const unsigned char *end,
                     const xqc_ecn_counts_t *ecn)
{
    const uint64_t counts[] = {ecn->ect0, ecn->ect1, ecn->ce};

    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); i++) {
        unsigned bits = xqc_vint_get_2bit(counts[i]);
        if ((size_t)(end - p) < xqc_vint_len(bits)) {
            return NULL;
        }
        xqc_vint_write(p, counts[i], bits, xqc_vint_len(bits));
        p += xqc_vint_len(bits);
    }

    return p;
}

/* the counts of a packet number space that received an ECT or CE mark */
static const xqc_ecn_counts_t *
xqc_ack_ecn_counts(const xqc_ecn_counts_t *ecn)
{
    return ecn != NULL && (ecn->ect0 | ecn->ect1 | ecn->ce) != 0 ? ecn : NULL;
}

/**
 * generate datagram frame
 */
xqc_int_t
xqc_gen_datagram_frame(xqc_packet_out_t *packet_out, 
    const unsigned char *payload, size_t size)
{
    if (packet_out == NULL) {
        return -XQC_EPARAM;
    }

    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    size_t dst_buf_len = xqc_get_po_remained_size(packet_out);
    unsigned char *p = dst_buf + 1;

    if ((size + 1 + XQC_DATAGRAM_LENGTH_FIELD_BYTES) > dst_buf_len) {
        return -XQC_ENOBUF;
    }

    xqc_vint_write(p, size, XQC_DATAGRAM_LENGTH_FIELD_BYTES - 1, XQC_DATAGRAM_LENGTH_FIELD_BYTES);
    p += XQC_DATAGRAM_LENGTH_FIELD_BYTES;

    if (size > 0) {
        xqc_memcpy(p, payload, size);
    }

    p += size;
    
    dst_buf[0] = 0x31;

    packet_out->po_frame_types |= XQC_FRAME_BIT_DATAGRAM;
    packet_out->po_used_size += p - dst_buf;

    return XQC_OK;
}

xqc_int_t xqc_parse_datagram_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
    unsigned char **buffer, size_t *size)
{
    uint64_t length;
    int vlen = 0;
    const unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    /* skip frame type */
    const unsigned char first_byte = *p++;
    xqc_bool_t has_length = (first_byte & 0x1);

    if (has_length) {
        /*currently, the length of length field is 2 bytes*/
        vlen = xqc_vint_read(p, end, &length);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }

        p += vlen;
        
        if (length > (end - p)) {
            return -XQC_EILLEGAL_FRAME;
        }
        
    } else {
        length = end - p;
    }

    /* recv a DATAGRAM frame larger than max_datagram_frame_size */
    if ((length + 1 + vlen) > conn->local_settings.max_datagram_frame_size) {
        return -XQC_EPROTO;
    }

    *size = length;
    *buffer = (unsigned char *)p;
    
    p += length;

    packet_in->pos = (unsigned char *)p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_DATAGRAM;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_DATAGRAM, length);

    return XQC_OK;
}




ssize_t
xqc_gen_stream_frame(xqc_packet_out_t *packet_out,
    xqc_stream_id_t stream_id, uint64_t offset, uint8_t fin,
    const unsigned char *payload, size_t size, size_t *written_size)
{
    /* 
     * 0b00001XXX
     *  0x4     OFF
     *  0x2     LEN
     *  0x1     FIN
     */

    /*
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                         Stream ID (i)                       ...
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                         [Offset (i)]                        ...
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                         [Length (i)]                        ...
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
    |                        Stream Data (*)                      ...
    +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
     */

    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    size_t dst_buf_len = xqc_get_po_remained_size(packet_out);

    *written_size = 0;
    /*  variable length integer's most significant 2 bits */
    unsigned stream_id_bits, offset_bits, length_bits;
    /* variable length integer's size(byte) */
    unsigned stream_id_len, offset_len, length_len;
    /* 0b00001XXX point to second byte */
    unsigned char *p = dst_buf + 1;
    /* fin_only means there is no stream data */
    uint8_t fin_only = (fin && !size);

    unsigned int idx = packet_out->po_stream_frames_idx;
    unsigned int prev_idx = idx - 1;
    if (idx >= XQC_MAX_STREAM_FRAME_IN_PO) {
        return -XQC_ELIMIT;
    }

    /* Try to combine with previous stream frame */
    if (idx > 0 && packet_out->po_frame_types == XQC_FRAME_BIT_STREAM /* No other frames */
        && packet_out->po_stream_frames[prev_idx].ps_stream_id == stream_id
        && packet_out->po_stream_frames[prev_idx].ps_offset + packet_out->po_stream_frames[prev_idx].ps_length == offset
        && packet_out->po_stream_frames[prev_idx].ps_length_offset > 0 /* Length field is present */)
    {
        unsigned char *p_type = packet_out->po_buf + packet_out->po_stream_frames[prev_idx].ps_type_offset;
        unsigned char *p_length = packet_out->po_buf + packet_out->po_stream_frames[prev_idx].ps_length_offset;
        size_t append_size = 0;

        /* Length is 2 Bytes */
        if ((*p_length & 0xC0) != 0x40) {
            goto new_frame;
        }

        if (!fin_only) {
            append_size = xqc_min(size, dst_buf_len);
            memcpy(dst_buf, payload, append_size);
            xqc_vint_write(p_length, packet_out->po_stream_frames[prev_idx].ps_length + append_size, 1, 2);
            packet_out->po_stream_frames[prev_idx].ps_length += append_size;
            if (append_size != size) {
                fin = 0;
            }
        }

        if (fin) {
            *p_type |= 0x01;
            packet_out->po_stream_frames[prev_idx].ps_has_fin = fin;
        }

        *written_size = append_size;
        return append_size;
    }

new_frame:
    stream_id_bits = xqc_vint_get_2bit(stream_id);
    stream_id_len = xqc_vint_len(stream_id_bits);
    if (offset) {
        offset_bits = xqc_vint_get_2bit(offset);
        offset_len = xqc_vint_len(offset_bits);

    } else {
        offset_len = 0;
    }

    if (!fin_only) {
        ssize_t n_avail;

        n_avail = dst_buf_len - (p + stream_id_len + offset_len - dst_buf);

        /* 
         * If we cannot fill remaining buffer, we need to include data
         * length.
         */
        if (size <= n_avail) {
            /* length_len set to 2 bytes, easy to combine with other stream frame */
            length_bits = 1;
            length_len = 2;
            n_avail -= length_len;
            if (size > n_avail) {
                size = n_avail;
                fin = 0;
            }

        } else {
            /* reserve ACK, must have length. */
            size = n_avail;
            length_bits = 1;
            length_len = 2;
            size -= length_len;
            fin = 0;
        }

        if (n_avail <= 0 || size > n_avail) {
            return -XQC_ENOBUF;
        }

        xqc_vint_write(p, stream_id, stream_id_bits, stream_id_len);
        p += stream_id_len;

        if (offset_len) {
            xqc_vint_write(p, offset, offset_bits, offset_len);
        }
        p += offset_len;

        memcpy(p + length_len, payload, size);
        *written_size = size;

        if (length_len) {
            xqc_vint_write(p, size, length_bits, length_len);
            packet_out->po_stream_frames[idx].ps_length_offset = (unsigned int)(p - packet_out->po_buf);
        }

        p += length_len + size;

    } else {
        /* check if there is enough space to put Length */
        length_len = 1 + stream_id_len + offset_len < dst_buf_len ? 1 : 0;
        if (1 + stream_id_len + offset_len + length_len > dst_buf_len) {
            return -XQC_ENOBUF;
        }
        xqc_vint_write(p, stream_id, stream_id_bits, stream_id_len);
        p += stream_id_len;

        if (offset_len) {
            xqc_vint_write(p, offset, offset_bits, offset_len);
        }
        p += offset_len;

        if (length_len) {
            *p++ = 0;
        } else {
            packet_out->po_flag |= XQC_POF_STREAM_NO_LEN;
        }
    }

    dst_buf[0] = 0x08
                 | (!!offset_len << 2)
                 | (!!length_len << 1)
                 | (!!fin << 0);

    packet_out->po_stream_frames[idx].ps_type_offset = (unsigned int)(dst_buf - packet_out->po_buf);
    packet_out->po_stream_frames[idx].ps_offset = offset;
    packet_out->po_stream_frames[idx].ps_length = (unsigned int)size;
    packet_out->po_stream_frames[idx].ps_is_used = 1;
    packet_out->po_stream_frames[idx].ps_stream_id = stream_id;
    packet_out->po_stream_frames[idx].ps_has_fin = fin;
    packet_out->po_stream_frames_idx++;

    packet_out->po_frame_types |= XQC_FRAME_BIT_STREAM;

    return p - dst_buf;
}

xqc_int_t
xqc_parse_stream_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
    xqc_stream_frame_t *frame, xqc_stream_id_t *stream_id)
{
    uint64_t offset;
    uint64_t length;
    uint64_t max_stream_data_offset = (UINT64_C(1) << 62) - 1;
    int      vlen;

    const unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;

    const unsigned char first_byte = *p++;

    vlen = xqc_vint_read(p, end, stream_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* RFC 9000 19.8: reject STREAM frame on a send-only stream */
    if (xqc_stream_is_send_only(conn->conn_type, *stream_id)) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|STREAM frame on send-only stream|stream_id:%ui|", *stream_id);
        XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
        return -XQC_EPROTO;
    }

    if (first_byte & 0x04) {
        vlen = xqc_vint_read(p, end, &offset);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }
        p += vlen;
        frame->data_offset = offset;

    } else {
        frame->data_offset = 0;
    }

    if (first_byte & 0x02) {
        vlen = xqc_vint_read(p, end, &length);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }

        p += vlen;
        if (length > end - p) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|parse stream frame error|stream length:%d|packet length:%d",length, end - p);
            return -XQC_EILLEGAL_FRAME;
        }
        frame->data_length = length;

    } else {
        frame->data_length = end - p;
        length = frame->data_length;
    }

    /* RFC 9000 19.8: offset + length MUST NOT exceed 2^62 - 1. */
    if (length > max_stream_data_offset - frame->data_offset) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|stream offset+length exceeds 2^62-1|offset:%ui|length:%ui|",
                frame->data_offset, length);
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return -XQC_EILLEGAL_FRAME;
    }

    if (first_byte & 0x01) {
        frame->fin = 1;

    } else {
        frame->fin = 0;
    }

    if (frame->data_length > 0) {
        frame->data = xqc_malloc(frame->data_length);
        if (!frame->data) {
            return -XQC_EMALLOC;
        }
        memcpy(frame->data, p, frame->data_length);
    }
    p += frame->data_length;

    packet_in->pos = (unsigned char *)p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_STREAM;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_STREAM, frame);
    return XQC_OK;
}


/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          Offset (i)                         ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          Length (i)                         ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Crypto Data (*)                      ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

                      Figure 19: CRYPTO Frame Format
 */
ssize_t
xqc_gen_crypto_frame(xqc_packet_out_t *packet_out, uint64_t offset,
    const unsigned char *payload, uint64_t payload_size, size_t *written_size)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    size_t dst_buf_len = xqc_get_po_remained_size(packet_out);

    unsigned char offset_bits, length_bits;
    unsigned offset_vlen, length_vlen;
    unsigned char *begin = dst_buf;

    *dst_buf++ = 0x06;

    offset_bits = xqc_vint_get_2bit(offset);
    offset_vlen = xqc_vint_len(offset_bits);

    length_bits = xqc_vint_get_2bit(payload_size);
    length_vlen = xqc_vint_len(length_bits);

    if (1 + offset_vlen + length_vlen + 1 > dst_buf_len) {
        return -XQC_ENOBUF;
    }

    xqc_vint_write(dst_buf, offset, offset_bits, offset_vlen);
    dst_buf += offset_vlen;

    *written_size = payload_size;
    if (1 + offset_vlen + length_vlen + payload_size > dst_buf_len) {
        *written_size = dst_buf_len - (1 + offset_vlen + length_vlen);
    }

    xqc_vint_write(dst_buf, *written_size, length_bits, length_vlen);
    dst_buf += length_vlen;

    memcpy(dst_buf, payload, *written_size);
    dst_buf += *written_size;

    packet_out->po_frame_types |= XQC_FRAME_BIT_CRYPTO;
    return dst_buf - begin;
}

xqc_int_t
xqc_parse_crypto_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
    xqc_stream_frame_t *frame)
{
    int      vlen;
    uint64_t offset;
    uint64_t length;
    const unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;

    const unsigned char first_byte = *p++;

    vlen = xqc_vint_read(p, end, &offset);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    frame->data_offset = offset;
    p += vlen;

    vlen = xqc_vint_read(p, end, &length);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    frame->data_length = length;
    p += vlen;
    if (p + length > end) {
        return -XQC_EILLEGAL_FRAME;;
    }
    if (frame->data_length > 0) {
        frame->data = xqc_malloc(frame->data_length);
        if (!frame->data) {
            return -XQC_EMALLOC;
        }
        memcpy(frame->data, p, frame->data_length);
    }

    p += length;

    packet_in->pos = (unsigned char *)p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_CRYPTO;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_CRYPTO, offset, length);
    return XQC_OK;
}

void
xqc_gen_padding_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    size_t total_len = XQC_PACKET_INITIAL_MIN_LENGTH - XQC_TLS_AEAD_OVERHEAD_MAX_LEN;

    if (conn->enable_pmtud
        && !(packet_out->po_flag & XQC_POF_PATH_MIN_PADDING))
    {
        if ((packet_out->po_frame_types & (XQC_FRAME_BIT_PATH_CHALLENGE | XQC_FRAME_BIT_PATH_RESPONSE))
            || (packet_out->po_flag & XQC_POF_PMTUD_PROBING))
        {
            total_len = packet_out->po_buf_size + XQC_ACK_SPACE;
        }
    }

    if (packet_out->po_used_size < total_len) {
        packet_out->po_padding = packet_out->po_buf + packet_out->po_used_size;
        memset(packet_out->po_padding, 0, total_len - packet_out->po_used_size);
        packet_out->po_used_size = total_len;
        packet_out->po_frame_types |= XQC_FRAME_BIT_PADDING;
    }
}

xqc_int_t
xqc_gen_padding_frame_with_len(xqc_connection_t *conn, xqc_packet_out_t *packet_out,
    size_t padding_len, size_t limit)
{
    unsigned char *p;

    /* fec模式padding长度 */
    if (packet_out->po_used_size + padding_len > limit) {
        xqc_log(conn->log, XQC_LOG_WARN, "|packet_out too large|");
        return -XQC_EFEC_SYMBOL_ERROR;
    }

    if (packet_out->po_used_size < limit) {
        packet_out->po_padding = packet_out->po_buf + packet_out->po_used_size;
        memset(packet_out->po_padding, 0, padding_len);
        packet_out->po_used_size += padding_len;
        packet_out->po_frame_types |= XQC_FRAME_BIT_PADDING;
    }
    return XQC_OK;
}

/* draft-ietf-quic-reliable-stream-reset-09 Section 4. */
ssize_t
xqc_gen_reset_stream_at_frame(xqc_packet_out_t *packet_out,
    xqc_stream_id_t stream_id, uint64_t error, uint64_t final_size,
    uint64_t reliable_size)
{
    if (stream_id > XQC_VINT_MAX || error > XQC_VINT_MAX
        || final_size > XQC_VINT_MAX || reliable_size > final_size)
    {
        return -XQC_EPARAM;
    }

    size_t need = 1 + xqc_put_varint_len(stream_id)
                   + xqc_put_varint_len(error)
                   + xqc_put_varint_len(final_size)
                   + xqc_put_varint_len(reliable_size);
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }

    unsigned char *p = packet_out->po_buf + packet_out->po_used_size;
    p = xqc_put_varint(p, XQC_FRAME_TYPE_RESET_STREAM_AT);
    p = xqc_put_varint(p, stream_id);
    p = xqc_put_varint(p, error);
    p = xqc_put_varint(p, final_size);
    p = xqc_put_varint(p, reliable_size);
    packet_out->po_frame_types |= XQC_FRAME_BIT_RESET_STREAM_AT;
    return need;
}

xqc_int_t
xqc_parse_reset_stream_at_frame(xqc_packet_in_t *packet_in,
    xqc_stream_id_t *stream_id, uint64_t *error, uint64_t *final_size,
    uint64_t *reliable_size)
{
    uint64_t type;
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;

    int vlen = xqc_vint_read(p, end, &type);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, stream_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, error);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, final_size);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, reliable_size);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    if (type != XQC_FRAME_TYPE_RESET_STREAM_AT
        || *reliable_size > *final_size)
    {
        return -XQC_EPROTO;
    }
    packet_in->pos = p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_RESET_STREAM_AT;
    return XQC_OK;
}

xqc_int_t
xqc_parse_padding_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn)
{
    packet_in->pi_frame_types |= XQC_FRAME_BIT_PADDING;
    packet_in->pos++;   /* skip frame type 0x00 */
    uint32_t length = 1;

    /* skip all padding bytes(0x00) */
    while (packet_in->pos < packet_in->last && *packet_in->pos == 0x00) {
        packet_in->pos++;
        length++;
    }

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_PADDING, length);
    return XQC_OK;
}

ssize_t
xqc_gen_ping_frame(xqc_packet_out_t *packet_out)
{
    /* Client send ping, server respond ack */
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    unsigned need = 1;
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }
    *dst_buf++ = 0x01;
    packet_out->po_frame_types |= XQC_FRAME_BIT_PING;

    return dst_buf - begin;
}

xqc_int_t
xqc_parse_ping_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn)
{
    ++packet_in->pos;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_PING;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_PING);
    return XQC_OK;
}

#ifdef XQC_ENABLE_FEC


void
xqc_get_lack_src_syb(unsigned char* pm, unsigned char* recv_mask, xqc_int_t m_size,
    uint8_t *syb_idx, uint8_t *syb_num)
{
    uint8_t i, flag, cur_syb_id;

    *syb_idx = XQC_FEC_MAX_SYMBOL_NUM_PBLOCK;
    *syb_num = 0;
    flag = 0x80;
    cur_syb_id = 0;

    if (m_size > XQC_MAX_RPR_KEY_SIZE) {
        return;
    }

    for (i = 0; i < m_size; i++) {
        while (1) {
            if ((flag & (*(pm + i) ^ *(recv_mask + i)))) {
                *syb_num = *syb_num + 1;
                if (*syb_idx == XQC_FEC_MAX_SYMBOL_NUM_PBLOCK) {
                    *syb_idx = cur_syb_id;
                }
            }
            cur_syb_id++;
            if (flag == 0x01) {
                break;
            }
            flag = flag >> 1;
        }
        flag = 0x80;
    }
}

xqc_fec_rpr_syb_t *
xqc_get_rpr_syb(xqc_fec_ctl_t *fec_ctl, uint64_t block_id)
{
    xqc_list_head_t *pos, *next;

    xqc_list_for_each_safe(pos, next, &fec_ctl->fec_recv_rpr_syb_list) {
        xqc_fec_rpr_syb_t *rpr_symbol = xqc_list_entry(pos, xqc_fec_rpr_syb_t, fec_list);
        if (rpr_symbol->block_id > block_id) {
            break;
        }
        if (rpr_symbol->block_id == block_id) {
            return rpr_symbol;
        }
    }
    return NULL;
}

void
xqc_try_process_fec_decode(xqc_connection_t *conn, xqc_int_t block_id)
{
    xqc_int_t ret, max_src_symbol_num, recv_src_num, recv_rpr_num, block_mod;
    xqc_usec_t rpr_time;
    xqc_list_head_t *pos, *next;
    xqc_fec_schemes_e fec_scheme;

    max_src_symbol_num = conn->remote_settings.fec_max_symbols_num;
    fec_scheme = conn->conn_settings.fec_params.fec_decoder_scheme;
    recv_src_num = xqc_cnt_src_symbols_num(conn->fec_ctl, block_id);
    recv_rpr_num = xqc_cnt_rpr_symbols_num(conn->fec_ctl, block_id);
    block_mod = conn->conn_settings.fec_params.fec_blk_log_mod;
    
    switch (fec_scheme) {
    case XQC_REED_SOLOMON_CODE:
    case XQC_XOR_CODE:
        if (recv_src_num + recv_rpr_num >= max_src_symbol_num) {
            /* FEC decode/flush buffer */
            if (recv_src_num >= max_src_symbol_num) {
                xqc_fec_ctl_init_recv_params(conn->fec_ctl, block_id);
                goto after_decoder;

            } else if (recv_rpr_num > 0) {
                /* recv_rpr_num counted the symbols that this lookup returns */
                xqc_fec_rpr_syb_t *rpr_syb = xqc_get_rpr_syb(conn->fec_ctl, block_id);
                if (rpr_syb == NULL) {
                    return;
                }
                rpr_time = rpr_syb->recv_time;
                ret = xqc_fec_bc_decoder(conn, block_id, max_src_symbol_num - recv_src_num, rpr_time);
                if (ret != XQC_OK) {
                    xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|fec xqc_fec_bc_decoder error|ret:%d|", ret);
                }
                xqc_fec_ctl_init_recv_params(conn->fec_ctl, block_id);
                goto after_decoder;
            }
        }
        return;
    case XQC_PACKET_MASK_CODE:
        // check each recv mask in rpr symbol, if only lack one src symbol
        xqc_list_for_each_safe(pos, next, &conn->fec_ctl->fec_recv_rpr_syb_list) {
            xqc_fec_rpr_syb_t *symbol = xqc_list_entry(pos, xqc_fec_rpr_syb_t, fec_list);
            uint8_t lack_syb_num, fst_lack_syb_id;
            lack_syb_num = fst_lack_syb_id = 0;

            if (symbol->block_id < block_id) {
                continue;
            }
            if (symbol->block_id > block_id) {
                break;
            }
            xqc_get_lack_src_syb(symbol->repair_key, symbol->recv_mask, symbol->repair_key_size,
                                 &fst_lack_syb_id, &lack_syb_num);
            if (lack_syb_num == 0) {
                xqc_remove_rpr_symbol_from_list(conn->fec_ctl, symbol);

            } else if (lack_syb_num == 1) {
                // current repair packet satisfy the conditions of decoding
                ret = xqc_fec_cc_decoder(conn, symbol, fst_lack_syb_id);
                if (ret != XQC_OK) {
                    xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|fec xqc_fec_cc_decoder error|ret:%d|", ret);

                } else {
                    // log the time it cost between recovered and rpr symbol received, control log rate
                    if (conn->conn_settings.fec_params.fec_log_on && block_id % block_mod == 0) {
                        xqc_log(conn->log, XQC_LOG_REPORT, "|fec_stats|PM|current block: %d|recovered %ui ms after rpr received", block_id, xqc_calc_delay(xqc_monotonic_timestamp(), symbol->recv_time)/1000);
                    }
                }
                xqc_remove_rpr_symbol_from_list(conn->fec_ctl, symbol);
            }
        }
        return;
    default:
        return;
    }
after_decoder:
    if (block_id > conn->fec_ctl->fec_max_fin_blk_id) {
        conn->fec_ctl->fec_max_fin_blk_id = block_id;
    }
}
xqc_int_t
xqc_check_gen_sid_param(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    xqc_int_t po_remained_size;

    if (packet_out->po_flag & XQC_POF_STREAM_NO_LEN) {
        xqc_log(conn->log, XQC_LOG_WARN, "|quic_fec|packet_out stream frame have no LEN bit, cannot support superaddition of other frame.|");
        return -XQC_EFEC_TOLERABLE_ERROR;
    }

    po_remained_size = packet_out->po_buf_size - packet_out->po_used_size + (packet_out->po_frame_types & XQC_FRAME_BIT_ACK ? XQC_ACK_SPACE : 0);
    if (po_remained_size < 0) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|po_used_size exceeds po_buf_size|po_used_size:%d|po_buf_size:%d|", packet_out->po_used_size, packet_out->po_buf_size);
        return -XQC_EPARAM;
    }

    if (po_remained_size < packet_out->po_reserved_size || packet_out->po_reserved_size == 0) {
        if (packet_out->po_reserved_size != 0) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|packet_out reserved buff are taken|po_frame:%d|po_buf_size:%d|po_used_size:%d|po_reserved_size:%d",
                    packet_out->po_frame_types, packet_out->po_buf_size, packet_out->po_used_size, packet_out->po_reserved_size);

        } else if (conn->conn_settings.fec_params.fec_encoder_scheme != 0){
            xqc_log(conn->log, XQC_LOG_WARN, "|quic_fec|reserved size is zero");
        }
        return -XQC_EFEC_TOLERABLE_ERROR;
    }
    return XQC_OK;
}

ssize_t
xqc_gen_sid_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    size_t                   dst_buf_len = packet_out->po_reserved_size;
    uint64_t                 flow_id = 0, src_payload_id = 0, frame_type = 0xfec5;
    unsigned                 need, frame_type_bits, flow_id_bits, src_payload_id_bits;
    xqc_int_t                ret = 0;
    unsigned char           *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char     *begin = dst_buf, *end = dst_buf + dst_buf_len;

    ret = xqc_check_gen_sid_param(conn, packet_out);
    if (ret != XQC_OK) {
        return ret;
    }

    /* gen src_payload_id and save src symbol */
    ret = xqc_gen_src_payload_id(conn->fec_ctl, &src_payload_id, packet_out->po_stream_fec_blk_mode);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|generate source payload id error.");
        return -XQC_EFEC_SYMBOL_ERROR;
    }
    frame_type_bits = xqc_vint_get_2bit(frame_type);
    flow_id_bits = xqc_vint_get_2bit(flow_id);
    src_payload_id_bits = xqc_vint_get_2bit(src_payload_id);

    need = xqc_vint_len(frame_type_bits)           /* type: 0xfec5 */
           + xqc_vint_len(flow_id_bits)
           + xqc_vint_len(src_payload_id_bits);    /* Explicit Source Payload ID */

    if (dst_buf + need > end) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|data length exceed packetout buffer.");
        return -XQC_ENOBUF;
    }

    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    xqc_vint_write(dst_buf, flow_id, flow_id_bits, xqc_vint_len(flow_id_bits));
    dst_buf += xqc_vint_len(flow_id_bits);

    xqc_vint_write(dst_buf, src_payload_id, src_payload_id_bits, xqc_vint_len(src_payload_id_bits));
    dst_buf += xqc_vint_len(src_payload_id_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_SID;
    return dst_buf - begin;
}

xqc_int_t
xqc_parse_sid_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in, uint64_t *src_payload_id, xqc_int_t *symbol_size)
{
    int                     vlen;
    uint64_t                frame_type, flow_id;
    xqc_int_t               ret, remain_frame_len, tmp_len;
    unsigned char          *p = packet_in->pos, *tmp_payload_p;
    const unsigned char    *end = packet_in->last;

    ret = *symbol_size = *src_payload_id = 0;
    remain_frame_len = packet_in->last - packet_in->pos;

    vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0 || frame_type != 0xfec5) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    // TODOfec: flow_id is to be connected to stream
    vlen = xqc_vint_read(p, end, &flow_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, src_payload_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    *symbol_size = packet_in->decode_payload_len - remain_frame_len;

end_parse:
    packet_in->pos = (unsigned char *)p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_SID;
    return ret;
}

xqc_int_t
xqc_gen_repair_frame_check_param(xqc_connection_t *conn, xqc_packet_out_t *packet_out,
    xqc_int_t repair_idx, uint8_t bm_idx, xqc_int_t repair_key_size, xqc_int_t repair_symbol_size)
{
    if (packet_out == NULL
        || repair_idx < 0
        || repair_idx >= XQC_REPAIR_LEN
        || repair_key_size < 0
        || repair_symbol_size <= 0
        || repair_symbol_size >= XQC_MAX_SYMBOL_SIZE)
    {
        xqc_log(conn->log, XQC_LOG_WARN, "|quic_fec|fec parameter error|repair_idx:%d|repair_key_size:%d|repair_symbol_size:%d|", repair_idx, repair_key_size, repair_symbol_size);
        return -XQC_EPARAM;
    }

    if (conn->conn_settings.fec_params.fec_ele_bit_size <= 0
        || (!conn->fec_ctl->fec_send_repair_key[bm_idx][repair_idx].is_valid && conn->conn_settings.fec_params.fec_encoder_scheme != XQC_XOR_CODE)
        || !conn->fec_ctl->fec_send_repair_symbols_buff[bm_idx][repair_idx].is_valid)
    {
        xqc_log(conn->log, XQC_LOG_WARN, "No available repair key or repair symbol");
        return -XQC_EFEC_SYMBOL_ERROR;
    }

    return XQC_OK;
}

xqc_int_t
xqc_gen_repair_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out, xqc_int_t fss_esi,
    xqc_int_t repair_idx, uint8_t bm_idx)
{
    size_t               dst_buf_len;
    uint64_t             flow_id, frame_type, repair_payload_id;
    unsigned             need, frame_type_bits, flow_id_bits, fss_esi_bits, repair_key_bits, repair_payload_id_bits, repair_key_size_bits, repair_symbol_size_bits;
    xqc_int_t            ret, repair_symbol_size, repair_key_size;
    unsigned char       *dst_buf, *repair_symbol_p, *repair_key_p;
    const unsigned char *begin, *end;

    repair_key_p = conn->fec_ctl->fec_send_repair_key[bm_idx][repair_idx].payload;
    repair_key_size = conn->fec_ctl->fec_send_repair_key[bm_idx][repair_idx].payload_size;
    repair_symbol_p = conn->fec_ctl->fec_send_repair_symbols_buff[bm_idx][repair_idx].payload;
    repair_symbol_size = conn->fec_ctl->fec_send_repair_symbols_buff[bm_idx][repair_idx].payload_size;

    ret = xqc_gen_repair_frame_check_param(conn, packet_out, repair_idx, bm_idx, repair_key_size, repair_symbol_size);
    if (ret != XQC_OK) {
        return ret;
    }

    dst_buf_len = xqc_get_po_remained_size_with_ack_spc(packet_out) + XQC_FEC_SPACE;
    dst_buf = packet_out->po_buf + packet_out->po_used_size;
    begin = dst_buf; end = dst_buf + dst_buf_len;

    frame_type = 0xfec6;
    flow_id = conn->fec_ctl->fec_flow_id;
    repair_payload_id = repair_idx;

    frame_type_bits = xqc_vint_get_2bit(frame_type);
    flow_id_bits = xqc_vint_get_2bit(flow_id);
    fss_esi_bits = xqc_vint_get_2bit(fss_esi);
    repair_payload_id_bits = xqc_vint_get_2bit(repair_payload_id);
    repair_key_size_bits = xqc_vint_get_2bit(repair_key_size);
    repair_symbol_size_bits = xqc_vint_get_2bit(repair_symbol_size);

    need = xqc_vint_len(frame_type_bits)
           + xqc_vint_len(flow_id_bits)
           + xqc_vint_len(fss_esi_bits)
           + xqc_vint_len(repair_payload_id_bits)
           + xqc_vint_len(repair_key_size_bits)
           + repair_key_size
           + xqc_vint_len(repair_symbol_size_bits)
           + repair_symbol_size;

    if (dst_buf + need > end) {
        return -XQC_ENOBUF;
    }

    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    xqc_vint_write(dst_buf, flow_id, flow_id_bits, xqc_vint_len(flow_id_bits));
    dst_buf += xqc_vint_len(flow_id_bits);

    xqc_vint_write(dst_buf, fss_esi, fss_esi_bits, xqc_vint_len(fss_esi_bits));
    dst_buf += xqc_vint_len(fss_esi_bits);

    xqc_vint_write(dst_buf, repair_payload_id, repair_payload_id_bits, xqc_vint_len(repair_payload_id_bits));
    dst_buf += xqc_vint_len(repair_payload_id_bits);

    xqc_vint_write(dst_buf, repair_key_size, repair_key_size_bits, xqc_vint_len(repair_key_size_bits));
    dst_buf += xqc_vint_len(repair_key_size_bits);

    xqc_memcpy(dst_buf, repair_key_p, repair_key_size);
    dst_buf += repair_key_size;

    xqc_vint_write(dst_buf, repair_symbol_size, repair_symbol_size_bits, xqc_vint_len(repair_symbol_size_bits));
    dst_buf += xqc_vint_len(repair_symbol_size_bits);

    xqc_memcpy(dst_buf, repair_symbol_p, repair_symbol_size);
    dst_buf += repair_symbol_size;

    packet_out->po_frame_types |= XQC_FRAME_BIT_REPAIR_SYMBOL;
    packet_out->po_used_size += dst_buf - begin;
    return XQC_OK;
}

xqc_int_t
xqc_parse_repair_frame(xqc_connection_t *conn, xqc_packet_in_t *packet_in,
    xqc_fec_rpr_syb_t *rpr_symbol)
{
    int                  vlen = 0;
    uint64_t             frame_type, flow_id, fss_esi, repair_payload_id, repair_symbol_size, repair_key_size;
    xqc_int_t            ret;
    unsigned char       *p = packet_in->pos, *end = packet_in->last, *tmp_payload_p, *repair_key_p, *repair_symbol_p;

    frame_type = flow_id = fss_esi = repair_payload_id = 0;
    ret = 0;

    vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, &flow_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, &fss_esi);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;
    rpr_symbol->block_id = fss_esi;

    vlen = xqc_vint_read(p, end, &repair_payload_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;
    if (repair_payload_id >= XQC_REPAIR_LEN) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|quic_fec|repair symbol index exceeds supported range|idx:%ui|",
                repair_payload_id);
        return -XQC_EFEC_SYMBOL_ERROR;
    }
    rpr_symbol->symbol_idx = repair_payload_id;

    vlen = xqc_vint_read(p, end, &repair_key_size);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;
    rpr_symbol->repair_key_size = repair_key_size;
    rpr_symbol->repair_key = p;

    p = p + rpr_symbol->repair_key_size;
    vlen = xqc_vint_read(p, end, &repair_symbol_size);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;
    rpr_symbol->payload_size = repair_symbol_size;
    rpr_symbol->payload = p;

    p += rpr_symbol->payload_size;

    if ((packet_in->pi_flag & XQC_PIF_FEC_RECOVERED) != 0) {
        ret = -XQC_EFEC_TOLERABLE_ERROR;
        goto end_parse_repair;
    }
    if (rpr_symbol->payload_size > XQC_MAX_SYMBOL_SIZE) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|received repair symbol size is too large");
        ret = -XQC_EIGNORE_PKT;
        goto end_parse_repair;
    }

end_parse_repair:
    packet_in->pos = (unsigned char *) p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_REPAIR_SYMBOL;

    return ret;
}
#endif
/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                     Largest Acknowledged (i)                ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          ACK Delay (i)                      ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       ACK Range Count (i)                   ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       First ACK Range (i)                   ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          ACK Ranges (*)                     ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          [ECN Counts]                       ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

                        Figure 17: ACK Frame Format

    FOR EXAMPLE:
    110 109 108 107 106 105 104 103 102 101 100   //pkt num
    1   1   1   0   1   1   0   0   1   1   1     //1 means received

    Largest Acknowledged 110
    ACK Range Count 2
    First ACK Range 2
    Gap 0 Ack Range 1
    Gap 1 Ack Range 2
 */
ssize_t
xqc_gen_ack_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out,
                  xqc_usec_t now, int ack_delay_exponent,
                  xqc_recv_record_t *recv_record, const xqc_ecn_counts_t *ecn,
                  xqc_usec_t largest_pkt_recv_time, int *has_gap,
                  xqc_packet_number_t *largest_ack)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    size_t dst_buf_len = xqc_get_po_remained_size_with_ack_spc(packet_out);

    xqc_packet_number_t largest_recv, prev_low;
    xqc_usec_t ack_delay;

    const unsigned char *begin = dst_buf;
    const unsigned char *end = dst_buf + dst_buf_len;
    unsigned char *p_range_count;
    unsigned range_count = 0, gap_bits, acks_bits, need;
    uint64_t first_ack_range, gap, acks;

    xqc_list_head_t *pos, *next;
    xqc_pktno_range_node_t *range_node;

    xqc_pktno_range_node_t *first_range = NULL;
    xqc_list_for_each_safe(pos, next, &recv_record->list_head) {
        first_range = xqc_list_entry(pos, xqc_pktno_range_node_t, list);
        break;
    }

    if (first_range == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|recv_record empty|");
        return -XQC_ENULLPTR;
    }

    /* 0 if the clock went back since the packet was received */
    ack_delay = now > largest_pkt_recv_time ? now - largest_pkt_recv_time : 0;
    largest_recv = first_range->pktno_range.high;
    first_ack_range = largest_recv - first_range->pktno_range.low;
    prev_low = first_range->pktno_range.low;

    xqc_log(conn->log, XQC_LOG_DEBUG, "|largest_recv:%ui|ack_delay:%ui|first_ack_range:%ui|largest_pkt_recv_time:%ui|",
            largest_recv, ack_delay, first_ack_range, largest_pkt_recv_time);

    ack_delay = ack_delay >> ack_delay_exponent;

    unsigned largest_recv_bits = xqc_vint_get_2bit(largest_recv);
    unsigned ack_delay_bits = xqc_vint_get_2bit(ack_delay);
    unsigned first_ack_range_bits = xqc_vint_get_2bit(first_ack_range);

    need = 1    /* type */
            + xqc_vint_len(largest_recv_bits)
            + xqc_vint_len(ack_delay_bits)
            + 1 /* range_count */
            + xqc_vint_len(first_ack_range_bits);

    if (dst_buf + need > end) {
        return -XQC_ENOBUF;
    }

    /*
     * RFC 9000 Section 13.4.1: once a packet of the space came with an ECT
     * or CE codepoint, report the counts, in ACK frames of type 0x03.
     */
    ecn = xqc_ack_ecn_counts(ecn);
    if (ecn != NULL || conn->conn_settings.simulate_ecn) {
        *dst_buf++ = XQC_FRAME_TYPE_ACK_ECN;
    } else {
        *dst_buf++ = 0x02;
    }

    xqc_vint_write(dst_buf, largest_recv, largest_recv_bits, xqc_vint_len(largest_recv_bits));
    dst_buf += xqc_vint_len(largest_recv_bits);

    *largest_ack = largest_recv;

    xqc_vint_write(dst_buf, ack_delay, ack_delay_bits, xqc_vint_len(ack_delay_bits));
    dst_buf += xqc_vint_len(ack_delay_bits);

    p_range_count = dst_buf;
    dst_buf += 1;   /* max range_count 63, 1 byte */

    xqc_vint_write(dst_buf, first_ack_range, first_ack_range_bits, xqc_vint_len(first_ack_range_bits));
    dst_buf += xqc_vint_len(first_ack_range_bits);

    int is_first = 1;
    xqc_list_for_each_safe(pos, next, &recv_record->list_head) {    /* from second node */
        range_node = xqc_list_entry(pos, xqc_pktno_range_node_t, list);

        xqc_log(conn->log, XQC_LOG_DEBUG, "|high:%ui|low:%ui|pkt_pns:%d|",
                range_node->pktno_range.high, range_node->pktno_range.low, packet_out->po_pkt.pkt_pns);
        if (is_first) {
            is_first = 0;
            continue;
        }

        gap = prev_low - range_node->pktno_range.high - 2;
        acks = range_node->pktno_range.high - range_node->pktno_range.low;

        gap_bits = xqc_vint_get_2bit(gap);
        acks_bits = xqc_vint_get_2bit(acks);

        need = xqc_vint_len(gap_bits) + xqc_vint_len(acks_bits);
        if (dst_buf + need > end) {
            return -XQC_ENOBUF;
        }

        xqc_vint_write(dst_buf, gap, gap_bits, xqc_vint_len(gap_bits));
        dst_buf += xqc_vint_len(gap_bits);

        xqc_vint_write(dst_buf, acks, acks_bits, xqc_vint_len(acks_bits));
        dst_buf += xqc_vint_len(acks_bits);

        prev_low = range_node->pktno_range.low;

        ++range_count;
        if (range_count >= XQC_MAX_ACK_RANGE_CNT - 1) {
            break;
        }
    }

    if (range_count > 0) {
        *has_gap = 1;

    } else {
        *has_gap = 0;
    }
    xqc_vint_write(p_range_count, range_count, 0, 1);

    if (ecn != NULL) {
        dst_buf = xqc_write_ecn_counts(dst_buf, end, ecn);
        if (dst_buf == NULL) {
            return -XQC_ENOBUF;
        }

    } else if (conn->conn_settings.simulate_ecn) {
        /* append dummy ECN counts for ACK_ECN simulation */
        if ((size_t)(end - dst_buf) < XQC_SIMULATED_ECN_COUNTS_LEN) {
            return -XQC_ENOBUF;
        }
        xqc_memzero(dst_buf, XQC_SIMULATED_ECN_COUNTS_LEN);
        dst_buf += XQC_SIMULATED_ECN_COUNTS_LEN;
    }

    packet_out->po_frame_types |= XQC_FRAME_BIT_ACK;
    return dst_buf - begin;
}

/*
 * Section 4.1 permits previously acknowledged packets too. We retain no
 * ACK history here, so omit samples evicted from the current range list.
 */
static xqc_bool_t
xqc_ack_covers_timestamp(xqc_recv_record_t *record, xqc_packet_number_t pn)
{
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &record->list_head)
    {
        xqc_pktno_range_node_t *node
            = xqc_list_entry(pos, xqc_pktno_range_node_t, list);
        if (pn >= node->pktno_range.low) {
            return pn <= node->pktno_range.high;
        }
    }
    return XQC_FALSE;
}

/*
 * draft-ietf-quic-receive-ts-04, Sections 4.1 and 6.1. Quantize relative
 * times before subtraction so truncation errors do not accumulate. Range
 * starts refer to Largest Acknowledged, even across reordered packets.
 */
static size_t
xqc_write_ack_timestamps(unsigned char *p, const unsigned char *end,
                         xqc_connection_t           *conn,
                         xqc_recv_timestamps_info_t *info,
                         xqc_packet_number_t largest, xqc_recv_record_t *record)
{
    unsigned char *ranges = p++;
    unsigned char *additional = NULL;
    uint64_t       exponent = conn->conn_settings.receive_timestamps_exponent;
    uint64_t       limit = conn->conn_settings.max_receive_timestamps_per_ack;
    uint64_t       previous = XQC_VINT_MAX, previous_pn = 0;
    uint32_t       count = 0;

    *ranges = 0;
    for (uint32_t i = info->cur_len; i && count < limit; --i) {
        xqc_packet_number_t pn;
        xqc_usec_t          time;
        xqc_recv_timestamps_info_fetch(info, i - 1, &pn, &time);

        if (time <= conn->conn_create_time
            || !xqc_ack_covers_timestamp(record, pn))
        {
            continue;
        }

        uint64_t relative = time - conn->conn_create_time;
        uint64_t ticks = relative >> exponent;
        if (!ticks || relative > XQC_VINT_MAX || ticks > previous) {
            continue;
        }

        uint64_t   delta = count ? previous - ticks : ticks;
        xqc_bool_t new_range = !count || pn + 1 != previous_pn;
        size_t     need = xqc_put_varint_len(delta);
        if (new_range) {
            need += xqc_put_varint_len(largest - pn) + 1;
        }
        if (need > (size_t)(end - p)) {
            break;
        }

        if (new_range) {
            p = xqc_put_varint(p, largest - pn);
            additional = p++;
            *additional = 0;
            ++*ranges;

        } else {
            ++*additional;
        }
        p = xqc_put_varint(p, delta);
        previous = ticks;
        previous_pn = pn;
        ++count;
    }

    return count ? (size_t)(p - ranges) : 0;
}

/*
 * Upgrade an already encoded ACK only if a complete report fits. Leave
 * its ranges, delay, path and recovery bookkeeping unchanged on fallback.
 */
size_t
xqc_append_ack_timestamps(xqc_connection_t *conn, xqc_packet_out_t *po,
                          size_t ack_len, xqc_path_ctx_t *path,
                          xqc_recv_record_t  *record,
                          xqc_packet_number_t largest)
{
    if (!conn->remote_settings.max_receive_timestamps_per_ack
        || po->po_pkt.pkt_type != XQC_PTYPE_SHORT_HEADER
        || !xqc_recv_timestamps_info_length(path->recv_ts_info))
    {
        return 0;
    }

    unsigned char *frame = po->po_buf + po->po_used_size;
    xqc_bool_t mp = (po->po_frame_types & XQC_FRAME_BIT_ACK_MP) != 0;
    uint64_t       written = 0;
    if (xqc_vint_read(frame, frame + ack_len, &written) < 0) {
        return 0;
    }

    /* the frame written carries ECN Counts, those received or simulated */
    xqc_bool_t counts = xqc_ack_frame_has_ecn_counts(written);
    xqc_bool_t ecn = counts || conn->conn_settings.simulate_ecn;
    uint64_t   type
        = mp ? XQC_TRANS_FRAME_TYPE_PATH_ACK_TS : XQC_TRANS_FRAME_TYPE_ACK_TS;
    if (ecn) {
        type = mp ? XQC_TRANS_FRAME_TYPE_PATH_ACK_TS_ECN
                  : XQC_TRANS_FRAME_TYPE_ACK_TS_ECN;
    }

    /* ACK_MP already has a four-byte type, but no simulated ECN counts. */
    size_t extra = mp ? 0 : xqc_put_varint_len(type) - 1;
    /* RFC 9000 Section 19.3.2: ECT(0), ECT(1) and ECN-CE, all zero. */
    size_t ecn_len = ecn && !counts ? XQC_SIMULATED_ECN_COUNTS_LEN : 0;
    size_t space = xqc_get_po_remained_size_with_ack_spc(po);
    if (space <= ack_len + extra + ecn_len) {
        return 0;
    }

    size_t len = xqc_write_ack_timestamps(frame + ack_len + extra + ecn_len,
                                          frame + space, conn,
                                          path->recv_ts_info, largest, record);
    if (!len) {
        return 0;
    }

    if (extra) {
        memmove(frame + extra + 1, frame + 1, ack_len - 1);
    }
    xqc_put_varint(frame, type);
    if (ecn_len) {
        xqc_memzero(frame + ack_len, ecn_len);
    }
    xqc_recv_timestamps_info_clear(path->recv_ts_info);
    xqc_log(conn->log, XQC_LOG_DEBUG,
            "|ack_ts_sent|type:%xL|path:%ui|bytes:%uz|", type, path->path_id,
            len);
    return extra + ecn_len + len;
}

/*
 * Parse the shared ACK fields without committing a partial frame. When
 * range_count is not NULL, it receives the ACK Range Count of the frame,
 * which can exceed the ranges that ack_info stores.
 */
static xqc_int_t
xqc_parse_ack_fields(unsigned char **pos, const unsigned char *end,
                     xqc_connection_t *conn, uint64_t frame_type,
                     xqc_ack_info_t *ack_info, uint64_t *range_count)
{
    unsigned char *p = *pos;
    int            vlen;
    uint64_t largest_acked;
    uint64_t ack_range_count;   /* the actual range cnt */
    uint64_t first_ack_range;
    uint64_t range, gap, range_high, range_low, previous_low;

    unsigned n_ranges = 0;      /* the range cnt stored */

    vlen = xqc_vint_read(p, end, &largest_acked);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;
    ack_info->largest_acked = largest_acked;

    vlen = xqc_vint_read(p, end, &ack_info->ack_delay);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    ack_info->ack_delay = xqc_decode_ack_delay(
        ack_info->ack_delay, conn->remote_settings.ack_delay_exponent);

    vlen = xqc_vint_read(p, end, &ack_range_count);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, &first_ack_range);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /*
     * RFC 9000 Section 19.3.1: a negative computed packet number is a
     * FRAME_ENCODING_ERROR.
     */
    if (first_ack_range > largest_acked) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|invalid ACK range|largest_acked:%ui|first_ack_range:%ui|",
                largest_acked, first_ack_range);
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return -XQC_EILLEGAL_FRAME;
    }

    ack_info->ranges[n_ranges].high = largest_acked;
    previous_low = largest_acked - first_ack_range;
    ack_info->ranges[n_ranges].low = previous_low;
    n_ranges++;

    for (int i = 0; i < ack_range_count; ++i) {
        vlen = xqc_vint_read(p, end, &gap);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }
        p += vlen;

        vlen = xqc_vint_read(p, end, &range);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }
        p += vlen;

        if (previous_low < 2 || gap > previous_low - 2) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|invalid ACK gap|previous_low:%ui|gap:%ui|",
                    previous_low, gap);
            XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
            return -XQC_EILLEGAL_FRAME;
        }

        range_high = previous_low - gap - 2;
        if (range > range_high) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|invalid ACK range|range_high:%ui|range:%ui|",
                    range_high, range);
            XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
            return -XQC_EILLEGAL_FRAME;
        }

        range_low = range_high - range;
        if (n_ranges < XQC_MAX_ACK_RANGE_CNT) {
            ack_info->ranges[n_ranges].high = range_high;
            ack_info->ranges[n_ranges].low = range_low;
            n_ranges++;
        }
        previous_low = range_low;
    }

    /* 
     * if the actual ack_range_count plus first ack_range is larger than
     * the XQC_MAX_ACK_RANGE_CNT, ack_info don't have enough space to store
     *  all the ack_ranges
     */
    if (ack_range_count + 1 > XQC_MAX_ACK_RANGE_CNT) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|ACK range exceed XQC_MAX_ACK_RANGE_CNT|");
    }

    ack_info->n_ranges = n_ranges;

    /*
     * RFC 9000 Section 19.3: the ECN Counts that follow the ACK Ranges serve
     * endpoints that have enabled ECN for the packets they send, which
     * validate them (Section 13.4.2.1); they are also read so that the next
     * field or frame starts after them.
     */
    ack_info->ecn_present = xqc_ack_frame_has_ecn_counts(frame_type);
    if (ack_info->ecn_present) {
        if (!xqc_parse_ecn_counts(&p, end, &ack_info->ecn)) {
            return -XQC_EVINTREAD;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG,
                "|ACK_ECN frame ECN counts consumed|type:%xL|ect0:%ui"
                "|ect1:%ui|ce:%ui|",
                frame_type, ack_info->ecn.ect0, ack_info->ecn.ect1,
                ack_info->ecn.ce);
    }

    if (range_count != NULL) {
        *range_count = ack_range_count;
    }
    *pos = p;
    return XQC_OK;
}

xqc_int_t
xqc_parse_ack_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
                    xqc_ack_info_t *ack_info)
{
    uint64_t       type;
    unsigned char *p = packet_in->pos;
    int            len = xqc_vint_read(p, packet_in->last, &type);
    if (len < 0) {
        return -XQC_EVINTREAD;
    }
    p += len;

    ack_info->path_id = XQC_INITIAL_PATH_ID;
    ack_info->pns = packet_in->pi_pkt.pkt_pns;
    xqc_int_t ret
        = xqc_parse_ack_fields(&p, packet_in->last, conn, type, ack_info, NULL);
    if (ret != XQC_OK) {
        return ret;
    }

    packet_in->pos = p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_ACK;
    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_ACK, ack_info);
    return XQC_OK;
}


static int
xqc_read_ack_varint(unsigned char **pos, const unsigned char *end,
                    uint64_t *value)
{
    int len = xqc_vint_read(*pos, end, value);
    if (len < 0) {
        return -XQC_EVINTREAD;
    }
    *pos += len;
    return XQC_OK;
}

/* draft-ietf-quic-receive-ts-04, Sections 4, 4.1, 5, 6 and 6.1. */
xqc_int_t
xqc_parse_ack_timestamps(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
                         xqc_ack_info_t           *ack,
                         xqc_ack_timestamp_info_t *timestamps)
{
    unsigned char       *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t             type, ranges, gap, additional, delta;
    uint64_t exponent = conn->local_settings.receive_timestamps_exponent;
    uint64_t limit = conn->local_settings.max_receive_timestamps_per_ack;
    uint64_t time = 0;
    uint32_t count = 0;

    timestamps->report_num = 0;
    if (xqc_read_ack_varint(&p, end, &type) != XQC_OK) {
        goto malformed;
    }

    xqc_bool_t mp = type == XQC_TRANS_FRAME_TYPE_PATH_ACK_TS
                    || type == XQC_TRANS_FRAME_TYPE_PATH_ACK_TS_ECN;
    if (packet_in->pi_pkt.pkt_type != XQC_PTYPE_SHORT_HEADER || !limit
        || (mp && conn->enable_multipath != XQC_CONN_MP_ENABLED))
    {
        goto violation;
    }

    ack->path_id = XQC_INITIAL_PATH_ID;
    ack->pns = XQC_PNS_APP_DATA;
    if (mp && xqc_read_ack_varint(&p, end, &ack->path_id) != XQC_OK) {
        goto malformed;
    }
    if (xqc_parse_ack_fields(&p, end, conn, type, ack, NULL) != XQC_OK
        || xqc_read_ack_varint(&p, end, &ranges) != XQC_OK)
    {
        goto malformed;
    }

    limit = xqc_min(limit, XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH);
    if (ranges > limit) {
        goto violation;
    }
    for (uint64_t i = 0; i < ranges; ++i) {
        if (xqc_read_ack_varint(&p, end, &gap) != XQC_OK
            || xqc_read_ack_varint(&p, end, &additional) != XQC_OK)
        {
            goto malformed;
        }
        if (additional >= limit - count) {
            goto violation;
        }
        if (gap > ack->largest_acked || additional > ack->largest_acked - gap) {
            goto malformed;
        }

        uint64_t first = ack->largest_acked - gap;
        for (uint64_t j = 0; j <= additional; ++j) {
            if (xqc_read_ack_varint(&p, end, &delta) != XQC_OK
                || delta > (XQC_VINT_MAX >> exponent))
            {
                goto malformed;
            }
            delta <<= exponent;
            if (count && delta > time) {
                goto malformed;
            }
            time = count ? time - delta : delta;
            timestamps->pkt_nums[count] = first - j;
            timestamps->recv_ts[count++] = time;
        }
    }

    timestamps->report_num = count;
    packet_in->pos = p;
    packet_in->pi_frame_types |= mp ? XQC_FRAME_BIT_ACK_MP : XQC_FRAME_BIT_ACK;
    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED,
                  mp ? XQC_FRAME_ACK_MP : XQC_FRAME_ACK, ack);
    xqc_log(conn->log, XQC_LOG_DEBUG,
            "|ack_ts_received|type:%xL|path:%ui|report_num:%ud|", type,
            ack->path_id, count);
    return XQC_OK;

violation:
    XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
    return -XQC_EPROTO;

malformed:
    XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
    return -XQC_EILLEGAL_FRAME;
}

/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                         Error Code (i)                      ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       [ Frame Type (i) ]                    ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                    Reason Phrase Length (i)                 ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Reason Phrase (*)                    ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_conn_close_frame(xqc_packet_out_t *packet_out, 
    uint64_t err_code, int is_app, int frame_type,
    const unsigned char *reason, size_t reason_len)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    size_t remained = xqc_get_po_remained_size(packet_out);

    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    unsigned reason_len_bits = 0;
    unsigned err_code_len_bits = xqc_vint_get_2bit(err_code);

    size_t need = 1
                  + xqc_vint_len(err_code_len_bits)
                  + (is_app ? 0 : xqc_vint_len(frame_type_bits))
                  + xqc_vint_len(reason_len_bits);
    if (need > remained) {
        return -XQC_ENOBUF;
    }

    if (reason == NULL
        || reason_len > XQC_MAX_CONN_CLOSE_REASON_LEN
        || reason_len > remained - need)
    {
        reason_len = 0;

    } else {
        reason_len_bits = xqc_vint_get_2bit(reason_len);
        need += xqc_vint_len(reason_len_bits) - 1 + reason_len;
        if (need > remained) {
            reason_len = 0;
            reason_len_bits = 0;
        }
    }

    if (is_app) {
        *dst_buf++ = 0x1d;

    } else {
        *dst_buf++ = 0x1c;
    }

    xqc_vint_write(dst_buf, err_code, err_code_len_bits, xqc_vint_len(err_code_len_bits));
    dst_buf += xqc_vint_len(err_code_len_bits);

    if (!is_app) {
        xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
        dst_buf += xqc_vint_len(frame_type_bits);
    }

    xqc_vint_write(dst_buf, reason_len, reason_len_bits, xqc_vint_len(reason_len_bits));
    dst_buf += xqc_vint_len(reason_len_bits);

    if (reason_len > 0) {
        memcpy(dst_buf, reason, reason_len);
        dst_buf += reason_len;
    }

    packet_out->po_frame_types |= XQC_FRAME_BIT_CONNECTION_CLOSE;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_conn_close_frame(xqc_packet_in_t *packet_in, uint64_t *err_code, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;
    uint64_t reason_len;
    uint64_t frame_type;

    vlen = xqc_vint_read(p, end, err_code);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    if (first_byte == 0x1c) {
        vlen = xqc_vint_read(p, end, &frame_type);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }
        p += vlen;
    }

    vlen = xqc_vint_read(p, end, &reason_len);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    if (reason_len > (uint64_t) (end - p)) {
        return -XQC_EILLEGAL_FRAME;
    }

    p += reason_len;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_CONNECTION_CLOSE;

    /*
     * RFC 9000 Section 19.19: the frame type selects the error-code
     * namespace. Preserve it because transport CRYPTO_ERROR values overlap
     * application error-code ranges.
     */
    if (conn->conn_err_type == XQC_CONN_ERR_TYPE_UNKNOWN) {
        conn->conn_err_type = first_byte == 0x1c
                              ? XQC_CONN_ERR_TYPE_TRANSPORT
                              : XQC_CONN_ERR_TYPE_APPLICATION;
    }

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED,
                  XQC_FRAME_CONNECTION_CLOSE, *err_code, reason_len);
    return XQC_OK;
}

/*
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Stream ID (i)                        ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                  Application Error Code (i)                 ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Final Size (i)                       ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

 */
ssize_t
xqc_gen_reset_stream_frame(xqc_packet_out_t *packet_out, xqc_stream_id_t stream_id,
    uint64_t err_code, uint64_t final_size)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    unsigned final_size_bits = xqc_vint_get_2bit(final_size);
    unsigned stream_id_bits = xqc_vint_get_2bit(stream_id);
    unsigned err_code_bits = xqc_vint_get_2bit(err_code);

    unsigned need = 1
                    + xqc_vint_len(stream_id_bits)
                    + xqc_vint_len(err_code_bits)
                    + xqc_vint_len(final_size_bits)
                    ;
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }

    *dst_buf++ = 0x04;

    xqc_vint_write(dst_buf, stream_id, stream_id_bits, xqc_vint_len(stream_id_bits));
    dst_buf += xqc_vint_len(stream_id_bits);

    xqc_vint_write(dst_buf, err_code, err_code_bits, xqc_vint_len(err_code_bits));
    dst_buf += xqc_vint_len(err_code_bits);

    xqc_vint_write(dst_buf, final_size, final_size_bits, xqc_vint_len(final_size_bits));
    dst_buf += xqc_vint_len(final_size_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_RESET_STREAM;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_reset_stream_frame(xqc_packet_in_t *packet_in, xqc_stream_id_t *stream_id,
    uint64_t *err_code, uint64_t *final_size, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, stream_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* RFC 9000 19.4: reject RESET_STREAM on a send-only stream */
    if (xqc_stream_is_send_only(conn->conn_type, *stream_id)) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|RESET_STREAM on send-only stream|stream_id:%ui|", *stream_id);
        XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
        return -XQC_EPROTO;
    }

    vlen = xqc_vint_read(p, end, err_code);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, final_size);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_RESET_STREAM;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_RESET_STREAM, *stream_id, *err_code, *final_size);
    return XQC_OK;
}

/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Stream ID (i)                        ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                  Application Error Code (i)                 ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_stop_sending_frame(xqc_packet_out_t *packet_out, xqc_stream_id_t stream_id,
    uint64_t err_code)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    unsigned stream_id_bits = xqc_vint_get_2bit(stream_id);
    unsigned err_code_bits = xqc_vint_get_2bit(err_code);

    unsigned need = 1
                    + xqc_vint_len(stream_id_bits)
                    + xqc_vint_len(err_code_bits)
                    ;
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }

    *dst_buf++ = 0x05;

    xqc_vint_write(dst_buf, stream_id, stream_id_bits, xqc_vint_len(stream_id_bits));
    dst_buf += xqc_vint_len(stream_id_bits);

    xqc_vint_write(dst_buf, err_code, err_code_bits, xqc_vint_len(err_code_bits));
    dst_buf += xqc_vint_len(err_code_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_STOP_SENDING;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_stop_sending_frame(xqc_packet_in_t *packet_in, xqc_stream_id_t *stream_id,
    uint64_t *err_code, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, stream_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* RFC 9000 19.5: reject STOP_SENDING on a recv-only stream */
    if (xqc_stream_is_recv_only(conn->conn_type, *stream_id)) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|STOP_SENDING on recv-only stream|stream_id:%ui|", *stream_id);
        XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
        return -XQC_EPROTO;
    }

    vlen = xqc_vint_read(p, end, err_code);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_STOP_SENDING;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_STOP_SENDING, *stream_id, *err_code);
    return XQC_OK;
}

/*
 *     0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       Data Limit (i)                        ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_data_blocked_frame(xqc_packet_out_t *packet_out, uint64_t data_limit)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x14;

    unsigned data_limit_bits = xqc_vint_get_2bit(data_limit);
    xqc_vint_write(dst_buf, data_limit, data_limit_bits, xqc_vint_len(data_limit_bits));
    dst_buf += xqc_vint_len(data_limit_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_DATA_BLOCKED;

    return dst_buf - begin;
}

xqc_int_t
xqc_parse_data_blocked_frame(xqc_packet_in_t *packet_in, uint64_t *data_limit, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, data_limit);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_DATA_BLOCKED;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_DATA_BLOCKED, *data_limit);
    return XQC_OK;
}


/*
 *     0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Stream ID (i)                        ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                    Stream Data Limit (i)                    ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_stream_data_blocked_frame(xqc_packet_out_t *packet_out, xqc_stream_id_t stream_id, uint64_t stream_data_limit)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x15;

    unsigned stream_id_bits = xqc_vint_get_2bit(stream_id);
    unsigned data_limit_bits = xqc_vint_get_2bit(stream_data_limit);

    xqc_vint_write(dst_buf, stream_id, stream_id_bits, xqc_vint_len(stream_id_bits));
    dst_buf += xqc_vint_len(stream_id_bits);

    xqc_vint_write(dst_buf, stream_data_limit, data_limit_bits, xqc_vint_len(data_limit_bits));
    dst_buf += xqc_vint_len(data_limit_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_STREAM_DATA_BLOCKED;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_stream_data_blocked_frame(xqc_packet_in_t *packet_in, xqc_stream_id_t *stream_id, uint64_t *stream_data_limit, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, stream_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, stream_data_limit);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_STREAM_DATA_BLOCKED;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_STREAM_DATA_BLOCKED, *stream_id, *stream_data_limit);
    return XQC_OK;
}

/*
 *  0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Stream Limit (i)                     ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_streams_blocked_frame(xqc_packet_out_t *packet_out, uint64_t stream_limit, int bidirectional)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    if (bidirectional) {
        *dst_buf++ = 0x16;

    } else {
        *dst_buf++ = 0x17;
    }

    unsigned stream_limit_bits = xqc_vint_get_2bit(stream_limit);
    xqc_vint_write(dst_buf, stream_limit, stream_limit_bits, xqc_vint_len(stream_limit_bits));
    dst_buf += xqc_vint_len(stream_limit_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_STREAMS_BLOCKED;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_streams_blocked_frame(xqc_packet_in_t *packet_in, uint64_t *stream_limit, int *bidirectional, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    if (first_byte == 0x16) {
        *bidirectional = 1;

    } else {
        *bidirectional = 0;
    }

    vlen = xqc_vint_read(p, end, stream_limit);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_STREAMS_BLOCKED;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_STREAMS_BLOCKED, *bidirectional, *stream_limit);
    return XQC_OK;
}

/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Maximum Data (i)                     ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_max_data_frame(xqc_packet_out_t *packet_out, uint64_t max_data)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x10;

    unsigned max_data_bits = xqc_vint_get_2bit(max_data);
    xqc_vint_write(dst_buf, max_data, max_data_bits, xqc_vint_len(max_data_bits));
    dst_buf += xqc_vint_len(max_data_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_MAX_DATA;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_max_data_frame(xqc_packet_in_t *packet_in, uint64_t *max_data, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, max_data);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_MAX_DATA;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_MAX_DATA, *max_data);
    return XQC_OK;
}

/*
 *     0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                        Stream ID (i)                        ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                    Maximum Stream Data (i)                  ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_max_stream_data_frame(xqc_packet_out_t *packet_out, xqc_stream_id_t stream_id, uint64_t max_stream_data)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x11;

    unsigned stream_id_bits = xqc_vint_get_2bit(stream_id);
    unsigned max_stream_data_bits = xqc_vint_get_2bit(max_stream_data);

    xqc_vint_write(dst_buf, stream_id, stream_id_bits, xqc_vint_len(stream_id_bits));
    dst_buf += xqc_vint_len(stream_id_bits);

    xqc_vint_write(dst_buf, max_stream_data, max_stream_data_bits, xqc_vint_len(max_stream_data_bits));
    dst_buf += xqc_vint_len(max_stream_data_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_MAX_STREAM_DATA;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_max_stream_data_frame(xqc_packet_in_t *packet_in, xqc_stream_id_t *stream_id, uint64_t *max_stream_data, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, stream_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* RFC 9000 Section 19.10: a receiver cannot grant itself send credit. */
    if (xqc_stream_is_recv_only(conn->conn_type, *stream_id)) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|MAX_STREAM_DATA on recv-only stream|stream_id:%ui|",
                *stream_id);
        XQC_CONN_ERR(conn, TRA_STREAM_STATE_ERROR);
        return -XQC_EPROTO;
    }

    vlen = xqc_vint_read(p, end, max_stream_data);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_MAX_STREAM_DATA;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_MAX_STREAM_DATA, *stream_id, *max_stream_data);
    return XQC_OK;
}

/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                     Maximum Streams (i)                     ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_max_streams_frame(xqc_packet_out_t *packet_out, uint64_t max_streams, int bidirectional)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    if (bidirectional) {
        *dst_buf++ = 0x12;

    } else {
        *dst_buf++ = 0x13;
    }

    unsigned max_streams_bits = xqc_vint_get_2bit(max_streams);
    xqc_vint_write(dst_buf, max_streams, max_streams_bits, xqc_vint_len(max_streams_bits));
    dst_buf += xqc_vint_len(max_streams_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_MAX_STREAMS;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_max_streams_frame(xqc_packet_in_t *packet_in, uint64_t *max_streams, int *bidirectional, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    if (first_byte == 0x12) {
        *bidirectional = 1;

    } else {
        *bidirectional = 0;
    }

    vlen = xqc_vint_read(p, end, max_streams);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_MAX_STREAMS;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_MAX_STREAMS,
                  *bidirectional, *max_streams);
    return XQC_OK;
}

/*
 *     0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                     Token Length (i)  ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                            Token (*)                        ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
 */
ssize_t
xqc_gen_new_token_frame(xqc_packet_out_t *packet_out, const unsigned char *token, unsigned token_len)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x07;

    unsigned token_len_bits = xqc_vint_get_2bit(token_len);
    xqc_vint_write(dst_buf, token_len, token_len_bits, xqc_vint_len(token_len_bits));
    dst_buf += xqc_vint_len(token_len_bits);

    if (1
        + xqc_vint_len(token_len_bits)
        + token_len
        > xqc_get_po_remained_size(packet_out))
    {
        return -XQC_ENOBUF;
    }
    xqc_memcpy(dst_buf, token, token_len);
    dst_buf += token_len;

    packet_out->po_frame_types |= XQC_FRAME_BIT_NEW_TOKEN;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_new_token_frame(xqc_packet_in_t *packet_in, unsigned char *token, unsigned *token_len, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;
    uint64_t recv_token_len;

    vlen = xqc_vint_read(p, end, &recv_token_len);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    if (recv_token_len == 0) {
        return -XQC_EPROTO;
    }
    p += vlen;

    if (recv_token_len > *token_len) {
        return -XQC_ENOBUF;
    }
    if (p + recv_token_len > end) {
        return -XQC_EILLEGAL_FRAME;
    }
    xqc_memcpy(token, p, recv_token_len);
    *token_len = recv_token_len;
    p += recv_token_len;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_NEW_TOKEN;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_NEW_TOKEN, recv_token_len, token);
    return XQC_OK;
}


ssize_t
xqc_gen_handshake_done_frame(xqc_packet_out_t *packet_out)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    unsigned need = 1; /* only need 1 byte */
    
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }
    *dst_buf++ = 0x1e;
    
    packet_out->po_frame_types |= XQC_FRAME_BIT_HANDSHAKE_DONE;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_handshake_done_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn)
{
    ++packet_in->pos;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_HANDSHAKE_DONE;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_HANDSHAKE_DONE);
    return XQC_OK;
}

/*
 * https://www.rfc-editor.org/rfc/rfc9000.html#section-19.15
 *
 * NEW_CONNECTION_ID Frame {
 *    Type (i) = 0x18,
 *    Sequence Number (i),
 *    Retire Prior To (i),
 *    Length (8),
 *    Connection ID (8..160),
 *    Stateless Reset Token (128),
 * }
 *
 *               Figure 39: NEW_CONNECTION_ID Frame Format
 * */
ssize_t
xqc_gen_new_conn_id_frame(xqc_packet_out_t *packet_out, xqc_cid_t *new_cid,
    uint64_t retire_prior_to, const uint8_t *sr_token)
{
    uint64_t cid_len = new_cid->cid_len;

    /* RFC 9000 Section 19.15 requires CID lengths from 1 to 20. */
    if (cid_len == 0 || cid_len > XQC_MAX_CID_LEN) {
        return -XQC_EPARAM;
    }

    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x18;

    unsigned sequence_number_bits = xqc_vint_get_2bit(new_cid->cid_seq_num);
    unsigned retire_prior_to_bits = xqc_vint_get_2bit(retire_prior_to);
    uint8_t cid_len_bits = xqc_vint_get_2bit(cid_len);

    xqc_vint_write(dst_buf, new_cid->cid_seq_num, 
                   sequence_number_bits, xqc_vint_len(sequence_number_bits));
    dst_buf += xqc_vint_len(sequence_number_bits);

    xqc_vint_write(dst_buf, retire_prior_to, retire_prior_to_bits, xqc_vint_len(retire_prior_to_bits));
    dst_buf += xqc_vint_len(retire_prior_to_bits);

    xqc_vint_write(dst_buf, cid_len, cid_len_bits, xqc_vint_len(cid_len_bits));
    dst_buf += xqc_vint_len(cid_len_bits);

    xqc_memcpy(dst_buf, new_cid->cid_buf, new_cid->cid_len);
    dst_buf += new_cid->cid_len;

    if (sr_token) {
        xqc_memcpy(dst_buf, sr_token, XQC_STATELESS_RESET_TOKENLEN);
        dst_buf += XQC_STATELESS_RESET_TOKENLEN;
    }

    packet_out->po_frame_types |= XQC_FRAME_BIT_NEW_CONNECTION_ID;

    return dst_buf - begin;
}

/*
 * https://datatracker.ietf.org/doc/html/rfc9000#section-19.15
 *
 * NEW_CONNECTION_ID Frame {
 *    Type (i) = 0x18,
 *    Sequence Number (i),
 *    Retire Prior To (i),
 *    Length (8),
 *    Connection ID (8..160),
 *    Stateless Reset Token (128),
 * }
 *
 *               Figure 39: NEW_CONNECTION_ID Frame Format
 * */
xqc_int_t
xqc_parse_new_conn_id_frame(xqc_packet_in_t *packet_in, xqc_cid_t *new_cid, uint64_t *retire_prior_to, xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    /* Sequence Number (i) */
    vlen = xqc_vint_read(p, end, &new_cid->cid_seq_num);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Retire Prior To (i) */
    vlen = xqc_vint_read(p, end, retire_prior_to);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Length (8) */
    if (p >= end) {
        return -XQC_EPROTO;
    }
    new_cid->cid_len = *p++;
    if (new_cid->cid_len < 1 || new_cid->cid_len > XQC_MAX_CID_LEN) {
        /*
         * RFC 9000 §19.15: "Values less than 1 and greater than 20 are
         * invalid and MUST be treated as a connection error of type
         * FRAME_ENCODING_ERROR."
         */
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return -XQC_EPROTO;
    }

    /* Connection ID (8..160) */
    if (end - p < new_cid->cid_len) {
        return -XQC_EPROTO;
    }
    xqc_memcpy(new_cid->cid_buf, p, new_cid->cid_len);
    p += new_cid->cid_len;

    /* Stateless Reset Token (128) */
    if (end - p < XQC_STATELESS_RESET_TOKENLEN) {
        return -XQC_EPROTO;
    }
    xqc_memcpy(new_cid->sr_token, p, XQC_STATELESS_RESET_TOKENLEN);
    p += XQC_STATELESS_RESET_TOKENLEN;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_NEW_CONNECTION_ID;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED,
                  XQC_FRAME_NEW_CONNECTION_ID, new_cid, *retire_prior_to);
    return XQC_OK;
}

/*
 * https://datatracker.ietf.org/doc/html/rfc9000#section-19.16
 *
 * RETIRE_CONNECTION_ID Frame {
 *    Type (i) = 0x19,
 *    Sequence Number (i),
 * }
 *
 *               Figure 40: RETIRE_CONNECTION_ID Frame Format
 * */
ssize_t
xqc_gen_retire_conn_id_frame(xqc_packet_out_t *packet_out, uint64_t seq_num)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    *dst_buf++ = 0x19;

    unsigned sequence_number_bits = xqc_vint_get_2bit(seq_num);

    xqc_vint_write(dst_buf, seq_num, sequence_number_bits, xqc_vint_len(sequence_number_bits));
    dst_buf += xqc_vint_len(sequence_number_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_RETIRE_CONNECTION_ID;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_retire_conn_id_frame(xqc_packet_in_t *packet_in, uint64_t *seq_num)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    int vlen;

    vlen = xqc_vint_read(p, end, seq_num);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_RETIRE_CONNECTION_ID;

    return XQC_OK;
}


/*
 * https://datatracker.ietf.org/doc/html/rfc9000#section-19.17
 *
 * PATH_CHALLENGE Frame {
 *    Type (i) = 0x1a,
 *    Data (64),
 * }
 *
 *               Figure 41: PATH_CHALLENGE Frame Format
 */

ssize_t
xqc_gen_path_challenge_frame(xqc_packet_out_t *packet_out, unsigned char *data)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    unsigned need = 0;

    uint64_t frame_type = 0x1a;
    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    need = xqc_vint_len(frame_type_bits) + XQC_PATH_CHALLENGE_DATA_LEN;

    /* check packout_out have enough buffer length */
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }

    /* Type(i) */
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    /* Data (64) */
    xqc_memcpy(dst_buf, data, XQC_PATH_CHALLENGE_DATA_LEN);
    dst_buf += XQC_PATH_CHALLENGE_DATA_LEN;

    packet_out->po_frame_types |= XQC_FRAME_BIT_PATH_CHALLENGE;

    return dst_buf - begin;
}

xqc_int_t
xqc_parse_path_challenge_frame(xqc_packet_in_t *packet_in, unsigned char *data)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    if (end - p < XQC_PATH_CHALLENGE_DATA_LEN) {
        return -XQC_EVINTREAD;
    }
    xqc_memcpy(data, p, XQC_PATH_CHALLENGE_DATA_LEN);
    p += XQC_PATH_CHALLENGE_DATA_LEN;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_PATH_CHALLENGE;

    return XQC_OK;
}

/*
 * https://datatracker.ietf.org/doc/html/rfc9000#section-19.18
 *
 * PATH_RESPONSE Frame {
 *    Type (i) = 0x1b,
 *    Data (64),
 * }
 *
 *               Figure 42: PATH_RESPONSE Frame Format
 */

ssize_t
xqc_gen_path_response_frame(xqc_packet_out_t *packet_out, unsigned char *data)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    unsigned need = 0;

    uint64_t frame_type = 0x1b;
    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    need = xqc_vint_len(frame_type_bits) + XQC_PATH_CHALLENGE_DATA_LEN;

    /* check packout_out have enough buffer length */
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }

    /* Type(i) */
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    /* Data (64) */
    xqc_memcpy(dst_buf, data, XQC_PATH_CHALLENGE_DATA_LEN);
    dst_buf += XQC_PATH_CHALLENGE_DATA_LEN;

    packet_out->po_frame_types |= XQC_FRAME_BIT_PATH_RESPONSE;

    return dst_buf - begin;
}

xqc_int_t
xqc_parse_path_response_frame(xqc_packet_in_t *packet_in, unsigned char *data)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    const unsigned char first_byte = *p++;

    if (end - p < XQC_PATH_CHALLENGE_DATA_LEN) {
        return -XQC_EVINTREAD;
    }

    xqc_memcpy(data, p, XQC_PATH_CHALLENGE_DATA_LEN);
    p += XQC_PATH_CHALLENGE_DATA_LEN;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_PATH_RESPONSE;

    return XQC_OK;
}

/*
 * https://datatracker.ietf.org/doc/html/draft-ietf-quic-multipath-05#name-ack_mp-frame
 *
 * ACK_MP Frame {
 *    Type (i) = TBD-00..TBD-01 ,
 *    Path ID (i),
 *    Largest Acknowledged (i),
 *    ACK Delay (i),
 *    ACK Range Count (i),
 *    First ACK Range (i),
 *    ACK Range (..) ...,
 *    [ECN Counts (..)],
 * }
 *
 *               Figure 6: ACK_MP Frame Format
 */

ssize_t
xqc_gen_ack_mp_frame(xqc_connection_t *conn, uint64_t path_id,
                     xqc_packet_out_t *packet_out, xqc_usec_t now,
                     int ack_delay_exponent, xqc_recv_record_t *recv_record,
                     const xqc_ecn_counts_t *ecn,
                     xqc_usec_t largest_pkt_recv_time, int *has_gap,
                     xqc_packet_number_t *largest_ack)
{
    uint64_t frame_type;

    /* draft-ietf-quic-multipath-10 Section 7.1: with ECN Counts, 0x15228c01 */
    ecn = xqc_ack_ecn_counts(ecn);
    if (conn->conn_settings.multipath_version >= XQC_MULTIPATH_10) {
        frame_type = ecn != NULL ? XQC_TRANS_FRAME_TYPE_MP_ACK1
                                 : XQC_TRANS_FRAME_TYPE_MP_ACK0;

    } else {
        return -XQC_EMP_INVALID_MP_VERTION;
    }

    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    size_t dst_buf_len = xqc_get_po_remained_size_with_ack_spc(packet_out);

    xqc_packet_number_t largest_recv, prev_low;
    xqc_usec_t ack_delay;

    const unsigned char *begin = dst_buf;
    const unsigned char *end = dst_buf + dst_buf_len;
    unsigned char *p_range_count;
    unsigned range_count = 0, gap_bits, acks_bits, need;
    uint64_t first_ack_range, gap, acks;

    xqc_list_head_t *pos, *next;
    xqc_pktno_range_node_t *range_node;

    xqc_pktno_range_node_t *first_range = NULL;
    xqc_list_for_each_safe(pos, next, &recv_record->list_head) {
        first_range = xqc_list_entry(pos, xqc_pktno_range_node_t, list);
        break;
    }

    if (first_range == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|recv_record empty|");
        return -XQC_ENULLPTR;
    }

    /* 0 if the clock went back since the packet was received */
    ack_delay = now > largest_pkt_recv_time ? now - largest_pkt_recv_time : 0;
    /*
     * Because the receiver doesn't use the ACK Delay for Initial and Handshake packets,
     * a sender SHOULD send a value of 0.
     */
    if (packet_out->po_pkt.pkt_pns == XQC_PNS_INIT || packet_out->po_pkt.pkt_pns == XQC_PNS_HSK) {
        ack_delay = 0;
    }

    largest_recv = first_range->pktno_range.high;
    first_ack_range = largest_recv - first_range->pktno_range.low;
    prev_low = first_range->pktno_range.low;

    xqc_log(conn->log, XQC_LOG_DEBUG, "|largest_recv:%ui|ack_delay:%ui|first_ack_range:%ui|largest_pkt_recv_time:%ui|",
            largest_recv, ack_delay, first_ack_range, largest_pkt_recv_time);

    ack_delay = ack_delay >> ack_delay_exponent;

    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    unsigned path_id_bits = xqc_vint_get_2bit(path_id);
    unsigned largest_recv_bits = xqc_vint_get_2bit(largest_recv);
    unsigned ack_delay_bits = xqc_vint_get_2bit(ack_delay);
    unsigned first_ack_range_bits = xqc_vint_get_2bit(first_ack_range);

    need = + xqc_vint_len(frame_type_bits)
           + xqc_vint_len(path_id_bits)
           + xqc_vint_len(largest_recv_bits)
           + xqc_vint_len(ack_delay_bits)
           + 1  /* range_count */
           + xqc_vint_len(first_ack_range_bits);

    if (dst_buf + need > end) {
        return -XQC_ENOBUF;
    }

    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    xqc_vint_write(dst_buf, path_id, path_id_bits, xqc_vint_len(path_id_bits));
    dst_buf += xqc_vint_len(path_id_bits);

    xqc_vint_write(dst_buf, largest_recv, largest_recv_bits, xqc_vint_len(largest_recv_bits));
    dst_buf += xqc_vint_len(largest_recv_bits);

    *largest_ack = largest_recv;

    xqc_vint_write(dst_buf, ack_delay, ack_delay_bits, xqc_vint_len(ack_delay_bits));
    dst_buf += xqc_vint_len(ack_delay_bits);

    p_range_count = dst_buf;
    dst_buf += 1;   /* max range_count 63, 1 byte */

    xqc_vint_write(dst_buf, first_ack_range, first_ack_range_bits, xqc_vint_len(first_ack_range_bits));
    dst_buf += xqc_vint_len(first_ack_range_bits);

    int is_first = 1;
    xqc_list_for_each_safe(pos, next, &recv_record->list_head) {    /* from second node */
        range_node = xqc_list_entry(pos, xqc_pktno_range_node_t, list);

        xqc_log(conn->log, XQC_LOG_DEBUG, "|high:%ui|low:%ui|pkt_pns:%d|",
                range_node->pktno_range.high, range_node->pktno_range.low,
                packet_out->po_pkt.pkt_pns);

        if (is_first) {
            is_first = 0;
            continue;
        }

        gap = prev_low - range_node->pktno_range.high - 2;
        acks = range_node->pktno_range.high - range_node->pktno_range.low;

        gap_bits = xqc_vint_get_2bit(gap);
        acks_bits = xqc_vint_get_2bit(acks);

        need = xqc_vint_len(gap_bits) + xqc_vint_len(acks_bits);
        if (dst_buf + need > end) {
            return -XQC_ENOBUF;
        }

        xqc_vint_write(dst_buf, gap, gap_bits, xqc_vint_len(gap_bits));
        dst_buf += xqc_vint_len(gap_bits);

        xqc_vint_write(dst_buf, acks, acks_bits, xqc_vint_len(acks_bits));
        dst_buf += xqc_vint_len(acks_bits);

        prev_low = range_node->pktno_range.low;

        ++range_count;

        if (range_count >= XQC_MAX_ACK_RANGE_CNT - 1) {
            break;
        }
    }

    if (range_count > 0) {
        *has_gap = 1;
    } else {
        *has_gap = 0;
    }
    xqc_vint_write(p_range_count, range_count, 0, 1);

    if (ecn != NULL) {
        dst_buf = xqc_write_ecn_counts(dst_buf, end, ecn);
        if (dst_buf == NULL) {
            return -XQC_ENOBUF;
        }
    }

    packet_out->po_frame_types |= XQC_FRAME_BIT_ACK_MP;
    xqc_log_mp_frame(
        conn, packet_out, NULL, .type = XQC_FRAME_ACK_MP, .path_id = path_id,
        .record = recv_record, .count = range_count + 1,
        .delay = xqc_decode_ack_delay(ack_delay, ack_delay_exponent));
    return dst_buf - begin;
}

/*
 * draft-ietf-quic-multipath-10 Section 7.1: an ACK_MP frame is an ACK frame
 * with a Path Identifier after the Type, parsed as one: a negative packet
 * number is a FRAME_ENCODING_ERROR (RFC 9000 Section 19.3.1), and the type
 * 0x15228c01 ends with ECN Counts.
 */
xqc_int_t
xqc_parse_ack_mp_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
                       uint64_t *path_id, xqc_ack_info_t *ack_info)
{
    unsigned char       *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t             frame_type;
    uint64_t             ack_range_count;
    xqc_int_t            ret;
    int                  vlen;

    vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, path_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    ack_info->path_id = *path_id;
    ack_info->pns = packet_in->pi_pkt.pkt_pns;
    ret = xqc_parse_ack_fields(&p, end, conn, frame_type, ack_info,
                               &ack_range_count);
    if (ret != XQC_OK) {
        return ret;
    }

    packet_in->pos = p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_ACK_MP;

    /* ACK1 has no decoded ECN counters here. */
    if (frame_type == XQC_TRANS_FRAME_TYPE_MP_ACK0) {
        xqc_log_mp_frame(conn, NULL, packet_in, .type = XQC_FRAME_ACK_MP,
                         .path_id = *path_id, .ack = ack_info,
                         .count = ack_range_count + 1,
                         .delay = ack_info->ack_delay);
    }
    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_ACK_MP, ack_info);
    return XQC_OK;
}


/*
 * PATH_ABANDON Frame {
 *    Type (i) = TBD-03,
 *    Path ID (i),
 *    Error Code (i),
 *    Reason Phrase Length (i),
 *    Reason Phrase (..),
 * }
 *
 */

ssize_t
xqc_gen_path_abandon_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out,
    uint64_t path_id, uint64_t error_code)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    unsigned need, po_remained_size;
    uint64_t frame_type;

    need = po_remained_size = 0;
    
    if (conn->conn_settings.multipath_version >= XQC_MULTIPATH_10) {
        /* same frame type in 05 and 06 */
        frame_type = XQC_TRANS_FRAME_TYPE_MP_ABANDON;

    } else {
        return -XQC_EMP_INVALID_MP_VERTION;
    }

    uint64_t reason_len = 0;
    uint8_t *reason = NULL;

    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    unsigned path_id_bits = xqc_vint_get_2bit(path_id);
    unsigned error_code_bits = xqc_vint_get_2bit(error_code);
    unsigned reason_len_bits = xqc_vint_get_2bit(reason_len);

    need = xqc_vint_len(frame_type_bits)
           + xqc_vint_len(path_id_bits)
           + xqc_vint_len(error_code_bits)
           + xqc_vint_len(reason_len_bits)
           + reason_len;

    po_remained_size = xqc_get_po_remained_size(packet_out);

    /* check packout_out have enough buffer length */
    if (need > po_remained_size) {
        return -XQC_ENOBUF;
    }

    /* Type(i) */
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    /* Path ID (i) */
    xqc_vint_write(dst_buf, path_id, path_id_bits, xqc_vint_len(path_id_bits));
    dst_buf += xqc_vint_len(path_id_bits);

    /* Error Code (i) */
    xqc_vint_write(dst_buf, error_code, error_code_bits, xqc_vint_len(error_code_bits));
    dst_buf += xqc_vint_len(error_code_bits);

    /* Reason Phrase Length (i) */
    xqc_vint_write(dst_buf, reason_len, reason_len_bits, xqc_vint_len(reason_len_bits));
    dst_buf += xqc_vint_len(reason_len_bits);

    /* Reason Phrase (..) */
    if (reason_len > 0) {
        xqc_memcpy(dst_buf, reason, reason_len);
        dst_buf += reason_len;
    }

    packet_out->po_frame_types |= XQC_FRAME_BIT_PATH_ABANDON;
    xqc_log_mp_frame(conn, packet_out, NULL, .type = XQC_FRAME_PATH_ABANDON,
                     .path_id = path_id, .error_code = error_code);

    return dst_buf - begin;
}

xqc_int_t
xqc_parse_path_abandon_frame(xqc_packet_in_t *packet_in,
    uint64_t *path_id, uint64_t *error_code)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;

    int vlen;
    uint64_t reason_len = 0;

    uint64_t frame_type = 0;
    vlen = xqc_vint_read(p, end, &frame_type);  /* get frame_type */
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Path ID (i) */
    vlen = xqc_vint_read(p, end, path_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Error Code (i) */
    vlen = xqc_vint_read(p, end, error_code);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Reason Phrase Length (i) */
    vlen = xqc_vint_read(p, end, &reason_len);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

     /* Reason Phrase (..) */
    if (reason_len > 0) {
        p += reason_len;
    }

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_PATH_ABANDON;

    return XQC_OK;
}


ssize_t 
xqc_gen_path_status_frame(xqc_connection_t *conn,
    xqc_packet_out_t *packet_out,
    uint64_t path_id,
    uint64_t path_status_seq_num,
    xqc_app_path_status_t status)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;
    unsigned need = 0;

    uint64_t frame_type;
    uint64_t ft_flag;

    if (conn->conn_settings.multipath_version >= XQC_MULTIPATH_10) {
        switch (status) {
        case XQC_APP_PATH_STATUS_STANDBY: 
            frame_type = XQC_TRANS_FRAME_TYPE_MP_STANDBY; 
            ft_flag = XQC_FRAME_BIT_PATH_STANDBY;
            break;
        case XQC_APP_PATH_STATUS_AVAILABLE: 
            frame_type = XQC_TRANS_FRAME_TYPE_MP_AVAILABLE; 
            ft_flag = XQC_FRAME_BIT_PATH_AVAILABLE;
            break;
        case XQC_APP_PATH_STATUS_FROZEN:
            frame_type = XQC_TRANS_FRAME_TYPE_MP_FROZEN;
            ft_flag = XQC_FRAME_BIT_PATH_FROZEN;
            break;
        default:
            return -XQC_EMP_PATH_STATE_ERROR;
        }
        
    } else {
        return -XQC_EMP_INVALID_MP_VERTION;
    }

    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    unsigned path_id_bits = xqc_vint_get_2bit(path_id);
    unsigned path_status_seq_num_bits = xqc_vint_get_2bit(path_status_seq_num);

    need = xqc_vint_len(frame_type_bits)
           + xqc_vint_len(path_id_bits)
           + xqc_vint_len(path_status_seq_num_bits);

    /* check packout_out have enough buffer length */
    if (need > xqc_get_po_remained_size(packet_out)) {
        return -XQC_ENOBUF;
    }

    /* Type(i) */
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    /* Path ID (i) */
    xqc_vint_write(dst_buf, path_id, path_id_bits, xqc_vint_len(path_id_bits));
    dst_buf += xqc_vint_len(path_id_bits);

    /* Path Status sequence number (i) */
    xqc_vint_write(dst_buf, path_status_seq_num, path_status_seq_num_bits, xqc_vint_len(path_status_seq_num_bits));
    dst_buf += xqc_vint_len(path_status_seq_num_bits);

    packet_out->po_frame_types |= ft_flag;
    xqc_log_mp_frame(conn, packet_out, NULL, .type = XQC_FRAME_PATH_STATUS,
                     .path_id = path_id, .sequence = path_status_seq_num,
                     .status = status);

    return dst_buf - begin;
}

xqc_int_t 
xqc_parse_path_status_frame(xqc_packet_in_t *packet_in,
    uint64_t *path_id,
    uint64_t *path_status_seq_num, uint64_t *path_status)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;

    int vlen;

    uint64_t frame_type = 0;
    vlen = xqc_vint_read(p, end, &frame_type);  /* get frame_type */
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Path ID (i) */
    vlen = xqc_vint_read(p, end, path_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Path Status sequence number (i) */
    vlen = xqc_vint_read(p, end, path_status_seq_num);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    switch (frame_type) {
        case XQC_TRANS_FRAME_TYPE_MP_STANDBY: 
            *path_status = XQC_APP_PATH_STATUS_STANDBY;
            packet_in->pi_frame_types |= XQC_FRAME_BIT_PATH_STANDBY;
            break;
        case XQC_TRANS_FRAME_TYPE_MP_AVAILABLE: 
            *path_status = XQC_APP_PATH_STATUS_AVAILABLE;
            packet_in->pi_frame_types |= XQC_FRAME_BIT_PATH_AVAILABLE;
            break;
        case XQC_TRANS_FRAME_TYPE_MP_FROZEN:
            *path_status = XQC_APP_PATH_STATUS_FROZEN;
            packet_in->pi_frame_types |= XQC_FRAME_BIT_PATH_FROZEN;
            break;
        default:
            return -XQC_EILLEGAL_FRAME;
    }

    return XQC_OK;
}

/*
 *
 * MP_NEW_CONNECTION_ID Frame {
 *    Type (i) = 0x15228c09,
 *    Path Identifier (i),
 *    Sequence Number (i),
 *    Retire Prior To (i),
 *    Length (8),
 *    Connection ID (8..160),
 *    Stateless Reset Token (128),
 * }
 *
 *               Figure 39: MP_NEW_CONNECTION_ID Frame Format
 * */
ssize_t
xqc_gen_mp_new_conn_id_frame(xqc_packet_out_t *packet_out, xqc_cid_t *new_cid,
    uint64_t retire_prior_to, const uint8_t *sr_token, uint64_t path_id)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    /* write frame type */
    uint64_t frame_type = XQC_TRANS_FRAME_TYPE_MP_NEW_CONN_ID;
    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    /* Path ID (i) */
    unsigned path_id_bits = xqc_vint_get_2bit(path_id);
    xqc_vint_write(dst_buf, path_id, path_id_bits, xqc_vint_len(path_id_bits));
    dst_buf += xqc_vint_len(path_id_bits);

    unsigned sequence_number_bits = xqc_vint_get_2bit(new_cid->cid_seq_num);
    unsigned retire_prior_to_bits = xqc_vint_get_2bit(retire_prior_to);
    uint64_t cid_len = new_cid->cid_len;
    uint8_t cid_len_bits = xqc_vint_get_2bit(cid_len);

    /* make sure cid_len won't exceed XQC_MAX_CID_LEN */
    if (cid_len > XQC_MAX_CID_LEN) {
        return -XQC_EPARAM;
    }

    xqc_vint_write(dst_buf, new_cid->cid_seq_num,
                   sequence_number_bits, xqc_vint_len(sequence_number_bits));
    dst_buf += xqc_vint_len(sequence_number_bits);


    xqc_vint_write(dst_buf, retire_prior_to, retire_prior_to_bits, xqc_vint_len(retire_prior_to_bits));
    dst_buf += xqc_vint_len(retire_prior_to_bits);

    xqc_vint_write(dst_buf, cid_len, cid_len_bits, xqc_vint_len(cid_len_bits));
    dst_buf += xqc_vint_len(cid_len_bits);

    xqc_memcpy(dst_buf, new_cid->cid_buf, new_cid->cid_len);
    dst_buf += new_cid->cid_len;

    if (sr_token) {
        xqc_memcpy(dst_buf, sr_token, XQC_STATELESS_RESET_TOKENLEN);
        dst_buf += XQC_STATELESS_RESET_TOKENLEN;
    }

    packet_out->po_frame_types |= XQC_FRAME_BIT_MP_NEW_CONNECTION_ID;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_mp_new_conn_id_frame(xqc_packet_in_t *packet_in,
    xqc_cid_t *new_cid, uint64_t *retire_prior_to, uint64_t *path_id, 
    xqc_connection_t *conn)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    int vlen;

    /* frame type */
    uint64_t frame_type = 0;
    vlen = xqc_vint_read(p, end, &frame_type);  /* get frame_type */
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Path ID (i) */
    vlen = xqc_vint_read(p, end, path_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    new_cid->path_id = *path_id;
    p += vlen;

    /* Sequence Number (i) */
    vlen = xqc_vint_read(p, end, &new_cid->cid_seq_num);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Retire Prior To (i) */
    vlen = xqc_vint_read(p, end, retire_prior_to);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    /* Length (8) */
    if (p >= end) {
        return -XQC_EPROTO;
    }
    new_cid->cid_len = *p++;
    if (new_cid->cid_len < 1 || new_cid->cid_len > XQC_MAX_CID_LEN) {
        /* RFC 9000 §19.15: FRAME_ENCODING_ERROR for invalid CID length */
        XQC_CONN_ERR(conn, TRA_FRAME_ENCODING_ERROR);
        return -XQC_EPROTO;
    }

    /* Connection ID (8..160) */
    if (end - p < new_cid->cid_len) {
        return -XQC_EPROTO;
    }
    xqc_memcpy(new_cid->cid_buf, p, new_cid->cid_len);
    p += new_cid->cid_len;

    /* Stateless Reset Token (128) */
    if (end - p < XQC_STATELESS_RESET_TOKENLEN) {
        return -XQC_EPROTO;
    }
    xqc_memcpy(new_cid->sr_token, p, XQC_STATELESS_RESET_TOKENLEN);
    p += XQC_STATELESS_RESET_TOKENLEN;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_MP_NEW_CONNECTION_ID;

    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED,
                  XQC_FRAME_NEW_CONNECTION_ID, new_cid, *retire_prior_to);
    return XQC_OK;
}

/*
 * MP_RETIRE_CONNECTION_ID Frame {
 *    Type (i) = 0x15228c0a,
 *    Path ID (i),
 *    Sequence Number (i),   
 * }
 * */
ssize_t
xqc_gen_mp_retire_conn_id_frame(xqc_packet_out_t *packet_out, uint64_t seq_num, uint64_t path_id)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    /* write frame type */
    uint64_t frame_type = XQC_TRANS_FRAME_TYPE_MP_RETIRE_CONN_ID;
    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    unsigned path_id_bits = xqc_vint_get_2bit(path_id);
    xqc_vint_write(dst_buf, path_id, path_id_bits, xqc_vint_len(path_id_bits));
    dst_buf += xqc_vint_len(path_id_bits);

    unsigned sequence_number_bits = xqc_vint_get_2bit(seq_num);
    xqc_vint_write(dst_buf, seq_num, sequence_number_bits, xqc_vint_len(sequence_number_bits));
    dst_buf += xqc_vint_len(sequence_number_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_mp_retire_conn_id_frame(xqc_packet_in_t *packet_in, uint64_t *seq_num, uint64_t *path_id)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    int vlen;

    /* frame type */
    uint64_t frame_type = 0;
    vlen = xqc_vint_read(p, end, &frame_type);  /* get frame_type */
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, path_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, seq_num);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_MP_RETIRE_CONNECTION_ID;

    return XQC_OK;
}


/*
 *
 * MAX_PATH_ID Frame {
 *   Type (i) = 0x15228c0c,
 *   Maximum Path Identifier (i),
 * }
 *
 *               Figure: MAX_PATH_ID Frame Format
 * */
ssize_t
xqc_gen_max_path_id_frame(xqc_packet_out_t *packet_out, uint64_t max_path_id)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    const unsigned char *begin = dst_buf;

    /* write frame type */
    uint64_t frame_type = XQC_TRANS_FRAME_TYPE_MAX_PATH_ID;
    unsigned frame_type_bits = xqc_vint_get_2bit(frame_type);
    xqc_vint_write(dst_buf, frame_type, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    unsigned max_paths_bits = xqc_vint_get_2bit(max_path_id);
    xqc_vint_write(dst_buf, max_path_id, max_paths_bits, xqc_vint_len(max_paths_bits));
    dst_buf += xqc_vint_len(max_paths_bits);

    packet_out->po_frame_types |= XQC_FRAME_BIT_MAX_PATH_ID;

    return dst_buf - begin;
}


xqc_int_t
xqc_parse_max_path_id_frame(xqc_packet_in_t *packet_in, uint64_t *max_path_id)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    int vlen;

    /* frame type */
    uint64_t frame_type = 0;
    vlen = xqc_vint_read(p, end, &frame_type);  /* get frame_type */
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    vlen = xqc_vint_read(p, end, max_path_id);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    packet_in->pos = p;

    packet_in->pi_frame_types |= XQC_FRAME_BIT_MAX_PATH_ID;

    return XQC_OK;
}

/*
 *
    0                   1                   2                   3
    0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                     Largest Acknowledged (i)                ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          ACK Delay (i)                      ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       ACK Range Count (i)                   ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                       First ACK Range (i)                   ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                          ACK Ranges (*)                     ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |                     Extended Ack Features (i)               ... 
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |        // Optional ECN counts (if bit 0 is set in Features)
   |                         [ECN Counts (..)]                   ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
   |   // Optional Receive Timestamps (if bit 1 is set in Features)
   |                   [Receive Timestamps (..)]                 ...
   +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+

                    Figure: ACK_EXTENDED Frame Format
*/
ssize_t
xqc_gen_ack_ext_frame(xqc_connection_t *conn, xqc_packet_out_t *packet_out,
                      xqc_usec_t now, int ack_delay_exponent,
                      xqc_recv_record_t      *recv_record,
                      const xqc_ecn_counts_t *ecn,
                      xqc_usec_t largest_pkt_recv_time, int *has_gap,
                      xqc_packet_number_t        *largest_ack,
                      xqc_recv_timestamps_info_t *recv_ts_info)
{
    unsigned char *dst_buf = packet_out->po_buf + packet_out->po_used_size;
    size_t dst_buf_len = xqc_get_po_remained_size_with_ack_spc(packet_out);

    xqc_packet_number_t largest_recv, prev_low;
    xqc_usec_t ack_delay;

    const unsigned char *begin = dst_buf;
    const unsigned char *end = dst_buf + dst_buf_len;
    unsigned char *p_range_count;
    unsigned range_count = 0, gap_bits, acks_bits, need;
    uint64_t first_ack_range, gap, acks;

    xqc_list_head_t *pos, *next;
    xqc_pktno_range_node_t *range_node;

    xqc_pktno_range_node_t *first_range = NULL;
    xqc_list_for_each_safe(pos, next, &recv_record->list_head) {
        first_range = xqc_list_entry(pos, xqc_pktno_range_node_t, list);
        break;
    }

    if (first_range == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|recv_record empty|");
        return -XQC_ENULLPTR;
    }

    /* 0 if the clock went back since the packet was received */
    ack_delay = now > largest_pkt_recv_time ? now - largest_pkt_recv_time : 0;
    largest_recv = first_range->pktno_range.high;
    first_ack_range = largest_recv - first_range->pktno_range.low;
    prev_low = first_range->pktno_range.low;

    xqc_log(conn->log, XQC_LOG_DEBUG, "|largest_recv:%ui|ack_delay:%ui|first_ack_range:%ui|largest_pkt_recv_time:%ui|",
            largest_recv, ack_delay, first_ack_range, largest_pkt_recv_time);

    ack_delay = ack_delay >> ack_delay_exponent;

    unsigned largest_recv_bits = xqc_vint_get_2bit(largest_recv);
    unsigned ack_delay_bits = xqc_vint_get_2bit(ack_delay);
    unsigned first_ack_range_bits = xqc_vint_get_2bit(first_ack_range);
    unsigned frame_type_bits = xqc_vint_get_2bit(XQC_TRANS_FRAME_TYPE_ACK_EXT);
    unsigned ts_range_need = xqc_recv_timestamps_info_need_bytes_estimate(recv_ts_info);

    need = xqc_vint_len(frame_type_bits)    /* type */
            + xqc_vint_len(largest_recv_bits)
            + xqc_vint_len(ack_delay_bits)
            + 1 /* range_count */
            + xqc_vint_len(first_ack_range_bits)
            + 1 /* ext ack features */
            + ts_range_need;

    if (dst_buf + need > end) {
        return -XQC_ENOBUF;
    }

    /* ack_with_timestamps frame using a different frame type */
    xqc_vint_write(dst_buf, XQC_TRANS_FRAME_TYPE_ACK_EXT, frame_type_bits, xqc_vint_len(frame_type_bits));
    dst_buf += xqc_vint_len(frame_type_bits);

    xqc_vint_write(dst_buf, largest_recv, largest_recv_bits, xqc_vint_len(largest_recv_bits));
    dst_buf += xqc_vint_len(largest_recv_bits);

    *largest_ack = largest_recv;

    xqc_vint_write(dst_buf, ack_delay, ack_delay_bits, xqc_vint_len(ack_delay_bits));
    dst_buf += xqc_vint_len(ack_delay_bits);

    p_range_count = dst_buf;
    dst_buf += 1;   /* max range_count 63, 1 byte */

    xqc_vint_write(dst_buf, first_ack_range, first_ack_range_bits, xqc_vint_len(first_ack_range_bits));
    dst_buf += xqc_vint_len(first_ack_range_bits);

    int is_first = 1;
    xqc_list_for_each_safe(pos, next, &recv_record->list_head) {    /* from second node */
        range_node = xqc_list_entry(pos, xqc_pktno_range_node_t, list);

        xqc_log(conn->log, XQC_LOG_DEBUG, "|high:%ui|low:%ui|pkt_pns:%d|",
                range_node->pktno_range.high, range_node->pktno_range.low, packet_out->po_pkt.pkt_pns);
        if (is_first) {
            is_first = 0;
            continue;
        }

        gap = prev_low - range_node->pktno_range.high - 2;
        acks = range_node->pktno_range.high - range_node->pktno_range.low;

        gap_bits = xqc_vint_get_2bit(gap);
        acks_bits = xqc_vint_get_2bit(acks);

        need = xqc_vint_len(gap_bits) + xqc_vint_len(acks_bits);
        if (dst_buf + need > end) {
            return -XQC_ENOBUF;
        }

        xqc_vint_write(dst_buf, gap, gap_bits, xqc_vint_len(gap_bits));
        dst_buf += xqc_vint_len(gap_bits);

        xqc_vint_write(dst_buf, acks, acks_bits, xqc_vint_len(acks_bits));
        dst_buf += xqc_vint_len(acks_bits);

        prev_low = range_node->pktno_range.low;

        ++range_count;
        if (range_count >= XQC_MAX_ACK_RANGE_CNT - 1) {
            break;
        }
    }

    if (range_count > 0) {
        *has_gap = 1;

    } else {
        *has_gap = 0;
    }
    xqc_vint_write(p_range_count, range_count, 0, 1);

    packet_out->po_frame_types |= XQC_FRAME_BIT_ACK;
    /* write base ack range finish */

    /* 
     * Write Extended Ack Features: A variable-length integer whose bit-wise 
     * value indicates which optional fields are included in the ACK. Bit 0 
     * indicates whether ECN count fields are included in the frame.
     * Bit 1 indicates whether Receive Timestamps are included in the frame.
     * The ECN Counts are included once a codepoint was counted in the space
     * (RFC 9000 Section 13.4.1), when the peer accepts them.
     */
    int64_t ext_ack_features = XQC_ACK_EXT_FEATURE_BIT_RECV_TS;
    if (ecn != NULL && (ecn->ect0 || ecn->ect1 || ecn->ce)) {
        ext_ack_features |= XQC_ACK_EXT_FEATURE_BIT_ENC_COUNT;

    } else {
        ecn = NULL;
    }

    if (dst_buf + 1 > end) {
        return -XQC_ENOBUF;
    }
     /* if write ack ext features fail, set ext_ack_features = 0 */
    unsigned char *ext_ack_features_pos = dst_buf;
    xqc_vint_write(dst_buf, ext_ack_features, 0, 1);
    dst_buf += 1;

    /* draft-smith-quic-receive-ts-01 Section 5: ECN Counts first */
    if (ecn != NULL) {
        const uint64_t counts[] = {ecn->ect0, ecn->ect1, ecn->ce};
        for (int i = 0; i < 3; i++) {
            unsigned bits = xqc_vint_get_2bit(counts[i]);
            if (dst_buf + xqc_vint_len(bits) > end) {
                return -XQC_ENOBUF;
            }
            xqc_vint_write(dst_buf, counts[i], bits, xqc_vint_len(bits));
            dst_buf += xqc_vint_len(bits);
        }
    }

    size_t left_buf_len = end - dst_buf;
    if (left_buf_len < ts_range_need) {
        /* without the Receive Timestamps */
        xqc_vint_write(ext_ack_features_pos,
                       ext_ack_features & XQC_ACK_EXT_FEATURE_BIT_ENC_COUNT, 0,
                       1);
        xqc_recv_timestamps_info_set_nobuf_flag(recv_ts_info, 1);
        return dst_buf - begin;
    }
    size_t fill_ts_ret = xqc_write_packet_receive_timestamps_into_buf(conn, dst_buf, left_buf_len, recv_ts_info, largest_recv);
    xqc_recv_timestamps_info_set_nobuf_flag(recv_ts_info, 0);
    xqc_recv_timestamps_info_clear(recv_ts_info);
    return dst_buf - begin + fill_ts_ret;
}

/* return: the number of bytes written to dst_buf */
static size_t
xqc_write_packet_receive_timestamps_into_buf(xqc_connection_t *conn, unsigned char *dst_buf, size_t dst_buf_len,
    xqc_recv_timestamps_info_t *recv_ts_info, uint64_t po_largest_ack)
{
    /*
     * step 1: fill Timestamp Ranges
     * step 2: set Timestamp Range Count
     * step 3: update packet_out used size
    */
    unsigned char *end = dst_buf + dst_buf_len;
    unsigned char *begin = dst_buf;

    uint32_t timestamp_range_count = 0;
    uint32_t timestamp_exponent = conn->conn_settings.receive_timestamps_exponent;

    unsigned char *timestamp_range_count_pos = dst_buf;
    unsigned char *cur_range_delta_count_pos = NULL;
    /* currently, only using one byte to write timestamp range count, which means the max count is 1 << 6 - 1 = 63 */
    dst_buf += 1;

    uint64_t cur_range_gap;
    uint32_t cur_range_delta_count = 0;
    uint64_t cur_timestamp_delta;
    uint32_t total_report_num = 0;
    uint8_t is_first_pkt_in_cur_range = 1, is_first_range = 1;

    uint32_t need_for_cur_pkt;
    unsigned cur_range_gap_bits, cur_timestamp_delta_bits;
    xqc_packet_number_t cur_pkt_num, last_pkt_num = 0;
    xqc_usec_t cur_pkt_recv_time, last_pkt_recv_time = 0;
    uint32_t total_ts_len = xqc_recv_timestamps_info_length(recv_ts_info);
    /*
     * The Timestamp Range Count and each Timestamp Delta Count are written on
     * one byte, so a frame carries 63 timestamps at most, whatever
     * max_receive_timestamps_per_ack the peer asked for.
     */
    uint64_t max_report
        = xqc_min(conn->conn_settings.max_receive_timestamps_per_ack,
                  XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH - 1);
    int cur_idx = total_ts_len - 1;
    xqc_recv_timestamps_info_fetch(recv_ts_info, cur_idx, &cur_pkt_num, &cur_pkt_recv_time);
    while(cur_idx >= 0) {
        total_report_num += 1;
        /* 
         * 1. num of reporting timestamp should not exceed max_receive_timestamps_per_ack 
         * 2. currently, using one byte to write timestamp range count, 
         *    so timestamp_range_count need be small than 1 << 6 - 1
        */
        if (total_report_num > max_report) {
            break;
        }
        if (is_first_pkt_in_cur_range) {
            if (is_first_range) {
                /* 
                 * for first pkt in first range: 
                 *     gap = largest_ack - cur_pkt_num
                 *     time_delta = cur_pkt_recv_time - conn_create_time
                 *
                 * draft-smith-quic-receive-ts-01 Section 5.1: timestamp
                 * deltas are microseconds shifted by the exponent.
                 */
                cur_range_gap = po_largest_ack - cur_pkt_num;
                cur_timestamp_delta
                    = (cur_pkt_recv_time - conn->conn_create_time)
                      >> timestamp_exponent;
                is_first_range = 0;
            } else {
                /* 
                 * for first pkt other ranges:
                 *      gap = last_pkt_num - 2 - cur_pkt_num, counted from the
                 *          packet number two lower than the smallest of the
                 *          previous range (draft-smith-quic-receive-ts-01
                 *          Section 5.1); a new range starts below a missing
                 *          packet number, so cur_pkt_num <= last_pkt_num - 2
                 *      time_delta = last_pkt_recv_time - cur_pkt_recv_time
                */
                cur_range_gap = last_pkt_num - 2 - cur_pkt_num;
                cur_timestamp_delta = (last_pkt_recv_time - cur_pkt_recv_time)
                                      >> timestamp_exponent;
            }
            /*
             * 1. write cur_range:gap
             * 2. save buf pos of cur_range:cur_range_delta_count
             * 3. write first time delta of cur_range
             */
            cur_range_gap_bits = xqc_vint_get_2bit(cur_range_gap);
            cur_timestamp_delta_bits = xqc_vint_get_2bit(cur_timestamp_delta);
            need_for_cur_pkt = xqc_vint_len(cur_range_gap_bits)
                                + 1 /* cur_range:delta_count */
                                + xqc_vint_len(cur_timestamp_delta_bits);
            if (dst_buf + need_for_cur_pkt > end) {
                break;
            }
            xqc_vint_write(dst_buf, cur_range_gap, cur_range_gap_bits, xqc_vint_len(cur_range_gap_bits));
            dst_buf += xqc_vint_len(cur_range_gap_bits);

            /* cur_range:delta_count */
            cur_range_delta_count_pos = dst_buf;
            dst_buf += 1;

            xqc_vint_write(dst_buf, cur_timestamp_delta, cur_timestamp_delta_bits, xqc_vint_len(cur_timestamp_delta_bits));
            dst_buf += xqc_vint_len(cur_timestamp_delta_bits);
            is_first_pkt_in_cur_range = 0;
            cur_range_delta_count = 1;
        } else {
            if (cur_pkt_num + 1 != last_pkt_num) {
                /*
                 * new timestamp range:
                 * 1. write cur_range_delta_count
                 * 2. set is_first_pkt_in_cur_range
                 */
                xqc_vint_write(cur_range_delta_count_pos, cur_range_delta_count, 0, 1);
                cur_range_delta_count_pos = NULL;
                is_first_pkt_in_cur_range = 1;
                timestamp_range_count += 1;
                /*
                 * closing a range reports no timestamp: count this packet once,
                 * in its new range
                 */
                total_report_num -= 1;
                continue;
            }
            cur_timestamp_delta = (last_pkt_recv_time - cur_pkt_recv_time)
                                  >> timestamp_exponent;
            cur_timestamp_delta_bits = xqc_vint_get_2bit(cur_timestamp_delta);
            need_for_cur_pkt = xqc_vint_len(cur_timestamp_delta_bits);
            if (dst_buf + need_for_cur_pkt > end) {
                break;
            }
            xqc_vint_write(dst_buf, cur_timestamp_delta, cur_timestamp_delta_bits, xqc_vint_len(cur_timestamp_delta_bits));
            dst_buf += need_for_cur_pkt;
            cur_range_delta_count += 1;
        }
        last_pkt_num = cur_pkt_num;
        last_pkt_recv_time = cur_pkt_recv_time;
        cur_idx -= 1;
        xqc_recv_timestamps_info_fetch(recv_ts_info, cur_idx, &cur_pkt_num, &cur_pkt_recv_time);
    }
    /* write cur_range:delta_count and timestamp_range_count */
    if (cur_range_delta_count_pos != NULL) {
        xqc_vint_write(cur_range_delta_count_pos, cur_range_delta_count, 0, 1);
        timestamp_range_count += 1;
    }
    xqc_vint_write(timestamp_range_count_pos, timestamp_range_count, 0, 1);
    xqc_log(conn->log, XQC_LOG_DEBUG, "|ts_info_len:%ud|range_count:%ud|", total_ts_len, timestamp_range_count);
    return dst_buf - begin;
}

static xqc_int_t
xqc_parse_timestamps_in_ack_ext(xqc_packet_in_t *packet_in, xqc_connection_t *conn, 
    xqc_ack_timestamp_info_t *ack_ts_info, xqc_packet_number_t largest_acked)
{
    unsigned char *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t timestamp_range_count, cur_range_gap, cur_time_delta, cur_range_length;
    uint64_t timestamp_delta_exponent = conn->local_settings.receive_timestamps_exponent;
    xqc_packet_number_t pkt_num_base = largest_acked;
    uint8_t is_first_range = 1, is_first_pkt_in_range = 1;
    /*
     * Receive timestamps are best effort (draft-smith-quic-receive-ts-01
     * Section 7.1). When a range reaches below packet number 0, as the
     * ranges of xquic versions that counted the Gap from the smallest packet
     * number of the previous range can, the rest of the frame is read but
     * the frame reports no timestamp.
     */
    uint8_t  below_zero = 0;
    uint64_t delta_count = 0;
    int vlen;

    vlen = xqc_vint_read(p, end, &timestamp_range_count);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;
    if (timestamp_range_count >= XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH) {
        return -XQC_EACK_EXT_ABN_VAL;
    }

    for (int i = 0; i < timestamp_range_count; ++i) {
        vlen = xqc_vint_read(p, end, &cur_range_gap);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }
        p += vlen;

        vlen = xqc_vint_read(p, end, &cur_range_length);
        if (vlen < 0) {
            return -XQC_EVINTREAD;
        }
        p += vlen;
        is_first_pkt_in_range = 1;
        if (cur_range_length >= XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH) {
            return -XQC_EACK_EXT_ABN_VAL;
        }
        if (cur_range_length == 0) {
            return -XQC_EIGNORE_PKT;
        }

        for (int j = 0; j < cur_range_length; ++j) {
            vlen = xqc_vint_read(p, end, &cur_time_delta);
            if (vlen < 0) {
                return -XQC_EVINTREAD;
            }
            p += vlen;
            /*
             * Reject before writing: the report arrays are fixed-size and
             * the configured limit may exceed their capacity.
             */
            if (ack_ts_info->report_num >= XQC_RECV_TIMESTAMPS_INFO_MAX_LENGTH)
            {
                return -XQC_EACK_EXT_ABN_VAL;
            }
            if (below_zero) {
                continue;
            }
            if (is_first_pkt_in_range) {
                if (is_first_range) {
                    if (cur_range_gap > largest_acked) {
                        below_zero = 1;
                        continue;
                    }
                    ack_ts_info->pkt_nums[ack_ts_info->report_num] = largest_acked - cur_range_gap;
                    /*
                    * The base of first timestamp delta is conn_create_time in sender side, 
                    * the receiver cannnot access it. But due to clock synchronization reason,
                    * it's meaningless to acess the base.
                    */
                    ack_ts_info->recv_ts[ack_ts_info->report_num]
                        = (cur_time_delta << timestamp_delta_exponent)
                          + conn->conn_create_time;
                    is_first_range = 0;
                } else {
                    /*
                     * draft-smith-quic-receive-ts-01 Section 5.1: the Gap
                     * counts from the packet number two lower than the
                     * smallest one of the previous range.
                     */
                    if (ack_ts_info->pkt_nums[ack_ts_info->report_num - 1]
                        < cur_range_gap + 2)
                    {
                        below_zero = 1;
                        continue;
                    }
                    ack_ts_info->pkt_nums[ack_ts_info->report_num]
                        = ack_ts_info->pkt_nums[ack_ts_info->report_num - 1] - 2
                          - cur_range_gap;
                    ack_ts_info->recv_ts[ack_ts_info->report_num] = 
                            ack_ts_info->recv_ts[ack_ts_info->report_num - 1] - (cur_time_delta << timestamp_delta_exponent);
                }
                is_first_pkt_in_range = 0;
            } else {
                if (ack_ts_info->pkt_nums[ack_ts_info->report_num - 1] == 0) {
                    below_zero = 1;
                    continue;
                }
                ack_ts_info->pkt_nums[ack_ts_info->report_num] = 
                    ack_ts_info->pkt_nums[ack_ts_info->report_num - 1] - 1;
                ack_ts_info->recv_ts[ack_ts_info->report_num] = 
                    ack_ts_info->recv_ts[ack_ts_info->report_num - 1] - (cur_time_delta << timestamp_delta_exponent);
            }
            ack_ts_info->report_num += 1;
        }
        /*
         * draft-smith-quic-receive-ts-01 Section 5.1: the sum of the
         * Timestamp Delta Counts of the frame, those of ranges below packet
         * number 0 included, must not exceed max_receive_timestamps_per_ack.
         */
        delta_count += cur_range_length;
        if (delta_count > conn->local_settings.max_receive_timestamps_per_ack) {
            return -XQC_EACK_EXT_ABN_VAL;
        }
        is_first_range = 0;
    }
    packet_in->pos = p;
    if (below_zero) {
        xqc_log(conn->log, XQC_LOG_INFO,
                "|receive timestamps below packet number 0 ignored|");
        ack_ts_info->report_num = 0;
    }
    xqc_log(conn->log, XQC_LOG_DEBUG, "|report_num:%d|", ack_ts_info->report_num);
    return XQC_OK;
}

/*
 * draft-smith-quic-receive-ts-01 Section 5: an ACK_EXTENDED frame is an ACK
 * frame followed by Extended Ack Features and the fields they announce: the
 * ECN Counts (bit 0), then the Receive Timestamps (bit 1). Nothing is taken
 * from a frame cut short before its timestamps.
 */
xqc_int_t
xqc_parse_ack_ext_frame(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
                        xqc_ack_info_t           *ack_info,
                        xqc_ack_timestamp_info_t *ack_ts_info)
{
    unsigned char       *p = packet_in->pos;
    const unsigned char *end = packet_in->last;
    uint64_t             frame_type, ack_ext_feature;
    xqc_int_t            ret;
    int                  vlen;

    vlen = xqc_vint_read(p, end, &frame_type);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    ack_info->path_id = XQC_INITIAL_PATH_ID;
    ack_info->pns = packet_in->pi_pkt.pkt_pns;
    ret = xqc_parse_ack_fields(&p, end, conn, frame_type, ack_info, NULL);
    if (ret != XQC_OK) {
        return ret;
    }

    vlen = xqc_vint_read(p, end, &ack_ext_feature);
    if (vlen < 0) {
        return -XQC_EVINTREAD;
    }
    p += vlen;

    if (ack_ext_feature & XQC_ACK_EXT_FEATURE_BIT_ENC_COUNT) {
        if (!xqc_parse_ecn_counts(&p, end, &ack_info->ecn)) {
            return -XQC_EVINTREAD;
        }
        ack_info->ecn_present = XQC_TRUE;
    }

    packet_in->pos = p;
    packet_in->pi_frame_types |= XQC_FRAME_BIT_ACK;
    xqc_log_event(conn->log, TRA_FRAMES_PROCESSED, XQC_FRAME_ACK, ack_info);

    /* parse timestamps */
    if (ack_ext_feature & XQC_ACK_EXT_FEATURE_BIT_RECV_TS) {
        ret = xqc_parse_timestamps_in_ack_ext(packet_in, conn, ack_ts_info,
                                              ack_info->largest_acked);
        if (ret != XQC_OK) {
            return ret;
        }
    }

    return XQC_OK;
}
