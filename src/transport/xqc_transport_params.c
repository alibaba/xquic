/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_transport_params.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/common/xqc_str.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_fec.h"
#include "src/transport/xqc_recv_timestamps_info.h"
#include <stdio.h>
#include <stdlib.h>
#include <inttypes.h>


#define XQC_PREFERRED_ADDR_IPV4_LEN         4
#define XQC_PREFERRED_ADDR_IPV4_PORT_LEN    2
#define XQC_PREFERRED_ADDR_IPV6_LEN         16
#define XQC_PREFERRED_ADDR_IPV6_PORT_LEN    2

/* ack_delay_exponent above 20 is invalid */
#define XQC_MAX_ACK_DELAY_EXPONENT          20

/* RFC 9000 Section 18.2: values of 2^14 or greater are invalid */
#define XQC_MAX_ACK_DELAY                   (1ULL << 14)

static size_t
xqc_varint_param_len(xqc_transport_param_id_t id, uint64_t value)
{
    size_t len = xqc_put_varint_len(value);
    return xqc_put_varint_len(id) + xqc_put_varint_len(len) + len;
}

static inline uint32_t
xqc_get_uint32(const uint8_t *p)
{
    uint32_t n;
    memcpy(&n, p, 4);
    return ntohl(n);
}

static inline uint16_t
xqc_get_uint16(const uint8_t *p)
{
    uint16_t n;
    memcpy(&n, p, 2);
    return ntohs(n);
}


static ssize_t 
xqc_transport_params_calc_length(const xqc_transport_params_t *params,
    xqc_transport_params_type_t exttype) 
{
    size_t len = params->reset_stream_at
        ? xqc_put_varint_len(XQC_TRANSPORT_PARAM_RESET_STREAM_AT)
          + xqc_put_varint_len(0)
        : 0;
    size_t preferred_addrlen = 0, preferred_fec_paramslen = 0;

    if (params->version_info_present) {
        size_t vi_len = 4 * (1 + (size_t)params->available_versions_count);
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_VERSION_INFORMATION)
               + xqc_put_varint_len(vi_len) + vi_len;
    }

    if (params->original_dest_connection_id_present) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_ORIGINAL_DEST_CONNECTION_ID) +
               xqc_put_varint_len(params->original_dest_connection_id.cid_len) + 
               params->original_dest_connection_id.cid_len;
    }

    if (params->max_idle_timeout) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_MAX_IDLE_TIMEOUT) + 
               xqc_put_varint_len(xqc_put_varint_len(params->max_idle_timeout)) +
               xqc_put_varint_len(params->max_idle_timeout);
    }

    if (XQC_TP_TYPE_ENCRYPTED_EXTENSIONS == exttype 
        && params->stateless_reset_token_present) 
    {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_STATELESS_RESET_TOKEN) +
               xqc_put_varint_len(XQC_STATELESS_RESET_TOKENLEN) + 
               XQC_STATELESS_RESET_TOKENLEN;
    }

    if (params->max_udp_payload_size != XQC_DEFAULT_MAX_UDP_PAYLOAD_SIZE) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE) + 
               xqc_put_varint_len(xqc_put_varint_len(params->max_udp_payload_size)) +
               xqc_put_varint_len(params->max_udp_payload_size);
    }

    if (params->initial_max_data) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA) + 
               xqc_put_varint_len(xqc_put_varint_len(params->initial_max_data)) +
               xqc_put_varint_len(params->initial_max_data);
    }

    if (params->initial_max_stream_data_bidi_local) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL) + 
               xqc_put_varint_len(xqc_put_varint_len(params->initial_max_stream_data_bidi_local)) +
               xqc_put_varint_len(params->initial_max_stream_data_bidi_local);
    }

    if (params->initial_max_stream_data_bidi_remote) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE) + 
               xqc_put_varint_len(xqc_put_varint_len(params->initial_max_stream_data_bidi_remote)) +
               xqc_put_varint_len(params->initial_max_stream_data_bidi_remote);
    }

    if (params->initial_max_stream_data_uni) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_UNI) + 
               xqc_put_varint_len(xqc_put_varint_len(params->initial_max_stream_data_uni)) +
               xqc_put_varint_len(params->initial_max_stream_data_uni);
    }

    if (params->initial_max_streams_bidi) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_BIDI) + 
               xqc_put_varint_len(xqc_put_varint_len(params->initial_max_streams_bidi)) +
               xqc_put_varint_len(params->initial_max_streams_bidi);
    }

    if (params->initial_max_streams_uni) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_UNI) + 
               xqc_put_varint_len(xqc_put_varint_len(params->initial_max_streams_uni)) +
               xqc_put_varint_len(params->initial_max_streams_uni);
    }

    if (params->ack_delay_exponent != XQC_DEFAULT_ACK_DELAY_EXPONENT) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_ACK_DELAY_EXPONENT) + 
               xqc_put_varint_len(xqc_put_varint_len(params->ack_delay_exponent)) +
               xqc_put_varint_len(params->ack_delay_exponent);
    }

    if (params->max_ack_delay != XQC_DEFAULT_MAX_ACK_DELAY) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_MAX_ACK_DELAY) + 
               xqc_put_varint_len(xqc_put_varint_len(params->max_ack_delay)) +
               xqc_put_varint_len(params->max_ack_delay);
    }

    if (params->disable_active_migration) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION) +
               xqc_put_varint_len(0);   /* disable_active_migration is zero-length transport parameter */
    }

    /* PREFERRED_ADDRESS */
    if (exttype == XQC_TP_TYPE_ENCRYPTED_EXTENSIONS
        && params->preferred_address_present
        && params->preferred_address.cid.cid_len > 0)
    {
        preferred_addrlen = sizeof(params->preferred_address.ipv4) +
                            sizeof(params->preferred_address.ipv4_port) +
                            sizeof(params->preferred_address.ipv6) +
                            sizeof(params->preferred_address.ipv6_port) +
                            sizeof(params->preferred_address.cid.cid_len) +
                            params->preferred_address.cid.cid_len +
                            sizeof(params->preferred_address.stateless_reset_token);

        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_PREFERRED_ADDRESS) +
               xqc_put_varint_len(preferred_addrlen) + preferred_addrlen;
    }

    if (params->active_connection_id_limit != XQC_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT) +
               xqc_put_varint_len(xqc_put_varint_len(params->active_connection_id_limit)) +
               xqc_put_varint_len(params->active_connection_id_limit);
    }

    if (params->initial_source_connection_id_present) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID) +
               xqc_put_varint_len(params->initial_source_connection_id.cid_len) +
               params->initial_source_connection_id.cid_len;
    }

    if (params->retry_source_connection_id_present) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID) +
               xqc_put_varint_len(params->retry_source_connection_id.cid_len) +
               params->retry_source_connection_id.cid_len;
    }

    if (params->no_crypto) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_NO_CRYPTO) +
               xqc_put_varint_len(xqc_put_varint_len(params->no_crypto)) +
               xqc_put_varint_len(params->no_crypto);
    }

    if (params->enable_multipath) {
        if (params->multipath_version == XQC_MULTIPATH_10) {
            len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_INIT_MAX_PATH_ID_V10) +
                    xqc_put_varint_len(xqc_put_varint_len(params->init_max_path_id)) +
                    xqc_put_varint_len(params->init_max_path_id);

        }
    }

    if (params->enable_pmtud > 0) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_PMTUD_OPTIONS) +
               xqc_put_varint_len(xqc_put_varint_len(params->enable_pmtud)) +
               xqc_put_varint_len(params->enable_pmtud);
    }

    if (params->close_dgram_redundancy == XQC_RED_SET_CLOSE) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_CLOSE_DGRAM_REDUNDANCY) +
               xqc_put_varint_len(xqc_put_varint_len(params->close_dgram_redundancy)) +
               xqc_put_varint_len(params->close_dgram_redundancy);  
    }          

#ifdef XQC_ENABLE_FEC
    len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_FEC_VERSION_02) + 
           xqc_put_varint_len(0);

    /*
     * if enable_encode_fec, add fec related params' length:
     * max_symbol_size; max_src_symbol_len; max_encoder_schemes;
     */
    if (params->enable_encode_fec
        && params->fec_encoder_schemes_num > 0
        && params->fec_encoder_schemes_num <= XQC_FEC_MAX_SCHEME_NUM)
    {
        preferred_fec_paramslen += xqc_put_varint_len(params->fec_encoder_schemes_num);

        for (xqc_int_t i = 0; i < params->fec_encoder_schemes_num; i++) {
            preferred_fec_paramslen += xqc_put_varint_len(params->fec_encoder_schemes[i]);
        }
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_FEC_ENCODER_SCHEMES) +
               xqc_put_varint_len(preferred_fec_paramslen) + preferred_fec_paramslen;
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_FEC_MAX_SYMBOL_NUM) +
            xqc_put_varint_len(xqc_put_varint_len(params->fec_max_symbols_num)) +
            xqc_put_varint_len(params->fec_max_symbols_num);
    }
    /*
     * if enable_decode_fec, add fec related params' length:
     * max_decoder_schemes;
     */
    if (params->enable_decode_fec
        && params->fec_decoder_schemes_num > 0
        && params->fec_decoder_schemes_num <= XQC_FEC_MAX_SCHEME_NUM)
    {
        preferred_fec_paramslen = 0;
        preferred_fec_paramslen += xqc_put_varint_len(params->fec_decoder_schemes_num);
        for (xqc_int_t i = 0; i < params->fec_decoder_schemes_num; i++) {
            preferred_fec_paramslen += xqc_put_varint_len(params->fec_decoder_schemes[i]);
        }
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_FEC_DECODER_SCHEMES) +
               xqc_put_varint_len(preferred_fec_paramslen) + preferred_fec_paramslen;
    }
#endif

    if (params->extended_ack_features) {
        len += xqc_varint_param_len(XQC_TRANSPORT_PARAM_EXTENDED_ACK_FEATURES,
                                    params->extended_ack_features);
        if (params->legacy_max_timestamps) {
            len += xqc_varint_param_len(
                XQC_TRANSPORT_PARAM_LEGACY_MAX_TIMESTAMPS,
                params->legacy_max_timestamps);
        }
        if (params->legacy_ts_exponent) {
            len += xqc_varint_param_len(XQC_TRANSPORT_PARAM_LEGACY_TS_EXPONENT,
                                        params->legacy_ts_exponent);
        }
    }

    if (params->max_receive_timestamps_per_ack) {
        len += xqc_varint_param_len(
            XQC_TRANSPORT_PARAM_MAX_RECEIVE_TIMESTAMPS_PER_ACK,
            params->max_receive_timestamps_per_ack);
        if (params->receive_timestamps_exponent) {
            len += xqc_varint_param_len(
                XQC_TRANSPORT_PARAM_RECEIVE_TIMESTAMPS_EXPONENT,
                params->receive_timestamps_exponent);
        }
    }

    if (params->max_datagram_frame_size) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE) +
               xqc_put_varint_len(xqc_put_varint_len(params->max_datagram_frame_size)) +
               xqc_put_varint_len(params->max_datagram_frame_size);
    }

    if (params->conn_option_num) {
        len += xqc_put_varint_len(XQC_TRANSPORT_PARAM_GOOGLE_CO) + 
               xqc_put_varint_len(params->conn_option_num * sizeof(uint32_t)) +
               params->conn_option_num * sizeof(uint32_t);
    }

    return len;
}


/**
 * put variant int value param into buf
 */
inline static uint8_t*
xqc_put_varint_param(uint8_t* p, uint64_t id, uint64_t v)
{
    p = xqc_put_varint(p, id);
    p = xqc_put_varint(p, xqc_put_varint_len(v));
    p = xqc_put_varint(p, v);
    return p;
}

/**
 * put zero-length value param into buf
 */
inline static uint8_t*
xqc_put_zero_length_param(uint8_t* p, xqc_transport_param_id_t id)
{
    p = xqc_put_varint(p, id);  /* put id */
    p = xqc_put_varint(p, 0);   /* put length, which is 0 */
    return p;
}


xqc_int_t
xqc_encode_transport_params(const xqc_transport_params_t *params,
    xqc_transport_params_type_t exttype, uint8_t *out, size_t out_cap, size_t *out_len)
{
    uint8_t *p = out;
    size_t len = 0;
    size_t preferred_addrlen = 0, preferred_fec_paramslen = 0;
    int i;

    /* calculate encoding length */
    len += xqc_transport_params_calc_length(params, exttype);
    if (out_cap < len) {
        return -XQC_TLS_NOBUF;
    }

    /* start writing */
    /* write transport parameter buffer len */
    if (params->version_info_present) {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_VERSION_INFORMATION);
        p = xqc_put_varint(p, 4 * (1 + params->available_versions_count));
        p = xqc_put_uint32be(p, params->chosen_version);
        for (uint32_t i = 0; i < params->available_versions_count; i++) {
            p = xqc_put_uint32be(p, params->available_versions[i]);
        }
    }

    if (params->reset_stream_at) {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_RESET_STREAM_AT);
        p = xqc_put_varint(p, 0);
    }

    if (params->original_dest_connection_id_present) {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_ORIGINAL_DEST_CONNECTION_ID);
        p = xqc_put_varint(p, params->original_dest_connection_id.cid_len);
        p = xqc_cpymem(p, params->original_dest_connection_id.cid_buf,
                       params->original_dest_connection_id.cid_len);
    }

    if (params->max_idle_timeout) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_MAX_IDLE_TIMEOUT, 
                                 params->max_idle_timeout);
    }

    if (XQC_TP_TYPE_ENCRYPTED_EXTENSIONS == exttype 
        && params->stateless_reset_token_present) 
    {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_STATELESS_RESET_TOKEN);
        p = xqc_put_varint(p, XQC_STATELESS_RESET_TOKENLEN);
        p = xqc_cpymem(p, params->stateless_reset_token, XQC_STATELESS_RESET_TOKENLEN);
    }

    if (params->max_udp_payload_size != XQC_DEFAULT_MAX_UDP_PAYLOAD_SIZE) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE, 
                                 params->max_udp_payload_size);
    }

    if (params->initial_max_data) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA, 
                                 params->initial_max_data);
    }

    if (params->initial_max_stream_data_bidi_local) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
                                 params->initial_max_stream_data_bidi_local);
    }

    if (params->initial_max_stream_data_bidi_remote) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
                                 params->initial_max_stream_data_bidi_remote);
    }

    if (params->initial_max_stream_data_uni) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_UNI,
                                 params->initial_max_stream_data_uni);
    }

    if (params->initial_max_streams_bidi) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_BIDI,
                                 params->initial_max_streams_bidi);
    }

    if (params->initial_max_streams_uni) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_UNI,
                                 params->initial_max_streams_uni);
    }

    if (params->ack_delay_exponent != XQC_DEFAULT_ACK_DELAY_EXPONENT) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_ACK_DELAY_EXPONENT,
                                 params->ack_delay_exponent);
    }

    if (params->max_ack_delay != XQC_DEFAULT_MAX_ACK_DELAY) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_MAX_ACK_DELAY,
                                 params->max_ack_delay);
    }

    if (params->disable_active_migration) {
        p = xqc_put_zero_length_param(p, XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION);
    }

    if (exttype == XQC_TP_TYPE_ENCRYPTED_EXTENSIONS 
        && params->preferred_address_present
        && params->preferred_address.cid.cid_len > 0)   /* cid MUST NOT be zero-length */
    {
        preferred_addrlen = sizeof(params->preferred_address.ipv4) + 
                            sizeof(params->preferred_address.ipv4_port) + 
                            sizeof(params->preferred_address.ipv6) + 
                            sizeof(params->preferred_address.ipv6_port) +
                            sizeof(params->preferred_address.cid.cid_len) + 
                            params->preferred_address.cid.cid_len +
                            sizeof(params->preferred_address.stateless_reset_token);

        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_PREFERRED_ADDRESS);
        p = xqc_put_varint(p, preferred_addrlen);
        p = xqc_cpymem(p, params->preferred_address.ipv4, sizeof(params->preferred_address.ipv4));
        p = xqc_put_uint16be(p, params->preferred_address.ipv4_port);
        p = xqc_cpymem(p, params->preferred_address.ipv6, sizeof(params->preferred_address.ipv6));
        p = xqc_put_uint16be(p, params->preferred_address.ipv6_port);
        *p++ = params->preferred_address.cid.cid_len;
        p = xqc_cpymem(p, params->preferred_address.cid.cid_buf, params->preferred_address.cid.cid_len);
        p = xqc_cpymem(p, params->preferred_address.stateless_reset_token, XQC_STATELESS_RESET_TOKENLEN);
    }

    if (params->active_connection_id_limit != XQC_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT,
                                 params->active_connection_id_limit);
    }

    if (params->initial_source_connection_id_present) {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID);
        p = xqc_put_varint(p, params->initial_source_connection_id.cid_len);
        p = xqc_cpymem(p, params->initial_source_connection_id.cid_buf, params->initial_source_connection_id.cid_len);
    }

    if (params->retry_source_connection_id_present) {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID);
        p = xqc_put_varint(p, params->retry_source_connection_id.cid_len);
        p = xqc_cpymem(p, params->retry_source_connection_id.cid_buf, params->retry_source_connection_id.cid_len);
    }

    if (params->max_datagram_frame_size) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE,
                                 params->max_datagram_frame_size);
    }

    if (params->no_crypto) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_NO_CRYPTO,
                                 params->no_crypto);
    }

    if (params->enable_multipath) {
        if (params->multipath_version == XQC_MULTIPATH_10) {
            p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_INIT_MAX_PATH_ID_V10, params->init_max_path_id);

        }
    }

    if (params->enable_pmtud) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_PMTUD_OPTIONS, params->enable_pmtud);
    }

    if (params->close_dgram_redundancy == XQC_RED_SET_CLOSE) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_CLOSE_DGRAM_REDUNDANCY,
                                 params->close_dgram_redundancy);
    }


    if (params->conn_option_num) {
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_GOOGLE_CO);
        p = xqc_put_varint(p, sizeof(uint32_t) * params->conn_option_num);
        for (i = 0; i < params->conn_option_num; i++) {
            p = xqc_put_uint32be(p, params->conn_options[i]);
        }
    }

#ifdef XQC_ENABLE_FEC
    p = xqc_put_zero_length_param(p, XQC_TRANSPORT_PARAM_FEC_VERSION_02);

    if (params->enable_encode_fec
        && params->fec_encoder_schemes_num > 0
        && params->fec_encoder_schemes_num <= XQC_FEC_MAX_SCHEME_NUM)
    {
        preferred_fec_paramslen = 0;
        p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_FEC_ENCODER_SCHEMES);
        preferred_fec_paramslen = xqc_put_varint_len(params->fec_encoder_schemes_num);
        for (xqc_int_t i = 0; i < params->fec_encoder_schemes_num; i++) {
            preferred_fec_paramslen += xqc_put_varint_len(params->fec_encoder_schemes[i]);
        }
        p = xqc_put_varint(p, preferred_fec_paramslen);

        p = xqc_put_varint(p, params->fec_encoder_schemes_num);
        for (xqc_int_t i = 0; i < params->fec_encoder_schemes_num; i++) {
            p = xqc_put_varint(p, params->fec_encoder_schemes[i]);
        }
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_FEC_MAX_SYMBOL_NUM,
                                    params->fec_max_symbols_num);
    }

    if (params->enable_decode_fec
        && params->fec_decoder_schemes_num > 0
        && params->fec_decoder_schemes_num <= XQC_FEC_MAX_SCHEME_NUM)
    {
        preferred_fec_paramslen = 0;
        if (params->fec_decoder_schemes_num > 0 && params->fec_encoder_schemes_num <= XQC_FEC_MAX_SCHEME_NUM) {
            p = xqc_put_varint(p, XQC_TRANSPORT_PARAM_FEC_DECODER_SCHEMES);
            preferred_fec_paramslen = xqc_put_varint_len(params->fec_decoder_schemes_num);
            for (xqc_int_t i = 0; i < params->fec_decoder_schemes_num; i++) {
                preferred_fec_paramslen += xqc_put_varint_len(params->fec_decoder_schemes[i]);
            }
            p = xqc_put_varint(p, preferred_fec_paramslen);

            p = xqc_put_varint(p, params->fec_decoder_schemes_num);
            for (xqc_int_t i = 0; i < params->fec_decoder_schemes_num; i++) {
                p = xqc_put_varint(p, params->fec_decoder_schemes[i]);
            }
        }
    }
#endif    

    if (params->extended_ack_features) {
        p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_EXTENDED_ACK_FEATURES,
                                 params->extended_ack_features);
        if (params->legacy_max_timestamps) {
            p = xqc_put_varint_param(p,
                                     XQC_TRANSPORT_PARAM_LEGACY_MAX_TIMESTAMPS,
                                     params->legacy_max_timestamps);
        }
        if (params->legacy_ts_exponent) {
            p = xqc_put_varint_param(p, XQC_TRANSPORT_PARAM_LEGACY_TS_EXPONENT,
                                     params->legacy_ts_exponent);
        }
    }

    if (params->max_receive_timestamps_per_ack) {
        p = xqc_put_varint_param(
            p, XQC_TRANSPORT_PARAM_MAX_RECEIVE_TIMESTAMPS_PER_ACK,
            params->max_receive_timestamps_per_ack);
        if (params->receive_timestamps_exponent) {
            p = xqc_put_varint_param(
                p, XQC_TRANSPORT_PARAM_RECEIVE_TIMESTAMPS_EXPONENT,
                params->receive_timestamps_exponent);
        }
    }

    if ((size_t)(p - out) != len) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    *out_len = len;
    return XQC_OK;
}


/* dst should be destination value point */
#define XQC_DECODE_VINT_VALUE(dst, p, end)                  \
    do {                                                    \
        ssize_t nread = xqc_vint_read((p), (end), (dst));   \
        if (nread < 0) {                                    \
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;      \
        }                                                   \
        return XQC_OK;                                      \
    } while(0) 


static xqc_int_t
xqc_decode_original_dest_cid(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (exttype != XQC_TP_TYPE_ENCRYPTED_EXTENSIONS) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    if (param_len > XQC_MAX_CID_LEN) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    xqc_cid_set(&params->original_dest_connection_id, p, param_len);
    params->original_dest_connection_id_present = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_max_idle_timeout(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->max_idle_timeout, p, end);
}

static xqc_int_t
xqc_decode_stateless_token(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (exttype != XQC_TP_TYPE_ENCRYPTED_EXTENSIONS) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    if ((size_t)(end - p) < sizeof(params->stateless_reset_token)
        || param_len != sizeof(params->stateless_reset_token))
    {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    memcpy(params->stateless_reset_token, p, param_len);
    params->stateless_reset_token_present = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_max_udp_payload_size(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    ssize_t nread = xqc_vint_read(p, end, &params->max_udp_payload_size);
    if (nread < 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    /* RFC 9000 Section 18.2: values below 1200 are invalid. */
    if (params->max_udp_payload_size < XQC_MIN_UDP_PAYLOAD_SIZE) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    return XQC_OK;
}

static xqc_int_t
xqc_decode_initial_max_data(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->initial_max_data, p, end);
}

static xqc_int_t
xqc_decode_initial_max_stream_data_bidi_local(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->initial_max_stream_data_bidi_local, p, end);
}

static xqc_int_t
xqc_decode_initial_max_stream_data_bidi_remote(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->initial_max_stream_data_bidi_remote, p, end);
}

static xqc_int_t
xqc_decode_initial_max_stream_data_uni(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->initial_max_stream_data_uni, p, end);
}

static xqc_int_t
xqc_decode_initial_max_streams_bidi(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->initial_max_streams_bidi, p, end);
}

static xqc_int_t
xqc_decode_initial_max_streams_uni(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->initial_max_streams_uni, p, end);
}

static xqc_int_t
xqc_decode_ack_delay_exponent(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    ssize_t nread = xqc_vint_read(p, end, &params->ack_delay_exponent);
    /* [TRANSPORT] Values above 20 are invalid */
    if (nread < 0 || params->ack_delay_exponent > XQC_MAX_ACK_DELAY_EXPONENT) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }
    return XQC_OK;
}

static xqc_int_t
xqc_decode_max_ack_delay(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    ssize_t nread = xqc_vint_read(p, end, &params->max_ack_delay);
    if (nread < 0 || params->max_ack_delay >= XQC_MAX_ACK_DELAY) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    return XQC_OK;
}

static xqc_int_t
xqc_decode_disable_active_migration(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    /* disable_active_migration param is a zero-length value, presentation means disable */
    params->disable_active_migration = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_preferred_address(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (exttype != XQC_TP_TYPE_ENCRYPTED_EXTENSIONS) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    if ((end - p) < param_len) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    /* IPv4 addr */
    if ((end - p) < XQC_PREFERRED_ADDR_IPV4_LEN + XQC_PREFERRED_ADDR_IPV4_PORT_LEN) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    memcpy(&params->preferred_address.ipv4, p, sizeof(params->preferred_address.ipv4));
    p += sizeof(params->preferred_address.ipv4);

    /* IPv4 port */
    params->preferred_address.ipv4_port = xqc_get_uint16(p);
    p += sizeof(uint16_t);

    /* IPv6 addr */
    if ((end - p) < XQC_PREFERRED_ADDR_IPV6_LEN + XQC_PREFERRED_ADDR_IPV6_PORT_LEN) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    memcpy(&params->preferred_address.ipv6, p, sizeof(params->preferred_address.ipv6));
    p += sizeof(params->preferred_address.ipv6);

    /* IPv6 port */
    params->preferred_address.ipv6_port = xqc_get_uint16(p);
    p += sizeof(uint16_t);

    /* cid len */
    if ((end - p) < 1) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    params->preferred_address.cid.cid_len = *p++;
    if (params->preferred_address.cid.cid_len > XQC_MAX_CID_LEN
        || 0 == params->preferred_address.cid.cid_len
        || (end - p) < params->preferred_address.cid.cid_len)
    {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    /* cid */
    if (params->preferred_address.cid.cid_len) {
        memcpy(params->preferred_address.cid.cid_buf, p,
                params->preferred_address.cid.cid_len);
        p += params->preferred_address.cid.cid_len;
    }

    /* stateless reset token */
    if ((end - p) < XQC_STATELESS_RESET_TOKENLEN) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }
    memcpy(params->preferred_address.stateless_reset_token, p,
            sizeof(params->preferred_address.stateless_reset_token));
    p += sizeof(params->preferred_address.stateless_reset_token);

    params->preferred_address_present = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_active_cid_limit(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    ssize_t nread = xqc_vint_read(p, end, &params->active_connection_id_limit);
    if (nread < 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    /* RFC 9000 §18.2: active_connection_id_limit MUST be at least 2 */
    if (params->active_connection_id_limit < 2) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    return XQC_OK;
}

static xqc_int_t
xqc_decode_initial_scid(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (param_len > XQC_MAX_CID_LEN) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    xqc_cid_set(&params->initial_source_connection_id, p, param_len);
    params->initial_source_connection_id_present = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_retry_scid(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (exttype != XQC_TP_TYPE_ENCRYPTED_EXTENSIONS) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    if (param_len > XQC_MAX_CID_LEN) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    xqc_cid_set(&params->retry_source_connection_id, p, param_len);
    params->retry_source_connection_id_present = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_no_crypto(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->no_crypto, p, end);
}

static xqc_int_t
xqc_decode_enable_multipath(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (param_type == XQC_TRANSPORT_PARAM_INIT_MAX_PATH_ID_V10) {
        params->enable_multipath = 1;
        params->multipath_version = XQC_MULTIPATH_10;
        XQC_DECODE_VINT_VALUE(&params->init_max_path_id, p, end);
        return XQC_OK;
    }
    return XQC_OK;
}

static xqc_int_t
xqc_decode_enable_pmtud(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->enable_pmtud, p, end);
}

static xqc_int_t
xqc_decode_close_dgram_redundancy(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    uint64_t ret = 0;
    ssize_t nread = xqc_vint_read(p, end, &ret);

    switch (ret) {
    case XQC_RED_SET_CLOSE:
        params->close_dgram_redundancy = XQC_RED_SET_CLOSE;
        break;

    default:
        params->close_dgram_redundancy = XQC_RED_NOT_USE;
        break;
    }
    return XQC_OK;
}

#ifdef XQC_ENABLE_FEC
static xqc_int_t
xqc_decode_fec_version(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    switch (param_type) {
    case XQC_TRANSPORT_PARAM_FEC_VERSION_02:
        params->fec_version = XQC_FEC_02;
        break;

    default:
        params->fec_version = XQC_ERR_FEC_VERSION;
        break;
    }

    return XQC_OK;
}


static xqc_int_t
xqc_decode_fec_max_symbols_num(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->fec_max_symbols_num, p, end);
}

/*
 * Read a FEC scheme list: the number of schemes, then each scheme, every one
 * a varint. A list that ends early is malformed; a scheme this endpoint does
 * not support is skipped.
 */
static xqc_int_t
xqc_decode_fec_schemes(const uint8_t *p, const uint8_t *end,
                       xqc_fec_schemes_e *schemes, xqc_int_t *schemes_num)
{
    uint64_t  count, scheme, i;
    xqc_int_t num = 0;
    int       vlen;

    vlen = xqc_vint_read(p, end, &count);
    if (vlen < 0 || count > XQC_FEC_MAX_SCHEME_NUM) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }
    p += vlen;

    for (i = 0; i < count; i++) {
        vlen = xqc_vint_read(p, end, &scheme);
        if (vlen < 0) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }
        p += vlen;

        if (xqc_set_fec_scheme(scheme, &schemes[num]) == XQC_OK) {
            num++;
        }
    }

    *schemes_num = num;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_encoder_schemes(xqc_transport_params_t     *params,
                           xqc_transport_params_type_t exttype,
                           const uint8_t *p, const uint8_t *end,
                           uint64_t param_type, uint64_t param_len)
{
    xqc_int_t ret = xqc_decode_fec_schemes(p, end, params->fec_encoder_schemes,
                                           &params->fec_encoder_schemes_num);
    if (ret != XQC_OK) {
        return ret;
    }

    params->enable_encode_fec = 1;
    return XQC_OK;
}

static xqc_int_t
xqc_decode_decoder_schemes(xqc_transport_params_t     *params,
                           xqc_transport_params_type_t exttype,
                           const uint8_t *p, const uint8_t *end,
                           uint64_t param_type, uint64_t param_len)
{
    xqc_int_t ret = xqc_decode_fec_schemes(p, end, params->fec_decoder_schemes,
                                           &params->fec_decoder_schemes_num);
    if (ret != XQC_OK) {
        return ret;
    }

    params->enable_decode_fec = 1;
    return XQC_OK;
}
#endif

static xqc_int_t xqc_decode_extended_ack_features(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->extended_ack_features, p, end);
}

static xqc_int_t
xqc_decode_timestamp_param(xqc_transport_params_t     *params,
                           xqc_transport_params_type_t exttype,
                           const uint8_t *p, const uint8_t *end,
                           uint64_t param_type, uint64_t param_len)
{
    uint64_t value;
    int      len = xqc_vint_read(p, end, &value);
    if (len < 0 || (uint64_t)len != param_len) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    switch (param_type) {
    case XQC_TRANSPORT_PARAM_LEGACY_MAX_TIMESTAMPS:
        params->legacy_max_timestamps = value;
        break;
    case XQC_TRANSPORT_PARAM_LEGACY_TS_EXPONENT:
        if (value > XQC_MAX_RECEIVE_TIMESTAMPS_EXPONENT) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }
        params->legacy_ts_exponent = value;
        break;
    case XQC_TRANSPORT_PARAM_MAX_RECEIVE_TIMESTAMPS_PER_ACK:
        if (params->max_receive_timestamps_per_ack != XQC_MAX_UINT64_VALUE) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }
        params->max_receive_timestamps_per_ack = value;
        break;
    case XQC_TRANSPORT_PARAM_RECEIVE_TIMESTAMPS_EXPONENT:
        if (params->receive_timestamps_exponent != XQC_MAX_UINT64_VALUE) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }
        params->receive_timestamps_exponent = value;
        break;
    }
    return XQC_OK;
}

static xqc_int_t
xqc_decode_max_datagram_frame_size(xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    XQC_DECODE_VINT_VALUE(&params->max_datagram_frame_size, p, end);
}

static xqc_int_t
xqc_decode_reset_stream_at(xqc_transport_params_t *params,
    xqc_transport_params_type_t exttype, const uint8_t *p,
    const uint8_t *end, uint64_t param_type, uint64_t param_len)
{
    if (param_len != 0 || params->reset_stream_at) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    params->reset_stream_at = XQC_TRUE;
    return XQC_OK;
}

/*
 * RFC 9368 Section 4: a Version Information too short or not a multiple of
 * four bytes long, a zero version, or, sent by a client, a Chosen Version
 * that is not among its Available Versions, is a parsing failure.
 */
static xqc_int_t
xqc_decode_version_information(xqc_transport_params_t     *params,
                               xqc_transport_params_type_t exttype,
                               const uint8_t *p, const uint8_t *end,
                               uint64_t param_type, uint64_t param_len)
{
    xqc_bool_t chosen_available = XQC_FALSE;
    uint32_t   version;

    if (params->version_info_present || param_len < 4 || param_len % 4 != 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    params->chosen_version = xqc_get_uint32(p);
    p += 4;
    if (params->chosen_version == 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    params->available_versions_count = 0;
    for (; p < end; p += 4) {
        version = xqc_get_uint32(p);
        if (version == 0) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }

        if (version == params->chosen_version) {
            chosen_available = XQC_TRUE;
        }

        if (params->available_versions_count < XQC_SUPPORT_VERSION_MAX) {
            params->available_versions[params->available_versions_count++]
                = version;
        }
    }

    if (exttype == XQC_TP_TYPE_CLIENT_HELLO && !chosen_available) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    params->version_info_present = 1;
    return XQC_OK;
}

typedef enum {
    XQC_TP_DECODER_ORIGINAL_DEST_CONNECTION_ID = 0x0000,
    XQC_TP_DECODER_MAX_IDLE_TIMEOUT                    ,
    XQC_TP_DECODER_STATELESS_RESET_TOKEN               ,
    XQC_TP_DECODER_MAX_UDP_PAYLOAD_SIZE                ,
    XQC_TP_DECODER_INITIAL_MAX_DATA                    ,
    XQC_TP_DECODER_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL  ,
    XQC_TP_DECODER_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE ,
    XQC_TP_DECODER_INITIAL_MAX_STREAM_DATA_UNI         ,
    XQC_TP_DECODER_INITIAL_MAX_STREAMS_BIDI            ,
    XQC_TP_DECODER_INITIAL_MAX_STREAMS_UNI             ,
    XQC_TP_DECODER_ACK_DELAY_EXPONENT                  ,
    XQC_TP_DECODER_MAX_ACK_DELAY                       ,
    XQC_TP_DECODER_DISABLE_ACTIVE_MIGRATION            ,
    XQC_TP_DECODER_PREFERRED_ADDRESS                   ,
    XQC_TP_DECODER_ACTIVE_CONNECTION_ID_LIMIT          ,
    XQC_TP_DECODER_INITIAL_SOURCE_CONNECTION_ID        ,
    XQC_TP_DECODER_RETRY_SOURCE_CONNECTION_ID          ,
    XQC_TP_DECODER_VERSION_INFORMATION,

    XQC_TP_DECODER_ENABLE_MULTIPATH                    ,
    XQC_TP_DECODER_MAX_DATAGRAM_FRAME_SIZE             ,
    XQC_TP_DECODER_RESET_STREAM_AT                     ,
    
    /* whether enable datagram reduncy */
    XQC_TP_DECODER_CLOSE_DGRAM_REDUNDANCY              ,
#ifdef XQC_ENABLE_FEC
    /* fec attributes' parser */
    XQC_TP_DECODER_FEC_VERSION_PARSER                  ,
    XQC_TP_DECODER_FEC_ENCODER_SCHEMES_PARSER          ,
    XQC_TP_DECODER_FEC_DECODER_SCHEMES_PARSER          ,
    XQC_TP_DECODER_FEC_MAX_SYMBOL_NUM_PARSER           ,
#endif
    XQC_TP_EXTENDED_ACK_FEATURES_PARSER                ,
    XQC_TP_TIMESTAMP_PARSER,
    XQC_TP_DECODER_NO_CRYPTO                           ,
    XQC_TP_DECODER_PMTUD_OPTIONS                       ,
    XQC_TP_DECODER_UNKNOWN                             
} xqc_tp_decoder_index_t;

/* decode value from p, and store value in the input params */
typedef xqc_int_t (*xqc_trans_param_decode_func)(
    xqc_transport_params_t *params, xqc_transport_params_type_t exttype,
    const uint8_t *p, const uint8_t *end, uint64_t param_type, uint64_t param_len);

xqc_trans_param_decode_func xqc_trans_param_decode_func_list[] = {
    xqc_decode_original_dest_cid, 
    xqc_decode_max_idle_timeout, 
    xqc_decode_stateless_token,
    xqc_decode_max_udp_payload_size,
    xqc_decode_initial_max_data,
    xqc_decode_initial_max_stream_data_bidi_local,
    xqc_decode_initial_max_stream_data_bidi_remote,
    xqc_decode_initial_max_stream_data_uni,
    xqc_decode_initial_max_streams_bidi,
    xqc_decode_initial_max_streams_uni,
    xqc_decode_ack_delay_exponent,
    xqc_decode_max_ack_delay,
    xqc_decode_disable_active_migration,
    xqc_decode_preferred_address,
    xqc_decode_active_cid_limit,
    xqc_decode_initial_scid,
    xqc_decode_retry_scid,
    xqc_decode_version_information,
    xqc_decode_enable_multipath,
    xqc_decode_max_datagram_frame_size,
    xqc_decode_reset_stream_at,
    xqc_decode_close_dgram_redundancy,
#ifdef XQC_ENABLE_FEC
    xqc_decode_fec_version,
    xqc_decode_encoder_schemes,
    xqc_decode_decoder_schemes,
    xqc_decode_fec_max_symbols_num,
#endif
    xqc_decode_extended_ack_features,
    xqc_decode_timestamp_param,
    xqc_decode_no_crypto,
    xqc_decode_enable_pmtud,
};


/* convert param_type to param's index in xqc_trans_param_decode_func_list */
uint64_t 
xqc_trans_param_get_index(uint64_t param_type) 
{
    switch (param_type) {

    case XQC_TRANSPORT_PARAM_ORIGINAL_DEST_CONNECTION_ID:
    case XQC_TRANSPORT_PARAM_MAX_IDLE_TIMEOUT:
    case XQC_TRANSPORT_PARAM_STATELESS_RESET_TOKEN:
    case XQC_TRANSPORT_PARAM_MAX_UDP_PAYLOAD_SIZE:
    case XQC_TRANSPORT_PARAM_INITIAL_MAX_DATA:
    case XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_LOCAL:
    case XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_BIDI_REMOTE:
    case XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAM_DATA_UNI:
    case XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_BIDI:
    case XQC_TRANSPORT_PARAM_INITIAL_MAX_STREAMS_UNI:
    case XQC_TRANSPORT_PARAM_ACK_DELAY_EXPONENT:
    case XQC_TRANSPORT_PARAM_MAX_ACK_DELAY:
    case XQC_TRANSPORT_PARAM_DISABLE_ACTIVE_MIGRATION:
    case XQC_TRANSPORT_PARAM_PREFERRED_ADDRESS:
    case XQC_TRANSPORT_PARAM_ACTIVE_CONNECTION_ID_LIMIT:
    case XQC_TRANSPORT_PARAM_INITIAL_SOURCE_CONNECTION_ID:
    case XQC_TRANSPORT_PARAM_RETRY_SOURCE_CONNECTION_ID:
        return (xqc_tp_decoder_index_t)param_type;

    case XQC_TRANSPORT_PARAM_VERSION_INFORMATION:
        return XQC_TP_DECODER_VERSION_INFORMATION;

    case XQC_TRANSPORT_PARAM_INIT_MAX_PATH_ID_V10:
        return XQC_TP_DECODER_ENABLE_MULTIPATH;

    case XQC_TRANSPORT_PARAM_MAX_DATAGRAM_FRAME_SIZE:
        return XQC_TP_DECODER_MAX_DATAGRAM_FRAME_SIZE;

    case XQC_TRANSPORT_PARAM_RESET_STREAM_AT:
        return XQC_TP_DECODER_RESET_STREAM_AT;
    
    case XQC_TRANSPORT_PARAM_CLOSE_DGRAM_REDUNDANCY:
        return XQC_TP_DECODER_CLOSE_DGRAM_REDUNDANCY;

#ifdef XQC_ENABLE_FEC
    case XQC_TRANSPORT_PARAM_FEC_VERSION:
    case XQC_TRANSPORT_PARAM_FEC_VERSION_02:
        return XQC_TP_DECODER_FEC_VERSION_PARSER;

    case XQC_TRANSPORT_PARAM_FEC_ENCODER_SCHEMES:
        return XQC_TP_DECODER_FEC_ENCODER_SCHEMES_PARSER;

    case XQC_TRANSPORT_PARAM_FEC_DECODER_SCHEMES:
        return XQC_TP_DECODER_FEC_DECODER_SCHEMES_PARSER;

    case XQC_TRANSPORT_PARAM_FEC_MAX_SYMBOL_NUM:
        return XQC_TP_DECODER_FEC_MAX_SYMBOL_NUM_PARSER;

#endif

    case XQC_TRANSPORT_PARAM_EXTENDED_ACK_FEATURES:
        return XQC_TP_EXTENDED_ACK_FEATURES_PARSER;

    case XQC_TRANSPORT_PARAM_LEGACY_MAX_TIMESTAMPS:
    case XQC_TRANSPORT_PARAM_LEGACY_TS_EXPONENT:
    case XQC_TRANSPORT_PARAM_MAX_RECEIVE_TIMESTAMPS_PER_ACK:
    case XQC_TRANSPORT_PARAM_RECEIVE_TIMESTAMPS_EXPONENT:
        return XQC_TP_TIMESTAMP_PARSER;

    case XQC_TRANSPORT_PARAM_NO_CRYPTO:
        return XQC_TP_DECODER_NO_CRYPTO;

    case XQC_TRANSPORT_PARAM_PMTUD_OPTIONS:
        return XQC_TP_DECODER_PMTUD_OPTIONS;

    default:
        break;
    }

    return XQC_TP_DECODER_UNKNOWN; 
}


/**
 * decode one param
 */
static inline xqc_int_t
xqc_decode_one_transport_param(xqc_transport_params_t *params,
    xqc_transport_params_type_t exttype, const uint8_t **start, const uint8_t *end)
{
    const uint8_t *p = *start;
    uint64_t param_type = 0;
    uint64_t param_len = 0;

    /* read param type */
    ssize_t nread = xqc_vint_read(p, end, &param_type);
    if (nread < 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }
    p += nread;

    /* read param len */
    nread = xqc_vint_read(p, end, &param_len);
    if (nread < 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }
    p += nread;

    /*
     * Compare the length with the bytes left instead of computing
     * p + param_len: a length of up to 2^62 - 1 wraps a 32-bit pointer.
     */
    if (param_len > (uint64_t)(end - p)) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    /*
     * read param value, note: some parameters are allowed to be zero-length,
     * for example, disable_active_migration.
     *
     * RFC 9000 Section 18: the value occupies exactly the declared length, so
     * pass p + param_len rather than the end of the whole extension. A decoder
     * then cannot read bytes that belong to the following parameter, and a
     * value whose own encoding is longer than the declared length is refused
     * by that decoder's bound check instead of silently borrowing them.
     */
    uint64_t param_index = xqc_trans_param_get_index(param_type);
    if (param_index != XQC_TP_DECODER_UNKNOWN) {
        xqc_int_t ret;
        ret = xqc_trans_param_decode_func_list[param_index](
            params, exttype, p, p + param_len, param_type, param_len);
        if (ret < 0) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }
    }

    p += param_len;

    *start = p;
    return XQC_OK;
}

xqc_int_t
xqc_decode_transport_params(xqc_transport_params_t *params,
    xqc_transport_params_type_t exttype, const uint8_t *in, size_t in_len)
{
    const uint8_t *p, *end;
    xqc_int_t ret = XQC_OK;

    p = in;
    end = in + in_len;

    /* Set default values */
    params->preferred_address_present = 0;
    params->version_info_present = 0;
    params->available_versions_count = 0;
    params->original_dest_connection_id_present = 0;
    params->max_idle_timeout = 0;

    params->stateless_reset_token_present = 0;
    params->max_udp_payload_size = XQC_DEFAULT_MAX_UDP_PAYLOAD_SIZE;

    params->initial_max_data = 0;
    params->initial_max_streams_bidi = 0;
    params->initial_max_streams_uni = 0;
    params->initial_max_stream_data_bidi_local = 0;
    params->initial_max_stream_data_bidi_remote = 0;
    params->initial_max_stream_data_uni = 0;

    params->ack_delay_exponent = XQC_DEFAULT_ACK_DELAY_EXPONENT;
    params->max_ack_delay = XQC_DEFAULT_MAX_ACK_DELAY;
    params->disable_active_migration = 0;   /* default 0 in protocol */
    params->active_connection_id_limit = XQC_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT;

    params->initial_source_connection_id_present = 0;
    params->initial_source_connection_id.cid_len = 0;
    params->retry_source_connection_id_present = 0;
    params->retry_source_connection_id.cid_len = 0;

    params->no_crypto = 0;
    params->max_datagram_frame_size = 0;
    params->reset_stream_at = XQC_FALSE;

    params->enable_multipath = 0;
    params->multipath_version = XQC_ERR_MULTIPATH_VERSION;
    params->init_max_path_id = 0;

    /* init fec params value */
    params->enable_encode_fec = 0;
    params->enable_decode_fec = 0;
    params->fec_version = XQC_ERR_FEC_VERSION;
    params->fec_max_symbols_num = 0;
    params->fec_encoder_schemes_num = 0;
    params->fec_decoder_schemes_num = 0;

    params->extended_ack_features = 0;
    params->legacy_max_timestamps = 0;
    params->legacy_ts_exponent = 0;
    /* A value outside the QUIC varint domain distinguishes absent from 0. */
    params->max_receive_timestamps_per_ack = XQC_MAX_UINT64_VALUE;
    params->receive_timestamps_exponent = XQC_MAX_UINT64_VALUE;

    params->close_dgram_redundancy = XQC_RED_NOT_USE;
    params->enable_pmtud = 0;

    while (p < end) {
        ret = xqc_decode_one_transport_param(params, exttype, &p, end);
        if (ret < 0) {
            return ret;
        }
    }

    if (end != p) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    /* draft-ietf-quic-receive-ts-04, Section 6: order is immaterial. */
    if (params->max_receive_timestamps_per_ack == XQC_MAX_UINT64_VALUE) {
        params->max_receive_timestamps_per_ack = 0;
    }
    if (!params->max_receive_timestamps_per_ack
        || params->receive_timestamps_exponent == XQC_MAX_UINT64_VALUE)
    {
        params->receive_timestamps_exponent = 0;

    } else if (params->receive_timestamps_exponent
               > XQC_MAX_RECEIVE_TIMESTAMPS_EXPONENT)
    {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    return XQC_OK;
}


static xqc_int_t
xqc_remembered_tp_parse_decimal(const char *data, size_t data_len,
    uint64_t *value)
{
    uint64_t parsed = 0;

    if (data_len == 0) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    for (size_t i = 0; i < data_len; i++) {
        if (data[i] < '0' || data[i] > '9') {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }

        uint64_t digit = (uint64_t)(data[i] - '0');
        if (parsed > (XQC_VINT_MAX - digit) / 10) {
            return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
        }
        parsed = parsed * 10 + digit;
    }

    *value = parsed;
    return XQC_OK;
}


xqc_int_t
xqc_read_transport_params(char *tp_data, size_t tp_data_len, xqc_transport_params_t *params)
{
    xqc_bool_t reset_stream_at_seen = XQC_FALSE;
    params->reset_stream_at = XQC_FALSE;
    if (tp_data_len == 0) {
        return XQC_OK;
    }
    if (tp_data == NULL || tp_data_len == SIZE_MAX) {
        return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
    }

    const uint8_t *p = (const uint8_t *)tp_data;
    const uint8_t *cache_end = p + tp_data_len;
    const uint8_t *e = memchr(p, '\0', tp_data_len);
    if (e == NULL) {
        e = cache_end;
    }
    while (p < e) {
        if (*p == ' ') {
            p++;
        }

        if (xqc_has_prefix(p, e, "initial_max_streams_bidi=")) {
            p += xqc_lengthof("initial_max_streams_bidi=");
            params->initial_max_streams_bidi = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "initial_max_streams_uni=")) {
            p += xqc_lengthof("initial_max_streams_uni=");
            params->initial_max_streams_uni = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "initial_max_stream_data_bidi_local="))
        {
            p += xqc_lengthof("initial_max_stream_data_bidi_local=");
            params->initial_max_stream_data_bidi_local = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "initial_max_stream_data_bidi_remote="))
        {
            p += xqc_lengthof("initial_max_stream_data_bidi_remote=");
            params->initial_max_stream_data_bidi_remote = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "initial_max_stream_data_uni=")) {
            p += xqc_lengthof("initial_max_stream_data_uni=");
            params->initial_max_stream_data_uni = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "initial_max_data=")) {
            p += xqc_lengthof("initial_max_data=");
            params->initial_max_data = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "max_ack_delay=")) {
            p += xqc_lengthof("max_ack_delay=");
            params->max_ack_delay = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "max_datagram_frame_size=")) {
            p += xqc_lengthof("max_datagram_frame_size=");
            params->max_datagram_frame_size = xqc_strntou64(p, e);

        } else if (xqc_has_prefix(p, e, "reset_stream_at=")) {
            p += xqc_lengthof("reset_stream_at=");
            if (reset_stream_at_seen) {
                return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
            }
            /* Validate the full reset record, including any embedded NUL. */
            const uint8_t *end = memchr(p, '\n', cache_end - p);
            if (end == NULL) {
                end = cache_end;
            }
            uint64_t value;
            if (xqc_remembered_tp_parse_decimal((const char *)p, end - p,
                                                &value)
                    != XQC_OK
                || value > 1)
            {
                return -XQC_TLS_MALFORMED_TRANSPORT_PARAM;
            }
            params->reset_stream_at = value == 1;
            reset_stream_at_seen = XQC_TRUE;

        } else if (xqc_has_prefix(p, e, "active_connection_id_limit=")) {
            p += xqc_lengthof("active_connection_id_limit=");
            params->active_connection_id_limit = xqc_strntou64(p, e);
        }

        p = memchr(p, '\n', e - p);
        if (p == NULL) {
            return 0;
        }
        p++;
    }

    return XQC_OK;
}


ssize_t
xqc_write_transport_params(char *tp_buf, size_t cap, const xqc_transport_params_t *params)
{
    char dgram_tp_str[256] = "";
    char reset_stream_at_tp_str[32] = "";
    ssize_t tp_data_len = 0;

    if (params->max_datagram_frame_size) {
        tp_data_len = snprintf(dgram_tp_str, 256, 
                               "max_datagram_frame_size=%"PRIu64"\n", 
                               params->max_datagram_frame_size);
        if (tp_data_len < 0) {
            return -XQC_ESYS;
        }
    }

    if (params->reset_stream_at) {
        tp_data_len = snprintf(reset_stream_at_tp_str,
                               sizeof(reset_stream_at_tp_str),
                               "reset_stream_at=1\n");
        if (tp_data_len < 0
            || tp_data_len >= sizeof(reset_stream_at_tp_str))
        {
            return -XQC_ESYS;
        }
    }
    

    tp_data_len = snprintf(tp_buf, cap, "initial_max_streams_bidi=%"PRIu64"\n"
                                   "initial_max_streams_uni=%"PRIu64"\n"
                                   "initial_max_stream_data_bidi_local=%"PRIu64"\n"
                                   "initial_max_stream_data_bidi_remote=%"PRIu64"\n"
                                   "initial_max_stream_data_uni=%"PRIu64"\n"
                                   "initial_max_data=%"PRIu64"\n"
                                   "max_ack_delay=%"PRIu64"\n"
                                   "active_connection_id_limit=%"PRIu64"\n"
                                   "%s"
                                   "%s",
                                   params->initial_max_streams_bidi,
                                   params->initial_max_streams_uni,
                                   params->initial_max_stream_data_bidi_local,
                                   params->initial_max_stream_data_bidi_remote,
                                   params->initial_max_stream_data_uni,
                                   params->initial_max_data,
                                   params->max_ack_delay,
                                   params->active_connection_id_limit,
                                   reset_stream_at_tp_str,
                                   dgram_tp_str);
                                   
    if (tp_data_len < 0) {
        return -XQC_ESYS;
    }

    return tp_data_len;
}

void 
xqc_init_transport_params(xqc_transport_params_t *params)
{
    xqc_memzero(params, sizeof(xqc_transport_params_t));

    /* like xqc_conn_init_trans_settings. */
    params->max_ack_delay = XQC_DEFAULT_MAX_ACK_DELAY;
    params->ack_delay_exponent = XQC_DEFAULT_ACK_DELAY_EXPONENT;
    params->max_udp_payload_size = XQC_DEFAULT_MAX_UDP_PAYLOAD_SIZE;
    params->active_connection_id_limit = XQC_DEFAULT_ACTIVE_CONNECTION_ID_LIMIT;
}
