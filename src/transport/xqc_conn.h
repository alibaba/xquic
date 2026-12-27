/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_CONN_H_INCLUDED_
#define _XQC_CONN_H_INCLUDED_

#include <openssl/ssl.h>
#include <xquic/xquic.h>
#include <xquic/xquic_typedef.h>
#include "src/transport/xqc_cid.h"
#include "src/common/xqc_log.h"
#include "src/common/xqc_log_event_callback.h"
#include "src/common/xqc_common.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_transport_params.h"
#include "src/transport/xqc_timer.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_fec.h"
#include "src/transport/xqc_fec_scheme.h"
#include "src/tls/xqc_tls.h"
#include "src/common/xqc_list.h"

#define XQC_MAX_DATAGRAM_REDUNDANCY 2
#define XQC_MIN_DATAGRAM_REDUNDANT_PROBE_INTERVAL 30000 /* 30ms min probing interval */
#define XQC_FC_INIT_RTT 60000
#define XQC_MIN_RECV_WINDOW (63000) /* ~ 1MBps when RTT = 60ms */
#define XQC_MIN_STANDBY_RPOBE_TIMEOUT 500 /* 500ms */

#define XQC_TOKEN_EXPIRE_DELTA (7 * 24 * 60 * 60)           /* expire in N seconds */
#define XQC_TOKEN_UPDATE_DELTA (XQC_TOKEN_EXPIRE_DELTA / 2) /* early update */
#define XQC_TOKEN_RETRY_PACKET_EXPIRE_DELTA     5           /* retry packet token's expire time */

/* maximum accumulated number of xqc_engine_packet_process */
#define XQC_MAX_PACKET_PROCESS_BATCH 100

#define XQC_MAX_RECV_WINDOW (16 * 1024 * 1024)

/* RFC 9000: variable-length integer max value, used as flow control upper bound */
#define XQC_MAX_FLOW_CONTROL_WINDOW (((uint64_t)1 << 62) - 1)

/* clamp a flow control value to the RFC 9000 variable-length integer maximum */
static inline uint64_t
xqc_clamp_to_max_flow_ctl(uint64_t value)
{
    return value > XQC_MAX_FLOW_CONTROL_WINDOW ? XQC_MAX_FLOW_CONTROL_WINDOW : value;
}

#define XQC_MP_SETTINGS_STR_LEN (30)

static const uint32_t MAX_RSP_CONN_CLOSE_CNT = 3;

/* for debugging, will be deleted later */
#ifdef DEBUG_PRINT
#define XQC_DEBUG_PRINT printf("%s:%d (%s)\n", __FILE__, __LINE__, __FUNCTION__);
#else
#define XQC_DEBUG_PRINT
#endif

#define XQC_CONN_CLOSE_MSG(conn, msg) do {          \
    if ((conn)->conn_close_msg == NULL) {           \
        (conn)->conn_close_msg = (msg);             \
    }                                               \
} while(0)                                          \

/*
 * RFC 9000 Section 16 limits QUIC variable-length integers to 62 bits.
 * Reserve bit 63 internally so conn_err itself preserves whether the stored
 * error belongs to the application namespace. Public and wire boundaries
 * strip this bit before exposing the error code.
 */
#define XQC_CONN_ERR_APPLICATION_FLAG ((uint64_t) 1 << 63)
#define XQC_CONN_ERR_CODE(err) \
    ((uint64_t) (err) & ~XQC_CONN_ERR_APPLICATION_FLAG)
#define XQC_CONN_ERR_IS_APPLICATION(err) \
    (((uint64_t) (err) & XQC_CONN_ERR_APPLICATION_FLAG) != 0)
#define XQC_CONN_ERR_ENCODE_APPLICATION(err) \
    ((uint64_t) (err) | XQC_CONN_ERR_APPLICATION_FLAG)

/* send CONNECTION_CLOSE with err */
#define XQC_CONN_ERR_INTERNAL(conn, err) do {       \
    if ((conn)->conn_err == 0) {                    \
        (conn)->conn_err = (err);                   \
        XQC_CONN_CLOSE_MSG(conn, "local error");    \
        (conn)->conn_flag |= XQC_CONN_FLAG_ERROR;   \
        xqc_conn_closing(conn);                     \
        xqc_log((conn)->log, XQC_LOG_ERROR,                    \
                "|conn:%p|err:0x%xi|%s|", (conn),             \
                XQC_CONN_ERR_CODE(err),                        \
                xqc_conn_addr_str(conn));                      \
    }                                               \
} while(0)                                          \

#define XQC_CONN_ERR(conn, err)                     \
    XQC_CONN_ERR_INTERNAL(conn, err)

#define XQC_CONN_APP_ERR(conn, err)                 \
    XQC_CONN_ERR_INTERNAL(conn, XQC_CONN_ERR_ENCODE_APPLICATION(err))

extern xqc_conn_settings_t internal_default_conn_settings;
extern const xqc_tls_callbacks_t xqc_conn_tls_cbs;

/* !!WARNING: to add state, please update conn_state_2_str */
typedef enum {
    /* server */
    XQC_CONN_STATE_SERVER_INIT = 0,
    XQC_CONN_STATE_SERVER_INITIAL_RECVD = 1,
    XQC_CONN_STATE_SERVER_INITIAL_SENT = 2,
    XQC_CONN_STATE_SERVER_HANDSHAKE_SENT = 3,
    XQC_CONN_STATE_SERVER_HANDSHAKE_RECVD = 4,
    /* client */
    XQC_CONN_STATE_CLIENT_INIT = 5,
    XQC_CONN_STATE_CLIENT_INITIAL_SENT = 6,
    XQC_CONN_STATE_CLIENT_INITIAL_RECVD = 7,
    XQC_CONN_STATE_CLIENT_HANDSHAKE_RECVD = 8,
    XQC_CONN_STATE_CLIENT_HANDSHAKE_SENT = 9,
    /* client & server */
    XQC_CONN_STATE_ESTABED = 10,
    XQC_CONN_STATE_CLOSING = 11,
    XQC_CONN_STATE_DRAINING = 12,
    XQC_CONN_STATE_CLOSED = 13,
    XQC_CONN_STATE_N = 14,
} xqc_conn_state_t;

#define XQC_CONN_IMMEDIATE_CLOSE_FLAGS (XQC_CONN_FLAG_ERROR)

/* !!WARNING: to add flag, please update conn_flag_2_str */
typedef enum {
    XQC_CONN_FLAG_WAIT_WAKEUP_SHIFT = 0,
    XQC_CONN_FLAG_HANDSHAKE_COMPLETED_SHIFT = 1,
    XQC_CONN_FLAG_CAN_SEND_1RTT_SHIFT = 2,
    XQC_CONN_FLAG_TICKING_SHIFT = 3,
    XQC_CONN_FLAG_ACK_HAS_GAP_SHIFT = 4,
    XQC_CONN_FLAG_TIME_OUT_SHIFT = 5,
    XQC_CONN_FLAG_ERROR_SHIFT = 6,
    XQC_CONN_FLAG_DATA_BLOCKED_SHIFT = 7,
    XQC_CONN_FLAG_DCID_OK_SHIFT = 8,
    XQC_CONN_FLAG_TOKEN_OK_SHIFT = 9,
    XQC_CONN_FLAG_HAS_0RTT_SHIFT = 10,
    XQC_CONN_FLAG_0RTT_OK_SHIFT = 11,
    XQC_CONN_FLAG_0RTT_REJ_SHIFT = 12,
    XQC_CONN_FLAG_UPPER_CONN_EXIST_SHIFT = 13,
    XQC_CONN_FLAG_INIT_RECVD_SHIFT = 14,
    XQC_CONN_FLAG_NEED_RUN_SHIFT = 15,
    XQC_CONN_FLAG_PING_SHIFT = 16,
    XQC_CONN_FLAG_HSK_ACKED_SHIFT = 17,
    XQC_CONN_FLAG_RESERVE_SHIFT = 18,
    XQC_CONN_FLAG_HANDSHAKE_DONE_RECVD_SHIFT = 19,
    XQC_CONN_FLAG_UPDATE_NEW_TOKEN_SHIFT = 20,
    XQC_CONN_FLAG_VERSION_NEGOTIATION_SHIFT = 21,
    XQC_CONN_FLAG_HANDSHAKE_CONFIRMED_SHIFT = 22,
    XQC_CONN_FLAG_HANDSHAKE_DONE_ACKED_SHIFT = 23,
    XQC_CONN_FLAG_ADDR_VALIDATED_SHIFT = 24,
    XQC_CONN_FLAG_LINGER_CLOSING_SHIFT = 25,
    XQC_CONN_FLAG_RETRY_RECVD_SHIFT = 26,
    XQC_CONN_FLAG_TLS_CH_SHIFT = 27,
    XQC_CONN_FLAG_TLS_HSK_COMPLETED_SHIFT = 28,
    XQC_CONN_FLAG_RECV_NEW_PATH_SHIFT = 29,
    XQC_CONN_FLAG_VALIDATE_REBINDING_SHIFT = 30,
    XQC_CONN_FLAG_CONN_CLOSING_NOTIFY_SHIFT = 31,
    XQC_CONN_FLAG_CONN_CLOSING_NOTIFIED_SHIFT = 32,
    XQC_CONN_FLAG_DGRAM_WAIT_FOR_1RTT_SHIFT = 33,
    XQC_CONN_FLAG_LOCAL_TP_UPDATED_SHIFT = 34,
    XQC_CONN_FLAG_PMTUD_PROBING_SHIFT = 35,
    XQC_CONN_FLAG_NO_DGRAM_NOTIFIED_SHIFT = 36,
    XQC_CONN_FLAG_DGRAM_MSS_NOTIFY_SHIFT = 37,
    XQC_CONN_FLAG_MP_WAIT_MP_READY_SHIFT = 38,
    XQC_CONN_FLAG_MP_READY_NOTIFY_SHIFT = 39,
    XQC_CONN_FLAG_HANDSHAKE_DONE_SENT_SHIFT = 40,
    XQC_CONN_FLAG_SERVER_ACCEPT_SHIFT = 41,
    XQC_CONN_FLAG_RETRY_SENT_SHIFT = 42,
    XQC_CONN_FLAG_DESTROYING_SHIFT = 43,
    XQC_CONN_FLAG_SHIFT_NUM,
} xqc_conn_flag_shift_t;

/*
 * MSVC uses int for a plain enum. Store the masks in uint64_t so the high
 * bits, including the multipath notifications, survive on Windows.
 */
typedef uint64_t xqc_conn_flag_t;

#define XQC_CONN_FLAG_WAIT_WAKEUP           ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_WAIT_WAKEUP_SHIFT)
#define XQC_CONN_FLAG_HANDSHAKE_COMPLETED   ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HANDSHAKE_COMPLETED_SHIFT)
#define XQC_CONN_FLAG_CAN_SEND_1RTT         ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_CAN_SEND_1RTT_SHIFT)
#define XQC_CONN_FLAG_TICKING               ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_TICKING_SHIFT)
#define XQC_CONN_FLAG_ACK_HAS_GAP           ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_ACK_HAS_GAP_SHIFT)
#define XQC_CONN_FLAG_TIME_OUT              ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_TIME_OUT_SHIFT)
#define XQC_CONN_FLAG_ERROR                 ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_ERROR_SHIFT)
#define XQC_CONN_FLAG_DATA_BLOCKED          ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_DATA_BLOCKED_SHIFT)
#define XQC_CONN_FLAG_DCID_OK               ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_DCID_OK_SHIFT)
#define XQC_CONN_FLAG_TOKEN_OK              ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_TOKEN_OK_SHIFT)
#define XQC_CONN_FLAG_HAS_0RTT              ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HAS_0RTT_SHIFT)
#define XQC_CONN_FLAG_0RTT_OK               ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_0RTT_OK_SHIFT)
#define XQC_CONN_FLAG_0RTT_REJ              ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_0RTT_REJ_SHIFT)
#define XQC_CONN_FLAG_UPPER_CONN_EXIST      ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_UPPER_CONN_EXIST_SHIFT)
#define XQC_CONN_FLAG_INIT_RECVD            ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_INIT_RECVD_SHIFT)
#define XQC_CONN_FLAG_NEED_RUN              ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_NEED_RUN_SHIFT)
#define XQC_CONN_FLAG_PING                  ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_PING_SHIFT)
#define XQC_CONN_FLAG_HSK_ACKED             ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HSK_ACKED_SHIFT)
#define XQC_CONN_FLAG_RESERVE               ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_RESERVE_SHIFT)
#define XQC_CONN_FLAG_HANDSHAKE_DONE_RECVD  ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HANDSHAKE_DONE_RECVD_SHIFT)
#define XQC_CONN_FLAG_UPDATE_NEW_TOKEN      ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_UPDATE_NEW_TOKEN_SHIFT)
#define XQC_CONN_FLAG_VERSION_NEGOTIATION   ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_VERSION_NEGOTIATION_SHIFT)
#define XQC_CONN_FLAG_HANDSHAKE_CONFIRMED   ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HANDSHAKE_CONFIRMED_SHIFT)
#define XQC_CONN_FLAG_HANDSHAKE_DONE_ACKED  ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HANDSHAKE_DONE_ACKED_SHIFT)
#define XQC_CONN_FLAG_ADDR_VALIDATED        ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_ADDR_VALIDATED_SHIFT)
#define XQC_CONN_FLAG_LINGER_CLOSING        ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_LINGER_CLOSING_SHIFT)
#define XQC_CONN_FLAG_RETRY_RECVD           ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_RETRY_RECVD_SHIFT)
#define XQC_CONN_FLAG_TLS_CH_RECVD          ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_TLS_CH_SHIFT)
#define XQC_CONN_FLAG_TLS_HSK_COMPLETED     ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_TLS_HSK_COMPLETED_SHIFT)
#define XQC_CONN_FLAG_RECV_NEW_PATH         ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_RECV_NEW_PATH_SHIFT)
#define XQC_CONN_FLAG_VALIDATE_REBINDING    ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_VALIDATE_REBINDING_SHIFT)
#define XQC_CONN_FLAG_CLOSING_NOTIFY        ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_CONN_CLOSING_NOTIFY_SHIFT)
#define XQC_CONN_FLAG_CLOSING_NOTIFIED      ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_CONN_CLOSING_NOTIFIED_SHIFT)
#define XQC_CONN_FLAG_DGRAM_WAIT_FOR_1RTT   ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_DGRAM_WAIT_FOR_1RTT_SHIFT)
#define XQC_CONN_FLAG_LOCAL_TP_UPDATED      ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_LOCAL_TP_UPDATED_SHIFT)
#define XQC_CONN_FLAG_PMTUD_PROBING         ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_PMTUD_PROBING_SHIFT)
#define XQC_CONN_FLAG_NO_DGRAM_NOTIFIED     ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_NO_DGRAM_NOTIFIED_SHIFT)
#define XQC_CONN_FLAG_DGRAM_MSS_NOTIFY      ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_DGRAM_MSS_NOTIFY_SHIFT)
#define XQC_CONN_FLAG_MP_WAIT_MP_READY      ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_MP_WAIT_MP_READY_SHIFT)
#define XQC_CONN_FLAG_MP_READY_NOTIFY       ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_MP_READY_NOTIFY_SHIFT)
#define XQC_CONN_FLAG_HANDSHAKE_DONE_SENT   ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_HANDSHAKE_DONE_SENT_SHIFT)
#define XQC_CONN_FLAG_SERVER_ACCEPT         ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_SERVER_ACCEPT_SHIFT)
#define XQC_CONN_FLAG_RETRY_SENT            ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_RETRY_SENT_SHIFT)
#define XQC_CONN_FLAG_DESTROYING                                               \
    ((xqc_conn_flag_t)1ULL << XQC_CONN_FLAG_DESTROYING_SHIFT)

/* Compile-time guards: regression here would silently break Windows multipath. */
_Static_assert(sizeof(xqc_conn_flag_t) == 8,
               "xqc_conn_flag_t must be 64-bit (MSVC truncates plain enum to int)");
_Static_assert(XQC_CONN_FLAG_MP_WAIT_MP_READY == ((xqc_conn_flag_t)1ULL << 38),
               "XQC_CONN_FLAG_MP_WAIT_MP_READY must be bit 38");
_Static_assert(XQC_CONN_FLAG_MP_READY_NOTIFY == ((xqc_conn_flag_t)1ULL << 39),
               "XQC_CONN_FLAG_MP_READY_NOTIFY must be bit 39");
_Static_assert(XQC_CONN_FLAG_RETRY_SENT == ((xqc_conn_flag_t)1ULL << 42),
               "XQC_CONN_FLAG_RETRY_SENT must be bit 42");
_Static_assert(XQC_CONN_FLAG_SHIFT_NUM <= 64, "connection flags must fit");

typedef struct {
    xqc_preferred_addr_t    preferred_address;
    xqc_usec_t              max_idle_timeout;
    uint8_t                 stateless_reset_token[XQC_STATELESS_RESET_TOKENLEN];
    uint8_t                 stateless_reset_token_present;
    uint64_t                max_udp_payload_size;
    uint64_t                max_data;
    uint64_t                max_stream_data_bidi_local;
    uint64_t                max_stream_data_bidi_remote;
    uint64_t                max_stream_data_uni;
    uint64_t                max_streams_bidi;
    uint64_t                max_streams_uni;
    uint64_t                ack_delay_exponent;
    xqc_usec_t              max_ack_delay;
    xqc_flag_t              disable_active_migration;
    uint64_t                active_connection_id_limit;
    uint64_t                no_crypto;
    uint64_t                enable_multipath;
    xqc_multipath_version_t multipath_version;
    uint64_t                max_datagram_frame_size;
    xqc_bool_t              reset_stream_at;
    uint32_t                conn_options[XQC_CO_MAX_NUM];
    uint8_t                 conn_option_num;

    xqc_fec_version_t       fec_version;
    uint64_t                enable_encode_fec;
    uint64_t                enable_decode_fec;
    uint64_t                fec_max_symbols_num;
    xqc_fec_schemes_e       fec_encoder_schemes[XQC_FEC_MAX_SCHEME_NUM];
    xqc_fec_schemes_e       fec_decoder_schemes[XQC_FEC_MAX_SCHEME_NUM];
    xqc_int_t               fec_encoder_schemes_num;
    xqc_int_t               fec_decoder_schemes_num;
    
    xqc_dgram_red_setting_e close_dgram_redundancy;
    uint64_t                init_max_path_id;

    uint64_t                extended_ack_features;
    /* Local receive limit is clamped to 63. Peer limits are QUIC varints. */
    uint64_t                max_receive_timestamps_per_ack;
    uint64_t                receive_timestamps_exponent;
    uint64_t                enable_pmtud;
} xqc_trans_settings_t;

typedef enum {
    XQC_STREAMS_BLOCKED_NONE = 0,
    XQC_STREAMS_BLOCKED_PENDING = 1,
    XQC_STREAMS_BLOCKED_SENT = 2,
} xqc_streams_blocked_state_t;

#define XQC_STREAM_CREDIT_NOTIFY_BIDI (1u << 0)
#define XQC_STREAM_CREDIT_NOTIFY_UNI (1u << 1)

typedef void (*xqc_conn_stream_credit_notify_pt)(
    xqc_connection_t *conn, xqc_stream_direction_t direction, void *user_data);

typedef struct {
    /* flow control limit */
    uint64_t                fc_max_data_can_send;
    uint64_t                fc_data_sent;
    uint64_t                fc_max_data_can_recv;
    uint64_t                fc_data_recved;
    uint64_t                fc_data_read;

    uint64_t                fc_max_streams_bidi_can_send;
    uint64_t                fc_max_streams_bidi_can_recv;
    uint64_t                fc_max_streams_uni_can_send;
    uint64_t                fc_max_streams_uni_can_recv;
    uint64_t                fc_max_streams_bidi_recv_wind; /* max stream id in window*/
    uint64_t                fc_max_streams_uni_recv_wind;

    uint64_t                fc_recv_windows_size;
    xqc_usec_t              fc_last_window_update_time;
    uint8_t                 fc_remote_tp_applied;
    uint8_t                 fc_bidi_streams_blocked;
    uint8_t                 fc_uni_streams_blocked;
} xqc_conn_flow_ctl_t;

/* a client's migration to the server's preferred address, RFC 9000 9.6 */
#define XQC_PREFERRED_ADDR_MAX_CHALLENGES 5

typedef enum {
    XQC_PREFERRED_ADDR_NONE = 0,   /* none offered, or none usable */
    XQC_PREFERRED_ADDR_OFFERED,    /* until the handshake is confirmed */
    XQC_PREFERRED_ADDR_VALIDATING, /* PATH_CHALLENGE sent to addr, or soon */
    XQC_PREFERRED_ADDR_MIGRATED,
    XQC_PREFERRED_ADDR_FAILED,
} xqc_preferred_addr_state_t;

typedef struct {
    xqc_preferred_addr_state_t  state;
    unsigned char               addr[sizeof(struct sockaddr_in6)];
    socklen_t                   addrlen;
    /* the unused connection ID that the packets to addr carry */
    xqc_cid_t                   dcid;
    /* the data of the challenge_cnt PATH_CHALLENGE frames sent to addr */
    unsigned char challenge_data[XQC_PREFERRED_ADDR_MAX_CHALLENGES]
                                [XQC_PATH_CHALLENGE_DATA_LEN];
    uint32_t                    challenge_cnt;
    /* once challenged, when the validation is abandoned (RFC 9000 8.2.4) */
    xqc_usec_t                  deadline;
    /* the datagram being processed comes from addr */
    xqc_bool_t                  recv_from_addr;
} xqc_preferred_addr_ctx_t;

/*
 * a server's move to its preferred address, RFC 9000 Section 9.6.2:
 * OFFERED until it probes the client from there (VALIDATING), MIGRATED
 * once it sends everything from there, FAILED if it gave up probing
 */
typedef struct {
    xqc_preferred_addr_state_t  state;
    /* the preferred address reached, and the client's address seen there */
    unsigned char               local_addr[sizeof(struct sockaddr_in6)];
    socklen_t                   local_addrlen;
    unsigned char               peer_addr[sizeof(struct sockaddr_in6)];
    socklen_t                   peer_addrlen;
    /* the unused client connection ID that the packets from there carry */
    xqc_cid_t                   dcid;
    /* the PATH_CHALLENGE frames sent from there, the last one at time */
    unsigned char challenge_data[XQC_PREFERRED_ADDR_MAX_CHALLENGES]
                                [XQC_PATH_CHALLENGE_DATA_LEN];
    uint32_t                    challenge_cnt;
    xqc_usec_t                  challenge_time;
    /*
     * once challenged, when the validation is abandoned (RFC 9000 8.2.4):
     * XQC_TIMER_PREFERRED_ADDR goes off then, until the path is validated
     */
    xqc_usec_t                  deadline;
    /* toward an unvalidated client address, the anti-amplification limit */
    uint64_t                    recv_bytes;
    uint64_t                    sent_bytes;
    xqc_bool_t                  validated;
    xqc_bool_t                  non_probing_recvd;
    /*
     * the datagram being processed reached dgram_local from dgram_peer,
     * which count once one of its packets is authenticated (dgram_counted)
     */
    xqc_bool_t                  recv_at_addr;
    xqc_bool_t                  dgram_counted;
    const struct sockaddr      *dgram_local;
    unsigned char               dgram_peer[sizeof(struct sockaddr_in6)];
    socklen_t                   dgram_peerlen;
    size_t                      dgram_size;
    uint32_t                    authenticated_pkts;
} xqc_server_preferred_addr_ctx_t;

typedef struct {
    xqc_list_head_t list_head;
    size_t          data_len;
    char            data[];
} xqc_hs_buffer_t;

typedef struct {
    xqc_uint_t              cur_out_key_phase; /* key phase used in current sent packets */
    xqc_uint_t              next_in_key_phase; /* key phase expected in next received packets */
    xqc_uint_t              key_update_cnt;    /* number of key updates per connection */

    /* for current out key phase */
    xqc_packet_number_t     first_sent_pktno;  /* lowest packet number sent with each key phase */
    xqc_packet_number_t     first_recv_pktno;  /* lowest packet number recv with each key phase */
    uint64_t                enc_pkt_cnt;       /* number of packet encrypt with each key phase */
    /* cached RFC 9001 Section 6.6 confidentiality limit */
    uint64_t                aead_confidentiality_limit;
    xqc_usec_t              initiate_time_guard;  /* time limit for initiating next key update */

    /*
     * RFC 9001 Section 6.1: set TRUE when the local endpoint initiates a key
     * update. Old read keys MUST be retained until a packet protected with the
     * peer's new keys is successfully unprotected; this flag stays TRUE until
     * then, and is cleared at that point where the 3*PTO old-key discard timer
     * is finally armed. It is FALSE for the responder role, which arms the
     * timer immediately after decrypting the peer's new-phase packet.
     */
    xqc_bool_t              awaiting_peer_key_update;

} xqc_key_update_ctx_t;

typedef struct xqc_ping_record_s {
    xqc_list_head_t list;
    uint8_t         notified;
    uint32_t        ref_cnt;
} xqc_ping_record_t;

struct xqc_connection_s {

    xqc_conn_settings_t             conn_settings;
    xqc_engine_t                   *engine;

    xqc_proto_version_t             version;

    /* original destination connection id, RFC 9000, Section 7.3. */
    xqc_cid_t                       original_dcid;
    /* initial source connection id, RFC 9000, Section 7.3 */
    xqc_cid_t                       initial_scid;

    /* retry source connection id, RFC 9000, Section 7.3 */
    xqc_cid_t                       retry_scid;

    xqc_cid_set_t                   dcid_set;
    xqc_cid_set_t                   scid_set;

    unsigned char                   peer_addr[sizeof(struct sockaddr_in6)];
    socklen_t                       peer_addrlen;

    unsigned char                   local_addr[sizeof(struct sockaddr_in6)];
    socklen_t                       local_addrlen;

    char                            addr_str[XQC_ADDR_STR_SIZE];
    size_t                          addr_str_len;

    unsigned char                   conn_token[XQC_MAX_TOKEN_LEN];
    unsigned char                  *enc_pkt;
    size_t                          enc_pkt_cap;
    size_t                          enc_pkt_len;
    uint32_t                        conn_token_len;
    uint32_t                        zero_rtt_count;
    uint32_t                        retry_count;
    uint32_t                        conn_close_count;
    uint32_t                        packet_need_process_count; /* xqc_engine_packet_process number */

    xqc_conn_state_t                conn_state;
    xqc_memory_pool_t              *conn_pool;

    /* tls instance for tls handshake and data encryption/decryption */
    xqc_tls_t                      *tls;

    xqc_id_hash_table_t            *streams_hash;
    xqc_id_hash_table_t            *passive_streams_hash;
    xqc_list_head_t                 conn_write_streams,
                                    conn_read_streams, /* xqc_stream_t */
                                    conn_closing_streams,
                                    conn_all_streams;
    xqc_stream_t                   *crypto_stream[XQC_ENC_LEV_MAX];
    uint64_t                        cur_stream_id_bidi_local;
    uint64_t                        cur_stream_id_uni_local;
    int64_t                         max_stream_id_bidi_remote;
    int64_t                         max_stream_id_uni_remote;

    xqc_trans_settings_t            local_settings;
    xqc_trans_settings_t            remote_settings;

    /* a bitmap to record if ACKs should be generated for path[pns] */
    uint64_t                        ack_flag;
    xqc_conn_flag_t                 conn_flag;
    xqc_conn_type_t                 conn_type;

    /* callback function and user_data to application layer */
    xqc_transport_callbacks_t       transport_cbs;
    void                           *user_data;      /* user_data for application layer */

    /* callback function and user_data to application-layer-protocol layer */
    char                           *alpn;
    size_t                          alpn_len;
    xqc_app_proto_callbacks_t       app_proto_cbs;
    void                           *proto_data;

    void                           *dgram_data;

    xqc_list_head_t                 undecrypt_packet_in[XQC_ENC_LEV_MAX];  /* buffer for reordered packets */
    uint32_t                        undecrypt_count[XQC_ENC_LEV_MAX];

    xqc_log_t                      *log;

    xqc_send_queue_t               *conn_send_queue;

    xqc_timer_manager_t             conn_timer_manager;

    xqc_usec_t                      last_ticked_time;
    xqc_usec_t                      next_tick_time;
    xqc_usec_t                      conn_create_time;
    xqc_usec_t                      handshake_complete_time; /* record the time when the handshake ends */
    xqc_usec_t                      first_data_send_time;    /* record the time when the bidirectional stream first sent data */
    xqc_usec_t                      conn_close_recv_time;
    xqc_usec_t                      conn_close_send_time;
    xqc_usec_t                      conn_last_send_time;
    xqc_usec_t                      conn_last_recv_time;
    xqc_usec_t                      conn_hsk_recv_time;

    xqc_conn_flow_ctl_t             conn_flow_ctl;

    /*
     * aggregate count of buffered STREAM frame nodes not yet consumed by the
     * application across all application streams; bounded by
     * conn_settings.max_buffered_stream_frames. Invariant: the CRYPTO
     * pseudo-stream shares stream_data_in.buffered_frame_count but is never
     * mirrored here (xqc_insert_crypto_frame() does not increment this), so
     * the release helpers must never be called for a crypto stream.
     */
    uint64_t buffered_stream_frame_count;

    uint32_t                        wakeup_pq_index;

    uint64_t                        conn_err;
    xqc_conn_err_type_t             conn_err_type;
    const char                     *conn_close_msg;

    /* for multi-path */
    xqc_multipath_mode_t            enable_multipath;
    xqc_path_ctx_t                 *conn_initial_path;
    xqc_list_head_t                 conn_paths_list;
    uint64_t                        validating_path_id;
    uint32_t                        create_path_count;
    uint32_t                        validated_path_count;
    uint32_t                        active_path_count;

    uint64_t                        curr_max_path_id;
    uint64_t                        local_max_path_id;
    uint64_t                        remote_max_path_id;

    /* client: migration to the server's preferred address */
    xqc_preferred_addr_ctx_t        preferred_addr;
    /* server: the move to its preferred address */
    xqc_server_preferred_addr_ctx_t server_preferred_addr;

    /* for qlog */
    uint32_t                        MTU_updated_count;    
    uint64_t                        packet_dropped_count;  /**< RFC 9001 §6.6: decryption failure count across all keys */
    
    
    const
    xqc_scheduler_callback_t       *scheduler_callback;
    void                           *scheduler;

    const
    xqc_reinj_ctl_callback_t       *reinj_callback;
    void                           *reinj_ctl;

    /* xqc_hs_buffer_t data buffer for crypto data from tls */
    xqc_list_head_t                 initial_crypto_data_list;
    xqc_list_head_t                 hsk_crypto_data_list;
    xqc_list_head_t                 application_crypto_data_list;

    /* for limit the length of crypto_data */
    size_t                          crypto_data_total_len;

    /* for key update */
    xqc_key_update_ctx_t            key_update_ctx;

    /* for data callback mode, instead of write_socket/write_mmsg */
    xqc_conn_pkt_filter_callback_pt pkt_filter_cb;
    void                           *pkt_filter_cb_user_data;

    /* for datagram */
    uint64_t                        next_dgram_id;
    xqc_list_head_t                 dgram_0rtt_buffer_list;
    uint16_t                        dgram_mss;

    struct {
        uint32_t                    total_dgram;
        uint32_t                    hp_dgram;
        uint32_t                    hp_red_dgram;
        uint32_t                    hp_red_dgram_mp;
        uint32_t                    timer_red_dgram;
    } dgram_stats;

    struct {
        uint64_t                    send_bytes;
        uint64_t                    reinjected_bytes;
        uint64_t                    recv_bytes;
    } stream_stats;         

    xqc_gp_timer_id_t               dgram_probe_timer;
    xqc_var_buf_t                  *last_dgram;

    /* min pkt_out_size across all paths */
    size_t                          pkt_out_size;
    size_t                          max_pkt_out_size;
    size_t                          probing_pkt_out_size;
    uint32_t                        probing_cnt;
    size_t                          max_acked_po_size;

    /* pending ping notification */
    xqc_list_head_t                 ping_notification_list;

    /* cc blocking stats */
    uint32_t                        sched_cc_blocked;
    uint32_t                        send_cc_blocked;

    /* internal loss detection stats */
    uint32_t                        detected_loss_cnt;

    /* max consecutive PTO cnt among all paths */
    uint16_t                        max_pto_cnt;
    uint32_t                        finished_streams;
    uint32_t                        cli_bidi_streams;
    uint32_t                        svr_bidi_streams;

    /* for fec */
    xqc_fec_ctl_t                  *fec_ctl;
    uint32_t                        fec_neg_fail_reason;


    /* receved pkts stats */
    struct {
        xqc_pkt_type_t              pkt_types[3];
        xqc_frame_type_bit_t        pkt_frames[3];
        uint32_t                    pkt_size[3];
        uint32_t                    pkt_udp_size[3];
        int                         pkt_err[3];
        xqc_usec_t                  pkt_timestamp[3];
        xqc_packet_number_t         pkt_pn[3];
        uint8_t                     curr_index;
        uint32_t                    conn_rcvd_pkts;
        uint32_t                    conn_authenticated_pkts;
        uint32_t                    conn_udp_pkts;
    } rcv_pkt_stats;

    struct {
        xqc_pkt_type_t              pkt_types[3];
        xqc_frame_type_bit_t        pkt_frames[3];
        uint32_t                    pkt_size[3];
        xqc_usec_t                  pkt_timestamp[3];
        xqc_packet_number_t         pkt_pn[3];
        uint8_t                     curr_index;
        uint32_t                    conn_sent_pkts;
    } snd_pkt_stats;

    uint8_t                         enable_pmtud;
    uint32_t                        burst_loss_cnt;
    xqc_usec_t                      conn_avg_close_delay;
    xqc_usec_t                      conn_avg_recv_delay;
    xqc_usec_t                      conn_latest_close_delay;
    uint32_t                        conn_calculated_frames;

    /* statistics for passive concurrent bidirectional streams */
    uint64_t                        passive_bidi_stream_cnt;      /* count of passive concurrent bidi streams */
    uint64_t                        passive_bidi_stream_max;      /* max count of passive concurrent bidi streams */

    xqc_conn_stream_credit_notify_pt stream_credit_notify;
    void                            *stream_credit_user_data;
    uint8_t                          stream_credit_notify_mask;
};

extern const xqc_h3_conn_settings_t default_local_h3_conn_settings;

const char *xqc_conn_flag_2_str(xqc_connection_t *conn, xqc_conn_flag_t conn_flag);
const char *xqc_conn_state_2_str(xqc_conn_state_t state);
void xqc_conn_init_flow_ctl(xqc_connection_t *conn);
void xqc_conn_mark_streams_blocked(xqc_connection_t *conn, int bidirectional);
void xqc_conn_set_stream_credit_notify(xqc_connection_t                *conn,
                                       xqc_conn_stream_credit_notify_pt cb,
                                       void *user_data);
void xqc_conn_request_stream_credit_notify(xqc_connection_t      *conn,
                                           xqc_stream_direction_t direction);
void xqc_conn_process_stream_credit(xqc_connection_t *conn);

xqc_connection_t *xqc_conn_create(xqc_engine_t *engine, xqc_cid_t *dcid, xqc_cid_t *scid,
    const xqc_conn_settings_t *settings, void *user_data, xqc_conn_type_t type);

xqc_connection_t *xqc_conn_server_create(xqc_engine_t *engine, const struct sockaddr *local_addr,
    socklen_t local_addrlen, const struct sockaddr *peer_addr, socklen_t peer_addrlen,
    xqc_cid_t *dcid, xqc_cid_t *scid, xqc_conn_settings_t *settings, void *user_data);

void xqc_conn_destroy(xqc_connection_t *xc);

xqc_int_t xqc_conn_client_on_alpn(xqc_connection_t *conn, const unsigned char *alpn, size_t alpn_len);
xqc_int_t xqc_conn_server_on_alpn(xqc_connection_t *conn, const unsigned char *alpn, size_t alpn_len);

ssize_t xqc_path_send_one_packet(xqc_connection_t *conn, xqc_path_ctx_t *path, xqc_packet_out_t *packet_out);
void xqc_conn_send_packets(xqc_connection_t *conn);
void xqc_conn_send_packets_batch(xqc_connection_t *conn);

void xqc_conn_check_path_utilization(xqc_connection_t *conn);
uint64_t xqc_conn_get_unscheduled_bytes(xqc_connection_t *conn);

xqc_int_t xqc_conn_enc_packet(xqc_connection_t *conn,
    xqc_path_ctx_t *path, xqc_packet_out_t *packet_out,
    char *enc_pkt, size_t enc_pkt_cap, size_t *enc_pkt_len, xqc_usec_t current_time);

void xqc_conn_transmit_pto_probe_packets(xqc_connection_t *conn);
void xqc_conn_transmit_pto_probe_packets_batch(xqc_connection_t *conn);
void xqc_conn_retransmit_lost_packets(xqc_connection_t *conn);
void xqc_conn_retransmit_lost_packets_batch(xqc_connection_t *conn);
xqc_int_t xqc_path_send_ping_to_probe(xqc_path_ctx_t *path, xqc_pkt_num_space_t pns, xqc_path_specified_flag_t flag);
void xqc_path_send_one_or_two_ack_elicit_pkts(xqc_path_ctx_t *path, xqc_pkt_num_space_t pns);
void xqc_conn_send_one_ack_eliciting_pkt(xqc_connection_t *conn, xqc_pkt_num_space_t pns);

xqc_int_t xqc_conn_check_handshake_completed(xqc_connection_t *conn);
xqc_int_t xqc_conn_is_handshake_confirmed(xqc_connection_t *conn);
xqc_int_t xqc_conn_immediate_close(xqc_connection_t *conn);
xqc_int_t xqc_conn_send_retry(xqc_connection_t *conn, unsigned char *token, unsigned token_len);
xqc_int_t xqc_conn_version_check(xqc_connection_t *c, uint32_t version);
xqc_int_t xqc_conn_send_version_negotiation(xqc_connection_t *c);
xqc_int_t xqc_conn_check_token(xqc_connection_t *conn, const unsigned char *token, unsigned token_len);
xqc_int_t xqc_conn_gen_token(xqc_connection_t *conn, unsigned char *token, unsigned *token_len);
xqc_int_t xqc_conn_early_data_reject(xqc_connection_t *conn);
xqc_int_t xqc_conn_early_data_accept(xqc_connection_t *conn);
xqc_bool_t xqc_conn_is_ready_to_send_early_data(xqc_connection_t *conn);
xqc_int_t xqc_conn_handshake_complete(xqc_connection_t *conn);

xqc_int_t xqc_conn_buff_undecrypt_packet_in(xqc_packet_in_t *packet_in, xqc_connection_t *conn,
    xqc_encrypt_level_t encrypt_level);
xqc_int_t xqc_conn_process_undecrypt_packet_in(xqc_connection_t *conn, xqc_encrypt_level_t encrypt_level);
void xqc_conn_buff_1rtt_packet(xqc_connection_t *conn, xqc_packet_out_t *po);
void xqc_conn_buff_1rtt_packets(xqc_connection_t *conn);
void xqc_conn_write_buffed_1rtt_packets(xqc_connection_t *conn);
xqc_usec_t xqc_conn_next_wakeup_time(xqc_connection_t *conn);

char *xqc_local_addr_str(xqc_engine_t *engine, const struct sockaddr *local_addr, socklen_t local_addrlen);
char *xqc_peer_addr_str(xqc_engine_t *engine, const struct sockaddr *peer_addr, socklen_t peer_addrlen);
char *xqc_conn_addr_str(xqc_connection_t *conn);
char *xqc_path_addr_str(xqc_path_ctx_t *path);

static inline void
xqc_conn_process_undecrypt_packets(xqc_connection_t *conn)
{
    /* process reordered 1RTT packets after handshake completed */
    if (conn->undecrypt_count[XQC_ENC_LEV_1RTT] > 0
        && conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED)
    {
        xqc_conn_process_undecrypt_packet_in(conn, XQC_ENC_LEV_1RTT);
    }

    /* process reordered 0RTT packets after 0RTT read key is installed */
    if (conn->undecrypt_count[XQC_ENC_LEV_0RTT] > 0
        && xqc_tls_is_key_ready(conn->tls, XQC_ENC_LEV_0RTT, XQC_KEY_TYPE_RX_READ))
    {
        xqc_conn_process_undecrypt_packet_in(conn, XQC_ENC_LEV_0RTT);
    }

    /* process reordered HSK packets after HSK read key is installed */
    if (conn->undecrypt_count[XQC_ENC_LEV_HSK] > 0
        && xqc_tls_is_key_ready(conn->tls, XQC_ENC_LEV_HSK, XQC_KEY_TYPE_RX_READ))
    {
        xqc_conn_process_undecrypt_packet_in(conn, XQC_ENC_LEV_HSK);
    }
}

static inline xqc_int_t
xqc_conn_has_undecrypt_packets(xqc_connection_t *conn)
{
    return conn->undecrypt_count[XQC_ENC_LEV_1RTT]
        || conn->undecrypt_count[XQC_ENC_LEV_0RTT]
        || conn->undecrypt_count[XQC_ENC_LEV_HSK];
}

/* process an UDP datagram */
xqc_int_t xqc_conn_process_packet(xqc_connection_t *c, const unsigned char *packet_in_buf,
    size_t packet_in_size, xqc_usec_t recv_time);

void xqc_conn_process_packet_recved_path(xqc_connection_t *conn, xqc_cid_t *scid, 
    size_t packet_in_size, xqc_usec_t recv_time);

/* record a received packet in the ACK ranges of its packet number space */
void xqc_conn_record_single(xqc_connection_t *c, xqc_packet_in_t *packet_in);

xqc_int_t xqc_conn_check_handshake_complete(xqc_connection_t *conn);


xqc_int_t xqc_conn_get_available_path_id(xqc_connection_t *conn, uint64_t *path_id);
xqc_int_t xqc_conn_try_add_new_conn_id(xqc_connection_t *conn, uint64_t retire_prior_to);
xqc_int_t xqc_conn_check_dcid(xqc_connection_t *conn, xqc_cid_t *dcid);
void xqc_conn_purge_removed_scid(xqc_connection_t *conn, xqc_cid_inner_t *inner_cid);
void xqc_conn_destroy_cids(xqc_connection_t *conn);
xqc_int_t xqc_conn_update_user_scid(xqc_connection_t *conn);
xqc_int_t xqc_conn_set_cid_retired_ts(xqc_connection_t *conn, xqc_cid_inner_t *inner_cid);

xqc_bool_t xqc_conn_peer_complete_address_validation(xqc_connection_t *c);
xqc_bool_t xqc_conn_has_hsk_keys(xqc_connection_t *c);
void *xqc_conn_get_user_data(xqc_connection_t *c);

/* transport parameters functions */
xqc_int_t xqc_conn_get_local_transport_params(xqc_connection_t *conn,
    xqc_transport_params_t *params);
xqc_int_t xqc_conn_set_early_remote_transport_params(xqc_connection_t *conn,
    const xqc_transport_params_t *params);

xqc_int_t xqc_conn_encode_local_tp(xqc_connection_t *conn, uint8_t *dst, size_t dst_cap,
    size_t *dst_len);

xqc_int_t xqc_conn_on_recv_retry(xqc_connection_t *conn, xqc_cid_t *retry_scid);

/* exposed for unit tests; validates the peer's transport parameters per RFC 9000 7.3 */
xqc_int_t xqc_conn_check_transport_params(xqc_connection_t *conn,
    const xqc_transport_params_t *params);

/* get idle timeout in milliseconds */
xqc_msec_t xqc_conn_get_idle_timeout(xqc_connection_t *conn);

xqc_int_t xqc_conn_confirm_key_update(xqc_connection_t *conn,
    xqc_bool_t initiated);
void xqc_conn_confirm_peer_key_update(xqc_connection_t *conn);

/* from send_ctl */
void xqc_conn_decrease_unacked_stream_ref(xqc_connection_t *conn, xqc_packet_out_t *packet_out);
void xqc_conn_increase_unacked_stream_ref(xqc_connection_t *conn, xqc_packet_out_t *packet_out);
void xqc_conn_update_stream_stats_on_sent(xqc_connection_t *conn, xqc_send_ctl_t *ctl, 
    xqc_packet_out_t *packet_out, xqc_usec_t now);
/* an acknowledgment of new packets restarts the default linger close timeout */
void xqc_conn_extend_linger_close(xqc_connection_t *conn, xqc_usec_t now);

/* 选择所有path的PTO中最大的那个，作为conn的PTO，用于连接级别的定时器触发:
 * - XQC_TIMER_LINGER_CLOSE
 * - XQC_TIMER_CONN_DRAINING
 * - XQC_TIMER_KEY_UPDATE
 * - XQC_TIMER_STREAM_CLOSE
 */
xqc_usec_t xqc_conn_get_max_pto(xqc_connection_t *conn);

uint32_t xqc_conn_get_max_pto_backoff(xqc_connection_t *conn, uint8_t available_only);

void xqc_conn_ptmud_probing(xqc_connection_t *conn);

/* 用于流控 */
xqc_usec_t xqc_conn_get_min_srtt(xqc_connection_t *conn, xqc_bool_t available_only);
xqc_usec_t xqc_conn_get_max_srtt(xqc_connection_t *conn);

void xqc_conn_check_app_limit(xqc_connection_t *conn);

void xqc_conn_timer_expire(xqc_connection_t *conn, xqc_usec_t now);

void xqc_conn_closing(xqc_connection_t *conn);

void xqc_conn_closing_notify(xqc_connection_t *conn);

xqc_int_t xqc_conn_send_rebinding_path_challenge(xqc_connection_t *conn,
    xqc_path_ctx_t *path, const struct sockaddr *peer_addr, socklen_t peer_addrlen,
    unsigned char *challenge_data, xqc_bool_t min_padding, uint64_t max_send_bytes,
    size_t *sent_bytes);

/* client: the server's transport parameters carry preferred_address */
xqc_int_t xqc_conn_on_preferred_address(xqc_connection_t           *conn,
                                        const xqc_preferred_addr_t *preferred);

/* client: start the migration to the preferred address, if any */
void xqc_conn_preferred_addr_start(xqc_connection_t *conn, xqc_usec_t now);

/* client: a datagram comes from peer_addr, before its packets are processed */
void xqc_conn_preferred_addr_on_datagram(xqc_connection_t      *conn,
                                         const struct sockaddr *peer_addr);

/*
 * client: answer a PATH_CHALLENGE that came from the preferred address
 * under validation; XQC_FALSE if it came from elsewhere
 */
xqc_bool_t xqc_conn_preferred_addr_on_challenge(xqc_connection_t *conn,
                                                unsigned char *challenge_data);

/*
 * client: a PATH_RESPONSE; -XQC_EIGNORE_PKT if it answers none of the
 * PATH_CHALLENGE frames sent to the preferred address
 */
xqc_int_t
xqc_conn_preferred_addr_on_response(xqc_connection_t    *conn,
                                    const unsigned char *response_data);

/* client: the server acknowledged a NEW_CONNECTION_ID frame */
void xqc_conn_preferred_addr_on_cid_acked(xqc_connection_t *conn,
                                          xqc_usec_t        now);

void xqc_conn_preferred_addr_on_timeout(xqc_connection_t *conn, xqc_usec_t now);

/*
 * server: offer the preferred addresses of the connection settings, with a
 * connection ID of sequence number 1
 */
xqc_int_t xqc_conn_server_preferred_addr_init(xqc_connection_t *conn);

/*
 * server: a datagram reached local_addr from peer_addr, before its packets
 * are processed
 */
void xqc_conn_server_preferred_addr_on_datagram(
    xqc_connection_t *conn, const struct sockaddr *local_addr,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen, size_t size);

/*
 * server: answer there a PATH_CHALLENGE that reached the preferred address,
 * or drop it; XQC_FALSE if it reached another address
 */
xqc_bool_t
xqc_conn_server_preferred_addr_on_challenge(xqc_connection_t *conn,
                                            unsigned char    *challenge_data);

/*
 * server: a PATH_RESPONSE; -XQC_EIGNORE_PKT if it answers none of the
 * PATH_CHALLENGE frames sent from the preferred address
 */
xqc_int_t
xqc_conn_server_preferred_addr_on_response(xqc_connection_t    *conn,
                                           const unsigned char *response_data);

/* server: a packet is processed, before it is recorded */
void xqc_conn_server_preferred_addr_on_packet(xqc_connection_t *conn,
                                              xqc_packet_in_t  *packet_in);

/* server: the packets of a datagram were processed without error */
void xqc_conn_server_preferred_addr_on_processed(xqc_connection_t *conn,
                                                 xqc_usec_t        now);

/* server: XQC_TIMER_PREFERRED_ADDR, the deadline of the validation */
void xqc_conn_server_preferred_addr_on_timeout(xqc_connection_t *conn,
                                               xqc_usec_t        now);

int xqc_conn_buff_0rtt_datagram(xqc_connection_t *conn, void *data, size_t data_len, uint64_t dgram_id, xqc_data_qos_level_t qos_level);

void xqc_conn_destroy_0rtt_datagram_buffer_list(xqc_connection_t *conn);
void xqc_conn_resend_0rtt_datagram(xqc_connection_t *conn);

xqc_gp_timer_id_t xqc_conn_register_gp_timer(xqc_connection_t *conn, char *timer_name, xqc_gp_timer_timeout_pt cb, void *user_data);

void xqc_conn_unregister_gp_timer(xqc_connection_t *conn, xqc_gp_timer_id_t gp_timer_id);

xqc_int_t xqc_conn_gp_timer_set(xqc_connection_t *conn, xqc_gp_timer_id_t gp_timer_id, xqc_usec_t expire_time);

xqc_int_t xqc_conn_gp_timer_unset(xqc_connection_t *conn, xqc_gp_timer_id_t gp_timer_id);

xqc_int_t xqc_conn_gp_timer_get_info(xqc_connection_t *conn, xqc_gp_timer_id_t gp_timer_id, xqc_bool_t *is_set, xqc_usec_t *expire_time);


void xqc_conn_schedule_packets_to_paths(xqc_connection_t *conn);

void xqc_conn_encode_transport_state(xqc_connection_t *conn, char *buf, size_t buf_sz);

static inline xqc_uint_t 
xqc_conn_get_mss(xqc_connection_t *conn) {
    return conn->pkt_out_size + XQC_ACK_SPACE;
}

xqc_int_t xqc_conn_handle_stateless_reset(xqc_connection_t *conn,
    const uint8_t *sr_token);

xqc_int_t xqc_conn_handle_deprecated_stateless_reset(xqc_connection_t *conn,
    const xqc_cid_t *scid);

void xqc_conn_try_to_update_mss(xqc_connection_t *conn);

void xqc_conn_get_stats_internal(xqc_connection_t *conn, xqc_conn_stats_t *stats);

xqc_ping_record_t* xqc_conn_create_ping_record(xqc_connection_t *conn);

void xqc_conn_destroy_ping_record(xqc_ping_record_t *pr);

void xqc_conn_destroy_ping_notification_list(xqc_connection_t *conn);

xqc_int_t xqc_conn_send_ping_internal(xqc_connection_t *conn, void *ping_user_data, xqc_bool_t notify);

void xqc_conn_encode_mp_settings(xqc_connection_t *conn, char *buf, size_t buf_sz);

void xqc_path_send_packets(xqc_connection_t *conn, xqc_path_ctx_t *path,
    xqc_list_head_t *head, int congest, xqc_send_type_t send_type);

xqc_int_t xqc_conn_try_to_enable_multipath(xqc_connection_t *conn);
xqc_int_t xqc_conn_add_path_cid_sets(xqc_connection_t *conn, uint32_t start, uint32_t end);
xqc_msec_t xqc_conn_get_queue_fin_timeout(xqc_connection_t *conn);
void xqc_conn_set_init_idle_timeout(xqc_connection_t *conn, xqc_msec_t init_idle_time_out);
void xqc_conn_try_to_enable_pmtud(xqc_connection_t *conn);

xqc_int_t xqc_conn_server_accept(xqc_connection_t *c, xqc_packet_in_t *packet_in);
#endif /* _XQC_CONN_H_INCLUDED_ */
