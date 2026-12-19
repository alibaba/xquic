
/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_MULTIPATH_H
#define XQC_MULTIPATH_H

#include <xquic/xquic_typedef.h>
#include <xquic/xquic.h>
#include <xquic/xqc_http3.h>
#include "src/transport/xqc_cid.h"
#include "src/common/xqc_common.h"
#include "src/transport/xqc_packet.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_frame_parser.h"


/* enable multipath */
typedef enum {
    XQC_CONN_MP_DISABLED      = 0,    /* 00 */
    XQC_CONN_MP_ENABLED       = 1,    /* 01 */
} xqc_multipath_mode_t;

/* path state */
typedef enum {
    XQC_PATH_STATE_INIT       = 0,    /* initial state */
    XQC_PATH_STATE_VALIDATING = 1,    /* PATH_CHALLENGE sent/received on new path */
    XQC_PATH_STATE_ACTIVE     = 2,    /* PATH_RESPONSE received */
    XQC_PATH_STATE_CLOSING    = 3,    /* PATH_ABANDONED sent or received */
    XQC_PATH_STATE_CLOSED     = 4,    /* PATH_ABANDONED acked or draining timeout */
} xqc_path_state_t;

/* path close mode: passive & proactive */
typedef enum {
    XQC_PATH_CLOSE_PASSIVE    = 0,
    XQC_PATH_CLOSE_PROACTIVE  = 1,
} xqc_path_close_mode_t;

typedef enum {
    XQC_SEND_TYPE_NORMAL,
    XQC_SEND_TYPE_NORMAL_HIGH_PRI,
    XQC_SEND_TYPE_RETRANS,
    XQC_SEND_TYPE_PTO_PROBE,
    XQC_SEND_TYPE_N,
} xqc_send_type_t;

typedef enum {
    XQC_PATH_FLAG_SEND_STATUS_SHIFT,
    XQC_PATH_FLAG_RECV_STATUS_SHIFT,
    XQC_PATH_FLAG_SOCKET_ERROR_SHIFT,
    XQC_PATH_FLAG_SHOULD_ACK_INIT_SHIFT,
    XQC_PATH_FLAG_SHOULD_ACK_HSK_SHIFT,
    XQC_PATH_FLAG_SHOULD_ACK_01RTT_SHIFT,
} xqc_path_flag_shift_t;

typedef enum {
    XQC_PATH_FLAG_SEND_STATUS       = 1 << XQC_PATH_FLAG_SEND_STATUS_SHIFT,
    XQC_PATH_FLAG_RECV_STATUS       = 1 << XQC_PATH_FLAG_RECV_STATUS_SHIFT,
    XQC_PATH_FLAG_SOCKET_ERROR      = 1 << XQC_PATH_FLAG_SOCKET_ERROR_SHIFT,
    XQC_PATH_FLAG_SHOULD_ACK_INIT   = 1 << XQC_PATH_FLAG_SHOULD_ACK_INIT_SHIFT,
    XQC_PATH_FLAG_SHOULD_ACK_HSK    = 1 << XQC_PATH_FLAG_SHOULD_ACK_HSK_SHIFT,
    XQC_PATH_FLAG_SHOULD_ACK_01RTT  = 1 << XQC_PATH_FLAG_SHOULD_ACK_01RTT_SHIFT,
} xqc_path_flag_t;

typedef enum {
    XQC_PATH_SPECIFIED_BY_ACK       = 1 << 0,  /* ack */
    XQC_PATH_SPECIFIED_BY_PCPR      = 1 << 1,  /* path challenge & response */
    XQC_PATH_SPECIFIED_BY_PTO       = 1 << 2,  /* PTO probe */
    XQC_PATH_SPECIFIED_BY_REINJ     = 1 << 3,  /* reinjection on a specific path */
    XQC_PATH_SPECIFIED_BY_PTMUD     = 1 << 4,  /* PMTUD Probe */
    XQC_PATH_SPECIFIED_BY_KAP       = 1 << 5,  /* Keepalive Probe */
    XQC_PATH_SPECIFIED_BY_PQP       = 1 << 6,  /* Path Quality Probe */
    XQC_PATH_SPECIFIED_BY_FEC       = 1 << 7,  /* FEC repair symbol */
} xqc_path_specified_flag_t;

typedef enum {
    XQC_PATH_CLASS_AVAILABLE_HIGH,
    XQC_PATH_CLASS_STANDBY_HIGH,
    XQC_PATH_CLASS_AVAILABLE_MID,
    XQC_PATH_CLASS_STANDBY_MID,
    XQC_PATH_CLASS_AVAILABLE_LOW,
    XQC_PATH_CLASS_STANDBY_LOW,
    XQC_PATH_CLASS_PERF_CLASS_SIZE,
} xqc_path_perf_class_t;

#define XQC_REBINDING_MAX_MTU_PROBE_RETRIES 3

/* the PATH_CHALLENGE frames of a NAT rebinding candidate before its last one */
#define XQC_REBINDING_PREV_CHALLENGES (1 + XQC_REBINDING_MAX_MTU_PROBE_RETRIES)

typedef enum {
    XQC_REBINDING_IDLE = 0,
    XQC_REBINDING_ADDRESS_VALIDATING,
    XQC_REBINDING_MTU_VALIDATING,
} xqc_rebinding_state_t;

/*
 * The validation of the path MTU (RFC 9000 Sections 8.2.1 and 8.2.3), which
 * a PATH_RESPONSE to a PATH_CHALLENGE expanded to 1200 bytes does with that
 * of the peer address. One to an unexpanded PATH_CHALLENGE validates the
 * peer address only: an expanded PATH_CHALLENGE then validates the path MTU.
 */
typedef enum {
    XQC_PATH_MTU_UNVALIDATED = 0,
    /* the expanded PATH_CHALLENGE, path_challenge_data, is out */
    XQC_PATH_MTU_VALIDATING,
    XQC_PATH_MTU_VALIDATED,
} xqc_path_mtu_state_t;

/*
 * the expanded PATH_CHALLENGE frames that a path sends again when the time
 * of a path validation runs out, as for the MTU of a NAT rebinding
 */
#define XQC_PATH_MTU_MAX_PROBE_RETRIES XQC_REBINDING_MAX_MTU_PROBE_RETRIES

typedef struct {
    /* Path lifetime statistics are preserved when a candidate is cleared. */
    uint32_t              count;
    uint32_t              valid;
    unsigned char         addr[sizeof(struct sockaddr_in6)];
    socklen_t             addrlen;
    uint64_t              recv_bytes;
    uint64_t              sent_bytes;
    uint32_t              mtu_probe_retries;
    xqc_rebinding_state_t state;
    xqc_bool_t            initial_challenge_padded;
    unsigned char         challenge_data[XQC_PATH_CHALLENGE_DATA_LEN];
    /*
     * the number of payloads that the candidate's PATH_CHALLENGE frames
     * carried, the last one in challenge_data and the others in
     * prev_challenge_data: the address probe's, then those of the MTU probes.
     * A PATH_RESPONSE still answers them (RFC 9000 Section 8.2.3), also once
     * the validation is over, until the next candidate.
     */
    uint32_t              challenges;
    unsigned char prev_challenge_data[XQC_REBINDING_PREV_CHALLENGES]
                                     [XQC_PATH_CHALLENGE_DATA_LEN];
} xqc_path_rebinding_t;

/*
 * Size of the address text of a connection or a path,
 * "l-<address>-<port>-<scid> p-<address>-<port>-<dcid>" (xqc_conn_addr_str(),
 * xqc_path_addr_str()): the separators and the terminating NUL, and for each
 * end an IPv6 address, a 5-digit port and a CID in hex, 2 digits per byte.
 */
#define XQC_ADDR_STR_SIZE                                                   \
    (sizeof("l--- p---")                                                    \
     + 2 * (INET6_ADDRSTRLEN - 1 + 5 + 2 * XQC_MAX_CID_LEN))

/* path context */
struct xqc_path_ctx_s {

    /* Path_identifier */
    uint64_t            path_id;    /* path identifier */
    xqc_cid_t           path_scid;
    xqc_cid_t           path_dcid;

    /* Path_address: 4-tuple */
    unsigned char       peer_addr[sizeof(struct sockaddr_in6)],
                        local_addr[sizeof(struct sockaddr_in6)];
    socklen_t           peer_addrlen,
                        local_addrlen;

    char                addr_str[XQC_ADDR_STR_SIZE];
    socklen_t           addr_str_len;

    /* server-side NAT rebinding candidate and validation state */
    xqc_path_rebinding_t rebinding;

    /* Path_state */
    xqc_path_state_t    path_state;
    unsigned char       path_challenge_data[XQC_PATH_CHALLENGE_DATA_LEN];
    /*
     * RFC 9000 Section 8.2.3: once path_challenge_prev_set, the payload of
     * the PATH_CHALLENGE sent before the current one, which a PATH_RESPONSE
     * still matches
     */
    unsigned char path_challenge_prev[XQC_PATH_CHALLENGE_DATA_LEN];
    xqc_bool_t    path_challenge_prev_set;

    xqc_path_flag_t     path_flag;

    /* application layer path status, sync via PATH_STATUS frame */
    xqc_app_path_status_t   app_path_status;
    xqc_app_path_status_t   next_app_path_state;
    uint64_t                app_path_status_send_seq_num;
    uint64_t                app_path_status_recv_seq_num;

    /* Last advertised preferences, independent of scheduler state. */
    uint8_t                 qlog_created;
    uint8_t                 qlog_local_status;
    uint8_t                 qlog_remote_status;

    xqc_usec_t              last_app_path_status_changed_time;

    /* Path cc & ack tracking */
    xqc_send_ctl_t     *path_send_ctl;
    xqc_pn_ctl_t       *path_pn_ctl;


    /* path send buffer, used to store packets scheduled to this path */
    xqc_list_head_t     path_schedule_buf[XQC_SEND_TYPE_N];
    uint32_t            path_schedule_bytes;
    uint32_t            path_schedule_copies;
    xqc_list_head_t     path_reinj_tmp_buf;

    /* related structs */
    xqc_connection_t   *parent_conn;
    xqc_list_head_t     path_list;

    /* Path_metrics */
    xqc_path_metrics_t  path_metrics;
    xqc_usec_t          path_create_time;
    xqc_usec_t          path_destroy_time;

    /* path backup mode */
    uint32_t            standby_probe_count;
    uint32_t            app_path_status_changed_count;

    /* PTMUD */
    size_t              curr_pkt_out_size;
    size_t              path_max_pkt_out_size;
    /*
     * RFC 9000 Section 8.2.1: a PATH_CHALLENGE of the path went out in a
     * datagram smaller than 1200 bytes, so its validation leaves the path
     * MTU to validate
     */
    xqc_bool_t           path_challenge_unpadded;
    xqc_path_mtu_state_t path_mtu_state;
    uint32_t             path_mtu_probe_retries;

    /* 
     * Record pkt receive timestamp info. Null if local 
     * conn_setting.extended_ack_features & XQC_ACK_EXT_FEATURE_BIT_RECV_TS == 0
     */
    xqc_recv_timestamps_info_t *recv_ts_info;
};

/* 埋点路径信息 */
/* 区别于xquic.h的xqc_path_metrics_t，填在conn_stat的conn_info字段里 */
typedef struct {
    uint64_t            path_id;
    uint8_t             path_state;
    uint8_t             app_path_status;

    uint64_t            path_bytes_send;
    uint64_t            path_bytes_recv;
    
    uint64_t            path_create_time;
    uint64_t            path_destroy_time;
    
    uint64_t            srtt;
    uint32_t            loss_cnt;
    uint32_t            tlp_cnt;
    uint32_t            pkt_send_cnt;
    uint32_t            pkt_recv_cnt;
    uint32_t            dgram_send_cnt;
    uint32_t            dgram_recv_cnt;
    uint32_t            red_dgram_send_cnt;
    uint32_t            red_dgram_recv_cnt;

    uint32_t            standby_probe_count;
    uint32_t            app_path_status_changed_count;    
} xqc_path_info_t;

xqc_bool_t xqc_is_same_addr(const struct sockaddr *sa1, const struct sockaddr *sa2);
xqc_bool_t xqc_is_same_addr_as_any_path(xqc_connection_t *conn, const struct sockaddr *peer_addr);

xqc_int_t xqc_generate_path_challenge_data(xqc_connection_t *conn, xqc_path_ctx_t *path);

xqc_int_t xqc_path_init(xqc_path_ctx_t *path, xqc_connection_t *conn);

/* check mp support */
xqc_multipath_mode_t xqc_conn_enable_multipath(xqc_connection_t *conn);

/* check multipath version negotiation */
xqc_multipath_version_t xqc_conn_multipath_version_negotiation(xqc_connection_t *conn);

/* init path_list & initial path for connection */
xqc_int_t xqc_conn_init_paths_list(xqc_connection_t *conn);

/* destroy all the paths of the connection */
void xqc_conn_destroy_paths_list(xqc_connection_t *conn);

void xqc_path_schedule_buf_destroy(xqc_path_ctx_t *path);
void xqc_path_schedule_buf_pre_destroy(xqc_send_queue_t *send_queue, xqc_path_ctx_t *path);

/* create path inner */
xqc_path_ctx_t *xqc_conn_create_path_inner(xqc_connection_t *conn, 
    xqc_cid_t *scid, xqc_cid_t *dcid, xqc_app_path_status_t path_status, uint64_t path_id);

/* server update client addr when recv path_challenge frame */
xqc_int_t xqc_conn_server_init_path_addr(xqc_connection_t *conn, uint64_t path_id,
    const struct sockaddr *local_addr, socklen_t local_addrlen,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen);

void xqc_path_rebinding_clear(xqc_path_ctx_t *path);
xqc_path_ctx_t *xqc_path_rebinding_find_by_challenge(xqc_connection_t *conn,
    const unsigned char *challenge_data);
xqc_int_t xqc_path_rebinding_on_authenticated_datagram(xqc_connection_t *conn,
    xqc_path_ctx_t *path, const struct sockaddr *peer_addr, socklen_t peer_addrlen,
    size_t recv_bytes, xqc_usec_t now);
xqc_int_t xqc_path_rebinding_on_response(xqc_connection_t *conn,
    xqc_path_ctx_t *path, const unsigned char *challenge_data, xqc_usec_t now);
void xqc_path_rebinding_on_timeout(xqc_connection_t *conn, xqc_path_ctx_t *path,
    xqc_usec_t now);

xqc_int_t xqc_conn_client_init_path_addr(xqc_connection_t *conn);

void xqc_set_path_state(xqc_path_ctx_t *path, xqc_path_state_t state);

/* path state: "ACTIVE" -> "CLOSING" */
xqc_int_t xqc_path_immediate_close(xqc_path_ctx_t *path);

xqc_int_t xqc_path_abandon(xqc_path_ctx_t *path, xqc_bool_t local,
                           uint64_t error_code);

/* path state: "ACTIVE/CLOSING/DRAINING" -> "CLOSED" */
xqc_int_t xqc_path_closed(xqc_path_ctx_t *path);

/* find path */
xqc_path_ctx_t *xqc_conn_find_path_by_path_id(xqc_connection_t *conn, uint64_t path_id);
xqc_path_ctx_t *xqc_conn_find_path_by_scid(xqc_connection_t *conn, xqc_cid_t *scid);

void xqc_path_send_buffer_append(xqc_path_ctx_t *path, xqc_packet_out_t *packet_out, xqc_list_head_t *head);
void xqc_path_send_buffer_remove(xqc_path_ctx_t *path, xqc_packet_out_t *packet_out);
void xqc_path_send_buffer_clear(xqc_connection_t *conn, xqc_path_ctx_t *path, xqc_list_head_t *head, xqc_send_type_t send_type);

xqc_int_t xqc_set_application_path_status(xqc_path_ctx_t *path, xqc_app_path_status_t status, xqc_bool_t is_tx);

/* path statistics */
void xqc_conn_path_metrics_print(xqc_connection_t *conn, xqc_conn_stats_t *stats);
void xqc_request_path_metrics_print(xqc_connection_t *conn, xqc_h3_stream_t *h3_stream, xqc_request_stats_t *stats);

void xqc_stream_path_metrics_print(xqc_connection_t *conn, xqc_stream_t *stream, char *buff, size_t buff_size);
void xqc_stream_path_metrics_on_send(xqc_connection_t *conn, xqc_packet_out_t *po);
void xqc_stream_path_metrics_on_recv(xqc_connection_t *conn, xqc_stream_t *stream, xqc_packet_in_t *pi);

xqc_msec_t xqc_path_get_idle_timeout(xqc_path_ctx_t *path);

xqc_usec_t xqc_path_get_validation_timeout(xqc_path_ctx_t *path);

xqc_bool_t xqc_path_on_response(xqc_path_ctx_t      *path,
                                const unsigned char *data);

void xqc_path_validate(xqc_path_ctx_t *path);

void xqc_path_mtu_validation_timeout(xqc_path_ctx_t *path, xqc_usec_t now);

xqc_int_t xqc_conn_is_current_mp_version_supported(xqc_multipath_version_t mp_version);

xqc_bool_t xqc_path_is_initial_path(xqc_path_ctx_t *path);

void xqc_path_record_info(xqc_path_ctx_t *path, xqc_path_info_t *path_info);

xqc_bool_t xqc_path_is_full(xqc_path_ctx_t *path);

xqc_int_t xqc_path_standby_probe(xqc_path_ctx_t *path);

xqc_path_perf_class_t xqc_path_get_perf_class(xqc_path_ctx_t *path);

/*
 * xqc_path_get_perf_class() with the lowest srtt of the connection's active
 * paths, xqc_conn_get_min_srtt(conn, 0), given by the caller: a scheduler
 * that classifies every path for a packet computes it once, not per path.
 */
xqc_path_perf_class_t
xqc_path_get_perf_class_with_min_srtt(xqc_path_ctx_t *path,
                                      xqc_usec_t      min_srtt);

double xqc_path_recent_loss_rate(xqc_path_ctx_t *path);

double xqc_conn_recent_loss_rate(xqc_connection_t *conn);

#endif /* XQC_MULTIPATH_H */

