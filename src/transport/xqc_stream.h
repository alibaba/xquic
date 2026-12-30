/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef _XQC_STREAM_H_INCLUDED_
#define _XQC_STREAM_H_INCLUDED_

#include <xquic/xquic_typedef.h>
#include <xquic/xquic.h>
#include "src/common/xqc_list.h"
#include "src/transport/xqc_packet.h"

#define XQC_UNDEFINE_STREAM_ID XQC_MAX_UINT64_VALUE
#define XQC_STREAM_TRANSPORT_STATE_SZ 128

#define XQC_STREAM_CLOSE_MSG(stream, msg) do {      \
    if ((stream)->stream_close_msg == NULL) {       \
        (stream)->stream_close_msg = (msg);         \
    }                                               \
} while(0)                                          \

typedef enum {
    XQC_CLI_BID = 0,
    XQC_SVR_BID = 1,
    XQC_CLI_UNI = 2,
    XQC_SVR_UNI = 3,
    XQC_STREAM_TYPE_MAX = 4,
} xqc_stream_type_t;


typedef enum {
    XQC_STREAM_FLAG_READY_TO_WRITE  = 1 << 0,
    XQC_STREAM_FLAG_READY_TO_READ   = 1 << 1,
    XQC_STREAM_FLAG_DATA_BLOCKED    = 1 << 2,
    XQC_STREAM_FLAG_HAS_0RTT        = 1 << 3,
    XQC_STREAM_FLAG_HAS_H3          = 1 << 4,
    XQC_STREAM_FLAG_NEED_CLOSE      = 1 << 5,
    XQC_STREAM_FLAG_FIN_WRITE       = 1 << 6,
    XQC_STREAM_FLAG_CLOSED          = 1 << 7,
    XQC_STREAM_FLAG_UNEXPECTED      = 1 << 8,
    XQC_STREAM_FLAG_DISCARDED       = 1 << 9,   /* stream create_notify with error, all stream data will be discarded */
    XQC_STREAM_FLAG_STOP_SENDING_SENT = 1 << 10,
    XQC_STREAM_FLAG_MAX_STREAM_DATA_PENDING = 1 << 11, /* deferred until 1RTT */
} xqc_stream_flag_t;

typedef enum {
    XQC_SEND_STREAM_ST_READY        = 0,
    XQC_SEND_STREAM_ST_SEND         = 1,
    XQC_SEND_STREAM_ST_DATA_SENT    = 2,
    XQC_SEND_STREAM_ST_DATA_RECVD   = 3,
    XQC_SEND_STREAM_ST_RESET_SENT   = 4,
    XQC_SEND_STREAM_ST_RESET_RECVD  = 5,
} xqc_send_stream_state_t;

typedef enum {
    XQC_RECV_STREAM_ST_RECV         = 0,
    XQC_RECV_STREAM_ST_SIZE_KNOWN   = 1,
    XQC_RECV_STREAM_ST_DATA_RECVD   = 2,
    XQC_RECV_STREAM_ST_DATA_READ    = 3,
    XQC_RECV_STREAM_ST_RESET_RECVD  = 4,
    XQC_RECV_STREAM_ST_RESET_READ   = 5,
} xqc_recv_stream_state_t;

typedef enum {
    XQC_STREAM_PRI_DEFAULT  = 0,
    XQC_STREAM_PRI_HIGH     = 1,
    XQC_STREAM_PRI_NORMAL   = 2,
} xqc_stream_priority_t;

typedef struct {
    uint64_t                fc_max_stream_data_can_send;
    uint64_t                fc_max_stream_data_can_recv;
    uint64_t                fc_stream_recv_window_size;
    xqc_usec_t              fc_last_window_update_time;
} xqc_stream_flow_ctl_t;


/* Put one STREAM frame */
typedef struct xqc_stream_frame_s {
    xqc_list_head_t         sf_list;
    unsigned char          *data;
    unsigned                data_length;
    uint64_t                data_offset;
    uint64_t                next_read_offset;   /* next offset in frame */
    unsigned char           fin;
} xqc_stream_frame_t;


/* Put all received STREAM data here */
typedef struct xqc_stream_data_in_s {
    /* A list of STREAM frame, order by offset */
    xqc_list_head_t         frames_tailq;       /* xqc_stream_frame_t */
    uint64_t                merged_offset_end;  /* [0,end) */
    uint64_t                next_read_offset;   /* next offset in stream */
    uint64_t                stream_length;
    xqc_bool_t              stream_determined;

    /* buffered out-of-order frame resource tracking (CWE-770 mitigation) */
    uint64_t                buffered_frame_count;   /* number of buffered frame nodes */
    uint64_t                buffered_data_bytes;    /* total bytes of buffered frame data */
} xqc_stream_data_in_t;


typedef struct xqc_stream_write_buff_s {
    xqc_list_head_t         sw_list;
    unsigned char          *sw_data;
    unsigned                data_length;
    uint64_t                data_offset;
    uint64_t                next_write_offset;
    unsigned char           fin;
} xqc_stream_write_buff_t;

typedef struct xqc_stream_write_buff_list_s {
    xqc_list_head_t         write_buff_list; /* xqc_stream_write_buff_t */
    uint64_t                next_write_offset;
    uint64_t                total_len;
} xqc_stream_write_buff_list_t;

typedef enum {
    XQC_RESET_AT_NONE = 0,
    XQC_RESET_AT_READY,
    XQC_RESET_AT_SENT,
} xqc_stream_reset_at_send_state_t;

typedef enum {
    XQC_RESET_AT_RECV_NONE = 0,
    XQC_RESET_AT_RELIABLE,
    XQC_RESET_AT_ORDINARY,
} xqc_stream_reset_at_recv_state_t;

/* draft-ietf-quic-reliable-stream-reset-09 Sections 4 and 5. */
typedef struct {
    uint64_t                send_size;
    uint64_t                send_final_size;
    uint64_t                send_error;
    uint64_t                recv_size;
    uint64_t                recv_error;
    xqc_bool_t              send_update_pending;
    xqc_bool_t              send_reset_acked;
    xqc_bool_t              recv_seen;
    xqc_stream_reset_at_send_state_t send_state;
    xqc_stream_reset_at_recv_state_t recv_state;
} xqc_stream_reset_at_t;

typedef struct {
    xqc_list_head_t         list;
    uint64_t                start;
    uint64_t                end;
} xqc_stream_ack_range_t;

struct xqc_stream_s {
    xqc_connection_t       *stream_conn;
    xqc_stream_id_t         stream_id;
    xqc_stream_type_t       stream_type;
    void                   *user_data;
    xqc_stream_callbacks_t *stream_if;
#ifdef XQC_ENABLE_WEBTRANSPORT
    /* A protocol adapter may retain a pending reset while queuing its prefix.
     * -XQC_EAGAIN transfers reset completion to the adapter's writable path.
     * The hook must not destroy the QUIC stream or notify application code. */
    xqc_int_t            (*stop_sending_prepare)(xqc_stream_t *stream,
        uint64_t error);
#endif

    xqc_stream_flow_ctl_t   stream_flow_ctl;
    xqc_stream_write_buff_list_t
                            stream_write_buff_list; /* buffer list for 0RTT */
    xqc_list_head_t         write_stream_list,
                            read_stream_list,
                            closing_stream_list,
                            all_stream_list;

    uint64_t                stream_send_offset;
    uint64_t                stream_acked_offset;
    xqc_list_head_t         stream_acked_ranges;
    xqc_stream_reset_at_t   reset_at;
    uint64_t                stream_max_recv_offset;
    xqc_stream_flag_t       stream_flag;
    xqc_encrypt_level_t     stream_encrypt_level;
    xqc_stream_data_in_t    stream_data_in;
    unsigned                stream_unacked_pkt;
    int64_t                 stream_refcnt;
    xqc_send_stream_state_t stream_state_send;
    xqc_recv_stream_state_t stream_state_recv;
    xqc_usec_t              stream_close_time;
    uint64_t                stream_err;
    const char             *stream_close_msg;

    struct {
        xqc_usec_t          create_time;
        xqc_usec_t          peer_fin_rcv_time;      /* quic stack rcv fin */
        xqc_usec_t          peer_fin_read_time;     /* app read fin */
        xqc_usec_t          local_fin_write_time;   /* app send fin */
        xqc_usec_t          local_fin_snd_time;     /* socket send fin */
        xqc_usec_t          local_fst_fin_snd_time; 
        xqc_usec_t          first_write_time;       /* app send data */
        xqc_usec_t          first_snd_time;         /* socket send data */
        xqc_usec_t          first_fin_ack_time;
        xqc_usec_t          all_data_acked_time;
        xqc_usec_t          close_time;             /* stream close time: fin/reset read */
        xqc_usec_t          app_reset_time;         /* app snd reset */
        xqc_usec_t          local_reset_time;       /* socket snd reset */
        xqc_usec_t          peer_reset_time;        /* quic stack rcv reset */
        xqc_usec_t          first_rcv_time;         /* recv the first udp packet */
        uint32_t            sched_cwnd_blk_cnt;  
        uint32_t            send_cwnd_blk_cnt;
        uint32_t            send_pacing_blk_cnt;  
        xqc_usec_t          sched_cwnd_blk_duration;
        xqc_usec_t          send_cwnd_blk_duration;
        xqc_usec_t          send_pacing_blk_duration;  
        uint32_t            retrans_pkt_cnt;
        uint32_t            sent_pkt_cnt;
        uint8_t             max_pto_backoff;
        uint32_t            recov_pkt_cnt;
        xqc_usec_t          fst_rpr_time;
        xqc_usec_t          last_rpr_time;
        xqc_int_t           fec_blk_lack_num;       /* number of lack source symbol when receive last repair symbol */
        xqc_usec_t          fec_blk_lack_time;      /* (first block) block finish time - last received rpr (in block) time */
        xqc_usec_t          recv_time_with_fec;     /* stream received time with fec recovered packets */
        xqc_usec_t          final_packet_time;      /* final arrived packets of current stream */
        xqc_usec_t          stream_recv_time;       /* stream received time */
        uint32_t            fec_send_rpr_cnt;       /* FEC repair packets sent on current stream */
    } stream_stats;

    xqc_path_metrics_t      paths_info[XQC_MAX_PATHS_COUNT];
    uint8_t                 stream_mp_usage_schedule;
    uint8_t                 stream_mp_usage_reinject;
    uint8_t                 stream_fec_blk_mode;

    uint64_t                recv_rate_bytes_per_sec;

    char                    begin_trans_state[XQC_STREAM_TRANSPORT_STATE_SZ];
    char                    end_trans_state[XQC_STREAM_TRANSPORT_STATE_SZ];
    
    xqc_stream_priority_t   stream_priority;
    struct {
        xqc_flag_t          enable_fec;

        /** current fec code rate */
        float               fec_code_rate;
        /** symbol number in current stream */
        xqc_int_t           stream_fec_syb_num;

        xqc_list_head_t    *stream_fec_head;
        xqc_list_head_t    *stream_fec_tail;

    } stream_fec_ctl;
};

static inline xqc_stream_type_t
xqc_get_stream_type(xqc_stream_id_t stream_id)
{
    return stream_id & 0x03;
}

static inline xqc_int_t
xqc_stream_is_bidi(xqc_stream_id_t stream_id)
{
    return stream_id == 0x00 || !(stream_id & 0x02);
}

static inline xqc_int_t
xqc_stream_is_uni(xqc_stream_id_t stream_id)
{
    return stream_id & 0x02;
}

/*
 * RFC 9000 2.1: the two low bits of a stream ID identify the initiator and the
 * directionality.  A unidirectional stream initiated by the local endpoint has
 * no receive side (send-only); one initiated by the peer has no send side
 * (recv-only).  Bidirectional streams are neither.
 */
static inline xqc_int_t
xqc_stream_is_send_only(xqc_conn_type_t conn_type, xqc_stream_id_t stream_id)
{
    xqc_stream_type_t stype = xqc_get_stream_type(stream_id);
    return (conn_type == XQC_CONN_TYPE_CLIENT && stype == XQC_CLI_UNI)
           || (conn_type == XQC_CONN_TYPE_SERVER && stype == XQC_SVR_UNI);
}

static inline xqc_int_t
xqc_stream_is_recv_only(xqc_conn_type_t conn_type, xqc_stream_id_t stream_id)
{
    xqc_stream_type_t stype = xqc_get_stream_type(stream_id);
    return (conn_type == XQC_CONN_TYPE_CLIENT && stype == XQC_SVR_UNI)
           || (conn_type == XQC_CONN_TYPE_SERVER && stype == XQC_CLI_UNI);
}

void xqc_stream_set_priority(xqc_stream_t *stream, xqc_stream_priority_t priority);

xqc_stream_t *xqc_create_stream_with_conn (xqc_connection_t *conn, xqc_stream_id_t stream_id,
    xqc_stream_type_t stream_type, xqc_stream_settings_t *settings, void *user_data);

void xqc_stream_record_trans_state(xqc_stream_t *stream, xqc_bool_t begin);

void xqc_destroy_stream(xqc_stream_t *stream);

/*
 * Destroy a stream that this endpoint initiated, when its creation fails
 * before anything was sent on it or the application got it. Its stream ID
 * is given back to the next stream of its type when no stream was numbered
 * after it.
 */
void xqc_destroy_unannounced_stream(xqc_stream_t *stream);

xqc_int_t xqc_stream_close_with_error(xqc_stream_t *stream,
    uint64_t err_code);

void xqc_process_write_streams(xqc_connection_t *conn);

void xqc_process_read_streams(xqc_connection_t *conn);

void xqc_process_crypto_write_streams(xqc_connection_t *conn);

void xqc_process_crypto_read_streams(xqc_connection_t *conn);

void xqc_stream_ready_to_write(xqc_stream_t *stream);

void xqc_stream_shutdown_write(xqc_stream_t *stream);

void xqc_stream_ready_to_read(xqc_stream_t *stream);

void xqc_stream_shutdown_read(xqc_stream_t *stream);

xqc_bool_t xqc_stream_is_terminal_state(xqc_stream_t *stream);

void xqc_stream_maybe_need_close(xqc_stream_t *stream);

xqc_stream_t *xqc_find_stream_by_id(xqc_stream_id_t stream_id, xqc_id_hash_table_t *streams_hash);

void xqc_stream_set_flow_ctl(xqc_stream_t *stream);

void xqc_stream_update_flow_ctl(xqc_stream_t *stream);

int xqc_stream_do_send_flow_ctl(xqc_stream_t *stream);

int xqc_stream_do_recv_flow_ctl(xqc_stream_t *stream);

int xqc_stream_do_recv_conn_flow_ctl(xqc_stream_t *stream);

int xqc_stream_do_create_flow_ctl(xqc_connection_t *conn, xqc_stream_id_t stream_id, xqc_stream_type_t stream_type);

xqc_stream_t *xqc_stream_create_with_direction_err(xqc_connection_t      *conn,
                                                   xqc_stream_direction_t dir,
                                                   void      *user_data,
                                                   xqc_int_t *err);

xqc_stream_t *xqc_passive_create_stream(xqc_connection_t *conn, xqc_stream_id_t stream_id, void *user_data);

xqc_stream_t *xqc_create_crypto_stream(xqc_connection_t *conn, xqc_encrypt_level_t encrypt_level, void *user_data);

void xqc_destroy_crypto_stream(xqc_connection_t *conn, xqc_stream_t *stream);

int xqc_crypto_stream_on_write(xqc_stream_t *stream, void *user_data);

int xqc_read_crypto_stream(xqc_stream_t *stream);

ssize_t xqc_stream_buff_data(xqc_stream_t *stream, unsigned char *send_data, size_t send_data_size, uint8_t fin);

int xqc_stream_write_buffed_data_to_packets(xqc_stream_t *stream);

void xqc_destroy_stream_frame(xqc_stream_frame_t *stream_frame);

void xqc_destroy_write_buff(xqc_stream_write_buff_t *write_buff);

void xqc_destroy_frame_list(xqc_list_head_t *head);

/*
 * release the connection-level budget held by a stream's buffered
 * frames (idempotent)
 */
void xqc_release_buffered_frames_budget(xqc_connection_t *conn,
                                        xqc_stream_t     *stream);

/* release the budget held by one buffered frame node after unlinking it */
void xqc_release_buffered_frame(xqc_connection_t *conn, xqc_stream_t *stream);

void xqc_destroy_write_buff_list(xqc_list_head_t *head);

void xqc_stream_refcnt_add(xqc_stream_t *stream);
void xqc_stream_refcnt_del(xqc_stream_t *stream);

void
xqc_stream_send_state_update(xqc_stream_t *stream, xqc_send_stream_state_t state);

void
xqc_stream_recv_state_update(xqc_stream_t *stream, xqc_recv_stream_state_t state);

void xqc_stream_set_multipath_usage(xqc_stream_t *stream, uint8_t schedule, uint8_t reinject);

void xqc_stream_closing(xqc_stream_t *stream, xqc_int_t err);

void xqc_stream_close_discarded_stream(xqc_stream_t *stream);

xqc_bool_t xqc_is_stream_finished(xqc_stream_t *stream);

void xqc_record_stream_state(xqc_stream_t *stream);
xqc_int_t xqc_stream_do_reset(xqc_stream_t *stream, uint64_t error_code);

xqc_int_t xqc_stream_on_data_acked(xqc_stream_t *stream, uint64_t offset,
    uint64_t length);
void xqc_stream_on_reset_at_acked(xqc_stream_t *stream,
    uint64_t reliable_size);

void xqc_stream_complete_recv_reset(xqc_stream_t *stream,
    uint64_t error_code, uint64_t final_size, xqc_bool_t consume_reset);
#endif /* _XQC_STREAM_H_INCLUDED_ */
