/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "src/congestion_control/xqc_bbr.h"
#include "src/congestion_control/xqc_bbr2.h"
#include "src/congestion_control/xqc_cubic.h"
#include "src/congestion_control/xqc_bbr_common.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_pacing.h"
#include "src/transport/xqc_packet.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_stream.h"
#include "src/common/xqc_memory_pool.h"
#include "src/common/xqc_algorithm.h"
#include "src/congestion_control/xqc_sample.h"
#include "src/transport/xqc_pacing.h"
#include "src/transport/xqc_utils.h"
#include "src/transport/xqc_datagram.h"
#include "src/transport/xqc_reinjection.h"
#include "src/transport/xqc_transport_params.h"

int 
xqc_send_ctl_may_remove_unacked_dgram(xqc_connection_t *conn, xqc_packet_out_t *po)
{
    // it is only called from loss detection function
    // po must not be inflight
    // po must be in unacked list
    po->po_flag |= XQC_POF_DROPPED_DGRAM;
    if (po->po_origin == NULL) {
        if (po->po_origin_ref_cnt == 0) {
            xqc_send_queue_remove_unacked(po, conn->conn_send_queue);
            xqc_send_queue_insert_free(po, &conn->conn_send_queue->sndq_free_packets, conn->conn_send_queue);
            return 1;
        }
        return 0;
    }

    po->po_origin->po_flag |= XQC_POF_DROPPED_DGRAM;
    if (po->po_origin->po_origin_ref_cnt >= 1) {
        po->po_origin->po_origin_ref_cnt--;
    }

    if (po->po_origin->po_origin_ref_cnt == 0) {
        // po_origin must be in unacked list && po_origin must be ahead of po in unacked list
        // if po_origin is still inflight, it will be removed when it is detected as lost
        if (!(po->po_origin->po_flag & XQC_POF_IN_FLIGHT)) {
            xqc_send_queue_remove_unacked(po->po_origin, conn->conn_send_queue);
            xqc_send_queue_insert_free(po->po_origin, &conn->conn_send_queue->sndq_free_packets, conn->conn_send_queue);
        } 
    }
    // remove po: it must not be inflight
    xqc_send_queue_remove_unacked(po, conn->conn_send_queue);
    xqc_send_queue_insert_free(po, &conn->conn_send_queue->sndq_free_packets, conn->conn_send_queue);
        
    return 1;
}

void 
xqc_send_ctl_on_dgram_dropped(xqc_connection_t *conn, xqc_packet_out_t *po)
{
    if (po->po_flag & XQC_POF_IN_FLIGHT) {
        xqc_send_ctl_decrease_inflight(conn, po);
    }

    po->po_flag |= XQC_POF_DROPPED_DGRAM;
    if (po->po_origin) {
        po->po_origin->po_flag |= XQC_POF_DROPPED_DGRAM;
    }
}

int
xqc_send_ctl_indirectly_ack_or_drop_po(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    xqc_packet_out_t *origin = packet_out->po_origin;
    xqc_bool_t acked, dropped;

    /*
     * Loss detection calls this for every unacked packet of every path. Only
     * a packet acknowledged, itself or through its original, and a dropped
     * datagram have something to do here: look the path up, which walks the
     * path list, for them alone.
     */
    acked = packet_out->po_acked || (origin && origin->po_acked);
    dropped = (packet_out->po_frame_types & XQC_FRAME_BIT_DATAGRAM)
              && ((packet_out->po_flag & XQC_POF_DROPPED_DGRAM)
                  || (origin && (origin->po_flag & XQC_POF_DROPPED_DGRAM)));
    if (!acked && !dropped) {
        return XQC_FALSE;
    }

    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, packet_out->po_path_id);
    if (path == NULL) {
        return XQC_FALSE;
    }

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_send_queue_t *send_queue = conn->conn_send_queue;

    if (acked) {
        if (origin && origin->po_acked) {
            /* We should not do congestion control here. */
            xqc_send_ctl_on_packet_acked(send_ctl, packet_out, 0, 0);
        }
        xqc_send_queue_maybe_remove_unacked(packet_out, send_queue, path);
        return XQC_TRUE;
    }

    xqc_send_ctl_on_dgram_dropped(conn, packet_out);
    xqc_send_queue_maybe_remove_unacked(packet_out, send_queue, path);
    return XQC_TRUE;
}


xqc_send_ctl_t *
xqc_send_ctl_create(xqc_path_ctx_t *path)
{
    xqc_connection_t *conn = path->parent_conn;

    xqc_send_ctl_t *send_ctl;
    send_ctl = xqc_pcalloc(conn->conn_pool, sizeof(xqc_send_ctl_t));
    if (send_ctl == NULL) {
        return NULL;
    }

    send_ctl->ctl_path = path;
    send_ctl->ctl_conn = conn;

    send_ctl->ctl_pto_count = 0;
    send_ctl->ctl_minrtt = XQC_MAX_UINT32_VALUE;
    send_ctl->ctl_srtt = conn->conn_settings.initial_rtt;
    send_ctl->ctl_rttvar = send_ctl->ctl_srtt / 2;
    send_ctl->ctl_latest_rtt = 0;
    send_ctl->ctl_max_bytes_in_flight = 0;
    send_ctl->ctl_reordering_packet_threshold = conn->conn_settings.loss_detection_pkt_thresh;
    send_ctl->ctl_reordering_time_threshold_shift = XQC_kTimeThresholdShift;
    send_ctl->ctl_first_rtt_sample_time = 0;

    for (size_t i = 0; i < XQC_PNS_N; i++) {
        send_ctl->ctl_largest_acked[i] = XQC_MAX_UINT64_VALUE;
        send_ctl->ctl_largest_received[i] = XQC_MAX_UINT64_VALUE;
        send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[i] = 0;
        send_ctl->ctl_loss_time[i] = 0;
    }

    memset(&send_ctl->ctl_largest_acked_sent_time, 0,
           sizeof(send_ctl->ctl_largest_acked_sent_time));

    memset(&send_ctl->ctl_largest_recv_time, 0,
           sizeof(send_ctl->ctl_largest_recv_time));

    send_ctl->ctl_is_cwnd_limited = 0;
    send_ctl->ctl_delivered = 0;
    send_ctl->ctl_lost_pkts_number = 0;
    send_ctl->ctl_last_inflight_pkt_sent_time = 0;

    xqc_timer_init(&send_ctl->path_timer_manager, conn->log, send_ctl);
    xqc_timer_set(&send_ctl->path_timer_manager, XQC_TIMER_PATH_IDLE,
                  xqc_monotonic_timestamp(), xqc_path_get_idle_timeout(path) * 1000);

    if (conn->conn_settings.cong_ctrl_callback.xqc_cong_ctl_init_bbr) {
        send_ctl->ctl_cong_callback = &conn->conn_settings.cong_ctrl_callback;

    } else if (conn->conn_settings.cong_ctrl_callback.xqc_cong_ctl_init) {
        send_ctl->ctl_cong_callback = &conn->conn_settings.cong_ctrl_callback;

    } else {
        send_ctl->ctl_cong_callback = &xqc_cubic_cb;
    }
    send_ctl->ctl_cong = xqc_pcalloc(conn->conn_pool, send_ctl->ctl_cong_callback->xqc_cong_ctl_size());

    if (conn->conn_settings.cong_ctrl_callback.xqc_cong_ctl_init_bbr) {
        send_ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr(send_ctl->ctl_cong,
                                                           &send_ctl->sampler, conn->conn_settings.cc_params);

    } else {
        send_ctl->ctl_cong_callback->xqc_cong_ctl_init(send_ctl->ctl_cong, send_ctl, conn->conn_settings.cc_params);
    }

    xqc_pacing_init(&send_ctl->ctl_pacing, conn->conn_settings.pacing_on, send_ctl);

    send_ctl->ctl_info.record_interval = XQC_DEFAULT_RECORD_INTERVAL;
    send_ctl->ctl_info.last_record_time = 0;
    send_ctl->ctl_info.last_rtt_time = 0;
    send_ctl->ctl_info.last_lost_time = 0;
    send_ctl->ctl_info.last_bw_time = 0;
    send_ctl->ctl_info.rtt_change_threshold = XQC_DEFAULT_RTT_CHANGE_THRESHOLD;
    send_ctl->ctl_info.bw_change_threshold = XQC_DEFAULT_BW_CHANGE_THRESHOLD;

    send_ctl->sampler.send_ctl = send_ctl;

    xqc_log_event(conn->log, REC_PARAMETERS_SET, send_ctl, XQC_kGranularity, conn->conn_settings.cc_params);
    return send_ctl;
}

void
xqc_send_ctl_destroy(xqc_send_ctl_t *send_ctl)
{
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|destroy|");

    /* 从上到下4个pns的遍历，全都不一样 */
    for (xqc_pkt_num_space_t pns = 0; pns < XQC_PNS_N; ++pns) {
        send_ctl->ctl_bytes_ack_eliciting_inflight[pns] = 0;
    }

    send_ctl->ctl_bytes_in_flight = 0;
}

void
xqc_send_ctl_reset(xqc_send_ctl_t *send_ctl)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_path_ctx_t *path = send_ctl->ctl_path;

    send_ctl->ctl_pto_count = 0;
    send_ctl->ctl_minrtt = XQC_MAX_UINT32_VALUE;
    send_ctl->ctl_srtt = conn->conn_settings.initial_rtt;
    send_ctl->ctl_rttvar = send_ctl->ctl_srtt / 2;
    send_ctl->ctl_max_bytes_in_flight = 0;
    send_ctl->ctl_reordering_packet_threshold = XQC_kPacketThreshold;
    send_ctl->ctl_reordering_time_threshold_shift = XQC_kTimeThresholdShift;
    send_ctl->ctl_ack_sent_cnt = 0;
    send_ctl->ctl_first_rtt_sample_time = 0;

    for (size_t i = 0; i < XQC_PNS_N; i++) {
        send_ctl->ctl_largest_acked[i] = XQC_MAX_UINT64_VALUE;
        send_ctl->ctl_largest_received[i] = XQC_MAX_UINT64_VALUE;
        send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[i] = 0;
        send_ctl->ctl_loss_time[i] = 0;
    }

    memset(&send_ctl->ctl_largest_acked_sent_time, 0,
           sizeof(send_ctl->ctl_largest_acked_sent_time));

    memset(&send_ctl->ctl_largest_recv_time, 0,
           sizeof(send_ctl->ctl_largest_recv_time));

    send_ctl->ctl_is_cwnd_limited = 0;
    send_ctl->ctl_delivered = 0;
    send_ctl->ctl_lost_pkts_number = 0;
    send_ctl->ctl_last_inflight_pkt_sent_time = 0;

    xqc_timer_init(&send_ctl->path_timer_manager, conn->log, send_ctl);
    xqc_timer_set(&send_ctl->path_timer_manager, XQC_TIMER_PATH_IDLE,
                  xqc_monotonic_timestamp(), xqc_path_get_idle_timeout(path) * 1000);

    xqc_pacing_init(&send_ctl->ctl_pacing, conn->conn_settings.pacing_on, send_ctl);

    send_ctl->ctl_info.record_interval = XQC_DEFAULT_RECORD_INTERVAL;
    send_ctl->ctl_info.last_record_time = 0;
    send_ctl->ctl_info.last_rtt_time = 0;
    send_ctl->ctl_info.last_lost_time = 0;
    send_ctl->ctl_info.last_bw_time = 0;
    send_ctl->ctl_info.rtt_change_threshold = XQC_DEFAULT_RTT_CHANGE_THRESHOLD;
    send_ctl->ctl_info.bw_change_threshold = XQC_DEFAULT_BW_CHANGE_THRESHOLD;

    send_ctl->sampler.send_ctl = send_ctl;

    /*
     * Move all sent/unsent packets to the send queue for resending
     * Initial packets and 0-RTT packets with new packet header.
     * 
     * TODO: Refactoring packet generation: generate packet header before sent.
     * Then all we need to do is move the packets from the unack queue to the
     * send queue, and the rest of the queues will send normally.
     */

    xqc_list_head_t *pos, *next;
    xqc_packet_out_t *packet_out;
    xqc_send_queue_t *send_queue = conn->conn_send_queue;

    for (xqc_pkt_num_space_t pns = 0; pns < XQC_PNS_N; ++pns) {
        xqc_list_for_each_safe(pos, next, &send_queue->sndq_unacked_packets[pns]) {
            packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
            xqc_send_queue_remove_unacked(packet_out, send_queue);
            xqc_send_queue_move_to_tail(pos, &send_queue->sndq_send_packets);
            xqc_send_ctl_decrease_inflight(conn, packet_out);
        }
    }

    xqc_list_for_each_safe(pos, next, &send_queue->sndq_send_packets_high_pri) {
        xqc_send_queue_move_to_tail(pos, &send_queue->sndq_send_packets);
    }

    xqc_list_for_each_safe(pos, next, &send_queue->sndq_lost_packets) {
        xqc_send_queue_move_to_tail(pos, &send_queue->sndq_send_packets);
    }

    xqc_list_for_each_safe(pos, next, &send_queue->sndq_pto_probe_packets) {
        xqc_send_queue_move_to_tail(pos, &send_queue->sndq_send_packets);
    }

    xqc_log_event(conn->log, REC_PARAMETERS_SET, send_ctl, XQC_kGranularity, conn->conn_settings.cc_params);
}

xqc_pn_ctl_t *
xqc_pn_ctl_create(xqc_connection_t *conn)
{
    xqc_pn_ctl_t *pn_ctl;
    pn_ctl = xqc_pcalloc(conn->conn_pool, sizeof(xqc_pn_ctl_t));
    if (pn_ctl == NULL) {
        return NULL;
    }

    for (xqc_pkt_num_space_t i = XQC_PNS_INIT; i < XQC_PNS_N; i++) {
        xqc_memzero(&pn_ctl->ctl_recv_record[i], sizeof(xqc_recv_record_t));
        xqc_init_list_head(&pn_ctl->ctl_recv_record[i].list_head);
    }

    for (xqc_pkt_num_space_t i = XQC_PNS_INIT; i < XQC_PNS_N; i++) {
        if (xqc_ack_sent_record_init(&pn_ctl->ack_sent_record[i]) == XQC_ERROR) {
            xqc_pn_ctl_destroy(pn_ctl);
            return NULL;
        }
    }

    return pn_ctl;
}

void
xqc_pn_ctl_destroy(xqc_pn_ctl_t *pn_ctl)
{
    for (xqc_pkt_num_space_t pns = XQC_PNS_INIT; pns < XQC_PNS_N; pns++) {
        xqc_recv_record_destroy(&pn_ctl->ctl_recv_record[pns]);
    }

    for (xqc_pkt_num_space_t pns = XQC_PNS_INIT; pns < XQC_PNS_N; pns++) {
        xqc_ack_sent_record_destroy(&pn_ctl->ack_sent_record[pns]);
    }
}


xqc_pn_ctl_t *
xqc_get_pn_ctl(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    return path->path_pn_ctl;
}

void 
xqc_send_ctl_info_circle_record(xqc_send_ctl_t *send_ctl)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;
    if (conn->conn_type != XQC_CONN_TYPE_SERVER) {
        return; /* client do not need record */
    }
    if (conn->log->log_level < XQC_LOG_STATS) {
        return;
    }

    xqc_send_ctl_info_t *ctl_info = &send_ctl->ctl_info;

    xqc_usec_t now = xqc_monotonic_timestamp();
    if (ctl_info->record_interval < 10000) { /* minimum 10ms interval to avoid log flooding */
        return;
    }

    if (ctl_info->last_record_time + ctl_info->record_interval > now) { /* not yet time to record */
        return;
    }
    ctl_info->last_record_time = now;

    uint64_t cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);

    uint64_t bw = 0;
    uint64_t pacing_rate = 0;
    int mode = 0;
    int recovery = 0;
    int slow_start = 0;
    xqc_usec_t min_rtt = 0;

    if (send_ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr) {
        bw = send_ctl->ctl_cong_callback->
             xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong);
        pacing_rate = send_ctl->ctl_cong_callback->
                      xqc_cong_ctl_get_pacing_rate(send_ctl->ctl_cong);
        mode = send_ctl->ctl_cong_callback->
               xqc_cong_ctl_info_cb->mode(send_ctl->ctl_cong);
        min_rtt = send_ctl->ctl_cong_callback->
                  xqc_cong_ctl_info_cb->min_rtt(send_ctl->ctl_cong);
    }
    recovery = send_ctl->ctl_cong_callback->xqc_cong_ctl_in_recovery(send_ctl->ctl_cong);
    if (send_ctl->ctl_cong_callback->xqc_cong_ctl_in_slow_start) {
        slow_start = send_ctl->ctl_cong_callback->xqc_cong_ctl_in_slow_start(send_ctl->ctl_cong);
    }
    uint64_t srtt = send_ctl->ctl_srtt;
    xqc_conn_log(conn, XQC_LOG_STATS,
                 "|path:%ui|"
                 "|cwnd:%ui|inflight:%ud|mode:%ud|applimit:%ud|pacing_rate:%ui|bw:%ui|"
                 "srtt:%ui|latest_rtt:%ui|min_rtt:%ui|send:%ud|lost:%ud|tlp:%ud|recv:%ud|"
                 "recovery:%ud|slow_start:%ud|conn_life:%ui|acked:%ui|delivered:%ui|"
                 "is_cwnd_limited:%d|",
                 send_ctl->ctl_path->path_id,
                 cwnd, send_ctl->ctl_bytes_in_flight,
                 mode, send_ctl->ctl_app_limited, pacing_rate, bw,
                 srtt, send_ctl->ctl_latest_rtt, min_rtt,
                 send_ctl->ctl_send_count, send_ctl->ctl_lost_count,
                 send_ctl->ctl_tlp_count,
                 send_ctl->ctl_recv_count,
                 recovery, slow_start,
                 now - conn->conn_create_time,
                 send_ctl->ctl_delivered - send_ctl->ctl_prior_delivered,
                 send_ctl->ctl_delivered,
                 send_ctl->ctl_is_cwnd_limited);

}


/*
 * QUIC's congestion control is based on TCP NewReno [RFC6582].  NewReno
 * is a congestion window based congestion control.  QUIC specifies the
 * congestion window in bytes rather than packets due to finer control
 * and the ease of appropriate byte counting [RFC3465].
 *
 * QUIC hosts MUST NOT send packets if they would increase
 * bytes_in_flight (defined in Appendix B.2) beyond the available
 * congestion window, unless the packet is a probe packet sent after a
 * PTO timer expires, as described in Section 6.3.

 * Implementations MAY use other congestion control algorithms, such as
 * Cubic [RFC8312], and endpoints MAY use different algorithms from one
 * another.  The signals QUIC provides for congestion control are
 * generic and are designed to support different algorithms.
 */
int
xqc_send_ctl_can_send(xqc_send_ctl_t *send_ctl, xqc_packet_out_t *packet_out, uint32_t schedule_bytes)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;

    int can = 1;
    unsigned congestion_window = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);

    if (conn->conn_settings.so_sndbuf > 0) {
        congestion_window = xqc_min(congestion_window, conn->conn_settings.so_sndbuf);
    }

    if (send_ctl->ctl_bytes_in_flight + schedule_bytes + packet_out->po_used_size > congestion_window) {
        can = 0;
    }

    xqc_conn_log(conn, XQC_LOG_DEBUG,
                 "|path:%ui|can:%d|pkt_sz:%ud|schedule_bytes:%ud|inflight:%ud|cwnd:%ud|conn:%p|stream_id:%ui|stream_offset:%ui|",
                 send_ctl->ctl_path->path_id,
                 can, packet_out->po_used_size, schedule_bytes, send_ctl->ctl_bytes_in_flight,
                 congestion_window, conn,
                 packet_out->po_stream_id, packet_out->po_stream_offset);
    return can;
}

xqc_bool_t
xqc_send_packet_cwnd_allows(xqc_send_ctl_t *send_ctl, 
    xqc_packet_out_t *packet_out, uint32_t schedule_bytes, xqc_usec_t now)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;

    if (XQC_CAN_IN_FLIGHT(packet_out->po_frame_types)) {
        /* packet with high priority first */
        if (!xqc_send_ctl_can_send(send_ctl, packet_out, schedule_bytes)) {
            xqc_log(conn->log, XQC_LOG_DEBUG, 
                    "|blocked by congestion control|po_sz:%ud|", packet_out->po_used_size);
            if (packet_out->po_send_cwnd_blk_ts == 0) {
                packet_out->po_send_cwnd_blk_ts = now;
            }
            return XQC_FALSE;
        }
    }

    return XQC_TRUE;
}

xqc_bool_t
xqc_send_packet_pacer_allows(xqc_send_ctl_t *send_ctl, 
    xqc_packet_out_t *packet_out, uint32_t schedule_bytes, xqc_usec_t now)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;

    if (XQC_CAN_IN_FLIGHT(packet_out->po_frame_types)) {

        if (xqc_pacing_is_on(&send_ctl->ctl_pacing)) {
            if (!xqc_pacing_can_write(&send_ctl->ctl_pacing, 
                    schedule_bytes + packet_out->po_used_size)) 
            {
                xqc_log(conn->log, XQC_LOG_DEBUG, "|pacing blocked|");
                if (packet_out->po_send_pacing_blk_ts == 0) {
                    packet_out->po_send_pacing_blk_ts = now;
                }
                return XQC_FALSE;
            }
        }
    }

    return XQC_TRUE;
}

xqc_bool_t
xqc_send_packet_check_cc(xqc_send_ctl_t *send_ctl, 
    xqc_packet_out_t *po, uint32_t schedule_bytes, xqc_usec_t now)
{
    return xqc_send_packet_cwnd_allows(send_ctl, po, schedule_bytes, now)
           && xqc_send_packet_pacer_allows(send_ctl, po, schedule_bytes, now);
}


void
xqc_send_queue_maybe_remove_unacked(xqc_packet_out_t *packet_out, xqc_send_queue_t *send_queue, xqc_path_ctx_t *path)
{
    /* it is origin & some pkt ref to this packet */
    if (packet_out->po_origin == NULL && packet_out->po_origin_ref_cnt != 0) {
        return;
    }

    if (path && (packet_out->po_flag & XQC_POF_IN_PATH_BUF_LIST)) {
        xqc_path_send_buffer_remove(path, packet_out);

    } else {
        xqc_send_queue_remove_unacked(packet_out, send_queue);
    }

    if (packet_out->po_origin
        && (--packet_out->po_origin->po_origin_ref_cnt) == 0)
    {
        /* po_origin could be an inflight one, thus requiring decrease inflight. */
        xqc_send_ctl_decrease_inflight(send_queue->sndq_conn, packet_out->po_origin);
        xqc_send_queue_remove_unacked(packet_out->po_origin, send_queue); /* TODO: ensure reinject packet will in path buf (not support yet) */
        xqc_send_queue_insert_free(packet_out->po_origin, &send_queue->sndq_free_packets, send_queue);
    }

    xqc_send_queue_insert_free(packet_out, &send_queue->sndq_free_packets, send_queue);
}

void
xqc_send_ctl_on_reset_stream_acked(xqc_send_ctl_t *send_ctl, xqc_packet_out_t *packet_out)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;
    if (!(packet_out->po_frame_types
          & (XQC_FRAME_BIT_RESET_STREAM | XQC_FRAME_BIT_RESET_STREAM_AT)))
    {
        return;
    }

    for (int i = 0; i < XQC_MAX_STREAM_FRAME_IN_PO; i++) {
        xqc_po_stream_frame_t *frame = &packet_out->po_stream_frames[i];
        if (!frame->ps_is_used) {
            break;
        }
        xqc_stream_t *stream = xqc_find_stream_by_id(frame->ps_stream_id,
                                                     conn->streams_hash);
        if (stream == NULL) {
            continue;
        }
        if (frame->ps_is_reset_at) {
            if (conn->conn_state < XQC_CONN_STATE_CLOSING) {
                xqc_stream_on_reset_at_acked(stream,
                                             frame->ps_reset_at_size);
            }

        } else if (frame->ps_is_reset
                   && stream->stream_state_send
                       == XQC_SEND_STREAM_ST_RESET_SENT)
        {
            xqc_stream_send_state_update(stream,
                                         XQC_SEND_STREAM_ST_RESET_RECVD);
            xqc_stream_maybe_need_close(stream);
        }
    }
}

void
xqc_send_ctl_increase_inflight(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, packet_out->po_path_id);
    if (path == NULL) {
        xqc_log(conn->log, XQC_LOG_WARN, "|can't find path by id|%ui|", packet_out->po_path_id);
        return;
    }

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    if (!(packet_out->po_flag & XQC_POF_IN_FLIGHT) && XQC_CAN_IN_FLIGHT(packet_out->po_frame_types)) {
        if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)) {
            send_ctl->ctl_bytes_in_flight += packet_out->po_used_size;
            send_ctl->ctl_bytes_ack_eliciting_inflight[packet_out->po_pkt.pkt_pns] += packet_out->po_used_size;
            packet_out->po_flag |= XQC_POF_IN_FLIGHT;
        }
    }
}

void
xqc_send_ctl_decrease_inflight(xqc_connection_t *conn, xqc_packet_out_t *packet_out)
{
    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, packet_out->po_path_id);
    if (path == NULL) {
        xqc_log(conn->log, XQC_LOG_WARN, "|can't find path by id|%ui|", packet_out->po_path_id);
        return;
    }

    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    if (packet_out->po_flag & XQC_POF_IN_FLIGHT) {
        if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)) {
            send_ctl->ctl_bytes_ack_eliciting_inflight[packet_out->po_pkt.pkt_pns] = xqc_uint32_bounded_subtract(send_ctl->ctl_bytes_ack_eliciting_inflight[packet_out->po_pkt.pkt_pns], packet_out->po_used_size);
            send_ctl->ctl_bytes_in_flight = xqc_uint32_bounded_subtract(send_ctl->ctl_bytes_in_flight, packet_out->po_used_size);
            packet_out->po_flag &= ~XQC_POF_IN_FLIGHT;
            if (packet_out->po_flag & XQC_POF_INFLIGHT_CANCELED) {
                /* Cancelled packets can not be acked. It could lead to bw under-estimation because of no enough application data. Therefore, we should mark the path as application limited. */
                send_ctl->ctl_app_limited = (send_ctl->ctl_delivered + send_ctl->ctl_bytes_in_flight) ? (send_ctl->ctl_delivered + send_ctl->ctl_bytes_in_flight) : 1;
                packet_out->po_flag &= ~XQC_POF_INFLIGHT_CANCELED;
            }
        }
    }
}

void
xqc_send_ctl_on_pns_discard(xqc_send_ctl_t *send_ctl, xqc_pkt_num_space_t pns)
{
    send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[pns] = 0;
    send_ctl->ctl_loss_time[pns] = 0;
    send_ctl->ctl_pto_count = 0;
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_INFO, "|xqc_send_ctl_set_loss_detection_timer on discard pns:%ud", pns);
    xqc_send_ctl_set_loss_detection_timer(send_ctl);
}


static void 
xqc_send_ctl_update_cwnd_limited(xqc_send_ctl_t *send_ctl, xqc_usec_t now)
{
    if (send_ctl->ctl_bytes_in_flight > send_ctl->ctl_max_bytes_in_flight) {
        send_ctl->ctl_max_bytes_in_flight = send_ctl->ctl_bytes_in_flight;
    }
    uint32_t cwnd_bytes = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);
    /* If we can not send the next full-size packet, we are CWND limited. */
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|path:%ui|cwnd:%ud|inflight:%ud|",
            send_ctl->ctl_path->path_id, cwnd_bytes, send_ctl->ctl_bytes_in_flight);
      
    send_ctl->ctl_is_cwnd_limited = 0;
    uint32_t actual_mss = xqc_conn_get_mss(send_ctl->ctl_conn);
    if ((send_ctl->ctl_bytes_in_flight + actual_mss) > cwnd_bytes) {
        send_ctl->ctl_is_cwnd_limited = 1;
        /* record the time of cwnd limited */
        send_ctl->ctl_recent_cwnd_limitation_time[send_ctl->ctl_cwndlim_update_idx] = now;
        send_ctl->ctl_cwndlim_update_idx = (send_ctl->ctl_cwndlim_update_idx + 1) % 3;
    }
}


/**
 * OnPacketSent
 */
void
xqc_send_ctl_on_packet_sent(xqc_send_ctl_t *send_ctl, xqc_pn_ctl_t *pn_ctl, xqc_packet_out_t *packet_out, xqc_usec_t now)
{
    xqc_pkt_num_space_t pns = packet_out->po_pkt.pkt_pns;

    xqc_sample_on_sent(packet_out, send_ctl, now);

    xqc_packet_number_t orig_pktnum = packet_out->po_origin ? packet_out->po_origin->po_pkt.pkt_num : 0;
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
            "|conn:%p|path:%ui|pkt_num:%ui|origin_pktnum:%ui|size:%ud|enc_size:%ud|pkt_type:%s|frame:%s|conn_state:%s|po_in_flight:%d|"
            "|retrans:%d|",
            send_ctl->ctl_conn, send_ctl->ctl_path->path_id, packet_out->po_pkt.pkt_num, orig_pktnum, packet_out->po_used_size, packet_out->po_enc_size,
            xqc_pkt_type_2_str(packet_out->po_pkt.pkt_type),
            xqc_frame_type_2_str(send_ctl->ctl_conn->engine, packet_out->po_frame_types),
            xqc_conn_state_2_str(send_ctl->ctl_conn->conn_state),
            packet_out->po_flag & XQC_POF_IN_FLIGHT ? 1: 0,
            packet_out->po_flag & (XQC_POF_LOST | XQC_POF_TLP));

    if (packet_out->po_frame_types 
        & (XQC_FRAME_BIT_DATA_BLOCKED 
           | XQC_FRAME_BIT_STREAM_DATA_BLOCKED 
           | XQC_FRAME_BIT_MAX_STREAM_DATA 
           | XQC_FRAME_BIT_MAX_DATA))
    {
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
            "|conn:%p|path:%ui|pkt_num:%ui|origin_pktnum:%ui|size:%ud|"
            "pkt_type:%s|frame:%s|conn_state:%s|po_in_flight:%d|",
            send_ctl->ctl_conn, send_ctl->ctl_path->path_id, 
            packet_out->po_pkt.pkt_num, orig_pktnum, packet_out->po_used_size,
            xqc_pkt_type_2_str(packet_out->po_pkt.pkt_type),
            xqc_frame_type_2_str(send_ctl->ctl_conn->engine, packet_out->po_frame_types),
            xqc_conn_state_2_str(send_ctl->ctl_conn->conn_state), 
            packet_out->po_flag & XQC_POF_IN_FLIGHT ? 1: 0);
    }

    if (packet_out->po_pkt.pkt_num > pn_ctl->ctl_largest_sent[pns]) {
        pn_ctl->ctl_largest_sent[pns] = packet_out->po_pkt.pkt_num;
    }

    /* the packet carries the codepoint of the datagram written last */
    if (send_ctl->ctl_ecn_last_write == XQC_ECN_ECT_0) {
        packet_out->po_flag |= XQC_POF_ECN_ECT0;
        if (send_ctl->ctl_ecn_state == XQC_ECN_STATE_TESTING
            && ++send_ctl->ctl_ecn_testing_sent >= XQC_ECN_TESTING_PACKETS)
        {
            /* RFC 9000 Appendix A.4: wait for the ACKs of the marked ones */
            send_ctl->ctl_ecn_state = XQC_ECN_STATE_UNKNOWN;
        }

    } else if (packet_out->po_flag & XQC_POF_ECN_ECT0) {
        packet_out->po_flag &= ~XQC_POF_ECN_ECT0;
    }

    send_ctl->ctl_bytes_send += packet_out->po_enc_size;
    if (packet_out->po_frame_types & (XQC_FRAME_BIT_STREAM | XQC_FRAME_BIT_DATAGRAM)) {
        send_ctl->ctl_app_bytes_send += packet_out->po_enc_size;
    }

    if (packet_out->po_largest_ack > 0) {
        xqc_ack_sent_record_add(&pn_ctl->ack_sent_record[pns], packet_out, send_ctl->ctl_srtt, now);
    }

    if (XQC_CAN_IN_FLIGHT(packet_out->po_frame_types)) {

        if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)) {
            send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[pns] =
            packet_out->po_sent_time;
            send_ctl->ctl_last_sent_ack_eliciting_packet_number[pns] =
            packet_out->po_pkt.pkt_num;
        }

        xqc_conn_update_stream_stats_on_sent(send_ctl->ctl_conn, send_ctl, packet_out, now);

        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
                "|path:%ui|inflight:%ud|applimit:%ui|",
                send_ctl->ctl_path->path_id, send_ctl->ctl_bytes_in_flight, send_ctl->ctl_app_limited);

        if (send_ctl->ctl_bytes_in_flight == 0) {

            if (send_ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr
                && send_ctl->ctl_app_limited > 0)
            {

                send_ctl->ctl_cong_callback->xqc_cong_ctl_restart_from_idle(send_ctl->ctl_cong, send_ctl->ctl_delivered);
                xqc_log_event(send_ctl->ctl_conn->log,
                              REC_CONGESTION_STATE_UPDATED, send_ctl,
                              "restart");
            }

            if (!send_ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr) {
                xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|Restart from idle|");
                send_ctl->ctl_cong_callback->xqc_cong_ctl_restart_from_idle(send_ctl->ctl_cong, send_ctl->ctl_last_inflight_pkt_sent_time);
                xqc_log_event(send_ctl->ctl_conn->log,
                              REC_CONGESTION_STATE_UPDATED, send_ctl,
                              "restart");
            }
        }

        if (!(packet_out->po_flag & XQC_POF_IN_FLIGHT)) {
            xqc_send_ctl_increase_inflight(send_ctl->ctl_conn, packet_out);
            xqc_conn_increase_unacked_stream_ref(send_ctl->ctl_conn, packet_out);
        }

        if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)
            /* do not set loss detection timer for PMTUD probing */
            && !(packet_out->po_flag & XQC_POF_PMTUD_PROBING)) 
        {
            xqc_send_ctl_set_loss_detection_timer(send_ctl);
        }

        if (packet_out->po_flag & XQC_POF_LOST) {
            ++send_ctl->ctl_lost_count;
            send_ctl->ctl_recent_lost_count[0]++;
            packet_out->po_flag &= ~XQC_POF_LOST;

        }
        
        if (packet_out->po_flag & XQC_POF_TLP) {
            ++send_ctl->ctl_tlp_count;
            send_ctl->ctl_recent_lost_count[0]++;
            packet_out->po_flag &= ~XQC_POF_TLP;
        }

        /* record dgram stats */
        if (packet_out->po_frame_types & XQC_FRAME_BIT_DATAGRAM) {
            send_ctl->ctl_conn->dgram_stats.total_dgram++;
            send_ctl->ctl_dgram_send_count++;

            if (packet_out->po_flag & XQC_POF_REINJECTED_REPLICA) {
                send_ctl->ctl_reinj_dgram_send_count++;
            }

            if (packet_out->po_flag & XQC_POF_QOS_HIGH) {
                send_ctl->ctl_conn->dgram_stats.hp_dgram++;
                if (packet_out->po_flag & XQC_POF_REINJECTED_REPLICA) {
                    send_ctl->ctl_conn->dgram_stats.hp_red_dgram++;
                    if (packet_out->po_origin 
                        && packet_out->po_path_id != packet_out->po_origin->po_path_id)
                    {
                        send_ctl->ctl_conn->dgram_stats.hp_red_dgram_mp++;
                    }
                }
            }
            if (packet_out->po_flag & XQC_POF_QOS_PROBING) {
                send_ctl->ctl_conn->dgram_stats.timer_red_dgram++;
            }
        }

        ++send_ctl->ctl_send_count;
        send_ctl->ctl_recent_send_count[0]++;
        xqc_stream_path_metrics_on_send(send_ctl->ctl_conn, packet_out);

        send_ctl->ctl_last_inflight_pkt_sent_time = now;
        xqc_send_ctl_update_cwnd_limited(send_ctl, now);
    }

    if (packet_out->po_frame_types & XQC_FRAME_BIT_CONNECTION_CLOSE) {
        if (send_ctl->ctl_conn->conn_close_send_time == 0) {
            send_ctl->ctl_conn->conn_close_send_time = now;

            /*
             * RFC 9000 Section 10.2: the closing state starts once the
             * CONNECTION_CLOSE is sent, and lasts three times the PTO.
             */
            if (send_ctl->ctl_conn->conn_state == XQC_CONN_STATE_CLOSING) {
                xqc_timer_set(&send_ctl->ctl_conn->conn_timer_manager,
                              XQC_TIMER_CONN_DRAINING, now,
                              3 * xqc_conn_get_max_pto(send_ctl->ctl_conn));
            }
        }
    }

    if (packet_out->po_frame_types & XQC_FRAME_BIT_HANDSHAKE_DONE) {
        send_ctl->ctl_conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_DONE_SENT;
    }

    send_ctl->ctl_conn->conn_last_send_time = now;

    if (!send_ctl->ctl_recent_stats_timestamp) {
        send_ctl->ctl_recent_stats_timestamp = now;
    }

    if (now >= send_ctl->ctl_recent_stats_timestamp + (5 * send_ctl->ctl_srtt)) {
        send_ctl->ctl_recent_stats_timestamp = now;
        send_ctl->ctl_recent_lost_count[1] = send_ctl->ctl_recent_lost_count[0];
        send_ctl->ctl_recent_send_count[1] = send_ctl->ctl_recent_send_count[0];
        send_ctl->ctl_recent_lost_count[0] = 0;
        send_ctl->ctl_recent_send_count[0] = 0;
    }
}


xqc_int_t 
xqc_send_ctl_detect_optimistic_ack_attack(xqc_send_ctl_t *send_ctl, 
    xqc_pn_ctl_t *pn_ctl, xqc_ack_info_t *const ack_info, xqc_usec_t ack_recv_time)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_pktno_range_t *range = NULL;
    xqc_pkt_num_space_t pns = ack_info->pns;
    int i;
    
    if (!conn->conn_settings.disable_pn_skipping
        /* only check application data */
        && pns == XQC_PNS_APP_DATA 
        /* if ack is received after the next skip chance, 
           it is unlikely to be optimistic ack */
        && ack_recv_time < pn_ctl->ctl_next_skip_chance) 
    {
        for (i = ack_info->n_ranges - 1; i >= 0; i--) {
            range = &ack_info->ranges[i];
            /* check if skipped packet numbers are acked */
            if (xqc_max(range->low, pn_ctl->ctl_skipped_pn_low) <= xqc_min(range->high, pn_ctl->ctl_skipped_pn_high)) {
                xqc_log(conn->log, XQC_LOG_ERROR, "|optimistic ack attack detected|ack_range:%ui-%ui|skipped_range:%ui-%ui|", range->low, range->high, pn_ctl->ctl_skipped_pn_low, pn_ctl->ctl_skipped_pn_high);
                return -XQC_EPROTO;
            }
        }
    }

    return XQC_OK;
}


/**
 * OnAckReceived
 */
int
xqc_send_ctl_on_ack_received(xqc_send_ctl_t *send_ctl, xqc_pn_ctl_t *pn_ctl, xqc_send_queue_t *send_queue, xqc_ack_info_t *const ack_info, xqc_usec_t ack_recv_time, xqc_bool_t ack_on_same_path)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;

    xqc_packet_out_t *packet_out;
    xqc_list_head_t *pos, *next;
    xqc_pktno_range_t *range = &ack_info->ranges[ack_info->n_ranges - 1];
    xqc_pkt_num_space_t pns = ack_info->pns;

    /* 标记ack info里是否有这条路径发出的包 */
    unsigned char has_acked = 0, update_largest_ack = 0, ignore_rtt = 0;
    unsigned char has_ack_eliciting = 0, spurious_loss_detected = 0;
    xqc_packet_number_t frame_largest_ack = ack_info->ranges[0].high;
    xqc_packet_number_t spurious_loss_pktnum = 0;
    xqc_usec_t spurious_loss_sent_time = 0;
    unsigned char need_del_record = 0;
    int stream_frame_acked = 0;
    uint64_t            acked_ect0 = 0;
    uint64_t            acked_path_ect0 = 0;

    if (xqc_send_ctl_detect_optimistic_ack_attack(send_ctl, pn_ctl, ack_info, ack_recv_time) < 0) {
        XQC_CONN_ERR(conn, TRA_PROTOCOL_VIOLATION);
        return -XQC_EPROTO;
    }

    xqc_packet_number_t largest_acked_ack = xqc_ack_sent_record_on_ack(&pn_ctl->ack_sent_record[pns], ack_info);
    if (largest_acked_ack > pn_ctl->ctl_largest_acked_ack[pns]) {
        pn_ctl->ctl_largest_acked_ack[pns] = largest_acked_ack;
        need_del_record = 1;
    }

    /* 记录ack info里这条路径发出的最大pn的包 */
    xqc_packet_number_t path_largest_pkt_num = 0;

    xqc_init_sample_before_ack(&send_ctl->sampler);

    /* detect and remove acked packets */
    xqc_list_for_each_safe(pos, next, &send_queue->sndq_unacked_packets[pns]) {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);

        // 筛选出当前路径的packet
        if (packet_out->po_path_id != send_ctl->ctl_path->path_id) {
            continue;
        }

        // 直到pn超过frame_largest_ack，结束遍历
        if (packet_out->po_pkt.pkt_num > frame_largest_ack) {
            break;
        }

        // 如果pn大于pns所发的最大pn，报错
        if (packet_out->po_pkt.pkt_num > pn_ctl->ctl_largest_sent[pns]) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|pkt is not sent yet|%ui|", packet_out->po_pkt.pkt_num);
            return -XQC_EPROTO;
        }

        // range从后数，ack range递增
        while (packet_out->po_pkt.pkt_num > range->high && range != ack_info->ranges) {
            --range;
        }

        if (packet_out->po_pkt.pkt_num >= range->low) {
            // this packet is acked

            // 修改标志位
            if (has_acked == 0) {
                /* 初始化 */
                send_ctl->ctl_prior_delivered = send_ctl->ctl_delivered;
                send_ctl->ctl_prior_bytes_in_flight = send_ctl->ctl_bytes_in_flight;

                has_acked = 1;
            }

            path_largest_pkt_num = packet_out->po_pkt.pkt_num;

            // 更新ctl_largest_acked
            // 若ack info里此路径最大pn大于path largest acked，更新 largest acked
            if (packet_out->po_pkt.pkt_num > send_ctl->ctl_largest_acked[pns] ||
                send_ctl->ctl_largest_acked[pns] == XQC_MAX_UINT64_VALUE)
			{
                update_largest_ack = 1;
                ignore_rtt = 0;
                send_ctl->ctl_largest_acked[pns] = packet_out->po_pkt.pkt_num;
                send_ctl->ctl_largest_acked_sent_time[pns] = packet_out->po_sent_time;
                if (packet_out->po_flag & XQC_POF_PMTUD_PROBING) {
                    ignore_rtt = 1;
                }
            }

            // 更新 largest_ack_both
            if (packet_out->po_largest_ack > pn_ctl->ctl_largest_acked_ack[pns]) {
                pn_ctl->ctl_largest_acked_ack[pns] = packet_out->po_largest_ack;
                need_del_record = 1;
            }

            xqc_log(
                conn->log, XQC_LOG_DEBUG,
                "|conn:%p|path:%ui|pkt_num:%ui|origin_pktnum:%ui|size:%ud|pns:%d|pkt_type:%s|frame:%s|conn_state:%s|frame_largest_ack:%ui|path_largest_ack:%ui|",
                conn, send_ctl->ctl_path->path_id, packet_out->po_pkt.pkt_num,
                packet_out->po_origin ? packet_out->po_origin->po_pkt.pkt_num
                                      : 0,
                packet_out->po_used_size, pns,
                xqc_pkt_type_2_str(packet_out->po_pkt.pkt_type),
                xqc_frame_type_2_str(conn->engine, packet_out->po_frame_types),
                xqc_conn_state_2_str(conn->conn_state), frame_largest_ack,
                send_ctl->ctl_largest_acked[pns]);

            // 更新sample
            xqc_update_sample(&send_ctl->sampler, packet_out, send_ctl, ack_recv_time);

            /*
             * RFC 9000 Section 13.4.2.1: the packets newly acknowledged. A
             * packet acknowledged while a copy of it is queued or in flight
             * stays in the list until the copy goes, and the next ACK
             * frames acknowledge it again: it counts once.
             */
            if (packet_out->po_flag & XQC_POF_ECN_ECT0) {
                packet_out->po_flag &= ~XQC_POF_ECN_ECT0;
                acked_ect0++;
                if (packet_out->po_pkt.pkt_num
                    >= send_ctl->ctl_ecn_testing_pn[pns])
                {
                    acked_path_ect0++;
                }
            }

            /* Packet previously declared lost gets acked */
            if (!(packet_out->po_flag & XQC_POF_SPURIOUS_LOSS) && (packet_out->po_flag & XQC_POF_RETRANSED)) {
                ++send_ctl->ctl_spurious_loss_count;
                if (!spurious_loss_detected) {
                    spurious_loss_detected = 1;
                    spurious_loss_pktnum = packet_out->po_pkt.pkt_num;
                    spurious_loss_sent_time = packet_out->po_sent_time;
                }
                packet_out->po_flag |= XQC_POF_SPURIOUS_LOSS;
            }

            if (packet_out->po_frame_types & XQC_FRAME_BIT_DATAGRAM) {
                xqc_datagram_notify_ack(conn, packet_out);
            }

            /* QUIC qlog events-14 Section 5.9 counts only new ACKs. */
            if (!packet_out->po_acked) {
                xqc_log_event(conn->log, TRA_PACKETS_ACKED, ack_info,
                              packet_out);
            }
            xqc_send_ctl_on_packet_acked(send_ctl, packet_out, ack_recv_time, 1);
            
            if (packet_out->po_used_size > conn->max_acked_po_size) {
                conn->max_acked_po_size = packet_out->po_used_size + XQC_TLS_AEAD_OVERHEAD_MAX_LEN;
            }
            

            xqc_send_queue_maybe_remove_unacked(packet_out, send_queue, NULL);

            xqc_log(conn->log, XQC_LOG_DEBUG, "|sndq_packets_used:%ud||sndq_packets_used_bytes:%ud|sndq_packets_free:%ud|",
                    send_queue->sndq_packets_used, send_queue->sndq_packets_used_bytes, send_queue->sndq_packets_free);

            if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)) {
                has_ack_eliciting = 1;
            }
        }
    }

    /* 此path没有ack */
    if (!has_acked) {
        return XQC_OK;
    }

    if (update_largest_ack && has_ack_eliciting && ack_on_same_path) {
        if (ack_recv_time < send_ctl->ctl_largest_acked_sent_time[pns]) {
            /* the clock went backwards since the packet was sent: no sample */
            xqc_log(conn->log, XQC_LOG_WARN,
                    "|clock went backwards|ack_recv_time:%ui|sent_time:%ui|",
                    ack_recv_time, send_ctl->ctl_largest_acked_sent_time[pns]);

        } else if (!ignore_rtt) {
            /* 更新 ctl_latest_rtt */
            send_ctl->ctl_latest_rtt = ack_recv_time - send_ctl->ctl_largest_acked_sent_time[pns];
            /* 更新rtt */
            xqc_send_ctl_update_rtt(send_ctl, &send_ctl->ctl_latest_rtt, ack_info->ack_delay);

        } else {
            xqc_log(conn->log, XQC_LOG_DEBUG, "|ignore_rtt:%ui|", ack_recv_time - send_ctl->ctl_largest_acked_sent_time[pns]);
        }

    }

    /* a path that marked no datagram has no ECN to validate */
    if (send_ctl->ctl_ecn_state != XQC_ECN_STATE_NONE) {
        xqc_send_ctl_ecn_on_ack(send_ctl, ack_info, acked_ect0, acked_path_ect0,
                                update_largest_ack);
    }

    /* spurious loss */
    if (spurious_loss_detected) {
        xqc_send_ctl_on_spurious_loss_detected(send_ctl, pns, ack_recv_time, path_largest_pkt_num,
                                               spurious_loss_pktnum, spurious_loss_sent_time);
    }

    /* DetectAndRemoveLostPackets + OnPacketsLost */
    xqc_send_ctl_detect_lost(send_ctl, send_queue, pns, ack_recv_time);

    // 更新recv record
    if (need_del_record) {
        xqc_recv_record_del(&pn_ctl->ctl_recv_record[pns], pn_ctl->ctl_largest_acked_ack[pns] + 1);
        xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_recv_record_del from %ui|pns:%d|",
                pn_ctl->ctl_largest_acked_ack[pns] + 1, pns);
    }

    // xqc_recv_record_log(conn, &pn_ctl->ctl_recv_record[pns]);

    /*
     * reset pto_count unless the client is unsure if the server has
     * validated the client's address
     */
    if (xqc_conn_peer_complete_address_validation(conn)) {
        send_ctl->ctl_pto_count = 0;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_send_ctl_set_loss_detection_timer|acked|pto_count:%ud|", send_ctl->ctl_pto_count);
    xqc_send_ctl_set_loss_detection_timer(send_ctl);

    if (has_ack_eliciting) {
        xqc_conn_extend_linger_close(conn, ack_recv_time);
    }

    /* Clear app-limited field if the bubble is gone. */
    /* @NOTE: we need to clear it for Cubic/Reno as well. */
    if (send_ctl->ctl_app_limited 
        && send_ctl->ctl_delivered > send_ctl->ctl_app_limited)
    {
        send_ctl->ctl_app_limited = 0;
    }

    /* BBR */
    if (send_ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr /* && stream_frame_acked */) {

        uint64_t bw_before = 0, bw_after = 0;
        int bw_record_flag = 0;
        xqc_usec_t now = ack_recv_time;
        xqc_sample_type_t sample_type = xqc_generate_sample(&send_ctl->sampler, send_ctl, ack_recv_time);

        /* Make sure that we do not call BBR with a invalid sampler. */
        if (sample_type == XQC_RATE_SAMPLE_VALID) {
            if ((send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate != NULL)
                && send_ctl->ctl_conn->log->log_level >= XQC_LOG_STATS
                && (send_ctl->ctl_info.last_bw_time + send_ctl->ctl_info.record_interval <= now))
            {
                bw_before = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong);
                if (bw_before != 0) {
                    bw_record_flag = 1;
                }
            }

            send_ctl->ctl_cong_callback->xqc_cong_ctl_on_ack_multiple_pkts(send_ctl->ctl_cong, &send_ctl->sampler);
        }

        if (send_ctl->ctl_conn->log->log_level >= XQC_LOG_DEBUG) {
            uint8_t mode, full_bw_reached;
            uint8_t recovery_mode, round_start;
            uint8_t packet_conservation, idle_restart;
            float pacing_gain, cwnd_gain;
            uint64_t min_rtt, recovery_start_time;
            xqc_bbr_info_interface_t *info = send_ctl->ctl_cong_callback->xqc_cong_ctl_info_cb;
            mode = info->mode(send_ctl->ctl_cong);
            full_bw_reached = info->full_bw_reached(send_ctl->ctl_cong);
            recovery_mode = info->recovery_mode(send_ctl->ctl_cong);
            round_start = info->round_start(send_ctl->ctl_cong);
            packet_conservation = info->packet_conservation(send_ctl->ctl_cong);
            idle_restart = info->idle_restart(send_ctl->ctl_cong);
            pacing_gain = info->pacing_gain(send_ctl->ctl_cong);
            cwnd_gain = info->cwnd_gain(send_ctl->ctl_cong);
            min_rtt = info->min_rtt(send_ctl->ctl_cong);
            recovery_start_time = info->recovery_start_time(send_ctl->ctl_cong);
            xqc_conn_log(conn, XQC_LOG_DEBUG,
                 "|bbr on ack|mode:%ud|pacing_rate:%ud|bw:%ud|"
                 "cwnd:%ui|full_bw_reached:%ud|inflight:%ud|"
                 "srtt:%ui|latest_rtt:%ui|min_rtt:%ui|applimit:%ud|"
                 "lost:%ud|recovery:%ud|recovery_start:%ui|"
                 "idle_restart:%ud|packet_conservation:%ud|round_start:%ud|",
                 (unsigned int) mode,
                 send_ctl->ctl_cong_callback->xqc_cong_ctl_get_pacing_rate(send_ctl->ctl_cong),
                 send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong),
                 send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong),
                 (unsigned int) full_bw_reached, send_ctl->ctl_bytes_in_flight,
                 send_ctl->ctl_srtt, send_ctl->ctl_latest_rtt, min_rtt,
                 send_ctl->sampler.is_app_limited, send_ctl->ctl_lost_count,
                 (unsigned int) recovery_mode, recovery_start_time, (unsigned int) idle_restart,
                 (unsigned int) packet_conservation, (unsigned int) round_start);
        }

        if (bw_record_flag) {
            bw_after = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong);
            if (bw_after > 0) {
                if (xqc_sub_abs(bw_after, bw_before) * 100 > (bw_before * send_ctl->ctl_info.bw_change_threshold)) {

                    send_ctl->ctl_info.last_bw_time = now;
                    xqc_conn_log(conn, XQC_LOG_STATS,
                                 "|bandwidth change record|bw_before:%ui|bw_after:%ui|srtt:%ui|cwnd:%ui|",
                                 bw_before, bw_after, send_ctl->ctl_srtt, send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong));
                }
            }
        }

    } else if (send_ctl->ctl_cong_callback->xqc_cong_ctl_on_ack_multiple_pkts) {
        xqc_sample_type_t sample_type = xqc_generate_sample(&send_ctl->sampler, send_ctl, ack_recv_time);
        /* Currently, this is only the case for Copa. */
        if (sample_type != XQC_RATE_SAMPLE_ACK_NOTHING) {
            send_ctl->ctl_cong_callback->xqc_cong_ctl_on_ack_multiple_pkts(send_ctl->ctl_cong, &send_ctl->sampler);
        }
    }

    xqc_send_ctl_info_circle_record(send_ctl);
    xqc_log_event(conn->log, REC_METRICS_UPDATED, send_ctl);
    return XQC_OK;
}

/**
 * OnDatagramReceived
 */
void
xqc_send_ctl_on_dgram_received(xqc_send_ctl_t *send_ctl, size_t dgram_size)
{
    xqc_bool_t aal = xqc_send_ctl_check_anti_amplification(send_ctl, 0);

    send_ctl->ctl_bytes_recv += dgram_size;
    send_ctl->ctl_recv_count++;

    /*
     * If this datagram unblocks the server's anti-amplification limit,
     * arm the PTO timer to avoid deadlock.
     */

    if (aal && !xqc_send_ctl_check_anti_amplification(send_ctl, 0)) {
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|anti-amplification state unlock|");
        xqc_send_ctl_set_loss_detection_timer(send_ctl);
    }
}

void
xqc_send_ctl_latest_rtt_tracking(xqc_send_ctl_t *send_ctl, xqc_usec_t *latest_rtt)
{
    /* if sum is closed to range */
    if (send_ctl->ctl_latest_rtt_square_sum > ((uint64_t)1 << 62)) {
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|out of range|");
        return;
    }

    ++send_ctl->ctl_update_latest_rtt_count;

    xqc_msec_t sample = (*latest_rtt)/1000;
    send_ctl->ctl_latest_rtt_sum += sample;
    send_ctl->ctl_latest_rtt_square_sum += sample * sample;
}


/**
 * UpdateRtt
 */
void
xqc_send_ctl_update_rtt(xqc_send_ctl_t *send_ctl, xqc_usec_t *latest_rtt, xqc_usec_t ack_delay)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;

    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
            "|before update rtt|conn:%p|srtt:%ui|rttvar:%ui|minrtt:%ui|latest_rtt:%ui|ack_delay:%ui|",
            send_ctl->ctl_conn, send_ctl->ctl_srtt, send_ctl->ctl_rttvar, send_ctl->ctl_minrtt, *latest_rtt, ack_delay);

    xqc_send_ctl_latest_rtt_tracking(send_ctl, latest_rtt);

    /* Based on {{RFC6298}}. */
    if (send_ctl->ctl_first_rtt_sample_time == 0) {
        send_ctl->ctl_minrtt = *latest_rtt;
        send_ctl->ctl_srtt = *latest_rtt;
        send_ctl->ctl_rttvar = *latest_rtt >> 1;
        send_ctl->ctl_first_rtt_sample_time = xqc_monotonic_timestamp();

    } else {
        send_ctl->ctl_minrtt = xqc_min(*latest_rtt, send_ctl->ctl_minrtt);

        /*
         * RFC 9002 5.3: ack_delay MUST be clamped by max_ack_delay before
         * being subtracted from latest_rtt. Until the handshake is
         * confirmed the peer is required to use the default max_ack_delay
         * (RFC 9000 18.2), so use that constant; after confirmation the
         * negotiated value from the peer's transport parameters applies.
         */
        if (xqc_conn_is_handshake_confirmed(send_ctl->ctl_conn)) {
            ack_delay = xqc_min(ack_delay,
                                send_ctl->ctl_conn->remote_settings.max_ack_delay * 1000);

        } else {
            ack_delay = xqc_min(ack_delay, XQC_DEFAULT_MAX_ACK_DELAY * 1000);
        }

        /*
         * RFC 9002 Section 5.3: do not subtract ack_delay if the result
         * would be less than min_rtt.
         */
        xqc_usec_t adjusted_rtt = *latest_rtt;
        if (ack_delay <= adjusted_rtt - send_ctl->ctl_minrtt) {
            adjusted_rtt -= ack_delay;
        }

        uint64_t srtt = send_ctl->ctl_srtt;
        uint64_t rttvar = send_ctl->ctl_rttvar;

        /* rttvar = 3/4 * rttvar + 1/4 * abs(smoothed_rtt - adjusted_rtt)  */
        send_ctl->ctl_rttvar -= send_ctl->ctl_rttvar >> 2;
        send_ctl->ctl_rttvar += (send_ctl->ctl_srtt > adjusted_rtt
                            ? send_ctl->ctl_srtt - adjusted_rtt : adjusted_rtt - send_ctl->ctl_srtt) >> 2;

        /* smoothed_rtt = 7/8 * smoothed_rtt + 1/8 * adjusted_rtt */
        send_ctl->ctl_srtt -= send_ctl->ctl_srtt >> 3;
        send_ctl->ctl_srtt += adjusted_rtt >> 3;

        if (xqc_sub_abs(send_ctl->ctl_srtt, srtt)  > send_ctl->ctl_info.rtt_change_threshold) {
            xqc_usec_t now = xqc_monotonic_timestamp();
            if (send_ctl->ctl_info.last_rtt_time + send_ctl->ctl_info.record_interval <= now) {
                send_ctl->ctl_info.last_rtt_time = now;
                xqc_conn_log(send_ctl->ctl_conn, XQC_LOG_STATS, "|before update rtt|srtt:%ui|rttvar:%ui|"
                            "after update rtt|srtt:%ui|rttvar:%ui|minrtt:%ui|latest_rtt:%ui|ack_delay:%ui|",
                             srtt, rttvar, send_ctl->ctl_srtt, send_ctl->ctl_rttvar, send_ctl->ctl_minrtt, *latest_rtt, ack_delay);
            }
        }
    }

    xqc_conn_log(send_ctl->ctl_conn, XQC_LOG_DEBUG,
                 "|after update rtt|conn:%p|srtt:%ui|rttvar:%ui|minrtt:%ui|latest_rtt:%ui|ack_delay:%ui|",
                 send_ctl->ctl_conn, send_ctl->ctl_srtt, send_ctl->ctl_rttvar, send_ctl->ctl_minrtt, *latest_rtt, ack_delay);
}

void
xqc_send_ctl_on_spurious_loss_detected(xqc_send_ctl_t *send_ctl,
    xqc_pkt_num_space_t pns, xqc_usec_t ack_recv_time,
    xqc_packet_number_t largest_ack,
    xqc_packet_number_t spurious_loss_pktnum,
    xqc_usec_t spurious_loss_sent_time)
{
    if (!send_ctl->ctl_conn->conn_settings.spurious_loss_detect_on) {
        return;
    }

    /* Adjust Packet Threshold */
    if (largest_ack < spurious_loss_pktnum) {
        return;
    }
    send_ctl->ctl_reordering_packet_threshold = xqc_max(send_ctl->ctl_reordering_packet_threshold,
                                                        xqc_send_ctl_get_pkt_num_gap(send_ctl, pns, spurious_loss_pktnum, largest_ack) + 1);


    /* Adjust Time Threshold */
    if (ack_recv_time < spurious_loss_sent_time) {
        return;
    }
    xqc_usec_t reorder_time_interval = ack_recv_time - spurious_loss_sent_time;
    xqc_usec_t max_rtt = xqc_max(send_ctl->ctl_latest_rtt, send_ctl->ctl_srtt);
    while (max_rtt + (max_rtt >> send_ctl->ctl_reordering_time_threshold_shift) < reorder_time_interval
           && send_ctl->ctl_reordering_time_threshold_shift > 0)
    {
        --send_ctl->ctl_reordering_time_threshold_shift;
    }

    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, "|ctl_reordering_packet_threshold:%ui|ctl_reordering_time_threshold_shift:%d|",
            send_ctl->ctl_reordering_packet_threshold, send_ctl->ctl_reordering_time_threshold_shift);
}

/**
 * DetectAndRemoveLostPackets + OnPacketsLost
 */
void
xqc_send_ctl_detect_lost(xqc_send_ctl_t *send_ctl, xqc_send_queue_t *send_queue, xqc_pkt_num_space_t pns, xqc_usec_t now)
{
    xqc_list_head_t *pos, *next;
    xqc_packet_out_t *po, *largest_lost = NULL;
    uint64_t lost_n = 0;

    send_ctl->ctl_loss_time[pns] = 0;
    send_ctl->sampler.loss = 0;

    xqc_connection_t *conn = send_ctl->ctl_conn;

    if (send_ctl->ctl_largest_acked[pns] == XQC_MAX_UINT64_VALUE) {
        xqc_log(conn->log, XQC_LOG_WARN, "|exception|largest acked is not recorded|");
        return;
    }

    /* loss_delay = 9/8 * max(latest_rtt, smoothed_rtt) */
    xqc_usec_t loss_delay = xqc_max(send_ctl->ctl_latest_rtt, send_ctl->ctl_srtt);
    loss_delay += loss_delay >> send_ctl->ctl_reordering_time_threshold_shift;

    /* Minimum time of kGranularity before packets are deemed lost. */
    loss_delay = xqc_max(loss_delay, XQC_kGranularity * 1000);

    /*
     * Packets sent before this time are deemed lost: sent_time + loss_delay
     * <= now, which is compared without now - loss_delay, as that wraps
     * around when now is below loss_delay (RFC 9002 Appendix A.10).
     */
    xqc_usec_t lost_send_time = now > loss_delay ? now - loss_delay : 0;

    /* Packets with packet numbers before this are deemed lost. */
    /* 若 lost_pn == XQC_MAX_UINT64_VALUE, 无丢包 */
    xqc_packet_number_t lost_pn = xqc_send_ctl_get_lost_sent_pn(send_ctl, pns);

    xqc_int_t repair_dgram = 0;
    xqc_reinjection_mode_t mode = conn->conn_settings.mp_enable_reinjection & XQC_REINJ_UNACK_BEFORE_SCHED;
    int has_reinjection = 0;

    xqc_list_for_each_safe(pos, next, &send_queue->sndq_unacked_packets[pns]) {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);

        repair_dgram = 0;

        if (xqc_send_ctl_indirectly_ack_or_drop_po(conn, po)) {
            continue;
        }

        if (po->po_path_id != send_ctl->ctl_path->path_id) {
            continue;
        }

        /* If this packet is not lost, so is the next packet */
        if (po->po_pkt.pkt_num > send_ctl->ctl_largest_acked[pns]) {
            break;
        }

        /* Mark packet as lost, or set time when it should be marked. */
        if (po->po_sent_time + loss_delay <= now
            || (lost_pn != XQC_MAX_UINT64_VALUE
                && po->po_pkt.pkt_num <= lost_pn))
        {
            if (po->po_flag & XQC_POF_IN_FLIGHT) {

                /* RFC 9000 Section 14.4: the loss of a PMTU probe is not a
                 * reliable indication of congestion and SHOULD NOT trigger
                 * a congestion control reaction. Drop the probe, which
                 * carries nothing to repair, without counting it as lost. */
                if (po->po_flag & XQC_POF_PMTUD_PROBING) {
                    xqc_send_ctl_decrease_inflight(conn, po);
                    xqc_log(conn->log, XQC_LOG_DEBUG,
                            "|PMTUD probe lost|pns:%d|pkt_num:%ui|size:%ud|",
                            pns, po->po_pkt.pkt_num, po->po_buf_size);
                    xqc_send_queue_remove_unacked(po, send_queue);
                    xqc_send_queue_insert_free(po, &send_queue->sndq_free_packets, send_queue);
                    continue;
                }

                /* reinjection */
                if (conn->enable_multipath
                    && conn->reinj_callback
                    && conn->reinj_callback->xqc_reinj_ctl_can_reinject
                    && conn->reinj_callback->xqc_reinj_ctl_can_reinject(conn->reinj_ctl, po, mode))
                {
                    if (xqc_conn_try_reinject_packet(conn, po) == XQC_OK) {
                        xqc_log(conn->log, XQC_LOG_DEBUG, "|MP|REINJ|reinject lost packets|"
                                "pkt_num:%ui|size:%ud|pkt_type:%s|frame:%s|",
                                po->po_pkt.pkt_num, po->po_used_size,
                                xqc_pkt_type_2_str(po->po_pkt.pkt_type),
                                xqc_frame_type_2_str(conn->engine, po->po_frame_types));
                        has_reinjection = 1;
                    }   
                }
                
                xqc_send_ctl_decrease_inflight(conn, po);

                if (po->po_frame_types & XQC_FRAME_BIT_DATAGRAM) {
                    send_ctl->ctl_lost_dgram_cnt++;
                    repair_dgram = xqc_datagram_notify_loss(conn, po);
                    if (conn->conn_settings.datagram_force_retrans_on) {
                        repair_dgram = XQC_DGRAM_RETX_ASKED_BY_APP;
                    }
                }

                if (XQC_NEED_REPAIR(po->po_frame_types) 
                    || (po->po_flag & XQC_POF_NOTIFY)
                    || repair_dgram == XQC_DGRAM_RETX_ASKED_BY_APP) 
                {
                    xqc_send_queue_copy_to_lost(po, send_queue, XQC_TRUE);

                } else {
                    if (po->po_frame_types & XQC_FRAME_BIT_DATAGRAM) {
                        xqc_send_ctl_on_dgram_dropped(conn, po);
                        xqc_send_queue_maybe_remove_unacked(po, conn->conn_send_queue, NULL);

                    } else {
                        /* remove the packet that does not need retransmission */
                        xqc_send_queue_remove_unacked(po, send_queue);
                        xqc_send_queue_insert_free(po, &send_queue->sndq_free_packets, send_queue);
                    }
                }

                xqc_send_ctl_ecn_on_lost(send_ctl, po);
                conn->detected_loss_cnt++;
                lost_n++;

                xqc_log(conn->log, XQC_LOG_DEBUG, "|mark lost|pns:%d|pkt_num:%ui|"
                        "lost_pn:%ui|po_sent_time:%ui|lost_send_time:%ui|loss_delay:%ui|frame:%s|repair:%d|",
                        pns, po->po_pkt.pkt_num, lost_pn, po->po_sent_time, lost_send_time, loss_delay,
                        xqc_frame_type_2_str(conn->engine, po->po_frame_types), XQC_NEED_REPAIR(po->po_frame_types));
                xqc_log_event(conn->log, REC_PACKET_LOST, po, lost_pn, lost_send_time, loss_delay);

            } else {
                xqc_log(conn->log, XQC_LOG_DEBUG, "|it's a copy of origin pkt|acked:%d|origin_acked:%d|origin_ref_cnt:%d|",
                        po->po_acked, po->po_origin ? po->po_origin->po_acked : -1,
                        po->po_origin ? po->po_origin->po_origin_ref_cnt : -1);
                continue;
            }

            /* remember largest_loss for OnPacketsLost */
            if (largest_lost == NULL
                || (po->po_pkt.pkt_num > largest_lost->po_pkt.pkt_num))
            {
                largest_lost = po;
            }

        } else {
            if (send_ctl->ctl_loss_time[pns] == 0) {
                send_ctl->ctl_loss_time[pns] = po->po_sent_time + loss_delay;

            } else {
                send_ctl->ctl_loss_time[pns] = xqc_min(send_ctl->ctl_loss_time[pns], po->po_sent_time + loss_delay);
            }
        }
    }

    if (has_reinjection) {
        xqc_path_ctx_t *path;
        xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
            path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
            xqc_list_splice_tail_init(&path->path_reinj_tmp_buf,
                                      &path->path_schedule_buf[XQC_SEND_TYPE_NORMAL]);
        }
    }

    /* update statistic */
    send_ctl->ctl_lost_pkts_number += lost_n;
    send_ctl->sampler.loss = lost_n;

    /**
     * OnPacketsLost
     */
    if (largest_lost) {
        /*
         * Start a new congestion epoch if the last lost packet
         * has passed the end of the previous recovery epoch.
         * enter loss recovery here
         */
        xqc_log(conn->log, XQC_LOG_DEBUG, "|OnLostDetection|largest_lost sent time: %lu|", largest_lost->po_sent_time);
        xqc_send_ctl_congestion_event(send_ctl, largest_lost->po_sent_time);

        if (send_ctl->ctl_first_rtt_sample_time == 0) {
            return;
        }

        /* Collapse congestion window if persistent congestion */
        if (send_ctl->ctl_cong_callback->xqc_cong_ctl_reset_cwnd
            && xqc_send_ctl_in_persistent_congestion(send_ctl, largest_lost, now))
        {
            /* For loss-based CCs, it means we are gonna slow start again. */
            send_ctl->ctl_max_bytes_in_flight = 0;

            /*
             * RFC 9002 Section 5.2: "Endpoints SHOULD set the min_rtt to
             * the newest RTT sample after persistent congestion is
             * established." Reset srtt/rttvar/first_rtt_sample_time
             * alongside min_rtt so the next RTT sample re-seeds the
             * estimator via the first-sample branch in update_rtt; this
             * prevents stale srtt/rttvar from inflating the PTO and the
             * persistent-congestion duration formula after a disruptive
             * path event. ctl_latest_rtt is preserved for debug.
             * Reset is per-path because send_ctl is per-path.
             */
            xqc_log(conn->log, XQC_LOG_DEBUG,
                    "|OnLostDetection|persistent_congestion|reset_rtt"
                    "|old_srtt:%ui|old_rttvar:%ui|old_minrtt:%ui|",
                    send_ctl->ctl_srtt, send_ctl->ctl_rttvar,
                    send_ctl->ctl_minrtt);
            send_ctl->ctl_minrtt = XQC_MAX_UINT32_VALUE;
            send_ctl->ctl_srtt = send_ctl->ctl_conn->conn_settings.initial_rtt;
            send_ctl->ctl_rttvar = send_ctl->ctl_srtt / 2;
            send_ctl->ctl_first_rtt_sample_time = 0;

            /* we reset BBR's cwnd here */
            send_ctl->ctl_cong_callback->xqc_cong_ctl_reset_cwnd(send_ctl->ctl_cong);
        }

        if (send_ctl->ctl_info.last_lost_time + send_ctl->ctl_info.record_interval <= now) {
            xqc_usec_t lost_interval = now - send_ctl->ctl_info.last_lost_time;
            send_ctl->ctl_info.last_lost_time = now;
            uint64_t lost_count = send_ctl->ctl_lost_count + lost_n - send_ctl->ctl_info.last_lost_count;
            uint64_t send_count = send_ctl->ctl_send_count - send_ctl->ctl_info.last_send_count;
            send_ctl->ctl_info.last_lost_count = send_ctl->ctl_lost_count + lost_n;
            send_ctl->ctl_info.last_send_count = send_ctl->ctl_send_count;
            uint64_t bw = 0;
            if (send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate) {
                bw = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong);
            }
            xqc_conn_log(conn, XQC_LOG_STATS, "|lost interval:%ui|lost_count:%ui|send_count:%ui|pkt_num:%ui"
                        "|po_send_time:%ui|srtt:%ui|cwnd:%ui|bw:%ui|conn_life:%ui|now:%ui|last_lost_time:%ui|",
                        lost_interval, lost_count, send_count, largest_lost->po_pkt.pkt_num, largest_lost->po_sent_time, send_ctl->ctl_srtt,
                        send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong), bw, now - conn->conn_create_time,
                        now, send_ctl->ctl_info.last_lost_time);
        }
    }
}

/**
 * InPersistentCongestion
 */
xqc_bool_t
xqc_send_ctl_in_persistent_congestion(xqc_send_ctl_t *send_ctl, xqc_packet_out_t *largest_lost, xqc_usec_t now)
{
    if (send_ctl->ctl_pto_count >= XQC_CONSECUTIVE_PTO_THRESH) {
        xqc_usec_t duration = (send_ctl->ctl_srtt + xqc_max(send_ctl->ctl_rttvar << 2, XQC_kGranularity * 1000)
            + send_ctl->ctl_conn->remote_settings.max_ack_delay * 1000) * XQC_kPersistentCongestionThreshold;
        if (now > largest_lost->po_sent_time
            && now - largest_lost->po_sent_time > duration)
        {
            return XQC_TRUE;
        }
    }

    return XQC_FALSE;
}

/**
 * CongestionEvent
 */
void
xqc_send_ctl_congestion_event(xqc_send_ctl_t *send_ctl, xqc_usec_t sent_time)
{
    if (send_ctl->ctl_cong_callback->xqc_cong_ctl_on_lost) {
        send_ctl->ctl_cong_callback->xqc_cong_ctl_on_lost(send_ctl->ctl_cong, sent_time);
    }
}


/*
 * The codepoint of a datagram written on the path with write_socket_ecn,
 * recorded for the packets it carries: the first datagram starts testing
 * ECN on the path.
 */
uint8_t
xqc_send_ctl_ecn_on_write(xqc_send_ctl_t *send_ctl)
{
    if (send_ctl->ctl_ecn_state == XQC_ECN_STATE_NONE) {
        send_ctl->ctl_ecn_state = XQC_ECN_STATE_TESTING;
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
                "|ECN testing|path:%ui|", send_ctl->ctl_path->path_id);
    }

    send_ctl->ctl_ecn_last_write
        = (send_ctl->ctl_ecn_state == XQC_ECN_STATE_TESTING
           || send_ctl->ctl_ecn_state == XQC_ECN_STATE_CAPABLE)
              ? XQC_ECN_ECT_0
              : XQC_ECN_NOT_ECT;
    return send_ctl->ctl_ecn_last_write;
}

/*
 * The path goes to a new peer IP address, another network path, whose ECN
 * is validated again (RFC 9000 Section 13.4.2): its first datagrams are
 * marked, as on a path that has not been validated, and the ACK frames
 * validate them. The ECN Counts acknowledged so far stay the reference of
 * the next ACK frames, as they are cumulative per packet number space
 * (Section 19.3.2). Only the packets sent from now on can validate the
 * path, or fail it when all its testing packets are lost.
 */
void
xqc_send_ctl_ecn_restart(xqc_send_ctl_t *send_ctl)
{
    xqc_pn_ctl_t *pn_ctl;

    if (send_ctl->ctl_ecn_state == XQC_ECN_STATE_NONE) {
        return;
    }

    send_ctl->ctl_ecn_state = XQC_ECN_STATE_TESTING;
    send_ctl->ctl_ecn_testing_sent = 0;
    send_ctl->ctl_ecn_testing_lost = 0;
    pn_ctl = xqc_get_pn_ctl(send_ctl->ctl_conn, send_ctl->ctl_path);
    for (xqc_pkt_num_space_t pns = 0; pns < XQC_PNS_N; ++pns) {
        send_ctl->ctl_ecn_testing_pn[pns] = pn_ctl->ctl_largest_sent[pns] + 1;
    }
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
            "|ECN testing again|path:%ui|", send_ctl->ctl_path->path_id);
}

static void
xqc_send_ctl_ecn_fail(xqc_send_ctl_t *send_ctl, const char *reason)
{
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_INFO,
            "|ECN validation failed|path:%ui|%s|", send_ctl->ctl_path->path_id,
            reason);
    send_ctl->ctl_ecn_state = XQC_ECN_STATE_FAILED;
}

/*
 * RFC 9000 Appendix A.4: of the next cnt datagrams of the path, the number
 * to mark ECT(0), from the first: those left to test, or all of them once
 * ECN is validated.
 */
uint32_t
xqc_send_ctl_ecn_burst_marks(xqc_send_ctl_t *send_ctl, uint32_t cnt)
{
    uint32_t left;

    if (xqc_send_ctl_ecn_on_write(send_ctl) != XQC_ECN_ECT_0) {
        return 0;
    }

    if (send_ctl->ctl_ecn_state == XQC_ECN_STATE_CAPABLE) {
        return cnt;
    }

    left = XQC_ECN_TESTING_PACKETS - send_ctl->ctl_ecn_testing_sent;
    return cnt < left ? cnt : left;
}

/*
 * RFC 9000 Section 13.4.2: "If all packets marked with non-zero ECN
 * codepoints are subsequently lost, it can disable marking on the
 * assumption that the marking caused the loss." A testing packet that is
 * lost before any of them is acknowledged with valid counts is counted:
 * when all are lost, the validation fails and the path is not marked. The
 * packets sent before the path moved to its peer IP address were tested on
 * another network path, and do not count.
 */
void
xqc_send_ctl_ecn_on_lost(xqc_send_ctl_t         *send_ctl,
                         const xqc_packet_out_t *packet_out)
{
    xqc_pkt_num_space_t pns = packet_out->po_pkt.pkt_pns;

    if (!(packet_out->po_flag & XQC_POF_ECN_ECT0)
        || packet_out->po_pkt.pkt_num < send_ctl->ctl_ecn_testing_pn[pns]
        || (send_ctl->ctl_ecn_state != XQC_ECN_STATE_TESTING
            && send_ctl->ctl_ecn_state != XQC_ECN_STATE_UNKNOWN))
    {
        return;
    }

    if (++send_ctl->ctl_ecn_testing_lost >= XQC_ECN_TESTING_PACKETS) {
        xqc_send_ctl_ecn_fail(send_ctl, "all marked packets lost");
    }
}

/*
 * RFC 9000 Section 13.4.2.1: validate the ECN counts of an ACK frame that
 * newly acknowledges acked_ect0 packets sent with ECT(0), and RFC 9002
 * Section 7.1: react to new CE marks as to a congestion event. Of these,
 * acked_path_ect0 were sent on the network path being validated: the
 * packets sent before the path moved to its peer IP address count in the
 * check of the counts, but do not validate the new network path (Section
 * 13.4.2).
 */
void
xqc_send_ctl_ecn_on_ack(xqc_send_ctl_t       *send_ctl,
                        const xqc_ack_info_t *ack_info, uint64_t acked_ect0,
                        uint64_t   acked_path_ect0,
                        xqc_bool_t largest_acked_increased)
{
    xqc_pkt_num_space_t     pns = ack_info->pns;
    xqc_ecn_counts_t       *last = &send_ctl->ctl_ecn_acked[pns];
    const xqc_ecn_counts_t *cur = &ack_info->ecn;

    if (send_ctl->ctl_ecn_state == XQC_ECN_STATE_NONE
        || send_ctl->ctl_ecn_state == XQC_ECN_STATE_FAILED)
    {
        return;
    }

    /* an ACK frame that does not increase the largest acknowledged */
    if (!largest_acked_increased) {
        return;
    }

    if (!ack_info->ecn_present) {
        if (acked_ect0 > 0) {
            xqc_send_ctl_ecn_fail(send_ctl, "no ECN counts");
        }
        return;
    }

    if (cur->ect0 < last->ect0 || cur->ect1 < last->ect1 || cur->ce < last->ce)
    {
        xqc_send_ctl_ecn_fail(send_ctl, "ECN counts decreased");
        return;
    }

    /* ECT(1) is never sent */
    if (cur->ect1 > 0) {
        xqc_send_ctl_ecn_fail(send_ctl, "ECT(1) count");
        return;
    }

    if ((cur->ect0 - last->ect0) + (cur->ce - last->ce) < acked_ect0) {
        xqc_send_ctl_ecn_fail(send_ctl, "ECT(0) marks missing");
        return;
    }

    if (cur->ce > last->ce) {
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
                "|ECN-CE|path:%ui|pns:%d|ce:%ui|", send_ctl->ctl_path->path_id,
                pns, cur->ce);
        xqc_send_ctl_congestion_event(
            send_ctl, send_ctl->ctl_largest_acked_sent_time[pns]);
    }

    *last = *cur;

    if (acked_path_ect0 > 0
        && (send_ctl->ctl_ecn_state == XQC_ECN_STATE_TESTING
            || send_ctl->ctl_ecn_state == XQC_ECN_STATE_UNKNOWN))
    {
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
                "|ECN validated|path:%ui|", send_ctl->ctl_path->path_id);
        send_ctl->ctl_ecn_state = XQC_ECN_STATE_CAPABLE;
    }
}

/**
 * IsAppLimited
 */
int
xqc_send_ctl_is_app_limited(xqc_send_ctl_t *send_ctl)
{
    return send_ctl->ctl_app_limited > 0;
}

/* This function is called inside cc's on_ack callbacks if needed */
int
xqc_send_ctl_is_cwnd_limited(xqc_send_ctl_t *send_ctl)
{
    if (send_ctl->ctl_cong_callback->xqc_cong_ctl_in_slow_start(send_ctl->ctl_cong)) {
        uint32_t double_cwnd = send_ctl->ctl_max_bytes_in_flight << 1;
        uint32_t cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);
        xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG,
                "|cwnd: %ud, 2*max_inflight: %ud|", cwnd, double_cwnd);
        return cwnd < double_cwnd;
    }
    return (send_ctl->ctl_is_cwnd_limited);
}

void
xqc_send_ctl_cc_on_ack(xqc_send_ctl_t *send_ctl, xqc_packet_out_t *acked_packet,
                       xqc_usec_t now)
{
    if (send_ctl->ctl_cong_callback->xqc_cong_ctl_on_ack) {
        send_ctl->ctl_cong_callback->xqc_cong_ctl_on_ack(send_ctl->ctl_cong, acked_packet, now);
    }
    /* For CUBIC debug */
#if 0
    // xqc_cubic_t *c = (xqc_cubic_t*)(send_ctl->ctl_cong);
    // xqc_log(send_ctl->ctl_conn->log, XQC_LOG_WARN, "|cubic|time: %ui, sent_time: %ui, rtt: %ui|acked: %ud|"
    //         "cwnd: %ud, ssthresh: %ud, recovery: 0, cwnd_limited: 0, in_lss: 0|",
    //         now, acked_packet->po_sent_time, now - acked_packet->po_sent_time,
    //         acked_packet->po_used_size,
    //         c->cwnd/1200, c->ssthresh/1200);
    xqc_cubic_kernel_t *c = (xqc_cubic_kernel_t*)(send_ctl->ctl_cong);
    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_ERROR, "|pathid:%ui|cubic|time: %ui, sent_time: %ui, rtt: %ui|acked: %ud|"
            "cwnd: %ud, ssthresh: %ud, delay_min: %ui, "
            "tcp_cwnd: %ud, cnt: %ud, last_max_cwnd: %ud,"
            "last_cwnd: %ud, last_time: %ui, orig_point: %ud,"
            "K: %ud, epoch_start: %ui, ack_cnt: %ud, "
            "cwnd_cnt: %ud, init_cwnd: %ud, recovery: %ui|cwnd_limited: %ud|"
            "hystart++|"
            "prev_delivered: %ui, next_deliverd: %ui, po_delivered: %ui, "
            "curr_mrtt: %ui, last_mrtt: %ui, rtt_cnt: %ud, "
            "in_lss: %ud, lss_bytes: %ud, total_delivered: %ui|pktnum: %ui, PNS: %ud|",
            send_ctl->ctl_path->path_id,
            now, acked_packet->po_sent_time, now - acked_packet->po_sent_time,
            acked_packet->po_used_size,
            c->cwnd, c->ssthresh, c->delay_min,
            c->tcp_cwnd, c->cnt, c->last_max_cwnd,
            c->last_cwnd, c->last_time, c->bic_origin_point, c->bic_K,
            c->epoch_start, c->ack_cnt, c->cwnd_cnt, c->init_cwnd,
            c->recovery_start_time,
            send_ctl->ctl_is_cwnd_limited,
            c->prev_round_delivered, c->next_round_delivered, acked_packet->po_delivered,
            c->current_round_mrtt, c->last_round_mrtt, c->rtt_sample_cnt,
            c->in_lss, c->lss_accumulated_bytes, c->ctl_ctx->ctl_delivered,
            acked_packet->po_pkt.pkt_num, acked_packet->po_pkt.pkt_pns);
#endif
}

void
xqc_send_ctl_on_pmtud_ping_acked(xqc_send_ctl_t *send_ctl, 
    xqc_packet_out_t *po)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, po->po_path_id);

    if (path == NULL || path->path_state >= XQC_PATH_STATE_CLOSING) {
        xqc_log(conn->log, XQC_LOG_WARN, 
                "|PMTUD probe acked on invalid path|path:%ui|", 
                po->po_path_id);
    }
    
    if (po->po_buf_size > path->curr_pkt_out_size) {
        /* update path MTU */
        path->curr_pkt_out_size = po->po_buf_size;
        path->path_max_pkt_out_size = po->po_max_pkt_out_size;
        xqc_conn_try_to_update_mss(conn);
    }
}

/**
 * OnPacketAcked
 */
void
xqc_send_ctl_on_packet_acked(xqc_send_ctl_t *send_ctl,
    xqc_packet_out_t *acked_packet, xqc_usec_t now, int do_cc)
{
    xqc_stream_t *stream;
    xqc_packet_out_t *packet_out = acked_packet;
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_bool_t notify_ping;

    if ((conn->conn_type == XQC_CONN_TYPE_SERVER) && (acked_packet->po_frame_types & XQC_FRAME_BIT_HANDSHAKE_DONE)) {
        conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_DONE_ACKED;
    }

    xqc_conn_decrease_unacked_stream_ref(send_ctl->ctl_conn, packet_out);

    /* A lost RESET_STREAM_AT can still be acknowledged (-09 Section 5.3). */
    if (packet_out->po_frame_types & XQC_FRAME_BIT_RESET_STREAM_AT) {
        xqc_send_ctl_on_reset_stream_acked(send_ctl, packet_out);
    }

    /* If a packet marked as STREAM_CLOSED, when it is acked, it comes here */
    if (packet_out->po_flag & XQC_POF_IN_FLIGHT) {
        xqc_send_ctl_decrease_inflight(send_ctl->ctl_conn, packet_out);

        if ((packet_out->po_frame_types & XQC_FRAME_BIT_RESET_STREAM)
            && !(packet_out->po_frame_types & XQC_FRAME_BIT_RESET_STREAM_AT))
        {
            xqc_send_ctl_on_reset_stream_acked(send_ctl, packet_out);
        }

        if (packet_out->po_frame_types & XQC_FRAME_BIT_CRYPTO && packet_out->po_pkt.pkt_pns == XQC_PNS_HSK) {
            conn->conn_flag |= XQC_CONN_FLAG_HSK_ACKED;
        }

        if (packet_out->po_frame_types & XQC_FRAME_BIT_PING) {
            if (conn->app_proto_cbs.conn_cbs.conn_ping_acked
                && (packet_out->po_flag & XQC_POF_NOTIFY))
            {
                notify_ping = XQC_TRUE;
                if (packet_out->po_pr && packet_out->po_pr->notified) {
                    notify_ping = XQC_FALSE;
                }

                if (notify_ping) {
                    conn->app_proto_cbs.conn_cbs.conn_ping_acked(conn, &conn->scid_set.user_scid,
                                                        packet_out->po_user_data, conn->user_data, conn->proto_data);
                    if (packet_out->po_pr) {
                        packet_out->po_pr->notified = XQC_TRUE;
                    }
                }

            }
            /* PTMUD probing success */
            if (packet_out->po_flag & XQC_POF_PMTUD_PROBING) {
                xqc_send_ctl_on_pmtud_ping_acked(send_ctl, packet_out);
            }
        }

        
        if (packet_out->po_frame_types & (XQC_FRAME_BIT_NEW_CONNECTION_ID | XQC_FRAME_BIT_MP_NEW_CONNECTION_ID)) {
            xqc_cid_set_on_cid_acked(&conn->scid_set, packet_out->po_new_cid_path, packet_out->po_new_cid_seq);
        }
        

        if (do_cc) {
            xqc_send_ctl_cc_on_ack(send_ctl, packet_out, now);
        }
    }

    packet_out->po_acked = 1;
    if (packet_out->po_origin) {
        packet_out->po_origin->po_acked = 1;
    }

    /* reliable-stream-reset-09 Sections 3 and 5.3: only peers advertising
       reset support need prefix ACK tracking, including before reset. */
    if (conn->remote_settings.reset_stream_at
        && conn->conn_state < XQC_CONN_STATE_CLOSING)
    {
        for (int i = 0; i < packet_out->po_stream_frames_idx; i++) {
            xqc_po_stream_frame_t *frame = &packet_out->po_stream_frames[i];
            if (!frame->ps_is_used) {
                continue;
            }
            stream = xqc_find_stream_by_id(frame->ps_stream_id,
                                           conn->streams_hash);
            if (stream == NULL) {
                continue;
            }
            if (!frame->ps_is_reset && !frame->ps_is_reset_at
                && frame->ps_length > 0)
            {
                if (xqc_stream_on_data_acked(stream, frame->ps_offset,
                                             frame->ps_length) != XQC_OK)
                {
                    XQC_CONN_ERR(conn, TRA_INTERNAL_ERROR);
                    return;
                }
            }
        }
    }
}


xqc_usec_t
xqc_send_ctl_get_pto_time_and_space(xqc_send_ctl_t *send_ctl, xqc_usec_t now, xqc_pkt_num_space_t *pns_ret)
{
    xqc_usec_t t, duration;
    xqc_usec_t pto_timeout = XQC_MAX_UINT64_VALUE;
    xqc_connection_t *c = send_ctl->ctl_conn;
    xqc_int_t pto_cnt = send_ctl->ctl_pto_count;
    double  backoff = xqc_send_ctl_pow_x(c->conn_settings.pto_backoff_factor, send_ctl->ctl_pto_count);

    /* set a cap to avoid PTO timeout overflow */
    backoff = xqc_min(backoff, 1 << XQC_PTO_BACKOFF_MAX_EXP);

    /* get pto duration */
    if (c->conn_settings.control_pto_value) {
        duration = send_ctl->ctl_srtt + send_ctl->ctl_srtt / 4;

    } else {
        duration = (send_ctl->ctl_srtt
                   + xqc_max(4 * send_ctl->ctl_rttvar, XQC_kGranularity * 1000));
    }

    /* RTT has not been measured yet*/
    if (send_ctl->ctl_first_rtt_sample_time == 0
        && c->conn_settings.initial_pto_duration != 0) 
    {
        duration = c->conn_settings.initial_pto_duration;
    }

    duration *= backoff;

    xqc_log(
        c->log, XQC_LOG_DEBUG,
        "|srtt:%ui|rtt_var:%ui|pto_duration:%ui|backoff_factor:%.2f|backoff:%.2f|pto_cnt:%d|max_ack_delay:%ui|",
        send_ctl->ctl_srtt, send_ctl->ctl_rttvar, duration,
        c->conn_settings.pto_backoff_factor, backoff, pto_cnt,
        c->remote_settings.max_ack_delay);

    /* Arm PTO from now when there are no inflight packets */
    if (send_ctl->ctl_bytes_in_flight == 0) {
        /* assert(!PeerCompletedAddressValidation()) */
        if (xqc_conn_peer_complete_address_validation(c)) {
            xqc_log(c->log, XQC_LOG_WARN, "|exception|handshake not confirmed");
            /* return pto_timeout; */
        }

        pto_timeout = xqc_monotonic_timestamp() + duration;
        if (xqc_conn_has_hsk_keys(c)) {
            *pns_ret = XQC_PNS_HSK;

        } else {
            *pns_ret = XQC_PNS_INIT;
        }

    } else {
        *pns_ret = XQC_PNS_INIT;

        for (xqc_pkt_num_space_t pns = XQC_PNS_INIT; pns <= XQC_PNS_APP_DATA; ++pns) {
            xqc_log(c->log, XQC_LOG_DEBUG, "|conn:%p|path:%ui|PNS: %ud, unacked: %ud|",
                    c, send_ctl->ctl_path->path_id, pns, send_ctl->ctl_bytes_ack_eliciting_inflight[pns]);

            /* skip if no bytes inflight in pns */
            if (send_ctl->ctl_bytes_ack_eliciting_inflight[pns] > 0) {
                /* Skip Application Data until handshake confirmed. */
                if (pns == XQC_PNS_APP_DATA) {
                    if (!xqc_conn_is_handshake_confirmed(send_ctl->ctl_conn)) {
                        xqc_log(c->log, XQC_LOG_DEBUG, "|handshake not confirmed|");
                        break;
                    }

                    duration += c->remote_settings.max_ack_delay * 1000 * backoff;
                }

                t = send_ctl->ctl_time_of_last_sent_ack_eliciting_packet[pns] + duration;
                if (t < pto_timeout) {
                    pto_timeout = t;
                    *pns_ret = pns;
                }
            }
        }
    }

    return pto_timeout;
}


/**
 * SetLossDetectionTimer
 */
void
xqc_send_ctl_set_loss_detection_timer(xqc_send_ctl_t *send_ctl)
{
    xqc_pkt_num_space_t pns;

    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_path_ctx_t *path = send_ctl->ctl_path;
    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_usec_t interval = 0;

    /*
     * A deadline that has passed fires at once, but 1 us from now rather
     * than at now: when OnLossDetectionTimeout re-arms the timer from its
     * callback, xqc_timer_expire() unsets a timer that expires at its now,
     * which left the packets in flight without a loss detection timer.
     */
    xqc_usec_t loss_time = xqc_send_ctl_get_earliest_loss_time(send_ctl, &pns);
    interval = (loss_time > now) ? (loss_time - now) : 1;
    if (loss_time != 0) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_timer_set|earliest loss time|XQC_TIMER_LOSS_DETECTION|"
                "conn:%p|path:%ui|pns:%d|expire:%ui|now:%ui|interval:%ui|", conn, path->path_id, pns, loss_time, now, interval);

        /* Time threshold loss detection. */
        xqc_timer_set(&send_ctl->path_timer_manager, XQC_TIMER_LOSS_DETECTION, now, interval);
        return;
    }

    /* if at anti-amplification limit, nothing would be sent, unset the loss detection timer */
    if (xqc_send_ctl_check_anti_amplification(send_ctl, 0)) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|amplification limit|stop timer|conn:%p|path:%ui|", conn, path->path_id);
        xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_LOSS_DETECTION);
        return;
    }

    /* Don't arm timer if there are no ack-eliciting packets in flight. */
    if (0 == send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_INIT]
        && 0 == send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_HSK]
        && 0 == send_ctl->ctl_bytes_ack_eliciting_inflight[XQC_PNS_APP_DATA]
        && xqc_conn_peer_complete_address_validation(conn))
    {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|unset|no ack-eliciting pkts in flight|conn:%p|path:%ui|", conn, path->path_id);
        xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_LOSS_DETECTION);
        return;
    }

    /* get PTO timeout and update loss detection timer */
    xqc_usec_t timeout = xqc_send_ctl_get_pto_time_and_space(send_ctl, now, &pns);
    interval = (timeout > now) ? (timeout - now) : 1;
    xqc_timer_set(&send_ctl->path_timer_manager, XQC_TIMER_LOSS_DETECTION, now, interval);

    xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_timer_set|update|PTO|XQC_TIMER_LOSS_DETECTION"
            "|conn:%p|path:%ui|pns:%d|expire:%ui|now:%ui|interval:%ui|pto_count:%ud|srtt:%ui",
            conn, path->path_id, pns, timeout, now, interval, send_ctl->ctl_pto_count, send_ctl->ctl_srtt);

}


/**
 * GetLossTimeAndSpace
 */
xqc_usec_t
xqc_send_ctl_get_earliest_loss_time(xqc_send_ctl_t *send_ctl, xqc_pkt_num_space_t *pns_ret)
{
    xqc_usec_t time = send_ctl->ctl_loss_time[XQC_PNS_INIT];
    *pns_ret = XQC_PNS_INIT;
    for (xqc_pkt_num_space_t pns = XQC_PNS_HSK; pns <= XQC_PNS_APP_DATA; ++pns) {
        if (send_ctl->ctl_loss_time[pns] != 0
            && (time == 0 || send_ctl->ctl_loss_time[pns] < time))
        {
            time = send_ctl->ctl_loss_time[pns];
            *pns_ret = pns;
        }
    }
    return time;
}


xqc_usec_t
xqc_send_ctl_get_srtt(xqc_send_ctl_t *send_ctl)
{
    return send_ctl->ctl_srtt;
}

float
xqc_send_ctl_get_retrans_rate(xqc_send_ctl_t *send_ctl)
{
    if (send_ctl->ctl_send_count <= 0) {
        return 0.0f;

    } else {
        return (float)(send_ctl->ctl_lost_count + send_ctl->ctl_tlp_count) / send_ctl->ctl_send_count;
    }
}

float
xqc_send_ctl_get_spurious_loss_rate(xqc_send_ctl_t *send_ctl)
{
    if (send_ctl->ctl_send_count <= 0) {
        return 0.0f;

    } else {
        return (float)(send_ctl->ctl_spurious_loss_count) / send_ctl->ctl_send_count;
    }
}


xqc_bool_t
xqc_send_ctl_check_anti_amplification(xqc_send_ctl_t *send_ctl, size_t send_bytes)
{
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_path_ctx_t *path = send_ctl->ctl_path;

    xqc_bool_t limit = XQC_FALSE;
    xqc_bool_t check = XQC_FALSE;

    if (conn->conn_type == XQC_CONN_TYPE_SERVER && send_ctl->ctl_bytes_send > 0) {
        if (xqc_path_is_initial_path(path)) {
            /* initial path => Before Address Validation */
            if (!(conn->conn_flag & XQC_CONN_FLAG_ADDR_VALIDATED)) {
                check = XQC_TRUE;
            }

        } else {
            /* multipath => Before Path Active */
            if (path->path_state < XQC_PATH_STATE_ACTIVE) {
                check = XQC_TRUE;
            }
        }
    }

    /* anti-amplifier attack limit */
    if (check) {
        limit = (send_ctl->ctl_bytes_send + send_bytes
                >= conn->conn_settings.anti_amplification_limit * send_ctl->ctl_bytes_recv);
    }

    return limit;
}


void
xqc_send_ctl_rearm_ld_timer(xqc_send_ctl_t *send_ctl)
{
    /* make sure the loss detection timer is armed */
    if (!xqc_timer_is_set(&send_ctl->path_timer_manager, XQC_TIMER_LOSS_DETECTION)) {
        xqc_send_ctl_set_loss_detection_timer(send_ctl);
    }
}


xqc_bool_t
xqc_send_ctl_ack_received_in_pns(xqc_send_ctl_t *send_ctl, xqc_pkt_num_space_t pns)
{
    return send_ctl->ctl_largest_acked_sent_time[pns] > 0;
}

xqc_packet_number_t
xqc_send_ctl_get_lost_sent_pn(xqc_send_ctl_t *send_ctl, xqc_pkt_num_space_t pns)
{
    xqc_packet_number_t largest_acked = send_ctl->ctl_largest_acked[pns];
    xqc_packet_number_t threshold = send_ctl->ctl_reordering_packet_threshold;
    xqc_packet_number_t lost_pn = XQC_MAX_UINT64_VALUE;     /* pkt num从0开始 */

    /* Multiple pns & Single path */
    if (largest_acked >= threshold) {
        lost_pn = largest_acked - threshold;
    }

    xqc_log(send_ctl->ctl_conn->log, XQC_LOG_DEBUG, 
            "|largest_acked:%ui|lost_pn:%ui|thresh:%ui|",
            largest_acked, lost_pn, threshold);

    return lost_pn;
}

xqc_packet_number_t
xqc_send_ctl_get_pkt_num_gap(xqc_send_ctl_t *send_ctl, xqc_pkt_num_space_t pns, xqc_packet_number_t front, xqc_packet_number_t back)
{
    return back - front;
}

uint64_t 
xqc_send_ctl_get_est_bw(xqc_send_ctl_t *send_ctl)
{
    if (send_ctl->ctl_cong && send_ctl->ctl_cong_callback) {
        if (send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate) {
            return send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong);

        } else if (send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd) {
            uint64_t cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);
            xqc_usec_t srtt = send_ctl->ctl_srtt ? send_ctl->ctl_srtt : send_ctl->ctl_conn->conn_settings.initial_rtt;
            return (cwnd * 1000000) / srtt;
        }
    }
    
    return 0;
}

uint64_t
xqc_send_ctl_get_pacing_rate(xqc_send_ctl_t *send_ctl) {
    return xqc_pacing_rate_calc(&send_ctl->ctl_pacing);
}


void 
xqc_send_ctl_set_next_pn_for_packet(xqc_connection_t *conn, xqc_pn_ctl_t *pn_ctl,  
    xqc_packet_out_t *packet_out, xqc_usec_t current_time)
{
    if (conn->conn_settings.disable_pn_skipping) {
        packet_out->po_pkt.pkt_num = pn_ctl->ctl_packet_number[packet_out->po_pkt.pkt_pns]++;

    } else {
        packet_out->po_pkt.pkt_num = pn_ctl->ctl_packet_number[packet_out->po_pkt.pkt_pns];
        if (packet_out->po_pkt.pkt_num > 0 
            && packet_out->po_pkt.pkt_pns == XQC_PNS_APP_DATA) 
        {
            /* randomly skip some packet numbers to avoid optimistic ack attacks */
            if (current_time > pn_ctl->ctl_next_skip_chance) {
                /* we have 20% chance to skip some packet numbers */
                /* we must skip some packet numbers if pn has been increased up to 2^10 since the last skip */
                if (current_time % 10 < 2
                    || packet_out->po_pkt.pkt_num > (pn_ctl->ctl_skipped_pn_high + 1024)) 
                {
                    /* the number of skipped packet numbers is also random */
                    pn_ctl->ctl_skipped_pn_low = packet_out->po_pkt.pkt_num;
                    pn_ctl->ctl_skipped_pn_high = pn_ctl->ctl_skipped_pn_low + current_time % 7;
                    packet_out->po_pkt.pkt_num = pn_ctl->ctl_skipped_pn_high + 1;
                    /* we should keep this range for 3xPTO to detect malicious ACKs */
                    pn_ctl->ctl_next_skip_chance = current_time + 3 * xqc_conn_get_max_pto(conn);
                    xqc_log(conn->log, XQC_LOG_DEBUG, "|optimistic ack detection|skipped_range:%ui-%ui|next_skip_chance:%ui|current_time:%ui|", pn_ctl->ctl_skipped_pn_low, pn_ctl->ctl_skipped_pn_high, pn_ctl->ctl_next_skip_chance, current_time);
                }
            }
        }
        pn_ctl->ctl_packet_number[packet_out->po_pkt.pkt_pns] = packet_out->po_pkt.pkt_num + 1;
    }
}
