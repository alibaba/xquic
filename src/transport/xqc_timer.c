#include "src/transport/xqc_timer.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_utils.h"
#include "src/transport/xqc_reinjection.h"


static const char * const timer_type_2_str[XQC_TIMER_N] = {

    /* path level (path->path_send_ctl->path_timer_manager->timer[XQC_TIMER_N])*/
    [XQC_TIMER_ACK_INIT]        = "ACK_INIT",
    [XQC_TIMER_ACK_HSK]         = "ACK_HSK",
    [XQC_TIMER_ACK_01RTT]       = "ACK_01RTT",
    [XQC_TIMER_LOSS_DETECTION]  = "LOSS_DETECTION",
    [XQC_TIMER_PACING]          = "PACING",
    [XQC_TIMER_NAT_REBINDING]   = "NAT_REBINDING",
    [XQC_TIMER_PATH_IDLE]       = "PATH_IDLE",
    [XQC_TIMER_PATH_DRAINING]   = "PATH_DRAINING",

    /* connection level (conn->conn_timer_manager->timer[XQC_TIMER_N]) */
    [XQC_TIMER_CONN_IDLE]       = "CONN_IDLE",
    [XQC_TIMER_CONN_DRAINING]   = "CONN_DRAINING",
    [XQC_TIMER_STREAM_CLOSE]    = "STREAM_CLOSE",
    [XQC_TIMER_PING]            = "PING",
    [XQC_TIMER_RETIRE_CID]      = "RETIRE_CID",
    [XQC_TIMER_LINGER_CLOSE]    = "LINGER_CLOSE",
    [XQC_TIMER_KEY_UPDATE]      = "KEY_UPDATE",
    [XQC_TIMER_PMTUD_PROBING]   = "PMTUD_PROBING",
    [XQC_TIMER_QUEUE_FIN] = "CONN_QUEUE_FINISH",
    [XQC_TIMER_PREFERRED_ADDR] = "PREFERRED_ADDR",
};

const char *
xqc_timer_type_2_str(xqc_timer_type_t timer_type)
{
    return timer_type_2_str[timer_type];
}

/* timer callbacks */
void
xqc_timer_ack_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_send_ctl_t *send_ctl = (xqc_send_ctl_t *)user_data;

    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_pkt_num_space_t pns = type - XQC_TIMER_ACK_INIT;
    send_ctl->ctl_path->path_flag |= XQC_PATH_FLAG_SHOULD_ACK_INIT << pns;
    conn->ack_flag |= (1 << (pns + send_ctl->ctl_path->path_id * XQC_PNS_N));

    xqc_log(conn->log, XQC_LOG_DEBUG, "|pns:%d|path:%ui|", pns, send_ctl->ctl_path->path_id);
}

/**
 * OnLossDetectionTimeout
 */
void
xqc_timer_loss_detection_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_send_ctl_t *send_ctl = (xqc_send_ctl_t *)user_data;

    xqc_path_ctx_t *path = send_ctl->ctl_path;
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_log(conn->log, XQC_LOG_DEBUG, "|path:%ui|loss_detection_timeout|", path->path_id);

    xqc_usec_t loss_time;
    xqc_pkt_num_space_t pns;
    loss_time = xqc_send_ctl_get_earliest_loss_time(send_ctl, &pns);
    if (loss_time != 0) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_send_ctl_detect_lost|");
        /* Time threshold loss Detection */
        xqc_send_ctl_detect_lost(send_ctl, conn->conn_send_queue, pns, now);
        xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_send_ctl_set_loss_detection_timer|loss|");
        xqc_send_ctl_set_loss_detection_timer(send_ctl);
        return;
    }

    if (send_ctl->ctl_bytes_in_flight > 0) {
        /*
         * PTO. Send new data if available, else retransmit old data.
         * If neither is available, send a single PING frame
         */
        xqc_log(conn->log, XQC_LOG_DEBUG, "|send Probe pkts|conn:%p|path:%ui|bytes_in_flight:%ud|", 
                conn, path->path_id, send_ctl->ctl_bytes_in_flight);
        xqc_usec_t t = xqc_send_ctl_get_pto_time_and_space(send_ctl, now, &pns);
        xqc_path_send_one_or_two_ack_elicit_pkts(path, pns);

    } else {
        /* assert(!PeerCompletedAddressValidation()) */
        if (xqc_conn_peer_complete_address_validation(conn)) {
            xqc_log(conn->log, XQC_LOG_WARN, "|exception|peer validated address while inflight bytes is 0|");
            return;
        }

        /* Client sends an anti-deadlock packet */
        if (xqc_conn_has_hsk_keys(conn)) {
            /* send Handshake packet proves address ownership. */
            xqc_conn_send_one_ack_eliciting_pkt(conn, XQC_PNS_HSK);

        } else {
            /* send Initial to earn more anti-amplification credit */
            xqc_conn_send_one_ack_eliciting_pkt(conn, XQC_PNS_INIT);
        }
    }

    send_ctl->ctl_pto_count++;
    conn->max_pto_cnt = xqc_max(send_ctl->ctl_pto_count, conn->max_pto_cnt);
    xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_send_ctl_set_loss_detection_timer|PTO|conn:%p|pto_count:%ud", 
            conn, send_ctl->ctl_pto_count);
    xqc_send_ctl_set_loss_detection_timer(send_ctl);

}

void
xqc_timer_pacing_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_send_ctl_t *send_ctl = (xqc_send_ctl_t *)user_data;

    xqc_pacing_t *pacing = &send_ctl->ctl_pacing;
    xqc_pacing_on_timeout(pacing);
}

void
xqc_timer_nat_rebinding_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_send_ctl_t *send_ctl = (xqc_send_ctl_t *)user_data;

    xqc_path_rebinding_on_timeout(send_ctl->ctl_conn, send_ctl->ctl_path, now);
}

void
xqc_timer_path_idle_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_send_ctl_t *send_ctl = (xqc_send_ctl_t *)user_data;
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_path_ctx_t *path = send_ctl->ctl_path;

    if (!conn->enable_multipath) {
        return;
    }

    if (conn->active_path_count < 2 && path->path_state == XQC_PATH_STATE_ACTIVE) {
        return;
    }

    if (path->path_state < XQC_PATH_STATE_CLOSING) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|closing path:%ui|", path->path_id);
        xqc_path_immediate_close(path);
    }

    if (path->path_state < XQC_PATH_STATE_CLOSED) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|closed path:%ui|", path->path_id);
        xqc_path_closed(path);
    }

}

void
xqc_timer_path_draining_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_send_ctl_t *send_ctl = (xqc_send_ctl_t *)user_data;
    xqc_connection_t *conn = send_ctl->ctl_conn;
    xqc_path_ctx_t *path = send_ctl->ctl_path;

    if (path->path_state < XQC_PATH_STATE_CLOSED) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|close path:%ui|", path->path_id);
        xqc_path_closed(path);
    }
}


void
xqc_timer_conn_idle_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    conn->conn_flag |= XQC_CONN_FLAG_TIME_OUT;

    XQC_CONN_CLOSE_MSG(conn, "idle timeout");
}

void
xqc_timer_conn_draining_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    /*
     * RFC 9000 Section 10.2: the closing state starts once the
     * CONNECTION_CLOSE is sent. A connection closed outside of the engine's
     * run sends it in the next run, which can start after this timer: keep
     * the connection, so that the CONNECTION_CLOSE goes out and starts the
     * closing timer again (xqc_send_ctl_on_packet_sent()). Until it is
     * sent, the idle timeout bounds the connection.
     */
    if (conn->conn_state == XQC_CONN_STATE_CLOSING
        && conn->conn_close_send_time == 0)
    {
        xqc_log(conn->log, XQC_LOG_DEBUG,
                "|CONNECTION_CLOSE not sent yet, closing state not started|");
        return;
    }

    conn->conn_flag |= XQC_CONN_FLAG_TIME_OUT;
}

void
xqc_timer_stream_close_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    xqc_list_head_t *pos, *next;
    xqc_stream_t *stream;
    xqc_usec_t min_expire = XQC_MAX_UINT64_VALUE, interval = 0;
    xqc_list_for_each_safe(pos, next, &conn->conn_closing_streams) {
        stream = xqc_list_entry(pos, xqc_stream_t, closing_stream_list);
        if (stream->stream_close_time <= now) {
            xqc_log(conn->log, XQC_LOG_DEBUG, "|stream_id:%ui|stream_type:%d|stream close|", 
                    stream->stream_id, stream->stream_type);
            xqc_list_del_init(pos);
            XQC_STREAM_CLOSE_MSG(stream, "finished");
            xqc_destroy_stream(stream);

        } else {
            min_expire = xqc_min(min_expire, stream->stream_close_time);
        }
    }

    if (min_expire != XQC_MAX_UINT64_VALUE) {
        interval = (min_expire > now) ? (min_expire - now) : 0;
        xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_STREAM_CLOSE, now, interval);
    }
}

void
xqc_timer_ping_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    conn->conn_flag |= XQC_CONN_FLAG_PING;

    if (conn->conn_settings.ping_on && conn->conn_type == XQC_CONN_TYPE_CLIENT) {
        xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_PING, now, XQC_PING_TIMEOUT * 1000);
    }
}

void
xqc_timer_fec_conn_queue_rpr_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    uint8_t           fec_bm_mode;
    xqc_int_t         ret;
    xqc_usec_t        cq_fin_timeout;
    xqc_list_head_t  *head;
    xqc_connection_t *conn = (xqc_connection_t *)user_data;
    xqc_fec_schemes_e encoder_scheme;

#if defined(XQC_ENABLE_FEC) && defined(XQC_ENABLE_PKM)
    encoder_scheme = conn->conn_settings.fec_params.fec_encoder_scheme;
    head = &conn->conn_send_queue->sndq_send_packets;
    /* if connection sendq has no fec protected packet, try to send repair packets in ahead */
    if (conn->conn_settings.enable_encode_fec
        && encoder_scheme == XQC_PACKET_MASK_CODE)
    {
        for (fec_bm_mode = 0; fec_bm_mode < XQC_BLOCK_MODE_LEN; fec_bm_mode++) {
            if (fec_bm_mode == XQC_SLIM_SIZE_REQ) {
                continue;
            }
            ret = xqc_send_repair_packets_ahead(conn, head, fec_bm_mode);
            if (ret != XQC_OK) {
                xqc_log(conn->log, XQC_LOG_ERROR, "|quic_fec|xqc_process_fec_protected_packet|xqc_send_repair_packets_ahead error: %d|", ret);
            }
        }
        xqc_log(conn->log, XQC_LOG_DEBUG, "|send repair packets ahead finished");
    }
#endif
}

void
xqc_timer_retire_cid_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    xqc_cid_inner_t *inner_cid;
    xqc_list_head_t *pos, *next;

    xqc_int_t ret;
    xqc_usec_t next_time = XQC_MAX_UINT64_VALUE;
    xqc_usec_t interval = 0;

    xqc_cid_set_inner_t *inner_set;
    xqc_list_head_t *pos_set, *next_set;
    uint32_t to_be_retired_cnt = 0;

    xqc_list_for_each_safe(pos_set, next_set, &conn->scid_set.cid_set_list) {
        inner_set = xqc_list_entry(pos_set, xqc_cid_set_inner_t, next);

        xqc_list_for_each_safe(pos, next, &inner_set->cid_list) {
            inner_cid = xqc_list_entry(pos, xqc_cid_inner_t, list);

            if (inner_cid->state == XQC_CID_RETIRED) {

                if (inner_cid->retired_ts < now) {
                    /* CID related resources will be released when the connection is destroyed */
                    ret = xqc_cid_switch_to_next_state(&conn->scid_set, inner_cid, XQC_CID_REMOVED, inner_cid->cid.path_id);
                    if (ret != XQC_OK) {
                        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_cid_switch_to_next_state error|");
                        continue;
                    }

                    xqc_log(conn->log, XQC_LOG_DEBUG, 
                            "|retired->removed|cid:%s|seq:%ui|len:%d|", 
                            xqc_scid_str(conn->engine, &inner_cid->cid), 
                            inner_cid->cid.cid_seq_num,
                            inner_cid->cid.cid_len);

                } else {
                    /* record the earliest time that has not yet expired */
                    if (inner_cid->retired_ts < next_time) {
                        next_time = inner_cid->retired_ts;
                    }
                    to_be_retired_cnt++;
                }

            } else if (inner_cid->state == XQC_CID_REMOVED) {
                /* A CID in REMOVED state was transitioned here by a previous timer
                 * invocation.  xqc_cid_switch_to_next_state(RETIRED -> REMOVED)
                 * already decremented retired_cnt, so only physical cleanup is
                 * needed: remove from engine->conns_hash, unlink, and free.
                 * This is the normal deferred-cleanup path for expired SCIDs. */
                uint64_t seq_num = inner_cid->cid.cid_seq_num;
                uint8_t cid_len = inner_cid->cid.cid_len;
                xqc_conn_purge_removed_scid(conn, inner_cid);
                xqc_log(conn->log, XQC_LOG_DEBUG,
                        "|removed->purged|seq:%ui|len:%d|", seq_num, cid_len);
            }
        }
    }

    if (to_be_retired_cnt > 0) {
        if (next_time == XQC_MAX_UINT64_VALUE) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|next_time is not assigned a value|");
            return;
        }
        interval = (next_time > now) ? (next_time - now) : 0;
        xqc_timer_set(&conn->conn_timer_manager, XQC_TIMER_RETIRE_CID, now, interval);
    }
}

void
xqc_timer_linger_close_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    conn->conn_flag &= ~XQC_CONN_FLAG_LINGER_CLOSING;

    xqc_int_t ret = xqc_conn_immediate_close(conn);
    if (ret) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_conn_immediate_close error|");
        return;
    }
}

void
xqc_timer_key_update_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    xqc_tls_discard_old_1rtt_keys(conn->tls);
}

void
xqc_timer_pmtud_probing_timeout(xqc_timer_type_t type, xqc_usec_t now, void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;
    conn->conn_flag |= XQC_CONN_FLAG_PMTUD_PROBING;
}


/*
 * A client validates the preferred address of the server, and a server the
 * path from its own: no connection does both.
 */
void
xqc_timer_preferred_addr_timeout(xqc_timer_type_t type, xqc_usec_t now,
                                 void *user_data)
{
    xqc_connection_t *conn = (xqc_connection_t *)user_data;

    if (conn->conn_type == XQC_CONN_TYPE_SERVER) {
        xqc_conn_server_preferred_addr_on_timeout(conn, now);

    } else {
        xqc_conn_preferred_addr_on_timeout(conn, now);
    }
}

/* timer callbacks end */

void
xqc_timer_init(xqc_timer_manager_t *manager, xqc_log_t *log, void *user_data)
{
    memset(manager->timer, 0, XQC_TIMER_N * sizeof(xqc_timer_t));
    manager->log = log;

    xqc_timer_t *timer;
    for (xqc_timer_type_t type = 0; type < XQC_TIMER_N; ++type) {
        timer = &manager->timer[type];
        if (type == XQC_TIMER_ACK_INIT || type == XQC_TIMER_ACK_HSK || type == XQC_TIMER_ACK_01RTT) {
            timer->timeout_cb = xqc_timer_ack_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_LOSS_DETECTION) {
            timer->timeout_cb = xqc_timer_loss_detection_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_PACING) {
            timer->timeout_cb = xqc_timer_pacing_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_NAT_REBINDING) {
            timer->timeout_cb = xqc_timer_nat_rebinding_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_PATH_IDLE) {
            timer->timeout_cb = xqc_timer_path_idle_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_PATH_DRAINING) {
            timer->timeout_cb = xqc_timer_path_draining_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_CONN_IDLE) {
            timer->timeout_cb = xqc_timer_conn_idle_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_CONN_DRAINING) {
            timer->timeout_cb = xqc_timer_conn_draining_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_STREAM_CLOSE) {
            timer->timeout_cb = xqc_timer_stream_close_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_PING) {
            timer->timeout_cb = xqc_timer_ping_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_RETIRE_CID) {
            timer->timeout_cb = xqc_timer_retire_cid_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_LINGER_CLOSE) {
            timer->timeout_cb = xqc_timer_linger_close_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_KEY_UPDATE) {
            timer->timeout_cb = xqc_timer_key_update_timeout;
            timer->user_data = user_data;
            
        } else if (type == XQC_TIMER_PMTUD_PROBING) {
            timer->timeout_cb = xqc_timer_pmtud_probing_timeout;
            timer->user_data = user_data;
        } else if (type == XQC_TIMER_QUEUE_FIN) {
            timer->timeout_cb = xqc_timer_fec_conn_queue_rpr_timeout;
            timer->user_data = user_data;

        } else if (type == XQC_TIMER_PREFERRED_ADDR) {
            timer->timeout_cb = xqc_timer_preferred_addr_timeout;
            timer->user_data = user_data;
        }
    }

    /* init gp timer list */
    xqc_init_list_head(&manager->gp_timer_list);
    manager->next_gp_timer_id = 0;
}

xqc_gp_timer_id_t xqc_timer_register_gp_timer(xqc_timer_manager_t *manager, 
    char *timer_name, xqc_gp_timer_timeout_pt cb, void *user_data)
{
    if (timer_name == NULL
        || manager == NULL
        || cb == NULL)
    {
        return -XQC_EPARAM;
    }

    if (manager->next_gp_timer_id == XQC_GP_TIMER_ID_MAX) {
        return XQC_ERROR;
    }

    xqc_gp_timer_t *timer = (xqc_gp_timer_t*)xqc_calloc(1, sizeof(xqc_gp_timer_t));
    if (timer == NULL) {
        return -XQC_EMALLOC;
    }

    size_t name_len = strnlen(timer_name, 1024);
    timer->name = (char*)xqc_calloc(1, name_len + 1);
    if (timer->name == NULL) {
        xqc_free(timer);
        return -XQC_EMALLOC;
    }
    xqc_memcpy(timer->name, timer_name, name_len);
    
    timer->timer_is_set = XQC_FALSE;
    timer->id = manager->next_gp_timer_id++;
    timer->timeout_cb = cb;
    timer->user_data = user_data;

    xqc_list_add_tail(&timer->list, &manager->gp_timer_list);
    return timer->id;
}

xqc_int_t 
xqc_timer_unregister_gp_timer(xqc_timer_manager_t *manager, xqc_gp_timer_id_t gp_timer_id)
{
    if (!manager || gp_timer_id >= manager->next_gp_timer_id) {
        return -XQC_EPARAM;
    }

    xqc_list_head_t *pos, *next;
    xqc_gp_timer_t *gp_timer;

    xqc_list_for_each_safe(pos, next, &manager->gp_timer_list) {
        gp_timer = xqc_list_entry(pos, xqc_gp_timer_t, list);
        if (gp_timer->id == gp_timer_id) {
            xqc_timer_destroy_gp_timer(gp_timer);
            return XQC_OK;
        }
    }
    return XQC_ERROR;
}

void 
xqc_timer_destroy_gp_timer(xqc_gp_timer_t *gp_timer)
{
    xqc_list_del_init(&gp_timer->list);
    xqc_free(gp_timer->name);
    xqc_free(gp_timer);
}

void 
xqc_timer_destroy_gp_timer_list(xqc_timer_manager_t *manager)
{
    xqc_list_head_t *pos, *next;
    xqc_gp_timer_t *gp_timer;

    xqc_list_for_each_safe(pos, next, &manager->gp_timer_list) {
        gp_timer = xqc_list_entry(pos, xqc_gp_timer_t, list);
        xqc_timer_destroy_gp_timer(gp_timer);
    }
}

/*
 * *****************TIMER END*****************
 */
