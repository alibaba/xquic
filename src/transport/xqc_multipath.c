/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_cid.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_utils.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_reinjection.h"
#include "src/transport/xqc_frame_parser.h"
#include "src/transport/xqc_datagram.h"
#include "src/transport/xqc_recv_timestamps_info.h"
#include "src/transport/xqc_timer.h"

#include "src/common/xqc_common.h"
#include "src/common/xqc_malloc.h"
#include "src/common/xqc_str_hash.h"
#include "src/common/xqc_hash.h"
#include "src/common/xqc_priority_q.h"
#include "src/common/xqc_memory_pool.h"
#include "src/common/xqc_random.h"

#include "xquic/xqc_errno.h"

#include "src/http3/xqc_h3_conn.h" /* TODO:delete me */

#include <math.h>

void
xqc_path_schedule_buf_destroy(xqc_path_ctx_t *path)
{
    for (xqc_send_type_t type = 0; type < XQC_SEND_TYPE_N; type++) {
        xqc_send_queue_destroy_packets_list(&path->path_schedule_buf[type]);
    }

    path->path_schedule_bytes = 0;
    path->path_schedule_copies = 0;
}

void
xqc_path_schedule_buf_pre_destroy(xqc_send_queue_t *send_queue, xqc_path_ctx_t *path)
{
    for (xqc_send_type_t type = 0; type < XQC_SEND_TYPE_N; type++) {
        xqc_send_queue_pre_destroy_packets_list(send_queue, &path->path_schedule_buf[type]);
    }

    path->path_schedule_bytes = 0;
    path->path_schedule_copies = 0;
}

void 
xqc_path_destroy(xqc_path_ctx_t *path)
{
    if (path == NULL) {
        return;
    }

    if (path->path_send_ctl != NULL) {
        xqc_send_ctl_destroy(path->path_send_ctl);
        path->path_send_ctl = NULL;
    }

    if (path->path_pn_ctl != NULL) {
        xqc_pn_ctl_destroy(path->path_pn_ctl);
        path->path_pn_ctl = NULL;
    }

    xqc_recv_timestamps_info_destroy(path->recv_ts_info);

    xqc_path_schedule_buf_destroy(path);
 
    xqc_free((void *)path);
}

xqc_path_ctx_t *
xqc_path_create(xqc_connection_t *conn, xqc_cid_t *scid, xqc_cid_t *dcid, uint64_t path_id)
{
    xqc_path_ctx_t *path = NULL;

    if (conn->create_path_count >= XQC_MAX_PATHS_COUNT) {
        xqc_log(conn->log, XQC_LOG_ERROR, 
                "|too many paths|current maximum:%d|", XQC_MAX_PATHS_COUNT);
        return NULL;
    }

    path = xqc_calloc(1, sizeof(xqc_path_ctx_t));
    if (path == NULL) {
        return NULL;
    }
    xqc_memzero(path, sizeof(xqc_path_ctx_t));

    /* xqc_path_destroy() on the error path below empties these lists */
    for (xqc_send_type_t type = 0; type < XQC_SEND_TYPE_N; type++) {
        xqc_init_list_head(&path->path_schedule_buf[type]);
    }
    xqc_init_list_head(&path->path_reinj_tmp_buf);

    path->path_state = XQC_PATH_STATE_INIT;
    path->parent_conn = conn;
    path->app_path_status = XQC_APP_PATH_STATUS_AVAILABLE;
    path->app_path_status_send_seq_num = 0;
    path->app_path_status_recv_seq_num = 0;
    path->path_id = path_id;

    /*
     * RFC 9000 Section 8.2.1 requires unpredictable challenge data.
     * Generate it before claiming either CID so a failed read can be retried.
     */
    if (path_id != XQC_INITIAL_PATH_ID) {
        xqc_int_t ret = xqc_generate_path_challenge_data(conn, path);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|xqc_generate_path_challenge_data error|%d|", ret);
            goto err;
        }
    }

    path->path_pn_ctl = xqc_pn_ctl_create(conn);
    if (path->path_pn_ctl == NULL) {
        goto err;
    }
    if (conn->local_settings.extended_ack_features & XQC_ACK_EXT_FEATURE_BIT_RECV_TS) {
        path->recv_ts_info = xqc_recv_timestamps_info_create();
        if (path->recv_ts_info == NULL) {
            goto err;
        }
    }

    path->path_send_ctl = xqc_send_ctl_create(path);
    if (path->path_send_ctl == NULL) {
        goto err;
    }

    /* cid & path_id init */
    if (scid == NULL) {
        if (xqc_get_unused_cid(&conn->scid_set, &path->path_scid, path_id) != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|conn don't have available scid|");
            goto err;
        }

    } else {
        /* already have scid */
        xqc_cid_inner_t *inner_cid = xqc_cid_in_cid_set(&conn->scid_set, scid, path_id);
        if (inner_cid == NULL) {
            xqc_log(conn->log, XQC_LOG_DEBUG, "|invalid scid:%s|", xqc_scid_str(conn->engine, scid));
            goto err;
        }

        xqc_cid_copy(&path->path_scid, &inner_cid->cid);
    }

    if (dcid == NULL) {
        if (xqc_get_unused_cid(&conn->dcid_set, &(path->path_dcid), path_id) != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|MP|conn don't have available dcid|");
            goto err;
        }

    } else {
        /* already have dcid */
        xqc_cid_copy(&(path->path_dcid), dcid);
    }

    xqc_cid_set_update_state(&conn->dcid_set, path_id, XQC_CID_SET_USED);
    xqc_cid_set_update_state(&conn->scid_set, path_id, XQC_CID_SET_USED);

    path->path_create_time = xqc_monotonic_timestamp();
    path->curr_pkt_out_size = conn->pkt_out_size;
    path->path_max_pkt_out_size = conn->max_pkt_out_size;

    /* insert path to conn_paths_list */
    xqc_list_add_tail(&path->path_list, &conn->conn_paths_list);
    conn->create_path_count++;

    xqc_log(conn->engine->log, XQC_LOG_DEBUG, "|path:%ui|dcid:%s|scid:%s|create_path_count:%ud|",
            path->path_id, xqc_dcid_str(conn->engine, &path->path_dcid), xqc_scid_str(conn->engine, &path->path_scid), conn->create_path_count);

    return path;

err:
    xqc_path_destroy(path);
    return NULL;
}

xqc_int_t
xqc_generate_path_challenge_data(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_engine_t *engine = conn->engine;

    return xqc_get_random(engine->rand_generator,
                          path->path_challenge_data, XQC_PATH_CHALLENGE_DATA_LEN);
}

/*
 * Validate the path MTU of a path whose peer address an unexpanded
 * PATH_CHALLENGE validated: challenge it in a datagram expanded to 1200
 * bytes, whose PATH_RESPONSE validates the path MTU, within the time of a
 * path validation (RFC 9000 Sections 8.2.1, 8.2.3 and 8.2.4).
 */
static void
xqc_path_challenge_mtu(xqc_path_ctx_t *path)
{
    xqc_connection_t *conn = path->parent_conn;
    xqc_int_t         ret;

    /*
     * RFC 9000 Section 8.2.3: a PATH_RESPONSE to the unexpanded PATH_CHALLENGE
     * still matches, but it validates the peer address only. A PTO sends it
     * twice when no ACK told of its loss, and the PATH_RESPONSE to one copy
     * comes after the one to the other validated the path.
     */
    xqc_memcpy(path->path_challenge_prev, path->path_challenge_data,
               XQC_PATH_CHALLENGE_DATA_LEN);
    path->path_challenge_prev_set = XQC_TRUE;

    path->path_mtu_state = XQC_PATH_MTU_VALIDATING;
    xqc_timer_set(&path->path_send_ctl->path_timer_manager,
                  XQC_TIMER_PATH_MTU_VALIDATION, xqc_monotonic_timestamp(),
                  xqc_path_get_validation_timeout(path));

    ret = xqc_generate_path_challenge_data(conn, path);
    if (ret == XQC_OK) {
        ret = xqc_write_path_challenge_frame_to_packet(conn, path, XQC_FALSE);
    }

    /* the timer ends the validation without the PATH_CHALLENGE */
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|path MTU challenge error|path:%ui|ret:%d|", path->path_id,
                ret);
    }
}

/*
 * The time of a validation of the path MTU ran out with no PATH_RESPONSE to
 * the expanded PATH_CHALLENGE. Its datagram may have arrived and only the
 * PATH_RESPONSE been lost, which leaves no PATH_CHALLENGE in flight to send
 * again, so, as for the MTU of a NAT rebinding, the path is challenged again,
 * up to XQC_PATH_MTU_MAX_PROBE_RETRIES times, with the same data: a late
 * PATH_RESPONSE to an earlier copy still validates the path MTU. After that,
 * the path is taken not to carry datagrams of 1200 bytes, and the endpoint
 * stops using it (RFC 9000 Section 14), as for a failed path validation, but
 * for the only active path of the connection.
 */
void
xqc_path_mtu_validation_timeout(xqc_path_ctx_t *path, xqc_usec_t now)
{
    xqc_connection_t *conn = path->parent_conn;
    xqc_int_t         ret;

    if (path->path_mtu_state != XQC_PATH_MTU_VALIDATING) {
        return;
    }

    if (path->path_state == XQC_PATH_STATE_ACTIVE
        && path->path_mtu_probe_retries < XQC_PATH_MTU_MAX_PROBE_RETRIES)
    {
        path->path_mtu_probe_retries++;
        xqc_timer_set(&path->path_send_ctl->path_timer_manager,
                      XQC_TIMER_PATH_MTU_VALIDATION, now,
                      xqc_path_get_validation_timeout(path));
        ret = xqc_write_path_challenge_frame_to_packet(conn, path, XQC_FALSE);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR,
                    "|path MTU challenge error|path:%ui|ret:%d|", path->path_id,
                    ret);
        }

        xqc_log(conn->log, XQC_LOG_DEBUG,
                "|path MTU challenge again|path:%ui|retries:%ud|",
                path->path_id, path->path_mtu_probe_retries);
        return;
    }

    path->path_mtu_state = XQC_PATH_MTU_UNVALIDATED;
    xqc_log(conn->log, XQC_LOG_INFO,
            "|path MTU validation failed|path:%ui|state:%d|"
            "active_path_count:%ud|",
            path->path_id, path->path_state, conn->active_path_count);

    if (path->path_state == XQC_PATH_STATE_ACTIVE
        && conn->active_path_count >= 2)
    {
        xqc_path_immediate_close(path);
    }
}

static void
xqc_path_rebinding_add_recv(xqc_path_rebinding_t *rebinding, size_t bytes)
{
    if (bytes > XQC_MAX_UINT64_VALUE - rebinding->recv_bytes) {
        rebinding->recv_bytes = XQC_MAX_UINT64_VALUE;

    } else {
        rebinding->recv_bytes += bytes;
    }
}


static void
xqc_path_rebinding_add_sent(xqc_path_rebinding_t *rebinding, size_t bytes)
{
    if (bytes > XQC_MAX_UINT64_VALUE - rebinding->sent_bytes) {
        rebinding->sent_bytes = XQC_MAX_UINT64_VALUE;

    } else {
        rebinding->sent_bytes += bytes;
    }
}


static uint64_t
xqc_path_rebinding_remaining_budget(xqc_path_rebinding_t *rebinding)
{
    return xqc_anti_amplification_budget(rebinding->recv_bytes,
                                         rebinding->sent_bytes,
                                         XQC_DEFAULT_ANTI_AMPLIFICATION_LIMIT);
}


static xqc_bool_t
xqc_path_rebinding_is_same_candidate(xqc_path_rebinding_t *rebinding,
    const struct sockaddr *peer_addr)
{
    return rebinding->state != XQC_REBINDING_IDLE
           && xqc_is_same_addr(peer_addr, (struct sockaddr *)rebinding->addr);
}


/* the validation of the peer's new address, whose RTT is not known yet */
static void
xqc_path_rebinding_set_timer(xqc_path_ctx_t *path, xqc_usec_t now)
{
    xqc_timer_set(&path->path_send_ctl->path_timer_manager,
                  XQC_TIMER_NAT_REBINDING, now,
                  xqc_path_get_validation_timeout(path));
}


void
xqc_path_rebinding_clear(xqc_path_ctx_t *path)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;

    /*
     * Keep path lifetime counters when discarding a candidate, and the
     * payloads of its PATH_CHALLENGE frames, which a late PATH_RESPONSE
     * echoes.
     */
    rebinding->addrlen = 0;
    rebinding->recv_bytes = 0;
    rebinding->sent_bytes = 0;
    rebinding->mtu_probe_retries = 0;
    rebinding->state = XQC_REBINDING_IDLE;
    rebinding->initial_challenge_padded = XQC_FALSE;
}


static xqc_int_t
xqc_path_rebinding_start(xqc_path_ctx_t *path, const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, size_t recv_bytes)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;
    xqc_int_t ret;

    ret = xqc_memcpy_with_cap(rebinding->addr, sizeof(rebinding->addr), peer_addr,
                              peer_addrlen);
    if (ret != XQC_OK) {
        return ret;
    }

    rebinding->addrlen = peer_addrlen;
    rebinding->recv_bytes = recv_bytes;
    rebinding->sent_bytes = 0;
    rebinding->mtu_probe_retries = 0;
    rebinding->state = XQC_REBINDING_ADDRESS_VALIDATING;
    rebinding->initial_challenge_padded = XQC_FALSE;
    rebinding->challenges = 0;
    xqc_memzero(rebinding->challenge_data, sizeof(rebinding->challenge_data));
    return XQC_OK;
}


static xqc_int_t
xqc_path_rebinding_send_address_probe(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;
    uint64_t remaining_budget;
    size_t sent_bytes;
    xqc_bool_t min_padding;
    xqc_int_t ret;

    remaining_budget = xqc_path_rebinding_remaining_budget(rebinding);
    min_padding = remaining_budget >= XQC_PACKET_INITIAL_MIN_LENGTH;
    ret = xqc_get_random(conn->engine->rand_generator, rebinding->challenge_data,
                         sizeof(rebinding->challenge_data));
    if (ret != XQC_OK) {
        return ret;
    }

    /* the payload it replaces, if any, was not sent */
    rebinding->challenges = 1;

    ret = xqc_conn_send_rebinding_path_challenge(conn, path,
                                                 (struct sockaddr *)rebinding->addr,
                                                 rebinding->addrlen,
                                                 rebinding->challenge_data, min_padding,
                                                 remaining_budget, &sent_bytes);
    if (ret == XQC_OK) {
        xqc_path_rebinding_add_sent(rebinding, sent_bytes);
        rebinding->initial_challenge_padded = min_padding;
    }

    return ret;
}


static xqc_int_t
xqc_path_rebinding_send_mtu_probe(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;
    size_t sent_bytes;
    xqc_int_t ret;

    /* a PATH_RESPONSE still answers the payload replaced */
    if (rebinding->challenges > 0
        && rebinding->challenges <= XQC_REBINDING_PREV_CHALLENGES)
    {
        xqc_memcpy(rebinding->prev_challenge_data[rebinding->challenges - 1],
                   rebinding->challenge_data, XQC_PATH_CHALLENGE_DATA_LEN);
    }

    ret = xqc_get_random(conn->engine->rand_generator, rebinding->challenge_data,
                         sizeof(rebinding->challenge_data));
    if (ret != XQC_OK) {
        return ret;
    }

    rebinding->challenges++;

    return xqc_conn_send_rebinding_path_challenge(conn, path,
                                                  (struct sockaddr *)rebinding->addr,
                                                  rebinding->addrlen,
                                                  rebinding->challenge_data, XQC_TRUE,
                                                  XQC_MAX_UINT64_VALUE, &sent_bytes);
}


/*
 * Whether data echoes a PATH_CHALLENGE of the candidate (RFC 9000 Section
 * 8.2.3), and in pending, whether it validates what is being validated: the
 * new address, with the last PATH_CHALLENGE, or the path MTU, with any of the
 * MTU probes. The address probe, unexpanded, does not validate the path MTU,
 * and once the validation is over, nothing is left to validate.
 */
static xqc_bool_t
xqc_path_rebinding_challenge_match(xqc_path_rebinding_t *rebinding,
                                   const unsigned char  *data,
                                   xqc_bool_t           *pending)
{
    uint32_t i, n;

    *pending = XQC_FALSE;

    if ((rebinding->state != XQC_REBINDING_IDLE || rebinding->challenges > 0)
        && memcmp(rebinding->challenge_data, data, XQC_PATH_CHALLENGE_DATA_LEN)
               == 0)
    {
        *pending = rebinding->state != XQC_REBINDING_IDLE;
        return XQC_TRUE;
    }

    n = xqc_min(rebinding->challenges, XQC_REBINDING_PREV_CHALLENGES + 1);
    for (i = 0; i + 1 < n; i++) {
        if (memcmp(rebinding->prev_challenge_data[i], data,
                   XQC_PATH_CHALLENGE_DATA_LEN)
            == 0)
        {
            /* the first one is the address probe */
            *pending
                = rebinding->state == XQC_REBINDING_MTU_VALIDATING && i > 0;
            return XQC_TRUE;
        }
    }

    return XQC_FALSE;
}

xqc_path_ctx_t *
xqc_path_rebinding_find_by_challenge(xqc_connection_t *conn,
    const unsigned char *challenge_data)
{
    xqc_list_head_t *pos, *next;
    xqc_path_ctx_t *path;
    xqc_bool_t       pending;

    path = conn->conn_initial_path;
    if (path != NULL
        && xqc_path_rebinding_challenge_match(&path->rebinding, challenge_data,
                                              &pending))
    {
        return path;
    }

    if (!conn->enable_multipath) {
        return NULL;
    }

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
        if (path == conn->conn_initial_path) {
            continue;
        }

        if (xqc_path_rebinding_challenge_match(&path->rebinding, challenge_data,
                                               &pending))
        {
            return path;
        }
    }

    return NULL;
}


xqc_int_t
xqc_path_rebinding_on_authenticated_datagram(xqc_connection_t *conn,
    xqc_path_ctx_t *path, const struct sockaddr *peer_addr, socklen_t peer_addrlen,
    size_t recv_bytes, xqc_usec_t now)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;
    xqc_int_t ret;

    if (rebinding->state == XQC_REBINDING_IDLE) {
        ret = xqc_path_rebinding_start(path, peer_addr, peer_addrlen, recv_bytes);
        if (ret != XQC_OK) {
            return ret;
        }

    } else if (xqc_path_rebinding_is_same_candidate(rebinding, peer_addr)) {
        xqc_path_rebinding_add_recv(rebinding, recv_bytes);

    } else {
        return XQC_OK;
    }

    if (rebinding->state != XQC_REBINDING_ADDRESS_VALIDATING
        || xqc_timer_is_set(&path->path_send_ctl->path_timer_manager,
                            XQC_TIMER_NAT_REBINDING))
    {
        return XQC_OK;
    }

    ret = xqc_path_rebinding_send_address_probe(conn, path);
    if (ret == XQC_OK) {
        rebinding->count++;
        xqc_path_rebinding_set_timer(path, now);
        xqc_log(conn->log, XQC_LOG_INFO,
                "|REBINDING|path:%ui|send PATH_CHALLENGE|addr:%s|",
                path->path_id, xqc_path_addr_str(path));

    } else if (ret != -XQC_EAGAIN) {
        xqc_log(conn->log, XQC_LOG_ERROR,
                "|REBINDING|send PATH_CHALLENGE error|path:%ui|ret:%d|",
                path->path_id, ret);
        xqc_path_rebinding_clear(path);
    }

    return ret;
}


static void
xqc_path_rebinding_commit_addr(xqc_connection_t *conn, xqc_path_ctx_t *path)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;

    xqc_memcpy(path->peer_addr, rebinding->addr, rebinding->addrlen);
    path->peer_addrlen = rebinding->addrlen;
    path->addr_str_len = 0;
    xqc_log(conn->log, XQC_LOG_INFO,
            "|path:%ui|REBINDING|validate NAT rebinding addr|path:%s|",
            path->path_id, xqc_path_addr_str(path));

    if (conn->enable_multipath && path->path_id != XQC_INITIAL_PATH_ID) {
        if (conn->transport_cbs.path_peer_addr_changed_notify) {
            conn->transport_cbs.path_peer_addr_changed_notify(
                conn, path->path_id, xqc_conn_get_user_data(conn));
        }
        return;
    }

    xqc_memcpy(conn->peer_addr, rebinding->addr, rebinding->addrlen);
    conn->peer_addrlen = rebinding->addrlen;
    conn->addr_str_len = 0;
    xqc_log(conn->log, XQC_LOG_INFO,
            "|path:%ui|REBINDING|validate NAT rebinding addr|conn:%s|",
            path->path_id, xqc_conn_addr_str(conn));
    if (conn->transport_cbs.conn_peer_addr_changed_notify) {
        conn->transport_cbs.conn_peer_addr_changed_notify(conn,
                                                          xqc_conn_get_user_data(conn));
    }
}


xqc_int_t
xqc_path_rebinding_on_response(xqc_connection_t *conn, xqc_path_ctx_t *path,
    const unsigned char *challenge_data, xqc_usec_t now)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;
    xqc_bool_t            pending;
    xqc_int_t ret;

    if (!xqc_path_rebinding_challenge_match(rebinding, challenge_data,
                                            &pending))
    {
        return XQC_ERROR;
    }

    if (!pending) {
        return XQC_OK;
    }

    xqc_path_validate(path);
    if (rebinding->state == XQC_REBINDING_ADDRESS_VALIDATING) {
        xqc_path_rebinding_commit_addr(conn, path);
        rebinding->valid++;
        if (rebinding->initial_challenge_padded) {
            xqc_path_rebinding_clear(path);
            xqc_timer_unset(&path->path_send_ctl->path_timer_manager,
                            XQC_TIMER_NAT_REBINDING);
            return XQC_OK;
        }

        rebinding->state = XQC_REBINDING_MTU_VALIDATING;
        ret = xqc_path_rebinding_send_mtu_probe(conn, path);
        if (ret == XQC_OK || ret == -XQC_EAGAIN) {
            xqc_timer_unset(&path->path_send_ctl->path_timer_manager,
                            XQC_TIMER_NAT_REBINDING);
            xqc_path_rebinding_set_timer(path, now);
            return XQC_OK;
        }

        xqc_log(conn->log, XQC_LOG_ERROR,
                "|REBINDING|MTU probe send failed|path:%ui|ret:%d|",
                path->path_id, ret);
    }

    xqc_path_rebinding_clear(path);
    xqc_timer_unset(&path->path_send_ctl->path_timer_manager,
                    XQC_TIMER_NAT_REBINDING);
    return XQC_OK;
}


void
xqc_path_rebinding_on_timeout(xqc_connection_t *conn, xqc_path_ctx_t *path,
    xqc_usec_t now)
{
    xqc_path_rebinding_t *rebinding = &path->rebinding;
    xqc_int_t ret;

    if (rebinding->state == XQC_REBINDING_MTU_VALIDATING) {
        if (rebinding->mtu_probe_retries < XQC_REBINDING_MAX_MTU_PROBE_RETRIES) {
            rebinding->mtu_probe_retries++;
            ret = xqc_path_rebinding_send_mtu_probe(conn, path);
            if (ret == XQC_OK || ret == -XQC_EAGAIN) {
                xqc_path_rebinding_set_timer(path, now);
                return;
            }
        }

        xqc_log(conn->log, XQC_LOG_ERROR,
                "|REBINDING|MTU validation failed|path:%ui|retries:%ud|",
                path->path_id, rebinding->mtu_probe_retries);
    }
    xqc_path_rebinding_clear(path);
}


xqc_int_t
xqc_path_init(xqc_path_ctx_t *path, xqc_connection_t *conn)
{
    xqc_int_t ret = XQC_ERROR;

    if (conn->peer_addrlen > 0) {
        xqc_memcpy(path->peer_addr, conn->peer_addr, conn->peer_addrlen);
        path->peer_addrlen = conn->peer_addrlen;
    }

    if (conn->local_addrlen > 0) {
        xqc_memcpy(path->local_addr, conn->local_addr, conn->local_addrlen);
        path->local_addrlen = conn->local_addrlen;
    }


    if (path->path_id == XQC_INITIAL_PATH_ID) {
        xqc_set_path_state(path, XQC_PATH_STATE_ACTIVE);
        conn->validated_path_count++;
        /* the Initial packets of the handshake validate it */
        path->path_mtu_state = XQC_PATH_MTU_VALIDATED;

    } else {
        /* write path challenge frame & send immediately */
        ret = xqc_write_path_challenge_frame_to_packet(conn, path, path->app_path_status == XQC_APP_PATH_STATUS_STANDBY);
        if (ret != XQC_OK) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_path_challenge_frame_to_packet error|%d|", ret);
            return ret;
        }

        xqc_set_path_state(path, XQC_PATH_STATE_VALIDATING);
        xqc_timer_set(&path->path_send_ctl->path_timer_manager,
                      XQC_TIMER_PATH_IDLE, xqc_monotonic_timestamp(),
                      xqc_path_get_validation_timeout(path));
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, 
            "|path:%ui|conn_addr:%s|cp_addr_len:%d|path_addr:%s|pp_addr_len:%d|",
            path->path_id, xqc_conn_addr_str(conn), conn->peer_addrlen, 
            xqc_path_addr_str(path), path->peer_addrlen);

    xqc_log(conn->engine->log, XQC_LOG_DEBUG, "|path:%ui|dcid:%s|scid:%s|state:%d|",
            path->path_id, xqc_dcid_str(conn->engine, &path->path_dcid), 
            xqc_scid_str(conn->engine, &path->path_scid), 
            path->path_state);

    return XQC_OK;
}



/* Traverse unack packets queue and move them to loss packets queue for retransmission */
void
xqc_path_move_unack_packets_from_conn(xqc_path_ctx_t *path, xqc_connection_t *conn)
{
    xqc_list_head_t *pos, *next;
    xqc_packet_out_t *po = NULL;
    uint64_t closing_path_id = path->path_id;
    xqc_int_t repair_dgram = 0;

    xqc_list_for_each_safe(pos, next, &conn->conn_send_queue->sndq_unacked_packets[XQC_PNS_APP_DATA]) {
        po = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        repair_dgram = 0;

        if (xqc_send_ctl_indirectly_ack_or_drop_po(conn, po)) {
            continue;
        }

        if (po->po_path_id == closing_path_id) {
            if (po->po_flag & XQC_POF_IN_FLIGHT) {
                xqc_send_ctl_decrease_inflight(conn, po);

                if (po->po_frame_types & XQC_FRAME_BIT_DATAGRAM) {
                    path->path_send_ctl->ctl_lost_dgram_cnt++;
                    repair_dgram = xqc_datagram_notify_loss(conn, po);
                    if (conn->conn_settings.datagram_force_retrans_on) {
                        repair_dgram = XQC_DGRAM_RETX_ASKED_BY_APP;
                    }
                }
                
                if (XQC_NEED_REPAIR(po->po_frame_types) 
                    || (po->po_flag & XQC_POF_NOTIFY)
                    || repair_dgram == XQC_DGRAM_RETX_ASKED_BY_APP) 
                {
                    xqc_send_queue_copy_to_lost(po, conn->conn_send_queue, XQC_FALSE);

                } else {
                    /* for datagram, we should remove all copies in the unacked list */
                    if (po->po_frame_types & XQC_FRAME_BIT_DATAGRAM) {
                        xqc_send_ctl_on_dgram_dropped(conn, po);
                        xqc_send_queue_maybe_remove_unacked(po, conn->conn_send_queue, NULL);

                    } else {
                        /* if a packet needs no retransmission, we remove it. */
                        xqc_send_queue_remove_unacked(po, conn->conn_send_queue);
                        xqc_send_queue_insert_free(po, &conn->conn_send_queue->sndq_free_packets, conn->conn_send_queue);
                    }
                }
            }
        }
    }
}

void
xqc_set_path_state(xqc_path_ctx_t *path, xqc_path_state_t dst_state)
{
    xqc_connection_t *conn = path->parent_conn;

    if (path->path_state == dst_state) {
        return;
    }

    if (path->path_state == XQC_PATH_STATE_ACTIVE) {
        conn->active_path_count--;

    } else if (dst_state == XQC_PATH_STATE_ACTIVE) {
        conn->active_path_count++;
    }

    path->path_state = dst_state;
}

xqc_int_t
xqc_path_immediate_close(xqc_path_ctx_t *path)
{
    return xqc_path_abandon(path, XQC_LOG_LOCAL_EVENT, 0);
}

xqc_int_t
xqc_path_abandon(xqc_path_ctx_t *path, xqc_bool_t local, uint64_t error_code)
{
    if (path->path_state >= XQC_PATH_STATE_CLOSING) {
        return XQC_OK;
    }

    xqc_connection_t *conn = path->parent_conn;
    xqc_int_t ret = XQC_OK;
    
    ret = xqc_write_path_abandon_frame_to_packet(conn, path);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_write_path_abandon_frame_to_packet error|ret:%d|", ret);
    }

    xqc_set_path_state(path, XQC_PATH_STATE_CLOSING);
    xqc_log_event(conn->log, CON_PATH_ABANDONED, path->path_id, local,
                  error_code);

    /* 将已经在该路径发送的 unack packets 移到 lost queue 进行重传 */
    xqc_path_move_unack_packets_from_conn(path, conn);

    for (xqc_send_type_t type = 0; type < XQC_SEND_TYPE_N; type++) {
        /* 将已经分配到该路径但还未发送的包 放回原路径级别队列进行重新分配 (区分 lost/pto/send) */
        xqc_path_send_buffer_clear(conn, path, NULL, type);
    }
    
    /* try to update MSS */
    if (conn->enable_pmtud) {
        xqc_conn_try_to_update_mss(conn);
    }

    xqc_usec_t now = xqc_monotonic_timestamp();
    xqc_usec_t pto = xqc_conn_get_max_pto(conn);
    if (!xqc_timer_is_set(&path->path_send_ctl->path_timer_manager, XQC_TIMER_PATH_DRAINING)) {
        xqc_timer_set(&path->path_send_ctl->path_timer_manager, XQC_TIMER_PATH_DRAINING, now, 3 * pto);
    }

    xqc_cid_set_update_state(&conn->scid_set, path->path_id, XQC_CID_SET_ABANDONED);
    xqc_cid_set_update_state(&conn->dcid_set, path->path_id, XQC_CID_SET_ABANDONED);

    return XQC_OK;
}

xqc_int_t
xqc_path_closed(xqc_path_ctx_t *path)
{
    if ((path == NULL) || (path->path_state == XQC_PATH_STATE_CLOSED)) {
        return XQC_OK;
    }

    xqc_connection_t *conn = path->parent_conn;

    xqc_set_path_state(path, XQC_PATH_STATE_CLOSED);
    xqc_log(conn->log, XQC_LOG_INFO, "|path closed|path:%ui|", path->path_id);

    for (int i = 0; i <= XQC_TIMER_PATH_DRAINING; i++) {
        xqc_timer_unset(&path->path_send_ctl->path_timer_manager, i);
    }

    /* remove path notify */
    if (conn->transport_cbs.path_removed_notify) {
        conn->transport_cbs.path_removed_notify(&conn->scid_set.user_scid, path->path_id,
                                                xqc_conn_get_user_data(conn));
    }

    return XQC_OK;
}

/**
 * Check whether the connection supports multi-path or not.
 * @param conn  connection context
 * @return enable_multipath 0:not support, 1:MPNS
 */
xqc_multipath_mode_t
xqc_conn_enable_multipath(xqc_connection_t *conn)
{
    xqc_log(conn->log, XQC_LOG_DEBUG, "|xqc_conn_enable_multipath|%d|%d|",
            conn->local_settings.enable_multipath, conn->remote_settings.enable_multipath);

    if ((conn->local_settings.enable_multipath == 1)
        && (conn->remote_settings.enable_multipath == 1))
    {
        if (conn->dcid_set.current_dcid.cid_len == 0
            || conn->scid_set.user_scid.cid_len == 0) 
        {
            xqc_log(conn->log, XQC_LOG_ERROR, "|zero-length DCID|");
            XQC_CONN_ERR(conn, TRA_MP_PROTOCOL_VIOLATION);
            return XQC_CONN_MP_DISABLED;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|1RTT_transport_params|max_path_id:local:%ui|max_path_id:remote:%ui|",
                conn->local_settings.init_max_path_id, conn->remote_settings.init_max_path_id);
        conn->local_max_path_id = conn->local_settings.init_max_path_id;
        conn->remote_max_path_id = conn->remote_settings.init_max_path_id;
        conn->curr_max_path_id = xqc_min(conn->local_max_path_id, conn->remote_max_path_id);

        return XQC_CONN_MP_ENABLED;
    }
    return XQC_CONN_MP_DISABLED;
}

xqc_multipath_version_t
xqc_conn_multipath_version_negotiation(xqc_connection_t *conn)
{
    if (conn->local_settings.enable_multipath == 1
        && conn->remote_settings.enable_multipath == 1
        && xqc_conn_is_current_mp_version_supported(conn->remote_settings.multipath_version) == XQC_OK
        && conn->local_settings.multipath_version == conn->remote_settings.multipath_version)
    {
        xqc_log(conn->log, XQC_LOG_DEBUG, 
                        "|multipath version negotiation succeed on multipath 0%d|", conn->remote_settings.multipath_version);
        return conn->remote_settings.multipath_version;
    }
    return XQC_ERR_MULTIPATH_VERSION;
}

xqc_int_t
xqc_conn_is_current_mp_version_supported(xqc_multipath_version_t mp_version)
{
    xqc_int_t ret;
    switch (mp_version) {
    case XQC_MULTIPATH_10:
        ret = XQC_OK;
        break;
    default:
        ret = -XQC_EMP_INVALID_MP_VERTION;
        break;
    }
    return ret;
}

xqc_int_t
xqc_conn_create_path(xqc_engine_t *engine, const xqc_cid_t *scid, uint64_t *new_path_id, int path_status)
{
    xqc_connection_t *conn = NULL;
    xqc_path_ctx_t *path = NULL;
    xqc_app_path_status_t ps_inner = XQC_APP_PATH_STATUS_AVAILABLE;
    uint64_t path_id = 0;

    conn = xqc_engine_conns_hash_find(engine, scid, 's');
    if (!conn) {
        xqc_log(engine->log, XQC_LOG_ERROR, "|can not find connection|");
        return -XQC_ECONN_NFOUND;
    }
    if (conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return -XQC_CLOSING;
    }

    /* check mp-support */
    if (!conn->enable_multipath) {
        xqc_log(conn->log, XQC_LOG_WARN,
                "|Multipath is not supported in remote host, use the first path as default!|");
        return -XQC_EMP_NOT_SUPPORT_MP;
    }

    if (xqc_conn_get_available_path_id(conn, &path_id) != XQC_OK) {
        conn->conn_flag |= XQC_CONN_FLAG_MP_WAIT_MP_READY;
        xqc_log(conn->log, XQC_LOG_WARN,
                "|don't have available cid for new path|");
        return -XQC_EMP_NO_AVAIL_PATH_ID;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG,
            "|find available path_id:%ui|", path_id);

    if (path_status == XQC_APP_PATH_STATUS_STANDBY) {
        ps_inner = XQC_APP_PATH_STATUS_STANDBY;
    }

    path = xqc_conn_create_path_inner(conn, NULL, NULL, ps_inner, path_id);
    if (path == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_path_create error|%ui|", path_id);
        return -XQC_EMP_CREATE_PATH;
    }

    xqc_engine_remove_wakeup_queue(engine, conn);
    xqc_engine_add_active_queue(engine, conn);

    xqc_engine_wakeup_once(engine);

    *new_path_id = path->path_id;

    return XQC_OK;
}

xqc_int_t
xqc_conn_close_path(xqc_engine_t *engine, const xqc_cid_t *scid, uint64_t closed_path_id)
{
    xqc_connection_t *conn = NULL;
    xqc_path_ctx_t *path = NULL;

    conn = xqc_engine_conns_hash_find(engine, scid, 's');
    if (!conn) {
        xqc_log(engine->log, XQC_LOG_ERROR, "|can not find connection|");
        return -XQC_ECONN_NFOUND;
    }
    if (conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return -XQC_CLOSING;
    }

    /* check mp-support */
    if (!conn->enable_multipath) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|Multipath is not supported in connection|%p|", conn);
        return -XQC_EMP_NOT_SUPPORT_MP;
    }

    /* abandon path */
    path = xqc_conn_find_path_by_path_id(conn, closed_path_id);
    if (path == NULL) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|path is not found by path_id in connection|%p|%ui|", 
                conn, closed_path_id);
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    xqc_path_state_t state = path->path_state;

    /* don't close the only active path */
    if (conn->active_path_count < 2 && path->path_state == XQC_PATH_STATE_ACTIVE) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|abandon the only active path in connection|%p|%ui|", 
                conn, closed_path_id);
        return -XQC_EMP_NO_ACTIVE_PATH;
    }

    xqc_int_t ret = xqc_path_immediate_close(path);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_path_immediate_close error|%d|", ret);
        return ret;
    }

    /*
     * The PATH_ABANDON frame, and the packets that the path hands over to
     * the other paths, leave in a pass of the connection. Closed from an
     * engine callback once the pass has scheduled its packets, as from the
     * scheduler's XQC_SCHED_EVENT_CONN_ROUND_FIN, the path needs another
     * pass: XQC_CONN_FLAG_NEED_RUN asks for it. A path that was closing
     * already queues nothing and asks for none.
     */
    if (state < XQC_PATH_STATE_CLOSING) {
        conn->conn_flag |= XQC_CONN_FLAG_NEED_RUN;
    }

    xqc_engine_remove_wakeup_queue(engine, conn);
    xqc_engine_add_active_queue(engine, conn);

    xqc_engine_conn_logic(engine, conn);

    return XQC_OK;
}

xqc_int_t
xqc_conn_init_paths_list(xqc_connection_t *conn)
{
    xqc_init_list_head(&conn->conn_paths_list);

    conn->conn_initial_path = xqc_conn_create_path_inner(conn,
                                                         &conn->scid_set.user_scid,
                                                         &conn->dcid_set.current_dcid,
                                                         XQC_APP_PATH_STATUS_AVAILABLE, 0);
    if (conn->conn_initial_path == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_conn_create_path_inner fail|");
        return -XQC_EMP_CREATE_PATH;
    }

    return XQC_OK;
}

void
xqc_conn_destroy_paths_list(xqc_connection_t *conn)
{
    xqc_list_head_t *pos, *next;
    xqc_path_ctx_t *path;

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
        xqc_list_del_init(&path->path_list);
        xqc_path_destroy(path);
    }

    conn->conn_initial_path = NULL;
}

xqc_path_ctx_t *
xqc_conn_find_path_by_path_id(xqc_connection_t *conn, uint64_t path_id)
{
    xqc_path_ctx_t *path = NULL;
    xqc_list_head_t *pos, *next;

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);

        if (path->path_id == path_id) {
            return path;
        }
    }

    return NULL;
}


xqc_path_ctx_t *
xqc_conn_find_path_by_scid(xqc_connection_t *conn, xqc_cid_t *scid)
{
    xqc_path_ctx_t *path = NULL;
    xqc_list_head_t *pos, *next;
    xqc_cid_inner_t *inner_cid = NULL;

    inner_cid = xqc_cid_set_search_cid(&conn->scid_set, scid);
    if (inner_cid != NULL) {
        return xqc_conn_find_path_by_path_id(conn, inner_cid->cid.path_id);
    }

    if (conn->conn_type == XQC_CONN_TYPE_SERVER 
        && xqc_cid_is_equal(&conn->original_dcid, scid) == XQC_OK) 
    {
        return conn->conn_initial_path;
    }

    return NULL;
}


xqc_path_ctx_t *
xqc_conn_create_path_inner(xqc_connection_t *conn,
    xqc_cid_t *scid, xqc_cid_t *dcid, xqc_app_path_status_t path_status, uint64_t path_id)
{
    xqc_int_t ret = XQC_ERROR;
    xqc_path_ctx_t *path = NULL;

    path = xqc_path_create(conn, scid, dcid, path_id);
    if (path == NULL) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_path_create error|");
        return NULL;
    }

    path->app_path_status = path_status;

    ret = xqc_path_init(path, conn);
    if (ret != XQC_OK) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_path_init error|%d|", ret);
        return NULL;
    }
    xqc_log_event(conn->log, CON_PATH_ASSIGNED, path, conn);
    if (path_id != XQC_INITIAL_PATH_ID
        && conn->conn_type == XQC_CONN_TYPE_CLIENT)
    {
        xqc_log_event(conn->log, CON_PATH_CREATED, path);
    }
    return path;
}


void
xqc_conn_path_metrics_print(xqc_connection_t *conn, xqc_conn_stats_t *stats)
{
    stats->enable_multipath = conn->enable_multipath;

    if (conn->create_path_count > 1) {
        stats->mp_state = (conn->validated_path_count > 1) ? 1 : 2;
    }

    xqc_list_head_t *pos, *next;
    xqc_path_ctx_t *path = NULL;
    int paths_num = 0;

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
        if (path == NULL || path->path_send_ctl == NULL) {
            continue;
        }

        if (path->path_state >= XQC_PATH_STATE_ACTIVE
            && paths_num < XQC_MAX_PATHS_COUNT)
        {
            stats->paths_info[paths_num].path_id = path->path_id;
            stats->paths_info[paths_num].path_pkt_recv_count = path->path_send_ctl->ctl_recv_count;
            stats->paths_info[paths_num].path_pkt_send_count = path->path_send_ctl->ctl_send_count;
            stats->paths_info[paths_num].path_send_bytes = path->path_send_ctl->ctl_app_bytes_send;
            stats->paths_info[paths_num].path_recv_bytes = path->path_send_ctl->ctl_app_bytes_recv;
            stats->paths_info[paths_num].path_app_status = path->app_path_status;

            if (path->app_path_status == XQC_APP_PATH_STATUS_STANDBY) {
                stats->standby_path_app_bytes += path->path_send_ctl->ctl_app_bytes_send + path->path_send_ctl->ctl_app_bytes_recv;
            }

            stats->total_app_bytes += path->path_send_ctl->ctl_app_bytes_send + path->path_send_ctl->ctl_app_bytes_recv;

            paths_num++;
        }
    }
}



void
xqc_request_path_metrics_print(xqc_connection_t *conn, xqc_h3_stream_t *h3_stream, xqc_request_stats_t *stats)
{
    stats->mp_default_path_send_weight = 1.0;
    stats->mp_default_path_recv_weight = 1.0;

    stats->mp_standby_path_send_weight = 0.0;
    stats->mp_standby_path_recv_weight = 0.0;

    int available_path_cnt = 0, standby_path_cnt = 0;

    uint64_t aggregate_send_bytes = 0, aggregate_recv_bytes = 0;
    uint64_t standby_path_send_bytes = 0, standby_path_recv_bytes = 0;

    xqc_list_head_t *pos, *next;
    xqc_path_ctx_t  *path;
    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);

        if (path->path_id < XQC_MAX_PATHS_COUNT
            && path->path_id == h3_stream->paths_info[path->path_id].path_id)
        {
            uint64_t send_bytes = h3_stream->paths_info[path->path_id].path_send_bytes;
            uint64_t recv_bytes = h3_stream->paths_info[path->path_id].path_recv_bytes;

            h3_stream->paths_info[path->path_id].path_srtt
                = path->path_send_ctl != NULL ? path->path_send_ctl->ctl_srtt
                                              : 0;
            h3_stream->paths_info[path->path_id].path_app_status = path->app_path_status;

            if (send_bytes > 0 || recv_bytes > 0) {
                aggregate_send_bytes += send_bytes;
                aggregate_recv_bytes += recv_bytes;

                if (path->app_path_status == XQC_APP_PATH_STATUS_STANDBY) {
                    standby_path_cnt++;
                    standby_path_send_bytes += send_bytes;
                    standby_path_recv_bytes += recv_bytes;
                } else {
                    available_path_cnt++;
                }
            }
        }
    }

    if (conn->enable_multipath && conn->active_path_count >= 2) {
        if ((available_path_cnt > 0) && (standby_path_cnt > 0)) {
            stats->mp_state = 1;

        } else if ((available_path_cnt == 0) && (standby_path_cnt > 0)) {
            stats->mp_state = 2;

        } else if ((available_path_cnt > 0) && (standby_path_cnt == 0)) {
            stats->mp_state = 3;
        }

    } else {
        stats->mp_state = 0;
    }

    if (aggregate_send_bytes != 0) {
        stats->mp_standby_path_send_weight = (float)(standby_path_send_bytes) / aggregate_send_bytes;
        stats->mp_default_path_send_weight = 1.0 - stats->mp_standby_path_send_weight;
    }

    if (aggregate_recv_bytes != 0) {
        stats->mp_standby_path_recv_weight = (float)(standby_path_recv_bytes) / aggregate_recv_bytes;
        stats->mp_default_path_recv_weight = 1.0 - stats->mp_standby_path_recv_weight;
    }
}

void
xqc_stream_path_metrics_print(xqc_connection_t *conn, xqc_stream_t *stream, char *buff, size_t buff_size)
{
    xqc_list_head_t *pos, *next;
    xqc_path_ctx_t  *path;

    if (!conn->enable_multipath) {
        snprintf(buff, buff_size, "mp is not supported in connection scid:%s", 
                                  xqc_scid_str(conn->engine, &conn->scid_set.user_scid));
        return;
    }

    uint64_t cwnd = 0, bw = 0;
    xqc_send_ctl_t *send_ctl;

    size_t cursor = 0, ret = 0;
    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);

        if (path->path_state >= XQC_PATH_STATE_VALIDATING) {

            /* check buffer size */
            if (cursor + 100 >= buff_size) {
                break;
            }

            if (path->path_id >= XQC_MAX_PATHS_COUNT) {
                continue;
            }

            send_ctl = path->path_send_ctl;
            if (send_ctl == NULL || send_ctl->ctl_cong_callback == NULL) {
                continue;
            }

            cwnd = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(send_ctl->ctl_cong);

            if (send_ctl->ctl_cong_callback->xqc_cong_ctl_init_bbr) {
                bw = send_ctl->ctl_cong_callback->xqc_cong_ctl_get_bandwidth_estimate(send_ctl->ctl_cong);

            } else {
                bw = 0;
            }

            ret = snprintf(buff + cursor, buff_size - cursor, 
                           "#%"PRIu64"-%d-%"PRIu64"-%"PRIu64"-%"PRIu32"-%"PRIu64"-%.4f-%.4f-%"PRIu64"-%"PRIu64"-%"PRIu64"-%"PRIu64"-%"PRIu64"-%"PRIu64"-%"PRIu64"-%"PRIu64,
                           path->path_id, path->path_state,
                           cwnd, bw, send_ctl->ctl_bytes_in_flight,
                           xqc_send_ctl_get_srtt(send_ctl),
                           xqc_send_ctl_get_retrans_rate(send_ctl),
                           xqc_send_ctl_get_spurious_loss_rate(send_ctl),
                           stream->paths_info[path->path_id].path_pkt_send_count,
                           stream->paths_info[path->path_id].path_pkt_recv_count,
                           stream->paths_info[path->path_id].path_send_bytes,
                           stream->paths_info[path->path_id].path_send_reinject_bytes,
                           stream->paths_info[path->path_id].path_recv_bytes,
                           stream->paths_info[path->path_id].path_recv_reinject_bytes,
                           stream->paths_info[path->path_id].path_recv_effective_bytes,
                           stream->paths_info[path->path_id].path_recv_effective_reinject_bytes);
            cursor += ret;
        }
    }
}

void
xqc_stream_path_metrics_on_send(xqc_connection_t *conn, xqc_packet_out_t *po)
{
    for (int i = 0; i < XQC_MAX_STREAM_FRAME_IN_PO; i++) {
        if (po->po_stream_frames[i].ps_is_used == 1 
            && po->po_stream_frames[i].ps_is_reset == 0) 
        {
            xqc_stream_t * stream = xqc_find_stream_by_id(po->po_stream_frames[i].ps_stream_id, conn->streams_hash);

            if (stream != NULL && po->po_path_id < XQC_MAX_PATHS_COUNT) {
                stream->paths_info[po->po_path_id].path_id = po->po_path_id;
                stream->paths_info[po->po_path_id].path_pkt_send_count += 1;
                stream->paths_info[po->po_path_id].path_send_bytes += po->po_stream_frames[i].ps_length;

                if (po->po_flag & XQC_POF_REINJECTED_REPLICA) {
                    stream->paths_info[po->po_path_id].path_send_reinject_bytes += po->po_stream_frames[i].ps_length;
                }
            }

            conn->stream_stats.send_bytes += po->po_stream_frames[i].ps_length;
            if (po->po_flag & XQC_POF_REINJECTED_REPLICA) {
                conn->stream_stats.reinjected_bytes += po->po_stream_frames[i].ps_length;
            }
        }
    }
}

void
xqc_stream_path_metrics_on_recv(xqc_connection_t *conn, xqc_stream_t *stream, xqc_packet_in_t *pi)
{
    if (pi->pi_path_id < XQC_MAX_PATHS_COUNT) {
        stream->paths_info[pi->pi_path_id].path_id = pi->pi_path_id;
        stream->paths_info[pi->pi_path_id].path_pkt_recv_count += 1;
    }
}


void
xqc_path_send_buffer_append(xqc_path_ctx_t *path, xqc_packet_out_t *packet_out, xqc_list_head_t *head)
{
    /* remove from conn send queue and  add to the path schduled buffer */
    xqc_list_del_init(&packet_out->po_list);
    xqc_list_add_tail(&packet_out->po_list, head);

    packet_out->po_path_id = path->path_id;

    if (!(packet_out->po_flag & XQC_POF_IN_PATH_BUF_LIST)) {
        packet_out->po_flag |= XQC_POF_IN_PATH_BUF_LIST;
        if (packet_out->po_origin) {
            path->path_schedule_copies++;
        }

        packet_out->po_cc_size = packet_out->po_used_size;
        if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)) {
            path->path_schedule_bytes += packet_out->po_cc_size;
        }
    }
}

void
xqc_path_send_buffer_remove(xqc_path_ctx_t *path, xqc_packet_out_t *packet_out)
{
    xqc_list_del_init(&packet_out->po_list);

    if (packet_out->po_flag & XQC_POF_IN_PATH_BUF_LIST) {
        packet_out->po_flag &= ~XQC_POF_IN_PATH_BUF_LIST;
        if (packet_out->po_origin) {
            path->path_schedule_copies--;
        }

        if (XQC_IS_ACK_ELICITING(packet_out->po_frame_types)) {
            path->path_schedule_bytes -= packet_out->po_cc_size;
        }
    }
}


void
xqc_path_send_buffer_clear(xqc_connection_t *conn, xqc_path_ctx_t *path, xqc_list_head_t *head, xqc_send_type_t send_type)
{
    xqc_packet_out_t *packet_out;
    xqc_list_head_t  *pos, *next;

    xqc_send_queue_t *send_queue = conn->conn_send_queue;

    xqc_list_for_each_reverse_safe(pos, next, &path->path_schedule_buf[send_type]) {
        packet_out = xqc_list_entry(pos, xqc_packet_out_t, po_list);
        xqc_path_send_buffer_remove(path, packet_out);

        if (head != NULL) {
             /* remove from path scheduled buffer & add to the head of conn send queue */
            xqc_send_queue_move_to_head(&packet_out->po_list, head);

        } else {
            /* 未指定 send_queue 则根据 packet 信息来决定放回 pto/lost/send */
            if (packet_out->po_flag & XQC_POF_TLP) {
                xqc_send_queue_move_to_head(&packet_out->po_list, &send_queue->sndq_pto_probe_packets);

            } else if (packet_out->po_flag & XQC_POF_LOST) {
                xqc_send_queue_move_to_head(&packet_out->po_list, &send_queue->sndq_lost_packets);

            } else {
                xqc_send_queue_move_to_head(&packet_out->po_list, &send_queue->sndq_send_packets);
            }
        }
    }

    path->path_schedule_bytes = 0;
}


xqc_bool_t
xqc_is_same_addr(const struct sockaddr *sa1, const struct sockaddr *sa2)
{
    struct sockaddr_in   *sin1, *sin2;
    struct sockaddr_in6  *sin61, *sin62;

    if (sa1->sa_family != sa2->sa_family) {
        return XQC_FALSE;
    }

    switch (sa1->sa_family) {

        case AF_INET6:
            sin61 = (struct sockaddr_in6 *) sa1;
            sin62 = (struct sockaddr_in6 *) sa2;

            if (memcmp(&sin61->sin6_addr, &sin62->sin6_addr, 16) != 0) {
                return XQC_FALSE;
            }

            if (sin61->sin6_port != sin62->sin6_port) {
                return XQC_FALSE;
            }

            break;

        default: /* AF_INET */

            sin1 = (struct sockaddr_in *) sa1;
            sin2 = (struct sockaddr_in *) sa2;

            if (sin1->sin_addr.s_addr != sin2->sin_addr.s_addr) {
                return XQC_FALSE;
            }

            if (sin1->sin_port != sin2->sin_port) {
                return XQC_FALSE;
            }

            break;
    }

    return XQC_TRUE;
}

xqc_bool_t
xqc_is_same_addr_as_any_path(xqc_connection_t *conn, const struct sockaddr *peer_addr)
{
    xqc_list_head_t *pos, *next;
    xqc_path_ctx_t  *path = NULL;

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);

        /* check if ip address is same with path created */
        if (xqc_is_same_addr(peer_addr, (struct sockaddr *)path->peer_addr)) {
            return XQC_TRUE;
        }
    }

    return XQC_FALSE;
}


xqc_int_t
xqc_conn_server_init_path_addr(xqc_connection_t *conn, uint64_t path_id,
    const struct sockaddr *local_addr, socklen_t local_addrlen,
    const struct sockaddr *peer_addr, socklen_t peer_addrlen)
{
    xqc_int_t ret = XQC_OK;

    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    if (path_id != XQC_INITIAL_PATH_ID && path->path_state != XQC_PATH_STATE_VALIDATING) {
        return -XQC_EMP_PATH_STATE_ERROR;
    }

    if (local_addr && local_addrlen > 0) {
        ret = xqc_memcpy_with_cap(path->local_addr, sizeof(path->local_addr), local_addr, local_addrlen);
        if (ret == XQC_OK) {
            path->local_addrlen = local_addrlen;
            path->addr_str_len = 0;

        } else {
            xqc_log(conn->log, XQC_LOG_ERROR, 
                    "|local addr too large|addr_len:%d|", (int)local_addrlen);
            return -XQC_ENOBUF;
        }
        
    }

    if (peer_addr && peer_addrlen > 0) {
        ret = xqc_memcpy_with_cap(path->peer_addr, sizeof(path->peer_addr), peer_addr, peer_addrlen);
        if (ret == XQC_OK) {
            path->peer_addrlen = peer_addrlen;
            path->addr_str_len = 0;

        } else {
            xqc_log(conn->log, XQC_LOG_ERROR, 
                    "|peer addr too large|addr_len:%d|", (int)peer_addrlen);
            return -XQC_ENOBUF;
        }
    }

    if (path_id != XQC_INITIAL_PATH_ID) {
        xqc_list_head_t *pos, *next;
        xqc_path_ctx_t  *active_path = NULL;
        struct sockaddr *existed_addr = NULL;
        xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
            active_path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
            if (active_path->path_state != XQC_PATH_STATE_ACTIVE) {
                continue;
            }

            /* check if ip address is same with sub-connections created */
            if (xqc_is_same_addr(peer_addr, (struct sockaddr *)active_path->peer_addr)) {
                xqc_path_immediate_close(path);
                xqc_log(conn->engine->log, XQC_LOG_STATS, "|MP|path:%ui|conn:%s|"
                        "cannot activate this path, due to the same IP|curIP:%s|conflictIP:%s|",
                        path_id, xqc_conn_addr_str(conn),
                        xqc_peer_addr_str(conn->engine, (struct sockaddr*)peer_addr, peer_addrlen),
                        xqc_local_addr_str(conn->engine, (struct sockaddr*)active_path->peer_addr, active_path->peer_addrlen));
                return XQC_OK;
            }
        }

        /* notify and create the path context for user layer */
        if (conn->transport_cbs.path_created_notify) {
            ret = conn->transport_cbs.path_created_notify(conn, &conn->scid_set.user_scid,
                                                        path->path_id, xqc_conn_get_user_data(conn));
            if (ret != XQC_OK) {
                xqc_log(conn->log, XQC_LOG_WARN, "|path_created_notify fail|path:%ui|", path->path_id);
                return ret;
            }
        }
        xqc_log_event(conn->log, CON_PATH_CREATED, path);
    }
    
    xqc_log(conn->engine->log, XQC_LOG_STATS, "|path:%ui|%s|", path_id, xqc_path_addr_str(path));

    return XQC_OK;
}


xqc_int_t
xqc_conn_client_init_path_addr(xqc_connection_t *conn)
{
    xqc_path_ctx_t *path = conn->conn_initial_path;

    if (conn->peer_addrlen > 0) {
        xqc_memcpy(path->peer_addr, conn->peer_addr, conn->peer_addrlen);
        path->peer_addrlen = conn->peer_addrlen;
    }

    if (conn->local_addrlen > 0) {
        xqc_memcpy(path->local_addr, conn->local_addr, conn->local_addrlen);
        path->local_addrlen = conn->local_addrlen;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, 
            "|path:%ui|conn_addr:%s|cp_addr_len:%d|path_addr:%s|pp_addr_len:%d|",
            path->path_id, xqc_conn_addr_str(conn), conn->peer_addrlen, 
            xqc_path_addr_str(path), path->peer_addrlen);

    return XQC_OK;
}


xqc_msec_t
xqc_path_get_idle_timeout(xqc_path_ctx_t *path)
{
    return xqc_conn_get_idle_timeout(path->parent_conn);
}

/*
 * RFC 9000 Section 8.2.4: three times the larger of the current PTO and the
 * PTO of the new path with the initial RTT, as the new path can have a
 * longer RTT than the current one. A new path_ctx has no RTT sample yet,
 * but a path whose peer address changed keeps the samples of the old one.
 */
xqc_usec_t
xqc_path_get_validation_timeout(xqc_path_ctx_t *path)
{
    xqc_usec_t current_pto = xqc_conn_get_max_pto(path->parent_conn);
    xqc_usec_t new_path_pto = xqc_send_ctl_calc_initial_pto(path->parent_conn);

    return 3 * xqc_max(current_pto, new_path_pto);
}

/*
 * A PATH_RESPONSE echoing data arrived for the path: whether it echoes its
 * PATH_CHALLENGE or the one before (RFC 9000 Section 8.2.3). The one
 * before, unexpanded, validated the peer address already, and not the path
 * MTU. The last one validates the peer address of a path being validated,
 * or else, expanded, the path MTU that that validation left to validate.
 */
xqc_bool_t
xqc_path_on_response(xqc_path_ctx_t *path, const unsigned char *data)
{
    xqc_connection_t *conn = path->parent_conn;

    if (path->path_challenge_prev_set
        && memcmp(path->path_challenge_prev, data, XQC_PATH_CHALLENGE_DATA_LEN)
               == 0)
    {
        return XQC_TRUE;
    }

    if (memcmp(path->path_challenge_data, data, XQC_PATH_CHALLENGE_DATA_LEN)
        != 0)
    {
        return XQC_FALSE;
    }

    if (path->path_state == XQC_PATH_STATE_VALIDATING) {
        xqc_path_validate(path);

    } else if (path->path_state == XQC_PATH_STATE_ACTIVE
               && path->path_mtu_state != XQC_PATH_MTU_VALIDATED)
    {
        path->path_mtu_state = XQC_PATH_MTU_VALIDATED;
        xqc_timer_unset(&path->path_send_ctl->path_timer_manager,
                        XQC_TIMER_PATH_MTU_VALIDATION);
        xqc_log(conn->log, XQC_LOG_DEBUG, "|path MTU validated|path:%ui|",
                path->path_id);
    }

    return XQC_TRUE;
}

void
xqc_path_validate(xqc_path_ctx_t *path)
{
    xqc_connection_t *conn = path->parent_conn;

    if (path->path_state == XQC_PATH_STATE_VALIDATING) {
        xqc_set_path_state(path, XQC_PATH_STATE_ACTIVE);
        path->parent_conn->validated_path_count++;
        xqc_timer_set(&path->path_send_ctl->path_timer_manager,
                      XQC_TIMER_PATH_IDLE, xqc_monotonic_timestamp(),
                      xqc_path_get_idle_timeout(path) * 1000);

        /*
         * RFC 9000 Section 8.2.3: a PATH_CHALLENGE that the anti-amplification
         * limit kept from being expanded validated the peer address, not the
         * path MTU: validate it again with an expanded datagram.
         */
        if (path->path_challenge_unpadded) {
            path->path_challenge_unpadded = XQC_FALSE;
            xqc_path_challenge_mtu(path);

        } else {
            path->path_mtu_state = XQC_PATH_MTU_VALIDATED;
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, 
                "|path validated|path_id:%ui|validated_path_count:%ud|", 
                path->path_id, path->parent_conn->validated_path_count);

        if (path->path_flag & XQC_PATH_FLAG_SEND_STATUS) {
            path->path_flag &= ~XQC_PATH_FLAG_SEND_STATUS;
            xqc_int_t ret = xqc_set_application_path_status(path, path->next_app_path_state, XQC_TRUE);
            if (ret != XQC_OK) {
                xqc_log(conn->log, XQC_LOG_ERROR, "|error|");
            }
        }

        if (path->path_flag & XQC_PATH_FLAG_RECV_STATUS) {
            path->path_flag &= ~XQC_PATH_FLAG_RECV_STATUS;
            xqc_set_application_path_status(path, path->next_app_path_state, XQC_FALSE);
        }

        /* PMTUD: launch probing immediately */
        if (conn->enable_pmtud) {
            conn->probing_cnt = 0;
            conn->conn_flag |= XQC_CONN_FLAG_PMTUD_PROBING;
            xqc_timer_unset(&conn->conn_timer_manager, XQC_TIMER_PMTUD_PROBING);
        }
    }
}

xqc_bool_t
xqc_path_is_initial_path(xqc_path_ctx_t *path)
{
    xqc_connection_t *conn = path->parent_conn;
    return path->path_id == conn->conn_initial_path->path_id;
}


xqc_int_t
xqc_path_get_peer_addr(xqc_connection_t *conn, uint64_t path_id,
    struct sockaddr *addr, socklen_t addr_cap, socklen_t *peer_addr_len)
{
    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    if (path->peer_addrlen > addr_cap) {
         return -XQC_ENOBUF;
    }

    *peer_addr_len = path->peer_addrlen;
    xqc_memcpy(addr, path->peer_addr, path->peer_addrlen);
    return XQC_OK;
}


xqc_int_t
xqc_path_get_local_addr(xqc_connection_t *conn, uint64_t path_id,
    struct sockaddr *addr, socklen_t addr_cap, socklen_t *local_addr_len)
{
    xqc_path_ctx_t *path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    if (path->local_addrlen > addr_cap) {
         return -XQC_ENOBUF;
    }

    *local_addr_len = path->local_addrlen;
    xqc_memcpy(addr, path->local_addr, path->local_addrlen);
    return XQC_OK;
}

void
xqc_path_record_info(xqc_path_ctx_t *path, xqc_path_info_t *path_info)
{
    if (path_info == NULL) {
        return;
    }

    xqc_memset(path_info, 0, sizeof(xqc_path_info_t));

    if (path == NULL) {
        return;
    }

    path_info->path_id = path->path_id;
    path_info->path_state = (uint8_t)path->path_state;
    path_info->app_path_status = (uint8_t)path->app_path_status;

    if (path->parent_conn != NULL) {
        if (path->path_create_time > path->parent_conn->conn_create_time) {
            path_info->path_create_time
                = (path->path_create_time - path->parent_conn->conn_create_time)
                  / 1000;
        }
        if (path->path_destroy_time > path->parent_conn->conn_create_time) {
            path_info->path_destroy_time
                = (path->path_destroy_time
                   - path->parent_conn->conn_create_time)
                  / 1000;
        }
    }

    path_info->standby_probe_count = path->standby_probe_count;
    path_info->app_path_status_changed_count
        = path->app_path_status_changed_count;

    if (path->path_send_ctl != NULL) {
        path_info->path_bytes_send = path->path_send_ctl->ctl_bytes_send;
        path_info->path_bytes_recv = path->path_send_ctl->ctl_bytes_recv;
        path_info->pkt_recv_cnt = path->path_send_ctl->ctl_recv_count;
        path_info->pkt_send_cnt = path->path_send_ctl->ctl_send_count;
        path_info->dgram_recv_cnt = path->path_send_ctl->ctl_dgram_recv_count;
        path_info->dgram_send_cnt = path->path_send_ctl->ctl_dgram_send_count;
        path_info->red_dgram_recv_cnt
            = path->path_send_ctl->ctl_reinj_dgram_recv_count;
        path_info->red_dgram_send_cnt
            = path->path_send_ctl->ctl_reinj_dgram_send_count;
        path_info->srtt = path->path_send_ctl->ctl_srtt;
        path_info->loss_cnt = path->path_send_ctl->ctl_lost_count;
        path_info->tlp_cnt = path->path_send_ctl->ctl_tlp_count;
    }
}

xqc_bool_t 
xqc_path_is_full(xqc_path_ctx_t *path)
{
    xqc_send_ctl_t *ctl = path->path_send_ctl;
    uint64_t bytes_on_path = path->path_schedule_bytes + ctl->ctl_bytes_in_flight;
    uint64_t cwnd = ctl->ctl_cong_callback->xqc_cong_ctl_get_cwnd(ctl->ctl_cong);
    return (bytes_on_path + xqc_conn_get_mss(path->parent_conn)) > cwnd;
}

xqc_int_t
xqc_set_application_path_status(xqc_path_ctx_t *path, xqc_app_path_status_t status, xqc_bool_t is_tx)
{
    if (path->app_path_status != status
        && status > XQC_APP_PATH_STATUS_NONE
        && status < XQC_APP_PATH_STATUS_MAX)
    {
        xqc_app_path_status_t last_status = path->app_path_status;
        xqc_connection_t *conn = path->parent_conn;

        path->app_path_status = status;

        if (is_tx) {
            xqc_int_t ret = XQC_ERROR;

            ret = xqc_write_path_status_frame_to_packet(conn, path);

            if (ret != XQC_OK) {
                path->app_path_status = last_status;
                xqc_log(conn->log, XQC_LOG_ERROR, "|error|%d|", ret);
                return ret;
            }
        }

        xqc_log(conn->log, XQC_LOG_DEBUG, "|path:%ui|app_path_status:%d->%d|", path->path_id, last_status, status);
        path->app_path_status_changed_count++;
        path->last_app_path_status_changed_time = xqc_monotonic_timestamp();

        if (status == XQC_APP_PATH_STATUS_FROZEN) {
            xqc_path_move_unack_packets_from_conn(path, conn);
            for (xqc_send_type_t type = 0; type < XQC_SEND_TYPE_N; type++) {
                xqc_path_send_buffer_clear(conn, path, NULL, type);
            }
        }        
    }
    
    return XQC_OK;
}


/*
 * Apply the status that the application marks on an active path, then
 * process the connection: the status frame, and the packets that a frozen
 * path hands over for retransmission, leave now. Otherwise they wait for
 * the next packet or timer, and an idle connection may have neither.
 * Marked from an engine callback, once the packets of the connection's
 * pass are scheduled, they need another pass: XQC_CONN_FLAG_NEED_RUN asks
 * for it. A status the path has already sends nothing and asks for none.
 */
static xqc_int_t
xqc_conn_apply_marked_path_status(xqc_engine_t *engine, xqc_connection_t *conn,
                                  xqc_path_ctx_t *path)
{
    xqc_int_t ret;

    if (path->app_path_status == path->next_app_path_state) {
        return XQC_OK;
    }

    ret = xqc_set_application_path_status(path, path->next_app_path_state,
                                          XQC_TRUE);
    if (ret != XQC_OK) {
        return ret;
    }

    conn->conn_flag |= XQC_CONN_FLAG_NEED_RUN;
    xqc_engine_remove_wakeup_queue(engine, conn);
    xqc_engine_add_active_queue(engine, conn);

    xqc_engine_conn_logic(engine, conn);
    return XQC_OK;
}

xqc_int_t
xqc_conn_mark_path_standby(xqc_engine_t *engine, const xqc_cid_t *cid, uint64_t path_id)
{
    xqc_path_ctx_t *path = NULL;
    xqc_connection_t *conn = NULL;

    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    if (!conn) {
        xqc_log(engine->log, XQC_LOG_ERROR, "|can not find connection|");
        return -XQC_ECONN_NFOUND;
    }
    if (conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return -XQC_CLOSING;
    }

    /* check mp-support */
    if (!conn->enable_multipath) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|Multipath is not supported in connection|%p|", conn);
        return -XQC_EMP_NOT_SUPPORT_MP;
    }

    /* find path */
    path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|path is not found by path_id in connection|%p|%ui|", 
                conn, path_id);
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    path->next_app_path_state = XQC_APP_PATH_STATUS_STANDBY;

    if (path->path_state < XQC_PATH_STATE_ACTIVE) {
        path->path_flag |= XQC_PATH_FLAG_SEND_STATUS;
        return XQC_OK;
    }

    return xqc_conn_apply_marked_path_status(engine, conn, path);
}

xqc_int_t 
xqc_conn_mark_path_frozen(xqc_engine_t *engine, const xqc_cid_t *cid, uint64_t path_id)
{
    xqc_connection_t *conn = NULL;
    xqc_path_ctx_t *path = NULL;

    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    if (!conn) {
        xqc_log(engine->log, XQC_LOG_ERROR, "|can not find connection|");
        return -XQC_ECONN_NFOUND;
    }
    if (conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return -XQC_CLOSING;
    }

    /* check mp-support */
    if (!conn->enable_multipath) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|Multipath is not supported in connection|%p|", conn);
        return -XQC_EMP_NOT_SUPPORT_MP;
    }

    /* find path */
    path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|path is not found by path_id in connection|%p|%ui|", 
                conn, path_id);
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    /* do not freeze the only active path */
    if (path->path_state == XQC_PATH_STATE_ACTIVE 
        && conn->active_path_count == 1)
    {
        xqc_log(conn->log, XQC_LOG_WARN, 
                "|can not freeze the only active path|path:%ui", path_id);
        return -XQC_EMP_NO_ACTIVE_PATH;
    }

    path->next_app_path_state = XQC_APP_PATH_STATUS_FROZEN;

    if (path->path_state < XQC_PATH_STATE_ACTIVE) {
        path->path_flag |= XQC_PATH_FLAG_SEND_STATUS;
        return XQC_OK;
    }

    return xqc_conn_apply_marked_path_status(engine, conn, path);
}


xqc_int_t
xqc_conn_mark_path_available(xqc_engine_t *engine, const xqc_cid_t *cid, uint64_t path_id)
{
    xqc_connection_t *conn = NULL;
    xqc_path_ctx_t *path = NULL;

    conn = xqc_engine_conns_hash_find(engine, cid, 's');
    if (!conn) {
        xqc_log(engine->log, XQC_LOG_ERROR, "|can not find connection|");
        return -XQC_ECONN_NFOUND;
    }
    if (conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return -XQC_CLOSING;
    }

    /* check mp-support */
    if (!conn->enable_multipath) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|Multipath is not supported in connection|%p|", conn);
        return -XQC_EMP_NOT_SUPPORT_MP;
    }

    /* find path */
    path = xqc_conn_find_path_by_path_id(conn, path_id);
    if (path == NULL) {
        xqc_log(engine->log, XQC_LOG_WARN,
                "|path is not found by path_id in connection|%p|%ui|", 
                conn, path_id);
        return -XQC_EMP_PATH_NOT_FOUND;
    }

    path->next_app_path_state = XQC_APP_PATH_STATUS_AVAILABLE;

    if (path->path_state < XQC_PATH_STATE_ACTIVE) {
        path->path_flag |= XQC_PATH_FLAG_SEND_STATUS;
        return XQC_OK;
    }

    return xqc_conn_apply_marked_path_status(engine, conn, path);
}


xqc_int_t
xqc_path_standby_probe(xqc_path_ctx_t *path)
{
    xqc_connection_t *conn = path->parent_conn;

    xqc_int_t ret = xqc_path_send_ping_to_probe(path, XQC_PNS_APP_DATA, 
                                                XQC_PATH_SPECIFIED_BY_PQP);
    if (ret != XQC_OK) {
        return ret;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|PING|path:%ui|", path->path_id);
    path->standby_probe_count++;
    return XQC_OK;
}

xqc_path_perf_class_t 
xqc_path_get_perf_class(xqc_path_ctx_t *path)
{
    xqc_usec_t min_srtt;

    /*
     * the lowest srtt walks the path list: not for a closing or closed path,
     * whose class is the lowest anyway
     */
    if (path->path_state >= XQC_PATH_STATE_CLOSING) {
        return XQC_PATH_CLASS_STANDBY_LOW;
    }

    min_srtt = xqc_conn_get_min_srtt(path->parent_conn, 0);
    return xqc_path_get_perf_class_with_min_srtt(path, min_srtt);
}

xqc_path_perf_class_t
xqc_path_get_perf_class_with_min_srtt(xqc_path_ctx_t *path, xqc_usec_t min_srtt)
{
    /*
     * A closing or closed path stays in conn_paths_list until the connection
     * is destroyed, and the schedulers classify every entry for every packet.
     * Its class is the lowest; skip the work below.
     */
    if (path->path_state >= XQC_PATH_STATE_CLOSING) {
        return XQC_PATH_CLASS_STANDBY_LOW;
    }

    xqc_connection_t *conn = path->parent_conn;
    xqc_scheduler_params_t *param = &conn->conn_settings.scheduler_params;
    xqc_usec_t path_srtt = xqc_send_ctl_get_srtt(path->path_send_ctl);
    uint64_t path_bw = xqc_send_ctl_get_est_bw(path->path_send_ctl);
    double loss_rate = xqc_path_recent_loss_rate(path);

    xqc_log(conn->log, XQC_LOG_DEBUG, "|conn:%p|path_id:%ui|"
            "path_srtt:%ui|min_srtt:%ui|path_bw:%ui|loss_rate:%.2f|"
            "path_pto:%ud|", 
            conn, path->path_id, path_srtt, min_srtt, path_bw, loss_rate,
            path->path_send_ctl->ctl_pto_count);

    // low 
    if (path_srtt > param->rtt_us_thr_high
        || path->path_send_ctl->ctl_pto_count >= param->pto_cnt_thr
        || loss_rate > param->loss_percent_thr_high) 
    {
        if (path->app_path_status == XQC_APP_PATH_STATUS_AVAILABLE) {
            return XQC_PATH_CLASS_AVAILABLE_LOW;

        } else {
            return XQC_PATH_CLASS_STANDBY_LOW;
        }
    }

    // mid 
    if ((path_srtt <= param->rtt_us_thr_high && (path_srtt > xqc_min(param->rtt_us_thr_low, 3 * min_srtt)))
        || path_bw < param->bw_Bps_thr
        || (loss_rate <= param->loss_percent_thr_high && loss_rate > param->loss_percent_thr_low))
    {
        if (path->app_path_status == XQC_APP_PATH_STATUS_AVAILABLE) {
            return XQC_PATH_CLASS_AVAILABLE_MID;

        } else {
            return XQC_PATH_CLASS_STANDBY_MID;
        }
    }

    // high
    if (path->app_path_status == XQC_APP_PATH_STATUS_AVAILABLE) {
        return XQC_PATH_CLASS_AVAILABLE_HIGH;
    }

    return XQC_PATH_CLASS_STANDBY_HIGH;
}

double
xqc_conn_recent_loss_rate(xqc_connection_t *conn)
{
    double loss_rate0 = 0, loss_rate1 = 0;
    unsigned lost_cnt0, lost_cnt1, send_cnt0, send_cnt1;
    xqc_path_ctx_t *path;
    xqc_list_head_t *pos, *next;

    lost_cnt0 = lost_cnt1 = send_cnt0 = send_cnt1 = 0;

    xqc_list_for_each_safe(pos, next, &conn->conn_paths_list) {
        path = xqc_list_entry(pos, xqc_path_ctx_t, path_list);
        lost_cnt0 += path->path_send_ctl->ctl_recent_lost_count[0];
        send_cnt0 += path->path_send_ctl->ctl_recent_send_count[0];
        lost_cnt1 += path->path_send_ctl->ctl_recent_lost_count[1];
        send_cnt1 += path->path_send_ctl->ctl_recent_send_count[1];
    }

    if (send_cnt0) {
        loss_rate0 = 100.0 * lost_cnt0 / send_cnt0;
    }

    if (send_cnt1) {
        loss_rate1 = 100.0 * lost_cnt1 / send_cnt1;
    }

    return xqc_max(loss_rate0, loss_rate1);
}

double 
xqc_path_recent_loss_rate(xqc_path_ctx_t *path)
{
    double loss_rate0 = 0, loss_rate1 = 0;
    
    if (path->path_send_ctl->ctl_recent_send_count[0]) {
        loss_rate0 = 100.0 * path->path_send_ctl->ctl_recent_lost_count[0] / path->path_send_ctl->ctl_recent_send_count[0];
    }

    if (path->path_send_ctl->ctl_recent_send_count[1]) {
        loss_rate1 = 100.0 * path->path_send_ctl->ctl_recent_lost_count[1] / path->path_send_ctl->ctl_recent_send_count[1];
    }

    return xqc_max(loss_rate0, loss_rate1);
}
