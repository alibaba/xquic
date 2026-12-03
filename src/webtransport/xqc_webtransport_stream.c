/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */
#include <limits.h>
#include "src/webtransport/xqc_webtransport_stream.h"
#include "src/webtransport/xqc_webtransport_session.h"
#include "src/webtransport/xqc_webtransport_conn.h"
#include "src/webtransport/xqc_webtransport_dgram.h"
#include "src/common/xqc_malloc.h"
#include "src/common/utils/vint/xqc_variable_len_int.h"
#include "src/webtransport/xqc_webtransport_h3_stream.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_send_queue.h"

/* draft-ietf-webtrans-http3-16 Section 4.4. */
#define XQC_WT_APP_ERROR_FIRST UINT64_C(0x52e4a40fa8db)
#define XQC_WT_APP_ERROR_LAST \
    (XQC_WT_APP_ERROR_FIRST + UINT32_MAX + UINT32_MAX / 0x1e)
#define XQC_WT_SESSION_GONE UINT64_C(0x170d7b68)
#define XQC_WT_BUFFERED_STREAM_REJECTED UINT64_C(0x3994bd84)
#define XQC_WT_PENDING_STREAM_MAX 64

static ssize_t xqc_wt_raw_send(xqc_h3_stream_t *stream,
    const unsigned char *data, size_t len, uint8_t fin);
static xqc_int_t xqc_wt_raw_reset(xqc_h3_stream_t *stream, uint64_t error);
static xqc_int_t xqc_wt_raw_stop(xqc_h3_stream_t *stream, uint64_t error);
static xqc_int_t xqc_wt_raw_pause(xqc_h3_stream_t *stream,
    xqc_bool_t paused);
static void xqc_wt_stream_release(xqc_wt_stream_base_t *stream);
static void xqc_wt_stream_close_held(xqc_wt_stream_base_t *stream);
static void xqc_wt_stream_terminate(xqc_wt_stream_base_t *stream);
static void xqc_wt_stream_abort(xqc_wt_stream_base_t *stream, uint64_t error);
static void xqc_wt_stream_buffer(xqc_wt_conn_t *conn,
    xqc_wt_stream_base_t *stream);
static xqc_int_t xqc_wt_stream_send_data(xqc_wt_stream_base_t *stream,
    const void *data, uint32_t len, int fin);
static xqc_int_t xqc_wt_stream_do_send(xqc_wt_stream_base_t *stream,
    const void *data, uint32_t len, int fin);
static xqc_int_t xqc_wt_stream_cancel(xqc_wt_stream_base_t *stream,
    uint32_t error, xqc_bool_t stop);
static xqc_int_t xqc_wt_stream_pause(xqc_wt_stream_base_t *stream,
    xqc_bool_t paused);
static xqc_wt_stream_base_t *xqc_wt_stream_allocate(
    xqc_h3_stream_t *h3_stream, xqc_bool_t bidi, xqc_bool_t outgoing);
static xqc_int_t xqc_wt_stream_attach(xqc_wt_stream_base_t *stream,
    xqc_wt_session_t *session, void *user_data);
static void *xqc_wt_session_open_stream(xqc_wt_session_t *session,
    void *user_data, int *err, xqc_bool_t bidi);

static const xqc_wt_stream_io_ops_t xqc_wt_h3_stream_io = {
    xqc_wt_raw_send,
    xqc_wt_raw_reset,
    xqc_wt_raw_stop,
    xqc_wt_raw_pause,
    xqc_wt_h3_stream_detach,
};

static ssize_t
xqc_wt_raw_send(xqc_h3_stream_t *stream, const unsigned char *data,
    size_t len, uint8_t fin)
{
    ssize_t ret = xqc_stream_send(stream->stream, (unsigned char *)data,
                                  len, fin);
    xqc_wt_h3_stream_notify_stop(stream);
    return ret;
}

static xqc_int_t
xqc_wt_raw_reset(xqc_h3_stream_t *h3_stream, uint64_t error)
{
    xqc_stream_t *stream = h3_stream->stream;
    if (stream->stream_conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return XQC_OK;
    }
    xqc_wt_stream_base_t *wt = xqc_wt_h3_stream_get(h3_stream);
    if (wt && wt->session && wt->session->wt_conn->negotiated_version
                                == XQC_WEBTRANSPORT_DRAFT_VERSION_16
        && wt->prefix_sent < wt->prefix_len)
    {
        return xqc_wt_h3_stream_reset(
            h3_stream, error,
            wt->prefix + wt->prefix_sent, wt->prefix_len - wt->prefix_sent);
    }
    return xqc_stream_reset(stream, error);
}

static xqc_int_t
xqc_wt_raw_stop(xqc_h3_stream_t *h3_stream, uint64_t error)
{
    xqc_stream_t *stream = h3_stream->stream;
    xqc_connection_t *conn = stream->stream_conn;
    if (conn->conn_state >= XQC_CONN_STATE_CLOSING) {
        return XQC_OK;
    }
    if (stream->stream_flag & XQC_STREAM_FLAG_STOP_SENDING_SENT) {
        return XQC_OK;
    }
    if (stream->stream_state_recv >= XQC_RECV_STREAM_ST_DATA_RECVD) {
        return XQC_OK;
    }
    xqc_int_t ret = xqc_write_stop_sending_to_packet(conn, stream, error);
    if (ret == XQC_OK) {
        stream->stream_flag |= XQC_STREAM_FLAG_STOP_SENDING_SENT;
        xqc_engine_remove_wakeup_queue(conn->engine, conn);
        xqc_engine_add_active_queue(conn->engine, conn);
    }
    return ret;
}

static xqc_int_t
xqc_wt_raw_pause(xqc_h3_stream_t *stream, xqc_bool_t paused)
{
    xqc_wt_h3_stream_set_read_paused(stream, paused);
    return XQC_OK;
}

static xqc_wt_stream_base_t *
xqc_wt_stream_allocate(xqc_h3_stream_t *h3_stream, xqc_bool_t bidi,
    xqc_bool_t outgoing)
{
    xqc_wt_stream_base_t *stream = xqc_calloc(
        1, bidi ? sizeof(xqc_wt_bidistream_t) : sizeof(xqc_wt_unistream_t));
    if (stream == NULL) {
        return NULL;
    }
    xqc_init_list_head(&stream->list);
    stream->h3_stream = h3_stream;
    stream->io = &xqc_wt_h3_stream_io;
    stream->id = h3_stream->stream_id;
    stream->bidi = bidi;
    stream->outgoing = outgoing;
    stream->can_send = bidi || outgoing;
    stream->can_recv = bidi || !outgoing;
    if (xqc_wt_h3_stream_set(h3_stream, stream) != XQC_OK) {
        xqc_free(stream);
        return NULL;
    }
    return stream;
}

static xqc_int_t
xqc_wt_stream_attach(xqc_wt_stream_base_t *stream,
    xqc_wt_session_t *session, void *user_data)
{
    if (session->flow_control) {
        unsigned bidi = stream->bidi;
        uint64_t *count = stream->outgoing
            ? &session->sent_streams[bidi] : &session->recv_streams[bidi];
        uint64_t limit = stream->outgoing
            ? session->send_stream_limit[bidi]
            : session->recv_stream_limit[bidi];
        /* draft-ietf-webtrans-http3-16 §5.3: closed streams still count. */
        if (*count >= limit) {
            return -XQC_ESTREAM_BLOCKED;
        }
        (*count)++;
    }
    if (stream->listed) {
        xqc_list_del_init(&stream->list);
    }
    stream->session = session;
    stream->session_id = session->session_id;
    stream->session_id_complete = XQC_TRUE;
    stream->user_data = user_data ? user_data
        : xqc_wt_session_get_binding_user_data(session);
    xqc_list_add_tail(&stream->list, &session->stream_list);
    stream->listed = XQC_TRUE;
    if (!stream->outgoing && stream->can_send && stream->h3_stream->stream
        && session->wt_conn->negotiated_version
            == XQC_WEBTRANSPORT_DRAFT_VERSION_16)
    {
        /* The reverse direction of a peer-created bidi stream has no header. */
        xqc_stream_set_reliable_size(stream->h3_stream->stream, 0);
    }
    return XQC_OK;
}

xqc_wt_stream_base_t *
xqc_wt_stream_bind(xqc_wt_session_t *session, xqc_h3_stream_t *h3_stream,
    xqc_bool_t bidi, xqc_bool_t outgoing, void *user_data)
{
    if (session == NULL || h3_stream == NULL
        || !xqc_wt_session_is_writable(session)
        || xqc_wt_h3_stream_get(h3_stream) != NULL)
    {
        return NULL;
    }
    xqc_wt_stream_base_t *stream =
        xqc_wt_stream_allocate(h3_stream, bidi, outgoing);
    if (stream == NULL) {
        return NULL;
    }
    if (xqc_wt_stream_attach(stream, session, user_data) != XQC_OK) {
        xqc_wt_h3_stream_detach(h3_stream);
        xqc_free(stream);
        return NULL;
    }
    if (outgoing) {
        /* draft-ietf-webtrans-http3-16 Sections 4.2 and 4.3. */
        unsigned char *end = xqc_put_varint(
            stream->prefix, bidi ? XQC_WT_STREAM_TYPE_BIDIRECTIONAL
                 : XQC_WT_STREAM_TYPE_UNIDIRECTIONAL);
        end = xqc_put_varint(end, session->session_id);
        stream->prefix_len = end - stream->prefix;
        if (h3_stream->stream && session->wt_conn->negotiated_version
                                    == XQC_WEBTRANSPORT_DRAFT_VERSION_16)
        {
            /* draft-ietf-webtrans-http3-16 §4.4: preserve the full header. */
            if (xqc_stream_set_reliable_size(h3_stream->stream,
                                             stream->prefix_len) != XQC_OK)
            {
                xqc_list_del_init(&stream->list);
                xqc_wt_h3_stream_detach(h3_stream);
                xqc_free(stream);
                return NULL;
            }
        }
    }
    return stream;
}

static void
xqc_wt_stream_release(xqc_wt_stream_base_t *stream)
{
    if (--stream->callback_depth == 0 && stream->closed) {
        xqc_free(stream);
    }
}

xqc_int_t
xqc_wt_stream_notify_create(xqc_wt_stream_base_t *stream)
{
    const xqc_webtransport_stream_callbacks_t *cbs =
        xqc_wt_session_get_stream_callbacks(stream->session);
    xqc_int_t ret = XQC_OK;
    stream->callback_depth++;
    if (stream->bidi && cbs->wt_bidistream_create_notify) {
        ret = cbs->wt_bidistream_create_notify(
            (xqc_wt_bidistream_t *)stream, stream->session, stream->user_data);
    } else if (!stream->bidi && cbs->wt_unistream_create_notify) {
        ret = cbs->wt_unistream_create_notify(
            (xqc_wt_unistream_t *)stream, stream->session, stream->user_data);
    }
    if (stream->closed && ret == XQC_OK) {
        ret = -XQC_ESTATE;
    }
    xqc_wt_stream_release(stream);
    return ret;
}

ssize_t
xqc_wt_stream_notify_read(xqc_wt_stream_base_t *stream,
    const unsigned char *data, size_t len, uint8_t fin)
{
    if (stream->closed || !stream->can_recv
        || (stream->recv_reset && !stream->recv_stopped))
    {
        return -XQC_ESTATE;
    }
    if (stream->session->closed) {
        stream->recv_fin |= fin;
        return (ssize_t)len;
    }
    if (stream->read_paused && !stream->recv_stopped) {
        return -XQC_EAGAIN;
    }
    if (len == 0 && (!fin || stream->recv_fin)) {
        return 0;
    }
    xqc_wt_session_t *session = stream->session;
    if (session->flow_control
        && len > session->recv_data_limit - session->recv_data)
    {
        /* draft-ietf-webtrans-http3-16 §5.6.4: fail this session only. */
        xqc_wt_session_fail_flow_control(session);
        return (ssize_t)len;
    }
    /*
     * RFC 9000 §3.5 allows in-flight STREAM data after STOP_SENDING.
     * Draft-16 §5.4 still counts it towards the session's receive limit.
     */
    const xqc_webtransport_stream_callbacks_t *cbs = stream->recv_stopped
        ? NULL : xqc_wt_session_get_stream_callbacks(session);
    xqc_bool_t previous_fin = stream->recv_fin;
    stream->recv_fin = fin || previous_fin;
    stream->callback_depth++;
    xqc_int_t ret = XQC_OK;
    if (cbs && stream->bidi && cbs->wt_bidistream_read_notify) {
        ret = cbs->wt_bidistream_read_notify(
            (xqc_wt_bidistream_t *)stream,
            stream->session, (void *)data, len, stream->user_data);
    } else if (cbs && !stream->bidi && cbs->wt_unistream_read_notify) {
        ret = cbs->wt_unistream_read_notify(
            (xqc_wt_unistream_t *)stream,
            stream->session, (void *)data, len, stream->user_data);
    }
    if (ret == -XQC_EAGAIN && !stream->closed) {
        stream->recv_fin = previous_fin;
        stream->read_paused = XQC_TRUE;
    }
    if (ret >= 0 && session->flow_control) {
        session->recv_data += len;
        stream->recv_accounted += len;
        if (session->request && !session->closed) {
            xqc_wt_session_flush(session);
        }
    }
    xqc_wt_stream_release(stream);
    return ret < 0 ? ret : (ssize_t)len;
}

static xqc_int_t
xqc_wt_stream_send_data(xqc_wt_stream_base_t *stream, const void *data,
    uint32_t len, int fin)
{
    if (stream == NULL) {
        return -XQC_EPARAM;
    }
    /* A deferred STOP_SENDING may notify the application during send. */
    stream->callback_depth++;
    xqc_int_t ret = xqc_wt_stream_do_send(stream, data, len, fin);
    xqc_wt_stream_release(stream);
    return ret;
}

static xqc_int_t
xqc_wt_stream_do_send(xqc_wt_stream_base_t *stream, const void *data,
    uint32_t len, int fin)
{
    if (stream == NULL || (data == NULL && len != 0)
        || len > INT32_MAX || (fin != 0 && fin != 1))
    {
        return -XQC_EPARAM;
    }
    if (stream->closed || !stream->can_send || stream->send_fin
        || stream->send_reset || !xqc_wt_session_is_writable(stream->session))
    {
        return -XQC_ESTATE;
    }
    if (stream->prefix_sent < stream->prefix_len) {
        ssize_t ret = stream->io->send(
            stream->h3_stream, stream->prefix + stream->prefix_sent,
            stream->prefix_len - stream->prefix_sent, 0);
        if (ret < 0) {
            return (xqc_int_t)ret;
        }
        stream->prefix_sent += ret;
        if (stream->prefix_sent < stream->prefix_len) {
            return -XQC_EAGAIN;
        }
    }
    if (stream->closed || stream->send_reset) {
        return -XQC_ESTATE;
    }
    if (len == 0 && !fin) {
        return 0;
    }
    /* draft-ietf-webtrans-http3-16 §5.4 excludes the WT stream prefix. */
    uint32_t allowed = len;
    xqc_wt_session_t *session = stream->session;
    if (session->flow_control) {
        uint64_t remaining = session->send_data_limit - session->sent_data;
        if (len && !remaining) {
            return -XQC_EAGAIN;
        }
        allowed = xqc_min((uint64_t)len, remaining);
    }
    ssize_t ret = stream->io->send(stream->h3_stream, data, allowed,
                                   fin && allowed == len);
    if (ret > 0 && session->flow_control) {
        session->sent_data += ret;
    }
    if (ret == len && fin) {
        stream->send_fin = XQC_TRUE;
    }
    return (xqc_int_t)ret;
}

static xqc_int_t
xqc_wt_stream_cancel(xqc_wt_stream_base_t *stream, uint32_t error,
    xqc_bool_t stop)
{
    if (stream == NULL) {
        return -XQC_EPARAM;
    }
    if (stream->closed || (stop ? !stream->can_recv : !stream->can_send)) {
        return -XQC_ESTATE;
    }
    if (stop ? stream->recv_reset : stream->send_reset) {
        return XQC_OK;
    }
    /* draft-ietf-webtrans-http3-16 §4.4 reserves every 31st code. */
    uint64_t wire_error = XQC_WT_APP_ERROR_FIRST + error + error / 0x1e;
    stream->callback_depth++;
    xqc_int_t ret = stop ? stream->io->stop(stream->h3_stream, wire_error)
                        : stream->io->reset(stream->h3_stream, wire_error);
    if (ret == XQC_OK && !stream->closed) {
        if (stop) {
            stream->recv_reset = XQC_TRUE;
            stream->recv_stopped = XQC_TRUE;
        } else {
            stream->send_reset = XQC_TRUE;
        }
    }
    xqc_wt_stream_release(stream);
    return ret;
}

static xqc_int_t
xqc_wt_stream_pause(xqc_wt_stream_base_t *stream, xqc_bool_t paused)
{
    if (stream == NULL || paused > XQC_TRUE) {
        return -XQC_EPARAM;
    }
    if (stream->closed || !stream->can_recv || stream->recv_reset) {
        return -XQC_ESTATE;
    }
    stream->read_paused = paused;
    return stream->io->pause(stream->h3_stream, paused);
}

void
xqc_wt_stream_notify_closing(xqc_wt_stream_base_t *stream,
    xqc_bool_t stop_sending, uint64_t wire_error)
{
    if (stream == NULL || stream->closed || stream->session == NULL) {
        return;
    }
    if (!stop_sending && stream->can_recv
        && stream->session->flow_control && stream->h3_stream
        && stream->h3_stream->stream
        && stream->h3_stream->stream->stream_data_in.stream_determined)
    {
        xqc_stream_t *raw = stream->h3_stream->stream;
        /* RFC 9000 Section 16 permits non-minimal varint encodings. */
        uint64_t header = stream->outgoing ? 0
            : stream->type_prefix_len + stream->session_prefix_len;
        uint64_t final = raw->stream_data_in.stream_length;
        uint64_t body = final > header ? final - header : 0;
        if (body > stream->recv_accounted) {
            uint64_t delta = body - stream->recv_accounted;
            if (delta > stream->session->recv_data_limit
                - stream->session->recv_data)
            {
                /* draft-ietf-webtrans-http3-16 §5.4 includes reset size. */
                xqc_wt_session_fail_flow_control(stream->session);
                return;
            }
            stream->session->recv_data += delta;
            stream->recv_accounted = body;
        }
    }
    stream->stop_sending = stop_sending;
    stream->recv_session_gone |= wire_error == XQC_WT_SESSION_GONE;
    /* draft-ietf-webtrans-http3-16 §4.4 skips every 31st wire code. */
    stream->recv_error_valid = wire_error >= XQC_WT_APP_ERROR_FIRST
        && wire_error <= XQC_WT_APP_ERROR_LAST
        && (wire_error - XQC_WT_APP_ERROR_FIRST) % 0x1f != 0x1e;
    if (stream->recv_error_valid) {
        uint64_t offset = wire_error - XQC_WT_APP_ERROR_FIRST;
        stream->recv_error_code = (uint32_t)(offset - offset / 0x1f);
    }
    if (stop_sending) {
        stream->send_reset = XQC_TRUE;
    } else {
        stream->recv_reset = XQC_TRUE;
        stream->recv_stopped = XQC_FALSE;
    }
    const xqc_webtransport_stream_callbacks_t *cbs =
        xqc_wt_session_get_stream_callbacks(stream->session);
    stream->callback_depth++;
    if (stream->bidi && cbs->wt_bidistream_closing_notify) {
        cbs->wt_bidistream_closing_notify((xqc_wt_bidistream_t *)stream,
                                          stream->session, stream->user_data);
    } else if (!stream->bidi && cbs->wt_unistream_closing_notify) {
        cbs->wt_unistream_closing_notify((xqc_wt_unistream_t *)stream,
                                         stream->session, stream->user_data);
    }
    /* Draft-16 Sections 5.4, 5.6: discarded final bytes release credit. */
    if (!stop_sending && !stream->closed && stream->session->flow_control
        && stream->session->request && !stream->session->closed)
    {
        xqc_wt_session_flush(stream->session);
    }
    xqc_wt_stream_release(stream);
}

/*
 * Close the stream and notify the application. The caller holds a callback
 * reference, so the stream outlives the callback until the caller releases
 * that reference.
 */
static void
xqc_wt_stream_close_held(xqc_wt_stream_base_t *stream)
{
    if (stream->closed) {
        return;
    }
    stream->closed = XQC_TRUE;
    if (stream->listed) {
        xqc_list_del_init(&stream->list);
        stream->listed = XQC_FALSE;
    }
    stream->io->detach(stream->h3_stream);
    if (stream->session != NULL) {
        if (!stream->outgoing) {
            xqc_wt_session_stream_closed(stream->session, stream->bidi);
        }
        const xqc_webtransport_stream_callbacks_t *cbs =
            xqc_wt_session_get_stream_callbacks(stream->session);
        if (stream->bidi && cbs->wt_bidistream_close_notify) {
            cbs->wt_bidistream_close_notify((xqc_wt_bidistream_t *)stream,
                                            stream->session, stream->user_data);
        } else if (!stream->bidi && cbs->wt_unistream_close_notify) {
            cbs->wt_unistream_close_notify((xqc_wt_unistream_t *)stream,
                                           stream->session, stream->user_data);
        }
    }
}

void
xqc_wt_stream_notify_close(xqc_wt_stream_base_t *stream)
{
    if (stream == NULL || stream->closed) {
        return;
    }
    stream->callback_depth++;
    xqc_wt_stream_close_held(stream);
    xqc_wt_stream_release(stream);
}

static void
xqc_wt_stream_terminate(xqc_wt_stream_base_t *stream)
{
    xqc_wt_stream_abort(stream, XQC_WT_SESSION_GONE);
}

static void
xqc_wt_stream_abort(xqc_wt_stream_base_t *stream, uint64_t error)
{
    stream->callback_depth++;
    if (stream->can_send && !stream->send_fin && !stream->send_reset) {
        stream->io->reset(stream->h3_stream, error);
    }
    if (!stream->closed && stream->can_recv
        && !stream->recv_fin && !stream->recv_reset)
    {
        stream->io->stop(stream->h3_stream, error);
    }
    xqc_wt_stream_close_held(stream);
    xqc_wt_stream_release(stream);
}

static void
xqc_wt_stream_buffer(xqc_wt_conn_t *conn, xqc_wt_stream_base_t *stream)
{
    if (stream->listed) {
        return;
    }
    size_t pending = 0;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &conn->pending_streams) {
        pending++;
    }
    if (pending >= XQC_WT_PENDING_STREAM_MAX) {
        /*
         * Draft-16 §4.6 / draft-07 §4.5 permit choosing the discarded stream.
         * Retire the oldest waiter so unknown sessions cannot pin all slots.
         */
        xqc_wt_stream_base_t *oldest = xqc_list_entry(
            conn->pending_streams.next, xqc_wt_stream_base_t, list);
        xqc_wt_stream_abort(oldest, XQC_WT_BUFFERED_STREAM_REJECTED);
    }
    xqc_list_add_tail(&stream->list, &conn->pending_streams);
    stream->listed = XQC_TRUE;
}

void
xqc_wt_session_close_streams(xqc_wt_session_t *session)
{
    if (session->binding && !session->binding_closed) {
        session->binding_closed = XQC_TRUE;
        if (session->binding->closed) {
            session->binding->closed(session, session->binding_data);
        }
    }
    xqc_wt_dgram_purge(session);
    while (!xqc_list_empty(&session->stream_list)) {
        xqc_wt_stream_base_t *stream = xqc_list_entry(
            session->stream_list.next, xqc_wt_stream_base_t, list);
        xqc_wt_stream_terminate(stream);
    }
    xqc_list_head_t *pos, *next;
    xqc_list_for_each_safe(pos, next, &session->wt_conn->pending_streams) {
        xqc_wt_stream_base_t *stream =
            xqc_list_entry(pos, xqc_wt_stream_base_t, list);
        if (stream->session_id_complete
            && stream->session_id == session->session_id)
        {
            /* draft-ietf-webtrans-http3-16 §6: abort associated streams. */
            xqc_wt_stream_terminate(stream);
        }
    }
    session->binding = NULL;
    session->binding_data = NULL;
}

ssize_t
xqc_wt_stream_read(xqc_h3_stream_t *h3_stream, void *conn_ctx,
    const unsigned char *data, size_t len, uint8_t fin)
{
    xqc_wt_conn_t *conn = conn_ctx;
    xqc_wt_stream_base_t *stream = xqc_wt_h3_stream_get(h3_stream);
    size_t consumed = 0;
    if (stream == NULL) {
        xqc_bool_t bidi = !xqc_stream_is_uni(h3_stream->stream_id);
        stream = xqc_wt_stream_allocate(h3_stream, bidi, XQC_FALSE);
        if (stream == NULL) {
            return -XQC_EMALLOC;
        }
    }
    while (!stream->session_id_complete && consumed < len) {
        unsigned char byte = data[consumed++];
        if (stream->session_prefix_len == 0) {
            stream->session_prefix_need = (size_t)1 << (byte >> 6);
        }
        stream->session_prefix[stream->session_prefix_len++] = byte;
        if (stream->session_prefix_len == stream->session_prefix_need) {
            xqc_vint_read(stream->session_prefix,
                          stream->session_prefix + stream->session_prefix_len,
                          &stream->session_id);
            stream->session_id_complete = XQC_TRUE;
            if ((stream->session_id & 3) != 0) {
                /* Draft-07 and draft-16 Section 4: client bidi Session ID. */
                if (conn->negotiated_version) {
                    XQC_H3_CONN_ERR(conn->h3_conn, H3_ID_ERROR,
                                    -XQC_H3_DECODE_ERROR);
                }
                xqc_wt_stream_terminate(stream);
                return (ssize_t)len;
            }
        }
    }
    if (!stream->session_id_complete) {
        if (fin) {
            xqc_wt_stream_terminate(stream);

        } else {
            xqc_wt_stream_buffer(conn, stream);
        }
        return (ssize_t)consumed;
    }
    if (stream->session == NULL) {
        xqc_wt_session_t *session =
            xqc_wt_conn_find_session(conn, stream->session_id);
        if (session != NULL && session->closed) {
            xqc_wt_stream_terminate(stream);
            return (ssize_t)len;
        }
        if (session == NULL || !xqc_wt_session_is_writable(session)) {
            xqc_wt_stream_buffer(conn, stream);
            stream->io->pause(h3_stream, XQC_TRUE);
            return consumed ? (ssize_t)consumed : -XQC_EAGAIN;
        }
        if (xqc_wt_stream_attach(stream, session, NULL) != XQC_OK) {
            xqc_wt_stream_terminate(stream);
            xqc_wt_session_fail_flow_control(session);
            return (ssize_t)len;
        }
        if (xqc_wt_stream_notify_create(stream) != XQC_OK) {
            if (xqc_wt_h3_stream_get(h3_stream) != NULL) {
                xqc_wt_stream_terminate(xqc_wt_h3_stream_get(h3_stream));
            }
            return (ssize_t)len;
        }
    }
    ssize_t ret = xqc_wt_stream_notify_read(
        stream, data + consumed, len - consumed, fin);
    if (ret < 0) {
        return consumed ? (ssize_t)consumed : ret;
    }
    return consumed + ret;
}

xqc_int_t
xqc_wt_stream_write(xqc_h3_stream_t *h3_stream, void *stream_ctx)
{
    xqc_wt_stream_base_t *stream = stream_ctx;
    if (stream == NULL || stream->closed || stream->session == NULL
        || stream->session->closed || stream->send_fin || stream->send_reset)
    {
        return XQC_OK;
    }
    const xqc_webtransport_stream_callbacks_t *cbs =
        xqc_wt_session_get_stream_callbacks(stream->session);
    xqc_int_t ret = XQC_OK;
    stream->callback_depth++;
    if (stream->prefix_sent < stream->prefix_len
        && stream->session->wt_conn->negotiated_version
            == XQC_WEBTRANSPORT_DRAFT_VERSION_16)
    {
        ret = xqc_wt_stream_send_data(stream, NULL, 0, 0);
        if (ret < 0 || stream->closed || stream->send_reset) {
            xqc_wt_stream_release(stream);
            return ret == -XQC_EAGAIN || ret == -XQC_ESTATE ? XQC_OK : ret;
        }
    }
    if (stream->bidi && cbs->wt_bidistream_write_notify) {
        ret = cbs->wt_bidistream_write_notify(
            (xqc_wt_bidistream_t *)stream, stream->session, stream->user_data);
    } else if (!stream->bidi && cbs->wt_unistream_write_notify) {
        ret = cbs->wt_unistream_write_notify(
            (xqc_wt_unistream_t *)stream, stream->session, stream->user_data);
    }
    xqc_wt_stream_release(stream);
    return ret;
}

void
xqc_wt_stream_bind_reset(xqc_stream_t *raw, uint64_t error)
{
    xqc_h3_stream_t *h3_stream = raw->user_data;
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(raw->stream_conn->proto_data);
    xqc_wt_stream_base_t *stream = xqc_wt_h3_stream_get(h3_stream);
    /* Draft-02 and draft-07 Section 4.3: a sole session can identify
     * a discarded prefix. */
    if (!conn
        || (conn->negotiated_version != XQC_WEBTRANSPORT_DRAFT_VERSION_7
            && conn->negotiated_version != XQC_WEBTRANSPORT_DRAFT_VERSION_2)
        || conn->ctx->settings.max_sessions_count != 1
        || (h3_stream && h3_stream->type != XQC_H3_STREAM_TYPE_UNKNOWN)
        || (stream && (stream->session || stream->session_id_complete))
        || error < XQC_WT_APP_ERROR_FIRST || error > XQC_WT_APP_ERROR_LAST
        || (error - XQC_WT_APP_ERROR_FIRST) % 0x1f == 0x1e)
    {
        return;
    }
    xqc_wt_session_t *session = NULL;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &conn->session_list) {
        xqc_wt_session_t *candidate = xqc_list_entry(pos,
            xqc_wt_session_t, conn_list);
        if (xqc_wt_session_is_writable(candidate)) {
            session = candidate;
            break;
        }
    }
    if (!session) {
        return;
    }
    if (!h3_stream) {
        h3_stream = xqc_h3_stream_create(conn->h3_conn, raw,
                                          XQC_H3_STREAM_TYPE_UNKNOWN, NULL);
        if (!h3_stream) {
            return;
        }
    }
    if (!stream) {
        stream = xqc_wt_stream_allocate(h3_stream,
            !xqc_stream_is_uni(h3_stream->stream_id), XQC_FALSE);
        if (!stream) {
            return;
        }
    }
    if (xqc_wt_stream_attach(stream, session, NULL) != XQC_OK
        || xqc_wt_stream_notify_create(stream) != XQC_OK)
    {
        stream = xqc_wt_h3_stream_get(h3_stream);
        if (stream) {
            xqc_wt_stream_terminate(stream);
        }
    }
}

void
xqc_wt_stream_closing(xqc_h3_stream_t *h3_stream, xqc_int_t error,
    void *stream_ctx)
{
    /* The transport callback narrows error; stream_err retains all 62 bits. */
    xqc_wt_stream_notify_closing(stream_ctx, XQC_FALSE,
                                 h3_stream->stream->stream_err);
}

void
xqc_wt_stream_close(xqc_h3_stream_t *h3_stream, void *stream_ctx)
{
    xqc_wt_stream_notify_close(stream_ctx);
}

void
xqc_wt_conn_resume_streams(xqc_wt_conn_t *conn)
{
    xqc_list_head_t *pos = conn->pending_streams.next;
    while (pos != &conn->pending_streams) {
        xqc_wt_stream_base_t *stream =
            xqc_list_entry(pos, xqc_wt_stream_base_t, list);
        pos = pos->next;
        if (!stream->session_id_complete) {
            continue;
        }
        xqc_wt_session_t *session =
            xqc_wt_conn_find_session(conn, stream->session_id);
        if (session != NULL && session->closed) {
            xqc_wt_stream_terminate(stream);
            pos = conn->pending_streams.next;
            continue;
        }
        if (session != NULL && xqc_wt_session_is_writable(session)) {
            xqc_h3_stream_t *h3_stream = stream->h3_stream;
            if (xqc_wt_stream_attach(stream, session, NULL) != XQC_OK) {
                xqc_wt_stream_terminate(stream);
                xqc_wt_session_fail_flow_control(session);
                pos = conn->pending_streams.next;
                continue;
            }
            if (xqc_wt_stream_notify_create(stream) == XQC_OK) {
                xqc_wt_h3_stream_set_read_paused(h3_stream, XQC_FALSE);
            } else if (xqc_wt_h3_stream_get(h3_stream) != NULL) {
                xqc_wt_stream_terminate(xqc_wt_h3_stream_get(h3_stream));
            }
            /* A create callback can close any session and its pending flows. */
            pos = conn->pending_streams.next;
        }
    }
}

void
xqc_wt_conn_close_pending_streams(xqc_wt_conn_t *conn)
{
    while (!xqc_list_empty(&conn->pending_streams)) {
        xqc_wt_stream_base_t *stream = xqc_list_entry(
            conn->pending_streams.next, xqc_wt_stream_base_t, list);
        xqc_wt_stream_terminate(stream);
    }
}

static void *
xqc_wt_session_open_stream(xqc_wt_session_t *session, void *user_data,
    int *err, xqc_bool_t bidi)
{
    if (err) {
        *err = -XQC_ESTATE;
    }
    if (!xqc_wt_session_is_writable(session)) {
        return NULL;
    }
    if (session->flow_control
        && session->sent_streams[bidi] >= session->send_stream_limit[bidi])
    {
        if (err) {
            *err = -XQC_ESTREAM_BLOCKED;
        }
        return NULL;
    }
    xqc_h3_stream_t *h3_stream = xqc_wt_h3_stream_create(
        xqc_wt_session_get_h3_conn(session), bidi);
    if (h3_stream == NULL) {
        if (err) {
            *err = -XQC_ESTREAM_BLOCKED;
        }
        return NULL;
    }
    xqc_wt_stream_base_t *stream =
        xqc_wt_stream_bind(session, h3_stream, bidi, XQC_TRUE, user_data);
    if (stream == NULL) {
        xqc_wt_h3_stream_detach(h3_stream);
        xqc_wt_raw_reset(h3_stream, XQC_WT_SESSION_GONE);
        if (err) {
            *err = -XQC_EMALLOC;
        }
        return NULL;
    }
    xqc_int_t ret = xqc_wt_stream_notify_create(stream);
    if (ret != XQC_OK) {
        if (xqc_wt_h3_stream_get(h3_stream) != NULL) {
            xqc_wt_stream_terminate(xqc_wt_h3_stream_get(h3_stream));
        }
        if (err) {
            *err = ret;
        }
        return NULL;
    }
    if (err) {
        *err = XQC_OK;
    }
    return stream;
}

xqc_wt_unistream_t *
xqc_wt_session_create_uni_stream(xqc_wt_session_t *session,
    void *user_data, int *err)
{
    return xqc_wt_session_open_stream(session, user_data, err, XQC_FALSE);
}

xqc_wt_bidistream_t *
xqc_wt_session_create_bidi_stream(xqc_wt_session_t *session,
    void *user_data, int *err)
{
    return xqc_wt_session_open_stream(session, user_data, err, XQC_TRUE);
}



xqc_int_t
xqc_wt_bidistream_send(xqc_wt_bidistream_t *stream, const void *data,
    uint32_t len, int fin)
{
    return xqc_wt_stream_send_data((xqc_wt_stream_base_t *)stream,
                                   data, len, fin);
}

xqc_int_t
xqc_wt_bidistream_reset(xqc_wt_bidistream_t *stream, uint32_t error)
{
    return xqc_wt_stream_cancel((xqc_wt_stream_base_t *)stream, error,
                                XQC_FALSE);
}

xqc_int_t
xqc_wt_bidistream_stop_sending(xqc_wt_bidistream_t *stream,
    uint32_t error)
{
    return xqc_wt_stream_cancel((xqc_wt_stream_base_t *)stream, error,
                                XQC_TRUE);
}

xqc_int_t
xqc_wt_bidistream_set_read_paused(xqc_wt_bidistream_t *stream,
    xqc_bool_t paused)
{
    return xqc_wt_stream_pause((xqc_wt_stream_base_t *)stream, paused);
}

xqc_bool_t
xqc_wt_bidistream_closing_is_stop_sending(xqc_wt_bidistream_t *stream)
{
    return stream ? stream->base.stop_sending : XQC_FALSE;
}

xqc_bool_t
xqc_wt_bidistream_get_recv_error_code(xqc_wt_bidistream_t *stream,
    uint32_t *error_code)
{
    if (!stream || !error_code || !stream->base.recv_error_valid) {
        return XQC_FALSE;
    }
    *error_code = stream->base.recv_error_code;
    return XQC_TRUE;
}

xqc_stream_id_t
xqc_wt_bidistream_id(xqc_wt_bidistream_t *stream)
{
    return stream ? stream->base.id : UINT64_MAX;
}

xqc_bool_t
xqc_wt_bidistream_get_recv_fin(xqc_wt_bidistream_t *stream)
{
    return stream ? stream->base.recv_fin : XQC_FALSE;
}

xqc_int_t
xqc_wt_unistream_send(xqc_wt_unistream_t *stream, const void *data,
    uint32_t len, int fin)
{
    return xqc_wt_stream_send_data((xqc_wt_stream_base_t *)stream,
                                   data, len, fin);
}

xqc_int_t
xqc_wt_unistream_reset(xqc_wt_unistream_t *stream, uint32_t error)
{
    return xqc_wt_stream_cancel((xqc_wt_stream_base_t *)stream, error,
                                XQC_FALSE);
}

xqc_int_t
xqc_wt_unistream_stop_sending(xqc_wt_unistream_t *stream,
    uint32_t error)
{
    return xqc_wt_stream_cancel((xqc_wt_stream_base_t *)stream, error,
                                XQC_TRUE);
}

xqc_int_t
xqc_wt_unistream_set_read_paused(xqc_wt_unistream_t *stream,
    xqc_bool_t paused)
{
    return xqc_wt_stream_pause((xqc_wt_stream_base_t *)stream, paused);
}

xqc_bool_t
xqc_wt_unistream_closing_is_stop_sending(xqc_wt_unistream_t *stream)
{
    return stream ? stream->base.stop_sending : XQC_FALSE;
}

xqc_bool_t
xqc_wt_unistream_get_recv_error_code(xqc_wt_unistream_t *stream,
    uint32_t *error_code)
{
    if (!stream || !error_code || !stream->base.recv_error_valid) {
        return XQC_FALSE;
    }
    *error_code = stream->base.recv_error_code;
    return XQC_TRUE;
}

xqc_stream_id_t
xqc_wt_unistream_id(xqc_wt_unistream_t *stream)
{
    return stream ? stream->base.id : UINT64_MAX;
}

xqc_bool_t
xqc_wt_unistream_get_recv_fin(xqc_wt_unistream_t *stream)
{
    return stream ? stream->base.recv_fin : XQC_FALSE;
}
