/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#include "include/moq/xqc_moqt.h"
#include "src/common/xqc_str.h"
#include "xqc_moqt_session.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_transport_params.h"
#include "src/tls/xqc_tls.h"

xqc_int_t
xqc_moqt_config_init(xqc_moqt_config_t *config, xqc_moqt_version_t version)
{
    if (config == NULL || version != XQC_MOQT_VERSION_DRAFT_22) {
        return -XQC_EPARAM;
    }

    xqc_memzero(config, sizeof(*config));
    config->version = version;
    config->max_streams = XQC_MOQT_DEFAULT_STREAMS;
    config->max_buffered_bytes = XQC_MOQT_DEFAULT_BUFFERED_BYTES;
    config->timeout = XQC_MOQT_DEFAULT_TIMEOUT;
    return XQC_OK;
}

const char *
xqc_moqt_config_alpn(const xqc_moqt_config_t *config)
{
    return config != NULL && config->version == XQC_MOQT_VERSION_DRAFT_22
        ? XQC_MOQT_ALPN_DRAFT_22 : NULL;
}

xqc_int_t
xqc_moqt_init_alpn(xqc_engine_t *engine, const xqc_moqt_config_t *config,
    const xqc_conn_callbacks_t *conn_cbs)
{
    const char                 *alpn = xqc_moqt_config_alpn(config);
    xqc_app_proto_callbacks_t   callbacks;

    if (engine == NULL || alpn == NULL || conn_cbs == NULL) {
        return -XQC_EPARAM;
    }

    xqc_memzero(&callbacks, sizeof(callbacks));
    callbacks.conn_cbs = *conn_cbs;
    callbacks.stream_cbs = xqc_moqt_stream_callbacks;
    callbacks.dgram_cbs = xqc_moqt_datagram_callbacks;
    return xqc_engine_register_alpn(engine, alpn, strlen(alpn),
                                    &callbacks, NULL);
}

const xqc_cid_t *
xqc_moqt_connect(xqc_engine_t *engine, const xqc_moqt_config_t *config,
    const xqc_conn_settings_t *settings, const unsigned char *token,
    unsigned token_len, const char *server_host,
    const xqc_conn_ssl_config_t *ssl_config, const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *user_data)
{
    const char  *alpn = xqc_moqt_config_alpn(config);

    /* Draft-22 section 6.2 requires Native QUIC DATAGRAM support. */
    if (engine == NULL
        || alpn == NULL
        || settings == NULL
        || settings->max_datagram_frame_size == 0
        || ssl_config == NULL)
    {
        return NULL;
    }

    if (config->startup_flags & ~XQC_MOQT_STARTUP_FLAGS_MASK) {
        return NULL;
    }

    xqc_conn_ssl_config_t effective = *ssl_config;
    if (!(config->startup_flags & XQC_MOQT_EARLY_DATA)) {
        /* No implicit reuse of legacy resumption state (section 6.3.1). */
        if (ssl_config->session_ticket_data != NULL
            || ssl_config->session_ticket_len != 0
            || ssl_config->transport_parameter_data != NULL
            || ssl_config->transport_parameter_data_len != 0)
        {
            return NULL;
        }

    } else {
        /* the version that xqc_conn_create() starts the connection in */
        xqc_proto_version_t version
            = xqc_check_proto_version_valid(settings->proto_version)
                  ? settings->proto_version
                  : XQC_VERSION_V1;
        xqc_transport_params_t tp;
        xqc_init_transport_params(&tp);
        if (effective.transport_parameter_data == NULL
            || effective.transport_parameter_data_len == 0
            || xqc_read_transport_params(effective.transport_parameter_data,
                                         effective.transport_parameter_data_len,
                                         &tp)
                   != XQC_OK
            || tp.max_datagram_frame_size == 0
            || !xqc_tls_can_resume_early(effective.session_ticket_data,
                                         effective.session_ticket_len, alpn,
                                         server_host, version))
        {
            effective.session_ticket_data = NULL;
            effective.session_ticket_len = 0;
            effective.transport_parameter_data = NULL;
            effective.transport_parameter_data_len = 0;
        }
    }

    return xqc_connect(engine, settings, token, token_len, server_host,
                       XQC_FALSE, &effective, peer_addr, peer_addrlen, alpn,
                       user_data);
}

xqc_moqt_stream_t *
xqc_moqt_stream_allocate(xqc_moqt_session_t *s, xqc_stream_t *transport)
{
    if (s == NULL || s->closed) {
        return NULL;
    }
    if (s->stream_count >= s->config.max_streams) {
        return NULL;
    }
    xqc_moqt_stream_t *st = xqc_calloc(1, sizeof(*st));
    if (st == NULL) {
        xqc_moqt_session_close(s, XQC_MOQT_INTERNAL_ERROR);
        return NULL;
    }
    st->session = s;
    st->transport_stream = transport;
    st->next = s->streams;
    s->streams = st;
    s->stream_count++;
    xqc_init_list_head(&st->tx);
    if (xqc_stream_is_recv_only(s->conn->conn_type, xqc_stream_id(transport))) {
        st->deadline = xqc_monotonic_timestamp() + s->config.timeout;
        xqc_moqt_timer_update(s);
    }
    return st;
}

static xqc_int_t
xqc_moqt_stream_created(xqc_stream_t *transport, void *data)
{
    xqc_moqt_session_t *s = xqc_get_conn_alp_user_data_by_stream(transport);
    if (s == NULL || s->closed) {
        return -XQC_EPARAM;
    }
    xqc_conn_type_t role = s->conn->conn_type;
    size_t limit = s->config.max_streams;
    if (!xqc_stream_is_send_only(role, transport->stream_id)) {
        limit -= (s->control_tx == NULL) + (s->control_rx == NULL);
    }
    if (s->stream_count >= limit) {
        if (s->control_rx == NULL
            && xqc_stream_is_recv_only(role, transport->stream_id))
        {
            /* Section 6.3: identify SETUP before using its reserved slot. */
            return XQC_OK;
        }
        xqc_stream_close_with_error(transport, XQC_MOQT_RESET_EXCESSIVE_LOAD);
        return -XQC_ELIMIT;
    }
    xqc_moqt_stream_t *st = xqc_moqt_stream_allocate(s, transport);
    if (st == NULL) {
        return -XQC_EMALLOC;
    }
    xqc_stream_set_user_data(transport, st);
    return XQC_OK;
}

/* Leave a fragmented type in QUIC until the reserved SETUP slot is needed. */
static xqc_int_t
xqc_moqt_pending_stream_type(xqc_stream_t *transport, uint64_t *type)
{
    uint8_t prefix[XQC_MOQT_VI64_MAX_LEN];
    size_t len = 0;
    xqc_list_head_t *pos;
    xqc_list_for_each(pos, &transport->stream_data_in.frames_tailq) {
        xqc_stream_frame_t *frame = xqc_list_entry(pos, xqc_stream_frame_t,
                                                   sf_list);
        if (frame->data_offset > len) {
            break;
        }
        size_t skip = len - frame->data_offset;
        if (skip < frame->data_length) {
            size_t n = xqc_min(sizeof(prefix) - len, frame->data_length - skip);
            xqc_memcpy(prefix + len, frame->data + skip, n);
            len += n;
            if (xqc_moqt_vi64_read(prefix, prefix + len, type) > 0) {
                return XQC_OK;
            }
        }
    }
    return -XQC_EAGAIN;
}

static xqc_int_t
xqc_moqt_stream_read(xqc_stream_t *transport, void *data)
{
    xqc_moqt_stream_t *st = data;
    uint8_t buf[XQC_MOQT_READ_CHUNK], fin = 0;
    if (st == NULL) {
        xqc_moqt_session_t *s = xqc_get_conn_alp_user_data_by_stream(transport);
        xqc_stream_shutdown_read(transport);
        if (s == NULL
            || s->closed
            || (transport->stream_flag & XQC_STREAM_FLAG_DISCARDED))
        {
            return XQC_OK;
        }
        xqc_moqt_session_start_deferred(s);
        if (s->closed) {
            return XQC_OK;
        }
        size_t limit = s->config.max_streams - (s->control_tx == NULL);
        xqc_bool_t admit = s->stream_count < limit;
        if (admit && s->control_rx == NULL && s->stream_count == limit - 1) {
            uint64_t type;
            xqc_int_t ret = xqc_moqt_pending_stream_type(transport, &type);
            if (ret < 0
                && transport->stream_state_recv < XQC_RECV_STREAM_ST_DATA_RECVD)
            {
                return XQC_OK;
            }
            admit = ret == XQC_OK && type == XQC_MOQT_MSG_SETUP;
        }
        if (!admit) {
            transport->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
            if (transport->stream_state_recv == XQC_RECV_STREAM_ST_DATA_RECVD) {
                xqc_stream_close_discarded_stream(transport);
                return XQC_OK;
            }
            return xqc_stream_close_with_error(transport,
                                               XQC_MOQT_RESET_EXCESSIVE_LOAD);
        }
        st = xqc_moqt_stream_allocate(s, transport);
        if (st == NULL) {
            return -XQC_EMALLOC;
        }
        xqc_stream_set_user_data(transport, st);
    }
    if (st->reading) {
        return XQC_OK;
    }
    xqc_moqt_session_start_deferred(st->session);
    if (st->session->closed || st->discarded) {
        return XQC_OK;
    }
    xqc_int_t ret = XQC_OK;
    st->reading = 1;
    while (!st->session->closed && !st->discarded) {
        size_t cap = xqc_min(sizeof(buf), XQC_MOQT_RX_LIMIT - st->rx.data_len);
        if (cap == 0
            && (st->kind == XQC_MOQT_STREAM_FETCH
                || (st->kind == XQC_MOQT_STREAM_SUBGROUP && st->deferred)))
        {
            xqc_moqt_stream_cancel(st, XQC_MOQT_RESET_EXCESSIVE_LOAD);
            break;
        }
        ssize_t n = xqc_stream_recv(transport, buf, cap, &fin);
        if (n == -XQC_EAGAIN) {
            break;
        }
        if (n < 0) {
            if (st->kind == XQC_MOQT_STREAM_CONTROL) {
                xqc_moqt_session_close(st->session,
                                       XQC_MOQT_PROTOCOL_VIOLATION);
            } else if (st->kind == XQC_MOQT_STREAM_REQUEST) {
                xqc_moqt_request_cancel(&st->state.request,
                                        transport->stream_err);
            } else if ((st->kind == XQC_MOQT_STREAM_SUBGROUP
                           || st->kind == XQC_MOQT_STREAM_FETCH))
            {
                xqc_moqt_stream_cancel(st, transport->stream_err);
            }
            /* A handled peer reset is not a transport callback failure. */
            ret = n == -XQC_ESTREAM_RESET ? XQC_OK : (xqc_int_t)n;
            break;
        }
        ret = xqc_moqt_stream_input(st, buf, n, fin);
        if (ret != XQC_OK || fin || n == 0) {
            if (ret == -XQC_EMALLOC && !st->session->closed && st->discarded) {
                /* Stream-isolated budget failure already reset this stream. */
                ret = XQC_OK;
            }
            break;
        }
    }
    st->reading = 0;
    if (!st->writing && !st->active && st->transport_stream == NULL) {
        xqc_moqt_stream_callbacks.stream_close_notify(NULL, st);
    }
    return ret;
}

static xqc_int_t
xqc_moqt_stream_write(xqc_stream_t *transport, void *data)
{
    if (data != NULL) {
        return xqc_moqt_stream_flush(data);
    }
    if (transport != NULL
        && (transport->stream_flag & XQC_STREAM_FLAG_DISCARDED))
    {
        xqc_stream_shutdown_write(transport);
        return XQC_OK;
    }
    return -XQC_EPARAM;
}

static void
xqc_moqt_stream_reset(xqc_stream_t *transport, xqc_int_t error, void *data)
{
    xqc_moqt_stream_t *st = data;
    if (transport->stream_state_recv >= XQC_RECV_STREAM_ST_RESET_RECVD) {
        /* Consume RESET even after local cancellation stopped data parsing. */
        uint8_t fin;
        xqc_stream_recv(transport, NULL, 0, &fin);
    }
    if (st != NULL && st->kind == XQC_MOQT_STREAM_CONTROL) {
        xqc_moqt_session_close(st->session, XQC_MOQT_PROTOCOL_VIOLATION);
    } else if (st != NULL && st->kind == XQC_MOQT_STREAM_REQUEST) {
        xqc_moqt_request_cancel(&st->state.request, transport->stream_err);
    } else if (st != NULL
               && (st->kind == XQC_MOQT_STREAM_SUBGROUP
                   || st->kind == XQC_MOQT_STREAM_FETCH))
    {
        xqc_moqt_stream_cancel(st, transport->stream_err);
    }
}

static void
xqc_moqt_stream_stop(xqc_stream_t *transport, uint64_t error, void *data)
{
    xqc_moqt_stream_t *st = data;
    if (st != NULL && st->kind == XQC_MOQT_STREAM_REQUEST) {
        xqc_moqt_request_cancel(&st->state.request, error);
    } else if (st != NULL
               && (st->kind == XQC_MOQT_STREAM_SUBGROUP
                   || st->kind == XQC_MOQT_STREAM_FETCH))
    {
        xqc_moqt_stream_cancel(st, error);
    } else {
        xqc_moqt_stream_reset(transport, 0, data);
    }
}

static xqc_int_t
xqc_moqt_stream_closed(xqc_stream_t *transport, void *data)
{
    xqc_moqt_stream_t *st = data;
    if (st == NULL) {
        return XQC_OK;
    }
    xqc_moqt_session_t *s = st->session;
    if (st->session_cleanup && !s->closed) {
        /*
         * WT draft-16 section 6: RESET can precede CONNECT close metadata.
         * Keep the detached control until session closure supplies its error.
         */
        return XQC_OK;
    }
    if (transport != NULL && s->conn->conn_state == XQC_CONN_STATE_CLOSED
        && !s->closed)
    {
        /* Transport teardown is not a peer FIN/reset of a MoQT stream. */
        xqc_moqt_notify_closed(s, xqc_conn_get_errno(s->conn));
    }
    if (!s->closed && st->kind == XQC_MOQT_STREAM_CONTROL
        && s->conn->conn_state < XQC_CONN_STATE_CLOSING)
    {
        /* Section 6.3: a control stream cannot FIN/reset during the session. */
        xqc_moqt_session_close(s, XQC_MOQT_PROTOCOL_VIOLATION);
    }
    if (transport != NULL) {
        xqc_stream_set_user_data(transport, NULL);
        st->transport_stream = NULL;
    }
    if (st->reading || st->writing || st->active) {
        return XQC_OK;
    }
    /* Early FETCH data/FIN remains bounded and owned until FETCH_OK. */
    if (!s->closed
        && !st->discarded
        && st->kind == XQC_MOQT_STREAM_FETCH
        && st->state.data.fetch != NULL)
    {
        if (!st->state.data.fetch->ready) {
            return XQC_OK;
        }
    }
    /* Deferred Subgroup data/FIN remains bounded until SETUP/Alias arrives. */
    if (!s->closed && !st->discarded && st->deferred) {
        return XQC_OK;
    }
    st->discarded = 1;
    /* Reentrant callbacks may release other streams while this one closes. */
    st->writing = 1;
    if (st->kind == XQC_MOQT_STREAM_REQUEST) {
        xqc_moqt_request_closed(&st->state.request);
    } else if ((st->kind == XQC_MOQT_STREAM_SUBGROUP
                   || st->kind == XQC_MOQT_STREAM_FETCH))
    {
        xqc_moqt_subgroup_closed(st);
    }
    if (s->control_rx == st) {
        s->control_rx = NULL;
    }
    if (s->control_tx == st) {
        s->control_tx = NULL;
    }
    xqc_moqt_stream_t **link = &s->streams;
    while (*link != st) {
        link = &(*link)->next;
    }
    *link = st->next;
    s->stream_count--;
    s->buffered_bytes -= st->rx.buf_len;
    xqc_free(st->rx.data);
    xqc_list_head_t *pos, *next;
    xqc_list_for_each_safe(pos, next, &st->tx) {
        xqc_list_buf_t *entry = xqc_list_entry(pos, xqc_list_buf_t, list_head);
        xqc_moqt_dequeue(s, entry);
    }
    xqc_free(st);
    if (!s->closed && s->stream_count == s->config.max_streams - 1) {
        xqc_moqt_fill_resume_reset(s);
    }
    return XQC_OK;
}

static void
xqc_moqt_datagram_read(xqc_connection_t *conn, void *data,
    const void *bytes, size_t len, uint64_t timestamp)
{
    xqc_moqt_datagram_input(data, bytes, len);
}

static void
xqc_moqt_datagram_write(xqc_connection_t *conn, void *data)
{
    xqc_moqt_datagram_writable(data);
}

const xqc_stream_callbacks_t xqc_moqt_stream_callbacks = {
    .stream_create_notify = xqc_moqt_stream_created,
    .stream_read_notify = xqc_moqt_stream_read,
    .stream_write_notify = xqc_moqt_stream_write,
    .stream_close_notify = xqc_moqt_stream_closed,
    .stream_closing_notify = xqc_moqt_stream_reset,
    .stream_stop_sending_notify = xqc_moqt_stream_stop,
};

const xqc_datagram_callbacks_t xqc_moqt_datagram_callbacks = {
    .datagram_read_notify = xqc_moqt_datagram_read,
    .datagram_write_notify = xqc_moqt_datagram_write,
};
