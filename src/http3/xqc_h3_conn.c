/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_ctx.h"
#include "src/http3/xqc_h3_request.h"

#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_client.h"
#include "src/transport/xqc_defs.h"


const xqc_h3_conn_settings_t default_local_h3_conn_settings = {
    .max_pushes                     = 0,
    .max_field_section_size         = XQC_H3_MAX_FIELD_SECTION_SIZE,
    .qpack_blocked_streams          = XQC_QPACK_MAX_BLOCK_STREAM,
    .qpack_enc_max_table_capacity   = XQC_QPACK_MAX_TABLE_CAPACITY,
    .qpack_dec_max_table_capacity   = XQC_QPACK_MAX_TABLE_CAPACITY,
#ifdef XQC_COMPAT_DUPLICATE
    .qpack_compat_duplicate         = XQC_FALSE,
#endif
};

const xqc_h3_conn_settings_t default_peer_h3_conn_settings = {
    .max_pushes                     = XQC_H3_SETTINGS_UNSET,
    .max_field_section_size         = XQC_H3_SETTINGS_UNSET,
    .qpack_blocked_streams          = XQC_H3_SETTINGS_UNSET,
    .qpack_enc_max_table_capacity   = XQC_H3_SETTINGS_UNSET,
    .qpack_dec_max_table_capacity   = XQC_H3_SETTINGS_UNSET,
#ifdef XQC_COMPAT_DUPLICATE
    .qpack_compat_duplicate         = XQC_FALSE,
#endif
};


/**
 * @brief structure and functions for blocked stream
 */
typedef struct xqc_h3_blocked_stream_s {
    xqc_list_head_t          head;
    xqc_h3_stream_t         *h3s;
    uint64_t                 ricnt;
    xqc_bool_t               cancelled;
} xqc_h3_blocked_stream_t;

xqc_h3_blocked_stream_t *
xqc_h3_blocked_stream_create(xqc_h3_stream_t *h3s, uint64_t ricnt)
{
    xqc_h3_blocked_stream_t *blocked_stream = xqc_malloc(sizeof(xqc_h3_blocked_stream_t));
    if (blocked_stream == NULL) {
        return NULL;
    }
    xqc_init_list_head(&blocked_stream->head);
    blocked_stream->h3s = h3s;
    blocked_stream->ricnt = ricnt;
    blocked_stream->cancelled = XQC_FALSE;
    return blocked_stream;
}

void
xqc_h3_blocked_stream_free(xqc_h3_blocked_stream_t *blocked_stream)
{
    xqc_list_del(&blocked_stream->head);
    xqc_free(blocked_stream);
}

/* destroy blocked streams and related h3 stream */
void
xqc_h3_conn_destroy_blocked_stream_list(xqc_h3_conn_t *h3c);


/**
 * h3_conn external interfaces
 */
void
xqc_h3_engine_set_dec_max_dtable_capacity(xqc_engine_t *engine, size_t value)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        settings->qpack_dec_max_table_capacity = value;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        settings->qpack_dec_max_table_capacity = value;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            settings->qpack_dec_max_table_capacity = value;
        } 
    }
}

void
xqc_h3_engine_set_enc_max_dtable_capacity(xqc_engine_t *engine, size_t value)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        settings->qpack_enc_max_table_capacity = value;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        settings->qpack_enc_max_table_capacity = value;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            settings->qpack_enc_max_table_capacity = value;
        } 
    }
}

void
xqc_h3_engine_set_max_dtable_capacity(xqc_engine_t *engine, size_t capacity)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        settings->qpack_enc_max_table_capacity = capacity;
        settings->qpack_dec_max_table_capacity = capacity;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        settings->qpack_enc_max_table_capacity = capacity;
        settings->qpack_dec_max_table_capacity = capacity;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            settings->qpack_enc_max_table_capacity = capacity;
            settings->qpack_dec_max_table_capacity = capacity;
        } 
    }
}

void
xqc_h3_engine_set_max_field_section_size(xqc_engine_t *engine, size_t size)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        settings->max_field_section_size = size;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        settings->max_field_section_size = size;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            settings->max_field_section_size = size;
        } 
    }
}

void 
xqc_h3_engine_set_qpack_blocked_streams(xqc_engine_t *engine, size_t value)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        settings->qpack_blocked_streams = value;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        settings->qpack_blocked_streams = value;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            settings->qpack_blocked_streams = value;
        } 
    }
}

#ifdef XQC_COMPAT_DUPLICATE
void
xqc_h3_engine_set_qpack_compat_duplicate(xqc_engine_t *engine, xqc_bool_t cmpt)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        settings->qpack_compat_duplicate = cmpt;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        settings->qpack_compat_duplicate = cmpt;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            settings->qpack_compat_duplicate = cmpt;
        } 
    }
}
#endif


const xqc_cid_t *
xqc_h3_connect(xqc_engine_t *engine, const xqc_conn_settings_t *conn_settings,
    const unsigned char *token, unsigned token_len, const char *server_host, int no_crypto_flag,
    const xqc_conn_ssl_config_t *conn_ssl_config, const struct sockaddr *peer_addr,
    socklen_t peer_addrlen, void *user_data)
{
    xqc_connection_t *conn;
    conn = xqc_client_connect(engine, conn_settings, token, token_len, server_host, no_crypto_flag, 
                              conn_ssl_config, xqc_h3_alpn[conn_settings->proto_version], peer_addr,
                              peer_addrlen, user_data);
    if (!conn) {
        xqc_log(engine->log, XQC_LOG_ERROR, "|xqc_client_connect error|");
        return NULL;
    }

    return &conn->scid_set.user_scid;
}


xqc_int_t
xqc_h3_conn_close(xqc_engine_t *engine, const xqc_cid_t *cid)
{
    return xqc_conn_close(engine, cid);
}


xqc_connection_t *
xqc_h3_conn_get_xqc_conn(xqc_h3_conn_t *h3_conn)
{
    return  XQC_LIKELY(h3_conn) ? h3_conn->conn : NULL;
}


xqc_int_t
xqc_h3_conn_get_errno(xqc_h3_conn_t *h3_conn)
{
    xqc_int_t ret = xqc_conn_get_errno(h3_conn->conn);
    return ret == XQC_OK ? H3_NO_ERROR : ret;
}


void *
xqc_h3_conn_get_ssl(xqc_h3_conn_t *h3_conn)
{
    if (h3_conn->conn) {
        return xqc_conn_get_ssl(h3_conn->conn);
    }

   return NULL;
}


void
xqc_h3_conn_set_user_data(xqc_h3_conn_t *h3_conn,
                          void *user_data)
{
    h3_conn->user_data = user_data;
    xqc_conn_set_transport_user_data(h3_conn->conn, user_data);
}


void 
xqc_h3_engine_set_local_settings(xqc_engine_t *engine, 
    const xqc_h3_conn_settings_t *h3_conn_settings)
{
    xqc_h3_conn_settings_t *settings;

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3, strlen(XQC_ALPN_H3), &settings) == XQC_OK) {
        *settings = *h3_conn_settings;
    }

    if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_29, strlen(XQC_ALPN_H3_29), &settings) == XQC_OK) {
        *settings = *h3_conn_settings;
    }

    if (engine->config->enable_h3_ext) {
        if (xqc_h3_ctx_get_default_conn_settings(engine, XQC_ALPN_H3_EXT, strlen(XQC_ALPN_H3_EXT), &settings) == XQC_OK) {
            *settings = *h3_conn_settings;
        } 
    }
}


xqc_int_t
xqc_h3_conn_get_peer_addr(xqc_h3_conn_t *h3c, struct sockaddr *addr, socklen_t addr_cap,
    socklen_t *peer_addr_len)
{
    return xqc_conn_get_peer_addr(h3c->conn, addr, addr_cap, peer_addr_len);
}


xqc_int_t
xqc_h3_conn_get_local_addr(xqc_h3_conn_t *h3c, struct sockaddr *addr, socklen_t addr_cap,
    socklen_t *local_addr_len)
{
    return xqc_conn_get_local_addr(h3c->conn, addr, addr_cap, local_addr_len);
}


xqc_int_t 
xqc_h3_conn_send_ping(xqc_engine_t *engine, const xqc_cid_t *cid, void *ping_user_data)
{
    return xqc_conn_send_ping(engine, cid, ping_user_data);
}


xqc_bool_t
xqc_h3_conn_is_ready_to_send_early_data(xqc_h3_conn_t *h3_conn)
{
    return xqc_conn_is_ready_to_send_early_data(h3_conn->conn);
}


/**
 * h3_conn header file interfaces and related functions
 */

/* used to set qpack dynamic table capacity */
xqc_int_t
xqc_h3_conn_set_qpack_dtable_cap(xqc_h3_conn_t *h3c, size_t capacity)
{
    return xqc_qpack_set_dtable_cap(h3c->qpack, capacity);
}

ssize_t
xqc_h3_conn_send_ins(xqc_qpack_ins_type_t type, xqc_var_buf_t *buf, void *user_data)
{
    if (user_data == NULL) {
        return -XQC_EPARAM;
    }

    xqc_h3_conn_t *h3c = (xqc_h3_conn_t *)user_data;
    ssize_t sent = buf->data_len;

    /* get stream */
    xqc_h3_stream_t *h3s = NULL;
    if (type == XQC_INS_TYPE_ENCODER) {
        h3s = h3c->qenc_stream;

    } else {
        h3s = h3c->qdec_stream;
    }

    /* directly send */
    xqc_int_t ret = xqc_h3_stream_send_buffer(h3s);
    if (ret < 0 && ret != -XQC_EAGAIN) {
        xqc_log(h3s->log, XQC_LOG_ERROR, "|xqc_stream_send error|%d|", ret);
        XQC_H3_CONN_ERR(h3c, H3_INTERNAL_ERROR, ret);
    }

    return sent;
}

xqc_var_buf_t *
xqc_h3_conn_get_ins_buf(xqc_qpack_ins_type_t type, void *user_data)
{
    if (user_data == NULL) {
        return NULL;
    }

    xqc_h3_conn_t *h3c = (xqc_h3_conn_t *)user_data;

    /* get stream */
    xqc_h3_stream_t *h3s = NULL;
    if (type == XQC_INS_TYPE_ENCODER) {
        h3s = h3c->qenc_stream;

    } else {
        h3s = h3c->qdec_stream;
    }

    if (h3s == NULL) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|h3 stream is null|type:%d|", type);
        return NULL;
    }

    return xqc_h3_stream_get_send_buf(h3s);
}



/* callback for processing instruction buffer */
const xqc_qpack_ins_cb_t xqc_h3_qpack_ins_cb = {
    .get_buf_cb     = xqc_h3_conn_get_ins_buf,
    .write_ins_cb   = xqc_h3_conn_send_ins
};


xqc_int_t
xqc_h3_conn_init_callbacks(xqc_h3_conn_t *h3c)
{
    if (h3c->conn->alpn == NULL) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|alpn is null|");
        return -XQC_EFATAL;
    }

    xqc_h3_callbacks_t *h3_cbs = NULL;
    xqc_int_t ret = xqc_h3_ctx_get_app_callbacks(h3c->conn->engine, h3c->conn->alpn, h3c->conn->alpn_len, &h3_cbs);
    if (XQC_OK != ret || h3_cbs == NULL) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|can't get app callbacks, not initialized?");
        return -XQC_EFATAL;
    }

    h3c->h3_conn_callbacks = h3_cbs->h3c_cbs;
    h3c->h3_request_callbacks = h3_cbs->h3r_cbs;
    
    if (h3c->flags & XQC_H3_CONN_FLAG_EXT_ENABLED) {
        h3c->h3_ext_bs_callbacks = h3_cbs->h3_ext_bs_cbs;
        h3c->h3_ext_dgram_callbacks = h3_cbs->h3_ext_dgram_cbs;
    }

    return XQC_OK;
}

xqc_int_t
xqc_h3_conn_init_settings(xqc_h3_conn_t *h3c)
{
    if (h3c->conn->alpn == NULL) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|alpn is null|");
        return -XQC_EFATAL;
    }

    xqc_h3_conn_settings_t *local_settings = NULL;
    xqc_int_t ret = xqc_h3_ctx_get_default_conn_settings(h3c->conn->engine, h3c->conn->alpn, h3c->conn->alpn_len, &local_settings);
    if (XQC_OK != ret) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|can't get the default local h3 conn settings|");
        return -XQC_EFATAL;
    }

    h3c->local_h3_conn_settings = *local_settings;
    h3c->peer_h3_conn_settings = default_peer_h3_conn_settings;

    return XQC_OK;
}


xqc_h3_conn_t *
xqc_h3_conn_create(xqc_connection_t *conn, void *user_data)
{
    xqc_h3_conn_t *h3c = xqc_calloc(1, sizeof(xqc_h3_conn_t));
    if (!h3c) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_calloc error|");
        return NULL;
    }

    h3c->conn = conn;
    h3c->log = conn->log;
    h3c->user_data = user_data;

    h3c->control_stream_out = NULL;

    /* avoid error handling in this function leads to crash */
    h3c->qdec_stream = NULL;
    h3c->qenc_stream = NULL;

    /* blocked streams list */
    xqc_init_list_head(&h3c->block_stream_head);
    h3c->block_stream_count = 0;

    if (conn->engine->config->enable_h3_ext) {
        h3c->flags |= XQC_H3_CONN_FLAG_EXT_ENABLED;
    }

    /* set callback functions from application layer to http3 layer */
    if (xqc_h3_conn_init_callbacks(h3c) != XQC_OK) {
        h3c->flags &= ~XQC_H3_CONN_FLAG_EXT_ENABLED;
        goto fail;
    }


    if (xqc_h3_conn_init_settings(h3c) != XQC_OK) {
        h3c->flags &= ~XQC_H3_CONN_FLAG_EXT_ENABLED;
        goto fail;
    }

    if (h3c->h3_conn_callbacks.h3_conn_init_settings) {
        h3c->h3_conn_callbacks.h3_conn_init_settings(h3c, 
            &h3c->local_h3_conn_settings, user_data);
#ifdef XQC_COMPAT_DUPLICATE
        xqc_log(h3c->log, XQC_LOG_DEBUG, "|new_h3_local_settings|"
                "max_field_section_size:%ui|max_pushes:%ui|"
                "qpack_enc_max_table_capacity:%ui|"
                "qpack_dec_max_table_capacity:%ui|"
                "qpack_blocked_streams:%ui|"
                "qpack_compat_duplicate:%d|",
                h3c->local_h3_conn_settings.max_field_section_size,
                h3c->local_h3_conn_settings.max_pushes,
                h3c->local_h3_conn_settings.qpack_enc_max_table_capacity,
                h3c->local_h3_conn_settings.qpack_dec_max_table_capacity,
                h3c->local_h3_conn_settings.qpack_blocked_streams,
                h3c->local_h3_conn_settings.qpack_compat_duplicate);
#else
        xqc_log(h3c->log, XQC_LOG_DEBUG, "|new_h3_local_settings|"
                "max_field_section_size:%ui|max_pushes:%ui|"
                "qpack_enc_max_table_capacity:%ui|"
                "qpack_dec_max_table_capacity:%ui|"
                "qpack_blocked_streams:%ui|",
                h3c->local_h3_conn_settings.max_field_section_size,
                h3c->local_h3_conn_settings.max_pushes,
                h3c->local_h3_conn_settings.qpack_enc_max_table_capacity,
                h3c->local_h3_conn_settings.qpack_dec_max_table_capacity,
                h3c->local_h3_conn_settings.qpack_blocked_streams);
#endif
    }

    if (xqc_h3_conn_settings_validate(&h3c->local_h3_conn_settings,
                                      h3c->log) != XQC_OK)
    {
        goto fail;
    }

    /* read effective blocked buffer limits (already computed in xqc_server_set_conn_settings) */
    h3c->max_blocked_buf_per_stream = conn->conn_settings.max_blocked_buf_per_stream;
    h3c->max_blocked_buf_per_conn = conn->conn_settings.max_blocked_buf_per_conn;
    xqc_log(h3c->log, XQC_LOG_DEBUG, "|blocked_buf_limits|per_stream:%uz|per_conn:%uz|",
            h3c->max_blocked_buf_per_stream, h3c->max_blocked_buf_per_conn);

    /* create qpack */
    h3c->qpack = xqc_qpack_create(h3c->local_h3_conn_settings.qpack_enc_max_table_capacity,
                                  h3c->local_h3_conn_settings.qpack_dec_max_table_capacity,
                                  h3c->log, &xqc_h3_qpack_ins_cb, h3c);
    if (NULL == h3c->qpack) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|create qpack failed");
        goto fail;
    }

#ifdef XQC_COMPAT_DUPLICATE
    xqc_qpack_set_compat_dup(h3c->qpack, h3c->local_h3_conn_settings.qpack_compat_duplicate);
#endif

    xqc_log_event(h3c->log, HTTP_PARAMETERS_SET, h3c, XQC_LOG_LOCAL_EVENT);

    /* creation callback */
    if (h3c->h3_conn_callbacks.h3_conn_create_notify) {
        if (h3c->h3_conn_callbacks.h3_conn_create_notify(h3c, &h3c->conn->scid_set.user_scid, user_data)) {
            xqc_log(conn->log, XQC_LOG_ERROR, "|h3_conn_create_notify failed|");
            goto fail;
        }

        h3c->flags |= XQC_H3_CONN_FLAG_UPPER_CONN_EXIST;
    }

    /* set ALPN user_data */
    xqc_conn_set_alp_user_data(conn, h3c);

    return h3c;

fail:
    xqc_h3_conn_destroy(h3c);
    return NULL;
}

void
xqc_h3_conn_destroy(xqc_h3_conn_t *h3_conn)
{
    if (h3_conn->h3_conn_callbacks.h3_conn_close_notify
        && (h3_conn->flags & XQC_H3_CONN_FLAG_UPPER_CONN_EXIST))
    {
        h3_conn->h3_conn_callbacks.h3_conn_close_notify(h3_conn, &h3_conn->conn->scid_set.user_scid,
                                                        h3_conn->user_data);
        h3_conn->flags &= ~XQC_H3_CONN_FLAG_UPPER_CONN_EXIST;
    }

    xqc_h3_conn_destroy_blocked_stream_list(h3_conn);
    xqc_qpack_destroy(h3_conn->qpack);

    xqc_log(h3_conn->log, XQC_LOG_DEBUG, "|success|");
    xqc_free(h3_conn);
}


xqc_int_t
xqc_h3_conn_on_uni_stream_created(xqc_h3_conn_t *h3c, uint64_t stype)
{
    uint64_t cflag;
    static const uint64_t stype_2_flag_map[] = {
        [XQC_H3_STREAM_TYPE_CONTROL]        = XQC_H3_CONN_FLAG_CONTROL_OPENED,
        [XQC_H3_STREAM_TYPE_PUSH]           = XQC_H3_CONN_FLAG_PUSH_OPENED,
        [XQC_H3_STREAM_TYPE_QPACK_ENCODER]  = XQC_H3_CONN_FLAG_QPACK_ENCODER_OPENED,
        [XQC_H3_STREAM_TYPE_QPACK_DECODER]  = XQC_H3_CONN_FLAG_QPACK_DECODER_OPENED,
    };

    /* check if control and qpack streams are already created */
    switch (stype) {
    case XQC_H3_STREAM_TYPE_CONTROL:
    case XQC_H3_STREAM_TYPE_QPACK_ENCODER:
    case XQC_H3_STREAM_TYPE_QPACK_DECODER:
        /* RFC 9114 Section 6.2.1 and RFC 9204 Section 4.2: single-instance streams */
        cflag = stype_2_flag_map[stype];
        if (h3c->flags & cflag) {
            xqc_log(h3c->log, XQC_LOG_ERROR,
                    "|h3 uni-stream has been created|type:%ui|", stype);

            XQC_H3_CONN_ERR(h3c, H3_STREAM_CREATION_ERROR, -XQC_H3_INVALID_STREAM);
            return -XQC_H3_INVALID_STREAM;
        }

        h3c->flags |= cflag;
        break;

    case XQC_H3_STREAM_TYPE_PUSH:
        xqc_log(h3c->log, XQC_LOG_ERROR,
                "|peer push stream rejected|type:%ui|", stype);

        /*
         * RFC 9114 Section 6.2.2 requires H3_STREAM_CREATION_ERROR when a
         * server receives a client-initiated push stream. Section 4.6
         * requires a client that has not sent MAX_PUSH_ID to close the
         * connection with H3_ID_ERROR upon receiving any push stream.
         * XQUIC has no production path that sends MAX_PUSH_ID.
         */
        if (h3c->conn->conn_type == XQC_CONN_TYPE_SERVER) {
            XQC_H3_CONN_ERR(h3c, H3_STREAM_CREATION_ERROR,
                            -XQC_H3_INVALID_STREAM);

        } else {
            XQC_H3_CONN_ERR(h3c, H3_ID_ERROR, -XQC_H3_INVALID_STREAM);
        }

        return -XQC_H3_INVALID_STREAM;

    case XQC_H3_STREAM_TYPE_REQUEST:
        xqc_log(h3c->log, XQC_LOG_ERROR,
                "|h3 uni-stream can not be used by request stream|type:%ui|", stype);

        XQC_H3_CONN_ERR(h3c, H3_FRAME_ERROR, -XQC_H3_INVALID_STREAM);
        return -XQC_H3_INVALID_STREAM;

    default:
        /* reserved stream type, do nothing */
        break;
    }

    return XQC_OK;
}


xqc_int_t
xqc_h3_conn_settings_add_extern(xqc_h3_conn_settings_t *settings,
    uint64_t identifier, uint64_t value)
{
    if (settings == NULL) {
        return -XQC_EPARAM;
    }

    /* RFC 9114 Sections 7.2.4 and 7.2.4.1. */
    if (identifier > XQC_VINT_MAX
        || value > XQC_VINT_MAX
        || identifier <= XQC_H3_SETTINGS_QPACK_BLOCKED_STREAMS)
    {
        return -XQC_EPARAM;
    }

    /* A full registry still permits replacement of an existing entry. */
    if (settings->extern_settings_count > XQC_H3_MAX_EXTERN_SETTINGS) {
        return -XQC_EPARAM;
    }

    for (size_t i = 0; i < settings->extern_settings_count; i++) {
        if (settings->extern_settings[i].identifier == identifier) {
            settings->extern_settings[i].value = value;
            return XQC_OK;
        }
    }

    if (settings->extern_settings_count == XQC_H3_MAX_EXTERN_SETTINGS) {
        return -XQC_EPARAM;
    }

    xqc_h3_setting_t *setting =
        &settings->extern_settings[settings->extern_settings_count++];
    setting->identifier = identifier;
    setting->value = value;
    return XQC_OK;
}


xqc_int_t
xqc_h3_conn_settings_validate(const xqc_h3_conn_settings_t *settings,
    xqc_log_t *log)
{
    const uint64_t max_varint = XQC_VINT_MAX;

    if (settings == NULL) {
        if (log != NULL) {
            xqc_log(log, XQC_LOG_ERROR,
                "|invalid local HTTP/3 settings|reason:null_settings|");
        }
        return -XQC_EPARAM;
    }

    if (settings->extern_settings_count > XQC_H3_MAX_EXTERN_SETTINGS) {
        if (log != NULL) {
            xqc_log(log, XQC_LOG_ERROR,
                "|invalid local HTTP/3 settings|reason:count_exceeds_limit|"
                "count:%uz|limit:%d|", settings->extern_settings_count,
                XQC_H3_MAX_EXTERN_SETTINGS);
        }
        return -XQC_EPARAM;
    }

    if (settings->max_field_section_size > max_varint) {
        if (log != NULL) {
            xqc_log(log, XQC_LOG_ERROR,
                "|invalid local HTTP/3 settings|reason:value_out_of_range|"
                "field:max_field_section_size|value:%ui|limit:%ui|",
                settings->max_field_section_size, max_varint);
        }
        return -XQC_EPARAM;
    }

    if (settings->qpack_dec_max_table_capacity > max_varint) {
        if (log != NULL) {
            xqc_log(log, XQC_LOG_ERROR,
                "|invalid local HTTP/3 settings|reason:value_out_of_range|"
                "field:qpack_dec_max_table_capacity|value:%ui|limit:%ui|",
                settings->qpack_dec_max_table_capacity, max_varint);
        }
        return -XQC_EPARAM;
    }

    if (settings->qpack_blocked_streams > max_varint) {
        if (log != NULL) {
            xqc_log(log, XQC_LOG_ERROR,
                "|invalid local HTTP/3 settings|reason:value_out_of_range|"
                "field:qpack_blocked_streams|value:%ui|limit:%ui|",
                settings->qpack_blocked_streams, max_varint);
        }
        return -XQC_EPARAM;
    }

    for (size_t i = 0; i < settings->extern_settings_count; i++) {
        const xqc_h3_setting_t *current =
            &settings->extern_settings[i];
        if (current->identifier > max_varint
            || current->identifier <= XQC_H3_SETTINGS_QPACK_BLOCKED_STREAMS)
        {
            if (log != NULL) {
                xqc_log(log, XQC_LOG_ERROR,
                    "|invalid local HTTP/3 settings|reason:invalid_identifier|"
                    "index:%uz|identifier:%ui|value:%ui|", i,
                    current->identifier, current->value);
            }
            return -XQC_EPARAM;
        }

        if (current->value > max_varint) {
            if (log != NULL) {
                xqc_log(log, XQC_LOG_ERROR,
                    "|invalid local HTTP/3 settings|reason:value_out_of_range|"
                    "field:extern_settings|index:%uz|identifier:%ui|value:%ui|",
                    i, current->identifier, current->value);
            }
            return -XQC_EPARAM;
        }

        for (size_t j = 0; j < i; j++) {
            if (settings->extern_settings[j].identifier
                == current->identifier)
            {
                if (log != NULL) {
                    xqc_log(log, XQC_LOG_ERROR,
                        "|invalid local HTTP/3 settings|"
                        "reason:duplicate_identifier|index:%uz|"
                        "previous_index:%uz|identifier:%ui|value:%ui|",
                        i, j, current->identifier, current->value);
                }
                return -XQC_EPARAM;
            }
        }
    }

    return XQC_OK;
}


xqc_int_t
xqc_h3_conn_send_settings(xqc_h3_conn_t *h3c)
{
    xqc_h3_conn_settings_t *settings = &h3c->local_h3_conn_settings;
    xqc_int_t ret = xqc_h3_stream_send_setting(h3c->control_stream_out, settings, 0);
    if (ret != XQC_OK) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|xqc_h3_stream_write_settings error|%d|", ret);
        return ret;
    }

    xqc_log(h3c->log, XQC_LOG_DEBUG, "|write settings success|qpack_blocked_streams:%ui|"
            "qpack_max_table_capacity:%ui|max_field_section_size:%ui|max_pushes:%ui|",
            settings->qpack_blocked_streams, settings->qpack_dec_max_table_capacity,
            settings->max_field_section_size, settings->max_pushes);

    return XQC_OK;
}


xqc_h3_stream_t *
xqc_h3_conn_create_uni_stream(xqc_h3_conn_t *h3c, xqc_h3_stream_type_t h3s_type)
{
    xqc_h3_stream_t *h3s = NULL;
    /* get stream type */
    xqc_stream_type_t stream_type;
    if (h3c->conn->conn_type == XQC_CONN_TYPE_CLIENT) {
        stream_type = XQC_CLI_UNI;

    } else {
        stream_type = XQC_SVR_UNI;
    }

    /* create transport stream */
    xqc_stream_t *stream = xqc_create_stream_with_conn(
        h3c->conn, XQC_UNDEFINE_STREAM_ID, stream_type, NULL, NULL);
    if (!stream) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|xqc_create_stream_with_conn error|type:%i|",
                (int64_t) h3s_type);
        goto error;
    }

    /* create h3 stream */
    h3s = xqc_h3_stream_create(h3c, stream, h3s_type, NULL);
    if (NULL == h3s) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|xqc_h3_stream_create error|type:%i|",
                (int64_t) h3s_type);
        goto error;
    }

    /* send h3 stream type */
    if (xqc_h3_stream_send_uni_stream_hdr(h3s) != XQC_OK) {
        xqc_log(h3c->log, XQC_LOG_ERROR, 
                "|write h3 uni-stream type error|type:%i|", (int64_t) h3s_type);
        goto error;
    }

    xqc_log(h3c->log, XQC_LOG_DEBUG, "|success|stream_id:%ui|stream_type:%i|",
            stream->stream_id, (int64_t) h3s_type);

    return h3s;

error:
    if (NULL != h3s) {
        xqc_h3_stream_destroy(h3s);
    }

    if (stream) {
        xqc_destroy_stream(stream);
    }

    return NULL;
}


xqc_bool_t
xqc_h3_conn_is_goaway_recved(xqc_h3_conn_t *h3c, uint64_t stream_id)
{
    if (h3c->flags & XQC_H3_CONN_FLAG_GOAWAY_RECVD && stream_id >= h3c->goaway_stream_id) {
        return XQC_TRUE;
    }

    return XQC_FALSE;
}

xqc_int_t
xqc_h3_conn_on_settings_entry_received(uint64_t identifier, uint64_t value,
    void *user_data)
{
    xqc_int_t ret;
    xqc_h3_conn_t *h3c = (xqc_h3_conn_t *)user_data;

    xqc_log(h3c->log, XQC_LOG_DEBUG, "|id:%ui|value:%ui|", identifier, value);

    switch (identifier) {
    case XQC_H3_SETTINGS_MAX_FIELD_SECTION_SIZE:
        h3c->peer_h3_conn_settings.max_field_section_size = value;
        break;

    case XQC_H3_SETTINGS_QPACK_MAX_TABLE_CAPACITY:
        h3c->peer_h3_conn_settings.qpack_dec_max_table_capacity = value;

        /* 
         * set peer's max dtable cap of decoder to qpack's encoder, 
         * which is essential when encoding Required Insert Count 
         */
        ret = xqc_qpack_set_enc_max_dtable_cap(h3c->qpack, value);
        if (ret != XQC_OK) {
            xqc_log(h3c->log, XQC_LOG_ERROR, "|set max dtable capacity error|ret:%d", ret);
            return ret;
        }

        /* dtable cap is the actual size set on local */
        ret = xqc_qpack_set_dtable_cap(h3c->qpack, xqc_min(
            value, h3c->local_h3_conn_settings.qpack_enc_max_table_capacity));
        if (ret != XQC_OK) {
            xqc_log(h3c->log, XQC_LOG_ERROR, "|set dtable capacity error|ret:%d", ret);
            return ret;
        }

        break;

    case XQC_H3_SETTINGS_QPACK_BLOCKED_STREAMS:
        h3c->peer_h3_conn_settings.qpack_blocked_streams = value;
        ret = xqc_qpack_set_max_blocked_stream(h3c->qpack, value);
        if (ret != XQC_OK) {
            xqc_log(h3c->log, XQC_LOG_ERROR, "|set qpack blocked stream error|ret:%d", ret);
            return ret;
        }
        break;

    default:
        break;
    }

    return XQC_OK;
}

xqc_qpack_t *
xqc_h3_conn_get_qpack(xqc_h3_conn_t *h3c)
{
    return h3c->qpack;
}


xqc_h3_blocked_stream_t *
xqc_h3_conn_add_blocked_stream(xqc_h3_conn_t *h3c, xqc_h3_stream_t *h3s, uint64_t ric)
{
    /* RFC 9204 Section 2.1.2: use local setting (self-enforced decoder limit), not peer's */
    if (h3c->block_stream_count >= h3c->local_h3_conn_settings.qpack_blocked_streams) {
        xqc_log(h3c->log, XQC_LOG_ERROR, "|exceed max blocked stream limit|limit:%ui",
                h3c->local_h3_conn_settings.qpack_blocked_streams);
        return NULL;
    }

    xqc_h3_blocked_stream_t *blocked_stream = xqc_h3_blocked_stream_create(h3s, ric);

    /* insert into list order by required insert count asc */
    xqc_list_head_t *pos, *next;
    xqc_h3_blocked_stream_t *bs;
    xqc_list_for_each_safe(pos, next, &h3c->block_stream_head) {
        bs = xqc_list_entry(pos, xqc_h3_blocked_stream_t, head);
        if (bs->ricnt > ric) {
            break;
        }
    }

    xqc_list_add_tail(&blocked_stream->head, pos);
    h3c->block_stream_count++;

    return blocked_stream;
}

void
xqc_h3_conn_remove_blocked_stream(xqc_h3_conn_t *h3c, xqc_h3_blocked_stream_t *blocked_stream)
{
    if (!blocked_stream->cancelled) {
        h3c->block_stream_count--;
    }
    xqc_h3_blocked_stream_free(blocked_stream);
}

/*
 * the record stays in the list until the stream is destroyed: a stream
 * may be cancelled while the list is walked to unblock streams
 */
void
xqc_h3_conn_cancel_blocked_stream(xqc_h3_conn_t           *h3c,
                                  xqc_h3_blocked_stream_t *blocked_stream)
{
    if (!blocked_stream->cancelled) {
        blocked_stream->cancelled = XQC_TRUE;
        h3c->block_stream_count--;
    }
}

void
xqc_h3_conn_destroy_blocked_stream_list(xqc_h3_conn_t *h3c)
{
    /*
     * Destroying a blocked h3 stream notifies the application, which may
     * close another still-blocked request and free its record from this
     * list, possibly the record a cached next pointer would follow. Free
     * the head record before destroying its stream, and read the live head
     * again after that: each pass frees a record, so the list empties.
     */
    while (!xqc_list_empty(&h3c->block_stream_head)) {
        xqc_h3_blocked_stream_t *blocked_stream = xqc_list_entry(
            h3c->block_stream_head.next, xqc_h3_blocked_stream_t, head);

        /**
         * when destroying h3 connection, and a h3 stream is still blocked, it means that Transport
         * stream was destroyed while h3 stream is still waiting for encoder instructions, but
         * connection was closed actively or some reason else.
         */
        xqc_h3_stream_t *h3s = blocked_stream->h3s;
        xqc_h3_conn_remove_blocked_stream(h3c, blocked_stream);
        h3s->blocked_stream = NULL;
        xqc_h3_stream_destroy(h3s);
    }
}

xqc_int_t
xqc_h3_conn_process_blocked_stream(xqc_h3_conn_t *h3c)
{
    uint64_t known_received_count = xqc_qpack_get_dec_insert_count(h3c->qpack);
    xqc_h3_blocked_stream_t *blocked_stream;
    xqc_h3_stream_t         *h3s;
    xqc_list_head_t         *pos;
    xqc_int_t                ret;

    /*
     * RFC 9204 Section 2.2.1: a stream becomes unblocked when the Insert
     * Count reaches the Required Insert Count of its field section. Unblock
     * the stream of the first such record, freeing the record, before
     * processing the bytes it buffered: processing runs callbacks, which may
     * destroy any blocked stream, this one included, and free its record,
     * so only the live list head is read after it. Bytes that the stream
     * receives later take the normal receive path. The record of a
     * cancelled stream stays until the stream is destroyed, and is stepped
     * over. Each pass frees a record whose Required Insert Count is at most
     * known_received_count, and a stream that blocks again records one
     * above the Insert Count, which is not below known_received_count: the
     * walk ends.
     */
    pos = h3c->block_stream_head.next;
    while (pos != &h3c->block_stream_head) {
        blocked_stream = xqc_list_entry(pos, xqc_h3_blocked_stream_t, head);
        if (blocked_stream->ricnt > known_received_count) {
            break;
        }

        if (blocked_stream->cancelled) {
            pos = pos->next;
            continue;
        }

        h3s = blocked_stream->h3s;
        xqc_h3_conn_remove_blocked_stream(h3c, blocked_stream);
        h3s->blocked_stream = NULL;
        h3s->flags &= ~XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED;
        if (h3s->type == XQC_H3_STREAM_TYPE_REQUEST && h3s->h3r) {
            xqc_h3_request_unblocked(h3s->h3r);
        }

        ret = xqc_h3_stream_process_blocked_stream(h3s);
        if (ret < 0) {
            return ret;
        }

        pos = h3c->block_stream_head.next;
    }

    return XQC_OK;
}

void *
xqc_h3_conn_get_user_data(xqc_h3_conn_t *h3_conn)
{
    return h3_conn->user_data;
}


xqc_int_t
xqc_h3_conn_create_notify(xqc_connection_t *conn, const xqc_cid_t *cid,
    void *conn_user_data, void *conn_proto_data)
{
    xqc_int_t ret;
    xqc_h3_conn_t *h3c;
    h3c = xqc_h3_conn_create(conn, conn_user_data);
    if (!h3c) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_h3_conn_create error|");
        return -XQC_H3_ECREATE_CONN;
    }

    /* control local stream */
    h3c->control_stream_out = xqc_h3_conn_create_uni_stream(h3c, XQC_H3_STREAM_TYPE_CONTROL);
    if (NULL == h3c->control_stream_out) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|create control stream error|");
        return XQC_ERROR;
    }

    /* qpack encoder stream */
    h3c->qenc_stream = xqc_h3_conn_create_uni_stream(h3c, XQC_H3_STREAM_TYPE_QPACK_ENCODER);
    if (NULL == h3c->qenc_stream) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|create qpack encoder stream error|");
        return XQC_ERROR;
    }

    /* qpack decoder stream */
    h3c->qdec_stream = xqc_h3_conn_create_uni_stream(h3c, XQC_H3_STREAM_TYPE_QPACK_DECODER);
    if (NULL == h3c->qdec_stream) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|create qpack decoder stream error|");
        return XQC_ERROR;
    }

    /* send SETTINGS */
    ret = xqc_h3_conn_send_settings(h3c);
    if (ret) {
        xqc_log(conn->log, XQC_LOG_ERROR, "|xqc_h3_conn_send_settings error|");
        return ret;
    }

    xqc_log(conn->log, XQC_LOG_DEBUG, "|create h3 conn success|");
    return XQC_OK;
}


xqc_int_t
xqc_h3_conn_close_notify(xqc_connection_t *conn, const xqc_cid_t *cid,
    void *conn_user_data, void *conn_proto_data)
{
    xqc_h3_conn_t *h3c = (xqc_h3_conn_t*)conn_proto_data;
    xqc_h3_conn_destroy(h3c);
    xqc_log(conn->log, XQC_LOG_DEBUG, "|destroy h3 conn success|");
    return XQC_OK;
}


void
xqc_h3_conn_handshake_finished(xqc_connection_t *conn,
    void *conn_user_data, void *conn_proto_data)
{
    xqc_h3_conn_t *h3c = (xqc_h3_conn_t *)conn_proto_data;
    if (h3c->h3_conn_callbacks.h3_conn_handshake_finished) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|HANDSHAKE_COMPLETED notify|");

        h3c->h3_conn_callbacks.h3_conn_handshake_finished(h3c, h3c->user_data);
    }
}

void
xqc_h3_conn_ping_acked_notify(xqc_connection_t *conn, const xqc_cid_t *cid, void *ping_user_data,
    void *conn_user_data, void *conn_proto_data)
{
    xqc_h3_conn_t *h3c = (xqc_h3_conn_t*)conn_proto_data;

    if (h3c->h3_conn_callbacks.h3_conn_ping_acked) {
        xqc_log(conn->log, XQC_LOG_DEBUG, "|Ping acked notify|");

        h3c->h3_conn_callbacks.h3_conn_ping_acked(h3c, &h3c->conn->scid_set.user_scid,
                                                  ping_user_data, h3c->user_data);
    }
}


/* HTTP/3 layer connection and streams callback over Transport-Layer */
const xqc_conn_callbacks_t h3_conn_callbacks = {
    .conn_create_notify         = xqc_h3_conn_create_notify,
    .conn_close_notify          = xqc_h3_conn_close_notify,
    .conn_handshake_finished    = xqc_h3_conn_handshake_finished,
    .conn_ping_acked            = xqc_h3_conn_ping_acked_notify,
};
