/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */
#include <CUnit/CUnit.h>
#include "xqc_common_test.h"
#include "xqc_moqt_webtransport_test.h"
#include "demo/xqc_moqt_demo.h"
#include "include/moq/xqc_moqt_webtransport.h"
#include "include/moq/xqc_moqt_relay.h"
#include "moq/moqt/xqc_moqt_session.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_request.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/webtransport/xqc_webtransport_conn.h"
#include "src/webtransport/xqc_webtransport_stream.h"

typedef struct {
    xqc_connection_t *conn;
    xqc_h3_conn_t h3;
    xqc_wt_ctx_t ctx;
    xqc_wt_conn_t connection;
    xqc_wt_session_t wt[2];
    xqc_moqt_session_t *session[2];
    xqc_moqt_config_t config;
    unsigned setups, ready, closed, destroyed;
    uint64_t error, reset_error;
    size_t sent;
    uint8_t bytes[64];
} moqt_wt_fixture_t;

static uint64_t
moqt_wt_setup(xqc_moqt_session_t *s, const xqc_moqt_setup_t *setup, void *data)
{
    ((moqt_wt_fixture_t *)data)->setups++;
    return 0;
}

static void
moqt_wt_ready(xqc_moqt_session_t *s, void *data)
{
    ((moqt_wt_fixture_t *)data)->ready++;
}

static void
moqt_wt_closed(xqc_moqt_session_t *s, uint64_t error, void *data)
{
    moqt_wt_fixture_t *f = data;
    f->closed++;
    f->error = error;
}

static const xqc_moqt_callbacks_t moqt_wt_callbacks = {
    .on_setup = moqt_wt_setup,
    .on_ready = moqt_wt_ready,
    .on_closed = moqt_wt_closed,
};

static void
moqt_wt_init(moqt_wt_fixture_t *f)
{
    memset(f, 0, sizeof(*f));
    f->conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(f->conn);
    f->conn->engine->eng_flag |= XQC_ENG_FLAG_RUNNING;
    f->h3.conn = f->conn;
    f->h3.log = f->conn->log;
    f->h3.user_data = f;
    f->connection.h3_conn = &f->h3;
    f->connection.ctx = &f->ctx;
    f->connection.negotiated_version = XQC_WEBTRANSPORT_DRAFT_VERSION_16;
    xqc_init_list_head(&f->connection.pending_streams);
    xqc_init_list_head(&f->connection.pending_datagrams);
    for (unsigned i = 0; i < 2; i++) {
        f->wt[i].wt_conn = &f->connection;
        f->wt[i].session_id = 4 * i;
        f->wt[i].open = XQC_TRUE;
        f->wt[i].upper_layer_exists = XQC_TRUE;
        f->wt[i].application_protocol = (char *)"moqt-22";
        xqc_init_list_head(&f->wt[i].stream_list);
    }
    f->conn->proto_data = &f->h3;
    f->conn->dgram_data = &f->ctx;
    xqc_moqt_config_init(&f->config, XQC_MOQT_VERSION_DRAFT_22);
}

static void
moqt_wt_destroy(moqt_wt_fixture_t *f)
{
    for (unsigned i = 0; i < 2; i++) {
        xqc_moqt_session_t *s = f->session[i];
        if (!s) {
            continue;
        }
        f->wt[i].closed = XQC_TRUE;
        const xqc_wt_session_binding_t *binding = f->wt[i].binding;
        if (binding) {
            binding->closed(&f->wt[i], s);
        }
        while (s->streams) {
            xqc_wt_stream_base_t *wt = s->streams->wt_stream;
            if (!wt || !binding) {
                xqc_moqt_stream_callbacks.stream_close_notify(NULL, s->streams);
                continue;
            }
            const xqc_webtransport_stream_callbacks_t *cbs =
                &binding->stream_cbs;
            if (wt->bidi) {
                cbs->wt_bidistream_close_notify((void *)wt, &f->wt[i], NULL);
            } else {
                cbs->wt_unistream_close_notify((void *)wt, &f->wt[i], NULL);
            }
        }
        f->wt[i].binding = NULL;
        f->wt[i].binding_data = NULL;
        xqc_moqt_session_destroy(s);
        CU_ASSERT_PTR_NULL(f->wt[i].binding);
    }
    CU_ASSERT_PTR_EQUAL(f->conn->proto_data, &f->h3);
    CU_ASSERT_PTR_EQUAL(f->conn->dgram_data, &f->ctx);
    f->conn->proto_data = NULL;
    f->conn->dgram_data = NULL;
    f->conn->engine->eng_flag &= ~XQC_ENG_FLAG_RUNNING;
    xqc_engine_destroy(f->conn->engine);
}

static xqc_moqt_session_t *
moqt_wt_create(moqt_wt_fixture_t *f, unsigned i)
{
    f->session[i] = xqc_moqt_session_create_webtransport(&f->wt[i],
        &f->config, &moqt_wt_callbacks, f);
    return f->session[i];
}

void
xqc_test_moqt_webtransport(void)
{
    moqt_wt_fixture_t f;
    moqt_wt_init(&f);
    CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
    CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 1));
    CU_ASSERT_PTR_EQUAL(f.session[0]->conn, f.session[1]->conn);
    CU_ASSERT(f.session[0]->timer != f.session[1]->timer);
    CU_ASSERT_PTR_EQUAL(xqc_wt_session_get_binding_user_data(&f.wt[0]),
                       f.session[0]);
    CU_ASSERT_PTR_EQUAL(xqc_wt_session_get_binding_user_data(&f.wt[1]),
                       f.session[1]);
    CU_ASSERT_PTR_EQUAL(xqc_wt_session_get_callback_user_data(&f.wt[0]), &f);
    f.conn->dgram_mss = 1200;
    CU_ASSERT_EQUAL(xqc_moqt_transport_mss(f.session[1]), 1199);
    uint8_t datagram[1200] = {0};
    CU_ASSERT_EQUAL(xqc_moqt_transport_datagram(f.session[1], datagram,
        sizeof(datagram)), -XQC_EDGRAM_TOO_LARGE);
    xqc_moqt_object_t object = {.datagram = 1};
    xqc_int_t n = xqc_moqt_datagram_encode(1, &object, datagram,
                                           sizeof(datagram));
    CU_ASSERT_TRUE_FATAL(n > 0);
    f.wt[1].binding->dgram_cbs.dgram_read_notify(&f.wt[1], datagram,
        n, f.session[1], 0);
    CU_ASSERT_EQUAL(f.session[1]->wt_callback_depth, 0);
    CU_ASSERT_FALSE(f.session[1]->closed);
    /* A queued WT capsule delays CLOSE without losing its error code. */
    f.session[0]->wt_close_pending = 1;
    f.session[0]->wt_close_error = XQC_MOQT_UNAUTHORIZED;
    f.wt[0].send_len = 1;
    f.wt[0].binding->writable(&f.wt[0], f.session[0]);
    CU_ASSERT(f.session[0]->wt_close_pending && !f.wt[0].closed);
    CU_ASSERT_EQUAL(f.closed, 0);
    f.wt[0].send_len = 0;
    /* Draft-22 6.6: a WT close leaves the shared H3 connection usable. */
    f.wt[0].close_error = XQC_MOQT_UNAUTHORIZED;
    f.wt[0].closed = XQC_TRUE;
    xqc_wt_session_close_streams(&f.wt[0]);
    CU_ASSERT_PTR_NULL(f.wt[0].binding);
    CU_ASSERT_PTR_NULL(f.session[0]->wt_session);
    CU_ASSERT_EQUAL(xqc_moqt_transport_mss(f.session[0]), 0);
    CU_ASSERT(f.session[0]->closed && !f.session[1]->closed);
    CU_ASSERT_EQUAL(f.error, XQC_MOQT_UNAUTHORIZED);
    CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
    /* A hard capsule write failure releases the binding and its timer. */
    xqc_h3_stream_t h3 = {.flags = XQC_HTTP3_STREAM_FLAG_FIN_SENT};
    xqc_h3_request_t request = {.h3_stream = &h3};
    f.wt[1].request = &request;
    f.wt[1].send_len = 1;
    xqc_moqt_session_close(f.session[1], XQC_MOQT_INTERNAL_ERROR);
    CU_ASSERT(f.wt[1].closed && f.wt[1].close_notified);
    CU_ASSERT_EQUAL(f.wt[1].close_error, H3_INTERNAL_ERROR);
    CU_ASSERT_PTR_NULL(f.wt[1].binding);
    CU_ASSERT_EQUAL(f.session[1]->timer, -1);
    CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
    moqt_wt_destroy(&f);
}

void
xqc_test_moqt_webtransport_errors(void)
{
    moqt_wt_fixture_t f;
    moqt_wt_init(&f);
    CU_ASSERT_PTR_NULL(xqc_moqt_session_create_webtransport(NULL, &f.config,
        &moqt_wt_callbacks, &f));
    for (unsigned i = 0; i < 8; i++) {
        xqc_wt_session_t *wt = &f.wt[0];
        wt->closed = i == 0;
        wt->open = i != 1;
        wt->application_protocol = i == 2 ? NULL
            : i == 3 ? (char *)"moqt-18" : (char *)"moqt-22";
        f.connection.negotiated_version = i == 4
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16;
        xqc_list_head_t stream;
        if (i == 7) {
            xqc_list_add_tail(&stream, &wt->stream_list);
        }
        CU_ASSERT_PTR_NULL(xqc_moqt_session_create_webtransport(wt,
            i == 5 ? NULL : &f.config, i == 6 ? NULL : &moqt_wt_callbacks, &f));
        CU_ASSERT_PTR_NULL(wt->binding);
        xqc_init_list_head(&wt->stream_list);
    }
    CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
    CU_ASSERT_PTR_NULL(xqc_moqt_session_create_webtransport(&f.wt[0], &f.config,
        &moqt_wt_callbacks, &f));
    /* Destroying a binding from a callback must detach it even with queued I/O. */
    xqc_h3_stream_t connect = {.flags = XQC_HTTP3_STREAM_FLAG_FIN_SENT};
    xqc_h3_request_t request = {.h3_stream = &connect};
    f.wt[0].request = &request;
    f.wt[0].send_len = 1;
    f.session[0]->wt_callback_depth = 1;
    xqc_moqt_session_close(f.session[0], UINT64_MAX);
    CU_ASSERT_EQUAL(f.error, XQC_MOQT_INTERNAL_ERROR);
    CU_ASSERT_PTR_NULL(xqc_moqt_stream_allocate(f.session[0], NULL));
    xqc_wt_stream_base_t late = {.session = &f.wt[0]};
    CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_create_notify(
        (void *)&late, &f.wt[0], NULL), -XQC_ESTATE);
    xqc_moqt_session_destroy(f.session[0]);
    f.session[0] = NULL;
    CU_ASSERT_TRUE(f.wt[0].closed);
    CU_ASSERT_PTR_NULL(f.wt[0].binding);
    CU_ASSERT_PTR_NULL(f.wt[0].binding_data);
    moqt_wt_destroy(&f);
}

void
xqc_test_moqt_webtransport_compat(void)
{
    const unsigned versions[] = {XQC_WEBTRANSPORT_DRAFT_VERSION_16,
        XQC_WEBTRANSPORT_DRAFT_VERSION_7, XQC_WEBTRANSPORT_DRAFT_VERSION_2};
    for (size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        f.connection.negotiated_version = versions[i];
        if (versions[i] != XQC_WEBTRANSPORT_DRAFT_VERSION_16) {
            CU_ASSERT_PTR_NULL(moqt_wt_create(&f, 0));
        }
        f.session[0] = xqc_moqt_session_create_webtransport_compat(&f.wt[0],
            &f.config, &moqt_wt_callbacks, &f);
        f.session[1] = xqc_moqt_session_create_webtransport_compat(&f.wt[1],
            &f.config, &moqt_wt_callbacks, &f);
        CU_ASSERT_PTR_NOT_NULL_FATAL(f.session[0]);
        CU_ASSERT_PTR_NOT_NULL_FATAL(f.session[1]);
        f.wt[0].close_error = XQC_MOQT_UNAUTHORIZED;
        f.wt[0].closed = XQC_TRUE;
        xqc_wt_session_close_streams(&f.wt[0]);
        CU_ASSERT(f.session[0]->closed && !f.session[1]->closed);
        CU_ASSERT_EQUAL(f.error, XQC_MOQT_UNAUTHORIZED);
        CU_ASSERT_EQUAL(f.closed, 1);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_webtransport_compat_errors(void)
{
    for (unsigned variant = 0; variant < 8; variant++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        f.connection.negotiated_version = variant == 7 ? 0
            : variant == 2 || variant == 3 ? XQC_WEBTRANSPORT_DRAFT_VERSION_2
            : XQC_WEBTRANSPORT_DRAFT_VERSION_7;
        f.wt[0].closed = variant == 0;
        f.wt[0].open = variant != 1;
        f.wt[0].application_protocol = variant == 2 ? NULL
            : variant == 3 ? (char *)"moqt-18" : (char *)"moqt-22";
        xqc_wt_session_binding_t binding = {.closed = NULL};
        if (variant == 6) {
            f.wt[0].binding = &binding;
        }
        f.session[0] = xqc_moqt_session_create_webtransport_compat(&f.wt[0],
            variant == 4 ? NULL : &f.config,
            variant == 5 ? NULL : &moqt_wt_callbacks, &f);
        CU_ASSERT_PTR_NULL(f.session[0]);
        CU_ASSERT_EQUAL(f.closed, 0);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        f.wt[0].binding = NULL;
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_demo_origin(void)
{
    const char *origin = "https://moq.example";
    CU_ASSERT(xqc_demo_moqt_origin_allowed(origin, strlen(origin), origin));
    CU_ASSERT(xqc_demo_moqt_origin_allowed(origin, strlen(origin),
        "http://localhost:8080, https://moq.example\t"));
    CU_ASSERT(xqc_demo_moqt_origin_allowed("http://localhost:8080", 21,
        "http://localhost:8080,https://moq.example"));
}

void
xqc_test_moqt_demo_origin_errors(void)
{
    const char *origin = "https://moq.example";
    CU_ASSERT(!xqc_demo_moqt_origin_allowed(origin, strlen(origin), "*"));
    CU_ASSERT(!xqc_demo_moqt_origin_allowed("*", 1, "*"));
    CU_ASSERT(!xqc_demo_moqt_origin_allowed(origin, strlen(origin), ""));
    CU_ASSERT(!xqc_demo_moqt_origin_allowed(origin, strlen(origin), NULL));
    CU_ASSERT(!xqc_demo_moqt_origin_allowed(NULL, 0, origin));
    CU_ASSERT(!xqc_demo_moqt_origin_allowed("https://moq.example.evil", 24,
        origin));
}

static ssize_t
moqt_wt_send(xqc_h3_stream_t *h3, const unsigned char *bytes,
    size_t len, uint8_t fin)
{
    moqt_wt_fixture_t *f = h3->user_data;
    size_t amount = xqc_min(len, 1);
    memcpy(f->bytes + f->sent, bytes, amount);
    f->sent += amount;
    h3->stream->stream_send_offset += amount;
    return amount;
}

static xqc_int_t
moqt_wt_reset(xqc_h3_stream_t *h3, uint64_t error)
{
    ((moqt_wt_fixture_t *)h3->user_data)->reset_error = error;
    return XQC_OK;
}

static void
moqt_wt_stream(moqt_wt_fixture_t *f, xqc_wt_stream_base_t *wt,
    xqc_h3_stream_t *h3, xqc_stream_t *raw, xqc_bool_t receive)
{
    *raw = (xqc_stream_t){.stream_conn = f->conn,
        .stream_id = receive ? 3 : 2, .user_data = h3};
    *h3 = (xqc_h3_stream_t){.stream = raw, .user_data = f};
    *wt = (xqc_wt_stream_base_t){.session = &f->wt[0], .h3_stream = h3,
        .can_recv = receive, .can_send = !receive};
    CU_ASSERT_EQUAL(f->wt[0].binding->stream_cbs.wt_unistream_create_notify(
        (void *)wt, &f->wt[0], NULL), XQC_OK);
}

static xqc_int_t
moqt_wt_destroy_on_close(xqc_wt_session_t *wt, xqc_http_headers_t *headers,
    const xqc_cid_t *cid, void *data)
{
    moqt_wt_fixture_t *f = data;
    xqc_moqt_session_t *s = f->session[0];
    CU_ASSERT_PTR_NOT_NULL(s);
    if (!s) {
        return XQC_ERROR;
    }
    for (xqc_moqt_stream_t *st = s->streams; st; st = st->next) {
        CU_ASSERT(!st->reading && !st->writing && !st->active);
        if (st->reading || st->writing || st->active) {
            /* Fail the old implementation without spinning its destructor. */
            return XQC_ERROR;
        }
    }
    xqc_moqt_session_destroy(s);
    f->session[0] = NULL;
    f->destroyed++;
    return XQC_OK;
}

void
xqc_test_moqt_webtransport_close_reentrancy(void)
{
    for (unsigned draft07 = 0; draft07 < 2; draft07++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        f.connection.negotiated_version = draft07
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16;
        f.session[0] = xqc_moqt_session_create_webtransport_compat(&f.wt[0],
            &f.config, &moqt_wt_callbacks, &f);
        CU_ASSERT_PTR_NOT_NULL_FATAL(f.session[0]);
        xqc_stream_t raw;
        xqc_h3_stream_t h3;
        xqc_wt_stream_base_t wt;
        moqt_wt_stream(&f, &wt, &h3, &raw, XQC_TRUE);
        xqc_moqt_stream_t *st = wt.user_data;
        st->kind = XQC_MOQT_STREAM_CONTROL;
        f.session[0]->control_rx = st;
        f.session[0]->ready = 1;
        f.conn->engine->config->manually_triggered_send = 1;
        f.conn->conn_flag |= XQC_CONN_FLAG_HANDSHAKE_COMPLETED
            | XQC_CONN_FLAG_CAN_SEND_1RTT;
        f.conn->remote_settings.max_stream_data_bidi_remote = 4096;
        f.conn->conn_flow_ctl.fc_max_data_can_send = 4096;
        xqc_stream_t *transport = xqc_create_stream_with_conn(f.conn, 1,
            XQC_SVR_BID, NULL, NULL);
        CU_ASSERT_PTR_NOT_NULL_FATAL(transport);
        transport->stream_flow_ctl.fc_max_stream_data_can_send = 4096;
        xqc_h3_stream_t connect = {.stream = transport, .h3c = &f.h3,
            .log = f.conn->log};
        xqc_init_list_head(&connect.send_buf);
        xqc_h3_request_t request = {.h3_stream = &connect};
        f.wt[0].request = &request;
        wt.recv_fin = 1;
        /* Draft-22 6.3: FIN on the live control closes only this session. */
        CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_read_notify(
            (void *)&wt, &f.wt[0], NULL, 0, NULL), XQC_OK);
        CU_ASSERT(f.session[0]->closed && f.wt[0].closed);
        CU_ASSERT_EQUAL(f.error, XQC_MOQT_PROTOCOL_VIOLATION);
        CU_ASSERT_EQUAL(f.wt[0].close_error, XQC_MOQT_PROTOCOL_VIOLATION);
        CU_ASSERT_EQUAL(f.wt[0].send_len, 0);
        CU_ASSERT_EQUAL(f.closed, 1);
        CU_ASSERT(!st->reading && !st->active);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_webtransport_close_reentrancy_errors(void)
{
    for (unsigned queued = 0; queued < 2; queued++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 1));
        f.ctx.session_cbs.webtransport_session_close_notify =
            moqt_wt_destroy_on_close;
        xqc_stream_t raw;
        xqc_h3_stream_t h3;
        xqc_wt_stream_base_t wt;
        moqt_wt_stream(&f, &wt, &h3, &raw, XQC_TRUE);
        xqc_moqt_stream_t *st = wt.user_data;
        st->kind = XQC_MOQT_STREAM_CONTROL;
        f.session[0]->control_rx = st;
        f.session[0]->ready = 1;
        xqc_h3_stream_t connect = {.flags = XQC_HTTP3_STREAM_FLAG_FIN_SENT};
        xqc_h3_request_t request = {.h3_stream = &connect};
        f.wt[0].request = &request;
        f.wt[0].send_len = queued;
        f.session[0]->wt_callback_depth = queued;
        wt.recv_fin = 1;
        CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_read_notify(
            (void *)&wt, &f.wt[0], NULL, 0, NULL), XQC_OK);
        if (queued) {
            /* A nested writable must not bypass the enclosing binding hold. */
            CU_ASSERT(f.session[0]->wt_close_pending && !f.wt[0].closed);
            f.wt[0].binding->writable(&f.wt[0], f.session[0]);
            CU_ASSERT_EQUAL(f.destroyed, 0);
            CU_ASSERT(!f.wt[0].closed);
            f.session[0]->wt_callback_depth = 0;
            f.wt[0].binding->dgram_cbs.dgram_write_notify(&f.wt[0],
                f.session[0]);
        }
        CU_ASSERT_EQUAL(f.destroyed, 1);
        CU_ASSERT_PTR_NULL(f.session[0]);
        CU_ASSERT(f.wt[0].close_notified);
        CU_ASSERT_EQUAL(f.closed, 1);
        CU_ASSERT_EQUAL(f.error, XQC_MOQT_PROTOCOL_VIOLATION);
        CU_ASSERT(!f.session[1]->closed);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_webtransport_session_gone(void)
{
    /* WT draft-16 section 6: cleanup is not an application control reset. */
    for (unsigned variant = 0; variant < 8; variant++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 1));
        xqc_stream_t raw;
        xqc_h3_stream_t h3;
        xqc_wt_stream_base_t wt;
        xqc_bool_t stop = variant & 1;
        xqc_bool_t early_close = variant & 2;
        uint32_t error = variant & 4 ? XQC_MOQT_UNAUTHORIZED : 0;
        moqt_wt_stream(&f, &wt, &h3, &raw, !stop);
        xqc_moqt_stream_t *control = wt.user_data;
        control->kind = XQC_MOQT_STREAM_CONTROL;
        const xqc_webtransport_stream_callbacks_t *cbs =
            &f.wt[0].binding->stream_cbs;
        xqc_h3_stream_t connect = {.flags = XQC_HTTP3_STREAM_FLAG_FIN_SENT};
        xqc_h3_request_t request = {.h3_stream = &connect};
        f.wt[0].request = &request;
        xqc_wt_stream_notify_closing(&wt, stop, UINT64_C(0x170d7b68));
        CU_ASSERT(!f.session[0]->closed && !f.session[1]->closed);
        CU_ASSERT_EQUAL(f.closed, 0);
        if (f.session[0]->closed) {
            moqt_wt_destroy(&f);
            continue;
        }
        if (early_close) {
            CU_ASSERT_EQUAL(cbs->wt_unistream_close_notify(
                (void *)&wt, &f.wt[0], NULL), XQC_OK);
            CU_ASSERT(!f.session[0]->closed);
            CU_ASSERT_PTR_NULL(control->transport_stream);
            CU_ASSERT_PTR_NULL(control->wt_stream);
        }
        /* A later CLOSE supplies the error even if the control is gone. */
        unsigned char capsule[] = {0x68, 0x43, 4, 0, 0, 0, error};
        CU_ASSERT_EQUAL(xqc_wt_session_recv_capsules(&f.wt[0], capsule,
                            sizeof(capsule), XQC_TRUE), XQC_OK);
        CU_ASSERT_EQUAL(f.closed, 1);
        CU_ASSERT_EQUAL(f.error, error);
        CU_ASSERT(f.session[0]->closed && !f.session[1]->closed);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        if (!early_close) {
            CU_ASSERT_EQUAL(cbs->wt_unistream_close_notify(
                (void *)&wt, &f.wt[0], NULL), XQC_OK);
        }
        xqc_wt_session_close_streams(&f.wt[0]);
        CU_ASSERT_EQUAL(f.closed, 1);
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_webtransport_control_reset(void)
{
    /* MoQT draft-22 section 6.3: a live control still cannot be reset. */
    for (unsigned stop = 0; stop < 2; stop++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 1));
        xqc_stream_t raw;
        xqc_h3_stream_t h3;
        xqc_wt_stream_base_t wt;
        moqt_wt_stream(&f, &wt, &h3, &raw, !stop);
        ((xqc_moqt_stream_t *)wt.user_data)->kind = XQC_MOQT_STREAM_CONTROL;
        /* Suppress capsule I/O in this parser-only fixture. */
        f.wt[0].closed = XQC_TRUE;
        xqc_wt_stream_notify_closing(&wt, stop,
            UINT64_C(0x52e4a40fa8db) + XQC_MOQT_RESET_SESSION_CLOSED);
        CU_ASSERT_EQUAL(f.closed, 1);
        CU_ASSERT_EQUAL(f.error, XQC_MOQT_PROTOCOL_VIOLATION);
        CU_ASSERT(f.session[0]->closed && !f.session[1]->closed);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_webtransport_streams(void)
{
    moqt_wt_fixture_t f;
    moqt_wt_init(&f);
    CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
    CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 1));
    xqc_stream_t raw[3];
    xqc_h3_stream_t h3[3];
    xqc_wt_stream_base_t wt[3];
    const xqc_wt_stream_io_ops_t io = {.send = moqt_wt_send,
        .reset = moqt_wt_reset, .stop = moqt_wt_reset};
    raw[2] = (xqc_stream_t){.stream_conn = f.conn, .stream_id = 1,
                              .user_data = &h3[2]};
    h3[2] = (xqc_h3_stream_t){.stream = &raw[2], .user_data = &f};
    wt[2] = (xqc_wt_stream_base_t){.session = &f.wt[0], .h3_stream = &h3[2],
        .bidi = 1, .can_recv = 1, .can_send = 1, .io = &io};
    /* Draft-22 6.3: an early request waits in the bounded shared parser. */
    CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_bidistream_create_notify(
        (void *)&wt[2], &f.wt[0], NULL), XQC_OK);
    CU_ASSERT_FALSE(((xqc_moqt_stream_t *)wt[2].user_data)->discarded);
    uint8_t request_prefix = 0x80;
    CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_bidistream_read_notify(
        (void *)&wt[2], &f.wt[0], &request_prefix, 1, NULL), XQC_OK);
    CU_ASSERT_EQUAL(((xqc_moqt_stream_t *)wt[2].user_data)->rx.data_len, 1);
    CU_ASSERT_EQUAL(f.reset_error, 0);
    CU_ASSERT_PTR_EQUAL(raw[2].user_data, &h3[2]);
    CU_ASSERT(!f.session[0]->closed && !f.session[1]->closed);
    /* Keep both control slots available when a further bidi is refused. */
    f.session[0]->config.max_streams = f.session[0]->stream_count + 2;
    xqc_wt_stream_base_t excess = wt[2];
    excess.user_data = NULL;
    CU_ASSERT_EQUAL(xqc_wt_stream_notify_create(&excess), -XQC_ELIMIT);
    CU_ASSERT_PTR_NULL(excess.user_data);
    CU_ASSERT(excess.send_reset && excess.recv_stopped);
    CU_ASSERT_EQUAL(f.reset_error,
                    UINT64_C(0x52e4a40fa8db) + XQC_MOQT_RESET_EXCESSIVE_LOAD);
    CU_ASSERT_EQUAL(f.session[0]->stream_count, 1);
    xqc_moqt_transport_reset(wt[2].user_data, XQC_MOQT_RESET_CANCELLED);
    CU_ASSERT_TRUE(wt[2].send_reset && wt[2].recv_stopped);
    CU_ASSERT(!f.session[0]->closed && !f.session[1]->closed);
    f.session[0]->config.max_streams = f.config.max_streams;
    f.reset_error = 0;
    moqt_wt_stream(&f, &wt[0], &h3[0], &raw[0], XQC_FALSE);
    wt[0].io = &io;
    f.session[0]->config.max_streams = f.session[0]->stream_count;
    CU_ASSERT_PTR_NULL(xqc_moqt_stream_allocate(f.session[0], &raw[0]));
    excess = wt[0];
    excess.user_data = NULL;
    CU_ASSERT_EQUAL(xqc_wt_stream_notify_create(&excess), -XQC_ELIMIT);
    CU_ASSERT(excess.send_reset && !excess.recv_stopped);
    CU_ASSERT_PTR_NULL(excess.user_data);
    CU_ASSERT_EQUAL(f.session[0]->stream_count, 2);
    CU_ASSERT_FALSE(f.session[0]->closed);
    f.session[0]->config.max_streams = f.config.max_streams;
    wt[0].prefix_len = 2;
    memcpy(wt[0].prefix, "WT", 2);
    const char payload[] = "abc";
    size_t offset = 0;
    for (unsigned i = 0; i < 8 && offset < 3; i++) {
        ssize_t n = xqc_moqt_transport_send(wt[0].user_data, payload + offset,
                                             3 - offset, 0);
        CU_ASSERT_FATAL(n >= 0 || n == -XQC_EAGAIN);
        if (n > 0) {
            offset += n;
        }
    }
    CU_ASSERT_EQUAL(offset, 3);
    CU_ASSERT_EQUAL(f.sent, 5);
    CU_ASSERT_NSTRING_EQUAL(f.bytes, "WTabc", 5);
    CU_ASSERT_EQUAL(xqc_moqt_transport_offset(wt[0].user_data), 3);
    CU_ASSERT_PTR_EQUAL(raw[0].user_data, &h3[0]);
    xqc_moqt_stream_t *sent = wt[0].user_data;
    sent->wt_stream = NULL;
    CU_ASSERT_EQUAL(xqc_moqt_transport_send(sent, payload, 3, 0), -XQC_ESTATE);
    sent->wt_stream = &wt[0];
    sent->kind = XQC_MOQT_STREAM_SUBGROUP;
    sent->state.data.prefix_length = 3;
    f.conn->conn_flag |= XQC_CONN_FLAG_TLS_HSK_COMPLETED;
    f.conn->remote_settings.reset_stream_at = 1;
    xqc_moqt_transport_reset(sent, XQC_MOQT_RESET_CANCELLED);
    /* WT 4.4 maps error 1; MoQT 11.3.2 retains WT + identifying payload. */
    CU_ASSERT_EQUAL(f.reset_error, UINT64_C(0x52e4a40fa8db) + 1);
    CU_ASSERT_EQUAL(raw[0].reset_at.send_size, 5);
    f.reset_error = 0;
    wt[0].send_reset = XQC_FALSE;
    f.session[0]->closed = 1;
    xqc_moqt_transport_reset(sent, XQC_MOQT_RESET_CANCELLED);
    CU_ASSERT_EQUAL(f.reset_error, 0);
    f.session[0]->closed = 0;
    sent->kind = XQC_MOQT_STREAM_UNCLASSIFIED;
    moqt_wt_stream(&f, &wt[1], &h3[1], &raw[1], XQC_TRUE);
    uint8_t wire[8];
    xqc_moqt_message_t setup = {.type = XQC_MOQT_MSG_SETUP};
    int len = xqc_moqt_frame_encode(&setup, wire, sizeof(wire));
    f.session[0]->started = f.session[0]->setup_sent = 1;
    for (int i = 0; i < len; i++) {
        CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_read_notify(
            (void *)&wt[1], &f.wt[0], wire + i, 1, NULL), XQC_OK);
        CU_ASSERT_EQUAL(f.ready, i == len - 1);
    }
    CU_ASSERT_EQUAL(f.setups, 1);
    wt[1].io = &io;
    f.session[0]->config.max_streams = f.session[0]->stream_count;
    excess = wt[1];
    excess.user_data = NULL;
    CU_ASSERT_EQUAL(xqc_wt_stream_notify_create(&excess), -XQC_ELIMIT);
    CU_ASSERT_TRUE(excess.recv_stopped);
    CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_read_notify(
        (void *)&excess, &f.wt[0], wire, len, NULL), XQC_OK);
    CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_closing_notify(
        (void *)&excess, &f.wt[0], NULL), XQC_OK);
    f.session[0]->config.max_streams = f.config.max_streams;
    /* An unfinished raw stream disappears when its transport is destroyed. */
    CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_close_notify(
        (void *)&wt[1], &f.wt[0], NULL), XQC_OK);
    CU_ASSERT(f.session[0]->closed && !f.session[1]->closed);
    CU_ASSERT_PTR_NULL(f.session[0]->wt_session);
    f.wt[0].closed = XQC_TRUE;
    CU_ASSERT_EQUAL(xqc_wt_stream_notify_read(&wt[1], wire, 1, 1), 1);
    CU_ASSERT_TRUE(wt[1].recv_fin);
    moqt_wt_destroy(&f);
}

void
xqc_test_moqt_webtransport_setup_errors(void)
{
    /* Draft-22 9.1.1/9.1.2 forbid both options on a WT session. */
    for (unsigned i = 0; i < 2; i++) {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        xqc_moqt_kv_t option = {.type = i ? XQC_MOQT_OPT_AUTHORITY
                                         : XQC_MOQT_OPT_PATH};
        option.value.bytes = i ? (struct iovec){"localhost", 9}
                               : (struct iovec){"/", 1};
        f.config.setup_options = &option;
        f.config.setup_option_count = 1;
        CU_ASSERT_PTR_NULL(moqt_wt_create(&f, 0));
        f.config.setup_option_count = 0;
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 0));
        CU_ASSERT_PTR_NOT_NULL_FATAL(moqt_wt_create(&f, 1));
        xqc_stream_t raw;
        xqc_h3_stream_t h3;
        xqc_wt_stream_base_t wt;
        moqt_wt_stream(&f, &wt, &h3, &raw, XQC_TRUE);
        uint8_t body[32], wire[64];
        int len = xqc_moqt_kv_encode(&option, 0, body, sizeof(body));
        xqc_moqt_message_t setup = {.type = XQC_MOQT_MSG_SETUP,
            .body = {body, len}};
        len = xqc_moqt_frame_encode(&setup, wire, sizeof(wire));
        /* The fixture tests parsing; real CLOSE capsules are endpoint tests. */
        f.wt[0].closed = XQC_TRUE;
        CU_ASSERT_EQUAL(f.wt[0].binding->stream_cbs.wt_unistream_read_notify(
            (void *)&wt, &f.wt[0], wire, len, NULL), XQC_OK);
        CU_ASSERT_EQUAL(f.error, i ? XQC_MOQT_INVALID_AUTHORITY
                                   : XQC_MOQT_INVALID_PATH);
        CU_ASSERT(f.session[0]->closed && !f.session[1]->closed);
        CU_ASSERT_EQUAL(f.setups, 0);
        CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        moqt_wt_destroy(&f);
    }
}

static uint64_t
moqt_wt_relay_setup(xqc_moqt_relay_peer_t *peer,
    const xqc_moqt_setup_t *setup, void *data)
{
    return 0;
}

static xqc_int_t
moqt_wt_relay_authorize(xqc_moqt_relay_peer_t *peer,
    const xqc_moqt_message_t *message, const xqc_moqt_message_t *candidate,
    uint64_t *error, void *data)
{
    return XQC_OK;
}

static xqc_int_t
moqt_wt_relay_forward(xqc_moqt_relay_peer_t *peer,
    xqc_moqt_message_t *message, void *data)
{
    return XQC_OK;
}

static const xqc_moqt_relay_callbacks_t moqt_wt_relay_callbacks = {
    .on_setup = moqt_wt_relay_setup,
    .on_authorize = moqt_wt_relay_authorize,
    .on_forward = moqt_wt_relay_forward,
};

void
xqc_test_moqt_webtransport_relay_compat(void)
{
    for (unsigned version = XQC_WEBTRANSPORT_DRAFT_VERSION_7;
         version <= XQC_WEBTRANSPORT_DRAFT_VERSION_16; version++)
    {
        moqt_wt_fixture_t f;
        moqt_wt_init(&f);
        f.connection.negotiated_version = version;
        xqc_moqt_relay_config_t config;
        xqc_moqt_relay_config_init(&config);
        xqc_moqt_relay_t *r = xqc_moqt_relay_create(&config,
            &moqt_wt_relay_callbacks);
        CU_ASSERT_PTR_NOT_NULL_FATAL(r);
        size_t baseline = xqc_moqt_relay_stats(r)->bytes;
        struct iovec scope = {"test", 4};
        if (version == XQC_WEBTRANSPORT_DRAFT_VERSION_7) {
            CU_ASSERT_PTR_NULL(xqc_moqt_relay_peer_create_webtransport(r,
                &f.wt[0], &f.config, &scope, &f));
            CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
        }
        xqc_moqt_relay_peer_t *peers[2];
        for (unsigned i = 0; i < 2; i++) {
            peers[i] = xqc_moqt_relay_peer_create_webtransport_compat(r,
                &f.wt[i], &f.config, &scope, &f);
            CU_ASSERT_PTR_NOT_NULL_FATAL(peers[i]);
            CU_ASSERT_PTR_EQUAL(f.wt[i].binding_data,
                xqc_moqt_relay_peer_session(peers[i]));
        }
        for (unsigned i = 0; i < 2; i++) {
            f.wt[i].closed = XQC_TRUE;
            xqc_wt_session_close_streams(&f.wt[i]);
            xqc_moqt_relay_peer_destroy(peers[i]);
            xqc_moqt_relay_process(r, xqc_monotonic_timestamp());
            CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->peers, 1 - i);
            if (!i) {
                CU_ASSERT_PTR_NOT_NULL(f.wt[1].binding);
                CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
            }
        }
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
        xqc_moqt_relay_destroy(r);
        moqt_wt_destroy(&f);
    }
}

void
xqc_test_moqt_webtransport_relay_compat_errors(void)
{
    moqt_wt_fixture_t f;
    moqt_wt_init(&f);
    f.connection.negotiated_version = XQC_WEBTRANSPORT_DRAFT_VERSION_7;
    xqc_moqt_relay_config_t config;
    xqc_moqt_relay_config_init(&config);
    config.max_peers = 1;
    xqc_moqt_relay_t *r = xqc_moqt_relay_create(&config,
        &moqt_wt_relay_callbacks);
    CU_ASSERT_PTR_NOT_NULL_FATAL(r);
    size_t baseline = xqc_moqt_relay_stats(r)->bytes;
    struct iovec scope = {"test", 4};
    for (unsigned i = 0; i < 7; i++) {
        xqc_moqt_kv_t path = {.type = XQC_MOQT_OPT_PATH,
            .value.bytes = {"/moqt", 5}};
        f.wt[0].closed = i == 0;
        f.wt[0].application_protocol = i == 1 ? (char *)"moqt-18"
                                              : (char *)"moqt-22";
        f.connection.negotiated_version = i == 2 ? 0
            : XQC_WEBTRANSPORT_DRAFT_VERSION_7;
        f.config.setup_options = i == 3 ? &path : NULL;
        f.config.setup_option_count = i == 3;
        CU_ASSERT_PTR_NULL(xqc_moqt_relay_peer_create_webtransport_compat(r,
            i == 4 ? NULL : &f.wt[0], i == 5 ? NULL : &f.config,
            i == 6 ? NULL : &scope, &f));
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->peers, 0);
        CU_ASSERT_PTR_NULL(f.wt[0].binding);
    }
    xqc_moqt_relay_peer_t *peer =
        xqc_moqt_relay_peer_create_webtransport_compat(r, &f.wt[0],
            &f.config, &scope, &f);
    CU_ASSERT_PTR_NOT_NULL_FATAL(peer);
    size_t bytes = xqc_moqt_relay_stats(r)->bytes;
    CU_ASSERT_PTR_NULL(xqc_moqt_relay_peer_create_webtransport_compat(r,
        &f.wt[1], &f.config, &scope, &f));
    CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, bytes);
    CU_ASSERT_PTR_NOT_NULL(f.wt[0].binding);
    f.wt[0].closed = XQC_TRUE;
    xqc_wt_session_close_streams(&f.wt[0]);
    xqc_moqt_relay_peer_destroy(peer);
    xqc_moqt_relay_process(r, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
    xqc_moqt_relay_destroy(r);
    moqt_wt_destroy(&f);
}

void
xqc_test_moqt_webtransport_relay(void)
{
    moqt_wt_fixture_t f;
    moqt_wt_init(&f);
    xqc_moqt_relay_config_t config;
    xqc_moqt_relay_config_init(&config);
    xqc_moqt_relay_t *r = xqc_moqt_relay_create(&config,
                                                 &moqt_wt_relay_callbacks);
    CU_ASSERT_PTR_NOT_NULL_FATAL(r);
    size_t baseline = xqc_moqt_relay_stats(r)->bytes;
    struct iovec scope = {"test", 4};
    xqc_moqt_relay_peer_t *peers[2];
    for (unsigned i = 0; i < 2; i++) {
        peers[i] = xqc_moqt_relay_peer_create_webtransport(r, &f.wt[i],
                                                            &f.config,
                                                            &scope, &f);
        CU_ASSERT_PTR_NOT_NULL_FATAL(peers[i]);
        CU_ASSERT_PTR_EQUAL(f.wt[i].binding_data,
                            xqc_moqt_relay_peer_session(peers[i]));
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->peers, i + 1);
    }
    for (unsigned i = 0; i < 2; i++) {
        f.wt[i].closed = XQC_TRUE;
        xqc_wt_session_close_streams(&f.wt[i]);
        xqc_moqt_relay_peer_destroy(peers[i]);
        xqc_moqt_relay_process(r, xqc_monotonic_timestamp());
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->peers, 1 - i);
        CU_ASSERT_PTR_NULL(f.wt[i].binding);
        if (!i) {
            CU_ASSERT_PTR_NOT_NULL(f.wt[1].binding);
            CU_ASSERT_EQUAL(xqc_conn_get_errno(f.conn), 0);
        }
    }
    CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
    xqc_moqt_relay_destroy(r);
    moqt_wt_destroy(&f);
}

void
xqc_test_moqt_webtransport_relay_errors(void)
{
    moqt_wt_fixture_t f;
    moqt_wt_init(&f);
    xqc_moqt_relay_config_t config;
    xqc_moqt_relay_config_init(&config);
    config.max_peers = 1;
    xqc_moqt_relay_t *r = xqc_moqt_relay_create(&config,
                                                 &moqt_wt_relay_callbacks);
    CU_ASSERT_PTR_NOT_NULL_FATAL(r);
    size_t baseline = xqc_moqt_relay_stats(r)->bytes;
    struct iovec scope = {"test", 4};
    CU_ASSERT_PTR_NULL(xqc_moqt_relay_peer_create_webtransport(r, NULL,
        &f.config, &scope, &f));
    for (unsigned i = 0; i < 3; i++) {
        xqc_moqt_kv_t option = {.type = XQC_MOQT_OPT_PATH,
            .value.bytes = {"/", 1}};
        f.config.setup_options = i == 1 ? &option : NULL;
        f.config.setup_option_count = i == 1;
        f.wt[0].application_protocol = i == 0 ? (char *)"moqt-18"
                                              : (char *)"moqt-22";
        CU_ASSERT_PTR_NULL(xqc_moqt_relay_peer_create_webtransport(r, &f.wt[0],
            &f.config, i == 2 ? NULL : &scope, &f));
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->peers, 0);
        CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
        CU_ASSERT_PTR_NULL(f.wt[0].binding);
    }
    xqc_moqt_relay_peer_t *peer = xqc_moqt_relay_peer_create_webtransport(r,
        &f.wt[0], &f.config, &scope, &f);
    CU_ASSERT_PTR_NOT_NULL_FATAL(peer);
    size_t bytes = xqc_moqt_relay_stats(r)->bytes;
    CU_ASSERT_PTR_NULL(xqc_moqt_relay_peer_create_webtransport(r, &f.wt[1],
        &f.config, &scope, &f));
    CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->peers, 1);
    CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, bytes);
    f.wt[0].closed = XQC_TRUE;
    xqc_wt_session_close_streams(&f.wt[0]);
    xqc_moqt_relay_peer_destroy(peer);
    xqc_moqt_relay_process(r, xqc_monotonic_timestamp());
    CU_ASSERT_EQUAL(xqc_moqt_relay_stats(r)->bytes, baseline);
    xqc_moqt_relay_destroy(r);
    moqt_wt_destroy(&f);
}
