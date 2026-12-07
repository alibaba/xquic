/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */
#include <CUnit/CUnit.h>
#include "xqc_common_test.h"
#include "xqc_webtransport_version_test.h"
#include "src/webtransport/xqc_webtransport_ctx.h"
#include "src/webtransport/xqc_webtransport_conn.h"
#include "src/webtransport/xqc_webtransport_session.h"
#include "src/webtransport/xqc_webtransport_stream.h"
#include "src/webtransport/xqc_webtransport_request_adapter.h"
#include "src/http3/xqc_h3_ctx.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_stream.h"
#include "src/http3/xqc_h3_request.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_conn.h"

#define WT_TEST_SETTING_07 UINT64_C(0xc671706a)
#define WT_TEST_SETTING_16 UINT64_C(0x2c7cf000)

static int version_creates, version_closes, version_accepts;
static xqc_http_headers_t *version_response;
static size_t version_resp_count;
static char version_resp_name[2][40];
static char version_resp_value[2][16];
static xqc_log_t version_log;

typedef enum {
    WT_RESPONSE_FEEDBACK_MISSING,
    WT_RESPONSE_FEEDBACK_PRESENT,
    WT_RESPONSE_FEEDBACK_DISABLED,
    WT_RESPONSE_VERSION_MIXED_CASE,
    WT_RESPONSE_BEFORE_ENCODE_ERROR,
    WT_RESPONSE_AFTER_ENCODE_ERROR,
} version_response_case_t;

static xqc_wt_conn_t *version_conn(xqc_wt_ctx_t *ctx,
    xqc_h3_conn_t *h3c, xqc_connection_t *transport,
    xqc_webtransport_draft_version_t version);
static void version_peer_settings(xqc_wt_conn_t *conn,
    xqc_bool_t draft07, xqc_bool_t draft16);
static xqc_h3_conn_t *version_engine(
    xqc_webtransport_draft_version_t version, xqc_bool_t client);
static xqc_h3_conn_t *version_engine_sessions(
    xqc_webtransport_draft_version_t version, xqc_bool_t client,
    uint64_t max_sessions);
static xqc_h3_request_t *version_request(xqc_h3_conn_t *h3c,
    const char *protocol);
static void version_headers(xqc_h3_request_t *request,
    const char **names, const char **values, size_t count);
static xqc_wt_session_t *version_capsule_session(xqc_wt_ctx_t *ctx,
    xqc_h3_conn_t *h3c, xqc_connection_t *transport);
static void version_client_response(const char *status);
static void version_protocol_response(const char *value,
    const char *expected, xqc_bool_t duplicate);
static int version_accept(xqc_wt_session_t *session,
    xqc_http_headers_t *headers, xqc_http_headers_t *response, void *data);
static int version_created(xqc_wt_session_t *session,
    xqc_http_headers_t *headers, const xqc_cid_t *cid, void *data);
static int version_closed(xqc_wt_session_t *session,
    xqc_http_headers_t *headers, const xqc_cid_t *cid, void *data);
static void version_response_feedback(version_response_case_t test_case);
static int version_context_accept(xqc_wt_session_t *session,
    xqc_http_headers_t *headers, xqc_http_headers_t *response, void *data);
static int version_context_created(xqc_wt_session_t *session,
    xqc_http_headers_t *headers, const xqc_cid_t *cid, void *data);
static int version_context_closed(xqc_wt_session_t *session,
    xqc_http_headers_t *headers, const xqc_cid_t *cid, void *data);
static void version_context_callbacks(xqc_h3_conn_t *h3c);

static int
version_accept(xqc_wt_session_t *session, xqc_http_headers_t *headers,
    xqc_http_headers_t *response, void *data)
{
    version_accepts++;
    /* Value-capture the default response for header assertions; the
     * argument points at stack storage valid only inside this callback. */
    version_resp_count = 0;
    if (response->count <= 2) {
        version_resp_count = response->count;
        for (size_t i = 0; i < response->count; i++) {
            size_t n = xqc_min(response->headers[i].name.iov_len,
                               sizeof(version_resp_name[0]) - 1);
            memcpy(version_resp_name[i],
                   response->headers[i].name.iov_base, n);
            version_resp_name[i][n] = '\0';
            n = xqc_min(response->headers[i].value.iov_len,
                        sizeof(version_resp_value[0]) - 1);
            memcpy(version_resp_value[i],
                   response->headers[i].value.iov_base, n);
            version_resp_value[i][n] = '\0';
        }
    }
    if (version_response) {
        *response = *version_response;
    }
    return 1;
}

void
xqc_test_wt_server_response_status(void)
{
    /* RFC 9114 Sections 4.3, 4.3.2; draft-16 Section 3.2. */
    const char *values[] = {"200", "201", "299", "403", "2ab", "20", "600",
                           "100", "200", "200", "200", "200"};
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        xqc_h3_conn_t *h3c = version_engine(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
        xqc_http_header_t fields[2] = {
            {.name = {(void *)":status", 7},
             .value = {(void *)values[i], strlen(values[i])}},
            {.name = {(void *)":status", 7}, .value = {(void *)"200", 3}},
        };
        xqc_http_headers_t response = {
            .headers = fields, .count = i >= 8 ? i == 9 ? 0 : 2 : 1,
        };
        if (i >= 10) {
            fields[1].name.iov_base = i == 10 ? (void *)":method"
                                             : (void *)":unknown";
            fields[1].name.iov_len = i == 10 ? 7 : 8;
        }
        version_response = &response;
        xqc_h3_request_t *request = version_request(h3c, "webtransport-h3");
        CU_ASSERT_PTR_NOT_NULL_FATAL(request);
        CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
        version_response = NULL;
        xqc_wt_session_t *session = xqc_wt_conn_find_session(
            conn, request->h3_stream->stream_id);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(version_creates == (i < 3));
        CU_ASSERT(session->open == (i < 3));
        if (i < 4) {
            CU_ASSERT(xqc_wt_session_get_response_status(session)
                      == (unsigned)atoi(values[i]));
        } else {
            CU_ASSERT(session->closed);
            CU_ASSERT(session->close_error == H3_INTERNAL_ERROR);
            CU_ASSERT(request->header_sent == 0);
        }
        xqc_engine_destroy(h3c->conn->engine);
    }
}

void
xqc_test_wt_pending_session_limit(void)
{
    /* Count pending CONNECTs even before peer SETTINGS (draft-16 §5.1). */
    xqc_h3_conn_t *h3c = version_engine(
        XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    xqc_h3_request_t *first = version_request(h3c, "webtransport-h3");
    xqc_h3_request_t *second = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(first);
    CU_ASSERT_PTR_NOT_NULL_FATAL(second);
    CU_ASSERT(xqc_h3_request_on_recv_header(first) == XQC_OK);
    CU_ASSERT(xqc_h3_request_on_recv_header(second) == XQC_OK);
    CU_ASSERT(conn->session_count == 1 && version_creates == 0);
    CU_ASSERT_PTR_NULL(xqc_wt_conn_find_session(
        conn, second->h3_stream->stream_id));
    CU_ASSERT(second->h3_stream->stream->stream_err == H3_REQUEST_REJECTED);
    version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
    CU_ASSERT(version_creates == 1);
    xqc_wt_session_notify_closed(xqc_wt_conn_find_session(
        conn, first->h3_stream->stream_id));
    xqc_h3_request_t *third = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(third);
    CU_ASSERT(xqc_h3_request_on_recv_header(third) == XQC_OK);
    CU_ASSERT(version_creates == 2);
    xqc_engine_destroy(h3c->conn->engine);
}

static int
version_created(xqc_wt_session_t *session, xqc_http_headers_t *headers,
    const xqc_cid_t *cid, void *data)
{
    version_creates++;
    CU_ASSERT(session->open);
    CU_ASSERT(!session->closed);
    return XQC_OK;
}

static int
version_closed(xqc_wt_session_t *session, xqc_http_headers_t *headers,
    const xqc_cid_t *cid, void *data)
{
    CU_ASSERT_PTR_NULL(headers);
    version_closes++;
    CU_ASSERT(session->closed);
    return XQC_OK;
}

static int version_context_marker, version_context_result;

static int
version_context_accept(xqc_wt_session_t *session, xqc_http_headers_t *headers,
    xqc_http_headers_t *response, void *data)
{
    CU_ASSERT_PTR_EQUAL(data, &version_context_marker);
    CU_ASSERT(!session->open);
    if (version_context_result == 1) {
        CU_ASSERT_PTR_NULL(xqc_wt_session_get_user_data(session));
        CU_ASSERT(xqc_wt_session_set_user_data(session, headers) == XQC_OK);
    }
    version_accept(session, headers, response, data);
    return version_context_result;
}

static int
version_context_created(xqc_wt_session_t *session, xqc_http_headers_t *headers,
    const xqc_cid_t *cid, void *data)
{
    CU_ASSERT_PTR_EQUAL(data, &version_context_marker);
    CU_ASSERT_PTR_EQUAL(xqc_wt_session_get_user_data(session), headers);
    return version_created(session, headers, cid, data);
}

static int
version_context_closed(xqc_wt_session_t *session, xqc_http_headers_t *headers,
    const xqc_cid_t *cid, void *data)
{
    CU_ASSERT_PTR_EQUAL(data, &version_context_marker);
    CU_ASSERT_PTR_EQUAL(xqc_wt_session_get_user_data(session),
                        &session->request->h3_header[XQC_H3_REQUEST_HEADER]);
    CU_ASSERT(xqc_wt_session_set_user_data(session, NULL) == XQC_OK);
    xqc_wt_session_notify_closed(session);
    return version_closed(session, headers, cid, data);
}

static void
version_context_callbacks(xqc_h3_conn_t *h3c)
{
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    xqc_h3_conn_set_user_data(h3c, &version_context_marker);
    conn->ctx->session_cbs.webtransport_will_create_session_notify =
        version_context_accept;
    conn->ctx->session_cbs.webtransport_session_create_notify =
        version_context_created;
    conn->ctx->session_cbs.webtransport_session_close_notify =
        version_context_closed;
    version_context_result = 1;
}

void
xqc_test_wt_session_user_data(void)
{
    CU_ASSERT_PTR_NULL(xqc_wt_session_get_user_data(NULL));
    CU_ASSERT(xqc_wt_session_set_user_data(NULL, NULL) == -XQC_EPARAM);
    for (unsigned legacy = 0; legacy < 2; legacy++) {
        xqc_h3_conn_t *h3c = version_engine(legacy
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        version_context_callbacks(h3c);
        version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
        xqc_wt_session_t *first = NULL;
        for (unsigned i = 0; i < 2; i++) {
            xqc_h3_request_t *request = version_request(h3c,
                legacy ? "webtransport" : "webtransport-h3");
            CU_ASSERT_PTR_NOT_NULL_FATAL(request);
            CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
            xqc_wt_session_t *session = xqc_wt_conn_find_session(
                conn, request->h3_stream->stream_id);
            CU_ASSERT_PTR_NOT_NULL_FATAL(session);
            void *context = xqc_wt_session_get_user_data(session);
            CU_ASSERT_PTR_NOT_NULL(context);
            CU_ASSERT(xqc_wt_session_set_user_data(session,
                        &version_context_marker) == XQC_OK);
            CU_ASSERT_PTR_EQUAL(xqc_wt_session_get_user_data(session),
                                &version_context_marker);
            CU_ASSERT(xqc_wt_session_set_user_data(session, context) == XQC_OK);
            if (i == 0) {
                first = session;
                xqc_wt_session_notify_closed(first);
                CU_ASSERT_PTR_NULL(xqc_wt_session_get_user_data(first));
                xqc_wt_session_notify_closed(first);
                CU_ASSERT(version_closes == 1);
            } else {
                CU_ASSERT_PTR_NOT_EQUAL(session, first);
                CU_ASSERT_PTR_NULL(xqc_wt_session_get_user_data(first));
            }
        }
        CU_ASSERT(version_accepts == 2 && version_creates == 2);
        xqc_engine_destroy(h3c->conn->engine);
        CU_ASSERT(version_closes == 2);
    }
}

void
xqc_test_wt_session_user_data_failures(void)
{
    for (unsigned mode = 0; mode < 12; mode++) {
        unsigned scenario = mode % 6, legacy = mode / 6;
        xqc_h3_conn_t *h3c = version_engine(legacy
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        version_context_callbacks(h3c);
        version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
        xqc_http_header_t fields[] = {
            {.name = {(void *)":status", 7},
             .value = {(void *)(scenario == 0 ? "403"
                               : scenario == 1 ? "100" : "200"), 3}},
            {.name = {(void *)"keep-alive", 10},
             .value = {(void *)"close", 5}},
        };
        xqc_http_headers_t response = {
            .headers = fields, .count = scenario == 2 ? 2 : 1,
        };
        version_response = &response;
        if (scenario == 3) {
            version_context_result = 0;
        } else if (scenario == 4) {
            conn->ctx->session_cbs.webtransport_will_create_session_notify =
                NULL;
        }
        xqc_h3_request_t *request = version_request(h3c,
            legacy ? "webtransport" : "webtransport-h3");
        CU_ASSERT_PTR_NOT_NULL_FATAL(request);
        if (scenario == 5) {
            ((char *)request->h3_header[0].headers[4].value.iov_base)[0] = 'x';
        }
        xqc_int_t ret = xqc_h3_request_on_recv_header(request);
        xqc_wt_session_t *session = xqc_wt_conn_find_session(
            conn, request->h3_stream->stream_id);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(!session->open && version_creates == 0);
        if (scenario == 2) {
            CU_ASSERT(ret == -XQC_H3_INVALID_HEADER);
            CU_ASSERT(version_accepts == 1 && version_closes == 0);
            /* The first read consumed the request headers, even on failure. */
            ret = xqc_wt_request_read(request, XQC_REQ_NOTIFY_READ_HEADER,
                                       session);
            CU_ASSERT(ret == -XQC_H3_DECODE_ERROR);
            CU_ASSERT(version_accepts == 1 && version_creates == 0);
        } else {
            CU_ASSERT(ret == XQC_OK);
        }
        version_response = NULL;
        xqc_engine_destroy(h3c->conn->engine);
        CU_ASSERT(version_closes == (scenario < 3));
        CU_ASSERT(version_accepts == (scenario < 4));
    }
}

static xqc_wt_conn_t *
version_conn(xqc_wt_ctx_t *ctx, xqc_h3_conn_t *h3c,
    xqc_connection_t *transport, xqc_webtransport_draft_version_t version)
{
    memset(ctx, 0, sizeof(*ctx));
    memset(h3c, 0, sizeof(*h3c));
    memset(transport, 0, sizeof(*transport));
    ctx->settings.draft_version = version;
    ctx->settings.max_sessions_count = 1;
    ctx->settings.enable_datagram = XQC_TRUE;
    h3c->conn = transport;
    h3c->log = &version_log;
    transport->log = &version_log;
    transport->conn_type = XQC_CONN_TYPE_SERVER;
    transport->local_settings.max_datagram_frame_size = 1200;
    transport->remote_settings.max_datagram_frame_size = 1200;
    transport->local_settings.reset_stream_at = XQC_TRUE;
    transport->remote_settings.reset_stream_at = XQC_TRUE;
    xqc_wt_conn_t *conn = xqc_wt_conn_create(h3c);
    if (conn) {
        conn->ctx = ctx;
    }
    return conn;
}

static void
version_peer_settings(xqc_wt_conn_t *conn, xqc_bool_t draft07,
    xqc_bool_t draft16)
{
    xqc_h3_setting_t settings[] = {
        {0x08, 1}, {0x33, 1}, {WT_TEST_SETTING_07, draft07},
        {WT_TEST_SETTING_16, draft16},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(conn->h3_conn, settings, 4, NULL)
              == XQC_H3_SETTINGS_ACCEPT);
}

void
xqc_test_wt_version_negotiation(void)
{
    /* Draft-16 Section 7.1: selection is independent of SETTINGS ordering. */
    for (unsigned order = 0; order < 2; order++) {
        xqc_wt_ctx_t ctx;
        xqc_h3_conn_t h3c;
        xqc_connection_t transport;
        xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                           XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_h3_setting_t settings[] = {
            {order ? WT_TEST_SETTING_07 : WT_TEST_SETTING_16, 1},
            {order ? WT_TEST_SETTING_16 : WT_TEST_SETTING_07, 1},
            {0x33, 1},
        };
        CU_ASSERT(!xqc_wt_conn_requirements_met(conn));
        CU_ASSERT(xqc_wt_conn_peer_settings(&h3c, settings, 3, NULL)
                  == XQC_H3_SETTINGS_ACCEPT);
        CU_ASSERT(conn->negotiated_version
                  == XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT(xqc_wt_conn_requirements_met(conn));
        xqc_wt_session_t *session = xqc_wt_session_init(0, conn, NULL);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(session->wt_conn->negotiated_version
                  == XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        xqc_wt_conn_destroy(conn);
    }
}

void
xqc_test_wt_version_legacy(void)
{
    /* Draft-07 Sections 3.1, 6: highest revision, no reset dependency. */
    for (unsigned local = 0; local < 2; local++) {
        for (unsigned peer = 0; peer < 4; peer++) {
            xqc_wt_ctx_t ctx;
            xqc_h3_conn_t h3c;
            xqc_connection_t transport;
            xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                local ? XQC_WEBTRANSPORT_DRAFT_VERSION_16
                      : XQC_WEBTRANSPORT_DRAFT_VERSION_7);
            CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
            transport.local_settings.reset_stream_at = XQC_FALSE;
            transport.remote_settings.reset_stream_at = XQC_FALSE;
            version_peer_settings(conn, peer & 1, (peer >> 1) & 1);
            unsigned selected = local && (peer & 2)
                ? XQC_WEBTRANSPORT_DRAFT_VERSION_16
                : (peer & 1) ? XQC_WEBTRANSPORT_DRAFT_VERSION_7 : 0;
            CU_ASSERT(conn->negotiated_version == selected);
            CU_ASSERT(xqc_wt_conn_requirements_met(conn)
                      == (selected == XQC_WEBTRANSPORT_DRAFT_VERSION_7));
            CU_ASSERT(!conn->flow_control_enabled);
            if (selected == XQC_WEBTRANSPORT_DRAFT_VERSION_7) {
                CU_ASSERT(h3c.flags & XQC_H3_CONN_FLAG_WEBTRANSPORT);
                transport.remote_settings.max_datagram_frame_size = 0;
                CU_ASSERT(!xqc_wt_conn_requirements_met(conn));
                transport.remote_settings.max_datagram_frame_size = 1200;
                transport.conn_type = XQC_CONN_TYPE_CLIENT;
                conn->peer_connect = XQC_FALSE;
                CU_ASSERT(!xqc_wt_conn_requirements_met(conn));
            }
            xqc_wt_conn_destroy(conn);
        }
    }
}

void
xqc_test_wt_version_prerequisites(void)
{
    /* Section 3: a selected draft-16 must not silently downgrade to 07. */
    for (int missing = 0; missing < 4; missing++) {
        xqc_wt_ctx_t ctx;
        xqc_memzero(&ctx, sizeof(ctx));
        xqc_h3_conn_t h3c = {0};
        xqc_connection_t transport;
        xqc_memzero(&transport, sizeof(transport));
        xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                           XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        if (missing == 0) {
            transport.local_settings.reset_stream_at = XQC_FALSE;
        } else if (missing == 1) {
            transport.remote_settings.reset_stream_at = XQC_FALSE;
        } else if (missing == 2) {
            transport.local_settings.max_datagram_frame_size = 0;
        } else {
            transport.remote_settings.max_datagram_frame_size = 0;
        }
        version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
        CU_ASSERT(conn->negotiated_version
                  == XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT(!xqc_wt_conn_requirements_met(conn));
        xqc_wt_conn_destroy(conn);
    }
    for (int missing_connect = 0; missing_connect < 2; missing_connect++) {
        xqc_wt_ctx_t ctx;
        xqc_memzero(&ctx, sizeof(ctx));
        xqc_h3_conn_t h3c = {0};
        xqc_connection_t transport;
        xqc_memzero(&transport, sizeof(transport));
        xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                           XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        transport.conn_type = XQC_CONN_TYPE_CLIENT;
        xqc_h3_setting_t settings[] = {
            {0x08, !missing_connect},
            {0x33, missing_connect},
            {WT_TEST_SETTING_16, 1},
        };
        CU_ASSERT(xqc_wt_conn_peer_settings(
            &h3c, settings, sizeof(settings) / sizeof(settings[0]), NULL)
            == XQC_H3_SETTINGS_ACCEPT);
        CU_ASSERT(conn->negotiated_version
                  == XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT(!xqc_wt_conn_requirements_met(conn));
        xqc_wt_conn_destroy(conn);
    }
}

void
xqc_test_wt_version_settings_errors(void)
{
    const uint64_t ids[] = {WT_TEST_SETTING_16, XQC_WT_SETTING_DRAFT00,
                            0x33, 0x08,
                            0x2b64, 0x2b65};
    for (size_t i = 0; i < sizeof(ids) / sizeof(ids[0]); i++) {
        xqc_wt_ctx_t ctx;
        xqc_h3_conn_t h3c;
        xqc_connection_t transport;
        xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                           XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_h3_setting_t settings[] = {
            {0x33, 1}, {WT_TEST_SETTING_16, 1},
            {ids[i], i < 4 ? 2 : (UINT64_C(1) << 60) + 1},
        };
        CU_ASSERT(xqc_wt_conn_peer_settings(&h3c, settings, 3, NULL)
                  == XQC_H3_SETTINGS_REJECT);
        CU_ASSERT(!conn->settings_received && !conn->peer_datagram);
        CU_ASSERT(!conn->peer_draft16 && !conn->peer_draft00
                  && !conn->negotiated_version);
        xqc_wt_conn_destroy(conn);
    }
}

static xqc_h3_conn_t *
version_engine(xqc_webtransport_draft_version_t version, xqc_bool_t client)
{
    return version_engine_sessions(version, client, 1);
}

static xqc_h3_conn_t *
version_engine_sessions(xqc_webtransport_draft_version_t version,
    xqc_bool_t client, uint64_t max_sessions)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL(conn);
    if (!conn) {
        return NULL;
    }
    xqc_engine_t *engine = conn->engine;
    xqc_h3_callbacks_t app;
    xqc_memzero(&app, sizeof(app));
    xqc_webtransport_session_callbacks_t callbacks = {
        .webtransport_will_create_session_notify = version_accept,
        .webtransport_session_create_notify = version_created,
        .webtransport_session_close_notify = version_closed,
    };
    /* replace the h3 context that test_create_engine() set up */
    xqc_h3_ctx_destroy(engine);
    CU_ASSERT(xqc_h3_ctx_init(engine, &app) == XQC_OK);
    CU_ASSERT(xqc_wt_ctx_init(engine, NULL, &callbacks, NULL) == XQC_OK);
    xqc_webtransport_conn_settings_t settings =
        xqc_wt_ctx_get(engine)->settings;
    settings.draft_version = version;
    settings.max_sessions_count = max_sessions;
    CU_ASSERT(xqc_wt_engine_set_default_settings(engine, &settings) == XQC_OK);
    xqc_free(conn->alpn);
    conn->alpn = xqc_malloc(3);
    memcpy(conn->alpn, "h3", 3);
    conn->alpn_len = 2;
    CU_ASSERT(xqc_engine_get_alpn_callbacks(engine, "h3", 2,
                                            &conn->app_proto_cbs) == XQC_OK);
    conn->conn_type = client ? XQC_CONN_TYPE_CLIENT : XQC_CONN_TYPE_SERVER;
    conn->conn_flow_ctl.fc_max_streams_uni_can_send = 16;
    conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 16;
    conn->local_settings.max_datagram_frame_size = 1200;
    conn->remote_settings.max_datagram_frame_size = 1200;
    conn->local_settings.reset_stream_at = XQC_TRUE;
    conn->remote_settings.reset_stream_at = XQC_TRUE;
    engine->config->manually_triggered_send = 1;
    xqc_h3_conn_t *h3c = xqc_h3_conn_create(conn, NULL);
    CU_ASSERT_PTR_NOT_NULL(h3c);
    if (!h3c) {
        xqc_engine_destroy(engine);
        return NULL;
    }
    conn->conn_flag |= XQC_CONN_FLAG_UPPER_CONN_EXIST
        | XQC_CONN_FLAG_TLS_HSK_COMPLETED;
    h3c->qenc_stream = xqc_h3_conn_create_uni_stream(
        h3c, XQC_H3_STREAM_TYPE_QPACK_ENCODER);
    h3c->qdec_stream = xqc_h3_conn_create_uni_stream(
        h3c, XQC_H3_STREAM_TYPE_QPACK_DECODER);
    h3c->control_stream_out = xqc_h3_conn_create_uni_stream(
        h3c, XQC_H3_STREAM_TYPE_CONTROL);
    CU_ASSERT_PTR_NOT_NULL(h3c->qenc_stream);
    CU_ASSERT_PTR_NOT_NULL(h3c->qdec_stream);
    CU_ASSERT_PTR_NOT_NULL(h3c->control_stream_out);
    version_creates = version_closes = version_accepts = 0;
    return h3c;
}

void
xqc_test_wt_version_advertisement(void)
{
    /* Draft-07 Section 6 / draft-16 Section 7.1: advertise supported drafts. */
    for (int mode = 0; mode < 4; mode++) {
        int client = mode & 1, legacy = mode >> 1;
        xqc_h3_conn_t *h3c = version_engine(legacy
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16, client);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_h3_conn_settings_t *settings = &h3c->local_h3_conn_settings;
        unsigned found07 = 0, found16 = 0, found00 = 0, datagram = 0,
                 connect = 0;
        for (size_t i = 0; i < settings->extern_settings_count; i++) {
            uint64_t id = settings->extern_settings[i].identifier;
            CU_ASSERT(settings->extern_settings[i].value == 1);
            found07 += id == WT_TEST_SETTING_07;
            found16 += id == WT_TEST_SETTING_16;
            found00 += id == XQC_WT_SETTING_DRAFT00;
            datagram += id == 0x33;
            connect += id == 0x08;
        }
        CU_ASSERT(found07 == 1 && found16 == !legacy && datagram == 1);
        CU_ASSERT(found00 == 1);
        CU_ASSERT(connect == !client);
        CU_ASSERT(settings->extern_settings_count
                  == (size_t)(legacy ? 4 : 5) - client);
        CU_ASSERT(h3c->conn->engine->default_conn_settings
                  .enable_reset_stream_at
                  == !legacy);
        xqc_engine_destroy(h3c->conn->engine);
    }
}

static void
version_headers(xqc_h3_request_t *request, const char **names,
    const char **values, size_t count)
{
    xqc_http_headers_t *headers = &request->h3_header[0];
    /* the section that this one replaces, such as version_request()'s */
    xqc_h3_headers_free(headers);
    headers->headers = xqc_calloc(count, sizeof(xqc_http_header_t));
    headers->capacity = headers->count = count;
    for (size_t i = 0; i < count; i++) {
        xqc_http_header_t *header = &headers->headers[i];
        header->name.iov_len = strlen(names[i]);
        header->value.iov_len = strlen(values[i]);
        header->name.iov_base = xqc_malloc(header->name.iov_len);
        header->value.iov_base = xqc_malloc(header->value.iov_len);
        memcpy(header->name.iov_base, names[i], header->name.iov_len);
        memcpy(header->value.iov_base, values[i], header->value.iov_len);
        headers->total_len += header->name.iov_len + header->value.iov_len;
    }
}

void
xqc_test_wt_draft07_session_limits(void)
{
    /* Draft-07 Section 3.4: both local and peer limits constrain clients. */
    for (unsigned client = 0; client < 2; client++) {
        xqc_h3_conn_t *h3c = version_engine_sessions(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, client, client ? 3 : 2);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        h3c->conn->remote_settings.reset_stream_at = XQC_FALSE;
        xqc_h3_setting_t peer[] = {
            {0x08, 1}, {0x33, 1}, {WT_TEST_SETTING_07, 2},
            {XQC_WT_SETTING_INITIAL_MAX_DATA, 32},
        };
        CU_ASSERT(xqc_wt_conn_peer_settings(h3c, peer, 4, NULL)
                  == XQC_H3_SETTINGS_ACCEPT);
        CU_ASSERT(conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_7);
        CU_ASSERT(!conn->flow_control_enabled);
        for (unsigned i = 0; i < 3; i++) {
            if (client) {
                int err;
                xqc_wt_session_t *session = xqc_wt_client_open_session(
                    h3c, "localhost", "/wt", "https://localhost", &err);
                CU_ASSERT((session != NULL) == (i < 2));
                if (session) {
                    CU_ASSERT(!session->flow_control && session->request_sent);
                } else {
                    CU_ASSERT(err == -XQC_ESTATE);
                }
            } else {
                xqc_h3_request_t *request =
                    version_request(h3c, "webtransport");
                CU_ASSERT_PTR_NOT_NULL_FATAL(request);
                CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
                CU_ASSERT(version_creates == (i < 2 ? i + 1 : 2));
                CU_ASSERT(request->h3_stream->stream->stream_err
                          == (i < 2 ? 0 : H3_REQUEST_REJECTED));
            }
        }
        CU_ASSERT(xqc_wt_conn_active_session_count(conn) == 2);
        CU_ASSERT(h3c->conn->conn_err == 0);
        xqc_engine_destroy(h3c->conn->engine);
    }
}

void
xqc_test_wt_draft07_protocol_requirement(void)
{
    /* Draft-16 Section 3.3 negotiation is not part of draft-07. */
    for (unsigned ready = 0; ready < 2; ready++) {
        xqc_h3_conn_t *h3c = version_engine(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        if (ready) {
            version_peer_settings(conn, XQC_TRUE, XQC_FALSE);
        }
        const char *protocols[] = {"required"};
        int err;
        xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
            h3c, "localhost", "/wt", "https://localhost", protocols, 1, &err);
        if (ready) {
            CU_ASSERT_PTR_NULL(session);
            CU_ASSERT(err == -XQC_ESTATE);
        } else {
            CU_ASSERT_PTR_NOT_NULL_FATAL(session);
            version_peer_settings(conn, XQC_TRUE, XQC_FALSE);
            CU_ASSERT(session->closed && !session->request_sent);
            CU_ASSERT(session->close_error == H3_REQUEST_REJECTED);
            CU_ASSERT(version_creates == 0 && version_closes == 1);
        }
        CU_ASSERT_PTR_NOT_NULL(xqc_wt_client_open_session(
            h3c, "localhost", "/wt", "https://localhost", &err));
        xqc_engine_destroy(h3c->conn->engine);
    }
}

static xqc_h3_request_t *
version_request(xqc_h3_conn_t *h3c, const char *protocol)
{
    xqc_stream_t *stream = xqc_create_stream_with_conn(
        h3c->conn, XQC_UNDEFINE_STREAM_ID, XQC_CLI_BID, NULL, NULL);
    if (!stream) {
        return NULL;
    }
    xqc_h3_stream_t *h3s = xqc_h3_stream_create(
        h3c, stream, XQC_H3_STREAM_TYPE_REQUEST, NULL);
    if (!h3s) {
        return NULL;
    }
    xqc_h3_request_t *request = xqc_h3_request_create_inner(h3c, h3s, NULL);
    h3s->h3r = request;
    if (request) {
        const char *names[] = {":method", ":protocol", ":scheme",
                               ":authority", ":path", "origin"};
        const char *values[] = {"CONNECT", protocol, "https", "localhost",
                                "/wt", "https://localhost"};
        version_headers(request, names, values, 6);
    }
    return request;
}

void
xqc_test_wt_response_pseudo_headers(void)
{
    /* RFC 9114 Section 4.3: only :status is a response pseudo-header. */
    const char *fields[] = {"server", ":method", ":unknown"};
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
        xqc_h3_conn_t *h3c = version_engine(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        int err = 0;
        xqc_wt_session_t *session = xqc_wt_client_open_session(
            h3c, "localhost", "/wt", NULL, &err);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        version_peer_settings(session->wt_conn, XQC_FALSE, XQC_TRUE);
        const char *names[] = {":status", fields[i]};
        const char *values[] = {"200", "value"};
        version_headers(session->request, names, values, 2);
        CU_ASSERT(xqc_h3_request_on_recv_header(session->request) == XQC_OK);
        CU_ASSERT(session->open == (i == 0));
        CU_ASSERT(session->closed == (i != 0));
        CU_ASSERT(session->close_error == (i == 0 ? 0 : H3_MESSAGE_ERROR));
        CU_ASSERT(version_creates == (i == 0));
        xqc_engine_destroy(h3c->conn->engine);
    }
}

void
xqc_test_wt_connect_pseudo_headers(void)
{
    /* RFC 9114 Section 4.3 and draft-16 Section 3.2 apply before acceptance. */
    const char *names[] = {
        "origin", ":method", ":protocol", ":scheme", ":authority", ":path",
        ":method", ":protocol", ":scheme", ":authority", ":path",
        ":status", ":unknown",
    };
    const char *values[] = {
        "https://localhost", "CONNECT", "webtransport-h3", "https",
        "localhost", "/wt", "GET", "websocket", "http", "", "",
        "200", "ignored",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        xqc_h3_conn_t *h3c = version_engine(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
        xqc_h3_request_t *request = version_request(h3c, "webtransport-h3");
        CU_ASSERT_PTR_NOT_NULL_FATAL(request);
        xqc_http_header_t *field = &request->h3_header[0].headers[5];
        xqc_free(field->name.iov_base);
        xqc_free(field->value.iov_base);
        field->name.iov_len = strlen(names[i]);
        field->value.iov_len = strlen(values[i]);
        field->name.iov_base = xqc_malloc(field->name.iov_len + 1);
        field->value.iov_base = xqc_malloc(field->value.iov_len + 1);
        CU_ASSERT_PTR_NOT_NULL_FATAL(field->name.iov_base);
        CU_ASSERT_PTR_NOT_NULL_FATAL(field->value.iov_base);
        memcpy(field->name.iov_base, names[i], field->name.iov_len + 1);
        memcpy(field->value.iov_base, values[i], field->value.iov_len + 1);
        CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
        CU_ASSERT(version_accepts == (i == 0));
        CU_ASSERT(version_creates == (i == 0));
        CU_ASSERT(request->h3_stream->stream->stream_err
                  == (i == 0 ? 0 : H3_MESSAGE_ERROR));
        xqc_engine_destroy(h3c->conn->engine);
    }
}

void
xqc_test_wt_version_connect_tokens(void)
{
    /* Draft-07 Section 3.3 / draft-16 Section 3.2: distinct tokens. */
    for (int mode = 0; mode < 4; mode++) {
        int correct = mode & 1, legacy = mode >> 1;
        xqc_h3_conn_t *h3c = version_engine(legacy
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
        xqc_h3_request_t *request = version_request(
            h3c, correct != legacy ? "webtransport-h3" : "webtransport");
        CU_ASSERT_PTR_NOT_NULL_FATAL(request);
        CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
        CU_ASSERT(version_creates == correct && version_accepts == correct);
        xqc_wt_session_t *session = xqc_wt_conn_find_session(
            conn, request->h3_stream->stream_id);
        if (correct) {
            CU_ASSERT_PTR_NOT_NULL_FATAL(session);
            CU_ASSERT(session->open && !session->closed);
        } else {
            CU_ASSERT_PTR_NOT_NULL_FATAL(session);
            CU_ASSERT(session->closed && !session->open);
            CU_ASSERT(session->close_error == H3_MESSAGE_ERROR);
        }
        xqc_engine_destroy(h3c->conn->engine);
    }
}

static xqc_wt_session_t *
version_capsule_session(xqc_wt_ctx_t *ctx, xqc_h3_conn_t *h3c,
    xqc_connection_t *transport)
{
    xqc_wt_conn_t *conn = version_conn(ctx, h3c, transport,
                                       XQC_WEBTRANSPORT_DRAFT_VERSION_16);
    if (!conn) {
        return NULL;
    }
    version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
    xqc_wt_session_t *session = xqc_wt_session_init(0, conn, NULL);
    if (session) {
        session->open = XQC_TRUE;
    }
    return session;
}

void
xqc_test_wt_draft16_close_utf8(void)
{
    xqc_wt_ctx_t ctx;
    xqc_memzero(&ctx, sizeof(ctx));
    xqc_h3_conn_t h3c = {0};
    xqc_connection_t transport;
    xqc_memzero(&transport, sizeof(transport));
    xqc_wt_session_t *session = version_capsule_session(&ctx, &h3c,
                                                        &transport);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    /* Section 6: UTF-8 reason, including a split multibyte sequence. */
    const unsigned char capsule[] = {0x68, 0x43, 11, 0, 0, 0, 9,
        0xe4, 0xb8, 0xad, 0xf0, 0x9f, 0x8c, 0x8d};
    for (size_t i = 0; i < sizeof(capsule); i++) {
        CU_ASSERT(xqc_wt_session_recv_capsules(
            session, capsule + i, 1, i == sizeof(capsule) - 1) == XQC_OK);
    }
    CU_ASSERT(session->closed);
    CU_ASSERT(xqc_wt_session_get_close_error_code(session) == 9);
    CU_ASSERT(memcmp(xqc_wt_session_get_close_reason(session),
                     capsule + 7, 7) == 0);
    CU_ASSERT(xqc_wt_session_get_close_reason(session)[7] == '\0');
    CU_ASSERT(xqc_wt_session_recv_capsules(
        session, (const unsigned char *)"x", 1, 0) == -XQC_H3_DECODE_ERROR);
    xqc_wt_conn_destroy(session->wt_conn);
}

void
xqc_test_wt_draft16_peer_close_response(void)
{
    /* draft-ietf-webtrans-http3-16 Section 6: respond before peer FIN. */
    xqc_webtransport_draft_version_t version =
        XQC_WEBTRANSPORT_DRAFT_VERSION_16;
    xqc_h3_conn_t *h3c = version_engine(version, XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    int err = -1;
    xqc_wt_session_t *session = xqc_wt_client_open_session(
        h3c, "localhost", "/wt", "https://localhost", &err);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    version_peer_settings(session->wt_conn, XQC_FALSE, XQC_TRUE);
    CU_ASSERT(h3c->flags & XQC_H3_CONN_FLAG_WEBTRANSPORT);
    const char *names[] = {":status"};
    const char *values[] = {"200"};
    version_headers(session->request, names, values, 1);
    CU_ASSERT(xqc_h3_request_on_recv_header(session->request) == XQC_OK);
    CU_ASSERT(session->open);
    h3c->conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    unsigned char close[] = {0x68, 0x43, 4, 0, 0, 0, 7};
    CU_ASSERT(xqc_wt_session_recv_capsules(session, close,
                                           sizeof(close), XQC_FALSE) == XQC_OK);
    CU_ASSERT(session->peer_closed && session->closed);
    CU_ASSERT(session->close_error == 7);
    xqc_bool_t fin_sent = (session->request->h3_stream->flags
        & XQC_HTTP3_STREAM_FLAG_FIN_SENT) != 0;
    CU_ASSERT(fin_sent);
    CU_ASSERT(!session->send_fin);
    CU_ASSERT(xqc_wt_session_recv_capsules(session, close, 1, XQC_FALSE)
              == -XQC_H3_DECODE_ERROR);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_draft16_close_utf8_errors(void)
{
    const unsigned char invalid[][4] = {
        {0xc0, 0xaf}, {0x80}, {0xed, 0xa0, 0x80},
        {0xf4, 0x90, 0x80, 0x80}, {0xe2, 0x82},
    };
    const size_t lengths[] = {2, 1, 3, 4, 2};
    for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++) {
        xqc_wt_ctx_t ctx;
        xqc_memzero(&ctx, sizeof(ctx));
        xqc_h3_conn_t h3c = {0};
        xqc_connection_t transport;
        xqc_memzero(&transport, sizeof(transport));
        xqc_wt_session_t *session = version_capsule_session(&ctx, &h3c,
                                                            &transport);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(xqc_wt_session_close_with_error(
            session, 0, (const char *)invalid[i], lengths[i]) == -XQC_EPARAM);
        CU_ASSERT(!session->closed && session->send_len == 0);
        unsigned char capsule[11] = {0x68, 0x43, 0, 0, 0, 0, 0};
        capsule[2] = 4 + lengths[i];
        memcpy(capsule + 7, invalid[i], lengths[i]);
        CU_ASSERT(xqc_wt_session_recv_capsules(
            session, capsule, 7 + lengths[i], 1) == -XQC_H3_DECODE_ERROR);
        xqc_wt_conn_destroy(session->wt_conn);
    }

    /*
     * http3-16 Section 5.4 prohibits the per-stream HTTP/2 capsules;
     * http2-14 Sections 6.6 and 6.9 define their codepoints.
     */
    const uint64_t forbidden[] = {0x190b4d3e, 0x190b4d42};
    for (size_t i = 0; i < sizeof(forbidden) / sizeof(forbidden[0]); i++) {
        xqc_wt_ctx_t ctx;
        xqc_h3_conn_t h3c;
        xqc_connection_t transport;
        xqc_wt_session_t *session =
            version_capsule_session(&ctx, &h3c, &transport);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        unsigned char capsule[16];
        size_t n = xqc_wt_put_varint(forbidden[i], capsule,
                                     sizeof(capsule));
        capsule[n++] = 2;
        capsule[n++] = 0;
        capsule[n++] = 1;
        CU_ASSERT(xqc_wt_session_recv_capsules(session, capsule, n, 0)
            == -XQC_H3_DECODE_ERROR);
        xqc_wt_conn_destroy(session->wt_conn);
    }
}

void
xqc_test_wt_draft16_drain_streams(void)
{
    xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_FALSE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
    xqc_wt_session_t *session = xqc_wt_session_init(0, conn, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    session->open = XQC_TRUE;
    /* Section 5.1: no negotiated session flow control, so ignore capsules. */
    const uint64_t types[] = {0x190b4d3d, 0x190b4d3f, 0x190b4d40,
                              0x190b4d41, 0x190b4d43, 0x190b4d44};
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        unsigned char capsule[16];
        size_t n = xqc_wt_put_varint(types[i], capsule, sizeof(capsule));
        capsule[n++] = 1;
        capsule[n++] = 0;
        CU_ASSERT(xqc_wt_session_recv_capsules(session, capsule, n, 0)
                  == XQC_OK);
        CU_ASSERT(!session->closed);
    }
    /* Section 4.7: draining a session does not prohibit its data streams. */
    const unsigned char drain[] = {0x80, 0x00, 0x78, 0xae, 0};
    CU_ASSERT(xqc_wt_session_recv_capsules(session, drain, sizeof(drain), 0)
              == XQC_OK);
    CU_ASSERT(session->draining && !session->closed);
    int err = -1;
    xqc_wt_unistream_t *uni =
        xqc_wt_session_create_uni_stream(session, NULL, &err);
    CU_ASSERT_PTR_NOT_NULL(uni);
    CU_ASSERT(err == XQC_OK);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_draft16_session_limit(void)
{
    xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_FALSE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
    xqc_h3_request_t *first = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(first);
    CU_ASSERT(xqc_h3_request_on_recv_header(first) == XQC_OK);
    CU_ASSERT(version_creates == 1);
    xqc_h3_request_t *second = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(second);
    CU_ASSERT(xqc_h3_request_on_recv_header(second) == XQC_OK);
    CU_ASSERT(version_creates == 1);
    CU_ASSERT(second->h3_stream->stream->stream_err == H3_REQUEST_REJECTED);
    xqc_wt_session_t *original = xqc_wt_conn_find_session(
        conn, first->h3_stream->stream_id);
    xqc_wt_session_t *rejected = xqc_wt_conn_find_session(
        conn, second->h3_stream->stream_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(original);
    CU_ASSERT_PTR_NULL(rejected);
    CU_ASSERT(original->open && !original->closed);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_request_failure_after_transport_close(void)
{
    for (unsigned detached = 0; detached < 2; detached++) {
        xqc_h3_conn_t *h3c = version_engine(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
        int err;
        xqc_wt_session_t *session = xqc_wt_client_open_session(
            h3c, "localhost", "/wt", NULL, &err);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        xqc_h3_stream_t *h3s = session->request->h3_stream;
        xqc_stream_t *stream = h3s->stream;
        uint64_t id = session->session_id;
        if (detached) {
            /* H3 retains a complete but QPACK-blocked response. */
            h3s->flags |= XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED
                | XQC_HTTP3_STREAM_FLAG_READ_EOF;
            CU_ASSERT(h3_stream_callbacks.stream_close_notify(stream, h3s)
                      == XQC_OK);
            CU_ASSERT_PTR_NULL(h3s->stream);
            stream->stream_flag |= XQC_STREAM_FLAG_DISCARDED;
            xqc_destroy_stream(stream);
        }
        xqc_wt_request_fail(session, H3_MESSAGE_ERROR);
        CU_ASSERT(session->closed && session->close_notified);
        CU_ASSERT(session->close_error == H3_MESSAGE_ERROR);
        CU_ASSERT(version_closes == 1);
        CU_ASSERT_PTR_EQUAL(xqc_wt_conn_find_session(conn, id), session);
        if (detached) {
            h3s->flags &= ~XQC_HTTP3_STREAM_FLAG_QPACK_DECODE_BLOCKED;
            xqc_h3_stream_destroy(h3s);
            CU_ASSERT_PTR_NULL(xqc_wt_conn_find_session(conn, id));
        } else {
            CU_ASSERT(stream->stream_err == H3_MESSAGE_ERROR);
        }
        xqc_engine_destroy(h3c->conn->engine);
        CU_ASSERT(version_closes == 1);
    }
}

void
xqc_test_wt_configured_session_limit(void)
{
    /* Draft-16 Section 5.1: the local policy counts active pooled sessions. */
    xqc_h3_conn_t *h3c = version_engine_sessions(
        XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE, 65);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    h3c->conn->conn_flow_ctl.fc_max_streams_bidi_can_send = 128;
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    xqc_h3_setting_t settings[] = {
        {0x33, 1}, {WT_TEST_SETTING_16, 1},
        {0x2b64, 2}, {0x2b65, 2}, {0x2b61, 4096},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(
        h3c, settings, sizeof(settings) / sizeof(settings[0]), NULL)
        == XQC_H3_SETTINGS_ACCEPT);
    CU_ASSERT(conn->flow_control_enabled);
    xqc_wt_session_t *first = NULL;
    for (unsigned i = 0; i < 66; i++) {
        xqc_h3_request_t *request = version_request(h3c, "webtransport-h3");
        CU_ASSERT_PTR_NOT_NULL_FATAL(request);
        CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
        xqc_wt_session_t *session = xqc_wt_conn_find_session(
            conn, request->h3_stream->stream_id);
        if (i < 65) {
            CU_ASSERT_PTR_NOT_NULL_FATAL(session);
            CU_ASSERT(session->open && !session->closed);
            if (!i) {
                first = session;
            }
        } else {
            CU_ASSERT_PTR_NULL(session);
            CU_ASSERT(request->h3_stream->stream->stream_err
                      == H3_REQUEST_REJECTED);
        }
    }
    CU_ASSERT(version_creates == 65 && conn->session_count == 65);
    xqc_wt_session_notify_closed(first);
    CU_ASSERT(conn->session_count == 65);
    CU_ASSERT(xqc_wt_conn_active_session_count(conn) == 64);
    xqc_h3_request_t *request = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(request);
    CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
    CU_ASSERT(version_creates == 66 && conn->session_count == 66);
    CU_ASSERT(xqc_wt_conn_active_session_count(conn) == 65);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_draft16_pooled_sessions(void)
{
    /* draft-ietf-webtrans-http3-16 §§3.2, 5.1, 5.5, 6. */
    xqc_h3_conn_t *h3c = version_engine_sessions(
        XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE, 2);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    CU_ASSERT(h3c->local_h3_conn_settings.extern_settings_count == 8);
    xqc_h3_setting_t settings[] = {
        {0x08, 1},
        {0x33, 1},
        {WT_TEST_SETTING_16, 1},
        {0x2b64, 2},
        {0x2b65, 2},
        {0x2b61, 4096},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(
        h3c, settings, sizeof(settings) / sizeof(settings[0]), NULL)
        == XQC_H3_SETTINGS_ACCEPT);
    CU_ASSERT(conn->flow_control_enabled);

    xqc_h3_request_t *first = version_request(h3c, "webtransport-h3");
    xqc_h3_request_t *second = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(first);
    CU_ASSERT_PTR_NOT_NULL_FATAL(second);
    CU_ASSERT(xqc_h3_request_on_recv_header(first) == XQC_OK);
    CU_ASSERT(xqc_h3_request_on_recv_header(second) == XQC_OK);
    xqc_wt_session_t *a = xqc_wt_conn_find_session(conn,
                                                   first->h3_stream->stream_id);
    xqc_wt_session_t *b = xqc_wt_conn_find_session(
        conn, second->h3_stream->stream_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(a);
    CU_ASSERT_PTR_NOT_NULL_FATAL(b);
    CU_ASSERT_PTR_NOT_EQUAL(a, b);
    CU_ASSERT(a->open && b->open && a->flow_control && b->flow_control);
    CU_ASSERT(a->send_stream_limit[1] == 2);
    CU_ASSERT(b->send_stream_limit[1] == 2);
    CU_ASSERT(version_creates == 2 && conn->session_count == 2);
    xqc_wt_session_notify_closed(a);
    CU_ASSERT(a->closed && b->open && !b->closed);
    CU_ASSERT(xqc_wt_conn_find_session(conn, b->session_id) == b);
    CU_ASSERT(xqc_wt_session_is_writable(b));
    CU_ASSERT(xqc_wt_conn_active_session_count(conn) == 1);
    xqc_h3_request_t *third = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(third);
    CU_ASSERT(xqc_h3_request_on_recv_header(third) == XQC_OK);
    CU_ASSERT(version_creates == 3);
    CU_ASSERT(xqc_wt_conn_active_session_count(conn) == 2);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_draft16_pooling_requires_flow_control(void)
{
    /* draft-ietf-webtrans-http3-16 §5.1: either peer may decline pooling. */
    xqc_h3_conn_t *h3c = version_engine_sessions(
        XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE, 2);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    version_peer_settings(conn, XQC_TRUE, XQC_TRUE);
    CU_ASSERT(!conn->flow_control_enabled);
    xqc_h3_request_t *first = version_request(h3c, "webtransport-h3");
    xqc_h3_request_t *second = version_request(h3c, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(first);
    CU_ASSERT_PTR_NOT_NULL_FATAL(second);
    CU_ASSERT(xqc_h3_request_on_recv_header(first) == XQC_OK);
    CU_ASSERT(xqc_h3_request_on_recv_header(second) == XQC_OK);
    CU_ASSERT(version_creates == 1);
    CU_ASSERT(second->h3_stream->stream->stream_err == H3_REQUEST_REJECTED);
    CU_ASSERT(xqc_wt_conn_find_session(conn, first->h3_stream->stream_id)
              ->open);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_draft16_flow_capsules(void)
{
    /* draft-ietf-webtrans-http3-16 §§5.6.2, 5.6.4: per-session updates. */
    xqc_wt_ctx_t ctx;
    xqc_memzero(&ctx, sizeof(ctx));
    xqc_h3_conn_t h3c = {0};
    xqc_connection_t transport;
    xqc_memzero(&transport, sizeof(transport));
    xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                       XQC_WEBTRANSPORT_DRAFT_VERSION_16);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    ctx.settings.max_sessions_count = 2;
    ctx.settings.max_bidi_streams = 2;
    ctx.settings.max_uni_streams = 2;
    ctx.settings.init_recv_window = 32;
    xqc_h3_setting_t settings[] = {
        {WT_TEST_SETTING_16, 1},
        {0x33, 1},
        {0x2b65, 2},
        {0x2b61, 32},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(
        &h3c, settings, sizeof(settings) / sizeof(settings[0]), NULL)
        == XQC_H3_SETTINGS_ACCEPT);
    xqc_wt_session_t *a = xqc_wt_session_init(0, conn, NULL);
    xqc_wt_session_t *b = xqc_wt_session_init(4, conn, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(a);
    CU_ASSERT_PTR_NOT_NULL_FATAL(b);
    a->open = b->open = XQC_TRUE;
    CU_ASSERT(a->send_stream_limit[1] == 2 && b->send_stream_limit[1] == 2);
    unsigned char capsule[24];
    size_t n = xqc_wt_put_varint(0x190b4d3f, capsule,
                                 sizeof(capsule));
    capsule[n++] = 1;
    capsule[n++] = 3;
    for (size_t i = 0; i < n; i++) {
        CU_ASSERT(xqc_wt_session_recv_capsules(a, capsule + i, 1, 0)
                  == XQC_OK);
    }
    CU_ASSERT(a->send_stream_limit[1] == 3);
    CU_ASSERT(b->send_stream_limit[1] == 2);
    CU_ASSERT(xqc_wt_session_recv_capsules(a, capsule, n, 0)
              == -XQC_WT_FLOW_CONTROL_ERROR);
    CU_ASSERT(!b->closed);
    n = xqc_wt_put_varint(0x190b4d3d, capsule,
                          sizeof(capsule));
    capsule[n++] = 1;
    capsule[n++] = 33;
    CU_ASSERT(xqc_wt_session_recv_capsules(b, capsule, n, 0) == XQC_OK);
    CU_ASSERT(b->send_data_limit == 33 && a->send_data_limit == 32);
    capsule[n - 2] = 2;
    CU_ASSERT(xqc_wt_session_recv_capsules(b, capsule, n, 1)
              == -XQC_H3_DECODE_ERROR);
    xqc_wt_conn_destroy(conn);
}

void
xqc_test_wt_draft16_credit_renewal(void)
{
    /* draft-ietf-webtrans-http3-16 §§5.3, 5.6: absolute session credit. */
    xqc_wt_ctx_t ctx;
    xqc_memzero(&ctx, sizeof(ctx));
    xqc_h3_conn_t h3c = {0};
    xqc_connection_t transport;
    xqc_memzero(&transport, sizeof(transport));
    xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                       XQC_WEBTRANSPORT_DRAFT_VERSION_16);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    ctx.settings.max_bidi_streams = 1;
    ctx.settings.max_uni_streams = 1;
    ctx.settings.init_recv_window = 4;
    conn->negotiated_version = XQC_WEBTRANSPORT_DRAFT_VERSION_16;
    conn->flow_control_enabled = XQC_TRUE;
    xqc_wt_session_t *a = xqc_wt_session_init(0, conn, NULL);
    xqc_wt_session_t *b = xqc_wt_session_init(4, conn, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(a);
    CU_ASSERT_PTR_NOT_NULL_FATAL(b);
    a->open = b->open = XQC_TRUE;
    a->recv_data = 2;
    CU_ASSERT(xqc_wt_session_prepare_flow_credit(a));
    uint64_t type = 0, length = 0, value = 0;
    size_t n = xqc_wt_get_varint(a->send_buf, a->send_len, &type);
    CU_ASSERT(type == 0x190b4d3d);
    size_t m = xqc_wt_get_varint(a->send_buf + n,
                                 a->send_len - n, &length);
    CU_ASSERT(length == 1);
    CU_ASSERT(xqc_wt_get_varint(a->send_buf + n + m,
                                a->send_len - n - m, &value) == 1);
    CU_ASSERT(value == 6 && a->recv_data_limit == 6);
    CU_ASSERT(b->recv_data_limit == 4 && !b->send_len);
    CU_ASSERT(!xqc_wt_session_prepare_flow_credit(a));

    a->send_len = 0;
    xqc_wt_session_stream_closed(a, XQC_TRUE);
    CU_ASSERT(xqc_wt_session_prepare_flow_credit(a));
    n = xqc_wt_get_varint(a->send_buf, a->send_len, &type);
    m = xqc_wt_get_varint(a->send_buf + n,
                          a->send_len - n, &length);
    CU_ASSERT(type == 0x190b4d3f && length == 1);
    CU_ASSERT(xqc_wt_get_varint(a->send_buf + n + m,
                                a->send_len - n - m, &value) == 1);
    CU_ASSERT(value == 2 && a->recv_stream_limit[1] == 2);
    CU_ASSERT(b->recv_stream_limit[1] == 1);

    a->send_len = 0;
    a->closed = XQC_TRUE;
    xqc_wt_session_stream_closed(a, XQC_TRUE);
    CU_ASSERT(!xqc_wt_session_prepare_flow_credit(a));
    b->flow_control = XQC_FALSE;
    b->recv_data = 4;
    CU_ASSERT(!xqc_wt_session_prepare_flow_credit(b));
    xqc_wt_conn_destroy(conn);
}

static void
version_client_response(const char *status)
{
    xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    int err = -1;
    xqc_wt_session_t *session = xqc_wt_client_open_session(
        h3c, "localhost", "/wt", "https://localhost", &err);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT(err == XQC_OK && !session->open);
    CU_ASSERT(session->request->header_sent == 0);
    CU_ASSERT(session->wt_conn->negotiated_version == 0);
    version_peer_settings(session->wt_conn, XQC_TRUE, XQC_TRUE);
    CU_ASSERT(session->request->header_sent > 0);
    CU_ASSERT(version_creates == 0);
    const char *names[] = {":status"};
    const char *values[] = {status};
    version_headers(session->request, names, values, 1);
    CU_ASSERT(xqc_h3_request_on_recv_header(session->request) == XQC_OK);
    xqc_bool_t accepted = status[0] == '2';
    CU_ASSERT(version_creates == accepted);
    CU_ASSERT(session->open == accepted);
    CU_ASSERT(session->closed == !accepted);
    CU_ASSERT(xqc_wt_session_get_response_status(session)
              == (unsigned)strtoul(status, NULL, 10));
    if (!accepted) {
        CU_ASSERT(version_closes == 1);
    } else {
        /* Section 6: peer FIN can follow an already-finished local close. */
        h3c->conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
        CU_ASSERT(xqc_wt_session_close_with_error(session, 0, NULL, 0)
            == XQC_OK);
        xqc_h3_stream_t *h3s = session->request->h3_stream;
        CU_ASSERT(h3s->flags & XQC_HTTP3_STREAM_FLAG_FIN_SENT);
        uint64_t sent = h3s->stream->stream_send_offset;
        size_t body_sent = session->request->body_sent;
        CU_ASSERT(session->request->request_if->h3_request_read_notify(
            session->request, XQC_REQ_NOTIFY_READ_EMPTY_FIN,
            session->request->user_data) == XQC_OK);
        CU_ASSERT(session->peer_closed && session->closed);
        CU_ASSERT(session->close_error == 0 && h3s->stream->stream_err == 0);
        CU_ASSERT(!session->send_fin && session->send_len == 0);
        CU_ASSERT(xqc_wt_session_flush(session) == XQC_OK);
        CU_ASSERT(xqc_wt_session_flush(session) == XQC_OK);
        CU_ASSERT(h3s->stream->stream_send_offset == sent);
        CU_ASSERT(session->request->body_sent == body_sent);

        session->send_buf[0] = 0;
        session->send_len = 1;
        CU_ASSERT(xqc_wt_session_flush(session) == -XQC_ESTATE);
        CU_ASSERT(h3s->stream->stream_send_offset == sent);
        CU_ASSERT(session->close_error == 0 && h3s->stream->stream_err == 0);
        session->send_len = 0;
    }
    xqc_engine_destroy(h3c->conn->engine);
    CU_ASSERT(version_closes == 1);
}

void
xqc_test_wt_client_session_response(void)
{
    version_client_response("200");
    version_client_response("204");
}

void
xqc_test_wt_client_session_rejected(void)
{
    version_client_response("403");
    version_client_response("404");
}


static void
version_protocol_response(const char *value, const char *expected,
    xqc_bool_t duplicate)
{
    xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    char alpha[] = "alpha", quoted[] = "quoted\\\"proto";
    const char *protocols[] = {alpha, quoted, ""};
    int err = -1;
    xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, protocols, 3, &err);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT(err == XQC_OK && !session->open);
    CU_ASSERT(session->request->header_sent == 0);
    CU_ASSERT_PTR_NULL(xqc_wt_session_get_application_protocol(session));
    CU_ASSERT_STRING_EQUAL(session->client_protocols,
                           "\"alpha\", \"quoted\\\\\\\"proto\", \"\"");
    memset(alpha, 'x', strlen(alpha));
    memset(quoted, 'x', strlen(quoted));
    version_peer_settings(session->wt_conn, XQC_TRUE, XQC_TRUE);
    CU_ASSERT(session->request->header_sent > 0);
    CU_ASSERT_STRING_EQUAL(session->client_protocols,
                           "\"alpha\", \"quoted\\\\\\\"proto\", \"\"");
    const char *names[] = {":status", "wt-protocol", "wt-protocol"};
    const char *values[] = {"200", value, value};
    version_headers(session->request, names, values,
                    value ? (duplicate ? 3 : 2) : 1);
    CU_ASSERT(xqc_h3_request_on_recv_header(session->request) == XQC_OK);
    if (expected) {
        CU_ASSERT(version_creates == 1 && version_closes == 0);
        CU_ASSERT(session->open && !session->closed);
        CU_ASSERT_STRING_EQUAL(
            xqc_wt_session_get_application_protocol(session), expected);
    } else {
        CU_ASSERT(version_creates == 0 && version_closes == 1);
        CU_ASSERT(!session->open && session->closed);
        CU_ASSERT_PTR_NULL(xqc_wt_session_get_application_protocol(session));
        CU_ASSERT(xqc_wt_session_get_close_error_code(session) == 0x0817b3dd);
        CU_ASSERT(session->request->h3_stream->stream->stream_err
                  == 0x0817b3dd);
        CU_ASSERT(h3c->conn->conn_err == 0);
    }
    xqc_engine_destroy(h3c->conn->engine);
    CU_ASSERT(version_closes == 1);
}

static void
version_server_protocol(const char *value, xqc_bool_t valid)
{
    xqc_h3_conn_t *h3 = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_FALSE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3);
    version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
    xqc_h3_request_t *request = version_request(h3, "webtransport-h3");
    CU_ASSERT_PTR_NOT_NULL_FATAL(request);
    xqc_http_header_t *offer = &request->h3_header[0].headers[5];
    const char name[] = "wt-available-protocols", protocols[] = "\"moqt-22\"";
    xqc_free(offer->name.iov_base);
    xqc_free(offer->value.iov_base);
    offer->name = (struct iovec){xqc_malloc(sizeof(name) - 1), sizeof(name) - 1};
    offer->value = (struct iovec){xqc_malloc(sizeof(protocols) - 1),
                                   sizeof(protocols) - 1};
    memcpy(offer->name.iov_base, name, sizeof(name) - 1);
    memcpy(offer->value.iov_base, protocols, sizeof(protocols) - 1);
    xqc_http_header_t fields[] = {
        {.name = {":status", 7}, .value = {"200", 3}},
        {.name = {"wt-protocol", 11}, .value = {(void *)value, strlen(value)}},
    };
    xqc_http_headers_t response = {.headers = fields, .count = 2};
    version_response = &response;
    CU_ASSERT_EQUAL(xqc_h3_request_on_recv_header(request), XQC_OK);
    version_response = NULL;
    xqc_wt_session_t *session = xqc_wt_conn_find_session(conn,
        request->h3_stream->stream_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT_EQUAL(session->open, valid);
    CU_ASSERT_EQUAL(version_creates, valid);
    if (valid) {
        const char *selected = xqc_wt_session_get_application_protocol(session);
        CU_ASSERT_PTR_NOT_NULL_FATAL(selected);
        CU_ASSERT_STRING_EQUAL(selected, "moqt-22");
    } else {
        CU_ASSERT(session->closed && request->header_sent == 0);
        CU_ASSERT_PTR_NULL(xqc_wt_session_get_application_protocol(session));
        CU_ASSERT_EQUAL(h3->conn->conn_err, 0);
    }
    xqc_engine_destroy(h3->conn->engine);
}

void
xqc_test_wt_application_protocol(void)
{
    /* draft-ietf-webtrans-http3-16 Section 3.3; RFC 9651 Section 4.2. */
    version_protocol_response("\"alpha\"", "alpha", XQC_FALSE);
    version_protocol_response("\"quoted\\\\\\\"proto\"",
                              "quoted\\\"proto", XQC_FALSE);
    version_protocol_response("\"\"", "", XQC_FALSE);
    version_protocol_response("  \"alpha\";flag; flag=?0;num=-1.25;int=42"
        ";date=@-5;token=*a:/;bytes=:AQI=:;text=\"a\\\"b\""
        ";display=%\"caf%c3%a9\"  ", "alpha", XQC_FALSE);
    version_protocol_response("\"alpha\";bytes=:AQI:;empty=::",
                              "alpha", XQC_FALSE);
    CU_ASSERT_PTR_NULL(xqc_wt_session_get_application_protocol(NULL));
    version_server_protocol("\"moqt-22\"", XQC_TRUE);
}

void
xqc_test_wt_application_protocol_errors(void)
{
    /*
     * Section 3.3: required, malformed or unoffered selection closes only WT.
     */
    const char *invalid[] = {
        NULL, "alpha", "1", "?1", ":YWxwaGE=:", "%\"alpha\"",
        "\"beta\"", "\"alpha\", \"alpha\"", "(\"alpha\")",
        "\"alpha\"garbage", "\"alpha", "\"al\\pha\"", "\"al\npha\"",
        "\t\"alpha\"", "\"alpha\"\t", "\"alpha\" ;flag", "\"alpha\";",
        "\"alpha\";Upper", "\"alpha\";v=", "\"alpha\";v=?2",
        "\"alpha\";v=@1.5", "\"alpha\";v=@", "\"alpha\";v=-",
        "\"alpha\";v=1234567890123456", "\"alpha\";v=1234567890123.1",
        "\"alpha\";v=1.", "\"alpha\";v=1.2345", "\"alpha\";v=(1)",
        "\"alpha\";v=:a:", "\"alpha\";v=:!:", "\"alpha\";v=:AQI===:",
        "\"alpha\";v=:AQ=I:", "\"alpha\";v=:AQI", "\"alpha\";v=\"x",
        "\"alpha\";v=%\"%gg\"", "\"alpha\";v=%\"%ff\"",
        "\"alpha\";v=%\"%e2%82\"", "\"alpha\";v=%\"%\"",
        "\"alpha\";v=%oops", "\"alpha\";v=%\"unterminated",
    };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        version_protocol_response(invalid[i], NULL, XQC_FALSE);
    }
    version_protocol_response("\"alpha\"", NULL, XQC_TRUE);
    /* Draft-16 3.3: the server exposes only a valid, offered selection. */
    version_server_protocol("\"other\"", XQC_FALSE);
    version_server_protocol("moqt-22", XQC_FALSE);
}

void
xqc_test_wt_application_protocol_inputs(void)
{
    xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    char long_protocol[1026];
    memset(long_protocol, 'a', sizeof(long_protocol) - 1);
    long_protocol[sizeof(long_protocol) - 1] = '\0';
    const char *invalid[] = {NULL, "bad\nprotocol", "non-ascii\x80",
                             long_protocol};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        int err = 0;
        const char *protocols[] = {invalid[i]};
        CU_ASSERT_PTR_NULL(xqc_wt_client_open_session_with_headers(
            h3c, "localhost", "/wt", NULL, protocols, 1, &err));
        CU_ASSERT(err == -XQC_EPARAM);
        CU_ASSERT(xqc_wt_get_conn_from_h3(h3c)->session_count == 0);
    }
    int err = 0;
    CU_ASSERT_PTR_NULL(xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, NULL, 1, &err));
    CU_ASSERT(err == -XQC_EPARAM);
    const char *protocols[17];
    long_protocol[1024] = '\0';
    for (size_t i = 0; i < 17; i++) {
        protocols[i] = long_protocol;
    }
    CU_ASSERT_PTR_NULL(xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, protocols, 17, &err));
    CU_ASSERT(err == -XQC_EPARAM);
    CU_ASSERT_PTR_NULL(xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, protocols, SIZE_MAX, &err));
    CU_ASSERT(err == -XQC_EPARAM);
    xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, protocols, 1, &err);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT(err == XQC_OK);
    CU_ASSERT(strlen(session->client_protocols) == 1026);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_draft07_protocol_compat(void)
{
    for (unsigned pending = 0; pending < 2; pending++) {
        xqc_h3_conn_t *h3 = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_7,
                                            XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3);
        if (!pending) {
            version_peer_settings(conn, XQC_TRUE, XQC_FALSE);
        }
        const char *protocols[] = {"moqt-22"};
        int error;
        CU_ASSERT_PTR_NULL(xqc_wt_client_open_session_with_headers(h3,
            "localhost", "/moqt", NULL, protocols, 1, &error));
        xqc_wt_session_t *session =
            xqc_wt_client_open_session_with_protocols_compat(h3, "localhost",
                "/moqt", NULL, protocols, 1, &error);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(session->draft07_protocols);
        CU_ASSERT_EQUAL(error, XQC_OK);
        CU_ASSERT_EQUAL(session->request->header_sent, 0);
        if (pending) {
            version_peer_settings(conn, XQC_TRUE, XQC_FALSE);
        } else {
            xqc_stream_t *stream = session->h3_stream->stream;
            CU_ASSERT_EQUAL(stream->stream_if->stream_write_notify(
                stream, session->h3_stream), XQC_OK);
        }
        CU_ASSERT(session->request->header_sent > 0);
        CU_ASSERT_EQUAL(conn->negotiated_version,
                        XQC_WEBTRANSPORT_DRAFT_VERSION_7);
        const char *names[] = {":status", "wt-protocol"};
        const char *values[] = {"200", "\"moqt-22\""};
        version_headers(session->request, names, values, 2);
        CU_ASSERT_EQUAL(xqc_h3_request_on_recv_header(session->request), XQC_OK);
        CU_ASSERT(session->open && !session->closed);
        CU_ASSERT_STRING_EQUAL(session->application_protocol, "moqt-22");
        xqc_engine_destroy(h3->conn->engine);
        CU_ASSERT_EQUAL(version_closes, 1);
    }
}

void
xqc_test_wt_draft07_protocol_compat_errors(void)
{
    const char *values[] = {NULL, "moqt-22", "\"other\""};
    for (unsigned i = 0; i < 3; i++) {
        xqc_h3_conn_t *h3 = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_7,
                                            XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3);
        const char *protocols[] = {"moqt-22"};
        int error;
        xqc_wt_session_t *session =
            xqc_wt_client_open_session_with_protocols_compat(h3, "localhost",
                "/moqt", NULL, protocols, 1, &error);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        version_peer_settings(session->wt_conn, XQC_TRUE, XQC_FALSE);
        const char *names[] = {":status", "wt-protocol"};
        const char *fields[] = {"200", values[i]};
        version_headers(session->request, names, fields, values[i] ? 2 : 1);
        CU_ASSERT_EQUAL(xqc_h3_request_on_recv_header(session->request), XQC_OK);
        CU_ASSERT(!session->open && session->closed);
        CU_ASSERT_EQUAL(version_creates, 0);
        CU_ASSERT_EQUAL(version_closes, 1);
        CU_ASSERT_PTR_NULL(session->application_protocol);
        CU_ASSERT_EQUAL(h3->conn->conn_err, 0);
        xqc_engine_destroy(h3->conn->engine);
    }
}

static unsigned version_send_errors, version_handshake_errors;

static void version_error_log(xqc_log_level_t level, const void *buf,
    size_t size, void *data);

static void
version_error_log(xqc_log_level_t level, const void *buf,
    size_t size, void *data)
{
    char message[XQC_MAX_LOG_LEN];
    size = xqc_min(size, sizeof(message) - 1);
    memcpy(message, buf, size);
    message[size] = '\0';
    if (strstr(message, "WT CONNECT send failed")) {
        CU_ASSERT(level == XQC_LOG_ERROR);
        version_send_errors++;
    }
    if (strstr(message, "WT CONNECT after handshake failed")) {
        CU_ASSERT(level == XQC_LOG_ERROR);
        version_handshake_errors++;
    }
}

void
xqc_test_wt_handshake_request_result(void)
{
#ifndef XQC_DISABLE_LOG
    const unsigned log_enabled = 1;
#else
    const unsigned log_enabled = 0;
#endif

    /* Draft-16 Section 3.2: defer CONNECT until TLS handshake completion. */
    for (unsigned scenario = 0; scenario < 6; scenario++) {
        unsigned fail = scenario % 2;
        unsigned trigger = scenario / 2;
        xqc_h3_conn_t *h3c = version_engine(
            XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_connection_t *transport = h3c->conn;
        transport->conn_flag &= ~XQC_CONN_FLAG_TLS_HSK_COMPLETED;
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        if (trigger != 1) {
            version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
        }
        int err = 0;
        xqc_wt_session_t *session = xqc_wt_client_open_session(
            h3c, "localhost", "/wt", "https://localhost", &err);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(err == XQC_OK && !session->request_sent && !session->closed);
        xqc_h3_request_t *request = session->request;
        xqc_log_callbacks_t callbacks = {
            .xqc_log_write_err = version_error_log,
        };
        xqc_log_t log = {
            .log_level = XQC_LOG_ERROR, .log_callbacks = &callbacks,
        };
        xqc_log_t *saved_log = h3c->log;
        h3c->log = &log;
        version_send_errors = version_handshake_errors = 0;
        if (fail) {
            /* A deterministic terminal error without allocator injection. */
            h3c->peer_h3_conn_settings.max_field_section_size = 1;
        }
        transport->conn_flag |= XQC_CONN_FLAG_TLS_HSK_COMPLETED;
        if (trigger == 0) {
            h3c->h3_conn_callbacks.h3_conn_handshake_finished(h3c, NULL);
        } else if (trigger == 1) {
            version_peer_settings(conn, XQC_FALSE, XQC_TRUE);
        } else {
            CU_ASSERT(request->request_if->h3_request_write_notify(
                request, session) == XQC_OK);
        }
        CU_ASSERT(session->request_sent == !fail);
        CU_ASSERT(session->closed == fail);
        CU_ASSERT(version_closes == fail);
        CU_ASSERT(version_send_errors == (fail && log_enabled));
        CU_ASSERT(version_handshake_errors
                  == (fail && trigger == 0 && log_enabled));
        CU_ASSERT_PTR_EQUAL(session->request, request);
        CU_ASSERT(conn->session_count == 1 && transport->conn_err == 0);
        if (fail) {
            CU_ASSERT(session->close_error == H3_INTERNAL_ERROR);
            /* No second notification or premature destruction on retry. */
            h3c->h3_conn_callbacks.h3_conn_handshake_finished(h3c, NULL);
            CU_ASSERT(version_closes == 1);
            CU_ASSERT(version_send_errors == log_enabled);
        }
        h3c->log = saved_log;
        xqc_engine_destroy(transport->engine);
        CU_ASSERT(version_closes == 1);
    }
}

static xqc_engine_t *
version_settings_engine(void)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    if (!conn) {
        return NULL;
    }
    xqc_engine_t *engine = conn->engine;
    xqc_h3_callbacks_t app;
    xqc_memzero(&app, sizeof(app));
    CU_ASSERT(xqc_h3_ctx_init(engine, &app) == XQC_OK);
    CU_ASSERT(xqc_wt_ctx_init(engine, NULL, NULL, NULL) == XQC_OK);
    return engine;
}

void
xqc_test_wt_highest_version_precedence(void)
{
    /* Draft-02 Section 6 / draft-07 Section 6 / draft-16 Section 7.1:
     * DRAFT00 must not preempt a higher jointly supported version. */
    for (unsigned scenario = 0; scenario < 4; scenario++) {
        xqc_bool_t draft07 = !!(scenario & 1);
        xqc_bool_t chrome = !!(scenario & 2);
        xqc_wt_ctx_t ctx;
        xqc_h3_conn_t h3c;
        xqc_connection_t transport;
        xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
            draft07 ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
                    : XQC_WEBTRANSPORT_DRAFT_VERSION_16);
        CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
        xqc_h3_setting_t full[] = {
            {0x08, 1}, {0x33, 1}, {XQC_WT_SETTING_DRAFT00, 1},
            {WT_TEST_SETTING_07, 1}, {WT_TEST_SETTING_16, 1},
        };
        CU_ASSERT(xqc_wt_conn_peer_settings(&h3c, full,
            chrome ? 3 : sizeof(full) / sizeof(full[0]), NULL)
            == XQC_H3_SETTINGS_ACCEPT);
        CU_ASSERT(conn->negotiated_version
            == (chrome ? XQC_WEBTRANSPORT_DRAFT_VERSION_2
                : draft07 ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
                          : XQC_WEBTRANSPORT_DRAFT_VERSION_16));
        CU_ASSERT(xqc_wt_conn_requirements_met(conn));
        if (chrome) {
            CU_ASSERT(xqc_wt_conn_is_draft2(conn));
            CU_ASSERT(!conn->flow_control_enabled);
        } else {
            CU_ASSERT(!xqc_wt_conn_is_draft2(conn));
        }
        CU_ASSERT(h3c.flags & XQC_H3_CONN_FLAG_WEBTRANSPORT);
        xqc_wt_conn_destroy(conn);
    }
}

void
xqc_test_wt_draft2_fallback_local_support(void)
{
    /* draft-02 Sections 3.1, 6: both sides advertise the selected version.
     * Both configured maxima support standard draft-02 on plain h3. */
    for (unsigned client = 0; client < 2; client++) {
        for (unsigned scenario = 0; scenario < 4; scenario++) {
            xqc_bool_t draft07 = !!(scenario & 1);
            xqc_bool_t peer02 = !!(scenario & 2);
            xqc_h3_conn_t *h3c = version_engine(draft07
                ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
                : XQC_WEBTRANSPORT_DRAFT_VERSION_16, client);
            CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
            xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
            xqc_h3_conn_settings_t *local = &h3c->local_h3_conn_settings;
            unsigned advertised02 = 0;
            for (size_t i = 0; i < local->extern_settings_count; i++) {
                advertised02 += local->extern_settings[i].identifier
                    == XQC_WT_SETTING_DRAFT00
                    && local->extern_settings[i].value == 1;
            }
            CU_ASSERT(advertised02 == 1);
            xqc_wt_session_t *session = NULL;
            if (client) {
                int err = 0;
                session = xqc_wt_client_open_session(
                    h3c, "localhost", "/wt", "https://localhost", &err);
                CU_ASSERT_PTR_NOT_NULL_FATAL(session);
                CU_ASSERT(err == XQC_OK && !session->request_sent);
            }
            xqc_h3_setting_t peer[] = {
                {0x08, 1}, {0x33, 1}, {XQC_WT_SETTING_DRAFT00, peer02},
            };
            CU_ASSERT(xqc_wt_conn_peer_settings(h3c, peer, 3, NULL)
                      == XQC_H3_SETTINGS_ACCEPT);
            CU_ASSERT(conn->negotiated_version == (peer02
                ? XQC_WEBTRANSPORT_DRAFT_VERSION_2 : 0));
            CU_ASSERT(xqc_wt_conn_requirements_met(conn) == peer02);
            CU_ASSERT(!!(h3c->flags & XQC_H3_CONN_FLAG_WEBTRANSPORT)
                      == peer02);
            CU_ASSERT(!conn->flow_control_enabled);
            CU_ASSERT(h3c->conn->conn_err == 0);
            if (client) {
                CU_ASSERT(session->request_sent == peer02);
                CU_ASSERT(session->closed == !peer02);
                CU_ASSERT(version_closes == !peer02);
                if (!peer02) {
                    CU_ASSERT(session->request->header_sent == 0);
                    CU_ASSERT(session->close_error
                              == XQC_WT_REQUIREMENTS_NOT_MET);
                } else {
                    CU_ASSERT(session->request->header_sent > 0);
                    CU_ASSERT(xqc_wt_conn_is_draft2(conn));
                }
            }
            xqc_engine_destroy(h3c->conn->engine);
        }
    }
}

void
xqc_test_wt_draft2_config_rejected(void)
{
    /* The stripped branch keeps draft-02 negotiation-only: configuring it
     * as the engine's supported maximum is a parameter error, and even a
     * full valid table fails on the draft_version field alone. */
    xqc_engine_t *engine = test_create_engine();
    CU_ASSERT_PTR_NOT_NULL_FATAL(engine);
    CU_ASSERT(xqc_wt_ctx_init(engine, NULL, NULL, NULL) == XQC_OK);
    xqc_webtransport_conn_settings_t settings = xqc_wt_ctx_get(engine)
        ->settings;
    settings.draft_version = XQC_WEBTRANSPORT_DRAFT_VERSION_2;
    CU_ASSERT(xqc_wt_engine_set_default_settings(engine, &settings)
              == -XQC_EPARAM);
    /* The rejected table never reached the engine state. */
    CU_ASSERT(xqc_wt_ctx_get(engine)->settings.draft_version
                  == XQC_WEBTRANSPORT_DRAFT_VERSION_16);
    xqc_engine_destroy(engine);
}

void
xqc_test_wt_standard_draft2_close_capsule(void)
{
    /* Standard draft-02 (draft-16 engine, plain h3, DRAFT00 negotiation)
     * runs the CLOSE_WEBTRANSPORT_SESSION capsule in both directions
     * (draft-02 Section 5): a received capsule closes without FIN and
     * preserves error code and reason, and close_with_error encodes the
     * capsule instead of the legacy bare FIN. */
    xqc_wt_ctx_t ctx;
    xqc_h3_conn_t h3c;
    xqc_connection_t transport;
    xqc_wt_conn_t *conn = version_conn(&ctx, &h3c, &transport,
                                       XQC_WEBTRANSPORT_DRAFT_VERSION_16);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_h3_setting_t settings[] = {
        {0x33, 1}, {XQC_WT_SETTING_DRAFT00, 1},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(
        &h3c, settings, sizeof(settings) / sizeof(settings[0]), NULL)
        == XQC_H3_SETTINGS_ACCEPT);
    CU_ASSERT(conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_2);
    CU_ASSERT(xqc_wt_conn_is_draft2(conn));

    xqc_wt_session_t *receiver = xqc_wt_session_init(0, conn, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(receiver);
    receiver->open = XQC_TRUE;
    unsigned char wire[64];
    size_t n = xqc_wt_put_varint(UINT64_C(0x2843), wire, sizeof(wire));
    n += xqc_wt_put_varint(8, wire + n, sizeof(wire) - n);
    wire[n++] = 0;
    wire[n++] = 0;
    wire[n++] = 0;
    wire[n++] = 17;
    memcpy(wire + n, "done", 4);
    n += 4;
    CU_ASSERT(xqc_wt_session_recv_capsules(receiver, wire, n, 0) == XQC_OK);
    CU_ASSERT(receiver->closed && receiver->peer_closed
              && receiver->send_fin);
    CU_ASSERT(receiver->close_error == 17);
    CU_ASSERT(strcmp(receiver->close_reason, "done") == 0);

    xqc_wt_session_t *sender = xqc_wt_session_init(4, conn, NULL);
    CU_ASSERT_PTR_NOT_NULL_FATAL(sender);
    sender->open = XQC_TRUE;
    CU_ASSERT(xqc_wt_session_close_with_error(sender, 42, "gone", 4)
              == -XQC_ESTATE);
    CU_ASSERT(sender->closed && sender->send_fin && sender->send_len > 0);
    uint64_t capsule_type = 0;
    xqc_wt_get_varint(sender->send_buf, sender->send_len, &capsule_type);
    CU_ASSERT(capsule_type == UINT64_C(0x2843));
    CU_ASSERT(sender->close_error == 42);
    CU_ASSERT(strcmp(sender->close_reason, "gone") == 0);
    xqc_wt_conn_destroy(conn);
}

void
xqc_test_wt_standard_draft2_handshake_headers(void)
{
    /* Draft-02 Section 6: verify the version offer and response. */
    xqc_h3_conn_t *h3c = version_engine_sessions(
        XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE, 2);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_h3_setting_t settings[] = {
        {0x33, 1}, {XQC_WT_SETTING_DRAFT00, 1},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(
        h3c, settings, sizeof(settings) / sizeof(settings[0]), NULL)
        == XQC_H3_SETTINGS_ACCEPT);
    CU_ASSERT(conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_2);
    CU_ASSERT(xqc_wt_conn_is_draft2(conn));

    xqc_h3_request_t *request = version_request(h3c, "webtransport");
    CU_ASSERT_PTR_NOT_NULL_FATAL(request);
    const char *names[] = {":method", ":protocol", ":scheme", ":authority",
                           ":path", "origin", "sec-webtransport-http3-draft02"};
    const char *values[] = {"CONNECT", "webtransport", "https", "localhost",
                            "/wt", "https://localhost", "1"};
    version_headers(request, names, values, 7);
    version_resp_count = 0;
    CU_ASSERT(xqc_h3_request_on_recv_header(request) == XQC_OK);
    xqc_wt_session_t *session = xqc_wt_conn_find_session(
        conn, request->h3_stream->stream_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT(session->open && !session->closed);
    CU_ASSERT(version_resp_count == 2);
    CU_ASSERT(strcmp(version_resp_name[0], ":status") == 0);
    CU_ASSERT(strcmp(version_resp_value[0], "200") == 0);
    CU_ASSERT(strcmp(version_resp_name[1], "sec-webtransport-http3-draft")
              == 0);
    CU_ASSERT(strcmp(version_resp_value[1], "draft02") == 0);

    const char *bad_values[] = {"CONNECT", "webtransport", "https",
                                "localhost", "/wt", "https://localhost", "2"};
    for (size_t count = 6; count <= 7; count++) {
        xqc_h3_request_t *other = version_request(h3c, "webtransport");
        CU_ASSERT_PTR_NOT_NULL_FATAL(other);
        version_headers(other, names, bad_values, count);
        CU_ASSERT(xqc_h3_request_on_recv_header(other) == XQC_OK);
        xqc_wt_session_t *rejected = xqc_wt_conn_find_session(
            conn, other->h3_stream->stream_id);
        CU_ASSERT_PTR_NOT_NULL_FATAL(rejected);
        CU_ASSERT(rejected->closed);
        CU_ASSERT(rejected->close_error == H3_MESSAGE_ERROR);
    }
    xqc_engine_destroy(h3c->conn->engine);

    const char *response_names[] = {":status",
                                    "sec-webtransport-http3-draft"};
    for (unsigned good = 0; good <= 1; good++) {
        h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        CU_ASSERT(xqc_wt_conn_peer_settings(h3c, settings, 2, NULL)
                  == XQC_H3_SETTINGS_ACCEPT);
        int err = XQC_OK;
        session = xqc_wt_client_open_session(
            h3c, "localhost", "/wt", "https://localhost", &err);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(err == XQC_OK && session->request_sent);
        const char *response_values[] = {"200", "draft02"};
        version_headers(session->request, response_names, response_values,
                        good ? 2 : 1);
        CU_ASSERT(xqc_h3_request_on_recv_header(session->request) == XQC_OK);
        CU_ASSERT(session->open == good);
        CU_ASSERT(session->closed == !good);
        if (!good) {
            CU_ASSERT(session->close_error == H3_MESSAGE_ERROR);
        }
        xqc_engine_destroy(h3c->conn->engine);
    }
}

void
xqc_test_wt_standard_draft2_version_header_injection(void)
{
    /* draft-02 Section 6 is the server's obligation: an application that
     * wholesale replaces the response table (e.g. 200 + x-request-id)
     * must not be able to drop the version echo. */
    xqc_http_header_t business[2] = {
        {.name = {(void *)":status", 7}, .value = {(void *)"200", 3}},
        {.name = {(void *)"x-request-id", 12},
         .value = {(void *)"req-42", 6}},
    };
    xqc_http_headers_t replaced = {.headers = business, .count = 2};
    xqc_http_header_t merged[3];
    CU_ASSERT(xqc_wt_version_header_present(&replaced) == XQC_FALSE);
    xqc_wt_append_version_header(&replaced, merged);
    CU_ASSERT(replaced.count == 3);
    CU_ASSERT(strcmp((const char *)replaced.headers[0].name.iov_base,
                     ":status") == 0);
    CU_ASSERT(strcmp((const char *)replaced.headers[1].name.iov_base,
                     "x-request-id") == 0);
    CU_ASSERT(replaced.headers[2].name.iov_len == 28
              && memcmp(replaced.headers[2].name.iov_base,
                       "sec-webtransport-http3-draft", 28) == 0);
    CU_ASSERT(replaced.headers[2].value.iov_len == 7
              && memcmp(replaced.headers[2].value.iov_base,
                       "draft02", 7) == 0);

    /* An application that echoes the header itself stays untouched. */
    xqc_http_header_t echoed[2] = {
        {.name = {(void *)":status", 7}, .value = {(void *)"200", 3}},
        {.name = {(void *)"sec-webtransport-http3-draft", 28},
         .value = {(void *)"draft02", 7}},
    };
    xqc_http_headers_t app_headers = {.headers = echoed, .count = 2};
    CU_ASSERT(xqc_wt_version_header_present(&app_headers) == XQC_TRUE);
    CU_ASSERT(app_headers.count == 2 && app_headers.headers == echoed);
    echoed[1].value.iov_base = (void *)"draft07";
    CU_ASSERT(xqc_wt_version_header_present(&app_headers) == -XQC_EPARAM);
}

static void
version_response_feedback(version_response_case_t test_case)
{
    xqc_bool_t present = test_case == WT_RESPONSE_FEEDBACK_PRESENT
        || test_case == WT_RESPONSE_VERSION_MIXED_CASE;
    xqc_bool_t feedback = test_case != WT_RESPONSE_FEEDBACK_DISABLED;
    xqc_bool_t before_encode = test_case == WT_RESPONSE_BEFORE_ENCODE_ERROR;
    xqc_bool_t after_encode = test_case == WT_RESPONSE_AFTER_ENCODE_ERROR;
    xqc_bool_t send_error = before_encode || after_encode;
    xqc_h3_conn_t *h3c = version_engine(
        XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_FALSE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    xqc_h3_setting_t settings[] = {
        {0x33, 1}, {XQC_WT_SETTING_DRAFT00, 1},
    };
    CU_ASSERT(xqc_wt_conn_peer_settings(h3c, settings, 2, NULL)
              == XQC_H3_SETTINGS_ACCEPT);
    xqc_h3_request_t *request = version_request(h3c, "webtransport");
    CU_ASSERT_PTR_NOT_NULL_FATAL(request);
    const char *names[] = {":method", ":protocol", ":scheme", ":authority",
                           ":path", "origin", "sec-webtransport-http3-draft02"};
    const char *values[] = {"CONNECT", "webtransport", "https", "localhost",
                            "/wt", "https://localhost", "1"};
    version_headers(request, names, values, 7);
    xqc_http_header_t fields[] = {
        {.name = {(void *)":status", 7}, .value = {(void *)"200", 3},
         .save_nv_hit_flags = feedback, .nv_hit_flags = 0xa5},
        {.name = {(void *)"x-app", 5}, .value = {(void *)"ok", 2},
         .save_nv_hit_flags = feedback, .nv_hit_flags = 0x5a},
        {.name = {(void *)"sec-webtransport-http3-draft", 28},
         .value = {(void *)"draft02", 7}},
    };
    if (test_case == WT_RESPONSE_VERSION_MIXED_CASE) {
        fields[2].name.iov_base = (void *)"Sec-WebTransport-Http3-Draft";
    }
    xqc_http_header_t saved[3];
    memcpy(saved, fields, sizeof(fields));
    xqc_http_headers_t response = {
        .headers = fields, .count = present ? 3 : 2,
    };
    /* Keep the encoded field section queued for independent decoding. */
    request->h3_stream->stream->stream_flow_ctl.fc_max_stream_data_can_send = 0;
    if (before_encode) {
        h3c->peer_h3_conn_settings.max_field_section_size = 1;
    }
    if (after_encode) {
        request->h3_stream->stream->stream_state_send =
            XQC_SEND_STREAM_ST_RESET_SENT;
    }
    version_response = &response;
    xqc_int_t ret = xqc_h3_request_on_recv_header(request);
    version_response = NULL;
    CU_ASSERT(send_error ? ret < 0 : ret == XQC_OK);
    xqc_wt_session_t *session = xqc_wt_conn_find_session(
        xqc_wt_get_conn_from_h3(h3c), request->h3_stream->stream_id);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT(session->open == !send_error);
    CU_ASSERT_PTR_EQUAL(response.headers, fields);
    CU_ASSERT(response.count == (size_t)(present ? 3 : 2));
    /* xqc_http3.h: opt-in hit flags are outputs even if sending later fails. */
    if (feedback && !before_encode) {
        CU_ASSERT(fields[0].nv_hit_flags == XQC_NV_HIT_BOTH);
        CU_ASSERT(fields[1].nv_hit_flags == XQC_NV_HIT_NONE);
        saved[0].nv_hit_flags = XQC_NV_HIT_BOTH;
        saved[1].nv_hit_flags = XQC_NV_HIT_NONE;
    }
    CU_ASSERT(memcmp(saved, fields, sizeof(fields)) == 0);
    if (!send_error) {
        CU_ASSERT_FALSE_FATAL(xqc_list_empty(&request->h3_stream->send_buf));
        xqc_list_buf_t *encoded = xqc_list_entry(
            request->h3_stream->send_buf.prev, xqc_list_buf_t, list_head);
        xqc_rep_ctx_t *rep = xqc_rep_ctx_create(request->h3_stream->stream_id);
        CU_ASSERT_PTR_NOT_NULL_FATAL(rep);
        xqc_http_headers_t decoded = {0};
        xqc_bool_t blocked = XQC_FALSE;
        ssize_t consumed = xqc_qpack_dec_headers(h3c->qpack, rep,
            encoded->buf->data, encoded->buf->data_len, &decoded,
            UINT64_MAX, XQC_TRUE, &blocked);
        CU_ASSERT(consumed == (ssize_t)encoded->buf->data_len && !blocked);
        unsigned versions = 0, custom = 0;
        for (size_t i = 0; i < decoded.count; i++) {
            const xqc_http_header_t *field = &decoded.headers[i];
            if (field->name.iov_len == 28
                && memcmp(field->name.iov_base,
                           "sec-webtransport-http3-draft", 28) == 0)
            {
                versions++;
                CU_ASSERT(field->value.iov_len == 7);
                CU_ASSERT(memcmp(field->value.iov_base, "draft02", 7) == 0);
            }
            custom += field->name.iov_len == 5
                && memcmp(field->name.iov_base, "x-app", 5) == 0
                && field->value.iov_len == 2
                && memcmp(field->value.iov_base, "ok", 2) == 0;
        }
        /* draft-02 Section 6; RFC 9110 Sections 5.1, 5.3: one version field. */
        CU_ASSERT(versions == 1 && custom == 1);
        xqc_h3_headers_free(&decoded);
        xqc_rep_ctx_free(rep);
    }
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_response_hit_flags(void)
{
    version_response_feedback(WT_RESPONSE_FEEDBACK_MISSING);
    version_response_feedback(WT_RESPONSE_FEEDBACK_PRESENT);
    version_response_feedback(WT_RESPONSE_FEEDBACK_DISABLED);
}

void
xqc_test_wt_response_hit_flags_errors(void)
{
    version_response_feedback(WT_RESPONSE_BEFORE_ENCODE_ERROR);
    version_response_feedback(WT_RESPONSE_AFTER_ENCODE_ERROR);
}

void
xqc_test_wt_response_mixed_case_version(void)
{
    version_response_feedback(WT_RESPONSE_VERSION_MIXED_CASE);
}

void
xqc_test_wt_connect_headers(void)
{
    const char *te_values[] = {"trailers", "Trailers", "TRAILERS", "tRaIlErS"};
    for (unsigned mode = 0; mode < 4; mode++) {
        xqc_bool_t legacy = mode & 1;
        xqc_h3_conn_t *h3c = version_engine(legacy
            ? XQC_WEBTRANSPORT_DRAFT_VERSION_7
            : XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
        if (mode >= 2) {
            version_peer_settings(conn, XQC_TRUE, !legacy);
        }
        int err;
        const char *protocols[] = {"example"};
        xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
            h3c, "localhost", "/wt", "https://localhost",
            legacy ? NULL : protocols, legacy ? 0 : 1, &err);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(err == XQC_OK && !session->request_sent);
        CU_ASSERT_PTR_NULL(session->client_headers);
        CU_ASSERT(session->request->header_sent == 0);
        char key[] = "X-Custom", value[] = "FiRsT";
        CU_ASSERT(xqc_wt_connect_headers_add(session, key, value) == XQC_OK);
        xqc_memset(key, 'z', sizeof(key) - 1);
        xqc_memset(value, 'z', sizeof(value) - 1);
        CU_ASSERT(xqc_wt_connect_headers_add(session, "x-custom", "second")
                  == XQC_OK);
        CU_ASSERT(xqc_wt_connect_headers_add(session, "x-empty", "")
                  == XQC_OK);
        char te_value[9];
        xqc_memcpy(te_value, te_values[mode], sizeof(te_value));
        CU_ASSERT(xqc_wt_connect_headers_add(session, "TE", te_value)
                  == XQC_OK);
        CU_ASSERT_STRING_EQUAL(te_value, te_values[mode]);
        xqc_wt_headers_t *headers = session->client_headers;
        CU_ASSERT_PTR_NOT_NULL_FATAL(headers);
        CU_ASSERT(headers->count == 4 && headers->bytes == 44);
        CU_ASSERT_STRING_EQUAL(headers->fields[0].name.iov_base, "x-custom");
        CU_ASSERT_STRING_EQUAL(headers->fields[0].value.iov_base, "FiRsT");
        CU_ASSERT_STRING_EQUAL(headers->fields[1].value.iov_base, "second");
        CU_ASSERT(headers->fields[2].value.iov_len == 0);
        CU_ASSERT_STRING_EQUAL(headers->fields[3].name.iov_base, "te");
        CU_ASSERT_STRING_EQUAL(headers->fields[3].value.iov_base,
                               "trailers");
        CU_ASSERT(headers->fields[0].flags == XQC_HTTP_HEADER_FLAG_NEVER_INDEX);
        if (mode < 2) {
            h3c->conn->conn_flag &= ~XQC_CONN_FLAG_TLS_HSK_COMPLETED;
            version_peer_settings(conn, XQC_TRUE, !legacy);
            CU_ASSERT(!session->request_sent);
            CU_ASSERT(xqc_wt_connect_headers_add(session, "x-later", "pending")
                      == XQC_OK);
            h3c->conn->conn_flag |= XQC_CONN_FLAG_TLS_HSK_COMPLETED;
        }
        /* Exercise the same writable notification used after a ready open. */
        xqc_stream_t *stream = session->h3_stream->stream;
        CU_ASSERT(stream->stream_if->stream_write_notify(
            stream, session->h3_stream) == XQC_OK);
        CU_ASSERT(session->request_sent && session->request->header_sent > 0);
        CU_ASSERT_PTR_EQUAL(session->client_headers, headers);
        CU_ASSERT_STRING_EQUAL(headers->fields[0].value.iov_base, "FiRsT");
        CU_ASSERT(xqc_wt_connect_headers_add(session, "x-too-late", "value")
                  == -XQC_ESTATE);
        xqc_engine_destroy(h3c->conn->engine);
        CU_ASSERT(version_closes == 1);
    }
}

void
xqc_test_wt_connect_headers_errors(void)
{
    const char *keys[] = {"", ":method", ":unknown", "host", "Origin",
        "WT-Available-Protocols", "wt-protocol", "content-length",
        "Sec-WebTransport-Http3-Draft02", "sec-webtransport-http3-draft",
        "Connection", "proxy-connection", "keep-alive", "transfer-encoding",
        "Upgrade", "bad key", "bad:key", "bad\tkey", "bad\rkey", "bad\nkey",
        "bad\177key", "bad\200key", "te"};
    const char *values[] = {"line\rbreak", "line\nbreak", "bad\001value",
        "bad\177value", " leading", "trailing ", "\tleading", "trailing\t"};
    xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                        XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    int err;
    xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, NULL, 0, &err);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    CU_ASSERT(xqc_wt_connect_headers_add(session, ":path", "/other")
              == -XQC_EPARAM);
    CU_ASSERT_PTR_NULL(session->client_headers);
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x-kept", "ok") == XQC_OK);
    xqc_wt_headers_t *headers = session->client_headers;
    CU_ASSERT_PTR_NOT_NULL_FATAL(headers);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        CU_ASSERT(xqc_wt_connect_headers_add(session, keys[i], "invalid")
                  == -XQC_EPARAM);
        CU_ASSERT(headers->count == 1 && headers->bytes == 8);
    }
    /* RFC 9114 Section 4.2 forbids these field-value octets and edge OWS. */
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++) {
        CU_ASSERT(xqc_wt_connect_headers_add(session, "x-test", values[i])
                  == -XQC_EPARAM);
        CU_ASSERT(headers->count == 1 && headers->bytes == 8);
    }
    const char *te_invalid[] = {"", "trailer", "trailersX", "trailers, gzip",
        "trailers;q=1", "trailerX"};
    for (size_t i = 0; i < sizeof(te_invalid) / sizeof(te_invalid[0]); i++) {
        CU_ASSERT(xqc_wt_connect_headers_add(session, "TE", te_invalid[i])
                  == -XQC_EPARAM);
        CU_ASSERT(headers->count == 1 && headers->bytes == 8);
    }
    CU_ASSERT_STRING_EQUAL(headers->fields[0].value.iov_base, "ok");
    CU_ASSERT(xqc_wt_connect_headers_add(NULL, "x", "y") == -XQC_EPARAM);
    CU_ASSERT(xqc_wt_connect_headers_add(session, NULL, "y") == -XQC_EPARAM);
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", NULL) == -XQC_EPARAM);
    session->client = XQC_FALSE;
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "y") == -XQC_ESTATE);
    session->client = XQC_TRUE;
    session->closed = XQC_TRUE;
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "y") == -XQC_ESTATE);
    session->closed = XQC_FALSE;
    session->wt_conn->closing = XQC_TRUE;
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "y") == -XQC_ESTATE);
    session->wt_conn->closing = XQC_FALSE;
    session->request->header_sent = 1;
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "y") == -XQC_ESTATE);
    session->request->header_sent = 0;
    CU_ASSERT(headers->count == 1 && headers->bytes == 8);
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x-token!#$%&'*+-.^_`|~",
                                        "interior\tspace \200") == XQC_OK);
    CU_ASSERT(xqc_wt_connect_headers_add(session, "hos", "ok") == XQC_OK);
    CU_ASSERT(xqc_wt_connect_headers_add(session, "host-extra", "ok")
              == XQC_OK);
    while (headers->count < XQC_WT_CONNECT_HEADERS_MAX_COUNT) {
        CU_ASSERT_FATAL(xqc_wt_connect_headers_add(session, "x", "") == XQC_OK);
    }
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "") == -XQC_EPARAM);
    CU_ASSERT(headers->count == XQC_WT_CONNECT_HEADERS_MAX_COUNT);
    xqc_engine_destroy(h3c->conn->engine);

    h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16, XQC_TRUE);
    CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
    session = xqc_wt_client_open_session_with_headers(
        h3c, "localhost", "/wt", NULL, NULL, 0, &err);
    CU_ASSERT_PTR_NOT_NULL_FATAL(session);
    char large[XQC_WT_CONNECT_HEADERS_MAX_BYTES + 1];
    xqc_memset(large, 'a', sizeof(large));
    large[sizeof(large) - 1] = '\0';
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", large) == -XQC_EPARAM);
    CU_ASSERT(xqc_wt_connect_headers_add(session, large, "x") == -XQC_EPARAM);
    CU_ASSERT_PTR_NULL(session->client_headers);
    large[sizeof(large) - 2] = '\0';
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", large) == XQC_OK);
    headers = session->client_headers;
    CU_ASSERT_PTR_NOT_NULL_FATAL(headers);
    CU_ASSERT(headers->bytes == XQC_WT_CONNECT_HEADERS_MAX_BYTES);
    CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "") == -XQC_EPARAM);
    CU_ASSERT(headers->count == 1);
    CU_ASSERT_PTR_NULL(xqc_wt_client_open_session_with_headers(
        NULL, "localhost", "/wt", NULL, NULL, 0, &err));
    CU_ASSERT(err == -XQC_ESTATE && headers->count == 1);
    xqc_engine_destroy(h3c->conn->engine);
}

void
xqc_test_wt_connect_headers_send_error(void)
{
    for (unsigned send = 0; send < 2; send++) {
        xqc_h3_conn_t *h3c = version_engine(XQC_WEBTRANSPORT_DRAFT_VERSION_16,
                                            XQC_TRUE);
        CU_ASSERT_PTR_NOT_NULL_FATAL(h3c);
        int err;
        xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
            h3c, "localhost", "/wt", NULL, NULL, 0, &err);
        CU_ASSERT_PTR_NOT_NULL_FATAL(session);
        CU_ASSERT(err == XQC_OK && !session->request_sent);
        CU_ASSERT(xqc_wt_connect_headers_add(session, "x-custom", "pending")
                  == XQC_OK);
        if (send) {
            h3c->peer_h3_conn_settings.max_field_section_size = 1;
            version_peer_settings(session->wt_conn, XQC_TRUE, XQC_TRUE);
            CU_ASSERT(session->closed && !session->request_sent);
            CU_ASSERT(session->close_error == H3_INTERNAL_ERROR);
            CU_ASSERT(version_closes == 1);
            CU_ASSERT(xqc_wt_connect_headers_add(session, "x", "y")
                      == -XQC_ESTATE);
            CU_ASSERT(xqc_wt_client_send_request(session) == XQC_OK);
            CU_ASSERT(version_closes == 1);
        }
        /* Session teardown frees fields on both pending and failed sends. */
        CU_ASSERT_PTR_NOT_NULL(session->client_headers);
        xqc_engine_destroy(h3c->conn->engine);
        CU_ASSERT(version_closes == 1);
    }
}
