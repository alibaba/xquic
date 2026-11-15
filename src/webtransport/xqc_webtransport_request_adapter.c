/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */
#include "src/webtransport/xqc_webtransport_request_adapter.h"
#include "src/webtransport/xqc_webtransport_conn.h"
#include "src/webtransport/xqc_webtransport_session.h"
#include "src/webtransport/xqc_webtransport_stream.h"
#include "src/webtransport/xqc_webtransport_dgram.h"
#include "src/http3/xqc_h3_conn.h"
#include "src/http3/xqc_h3_request.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_packet_out.h"
#include "src/common/xqc_malloc.h"
#include "src/common/xqc_str.h"

#define XQC_WT_ALPN_ERROR UINT64_C(0x0817b3dd)
#define XQC_WT_PROTOCOL_MAX 1024
#define XQC_WT_PROTOCOL_LIST_MAX 4096

/* Implementation limits for copied request strings, including the NUL. */
#define XQC_WT_AUTHORITY_MAX_LEN 4096
#define XQC_WT_PATH_MAX_LEN 4096
#define XQC_WT_ORIGIN_MAX_LEN 4096

/* Five pseudo-headers, Origin, application protocols and the draft header. */
#define XQC_WT_CONNECT_HEADER_COUNT 8

static xqc_bool_t xqc_wt_header_is(const xqc_http_header_t *header,
    const char *name, const char *value);
static unsigned xqc_wt_response_status(const xqc_http_headers_t *headers);
static xqc_int_t xqc_wt_response(xqc_h3_request_t *request,
    const char *status);
static xqc_int_t xqc_wt_request_headers(xqc_h3_request_t *request,
    void *data, const xqc_http_headers_t *headers);
static xqc_int_t xqc_wt_accept_session(xqc_wt_session_t *session);
static xqc_int_t xqc_wt_client_response(xqc_wt_session_t *session);
static char *xqc_wt_encode_protocols(const char *const *protocols,
    size_t count, int *err);
static xqc_bool_t xqc_wt_protocols_length(const char *const *protocols,
    size_t count, size_t *length);
static xqc_bool_t xqc_wt_protocol_string(const unsigned char **pos,
    const unsigned char *end, char *output, size_t capacity);
static xqc_bool_t xqc_wt_protocol_parameters(const unsigned char **cursor,
    const unsigned char *end);
static xqc_bool_t xqc_wt_protocol_parameter_value(const unsigned char **pos,
    const unsigned char *end);
static xqc_int_t xqc_wt_negotiate_protocol(xqc_wt_session_t *session,
    const xqc_http_headers_t *headers, const xqc_http_headers_t *offer);
static xqc_int_t xqc_wt_notify_ready(xqc_wt_session_t *session,
    xqc_http_headers_t *headers);
static xqc_wt_session_t *xqc_wt_request_session(xqc_h3_request_t *request);
static xqc_wt_session_t *xqc_wt_client_open_protocols(xqc_h3_conn_t *h3c,
    const char *authority, const char *path, const char *origin,
    const char *const *protocols, size_t protocol_count,
    xqc_bool_t draft07_compat, int *err);
static xqc_int_t xqc_wt_adapter_create(xqc_h3_request_t *request,
    void *user_data);
static xqc_int_t xqc_wt_adapter_classify(xqc_h3_request_t *request,
    xqc_request_notify_flag_t flags, void *user_data);
static xqc_int_t xqc_wt_adapter_read(xqc_h3_request_t *request,
    xqc_request_notify_flag_t flags, void *user_data);
static xqc_int_t xqc_wt_adapter_write(xqc_h3_request_t *request,
    void *user_data);
static void xqc_wt_adapter_closing(xqc_h3_request_t *request,
    xqc_int_t error, void *user_data);
static xqc_int_t xqc_wt_adapter_close(xqc_h3_request_t *request,
    void *user_data);

static xqc_h3_request_callbacks_t xqc_wt_pending_callbacks = {
    .h3_request_read_notify = xqc_wt_adapter_classify,
};

static xqc_h3_request_callbacks_t xqc_wt_session_callbacks = {
    .h3_request_read_notify = xqc_wt_adapter_read,
    .h3_request_write_notify = xqc_wt_adapter_write,
    .h3_request_closing_notify = xqc_wt_adapter_closing,
    .h3_request_close_notify = xqc_wt_adapter_close,
};

static xqc_h3_request_callbacks_t xqc_wt_closed_callbacks;

void
xqc_wt_request_adapter_init(xqc_wt_conn_t *conn)
{
    conn->app_request_callbacks = conn->h3_conn->h3_request_callbacks;
    conn->h3_conn->h3_request_callbacks.h3_request_create_notify =
        xqc_wt_adapter_create;
}

void
xqc_wt_request_adapter_detach(xqc_h3_request_t *request)
{
    request->request_if = &xqc_wt_closed_callbacks;
}

static xqc_wt_session_t *
xqc_wt_request_session(xqc_h3_request_t *request)
{
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(request->h3_stream->h3c);
    return xqc_wt_conn_find_session(conn, request->h3_stream->stream_id);
}

static xqc_int_t
xqc_wt_adapter_create(xqc_h3_request_t *request, void *user_data)
{
    xqc_h3_stream_t *stream = request->h3_stream;
    xqc_bool_t incoming = (stream->stream_id & 1)
        != (stream->h3c->conn->conn_type == XQC_CONN_TYPE_SERVER);
    if (incoming) {
        /* Classify CONNECT before creating ordinary application state. */
        request->request_if = &xqc_wt_pending_callbacks;
        return XQC_OK;
    }
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(stream->h3c);
    if (conn->client_creating) {
        request->request_if = &xqc_wt_session_callbacks;
        return XQC_OK;
    }
    return conn->app_request_callbacks.h3_request_create_notify
        ? conn->app_request_callbacks.h3_request_create_notify(
            request, user_data) : XQC_OK;
}

static xqc_int_t
xqc_wt_adapter_classify(xqc_h3_request_t *request,
    xqc_request_notify_flag_t flags, void *user_data)
{
    if (!(flags & XQC_REQ_NOTIFY_READ_HEADER)) {
        return XQC_OK;
    }
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(request->h3_stream->h3c);
    xqc_int_t ret = xqc_wt_request_headers(
        request, conn, &request->h3_header[XQC_H3_REQUEST_HEADER]);
    if (ret < 0) {
        return ret;
    }
    if (ret > 0) {
        request->request_if = &xqc_wt_session_callbacks;
        return xqc_wt_adapter_read(request, flags, user_data);
    }
    request->request_if = &request->h3_stream->h3c->h3_request_callbacks;
    if (conn->app_request_callbacks.h3_request_create_notify) {
        ret = conn->app_request_callbacks.h3_request_create_notify(request,
                                                                   user_data);
        if (ret != XQC_OK) {
            return ret;
        }
    }
    return request->request_if->h3_request_read_notify
        ? request->request_if->h3_request_read_notify(
            request, flags, request->user_data) : XQC_OK;
}

static xqc_int_t
xqc_wt_adapter_read(xqc_h3_request_t *request,
    xqc_request_notify_flag_t flags, void *user_data)
{
    return xqc_wt_request_read(request, flags,
                               xqc_wt_request_session(request));
}

static xqc_int_t
xqc_wt_adapter_write(xqc_h3_request_t *request, void *user_data)
{
    xqc_wt_session_t *session = xqc_wt_request_session(request);
    if (session && session->client && !session->request_sent) {
        xqc_int_t ret = xqc_wt_client_send_request(session);
        return session->closed ? XQC_OK : ret;
    }
    return session ? xqc_wt_session_flush(session) : XQC_OK;
}

void
xqc_wt_request_fail(xqc_wt_session_t *session, uint64_t error)
{
    session->closed = XQC_TRUE;
    session->close_error = (uint32_t)error;
    xqc_wt_session_close_streams(session);
    xqc_stream_t *stream = session->request->h3_stream->stream;
    /* A QPACK-blocked request can outlive its transport stream. */
    if (stream) {
        xqc_write_stop_sending_to_packet(stream->stream_conn, stream, error);
        xqc_stream_reset(stream, error);
    }
    xqc_wt_session_notify_closed(session);
}

static xqc_bool_t
xqc_wt_protocols_length(const char *const *protocols, size_t count,
    size_t *length)
{
    *length = 0;
    if ((!protocols && count) || count > XQC_WT_PROTOCOL_LIST_MAX / 4) {
        return XQC_FALSE;
    }
    for (size_t i = 0; i < count; i++) {
        if (!protocols[i]) {
            return XQC_FALSE;
        }
        size_t n = 0;
        for (; protocols[i][n]; n++) {
            unsigned char c = protocols[i][n];
            if (n == XQC_WT_PROTOCOL_MAX || c < 0x20 || c > 0x7e) {
                return XQC_FALSE;
            }
            *length += c == '"' || c == '\\' ? 2 : 1;
        }
        *length += i ? 4 : 2;
        if (*length > XQC_WT_PROTOCOL_LIST_MAX) {
            return XQC_FALSE;
        }
    }
    return XQC_TRUE;
}

/* draft-ietf-webtrans-http3-16 Section 3.3; RFC 9651 Sections 4.1, 4.2. */
static char *
xqc_wt_encode_protocols(const char *const *protocols, size_t count, int *err)
{
    size_t length;
    if (err) {
        *err = -XQC_EPARAM;
    }
    if (!xqc_wt_protocols_length(protocols, count, &length)) {
        return NULL;
    }
    char *encoded = xqc_malloc(length + 1);
    if (!encoded) {
        if (err) {
            *err = -XQC_EMALLOC;
        }
        return NULL;
    }
    char *p = encoded;
    for (size_t i = 0; i < count; i++) {
        if (i) {
            *p++ = ',';
            *p++ = ' ';
        }
        *p++ = '"';
        for (const char *v = protocols[i]; *v; v++) {
            if (*v == '"' || *v == '\\') {
                *p++ = '\\';
            }
            *p++ = *v;
        }
        *p++ = '"';
    }
    *p = '\0';
    return encoded;
}

static xqc_bool_t
xqc_wt_protocol_string(const unsigned char **pos, const unsigned char *end,
    char *output, size_t capacity)
{
    const unsigned char *p = *pos;
    size_t n = 0;
    if (p == end || *p++ != '"') {
        return XQC_FALSE;
    }
    while (p < end) {
        unsigned char c = *p++;
        if (c == '"') {
            if (output) {
                output[n] = '\0';
            }
            *pos = p;
            return XQC_TRUE;
        }
        if (c == '\\') {
            if (p == end || (*p != '\\' && *p != '"')) {
                return XQC_FALSE;
            }
            c = *p++;
        }
        if (c < 0x20 || c > 0x7e || (output && n + 1 >= capacity)) {
            return XQC_FALSE;
        }
        if (output) {
            output[n++] = c;
        }
    }
    return XQC_FALSE;
}

static xqc_bool_t
xqc_wt_protocol_parameter_value(const unsigned char **pos,
    const unsigned char *end)
{
    const unsigned char *p = *pos;
    if (p == end) {
        return XQC_FALSE;
    }
    if (*p == '"') {
        return xqc_wt_protocol_string(pos, end, NULL, 0);
    }
    if (*p == '%') {
        unsigned char decoded[XQC_WT_PROTOCOL_LIST_MAX];
        size_t n = 0;
        if (++p == end || *p++ != '"') {
            return XQC_FALSE;
        }
        while (p < end && *p != '"') {
            unsigned char c = *p++;
            if (c < 0x20 || c > 0x7e) {
                return XQC_FALSE;
            }
            if (c == '%') {
                unsigned value = 0;
                for (unsigned i = 0; i < 2; i++) {
                    if (p == end || !((*p >= '0' && *p <= '9')
                        || (*p >= 'a' && *p <= 'f')))
                    {
                        return XQC_FALSE;
                    }
                    value = value * 16 + (*p <= '9'
                        ? *p - '0' : *p - 'a' + 10);
                    p++;
                }
                c = value;
            }
            if (n == sizeof(decoded)) {
                return XQC_FALSE;
            }
            decoded[n++] = c;
        }
        if (p == end || !xqc_wt_valid_utf8(decoded, n)) {
            return XQC_FALSE;
        }
        *pos = p + 1;
        return XQC_TRUE;
    }
    if (*p == '?') {
        if (++p == end || (*p != '0' && *p != '1')) {
            return XQC_FALSE;
        }
        *pos = p + 1;
        return XQC_TRUE;
    }
    if (*p == ':') {
        size_t digits = 0, padding = 0;
        for (p++; p < end && *p != ':'; p++) {
            if (*p == '=') {
                padding++;
            } else if (!padding && ((*p >= 'a' && *p <= 'z')
                || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9')
                || *p == '+' || *p == '/'))
            {
                digits++;
            } else {
                return XQC_FALSE;
            }
        }
        if (p == end || digits % 4 == 1 || padding > 2
            || (padding && (digits + padding) % 4 != 0))
        {
            return XQC_FALSE;
        }
        *pos = p + 1;
        return XQC_TRUE;
    }
    if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z')
        || *p == '*')
    {
        do {
            p++;
        } while (p < end && ((*p >= 'A' && *p <= 'Z')
            || (*p >= 'a' && *p <= 'z') || (*p >= '0' && *p <= '9')
            || (*p && strchr("!#$%&'*+-.^_`|~:/", *p))));
        *pos = p;
        return XQC_TRUE;
    }
    xqc_bool_t date = *p == '@';
    if (date && ++p == end) {
        return XQC_FALSE;
    }
    if (*p == '-') {
        p++;
    }
    size_t digits = 0;
    while (p < end && *p >= '0' && *p <= '9') {
        p++;
        digits++;
    }
    if (!digits || digits > 15) {
        return XQC_FALSE;
    }
    if (p < end && *p == '.') {
        if (date || digits > 12) {
            return XQC_FALSE;
        }
        digits = 0;
        for (p++; p < end && *p >= '0' && *p <= '9'; p++) {
            digits++;
        }
        if (!digits || digits > 3) {
            return XQC_FALSE;
        }
    }
    *pos = p;
    return XQC_TRUE;
}

static xqc_bool_t
xqc_wt_protocol_parameters(const unsigned char **cursor,
    const unsigned char *end)
{
    const unsigned char *pos = *cursor;
    while (pos < end && *pos == ';') {
        pos++;
        while (pos < end && *pos == ' ') {
            pos++;
        }
        if (pos == end || !((*pos >= 'a' && *pos <= 'z') || *pos == '*')) {
            return XQC_FALSE;
        }
        do {
            pos++;
        } while (pos < end && ((*pos >= 'a' && *pos <= 'z')
            || (*pos >= '0' && *pos <= '9') || *pos == '_'
            || *pos == '-' || *pos == '.' || *pos == '*'));
        if (pos < end && *pos == '=') {
            pos++;
            if (!xqc_wt_protocol_parameter_value(&pos, end)) {
                return XQC_FALSE;
            }
        }
    }
    *cursor = pos;
    return XQC_TRUE;
}

xqc_int_t
xqc_wt_select_application_protocol(const xqc_http_headers_t *headers,
    const char *const *protocols, size_t protocol_count,
    const char **selected)
{
    static const char name[] = "wt-available-protocols";
    unsigned char list[XQC_WT_PROTOCOL_LIST_MAX];
    size_t length, fields = 0;
    const char *match = NULL;

    if (!selected) {
        return -XQC_EPARAM;
    }
    *selected = NULL;
    if (!headers || (headers->count && !headers->headers)
        || !xqc_wt_protocols_length(protocols, protocol_count, &length))
    {
        return -XQC_EPARAM;
    }
    length = 0;
    /* RFC 9651 Section 4.2 combines all field lines before parsing. */
    for (size_t i = 0; i < headers->count; i++) {
        const xqc_http_header_t *header = &headers->headers[i];
        if (header->name.iov_len && !header->name.iov_base) {
            return -XQC_EPARAM;
        }
        if (header->name.iov_len != sizeof(name) - 1) {
            continue;
        }
        const unsigned char *key = header->name.iov_base;
        size_t n = 0;
        while (n < sizeof(name) - 1 && xqc_tolower(key[n]) == name[n]) {
            n++;
        }
        if (n != sizeof(name) - 1) {
            continue;
        }
        if (fields++) {
            if (sizeof(list) - length < 2) {
                return -XQC_EPARAM;
            }
            list[length++] = ',';
            list[length++] = ' ';
        }
        n = header->value.iov_len;
        if (n > sizeof(list) - length || (n && !header->value.iov_base)) {
            return -XQC_EPARAM;
        }
        if (n) {
            memcpy(list + length, header->value.iov_base, n);
            length += n;
        }
    }
    const unsigned char *pos = list, *end = list + length;
    while (pos < end && *pos == ' ') {
        pos++;
    }
    while (pos < end) {
        char offered[XQC_WT_PROTOCOL_MAX + 1];
        if (!xqc_wt_protocol_string(&pos, end, offered, sizeof(offered))
            || !xqc_wt_protocol_parameters(&pos, end))
        {
            return -XQC_EPARAM;
        }
        for (size_t i = 0; !match && i < protocol_count; i++) {
            if (!strcmp(offered, protocols[i])) {
                match = protocols[i];
            }
        }
        while (pos < end && (*pos == ' ' || *pos == '\t')) {
            pos++;
        }
        if (pos == end) {
            break;
        }
        if (*pos++ != ',') {
            return -XQC_EPARAM;
        }
        while (pos < end && (*pos == ' ' || *pos == '\t')) {
            pos++;
        }
        if (pos == end) {
            return -XQC_EPARAM;
        }
    }
    /* draft-16 Section 3.3: a malformed suffix invalidates the whole field. */
    *selected = match;
    return match ? 1 : 0;
}

static xqc_int_t
xqc_wt_negotiate_protocol(xqc_wt_session_t *session,
    const xqc_http_headers_t *headers, const xqc_http_headers_t *offer)
{
    if (session->client && !session->client_protocols) {
        return XQC_OK;
    }
    const xqc_http_header_t *protocol = NULL;
    for (size_t i = 0; i < headers->count; i++) {
        if (xqc_wt_header_is(&headers->headers[i], "wt-protocol", NULL)) {
            if (protocol) {
                return -XQC_EPARAM;
            }
            protocol = &headers->headers[i];
        }
    }
    if (!protocol && !session->client) {
        return XQC_OK;
    }
    if (!protocol || !protocol->value.iov_base
        || protocol->value.iov_len > XQC_WT_PROTOCOL_LIST_MAX)
    {
        return -XQC_EPARAM;
    }
    const unsigned char *p = protocol->value.iov_base;
    const unsigned char *end = p + protocol->value.iov_len;
    while (p < end && *p == ' ') {
        p++;
    }
    char selected[XQC_WT_PROTOCOL_MAX + 1];
    if (!xqc_wt_protocol_string(&p, end, selected, sizeof(selected))
        || !xqc_wt_protocol_parameters(&p, end))
    {
        return -XQC_EPARAM;
    }
    while (p < end && *p == ' ') {
        p++;
    }
    if (p != end) {
        return -XQC_EPARAM;
    }
    xqc_bool_t matched = XQC_FALSE;
    if (!session->client) {
        const char *protocols[] = {selected}, *match = NULL;
        matched = xqc_wt_select_application_protocol(offer, protocols, 1,
                                                      &match) == 1;
    } else {
        p = (const unsigned char *)session->client_protocols;
        end = p + strlen(session->client_protocols);
        while (p < end) {
            char offered[XQC_WT_PROTOCOL_MAX + 1];
            if (!xqc_wt_protocol_string(&p, end, offered, sizeof(offered))) {
                return -XQC_EPARAM;
            }
            if (strcmp(offered, selected) == 0) {
                matched = XQC_TRUE;
                break;
            }
            if (p < end) {
                p += 2;
            }
        }
    }
    if (!matched) {
        return -XQC_EPARAM;
    }
    size_t n = strlen(selected) + 1;
    char *copy = xqc_malloc(n);
    if (!copy) {
        return -XQC_EMALLOC;
    }
    memcpy(copy, selected, n);
    xqc_free(session->application_protocol);
    session->application_protocol = copy;
    return XQC_OK;
}

xqc_int_t
xqc_wt_connect_headers_add(xqc_wt_session_t *session,
    const char *key, const char *value)
{
    static const char *reserved[] = {
        "host", "origin", "wt-available-protocols", "wt-protocol",
        "content-length", "connection", "proxy-connection", "keep-alive",
        "transfer-encoding", "upgrade", "sec-webtransport-http3-draft02",
        "sec-webtransport-http3-draft"
    };
    if (!session || !key || !*key || !value) {
        return -XQC_EPARAM;
    }
    if (!session->client || !session->request || session->closed
        || session->wt_conn->closing || session->request_sent
        || session->wt_conn->h3_conn->conn->conn_state >= XQC_CONN_STATE_CLOSING
        || session->request->header_sent)
    {
        return -XQC_ESTATE;
    }
    xqc_wt_headers_t *headers = session->client_headers;
    if (headers && headers->count == XQC_WT_CONNECT_HEADERS_MAX_COUNT) {
        return -XQC_EPARAM;
    }
    size_t klen = strlen(key), vlen = strlen(value);
    size_t remaining = XQC_WT_CONNECT_HEADERS_MAX_BYTES
                       - (headers ? headers->bytes : 0);
    if (klen > remaining || vlen > remaining - klen) {
        return -XQC_EPARAM;
    }
    /* RFC 9110 Sections 5.1, 5.6.2; RFC 9114 Section 4.2. */
    for (size_t i = 0; i < klen; i++) {
        unsigned char c = key[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
              || (c >= '0' && c <= '9') || strchr("!#$%&'*+-.^_`|~", c)))
        {
            return -XQC_EPARAM;
        }
    }
    for (size_t i = 0; i < vlen; i++) {
        unsigned char c = value[i];
        if ((c < 0x20 && c != '\t') || c == 0x7f
            || ((i == 0 || i == vlen - 1) && (c == ' ' || c == '\t')))
        {
            return -XQC_EPARAM;
        }
    }
    if (klen == 2 && xqc_tolower(key[0]) == 't'
        && xqc_tolower(key[1]) == 'e')
    {
        /* RFC 9110 Section 10.1.4 / RFC 5234 Section 2.3. */
        if (vlen != 8) {
            return -XQC_EPARAM;
        }
        for (size_t i = 0; i < vlen; i++) {
            if (xqc_tolower((unsigned char)value[i]) != "trailers"[i]) {
                return -XQC_EPARAM;
            }
        }
        value = "trailers";
    }
    char *copy = xqc_malloc(klen + vlen + 2);
    if (!copy) {
        return -XQC_EMALLOC;
    }
    for (size_t i = 0; i < klen; i++) {
        copy[i] = key[i] >= 'A' && key[i] <= 'Z' ? key[i] + 'a' - 'A' : key[i];
    }
    copy[klen] = '\0';
    for (size_t i = 0; i < sizeof(reserved) / sizeof(reserved[0]); i++) {
        if (strncmp(copy, reserved[i], klen + 1) == 0) {
            xqc_free(copy);
            return -XQC_EPARAM;
        }
    }
    xqc_memcpy(copy + klen + 1, value, vlen + 1);
    if (!headers) {
        headers = xqc_calloc(1, sizeof(*headers));
        if (!headers) {
            xqc_free(copy);
            return -XQC_EMALLOC;
        }
        session->client_headers = headers;
    }
    xqc_http_header_t *field = &headers->fields[headers->count++];
    field->name.iov_base = copy;
    field->name.iov_len = klen;
    field->value.iov_base = copy + klen + 1;
    field->value.iov_len = vlen;
    field->flags = XQC_HTTP_HEADER_FLAG_NEVER_INDEX;
    headers->bytes += klen + vlen;
    return XQC_OK;
}

xqc_wt_session_t *
xqc_wt_client_open_session(xqc_h3_conn_t *h3c, const char *authority,
    const char *path, const char *origin, int *err)
{
    xqc_wt_session_t *session = xqc_wt_client_open_session_with_headers(
        h3c, authority, path, origin, NULL, 0, err);
    if (session) {
        xqc_wt_client_send_request(session);
    }
    return session;
}

xqc_wt_session_t *
xqc_wt_client_open_session_with_headers(xqc_h3_conn_t *h3c,
    const char *authority, const char *path, const char *origin,
    const char *const *protocols, size_t protocol_count, int *err)
{
    return xqc_wt_client_open_protocols(h3c, authority, path, origin, protocols,
                                       protocol_count, XQC_FALSE, err);
}

xqc_wt_session_t *
xqc_wt_client_open_session_with_protocols_compat(xqc_h3_conn_t *h3c,
    const char *authority, const char *path, const char *origin,
    const char *const *protocols, size_t protocol_count, int *err)
{
    return xqc_wt_client_open_protocols(h3c, authority, path, origin, protocols,
                                       protocol_count, XQC_TRUE, err);
}

static xqc_wt_session_t *
xqc_wt_client_open_protocols(xqc_h3_conn_t *h3c, const char *authority,
    const char *path, const char *origin, const char *const *protocols,
    size_t protocol_count, xqc_bool_t draft07_compat, int *err)
{
    if (err) {
        *err = -XQC_EPARAM;
    }
    if (!authority || !*authority || !path || path[0] != '/') {
        return NULL;
    }
    size_t alen = strlen(authority) + 1, plen = strlen(path) + 1;
    size_t olen = origin ? strlen(origin) + 1 : 0;
    if (alen > XQC_WT_AUTHORITY_MAX_LEN || plen > XQC_WT_PATH_MAX_LEN
        || olen > XQC_WT_ORIGIN_MAX_LEN)
    {
        return NULL;
    }
    xqc_wt_conn_t *conn = xqc_wt_get_conn_from_h3(h3c);
    if (err) {
        *err = -XQC_ESTATE;
    }
    if (!conn || conn->closing || !h3c->conn
        || h3c->conn->conn_type != XQC_CONN_TYPE_CLIENT
        || (h3c->flags & XQC_H3_CONN_FLAG_GOAWAY_RECVD)
        || (protocol_count && conn->negotiated_version
                              == XQC_WEBTRANSPORT_DRAFT_VERSION_2)
        || (protocol_count && !draft07_compat
            && (conn->ctx->settings.draft_version
                    == XQC_WEBTRANSPORT_DRAFT_VERSION_7
                || conn->negotiated_version
                    == XQC_WEBTRANSPORT_DRAFT_VERSION_7))
        || (conn->settings_received && !xqc_wt_conn_requirements_met(conn)))
    {
        return NULL;
    }
    size_t limit = conn->ctx->settings.max_sessions_count;
    if (conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_7) {
        /* Draft-07 Section 3.4: respect the peer's concurrent session cap. */
        limit = xqc_min(limit, conn->peer_max_sessions);
    } else if (!conn->settings_received || !conn->flow_control_enabled) {
        limit = 1;
    }
    if (xqc_wt_conn_active_session_count(conn) >= limit) {
        return NULL;
    }
    char *encoded_protocols = NULL;
    if (protocol_count) {
        encoded_protocols = xqc_wt_encode_protocols(protocols,
                                                    protocol_count, err);
        if (!encoded_protocols) {
            return NULL;
        }
    }
    char *strings = xqc_malloc(alen + plen + olen);
    if (!strings) {
        xqc_free(encoded_protocols);
        if (err) {
            *err = -XQC_EMALLOC;
        }
        return NULL;
    }
    memcpy(strings, authority, alen);
    memcpy(strings + alen, path, plen);
    if (olen) {
        memcpy(strings + alen + plen, origin, olen);
    }
    conn->client_creating = XQC_TRUE;
    xqc_h3_request_t *request = xqc_h3_request_create(h3c->conn->engine,
                                                      &conn->cid, NULL, NULL);
    conn->client_creating = XQC_FALSE;
    if (!request) {
        xqc_free(strings);
        xqc_free(encoded_protocols);
        if (err) {
            *err = -XQC_ESTREAM_BLOCKED;
        }
        return NULL;
    }
    xqc_wt_session_t *session = xqc_wt_session_init(
        request->h3_stream->stream_id, conn, request->h3_stream);
    if (!session) {
        xqc_wt_request_adapter_detach(request);
        xqc_h3_request_close(request);
        xqc_free(strings);
        xqc_free(encoded_protocols);
        if (err) {
            *err = -XQC_EMALLOC;
        }
        return NULL;
    }
    session->client = XQC_TRUE;
    session->draft07_protocols = draft07_compat;
    session->client_authority = strings;
    session->client_path = strings + alen;
    session->client_origin = olen ? strings + alen + plen : NULL;
    session->client_protocols = encoded_protocols;
    /* Keep CONNECT editable until control returns to the engine. */
    request->h3_stream->flags |= XQC_HTTP3_STREAM_NEED_WRITE_NOTIFY;
    xqc_engine_wakeup_once(h3c->conn->engine);
    if (err) {
        *err = XQC_OK;
    }
    return session;
}

xqc_int_t
xqc_wt_client_send_request(xqc_wt_session_t *session)
{
    xqc_wt_conn_t *conn = session->wt_conn;
    if (!session->client || session->request_sent || session->closed
        || conn->closing
        || conn->h3_conn->conn->conn_state >= XQC_CONN_STATE_CLOSING
        || !conn->settings_received
        || !(conn->h3_conn->conn->conn_flag & XQC_CONN_FLAG_TLS_HSK_COMPLETED))
    {
        return XQC_OK;
    }
    /*
     * draft-ietf-webtrans-http3-16 §§3.1, 3.2: SETTINGS and no 0-RTT CONNECT.
     */
    if (conn->h3_conn->flags & XQC_H3_CONN_FLAG_GOAWAY_RECVD) {
        xqc_wt_request_fail(session, H3_REQUEST_REJECTED);
        return XQC_OK;
    }
    if (!xqc_wt_conn_requirements_met(conn)) {
        xqc_wt_request_fail(session, XQC_WT_REQUIREMENTS_NOT_MET);
        return XQC_OK;
    }
    if (session->client_protocols
        && (conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_2
            || (conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_7
                && !session->draft07_protocols)))
    {
        xqc_wt_request_fail(session, H3_REQUEST_REJECTED);
        return XQC_OK;
    }
    const char *names[XQC_WT_CONNECT_HEADER_COUNT] = {
        ":method", ":scheme", ":authority", ":path", ":protocol",
        "origin", "wt-available-protocols", "sec-webtransport-http3-draft02"};
    const char *values[XQC_WT_CONNECT_HEADER_COUNT] = {
        "CONNECT", "https", session->client_authority,
        session->client_path, conn->negotiated_version
            == XQC_WEBTRANSPORT_DRAFT_VERSION_16
            ? "webtransport-h3" : "webtransport", session->client_origin,
        session->client_protocols,
        /* draft-ietf-webtrans-http3-02 Section 6. */
        conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_2
            ? "1" : NULL};
    xqc_http_header_t fields[XQC_WT_CONNECT_HEADER_COUNT
                             + XQC_WT_CONNECT_HEADERS_MAX_COUNT];
    xqc_memzero(fields, sizeof(fields));
    xqc_http_headers_t headers = {
        .headers = fields,
    };
    for (size_t i = 0; i < XQC_WT_CONNECT_HEADER_COUNT; i++) {
        if (!values[i]) {
            continue;
        }
        xqc_http_header_t *field = &fields[headers.count++];
        field->name.iov_base = (void *)names[i];
        field->name.iov_len = strlen(names[i]);
        field->value.iov_base = (void *)values[i];
        field->value.iov_len = strlen(values[i]);
    }
    if (session->client_headers) {
        size_t count = session->client_headers->count;
        xqc_memcpy(fields + headers.count, session->client_headers->fields,
                   count * sizeof(*fields));
        headers.count += count;
    }
    ssize_t ret = xqc_h3_request_send_headers(session->request, &headers, 0);
    if (ret == -XQC_EAGAIN) {
        return XQC_OK;
    }
    if (ret < 0) {
        xqc_log(conn->h3_conn->log, XQC_LOG_ERROR,
                "|WT CONNECT send failed|session:%ui|ret:%z|",
                session->session_id, ret);
        xqc_wt_request_fail(session, H3_INTERNAL_ERROR);
        return (xqc_int_t)ret;
    }
    session->request_sent = XQC_TRUE;
    xqc_free(session->client_authority);
    session->client_authority = NULL;
    session->client_path = NULL;
    session->client_origin = NULL;
    return XQC_OK;
}

static void
xqc_wt_adapter_closing(xqc_h3_request_t *request, xqc_int_t error,
    void *user_data)
{
    xqc_wt_session_t *session = xqc_wt_request_session(request);
    if (session) {
        if (!session->closed) {
            session->close_error = (uint32_t)error;
        }
        session->closed = XQC_TRUE;
        xqc_wt_session_close_streams(session);
    }
}

static xqc_int_t
xqc_wt_adapter_close(xqc_h3_request_t *request, void *user_data)
{
    xqc_wt_session_destroy(xqc_wt_request_session(request));
    return XQC_OK;
}

static xqc_bool_t
xqc_wt_header_is(const xqc_http_header_t *header, const char *name,
    const char *value)
{
    return header->name.iov_len == strlen(name)
        && memcmp(header->name.iov_base, name, strlen(name)) == 0
        && (!value || (header->value.iov_len == strlen(value)
            && memcmp(header->value.iov_base, value, strlen(value)) == 0));
}

static xqc_int_t
xqc_wt_response(xqc_h3_request_t *request, const char *status)
{
    xqc_http_header_t header = {
        .name = {(void *)":status", 7},
        .value = {(void *)status, 3},
    };
    xqc_http_headers_t response = {.headers = &header, .count = 1};
    ssize_t ret = xqc_h3_request_send_headers(request, &response, 1);
    return ret < 0 ? (xqc_int_t)ret : XQC_OK;
}

/* draft-ietf-webtrans-http3-02 Section 6. */
static const char xqc_wt_version_name[] = "sec-webtransport-http3-draft";
static const xqc_http_header_t xqc_wt_version_field = {
    .name = {(void *)xqc_wt_version_name, sizeof(xqc_wt_version_name) - 1},
    .value = {(void *)"draft02", sizeof("draft02") - 1},
};

xqc_int_t
xqc_wt_version_header_present(const xqc_http_headers_t *response)
{
    /* The acceptance callback can replace the response table. Preserve
     * the version header required by draft-02 Section 6. */
    const xqc_http_header_t *version = &xqc_wt_version_field;
    xqc_bool_t found = XQC_FALSE;
    for (size_t i = 0; i < response->count; i++) {
        const xqc_http_header_t *field = &response->headers[i];
        unsigned char name[sizeof(xqc_wt_version_name) - 1];
        if (field->name.iov_len != sizeof(name)) {
            continue;
        }
        /* Match the lowercase names produced by the H3 sender (RFC 9110
         * Sections 5.1, 5.3), without modifying application storage. */
        xqc_str_tolower(name, field->name.iov_base, sizeof(name));
        if (memcmp(name, version->name.iov_base, sizeof(name)) == 0) {
            if (found || field->value.iov_len != version->value.iov_len
                || memcmp(field->value.iov_base, version->value.iov_base,
                          version->value.iov_len) != 0)
            {
                return -XQC_EPARAM;
            }
            found = XQC_TRUE;
        }
    }
    return found;
}

void
xqc_wt_append_version_header(xqc_http_headers_t *response,
    xqc_http_header_t *merged)
{
    if (response->count) {
        memcpy(merged, response->headers,
               response->count * sizeof(*merged));
    }
    merged[response->count] = xqc_wt_version_field;
    response->headers = merged;
    response->count++;
}

static unsigned
xqc_wt_response_status(const xqc_http_headers_t *headers)
{
    unsigned status = 0;
    /* RFC 9114 Sections 4.3 and 4.3.2: exactly one valid :status. */
    for (size_t i = 0; i < headers->count; i++) {
        const xqc_http_header_t *header = &headers->headers[i];
        if (!xqc_wt_header_is(header, ":status", NULL)) {
            if (header->name.iov_len > 0
                && ((const char *)header->name.iov_base)[0] == ':')
            {
                return 0;
            }
            continue;
        }
        const unsigned char *value = header->value.iov_base;
        if (status || header->value.iov_len != 3 || !value
            || value[0] < '1' || value[0] > '5'
            || value[1] < '0' || value[1] > '9'
            || value[2] < '0' || value[2] > '9')
        {
            return 0;
        }
        status = (value[0] - '0') * 100 + (value[1] - '0') * 10
            + value[2] - '0';
    }
    return status;
}

static xqc_int_t
xqc_wt_request_headers(xqc_h3_request_t *request, void *data,
    const xqc_http_headers_t *headers)
{
    xqc_wt_conn_t *conn = data;
    xqc_bool_t wt = XQC_FALSE;
    for (size_t i = 0; i < headers->count; i++) {
        wt |= xqc_wt_header_is(&headers->headers[i], ":protocol",
                               "webtransport-h3");
        wt |= xqc_wt_header_is(&headers->headers[i], ":protocol",
                               "webtransport");
    }
    if (!wt) {
        return 0;
    }
    if (xqc_wt_conn_active_session_count(conn)
        >= conn->ctx->settings.max_sessions_count)
    {
        if (request->h3_stream->stream) {
            xqc_stream_reset(request->h3_stream->stream, H3_REQUEST_REJECTED);
        }
        return 1;
    }
    xqc_wt_session_t *session = xqc_wt_session_init(
        request->h3_stream->stream_id, conn, request->h3_stream);
    if (!session) {
        return -XQC_EMALLOC;
    }
    return 1;
}

static xqc_int_t
xqc_wt_accept_session(xqc_wt_session_t *session)
{
    xqc_wt_conn_t *conn = session->wt_conn;
    unsigned char fin = 0;
    xqc_http_headers_t *headers =
        xqc_h3_request_recv_headers(session->request, &fin);
    if (!headers) {
        return -XQC_H3_DECODE_ERROR;
    }
    unsigned method = 0, protocol = 0, scheme = 0, authority = 0, path = 0;
    unsigned draft_header = 0;
    xqc_bool_t valid = XQC_TRUE;
    xqc_bool_t standard_draft2
        = conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_2;
    for (size_t i = 0; i < headers->count; i++) {
        xqc_http_header_t *header = &headers->headers[i];
        /* RFC 9114 Section 4.3: count names independently of values. */
        if (xqc_wt_header_is(header, ":method", NULL)) {
            method++;
            valid &= xqc_wt_header_is(header, ":method", "CONNECT");
        } else if (xqc_wt_header_is(header, ":protocol", NULL)) {
            protocol++;
            valid &= xqc_wt_header_is(header, ":protocol",
                conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_16
                    ? "webtransport-h3" : "webtransport");
        } else if (xqc_wt_header_is(header, ":scheme", NULL)) {
            scheme++;
            valid &= xqc_wt_header_is(header, ":scheme", "https");
        } else if (xqc_wt_header_is(header, ":authority", NULL)) {
            authority++;
            valid &= header->value.iov_len > 0;
        } else if (xqc_wt_header_is(header, ":path", NULL)) {
            path++;
            valid &= header->value.iov_len > 0
                && ((const char *)header->value.iov_base)[0] == '/';
        } else if (standard_draft2
                   && xqc_wt_header_is(
                       header, "sec-webtransport-http3-draft02", NULL))
        {
            /* draft-ietf-webtrans-http3-02 Section 6. */
            draft_header++;
            valid &= xqc_wt_header_is(
                header, "sec-webtransport-http3-draft02", "1");
        } else if (header->name.iov_len > 0
                   && ((const char *)header->name.iov_base)[0] == ':')
        {
            valid = XQC_FALSE;
        }
    }
    if (!valid || method != 1 || protocol != 1 || scheme != 1 || authority != 1
        || path != 1 || (standard_draft2 && draft_header != 1)
        || fin || !xqc_wt_conn_requirements_met(conn))
    {
        session->closed = XQC_TRUE;
        xqc_wt_request_fail(session, H3_MESSAGE_ERROR);
        return XQC_OK;
    }
    if (conn->negotiated_version == XQC_WEBTRANSPORT_DRAFT_VERSION_16) {
        xqc_list_head_t *pos;
        xqc_list_for_each(pos, &conn->session_list) {
            xqc_wt_session_t *other = xqc_list_entry(
                pos, xqc_wt_session_t, conn_list);
            if (other != session && other->open && !other->closed
                && !conn->flow_control_enabled)
            {
                /* draft-ietf-webtrans-http3-16 §5.1. */
                xqc_wt_request_fail(session, H3_REQUEST_REJECTED);
                return XQC_OK;
            }
        }
    }
    xqc_http_header_t response_fields[2] = {
        {.name = {(void *)":status", 7}, .value = {(void *)"200", 3},
         .flags = 0},
        xqc_wt_version_field,
    };
    xqc_http_headers_t response = {
        .headers = response_fields,
        .count = standard_draft2 ? 2 : 1,
    };
    xqc_webtransport_session_callbacks_t *cbs = &conn->ctx->session_cbs;
    if (!cbs->webtransport_will_create_session_notify
        || cbs->webtransport_will_create_session_notify(
            session, headers, &response,
            xqc_wt_session_get_callback_user_data(session)) != 1)
    {
        session->closed = XQC_TRUE;
        xqc_wt_session_close_streams(session);
        xqc_int_t ret = xqc_wt_response(session->request, "403");
        if (ret == XQC_OK) {
            session->response_status = 403;
        }
        return ret;
    }
    session->upper_layer_exists = XQC_TRUE;
    unsigned status = xqc_wt_response_status(&response);
    if (status < 200) {
        xqc_wt_request_fail(session, H3_INTERNAL_ERROR);
        return XQC_OK;
    }
    xqc_bool_t accepted = status < 300;
    if (accepted
        && xqc_wt_negotiate_protocol(session, &response, headers) != XQC_OK)
    {
        xqc_wt_request_fail(session, H3_INTERNAL_ERROR);
        return XQC_OK;
    }
    /* The draft-02 Section 6 echo must survive application table replacement.
     * Encoding consumes the temporary descriptors synchronously. */
    xqc_http_header_t *application_headers = response.headers;
    size_t application_count = response.count;
    xqc_http_header_t *injected = NULL;
    if (standard_draft2) {
        xqc_int_t present = xqc_wt_version_header_present(&response);
        if (present < 0) {
            xqc_wt_request_fail(session, H3_INTERNAL_ERROR);
            return XQC_OK;
        }
        if (!present) {
            injected = xqc_malloc((response.count + 1) * sizeof(*injected));
            if (injected == NULL) {
                xqc_wt_request_fail(session, H3_INTERNAL_ERROR);
                return XQC_OK;
            }
            xqc_wt_append_version_header(&response, injected);
        }
    }
    ssize_t ret = xqc_h3_request_send_headers(session->request, &response,
                                              !accepted);
    if (injected) {
        /* Preserve encoder outputs even if a later send step failed. */
        for (size_t i = 0; i < application_count; i++) {
            if (application_headers[i].save_nv_hit_flags) {
                application_headers[i].nv_hit_flags = injected[i].nv_hit_flags;
            }
        }
    }
    xqc_free(injected);
    if (ret < 0) {
        return (xqc_int_t)ret;
    }
    session->response_status = status;
    if (!accepted) {
        session->closed = XQC_TRUE;
        xqc_wt_session_close_streams(session);
        return XQC_OK;
    }
    return xqc_wt_notify_ready(session, headers);
}

static xqc_int_t
xqc_wt_notify_ready(xqc_wt_session_t *session, xqc_http_headers_t *headers)
{
    xqc_wt_conn_t *conn = session->wt_conn;
    xqc_webtransport_session_callbacks_t *cbs = &conn->ctx->session_cbs;
    session->open = XQC_TRUE;
    if (cbs->webtransport_session_create_notify) {
        xqc_int_t ret = cbs->webtransport_session_create_notify(
            session, headers, &conn->cid,
            xqc_wt_session_get_callback_user_data(session));
        if (ret != XQC_OK) {
            return xqc_wt_session_close_with_error(session, 1, NULL, 0);
        }
    }
    xqc_wt_conn_resume_streams(conn);
    xqc_wt_dgram_resume(session);
    return XQC_OK;
}

static xqc_int_t
xqc_wt_client_response(xqc_wt_session_t *session)
{
    uint8_t fin = 0;
    xqc_http_headers_t *headers =
        xqc_h3_request_recv_headers(session->request, &fin);
    if (!headers) {
        return XQC_OK;
    }
    unsigned status = xqc_wt_response_status(headers);
    if (!status) {
        xqc_wt_request_fail(session, H3_MESSAGE_ERROR);
        return XQC_OK;
    }
    if (status < 200) {
        return XQC_OK;
    }
    session->response_status = status;
    if (status >= 300) {
        /* Never follow redirects or report a rejected CONNECT as ready. */
        session->closed = XQC_TRUE;
        session->send_fin = XQC_TRUE;
        xqc_int_t ret = xqc_wt_session_flush(session);
        xqc_wt_session_notify_closed(session);
        return ret;
    }
    if (xqc_wt_conn_is_draft2(session->wt_conn)) {
        unsigned draft_header = 0;
        for (size_t i = 0; i < headers->count; i++) {
            const xqc_http_header_t *header = &headers->headers[i];
            if (xqc_wt_header_is(header, "sec-webtransport-http3-draft",
                                 NULL))
            {
                if (!xqc_wt_header_is(header, "sec-webtransport-http3-draft",
                                      "draft02"))
                {
                    xqc_wt_request_fail(session, H3_MESSAGE_ERROR);
                    return XQC_OK;
                }
                draft_header++;
            }
        }
        if (draft_header != 1) {
            xqc_wt_request_fail(session, H3_MESSAGE_ERROR);
            return XQC_OK;
        }
    }
    if (!xqc_wt_conn_requirements_met(session->wt_conn)) {
        xqc_wt_request_fail(session, H3_MESSAGE_ERROR);
        return XQC_OK;
    }
    xqc_int_t protocol_ret = xqc_wt_negotiate_protocol(session, headers, NULL);
    if (protocol_ret != XQC_OK) {
        xqc_wt_request_fail(session, protocol_ret == -XQC_EMALLOC
            ? H3_INTERNAL_ERROR : XQC_WT_ALPN_ERROR);
        return XQC_OK;
    }
    xqc_int_t ret = xqc_wt_notify_ready(session, headers);
    if (ret == XQC_OK && fin) {
        return xqc_wt_session_recv_capsules(session, NULL, 0, XQC_TRUE);
    }
    return ret;
}

xqc_int_t
xqc_wt_request_read(xqc_h3_request_t *request,
    xqc_request_notify_flag_t flags, void *data)
{
    xqc_wt_session_t *session = data;
    if (!session || (!session->open && session->closed)) {
        return XQC_OK;
    }
    if (!session->wt_conn->settings_received) {
        return XQC_OK;
    }
    if (!session->open) {
        xqc_int_t ret = session->client ? xqc_wt_client_response(session)
                                       : xqc_wt_accept_session(session);
        if (ret != XQC_OK || !session->open) {
            return ret;
        }
    }
    if (flags & XQC_REQ_NOTIFY_READ_BODY) {
        unsigned char buffer[4096], fin = 0;
        do {
            ssize_t n = xqc_h3_request_recv_body(request, buffer,
                                                 sizeof(buffer), &fin);
            if (n == -XQC_EAGAIN) {
                break;
            }
            if (n < 0) {
                return (xqc_int_t)n;
            }
            xqc_int_t ret = xqc_wt_session_recv_capsules(session, buffer,
                                                         n, fin);
            if (ret != XQC_OK) {
                xqc_wt_request_fail(
                    session, ret == -XQC_WT_FLOW_CONTROL_ERROR
                             ? XQC_WT_FLOW_CONTROL_ERROR : H3_MESSAGE_ERROR);
                return XQC_OK;
            }
            if (n == 0 || fin) {
                break;
            }
        } while (1);
    }
    if (flags & XQC_REQ_NOTIFY_READ_EMPTY_FIN) {
        xqc_int_t ret = xqc_wt_session_recv_capsules(session, NULL, 0,
                                                     XQC_TRUE);
        if (ret != XQC_OK) {
            xqc_wt_request_fail(
                session, ret == -XQC_WT_FLOW_CONTROL_ERROR
                         ? XQC_WT_FLOW_CONTROL_ERROR : H3_MESSAGE_ERROR);
        }
    }
    return XQC_OK;
}
