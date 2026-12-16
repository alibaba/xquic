/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */
#ifndef XQC_WEBTRANSPORT_REQUEST_ADAPTER_H
#define XQC_WEBTRANSPORT_REQUEST_ADAPTER_H

#include <xquic/xqc_webtransport.h>

struct xqc_wt_headers_s {
    /* Each name owns one allocation; its value points into the same block. */
    xqc_http_header_t fields[XQC_WT_CONNECT_HEADERS_MAX_COUNT];
    size_t            count;
    size_t            bytes;
};

void xqc_wt_request_adapter_init(xqc_wt_conn_t *conn);
void xqc_wt_request_adapter_detach(xqc_h3_request_t *request);
xqc_int_t xqc_wt_request_read(xqc_h3_request_t *request,
    xqc_request_notify_flag_t flags, void *data);
xqc_int_t xqc_wt_client_send_request(xqc_wt_session_t *session);
void xqc_wt_request_fail(xqc_wt_session_t *session, uint64_t error);
xqc_int_t xqc_wt_version_header_present(const xqc_http_headers_t *response);
void xqc_wt_append_version_header(xqc_http_headers_t *response,
    xqc_http_header_t *merged);

#endif
