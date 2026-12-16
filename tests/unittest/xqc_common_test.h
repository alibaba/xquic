/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#ifndef XQC_COMMON_TEST_H
#define XQC_COMMON_TEST_H

#include <netinet/in.h>
#include "src/common/xqc_queue.h"
#include "src/common/xqc_hash.h"
#include "xquic/xquic.h"
#include "src/common/xqc_log.h"
#include "src/transport/xqc_defs.h"
#include "src/transport/xqc_engine.h"

void xqc_test_common();
void xqc_test_memory_pool_large_alignment(void);
void xqc_test_murmur_hash2(void);
void xqc_test_murmur_hash2_high_bytes(void);
void xqc_test_sprintf_counted_string(void);
void xqc_test_metrics_updated_log_bbr(void);
void xqc_test_metrics_updated_log_no_bbr(void);
void xqc_test_connection_closed_log_no_error(void);
void xqc_test_connection_closed_log_with_error(void);
void xqc_test_alpn_information_log_negotiated(void);
void xqc_test_alpn_information_log_truncated(void);
void xqc_test_packets_acked_log(void);
void xqc_test_stream_state_updated_log(void);
void xqc_test_parameters_set_log(void);
void xqc_test_packet_lost_log(void);
void xqc_test_addr_str_full_address(void);
void xqc_test_addr_str_no_address(void);
void              xqc_test_dirty_stack(void) __attribute__((noinline));
const xqc_cid_t *test_cid_connect(xqc_engine_t *engine);
xqc_connection_t *test_engine_connect();
xqc_engine_t *test_create_engine();
xqc_engine_t *test_create_engine_server();


extern const xqc_log_callbacks_t xqc_null_log_cb;

/* the datagrams that a side of a test pair can write between deliveries */
#define XQC_TEST_PAIR_MAX_DGRAMS 64

/* a datagram that a side of a test pair wrote, and the path it was sent on */
typedef struct xqc_test_dgram_s {
    unsigned char buf[XQC_CONN_MAX_UDP_PAYLOAD_SIZE];
    size_t        len;
    uint64_t      path_id;
} xqc_test_dgram_t;

typedef struct xqc_test_endpoint_s xqc_test_endpoint_t;

/* called when the connection of a side of a test pair is destroyed */
typedef void (*xqc_test_endpoint_close_pt)(xqc_test_endpoint_t *ep);

/* what a client saves for its later connections to the same server */
typedef enum xqc_test_saved_e {
    XQC_TEST_SAVED_TOKEN,
    XQC_TEST_SAVED_SESSION,
    XQC_TEST_SAVED_TP,
    XQC_TEST_SAVED_KINDS,
} xqc_test_saved_t;

/* called from the save callbacks of the connection of a side of a pair */
typedef void (*xqc_test_endpoint_save_pt)(xqc_test_endpoint_t *ep,
                                          xqc_test_saved_t     kind,
                                          const void *data, size_t len);

/*
 * A side of a client and server pair connected in memory: addr is its
 * address, the client's on path 0, each other path of the client using the
 * port of addr plus the path ID. out holds the datagrams written since the
 * last delivery, wake_after the last event timer that the engine set, in
 * microseconds, and ping_acked the user data of the last PING that the
 * peer acknowledged. early_data tells whether the connection could send
 * 0-RTT data when it was created, which a client can with a session ticket
 * that it uses; on_save is called with app from its save callbacks.
 */
struct xqc_test_endpoint_s {
    xqc_engine_t              *engine;
    xqc_connection_t          *conn;
    struct sockaddr_in         addr;
    xqc_test_dgram_t           out[XQC_TEST_PAIR_MAX_DGRAMS];
    size_t                     out_cnt;
    xqc_usec_t                 wake_after;
    void                      *ping_acked;
    xqc_test_endpoint_close_pt on_close;
    xqc_bool_t                 early_data;
    xqc_test_endpoint_save_pt  on_save;
    void                      *app;
};

typedef struct xqc_test_pair_s {
    xqc_test_endpoint_t client;
    xqc_test_endpoint_t server;
} xqc_test_pair_t;

/*
 * The options of a test pair: the QUIC versions of the engines of its client
 * and server, in order of preference, or none for the default ones; the
 * session ticket, transport parameters and token of an earlier connection
 * that the client connects with; the on_save and app of the client.
 */
typedef struct xqc_test_pair_opts_s {
    const uint32_t              *client_versions;
    uint32_t                     client_version_cnt;
    const uint32_t              *server_versions;
    uint32_t                     server_version_cnt;
    const xqc_conn_ssl_config_t *conn_ssl_config;
    const unsigned char         *token;
    unsigned                     token_len;
    xqc_test_endpoint_save_pt    on_save;
    void                        *app;
} xqc_test_pair_opts_t;

/* a client and a server connected in memory */
xqc_test_pair_t *xqc_test_pair_connect(const xqc_conn_settings_t *settings);
/* the same in two steps, to configure the engines before connecting */
xqc_test_pair_t *xqc_test_pair_create(void);
xqc_bool_t       xqc_test_pair_handshake(xqc_test_pair_t           *pair,
                                         const xqc_conn_settings_t *settings);
xqc_test_pair_t *xqc_test_pair_connect_opts(const xqc_conn_settings_t *settings,
                                            const xqc_test_pair_opts_t *opts);
void xqc_test_pair_deliver(xqc_test_endpoint_t *from, xqc_test_endpoint_t *to);
void xqc_test_pair_exchange(xqc_test_pair_t *pair);
void xqc_test_pair_destroy(xqc_test_pair_t *pair);

#endif
