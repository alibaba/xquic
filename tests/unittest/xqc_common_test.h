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
void              xqc_test_multipath_qlog(void);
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

/*
 * A side of a client and server pair connected in memory: addr is its
 * address, the client's on path 0, each other path of the client using the
 * port of addr plus the path ID. out holds the datagrams written since the
 * last delivery, wake_after the last event timer that the engine set, in
 * microseconds, and ping_acked the user data of the last PING that the
 * peer acknowledged.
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
};

typedef struct xqc_test_pair_s {
    xqc_test_endpoint_t client;
    xqc_test_endpoint_t server;
} xqc_test_pair_t;

/* a client and a server connected in memory */
xqc_test_pair_t *xqc_test_pair_connect(const xqc_conn_settings_t *settings);
void xqc_test_pair_deliver(xqc_test_endpoint_t *from, xqc_test_endpoint_t *to);
void xqc_test_pair_exchange(xqc_test_pair_t *pair);
void xqc_test_pair_destroy(xqc_test_pair_t *pair);

/* the size of the packets of a congestion control test path */
#define XQC_TEST_CC_PATH_PKT_SIZE 1200

/*
 * The sending side of a client connection, for congestion control tests on
 * the test clock: its packets, of a PING frame each, go out through
 * xqc_send_ctl_on_packet_sent(), and the ACK frames of its peer come in
 * through xqc_send_ctl_on_ack_received(), as the frame parser hands them
 * over.
 */
typedef struct xqc_test_cc_path_s {
    xqc_engine_t        *engine;
    xqc_connection_t    *conn;
    xqc_path_ctx_t      *path;
    xqc_send_ctl_t      *ctl;
    xqc_packet_number_t  next_pn;
    /* bit 1 << mode for each mode of the congestion controller after an ACK */
    uint32_t             modes;
} xqc_test_cc_path_t;

/*
 * Start the test clock and a connection whose path uses the congestion
 * controller cc; xqc_test_cc_path_free() destroys it and stops the clock.
 */
xqc_int_t xqc_test_cc_path_init(xqc_test_cc_path_t             *p,
                                const xqc_cong_ctrl_callback_t *cc);
void      xqc_test_cc_path_free(xqc_test_cc_path_t *p);

/* send a packet now; return its packet number */
xqc_packet_number_t xqc_test_cc_path_send(xqc_test_cc_path_t *p);

/*
 * send a packet of an ACK frame alone now, which, as it is not
 * ack-eliciting, the send controller does not keep; return its number
 */
xqc_packet_number_t xqc_test_cc_path_send_ack_only(xqc_test_cc_path_t *p);

/* an ACK frame of every packet up to largest arrives now */
xqc_int_t xqc_test_cc_path_ack(xqc_test_cc_path_t *p,
                               xqc_packet_number_t largest,
                               xqc_usec_t          ack_delay);

/*
 * For duration from now, every period, an application-limited sender sends
 * burst packets at once, and the peer acknowledges them with one ACK frame
 * whose ACK Delay is ack_delay: it arrives rtt + ack_delay after they left.
 * Return when the last of these ACK frames has arrived.
 */
void xqc_test_cc_path_bursts(xqc_test_cc_path_t *p, xqc_usec_t duration,
                             xqc_usec_t period, unsigned burst, xqc_usec_t rtt,
                             xqc_usec_t ack_delay);

/*
 * For duration from now, every period, an application-limited sender sends
 * a packet, and ack_only_after later an ACK-only packet, as it acknowledges
 * a packet of the peer; one ACK frame of both, with an ACK Delay of 0,
 * arrives rtt after the latter left, as from a peer whose ACK timer for the
 * first fires as the second comes. Each period must hold that exchange.
 */
void xqc_test_cc_path_lone_and_ack_only(xqc_test_cc_path_t *p,
                                        xqc_usec_t duration, xqc_usec_t period,
                                        xqc_usec_t rtt,
                                        xqc_usec_t ack_only_after);

/* the min_rtt of the congestion controller of the path */
uint64_t xqc_test_cc_path_min_rtt(xqc_test_cc_path_t *p);

#endif
