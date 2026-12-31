/**
 * @copyright Copyright (c) 2022, Alibaba Group Holding Limited
 */

#include "xqc_recv_record_test.h"
#include "src/transport/xqc_packet.h"
#include "src/transport/xqc_recv_record.h"
#include "src/transport/xqc_recv_timestamps_info.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_multipath.h"
#include "src/transport/xqc_send_ctl.h"
#include "src/transport/xqc_timer.h"
#include "src/transport/xqc_packet_out.h"
#include "src/transport/xqc_frame_parser.h"
#include "xqc_common_test.h"
#include "xqc_test_clock.h"
#include <string.h>
#include <CUnit/CUnit.h>
#include <stdio.h>

void
xqc_test_recv_record()
{
    xqc_list_head_t *pos;
    xqc_pktno_range_node_t *pnode;
    xqc_recv_record_t record;
    memset(&record, 0, sizeof(xqc_recv_record_t));
    xqc_init_list_head(&record.list_head);

    xqc_recv_record_add(&record, 0);
    xqc_recv_record_add(&record, 1);
    xqc_recv_record_add(&record, 10);
    xqc_recv_record_add(&record, 2);

    xqc_list_for_each(pos, &record.list_head) {
        pnode = xqc_list_entry(pos, xqc_pktno_range_node_t, list);
        //printf("low:%llu, high=%llu\n", pnode->pktno_range.low, pnode->pktno_range.high);
    }

    /* printf("largest=%llu\n", xqc_recv_record_largest(&record)); */
    CU_ASSERT(10 == xqc_recv_record_largest(&record));


    xqc_recv_record_del(&record, 5);
    xqc_list_for_each(pos, &record.list_head) {
        pnode = xqc_list_entry(pos, xqc_pktno_range_node_t, list);
        //printf("low:%llu, high=%llu\n", pnode->pktno_range.low, pnode->pktno_range.high);
    }

    xqc_recv_record_destroy(&record);
}


/*
 * The receive timestamps ring flags the slots whose packet opens a new
 * range in a 64-bit word, so the flags of slots 31 and above must be
 * shifted as 64-bit values. Each range costs two bytes in the size
 * estimate of the ACK frame's timestamps.
 */
void
xqc_test_recv_timestamps_range_flag()
{
    const uint64_t  gapped = 40, consecutive = 10;
    const uint64_t  ranges = ((1ULL << gapped) - 1) & ~1ULL;
    uint64_t        pn;

    xqc_recv_timestamps_info_t *ts_info = xqc_recv_timestamps_info_create();
    CU_ASSERT_PTR_NOT_NULL_FATAL(ts_info);

    /* every other packet number: each packet after the first opens a range */
    for (pn = 0; pn < 2 * gapped; pn += 2) {
        xqc_recv_timestamps_info_add_pkt(ts_info, pn, 1000 * pn);
    }
    CU_ASSERT(ts_info->new_range_flag == ranges);
    CU_ASSERT(xqc_recv_timestamps_info_need_bytes_estimate(ts_info)
              == 1 + gapped * 2 + 4 + (gapped - 1));

    /* consecutive packets clear only their own slots */
    for (pn = 2 * gapped - 1; pn < 2 * gapped - 1 + consecutive; pn++) {
        xqc_recv_timestamps_info_add_pkt(ts_info, pn, 1000 * pn);
    }
    CU_ASSERT(ts_info->new_range_flag == ranges);
    CU_ASSERT(xqc_recv_timestamps_info_length(ts_info)
              == gapped + consecutive);

    /* abnormal: a reordered packet is not recorded */
    xqc_recv_timestamps_info_add_pkt(ts_info, 1, 1000);
    CU_ASSERT(ts_info->new_range_flag == ranges);
    CU_ASSERT(xqc_recv_timestamps_info_length(ts_info)
              == gapped + consecutive);

    xqc_recv_timestamps_info_destroy(ts_info);
}

/*
 * RFC 9000 Section 18.2: max_ack_delay "SHOULD include the receiver's
 * expected delays in alarms firing". The delayed ACK timer is armed one
 * timer granularity (RFC 9002 Section 6.1.2) before the advertised
 * max_ack_delay, so that it can fire that late and still acknowledge
 * within it.
 */
static xqc_usec_t
xqc_test_ack_timer_expiry(xqc_connection_t *conn, xqc_usec_t now)
{
    xqc_path_ctx_t *path = conn->conn_initial_path;
    xqc_send_ctl_t *send_ctl = path->path_send_ctl;
    xqc_timer_t    *timer
        = &send_ctl->path_timer_manager.timer[XQC_TIMER_ACK_01RTT];

    conn->conn_flag |= XQC_CONN_FLAG_CAN_SEND_1RTT;
    xqc_timer_unset(&send_ctl->path_timer_manager, XQC_TIMER_ACK_01RTT);

    /* one ack-eliciting packet, below ack_frequency: the timer delays it */
    send_ctl->ctl_ack_eliciting_pkt[XQC_PNS_APP_DATA] = 1;
    xqc_maybe_should_ack(conn, path, xqc_get_pn_ctl(conn, path),
                         XQC_PNS_APP_DATA, 0, now);

    CU_ASSERT_FALSE(path->path_flag
                    & (XQC_PATH_FLAG_SHOULD_ACK_INIT << XQC_PNS_APP_DATA));
    CU_ASSERT_FATAL(timer->timer_is_set);
    return timer->expire_time;
}

/*
 * Let the timers of the test pair go off until neither side has anything to
 * send: the acknowledgments and the packets of the end of the handshake are
 * done with.
 */
static void
xqc_test_ack_timer_settle(xqc_test_pair_t *pair)
{
    int round;

    for (round = 0; round < 10; round++) {
        xqc_test_clock_advance(100000);
        xqc_engine_main_logic(pair->client.engine);
        xqc_engine_main_logic(pair->server.engine);
        if (pair->client.out_cnt == 0 && pair->server.out_cnt == 0) {
            return;
        }
        xqc_test_pair_exchange(pair);
    }
    CU_FAIL("the test pair kept sending");
}

/*
 * The server receives a PING from the client, an ack-eliciting packet that
 * it acknowledges after a delay, and asks its event loop to wake it up when
 * the delayed ACK timer expires. An event loop that runs the expired timer
 * a millisecond late, as one that waits in whole milliseconds does, still
 * gets the acknowledgment sent within the max_ack_delay that the server
 * advertised.
 */
void
xqc_test_ack_timer_late_event_loop(void)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;
    xqc_connection_t   *client;
    xqc_usec_t          recv_time;

    xqc_test_clock_start();
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    pair = xqc_test_pair_connect(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    xqc_test_ack_timer_settle(pair);
    CU_ASSERT_EQUAL(pair->server.conn->local_settings.max_ack_delay, 25);

    client = pair->client.conn;
    CU_ASSERT(xqc_conn_send_ping(pair->client.engine,
                                 &client->scid_set.user_scid, NULL)
              == XQC_OK);
    CU_ASSERT_EQUAL_FATAL(pair->client.out_cnt, 1);
    recv_time = xqc_test_clock_now();
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_EQUAL(pair->server.out_cnt, 0);
    CU_ASSERT(pair->server.wake_after > 0);

    /* the event loop wakes the server up a millisecond late */
    xqc_test_clock_advance(pair->server.wake_after + 1000);
    xqc_engine_main_logic(pair->server.engine);
    CU_ASSERT_EQUAL(pair->server.out_cnt, 1);
    CU_ASSERT(xqc_test_clock_now() - recv_time <= 25 * 1000);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * The margin comes off any max_ack_delay that leaves room for it. Without
 * room, for 1 ms or less, the timer expires at once, without wrapping
 * around.
 */
void
xqc_test_ack_timer_small_max_ack_delay(void)
{
    xqc_connection_t *conn;
    xqc_usec_t        now;

    xqc_test_clock_start();
    conn = test_engine_connect();
    CU_ASSERT_FATAL(conn != NULL);
    now = xqc_test_clock_now();

    conn->local_settings.max_ack_delay = 500;
    CU_ASSERT_EQUAL(xqc_test_ack_timer_expiry(conn, now), now + 499000);

    conn->local_settings.max_ack_delay = 3;
    CU_ASSERT_EQUAL(xqc_test_ack_timer_expiry(conn, now), now + 2000);

    conn->local_settings.max_ack_delay = 1;
    CU_ASSERT_EQUAL(xqc_ack_timer_delay(conn), 0);
    CU_ASSERT_EQUAL(xqc_test_ack_timer_expiry(conn, now), now);

    conn->local_settings.max_ack_delay = 0;
    CU_ASSERT_EQUAL(xqc_test_ack_timer_expiry(conn, now), now);

    xqc_engine_destroy(conn->engine);
    xqc_test_clock_stop();
}

/* the type of the packet that starts a datagram of the test pair */
static xqc_pkt_type_t
xqc_test_ack_dgram_type(const xqc_test_dgram_t *dgram)
{
    return XQC_PACKET_IS_LONG_HEADER(dgram->buf)
               ? (xqc_pkt_type_t)XQC_PACKET_LONG_HEADER_GET_TYPE(dgram->buf)
               : XQC_PTYPE_SHORT_HEADER;
}

/* the datagrams that ep wrote since its last delivery that start with type */
static size_t
xqc_test_ack_count(xqc_test_endpoint_t *ep, xqc_pkt_type_t type)
{
    size_t cnt = 0, i;

    for (i = 0; i < ep->out_cnt; i++) {
        cnt += xqc_test_ack_dgram_type(&ep->out[i]) == type;
    }
    return cnt;
}

/*
 * Deliver to to the datagrams of from that start with type, when match is
 * set, or with another type: from keeps the others, in their order.
 */
static void
xqc_test_ack_deliver_type(xqc_test_endpoint_t *from, xqc_test_endpoint_t *to,
                          xqc_pkt_type_t type, xqc_bool_t match)
{
    static xqc_test_dgram_t kept[XQC_TEST_PAIR_MAX_DGRAMS];
    size_t                  cnt = from->out_cnt, nkept = 0, ndeliver = 0, i;

    for (i = 0; i < cnt; i++) {
        if ((xqc_test_ack_dgram_type(&from->out[i]) == type) == !!match) {
            from->out[ndeliver++] = from->out[i];

        } else {
            kept[nkept++] = from->out[i];
        }
    }

    from->out_cnt = ndeliver;
    xqc_test_pair_deliver(from, to);
    memcpy(from->out, kept, nkept * sizeof(kept[0]));
    from->out_cnt = nkept;
}

/* a client and a server in memory, the client's Initial with the server */
static xqc_test_pair_t *
xqc_test_ack_pair(void)
{
    xqc_conn_settings_t settings;
    xqc_test_pair_t    *pair;

    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    pair = xqc_test_pair_start(&settings);
    CU_ASSERT_PTR_NOT_NULL_FATAL(pair);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->server, XQC_PTYPE_INIT) > 0);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->server, XQC_PTYPE_HSK) > 0);
    return pair;
}

/*
 * RFC 9001 Section 4.9.1: until it discards its Initial keys, when it first
 * sends a Handshake packet, the client acknowledges the server's Initial
 * packets in an Initial packet. The server's Initial comes first
 * and gets that acknowledgment; the Handshake flight completes the
 * handshake, after which the client sends no Initial packet. Runs on the
 * virtual clock, which no PTO reaches.
 */
void
xqc_test_ack_initial_before_discard(void)
{
    xqc_test_pair_t *pair;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();

    xqc_test_ack_deliver_type(&pair->server, &pair->client, XQC_PTYPE_INIT,
                              XQC_TRUE);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_INIT) > 0);
    CU_ASSERT_FALSE(pair->client.conn->conn_flag
                    & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);

    pair->client.out_cnt = 0;
    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT(pair->client.conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_INIT), 0);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * The server's Initial arrives after its Handshake packets, which the
 * client holds until it has the Handshake keys: the client completes the
 * handshake in the pass that processes the Initial. Its Finished, queued
 * first, is the first Handshake packet that it sends, and the client
 * discards its Initial keys with it: it acknowledges the Initial in no
 * Initial packet (RFC 9001 Section 4.9.1: endpoints MUST NOT send Initial
 * packets after this point). Runs on the virtual clock, which no PTO
 * reaches.
 */
void
xqc_test_ack_initial_after_discard(void)
{
    xqc_test_pair_t *pair;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();

    xqc_test_ack_deliver_type(&pair->server, &pair->client, XQC_PTYPE_INIT,
                              XQC_FALSE);
    CU_ASSERT_EQUAL(pair->client.out_cnt, 0);

    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT(pair->client.conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_INIT), 0);
    CU_ASSERT(pair->client.conn->discarded_pns & (1 << XQC_PNS_INIT));

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * RFC 9001 Section 4.9.2: the server discards its Handshake keys when the
 * handshake is confirmed, at its completion on the client's Finished: it
 * sends no Handshake packet after that, neither to acknowledge the
 * Finished nor to acknowledge a Handshake packet that the client sends
 * again on its PTO, the HANDSHAKE_DONE having been lost. Runs on the
 * virtual clock.
 */
void
xqc_test_ack_handshake_after_discard(void)
{
    xqc_test_pair_t     *pair;
    xqc_timer_manager_t *timers;
    xqc_usec_t           expire;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);

    /* the client's Finished confirms the handshake at the server */
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_FATAL(pair->server.conn->conn_flag
                    & XQC_CONN_FLAG_HANDSHAKE_CONFIRMED);
    CU_ASSERT(xqc_test_ack_count(&pair->server, XQC_PTYPE_SHORT_HEADER) > 0);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->server, XQC_PTYPE_HSK), 0);

    /* HANDSHAKE_DONE is lost: the client probes in a Handshake packet */
    pair->server.out_cnt = 0;
    CU_ASSERT_FATAL(
        !(pair->client.conn->conn_flag & XQC_CONN_FLAG_HANDSHAKE_CONFIRMED));
    timers = &pair->client.conn->conn_initial_path->path_send_ctl
                  ->path_timer_manager;
    CU_ASSERT_FATAL(xqc_timer_is_set(timers, XQC_TIMER_LOSS_DETECTION));
    expire = timers->timer[XQC_TIMER_LOSS_DETECTION].expire_time;
    if (expire > xqc_test_clock_now()) {
        xqc_test_clock_set(expire);
    }
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);

    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->server, XQC_PTYPE_HSK), 0);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 10.2.3: "Prior to confirming the handshake, a peer
 * might be unable to process 1-RTT packets, so an endpoint SHOULD send a
 * CONNECTION_CLOSE frame in both Handshake and 1-RTT packets." The client
 * closes after it completed the handshake, the HANDSHAKE_DONE that would
 * confirm it having been lost: it sends its CONNECTION_CLOSE in a
 * Handshake and in a 1-RTT packet, and the server, which has discarded its
 * Handshake keys, closes on them. Runs on the virtual clock.
 */
void
xqc_test_ack_close_before_confirmed(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *client;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    client = pair->client.conn;
    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT_FATAL(client->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);

    /* the client's Finished confirms the handshake at the server */
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_FATAL(pair->server.conn->conn_flag
                    & XQC_CONN_FLAG_HANDSHAKE_CONFIRMED);

    /* the HANDSHAKE_DONE is lost, and the client closes */
    pair->server.out_cnt = 0;
    CU_ASSERT_FATAL(!(client->conn_flag & XQC_CONN_FLAG_HANDSHAKE_CONFIRMED));
    CU_ASSERT_EQUAL_FATAL(
        xqc_conn_close(pair->client.engine, &client->scid_set.user_scid),
        XQC_OK);
    xqc_engine_main_logic(pair->client.engine);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_SHORT_HEADER) > 0);

    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT(pair->server.conn->conn_state >= XQC_CONN_STATE_DRAINING);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/* deliver to to the first datagram of from that starts with type */
static void
xqc_test_ack_deliver_first(xqc_test_endpoint_t *from, xqc_test_endpoint_t *to,
                           xqc_pkt_type_t type)
{
    static xqc_test_dgram_t kept[XQC_TEST_PAIR_MAX_DGRAMS];
    size_t                  cnt = from->out_cnt, nkept = 0, i;
    xqc_bool_t              found = XQC_FALSE;

    for (i = 0; i < cnt; i++) {
        if (!found && xqc_test_ack_dgram_type(&from->out[i]) == type) {
            from->out[0] = from->out[i];
            found = XQC_TRUE;

        } else {
            kept[nkept++] = from->out[i];
        }
    }
    CU_ASSERT_FATAL(found);

    from->out_cnt = 1;
    xqc_test_pair_deliver(from, to);
    memcpy(from->out, kept, nkept * sizeof(kept[0]));
    from->out_cnt = nkept;
}

/*
 * The datagram of a packet that ep makes in the space of type, with a
 * CONNECTION_CLOSE or a PING, as anyone who has the keys of the space
 * could: ep's next run writes it, and the test takes it from ep.
 */
static xqc_test_dgram_t
xqc_test_ack_forge(xqc_test_endpoint_t *ep, xqc_pkt_type_t type,
                   xqc_bool_t close)
{
    xqc_packet_out_t *packet_out;
    xqc_test_dgram_t  dgram;
    ssize_t           ret;

    CU_ASSERT_EQUAL_FATAL(ep->out_cnt, 0);
    packet_out = xqc_write_new_packet(ep->conn, type);
    CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);
    if (close) {
        ret = xqc_gen_conn_close_frame(packet_out, TRA_NO_ERROR, 0, 0, NULL, 0);

    } else {
        ret = xqc_gen_ping_frame(packet_out);
    }
    CU_ASSERT_FATAL(ret > 0);
    packet_out->po_used_size += ret;
    xqc_engine_conn_logic(ep->engine, ep->conn);

    CU_ASSERT_EQUAL_FATAL(ep->out_cnt, 1);
    CU_ASSERT_EQUAL_FATAL(xqc_test_ack_dgram_type(&ep->out[0]), type);
    dgram = ep->out[0];
    ep->out_cnt = 0;
    return dgram;
}

/* to receives dgram, as if from had written it last */
static void
xqc_test_ack_deliver_dgram(xqc_test_endpoint_t *from, xqc_test_endpoint_t *to,
                           const xqc_test_dgram_t *dgram)
{
    CU_ASSERT_EQUAL_FATAL(from->out_cnt, 0);
    from->out[0] = *dgram;
    from->out_cnt = 1;
    xqc_test_pair_deliver(from, to);
}

/*
 * RFC 9001 Section 4.9.1: a server discards its Initial keys when it first
 * processes a Handshake packet, here an acknowledgment of the first
 * datagram of its Handshake flight, before the client can finish the
 * handshake. An Initial CONNECTION_CLOSE that arrives after that, from
 * anyone who knows the Initial keys, is dropped unread and closes nothing
 * (#345). Runs on the virtual clock, which no PTO reaches.
 */
void
xqc_test_ack_initial_dropped_after_discard(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *server;
    xqc_test_dgram_t  forged;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    server = pair->server.conn;

    /* with the server's connection ID, from the server's Initial */
    xqc_test_ack_deliver_type(&pair->server, &pair->client, XQC_PTYPE_INIT,
                              XQC_TRUE);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    forged = xqc_test_ack_forge(&pair->client, XQC_PTYPE_INIT, XQC_TRUE);

    xqc_test_ack_deliver_first(&pair->server, &pair->client, XQC_PTYPE_HSK);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_FATAL(server->discarded_pns & (1 << XQC_PNS_INIT));
    CU_ASSERT_FATAL(!(server->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED));

    xqc_test_ack_deliver_dgram(&pair->client, &pair->server, &forged);
    CU_ASSERT(server->conn_state < XQC_CONN_STATE_CLOSING);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * RFC 9001 Section 4.9.2: a server discards its Handshake keys when the
 * handshake is confirmed, on the client's Finished. A Handshake
 * CONNECTION_CLOSE of the client that arrives after that is dropped
 * unread and closes nothing. Runs on the virtual clock.
 */
void
xqc_test_ack_handshake_dropped_after_discard(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *server;
    xqc_test_dgram_t  forged;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    server = pair->server.conn;
    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT_FATAL(pair->client.conn->conn_flag
                    & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);

    /* the client's Finished confirms the handshake at the server */
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_FATAL(server->discarded_pns & (1 << XQC_PNS_HSK));

    /* the client still has its Handshake keys: no HANDSHAKE_DONE yet */
    forged = xqc_test_ack_forge(&pair->client, XQC_PTYPE_HSK, XQC_TRUE);
    xqc_test_ack_deliver_dgram(&pair->client, &pair->server, &forged);
    CU_ASSERT(server->conn_state < XQC_CONN_STATE_CLOSING);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * RFC 9000 Section 12.2: the receiver of coalesced packets processes each
 * of them. A Handshake packet that the server drops, its Handshake keys
 * discarded, takes only itself with it: the 1-RTT packet coalesced after
 * it in the same datagram is processed. Runs on the virtual clock.
 */
void
xqc_test_ack_coalesced_after_discarded(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *server;
    xqc_test_dgram_t  hsk, app, dgram;
    uint32_t          processed;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    server = pair->server.conn;
    xqc_test_pair_deliver(&pair->server, &pair->client);
    xqc_test_pair_deliver(&pair->client, &pair->server);
    CU_ASSERT_FATAL(server->discarded_pns & (1 << XQC_PNS_HSK));
    pair->server.out_cnt = 0;

    hsk = xqc_test_ack_forge(&pair->client, XQC_PTYPE_HSK, XQC_FALSE);
    app = xqc_test_ack_forge(&pair->client, XQC_PTYPE_SHORT_HEADER, XQC_FALSE);
    CU_ASSERT_FATAL(hsk.len + app.len <= sizeof(dgram.buf));
    dgram = hsk;
    memcpy(dgram.buf + hsk.len, app.buf, app.len);
    dgram.len = hsk.len + app.len;

    processed = server->rcv_pkt_stats.conn_authenticated_pkts;
    xqc_test_ack_deliver_dgram(&pair->client, &pair->server, &dgram);
    CU_ASSERT_EQUAL(server->rcv_pkt_stats.conn_authenticated_pkts,
                    processed + 1);
    CU_ASSERT(server->conn_state < XQC_CONN_STATE_CLOSING);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * RFC 9001 Section 4.9.1: "a client MUST discard Initial keys when it
 * first sends a Handshake packet", which can come before the handshake
 * completes: here the acknowledgment of the first datagram of the
 * server's Handshake flight. The client keeps its Initial keys until then,
 * and acknowledges the server's Initial with them. Runs on the virtual
 * clock, which no PTO reaches.
 */
void
xqc_test_ack_initial_kept_until_first_handshake(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *client;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    client = pair->client.conn;

    xqc_test_ack_deliver_type(&pair->server, &pair->client, XQC_PTYPE_INIT,
                              XQC_TRUE);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_INIT) > 0);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK), 0);
    CU_ASSERT_FALSE(client->discarded_pns & (1 << XQC_PNS_INIT));
    pair->client.out_cnt = 0;

    xqc_test_ack_deliver_first(&pair->server, &pair->client, XQC_PTYPE_HSK);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT_FALSE(client->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED);
    CU_ASSERT(client->discarded_pns & (1 << XQC_PNS_INIT));

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/* the first datagram of ep of type after the first one of before, or -1 */
static int
xqc_test_ack_first_after(xqc_test_endpoint_t *ep, xqc_pkt_type_t before,
                         xqc_pkt_type_t type)
{
    xqc_bool_t seen = XQC_FALSE;
    size_t     i;

    for (i = 0; i < ep->out_cnt; i++) {
        if (seen && xqc_test_ack_dgram_type(&ep->out[i]) == type) {
            return (int)i;
        }
        seen = seen || xqc_test_ack_dgram_type(&ep->out[i]) == before;
    }
    return -1;
}

/*
 * An Initial packet that the send loop meets after the client's first
 * Handshake packet is not sent: the client discards its Initial keys with
 * that Handshake packet (RFC 9001 Section 4.9.1: endpoints MUST NOT send
 * Initial packets after this point). Runs on the virtual clock.
 */
void
xqc_test_ack_no_initial_after_first_handshake(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *client;
    xqc_packet_out_t *packet_out;
    xqc_pkt_type_t    types[] = {XQC_PTYPE_HSK, XQC_PTYPE_INIT};
    size_t            i;
    ssize_t           ret;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    client = pair->client.conn;
    xqc_test_ack_deliver_type(&pair->server, &pair->client, XQC_PTYPE_INIT,
                              XQC_TRUE);
    pair->client.out_cnt = 0;

    /* a Handshake and an Initial PING, written in this order */
    for (i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        packet_out = xqc_write_new_packet(client, types[i]);
        CU_ASSERT_PTR_NOT_NULL_FATAL(packet_out);
        ret = xqc_gen_ping_frame(packet_out);
        CU_ASSERT_FATAL(ret > 0);
        packet_out->po_used_size += ret;
    }
    xqc_engine_conn_logic(pair->client.engine, client);

    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT_EQUAL(
        xqc_test_ack_first_after(&pair->client, XQC_PTYPE_HSK, XQC_PTYPE_INIT),
        -1);
    CU_ASSERT(client->discarded_pns & (1 << XQC_PNS_INIT));

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/* ep's engine runs once its loss detection timer has expired */
static void
xqc_test_ack_fire_pto(xqc_test_endpoint_t *ep)
{
    xqc_timer_manager_t *timers;
    xqc_usec_t           expire;

    timers = &ep->conn->conn_initial_path->path_send_ctl->path_timer_manager;
    CU_ASSERT_FATAL(xqc_timer_is_set(timers, XQC_TIMER_LOSS_DETECTION));
    expire = timers->timer[XQC_TIMER_LOSS_DETECTION].expire_time;
    if (expire > xqc_test_clock_now()) {
        xqc_test_clock_set(expire);
    }
    xqc_engine_main_logic(ep->engine);
}

/*
 * The server's Handshake flight is lost after its Initial: the client has
 * its Handshake keys and nothing to send with them, and its PTO sends a
 * Handshake probe (RFC 9002 Section 6.2.2.1), its first Handshake packet:
 * it discards its Initial keys then. The server's PTO sends its Initial
 * again: the client drops it and sends no Initial packet. Runs on the
 * virtual clock.
 */
void
xqc_test_ack_initial_discarded_on_handshake_probe(void)
{
    xqc_test_pair_t  *pair;
    xqc_connection_t *client;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    client = pair->client.conn;
    xqc_test_ack_deliver_type(&pair->server, &pair->client, XQC_PTYPE_INIT,
                              XQC_TRUE);
    pair->client.out_cnt = 0;
    pair->server.out_cnt = 0;
    CU_ASSERT_FALSE(client->discarded_pns & (1 << XQC_PNS_INIT));

    xqc_test_ack_fire_pto(&pair->client);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_INIT), 0);
    CU_ASSERT(client->discarded_pns & (1 << XQC_PNS_INIT));
    pair->client.out_cnt = 0;

    xqc_test_ack_fire_pto(&pair->server);
    CU_ASSERT_FATAL(xqc_test_ack_count(&pair->server, XQC_PTYPE_INIT) > 0);
    xqc_test_pair_deliver(&pair->server, &pair->client);
    CU_ASSERT_EQUAL(xqc_test_ack_count(&pair->client, XQC_PTYPE_INIT), 0);

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}

/*
 * The server's Initial and the first datagram of its Handshake flight
 * arrive together, as when a datagram coalesces them: the client
 * acknowledges both in one pass, the Initial first, and discards its
 * Initial keys with the Handshake acknowledgment that follows (RFC 9001
 * Section 4.9.1). Runs on the virtual clock, which no PTO reaches.
 */
void
xqc_test_ack_initial_acked_with_first_handshake(void)
{
    static xqc_test_dgram_t kept[XQC_TEST_PAIR_MAX_DGRAMS];
    xqc_test_pair_t        *pair;
    xqc_test_endpoint_t    *server;
    xqc_connection_t       *client;
    xqc_pkt_type_t          type;
    xqc_bool_t              hsk_seen = XQC_FALSE;
    size_t                  nkept = 0, ndeliver = 0, i;

    xqc_test_clock_start();
    pair = xqc_test_ack_pair();
    client = pair->client.conn;
    server = &pair->server;

    /* the server's Initial and its first Handshake datagram, delivered once */
    for (i = 0; i < server->out_cnt; i++) {
        type = xqc_test_ack_dgram_type(&server->out[i]);
        if (type == XQC_PTYPE_INIT || (type == XQC_PTYPE_HSK && !hsk_seen)) {
            hsk_seen = hsk_seen || type == XQC_PTYPE_HSK;
            server->out[ndeliver++] = server->out[i];

        } else {
            kept[nkept++] = server->out[i];
        }
    }
    CU_ASSERT_FATAL(hsk_seen && nkept > 0);
    server->out_cnt = ndeliver;
    xqc_test_pair_deliver(server, &pair->client);
    memcpy(server->out, kept, nkept * sizeof(kept[0]));
    server->out_cnt = nkept;

    CU_ASSERT_FATAL(!(client->conn_flag & XQC_CONN_FLAG_HANDSHAKE_COMPLETED));
    CU_ASSERT_FATAL(pair->client.out_cnt > 0);
    CU_ASSERT_EQUAL(xqc_test_ack_dgram_type(&pair->client.out[0]),
                    XQC_PTYPE_INIT);
    CU_ASSERT(xqc_test_ack_count(&pair->client, XQC_PTYPE_HSK) > 0);
    CU_ASSERT_EQUAL(
        xqc_test_ack_first_after(&pair->client, XQC_PTYPE_HSK, XQC_PTYPE_INIT),
        -1);
    CU_ASSERT(client->discarded_pns & (1 << XQC_PNS_INIT));

    xqc_test_pair_destroy(pair);
    xqc_test_clock_stop();
}
