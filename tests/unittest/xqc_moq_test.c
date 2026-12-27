/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <string.h>

#include "xqc_moq_test.h"
#include "xqc_common_test.h"
#include "moq/moq_media/xqc_moq_container_loc.h"
#include "moq/moq_transport/xqc_moq_message.h"
#include "moq/moq_transport/xqc_moq_session.h"
#include "moq/moq_transport/xqc_moq_track.h"
#include "src/transport/xqc_conn.h"

void
xqc_test_moq_loc_video_timestamp(void)
{
    uint8_t               wire[] = {0x01, 0x01, 0x23, 0x45, 0x67, 0x89,
                                    0xab, 0xcd, 0xef, 0x10, 0xe0, 0x5a};
    uint8_t               buf[sizeof(wire)];
    xqc_int_t             len;
    xqc_moq_video_frame_t frame = {0};

    CU_ASSERT_EQUAL_FATAL(
        xqc_moq_loc_ops.decode_video(wire, sizeof(wire), &frame), XQC_OK);
    CU_ASSERT_EQUAL(frame.seq_num, 1);
    CU_ASSERT_EQUAL(frame.timestamp_us, 0x0123456789abcdefULL);
    CU_ASSERT_EQUAL(frame.type, XQC_MOQ_VIDEO_KEY);
    CU_ASSERT_EQUAL_FATAL(frame.video_len, 1);
    CU_ASSERT_EQUAL(frame.video_data[0], 0x5a);
    CU_ASSERT_EQUAL_FATAL(
        xqc_moq_loc_ops.encode_video(&frame, buf, sizeof(buf), &len), XQC_OK);
    CU_ASSERT_EQUAL(len, sizeof(wire));
    CU_ASSERT(memcmp(buf, wire, sizeof(wire)) == 0);

    wire[10] = 0;
    CU_ASSERT_EQUAL(xqc_moq_loc_ops.decode_video(wire, sizeof(wire), &frame),
                    -XQC_EILLEGAL_FRAME);
}

void
xqc_test_moq_loc_audio_timestamp(void)
{
    /* A two-byte sequence number and a timestamp with bit 63 set. */
    uint8_t               wire[] = {0x40, 0x40, 0xfe, 0xdc, 0xba, 0x98, 0x76,
                                    0x54, 0x32, 0x10, 0x10, 0x00, 0xa5};
    uint8_t               buf[sizeof(wire)];
    xqc_int_t             len;
    xqc_moq_audio_frame_t frame = {0};

    CU_ASSERT_EQUAL_FATAL(
        xqc_moq_loc_ops.decode_audio(wire, sizeof(wire), &frame), XQC_OK);
    CU_ASSERT_EQUAL(frame.seq_num, 64);
    CU_ASSERT_EQUAL(frame.timestamp_us, 0xfedcba9876543210ULL);
    CU_ASSERT_EQUAL_FATAL(frame.audio_len, 1);
    CU_ASSERT_EQUAL(frame.audio_data[0], 0xa5);
    CU_ASSERT_EQUAL_FATAL(
        xqc_moq_loc_ops.encode_audio(&frame, buf, sizeof(buf), &len), XQC_OK);
    CU_ASSERT_EQUAL(len, sizeof(wire));
    CU_ASSERT(memcmp(buf, wire, sizeof(wire)) == 0);

    wire[11] = 1;
    CU_ASSERT_EQUAL(xqc_moq_loc_ops.decode_audio(wire, sizeof(wire), &frame),
                    -XQC_EILLEGAL_FRAME);
}

/*
 * Decode a whole message from buf the way a MoQ stream does, and free it:
 * return what the decoder returned.
 */
static xqc_int_t
xqc_test_moq_decode(xqc_moq_msg_type_t type, uint8_t *buf, size_t len,
                    xqc_int_t *finish)
{
    xqc_moq_decode_msg_ctx_t ctx;
    xqc_moq_msg_base_t      *msg;
    xqc_int_t                wait_more_data = 0, ret;

    xqc_moq_decode_msg_ctx_reset(&ctx);
    msg = xqc_moq_msg_create(type);
    CU_ASSERT_FATAL(msg != NULL);

    ret = msg->decode(buf, len, 1, &ctx, msg, finish, &wait_more_data);

    xqc_moq_msg_free(type, msg);
    return ret;
}

/* a CLIENT_SETUP and a SUBSCRIBE_UPDATE with one parameter decode whole */
void
xqc_test_moq_msg_params_decoded(void)
{
    /* one version, then one parameter: type 0, length 1, value 2 */
    uint8_t client_setup[] = {0x01, 0x01, 0x01, 0x00, 0x01, 0x02};
    /* ID and the four group and object fields, then the same parameter */
    uint8_t subscribe_update[]
        = {0x07, 0x01, 0x02, 0x03, 0x04, 0x01, 0x00, 0x01, 0x02};
    xqc_int_t finish = 0;

    CU_ASSERT(xqc_test_moq_decode(XQC_MOQ_MSG_CLIENT_SETUP, client_setup,
                                  sizeof(client_setup), &finish)
              == sizeof(client_setup));
    CU_ASSERT(finish == 1);

    finish = 0;
    CU_ASSERT(xqc_test_moq_decode(XQC_MOQ_MSG_SUBSCRIBE_UPDATE,
                                  subscribe_update, sizeof(subscribe_update),
                                  &finish)
              == sizeof(subscribe_update));
    CU_ASSERT(finish == 1);
}

/*
 * A Number of Parameters above XQC_MOQ_MAX_PARAMS is refused before the
 * parameters are allocated, and freeing the message that the peer sent
 * must not walk parameters that do not exist.
 */
void
xqc_test_moq_msg_params_over_limit(void)
{
    uint8_t client_setup[] = {0x01, 0x01, XQC_MOQ_MAX_PARAMS + 1};
    uint8_t server_setup[] = {0x01, 0x3f};
    uint8_t subscribe_update[]
        = {0x07, 0x01, 0x02, 0x03, 0x04, XQC_MOQ_MAX_PARAMS + 1};
    xqc_int_t finish = 0;

    CU_ASSERT(xqc_test_moq_decode(XQC_MOQ_MSG_CLIENT_SETUP, client_setup,
                                  sizeof(client_setup), &finish)
              == -XQC_ELIMIT);
    CU_ASSERT(xqc_test_moq_decode(XQC_MOQ_MSG_SERVER_SETUP, server_setup,
                                  sizeof(server_setup), &finish)
              == -XQC_ELIMIT);
    CU_ASSERT(xqc_test_moq_decode(XQC_MOQ_MSG_SUBSCRIBE_UPDATE,
                                  subscribe_update, sizeof(subscribe_update),
                                  &finish)
              == -XQC_ELIMIT);
    CU_ASSERT(finish == 0);
}

/*
 * Decode a message given in two parts, as a stream may deliver it: the
 * decoder waits for more data after the first part. Return the message,
 * which the caller frees.
 */
static xqc_moq_msg_base_t *
xqc_test_moq_decode_split(xqc_moq_msg_type_t type, uint8_t *first,
                          size_t first_len, uint8_t *second, size_t second_len,
                          xqc_int_t *finish)
{
    xqc_moq_decode_msg_ctx_t ctx;
    xqc_moq_msg_base_t      *msg;
    xqc_int_t                wait_more_data = 0, ret;

    xqc_moq_decode_msg_ctx_reset(&ctx);
    msg = xqc_moq_msg_create(type);
    CU_ASSERT_FATAL(msg != NULL);

    ret = msg->decode(first, first_len, 0, &ctx, msg, finish, &wait_more_data);
    CU_ASSERT(ret == first_len && wait_more_data == 1 && *finish == 0);

    wait_more_data = 0;
    ret = msg->decode(second, second_len, 0, &ctx, msg, finish,
                      &wait_more_data);
    CU_ASSERT(ret > 0);
    return msg;
}

/*
 * The Track Namespace and Track Name of a SUBSCRIBE read whole when the
 * stream splits them after their length.
 */
void
xqc_test_moq_msg_strings_split(void)
{
    /* ID 1, alias 2, namespace "ns", name "nm", LatestGroup, no parameter */
    uint8_t                  first[] = {0x01, 0x02, 0x02};
    uint8_t                  second[] = {'n', 's', 0x02, 'n', 'm', 0x01, 0x00};
    xqc_moq_subscribe_msg_t *subscribe;
    xqc_int_t                finish = 0;

    subscribe = (xqc_moq_subscribe_msg_t *)xqc_test_moq_decode_split(
        XQC_MOQ_MSG_SUBSCRIBE, first, sizeof(first), second, sizeof(second),
        &finish);
    CU_ASSERT(finish == 1);
    CU_ASSERT(subscribe->track_namespace_len == 2
              && memcmp(subscribe->track_namespace, "ns", 2) == 0);
    CU_ASSERT(subscribe->track_name_len == 2
              && memcmp(subscribe->track_name, "nm", 2) == 0);
    xqc_moq_msg_free(XQC_MOQ_MSG_SUBSCRIBE, subscribe);
}

/*
 * An empty string split from what follows it keeps its length of zero:
 * the bytes after it are the next fields, not its length.
 */
void
xqc_test_moq_msg_empty_string_split(void)
{
    /* SUBSCRIBE: ID 1, alias 2, empty namespace | name "nm", LatestGroup */
    uint8_t sub_first[] = {0x01, 0x02, 0x00};
    uint8_t sub_second[] = {0x02, 'n', 'm', 0x01, 0x00};
    /* SUBSCRIBE_ERROR: ID 1, code 2, empty reason | alias 7 */
    uint8_t                        err_first[] = {0x01, 0x02, 0x00};
    uint8_t                        err_second[] = {0x07, 0x09};
    xqc_moq_subscribe_msg_t       *subscribe;
    xqc_moq_subscribe_error_msg_t *subscribe_error;
    xqc_int_t                      finish = 0;

    subscribe = (xqc_moq_subscribe_msg_t *)xqc_test_moq_decode_split(
        XQC_MOQ_MSG_SUBSCRIBE, sub_first, sizeof(sub_first), sub_second,
        sizeof(sub_second), &finish);
    CU_ASSERT(finish == 1);
    CU_ASSERT(subscribe->track_namespace_len == 0);
    CU_ASSERT(subscribe->track_name_len == 2
              && memcmp(subscribe->track_name, "nm", 2) == 0);
    xqc_moq_msg_free(XQC_MOQ_MSG_SUBSCRIBE, subscribe);

    finish = 0;
    subscribe_error
        = (xqc_moq_subscribe_error_msg_t *)xqc_test_moq_decode_split(
            XQC_MOQ_MSG_SUBSCRIBE_ERROR, err_first, sizeof(err_first),
            err_second, sizeof(err_second), &finish);
    CU_ASSERT(finish == 1);
    CU_ASSERT(subscribe_error->reason_phrase_len == 0);
    CU_ASSERT(subscribe_error->track_alias == 7);
    xqc_moq_msg_free(XQC_MOQ_MSG_SUBSCRIBE_ERROR, subscribe_error);
}

/* the connection of the legacy MoQ session that the test opens */
static xqc_connection_t *g_moq_test_conn;

/* the application creates the session with its connection, as the demos */
static int
xqc_test_moq_timer_conn_create_notify(xqc_connection_t *conn,
                                      const xqc_cid_t *cid, void *user_data,
                                      void *conn_proto_data)
{
    xqc_moq_user_session_t     *user_session = user_data;
    xqc_moq_session_callbacks_t callbacks;

    memset(&callbacks, 0, sizeof(callbacks));
    g_moq_test_conn = conn;
    if (xqc_moq_session_create(conn, user_session, XQC_MOQ_TRANSPORT_QUIC,
                               XQC_MOQ_PUBSUB, callbacks, NULL)
        == NULL)
    {
        return -XQC_EMALLOC;
    }
    return XQC_OK;
}

static int
xqc_test_moq_timer_conn_close_notify(xqc_connection_t *conn,
                                     const xqc_cid_t *cid, void *user_data,
                                     void *conn_proto_data)
{
    xqc_moq_user_session_t *user_session = user_data;

    if (user_session->session != NULL) {
        xqc_moq_session_destroy(user_session->session);
        user_session->session = NULL;
    }
    return XQC_OK;
}

/*
 * Open a client moq-quic connection, with the datagram probe timer of the
 * connection when dgram_probe is set, and its legacy MoQ session in
 * user_session: return the engine, which the caller destroys.
 */
static xqc_engine_t *
xqc_test_moq_timer_open(xqc_moq_user_session_t *user_session, int dgram_probe)
{
    xqc_conn_callbacks_t  conn_cbs;
    xqc_conn_settings_t   settings;
    xqc_conn_ssl_config_t ssl_config;
    xqc_engine_t         *engine;

    memset(user_session, 0, sizeof(*user_session));
    memset(&conn_cbs, 0, sizeof(conn_cbs));
    conn_cbs.conn_create_notify = xqc_test_moq_timer_conn_create_notify;
    conn_cbs.conn_close_notify = xqc_test_moq_timer_conn_close_notify;
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    settings.datagram_redundant_probe = dgram_probe ? 30000 : 0;
    memset(&ssl_config, 0, sizeof(ssl_config));

    g_moq_test_conn = NULL;
    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_moq_init_alpn(engine, &conn_cbs, XQC_MOQ_TRANSPORT_QUIC);
    CU_ASSERT_FATAL(xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config,
                                NULL, 0, XQC_ALPN_MOQ_QUIC, user_session)
                    != NULL);
    CU_ASSERT_FATAL(user_session->session != NULL && g_moq_test_conn != NULL);
    return engine;
}

/* the general purpose timers of the connection that are named name */
static int
xqc_test_moq_gp_timers(const char *name)
{
    xqc_list_head_t *pos;
    xqc_gp_timer_t  *timer;
    int              n = 0;

    xqc_list_for_each(pos, &g_moq_test_conn->conn_timer_manager.gp_timer_list)
    {
        timer = xqc_list_entry(pos, xqc_gp_timer_t, list);
        n += strcmp(timer->name, name) == 0;
    }
    return n;
}

/* destroy a track of the session, as xqc_moq_session_destroy() does */
static void
xqc_test_moq_track_destroy(xqc_moq_track_t *track)
{
    xqc_list_del(&track->list_member);
    xqc_moq_track_destroy(track);
}

/*
 * A subscribed video track registers a key frame timer with its
 * connection, and its destroy removes it; a subscribed audio track has
 * none, and destroying it leaves the video track's timer registered.
 */
void
xqc_test_moq_dejitter_timer(void)
{
    char                   ns[] = "ns", video[] = "video", audio[] = "audio";
    xqc_moq_user_session_t user_session;
    xqc_engine_t          *engine;
    xqc_moq_track_t       *video_track, *audio_track;

    engine = xqc_test_moq_timer_open(&user_session, 0);
    video_track = xqc_moq_track_create(
        user_session.session, ns, video, XQC_MOQ_TRACK_VIDEO, NULL,
        XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_SUB);
    audio_track = xqc_moq_track_create(
        user_session.session, ns, audio, XQC_MOQ_TRACK_AUDIO, NULL,
        XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_SUB);
    CU_ASSERT_FATAL(video_track != NULL && audio_track != NULL);
    CU_ASSERT(xqc_test_moq_gp_timers("key_frame_req_timer") == 1);

    xqc_test_moq_track_destroy(audio_track);
    CU_ASSERT(xqc_test_moq_gp_timers("key_frame_req_timer") == 1);

    xqc_test_moq_track_destroy(video_track);
    CU_ASSERT(xqc_test_moq_gp_timers("key_frame_req_timer") == 0);

    xqc_engine_destroy(engine);
}

/*
 * The connection's own timer, the first one registered with it, stays
 * registered when a subscribed audio track is destroyed.
 */
void
xqc_test_moq_dejitter_timer_of_conn(void)
{
    char                   ns[] = "ns", audio[] = "audio";
    xqc_moq_user_session_t user_session;
    xqc_engine_t          *engine;
    xqc_moq_track_t       *audio_track;

    engine = xqc_test_moq_timer_open(&user_session, 1);
    CU_ASSERT_FATAL(xqc_test_moq_gp_timers("dgram_probe") == 1);
    audio_track = xqc_moq_track_create(
        user_session.session, ns, audio, XQC_MOQ_TRACK_AUDIO, NULL,
        XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_SUB);
    CU_ASSERT_FATAL(audio_track != NULL);

    xqc_test_moq_track_destroy(audio_track);
    CU_ASSERT(xqc_test_moq_gp_timers("dgram_probe") == 1);

    xqc_engine_destroy(engine);
}
