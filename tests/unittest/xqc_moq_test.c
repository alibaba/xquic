/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <string.h>

#include "xqc_moq_test.h"
#include "xqc_alloc_wrap.h"
#include "xqc_common_test.h"
#include "moq/moq_media/xqc_moq_catalog.h"
#include "moq/moq_media/xqc_moq_container_loc.h"
#include "moq/moq_transport/xqc_moq_message.h"
#include "moq/moq_transport/xqc_moq_session.h"
#include "moq/moq_transport/xqc_moq_stream_quic.h"
#include "moq/moq_transport/xqc_moq_track.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_stream.h"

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

#ifdef XQC_TEST_ALLOC_SWEEP

/* an operation on a legacy MoQ session, made while allocations are counted */
typedef void (*xqc_test_moq_op_pt)(xqc_moq_session_t *session);

/* whether the allocations of the session's creation are counted */
static int  xqc_test_moq_count_session;
static long xqc_test_moq_fail_at;

/* the application creates the session with its connection, as the demos */
static int
xqc_test_moq_conn_create_notify(xqc_connection_t *conn, const xqc_cid_t *cid,
                                void *user_data, void *conn_proto_data)
{
    xqc_moq_user_session_t     *user_session = user_data;
    xqc_moq_session_callbacks_t callbacks;
    xqc_moq_session_t          *session;

    memset(&callbacks, 0, sizeof(callbacks));
    if (xqc_test_moq_count_session) {
        xqc_test_alloc_fail_at = xqc_test_moq_fail_at;
        xqc_test_alloc_count = 0;
    }
    session = xqc_moq_session_create(conn, user_session, XQC_MOQ_TRANSPORT_QUIC,
                                     XQC_MOQ_PUBSUB, callbacks, NULL);
    xqc_test_alloc_count = -1;
    /* the application finds the session created, or none */
    CU_ASSERT(user_session->session == session);
    return session != NULL ? XQC_OK : -XQC_EMALLOC;
}

/* the streams of the connection are closed before the session is freed */
static int
xqc_test_moq_conn_close_notify(xqc_connection_t *conn, const xqc_cid_t *cid,
                               void *user_data, void *conn_proto_data)
{
    xqc_moq_user_session_t *user_session = user_data;

    xqc_moq_session_destroy(user_session->session);
    user_session->session = NULL;
    return XQC_OK;
}

/*
 * One run of a client engine with a moq-quic connection and its legacy MoQ
 * session. The allocations of op are counted, or those of the session's
 * creation when op is NULL, and the one numbered fail_at fails (none for
 * 0). With check set, nothing allocated during the run may be left once
 * the engine is destroyed. Return whether an allocation failed.
 */
static int
xqc_test_moq_alloc_run(xqc_test_moq_op_pt op, long fail_at, int check)
{
    xqc_moq_user_session_t user_session;
    xqc_conn_callbacks_t   conn_cbs;
    xqc_conn_settings_t    settings;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_engine_t          *engine;
    const xqc_cid_t       *cid;
    int                    failed;

    memset(&user_session, 0, sizeof(user_session));
    memset(&conn_cbs, 0, sizeof(conn_cbs));
    conn_cbs.conn_create_notify = xqc_test_moq_conn_create_notify;
    conn_cbs.conn_close_notify = xqc_test_moq_conn_close_notify;
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&ssl_config, 0, sizeof(ssl_config));

    xqc_test_alloc_live = 0;
    xqc_test_alloc_tracking = check;
    xqc_test_alloc_failed = 0;
    xqc_test_moq_count_session = op == NULL;
    xqc_test_moq_fail_at = fail_at;

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_moq_init_alpn(engine, &conn_cbs, XQC_MOQ_TRANSPORT_QUIC);
    cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config, NULL, 0,
                      XQC_ALPN_MOQ_QUIC, &user_session);
    /* the connection is refused only with the creation of its session */
    CU_ASSERT((cid != NULL) == (user_session.session != NULL));
    CU_ASSERT(cid != NULL || xqc_test_alloc_failed);

    if (op != NULL && user_session.session != NULL) {
        xqc_test_alloc_fail_at = fail_at;
        xqc_test_alloc_count = 0;
        op(user_session.session);
        xqc_test_alloc_count = -1;
    }
    failed = xqc_test_alloc_failed;

    xqc_engine_destroy(engine);
    xqc_test_alloc_tracking = 0;
    if (check) {
        CU_ASSERT(xqc_test_alloc_live == 0);
    }
    return failed;
}

/*
 * Each allocation of op, or of the session's creation when op is NULL,
 * fails in turn: no run crashes or leaves anything allocated, and the sweep
 * ends with a run in which nothing fails.
 */
static void
xqc_test_moq_alloc_sweep(xqc_test_moq_op_pt op)
{
    long n;

    /* the first run makes the allocations made once per process */
    xqc_test_moq_alloc_run(op, 0, 0);

    for (n = 1; n < 100000; n++) {
        if (!xqc_test_moq_alloc_run(op, n, 1)) {
            break;
        }
    }
    CU_ASSERT(n > 1);
}

/* a subscribed video track, with its four selection strings copied */
static void
xqc_test_moq_video_track_op(xqc_moq_session_t *session)
{
    char                       codec[] = "av01";
    char                       mime_type[] = "video/mp4";
    char                       lang[] = "en";
    char                       channel_config[] = "2";
    char                       track_namespace[] = "ns";
    char                       track_name[] = "video";
    xqc_moq_selection_params_t params;
    xqc_moq_track_t           *track;

    memset(&params, 0, sizeof(params));
    params.codec = codec;
    params.mime_type = mime_type;
    params.lang = lang;
    params.channel_config = channel_config;
    track = xqc_moq_track_create(session, track_namespace, track_name,
                                 XQC_MOQ_TRACK_VIDEO, &params,
                                 XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_SUB);

    /* a track is created whole, or the session has none */
    CU_ASSERT(track != NULL || xqc_test_alloc_failed);
    CU_ASSERT(xqc_moq_find_track_by_name(session, track_namespace, track_name,
                                         XQC_MOQ_TRACK_FOR_SUB)
              == track);
}

/* a subscription with an authorization parameter, to a subscribed track */
static void
xqc_test_moq_subscribe_op(xqc_moq_session_t *session)
{
    char      track_namespace[] = "ns";
    char      track_name[] = "audio";
    char      authinfo[] = "token";
    long      count = xqc_test_alloc_count;
    xqc_int_t ret;

    /* the track is made beforehand: only the subscription is counted */
    xqc_test_alloc_count = -1;
    CU_ASSERT_FATAL(xqc_moq_track_create(session, track_namespace, track_name,
                                         XQC_MOQ_TRACK_AUDIO, NULL,
                                         XQC_MOQ_CONTAINER_LOC,
                                         XQC_MOQ_TRACK_FOR_SUB)
                    != NULL);
    xqc_test_alloc_count = count;

    ret = xqc_moq_subscribe(session, track_namespace, track_name,
                            XQC_MOQ_FILTER_LAST_GROUP, 0, 0, 0, 0, authinfo);
    CU_ASSERT(ret >= 0 || xqc_test_alloc_failed);
    if (ret >= 0) {
        CU_ASSERT(xqc_moq_find_subscribe(session, ret, 1) != NULL);
    }
}

/* a key video frame and an audio frame written on published tracks */
static void
xqc_test_moq_frame_write_op(xqc_moq_session_t *session)
{
    char                  track_namespace[] = "ns";
    char                  video_name[] = "video";
    char                  audio_name[] = "audio";
    uint8_t               data[] = {0x5a, 0xa5};
    long                  count = xqc_test_alloc_count;
    xqc_moq_track_t      *video_track, *audio_track;
    xqc_moq_video_frame_t video_frame;
    xqc_moq_audio_frame_t audio_frame;

    /* the tracks are made beforehand: only the writes are counted */
    xqc_test_alloc_count = -1;
    video_track = xqc_moq_track_create(
        session, track_namespace, video_name, XQC_MOQ_TRACK_VIDEO, NULL,
        XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_PUB);
    audio_track = xqc_moq_track_create(
        session, track_namespace, audio_name, XQC_MOQ_TRACK_AUDIO, NULL,
        XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_PUB);
    CU_ASSERT_FATAL(video_track != NULL && audio_track != NULL);
    /* the peer subscribed to them, as xqc_moq_on_subscribe() records it */
    xqc_moq_track_set_subscribe_id(video_track, 0);
    xqc_moq_track_set_alias(video_track, 0);
    xqc_moq_track_set_subscribe_id(audio_track, 1);
    xqc_moq_track_set_alias(audio_track, 1);
    xqc_test_alloc_count = count;

    memset(&video_frame, 0, sizeof(video_frame));
    video_frame.type = XQC_MOQ_VIDEO_KEY;
    video_frame.video_data = data;
    video_frame.video_len = sizeof(data);
    CU_ASSERT(xqc_moq_write_video_frame(session, 0, video_track, &video_frame)
                  == XQC_OK
              || xqc_test_alloc_failed);

    memset(&audio_frame, 0, sizeof(audio_frame));
    audio_frame.audio_data = data;
    audio_frame.audio_len = sizeof(data);
    CU_ASSERT(xqc_moq_write_audio_frame(session, 1, audio_track, &audio_frame)
                  == XQC_OK
              || xqc_test_alloc_failed);
}

/* the catalog of a published video track, which a SUBSCRIBE to it writes */
static void
xqc_test_moq_catalog_write_op(xqc_moq_session_t *session)
{
    char                       track_namespace[] = "ns";
    char                       video_name[] = "video";
    char                       codec[] = "av01";
    long                       count = xqc_test_alloc_count;
    xqc_moq_selection_params_t params;
    xqc_moq_track_t           *catalog_track;

    /* the tracks are made beforehand: only the catalog is counted */
    xqc_test_alloc_count = -1;
    memset(&params, 0, sizeof(params));
    params.codec = codec;
    CU_ASSERT_FATAL(xqc_moq_track_create(session, track_namespace, video_name,
                                         XQC_MOQ_TRACK_VIDEO, &params,
                                         XQC_MOQ_CONTAINER_LOC,
                                         XQC_MOQ_TRACK_FOR_PUB)
                    != NULL);
    catalog_track = xqc_moq_track_create(
        session, XQC_MOQ_CATALOG_NAMESPACE, XQC_MOQ_CATALOG_NAME,
        XQC_MOQ_TRACK_CATALOG, NULL, XQC_MOQ_CONTAINER_NONE,
        XQC_MOQ_TRACK_FOR_PUB);
    CU_ASSERT_FATAL(catalog_track != NULL);
    /* the peer subscribed to it, as xqc_moq_on_subscribe() records it */
    xqc_moq_track_set_subscribe_id(catalog_track, 0);
    xqc_moq_track_set_alias(catalog_track, 0);
    xqc_test_alloc_count = count;

    CU_ASSERT(xqc_moq_write_catalog(session, 0, catalog_track) == XQC_OK
              || xqc_test_alloc_failed);
}

#endif

/*
 * An allocation that fails while a legacy MoQ session is created fails the
 * creation, and with it the connection, instead of crashing; the control
 * stream already created is freed and its transport stream detached.
 */
void
xqc_test_moq_session_create_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_SWEEP
    xqc_test_moq_alloc_sweep(NULL);
#endif
}

/*
 * An allocation that fails while a subscribed video track is created, its
 * de-jitter buffer and key frame timer included, fails the creation and
 * leaves the session without the track.
 */
void
xqc_test_moq_track_create_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_SWEEP
    xqc_test_moq_alloc_sweep(xqc_test_moq_video_track_op);
#endif
}

/*
 * An allocation that fails while a subscription is made or its SUBSCRIBE
 * written fails the subscription; the message buffer of the control stream
 * keeps what it holds.
 */
void
xqc_test_moq_subscribe_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_SWEEP
    xqc_test_moq_alloc_sweep(xqc_test_moq_subscribe_op);
#endif
}

/*
 * An allocation that fails while a video or an audio frame is written
 * fails the write instead of encoding the frame through NULL.
 */
void
xqc_test_moq_frame_write_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_SWEEP
    xqc_test_moq_alloc_sweep(xqc_test_moq_frame_write_op);
#endif
}

/*
 * An allocation that fails while the catalog is encoded or written, as a
 * SUBSCRIBE to the catalog track makes the publisher do, fails the write.
 */
void
xqc_test_moq_catalog_write_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_SWEEP
    xqc_test_moq_alloc_sweep(xqc_test_moq_catalog_write_op);
#endif
}

/* the connection of the legacy MoQ session that the test opens */
static xqc_connection_t *g_moq_early_conn;

/* the application creates the session with its connection, as the demos */
static int
xqc_test_moq_early_conn_create_notify(xqc_connection_t *conn,
                                      const xqc_cid_t *cid, void *user_data,
                                      void *conn_proto_data)
{
    xqc_moq_user_session_t     *user_session = user_data;
    xqc_moq_session_callbacks_t callbacks;

    memset(&callbacks, 0, sizeof(callbacks));
    g_moq_early_conn = conn;
    if (xqc_moq_session_create(conn, user_session, XQC_MOQ_TRANSPORT_QUIC,
                               XQC_MOQ_PUBSUB, callbacks, NULL)
        == NULL)
    {
        return -XQC_EMALLOC;
    }
    return XQC_OK;
}

/* the application frees the session, unless it freed it already */
static int
xqc_test_moq_early_conn_close_notify(xqc_connection_t *conn,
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

/* the transport streams of the connection that hold a MoQ stream */
static int
xqc_test_moq_early_streams(void)
{
    xqc_list_head_t *pos;
    xqc_stream_t    *stream;
    int              n = 0;

    xqc_list_for_each(pos, &g_moq_early_conn->conn_all_streams)
    {
        stream = xqc_list_entry(pos, xqc_stream_t, all_stream_list);
        if (stream->stream_if->stream_close_notify
            == xqc_moq_quic_stream_callbacks.stream_close_notify)
        {
            n += stream->user_data != NULL;
        }
    }
    return n;
}

/*
 * The application destroys the legacy MoQ session while its connection
 * still has streams, the control stream and the stream of a frame, then
 * closes the connection: the MoQ streams go with the session, and the
 * transport streams that the connection destroys afterwards hold none.
 */
void
xqc_test_moq_session_destroy_early(void)
{
    char                   track_namespace[] = "ns", video[] = "video";
    uint8_t                data[] = {0x5a};
    xqc_moq_user_session_t user_session;
    xqc_conn_callbacks_t   conn_cbs;
    xqc_conn_settings_t    settings;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_engine_t          *engine;
    const xqc_cid_t       *cid;
    xqc_moq_track_t       *track;
    xqc_moq_video_frame_t  frame;

    memset(&user_session, 0, sizeof(user_session));
    memset(&conn_cbs, 0, sizeof(conn_cbs));
    conn_cbs.conn_create_notify = xqc_test_moq_early_conn_create_notify;
    conn_cbs.conn_close_notify = xqc_test_moq_early_conn_close_notify;
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&ssl_config, 0, sizeof(ssl_config));

    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_moq_init_alpn(engine, &conn_cbs, XQC_MOQ_TRANSPORT_QUIC);
    cid = xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config, NULL, 0,
                      XQC_ALPN_MOQ_QUIC, &user_session);
    CU_ASSERT_FATAL(cid != NULL && user_session.session != NULL);

    track = xqc_moq_track_create(user_session.session, track_namespace, video,
                                 XQC_MOQ_TRACK_VIDEO, NULL,
                                 XQC_MOQ_CONTAINER_LOC, XQC_MOQ_TRACK_FOR_PUB);
    CU_ASSERT_FATAL(track != NULL);
    /* the peer subscribed to it, as xqc_moq_on_subscribe() records it */
    xqc_moq_track_set_subscribe_id(track, 0);
    xqc_moq_track_set_alias(track, 0);
    memset(&frame, 0, sizeof(frame));
    frame.type = XQC_MOQ_VIDEO_KEY;
    frame.video_data = data;
    frame.video_len = sizeof(data);
    CU_ASSERT_FATAL(
        xqc_moq_write_video_frame(user_session.session, 0, track, &frame)
        == XQC_OK);
    CU_ASSERT_FATAL(xqc_test_moq_early_streams() == 2);

    xqc_moq_session_destroy(user_session.session);
    user_session.session = NULL;
    CU_ASSERT(xqc_test_moq_early_streams() == 0);

    CU_ASSERT(xqc_conn_close(engine, cid) == XQC_OK);
    xqc_engine_destroy(engine);
}
