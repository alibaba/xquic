/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>
#include <string.h>

#include "xqc_moq_test.h"
#include "xqc_alloc_wrap.h"
#include "xqc_common_test.h"
#include "moq/moq_media/xqc_moq_container_loc.h"
#include "moq/moq_transport/xqc_moq_message.h"
#include "moq/moq_transport/xqc_moq_session.h"
#include "moq/moq_transport/xqc_moq_stream.h"
#include "moq/moq_transport/xqc_moq_track.h"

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

#ifdef XQC_TEST_ALLOC_WRAP

/* a message that the peer sends on a stream of its own */
typedef struct {
    const uint8_t *data;
    size_t         len;
    int            catalogs; /* the catalogs that it delivers */
    int            videos;   /* the video frames that it delivers */
} xqc_test_moq_recv_msg_t;

/* what the session delivered to the application */
static int g_moq_recv_catalogs, g_moq_recv_videos;

static void
xqc_test_moq_recv_on_catalog(xqc_moq_user_session_t *user_session,
                             xqc_moq_track_info_t  **track_info_array,
                             xqc_int_t               array_size)
{
    CU_ASSERT(array_size == 1 && track_info_array[0] != NULL);
    g_moq_recv_catalogs++;
}

static void
xqc_test_moq_recv_on_video(xqc_moq_user_session_t *user_session,
                           uint64_t                subscribe_id,
                           xqc_moq_video_frame_t  *video_frame)
{
    CU_ASSERT(video_frame->video_len == 1);
    g_moq_recv_videos++;
}

/* the application creates the session with its connection, as the demos */
static int
xqc_test_moq_recv_conn_create_notify(xqc_connection_t *conn,
                                     const xqc_cid_t *cid, void *user_data,
                                     void *conn_proto_data)
{
    xqc_moq_user_session_t     *user_session = user_data;
    xqc_moq_session_callbacks_t callbacks;

    memset(&callbacks, 0, sizeof(callbacks));
    callbacks.on_catalog = xqc_test_moq_recv_on_catalog;
    callbacks.on_video = xqc_test_moq_recv_on_video;
    if (xqc_moq_session_create(conn, user_session, XQC_MOQ_TRANSPORT_QUIC,
                               XQC_MOQ_PUBSUB, callbacks, NULL)
        == NULL)
    {
        return -XQC_EMALLOC;
    }
    return XQC_OK;
}

/* the streams of the connection are closed before the session is freed */
static int
xqc_test_moq_recv_conn_close_notify(xqc_connection_t *conn,
                                    const xqc_cid_t *cid, void *user_data,
                                    void *conn_proto_data)
{
    xqc_moq_user_session_t *user_session = user_data;

    xqc_moq_session_destroy(user_session->session);
    user_session->session = NULL;
    return XQC_OK;
}

/* a track that the session subscribed to, under the alias given */
static void
xqc_test_moq_recv_track(xqc_moq_session_t *session, char *track_namespace,
                        char *track_name, xqc_moq_track_type_t track_type,
                        xqc_moq_container_t container, uint64_t track_alias)
{
    xqc_moq_track_t *track;

    track
        = xqc_moq_track_create(session, track_namespace, track_name, track_type,
                               NULL, container, XQC_MOQ_TRACK_FOR_SUB);
    CU_ASSERT_FATAL(track != NULL);
    xqc_moq_track_set_subscribe_id(track, track_alias);
    xqc_moq_track_set_alias(track, track_alias);
}

/*
 * One run of a client engine with a moq-quic connection, whose legacy MoQ
 * session subscribed to the catalog (alias 1) and to the video track
 * "ns"/"video" (alias 2), and which reads msg whole from a stream that
 * the peer opened. The allocations of the read are counted, and the one
 * numbered fail_at fails (none for 0): the read fails, or delivers what
 * msg holds when nothing failed. With check set, nothing allocated during
 * the run may be left once the engine is destroyed. Return whether an
 * allocation failed.
 */
static int
xqc_test_moq_recv_run(const xqc_test_moq_recv_msg_t *msg, long fail_at,
                      int check)
{
    char                   ns[] = "ns", video[] = "video";
    char                   catalog_ns[] = XQC_MOQ_CATALOG_NAMESPACE;
    char                   catalog_name[] = XQC_MOQ_CATALOG_NAME;
    uint8_t                buf[512];
    xqc_moq_user_session_t user_session;
    xqc_conn_callbacks_t   conn_cbs;
    xqc_conn_settings_t    settings;
    xqc_conn_ssl_config_t  ssl_config;
    xqc_engine_t          *engine;
    xqc_moq_stream_t      *stream;
    xqc_int_t              ret;
    int                    failed;

    CU_ASSERT_FATAL(msg->len <= sizeof(buf));
    memset(&user_session, 0, sizeof(user_session));
    memset(&conn_cbs, 0, sizeof(conn_cbs));
    conn_cbs.conn_create_notify = xqc_test_moq_recv_conn_create_notify;
    conn_cbs.conn_close_notify = xqc_test_moq_recv_conn_close_notify;
    memset(&settings, 0, sizeof(settings));
    settings.proto_version = XQC_VERSION_V1;
    memset(&ssl_config, 0, sizeof(ssl_config));

    xqc_test_alloc_live = 0;
    xqc_test_alloc_tracking = check;
    xqc_test_alloc_failed = 0;
    engine = test_create_engine();
    CU_ASSERT_FATAL(engine != NULL);
    xqc_moq_init_alpn(engine, &conn_cbs, XQC_MOQ_TRANSPORT_QUIC);
    CU_ASSERT_FATAL(xqc_connect(engine, &settings, NULL, 0, "", 0, &ssl_config,
                                NULL, 0, XQC_ALPN_MOQ_QUIC, &user_session)
                    != NULL);
    xqc_test_moq_recv_track(user_session.session, catalog_ns, catalog_name,
                            XQC_MOQ_TRACK_CATALOG, XQC_MOQ_CONTAINER_NONE, 1);
    xqc_test_moq_recv_track(user_session.session, ns, video,
                            XQC_MOQ_TRACK_VIDEO, XQC_MOQ_CONTAINER_LOC, 2);
    stream = xqc_moq_stream_create(user_session.session);
    CU_ASSERT_FATAL(stream != NULL);

    g_moq_recv_catalogs = 0;
    g_moq_recv_videos = 0;
    memcpy(buf, msg->data, msg->len);
    xqc_test_alloc_fail_at = fail_at;
    xqc_test_alloc_count = 0;
    ret = xqc_moq_stream_process(stream, buf, msg->len, 1);
    xqc_test_alloc_count = -1;
    failed = xqc_test_alloc_failed;
    CU_ASSERT(ret == (xqc_int_t)msg->len || failed);
    CU_ASSERT(g_moq_recv_catalogs == (failed ? 0 : msg->catalogs));
    CU_ASSERT(g_moq_recv_videos == (failed ? 0 : msg->videos));

    xqc_moq_stream_destroy(stream);
    xqc_engine_destroy(engine);
    xqc_test_alloc_tracking = 0;
    if (check) {
        CU_ASSERT(xqc_test_alloc_live == 0);
    }
    return failed;
}

/*
 * Each allocation of the read of msg fails in turn: no run crashes or
 * leaves anything allocated, and the sweep ends with a run in which
 * nothing fails.
 */
static void
xqc_test_moq_recv_sweep(const xqc_test_moq_recv_msg_t *msg)
{
    long n;

    /* the first run makes the allocations made once per process */
    xqc_test_moq_recv_run(msg, 0, 0);

    for (n = 1; n < 10000; n++) {
        if (!xqc_test_moq_recv_run(msg, n, 1)) {
            break;
        }
    }
    CU_ASSERT(n > 1 && n < 10000);
}

#endif

/*
 * An allocation that fails while a peer's message is decoded fails the
 * read of the stream instead of writing through NULL, and the message is
 * freed with what it holds. Each handler refuses the message without
 * allocating: an unsupported version, a track or subscription that the
 * session does not have.
 */
void
xqc_test_moq_msg_recv_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_WRAP
    /* version 1, then ROLE 2 */
    static const uint8_t client_setup[]
        = {0x40, 0x40, 0x01, 0x01, 0x01, 0x00, 0x01, 0x02};
    static const uint8_t server_setup[]
        = {0x40, 0x41, 0x01, 0x01, 0x00, 0x01, 0x02};
    /* ID 1, alias 5, "ns", "nm", LatestGroup, ROLE 2 */
    static const uint8_t subscribe[]
        = {0x03, 0x01, 0x05, 0x02, 'n',  's',  0x02,
           'n',  'm',  0x01, 0x01, 0x00, 0x01, 0x02};
    static const uint8_t subscribe_update[]
        = {0x02, 0x07, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x02};
    static const uint8_t subscribe_ok[] = {0x04, 0x07, 0x00, 0x00};
    /* ID 7, code 2, "no", alias 5 */
    static const uint8_t subscribe_error[]
        = {0x05, 0x07, 0x02, 0x02, 'n', 'o', 0x05};
    /* an object of alias 5, then a track stream of it */
    static const uint8_t object_stream[]
        = {0x00, 0x07, 0x05, 0x00, 0x00, 0x00, 0x00, 0xab};
    static const uint8_t track_stream[]
        = {0x40, 0x50, 0x07, 0x05, 0x00, 0x00, 0x00, 0x01, 0xab};
    const xqc_test_moq_recv_msg_t msgs[] = {
        {client_setup, sizeof(client_setup), 0, 0},
        {server_setup, sizeof(server_setup), 0, 0},
        {subscribe, sizeof(subscribe), 0, 0},
        {subscribe_update, sizeof(subscribe_update), 0, 0},
        {subscribe_ok, sizeof(subscribe_ok), 0, 0},
        {subscribe_error, sizeof(subscribe_error), 0, 0},
        {object_stream, sizeof(object_stream), 0, 0},
        {track_stream, sizeof(track_stream), 0, 0},
    };
    size_t i;

    for (i = 0; i < sizeof(msgs) / sizeof(msgs[0]); i++) {
        xqc_test_moq_recv_sweep(&msgs[i]);
    }
#endif
}

/*
 * An allocation that fails while a catalog object is decoded, its tracks
 * inheriting the common namespace and packaging, fails the catalog: the
 * application gets no catalog, and nothing is left allocated.
 */
void
xqc_test_moq_catalog_recv_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_WRAP
    static const char catalog[]
        = "{\"version\":1,\"streamingFormat\":1,"
          "\"streamingFormatVersion\":\"0.2\",\"commonTrackFields\":"
          "{\"namespace\":\"ns\",\"packaging\":\"loc\"},\"tracks\":"
          "[{\"name\":\"video\",\"selectionParams\":"
          "{\"codec\":\"av01\",\"mimeType\":\"video/mp4\"}}]}";
    /* OBJECT_STREAM of the catalog's alias 1: group 0, object 0 */
    uint8_t data[7 + sizeof(catalog) - 1]
        = {0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00};
    xqc_test_moq_recv_msg_t msg = {data, sizeof(data), 1, 0};

    memcpy(data + 7, catalog, sizeof(catalog) - 1);
    xqc_test_moq_recv_sweep(&msg);
#endif
}

/*
 * An allocation that fails while a key frame enters the jitter buffer of
 * a subscribed video track drops the frame: the application gets no
 * frame, and nothing is left allocated.
 */
void
xqc_test_moq_video_recv_alloc_failures(void)
{
#ifdef XQC_TEST_ALLOC_WRAP
    /*
     * OBJECT_STREAM of alias 2, group 1, object 0, then a LOC key frame:
     * sequence 1, its timestamp, one byte of video
     */
    static const uint8_t data[]
        = {0x00, 0x02, 0x02, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x23,
           0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0xe0, 0x5a};
    xqc_test_moq_recv_msg_t msg = {data, sizeof(data), 0, 1};

    xqc_test_moq_recv_sweep(&msg);
#endif
}
