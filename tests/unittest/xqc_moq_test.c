/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#include <CUnit/CUnit.h>

#include "xqc_moq_test.h"
#include "moq/moq_media/xqc_moq_catalog.h"
#include "moq/moq_media/xqc_moq_container_loc.h"
#include "moq/moq_transport/xqc_moq_message.h"
#include "src/common/xqc_malloc.h"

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

/*
 * Publish a video and an audio track with the render groups given (-1 for
 * none) in a catalog encoded as xqc_moq_write_catalog() does, then decode
 * it as a subscriber: render_groups receives the render group of each
 * track decoded, in the order of the catalog.
 */
static void
xqc_test_moq_catalog_render_groups(xqc_int_t video_group, xqc_int_t audio_group,
                                   xqc_int_t render_groups[2])
{
    char              ns[] = "ns", video[] = "video", audio[] = "audio";
    char              video_codec[] = "av01", audio_codec[] = "opus";
    char              video_mime[] = "video/mp4", audio_mime[] = "audio/mp4";
    xqc_moq_track_t   tracks[2], *track;
    xqc_moq_catalog_t catalog;
    xqc_list_head_t   list, *pos, *next;
    uint8_t           buf[1024];
    xqc_int_t         len = 0, i = 0;

    memset(tracks, 0, sizeof(tracks));
    xqc_init_list_head(&list);
    tracks[0].track_info.track_name = video;
    tracks[0].track_info.track_type = XQC_MOQ_TRACK_VIDEO;
    tracks[0].track_info.selection_params.codec = video_codec;
    tracks[0].track_info.selection_params.mime_type = video_mime;
    tracks[0].render_group = video_group;
    tracks[1].track_info.track_name = audio;
    tracks[1].track_info.track_type = XQC_MOQ_TRACK_AUDIO;
    tracks[1].track_info.selection_params.codec = audio_codec;
    tracks[1].track_info.selection_params.mime_type = audio_mime;
    tracks[1].track_info.selection_params.samplerate = 48000;
    tracks[1].render_group = audio_group;
    for (i = 0; i < 2; i++) {
        tracks[i].track_info.track_namespace = ns;
        tracks[i].container_format = XQC_MOQ_CONTAINER_LOC;
        xqc_list_add_tail(&tracks[i].list_member, &list);
    }

    xqc_moq_catalog_init(&catalog);
    catalog.version = 1;
    catalog.streaming_format = 1;
    catalog.streaming_format_version = xqc_calloc(1, sizeof("0.2"));
    CU_ASSERT_FATAL(catalog.streaming_format_version != NULL);
    memcpy(catalog.streaming_format_version, "0.2", sizeof("0.2"));
    catalog.track_list_for_pub = &list;
    CU_ASSERT_FATAL(xqc_moq_catalog_encode(&catalog, buf, sizeof(buf), &len)
                    == XQC_OK);
    xqc_moq_catalog_free_fields(&catalog);

    xqc_moq_catalog_init(&catalog);
    CU_ASSERT_FATAL(xqc_moq_catalog_decode(&catalog, buf, len) == XQC_OK);
    i = 0;
    xqc_list_for_each_safe(pos, next, &catalog.track_list_for_sub)
    {
        track = xqc_list_entry(pos, xqc_moq_track_t, list_member);
        CU_ASSERT_FATAL(i < 2);
        render_groups[i++] = track->render_group;
    }
    CU_ASSERT(i == 2);
    xqc_moq_catalog_free_fields(&catalog);
}

/*
 * The first track gives the catalog its commonTrackFields.renderGroup, and
 * a later track in another render group carries its own: each track
 * decodes with the render group it was published with.
 */
void
xqc_test_moq_catalog_render_group(void)
{
    xqc_int_t groups[2];

    xqc_test_moq_catalog_render_groups(1, 2, groups);
    CU_ASSERT(groups[0] == 1 && groups[1] == 2);

    /* both in one render group: the audio track inherits it */
    xqc_test_moq_catalog_render_groups(3, 3, groups);
    CU_ASSERT(groups[0] == 3 && groups[1] == 3);
}

/*
 * A track without a render group decodes without one, and a later track
 * keeps its render group when the first track has none.
 */
void
xqc_test_moq_catalog_render_group_unset(void)
{
    xqc_int_t groups[2];

    xqc_test_moq_catalog_render_groups(-1, -1, groups);
    CU_ASSERT(groups[0] == -1 && groups[1] == -1);

    xqc_test_moq_catalog_render_groups(-1, 2, groups);
    CU_ASSERT(groups[0] == -1 && groups[1] == 2);
}
