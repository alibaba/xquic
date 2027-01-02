/*
 * A STREAM frame that repeats already received data can carry the first FIN
 * (RFC 9000 Section 3.2 and Section 19.8: the final size is offset + length).
 * The receiver must save that FIN and report the end of the stream to the
 * application, whether the repeated data was already read or is still
 * buffered. See issue #1387.
 */

#include <stdio.h>
#include <string.h>
#include <CUnit/CUnit.h>
#include "xqc_common_test.h"
#include "src/transport/xqc_frame.h"
#include "src/transport/xqc_packet_in.h"
#include "src/transport/xqc_stream.h"
#include "src/transport/xqc_conn.h"
#include "xquic/xqc_errno.h"

void xqc_test_first_fin(void);

static int
dispatch(xqc_connection_t *conn, int pn, unsigned char *data, size_t len)
{
    xqc_packet_in_t pi = {0};
    pi.pi_pkt.pkt_type = XQC_PTYPE_SHORT_HEADER;
    pi.pi_pkt.pkt_num = pn;
    pi.pos = data;
    pi.last = data + len;
    int rc = xqc_process_frames(conn, &pi);
    CU_ASSERT(pi.pos == pi.last && conn->conn_err == 0);
    return rc;
}

static void
first_fin(int drain, int empty)
{
    unsigned char     first[] = {0x0a, 0, 3, 'a', 'b', 'c'};
    unsigned char     repeat[] = {0x0b, 0, 3, 'a', 'b', 'c'};
    unsigned char     end[] = {0x0f, 0, 3, 0};
    unsigned char     buf[8] = {0};
    uint8_t           fin = 0;
    xqc_connection_t *c = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(c);
    xqc_stream_t *s
        = xqc_stream_create_with_direction(c, XQC_STREAM_BIDI, NULL);
    CU_ASSERT_FATAL(s && s->stream_id == 0);
    CU_ASSERT_FATAL(dispatch(c, 1, first, sizeof(first)) == XQC_OK);
    CU_ASSERT(s->stream_data_in.merged_offset_end == 3);
    CU_ASSERT(!s->stream_data_in.stream_determined);
    CU_ASSERT(s->stream_flag & XQC_STREAM_FLAG_READY_TO_READ);
    if (drain) {
        ssize_t n = xqc_stream_recv(s, buf, sizeof(buf), &fin);
        CU_ASSERT(n == 3 && !memcmp(buf, "abc", 3) && !fin);
    }
    CU_ASSERT_EQUAL(!!(s->stream_flag & XQC_STREAM_FLAG_READY_TO_READ), !drain);

    int rc = empty ? dispatch(c, 2, end, sizeof(end))
                   : dispatch(c, 2, repeat, sizeof(repeat));
    CU_ASSERT_FATAL(rc == XQC_OK);

    /* The final size is known and the stream is complete and readable. */
    CU_ASSERT(s->stream_data_in.stream_determined);
    CU_ASSERT_EQUAL(s->stream_data_in.stream_length, 3);
    CU_ASSERT(s->stream_flag & XQC_STREAM_FLAG_READY_TO_READ);

    memset(buf, 0, sizeof(buf));
    ssize_t n = xqc_stream_recv(s, buf, sizeof(buf), &fin);
    printf("\ndrain=%d empty=%d known=%d size=%llu read=%zd fin=%u\n", drain,
           empty, s->stream_data_in.stream_determined,
           (unsigned long long)s->stream_data_in.stream_length, n, fin);
    if (drain) {
        CU_ASSERT_EQUAL(n, 0);
    } else {
        CU_ASSERT_EQUAL(n, 3);
        CU_ASSERT(!memcmp(buf, "abc", 3));
    }
    CU_ASSERT_EQUAL(fin, 1);
    CU_ASSERT_EQUAL(s->stream_data_in.next_read_offset, 3);
    xqc_engine_destroy(c->engine);
}

void
xqc_test_first_fin(void)
{
    first_fin(1, 0); /* data already read, then repeated with FIN */
    first_fin(0, 0); /* data still buffered, then repeated with FIN */
    first_fin(1, 1); /* control: empty FIN at the end of the data */
    first_fin(0, 1);
}
