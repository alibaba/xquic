/*
 * xqc_conn_send_ping() when the allocation of its PING record fails.
 *
 * The control lets the allocation succeed: the call returns XQC_OK and
 * ping_notification_list has one more entry. The failure case makes the
 * first allocation after entry to xqc_conn_send_ping() return NULL
 * (xqc_alloc_wrap.h); that allocation is the xqc_calloc() of
 * xqc_conn_create_ping_record(). Expected: -XQC_EMALLOC, list unchanged.
 */

#include <CUnit/CUnit.h>
#include <stdio.h>
#include "xquic/xquic.h"
#include "src/transport/xqc_conn.h"
#include "src/transport/xqc_engine.h"
#include "xqc_common_test.h"
#include "xqc_alloc_wrap.h"

void xqc_test_ping_record_alloc_control(void);
void xqc_test_ping_record_alloc_fail(void);

#ifdef XQC_TEST_ALLOC_WRAP

static int
ping_record_count(xqc_connection_t *conn)
{
    xqc_list_head_t *pos;
    int              n = 0;
    xqc_list_for_each(pos, &conn->ping_notification_list)
    {
        n++;
    }
    return n;
}

static void
ping_record_case(long fail_at)
{
    xqc_connection_t *conn = test_engine_connect();
    CU_ASSERT_PTR_NOT_NULL_FATAL(conn);
    xqc_engine_t *engine = conn->engine;
    int           before = ping_record_count(conn), after;
    long          counted;
    xqc_int_t     ret;

    xqc_test_alloc_failed = 0;
    xqc_test_alloc_fail_at = fail_at;
    xqc_test_alloc_count = 0;
    ret = xqc_conn_send_ping(engine, &conn->scid_set.user_scid, NULL);
    counted = xqc_test_alloc_count;
    xqc_test_alloc_count = -1;

    after = ping_record_count(conn);
    printf("\nping_record fail_at=%ld ret=%d alloc_failed=%d "
           "allocations_counted=%ld list_before=%d list_after=%d\n",
           fail_at, (int)ret, xqc_test_alloc_failed, counted, before, after);
    fflush(stdout);

    if (fail_at == 0) {
        CU_ASSERT_EQUAL(ret, XQC_OK);
        CU_ASSERT_EQUAL(xqc_test_alloc_failed, 0);
        CU_ASSERT_EQUAL(after, before + 1);

    } else {
        CU_ASSERT_EQUAL(xqc_test_alloc_failed, 1);
        CU_ASSERT_EQUAL(ret, -XQC_EMALLOC);
        CU_ASSERT_EQUAL(after, before);
    }
    xqc_engine_destroy(engine);
}

void
xqc_test_ping_record_alloc_control(void)
{
    ping_record_case(0); /* 0: no allocation fails */
}

void
xqc_test_ping_record_alloc_fail(void)
{
    ping_record_case(1); /* the first allocation inside the call fails */
}

#else

void
xqc_test_ping_record_alloc_control(void)
{
}
void
xqc_test_ping_record_alloc_fail(void)
{
}

#endif
