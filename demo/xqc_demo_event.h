/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#ifndef XQC_DEMO_EVENT_H
#define XQC_DEMO_EVENT_H

#include <event2/event.h>
#include <xquic/xquic_typedef.h>

static inline void
xqc_demo_arm_timer(struct event *event, xqc_usec_t delay)
{
    struct timeval timeout;
    timeout.tv_sec = delay / 1000000;
    timeout.tv_usec = delay % 1000000;
    event_add(event, &timeout);
}

#endif
