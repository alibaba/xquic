/**
 * @copyright Copyright (c) 2026, Alibaba Group Holding Limited
 */

#ifndef XQC_DEMO_EVENT_H
#define XQC_DEMO_EVENT_H

#include <event2/event.h>
#include <xquic/xquic_typedef.h>

/*
 * An event base whose timers go off when xquic asks. xquic sets its timer in
 * microseconds (set_event_timer); by default, the epoll backend of libevent
 * waits in whole milliseconds and reads CLOCK_MONOTONIC_COARSE, which moves
 * one kernel tick at a time, and so runs a timer up to a tick and a
 * millisecond late. The precise timer waits on a timerfd and reads
 * CLOCK_MONOTONIC.
 */
static inline struct event_base *
xqc_demo_event_base_new(void)
{
    struct event_config *cfg;
    struct event_base   *eb;

    cfg = event_config_new();
    if (cfg == NULL) {
        return NULL;
    }
#if LIBEVENT_VERSION_NUMBER >= 0x02010200
    /* libevent 2.1.2 and later */
    event_config_set_flag(cfg, EVENT_BASE_FLAG_PRECISE_TIMER);
#endif
    eb = event_base_new_with_config(cfg);
    event_config_free(cfg);
    return eb;
}

static inline void
xqc_demo_arm_timer(struct event *event, xqc_usec_t delay)
{
    struct timeval timeout;
    timeout.tv_sec = delay / 1000000;
    timeout.tv_usec = delay % 1000000;
    event_add(event, &timeout);
}

#endif
