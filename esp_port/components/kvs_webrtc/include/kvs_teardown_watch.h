/*
 * Breadcrumbs for peer connection teardown.
 *
 * Tearing a peer connection down takes seconds when it goes well and has been
 * seen not to return at all, which strands the session cleanup task and, with
 * it, every later connection attempt. The stages are spread across
 * kvs_pc_destroy_session, closePeerConnection, freePeerConnection and
 * iceAgentShutdown.
 *
 * Each stage is recorded here, silently. A timer checks on the teardown, and
 * a stage that overstays is reported at WARN with the trail of stages before
 * it and what every task was doing. A teardown that finishes logs one line at
 * DEBUG.
 *
 * One teardown is tracked at a time. Session cleanup is serial, so that covers
 * the case this exists for.
 */
#ifndef KVS_TEARDOWN_WATCH_H
#define KVS_TEARDOWN_WATCH_H

#ifdef __cplusplus
extern "C" {
#endif

/* Start tracking a teardown of peer. */
void kvs_teardown_watch_begin(const char *peer);

/* Note that the teardown has reached stage. Must be a string literal or other
 * pointer that outlives the teardown -- it is held, not copied. */
void kvs_teardown_watch_stage(const char *stage);

/* Teardown finished. Stops the timer until the next begin. */
void kvs_teardown_watch_end(void);

/* Log every task and its state, prefixed with why. For naming the holder of a
 * lock when the waiter is already known: the mutexes here are pthread-backed,
 * so there is no owner to ask FreeRTOS for, but whatever holds one is a task
 * and it will be sitting somewhere conspicuous. */
void kvs_teardown_watch_dump_tasks(const char *why);

#ifdef __cplusplus
}
#endif

#endif /* KVS_TEARDOWN_WATCH_H */
