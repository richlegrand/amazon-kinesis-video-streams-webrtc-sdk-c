#include "kvs_teardown_watch.h"

#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static const char *TAG = "kvs_teardown";

/* Report a stage only once it has clearly overstayed. A healthy teardown runs
 * a couple of seconds end to end, so 3 s in a single stage means stuck, not
 * slow. */
#define STUCK_AFTER_US  (3 * 1000000LL)
#define WATCH_PERIOD_US (5 * 1000000LL)

/* Stages remembered per teardown, for the trail printed when one sticks. A
 * normal teardown passes about thirty; past that the oldest are dropped. */
#define TRAIL_LEN 32

typedef struct {
    const char *stage;
    uint32_t at_ms;     /* since begin */
} trail_entry_t;

static portMUX_TYPE s_mux = portMUX_INITIALIZER_UNLOCKED;
static esp_timer_handle_t s_timer;
static char s_peer[48];
static int64_t s_begin_us;
static int64_t s_stage_us;
static bool s_active;
static TaskHandle_t s_task;
static trail_entry_t s_trail[TRAIL_LEN];
static uint32_t s_trail_count;      /* total recorded; the last TRAIL_LEN are kept */
/* Whether the current stage has already been reported stuck. Reset on every
 * stage change, so a teardown that sticks twice reports twice. */
static bool s_reported;

static const char *task_state_name(TaskHandle_t task)
{
    if (task == NULL) {
        return "?";
    }

    switch (eTaskGetState(task)) {
        case eRunning:   return "running";
        case eReady:     return "ready";
        case eBlocked:   return "blocked";
        case eSuspended: return "suspended";
        case eDeleted:   return "deleted";
        default:         return "?";
    }
}

/* Called with s_mux held. */
static void record_locked(const char *stage, int64_t now)
{
    trail_entry_t *e = &s_trail[s_trail_count % TRAIL_LEN];
    e->stage = stage != NULL ? stage : "?";
    e->at_ms = (uint32_t) ((now - s_begin_us) / 1000);
    s_trail_count++;
    s_stage_us = now;
    s_reported = false;
}

static void watch_cb(void *arg)
{
    char peer[sizeof(s_peer)];
    trail_entry_t trail[TRAIL_LEN];
    uint32_t count;
    int64_t stage_us, begin_us;
    TaskHandle_t task;
    bool active, reported;

    (void) arg;

    portENTER_CRITICAL(&s_mux);
    active = s_active;
    stage_us = s_stage_us;
    begin_us = s_begin_us;
    task = s_task;
    reported = s_reported;
    count = s_trail_count;
    memcpy(trail, s_trail, sizeof(trail));
    memcpy(peer, s_peer, sizeof(peer));
    portEXIT_CRITICAL(&s_mux);

    if (!active || count == 0) {
        return;
    }

    int64_t now = esp_timer_get_time();
    if (now - stage_us < STUCK_AFTER_US) {
        return;
    }

    const char *stage = trail[(count - 1) % TRAIL_LEN].stage;

    /* "blocked" here means waiting on a mutex, queue or socket rather than
     * spinning, which narrows the search to whoever holds the other side. */
    ESP_LOGW(TAG, "%s: stuck in '%s' for %lld ms (%lld ms into teardown, task %s)",
             peer, stage, (now - stage_us) / 1000, (now - begin_us) / 1000,
             task_state_name(task));

    /* Once per stuck stage, not once per tick. The trail says which steps
     * completed before this one and how long each took; the task list says
     * what every other task was doing while the stage was held up. */
    if (reported) {
        return;
    }
    /* Mark it only if the stage is still the one just found stuck. Had the
     * teardown moved on since the snapshot, marking would hide the next stage
     * should that one stick too. */
    bool still = false;
    portENTER_CRITICAL(&s_mux);
    if (s_trail_count == count) {
        s_reported = true;
        still = true;
    }
    portEXIT_CRITICAL(&s_mux);
    if (!still) {
        return;
    }

    uint32_t first = count > TRAIL_LEN ? count - TRAIL_LEN : 0;
    ESP_LOGW(TAG, "%s: trail (ms since begin)", peer);
    for (uint32_t i = first; i < count; i++) {
        const trail_entry_t *e = &trail[i % TRAIL_LEN];
        ESP_LOGW(TAG, "  %6u  %s", (unsigned) e->at_ms, e->stage);
    }
    kvs_teardown_watch_dump_tasks(peer);
}

void kvs_teardown_watch_begin(const char *peer)
{
    if (s_timer == NULL) {
        const esp_timer_create_args_t args = {
            .callback = watch_cb,
            .name = "kvs_teardown",
        };

        if (esp_timer_create(&args, &s_timer) != ESP_OK) {
            s_timer = NULL;
        }
    }

    int64_t now = esp_timer_get_time();

    portENTER_CRITICAL(&s_mux);
    strlcpy(s_peer, peer != NULL ? peer : "?", sizeof(s_peer));
    s_begin_us = now;
    s_active = true;
    s_task = xTaskGetCurrentTaskHandle();
    s_trail_count = 0;
    record_locked("begin", now);
    portEXIT_CRITICAL(&s_mux);

    /* Already running is the normal case after the first teardown. */
    if (s_timer != NULL) {
        esp_timer_start_periodic(s_timer, WATCH_PERIOD_US);
    }
}

/* Every task and what it is doing, at one moment.
 *
 * For the case where the stage is known and the culprit is not: the teardown
 * says it is waiting on statsLock, and nothing says who is holding it. The
 * mutex is pthread-backed here, so FreeRTOS cannot be asked for its owner --
 * but whatever holds it is a task, and a task that has been blocked or
 * running for seconds stands out in a list this short.
 *
 * Needs the trace facility, which is a menuconfig option. Without it this
 * says so rather than silently printing nothing. */
void kvs_teardown_watch_dump_tasks(const char *why)
{
#if (configUSE_TRACE_FACILITY == 1)
    UBaseType_t n = uxTaskGetNumberOfTasks();
    TaskStatus_t *tasks = calloc(n, sizeof(TaskStatus_t));
    if (tasks == NULL) {
        ESP_LOGW(TAG, "%s: no memory to list %u tasks", why, (unsigned) n);
        return;
    }

    n = uxTaskGetSystemState(tasks, n, NULL);
    ESP_LOGW(TAG, "%s: %u tasks", why, (unsigned) n);
    for (UBaseType_t i = 0; i < n; i++) {
        ESP_LOGW(TAG, "  %-18s %-9s prio %2u, stack free %u",
                 tasks[i].pcTaskName,
                 task_state_name(tasks[i].xHandle),
                 (unsigned) tasks[i].uxCurrentPriority,
                 (unsigned) tasks[i].usStackHighWaterMark);
    }
    free(tasks);
#else
    ESP_LOGW(TAG, "%s: task list unavailable "
                  "(enable CONFIG_FREERTOS_USE_TRACE_FACILITY)", why);
#endif
}

void kvs_teardown_watch_stage(const char *stage)
{
    int64_t now = esp_timer_get_time();

    portENTER_CRITICAL(&s_mux);
    if (s_active) {
        record_locked(stage, now);
    }
    portEXIT_CRITICAL(&s_mux);
}

void kvs_teardown_watch_end(void)
{
    int64_t now = esp_timer_get_time();
    char peer[sizeof(s_peer)];
    int64_t begin_us;
    bool active;

    portENTER_CRITICAL(&s_mux);
    active = s_active;
    begin_us = s_begin_us;
    memcpy(peer, s_peer, sizeof(peer));
    s_active = false;
    s_task = NULL;
    portEXIT_CRITICAL(&s_mux);

    if (!active) {
        return;
    }

    if (s_timer != NULL) {
        esp_timer_stop(s_timer);
    }

    ESP_LOGD(TAG, "%s: teardown complete in %lld ms", peer, (now - begin_us) / 1000);
}
