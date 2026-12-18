/*
 * pqc_selftest_esp.c - ESP-IDF glue for the Track A2 self test.
 *
 * Runs pqc_selftest_vectors() in a dedicated task created with xTaskCreateStaticPinnedToCore
 * (plan §1.2 A2 item 2): the main task stack (CONFIG_ESP_MAIN_TASK_STACK_SIZE=3584) is not
 * raised, the PQC stack is measured, and it is wiped after use (P11).
 *
 * Per operation it records wall time (esp_timer), CPU cycles and peak stack use. Peak stack
 * is measured by painting the unused part of the task stack with 0xA5 right before each
 * library call and finding the lowest overwritten byte right after it, so each number is
 * the absolute stack depth (bytes from the top of the task stack) reached during that call,
 * including the task's own frames (~0.6 KB) and PAINT_MARGIN. Numbers are an upper bound.
 *
 * All output lines start with "[PQC_A2]" so they can be grepped from a serial log.
 */
#include <string.h>
#include <inttypes.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_cpu.h"
#include "esp_heap_caps.h"
#include "esp_private/esp_clk.h"
#include "mbedtls/platform_util.h"

#include "pqc_selftest.h"

#ifndef PQC_SELFTEST_STACK_BYTES
#define PQC_SELFTEST_STACK_BYTES (32 * 1024)   /* start value; shrink to HWM + 4 KB later */
#endif
#define PQC_SELFTEST_PRIO      5
#define PQC_SELFTEST_TIMEOUT_MS 60000
#define PAINT_BYTE             0xA5             /* same as FreeRTOS tskSTACK_FILL_BYTE */
#define PAINT_MARGIN           512              /* keep clear of the live frame + spill area */

static const char *TAG = "pqc_a2";

static StackType_t s_stack[PQC_SELFTEST_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t s_tcb;
static StaticSemaphore_t s_done_buf;
static SemaphoreHandle_t s_done;

typedef struct {
    uint32_t n;
    int64_t us_min, us_max, us_sum;
    uint32_t cyc_max;
    uint32_t stack_max;
} op_stat_t;

static struct {
    op_stat_t op[PQC_OP_COUNT];
    int64_t t0;
    uint32_t c0;
    int failures;
    uint32_t peak_bytes;    /* max over all ops of stack_peak (see note in pqc_selftest_run) */
    int64_t total_us;
} s_run;

static inline uint8_t *stack_lo(void) { return (uint8_t *)s_stack; }
static inline uint8_t *stack_hi(void) { return (uint8_t *)s_stack + sizeof(s_stack); }

/* Paint [stack_lo, sp - margin) with PAINT_BYTE. No calls inside, so nothing below sp moves. */
static void __attribute__((noinline)) paint_stack(void)
{
    uint8_t *sp = (uint8_t *)esp_cpu_get_sp();
    volatile uint8_t *p = stack_lo();
    uint8_t *end = sp - PAINT_MARGIN;
    while ((uint8_t *)p < end) {
        *p++ = PAINT_BYTE;
    }
}

/* Bytes from the top of the stack down to the deepest byte that is not paint. */
static uint32_t stack_depth(void)
{
    const uint8_t *p = stack_lo();
    while (p < stack_hi() && *p == PAINT_BYTE) {
        p++;
    }
    return (uint32_t)(stack_hi() - p);
}

static void hook_begin(void *ctx, pqc_op_t op)
{
    (void)ctx;
    (void)op;
    paint_stack();
    s_run.c0 = (uint32_t)esp_cpu_get_cycle_count();
    s_run.t0 = esp_timer_get_time();
}

static void hook_end(void *ctx, pqc_op_t op)
{
    (void)ctx;
    int64_t t1 = esp_timer_get_time();
    uint32_t c1 = (uint32_t)esp_cpu_get_cycle_count();
    op_stat_t *s = &s_run.op[op];
    int64_t us = t1 - s_run.t0;
    uint32_t cyc = c1 - s_run.c0;   /* task is pinned, so one core's counter */
    uint32_t depth = stack_depth();

    if (s->n == 0 || us < s->us_min) s->us_min = us;
    if (us > s->us_max) s->us_max = us;
    if (cyc > s->cyc_max) s->cyc_max = cyc;
    if (depth > s->stack_max) s->stack_max = depth;
    s->us_sum += us;
    s->n++;
}

static void hook_log(void *ctx, const char *line)
{
    (void)ctx;
    ESP_LOGE(TAG, "[PQC_A2] %s", line);
}

static void pqc_task(void *arg)
{
    (void)arg;
    const pqc_selftest_hooks_t hooks = { NULL, hook_begin, hook_end, hook_log };
    int64_t t0 = esp_timer_get_time();
    s_run.failures = pqc_selftest_vectors(&hooks);
    s_run.total_us = esp_timer_get_time() - t0;
    xSemaphoreGive(s_done);
    vTaskSuspend(NULL);   /* the creator deletes us, then wipes the stack */
    for (;;) {
        vTaskDelay(portMAX_DELAY);
    }
}

void pqc_selftest_log_heap(const char *label)
{
    ESP_LOGI(TAG, "[PQC_A2] heap at=%s free_internal=%u largest_internal=%u min_ever_internal=%u",
             label,
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
}

int pqc_selftest_run(void)
{
    memset(&s_run, 0, sizeof s_run);
    const int core = (configNUMBER_OF_CORES > 1) ? 1 : 0;

    ESP_LOGI(TAG, "[PQC_A2] BEGIN vectors=pqc_vectors_lib.h(9c1529c6) mlkem=mlkem-native v2.1.0 "
                  "mldsa=mldsa-native v2.1.0 cpu_mhz=%d task_stack=%u core=%d",
             esp_clk_cpu_freq() / 1000000, (unsigned)sizeof(s_stack), core);
    pqc_selftest_log_heap("before_selftest");

    s_done = xSemaphoreCreateBinaryStatic(&s_done_buf);
    TaskHandle_t h = xTaskCreateStaticPinnedToCore(pqc_task, "pqc", sizeof(s_stack), NULL,
                                                   PQC_SELFTEST_PRIO, s_stack, &s_tcb, core);
    if (h == NULL) {
        ESP_LOGE(TAG, "[PQC_A2] RESULT FAIL task create");
        return -1;
    }
    if (xSemaphoreTake(s_done, pdMS_TO_TICKS(PQC_SELFTEST_TIMEOUT_MS)) != pdTRUE) {
        ESP_LOGE(TAG, "[PQC_A2] RESULT FAIL timeout after %d ms", PQC_SELFTEST_TIMEOUT_MS);
        return -1;   /* task still owns its stack: leave it alone */
    }
    while (eTaskGetState(h) != eSuspended) {
        vTaskDelay(1);
    }
    vTaskDelete(h);
    vTaskDelay(2);   /* let the idle task finish any TCB cleanup */
    mbedtls_platform_zeroize(s_stack, sizeof(s_stack));

    for (int i = 0; i < PQC_OP_COUNT; i++) {
        const op_stat_t *s = &s_run.op[i];
        if (s->n == 0) {
            continue;
        }
        ESP_LOGI(TAG, "[PQC_A2] op=%s n=%" PRIu32 " us_min=%" PRId64 " us_avg=%" PRId64
                      " us_max=%" PRId64 " cycles_max=%" PRIu32 " stack_peak=%" PRIu32,
                 pqc_op_name((pqc_op_t)i), s->n, s->us_min, s->us_sum / s->n, s->us_max,
                 s->cyc_max, s->stack_max);
    }
    /* Task peak = max of the per-op peaks. uxTaskGetStackHighWaterMark() is not used: the
     * repaint before each op erases the deeper marks of earlier ops, so it would only report
     * the last op. Suggested size = peak + 4 KB, rounded up to 1 KB (plan §1.2 A2 item 2). */
    for (int i = 0; i < PQC_OP_COUNT; i++) {
        if (s_run.op[i].stack_max > s_run.peak_bytes) {
            s_run.peak_bytes = s_run.op[i].stack_max;
        }
    }
    ESP_LOGI(TAG, "[PQC_A2] task_stack size=%u used_peak=%" PRIu32 " suggested=%" PRIu32,
             (unsigned)sizeof(s_stack), s_run.peak_bytes,
             ((s_run.peak_bytes + 4096 + 1023) / 1024) * 1024);
    pqc_selftest_log_heap("after_selftest");

    if (s_run.failures == 0) {
        ESP_LOGI(TAG, "[PQC_A2] RESULT PASS failures=0 total_ms=%" PRId64, s_run.total_us / 1000);
    } else {
        ESP_LOGE(TAG, "[PQC_A2] RESULT FAIL failures=%d total_ms=%" PRId64, s_run.failures,
                 s_run.total_us / 1000);
    }
    return s_run.failures;
}
