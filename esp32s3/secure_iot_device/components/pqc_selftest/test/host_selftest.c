/* Host build of the Track A2 self test: same core, same vendored libraries, same config
 * headers (non-ESP branches). Proves the vendored code + our config reproduce the B0
 * vectors before anything is flashed. */
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>
#include <time.h>

#include "pqc_selftest.h"

int siot_host_randombytes(uint8_t *ptr, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) {
        return -1;
    }
    size_t got = fread(ptr, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

typedef struct {
    clock_t t0;   /* ANSI clock(): portable to macOS/Linux, enough for a host average */
    double total_us[PQC_OP_COUNT];
    int calls[PQC_OP_COUNT];
} host_ctx_t;

static void h_begin(void *c, pqc_op_t op)
{
    (void)op;
    ((host_ctx_t *)c)->t0 = clock();
}

static void h_end(void *c, pqc_op_t op)
{
    host_ctx_t *h = c;
    h->total_us[op] += (double)(clock() - h->t0) * 1e6 / CLOCKS_PER_SEC;
    h->calls[op]++;
}

static void h_log(void *c, const char *line)
{
    (void)c;
    printf("  %s\n", line);
}

int main(void)
{
    host_ctx_t ctx = {0};
    pqc_selftest_hooks_t hooks = { &ctx, h_begin, h_end, h_log };
    int fails = pqc_selftest_vectors(&hooks);

    for (int op = 0; op < PQC_OP_COUNT; op++) {
        printf("  %-18s calls=%d avg=%.1f us (host)\n", pqc_op_name((pqc_op_t)op), ctx.calls[op],
               ctx.calls[op] ? ctx.total_us[op] / ctx.calls[op] : 0.0);
    }
    /* expected call counts: 3 derand keygen, 3 enc_derand, 3+1 dec, 3 reject, 2 rng keygen,
     * 1 rng enc, 3 verify */
    static const int want[PQC_OP_COUNT] = { 3, 3, 4, 3, 2, 1, 3 };
    for (int op = 0; op < PQC_OP_COUNT; op++) {
        if (ctx.calls[op] != want[op]) {
            printf("  FAIL: %s called %d times, expected %d\n", pqc_op_name((pqc_op_t)op),
                   ctx.calls[op], want[op]);
            fails++;
        }
    }
    if (fails) {
        printf("PQC HOST SELFTEST FAILED (%d)\n", fails);
        return 1;
    }
    printf("PQC HOST SELFTEST PASSED\n");
    return 0;
}
