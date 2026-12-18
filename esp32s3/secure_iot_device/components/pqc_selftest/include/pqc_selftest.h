/*
 * pqc_selftest: Track A2 on-device known-answer test for the vendored PQC libraries
 * (PQC_PUF_UPGRADE_PLAN.md §1.2 A2, Gate A2).
 *
 * Vectors: server/pqc/vectors/pqc_vectors_lib.h from Track B0 (sha256 9c1529c6...).
 *   ML-KEM-512 x3: keypair_derand(seed64) == ek,dk; enc_derand(ek,coins) == ct,ss;
 *                  dec(dk,ct) == ss; dec(dk,ct_tampered) == ss_implicit_reject.
 *   ML-DSA-44  x3: verify(pk, msg, sig, ctx) == expect_valid (valid, bit-flipped sig, wrong ctx).
 *   Plus one randomized round trip (keypair + enc + dec from the RNG), as used for the
 *   ephemeral key in A3.
 *
 * The core (pqc_selftest_core.c) is portable C with no ESP-IDF includes, so the same code
 * runs in the host test. The ESP glue (pqc_selftest_esp.c) runs it in a dedicated
 * xTaskCreateStatic task and measures time and stack per operation.
 */
#ifndef PQC_SELFTEST_H
#define PQC_SELFTEST_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    PQC_OP_KEM_KEYGEN_DERAND = 0, /* siot_mlkem512_keypair_derand (static key path, A3) */
    PQC_OP_KEM_ENC_DERAND,        /* siot_mlkem512_enc_derand (server side; KAT only)   */
    PQC_OP_KEM_DEC,               /* siot_mlkem512_dec, valid ciphertext                */
    PQC_OP_KEM_DEC_REJECT,        /* siot_mlkem512_dec, tampered ct (implicit reject)   */
    PQC_OP_KEM_KEYGEN_RANDOM,     /* siot_mlkem512_keypair (ephemeral key, RNG)         */
    PQC_OP_KEM_ENC_RANDOM,        /* siot_mlkem512_enc (RNG)                            */
    PQC_OP_DSA_VERIFY,            /* siot_mldsa44_verify, pure ML-DSA with ctx          */
    PQC_OP_COUNT
} pqc_op_t;

typedef struct {
    void *ctx;
    /* Called immediately before / after each library call. Any may be NULL. */
    void (*begin)(void *ctx, pqc_op_t op);
    void (*end)(void *ctx, pqc_op_t op);
    /* One line of text, no trailing newline. */
    void (*log)(void *ctx, const char *line);
} pqc_selftest_hooks_t;

const char *pqc_op_name(pqc_op_t op);

/* Runs every vector. Returns the number of failed checks (0 = PASS).
 * Uses ~5.5 KB of static buffers (wiped before return) so the measured stack is the
 * library's own use. Not reentrant. */
int pqc_selftest_vectors(const pqc_selftest_hooks_t *hooks);

/* ---- ESP-IDF only (pqc_selftest_esp.c) ---- */
#if defined(ESP_PLATFORM)
/* Creates the static-stack PQC task (PQC_SELFTEST_STACK_BYTES), runs the self test in it,
 * waits for it, deletes it, wipes its stack, and prints the [PQC_A2] report.
 * Returns 0 on PASS, otherwise the number of failures (or -1 if the task did not finish). */
int pqc_selftest_run(void);

/* Prints one [PQC_A2] heap line (free / largest / minimum-ever internal heap). */
void pqc_selftest_log_heap(const char *label);
#endif

#ifdef __cplusplus
}
#endif

#endif /* PQC_SELFTEST_H */
