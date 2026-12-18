/* pqc_selftest_core.c - portable part of the Track A2 self test. No ESP-IDF includes. */
#include <stdio.h>
#include <string.h>

#include "pqc_selftest.h"
#include "mlkem_native.h"
#include "mldsa_native.h"
#include "pqc_vectors_lib.h"

#define KEM_EK  MLKEM512_PUBLICKEYBYTES
#define KEM_DK  MLKEM512_SECRETKEYBYTES
#define KEM_CT  MLKEM512_CIPHERTEXTBYTES
#define KEM_SS  MLKEM512_BYTES
#define DSA_PK  MLDSA44_PUBLICKEYBYTES
#define DSA_SIG MLDSA44_BYTES

/* The KAT header uses literals; make sure they agree with the library's macros. */
_Static_assert(sizeof(pqc_kat_mlkem512_ek[0]) == KEM_EK, "ek size");
_Static_assert(sizeof(pqc_kat_mlkem512_dk[0]) == KEM_DK, "dk size");
_Static_assert(sizeof(pqc_kat_mlkem512_ct[0]) == KEM_CT, "ct size");
_Static_assert(sizeof(pqc_kat_mlkem512_ss[0]) == KEM_SS, "ss size");
_Static_assert(sizeof(pqc_kat_mlkem512_seed64[0]) == 2 * MLKEM_SYMBYTES, "seed64 = d||z");
_Static_assert(sizeof(pqc_kat_mlkem512_enc_coins[0]) == MLKEM_SYMBYTES, "enc coins");
_Static_assert(sizeof(pqc_kat_mldsa44_pk) == DSA_PK, "mldsa pk size");
_Static_assert(sizeof(pqc_kat_mldsa44_sig[0]) == DSA_SIG, "mldsa sig size");

/* Static, not on the task stack: keeps the stack numbers about the libraries. */
static struct {
    uint8_t ek[KEM_EK], dk[KEM_DK], ct[KEM_CT], ss[KEM_SS], ss2[KEM_SS];
    uint8_t ek2[KEM_EK], dk2[KEM_DK];
} s_buf;

static const char *const s_op_names[PQC_OP_COUNT] = {
    "kem_keygen_derand", "kem_enc_derand", "kem_dec", "kem_dec_reject",
    "kem_keygen_random", "kem_enc_random", "dsa_verify",
};

const char *pqc_op_name(pqc_op_t op)
{
    return (op < PQC_OP_COUNT) ? s_op_names[op] : "?";
}

static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

typedef struct {
    const pqc_selftest_hooks_t *h;
    int failures;
} run_t;

static void logf_(run_t *r, const char *fmt, const char *name, int idx, const char *what)
{
    if (r->h && r->h->log) {
        char line[160];
        snprintf(line, sizeof line, fmt, name, idx, what);
        r->h->log(r->h->ctx, line);
    }
}

static void check(run_t *r, int ok, const char *name, int idx, const char *what)
{
    if (!ok) {
        r->failures++;
        logf_(r, "FAIL %s[%d]: %s", name, idx, what);
    }
}

#define BEGIN(op) do { if (r->h && r->h->begin) r->h->begin(r->h->ctx, (op)); } while (0)
#define END(op)   do { if (r->h && r->h->end)   r->h->end(r->h->ctx, (op));   } while (0)

static void kem_vectors(run_t *r)
{
    for (int i = 0; i < PQC_KAT_MLKEM512_COUNT; i++) {
        int rc;

        BEGIN(PQC_OP_KEM_KEYGEN_DERAND);
        rc = siot_mlkem512_keypair_derand(s_buf.ek, s_buf.dk, pqc_kat_mlkem512_seed64[i]);
        END(PQC_OP_KEM_KEYGEN_DERAND);
        check(r, rc == 0, "mlkem512", i, "keypair_derand rc");
        check(r, memcmp(s_buf.ek, pqc_kat_mlkem512_ek[i], KEM_EK) == 0, "mlkem512", i, "ek != KAT");
        check(r, memcmp(s_buf.dk, pqc_kat_mlkem512_dk[i], KEM_DK) == 0, "mlkem512", i, "dk != KAT");
        check(r, siot_mlkem512_check_pk(pqc_kat_mlkem512_ek[i]) == 0, "mlkem512", i, "check_pk");

        BEGIN(PQC_OP_KEM_ENC_DERAND);
        rc = siot_mlkem512_enc_derand(s_buf.ct, s_buf.ss, pqc_kat_mlkem512_ek[i],
                                      pqc_kat_mlkem512_enc_coins[i]);
        END(PQC_OP_KEM_ENC_DERAND);
        check(r, rc == 0, "mlkem512", i, "enc_derand rc");
        check(r, memcmp(s_buf.ct, pqc_kat_mlkem512_ct[i], KEM_CT) == 0, "mlkem512", i, "ct != KAT");
        check(r, memcmp(s_buf.ss, pqc_kat_mlkem512_ss[i], KEM_SS) == 0, "mlkem512", i, "enc ss != KAT");

        BEGIN(PQC_OP_KEM_DEC);
        rc = siot_mlkem512_dec(s_buf.ss2, pqc_kat_mlkem512_ct[i], pqc_kat_mlkem512_dk[i]);
        END(PQC_OP_KEM_DEC);
        check(r, rc == 0, "mlkem512", i, "dec rc");
        check(r, memcmp(s_buf.ss2, pqc_kat_mlkem512_ss[i], KEM_SS) == 0, "mlkem512", i, "dec ss != KAT");

        BEGIN(PQC_OP_KEM_DEC_REJECT);
        rc = siot_mlkem512_dec(s_buf.ss2, pqc_kat_mlkem512_ct_tampered[i], pqc_kat_mlkem512_dk[i]);
        END(PQC_OP_KEM_DEC_REJECT);
        check(r, rc == 0, "mlkem512", i, "dec(tampered) rc (implicit rejection returns 0)");
        check(r, memcmp(s_buf.ss2, pqc_kat_mlkem512_ss_implicit_reject[i], KEM_SS) == 0,
              "mlkem512", i, "implicit-reject ss != KAT");
        check(r, memcmp(s_buf.ss2, pqc_kat_mlkem512_ss[i], KEM_SS) != 0,
              "mlkem512", i, "tampered ct gave the real ss");
    }
}

static void kem_random(run_t *r)
{
    int rc;
    BEGIN(PQC_OP_KEM_KEYGEN_RANDOM);
    rc = siot_mlkem512_keypair(s_buf.ek, s_buf.dk);
    END(PQC_OP_KEM_KEYGEN_RANDOM);
    check(r, rc == 0, "mlkem512-rng", 0, "keypair rc");

    BEGIN(PQC_OP_KEM_KEYGEN_RANDOM);
    rc = siot_mlkem512_keypair(s_buf.ek2, s_buf.dk2);
    END(PQC_OP_KEM_KEYGEN_RANDOM);
    check(r, rc == 0, "mlkem512-rng", 1, "keypair rc");
    check(r, memcmp(s_buf.ek, s_buf.ek2, KEM_EK) != 0, "mlkem512-rng", 1, "two RNG keypairs equal");

    BEGIN(PQC_OP_KEM_ENC_RANDOM);
    rc = siot_mlkem512_enc(s_buf.ct, s_buf.ss, s_buf.ek);
    END(PQC_OP_KEM_ENC_RANDOM);
    check(r, rc == 0, "mlkem512-rng", 0, "enc rc");

    BEGIN(PQC_OP_KEM_DEC);
    rc = siot_mlkem512_dec(s_buf.ss2, s_buf.ct, s_buf.dk);
    END(PQC_OP_KEM_DEC);
    check(r, rc == 0, "mlkem512-rng", 0, "dec rc");
    check(r, memcmp(s_buf.ss, s_buf.ss2, KEM_SS) == 0, "mlkem512-rng", 0, "round trip ss mismatch");
}

static void dsa_vectors(run_t *r)
{
    for (int i = 0; i < PQC_KAT_MLDSA44_COUNT; i++) {
        BEGIN(PQC_OP_DSA_VERIFY);
        int rc = siot_mldsa44_verify(pqc_kat_mldsa44_sig[i], pqc_kat_mldsa44_msg,
                                     sizeof pqc_kat_mldsa44_msg,
                                     (const uint8_t *)pqc_kat_mldsa44_ctx[i],
                                     pqc_kat_mldsa44_ctx_len[i], pqc_kat_mldsa44_pk);
        END(PQC_OP_DSA_VERIFY);
        bool valid = (rc == 0);
        check(r, valid == pqc_kat_mldsa44_expect_valid[i], pqc_kat_mldsa44_name[i], i,
              pqc_kat_mldsa44_expect_valid[i] ? "valid signature rejected"
                                              : "invalid signature ACCEPTED");
    }
}

int pqc_selftest_vectors(const pqc_selftest_hooks_t *hooks)
{
    run_t run = { .h = hooks, .failures = 0 };
    run_t *r = &run;

    kem_vectors(r);
    kem_random(r);
    dsa_vectors(r);

    wipe(&s_buf, sizeof s_buf);
    return run.failures;
}
