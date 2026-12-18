/* pqc_vectors_test.c - see pqc_vectors_test.h. Needs PQC_SESSION_TEST_HOOKS for the
 * intermediate-value checks (TH/PRK/OKM); without it those checks are skipped. */
#include <stdio.h>
#include <string.h>

#include "pqc_vectors_test.h"
#include "pqc_session.h"
#include "pqc_manifest.h"
#include "pqc_crypto.h"
#include "pqc_session_vectors.h"
#include "manifest_vectors.h"

typedef struct {
    pqc_vt_log_fn log;
    void *ctx;
    int fails;
    int checks;
} vt_t;

static void vt_log(vt_t *t, const char *fmt, const char *a, const char *b)
{
    if (t->log) {
        char line[200];
        snprintf(line, sizeof line, fmt, a, b);
        t->log(t->ctx, line);
    }
}

static void ck(vt_t *t, int ok, const char *what, const char *detail)
{
    t->checks++;
    if (!ok) {
        t->fails++;
        vt_log(t, "FAIL %s %s", what, detail ? detail : "");
    }
}

/* Deterministic device RNG from the vectors: call 1 eph_seed64, call 2 nonce_c. */
typedef struct { int call; } det_rng_t;
static int det_rng(void *c, uint8_t *out, size_t len)
{
    det_rng_t *r = c;
    if (r->call == 0 && len == 64) memcpy(out, psv_eph_seed64, 64);
    else if (r->call == 1 && len == 32) memcpy(out, psv_nonce_c, 32);
    else return -1;
    r->call++;
    return 0;
}

static pqc_session_t s_sess;
static uint8_t s_buf[6200];     /* largest s2c body in the vectors is 6128 */
static uint8_t s_pt[4200];

/* Fresh session at the "hello sent" point of the main transcript. */
static int hello(vt_t *t, pqc_session_t *s)
{
    uint8_t m1[PQC_CH_LEN];
    det_rng_t r = {0};
    pqc_err_t e = pqc_client_hello(s, psv_device_id, PSV_FW_VERSION, det_rng, &r, m1);
    ck(t, e == PQC_OK, "client_hello", pqc_err_step(e));
    return e == PQC_OK && memcmp(m1, psv_msg1, sizeof m1) == 0;
}

static int open_main(vt_t *t, pqc_session_t *s)
{
    uint8_t m3[PQC_FIN_LEN];
    if (!hello(t, s)) return 0;
    pqc_err_t e = pqc_client_server_hello(s, psv_msg2, sizeof psv_msg2, psv_seed64,
                                          psv_server_mldsa_pk, m3);
    if (e != PQC_OK) return 0;
    e = pqc_client_server_finished(s, psv_msg4, sizeof psv_msg4);
    return e == PQC_OK;
}

/* Open every record in body; returns the first error (or OK) and counts records. */
static pqc_err_t open_body(pqc_session_t *s, const uint8_t *body, size_t n, int *count,
                           const psv_record_t **expect, vt_t *t)
{
    size_t pos = 0;
    *count = 0;
    while (pos < n) {
        if (n - pos < PQC_REC_HDR_LEN) return PQC_E_REC_HEADER;
        uint8_t type;
        size_t len;
        pqc_err_t e = pqc_record_peek(s, body + pos, &type, &len);
        if (e != PQC_OK) return e;
        if (n - pos < len + PQC_REC_OVERHEAD) return PQC_E_REC_HEADER;
        size_t ptl = 0;
        e = pqc_record_open(s, body + pos, len + PQC_REC_OVERHEAD, &type, s_pt, sizeof s_pt, &ptl);
        if (e != PQC_OK) return e;
        if (expect && *expect) {
            const psv_record_t *x = *expect;
            ck(t, x->dir == 0x02 && x->rec_type == type && x->plaintext_len == ptl &&
                  (ptl == 0 || memcmp(x->plaintext, s_pt, ptl) == 0),
               "s2c record content", NULL);
            (*expect)++;
        }
        pos += len + PQC_REC_OVERHEAD;
        (*count)++;
    }
    return PQC_OK;
}

int pqc_vt_session(pqc_vt_log_fn log, void *ctx)
{
    vt_t t = { log, ctx, 0, 0 };
    pqc_session_t *s = &s_sess;
    uint8_t ek[PQC_EK_LEN], devid[PQC_DEVICE_ID_LEN], m3[PQC_FIN_LEN];
    pqc_err_t e;

    /* §2 static key and device id */
    e = pqc_derive_static(psv_seed64, ek, devid);
    ck(&t, e == PQC_OK && memcmp(ek, psv_ek_static, sizeof ek) == 0, "ek_static", NULL);
    ck(&t, memcmp(devid, psv_device_id, sizeof devid) == 0, "device_id", NULL);

    /* §3.2 handshake, byte for byte */
    ck(&t, hello(&t, s), "msg1 == vector", NULL);
    e = pqc_client_server_hello(s, psv_msg2, sizeof psv_msg2, psv_seed64, psv_server_mldsa_pk, m3);
    ck(&t, e == PQC_OK, "server_hello", pqc_err_step(e));
    ck(&t, memcmp(m3, psv_msg3, sizeof m3) == 0, "msg3 == vector", NULL);
    ck(&t, memcmp(s->th, psv_th, 32) == 0, "TH", NULL);
    ck(&t, memcmp(s->session_id, psv_session_id, 16) == 0, "session_id", NULL);
    ck(&t, memcmp(s->k_c2s, psv_k_c2s, 32) == 0 && memcmp(s->k_s2c, psv_k_s2c, 32) == 0 &&
              memcmp(s->iv_c2s, psv_iv_c2s, 12) == 0 && memcmp(s->iv_s2c, psv_iv_s2c, 12) == 0 &&
              memcmp(s->k_sf, psv_k_sf, 32) == 0, "split keys", NULL);
#ifdef PQC_SESSION_TEST_HOOKS
    ck(&t, memcmp(s->dbg_ss_s, psv_ss_s, 32) == 0, "ss_s", NULL);
    ck(&t, memcmp(s->dbg_ss_e, psv_ss_e, 32) == 0, "ss_e", NULL);
    ck(&t, memcmp(s->dbg_prk, psv_prk, 32) == 0, "PRK", NULL);
    ck(&t, memcmp(s->dbg_okm, psv_okm, 152) == 0, "OKM", NULL);
    ck(&t, memcmp(s->dbg_k_cf, psv_k_cf, 32) == 0, "k_cf", NULL);
#endif
    e = pqc_client_server_finished(s, psv_msg4, sizeof psv_msg4);
    ck(&t, e == PQC_OK, "server_finished", pqc_err_step(e));

    /* §3.4 records: every c2s body byte for byte, every s2c record decrypted to its plaintext */
    const psv_record_t *rec = psv_records;
    for (int x = 0; x < PSV_EXCHANGE_COUNT; x++) {
        const psv_exchange_t *ex = &psv_exchanges[x];
        size_t pos = 0;
        for (int i = 0; i < ex->n_c2s_records; i++, rec++) {
            size_t out_len = 0;
            e = pqc_record_seal(s, rec->rec_type, rec->plaintext, rec->plaintext_len, s_buf + pos,
                                sizeof s_buf - pos, &out_len);
            ck(&t, e == PQC_OK && rec->dir == 0x01, "c2s seal", pqc_err_step(e));
            pos += out_len;
        }
        ck(&t, pos == ex->c2s_len && memcmp(s_buf, ex->c2s, pos) == 0, "c2s body == vector", NULL);
        int n = 0;
        e = open_body(s, ex->s2c, ex->s2c_len, &n, &rec, &t);
        ck(&t, e == PQC_OK && n == ex->n_s2c_records, "s2c body", pqc_err_step(e));
    }
    ck(&t, rec == psv_records + PSV_RECORD_COUNT, "record count", NULL);
    pqc_session_wipe(s);

    /* negatives */
    for (int i = 0; i < PSV_NEGATIVE_COUNT; i++) {
        const psv_negative_t *n = &psv_negatives[i];
        const char *got = "accepted";
        if (strcmp(n->target, "msg2") == 0) {
            if (!hello(&t, s)) continue;
            e = pqc_client_server_hello(s, n->data, n->len, psv_seed64, psv_server_mldsa_pk, m3);
            got = e == PQC_OK ? "accepted" : pqc_err_step(e);
        } else if (strcmp(n->target, "msg4") == 0) {
            if (!hello(&t, s)) continue;
            e = pqc_client_server_hello(s, psv_msg2, sizeof psv_msg2, psv_seed64, psv_server_mldsa_pk, m3);
            if (e == PQC_OK) {
                e = pqc_client_server_finished(s, n->data, n->len);
                got = e == PQC_OK ? "accepted" : pqc_err_step(e);
            } else {
                got = "setup";
            }
        } else if (strcmp(n->target, "s2c") == 0) {
            int cnt = 0;
            if (!open_main(&t, s)) { got = "setup"; }
            else {
                e = open_body(s, n->data, n->len, &cnt, NULL, &t);
                got = e == PQC_OK ? "accepted" : pqc_err_step(e);
            }
        } else {
            /* "msg3_server": the server-side clone check; nothing for the device to run. */
            pqc_session_wipe(s);
            continue;
        }
        ck(&t, strcmp(got, n->expect_fail_at) == 0, n->name, got);
        pqc_session_wipe(s);
    }

    char line[96];
    snprintf(line, sizeof line, "session vectors: %d checks, %d failures", t.checks, t.fails);
    if (log) log(ctx, line);
    return t.fails;
}

int pqc_vt_manifest(pqc_vt_log_fn log, void *ctx)
{
    vt_t t = { log, ctx, 0, 0 };
    uint8_t h[32];

    /* sanity: the vector key id is SHA-256(pk)[0:8] */
    pqc_sha256_2(mfv_vendor_mldsa_pk, sizeof mfv_vendor_mldsa_pk, NULL, 0, h);
    ck(&t, memcmp(h, mfv_vendor_key_id, 8) == 0, "vendor key id", NULL);

    for (int i = 0; i < MFV_COUNT; i++) {
        const manifest_vector_t *v = &manifest_vectors[i];
        pqc_mf_policy_t pol = {
            .hardware_id = MFV_HARDWARE_ID,
            .vendor_mldsa_pk = mfv_vendor_mldsa_pk,
            .vendor_key_id = mfv_vendor_key_id,
            .vendor_ecdsa_pub65 = mfv_vendor_ecdsa_pub,
            .require_ecdsa = MFV_REQUIRE_ECDSA,
            .current_version = v->current_version,
            .nvs_max_ver = v->nvs_max_ver,
            .partition_size = MFV_OTA_PARTITION_SIZE,
        };
        pqc_mf_info_t info;
        pqc_mf_err_t e = pqc_manifest_verify(v->manifest, v->manifest_len, &pol, &info);
        if (e == PQC_MF_OK && v->image) {
            pqc_sha256_2(v->image, v->image_len, NULL, 0, h);
            e = pqc_manifest_check_digest(&info, v->image_len, h);
        }
        const char *got = e == PQC_MF_OK ? NULL : pqc_mf_step(e);
        int ok = (got == NULL && v->expect_fail_at == NULL) ||
                 (got && v->expect_fail_at && strcmp(got, v->expect_fail_at) == 0);
        ck(&t, ok, v->name, got ? got : "accepted");
    }

    /* The session transcript's MANIFEST record (psv vendor keys) for v10 over psv_ota_image. */
    {
        pqc_mf_policy_t pol = {
            .hardware_id = PSV_HARDWARE_ID, .vendor_mldsa_pk = psv_vendor_mldsa_pk,
            .vendor_key_id = psv_vendor_key_id, .vendor_ecdsa_pub65 = psv_vendor_ecdsa_pub65,
            .require_ecdsa = true, .current_version = PSV_FW_VERSION, .nvs_max_ver = 0,
            .partition_size = 0x180000,
        };
        pqc_mf_info_t info;
        pqc_mf_err_t e = pqc_manifest_verify(psv_ex0_s2c_pt1, sizeof psv_ex0_s2c_pt1, &pol, &info);
        ck(&t, e == PQC_MF_OK && info.version == PSV_OTA_VERSION, "session manifest", pqc_mf_step(e));
        pqc_sha256_2(psv_ota_image, sizeof psv_ota_image, NULL, 0, h);
        e = pqc_manifest_check_digest(&info, sizeof psv_ota_image, h);
        ck(&t, e == PQC_MF_OK, "session image digest", pqc_mf_step(e));
    }

    char line[96];
    snprintf(line, sizeof line, "manifest vectors: %d checks, %d failures", t.checks, t.fails);
    if (log) log(ctx, line);
    return t.fails;
}
