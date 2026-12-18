/* Host test: cc -O2 -Wall -Wextra -Werror -I../include -I.. host_test.c ../puf_fe.c ../puf_bch.c ../puf_sha256.c */
/* (macOS: same line with clang; see PUF_A1_RUNBOOK.md) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "puf_fe.h"
#include "puf_bch.h"
#include "puf_sha256.h"
#include "test_vectors.h"

static size_t s_pos;
static int stream_rng(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    if (s_pos + len > sizeof(tv_rng_stream)) {
        return -1;
    }
    memcpy(out, tv_rng_stream + s_pos, len);
    s_pos += len;
    return 0;
}

static void unhex(const char *h, uint8_t *out, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(h + 2 * i, "%2x", &v);
        out[i] = (uint8_t)v;
    }
}

static int fails;
#define CHECK(cond, msg) do { if (!(cond)) { printf("FAIL: %s\n", msg); fails++; } else { printf("ok:   %s\n", msg); } } while (0)

int main(void)
{
    uint8_t body[PUF_FE_BODY_LEN], k[32], fp[8], ka[32];
    s_pos = 0;
    int rc = puf_fe_enroll(tv_R, TV_HWID, 0x3FCF4000u, stream_rng, NULL, body, k);
    CHECK(rc == 0, "enroll returns OK");
    CHECK(memcmp(body, tv_record_body, PUF_FE_BODY_LEN) == 0, "enroll record body bit-exact with Python");
    CHECK(memcmp(k, tv_K_dev, 32) == 0, "enroll K_dev matches Python");
    puf_fe_fingerprint(k, fp);
    CHECK(memcmp(fp, tv_fp, 8) == 0, "fingerprint matches Python");
    puf_fe_attest_key(k, ka);
    CHECK(memcmp(ka, tv_K_attest, 32) == 0, "K_attest matches Python");

    /* ---- A1: RFC 5869 HKDF-Expand (any length) and the KEM seed ---- */
    {
        uint8_t prk[32], info[80], exp[82], got[8192];
        unhex("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", prk, 32);
        unhex("f0f1f2f3f4f5f6f7f8f9", info, 10);
        unhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", exp, 42);
        CHECK(puf_hkdf_expand(prk, info, 10, got, 42) == 0 && memcmp(got, exp, 42) == 0,
              "HKDF-Expand RFC 5869 test case 1 (L=42)");
        unhex("06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244", prk, 32);
        for (int i = 0; i < 80; i++) info[i] = (uint8_t)(0xb0 + i);
        unhex("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
              "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87", exp, 82);
        CHECK(puf_hkdf_expand(prk, info, 80, got, 82) == 0 && memcmp(got, exp, 82) == 0,
              "HKDF-Expand RFC 5869 test case 2 (L=82, 3 blocks, 80-byte info)");
        uint8_t k32[32];
        puf_hkdf_expand32(prk, info, 80, k32);
        CHECK(memcmp(k32, exp, 32) == 0, "puf_hkdf_expand32 == first 32 bytes of puf_hkdf_expand");
        CHECK(puf_hkdf_expand(prk, info, 80, got, 8160) == 0, "HKDF-Expand L=8160 (255 blocks) accepted");
        CHECK(puf_hkdf_expand(prk, info, 80, got, 8161) != 0 && puf_hkdf_expand(prk, info, 80, got, 0) != 0,
              "HKDF-Expand L=0 and L=8161 rejected");
    }
    {
        uint8_t seed[PUF_FE_KEM_SEED_LEN], kd42[32], half[32];
        puf_fe_kem_seed(k, seed);
        CHECK(memcmp(seed, tv_kem_seed, 64) == 0, "KEM seed (HKDF-64) matches Python");
        memset(kd42, 0x42, sizeof(kd42));
        puf_fe_kem_seed(kd42, seed);
        CHECK(memcmp(seed, tv_mock42_kem_seed, 64) == 0, "KEM seed for mock K_dev 0x42*32 matches Python (B4)");
        static const char kinfo[] = PUF_FE_KEM_SEED_INFO;
        puf_hkdf_expand32(kd42, (const uint8_t *)kinfo, sizeof(kinfo) - 1, half);
        CHECK(memcmp(seed, half, 32) == 0 && memcmp(seed + 32, half, 32) != 0,
              "KEM seed is one L=64 Expand (T1||T2), not two 32-byte calls");
    }

    for (int i = 0; i < TV_NCASES; i++) {
        puf_fe_info_t info;
        uint8_t k2[32];
        rc = puf_fe_reconstruct(tv_case_Rp[i], tv_record_body, PUF_FE_BODY_LEN, TV_HWID, k2, &info);
        char msg[128];
        int ok = (rc == 0 && memcmp(k2, tv_K_dev, 32) == 0);
        snprintf(msg, sizeof(msg), "case %d: expect %s, got rc=%d blocks=[%d,%d] raw_err=%d", i,
                 tv_case_ok[i] ? "OK" : "FAIL", rc, info.block_errors[0], info.block_errors[1],
                 info.raw_bit_errors);
        CHECK(ok == tv_case_ok[i], msg);
    }
    /* wrong hwid -> KCV */
    uint8_t k3[32];
    rc = puf_fe_reconstruct(tv_R, tv_record_body, PUF_FE_BODY_LEN, "OTHER", k3, NULL);
    CHECK(rc == PUF_FE_ERR_KCV, "wrong hwid rejected by KCV");
    /* corrupted header */
    uint8_t bad[PUF_FE_BODY_LEN];
    memcpy(bad, tv_record_body, sizeof(bad));
    bad[7] = 23;
    rc = puf_fe_reconstruct(tv_R, bad, sizeof(bad), TV_HWID, k3, NULL);
    CHECK(rc == PUF_FE_ERR_RECORD, "bad params rejected");
    /* random BCH stress: t errors always corrected */
    puf_bch_init();
    srand(1);
    int bch_ok = 1;
    puf_bch_ws ws;
    for (int trial = 0; trial < 300 && bch_ok; trial++) {
        uint8_t msg[PUF_FE_BCH_K], cw[PUF_FE_BCH_N], r[PUF_FE_BCH_N];
        for (int i = 0; i < PUF_FE_BCH_K; i++) msg[i] = (uint8_t)(rand() & 1);
        puf_bch_encode(msg, cw);
        memcpy(r, cw, sizeof(r));
        int ne = trial % (PUF_FE_BCH_T + 1), placed = 0;
        while (placed < ne) { int p = rand() % PUF_FE_BCH_N; if (r[p] == cw[p]) { r[p] ^= 1; placed++; } }
        int got = puf_bch_decode(r, &ws);
        if (got != ne || memcmp(r, cw, sizeof(r)) != 0) bch_ok = 0;
    }
    CHECK(bch_ok, "BCH: 300 random patterns with 0..24 errors corrected");
    printf(fails ? "\nHOST TEST FAILED (%d)\n" : "\nHOST TEST PASSED\n", fails);
    return fails ? 1 : 0;
}
