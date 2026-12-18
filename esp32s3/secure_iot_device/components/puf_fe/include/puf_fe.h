/*
 * puf_fe.h - SRAM PUF fuzzy extractor (code-offset, repetition-5 + 2 x BCH(511,304,t=24), HKDF-SHA256).
 * Portable C core: no ESP-IDF dependencies. Bit-exact with puf_tools/fe_reference.py.
 *
 * Bit order: bit i of a byte string is (b[i/8] >> (i%8)) & 1. On ESP32-S3 (little-endian) this equals
 * "SRAM words expanded LSB-first", so the raw response is simply the first PUF_FE_RAW_BYTES bytes of the
 * PUF window with the last byte masked to PUF_FE_LAST_MASK.
 */
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PUF_FE_REP              5
#define PUF_FE_BCH_M            9
#define PUF_FE_BCH_N            511
#define PUF_FE_BCH_T            24
#define PUF_FE_BCH_K            304
#define PUF_FE_BCH_NK           (PUF_FE_BCH_N - PUF_FE_BCH_K)          /* 207 */
#define PUF_FE_BLOCKS           2
#define PUF_FE_NBITS            (PUF_FE_REP * PUF_FE_BCH_N * PUF_FE_BLOCKS) /* 5110 */
#define PUF_FE_RAW_BYTES        ((PUF_FE_NBITS + 7) / 8)              /* 639 */
#define PUF_FE_LAST_MASK        ((uint8_t)((1u << (PUF_FE_NBITS % 8)) - 1u)) /* 0x3F */
#define PUF_FE_MSG_BYTES        ((PUF_FE_BCH_K * PUF_FE_BLOCKS + 7) / 8) /* 76 random bytes */
#define PUF_FE_SALT_LEN         32
#define PUF_FE_KCV_LEN          16
#define PUF_FE_HDR_LEN          72
#define PUF_FE_BODY_LEN         (PUF_FE_HDR_LEN + PUF_FE_RAW_BYTES)    /* 711 */
#define PUF_FE_SIG_LEN          64
#define PUF_FE_RECORD_LEN       (PUF_FE_BODY_LEN + PUF_FE_SIG_LEN)     /* 775 */
#define PUF_FE_KEY_LEN          32
#define PUF_FE_FP_LEN           8
#define PUF_FE_KEM_SEED_LEN     64                                    /* ML-KEM-512 d || z */
#define PUF_FE_KEM_SEED_INFO    "secure-iot/pqc/mlkem512/static/v1"

typedef enum {
    PUF_FE_OK = 0,
    PUF_FE_ERR_ARG = -1,
    PUF_FE_ERR_NOMEM = -2,
    PUF_FE_ERR_RNG = -3,
    PUF_FE_ERR_RECORD = -4,       /* bad magic/version/params */
    PUF_FE_ERR_DECODE = -5,       /* BCH decoding failure (too many errors) */
    PUF_FE_ERR_KCV = -6,          /* key check failed (miscorrection, wrong chip or wrong hwid) */
} puf_fe_err_t;

typedef struct {
    int block_errors[PUF_FE_BLOCKS];  /* corrected inner errors per BCH block, -1 = failure */
    int raw_bit_errors;               /* raw response bits corrected (valid on success) */
} puf_fe_info_t;

/* Returns 0 on success; fills len bytes. Device: esp_fill_random with an entropy source enabled. */
typedef int (*puf_fe_rng_fn)(void *ctx, uint8_t *out, size_t len);

/* Enrollment: raw = PUF_FE_RAW_BYTES of response. Writes record body (PUF_FE_BODY_LEN) and K_dev. */
int puf_fe_enroll(const uint8_t *raw, const char *hwid, uint32_t window_addr,
                  puf_fe_rng_fn rng, void *rng_ctx,
                  uint8_t body_out[PUF_FE_BODY_LEN], uint8_t k_dev_out[PUF_FE_KEY_LEN]);

/* Reconstruction from a noisy response and a record (body, signature not checked here). */
int puf_fe_reconstruct(const uint8_t *raw, const uint8_t *body, size_t body_len, const char *hwid,
                       uint8_t k_dev_out[PUF_FE_KEY_LEN], puf_fe_info_t *info);

/* Public 8-byte fingerprint of K_dev for logs/tests; K_attest = HKDF-Expand(K_dev, attest info). */
void puf_fe_fingerprint(const uint8_t k_dev[PUF_FE_KEY_LEN], uint8_t fp[PUF_FE_FP_LEN]);
void puf_fe_attest_key(const uint8_t k_dev[PUF_FE_KEY_LEN], uint8_t k_attest[PUF_FE_KEY_LEN]);

/* Static ML-KEM-512 seed: seed64 = HKDF-Expand(PRK = K_dev, "secure-iot/pqc/mlkem512/static/v1", 64),
 * one RFC 5869 Expand call (T(1) || T(2)). d = seed64[0:32], z = seed64[32:64]. Secret: never log. */
void puf_fe_kem_seed(const uint8_t k_dev[PUF_FE_KEY_LEN], uint8_t seed[PUF_FE_KEM_SEED_LEN]);

/* Parse helpers. */
uint32_t puf_fe_record_window_addr(const uint8_t *body);

/* Zeroize that the compiler will not optimize away. */
void puf_fe_zeroize(void *p, size_t n);

#ifdef __cplusplus
}
#endif
