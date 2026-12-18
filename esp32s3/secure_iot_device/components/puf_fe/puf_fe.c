/* puf_fe.c - code-offset fuzzy extractor core. Bit-exact with fe_reference.py. */
#include <stdlib.h>
#include <string.h>
#include "puf_fe.h"
#include "puf_bch.h"
#include "puf_sha256.h"

static const uint8_t MAGIC[4] = {'P', 'U', 'F', 'H'};
static const char INFO_PREFIX[] = "secure-iot/puf/v1|";
static const char KCV_LABEL[] = "secure-iot/puf/kcv/v1";
static const char FP_LABEL[] = "secure-iot/puf/fp/v1";
static const char ATTEST_INFO[] = "secure-iot/puf/attest/v1";

typedef struct {
    uint8_t c[PUF_FE_BLOCKS * PUF_FE_BCH_N];      /* codeword bits / noisy inner bits */
    uint8_t msg[PUF_FE_BCH_K];
    uint8_t R[PUF_FE_RAW_BYTES];                  /* recovered response */
    uint8_t rnd[PUF_FE_MSG_BYTES];
    puf_bch_ws bch;
} ws_t;

void puf_fe_zeroize(void *p, size_t n)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (n--) {
        *v++ = 0;
    }
}

static inline int getbit(const uint8_t *b, int i)
{
    return (b[i >> 3] >> (i & 7)) & 1;
}

static inline void put_le32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}

static inline uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

/* K_dev = HKDF(salt, IKM = R bytes, info = prefix || hwid); KCV = HMAC(K_dev, label)[0:16] */
static void derive(const uint8_t *R, const uint8_t *salt, const char *hwid,
                   uint8_t k_dev[32], uint8_t kcv[PUF_FE_KCV_LEN])
{
    uint8_t prk[32], mac[32], info[sizeof(INFO_PREFIX) - 1 + 64];
    size_t hl = strlen(hwid);
    if (hl > 64) {
        hl = 64;
    }
    memcpy(info, INFO_PREFIX, sizeof(INFO_PREFIX) - 1);
    memcpy(info + sizeof(INFO_PREFIX) - 1, hwid, hl);
    puf_hkdf_extract(salt, PUF_FE_SALT_LEN, R, PUF_FE_RAW_BYTES, prk);
    puf_hkdf_expand32(prk, info, sizeof(INFO_PREFIX) - 1 + hl, k_dev);
    puf_hmac_sha256(k_dev, 32, (const uint8_t *)KCV_LABEL, sizeof(KCV_LABEL) - 1, NULL, 0, mac);
    memcpy(kcv, mac, PUF_FE_KCV_LEN);
    puf_fe_zeroize(prk, sizeof(prk));
    puf_fe_zeroize(mac, sizeof(mac));
}

static int ct_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    uint8_t d = 0;
    for (size_t i = 0; i < n; i++) {
        d |= a[i] ^ b[i];
    }
    return d == 0;
}

int puf_fe_enroll(const uint8_t *raw, const char *hwid, uint32_t window_addr,
                  puf_fe_rng_fn rng, void *rng_ctx,
                  uint8_t body[PUF_FE_BODY_LEN], uint8_t k_dev[PUF_FE_KEY_LEN])
{
    if (!raw || !hwid || !rng || !body || !k_dev) {
        return PUF_FE_ERR_ARG;
    }
    ws_t *ws = calloc(1, sizeof(ws_t));
    if (!ws) {
        return PUF_FE_ERR_NOMEM;
    }
    puf_bch_init();
    int rc = PUF_FE_OK;
    uint8_t salt[PUF_FE_SALT_LEN], kcv[PUF_FE_KCV_LEN];

    if (rng(rng_ctx, ws->rnd, sizeof(ws->rnd)) != 0) {
        rc = PUF_FE_ERR_RNG;
        goto out;
    }
    for (int b = 0; b < PUF_FE_BLOCKS; b++) {
        for (int i = 0; i < PUF_FE_BCH_K; i++) {
            ws->msg[i] = (uint8_t)getbit(ws->rnd, b * PUF_FE_BCH_K + i);
        }
        puf_bch_encode(ws->msg, ws->c + b * PUF_FE_BCH_N);
    }
    if (rng(rng_ctx, salt, sizeof(salt)) != 0) {
        rc = PUF_FE_ERR_RNG;
        goto out;
    }
    memcpy(ws->R, raw, PUF_FE_RAW_BYTES);
    ws->R[PUF_FE_RAW_BYTES - 1] &= PUF_FE_LAST_MASK;
    derive(ws->R, salt, hwid, k_dev, kcv);

    memset(body, 0, PUF_FE_BODY_LEN);
    memcpy(body, MAGIC, 4);
    body[4] = 1;                    /* version */
    body[5] = PUF_FE_REP;
    body[6] = PUF_FE_BCH_M;
    body[7] = PUF_FE_BCH_T;
    body[8] = PUF_FE_BLOCKS;
    put_le32(body + 12, window_addr);
    put_le32(body + 16, PUF_FE_NBITS);
    body[20] = (uint8_t)(PUF_FE_BCH_K & 0xFF);
    body[21] = (uint8_t)(PUF_FE_BCH_K >> 8);
    memcpy(body + 24, salt, PUF_FE_SALT_LEN);
    memcpy(body + 56, kcv, PUF_FE_KCV_LEN);
    uint8_t *W = body + PUF_FE_HDR_LEN;
    for (int i = 0; i < PUF_FE_NBITS; i++) {
        int bit = getbit(ws->R, i) ^ ws->c[i / PUF_FE_REP];
        W[i >> 3] |= (uint8_t)(bit << (i & 7));
    }
out:
    puf_fe_zeroize(ws, sizeof(*ws));
    free(ws);
    puf_fe_zeroize(salt, sizeof(salt));
    puf_fe_zeroize(kcv, sizeof(kcv));
    return rc;
}

static int check_header(const uint8_t *body, size_t len)
{
    if (len < PUF_FE_BODY_LEN || memcmp(body, MAGIC, 4) != 0 || body[4] != 1 ||
        body[5] != PUF_FE_REP || body[6] != PUF_FE_BCH_M || body[7] != PUF_FE_BCH_T ||
        body[8] != PUF_FE_BLOCKS || get_le32(body + 16) != PUF_FE_NBITS ||
        (body[20] | (body[21] << 8)) != PUF_FE_BCH_K) {
        return 0;
    }
    return 1;
}

uint32_t puf_fe_record_window_addr(const uint8_t *body)
{
    return get_le32(body + 12);
}

int puf_fe_reconstruct(const uint8_t *raw, const uint8_t *body, size_t body_len, const char *hwid,
                       uint8_t k_dev[PUF_FE_KEY_LEN], puf_fe_info_t *info)
{
    if (!raw || !body || !hwid || !k_dev) {
        return PUF_FE_ERR_ARG;
    }
    if (!check_header(body, body_len)) {
        return PUF_FE_ERR_RECORD;
    }
    ws_t *ws = calloc(1, sizeof(ws_t));
    if (!ws) {
        return PUF_FE_ERR_NOMEM;
    }
    puf_bch_init();
    int rc = PUF_FE_OK;
    const uint8_t *W = body + PUF_FE_HDR_LEN;
    uint8_t kcv[PUF_FE_KCV_LEN];
    puf_fe_info_t local = {0};

    /* inner: majority over each group of REP bits of (R' xor W) */
    for (int g = 0; g < PUF_FE_BLOCKS * PUF_FE_BCH_N; g++) {
        int s = 0;
        for (int j = 0; j < PUF_FE_REP; j++) {
            int i = g * PUF_FE_REP + j;
            s += getbit(raw, i) ^ getbit(W, i);
        }
        ws->c[g] = (uint8_t)(2 * s > PUF_FE_REP);
    }
    for (int b = 0; b < PUF_FE_BLOCKS; b++) {
        int ne = puf_bch_decode(ws->c + b * PUF_FE_BCH_N, &ws->bch);
        local.block_errors[b] = ne;
        if (ne < 0) {
            rc = PUF_FE_ERR_DECODE;
            goto out;
        }
    }
    /* R = W xor Rep(c) */
    memset(ws->R, 0, sizeof(ws->R));
    for (int i = 0; i < PUF_FE_NBITS; i++) {
        int bit = getbit(W, i) ^ ws->c[i / PUF_FE_REP];
        ws->R[i >> 3] |= (uint8_t)(bit << (i & 7));
    }
    derive(ws->R, body + 24, hwid, k_dev, kcv);
    if (!ct_equal(kcv, body + 56, PUF_FE_KCV_LEN)) {
        puf_fe_zeroize(k_dev, PUF_FE_KEY_LEN);
        rc = PUF_FE_ERR_KCV;
        goto out;
    }
    local.raw_bit_errors = 0;
    for (int i = 0; i < PUF_FE_NBITS; i++) {
        local.raw_bit_errors += getbit(ws->R, i) ^ getbit(raw, i);
    }
out:
    if (info) {
        *info = local;
    }
    puf_fe_zeroize(ws, sizeof(*ws));
    free(ws);
    puf_fe_zeroize(kcv, sizeof(kcv));
    return rc;
}

void puf_fe_fingerprint(const uint8_t k_dev[PUF_FE_KEY_LEN], uint8_t fp[PUF_FE_FP_LEN])
{
    uint8_t mac[32];
    puf_hmac_sha256(k_dev, 32, (const uint8_t *)FP_LABEL, sizeof(FP_LABEL) - 1, NULL, 0, mac);
    memcpy(fp, mac, PUF_FE_FP_LEN);
    puf_fe_zeroize(mac, sizeof(mac));
}

void puf_fe_attest_key(const uint8_t k_dev[PUF_FE_KEY_LEN], uint8_t k_attest[PUF_FE_KEY_LEN])
{
    puf_hkdf_expand32(k_dev, (const uint8_t *)ATTEST_INFO, sizeof(ATTEST_INFO) - 1, k_attest);
}

void puf_fe_kem_seed(const uint8_t k_dev[PUF_FE_KEY_LEN], uint8_t seed[PUF_FE_KEM_SEED_LEN])
{
    static const char info[] = PUF_FE_KEM_SEED_INFO;
    (void)puf_hkdf_expand(k_dev, (const uint8_t *)info, sizeof(info) - 1, seed, PUF_FE_KEM_SEED_LEN);
}
