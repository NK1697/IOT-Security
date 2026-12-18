/*
 * host_crypto.c - pqc_crypto.h for HOST TESTS ONLY: plain software SHA-256, HMAC-SHA256,
 * AES-256-GCM (byte-wise, not constant time) and micro-ecc v1.1 for P-256 verify.
 * The firmware uses pqc_crypto_psa.c instead; the on-device self test runs the same vectors
 * through PSA, so both backends are checked against the same bytes.
 */
#include <stdio.h>
#include <string.h>

#include "pqc_crypto.h"
#include "third_party/micro-ecc/uECC.h"

/* ------------------------------------------------------------------ SHA-256 */
typedef struct { uint32_t h[8]; uint8_t buf[64]; size_t n; uint64_t total; } sha_t;

static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha_block(sha_t *c, const uint8_t *p)
{
    uint32_t w[64], a, b, cc, d, e, f, g, h;
    for (int i = 0; i < 16; i++)
        w[i] = (uint32_t)p[4*i] << 24 | (uint32_t)p[4*i+1] << 16 | (uint32_t)p[4*i+2] << 8 | p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a = c->h[0]; b = c->h[1]; cc = c->h[2]; d = c->h[3]; e = c->h[4]; f = c->h[5]; g = c->h[6]; h = c->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i];
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & cc) ^ (b & cc));
        h = g; g = f; f = e; e = d + t1; d = cc; cc = b; b = a; a = t1 + t2;
    }
    c->h[0] += a; c->h[1] += b; c->h[2] += cc; c->h[3] += d; c->h[4] += e; c->h[5] += f; c->h[6] += g; c->h[7] += h;
}

static void sha_init(sha_t *c)
{
    static const uint32_t iv[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    memcpy(c->h, iv, sizeof iv);
    c->n = 0;
    c->total = 0;
}

static void sha_update(sha_t *c, const uint8_t *d, size_t len)
{
    c->total += len;
    while (len) {
        size_t k = 64 - c->n < len ? 64 - c->n : len;
        memcpy(c->buf + c->n, d, k);
        c->n += k; d += k; len -= k;
        if (c->n == 64) { sha_block(c, c->buf); c->n = 0; }
    }
}

static void sha_final(sha_t *c, uint8_t out[32])
{
    uint64_t bits = c->total * 8;
    uint8_t pad = 0x80, z = 0, l[8];
    sha_update(c, &pad, 1);
    while (c->n != 56) sha_update(c, &z, 1);
    for (int i = 0; i < 8; i++) l[i] = (uint8_t)(bits >> (56 - 8 * i));
    sha_update(c, l, 8);
    for (int i = 0; i < 8; i++) {
        out[4*i] = (uint8_t)(c->h[i] >> 24); out[4*i+1] = (uint8_t)(c->h[i] >> 16);
        out[4*i+2] = (uint8_t)(c->h[i] >> 8); out[4*i+3] = (uint8_t)c->h[i];
    }
}

int pqc_sha256_2(const uint8_t *a, size_t an, const uint8_t *b, size_t bn, uint8_t out[32])
{
    sha_t c;
    sha_init(&c);
    sha_update(&c, a, an);
    if (bn) sha_update(&c, b, bn);
    sha_final(&c, out);
    return 0;
}

int pqc_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m1, size_t n1,
                    const uint8_t *m2, size_t n2, uint8_t out[32])
{
    uint8_t k[64] = {0}, pad[64], inner[32];
    if (klen > 64) pqc_sha256_2(key, klen, NULL, 0, k); else memcpy(k, key, klen);
    sha_t c;
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha_init(&c); sha_update(&c, pad, 64);
    if (n1) sha_update(&c, m1, n1);
    if (n2) sha_update(&c, m2, n2);
    sha_final(&c, inner);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha_init(&c); sha_update(&c, pad, 64); sha_update(&c, inner, 32); sha_final(&c, out);
    return 0;
}

/* ------------------------------------------------------------------ AES-256 */
static uint8_t SBOX[256];

static uint8_t xt(uint8_t x) { return (uint8_t)((x << 1) ^ ((x & 0x80) ? 0x1b : 0)); }

static void sbox_init(void)
{
    if (SBOX[0] == 0x63) return;
    uint8_t p = 1, q = 1;
    do {   /* standard generation: p * 3, q / 3 in GF(2^8) */
        p = p ^ (uint8_t)(p << 1) ^ (uint8_t)((p & 0x80) ? 0x1b : 0);
        q ^= q << 1; q ^= q << 2; q ^= q << 4;
        if (q & 0x80) q ^= 0x09;
        uint8_t x = q ^ (uint8_t)((q << 1) | (q >> 7)) ^ (uint8_t)((q << 2) | (q >> 6)) ^
                    (uint8_t)((q << 3) | (q >> 5)) ^ (uint8_t)((q << 4) | (q >> 4));
        SBOX[p] = x ^ 0x63;
    } while (p != 1);
    SBOX[0] = 0x63;
}

static void aes256_expand(const uint8_t key[32], uint8_t rk[240])
{
    sbox_init();
    memcpy(rk, key, 32);
    uint8_t rcon = 1;
    for (int i = 8; i < 60; i++) {
        uint8_t t[4];
        memcpy(t, rk + 4 * (i - 1), 4);
        if (i % 8 == 0) {
            uint8_t u = t[0];
            t[0] = SBOX[t[1]] ^ rcon; t[1] = SBOX[t[2]]; t[2] = SBOX[t[3]]; t[3] = SBOX[u];
            rcon = xt(rcon);
        } else if (i % 8 == 4) {
            for (int j = 0; j < 4; j++) t[j] = SBOX[t[j]];
        }
        for (int j = 0; j < 4; j++) rk[4 * i + j] = rk[4 * (i - 8) + j] ^ t[j];
    }
}

static void aes256_encrypt(const uint8_t rk[240], const uint8_t in[16], uint8_t out[16])
{
    uint8_t s[16];
    for (int i = 0; i < 16; i++) s[i] = in[i] ^ rk[i];
    for (int r = 1; r <= 14; r++) {
        uint8_t t[16];
        for (int i = 0; i < 16; i++) t[i] = SBOX[s[i]];
        /* ShiftRows (column-major state) */
        for (int c = 0; c < 4; c++)
            for (int row = 0; row < 4; row++) s[4 * c + row] = t[4 * ((c + row) % 4) + row];
        if (r != 14) {
            for (int c = 0; c < 4; c++) {
                uint8_t *a = s + 4 * c, a0 = a[0], a1 = a[1], a2 = a[2], a3 = a[3];
                uint8_t all = a0 ^ a1 ^ a2 ^ a3;
                a[0] ^= all ^ xt(a0 ^ a1); a[1] ^= all ^ xt(a1 ^ a2);
                a[2] ^= all ^ xt(a2 ^ a3); a[3] ^= all ^ xt(a3 ^ a0);
            }
        }
        for (int i = 0; i < 16; i++) s[i] ^= rk[16 * r + i];
    }
    memcpy(out, s, 16);
}

/* ------------------------------------------------------------------ GCM */
static void gf_mul(uint8_t x[16], const uint8_t h[16])
{
    uint8_t z[16] = {0}, v[16];
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        if (x[i / 8] & (0x80 >> (i % 8)))
            for (int j = 0; j < 16; j++) z[j] ^= v[j];
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; j--) v[j] = (uint8_t)((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        if (lsb) v[0] ^= 0xe1;
    }
    memcpy(x, z, 16);
}

static void ghash_blocks(uint8_t y[16], const uint8_t h[16], const uint8_t *d, size_t n)
{
    while (n) {
        size_t k = n < 16 ? n : 16;
        for (size_t i = 0; i < k; i++) y[i] ^= d[i];
        gf_mul(y, h);
        d += k; n -= k;
    }
}

static void gcm(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad, size_t aad_len,
                const uint8_t *in, size_t len, uint8_t *out, uint8_t tag[16], int decrypt)
{
    uint8_t rk[240], h[16] = {0}, j0[16], ctr[16], ks[16], y[16] = {0}, lens[16];
    aes256_expand(key, rk);
    aes256_encrypt(rk, h, h);
    memcpy(j0, nonce, 12); j0[12] = 0; j0[13] = 0; j0[14] = 0; j0[15] = 1;
    memcpy(ctr, j0, 16);
    ghash_blocks(y, h, aad, aad_len);
    if (decrypt) ghash_blocks(y, h, in, len);
    for (size_t off = 0; off < len; off += 16) {
        for (int i = 15; i >= 12; i--) if (++ctr[i]) break;
        aes256_encrypt(rk, ctr, ks);
        size_t k = len - off < 16 ? len - off : 16;
        for (size_t i = 0; i < k; i++) out[off + i] = in[off + i] ^ ks[i];
    }
    if (!decrypt) ghash_blocks(y, h, out, len);
    uint64_t ab = (uint64_t)aad_len * 8, cb = (uint64_t)len * 8;
    for (int i = 0; i < 8; i++) { lens[i] = (uint8_t)(ab >> (56 - 8 * i)); lens[8 + i] = (uint8_t)(cb >> (56 - 8 * i)); }
    ghash_blocks(y, h, lens, 16);
    aes256_encrypt(rk, j0, ks);
    for (int i = 0; i < 16; i++) tag[i] = y[i] ^ ks[i];
    pqc_zeroize(rk, sizeof rk);
}

int pqc_aes256gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_len, const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16])
{
    gcm(key, nonce, aad, aad_len, pt, len, ct, tag, 0);
    return 0;
}

int pqc_aes256gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_len, const uint8_t *ct, size_t len, const uint8_t tag[16],
                       uint8_t *pt)
{
    uint8_t t[16];
    gcm(key, nonce, aad, aad_len, ct, len, pt, t, 1);
    if (pqc_ct_compare(t, tag, 16) != 0) {
        pqc_zeroize(pt, len);
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ ECDSA, RNG, misc */
int pqc_ecdsa_p256_verify(const uint8_t pub65[65], const uint8_t *m1, size_t n1,
                          const uint8_t *m2, size_t n2, const uint8_t sig[64])
{
    uint8_t h[32];
    if (pub65[0] != 0x04) return -1;
    pqc_sha256_2(m1, n1, m2, n2, h);
    return uECC_verify(pub65 + 1, h, sizeof h, sig, uECC_secp256r1()) == 1 ? 0 : -1;
}

int pqc_random(uint8_t *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f) return -1;
    size_t got = fread(out, 1, len, f);
    fclose(f);
    return got == len ? 0 : -1;
}

void pqc_zeroize(void *p, size_t len)
{
    volatile uint8_t *v = (volatile uint8_t *)p;
    while (len--) *v++ = 0;
}

/* mlkem_native host config calls this for its randomized APIs. */
int siot_host_randombytes(uint8_t *ptr, size_t len)
{
    return pqc_random(ptr, len);
}
