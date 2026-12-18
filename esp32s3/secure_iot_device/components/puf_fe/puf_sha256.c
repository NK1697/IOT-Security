/* puf_sha256.c - small portable SHA-256 / HMAC / HKDF (FIPS 180-4, RFC 2104, RFC 5869). */
#include <string.h>
#include "puf_sha256.h"
#include "puf_fe.h"

static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void block(uint32_t h[8], const uint8_t *p)
{
    uint32_t w[16], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            wi = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
                 ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
        } else {
            uint32_t x = w[(i + 1) & 15], y = w[(i + 14) & 15];
            wi = w[i & 15] + (ROR(x, 7) ^ ROR(x, 18) ^ (x >> 3)) + w[(i + 9) & 15] +
                 (ROR(y, 17) ^ ROR(y, 19) ^ (y >> 10));
        }
        w[i & 15] = wi;
        uint32_t t1 = hh + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + wi;
        uint32_t t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    puf_fe_zeroize(w, sizeof(w));
}

void puf_sha256_init(puf_sha256_ctx *c)
{
    static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                   0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(c->h, iv, sizeof(iv));
    c->buflen = 0;
    c->total = 0;
}

void puf_sha256_update(puf_sha256_ctx *c, const uint8_t *d, size_t n)
{
    c->total += n;
    while (n) {
        size_t take = 64 - c->buflen;
        if (take > n) {
            take = n;
        }
        memcpy(c->buf + c->buflen, d, take);
        c->buflen += (uint32_t)take;
        d += take;
        n -= take;
        if (c->buflen == 64) {
            block(c->h, c->buf);
            c->buflen = 0;
        }
    }
}

void puf_sha256_final(puf_sha256_ctx *c, uint8_t out[32])
{
    uint64_t bits = c->total * 8;
    uint8_t pad = 0x80, z = 0;
    puf_sha256_update(c, &pad, 1);
    while (c->buflen != 56) {
        puf_sha256_update(c, &z, 1);
    }
    uint8_t len[8];
    for (int i = 0; i < 8; i++) {
        len[i] = (uint8_t)(bits >> (56 - 8 * i));
    }
    puf_sha256_update(c, len, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t)(c->h[i] >> 24);
        out[4 * i + 1] = (uint8_t)(c->h[i] >> 16);
        out[4 * i + 2] = (uint8_t)(c->h[i] >> 8);
        out[4 * i + 3] = (uint8_t)c->h[i];
    }
    puf_fe_zeroize(c, sizeof(*c));
}

/* Incremental HMAC-SHA256 (RFC 2104), used by the one-shot helper and by multi-block HKDF-Expand. */
typedef struct {
    puf_sha256_ctx inner;
    uint8_t opad[64];
} hmac_ctx;

static void hmac_init(hmac_ctx *h, const uint8_t *key, size_t klen)
{
    uint8_t k[64] = {0}, ipad[64];
    if (klen > 64) {
        puf_sha256_ctx c;
        puf_sha256_init(&c);
        puf_sha256_update(&c, key, klen);
        puf_sha256_final(&c, k);
    } else if (klen) {
        memcpy(k, key, klen);
    }
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        h->opad[i] = k[i] ^ 0x5c;
    }
    puf_sha256_init(&h->inner);
    puf_sha256_update(&h->inner, ipad, 64);
    puf_fe_zeroize(k, sizeof(k));
    puf_fe_zeroize(ipad, sizeof(ipad));
}

static void hmac_update(hmac_ctx *h, const uint8_t *d, size_t n)
{
    if (n) {
        puf_sha256_update(&h->inner, d, n);
    }
}

static void hmac_final(hmac_ctx *h, uint8_t out[32])
{
    uint8_t inner[32];
    puf_sha256_ctx c;
    puf_sha256_final(&h->inner, inner);
    puf_sha256_init(&c);
    puf_sha256_update(&c, h->opad, 64);
    puf_sha256_update(&c, inner, 32);
    puf_sha256_final(&c, out);
    puf_fe_zeroize(inner, sizeof(inner));
    puf_fe_zeroize(h, sizeof(*h));
}

void puf_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m1, size_t n1,
                     const uint8_t *m2, size_t n2, uint8_t out[32])
{
    hmac_ctx h;
    hmac_init(&h, key, klen);
    hmac_update(&h, m1, n1);
    hmac_update(&h, m2, n2);
    hmac_final(&h, out);
}

void puf_hkdf_extract(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen, uint8_t prk[32])
{
    static const uint8_t zeros[32] = {0};
    if (slen == 0) {
        salt = zeros;
        slen = sizeof(zeros);
    }
    puf_hmac_sha256(salt, slen, ikm, ilen, NULL, 0, prk);
}

/* RFC 5869 HKDF-Expand: T(0) = empty, T(i) = HMAC(PRK, T(i-1) || info || i), OKM = first L bytes.
 * One call with L = 64 gives T(1) || T(2); that is NOT the same as two separate 32-byte calls. */
int puf_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t *okm, size_t olen)
{
    uint8_t t[32];
    size_t done = 0;
    if (!prk || !okm || (!info && ilen) || olen == 0 || olen > PUF_HKDF_MAX_OKM) {
        return -1;
    }
    for (uint8_t i = 1; done < olen; i++) {
        hmac_ctx h;
        hmac_init(&h, prk, 32);
        if (i > 1) {
            hmac_update(&h, t, sizeof(t));
        }
        hmac_update(&h, info, ilen);
        hmac_update(&h, &i, 1);
        hmac_final(&h, t);
        size_t take = olen - done < sizeof(t) ? olen - done : sizeof(t);
        memcpy(okm + done, t, take);
        done += take;
    }
    puf_fe_zeroize(t, sizeof(t));
    return 0;
}

/* Kept for existing callers and vectors: HKDF-Expand with L = 32 (one block). */
void puf_hkdf_expand32(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t okm[32])
{
    (void)puf_hkdf_expand(prk, info, ilen, okm, 32);
}
