/* puf_sha256.h - small portable SHA-256 / HMAC-SHA256 / HKDF-SHA256 (internal to puf_fe). */
#pragma once
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t h[8];
    uint8_t buf[64];
    uint32_t buflen;
    uint64_t total;
} puf_sha256_ctx;

void puf_sha256_init(puf_sha256_ctx *c);
void puf_sha256_update(puf_sha256_ctx *c, const uint8_t *d, size_t n);
void puf_sha256_final(puf_sha256_ctx *c, uint8_t out[32]);
void puf_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m1, size_t n1,
                     const uint8_t *m2, size_t n2, uint8_t out[32]);
void puf_hkdf_extract(const uint8_t *salt, size_t slen, const uint8_t *ikm, size_t ilen, uint8_t prk[32]);
#define PUF_HKDF_MAX_OKM (255u * 32u)   /* 8160 bytes, RFC 5869 limit for SHA-256 */
/* RFC 5869 Expand for any 1 <= olen <= 8160. Returns 0, or -1 on bad arguments (okm untouched). */
int puf_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t *okm, size_t olen);
/* Wrapper: puf_hkdf_expand(prk, info, ilen, okm, 32). */
void puf_hkdf_expand32(const uint8_t prk[32], const uint8_t *info, size_t ilen, uint8_t okm[32]);
