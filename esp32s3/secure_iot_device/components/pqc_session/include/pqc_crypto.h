/*
 * pqc_crypto.h - the classical primitives the portable PQC session/manifest code needs.
 *
 * Two implementations, same contract:
 *   pqc_crypto_psa.c            firmware: PSA Crypto (mbedTLS / TF-PSA in ESP-IDF v6.1; AES and SHA
 *                               use the ESP32-S3 accelerators)
 *   test/host_crypto.c          host tests: small software SHA-256 / HMAC / AES-256-GCM + micro-ecc
 * All functions return 0 on success, nonzero on failure (for *_open / *_verify: nonzero = reject).
 */
#ifndef PQC_CRYPTO_H
#define PQC_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* SHA-256(a || b). b may be NULL when bn == 0. */
int pqc_sha256_2(const uint8_t *a, size_t an, const uint8_t *b, size_t bn, uint8_t out[32]);

/* HMAC-SHA256(key, m1 || m2). m2 may be NULL when n2 == 0. */
int pqc_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m1, size_t n1,
                    const uint8_t *m2, size_t n2, uint8_t out[32]);

/* AES-256-GCM, 12-byte nonce, 16-byte tag. ct/pt buffers are len bytes and must not overlap. */
int pqc_aes256gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_len, const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16]);
int pqc_aes256gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_len, const uint8_t *ct, size_t len, const uint8_t tag[16],
                       uint8_t *pt);

/* ECDSA P-256 verify of raw r||s over SHA-256(m1 || m2); pub65 = 0x04 || X || Y. 0 = valid. */
int pqc_ecdsa_p256_verify(const uint8_t pub65[65], const uint8_t *m1, size_t n1,
                          const uint8_t *m2, size_t n2, const uint8_t sig[64]);

/* Cryptographic RNG. */
int pqc_random(uint8_t *out, size_t len);

/* Zeroization that the compiler cannot drop. */
void pqc_zeroize(void *p, size_t len);

/* Constant-time compare: 0 if equal. */
int pqc_ct_compare(const uint8_t *a, const uint8_t *b, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* PQC_CRYPTO_H */
