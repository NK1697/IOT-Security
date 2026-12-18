/* pqc_crypto_psa.c - pqc_crypto.h on PSA Crypto (ESP-IDF v6.1). psa_crypto_init() must have run
 * (app_main already calls it). Volatile keys are imported per call and destroyed right after. */
#include <string.h>

#include "psa/crypto.h"
#include "mbedtls/platform_util.h"
#include "esp_random.h"

#include "pqc_crypto.h"

int pqc_sha256_2(const uint8_t *a, size_t an, const uint8_t *b, size_t bn, uint8_t out[32])
{
    psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
    size_t olen = 0;
    if (psa_hash_setup(&op, PSA_ALG_SHA_256) != PSA_SUCCESS) return -1;
    if (psa_hash_update(&op, a, an) != PSA_SUCCESS ||
        (bn && psa_hash_update(&op, b, bn) != PSA_SUCCESS) ||
        psa_hash_finish(&op, out, 32, &olen) != PSA_SUCCESS || olen != 32) {
        psa_hash_abort(&op);
        return -1;
    }
    return 0;
}

static int import_key(psa_key_type_t type, size_t bits, psa_key_usage_t usage, psa_algorithm_t alg,
                      const uint8_t *key, size_t klen, psa_key_id_t *id)
{
    psa_key_attributes_t at = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&at, type);
    psa_set_key_bits(&at, bits);
    psa_set_key_usage_flags(&at, usage);
    psa_set_key_algorithm(&at, alg);
    psa_status_t st = psa_import_key(&at, key, klen, id);
    psa_reset_key_attributes(&at);
    return st == PSA_SUCCESS ? 0 : -1;
}

int pqc_hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *m1, size_t n1,
                    const uint8_t *m2, size_t n2, uint8_t out[32])
{
    psa_key_id_t id = 0;
    psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
    size_t olen = 0;
    const psa_algorithm_t alg = PSA_ALG_HMAC(PSA_ALG_SHA_256);
    if (import_key(PSA_KEY_TYPE_HMAC, PSA_BYTES_TO_BITS(klen), PSA_KEY_USAGE_SIGN_MESSAGE, alg, key,
                   klen, &id) != 0) {
        return -1;
    }
    int rc = 0;
    if (psa_mac_sign_setup(&op, id, alg) != PSA_SUCCESS ||
        (n1 && psa_mac_update(&op, m1, n1) != PSA_SUCCESS) ||
        (n2 && psa_mac_update(&op, m2, n2) != PSA_SUCCESS) ||
        psa_mac_sign_finish(&op, out, 32, &olen) != PSA_SUCCESS || olen != 32) {
        psa_mac_abort(&op);
        rc = -1;
    }
    psa_destroy_key(id);
    return rc;
}

#define GCM_ALG PSA_ALG_GCM   /* 16-byte tag */

int pqc_aes256gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_len, const uint8_t *pt, size_t len, uint8_t *ct, uint8_t tag[16])
{
    psa_key_id_t id = 0;
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    size_t olen = 0, tlen = 0, flen = 0;
    if (import_key(PSA_KEY_TYPE_AES, 256, PSA_KEY_USAGE_ENCRYPT, GCM_ALG, key, 32, &id) != 0) return -1;
    int rc = 0;
    if (psa_aead_encrypt_setup(&op, id, GCM_ALG) != PSA_SUCCESS ||
        psa_aead_set_lengths(&op, aad_len, len) != PSA_SUCCESS ||
        psa_aead_set_nonce(&op, nonce, 12) != PSA_SUCCESS ||
        psa_aead_update_ad(&op, aad, aad_len) != PSA_SUCCESS ||
        (len && psa_aead_update(&op, pt, len, ct, len, &olen) != PSA_SUCCESS) ||
        psa_aead_finish(&op, ct + olen, len - olen, &flen, tag, 16, &tlen) != PSA_SUCCESS ||
        olen + flen != len || tlen != 16) {
        psa_aead_abort(&op);
        rc = -1;
    }
    psa_destroy_key(id);
    return rc;
}

int pqc_aes256gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                       size_t aad_len, const uint8_t *ct, size_t len, const uint8_t tag[16],
                       uint8_t *pt)
{
    psa_key_id_t id = 0;
    psa_aead_operation_t op = PSA_AEAD_OPERATION_INIT;
    size_t olen = 0, flen = 0;
    if (import_key(PSA_KEY_TYPE_AES, 256, PSA_KEY_USAGE_DECRYPT, GCM_ALG, key, 32, &id) != 0) return -1;
    int rc = 0;
    if (psa_aead_decrypt_setup(&op, id, GCM_ALG) != PSA_SUCCESS ||
        psa_aead_set_lengths(&op, aad_len, len) != PSA_SUCCESS ||
        psa_aead_set_nonce(&op, nonce, 12) != PSA_SUCCESS ||
        psa_aead_update_ad(&op, aad, aad_len) != PSA_SUCCESS ||
        (len && psa_aead_update(&op, ct, len, pt, len, &olen) != PSA_SUCCESS) ||
        psa_aead_verify(&op, pt + olen, len - olen, &flen, tag, 16) != PSA_SUCCESS ||
        olen + flen != len) {
        psa_aead_abort(&op);
        if (len) mbedtls_platform_zeroize(pt, len);
        rc = -1;
    }
    psa_destroy_key(id);
    return rc;
}

int pqc_ecdsa_p256_verify(const uint8_t pub65[65], const uint8_t *m1, size_t n1,
                          const uint8_t *m2, size_t n2, const uint8_t sig[64])
{
    uint8_t h[32];
    psa_key_id_t id = 0;
    const psa_algorithm_t alg = PSA_ALG_ECDSA(PSA_ALG_SHA_256);
    if (pqc_sha256_2(m1, n1, m2, n2, h) != 0) return -1;
    if (import_key(PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1), 256, PSA_KEY_USAGE_VERIFY_HASH,
                   alg, pub65, 65, &id) != 0) {
        return -1;
    }
    psa_status_t st = psa_verify_hash(id, alg, h, sizeof h, sig, 64);
    psa_destroy_key(id);
    return st == PSA_SUCCESS ? 0 : -1;
}

int pqc_random(uint8_t *out, size_t len)
{
    esp_fill_random(out, len);
    return 0;
}

void pqc_zeroize(void *p, size_t len)
{
    mbedtls_platform_zeroize(p, len);
}
