/*
 * pqc_manifest.h - Track A4: manifest v2 (PQC_PUF_UPGRADE_PLAN.md §3.5, normative).
 * Portable C (pqc_crypto.h + mldsa_native). Check order, stopping at the first failure:
 *   length -> format -> target -> key_id -> mldsa -> ecdsa -> version -> size,  later: digest.
 * Nothing here touches flash: the caller runs esp_ota_begin() only after PQC_MF_OK.
 */
#ifndef PQC_MANIFEST_H
#define PQC_MANIFEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQC_MF_BODY_LEN        128
#define PQC_MF_LEN_NO_ECDSA    (PQC_MF_BODY_LEN + 2420)        /* 2548 */
#define PQC_MF_LEN             (PQC_MF_LEN_NO_ECDSA + 64)      /* 2612 */
#define PQC_MF_FLAG_HAS_ECDSA  0x00000001u
#define PQC_MF_CTX             "secure-iot/manifest/v2"

typedef enum {
    PQC_MF_OK = 0,
    PQC_MF_E_LENGTH,     /* "length"  */
    PQC_MF_E_FORMAT,     /* "format"  */
    PQC_MF_E_TARGET,     /* "target"  */
    PQC_MF_E_KEY_ID,     /* "key_id"  */
    PQC_MF_E_MLDSA,      /* "mldsa"   */
    PQC_MF_E_ECDSA,      /* "ecdsa"   */
    PQC_MF_E_VERSION,    /* "version" */
    PQC_MF_E_SIZE,       /* "size"    */
    PQC_MF_E_DIGEST,     /* "digest"  */
    PQC_MF_E_ARG,
} pqc_mf_err_t;

const char *pqc_mf_step(pqc_mf_err_t e);

typedef struct {
    const char *hardware_id;           /* HARDWARE_ID, <= 32 chars */
    const uint8_t *vendor_mldsa_pk;    /* 1312 B */
    const uint8_t *vendor_key_id;      /* 8 B = SHA-256(pk)[0:8] */
    const uint8_t *vendor_ecdsa_pub65; /* 65 B, 0x04||X||Y */
    bool require_ecdsa;                /* true for v9/v10 (hybrid period) */
    uint32_t current_version;          /* CURRENT_FIRMWARE_VERSION */
    uint32_t nvs_max_ver;              /* NVS ota/max_ver (0 if absent) */
    uint32_t partition_size;           /* OTA partition size, 0x180000 */
} pqc_mf_policy_t;

typedef struct {
    uint32_t version;
    uint32_t fw_size;
    uint32_t flags;
    uint32_t security_version;
    uint8_t fw_sha256[32];
    char build_id[17];                 /* NUL-terminated copy, for logs */
} pqc_mf_info_t;

/* All checks up to and including size. info is filled only on PQC_MF_OK. */
pqc_mf_err_t pqc_manifest_verify(const uint8_t *mf, size_t len, const pqc_mf_policy_t *policy,
                                 pqc_mf_info_t *info);

/* After the download: size must equal fw_size and SHA-256 must match (constant time). */
pqc_mf_err_t pqc_manifest_check_digest(const pqc_mf_info_t *info, size_t got_size,
                                       const uint8_t got_sha256[32]);

#ifdef __cplusplus
}
#endif

#endif /* PQC_MANIFEST_H */
