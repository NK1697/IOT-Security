/* pqc_manifest.c - Track A4 portable manifest v2 checks (§3.5). */
#include <string.h>

#include "pqc_manifest.h"
#include "pqc_crypto.h"
#include "mldsa_native.h"

_Static_assert(PQC_MF_LEN_NO_ECDSA == PQC_MF_BODY_LEN + MLDSA44_BYTES, "mf len");

static const char *const s_steps[] = {
    "ok", "length", "format", "target", "key_id", "mldsa", "ecdsa", "version", "size", "digest", "arg",
};

const char *pqc_mf_step(pqc_mf_err_t e)
{
    return ((unsigned)e < sizeof s_steps / sizeof s_steps[0]) ? s_steps[e] : "?";
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    while (n--) acc |= *p++;
    return acc == 0;
}

pqc_mf_err_t pqc_manifest_verify(const uint8_t *mf, size_t len, const pqc_mf_policy_t *p,
                                 pqc_mf_info_t *info)
{
    if (!mf || !p || !p->hardware_id || !p->vendor_mldsa_pk || !p->vendor_key_id ||
        !p->vendor_ecdsa_pub65) {
        return PQC_MF_E_ARG;
    }
    /* length */
    if (len != PQC_MF_LEN && len != PQC_MF_LEN_NO_ECDSA) {
        return PQC_MF_E_LENGTH;
    }
    const uint8_t *b = mf;
    uint32_t flags = be32(b + 104);
    bool has_ecdsa = (flags & PQC_MF_FLAG_HAS_ECDSA) != 0;
    /* format */
    if (memcmp(b, "SIMF", 4) != 0 || b[4] != 0x00 || b[5] != 0x02 || b[6] != 0x00 ||
        b[7] != PQC_MF_BODY_LEN || !all_zero(b + 112, 16) ||
        (flags & ~PQC_MF_FLAG_HAS_ECDSA) != 0 || (p->require_ecdsa && !has_ecdsa) ||
        len != (has_ecdsa ? (size_t)PQC_MF_LEN : (size_t)PQC_MF_LEN_NO_ECDSA) ||
        be32(b + 108) != 0) {
        return PQC_MF_E_FORMAT;
    }
    /* target: exact ASCII, zero padded to 32 */
    size_t hl = strlen(p->hardware_id);
    if (hl > 32 || memcmp(b + 8, p->hardware_id, hl) != 0 || !all_zero(b + 8 + hl, 32 - hl)) {
        return PQC_MF_E_TARGET;
    }
    /* key_id */
    if (memcmp(b + 96, p->vendor_key_id, 8) != 0) {
        return PQC_MF_E_KEY_ID;
    }
    /* ML-DSA-44 over body, ctx "secure-iot/manifest/v2" */
    if (siot_mldsa44_verify(mf + PQC_MF_BODY_LEN, b, PQC_MF_BODY_LEN, (const uint8_t *)PQC_MF_CTX,
                            sizeof(PQC_MF_CTX) - 1, p->vendor_mldsa_pk) != 0) {
        return PQC_MF_E_MLDSA;
    }
    /* ECDSA P-256 over SHA-256(ctx || body) */
    if (has_ecdsa &&
        pqc_ecdsa_p256_verify(p->vendor_ecdsa_pub65, (const uint8_t *)PQC_MF_CTX,
                              sizeof(PQC_MF_CTX) - 1, b, PQC_MF_BODY_LEN,
                              mf + PQC_MF_LEN_NO_ECDSA) != 0) {
        return PQC_MF_E_ECDSA;
    }
    /* version: strictly newer than both the running image and the NVS high-water mark */
    uint32_t version = be32(b + 40);
    uint32_t floor = p->current_version > p->nvs_max_ver ? p->current_version : p->nvs_max_ver;
    if (version <= floor) {
        return PQC_MF_E_VERSION;
    }
    /* size */
    uint32_t fw_size = be32(b + 44);
    if (fw_size == 0 || fw_size > p->partition_size) {
        return PQC_MF_E_SIZE;
    }
    if (info) {
        memset(info, 0, sizeof *info);
        info->version = version;
        info->fw_size = fw_size;
        info->flags = flags;
        info->security_version = be32(b + 108);
        memcpy(info->fw_sha256, b + 48, 32);
        for (int i = 0; i < 16; i++) {
            uint8_t c = b[80 + i];
            info->build_id[i] = (c >= 0x20 && c < 0x7f) ? (char)c : (c ? '?' : 0);
        }
        info->build_id[16] = 0;
    }
    return PQC_MF_OK;
}

pqc_mf_err_t pqc_manifest_check_digest(const pqc_mf_info_t *info, size_t got_size,
                                       const uint8_t got_sha256[32])
{
    if (!info || !got_sha256) {
        return PQC_MF_E_ARG;
    }
    int bad = pqc_ct_compare(info->fw_sha256, got_sha256, 32);
    if (got_size != info->fw_size || bad) {
        return PQC_MF_E_DIGEST;
    }
    return PQC_MF_OK;
}
