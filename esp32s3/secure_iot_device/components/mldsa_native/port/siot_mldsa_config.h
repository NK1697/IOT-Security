/*
 * secure-iot: mldsa-native configuration (Track A2, PQC_PUF_UPGRADE_PLAN.md §1.2 A2).
 *
 * Selected with -DMLD_CONFIG_FILE="siot_mldsa_config.h" (CMakeLists.txt, PUBLIC).
 * The vendored tree under mldsa/ is unmodified upstream v2.1.0 (see VENDOR.md).
 *
 * The device only VERIFIES ML-DSA-44 (manifest v2 §3.5, ServerHello §3.2, optional A4b
 * record signature). It never generates ML-DSA keys or signs, so those APIs are compiled
 * out: smaller code, and no RNG dependency in this library.
 *
 * Public API after namespacing:  siot_mldsa44_verify / _verify_internal / _verify_extmu /
 *                                _verify_pre_hash_*  (we use only siot_mldsa44_verify:
 *                                pure ML-DSA with ctx, P3)
 */
#ifndef SIOT_MLDSA_CONFIG_H
#define SIOT_MLDSA_CONFIG_H

#define MLD_CONFIG_PARAMETER_SET 44
#define MLD_CONFIG_NAMESPACE_PREFIX siot_mldsa44
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static

/* Trade speed for RAM: verify needs MLD_TOTAL_ALLOC_44_VERIFY = 9120 B instead of 24448 B. */
#define MLD_CONFIG_REDUCE_RAM

/* Verify-only build. */
#define MLD_CONFIG_NO_KEYPAIR_API
#define MLD_CONFIG_NO_SIGN_API
#define MLD_CONFIG_NO_RANDOMIZED_API

/* Portable C backend only (no native arith/FIPS202 backends). */

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
/* Note: no "src/sys.h" include here: both libraries have a src/sys.h and the include
 * paths of the two components are public, so a bare "src/sys.h" can pick the wrong one. */

/* Zeroization -> mbedtls_platform_zeroize() (P11). */
#define MLD_CONFIG_CUSTOM_ZEROIZE
#if defined(ESP_PLATFORM)
#include "mbedtls/platform_util.h"
static inline void mld_zeroize(void *ptr, size_t len)
{
    mbedtls_platform_zeroize(ptr, len);
}
#else
static inline void mld_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}
#endif
#endif /* !__ASSEMBLER__ */

#include "mldsa_native_config.h"

#endif /* SIOT_MLDSA_CONFIG_H */
