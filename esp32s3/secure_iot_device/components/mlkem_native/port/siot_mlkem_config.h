/*
 * secure-iot: mlkem-native configuration (Track A2, PQC_PUF_UPGRADE_PLAN.md §1.2 A2).
 *
 * Selected with -DMLK_CONFIG_FILE="siot_mlkem_config.h" (CMakeLists.txt, PUBLIC so every
 * includer of mlkem_native.h sees the same parameter set and namespace).
 * The vendored tree under mlkem/ is unmodified upstream v2.1.0 (see VENDOR.md); everything
 * project-specific is in this file. It sets our options, then includes the upstream
 * default config, whose remaining options are guarded with #ifndef / left commented out.
 *
 * Public API after namespacing:  siot_mlkem512_keypair_derand / _keypair / _enc_derand /
 *                                _enc / _dec / _check_pk / _check_sk
 */
#ifndef SIOT_MLKEM_CONFIG_H
#define SIOT_MLKEM_CONFIG_H

/* ML-KEM-512 only (FIPS 203). Code uses the MLKEM512_* size macros, never literals (P15). */
#define MLK_CONFIG_PARAMETER_SET 512

/* Symbol prefix -> siot_mlkem512_*: cannot collide with liboqs/esp-pqc/mbedTLS symbols. */
#define MLK_CONFIG_NAMESPACE_PREFIX siot_mlkem512

/* Single compilation unit (mlkem/mlkem_native.c): internal functions become static. */
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static

/* Portable C backend only: MLK_CONFIG_USE_NATIVE_BACKEND_ARITH / _FIPS202 stay undefined
 * (there is no Xtensa backend upstream; the aarch64/x86_64 dirs are not vendored). */

#if !defined(__ASSEMBLER__)
#include <stddef.h>
#include <stdint.h>
/* Note: no "src/sys.h" include here: both libraries have a src/sys.h and the include
 * paths of the two components are public, so a bare "src/sys.h" can pick the wrong one. */

/* Zeroization -> mbedtls_platform_zeroize() (P11). On the host test build a volatile
 * memset is used instead; see components/mlkem_native/test/. */
#define MLK_CONFIG_CUSTOM_ZEROIZE
#if defined(ESP_PLATFORM)
#include "mbedtls/platform_util.h"
static inline void mlk_zeroize(void *ptr, size_t len)
{
    mbedtls_platform_zeroize(ptr, len);
}
#else
static inline void mlk_zeroize(void *ptr, size_t len)
{
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0;
    }
}
#endif

/* randombytes -> esp_fill_random(). Only the randomized APIs (ephemeral keypair, enc)
 * use it; the static key is keypair_derand(seed64) and never touches the RNG.
 * esp_fill_random() draws from the hardware RNG; it is a true RNG while Wi-Fi/BT is on
 * or the SAR ADC entropy source is enabled, which ESP-IDF does during startup. */
#define MLK_CONFIG_CUSTOM_RANDOMBYTES
#if defined(ESP_PLATFORM)
#include "esp_random.h"
static inline int mlk_randombytes(uint8_t *ptr, size_t len)
{
    esp_fill_random(ptr, len);
    return 0;
}
#else
int siot_host_randombytes(uint8_t *ptr, size_t len); /* host tests only */
static inline int mlk_randombytes(uint8_t *ptr, size_t len)
{
    return siot_host_randombytes(ptr, len);
}
#endif
#endif /* !__ASSEMBLER__ */

/* Upstream defaults for everything else. */
#include "mlkem_native_config.h"

#endif /* SIOT_MLKEM_CONFIG_H */
