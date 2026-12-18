/*
 * puf_device.h - ESP32-S3 glue for the SRAM PUF fuzzy extractor (app side).
 *
 * Usage in app_main():
 *     puf_device_capture();                     // FIRST statement: copy + zeroize the PUF window
 *     ... nvs_flash_init(); psa_crypto_init(); ...
 *     puf_device_init(&cfg);                    // reconstruct (or auto-enroll) K_dev, derive K_attest + KEM seed
 *     ... use puf_device_get_attest_key() / puf_device_get_kem_seed() ...
 *     puf_device_wipe_secrets();                // when the session no longer needs them
 *
 * Helper record signature (v2, PQC_PUF_UPGRADE_PLAN.md section 3.6), raw r||s ECDSA P-256 / SHA-256 over
 *     "secure-iot/puf-record/v2" || base_MAC(6, esp_efuse_mac_get_default) || hwid || body(711)
 * made with the PROVISIONING key (keys/provisioning_p256), not the firmware vendor key. The MAC binds a
 * record to one chip: copying NVS to another ESP32-S3 fails the signature check before the PUF is used.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PUF_DEVICE_WINDOW_ADDR      0x3FCF4000U   /* production window, reserved from the heap */
#define PUF_DEVICE_WINDOW_RESERVE   0x400U        /* 1 KB reserved, first 639 B used */
#define PUF_DEVICE_RECORD_LABEL     "secure-iot/puf-record/v2"
#define PUF_DEVICE_KEM_SEED_LEN     64

typedef enum {
    PUF_STATE_NOT_RUN = 0,
    PUF_STATE_READY,          /* K_attest + KEM seed available (reconstructed this boot) */
    PUF_STATE_ENROLLED,       /* first boot: enrolled, record stored, K_attest + KEM seed available */
    PUF_STATE_WARM_RESET,     /* software/panic/WDT reset: SRAM was not power-cycled, no key */
    PUF_STATE_NO_RECORD,      /* no helper record and auto-enroll disabled */
    PUF_STATE_BAD_RECORD,     /* malformed record, or signature missing/invalid */
    PUF_STATE_FAILED,         /* decode or key-check failure (too noisy, or wrong chip) */
} puf_state_t;

typedef struct {
    const char *hwid;                 /* HARDWARE_ID, bound into K_dev and the signature */
    const uint8_t *record_pubkey;     /* 65-byte uncompressed P-256 PROVISIONING key (provisioning_public_key.h).
                                         Not the firmware vendor key. */
    size_t record_pubkey_len;
    bool require_signed;              /* true in production: unsigned helper records are rejected */
    bool auto_enroll;                 /* development: enroll on first cold boot if no record exists */
    bool accept_deep_sleep_wake;      /* A1 step 6 experiment: also use the window after ESP_RST_DEEPSLEEP.
                                         Keep false unless the experiment showed a fresh power-up sample. */
} puf_device_cfg_t;

void puf_device_capture(void);
esp_err_t puf_device_init(const puf_device_cfg_t *cfg);
puf_state_t puf_device_state(void);
const char *puf_device_state_str(puf_state_t s);
/* Copies K_attest (32 B) if available. Never log it. */
bool puf_device_get_attest_key(uint8_t out[32]);
/* Copies the 64-byte ML-KEM seed d||z if the PUF is READY/ENROLLED. Caller must wipe. Never log. */
bool puf_device_get_kem_seed(uint8_t out[PUF_DEVICE_KEM_SEED_LEN]);
/* Zeroize K_attest and the KEM seed (e.g. after the session). Getters return false afterwards. */
void puf_device_wipe_secrets(void);

#ifdef __cplusplus
}
#endif
