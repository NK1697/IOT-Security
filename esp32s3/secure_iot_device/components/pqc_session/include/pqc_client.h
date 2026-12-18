/*
 * pqc_client.h - ESP-IDF glue for Tracks A3 (handshake client) and A4 (manifest v2 OTA).
 * Everything runs in ONE dedicated static-stack task (PQC_TASK_STACK_BYTES: 24 KB = measured
 * peak 17.9 KB with the PSA backend + 4 KB, per plan §1.2 A2 item 2),
 * which is created per call, waited for, deleted, and its stack wiped (P6, P11).
 *
 * Needs: psa_crypto_init() done, Wi-Fi up, puf_device_init() done (KEM seed from the PUF).
 */
#ifndef PQC_CLIENT_H
#define PQC_CLIENT_H

#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef PQC_TASK_STACK_BYTES
#define PQC_TASK_STACK_BYTES (24 * 1024)   /* A3 QEMU: vectors job peak 17,940 B + 4 KB rule */
#endif

typedef struct {
    const char *server_url;            /* e.g. "http://192.0.2.10:8001" (no trailing slash) */
    const char *hardware_id;           /* HARDWARE_ID */
    uint32_t current_version;          /* CURRENT_FIRMWARE_VERSION */
    const uint8_t *server_mldsa_pk;    /* 1312 B, server_mldsa_pk.h (ServerHello signer) */
    const uint8_t *vendor_mldsa_pk;    /* 1312 B, vendor_mldsa_pk.h (manifest signer) */
    const uint8_t *vendor_key_id;      /* 8 B */
    const uint8_t *vendor_ecdsa_pub65; /* 65 B, vendor_public_key.h (hybrid ECDSA) */
    bool require_ecdsa;                /* true during the hybrid period (v9/v10) */
    bool install;                      /* false: verify the manifest and stop (dry run) */
    bool i1_clone_sim;                 /* Gate I1 TEST ONLY: claim this device_id but decapsulate
                                        * with a perturbed static seed (a clone with the wrong K_dev).
                                        * Expected: server Alert 3 at hs/finish. Never in a release. */
} pqc_client_cfg_t;

typedef enum {
    PQC_OTA_NO_UPDATE = 0,     /* session OK, server says no update (or report only) */
    PQC_OTA_INSTALLED,         /* new image written + selected: caller must restart (deep sleep 1 s) */
    PQC_OTA_DRY_RUN_OK,        /* install=false and the manifest passed every check */
    PQC_OTA_NO_KEY,            /* PUF not READY on this boot (e.g. warm reset): no PQC possible */
    PQC_OTA_NET,               /* HTTP/transport failure, server unreachable */
    PQC_OTA_ALERT,             /* server sent an Alert (unknown device, rate limit, ...) */
    PQC_OTA_HANDSHAKE_FAIL,    /* server_sig / server_finished / records: an AUTH failure */
    PQC_OTA_MANIFEST_REJECTED, /* manifest refused before any flash write */
    PQC_OTA_INSTALL_FAIL,      /* download / digest / esp_ota_* failed; boot partition unchanged */
    PQC_OTA_INTERNAL,
} pqc_ota_result_t;

const char *pqc_ota_result_str(pqc_ota_result_t r);

/* True for results where the PQC path was simply unavailable (no key, no server, unknown device),
 * as opposed to an authentication failure. Only these may fall back to the classical OTA path. */
bool pqc_ota_result_is_unavailable(pqc_ota_result_t r);

/* One full session: handshake, pending report, check, (manifest verify, download, install). */
pqc_ota_result_t pqc_client_run(const pqc_client_cfg_t *cfg);

/* Logs "[PQC] device_id=..." and, with full=true, the [PQC_EK] provisioning block that
 * register_device.py --log parses. Runs keygen in the PQC task. Returns ESP_ERR_INVALID_STATE if
 * the PUF has no key this boot. */
esp_err_t pqc_client_print_identity(bool full);

/* Call once the running image is confirmed (after esp_ota_mark_app_valid_cancel_rollback()):
 * NVS ota/max_ver = max(ota/max_ver, running_version). */
void pqc_client_note_confirmed(uint32_t running_version);

/* Runs the A3/A4 interop vectors on the device (PSA backend) inside the PQC task and logs
 * [PQC_A3] lines incl. stack use. Returns the number of failures. */
int pqc_client_vectors_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* PQC_CLIENT_H */
