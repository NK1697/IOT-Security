/* puf_device.c - ESP32-S3 app-side PUF capture, NVS helper record, enrollment, reconstruction. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_system.h"
#include "esp_random.h"
#include "esp_mac.h"
#include "bootloader_random.h"
#include "heap_memory_layout.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "puf_fe.h"
#include "puf_device.h"

static const char *TAG = "PUF";

#ifndef PUF_DEVICE_WINDOW_PTR   /* host tests point this at a buffer */
#define PUF_DEVICE_WINDOW_PTR ((volatile uint8_t *)PUF_DEVICE_WINDOW_ADDR)
#endif

/* Keep the heap allocator out of the PUF window (validated by the Phase 4 handoff test).
 * heap_memory_layout.h says this macro is meant for OS/component code; we are a component and the
 * window is a fixed physical address range, so this is the intended kind of use. */
SOC_RESERVE_MEMORY_REGION(PUF_DEVICE_WINDOW_ADDR, PUF_DEVICE_WINDOW_ADDR + PUF_DEVICE_WINDOW_RESERVE,
                          puf_window);

#define NVS_NS   "puf"
#define NVS_KEY  "helper"

static uint8_t *s_raw;                 /* heap copy of the response, freed in puf_device_init */
static esp_reset_reason_t s_reason;
static puf_state_t s_state = PUF_STATE_NOT_RUN;
static uint8_t s_k_attest[PUF_FE_KEY_LEN];
static uint8_t s_kem_seed[PUF_FE_KEM_SEED_LEN];
static bool s_have_key;

_Static_assert(PUF_DEVICE_KEM_SEED_LEN == PUF_FE_KEM_SEED_LEN, "KEM seed length mismatch");

void puf_device_capture(void)
{
    volatile uint8_t *win = PUF_DEVICE_WINDOW_PTR;
    s_reason = esp_reset_reason();
    s_raw = malloc(PUF_FE_RAW_BYTES);
    if (s_raw) {
        for (size_t i = 0; i < PUF_FE_RAW_BYTES; i++) {
            s_raw[i] = win[i];
        }
    }
    /* Zeroize the window right away: raw PUF bits must not linger in RAM. */
    for (size_t i = 0; i < PUF_DEVICE_WINDOW_RESERVE; i++) {
        win[i] = 0;
    }
}

const char *puf_device_state_str(puf_state_t s)
{
    switch (s) {
    case PUF_STATE_READY: return "READY";
    case PUF_STATE_ENROLLED: return "ENROLLED";
    case PUF_STATE_WARM_RESET: return "WARM_RESET (no PUF this boot)";
    case PUF_STATE_NO_RECORD: return "NO_RECORD";
    case PUF_STATE_BAD_RECORD: return "BAD_RECORD";
    case PUF_STATE_FAILED: return "FAILED";
    default: return "NOT_RUN";
    }
}

puf_state_t puf_device_state(void)
{
    return s_state;
}

bool puf_device_get_attest_key(uint8_t out[32])
{
    if (!s_have_key) {
        return false;
    }
    memcpy(out, s_k_attest, PUF_FE_KEY_LEN);
    return true;
}

bool puf_device_get_kem_seed(uint8_t out[PUF_DEVICE_KEM_SEED_LEN])
{
    if (!s_have_key || !out) {
        return false;
    }
    memcpy(out, s_kem_seed, PUF_FE_KEM_SEED_LEN);
    return true;
}

void puf_device_wipe_secrets(void)
{
    puf_fe_zeroize(s_k_attest, sizeof(s_k_attest));
    puf_fe_zeroize(s_kem_seed, sizeof(s_kem_seed));
    s_have_key = false;
}

static int hw_rng(void *ctx, uint8_t *out, size_t len)
{
    (void)ctx;
    esp_fill_random(out, len);
    return 0;
}

static bool sig_is_blank(const uint8_t *sig)
{
    uint8_t acc = 0;
    for (int i = 0; i < PUF_FE_SIG_LEN; i++) {
        acc |= sig[i];
    }
    return acc == 0;
}

static bool read_base_mac(uint8_t mac[6])
{
    esp_err_t e = esp_efuse_mac_get_default(mac);
    if (e != ESP_OK) {
        ESP_LOGE(TAG, "esp_efuse_mac_get_default failed: %s", esp_err_to_name(e));
        return false;
    }
    return true;
}

static void print_mac(void)
{
    /* Public: the base MAC the provisioning signature must bind to (same as `esptool read-mac`). */
    uint8_t mac[6];
    if (read_base_mac(mac)) {
        printf("[PUF_MAC] %02x:%02x:%02x:%02x:%02x:%02x\n", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    }
}

/* v2: ECDSA-P256-SHA256 over "secure-iot/puf-record/v2" || base_MAC(6) || hwid || body(711). */
static bool verify_record_sig(const puf_device_cfg_t *cfg, const uint8_t *rec)
{
    static const char label[] = PUF_DEVICE_RECORD_LABEL;
    const size_t ll = sizeof(label) - 1;
    uint8_t mac[6];
    if (!read_base_mac(mac)) {
        return false;
    }
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_key_id_t key = 0;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_VERIFY_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_status_t st = psa_import_key(&attr, cfg->record_pubkey, cfg->record_pubkey_len, &key);
    psa_reset_key_attributes(&attr);
    if (st != PSA_SUCCESS) {
        ESP_LOGE(TAG, "provisioning key import failed: %d", (int)st);
        return false;
    }
    size_t hl = strlen(cfg->hwid);
    size_t ml = ll + sizeof(mac) + hl + PUF_FE_BODY_LEN;
    uint8_t *msg = malloc(ml);
    if (!msg) {
        psa_destroy_key(key);
        return false;
    }
    memcpy(msg, label, ll);
    memcpy(msg + ll, mac, sizeof(mac));
    memcpy(msg + ll + sizeof(mac), cfg->hwid, hl);
    memcpy(msg + ll + sizeof(mac) + hl, rec, PUF_FE_BODY_LEN);
    st = psa_verify_message(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), msg, ml,
                            rec + PUF_FE_BODY_LEN, PUF_FE_SIG_LEN);
    free(msg);
    psa_destroy_key(key);
    return st == PSA_SUCCESS;
}

static void print_body_hex(const uint8_t *body)
{
    /* Public helper data, printed so the host can sign it (fe_reference.py). Not secret. */
    printf("[PUF_BODY] BEGIN %u\n", (unsigned)PUF_FE_BODY_LEN);
    for (int off = 0; off < PUF_FE_BODY_LEN; off += 48) {
        printf("[PUF_BODY] ");
        for (int i = off; i < off + 48 && i < PUF_FE_BODY_LEN; i++) {
            printf("%02x", body[i]);
        }
        printf("\n");
    }
    printf("[PUF_BODY] END\n");
}

static void finish_key(uint8_t k_dev[PUF_FE_KEY_LEN])
{
    uint8_t fp[PUF_FE_FP_LEN];
    puf_fe_fingerprint(k_dev, fp);
    puf_fe_attest_key(k_dev, s_k_attest);
    puf_fe_kem_seed(k_dev, s_kem_seed);
    s_have_key = true;
    ESP_LOGI(TAG, "key fingerprint %02x%02x%02x%02x%02x%02x%02x%02x (public, for comparing boots)",
             fp[0], fp[1], fp[2], fp[3], fp[4], fp[5], fp[6], fp[7]);
    puf_fe_zeroize(k_dev, PUF_FE_KEY_LEN);
}

esp_err_t puf_device_init(const puf_device_cfg_t *cfg)
{
    esp_err_t ret = ESP_OK;
    uint8_t *rec = NULL;
    nvs_handle_t h = 0;
    bool nvs_open_ok = false;
    uint8_t k_dev[PUF_FE_KEY_LEN];

    puf_device_wipe_secrets();
    if (!cfg || !cfg->hwid || !cfg->record_pubkey) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!s_raw) {
        ESP_LOGE(TAG, "puf_device_capture() was not called first (or malloc failed)");
        s_state = PUF_STATE_FAILED;
        return ESP_ERR_INVALID_STATE;
    }
    bool deep_sleep_wake = (s_reason == ESP_RST_DEEPSLEEP);
    if (deep_sleep_wake && cfg->accept_deep_sleep_wake) {
        /* A1 step 6 experiment. If internal SRAM kept its contents through deep sleep, the window holds
         * the zeros written by puf_device_capture() last boot: raw weight near 0 and decoding fails.
         * A fresh power-up gives weight near 0.5 and the usual 3-5 % error rate. Weight is one public
         * number, printed only on this path. */
        unsigned hw = 0;
        for (int i = 0; i < PUF_FE_RAW_BYTES; i++) {
            uint8_t v = s_raw[i];
            if (i == PUF_FE_RAW_BYTES - 1) {
                v &= PUF_FE_LAST_MASK;
            }
            while (v) {
                hw += v & 1u;
                v >>= 1;
            }
        }
        ESP_LOGW(TAG, "deep-sleep wake: trying the PUF window (raw weight %u of %d bits)", hw, PUF_FE_NBITS);
    } else if (s_reason != ESP_RST_POWERON && s_reason != ESP_RST_EXT) {
        /* SW reset, panic, WDT, brownout, deep sleep: the window was not freshly powered up
         * (or holds zeros we wrote last boot). Do not try to use it. */
        ESP_LOGW(TAG, "reset reason %d is not a power-on: PUF unavailable until next cold boot",
                 (int)s_reason);
        s_state = PUF_STATE_WARM_RESET;
        goto out;
    }

    rec = calloc(1, PUF_FE_RECORD_LEN);
    if (!rec) {
        ret = ESP_ERR_NO_MEM;
        s_state = PUF_STATE_FAILED;
        goto out;
    }
    ret = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (ret != ESP_OK) {
        ESP_LOGE(TAG, "nvs_open failed: %s", esp_err_to_name(ret));
        s_state = PUF_STATE_FAILED;
        goto out;
    }
    nvs_open_ok = true;
    size_t len = PUF_FE_RECORD_LEN;
    ret = nvs_get_blob(h, NVS_KEY, rec, &len);

    if (ret == ESP_ERR_NVS_NOT_FOUND) {
        if (!cfg->auto_enroll) {
            ESP_LOGW(TAG, "no helper record and auto-enroll disabled");
            s_state = PUF_STATE_NO_RECORD;
            ret = ESP_OK;
            goto out;
        }
        ESP_LOGW(TAG, "no helper record: ENROLLING this chip (single-sample, development mode)");
        bootloader_random_enable();
        int rc = puf_fe_enroll(s_raw, cfg->hwid, PUF_DEVICE_WINDOW_ADDR, hw_rng, NULL, rec, k_dev);
        bootloader_random_disable();
        if (rc != PUF_FE_OK) {
            ESP_LOGE(TAG, "enroll failed: %d", rc);
            s_state = PUF_STATE_FAILED;
            ret = ESP_FAIL;
            goto out;
        }
        /* signature left blank (zeros) until the vendor signs the body */
        ret = nvs_set_blob(h, NVS_KEY, rec, PUF_FE_RECORD_LEN);
        if (ret == ESP_OK) {
            ret = nvs_commit(h);
        }
        if (ret != ESP_OK) {
            ESP_LOGE(TAG, "storing helper record failed: %s", esp_err_to_name(ret));
            puf_fe_zeroize(k_dev, sizeof(k_dev));
            s_state = PUF_STATE_FAILED;
            goto out;
        }
        print_mac();
        print_body_hex(rec);
        finish_key(k_dev);
        s_state = PUF_STATE_ENROLLED;
        goto out;
    }
    if (ret != ESP_OK || len != PUF_FE_RECORD_LEN) {
        ESP_LOGE(TAG, "helper record read failed (%s, len %u)", esp_err_to_name(ret), (unsigned)len);
        s_state = PUF_STATE_BAD_RECORD;
        ret = ESP_FAIL;
        goto out;
    }
    if (puf_fe_record_window_addr(rec) != PUF_DEVICE_WINDOW_ADDR) {
        ESP_LOGE(TAG, "helper record is for window 0x%08lx", (unsigned long)puf_fe_record_window_addr(rec));
        s_state = PUF_STATE_BAD_RECORD;
        ret = ESP_FAIL;
        goto out;
    }
    if (sig_is_blank(rec + PUF_FE_BODY_LEN)) {
        if (cfg->require_signed) {
            ESP_LOGE(TAG, "helper record is UNSIGNED and require_signed is set: refusing");
            print_mac();
            s_state = PUF_STATE_BAD_RECORD;
            ret = ESP_FAIL;
            goto out;
        }
        ESP_LOGW(TAG, "helper record is UNSIGNED (development only)");
        print_mac();
        print_body_hex(rec);   /* public; lets the host sign exactly what is stored */
    } else if (!verify_record_sig(cfg, rec)) {
        ESP_LOGE(TAG, "helper record signature INVALID (wrong key, wrong chip/MAC, or tampered): refusing");
        s_state = PUF_STATE_BAD_RECORD;
        ret = ESP_FAIL;
        goto out;
    } else {
        ESP_LOGI(TAG, "helper record signature OK (v2, bound to this chip's MAC)");
    }

    puf_fe_info_t info = {{-1, -1}, 0};
    int rc = puf_fe_reconstruct(s_raw, rec, PUF_FE_BODY_LEN, cfg->hwid, k_dev, &info);
    if (rc != PUF_FE_OK) {
        ESP_LOGE(TAG, "reconstruction failed: %d (block errors %d,%d)", rc,
                 info.block_errors[0], info.block_errors[1]);
        s_state = PUF_STATE_FAILED;
        ret = ESP_FAIL;
        goto out;
    }
    ESP_LOGI(TAG, "key reconstructed: BCH corrected %d,%d of %d per block; %d of %d raw bits",
             info.block_errors[0], info.block_errors[1], PUF_FE_BCH_T, info.raw_bit_errors, PUF_FE_NBITS);
    finish_key(k_dev);
    s_state = PUF_STATE_READY;

out:
    if (nvs_open_ok) {
        nvs_close(h);
    }
    if (rec) {
        free(rec);   /* public data, no need to zeroize */
    }
    puf_fe_zeroize(s_raw, PUF_FE_RAW_BYTES);
    free(s_raw);
    s_raw = NULL;
    ESP_LOGI(TAG, "state: %s", puf_device_state_str(s_state));
    return ret;
}
