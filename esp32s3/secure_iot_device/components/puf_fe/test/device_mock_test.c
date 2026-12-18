/* Host test of puf_device.c flows with mocked ESP-IDF APIs (stub headers in test/espstub/).
 * Build (gcc or macOS clang):
 *   cc -O2 -Wall -Wextra -Werror -Iespstub -I../include -I.. -DPUF_DEVICE_WINDOW_PTR=g_window \
 *      device_mock_test.c ../puf_fe.c ../puf_bch.c ../puf_sha256.c -o device_mock_test
 *
 * Mocked signature scheme (stands in for ECDSA, which the Python tool tests for real):
 *   sig = SHA-256(msg) || SHA-256(msg), accepted only if the imported key is the provisioning key.
 * Because the mock hashes the exact message puf_device.c builds, it proves the v2 layout
 * "secure-iot/puf-record/v2" || MAC || hwid || body, and the hash is compared with fe_reference.py. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_system.h"
#include "esp_mac.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "puf_device.h"
#include "puf_sha256.h"
#pragma GCC diagnostic push   /* this test uses only a few of the shared vectors (GCC and Clang) */
#pragma GCC diagnostic ignored "-Wunused-const-variable"
#include "test_vectors.h"
#pragma GCC diagnostic pop

uint8_t g_window[0x400];
static esp_reset_reason_t g_reason = ESP_RST_POWERON;
static uint8_t g_nvs[1024]; static size_t g_nvs_len; static int g_nvs_has;
static unsigned g_seed = 1;
static uint8_t g_mac[6];
static uint8_t g_prov_pub[65], g_imported[65];
static uint8_t g_last_msg_hash[32];
static int g_verify_calls;

esp_reset_reason_t esp_reset_reason(void) { return g_reason; }
esp_err_t esp_efuse_mac_get_default(uint8_t *mac) { memcpy(mac, g_mac, 6); return ESP_OK; }
void esp_fill_random(void *b, size_t n) { for (size_t i = 0; i < n; i++) ((uint8_t *)b)[i] = (uint8_t)rand_r(&g_seed); }
void bootloader_random_enable(void) {}
void bootloader_random_disable(void) {}
const char *esp_err_to_name(esp_err_t e) { (void)e; return "err"; }
esp_err_t nvs_open(const char *n, nvs_open_mode_t m, nvs_handle_t *h) { (void)n; (void)m; *h = 1; return ESP_OK; }
esp_err_t nvs_get_blob(nvs_handle_t h, const char *k, void *o, size_t *l) { (void)h; (void)k; if (!g_nvs_has) return ESP_ERR_NVS_NOT_FOUND; if (*l < g_nvs_len) return ESP_FAIL; memcpy(o, g_nvs, g_nvs_len); *l = g_nvs_len; return ESP_OK; }
esp_err_t nvs_set_blob(nvs_handle_t h, const char *k, const void *v, size_t l) { (void)h; (void)k; memcpy(g_nvs, v, l); g_nvs_len = l; g_nvs_has = 1; return ESP_OK; }
esp_err_t nvs_commit(nvs_handle_t h) { (void)h; return ESP_OK; }
void nvs_close(nvs_handle_t h) { (void)h; }
psa_key_attributes_t psa_key_attributes_init(void) { psa_key_attributes_t a = {0}; return a; }
void psa_set_key_type(psa_key_attributes_t *a, int t) { (void)a; (void)t; }
void psa_set_key_bits(psa_key_attributes_t *a, size_t b) { (void)a; (void)b; }
void psa_set_key_usage_flags(psa_key_attributes_t *a, uint32_t u) { (void)a; (void)u; }
void psa_set_key_algorithm(psa_key_attributes_t *a, uint32_t u) { (void)a; (void)u; }
psa_status_t psa_import_key(const psa_key_attributes_t *a, const uint8_t *d, size_t l, psa_key_id_t *k)
{
    (void)a;
    if (l != 65 || d[0] != 0x04) return -135;   /* PSA_ERROR_INVALID_ARGUMENT */
    memcpy(g_imported, d, 65); *k = 1; return 0;
}
void psa_reset_key_attributes(psa_key_attributes_t *a) { (void)a; }
static void sha(const uint8_t *m, size_t n, uint8_t out[32]) { puf_sha256_ctx c; puf_sha256_init(&c); puf_sha256_update(&c, m, n); puf_sha256_final(&c, out); }
psa_status_t psa_verify_message(psa_key_id_t k, uint32_t al, const uint8_t *m, size_t ml, const uint8_t *s, size_t sl)
{
    (void)k; (void)al;
    g_verify_calls++;
    sha(m, ml, g_last_msg_hash);
    if (sl != 64 || memcmp(g_imported, g_prov_pub, 65) != 0) return -149;   /* PSA_ERROR_INVALID_SIGNATURE */
    return (memcmp(s, g_last_msg_hash, 32) == 0 && memcmp(s + 32, g_last_msg_hash, 32) == 0) ? 0 : -149;
}
psa_status_t psa_destroy_key(psa_key_id_t k) { (void)k; return 0; }

/* host-side "provisioning tool": mock-sign the stored record body for a given MAC */
static void mock_sign(const uint8_t mac[6], const char *hwid)
{
    static const char label[] = "secure-iot/puf-record/v2";
    uint8_t msg[24 + 6 + 64 + 711], h[32];
    size_t hl = strlen(hwid), n = 0;
    memcpy(msg, label, 24); n += 24;
    memcpy(msg + n, mac, 6); n += 6;
    memcpy(msg + n, hwid, hl); n += hl;
    memcpy(msg + n, g_nvs, 711); n += 711;
    sha(msg, n, h);
    memcpy(g_nvs + 711, h, 32);
    memcpy(g_nvs + 743, h, 32);
}

/* fake silicon: fixed fingerprint + ~4% noise per boot */
static uint8_t g_true[0x400];
static void power_on(double ber)
{
    for (int i = 0; i < 0x400; i++) {
        uint8_t noise = 0;
        for (int b = 0; b < 8; b++) if ((double)rand() / RAND_MAX < ber) noise |= (uint8_t)(1 << b);
        g_window[i] = g_true[i] ^ noise;
    }
}

static int fails;
#define CHECK(c, m) do { if (!(c)) { printf("FAIL: %s\n", m); fails++; } else printf("ok:   %s\n", m); } while (0)

/* puf_device.c keeps static state, so we compile it into this file and reset it between "boots". */
#include "../puf_device.c"
static void reboot_state(void) { s_state = PUF_STATE_NOT_RUN; puf_device_wipe_secrets(); }
static void boot(double ber) { reboot_state(); power_on(ber); puf_device_capture(); }

int main(void)
{
    uint8_t other_pub[65] = {4};
    g_prov_pub[0] = 4;
    for (int i = 1; i < 65; i++) { g_prov_pub[i] = (uint8_t)(i * 7); other_pub[i] = (uint8_t)(i * 11); }
    memcpy(g_mac, tv_mac_a, 6);
    puf_device_cfg_t cfg = {
        .hwid = "ESP32-S3-WROOM-1", .record_pubkey = g_prov_pub, .record_pubkey_len = 65,
        .require_signed = false, .auto_enroll = true, .accept_deep_sleep_wake = false,
    };
    uint8_t k1[32], k2[32], s1[64], s2[64], z[64] = {0};
    char m[128];
    srand(3);
    for (int i = 0; i < 0x400; i++) g_true[i] = (uint8_t)rand();

    /* ---- enrollment and reconstruction (unchanged behaviour) ---- */
    boot(0.04);
    CHECK(g_window[0] == 0 && g_window[0x3FF] == 0, "window zeroized after capture");
    puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_ENROLLED && g_nvs_has && g_nvs_len == 775, "boot 1: enrolled, 775-B record stored");
    CHECK(puf_device_get_attest_key(k1), "boot 1: K_attest available");
    CHECK(puf_device_get_kem_seed(s1) && memcmp(s1, z, 64) != 0, "boot 1: KEM seed available (nonzero)");
    CHECK(memcmp(s1, k1, 32) != 0 && memcmp(s1 + 32, k1, 32) != 0, "KEM seed differs from K_attest");

    for (int b = 2; b <= 6; b++) {
        boot(0.05); puf_device_init(&cfg);
        int ok = puf_device_state() == PUF_STATE_READY && puf_device_get_attest_key(k2) && memcmp(k1, k2, 32) == 0
                 && puf_device_get_kem_seed(s2) && memcmp(s1, s2, 64) == 0;
        snprintf(m, sizeof m, "boot %d (5%% noise): same K_attest and KEM seed", b); CHECK(ok, m);
    }
    puf_device_wipe_secrets();
    CHECK(!puf_device_get_attest_key(k2) && !puf_device_get_kem_seed(s2) && memcmp(s_kem_seed, z, 64) == 0 &&
          memcmp(s_k_attest, z, 32) == 0, "puf_device_wipe_secrets: statics zeroed, getters refuse");

    /* ---- reset reasons ---- */
    g_reason = ESP_RST_SW; boot(0.0); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_WARM_RESET && !puf_device_get_attest_key(k2) && !puf_device_get_kem_seed(s2),
          "software reset: no key, no KEM seed");
    g_reason = ESP_RST_DEEPSLEEP; boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_WARM_RESET, "deep-sleep wake, accept_deep_sleep_wake=false: WARM_RESET");
    cfg.accept_deep_sleep_wake = true;
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_READY && puf_device_get_kem_seed(s2) && memcmp(s1, s2, 64) == 0,
          "deep-sleep wake with fresh SRAM (experiment on): READY, same seed");
    reboot_state(); memset(g_window, 0, sizeof g_window); puf_device_capture(); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_FAILED && !puf_device_get_kem_seed(s2),
          "deep-sleep wake with retained zeros (remanence): FAILED, no key");
    cfg.accept_deep_sleep_wake = false; g_reason = ESP_RST_POWERON;

    /* ---- signature v2, MAC-bound ---- */
    cfg.require_signed = true;
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD, "require_signed + unsigned record: refused");
    mock_sign(tv_mac_a, cfg.hwid);
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_READY && puf_device_get_attest_key(k2) && memcmp(k1, k2, 32) == 0,
          "record signed for MAC A, device MAC A: READY, same key");
    memcpy(g_mac, tv_mac_b, 6);
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD && !puf_device_get_attest_key(k2) && !puf_device_get_kem_seed(s2),
          "record signed for MAC A refused on MAC B (no key)");
    memcpy(g_mac, tv_mac_a, 6);
    cfg.hwid = "ESP32-S3-OTHER";
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD, "record signed for another hwid: refused");
    cfg.hwid = "ESP32-S3-WROOM-1";
    g_nvs[100] ^= 0x01;
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD, "tampered body byte (sig unchanged): refused");
    g_nvs[100] ^= 0x01;
    g_nvs[740] ^= 0x80;
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD, "tampered signature byte: refused");
    g_nvs[740] ^= 0x80;
    cfg.record_pubkey = other_pub;
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD, "firmware built with a different provisioning key: refused");
    cfg.record_pubkey = g_prov_pub;
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_READY, "restored record: READY again");

    /* ---- C message layout == fe_reference.py record_msg_v2() ---- */
    memcpy(g_nvs, tv_record_body, 711); g_nvs_len = 775;   /* Python's synthetic body (other "chip") */
    memset(g_nvs + 711, 0x11, 64);
    int calls = g_verify_calls;
    boot(0.04); puf_device_init(&cfg);
    CHECK(g_verify_calls == calls + 1 && memcmp(g_last_msg_hash, tv_msg_v2_sha256_mac_a, 32) == 0,
          "signed message bytes (label||MAC||hwid||body) match Python, SHA-256 equal");

    /* ---- clone: same flash on another chip ---- */
    for (int i = 0; i < 0x400; i++) g_true[i] = (uint8_t)rand();   /* different silicon */
    cfg.require_signed = false;
    boot(0.0); g_nvs_has = 0; puf_device_init(&cfg);              /* chip 2 enrolls (unsigned record) */
    CHECK(puf_device_state() == PUF_STATE_ENROLLED, "chip 2: enrolled");
    for (int i = 0; i < 0x400; i++) g_true[i] = (uint8_t)rand();   /* chip 3 gets chip 2's flash */
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_FAILED && !puf_device_get_attest_key(k2),
          "cloned flash on another chip (unsigned dev mode): FAILED, no key");
    cfg.require_signed = true; mock_sign(tv_mac_a, cfg.hwid); memcpy(g_mac, tv_mac_b, 6);
    boot(0.04); puf_device_init(&cfg);
    CHECK(puf_device_state() == PUF_STATE_BAD_RECORD && g_verify_calls > calls + 1,
          "cloned signed flash on a chip with another MAC: refused at the signature, before the PUF");

    printf(fails ? "\nDEVICE MOCK TEST FAILED (%d)\n" : "\nDEVICE MOCK TEST PASSED\n", fails);
    return fails != 0;
}
