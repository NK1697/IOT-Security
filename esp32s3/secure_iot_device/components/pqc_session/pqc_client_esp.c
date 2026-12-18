/*
 * pqc_client_esp.c - ESP-IDF glue for A3 (handshake over HTTP, §3.3) and A4 (manifest v2 OTA
 * inside the session, §3.4/§3.5). Portable logic lives in pqc_session.c / pqc_manifest.c.
 * All work runs in one static-stack task; see pqc_client.h.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_http_client.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "nvs.h"
#include "psa/crypto.h"
#include "mbedtls/platform_util.h"

#include "puf_device.h"
#include "pqc_client.h"
#include "pqc_session.h"
#include "pqc_manifest.h"
#include "pqc_crypto.h"
#include "pqc_vectors_test.h"

static const char *TAG = "pqc";

#define HTTP_TIMEOUT_MS   20000
#define GET_MAX           65536          /* {"op":"get","max":...}: server sends <= 16 chunks */
#define REC_PT_MAX        4200           /* FW_CHUNK = 4 + 4096; MANIFEST = 2612; CTRL small */
#define NVS_NS            "ota"
#define NVS_MAX_VER       "max_ver"
#define NVS_REP_VER       "rep_ver"

/* ------------------------------------------------------------------ static state */
static StackType_t s_stack[PQC_TASK_STACK_BYTES / sizeof(StackType_t)];
static StaticTask_t s_tcb;
static StaticSemaphore_t s_done_buf;
static SemaphoreHandle_t s_done;

static pqc_session_t s_sess;
static uint8_t s_seed[PQC_SEED64_LEN];
static uint8_t s_msg2[PQC_SH_LEN];
static uint8_t s_small[64];                           /* Msg4 / Alert */
static uint8_t s_rec[PQC_REC_OVERHEAD + REC_PT_MAX];  /* one s2c record (ciphertext) */
static uint8_t s_pt[REC_PT_MAX];                      /* its plaintext */
static uint8_t s_tx[512];                             /* c2s records */
static uint8_t s_manifest[PQC_MF_LEN];
static size_t s_manifest_len;
static char s_ctrl[257];                              /* last CTRL_RESP JSON, NUL terminated */
static char s_url[160];

/* ------------------------------------------------------------------ helpers */
const char *pqc_ota_result_str(pqc_ota_result_t r)
{
    static const char *const n[] = {
        "NO_UPDATE", "INSTALLED", "DRY_RUN_OK", "NO_KEY", "NET", "ALERT", "HANDSHAKE_FAIL",
        "MANIFEST_REJECTED", "INSTALL_FAIL", "INTERNAL",
    };
    return (unsigned)r < sizeof n / sizeof n[0] ? n[r] : "?";
}

bool pqc_ota_result_is_unavailable(pqc_ota_result_t r)
{
    return r == PQC_OTA_NO_KEY || r == PQC_OTA_NET || r == PQC_OTA_ALERT;
}

static void hex(const uint8_t *p, size_t n, char *out)
{
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = hx[p[i] >> 4];
        out[2 * i + 1] = hx[p[i] & 15];
    }
    out[2 * n] = 0;
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t nvs_get(const char *key)
{
    nvs_handle_t h;
    uint32_t v = 0;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        nvs_get_u32(h, key, &v);
        nvs_close(h);
    }
    return v;
}

static void nvs_put(const char *key, uint32_t v)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        if (nvs_set_u32(h, key, v) == ESP_OK) {
            nvs_commit(h);
        }
        nvs_close(h);
    }
}

void pqc_client_note_confirmed(uint32_t running_version)
{
    /* Only once the running image is no longer on trial (plan §1.2 A4). */
    const esp_partition_t *run = esp_ota_get_running_partition();
    esp_ota_img_states_t st;
    if (run && esp_ota_get_state_partition(run, &st) == ESP_OK && st == ESP_OTA_IMG_PENDING_VERIFY) {
        ESP_LOGW(TAG, "[PQC_OTA] running image still PENDING_VERIFY: ota/max_ver not raised");
        return;
    }
    uint32_t cur = nvs_get(NVS_MAX_VER);
    if (running_version > cur) {
        nvs_put(NVS_MAX_VER, running_version);
        ESP_LOGI(TAG, "[PQC_OTA] ota/max_ver %" PRIu32 " -> %" PRIu32, cur, running_version);
    }
}

/* Tiny JSON helpers for the compact CTRL_RESP strings of README_B2_B4 §4. */
static bool json_true(const char *j, const char *key)
{
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\":true", key);
    return strstr(j, pat) != NULL;
}

static bool json_u32(const char *j, const char *key, uint32_t *out)
{
    char pat[32];
    snprintf(pat, sizeof pat, "\"%s\":", key);
    const char *p = strstr(j, pat);
    if (!p) return false;
    p += strlen(pat);
    char *end = NULL;
    unsigned long v = strtoul(p, &end, 10);
    if (end == p || v > 0xFFFFFFFFUL) return false;
    *out = (uint32_t)v;
    return true;
}

/* ------------------------------------------------------------------ HTTP (§3.3) */
typedef struct {
    esp_http_client_handle_t h;
    int64_t remaining;      /* -1: unknown (read until EOF) */
} http_rx_t;

static int http_post(const char *url, const uint8_t *body, size_t len, http_rx_t *rx)
{
    snprintf(s_url, sizeof s_url, "%s", url);
    esp_http_client_config_t c = {
        .url = s_url,
        .method = HTTP_METHOD_POST,
        .timeout_ms = HTTP_TIMEOUT_MS,
        .buffer_size = 1024,
        .buffer_size_tx = 1024,
    };
    rx->h = esp_http_client_init(&c);
    if (!rx->h) return -1;
    esp_http_client_set_header(rx->h, "Content-Type", "application/octet-stream");
    if (esp_http_client_open(rx->h, (int)len) != ESP_OK ||
        esp_http_client_write(rx->h, (const char *)body, (int)len) != (int)len) {
        ESP_LOGW(TAG, "[PQC] POST %s: connect/write failed", url);
        esp_http_client_cleanup(rx->h);
        rx->h = NULL;
        return -1;
    }
    int64_t cl = esp_http_client_fetch_headers(rx->h);
    int status = esp_http_client_get_status_code(rx->h);
    rx->remaining = cl > 0 ? cl : -1;
    if (status != 200) {
        /* Alerts may come with a 4xx status; the body is still read by the caller. */
        ESP_LOGW(TAG, "[PQC] POST %s: HTTP %d", url, status);
    }
    return 0;
}

/* Read exactly n bytes. Returns n, 0 on clean EOF before any byte, -1 on error/short read. */
static int http_read(http_rx_t *rx, uint8_t *buf, size_t n)
{
    size_t got = 0;
    while (got < n) {
        int r = esp_http_client_read(rx->h, (char *)buf + got, (int)(n - got));
        if (r < 0) return -1;
        if (r == 0) return got == 0 ? 0 : -1;
        got += (size_t)r;
    }
    if (rx->remaining >= 0) rx->remaining -= (int64_t)n;
    return (int)n;
}

/* Read the whole body (up to cap). Returns length or -1. */
static int http_read_all(http_rx_t *rx, uint8_t *buf, size_t cap)
{
    size_t got = 0;
    for (;;) {
        if (got == cap) {
            uint8_t extra;
            int r = esp_http_client_read(rx->h, (char *)&extra, 1);
            return r == 0 ? (int)got : (int)cap + 1;   /* cap+1 = "too long" */
        }
        int r = esp_http_client_read(rx->h, (char *)buf + got, (int)(cap - got));
        if (r < 0) return -1;
        if (r == 0) return (int)got;
        got += (size_t)r;
    }
}

static void http_end(http_rx_t *rx)
{
    if (rx->h) {
        esp_http_client_close(rx->h);
        esp_http_client_cleanup(rx->h);
        rx->h = NULL;
    }
}

static const char *s_base;

static int post_full(const char *path, const uint8_t *body, size_t len, uint8_t *resp, size_t cap)
{
    char full[160];
    http_rx_t rx = {0};
    snprintf(full, sizeof full, "%s%s", s_base, path);
    if (http_post(full, body, len, &rx) != 0) return -1;
    int n = http_read_all(&rx, resp, cap);
    http_end(&rx);
    return n;
}

/* ------------------------------------------------------------------ record exchange (§3.4) */
typedef pqc_ota_result_t (*rec_handler_t)(void *ctx, uint8_t type, const uint8_t *pt, size_t len);

static pqc_ota_result_t fail_rec(pqc_err_t e)
{
    ESP_LOGE(TAG, "[PQC] record refused at %s", pqc_err_step(e));
    return e == PQC_E_REC_TOO_BIG ? PQC_OTA_INTERNAL : PQC_OTA_HANDSHAKE_FAIL;
}

/* Seal one c2s record, POST it, stream-open every s2c record into handler. */
static pqc_ota_result_t exchange(uint8_t type, const char *json, rec_handler_t handler, void *ctx)
{
    size_t out_len = 0;
    size_t jl = json ? strlen(json) : 0;
    pqc_err_t e = pqc_record_seal(&s_sess, type, (const uint8_t *)json, jl, s_tx, sizeof s_tx, &out_len);
    if (e != PQC_OK) {
        ESP_LOGE(TAG, "[PQC] seal failed: %s", pqc_err_step(e));
        return PQC_OTA_INTERNAL;
    }
    char path[80], full[160], sid[33];
    pqc_session_id_hex(&s_sess, sid);
    snprintf(path, sizeof path, "/pqc/v1/s/%s", sid);
    snprintf(full, sizeof full, "%s%s", s_base, path);
    http_rx_t rx = {0};
    if (http_post(full, s_tx, out_len, &rx) != 0) return PQC_OTA_NET;

    pqc_ota_result_t res = PQC_OTA_NO_UPDATE;
    int nrec = 0;
    for (;;) {
        int r = http_read(&rx, s_rec, PQC_REC_HDR_LEN);
        if (r == 0) break;                         /* clean end of body */
        if (r < 0) { res = PQC_OTA_NET; break; }
        if (nrec == 0 && pqc_parse_alert(s_rec, PQC_REC_HDR_LEN) == 0 && memcmp(s_rec, "SIOT", 4) == 0) {
            /* An Alert instead of records (26 B): read the rest and report it. */
            if (http_read(&rx, s_rec + PQC_REC_HDR_LEN, PQC_ALERT_LEN - PQC_REC_HDR_LEN) > 0) {
                int code = pqc_parse_alert(s_rec, PQC_ALERT_LEN);
                ESP_LOGW(TAG, "[PQC] server alert %d in session", code);
            }
            res = PQC_OTA_ALERT;
            break;
        }
        uint8_t t;
        size_t len;
        e = pqc_record_peek(&s_sess, s_rec, &t, &len);
        if (e == PQC_OK && len > REC_PT_MAX) e = PQC_E_REC_TOO_BIG;
        if (e != PQC_OK) { res = fail_rec(e); break; }
        if (http_read(&rx, s_rec + PQC_REC_HDR_LEN, len + PQC_REC_TAG_LEN) < 0) { res = PQC_OTA_NET; break; }
        size_t ptl = 0;
        e = pqc_record_open(&s_sess, s_rec, len + PQC_REC_OVERHEAD, &t, s_pt, sizeof s_pt, &ptl);
        if (e != PQC_OK) { res = fail_rec(e); break; }
        nrec++;
        if (handler) {
            pqc_ota_result_t hr = handler(ctx, t, s_pt, ptl);
            if (hr != PQC_OTA_NO_UPDATE) { res = hr; break; }
        }
    }
    http_end(&rx);
    pqc_zeroize(s_pt, sizeof s_pt);
    if (res == PQC_OTA_NO_UPDATE && nrec == 0) {
        ESP_LOGE(TAG, "[PQC] empty session response");
        res = PQC_OTA_HANDSHAKE_FAIL;
    }
    return res;
}

/* CTRL_RESP / MANIFEST collector (check, report, close). */
static pqc_ota_result_t ctrl_handler(void *ctx, uint8_t type, const uint8_t *pt, size_t len)
{
    (void)ctx;
    if (type == PQC_R_CTRL_RESP) {
        size_t n = len < sizeof s_ctrl - 1 ? len : sizeof s_ctrl - 1;
        memcpy(s_ctrl, pt, n);
        s_ctrl[n] = 0;
    } else if (type == PQC_R_MANIFEST) {
        if (len > sizeof s_manifest) {
            s_manifest_len = 0;
            return PQC_OTA_MANIFEST_REJECTED;
        }
        memcpy(s_manifest, pt, len);
        s_manifest_len = len;
    } else if (type != PQC_R_CLOSE) {
        ESP_LOGW(TAG, "[PQC] unexpected record type 0x%02x", type);
        return PQC_OTA_HANDSHAKE_FAIL;
    }
    return PQC_OTA_NO_UPDATE;
}

/* Firmware download state. */
typedef struct {
    esp_ota_handle_t ota;
    psa_hash_operation_t hash;
    uint32_t fw_size;
    uint32_t received;
    bool end_seen;
    bool error;
} dl_t;

static pqc_ota_result_t fw_handler(void *ctx, uint8_t type, const uint8_t *pt, size_t len)
{
    dl_t *d = ctx;
    if (type == PQC_R_FW_CHUNK) {
        if (len < 4 || len - 4 > 4096) { d->error = true; return PQC_OTA_INSTALL_FAIL; }
        uint32_t off = be32(pt);
        size_t n = len - 4;
        if (off != d->received || (uint64_t)off + n > d->fw_size) {
            ESP_LOGE(TAG, "[PQC_OTA] chunk off=%" PRIu32 " len=%u unexpected (have %" PRIu32 ")",
                     off, (unsigned)n, d->received);
            d->error = true;
            return PQC_OTA_INSTALL_FAIL;
        }
        if (psa_hash_update(&d->hash, pt + 4, n) != PSA_SUCCESS ||
            esp_ota_write(d->ota, pt + 4, n) != ESP_OK) {
            d->error = true;
            return PQC_OTA_INSTALL_FAIL;
        }
        d->received += (uint32_t)n;
    } else if (type == PQC_R_FW_END) {
        d->end_seen = true;   /* informational: only the manifest is trusted */
    } else {
        ESP_LOGW(TAG, "[PQC_OTA] unexpected record 0x%02x during download", type);
        d->error = true;
        return PQC_OTA_INSTALL_FAIL;
    }
    return PQC_OTA_NO_UPDATE;
}

/* ------------------------------------------------------------------ the session */
static pqc_ota_result_t handshake(const pqc_client_cfg_t *cfg)
{
    uint8_t devid[PQC_DEVICE_ID_LEN], m1[PQC_CH_LEN], m3[PQC_FIN_LEN];
    char idh[33];
    int64_t t0 = esp_timer_get_time();

    if (pqc_derive_static(s_seed, NULL, devid) != PQC_OK) return PQC_OTA_INTERNAL;
    hex(devid, sizeof devid, idh);
    if (cfg->i1_clone_sim) {
        /* Gate I1 clone simulation: same public device_id, different secret (as a board with a
         * copied helper record but another PUF would have if every earlier check were bypassed). */
        s_seed[0] ^= 0x01;
        ESP_LOGW(TAG, "[I1_CLONE] simulating a clone of %s: expect Alert 3 at hs/finish", idh);
    }
    if (pqc_client_hello(&s_sess, devid, cfg->current_version, NULL, NULL, m1) != PQC_OK) {
        return PQC_OTA_INTERNAL;
    }
    int n = post_full("/pqc/v1/hs/init", m1, sizeof m1, s_msg2, sizeof s_msg2);
    if (n < 0) return PQC_OTA_NET;
    int alert = pqc_parse_alert(s_msg2, (size_t)n);
    if (alert) {
        ESP_LOGW(TAG, "[PQC] hs/init alert %d (1 = unknown device: register device_id %s)", alert, idh);
        return PQC_OTA_ALERT;
    }
    int64_t t1 = esp_timer_get_time();
    pqc_err_t e = pqc_client_server_hello(&s_sess, s_msg2, (size_t)n, s_seed, cfg->server_mldsa_pk, m3);
    int64_t t2 = esp_timer_get_time();
    if (e != PQC_OK) {
        ESP_LOGE(TAG, "[PQC] ServerHello refused at %s", pqc_err_step(e));
        return PQC_OTA_HANDSHAKE_FAIL;
    }
    n = post_full("/pqc/v1/hs/finish", m3, sizeof m3, s_small, sizeof s_small);
    if (n < 0) return PQC_OTA_NET;
    alert = pqc_parse_alert(s_small, (size_t)n);
    if (alert) {
        ESP_LOGE(TAG, "[PQC] hs/finish alert %d (3 = server could not verify ClientFinished)", alert);
        return PQC_OTA_ALERT;
    }
    e = pqc_client_server_finished(&s_sess, s_small, (size_t)n);
    if (e != PQC_OK) {
        ESP_LOGE(TAG, "[PQC] ServerFinished refused at %s", pqc_err_step(e));
        return PQC_OTA_HANDSHAKE_FAIL;
    }
    char sid[33];
    pqc_session_id_hex(&s_sess, sid);
    ESP_LOGI(TAG, "[PQC] session open id=%s device_id=%s total_ms=%" PRId64 " sh_process_ms=%" PRId64,
             sid, idh, (esp_timer_get_time() - t0) / 1000, (t2 - t1) / 1000);
    return PQC_OTA_NO_UPDATE;
}

static pqc_ota_result_t download_install(const pqc_mf_info_t *info)
{
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part || info->fw_size > part->size) {
        ESP_LOGE(TAG, "[PQC_OTA] no OTA partition for %" PRIu32 " bytes", info->fw_size);
        return PQC_OTA_INSTALL_FAIL;
    }
    static dl_t d;
    memset(&d, 0, sizeof d);
    d.hash = (psa_hash_operation_t)PSA_HASH_OPERATION_INIT;
    d.fw_size = info->fw_size;
    if (esp_ota_begin(part, OTA_WITH_SEQUENTIAL_WRITES, &d.ota) != ESP_OK) return PQC_OTA_INSTALL_FAIL;
    if (psa_hash_setup(&d.hash, PSA_ALG_SHA_256) != PSA_SUCCESS) {
        esp_ota_abort(d.ota);
        return PQC_OTA_INSTALL_FAIL;
    }
    ESP_LOGI(TAG, "[PQC_OTA] writing %" PRIu32 " bytes to %s", info->fw_size, part->label);
    int64_t t0 = esp_timer_get_time();
    pqc_ota_result_t r = PQC_OTA_NO_UPDATE;
    while (d.received < d.fw_size && r == PQC_OTA_NO_UPDATE) {
        char json[64];
        uint32_t before = d.received;
        snprintf(json, sizeof json, "{\"op\":\"get\",\"off\":%" PRIu32 ",\"max\":%d}", d.received, GET_MAX);
        r = exchange(PQC_R_CTRL_REQ, json, fw_handler, &d);
        if (r == PQC_OTA_NO_UPDATE && d.received == before) {
            ESP_LOGE(TAG, "[PQC_OTA] no progress at %" PRIu32, d.received);
            r = PQC_OTA_INSTALL_FAIL;
        }
    }
    uint8_t digest[32];
    size_t dl = 0;
    if (r != PQC_OTA_NO_UPDATE || d.error ||
        psa_hash_finish(&d.hash, digest, sizeof digest, &dl) != PSA_SUCCESS) {
        psa_hash_abort(&d.hash);
        esp_ota_abort(d.ota);
        ESP_LOGE(TAG, "[PQC_OTA] download failed at %" PRIu32 "/%" PRIu32 " (%s)", d.received, d.fw_size,
                 pqc_ota_result_str(r));
        return r == PQC_OTA_NO_UPDATE ? PQC_OTA_INSTALL_FAIL : r;
    }
    pqc_mf_err_t me = pqc_manifest_check_digest(info, d.received, digest);
    if (me != PQC_MF_OK) {
        esp_ota_abort(d.ota);
        ESP_LOGE(TAG, "[PQC_OTA] refused at %s: size/SHA-256 differ from the manifest", pqc_mf_step(me));
        return PQC_OTA_INSTALL_FAIL;
    }
    ESP_LOGI(TAG, "[PQC_OTA] PASS digest, %" PRIu32 " bytes in %" PRId64 " ms (FW_END %s)", d.received,
             (esp_timer_get_time() - t0) / 1000, d.end_seen ? "seen" : "not seen");
    if (esp_ota_end(d.ota) != ESP_OK) {
        ESP_LOGE(TAG, "[PQC_OTA] esp_ota_end: image invalid");
        return PQC_OTA_INSTALL_FAIL;
    }
    if (esp_ota_set_boot_partition(part) != ESP_OK) {
        ESP_LOGE(TAG, "[PQC_OTA] cannot select %s", part->label);
        return PQC_OTA_INSTALL_FAIL;
    }
    ESP_LOGI(TAG, "[PQC_OTA] PASS v%" PRIu32 " selected for next boot (%s)", info->version, part->label);
    return PQC_OTA_INSTALLED;
}

static pqc_ota_result_t session(const pqc_client_cfg_t *cfg)
{
    pqc_ota_result_t r = handshake(cfg);
    if (r != PQC_OTA_NO_UPDATE) return r;

    /* Report the running version once it is confirmed (README_B2_B4 §4: report after confirm). */
    uint32_t max_ver = nvs_get(NVS_MAX_VER);
    if (max_ver >= cfg->current_version && nvs_get(NVS_REP_VER) < cfg->current_version) {
        char json[80];
        snprintf(json, sizeof json, "{\"op\":\"report\",\"ver\":%" PRIu32 ",\"state\":\"confirmed\"}",
                 cfg->current_version);
        s_ctrl[0] = 0;
        r = exchange(PQC_R_CTRL_REQ, json, ctrl_handler, NULL);
        if (r != PQC_OTA_NO_UPDATE) return r;
        ESP_LOGI(TAG, "[PQC_OTA] reported v%" PRIu32 " confirmed: %s", cfg->current_version, s_ctrl);
        nvs_put(NVS_REP_VER, cfg->current_version);
    }

    s_ctrl[0] = 0;
    s_manifest_len = 0;
    r = exchange(PQC_R_CTRL_REQ, "{\"op\":\"check\"}", ctrl_handler, NULL);
    if (r != PQC_OTA_NO_UPDATE) return r;
    ESP_LOGI(TAG, "[PQC_OTA] check: %s", s_ctrl);
    if (!json_true(s_ctrl, "update")) {
        exchange(PQC_R_CLOSE, NULL, ctrl_handler, NULL);
        return PQC_OTA_NO_UPDATE;
    }

    pqc_mf_policy_t pol = {
        .hardware_id = cfg->hardware_id,
        .vendor_mldsa_pk = cfg->vendor_mldsa_pk,
        .vendor_key_id = cfg->vendor_key_id,
        .vendor_ecdsa_pub65 = cfg->vendor_ecdsa_pub65,
        .require_ecdsa = cfg->require_ecdsa,
        .current_version = cfg->current_version,
        .nvs_max_ver = max_ver,
        .partition_size = 0x180000,
    };
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (part) pol.partition_size = part->size;
    pqc_mf_info_t info;
    int64_t t0 = esp_timer_get_time();
    pqc_mf_err_t me = pqc_manifest_verify(s_manifest, s_manifest_len, &pol, &info);
    int64_t vt = (esp_timer_get_time() - t0) / 1000;
    if (me != PQC_MF_OK) {
        ESP_LOGE(TAG, "[PQC_OTA] manifest REFUSED at %s (len %u, %" PRId64 " ms); flash untouched",
                 pqc_mf_step(me), (unsigned)s_manifest_len, vt);
        exchange(PQC_R_CLOSE, NULL, ctrl_handler, NULL);
        return PQC_OTA_MANIFEST_REJECTED;
    }
    uint32_t adv_ver = 0, adv_size = 0;
    if (!json_u32(s_ctrl, "ver", &adv_ver) || !json_u32(s_ctrl, "size", &adv_size) ||
        adv_ver != info.version || adv_size != info.fw_size) {
        ESP_LOGE(TAG, "[PQC_OTA] CTRL_RESP ver/size disagree with the signed manifest; refused");
        exchange(PQC_R_CLOSE, NULL, ctrl_handler, NULL);
        return PQC_OTA_MANIFEST_REJECTED;
    }
    ESP_LOGI(TAG, "[PQC_OTA] PASS manifest v%" PRIu32 " size=%" PRIu32 " build=%s (ML-DSA-44 + ECDSA, %" PRId64 " ms)",
             info.version, info.fw_size, info.build_id, vt);
    if (!cfg->install) {
        exchange(PQC_R_CLOSE, NULL, ctrl_handler, NULL);
        return PQC_OTA_DRY_RUN_OK;
    }
    r = download_install(&info);
    if (r == PQC_OTA_INSTALLED || r == PQC_OTA_INSTALL_FAIL) {
        exchange(PQC_R_CLOSE, NULL, ctrl_handler, NULL);   /* best effort */
    }
    return r;
}

/* ------------------------------------------------------------------ PQC task */
typedef int (*job_fn)(void *arg);
static struct { job_fn fn; void *arg; int result; } s_job;

static void pqc_task(void *unused)
{
    (void)unused;
    s_job.result = s_job.fn(s_job.arg);
    xSemaphoreGive(s_done);
    vTaskSuspend(NULL);
    for (;;) vTaskDelay(portMAX_DELAY);
}

static int run_in_pqc_task(job_fn fn, void *arg, const char *what)
{
    if (!s_done) s_done = xSemaphoreCreateBinaryStatic(&s_done_buf);
    s_job.fn = fn;
    s_job.arg = arg;
    s_job.result = -1;
    TaskHandle_t h = xTaskCreateStaticPinnedToCore(pqc_task, "pqc", sizeof s_stack, NULL, 5, s_stack,
                                                   &s_tcb, tskNO_AFFINITY);
    if (!h) return -1;
    if (xSemaphoreTake(s_done, pdMS_TO_TICKS(600000)) != pdTRUE) {
        ESP_LOGE(TAG, "[PQC] %s: task timeout", what);
        return -1;
    }
    while (eTaskGetState(h) != eSuspended) vTaskDelay(1);
    UBaseType_t free_bytes = uxTaskGetStackHighWaterMark(h);
    vTaskDelete(h);
    vTaskDelay(2);
    mbedtls_platform_zeroize(s_stack, sizeof s_stack);
    ESP_LOGI(TAG, "[PQC] %s: task stack used_peak=%u of %u", what,
             (unsigned)(sizeof s_stack - free_bytes), (unsigned)sizeof s_stack);
    return s_job.result;
}

static int job_session(void *arg)
{
    const pqc_client_cfg_t *cfg = arg;
    s_base = cfg->server_url;
    pqc_ota_result_t r;
    if (!puf_device_get_kem_seed(s_seed)) {
        r = PQC_OTA_NO_KEY;
    } else {
        r = session(cfg);
    }
    pqc_session_wipe(&s_sess);
    pqc_zeroize(s_seed, sizeof s_seed);
    return (int)r;
}

pqc_ota_result_t pqc_client_run(const pqc_client_cfg_t *cfg)
{
    if (!cfg || !cfg->server_url || !cfg->server_mldsa_pk || !cfg->vendor_mldsa_pk) return PQC_OTA_INTERNAL;
    ESP_LOGI(TAG, "[PQC_OTA] session start server=%s running=v%" PRIu32 " install=%d", cfg->server_url,
             cfg->current_version, cfg->install);
    int r = run_in_pqc_task(job_session, (void *)cfg, "session");
    pqc_ota_result_t res = (r < 0) ? PQC_OTA_INTERNAL : (pqc_ota_result_t)r;
    ESP_LOGI(TAG, "[PQC_OTA] result %s", pqc_ota_result_str(res));
    return res;
}

static int job_identity(void *arg)
{
    bool full = (bool)(uintptr_t)arg;
    static uint8_t ek[PQC_EK_LEN];
    uint8_t devid[PQC_DEVICE_ID_LEN];
    char line[2 * 32 + 1], idh[33];
    if (!puf_device_get_kem_seed(s_seed)) return -1;
    pqc_err_t e = pqc_derive_static(s_seed, ek, devid);
    pqc_zeroize(s_seed, sizeof s_seed);
    if (e != PQC_OK) return -2;
    hex(devid, sizeof devid, idh);
    ESP_LOGI(TAG, "[PQC] device_id=%s", idh);
    if (full) {
        ESP_LOGI(TAG, "[PQC_EK] BEGIN %d", PQC_EK_LEN);
        for (int i = 0; i < PQC_EK_LEN; i += 32) {
            hex(ek + i, 32, line);
            ESP_LOGI(TAG, "[PQC_EK] %s", line);
        }
        ESP_LOGI(TAG, "[PQC_EK] END device_id=%s", idh);
    }
    return 0;
}

esp_err_t pqc_client_print_identity(bool full)
{
    int r = run_in_pqc_task(job_identity, (void *)(uintptr_t)full, "identity");
    return r == 0 ? ESP_OK : ESP_ERR_INVALID_STATE;
}

static void vt_log(void *ctx, const char *line)
{
    (void)ctx;
    ESP_LOGI(TAG, "[PQC_A3] %s", line);
}

static int job_vectors(void *arg)
{
    (void)arg;
    int64_t t0 = esp_timer_get_time();
    int f = pqc_vt_session(vt_log, NULL);
    int64_t t1 = esp_timer_get_time();
    f += pqc_vt_manifest(vt_log, NULL);
    int64_t t2 = esp_timer_get_time();
    ESP_LOGI(TAG, "[PQC_A3] session_vectors_ms=%" PRId64 " manifest_vectors_ms=%" PRId64,
             (t1 - t0) / 1000, (t2 - t1) / 1000);
    return f;
}

int pqc_client_vectors_selftest(void)
{
    int f = run_in_pqc_task(job_vectors, NULL, "vectors");
    if (f == 0) {
        ESP_LOGI(TAG, "[PQC_A3] RESULT PASS (session + manifest vectors, PSA backend)");
    } else {
        ESP_LOGE(TAG, "[PQC_A3] RESULT FAIL failures=%d", f);
    }
    return f;
}
