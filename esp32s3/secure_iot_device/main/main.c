#include <stdarg.h>
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <ctype.h>

#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

#include "esp_err.h"
#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "esp_http_client.h"
#include "esp_ota_ops.h"
#include "esp_app_desc.h"
#include "nvs_flash.h"

#include "psa/crypto.h"
#include "vendor_public_key.h"
#include "provisioning_public_key.h"
#include "puf_device.h"
#include "signed_test_vector.h"

#include "esp_sleep.h"
#include "esp_attr.h"
#define PUF_DS_EXPERIMENT 0

/* Track A2: on-device PQC known-answer test + timing/stack/heap report ([PQC_A2] lines).
 * Set PQC_SELFTEST to 0 here to leave it out of a release image. */
#ifndef PQC_SELFTEST
#define PQC_SELFTEST 0
#endif
#if PQC_SELFTEST
#include "pqc_selftest.h"
#endif

/* Tracks A3/A4: PQC handshake (ML-KEM-512 + ML-DSA-44) and manifest v2 OTA over port 8001.
 * PQC_OTA_ENABLE        1: try the PQC session first (pqc_session component)
 * PQC_CLASSICAL_FALLBACK 1: if PQC is UNAVAILABLE (no PUF key this boot, server down, device
 *                          not registered) use the old text-manifest flow. Never after an
 *                          authentication failure. Set 0 once every device runs >= v10 (P14).
 * PQC_PROVISION         1: print the [PQC_EK] block for register_device.py (one-time).
 * PQC_A3_SELFTEST       1: run the B4/B2 interop vectors on the device (PSA backend).
 * PQC_OTA_INSTALL       0: dry run (verify the manifest, never write flash).
 * PQC_HS_LOOP           N>0: Gate A3 soak: N dry-run sessions, 21 s apart (server limit 3/min),
 *                          heap logged after each; then the normal flow continues. */
#ifndef PQC_OTA_ENABLE
#define PQC_OTA_ENABLE 1
#endif
#ifndef PQC_CLASSICAL_FALLBACK
#define PQC_CLASSICAL_FALLBACK 0
#endif
#ifndef PQC_PROVISION
#define PQC_PROVISION 0
#endif
#ifndef PQC_A3_SELFTEST
#define PQC_A3_SELFTEST 0
#endif
#ifndef PQC_OTA_INSTALL
#define PQC_OTA_INSTALL 1
#endif
#ifndef PQC_HS_LOOP
#define PQC_HS_LOOP 0
#endif
#ifndef OTA_TEST_NO_CONFIRM
#define OTA_TEST_NO_CONFIRM 0   /* Gate A4 rollback test build only */
#endif
/* Gate I1 test switches. Both must be 0 in a release image (tools/set_fw_profile.py release).
 * PQC_I1_CLONE_SIM 1: on a cold boot, one extra handshake as a simulated clone (wrong K_dev,
 *                     same device_id); the server must answer Alert 3 at hs/finish.
 * PQC_I1_DS_LOOP   N: after the session, deep sleep 30 s and repeat: N wakes, each a fresh
 *                     PUF sample + full handshake. 30 s keeps us under the 3 hs/min limit. */
#ifndef PQC_I1_CLONE_SIM
#define PQC_I1_CLONE_SIM 0
#endif
#ifndef PQC_I1_DS_LOOP
#define PQC_I1_DS_LOOP 0
#endif
/* One-time USB provisioning image only (`make provision-firmware`, profile "provision").
 * PUF_ENROLL_MODE 1: enroll the SRAM PUF when NVS has no helper record and accept the still
 *                    unsigned record, so the host can sign its body (tools/puf_provision.py).
 *                    Must be 0 in every other image: then only a signed, MAC-bound record works. */
#ifndef PUF_ENROLL_MODE
#define PUF_ENROLL_MODE 0
#endif
#include "pqc_client.h"
#include "esp_heap_caps.h"
#include "server_mldsa_pk.h"
#include "vendor_mldsa_pk.h"
#if PUF_DS_EXPERIMENT
static RTC_DATA_ATTR int s_ds_round;
#endif
/* Gate I1 deep-sleep round counter: kept over deep sleep, back to 0 on any other reset. */
static RTC_DATA_ATTR int s_i1_round;
static RTC_DATA_ATTR int s_i1_owner;   /* firmware version that owns s_i1_round */

static const char *i1_reset_str(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON:   return "POWERON";
    case ESP_RST_EXT:       return "EXT";
    case ESP_RST_SW:        return "SW";
    case ESP_RST_PANIC:     return "PANIC";
    case ESP_RST_INT_WDT:   return "INT_WDT";
    case ESP_RST_TASK_WDT:  return "TASK_WDT";
    case ESP_RST_WDT:       return "WDT";
    case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";
    case ESP_RST_BROWNOUT:  return "BROWNOUT";
    case ESP_RST_USB:       return "USB";
    default:                return "OTHER";
    }
}

/* Wi-Fi and server settings come from Kconfig (main/Kconfig.projbuild). Set them with
 * `make config` / `idf.py menuconfig`; they are stored in the git-ignored sdkconfig, never
 * here. See README.md "Configure Wi-Fi and the server". */
#define WIFI_SSID      CONFIG_SECURE_IOT_WIFI_SSID
#define WIFI_PASSWORD  CONFIG_SECURE_IOT_WIFI_PASSWORD

#if CONFIG_SECURE_IOT_REMOTE_LOG
#define LOG_SERVER_IP   CONFIG_SECURE_IOT_REMOTE_LOG_IP
#define LOG_SERVER_PORT CONFIG_SECURE_IOT_REMOTE_LOG_PORT
#define LOG_BUFFER_SIZE 256
#endif

#define CURRENT_FIRMWARE_VERSION 14
#define HARDWARE_ID "ESP32-S3-WROOM-1"

#define MANIFEST_URL   CONFIG_SECURE_IOT_MANIFEST_URL   /* classical flow (legacy/i1 only) */
#define FIRMWARE_URL   CONFIG_SECURE_IOT_FIRMWARE_URL
#define PQC_SERVER_URL CONFIG_SECURE_IOT_PQC_SERVER_URL /* pqc_ota_server.py (B3) */

#define WIFI_CONNECTED_BIT BIT0
#define MANIFEST_BUFFER_SIZE 1024

static const char *TAG = "SECURE_IOT";

#if CONFIG_SECURE_IOT_REMOTE_LOG
static int log_socket = -1;
static struct sockaddr_in log_server_addr;
static vprintf_like_t previous_vprintf = NULL;

static int remote_log_vprintf(const char *format, va_list args)
{
    char buffer[LOG_BUFFER_SIZE];

    va_list copy;
    va_copy(copy, args);
    int length = vsnprintf(buffer, sizeof(buffer), format, copy);
    va_end(copy);

    int printed = 0;

    if (previous_vprintf != NULL) {
        va_copy(copy, args);
        printed = previous_vprintf(format, copy);
        va_end(copy);
    }

    if (log_socket >= 0 && length > 0) {
        size_t send_length = (size_t)length;

        if (send_length >= sizeof(buffer)) {
            send_length = sizeof(buffer) - 1;
        }

        sendto(
            log_socket,
            buffer,
            send_length,
            0,
            (struct sockaddr *)&log_server_addr,
            sizeof(log_server_addr)
        );
    }

    return printed;
}

static void enable_remote_logging(void)
{
    log_socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_IP);

    if (log_socket < 0) {
        ESP_LOGE(TAG, "Could not create remote logging socket");
        return;
    }

    memset(&log_server_addr, 0, sizeof(log_server_addr));
    log_server_addr.sin_family = AF_INET;
    log_server_addr.sin_port = htons(LOG_SERVER_PORT);
    log_server_addr.sin_addr.s_addr = inet_addr(LOG_SERVER_IP);

    previous_vprintf = esp_log_set_vprintf(remote_log_vprintf);

    ESP_LOGI(TAG, "Remote logging configured for %s:%d",
             LOG_SERVER_IP, LOG_SERVER_PORT);
}
#endif /* CONFIG_SECURE_IOT_REMOTE_LOG */


static EventGroupHandle_t wifi_event_group;

/* ---------------- Manifest ---------------- */

typedef struct {
    char hardware_id[48];
    char version[16];
    char sha256[65];
    char signature[129];
} FirmwareManifest;

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int decode_hex(
    const char *input,
    uint8_t *output,
    size_t output_length)
{
    if (strlen(input) != output_length * 2) {
        return 0;
    }

    for (size_t i = 0; i < output_length; i++) {
        int high = hex_value(input[2 * i]);
        int low = hex_value(input[2 * i + 1]);

        if (high < 0 || low < 0) {
            return 0;
        }

        output[i] = (uint8_t)((high << 4) | low);
    }

    return 1;
}

static int copy_field(
    char *destination,
    size_t capacity,
    const char *value)
{
    size_t length = strlen(value);

    if (length == 0 || length >= capacity) {
        return 0;
    }

    memcpy(destination, value, length + 1);
    return 1;
}

static int parse_manifest(
    char *text,
    FirmwareManifest *manifest)
{
    memset(manifest, 0, sizeof(*manifest));

    unsigned int seen = 0;
    char *saveptr = NULL;

    for (char *line = strtok_r(text, "\n", &saveptr);
         line != NULL;
         line = strtok_r(NULL, "\n", &saveptr)) {

        size_t length = strlen(line);

        if (length > 0 && line[length - 1] == '\r') {
            line[length - 1] = '\0';
        }

        if (line[0] == '\0') {
            continue;
        }

        char *equals = strchr(line, '=');

        if (equals == NULL) {
            return 0;
        }

        *equals = '\0';

        const char *key = line;
        const char *value = equals + 1;

        if (strcmp(key, "hardwareID") == 0) {
            if ((seen & 1U) ||
                !copy_field(manifest->hardware_id,
                            sizeof(manifest->hardware_id), value)) {
                return 0;
            }
            seen |= 1U;

        } else if (strcmp(key, "version") == 0) {
            if ((seen & 2U) ||
                !copy_field(manifest->version,
                            sizeof(manifest->version), value)) {
                return 0;
            }
            seen |= 2U;

        } else if (strcmp(key, "sha256") == 0) {
            if ((seen & 4U) ||
                !copy_field(manifest->sha256,
                            sizeof(manifest->sha256), value)) {
                return 0;
            }
            seen |= 4U;

        } else if (strcmp(key, "signature") == 0) {
            if ((seen & 8U) ||
                !copy_field(manifest->signature,
                            sizeof(manifest->signature), value)) {
                return 0;
            }
            seen |= 8U;

        } else {
            ESP_LOGE(TAG, "Unexpected manifest field");
            return 0;
        }
    }

    return seen == 15U;
}

/* ---------------- ECDSA verification ---------------- */

static int verify_ecdsa_signature(void)
{
    psa_key_attributes_t attributes = psa_key_attributes_init();
    psa_key_id_t key_id = 0;

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));

    psa_set_key_bits(&attributes, 256);

    psa_set_key_usage_flags(
        &attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);

    psa_set_key_algorithm(
        &attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_status_t status = psa_import_key(
        &attributes,
        test_public_key,
        sizeof(test_public_key),
        &key_id);

    psa_reset_key_attributes(&attributes);

    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Test key import failed: %d", (int)status);
        return 0;
    }

    status = psa_verify_message(
        key_id,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        test_signed_message,
        sizeof(test_signed_message),
        test_signature,
        sizeof(test_signature));

    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Valid test signature rejected: %d",
                 (int)status);
        psa_destroy_key(key_id);
        return 0;
    }

    ESP_LOGI(TAG, "PASS: Valid ECDSA signature accepted");

    uint8_t modified[sizeof(test_signature)];
    memcpy(modified, test_signature, sizeof(modified));
    modified[0] ^= 1;

    status = psa_verify_message(
        key_id,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        test_signed_message,
        sizeof(test_signed_message),
        modified,
        sizeof(modified));

    psa_destroy_key(key_id);

    if (status != PSA_ERROR_INVALID_SIGNATURE) {
        ESP_LOGE(TAG, "Tampered signature was not rejected: %d",
                 (int)status);
        return 0;
    }

    ESP_LOGI(TAG, "PASS: Tampered signature rejected");
    return 1;
}

static int verify_manifest_signature(
    const FirmwareManifest *manifest)
{
    uint8_t signature[64];

    if (!decode_hex(manifest->signature, signature,
                    sizeof(signature))) {
        ESP_LOGE(TAG, "Invalid signature encoding");
        return 0;
    }

    /*
     * The signed bytes must match the signing script exactly:
     * hardwareID|version|sha256
     *
     * No newline is included in the signed message.
     */
    char message[160];

    int length = snprintf(
        message, sizeof(message), "%s|%s|%s",
        manifest->hardware_id,
        manifest->version,
        manifest->sha256);

    if (length < 0 || (size_t)length >= sizeof(message)) {
        return 0;
    }

    psa_key_attributes_t attributes = psa_key_attributes_init();
    psa_key_id_t key_id = 0;

    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));

    psa_set_key_bits(&attributes, 256);

    psa_set_key_usage_flags(
        &attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);

    psa_set_key_algorithm(
        &attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));

    psa_status_t status = psa_import_key(
        &attributes,
        vendor_public_key,
        sizeof(vendor_public_key),
        &key_id);

    psa_reset_key_attributes(&attributes);

    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Vendor public-key import failed: %d",
                 (int)status);
        return 0;
    }

    status = psa_verify_message(
        key_id,
        PSA_ALG_ECDSA(PSA_ALG_SHA_256),
        (const uint8_t *)message,
        (size_t)length,
        signature,
        sizeof(signature));

    psa_destroy_key(key_id);

    if (status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "Manifest signature rejected: %d",
                 (int)status);
        return 0;
    }

    ESP_LOGI(TAG, "PASS: Vendor manifest signature verified");
    return 1;
}

/* ---------------- Wi-Fi ---------------- */

static void wifi_event_handler(
    void *arg,
    esp_event_base_t event_base,
    int32_t event_id,
    void *event_data)
{
    (void)arg;

    if (event_base == WIFI_EVENT &&
        event_id == WIFI_EVENT_STA_START) {

        esp_wifi_connect();

    } else if (event_base == WIFI_EVENT &&
               event_id == WIFI_EVENT_STA_DISCONNECTED) {

        xEventGroupClearBits(wifi_event_group, WIFI_CONNECTED_BIT);
        ESP_LOGW(TAG, "Wi-Fi disconnected; retrying");
        esp_wifi_connect();

    } else if (event_base == IP_EVENT &&
               event_id == IP_EVENT_STA_GOT_IP) {

        ip_event_got_ip_t *event =
            (ip_event_got_ip_t *)event_data;

        ESP_LOGI(TAG, "Device IP: " IPSTR,
                 IP2STR(&event->ip_info.ip));

        xEventGroupSetBits(wifi_event_group, WIFI_CONNECTED_BIT);
        ESP_LOGI(TAG, "PASS: Wi-Fi connected");
    }
}

static esp_err_t connect_wifi(void)
{
    wifi_event_group = xEventGroupCreate();

    if (wifi_event_group == NULL) {
        return ESP_ERR_NO_MEM;
    }

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    if (esp_netif_create_default_wifi_sta() == NULL) {
        return ESP_FAIL;
    }

    wifi_init_config_t init_config = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_config));

    ESP_ERROR_CHECK(esp_event_handler_register(
        WIFI_EVENT, ESP_EVENT_ANY_ID,
        wifi_event_handler, NULL));

    ESP_ERROR_CHECK(esp_event_handler_register(
        IP_EVENT, IP_EVENT_STA_GOT_IP,
        wifi_event_handler, NULL));

    wifi_config_t config = {0};

    if (strlen(WIFI_SSID) >= sizeof(config.sta.ssid) ||
        strlen(WIFI_PASSWORD) >= sizeof(config.sta.password)) {
        ESP_LOGE(TAG, "Wi-Fi SSID (max 31) or password (max 63) too long; "
                      "fix it with 'make config'");
        return ESP_ERR_INVALID_ARG;
    }

    strlcpy((char *)config.sta.ssid, WIFI_SSID,
            sizeof(config.sta.ssid));

    strlcpy((char *)config.sta.password, WIFI_PASSWORD,
            sizeof(config.sta.password));

    config.sta.threshold.authmode = WIFI_AUTH_OPEN;

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &config));
    ESP_ERROR_CHECK(esp_wifi_start());

    EventBits_t bits = xEventGroupWaitBits(
        wifi_event_group,
        WIFI_CONNECTED_BIT,
        pdFALSE,
        pdTRUE,
        pdMS_TO_TICKS(30000));

    return (bits & WIFI_CONNECTED_BIT)
        ? ESP_OK : ESP_ERR_TIMEOUT;
}

/* ---------------- HTTP manifest download ---------------- */

typedef struct {
    char data[MANIFEST_BUFFER_SIZE];
    size_t length;
    int overflow;
} ManifestContext;

static esp_err_t manifest_event_handler(
    esp_http_client_event_t *event)
{
    ManifestContext *context =
        (ManifestContext *)event->user_data;

    if (context == NULL) {
        return ESP_FAIL;
    }

    if (event->event_id == HTTP_EVENT_ON_DATA &&
        event->data != NULL &&
        event->data_len > 0) {

        if (context->overflow) {
            return ESP_FAIL;
        }

        size_t incoming = (size_t)event->data_len;

        if (context->length >= sizeof(context->data) ||
            incoming >= sizeof(context->data) - context->length) {
            context->overflow = 1;
            return ESP_FAIL;
        }

        memcpy(context->data + context->length,
               event->data, incoming);

        context->length += incoming;
    }

    return ESP_OK;
}

static esp_err_t download_manifest(
    FirmwareManifest *manifest)
{
    ManifestContext *context = calloc(1, sizeof(ManifestContext));
    if (context == NULL) {
        ESP_LOGE(TAG, "Failed to allocate manifest context");
        return ESP_ERR_NO_MEM;
    }

    esp_http_client_config_t config = {
        .url = MANIFEST_URL,
        .event_handler = manifest_event_handler,
        .user_data = context,
        .timeout_ms = 20000,
        .buffer_size = 1024
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (client == NULL) {
        free(context);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Downloading firmware manifest");

    esp_err_t result = esp_http_client_perform(client);
    int status = esp_http_client_get_status_code(client);

    esp_http_client_cleanup(client);

    if (result != ESP_OK || status != 200 ||
        context->overflow || context->length == 0 ||
        context->length >= sizeof(context->data)) {
        ESP_LOGE(TAG, "Manifest download failed: HTTP %d", status);
        free(context);
        return ESP_FAIL;
    }

    context->data[context->length] = '\0';

    if (!parse_manifest(context->data, manifest)) {
        ESP_LOGE(TAG, "Manifest format invalid");
        free(context);
        return ESP_FAIL;
    }

    free(context);
    return ESP_OK;
}

/* ---------------- Firmware streaming and OTA ---------------- */

typedef struct {
    esp_ota_handle_t ota_handle;
    psa_hash_operation_t hash_operation;
    size_t bytes_received;
    esp_err_t write_error;
    psa_status_t hash_error;
} OtaDownloadContext;

static esp_err_t firmware_event_handler(
    esp_http_client_event_t *event)
{
    OtaDownloadContext *context =
        (OtaDownloadContext *)event->user_data;

    if (event->event_id == HTTP_EVENT_ON_DATA &&
        event->data != NULL &&
        event->data_len > 0) {

        size_t length = (size_t)event->data_len;

        context->hash_error = psa_hash_update(
            &context->hash_operation,
            (const uint8_t *)event->data,
            length);

        if (context->hash_error != PSA_SUCCESS) {
            return ESP_FAIL;
        }

        context->write_error = esp_ota_write(
            context->ota_handle,
            event->data,
            length);

        if (context->write_error != ESP_OK) {
            return ESP_FAIL;
        }

        context->bytes_received += length;
    }

    return ESP_OK;
}

static esp_err_t download_and_install(
    const FirmwareManifest *manifest)
{
    uint8_t expected_hash[32];

    if (!decode_hex(manifest->sha256, expected_hash,
                    sizeof(expected_hash))) {
        ESP_LOGE(TAG, "Invalid SHA-256 encoding");
        return ESP_FAIL;
    }

    const esp_partition_t *partition =
        esp_ota_get_next_update_partition(NULL);

    if (partition == NULL) {
        ESP_LOGE(TAG, "No inactive OTA partition available");
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Writing firmware to partition: %s",
             partition->label);

    OtaDownloadContext context = {
        .hash_operation = PSA_HASH_OPERATION_INIT,
        .bytes_received = 0,
        .write_error = ESP_OK,
        .hash_error = PSA_SUCCESS
    };

    esp_err_t result = esp_ota_begin(
        partition, OTA_WITH_SEQUENTIAL_WRITES,
        &context.ota_handle);

    if (result != ESP_OK) {
        ESP_LOGE(TAG, "OTA begin failed: %s",
                 esp_err_to_name(result));
        return result;
    }

    psa_status_t crypto_result = psa_hash_setup(
        &context.hash_operation, PSA_ALG_SHA_256);

    if (crypto_result != PSA_SUCCESS) {
        esp_ota_abort(context.ota_handle);
        ESP_LOGE(TAG, "SHA-256 setup failed: %d",
                 (int)crypto_result);
        return ESP_FAIL;
    }

    esp_http_client_config_t config = {
        .url = FIRMWARE_URL,
        .event_handler = firmware_event_handler,
        .user_data = &context,
        .timeout_ms = 60000,
        .buffer_size = 4096
    };

    esp_http_client_handle_t client =
        esp_http_client_init(&config);

    if (client == NULL) {
        psa_hash_abort(&context.hash_operation);
        esp_ota_abort(context.ota_handle);
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "Downloading firmware binary");

    result = esp_http_client_perform(client);
    int http_status = esp_http_client_get_status_code(client);

    esp_http_client_cleanup(client);

    if (result != ESP_OK || http_status != 200 ||
        context.write_error != ESP_OK ||
        context.hash_error != PSA_SUCCESS ||
        context.bytes_received == 0) {

        psa_hash_abort(&context.hash_operation);
        esp_ota_abort(context.ota_handle);

        ESP_LOGE(TAG, "Firmware download/write failed; aborted");
        return ESP_FAIL;
    }

    uint8_t actual_hash[32];
    size_t actual_hash_length = 0;

    crypto_result = psa_hash_finish(
        &context.hash_operation,
        actual_hash,
        sizeof(actual_hash),
        &actual_hash_length);

    if (crypto_result != PSA_SUCCESS ||
        actual_hash_length != sizeof(actual_hash) ||
        memcmp(actual_hash, expected_hash,
               sizeof(actual_hash)) != 0) {

        esp_ota_abort(context.ota_handle);
        ESP_LOGE(TAG, "Firmware SHA-256 mismatch; aborted");
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "PASS: Firmware SHA-256 verified");
    ESP_LOGI(TAG, "Received %u bytes",
             (unsigned int)context.bytes_received);

    result = esp_ota_end(context.ota_handle);

    if (result != ESP_OK) {
        ESP_LOGE(TAG, "OTA image validation failed: %s",
                 esp_err_to_name(result));
        return result;
    }

    result = esp_ota_set_boot_partition(partition);

    if (result != ESP_OK) {
        ESP_LOGE(TAG, "Cannot select new boot partition: %s",
                 esp_err_to_name(result));
        return result;
    }

    ESP_LOGI(TAG, "PASS: New firmware selected for next boot");
    ESP_LOGW(TAG, "Restarting into updated firmware");

    vTaskDelay(pdMS_TO_TICKS(1000));
    esp_restart();

    return ESP_OK;
}

/* ---------------- OTA decision ---------------- */

/* ---------------- OTA decision ---------------- */

static esp_err_t check_for_update(void) 
{
    FirmwareManifest manifest;

    ESP_LOGI(TAG, "Main task stack headroom before manifest download: %u bytes",
             (unsigned int)uxTaskGetStackHighWaterMark(NULL));

    esp_err_t result = download_manifest(&manifest);

    ESP_LOGI(TAG, "Main task stack headroom after manifest download: %u bytes",
             (unsigned int)uxTaskGetStackHighWaterMark(NULL));

    if (result != ESP_OK) {
        ESP_LOGE(TAG, "Could not download manifest");
        return result;
    }

    /* 1. Confirm this firmware is intended for this hardware. */
    if (strcmp(manifest.hardware_id, HARDWARE_ID) != 0) {
        ESP_LOGE(TAG, "Hardware ID mismatch; refusing update");
        return ESP_FAIL;
    }

    /* 2. Accept only a non-empty, numeric version. */
    if (manifest.version[0] == '\0') {
        ESP_LOGE(TAG, "Firmware version is empty");
        return ESP_FAIL;
    }

    for (size_t i = 0; manifest.version[i] != '\0'; i++) {
        if (!isdigit((unsigned char)manifest.version[i])) {
            ESP_LOGE(TAG, "Invalid firmware version");
            return ESP_FAIL;
        }
    }

    char *endptr = NULL;
    unsigned long version = strtoul(
        manifest.version, &endptr, 10
    );

    if (endptr == manifest.version ||
        *endptr != '\0' ||
        version == 0 ||
        version > 2147483647UL) {
        ESP_LOGE(TAG, "Firmware version out of range");
        return ESP_FAIL;
    }

    /* 3. Validate manifest field lengths. */
    if (strlen(manifest.sha256) != 64 ||
        strlen(manifest.signature) != 128) {
        ESP_LOGE(TAG, "Invalid hash/signature length");
        return ESP_FAIL;
    }

    /* 4. Authenticate the manifest before trusting its version. */
    if (!verify_manifest_signature(&manifest)) {
        ESP_LOGE(TAG, "Manifest authentication failed");
        return ESP_FAIL;
    }

    ESP_LOGI(TAG, "PASS: Manifest signature verified");
    ESP_LOGI(TAG, "Running firmware version: %d",
             CURRENT_FIRMWARE_VERSION);
    ESP_LOGI(TAG, "Available firmware version: %lu", version);

    /* 5. Update only when the authenticated version is newer. */
    if (version <= (unsigned long)CURRENT_FIRMWARE_VERSION) {
        ESP_LOGI(TAG,
                 "No update needed; available version is not newer");
        return ESP_OK;
    }

    ESP_LOGI(TAG, "Newer firmware detected: %d -> %lu",
             CURRENT_FIRMWARE_VERSION, version);

    /* 6. Download, hash-check, and install through the OTA partition. */
    result = download_and_install(&manifest);

    if (result != ESP_OK) {
        ESP_LOGE(TAG, "Update failed; current firmware retained");
        return result;
    }

    return ESP_OK;
}

/* ---------------- Rollback confirmation ---------------- */

static void confirm_running_firmware(void)
{
#if defined(CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE) && \
    CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE

    const esp_partition_t *running =
        esp_ota_get_running_partition();

    esp_ota_img_states_t state;

    if (running != NULL &&
        esp_ota_get_state_partition(running, &state) == ESP_OK &&
        state == ESP_OTA_IMG_PENDING_VERIFY) {

        esp_err_t result =
            esp_ota_mark_app_valid_cancel_rollback();

        if (result == ESP_OK) {
            ESP_LOGI(TAG, "PASS: New firmware confirmed valid");
        } else {
            ESP_LOGE(TAG, "Could not confirm firmware: %s",
                     esp_err_to_name(result));
        }
    }
#endif
}

/* ---------------- Main ---------------- */


void app_main(void)
{
    puf_device_capture();

    /*
     * NVS holds the signed PUF helper record (namespace "puf") and the anti-rollback floor
     * (ota/max_ver). Erasing it would destroy the device identity and reopen downgrades,
     * so we never auto-erase here (the ESP-IDF example does; we deliberately do not).
     * NO_FREE_PAGES / NEW_VERSION_FOUND means the partition is full or was written by a
     * newer NVS format: stop with a clear message and let an operator decide (back up,
     * then re-provision over USB). I2 plan: move puf/ and ota/ to a dedicated read-only
     * NVS partition so app data can never crowd them out.
     */
    esp_err_t result = nvs_flash_init();

    if (result == ESP_ERR_NVS_NO_FREE_PAGES ||
        result == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_LOGE(TAG, "NVS init failed: %s. NOT erasing: NVS holds the PUF helper record "
                      "and ota/max_ver. Back up the nvs partition and re-provision over "
                      "USB (see README, 'NVS recovery'). Halting.",
                 esp_err_to_name(result));
        /* Stay up (no reset loop, no erase) so the log can be read over USB. The
         * still-PENDING_VERIFY image of a fresh OTA rolls back on the next reset. */
        for (;;) {
            vTaskDelay(pdMS_TO_TICKS(60000));
        }
    }

    ESP_ERROR_CHECK(result);

    psa_status_t crypto_status = psa_crypto_init();

    if (crypto_status != PSA_SUCCESS) {
        ESP_LOGE(TAG, "PSA Crypto initialization failed: %d",
                 (int)crypto_status);
        return;
    }

    const puf_device_cfg_t puf_cfg = {
        .hwid = HARDWARE_ID,
        .record_pubkey = provisioning_public_key,
        .record_pubkey_len = sizeof(provisioning_public_key),
        .require_signed = (PUF_ENROLL_MODE == 0),
        .auto_enroll = (PUF_ENROLL_MODE != 0),
        .accept_deep_sleep_wake = true,
    };
    puf_device_init(&puf_cfg);

    #if PUF_DS_EXPERIMENT
    if (s_ds_round < 10) {
        uint64_t sec = (s_ds_round < 5) ? 1 : 5;
        s_ds_round++;
        ESP_LOGW(TAG, "[PUF_DS] round %d: state %s, deep sleep %u s", s_ds_round,
                 puf_device_state_str(puf_device_state()), (unsigned)sec);
        puf_device_wipe_secrets();
        esp_deep_sleep(sec * 1000000ULL);
    }
    ESP_LOGW(TAG, "[PUF_DS] experiment done");
    #endif

    ESP_LOGI(TAG, "Secure IoT device starting");
    if (s_i1_owner != CURRENT_FIRMWARE_VERSION) {   /* deep-sleep wake into a new image (OTA) */
        s_i1_owner = CURRENT_FIRMWARE_VERSION;
        s_i1_round = 0;
    }
    ESP_LOGI(TAG, "[I1] boot fw=%d reset=%s puf=%s ds_round=%d", CURRENT_FIRMWARE_VERSION,
             i1_reset_str(esp_reset_reason()), puf_device_state_str(puf_device_state()), s_i1_round);

    #if PQC_SELFTEST
    /* A2: failure is logged, not fatal; the classical OTA path below does not use PQC yet. */
    if (pqc_selftest_run() != 0) {
        ESP_LOGE(TAG, "PQC self-test FAILED (Gate A2)");
    }
    #endif

    #if PQC_A3_SELFTEST
    if (pqc_client_vectors_selftest() != 0) {
        ESP_LOGE(TAG, "PQC session/manifest vector self-test FAILED (Gate A3/A4)");
    }
    #endif

    /* Public identity (device_id; full [PQC_EK] block with PQC_PROVISION=1). */
    if (puf_device_state() == PUF_STATE_READY) {
        pqc_client_print_identity(PQC_PROVISION);
    }
    ESP_LOGI(TAG, "Compiled firmware version: %d",
             CURRENT_FIRMWARE_VERSION);

    if (!verify_ecdsa_signature()) {
        ESP_LOGE(TAG, "Cryptographic self-test failed");
        return;
    }

    ESP_LOGI(TAG, "PASS: ECDSA self-tests completed");

    /*
     * The crypto self-test passed. Confirm a trial image before
     * proceeding, so a later Wi-Fi outage does not cause rollback.
     */
    #if OTA_TEST_NO_CONFIRM
    /* Gate A4 rollback test ONLY: never confirm, so the next reset rolls back. */
    ESP_LOGW(TAG, "OTA_TEST_NO_CONFIRM: image left PENDING_VERIFY (rollback test)");
    #else
    confirm_running_firmware();
    #endif
    pqc_client_note_confirmed(CURRENT_FIRMWARE_VERSION);   /* NVS ota/max_ver (A4) */

    if (WIFI_SSID[0] == '\0') {
        ESP_LOGE(TAG, "Wi-Fi not configured (CONFIG_SECURE_IOT_WIFI_SSID is empty); "
                      "run 'make config' and rebuild. Skipping OTA check");
        return;
    }

    if (connect_wifi() != ESP_OK) {
        ESP_LOGE(TAG, "Wi-Fi unavailable; skipping OTA check");
        return;
    }

    #if PQC_SELFTEST
    pqc_selftest_log_heap("after_wifi");
    #endif

#if CONFIG_SECURE_IOT_REMOTE_LOG
    enable_remote_logging();
#endif

    ESP_LOGI(TAG, "========== OTA SESSION START ==========");
    ESP_LOGI(TAG, "Compiled firmware version: %d",
            CURRENT_FIRMWARE_VERSION);

    #if PQC_OTA_ENABLE
    const pqc_client_cfg_t pqc_cfg = {
        .server_url = PQC_SERVER_URL,
        .hardware_id = HARDWARE_ID,
        .current_version = CURRENT_FIRMWARE_VERSION,
        .server_mldsa_pk = server_mldsa_pk,
        .vendor_mldsa_pk = vendor_mldsa_pk,
        .vendor_key_id = vendor_mldsa_key_id,
        .vendor_ecdsa_pub65 = vendor_public_key,
        .require_ecdsa = true,
        .install = PQC_OTA_INSTALL,
        .i1_clone_sim = false,
    };
    #if PQC_HS_LOOP > 0
    {
        pqc_client_cfg_t dry = pqc_cfg;
        dry.install = false;
        int ok = 0;
        for (int i = 1; i <= PQC_HS_LOOP; i++) {
            pqc_ota_result_t r = pqc_client_run(&dry);
            ok += (r == PQC_OTA_NO_UPDATE || r == PQC_OTA_DRY_RUN_OK);
            ESP_LOGI(TAG, "[PQC_LOOP] %d/%d %s free_internal=%u", i, PQC_HS_LOOP,
                     pqc_ota_result_str(r),
                     (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
            vTaskDelay(pdMS_TO_TICKS(21000));   /* also before the normal session below */
        }
        ESP_LOGI(TAG, "[PQC_LOOP] DONE %d/%d sessions OK", ok, PQC_HS_LOOP);
    }
    #endif
    pqc_ota_result_t pqc_result = pqc_client_run(&pqc_cfg);
    ESP_LOGI(TAG, "[I1] session result=%s free_internal=%u min_ever_internal=%u",
             pqc_ota_result_str(pqc_result),
             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));
    #if PQC_I1_CLONE_SIM
    if (pqc_result != PQC_OTA_INSTALLED && s_i1_round == 0) {
        pqc_client_cfg_t clone = pqc_cfg;
        clone.install = false;
        clone.i1_clone_sim = true;
        pqc_ota_result_t cr = pqc_client_run(&clone);
        ESP_LOGW(TAG, "[I1_CLONE] result=%s (expected ALERT after hs/finish alert 3)",
                 pqc_ota_result_str(cr));
    }
    #endif
    puf_device_wipe_secrets();   /* K_attest + KEM seed not needed after the session (P11) */
    if (pqc_result == PQC_OTA_INSTALLED) {
        /* A1 step 6: deep sleep gives a fresh PUF sample, esp_restart() would not (P8). */
        ESP_LOGW(TAG, "Deep sleep 1 s into the new firmware");
        vTaskDelay(pdMS_TO_TICKS(500));
        esp_deep_sleep(1000000ULL);
    }
    #if PQC_I1_DS_LOOP > 0
    if (s_i1_round < PQC_I1_DS_LOOP) {
        s_i1_round++;
        ESP_LOGW(TAG, "[I1_DS] wake %d/%d next: deep sleep 30 s (this session: %s)", s_i1_round,
                 PQC_I1_DS_LOOP, pqc_ota_result_str(pqc_result));
        vTaskDelay(pdMS_TO_TICKS(500));
        esp_deep_sleep(30ULL * 1000000ULL);
    }
    ESP_LOGI(TAG, "[I1_DS] DONE %d deep-sleep wakes", s_i1_round);
    #endif
    if (pqc_result == PQC_OTA_NO_UPDATE || pqc_result == PQC_OTA_DRY_RUN_OK) {
        result = ESP_OK;
    } else if (PQC_CLASSICAL_FALLBACK && pqc_ota_result_is_unavailable(pqc_result)) {
        ESP_LOGW(TAG, "PQC OTA unavailable (%s); classical manifest check",
                 pqc_ota_result_str(pqc_result));
        result = check_for_update();
    } else {
        ESP_LOGE(TAG, "PQC OTA failed (%s); no classical fallback after this",
                 pqc_ota_result_str(pqc_result));
        result = ESP_FAIL;
    }
    #else
    result = check_for_update();
    #endif

    if (result != ESP_OK) {
        ESP_LOGW(TAG, "OTA check failed; current firmware retained");
    } else {
        ESP_LOGI(TAG, "OTA check completed");
    }

    #if PQC_SELFTEST
    pqc_selftest_log_heap("after_ota_check");
    #endif

    ESP_LOGI(TAG, "Current application remains operational");
}
