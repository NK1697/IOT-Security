#!/usr/bin/env python3
"""Gate I1: add the integration-test switches and log lines to main/main.c.
Idempotent; run after apply_a3a4_main_patch.py. Saves main.c.bak_i1.

Adds:
  PQC_I1_CLONE_SIM 1  after the normal PQC session of a cold boot, run ONE extra handshake as a
                      simulated clone (same public device_id, perturbed static KEM seed, i.e. the
                      wrong K_dev). Expected: server Alert 3 at hs/finish.
  PQC_I1_DS_LOOP N    after the session, deep sleep 30 s and repeat, N wakes in total. Every wake is
                      a fresh PUF sample + a full handshake (deep-sleep restart path, A1 step 6).
  [I1] boot ...       one line per boot: reset reason, PUF state, deep-sleep round.
  [I1] session ...    one line per boot: PQC result + free internal heap after the session.

Usage: python3 apply_i1_main_patch.py <path-to>/esp32s3/secure_iot_device
"""
import pathlib, sys

root = pathlib.Path(sys.argv[1])
main_c = root / "main" / "main.c"
s = main_c.read_text()

if "PQC_I1_CLONE_SIM" in s:
    print("main.c: already patched (I1)")
    sys.exit(0)
if "pqc_client.h" not in s:
    sys.exit("main.c: run apply_a3a4_main_patch.py first")
orig = s


def sub(old, new):
    global s
    n = s.count(old)
    if n != 1:
        sys.exit(f"main.c: expected 1x {old!r}, found {n}; patch by hand (see docs/PQC_I1_RUNBOOK.md)")
    s = s.replace(old, new)


sub('#include "pqc_client.h"\n',
    '/* Gate I1 test switches. Both must be 0 in a release image (tools/set_fw_profile.py release).\n'
    ' * PQC_I1_CLONE_SIM 1: on a cold boot, one extra handshake as a simulated clone (wrong K_dev,\n'
    ' *                     same device_id); the server must answer Alert 3 at hs/finish.\n'
    ' * PQC_I1_DS_LOOP   N: after the session, deep sleep 30 s and repeat: N wakes, each a fresh\n'
    ' *                     PUF sample + full handshake. 30 s keeps us under the 3 hs/min limit. */\n'
    '#ifndef PQC_I1_CLONE_SIM\n#define PQC_I1_CLONE_SIM 0\n#endif\n'
    '#ifndef PQC_I1_DS_LOOP\n#define PQC_I1_DS_LOOP 0\n#endif\n'
    '#include "pqc_client.h"\n')

sub('#if PUF_DS_EXPERIMENT\nstatic RTC_DATA_ATTR int s_ds_round;\n#endif\n',
    '#if PUF_DS_EXPERIMENT\nstatic RTC_DATA_ATTR int s_ds_round;\n#endif\n'
    '/* Gate I1 deep-sleep round counter: kept over deep sleep, back to 0 on any other reset. */\n'
    'static RTC_DATA_ATTR int s_i1_round;\n'
    'static RTC_DATA_ATTR int s_i1_owner;   /* firmware version that owns s_i1_round */\n'
    '\n'
    'static const char *i1_reset_str(esp_reset_reason_t r)\n'
    '{\n'
    '    switch (r) {\n'
    '    case ESP_RST_POWERON:   return "POWERON";\n'
    '    case ESP_RST_EXT:       return "EXT";\n'
    '    case ESP_RST_SW:        return "SW";\n'
    '    case ESP_RST_PANIC:     return "PANIC";\n'
    '    case ESP_RST_INT_WDT:   return "INT_WDT";\n'
    '    case ESP_RST_TASK_WDT:  return "TASK_WDT";\n'
    '    case ESP_RST_WDT:       return "WDT";\n'
    '    case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";\n'
    '    case ESP_RST_BROWNOUT:  return "BROWNOUT";\n'
    '    case ESP_RST_USB:       return "USB";\n'
    '    default:                return "OTHER";\n'
    '    }\n'
    '}\n')

sub('    ESP_LOGI(TAG, "Secure IoT device starting");\n',
    '    ESP_LOGI(TAG, "Secure IoT device starting");\n'
    '    if (s_i1_owner != CURRENT_FIRMWARE_VERSION) {   /* deep-sleep wake into a new image (OTA) */\n'
    '        s_i1_owner = CURRENT_FIRMWARE_VERSION;\n'
    '        s_i1_round = 0;\n'
    '    }\n'
    '    ESP_LOGI(TAG, "[I1] boot fw=%d reset=%s puf=%s ds_round=%d", CURRENT_FIRMWARE_VERSION,\n'
    '             i1_reset_str(esp_reset_reason()), puf_device_state_str(puf_device_state()), s_i1_round);\n')

sub('        .install = PQC_OTA_INSTALL,\n    };\n',
    '        .install = PQC_OTA_INSTALL,\n        .i1_clone_sim = false,\n    };\n')

# Clone simulation must run before puf_device_wipe_secrets() (it needs the KEM seed).
sub('    pqc_ota_result_t pqc_result = pqc_client_run(&pqc_cfg);\n'
    '    puf_device_wipe_secrets();',
    '    pqc_ota_result_t pqc_result = pqc_client_run(&pqc_cfg);\n'
    '    ESP_LOGI(TAG, "[I1] session result=%s free_internal=%u min_ever_internal=%u",\n'
    '             pqc_ota_result_str(pqc_result),\n'
    '             (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),\n'
    '             (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL));\n'
    '    #if PQC_I1_CLONE_SIM\n'
    '    if (pqc_result != PQC_OTA_INSTALLED && s_i1_round == 0) {\n'
    '        pqc_client_cfg_t clone = pqc_cfg;\n'
    '        clone.install = false;\n'
    '        clone.i1_clone_sim = true;\n'
    '        pqc_ota_result_t cr = pqc_client_run(&clone);\n'
    '        ESP_LOGW(TAG, "[I1_CLONE] result=%s (expected ALERT after hs/finish alert 3)",\n'
    '                 pqc_ota_result_str(cr));\n'
    '    }\n'
    '    #endif\n'
    '    puf_device_wipe_secrets();')

sub('        esp_deep_sleep(1000000ULL);\n    }\n',
    '        esp_deep_sleep(1000000ULL);\n    }\n'
    '    #if PQC_I1_DS_LOOP > 0\n'
    '    if (s_i1_round < PQC_I1_DS_LOOP) {\n'
    '        s_i1_round++;\n'
    '        ESP_LOGW(TAG, "[I1_DS] wake %d/%d next: deep sleep 30 s (this session: %s)", s_i1_round,\n'
    '                 PQC_I1_DS_LOOP, pqc_ota_result_str(pqc_result));\n'
    '        vTaskDelay(pdMS_TO_TICKS(500));\n'
    '        esp_deep_sleep(30ULL * 1000000ULL);\n'
    '    }\n'
    '    ESP_LOGI(TAG, "[I1_DS] DONE %d deep-sleep wakes", s_i1_round);\n'
    '    #endif\n')

backup = main_c.with_name("main.c.bak_i1")
if not backup.exists():
    backup.write_text(orig)
main_c.write_text(s)
print("main.c: I1 switches added (PQC_I1_CLONE_SIM, PQC_I1_DS_LOOP, [I1] lines); backup", backup.name)
