#!/usr/bin/env python3
"""Track A3/A4: wire pqc_session (PQC handshake + manifest v2 OTA) into main/main.c and
main/CMakeLists.txt. Idempotent; run after apply_a2_main_patch.py. Saves main.c.bak_a3a4.

Usage: python3 apply_a3a4_main_patch.py <path-to>/esp32s3/secure_iot_device
"""
import pathlib, sys

root = pathlib.Path(sys.argv[1])
main_c = root / "main" / "main.c"
cmake = root / "main" / "CMakeLists.txt"
s = main_c.read_text()

if "pqc_client.h" in s:
    print("main.c: already patched (A3/A4)")
else:
    if "pqc_selftest.h" not in s:
        sys.exit("main.c: run apply_a2_main_patch.py first")

    def sub(old, new):
        global s
        n = s.count(old)
        if n != 1:
            sys.exit(f"main.c: expected 1x {old!r}, found {n}; patch by hand (see runbook)")
        s = s.replace(old, new)

    sub('#if PQC_SELFTEST\n#include "pqc_selftest.h"\n#endif\n',
        '#if PQC_SELFTEST\n#include "pqc_selftest.h"\n#endif\n'
        '\n'
        '/* Tracks A3/A4: PQC handshake (ML-KEM-512 + ML-DSA-44) and manifest v2 OTA over port 8001.\n'
        ' * PQC_OTA_ENABLE        1: try the PQC session first (pqc_session component)\n'
        ' * PQC_CLASSICAL_FALLBACK 1: if PQC is UNAVAILABLE (no PUF key this boot, server down, device\n'
        ' *                          not registered) use the old text-manifest flow. Never after an\n'
        ' *                          authentication failure. Set 0 once every device runs >= v10 (P14).\n'
        ' * PQC_PROVISION         1: print the [PQC_EK] block for register_device.py (one-time).\n'
        ' * PQC_A3_SELFTEST       1: run the B4/B2 interop vectors on the device (PSA backend).\n'
        ' * PQC_OTA_INSTALL       0: dry run (verify the manifest, never write flash).\n'
        ' * PQC_HS_LOOP           N>0: Gate A3 soak: N dry-run sessions, 21 s apart (server limit 3/min),\n'
        ' *                          heap logged after each; then the normal flow continues. */\n'
        '#ifndef PQC_OTA_ENABLE\n#define PQC_OTA_ENABLE 1\n#endif\n'
        '#ifndef PQC_CLASSICAL_FALLBACK\n#define PQC_CLASSICAL_FALLBACK 1\n#endif\n'
        '#ifndef PQC_PROVISION\n#define PQC_PROVISION 0\n#endif\n'
        '#ifndef PQC_A3_SELFTEST\n#define PQC_A3_SELFTEST 1\n#endif\n'
        '#ifndef PQC_OTA_INSTALL\n#define PQC_OTA_INSTALL 1\n#endif\n'
        '#ifndef PQC_HS_LOOP\n#define PQC_HS_LOOP 0\n#endif\n'
        '#ifndef OTA_TEST_NO_CONFIRM\n#define OTA_TEST_NO_CONFIRM 0   /* Gate A4 rollback test build only */\n#endif\n'
        '#include "pqc_client.h"\n'
        '#include "esp_heap_caps.h"\n'
        '#include "server_mldsa_pk.h"\n'
        '#include "vendor_mldsa_pk.h"\n')

    sub('#define FIRMWARE_URL "http://192.0.2.10:8000/firmware.bin"\n',
        '#define FIRMWARE_URL "http://192.0.2.10:8000/firmware.bin"\n'
        '#define PQC_SERVER_URL "http://192.0.2.10:8001"   /* pqc_ota_server.py (B3) */\n')

    sub('    #if PQC_SELFTEST\n'
        '    /* A2: failure is logged, not fatal; the classical OTA path below does not use PQC yet. */\n'
        '    if (pqc_selftest_run() != 0) {\n'
        '        ESP_LOGE(TAG, "PQC self-test FAILED (Gate A2)");\n'
        '    }\n'
        '    #endif\n',
        '    #if PQC_SELFTEST\n'
        '    /* A2: failure is logged, not fatal; the classical OTA path below does not use PQC yet. */\n'
        '    if (pqc_selftest_run() != 0) {\n'
        '        ESP_LOGE(TAG, "PQC self-test FAILED (Gate A2)");\n'
        '    }\n'
        '    #endif\n'
        '\n'
        '    #if PQC_A3_SELFTEST\n'
        '    if (pqc_client_vectors_selftest() != 0) {\n'
        '        ESP_LOGE(TAG, "PQC session/manifest vector self-test FAILED (Gate A3/A4)");\n'
        '    }\n'
        '    #endif\n'
        '\n'
        '    /* Public identity (device_id; full [PQC_EK] block with PQC_PROVISION=1). */\n'
        '    if (puf_device_state() == PUF_STATE_READY) {\n'
        '        pqc_client_print_identity(PQC_PROVISION);\n'
        '    }\n')

    sub('    confirm_running_firmware();\n',
        '    #if OTA_TEST_NO_CONFIRM\n'
        '    /* Gate A4 rollback test ONLY: never confirm, so the next reset rolls back. */\n'
        '    ESP_LOGW(TAG, "OTA_TEST_NO_CONFIRM: image left PENDING_VERIFY (rollback test)");\n'
        '    #else\n'
        '    confirm_running_firmware();\n'
        '    #endif\n'
        '    pqc_client_note_confirmed(CURRENT_FIRMWARE_VERSION);   /* NVS ota/max_ver (A4) */\n')

    sub('    result = check_for_update();\n',
        '    #if PQC_OTA_ENABLE\n'
        '    const pqc_client_cfg_t pqc_cfg = {\n'
        '        .server_url = PQC_SERVER_URL,\n'
        '        .hardware_id = HARDWARE_ID,\n'
        '        .current_version = CURRENT_FIRMWARE_VERSION,\n'
        '        .server_mldsa_pk = server_mldsa_pk,\n'
        '        .vendor_mldsa_pk = vendor_mldsa_pk,\n'
        '        .vendor_key_id = vendor_mldsa_key_id,\n'
        '        .vendor_ecdsa_pub65 = vendor_public_key,\n'
        '        .require_ecdsa = true,\n'
        '        .install = PQC_OTA_INSTALL,\n'
        '    };\n'
        '    #if PQC_HS_LOOP > 0\n'
        '    {\n'
        '        pqc_client_cfg_t dry = pqc_cfg;\n'
        '        dry.install = false;\n'
        '        int ok = 0;\n'
        '        for (int i = 1; i <= PQC_HS_LOOP; i++) {\n'
        '            pqc_ota_result_t r = pqc_client_run(&dry);\n'
        '            ok += (r == PQC_OTA_NO_UPDATE || r == PQC_OTA_DRY_RUN_OK);\n'
        '            ESP_LOGI(TAG, "[PQC_LOOP] %d/%d %s free_internal=%u", i, PQC_HS_LOOP,\n'
        '                     pqc_ota_result_str(r),\n'
        '                     (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));\n'
        '            vTaskDelay(pdMS_TO_TICKS(21000));   /* also before the normal session below */\n'
        '        }\n'
        '        ESP_LOGI(TAG, "[PQC_LOOP] DONE %d/%d sessions OK", ok, PQC_HS_LOOP);\n'
        '    }\n'
        '    #endif\n'
        '    pqc_ota_result_t pqc_result = pqc_client_run(&pqc_cfg);\n'
        '    puf_device_wipe_secrets();   /* K_attest + KEM seed not needed after the session (P11) */\n'
        '    if (pqc_result == PQC_OTA_INSTALLED) {\n'
        '        /* A1 step 6: deep sleep gives a fresh PUF sample, esp_restart() would not (P8). */\n'
        '        ESP_LOGW(TAG, "Deep sleep 1 s into the new firmware");\n'
        '        vTaskDelay(pdMS_TO_TICKS(500));\n'
        '        esp_deep_sleep(1000000ULL);\n'
        '    }\n'
        '    if (pqc_result == PQC_OTA_NO_UPDATE || pqc_result == PQC_OTA_DRY_RUN_OK) {\n'
        '        result = ESP_OK;\n'
        '    } else if (PQC_CLASSICAL_FALLBACK && pqc_ota_result_is_unavailable(pqc_result)) {\n'
        '        ESP_LOGW(TAG, "PQC OTA unavailable (%s); classical manifest check",\n'
        '                 pqc_ota_result_str(pqc_result));\n'
        '        result = check_for_update();\n'
        '    } else {\n'
        '        ESP_LOGE(TAG, "PQC OTA failed (%s); no classical fallback after this",\n'
        '                 pqc_ota_result_str(pqc_result));\n'
        '        result = ESP_FAIL;\n'
        '    }\n'
        '    #else\n'
        '    result = check_for_update();\n'
        '    #endif\n')

    backup = main_c.with_name("main.c.bak_a3a4")
    if not backup.exists():
        backup.write_text(main_c.read_text())
        print(f"main.c: original saved as {backup.name}")
    main_c.write_text(s)
    print("main.c: patched (A3/A4)")

c = cmake.read_text()
if "pqc_session" in c:
    print("main/CMakeLists.txt: already patched (A3/A4)")
else:
    if c.count("        pqc_selftest\n") != 1:
        sys.exit("main/CMakeLists.txt: 'pqc_selftest' REQUIRES line not found; run the A2 patch first")
    cmake.write_text(c.replace("        pqc_selftest\n", "        pqc_selftest\n        pqc_session\n"))
    print("main/CMakeLists.txt: patched (A3/A4)")
