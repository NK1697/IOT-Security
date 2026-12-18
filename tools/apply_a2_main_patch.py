#!/usr/bin/env python3
"""Track A2: wire pqc_selftest into main/main.c and main/CMakeLists.txt (idempotent).

Usage: python3 apply_a2_main_patch.py <path-to>/esp32s3/secure_iot_device
"""
import pathlib, sys

root = pathlib.Path(sys.argv[1])
main_c = root / "main" / "main.c"
cmake = root / "main" / "CMakeLists.txt"
s = main_c.read_text()
if "pqc_selftest.h" in s:
    print("main.c: already patched")
else:
    def sub(old, new, count=1):
        global s
        if s.count(old) != count:
            sys.exit(f"main.c: expected {count}x {old!r}, found {s.count(old)}; patch by hand (see runbook)")
        s = s.replace(old, new)

    sub('#define PUF_DS_EXPERIMENT 0\n',
        '#define PUF_DS_EXPERIMENT 0\n'
        '\n'
        '/* Track A2: on-device PQC known-answer test + timing/stack/heap report ([PQC_A2] lines).\n'
        ' * Set PQC_SELFTEST to 0 here to leave it out of a release image. */\n'
        '#ifndef PQC_SELFTEST\n'
        '#define PQC_SELFTEST 1\n'
        '#endif\n'
        '#if PQC_SELFTEST\n'
        '#include "pqc_selftest.h"\n'
        '#endif\n')
    sub('    ESP_LOGI(TAG, "Secure IoT device starting");\n',
        '    ESP_LOGI(TAG, "Secure IoT device starting");\n'
        '\n'
        '    #if PQC_SELFTEST\n'
        '    /* A2: failure is logged, not fatal; the classical OTA path below does not use PQC yet. */\n'
        '    if (pqc_selftest_run() != 0) {\n'
        '        ESP_LOGE(TAG, "PQC self-test FAILED (Gate A2)");\n'
        '    }\n'
        '    #endif\n')
    sub('    enable_remote_logging();\n',
        '    #if PQC_SELFTEST\n'
        '    pqc_selftest_log_heap("after_wifi");\n'
        '    #endif\n'
        '\n'
        '    enable_remote_logging();\n')
    sub('    ESP_LOGI(TAG, "Current application remains operational");\n',
        '    #if PQC_SELFTEST\n'
        '    pqc_selftest_log_heap("after_ota_check");\n'
        '    #endif\n'
        '\n'
        '    ESP_LOGI(TAG, "Current application remains operational");\n')
    backup = main_c.with_name("main.c.bak_a2")
    if not backup.exists():
        backup.write_text(main_c.read_text())
        print(f"main.c: original saved as {backup.name}")
    main_c.write_text(s)
    print("main.c: patched")

c = cmake.read_text()
if "pqc_selftest" in c:
    print("main/CMakeLists.txt: already patched")
else:
    if c.count("        puf_fe\n") != 1:
        sys.exit("main/CMakeLists.txt: could not find the 'puf_fe' REQUIRES line; add pqc_selftest by hand")
    cmake.write_text(c.replace("        puf_fe\n", "        puf_fe\n        pqc_selftest\n"))
    print("main/CMakeLists.txt: patched")
