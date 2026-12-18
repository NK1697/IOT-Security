# Track A2 runbook: PQC libraries + on-device self test (Gate A2)

**Contract:** `pqc/PQC_PUF_UPGRADE_PLAN.md` §1.2 A2 (sections 2 and 3 unchanged by this step).
**Date:** 2026-12-17. **Needs:** Gate A1 firmware state (require_signed=true, auto_enroll=false, accept_deep_sleep_wake=true), PSRAM off.

## 0. What was delivered and what is already verified

| Path (repo-relative) | What |
| --- | --- |
| `esp32s3/secure_iot_device/components/mlkem_native/` | mlkem-native **v2.1.0** (commit `4d69d6b0`), upstream `mlkem/` dir unmodified, ML-KEM-512, portable C, namespace `siot_mlkem512_*`, `-O2`. Config: `port/siot_mlkem_config.h`. Provenance: `VENDOR.md` |
| `esp32s3/secure_iot_device/components/mldsa_native/` | mldsa-native **v2.1.0** (commit `c9999d77`), ML-DSA-44, `MLD_CONFIG_REDUCE_RAM`, **verify-only** (no keygen/sign, so no RNG), namespace `siot_mldsa44_*`, `-O2` |
| `esp32s3/secure_iot_device/components/pqc_selftest/` | `pqc_selftest_vectors()` (portable core) + `pqc_selftest_run()` (static 32 KB task, pinned to core 1, per-op time/cycles/stack, wipes its stack). CMake refuses to build unless `server/pqc/vectors/pqc_vectors_lib.h` has sha256 `9c1529c6…` |
| `esp32s3/secure_iot_device/components/pqc_selftest/test/run_host_tests.sh` | host build of the same code against the same vectors |
| `tools/apply_a2_main_patch.py` | adds the self test to `main/main.c` + `main/CMakeLists.txt` (idempotent, saves `main.c.bak_a2`) |

Hooks, as the plan asks: `randombytes()` → `esp_fill_random()` (only the randomized ML-KEM keypair/enc use it), zeroize → `mbedtls_platform_zeroize()` in both libraries.

The self test runs: 3 ML-KEM-512 vectors (`keypair_derand` == ek/dk, `check_pk`, `enc_derand` == ct/ss, `dec` == ss, `dec(ct_tampered)` == implicit-reject ss), one randomized round trip (two RNG keypairs must differ, enc/dec agree), and 3 ML-DSA-44 verifies (valid accepted, bit-flipped sig refused, wrong ctx refused).

**Already verified in the cloud container (ESP-IDF v6.1 tag, xtensa gcc 15.2):**
- Host test: `PQC HOST SELFTEST PASSED`. A copy of the vectors with one implicit-reject byte changed and one `expect_valid` flipped gives exactly those 2 failures, so the test can fail.
- Your project (staged from the Mac, unchanged sdkconfig) builds with no warnings. Bootloader is still **21,312 B**, the same as Gate A1, so do **not** reflash it.
- App image: **928,224 B → 979,344 B (+51,120 B)**. By component: `mlkem_native` 13.3 KB, `mldsa_native` 12.1 KB, `pqc_selftest` 2.6 KB code + 21.2 KB vectors (flash), plus 39.0 KB `.bss` (32 KB task stack + 5.7 KB buffers). App partition still 38 % free.
- `.bss` ends at `0x3FCAB980`, far below the PUF window `0x3FCF4000`.
- The image boots in Espressif's QEMU (esp32s3): `[PQC_A2] RESULT PASS failures=0`. Peak stack (upper bound, includes ~0.6 KB of task frames + margin): keygen 10.1 KB, enc 12.8 KB, **dec 16.0 KB**, verify 12.2 KB, so the suggested task stack is **20 KB**. QEMU times are **not** real hardware times; the board run below gives those.

Not verified here: anything on the real board. That is the rest of this runbook.

```bash
export UART_PORT=/dev/cu.wchusbserialXXXXXXXXXXX
export PY=python3            # the Python that has esptool (IDF env)
REPO="$(git rev-parse --show-toplevel)"   # your clone
APP=$REPO/esp32s3/secure_iot_device
mkdir -p ~/pqc_a2
```

## 1. Host test on the Mac (1 min)
```bash
bash $APP/components/pqc_selftest/test/run_host_tests.sh
```
Expect `vectors: pqc_vectors_lib.h sha256 OK`, 13 `symbol: siot_…` lines and `PQC HOST SELFTEST PASSED`. If Apple Clang reports an error, paste the first one.

## 2. Check the main.c change
The patch was already applied in your repo (original kept as `main/main.c.bak_a2`). Running it again is harmless:
```bash
python3 $REPO/tools/apply_a2_main_patch.py $APP     # prints "already patched"
cd $REPO && git diff -- esp32s3/secure_iot_device/main/CMakeLists.txt
diff $APP/main/main.c.bak_a2 $APP/main/main.c
```
Expect four small hunks: `PQC_SELFTEST` define + include; `pqc_selftest_run()` right after `Secure IoT device starting` (a failure is logged, not fatal; ECDSA self-test, confirm and OTA are untouched); heap lines after Wi-Fi and after the OTA check; `pqc_selftest` in `REQUIRES`.

## 3. Build (app only)
```bash
cd $APP && idf.py build 2>&1 | tail -3
ls -l build/secure_iot_device.bin build/bootloader/bootloader.bin
idf.py size-components | grep -E "mlkem|mldsa|pqc_selftest"
```
Expect the app around 979 KB (your number differs by a few bytes from mine because of paths and git describe) and the bootloader still 21,312 B. Write down both app sizes (before: your last A1 build; after: this one).

## 4. Flash the app at ota_0 (same as A1; bootloader and NVS untouched)
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset \
  write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x20000 build/secure_iot_device.bin
```

## 5. Capture 3 cold boots
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a ~/pqc_a2/gate.log
```
Tap RESET, wait until the `after_ota_check` heap line (or `Current application remains operational`) appears, tap RESET again. 3 boots in total, then `Ctrl+]`.

```bash
grep -a "\[PQC_A2\]\|PUF: state\|fingerprint\|ECDSA self-tests" ~/pqc_a2/gate.log
```

## 6. Gate A2: pass criteria and the numbers to report

| Check | Pass |
| --- | --- |
| `[PQC_A2] RESULT PASS failures=0` | every boot |
| No `[PQC_A2] FAIL` lines, no Guru Meditation / `stack overflow in task pqc` | every boot |
| PUF still `READY`, fingerprint `e2db2c5068053172` | every boot (A2 must not disturb A1) |
| `PASS: ECDSA self-tests completed`, OTA check behaves as before | every boot |
| `heap at=after_wifi free_internal=` | **≥ 61,440** (60 KB) |

Report (paste the `[PQC_A2]` lines of one boot, and the ranges over 3):
- app size before/after and `size-components` lines for the three components
- per op at **160 MHz** (your sdkconfig default): `us_min/us_avg/us_max`, `cycles_max` for `kem_keygen_derand`, `kem_enc_derand`, `kem_dec`, `kem_dec_reject`, `kem_keygen_random`, `kem_enc_random`, `dsa_verify`. `us_max` is usually the first call (cold flash cache); `us_min` is the steady-state number.
- `task_stack used_peak` and `suggested`
- heap lines `before_selftest`, `after_selftest`, `after_wifi`, `after_ota_check`

## 7. Optional: the 240 MHz numbers the plan mentions
Your `sdkconfig` runs the CPU at 160 MHz. This is an app setting only (the bootloader and the PUF window are not affected). To measure at 240 MHz:
```bash
cd $APP && cp sdkconfig sdkconfig.pre240
idf.py menuconfig     # Component config > ESP System Settings > CPU frequency > 240 MHz
idf.py build && <flash command from step 4>     # capture one boot into ~/pqc_a2/gate240.log
```
`BEGIN … cpu_mhz=240` confirms it. Afterwards either keep 240 MHz (tell me, it raises current draw) or `cp sdkconfig.pre240 sdkconfig` and rebuild/flash.

## 8. If something goes wrong
- CMake `pqc_vectors_lib.h sha256 … is not the B0 reference`: the vectors in `server/pqc/vectors/` changed; restore the B0 file (`9c1529c6…`).
- `RESULT FAIL` with `FAIL mlkem512[i]: …` or `mldsa44-…`: paste the lines; host test from step 1 should then also be rerun.
- `stack overflow in task pqc` or `RESULT FAIL timeout`: set `PQC_SELFTEST_STACK_BYTES` at the top of `components/pqc_selftest/pqc_selftest_esp.c` to `(40 * 1024)`, rebuild and paste the log.
- `after_wifi` below 60 KB: paste all heap lines; the 32 KB static stack is the obvious lever (it can shrink to ~20 KB per the measured peak).
- Back out: set `#define PQC_SELFTEST 0` in `main.c` (libraries stay in the tree, nothing is linked), or restore `main/main.c.bak_a2` and remove `pqc_selftest` from `main/CMakeLists.txt`.

## 9. After Gate A2
Shrink the PQC task stack to the measured peak + 4 KB (expected 20 KB) when A3 creates the long-lived `pqc_session` task, and drop the KAT vectors from release builds (`PQC_SELFTEST 0`, saves ~24 KB flash and 39 KB RAM). B4's session vectors are ready for A3.
