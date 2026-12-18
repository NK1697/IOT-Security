# Gate I1 runbook: hardware end to end + release build

Plan reference: `PQC_PUF_UPGRADE_PLAN.md` §1.4 I1. Gate I1 = full flow, clone test, cold-boot loop, with logs under `server/pqc/logs/`.

## 0. What is new, what is already covered

**Already proven in Gates A3/A4 (not repeated here):** registration from `[PQC_EK]` (device_id `f56263de5b7a2147616e6f37bc3faf6f`), v9 → v10 over PQC with deep-sleep restart and confirm, v11 rollback, 7/7 manifest/image negatives refused at the expected step, and the handshake tamper cases (modified/replayed ServerHello, wrong signer, record replay/reorder) through the on-device B4 vector run. That covers I1 items 2 and 3.

**What this runbook adds (I1 items 1, 4, 5 and the release image):**

| Step | Image | Delivered by | Proves |
| --- | --- | --- | --- |
| 1 | v11 `legacy` (classical only) → v12 `i1` | serial, then the **old text-manifest OTA** | migration from a pre-PQC image; what the PUF does after a classical `esp_restart()` |
| 2 | v12 `i1` | — | 20 cold boots, each PUF READY + full PQC handshake |
| 3 | v13 `i1-ds` | PQC OTA | clone simulation (Alert 3 at hs/finish) + 20 deep-sleep wakes, each a fresh PUF sample + handshake |
| 4 | v14 `release` | PQC OTA | final image: self tests and test switches off, classical fallback off |

**New code (host-tested and built here):**
- `components/pqc_session`: `pqc_client_cfg_t.i1_clone_sim` (test only). It claims the real device_id but decapsulates with a perturbed static seed, exactly what a clone with the wrong `K_dev` would do (same case as `mock_client.py` "clone: registered device_id, wrong K_dev → alert3@hs/finish"). Host test still 63 + 24 checks, 0 failures.
- `tools/apply_i1_main_patch.py`: adds `PQC_I1_CLONE_SIM`, `PQC_I1_DS_LOOP` and two log lines per boot: `[I1] boot fw= reset= puf= ds_round=` and `[I1] session result= free_internal= min_ever_internal=`. **Already applied to your `main.c`** (backup `main/main.c.bak_i1`).
- `tools/set_fw_profile.py`: sets every switch for a profile plus `CURRENT_FIRMWARE_VERSION`, so nothing is edited by hand. `--show` prints the current values.
- `tools/i1_report.py`: turns serial + server captures into `server/pqc/logs/I1_REPORT.md` with one row per boot and PASS/FAIL checks (`--selftest` passes).

**Builds here (ESP-IDF v6.1, your sdkconfig, no warnings):**

| Profile | Version | App size | `.bss` end |
| --- | --- | --- | --- |
| legacy | 11 | 940,832 B | 0x3FCA8F10 |
| i1 | 12 | 985,280 B | 0x3FCAE3E0 |
| i1-ds | 13 | 985,696 B | 0x3FCAE3E0 |
| release | 14 | 977,664 B (+49,440 vs pre-PQC 928,224) | 0x3FCAE3E0 |

Bootloader unchanged (21,312 B, do not reflash). QEMU boot of the release image: `[I1] boot fw=14 reset=POWERON ...`, ECDSA self tests pass (QEMU has no PUF data or Wi-Fi, so nothing further).

## Setup (same as A3/A4)
```bash
export UART_PORT=/dev/cu.wchusbserialXXXXXXXXXXX
export PY=python3
REPO="$(git rev-parse --show-toplevel)"   # your clone
APP=$REPO/esp32s3/secure_iot_device
SRV=$REPO/server/pqc
LOGS=$SRV/logs
mkdir -p ~/pqc_i1/empty $LOGS
cd $APP && $PY $REPO/tools/set_fw_profile.py $APP --show     # check the patch is in
$PY $REPO/tools/i1_report.py --selftest
```
Capture (tap RESET once, `Ctrl+]` when done): `$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a <logfile>`
Flash app only: `$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x20000 <bin>`
PQC server (terminal 1), always with `-u` and tee so the server log is kept:
```bash
cd $SRV && source ~/.venvs/secure-iot-pqc/bin/activate
python -u pqc_ota_server.py --release-dir <dir> 2>&1 | tee -a $LOGS/i1_server.log
```
Check `PQC_SERVER_URL`, `MANIFEST_URL` and `FIRMWARE_URL` in `main.c` still match the Mac's current IP before each build.

## 1. Migration: legacy v11 → v12 through the old classical OTA

1a. Build v12 (`i1`) first and sign it with the **old** classical tool (it signs `build/secure_iot_device.bin`):
```bash
cd $APP && $PY $REPO/tools/set_fw_profile.py $APP i1 --version 12 && idf.py build && cp build/secure_iot_device.bin ~/pqc_i1/v12.bin
cd $REPO && $PY server/sign_firmware.py 12
```
1b. Build the legacy v11 and flash it over serial. The board boots from ota_1 since A4, so clear otadata first (NVS, including the PUF helper record and `ota/max_ver`, is not touched):
```bash
cd $APP && $PY $REPO/tools/set_fw_profile.py $APP legacy --version 11 && idf.py build && cp build/secure_iot_device.bin ~/pqc_i1/v11_legacy.bin
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 erase-region 0xf000 0x2000
<flash ~/pqc_i1/v11_legacy.bin>
```
1c. Terminal 1: classical server `cd $REPO && $PY -u server/ota_http_server.py 2>&1 | tee -a $LOGS/i1_classical_server.log`. Terminal 2: PQC server on the empty dir (`--release-dir ~/pqc_i1/empty`). Capture to `$LOGS/i1_migration.log`, tap RESET once, let it run until v12 has finished its first session, then tap RESET once more and let that finish too.

Expected:
- v11: `[I1] boot fw=11 ...`, no `[PQC_OTA]` lines, classical manifest v12 accepted, download, `esp_restart()`.
- v12 first boot `reset=SW`: **record the `puf=` value.** This is the open question for field migration: after a warm `esp_restart()` the SRAM was not powered down. Either result is acceptable for the gate as long as nothing breaks: `READY` (then the PQC session runs) or `FAILED`/not READY (then `NO_KEY`, classical fallback, no update). A wrong key is not possible (KCV check).
- v12 second boot (RESET, cold): `puf=READY`, `[PQC] session open`, `reported v12 confirmed`, `check: {"update":false}`.
```bash
grep -a "\[I1\]\|PUF: state\|Compiled firmware version\|\[PQC\] session open\|reported\|classical\|esp_restart\|Restarting" $LOGS/i1_migration.log
```

## 2. Twenty cold boots on v12
PQC server stays on `~/pqc_i1/empty`. Capture to `$LOGS/i1_cold.log`. Tap RESET 20 times, **at least 30 s apart** (server limit 3 handshakes per minute), waiting each time for `[I1] session result=`. If you can, make 2 or 3 of them a real power cycle (unplug USB 10 s, replug, restart the capture); they show as `reset=POWERON`.
```bash
$PY $REPO/tools/i1_report.py --serial $LOGS/i1_cold.log --server $LOGS/i1_server.log --expect-cold 20 --out $LOGS/I1_REPORT_cold.md
```
Pass: 20 boots with PUF READY, one fingerprint (`e2db2c5068053172`), a handshake and `NO_UPDATE` on each, no crash, free internal heap ≥ 60 KB.

## 3. v13 over PQC: clone simulation + 20 deep-sleep wakes
```bash
cd $APP && $PY $REPO/tools/set_fw_profile.py $APP i1-ds --version 13 && idf.py build && cp build/secure_iot_device.bin ~/pqc_i1/v13_ds.bin
cd $SRV && source ~/.venvs/secure-iot-pqc/bin/activate
python sign_manifest_v2.py sign --bin ~/pqc_i1/v13_ds.bin --version 13 --build-id "$(git -C $REPO rev-parse --short HEAD)-i1ds" --out ~/pqc_i1/rel_v13
```
Serve `~/pqc_i1/rel_v13`, capture to `$LOGS/i1_ds.log`, tap RESET **once** and leave it alone for ~20 minutes until `[I1_DS] DONE 20`. What happens: v12 installs v13 → deep sleep 1 s → v13 first boot: normal session (no update), then one clone-simulation handshake (`[I1_CLONE] simulating a clone ...`, `hs/finish alert 3`, `[I1_CLONE] result=ALERT`; the server logs `BAD ClientFinished ... (clone or wrong K_dev)`), then 20 deep sleeps of 30 s, each wake a full handshake. Do not tap RESET afterwards: a cold boot of v13 starts the whole loop again.
```bash
$PY $REPO/tools/i1_report.py --serial $LOGS/i1_ds.log --server $LOGS/i1_server.log --expect-ds 20 --expect-clone --out $LOGS/I1_REPORT_ds.md
sqlite3 $SRV/state/registry.sqlite3 "select hex(device_id), at, reason from hs_failures order by at desc limit 5"
```
Pass: clone refused at hs/finish on both sides, ≥ 20 deep-sleep wakes with PUF READY + handshake + `NO_UPDATE`, same fingerprint, no crash.

The clone case here is the last line of defence only. A real clone with a copied NVS record fails earlier, at the v2 record signature (MAC mismatch, `BAD_RECORD`), which Gate A1 showed for a tampered record. With a second ESP32-S3 you can show it directly (optional): `esptool read-flash 0x9000 0x6000 ~/pqc_i1/nvs_A.bin` on this board, flash board B with the same app, `write-flash 0x9000 ~/pqc_i1/nvs_A.bin`, boot B: expect `PUF: state: BAD_RECORD` (or `FAILED`) and no `[PQC] session open`. Never write board B's NVS back to this board.

## 4. Release image v14 over PQC
```bash
cd $APP && $PY $REPO/tools/set_fw_profile.py $APP release --version 14 && idf.py build && cp build/secure_iot_device.bin ~/pqc_i1/v14_release.bin
cd $SRV && python sign_manifest_v2.py sign --bin ~/pqc_i1/v14_release.bin --version 14 --build-id "$(git -C $REPO rev-parse --short HEAD)-rel" --out ~/pqc_i1/rel_v14
```
Serve `~/pqc_i1/rel_v14`, capture to `$LOGS/i1_release.log`, tap RESET once (v13 cold boot installs v14 before any clone/deep-sleep code runs), then after v14 has confirmed and reported, tap RESET twice more (30 s apart). Last, **stop the PQC server** and tap RESET once: v14 must log `PQC OTA failed (NET); no classical fallback after this` and keep running v14 (no classical check).
```bash
grep -a "\[I1\]\|\[PQC_OTA\] PASS\|reported\|check:\|PQC OTA failed\|classical" $LOGS/i1_release.log
cd $SRV && python register_device.py list
```
Pass: v14 installed via PQC, PUF READY, confirmed, `max_ver` 14 on device and server, no update offered after, fallback off.

After this the board runs the release image. `main.c` is left on the `release` profile, v14.

## 5. Logs and what to send back
Before committing `server/pqc/logs/`, check the serial logs for anything private: `grep -a -i -n "ssid\|pass" $LOGS/*.log` and delete such lines if any appear. The rest (device_id, fingerprint, session ids) is public.
Send back: step 1 grep (especially the `puf=` value of the `reset=SW` boot), the RESULT and Checks sections of the three reports, the `hs_failures` rows, the step 4 grep, `register_device.py list`.

## 6. Notes and open items for I2
- **Field migration needs serial access anyway.** OTA cannot install the PUF hook bootloader or provision the signed helper record. A real v7/v8 unit needs one serial session (bootloader + `puf_provision.py` + registration) before the classical OTA to the first PQC image is useful. Step 1 proves the app side only.
- **`nvs_flash_erase()` on `ESP_ERR_NVS_NO_FREE_PAGES` / `NEW_VERSION_FOUND`** in `app_main` would delete the PUF helper record (and `ota/max_ver`): the device would lose its PQC identity until re-provisioned. Recommend for I2: never auto-erase; or move the helper record to its own read-only NVS partition.
- In the `i1`/`i1-ds` images (fallback on), an Alert 3 is still treated as "PQC unavailable" and the classical path runs. That does not install anything unsigned, but it is a downgrade of the channel; the `release` profile has fallback off, so it does not apply there.
- The A3 soak showed free internal heap 176,616 → 173,948 B over 20 sessions in one boot. Steps 2 and 3 reboot between sessions, so they do not test that. If you want to close it: any test image with `#define PQC_HS_LOOP 50` (about 18 min), then check that the `[PQC_LOOP]` free_internal values flatten out.
- I2 (separate decision): Secure Boot V2, flash encryption, JTAG off, optional eFuse anti-rollback (`security_version` is already in manifest v2), second board for inter-device PUF distance.
