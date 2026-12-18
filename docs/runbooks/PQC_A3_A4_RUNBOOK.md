# Tracks A3 + A4 runbook: PQC handshake client and manifest v2 OTA (Gates A3, A4)

**Contract:** `pqc/PQC_PUF_UPGRADE_PLAN.md` §2–§3 (normative), `server/pqc/README_B2_B4.md` §4 (interop notes).
**Date:** 2026-12-17. **Builds on:** Gate A1 (PUF READY, fp `e2db2c5068053172`), Gate A2 (libraries, 3/3 boots PASS).

## 0. What was delivered and what is already verified

| Path (repo-relative) | What |
| --- | --- |
| `esp32s3/secure_iot_device/components/pqc_session/pqc_session.c` | **A3 portable core**: `pqc_derive_static` (§2 ek_static + device_id), ClientHello, ServerHello checks in order `sh_length → sh_header → server_sig` then both decaps, key schedule (TH, HKDF, 152-B OKM split), ClientFinished, ServerFinished `sf_length → sf_header → sf_session → server_finished`, AES-256-GCM records `rec_header → rec_seq → rec_auth`. Secrets (dk, ss, PRK, OKM, k_cf, k_sf) wiped right after use |
| `.../pqc_session/pqc_manifest.c` | **A4 portable core**: manifest v2 `length → format → target → key_id → mldsa → ecdsa → version → size`, then `digest` after download |
| `.../pqc_session/pqc_crypto_psa.c` | SHA-256, HMAC, AES-256-GCM, P-256 verify, RNG on PSA (S3 AES/SHA hardware) |
| `.../pqc_session/pqc_client_esp.c` | HTTP mapping §3.3, record streaming (one 4 KB record buffer, as §3.4 intends), OTA inside the session, NVS `ota/max_ver` + `ota/rep_ver`, `[PQC_EK]` print, all in **one static 24 KB task** (wiped after each use) |
| `.../pqc_session/test/` | host test (`run_host_tests.sh`), host-only crypto (software SHA/HMAC/GCM + micro-ecc v1.1 for P-256; never in firmware) |
| `tools/apply_a3a4_main_patch.py` | wires it into `main.c` (idempotent, saves `main/main.c.bak_a3a4`) |

**Verified in the cloud container (ESP-IDF v6.1, same tree as your Mac):**
- Host: `PQC SESSION/MANIFEST HOST TEST PASSED`: `pqc_session_vectors.h` (82867c93) reproduced byte for byte (ek_static, device_id, Msg1, TH, ss_s, ss_e, PRK, OKM, every split key, Msg3, all 4 c2s record bodies, all 7 s2c records decrypted to their plaintexts); all 14 device-side negatives refused **at the named step** (the 15th is the server's clone check); all 21 `manifest_vectors.h` (c8395d03) at the named step, plus the transcript's v10 manifest + 6000-B image. Breaking the code on purpose (wrong AAD direction, skipped seq check, wrong nonce, `<` instead of `<=` for the version) makes the test fail, so it can fail.
- Firmware builds with no warnings. In QEMU the same vectors run through the **PSA** backend: `[PQC_A3] RESULT PASS`, task stack peak **17.9 KB** (ML-KEM decaps + PSA), so the PQC task is **24 KB** (peak + 4 KB, plan rule; the 20 KB from A2 would leave only 2.5 KB headroom).
- Sizes: test firmware (A2 + A3 self tests on) **1,141,632 B**; release build (both self tests off) **984,528 B**, i.e. **+56,304 B** over your pre-PQC 928,224 B. `.bss` still ends far below `0x3FCF4000`.

**Not verified here:** anything over Wi-Fi with the real server. That is the rest of this runbook.

```bash
export UART_PORT=/dev/cu.wchusbserialXXXXXXXXXXX
export PY=python3
REPO="$(git rev-parse --show-toplevel)"   # your clone
APP=$REPO/esp32s3/secure_iot_device
SRV=$REPO/server/pqc
mkdir -p ~/pqc_a3 ~/pqc_a4
```
Capture command used below (tap RESET once, `Ctrl+]` when done):
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a <logfile>
```
Flash command used below (app only; bootloader stays 21,312 B):
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset \
  write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x20000 $APP/build/secure_iot_device.bin
```

## 1. Host test on the Mac (1 min)
```bash
bash $APP/components/pqc_session/test/run_host_tests.sh
bash $APP/components/pqc_selftest/test/run_host_tests.sh      # A2 still passes
```
Expect `PQC SESSION/MANIFEST HOST TEST PASSED` (63 + 24 checks, 0 failures).

## 2. The main.c change (already applied in your repo)
```bash
python3 $REPO/tools/apply_a3a4_main_patch.py $APP           # prints "already patched (A3/A4)"
diff $APP/main/main.c.bak_a3a4 $APP/main/main.c
```
What it does: flags block (all `#define`s near the top, see the comment there), `PQC_SERVER_URL` = `http://192.0.2.10:8001`, the A3/A4 vector self test after A2's, a `[PQC] device_id=` line each boot, `pqc_client_note_confirmed()` after `confirm_running_firmware()`, and the OTA decision:
- PQC session first. `INSTALLED` → wipe PUF secrets → `esp_deep_sleep(1 s)` (A1 result, fresh PUF on wake).
- If PQC was merely **unavailable** (`NO_KEY` on a warm boot, `NET` server down, `ALERT` e.g. unknown device) and `PQC_CLASSICAL_FALLBACK 1` → the old text-manifest check (port 8000) as before.
- Any **authentication** failure (bad server signature, bad Finished, bad record, manifest refused): no fallback.

`CURRENT_FIRMWARE_VERSION` is still **7** in your `main.c`. Steps 4 and 5 change it.

## 3. First boot: self tests + device id (no server needed)
```bash
cd $APP && idf.py build 2>&1 | tail -2 && <flash>
<capture> ~/pqc_a3/boot.log
grep -a "RESULT\|\[PQC\] device_id\|used_peak\|heap at=after_wifi\|PQC OTA" ~/pqc_a3/boot.log
```
Expect `[PQC_A2] RESULT PASS`, `[PQC_A3] RESULT PASS (session + manifest vectors, PSA backend)`, `vectors: task stack used_peak=` about 18 KB of 24576, `[PQC] device_id=<32 hex>`, and with no PQC server running `PQC OTA unavailable (NET); classical manifest check`. Please also send the `heap at=after_wifi` line (Gate A2 asked for it, the A3 buffers add ~42 KB of static RAM).

## 4. Gate A3: register the board, then 20 handshakes

**4a. One provisioning boot.** In `main.c` set `#define PQC_PROVISION 1`, build, flash, capture to `~/pqc_a3/provision.log`, set it back to `0`.
```bash
cd $SRV && source ~/.venvs/secure-iot-pqc/bin/activate
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 read-mac | grep -i mac   # base MAC, e.g. 02:00:00:00:00:01
python register_device.py add --log ~/pqc_a3/provision.log --mac 02:00:00:00:00:01 --fingerprint e2db2c5068053172
python register_device.py list          # your board: status active, max_ver 0
```
`register_device.py` refuses the import if the ek fails the FIPS 203 modulus check or the printed device_id does not match the ek.

**4b. Server with nothing to offer** (terminal 1; an empty release dir makes every check answer `{"update":false}`):
```bash
mkdir -p ~/pqc_a3/empty_release && cd $SRV && source ~/.venvs/secure-iot-pqc/bin/activate
python pqc_ota_server.py --port 8001 --release-dir ~/pqc_a3/empty_release
```

**4c. Soak.** In `main.c` set `#define PQC_HS_LOOP 20`, build, flash, capture to `~/pqc_a3/gate.log` (about 8 minutes: sessions are 21 s apart because the server allows 3 handshakes per minute per device), then set it back to `0`.
```bash
grep -a "\[PQC_LOOP\]\|session open\|used_peak\|refused\|alert" ~/pqc_a3/gate.log
```

| Gate A3 check | Pass |
| --- | --- |
| `[PQC_LOOP] DONE 20/20 sessions OK` | yes |
| `free_internal=` over the 20 `[PQC_LOOP]` lines | stable within ±1 KB (first vs last; one drop at #1 from lwIP/HTTP first use is normal) |
| `[PQC] session open ... total_ms= sh_process_ms=` | report the range (expect ML-DSA verify ~22 ms + 2 decaps ~16 ms + keygen, plus network) |
| `session: task stack used_peak=` | below 24576 with ≥ 4 KB left |
| server terminal | 20 handshakes, no `client_finished` failures |

Optional clone sanity now (full clone test is I1): `python register_device.py add --mock-kdev $(python -c "print('42'*32)") --mac 02:00:00:00:00:01` already exists from B4; a device whose PUF gives a different K_dev fails at `client_finished` on the server (Alert 3), which B4 already showed.

## 5. Gate A4: v9 → v10 over PQC, then rollback

**5a. Put v9 on the board.** In `main.c` set `#define CURRENT_FIRMWARE_VERSION 9`, build, flash, copy the image aside:
```bash
cd $APP && idf.py build && cp build/secure_iot_device.bin ~/pqc_a4/v9.bin && <flash>
```
(Serial flashing v9 is enough for A4. Shipping v9 through the old classical OTA is the I1 migration test.)

**5b. Build and sign v10** (a separate release dir so your B4 test `released.txt` is untouched):
```bash
cd $APP && sed -i '' 's/^#define CURRENT_FIRMWARE_VERSION 9$/#define CURRENT_FIRMWARE_VERSION 10/' main/main.c && idf.py build
cd $SRV && source ~/.venvs/secure-iot-pqc/bin/activate
python sign_manifest_v2.py sign --bin $APP/build/secure_iot_device.bin --version 10 \
  --build-id "$(git -C $REPO rev-parse --short HEAD)" --out ~/pqc_a4/rel_v10
python sign_manifest_v2.py verify --mf2 ~/pqc_a4/rel_v10/firmware.mf2 --bin ~/pqc_a4/rel_v10/firmware.bin --current-version 9
```

**5c. On-board negatives first (board still on v9, so nothing has raised max_ver yet).** The host thread added opt-in test flags to `pqc_ota_server.py` (`--no-self-check`, `--offer-any`, `--corrupt-image`, loud TEST MODE banner) and `make_tampered_releases.py` (README_B2_B4.md §5). Both are already in your repo.
```bash
cd $SRV && source ~/.venvs/secure-iot-pqc/bin/activate
python make_tampered_releases.py --from ~/pqc_a4/rel_v10 --out ~/pqc_a4/neg --current-version 9
```
Then for each case, start the server on that dir, tap RESET once (capture to `~/pqc_a4/neg.log`), stop the server:

| Case | Server command (terminal 1) | Board log must show |
| --- | --- | --- |
| mldsa-sig-bitflip | `python pqc_ota_server.py --no-self-check --release-dir ~/pqc_a4/neg/mldsa-sig-bitflip` | `manifest REFUSED at mldsa` |
| body-byte-flip | same with `.../body-byte-flip` | `REFUSED at mldsa` |
| ecdsa-sig-bitflip | `.../ecdsa-sig-bitflip` | `REFUSED at ecdsa` |
| wrong-target | `.../wrong-target` | `REFUSED at target` |
| wrong-key-id | `.../wrong-key-id` | `REFUSED at key_id` |
| version-equal-current | `--no-self-check --offer-any --release-dir .../version-equal-current` | `REFUSED at version` |
| corrupt image | `python pqc_ota_server.py --corrupt-image --release-dir ~/pqc_a4/rel_v10` | `PASS manifest v10`, `writing ...`, then `refused at digest` |

For the six manifest cases there must be **no** `writing ... to ota_1` line, and every boot must end with `Compiled firmware version: 9` still running and `PQC OTA failed (MANIFEST_REJECTED); no classical fallback`. For the corrupt image the download runs but the boot partition is not changed (`INSTALL_FAIL`, still v9 after RESET).
```bash
grep -a "REFUSED\|refused at\|writing\|PQC OTA failed\|Compiled firmware version" ~/pqc_a4/neg.log
```

**5d. Serve v10 and boot the v9 board** (terminal 1: `python pqc_ota_server.py --port 8001 --release-dir ~/pqc_a4/rel_v10`). Capture to `~/pqc_a4/ota.log`, tap RESET once and let it run through the deep-sleep wake and the first v10 boot, then tap RESET once more (third session) and stop.
```bash
grep -a "\[PQC_OTA\]\|\[PQC\] session open\|Compiled firmware version\|confirmed\|PUF: state\|Deep sleep" ~/pqc_a4/ota.log
```
Expected order: `PASS manifest v10 ... (ML-DSA-44 + ECDSA, N ms)` → `writing N bytes to ota_1` → `PASS digest` → `PASS v10 selected` → `Deep sleep 1 s` → (wake) `PUF: state: READY` → `Compiled firmware version: 10` → `PASS: New firmware confirmed valid` → `ota/max_ver 9 -> 10` (or `0 -> 10`) → `reported v10 confirmed: {"ok":true}` → `check: {"update":false}`. Third boot: `check: {"update":false}` again, no report.

**5e. Rollback test.** Build v11 with `#define CURRENT_FIRMWARE_VERSION 11` **and** `#define OTA_TEST_NO_CONFIRM 1`, sign it into `~/pqc_a4/rel_v11` (`--version 11`), serve that dir, RESET the v10 board: it installs v11 and deep-sleeps into it; v11 logs `OTA_TEST_NO_CONFIRM` and `running image still PENDING_VERIFY: ota/max_ver not raised`. **Stop the server now** (otherwise v10 would fetch v11 again after the rollback), tap RESET: the bootloader rolls back and `Compiled firmware version: 10` boots. Then set both defines back (10, 0).

| Gate A4 check | Pass |
| --- | --- |
| 5d sequence as above, PUF READY on the deep-sleep wake | yes |
| `ota/max_ver` = 10 and server `register_device.py list` shows max_ver 10 | yes |
| 5e: v11 never confirmed, RESET returns to v10, `ota/max_ver` still 10 | yes |
| 5c: 6 manifest negatives refused before any flash write, corrupt image refused at digest | yes |

## 6. What to send back
- Step 1 last lines; step 3 grep incl. `after_wifi` heap.
- Step 4: `register_device.py list` line for the board, the `[PQC_LOOP]` lines, `session open` timings, `used_peak`.
- Step 5: the 5c, 5d and 5e greps and `register_device.py list`.

## 7. Release settings afterwards
`PQC_SELFTEST 0`, `PQC_A3_SELFTEST 0` (saves ~150 KB flash and ~52 KB RAM), `PQC_HS_LOOP 0`, `OTA_TEST_NO_CONFIRM 0`, `PQC_PROVISION 0`. Keep `PQC_CLASSICAL_FALLBACK 1` only until every device runs ≥ v10, then 0 (P14).

After step 5 the board boots from **ota_1** (otadata points there). Serial flashing to `0x20000` then has no effect until you clear otadata (NVS, including the PUF record and `ota/max_ver`, is untouched by this):
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 erase-region 0xf000 0x2000
```

## 8. Notes and limits
- `device_id` is sent in clear in ClientHello (P13). ATTEST_CHAL/RESP is not implemented (the server has no K_attest), as in B3.
- The device trusts only the signed manifest: CTRL_RESP `ver/size` must equal the manifest or the update is refused; FW_END is informational; chunks must arrive in order with the expected offset.
- `PQC_OTA_INSTALL 0` gives a dry run (verify the manifest, never touch flash).
- If a boot is warm (e.g. after a crash), the PUF has no key: `NO_KEY`, and the classical fallback runs while it is enabled.
