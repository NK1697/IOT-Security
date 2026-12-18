# Phase 4a: app-side fuzzy extractor + NVS helper record (2026-12-12)

## 0. Review of your Phase 4 results
- **Handoff test: passed.** 5/5 boots gave the same bootloader and app hash. The heap map shows a clean 1 KB hole (`3FCF0000 +16 KiB`, then `3FCF4400 +15 KiB`). The app can read the production window untouched, so the fuzzy extractor runs in the app.
- **The 63-character third hash:** almost certainly a copy/paste slip. The checker compares the two strings exactly, and the app's `%02x` loop always prints 64 characters, so a real 63-char value couldn't produce MATCH. To confirm, every count should be 64:
  `grep -o "sha256([^)]*)=[0-9a-f]*" ~/puf_phase4/h2.log | awk -F= '{print length($2)}' | sort | uniq -c`
- **H1 stack:** `puf_sha256_block` uses `entry a1, 176`, well inside the ROM stack. Bootloader is 22,288 B (32 % free).
- **Reference FE on real data:** 79/79 (single-sample enrollment) and 65/65 (majority-of-15) reconstructions, worst 3 of 24 BCH errors per block. Corrected Phase 3a: n = 80 unique (58 room + 22 warm); the BER numbers didn't change.

## 1. What's in `components/puf_fe/`
| File | Role |
| --- | --- |
| `include/puf_fe.h`, `puf_fe.c` | Code-offset fuzzy extractor: repetition-5 + 2 × BCH(511,304,t=24), helper-record format, HKDF-SHA256, KCV, fingerprint, `K_attest`. Portable C, no IDF dependencies |
| `puf_bch.c/.h` | BCH encoder (LFSR) and decoder (Berlekamp–Massey + Chien). GF tables are built at first use (~3 KB static RAM) |
| `puf_sha256.c/.h` | Small SHA-256 / HMAC / HKDF, so the core is identical on host and device |
| `include/puf_device.h`, `puf_device.c` | ESP32-S3 glue: heap reservation of `0x3FCF4000–0x3FCF4400`, capture + immediate zeroize, reset-reason policy, NVS record (`puf`/`helper`, 775 B), first-boot auto-enroll (TRNG via `bootloader_random_enable`), PSA ECDSA check of the record signature, `K_attest` derivation |
| `test/` | Host tests (not compiled into firmware) |

**Verified here, on the host** (gcc, `-Wall -Wextra -Werror`, AddressSanitizer + UBSan):
- `test/host_test.c`: the C enrollment produces a record **bit-exact** with `fe_reference.py` (same RNG stream). `K_dev`, the fingerprint and `K_attest` match Python. All reconstruction vectors behave as expected, including 10 % noise and an undecodable case. Wrong hardware ID and bad header are rejected. 300 random BCH patterns with 0–24 errors are corrected.
- `test/device_mock_test.c` runs `puf_device.c` against mocked IDF APIs:
  - enroll on first boot, then the same `K_attest` on 5 noisy boots
  - window zeroized after capture
  - software reset → no key
  - unsigned record refused when `require_signed` is set; valid signature accepted; invalid one refused
  - **cloned flash on a different simulated chip → reconstruction FAILED, no key**

**Not verified yet:** an Xtensa build and on-device behavior. That's this runbook.

Design choices:
- **Never fatal:** if the PUF fails, the app keeps running and OTA still works. Only the state says no key.
- **Only power-on resets are used:** `ESP_RST_POWERON` / `ESP_RST_EXT`. RESET taps count as power-on, as Phase 2 showed. On software, panic, watchdog or brownout resets the window isn't fresh (we zeroed it last boot), so the state is `WARM_RESET`. After an OTA `esp_restart()` the new image has no PUF key until the next power cycle.
- **What gets printed:** only a public 8-byte fingerprint of `K_dev` (an HMAC under its own label), the error counts, and, at enrollment, the public helper body (`[PUF_BODY]`) so you can sign it later. `K_dev` is zeroized right after `K_attest` is derived. `K_attest` stays in RAM for the attestation phase.
- **Development defaults:** `auto_enroll = true`, `require_signed = false`. Production flips both (Phase 4b).

## 2. Integrate (host edits in your live repo)
```bash
cd $REPO/esp32s3/secure_iot_device
mkdir -p components && cp -R <downloaded>/components/puf_fe components/
```
1. **Remove the handoff-test app file.** Two reservations of the same range would conflict.
   - Delete `main/puf_handoff_check.c`.
   - Remove `"puf_handoff_check.c"` from `main/CMakeLists.txt` `SRCS`.
   - Remove `puf_handoff_check();` and its prototype from `main.c`.
2. `main/CMakeLists.txt`: add `puf_fe` to `REQUIRES`.
3. `main/main.c`:
   ```c
   #include "puf_device.h"          /* with the other includes */
   ...
   void app_main(void)
   {
       puf_device_capture();        /* MUST stay the first statement */

       esp_err_t result = nvs_flash_init();
       ...                          /* existing NVS + psa_crypto_init() code unchanged */

       /* right after the psa_crypto_init() success check: */
       const puf_device_cfg_t puf_cfg = {
           .hwid = HARDWARE_ID,
           .vendor_pubkey = vendor_public_key,
           .vendor_pubkey_len = sizeof(vendor_public_key),
           .require_signed = false,     /* development */
           .auto_enroll = true,         /* development */
       };
       (void)puf_device_init(&puf_cfg); /* never fatal */
       ESP_LOGI(TAG, "main_task stack high-water after PUF init: %u bytes",
                (unsigned)uxTaskGetStackHighWaterMark(NULL));

       ESP_LOGI(TAG, "Secure IoT device starting");
       ...
   ```
4. Leave the bootloader alone. The H1 hook printing `[PUF_HANDOFF] bl sha256…` is harmless; we turn it off before production.

## 3. Build and flash (app only)
```bash
idf.py build 2>&1 | tail -5
idf.py size-components | grep -E "puf_fe|Total"     # puf_fe should be a few KB
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset \
  write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x20000 build/secure_iot_device.bin
```
If the build fails, paste the first error. The most likely one is a header/REQUIRES name that differs in v6.1; the fix is one line.

## 4. On-device test (~5 min, cable stays plugged)
```bash
mkdir -p ~/puf_phase4a
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a ~/puf_phase4a/run.log
```
1. **Tap RESET once (enrollment boot).** Expect:
   - `PUF: no helper record: ENROLLING this chip`
   - `[PUF_BODY] BEGIN 711` … `[PUF_BODY] END` (public helper data; keep the log, Phase 4b signs it)
   - `PUF: key fingerprint xxxxxxxxxxxxxxxx`
   - `PUF: state: ENROLLED`
   - the stack high-water line, then the normal app (ECDSA self-tests, Wi-Fi retries)
2. **Tap RESET 10 more times**, waiting for the Wi-Fi retry line each time. Every boot should show:
   - `PUF: helper record is UNSIGNED (development only)`
   - `PUF: key reconstructed: BCH corrected a,b of 24 per block; N of 5110 raw bits` (expect N ≈ 250–320, a and b ≤ ~5)
   - **the same fingerprint as the enrollment boot**, and `state: READY`
3. `Ctrl+]`, then check:
   ```bash
   grep -o "key fingerprint [0-9a-f]*" ~/puf_phase4a/run.log | sort | uniq -c        # ONE line, count 11
   grep -o "BCH corrected [0-9]*,[0-9]* of 24 per block; [0-9]* of 5110" ~/puf_phase4a/run.log
   grep -E "PUF: state|high-water" ~/puf_phase4a/run.log | sort | uniq -c
   ```
4. Optional warm check: let it run 15 minutes, then 5 more taps. Same fingerprint expected.

**Paste back:** the three `grep` outputs, the build size line, and any `PUF:` error line. You don't need to paste the `[PUF_BODY]` lines; they're public, but there's no reason to spread them.

**Recovery:**
- App: reflash `~/puf_phase0/ota0.bin` at `0x20000` (same command).
- To force a fresh enrollment (dev only), erase the NVS partition: `$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 erase-region 0x9000 0x6000`. This also clears IDF's own NVS data (Wi-Fi driver settings); it is recreated on boot.

## 5. After this (Phase 4b → 5)
- **4b, signed helper record:** a host command signs the `[PUF_BODY]` from the enrollment log with `vendor_private.pem` (hardwareID‖body, ECDSA P-256), and a small provisioning path writes the 64-byte signature into the NVS record. Then switch to `require_signed = true` and `auto_enroll = false`.
- **5, attestation:** I recommend deriving a deterministic **P-256 device key pair** from `K_dev` (HKDF-based, rejection-sampled into range) and registering only its **public key** with the server at enrollment. The server then verifies signed challenges and stores no device secrets. An HMAC with `K_attest` would require the server to hold a copy of every device's key. This is a design decision for you; I'll put it on a card when we get there.
- **Before production:** set `PUF_HANDOFF_HASH 0` in the bootloader hook, plus Secure Boot V2 and JTAG lockdown (irreversible eFuses, your call), as in the original review.
