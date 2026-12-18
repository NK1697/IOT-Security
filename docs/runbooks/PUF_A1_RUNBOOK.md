# Track A1: PUF finalization and KEM seed (2026-12-17)

Plan: `pqc/PQC_PUF_UPGRADE_PLAN.md` §1.2 A1, §2 (key hierarchy), §3.6 (record signature v2).
Deliverable: `puf_tools/puf_fe_component_a1.zip`. It contains `components/puf_fe/`, `bootloader_hook/sram_puf_hook.c`, `fe_reference.py`, `puf_provision.py`, `fe_vectors_a1.json` and this runbook.

## 0. What changed

| Area | Change |
| --- | --- |
| `puf_sha256.c/.h` | `puf_hkdf_expand(prk, info, ilen, okm, olen)`: RFC 5869 Expand for 1 ≤ L ≤ 8160, returns -1 on bad arguments. `puf_hkdf_expand32()` is now a wrapper around it, so its output is unchanged. HMAC is now incremental internally, and the output is the same. |
| `puf_fe.c/.h` | `puf_fe_kem_seed(k_dev, seed64)` computes `seed64 = HKDF-Expand(K_dev, "secure-iot/pqc/mlkem512/static/v1", 64)` in one call (T(1)‖T(2)). |
| `puf_device.c/.h` | `s_kem_seed[64]` is derived next to `s_k_attest` in `finish_key()`. New `puf_device_get_kem_seed()` and `puf_device_wipe_secrets()`. `puf_device_init()` also wipes secrets when it starts. |
| | Record signature is now **v2**: ECDSA-P256-SHA256 over `"secure-iot/puf-record/v2" ‖ base_MAC(6) ‖ hwid ‖ body(711)`, using the **provisioning** key. v1 signatures no longer verify. |
| | **API rename:** `cfg.vendor_pubkey/_len` → `cfg.record_pubkey/_len`. The old name no longer compiles, so you can't pass the vendor key by mistake. |
| | New `cfg.accept_deep_sleep_wake` (default false), used for the step 6 experiment. |
| | Prints public `[PUF_MAC]` (and `[PUF_BODY]`) when the record is unsigned or refused, so the host signs exactly what is stored. Also fixed an uninitialized `info` that was printed when reconstruction failed on a bad header. |
| `test/` | New HKDF and KEM-seed vectors. New MAC-binding, tamper, wrong-key, wrong-hwid, deep-sleep and wipe tests. New `espstub/esp_mac.h`. `espstub/heap_memory_layout.h` no longer uses the ELF `section(...)` attribute, which broke macOS Clang. New `run_host_tests.sh`. |
| `fe_reference.py` | `kem_seed()`, `record_msg_v2()`, `parse_mac()`. `sign_record`/`verify_record` now take `mac`. New vectors were added after the old ones, and the old vectors are **byte-identical**. New subcommand `kem-seed` takes a test K_dev only. |
| `puf_provision.py` (new) | `keygen`, `header`, `sign` (from a miniterm log), `verify`, `nvs` (good/unsigned/tampered image), `selftest`. It never opens the serial port. |
| `bootloader_hook/sram_puf_hook.c` | Handoff hook with `PUF_HANDOFF_HASH 0` and `PUF_DIAG_ENABLE_READ 0`. It prints only the `[PUF_HOOK]` line. |

`K_dev` does not change: the signature is not an input to HKDF. The fingerprint must stay `e2db2c5068053172`.

**Verified on the host (Linux, GCC 13 and Clang 18, `-Wall -Wextra -Werror`, plus ASan/UBSan on GCC):**
- `host_test`: all old checks pass (record bit-exact with Python, K_dev, fingerprint, K_attest, 5 reconstruction cases, BCH stress).
  - RFC 5869 Expand case 1 (L=42) and case 2 (L=82, 3 blocks) pass.
  - L=8160 is accepted. L=0 and L=8161 are refused.
  - `kem_seed` matches Python, both for the vector K_dev and for the B4 mock `0x42*32`.
- `device_mock_test`: 27 checks, including:
  - **record signed for MAC A refused on MAC B**
  - the C-built signed message hashes to the same SHA-256 as Python's `record_msg_v2()`
  - tampered body or signature, wrong provisioning key and wrong hwid are refused
  - cloned flash on another chip fails
  - deep sleep is refused by default, READY with fresh SRAM when the flag is on, and FAILED with retained zeros
  - `wipe_secrets` works
- macOS heap stub: with the **old** stub, `clang -target arm64-apple-macos13` reproduces the error *"mach-o section specifier requires a segment and section"*. The new stub compiles.
- `fe_reference.py selftest` passes. `puf_provision.py selftest` passes with real ECDSA: MAC A ok, MAC B refused, hwid, tamper, other key, and the old v1 signature refused. The NVS image builds with esp-idf-nvs-partition-gen 0.4.0.
- Checked against ESP-IDF `release/v6.1` headers: `esp_efuse_mac_get_default()` (esp_mac.h, `esp_hw_support`, already in PRIV_REQUIRES), `ESP_RST_DEEPSLEEP`, `esp_deep_sleep(uint64_t)`.

**Not verified here:** the Xtensa build and anything on the device. That is the rest of this runbook.

Shell variables used below (same as earlier runbooks):
```bash
export UART_PORT=/dev/cu.wchusbserialXXXXXXXXXXX
export PY=python3            # the Python that has esptool (IDF env)
REPO="$(git rev-parse --show-toplevel)"   # your clone
APP=$REPO/esp32s3/secure_iot_device
```

## 1. Host tests on macOS (~2 min)
```bash
mkdir -p ~/puf_a1 && cd ~/puf_a1 && unzip -o ~/Downloads/puf_fe_component_a1.zip
sh components/puf_fe/test/run_host_tests.sh            # Apple Clang
SAN=1 sh components/puf_fe/test/run_host_tests.sh      # optional: ASan/UBSan
$PY fe_reference.py selftest | tail -3
$PY -m pip install esp-idf-nvs-partition-gen            # once, into the same Python
$PY puf_provision.py selftest | tail -4
```
Expect `ALL HOST TESTS PASSED`, `SELFTEST PASSED` and `PROVISION SELFTEST PASSED`. If Clang reports anything, paste the first error.

## 2. Provisioning key and component (host edits)
```bash
cd $REPO
$PY ~/puf_a1/puf_provision.py keygen          # run from the repo root; defaults below
#   private ~/secure-iot-keys/provisioning_p256.pem   (600, dir 700, outside the repo)
#   public  keys/provisioning_public.pem
#   header  esp32s3/secure_iot_device/main/provisioning_public_key.h
grep -q provisioning_p256 .gitignore || echo "*provisioning_p256*.pem" >> .gitignore
cp -R $APP/components/puf_fe ~/puf_a1/puf_fe.before_a1      # backup
rm -rf $APP/components/puf_fe && cp -R ~/puf_a1/components/puf_fe $APP/components/
```
The Track B thread's `gen_headers.py` uses the same paths and writes a byte-identical header. Whichever tool runs first creates the key, and the other one reuses it. Back up the private key offline. Losing it means re-signing every record with a new key and reflashing the header.

`main/main.c` (dev settings for now):
```c
#include "provisioning_public_key.h"      /* next to vendor_public_key.h */
...
    const puf_device_cfg_t puf_cfg = {
        .hwid = HARDWARE_ID,
        .record_pubkey = provisioning_public_key,          /* was .vendor_pubkey = vendor_public_key */
        .record_pubkey_len = sizeof(provisioning_public_key),
        .require_signed = false,          /* step 4 flips this */
        .auto_enroll = false,             /* record already exists; never re-enroll by accident */
        .accept_deep_sleep_wake = false,
    };
```

## 3. Bootloader: remove `[PUF_HANDOFF]` and reflash only `0x0`
```bash
cd $APP
cp bootloader_components/sram_puf_hook/sram_puf_hook.c ~/puf_a1/sram_puf_hook.handoff.c
cp ~/puf_a1/bootloader_hook/sram_puf_hook.c bootloader_components/sram_puf_hook/sram_puf_hook.c
grep -nE "define PUF_(DIAG_ENABLE_READ|HANDOFF_HASH)" bootloader_components/sram_puf_hook/sram_puf_hook.c   # both 0
idf.py bootloader && ls -l build/bootloader/bootloader.bin                     # well under 32768
strings build/bootloader/bootloader.bin | grep -c PUF_HANDOFF                    # 0
```
**Board on the `UART` connector only.** Flash the bootloader alone:
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset \
  write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x0 build/bootloader/bootloader.bin
```
Recovery: flash `~/puf_phase0/recovery_bootloader.bin` at `0x0` with the same command, or rebuild with `~/puf_a1/sram_puf_hook.handoff.c`.

## 4. Sign the existing record (MAC-bound) and write it to NVS
1. Build and flash the app with the section 2 settings:
   ```bash
   idf.py build 2>&1 | tail -3
   $PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x20000 build/secure_iot_device.bin
   $PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 read-mac | grep -i mac     # note the base MAC
   ```
2. Capture one boot (`miniterm`, tap RESET once, wait for the Wi-Fi retry line, then `Ctrl+]`):
   ```bash
   $PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee ~/puf_a1/provision.log
   ```
   Expect `helper record is UNSIGNED`, `[PUF_MAC] ..`, `[PUF_BODY] BEGIN 711 … END`, fingerprint `e2db2c5068053172`, `state: READY`, and **no** `[PUF_HANDOFF]`.
3. Sign, verify and build the images:
   ```bash
   cd ~/puf_a1
   $PY puf_provision.py sign --log provision.log --mac <MAC from read-mac> \
       --pub $REPO/keys/provisioning_public.pem --out record_v2.bin
   $PY puf_provision.py verify --record record_v2.bin --pub $REPO/keys/provisioning_public.pem --mac <MAC>
   $PY puf_provision.py nvs --record record_v2.bin --out nvs_good.bin
   $PY puf_provision.py nvs --record record_v2.bin --out nvs_unsigned.bin --variant unsigned
   $PY puf_provision.py nvs --record record_v2.bin --out nvs_tampered.bin --variant tampered
   ```
   `sign` refuses if `--mac` disagrees with the device's `[PUF_MAC]` line. Both MACs come from the same eFuse, so a mismatch means something is wrong.
4. Flash `nvs_good.bin` at `0x9000` (the command is printed by the tool). This replaces the whole `nvs` partition, and IDF recreates its Wi-Fi/PHY entries on the next boot. Tap RESET once. Expect `helper record signature OK (v2, bound to this chip's MAC)`, the same fingerprint, and `READY`.

## 5. Production settings and Gate A1 (20 cold boots + negatives)
Set `.require_signed = true, .auto_enroll = false` in `main.c`, then rebuild and flash the app (section 4.1 command).
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a ~/puf_a1/gate.log
```
Tap RESET **20 times**, waiting for the Wi-Fi retry line each time. Then `Ctrl+]`:
```bash
cd ~/puf_a1
grep -o "key fingerprint [0-9a-f]*" gate.log | sort | uniq -c            # ONE line: 20 e2db2c5068053172
grep -o "BCH corrected [0-9]*,[0-9]*" gate.log | tr -c '0-9\n' ' ' | awk '{for(i=1;i<=NF;i++) if($i>m) m=$i} END{print "worst BCH", m, "/24"}'   # <= 8
grep -c "signature OK (v2" gate.log                                       # 20
grep -E "PUF: state" gate.log | sort | uniq -c                            # 20 READY
grep -c "PUF_HANDOFF" gate.log                                            # 0
```
Negative checks (about 3 minutes; each image is flashed at `0x9000`, then one RESET tap):
- `nvs_unsigned.bin`: expect `UNSIGNED and require_signed is set: refusing`, `state: BAD_RECORD`, and the app keeps running.
- `nvs_tampered.bin`: expect `signature INVALID … refusing`, `BAD_RECORD`.
- `nvs_good.bin` again: `READY`, same fingerprint.

Log those three boots into `~/puf_a1/negatives.log`.

## 6. Deep-sleep fresh-sample experiment (~3 min)
Question: after `esp_deep_sleep()`, is the PUF window a fresh power-up sample? If yes, OTA can end with deep sleep and have a key without a cold boot.

How to read the result: `puf_device_capture()` zeroes the window on every boot.
- **Remanence:** the window still holds those zeros. Raw weight is near 0 and decoding fails.
- **Fresh power-up:** weight is about 2555 of 5110, raw errors are about 150–260, and the fingerprint is the same.

Temporary `main.c` change:
```c
#include "esp_sleep.h"
#include "esp_attr.h"
#define PUF_DS_EXPERIMENT 1
#if PUF_DS_EXPERIMENT
static RTC_DATA_ATTR int s_ds_round;      /* reset on every non-deep-sleep boot */
#endif
...
    /* in the puf_cfg initializer for this experiment build: .accept_deep_sleep_wake = true, */
    (void)puf_device_init(&puf_cfg);
#if PUF_DS_EXPERIMENT
    if (s_ds_round < 10) {
        uint64_t sec = (s_ds_round < 5) ? 1 : 5;          /* 5 x 1 s, then 5 x 5 s */
        s_ds_round++;
        ESP_LOGW(TAG, "[PUF_DS] round %d: state %s, deep sleep %u s", s_ds_round,
                 puf_device_state_str(puf_device_state()), (unsigned)sec);
        puf_device_wipe_secrets();
        esp_deep_sleep(sec * 1000000ULL);
    }
    ESP_LOGW(TAG, "[PUF_DS] experiment done");
#endif
```
Build and flash the app. Capture with miniterm into `~/puf_a1/deepsleep.log` and tap RESET **once**. The board does 1 cold boot plus 10 deep-sleep wakes by itself, then prints `experiment done`.
```bash
grep -E "PUF_DS|deep-sleep wake|BCH corrected|key fingerprint|PUF: state|reconstruction failed" ~/puf_a1/deepsleep.log
```
Interpretation:

| Wakes show | Meaning | Next |
| --- | --- | --- |
| weight ≈ 2400–2700, BCH errors like cold boots, same fingerprint | fresh sample | keep `accept_deep_sleep_wake = true`; OTA ends with `esp_deep_sleep(1 s)` (A4) |
| weight ≈ 0, `FAILED` | SRAM retained our zeros | set it back to `false`; deep sleep counts as warm |
| anything in between, or 1 s and 5 s differ | partial retention | `false` for now; send me the numbers |

Afterwards set `PUF_DS_EXPERIMENT 0`, choose `accept_deep_sleep_wake` according to the table, rebuild and flash.

## 7. Paste back
1. The last lines of the three section 1 commands.
2. The section 5 `grep` outputs, plus the `PUF:` lines from the three negative boots.
3. The section 6 `grep` output (or just the table row it matches, plus weights and BCH numbers).
4. `bootloader.bin` size, and any build error (first error only).

Do not paste or upload `~/secure-iot-keys/*`. `[PUF_MAC]` and `[PUF_BODY]` are public, but there's no need to paste them.
