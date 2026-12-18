# secure-iot: clone-resistant, quantum-safe OTA for the ESP32-S3

Firmware and host tools for an ESP32-S3 that **proves who it is with its own silicon** (an SRAM
Physical Unclonable Function) and **only installs firmware it can prove is genuine**, using
post-quantum cryptography (ML-KEM-512 + ML-DSA-44) alongside classical ECDSA P-256.

> **New to embedded systems or cryptography?** Start with
> **[docs/PROJECT_EXPLAINED.md](docs/PROJECT_EXPLAINED.md)**: the whole project from first
> principles, with every term explained and diagrams of each flow.

Status: Gates A1–A4, B0–B4 and I1 pass on real hardware (ESP32-S3-WROOM-1 @ 160 MHz, release
image `v14`). Production hardening (Gate I2) is planned, not done: see
[Security notes and I2 checklist](#security-notes-and-i2-hardening-checklist).

---

## What it guarantees

| Property | How |
| --- | --- |
| **Device identity that cannot be copied** | A 256-bit device key `K_dev` is rebuilt at every cold boot from the chip's random SRAM power-up pattern (SRAM-PUF), corrected with BCH codes. The key is never stored in flash. Copying the flash to another chip gives nothing: its SRAM pattern differs. |
| **Helper data that cannot be swapped** | The public BCH helper record in NVS is signed (ECDSA P-256) and bound to the chip's MAC (record v2). A copied or edited record is refused (`BAD_RECORD`). |
| **Mutual authentication, encrypted sessions** | Device and server run a post-quantum handshake: ML-KEM-512 key exchange, server signs with ML-DSA-44, device proves `K_dev` possession. A clone with the wrong key is rejected with **Alert 3** at `hs/finish`. Traffic is AES-256-GCM. |
| **Only genuine firmware** | Manifest v2 is dual-signed (ML-DSA-44 **and** ECDSA P-256). Signatures are checked *before* anything is written to flash, then the SHA-256 of the streamed image. |
| **No downgrades, safe updates** | Version must exceed the stored floor `ota/max_ver`. Images go to the inactive A/B slot (`ota_0`/`ota_1`). A new image that fails to confirm itself (`PENDING_VERIFY`) is rolled back by the bootloader. |

## Architecture at a glance

```
 ESP32-S3 (ESP-IDF v6.1)                                    Host / server (Python 3)
 ┌────────────────────────────────────┐                    ┌───────────────────────────────┐
 │ ROM bootloader                     │                    │ make keygen  -> ~/secure-iot-keys (private)
 │ 2nd-stage bootloader + SRAM-PUF    │  1. hs/init        │ make release -> server/signed_v2/
 │   hook (copies raw SRAM window)    │ ─────────────────► │                firmware.mf2 (ML-DSA+ECDSA)
 │ app: puf_fe (BCH, HKDF) -> K_dev   │  2. ServerHello    │                firmware.bin
 │      pqc_session (ML-KEM, ML-DSA)  │ ◄───────────────── │ make serve  -> pqc_ota_server.py :8001
 │      manifest v2 verify, A/B OTA   │  3. hs/finish      │                registry.sqlite3 (devices,
 │ NVS: puf/helper, ota/max_ver       │ ─────────────────► │                max_ver), rate limits
 │ flash: ota_0 | ota_1 | otadata     │  4. AES-256-GCM    │
 └────────────────────────────────────┘     records:       └───────────────────────────────┘
                                            manifest + image
```

Details: [docs/architecture/PQC_PUF_UPGRADE_PLAN.md](docs/architecture/PQC_PUF_UPGRADE_PLAN.md)
(normative design), [docs/architecture/PHASE4_FUZZY_EXTRACTOR_DESIGN.md](docs/architecture/PHASE4_FUZZY_EXTRACTOR_DESIGN.md)
(fuzzy extractor parameters), [server/pqc/README_B2_B4.md](server/pqc/README_B2_B4.md) (wire formats).

---

## Prerequisites

**Hardware**
- ESP32-S3-WROOM-1 (or any ESP32-S3 board) with **8 MB flash**. PSRAM stays disabled.
- A USB cable on the board's **UART** connector (the project was verified through a CH343 bridge
  at 230400 baud).

**Software**
- macOS or Linux, `git`, `make`, Python 3.11+.
- **ESP-IDF v6.1** installed separately ([install guide](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32s3/get-started/)).
  Activate it in each shell with `. $IDF_PATH/export.sh`.
- **liboqs 0.16.0** shared library for the host tools (`liboqs-python` pins it). Build steps:
  [server/pqc/README_B0_B1.md](server/pqc/README_B0_B1.md#1-build-liboqs-0160-into-_oqs-explicit-instead-of-the-auto-build-on-first-import).
- A C compiler (Apple Clang or gcc) for the host tests.

## Quickstart (brand-new user)

```bash
git clone https://github.com/NK1697/IOT-Security.git secure-iot && cd secure-iot
. $IDF_PATH/export.sh            # ESP-IDF v6.1 in this shell
make setup                       # venv (~/.venvs/secure-iot-pqc) + Python deps; checks liboqs, ESP-IDF
make keygen                      # YOUR keys in ~/secure-iot-keys; replaces the public keys/headers in the repo
make config                      # menuconfig -> "Secure IoT device": Wi-Fi + server URL (see below)
make test                        # optional: every host test

# One-time USB provisioning of each board (see "Provisioning" below)
make provision-firmware VER=14 PORT=/dev/cu.usbserial-XXXX
make capture PORT=/dev/cu.usbserial-XXXX          # unplug/replug the board once, then Ctrl+]
make provision LOG=captures/serial-<time>.log PORT=/dev/cu.usbserial-XXXX
make provision-flash-nvs NVS=captures/provision-<mac>/nvs_good.bin PORT=/dev/cu.usbserial-XXXX CONFIRM=yes
make build PROFILE=release VER=14 && make flash PORT=/dev/cu.usbserial-XXXX   # then a cold boot

# Day to day
make serve                       # PQC OTA server on :8001 (leave running)
make release VER=15              # build v15, dual-sign manifest v2 -> server/signed_v2/
```

`make` alone prints every target. Machine-specific defaults (port, venv, key folder) can go in
`.env` (`cp .env.example .env`).

## Configure Wi-Fi and the server (no `main.c` editing)

The firmware reads its network settings from **ESP-IDF Kconfig** (`main/Kconfig.projbuild`):

| Setting | Kconfig name | Default |
| --- | --- | --- |
| Wi-Fi network name | `CONFIG_SECURE_IOT_WIFI_SSID` | empty (device boots, skips OTA, logs "Wi-Fi not configured") |
| Wi-Fi password | `CONFIG_SECURE_IOT_WIFI_PASSWORD` | empty |
| PQC server URL | `CONFIG_SECURE_IOT_PQC_SERVER_URL` | `http://192.0.2.10:8001` (a reserved, never-routable placeholder) |
| Classical manifest / firmware URLs | `CONFIG_SECURE_IOT_MANIFEST_URL`, `..._FIRMWARE_URL` | placeholders; only `legacy`/`i1` profiles use them |
| UDP log mirror (bench only, plain text) | `CONFIG_SECURE_IOT_REMOTE_LOG` (+ `_IP`, `_PORT`) | off |

Two ways to set them; both stay on your machine:

1. **Interactive:** `make config` opens menuconfig. Open **Secure IoT device**, fill in the SSID,
   password and `http://<LAN IP of the computer running make serve>:8001`, save, `make build`.
   Values land in `esp32s3/secure_iot_device/sdkconfig`, which is git-ignored.
2. **File:** `cp esp32s3/secure_iot_device/sdkconfig.local.example esp32s3/secure_iot_device/sdkconfig.local`,
   edit it, then `make config-local` (regenerates `sdkconfig` from `sdkconfig.defaults` + your file).

`make show-config` prints the current values with the password masked. The committed
`sdkconfig.defaults` holds only placeholders and the project settings (8 MB flash, custom A/B
partition table, bootloader rollback).

**Why one-time USB provisioning is required.** The PUF key only exists inside the chip, so the
helper record has to be created *on the device* from a cold boot, then signed by your
provisioning key on the host, and the device's ML-KEM public key has to be registered with the
server. Both need the serial console, and the bootloader hook that captures the SRAM window can
only be installed over USB. After that, every update goes over the air.

**Future option.** Wi-Fi credentials are compiled into the image today, so one image per
network. A later release can move them to NVS and collect them at first boot through ESP-IDF's
BLE or SoftAP provisioning (`wifi_provisioning` component), so one signed image serves any
network.

## Provisioning a new board (one time, over USB)

1. `make provision-firmware VER=<n> PORT=...` builds the `provision` profile (`PUF_ENROLL_MODE 1`,
   `PQC_PROVISION 1`, no install) and flashes bootloader + partition table + app. NVS is not erased.
2. `make capture PORT=...`, unplug the USB cable for about 10 s and plug it back in (a **cold
   boot**). Wait for `[PUF_BODY] END` and `[PQC_EK] END ...`, then press `Ctrl+]`.
3. `make provision LOG=captures/serial-....log` signs the helper record for this chip's MAC with
   `~/secure-iot-keys/provisioning_p256.pem`, verifies it, builds `nvs_good.bin`, and registers the
   device's ML-KEM key in the server registry.
4. `make provision-flash-nvs NVS=... CONFIRM=yes` writes the signed record at `0x9000`. This
   replaces the whole NVS partition, which is why it asks for `CONFIRM=yes`.
5. `make build PROFILE=release VER=<n> && make flash PORT=...`, then a cold boot. Expect
   `helper record signature OK (v2, bound to this chip's MAC)` and `state: READY`.

Background and the original hardware procedure: [docs/runbooks/PUF_A1_RUNBOOK.md](docs/runbooks/PUF_A1_RUNBOOK.md),
[docs/runbooks/PQC_A3_A4_RUNBOOK.md](docs/runbooks/PQC_A3_A4_RUNBOOK.md).

### Flashing safety

| Target | Writes | Leaves alone |
| --- | --- | --- |
| `make flash-bootloader` | `0x0` bootloader (has the SRAM-PUF hook) | everything else |
| `make flash` | bootloader, partition table, `otadata` (boot slot reset to `ota_0`), app in `ota_0` | **NVS** (PUF record, `ota/max_ver`) |
| `make flash-app` | app in `ota_0` only | if `otadata` points at `ota_1`, the old image keeps running |
| `make provision-flash-nvs` | **the whole NVS partition** | needs `CONFIRM=yes` |

No target runs `erase-flash`. After flashing, unplug and replug: only a cold boot (or a deep-sleep
wake) gives a fresh SRAM sample. `make monitor` (idf.py monitor) resets the chip on open, which is
a warm reset, so the PUF reports `WARM_RESET` and no key that boot; `make capture` does not reset.

### NVS recovery

The firmware **never erases NVS on its own**. If `nvs_flash_init()` reports
`ESP_ERR_NVS_NO_FREE_PAGES` or `ESP_ERR_NVS_NEW_VERSION_FOUND`, it logs the reason and halts
instead of wiping the PUF helper record and the anti-rollback floor (the ESP-IDF example code
erases there; this project deliberately does not). To recover: back up the partition
(`python -m esptool -p PORT read-flash 0x9000 0x6000 nvs_backup.bin`), then re-provision (steps
1–5 above) and restore `max_ver` on the server side if needed (`make devices`).

## Build profiles

`tools/set_fw_profile.py` sets every build switch in `main/main.c` at once (`make profile`,
`make show-profile`, or `PROFILE=` on `make build`).

| Profile | Use | Key switches |
| --- | --- | --- |
| `release` | production image (`v14` is the verified one) | PQC only, classical fallback **off**, all tests off |
| `i1` | migration from classical firmware | PQC first, classical fallback on |
| `i1-ds` | Gate I1 test: clone simulation + 20 deep-sleep wakes | `PQC_I1_CLONE_SIM 1`, `PQC_I1_DS_LOOP 20` |
| `legacy` | stands in for a pre-PQC field image | PQC off |
| `provision` | one-time USB provisioning | `PUF_ENROLL_MODE 1`, `PQC_PROVISION 1`, never installs |

`make test` fails if `main.c` is not on the `release` profile, so a test image is never committed
by accident.

## Repository map

```
Makefile                      every user task (make help)
.env.example                  optional machine-specific Makefile defaults
esp32s3/secure_iot_device/    ESP-IDF project
  main/main.c                 boot flow: PUF -> self tests -> confirm -> Wi-Fi -> PQC OTA
  main/Kconfig.projbuild      Wi-Fi / server settings (menuconfig)
  main/*_pk.h, *_key.h        public keys compiled in (written by make keygen)
  bootloader_components/      sram_puf_hook: copies the raw SRAM window before it is touched
  components/puf_fe/          fuzzy extractor: BCH(511,..,t=24) x2, KCV, HKDF, NVS record v2
  components/pqc_session/     handshake client, AES-256-GCM records, manifest v2, A/B OTA
  components/pqc_selftest/    on-device ML-KEM / ML-DSA known-answer tests
  components/mlkem_native/, mldsa_native/   vendored PQ libraries (see VENDOR.md)
  sdkconfig.defaults          committed config (placeholders only)
  sdkconfig.local.example     template for your git-ignored local values
  partitions.csv              nvs | otadata | phy_init | ota_0 | ota_1
server/pqc/                   PQC server and signing tools (Python)
  pqc_ota_server.py           OTA server (make serve)
  sign_manifest_v2.py         dual-signs releases (make release)
  gen_headers.py              key generation / validation (make keygen, make keys-check)
  register_device.py          device registry (make provision, make devices)
  mock_client.py, pqc_kat.py  host gates B0/B4 and test vectors (vectors/)
  logs/                       Gate I1 proof logs + I1_REPORT_*.md (sanitized, see logs/README.md)
server/ota_http_server.py, sign_firmware.py   classical (pre-PQC) flow, kept for migration
tools/                        set_fw_profile, puf_provision, fe_reference, i1_report, puf_capture,
                              secret_scan (make audit), ota_log_receiver (UDP log mirror)
keys/                         PUBLIC keys only (private keys live in ~/secure-iot-keys)
docs/PROJECT_EXPLAINED.md     beginner's guide to the whole project
docs/architecture/            design, plans, feasibility study, adversarial review
docs/runbooks/                step-by-step hardware procedures for each gate
docs/history/                 earlier status reports and the original prototype README
bootloader/, crypto/, device/, firmware/, esp8266/   original C++/ESP8266 prototype (historical)
```

## Verified results (ESP32-S3-WROOM-1 @ 160 MHz, ESP-IDF v6.1)

| Gate | What was shown | Result |
| --- | --- | --- |
| A1 | PUF key rebuilt on 20+ cold boots, one fingerprint; unsigned / tampered / copied (other-MAC) records refused (`BAD_RECORD`) | PASS |
| A2 | On-device ML-KEM-512 / ML-DSA-44 known-answer tests, stack and heap report | PASS |
| A3 | PQC handshake on hardware; 20-session soak (`20/20 sessions OK`) | PASS |
| A4 | v9 → v10 over PQC with deep-sleep restart and self-confirm; v11 never confirms → bootloader rollback to v10; 7/7 manifest/image negatives refused at the expected step | PASS |
| B0–B4 | Host: liboqs vs independent FIPS 203/204 implementations, keys, manifest v2, server, mock client + 25-case tamper suite, deterministic vectors | PASS |
| I1 | v11 → v12 classical migration; 21 cold boots; 21 deep-sleep wakes + clone simulation (Alert 3); final locked-down `v14` release | PASS |

Measured in Gate I1 ([cold report](server/pqc/logs/I1_REPORT_cold.md), [deep-sleep report](server/pqc/logs/I1_REPORT_ds.md)):

| Metric | Value |
| --- | --- |
| Release app image (`v14`) | 977,376 B rebuilt from this tree (977,664 B flashed in Gate I1; pre-PQC: 928,224 B), 38 % of the 1.5 MB slot free |
| Bootloader with PUF hook | 21,312 B (35 % free) |
| PUF raw bit errors per boot (of 5,110) | cold 245–293 (4.8–5.7 %); deep-sleep 254–497 |
| Worst BCH block (t = 24) | cold **3/24**, deep-sleep **8/24**; one key fingerprint on every boot |
| Handshake (`total_ms`, incl. Wi-Fi + server) | median 522 ms (cold), 281–1,521 ms |
| Server-side `sh_process` | 49–56 ms |
| PQC task stack peak | 18,196 B of 24,576 B |
| Free internal heap after a session | ~228 KB; spread 876 B over 21 cold boots, 2,748 B over 22 deep-sleep boots |
| Clone test | wrong `K_dev`, same device_id → **Alert 3** at `hs/finish`; server logs `BAD ClientFinished` |
| Warm `esp_restart()` | PUF reports `WARM_RESET` / `NO_KEY` (SRAM keeps its old contents, so no fresh sample): no key that boot, current firmware keeps running; the next cold boot or deep-sleep wake restores it. That is why an installed update deep-sleeps into the new image instead of restarting |

## Testing

```bash
make test        # host C tests (-Werror) + Track B gates + fe_reference/puf_provision/i1_report self tests + release-profile check
make build       # firmware; release v14 builds with zero compiler warnings
make audit       # secret scan of everything git would publish
```

ESP-IDF v6.1 itself prints five `CMake Warning` notes about private include directories between
its own `esp_wifi` and `wpa_supplicant` components during a fresh configure; they come from the
SDK, not this project.

## Keys and secrets

| Key | Private half (never in git) | Public half (committed) |
| --- | --- | --- |
| Vendor ML-DSA-44 (manifest signing, offline) | `~/secure-iot-keys/vendor_mldsa_sk.bin` | `keys/vendor_mldsa_pk.bin`, `main/vendor_mldsa_pk.h` |
| Vendor ECDSA P-256 (manifest second signature) | `~/secure-iot-keys/vendor_private.pem` | `keys/vendor_public.pem`, `main/vendor_public_key.h` |
| Server ML-DSA-44 (signs ServerHello, online) | `~/secure-iot-keys/server_mldsa_sk.bin` | `keys/server_mldsa_pk.bin`, `main/server_mldsa_pk.h` |
| Provisioning ECDSA P-256 (signs PUF records) | `~/secure-iot-keys/provisioning_p256.pem` | `keys/provisioning_public.pem`, `main/provisioning_public_key.h` |

The folder is created `0700` with `0600` files, and the tools refuse a key folder inside the
repository. Override the location with `SECURE_IOT_KEYDIR`. The committed public keys are the
original author's: `make keygen` on a fresh clone replaces them with yours. Back up the key folder
offline; losing the vendor keys means reflashing every device over USB.

## Security notes and I2 hardening checklist

This is a research prototype verified on a **single board**. Before field use:

- [ ] **Secure Boot V2** (eFuse-burned key digest) so only signed bootloaders/apps run.
- [ ] **Flash Encryption** (release mode) so flash contents, including Wi-Fi credentials and the
      helper record, cannot be read out.
- [ ] **Disable JTAG** and set the eFuse/download-mode restrictions.
- [ ] **eFuse anti-rollback** (`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK`, `security_version` in the
      manifest) in addition to the NVS `ota/max_ver` floor.
- [ ] **Dedicated read-only NVS partition** for `puf/helper` and `ota/max_ver`, so application data
      can never fill or corrupt it (today the firmware refuses to auto-erase NVS instead).
- [ ] **Second board** to measure inter-device PUF distance (uniqueness), which one board cannot.
- [ ] **TLS or network isolation** for the OTA server host; protect the server key and registry.
- [ ] Optional **50-session soak** to settle the ~2.7 KB in-boot heap drift seen across deep-sleep
      wakes (no leak across sessions inside one boot).
- [ ] Wi-Fi credentials out of the image (BLE/SoftAP provisioning into encrypted NVS).
- [ ] Turn `CONFIG_SECURE_IOT_REMOTE_LOG` off in every production build (it is off by default).

Fixed in this release: `app_main` no longer calls `nvs_flash_erase()` on
`NO_FREE_PAGES` / `NEW_VERSION_FOUND`, which could have silently deleted the PUF helper record
and reopened downgrades.

## Documentation index

- Beginner's guide: [docs/PROJECT_EXPLAINED.md](docs/PROJECT_EXPLAINED.md)
- Design: [docs/architecture/](docs/architecture/)
- Gate runbooks (hardware procedures): [docs/runbooks/](docs/runbooks/)
- Host gates and wire formats: [server/pqc/README_B0_B1.md](server/pqc/README_B0_B1.md), [server/pqc/README_B2_B4.md](server/pqc/README_B2_B4.md)
- Proof logs: [server/pqc/logs/](server/pqc/logs/)
- History: [docs/history/](docs/history/)
