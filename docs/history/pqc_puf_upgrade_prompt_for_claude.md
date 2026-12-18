# PQC + SRAM-PUF Upgrade — Project Status, Test Results & Planning Prompt

We are adding a Post-Quantum Cryptography (PQC) + SRAM-PUF upgrade to our ESP32-S3 Secure IoT OTA project. Below are our completed Phase 4 / C-port test results, followed by the new PQC feature spec. Please review everything and produce a clean, phased engineering plan (Track A: Firmware/Hardware and Track B: Host Server/Crypto) that builds directly on our working codebase without redoing completed work.

---

## 1. Completed Work & Test Results

### A. Host C Test 1 — `host_test` (Core Fuzzy Extractor vs. `fe_reference.py`)
Compiled cleanly with `-Wall -Wextra -Werror -O2`:

```text
ok:   enroll returns OK
ok:   enroll record body bit-exact with Python
ok:   enroll K_dev matches Python
ok:   fingerprint matches Python
ok:   K_attest matches Python
ok:   case 0: expect OK, got rc=0 blocks=[0,0] raw_err=0
ok:   case 1: expect OK, got rc=0 blocks=[2,1] raw_err=169
ok:   case 2: expect OK, got rc=0 blocks=[1,2] raw_err=312
ok:   case 3: expect OK, got rc=0 blocks=[5,3] raw_err=485
ok:   case 4: expect FAIL, got rc=-5 blocks=[-1,0] raw_err=0
ok:   wrong hwid rejected by KCV
ok:   bad params rejected
ok:   BCH: 300 random patterns with 0..24 errors corrected

HOST TEST PASSED
```

### B. Host C Test 2 — `device_mock_test` (`puf_device.c` + NVS + Signature Flows)
Compiled with `-DPUF_DEVICE_WINDOW_PTR=g_window` (and macOS Mach-O stub adjustment in `test/espstub/heap_memory_layout.h`):

```text
ok:   window zeroized after capture
ok:   boot 1: enrolled, 775-B record stored
ok:   boot 1: K_attest available
ok:   boot 2 (5% noise): same K_attest  (BCH 2,2 of 24; 437/5110 raw bits)
ok:   boot 3 (5% noise): same K_attest  (BCH 2,4 of 24; 431/5110 raw bits)
ok:   boot 4 (5% noise): same K_attest  (BCH 3,2 of 24; 424/5110 raw bits)
ok:   boot 5 (5% noise): same K_attest  (BCH 4,0 of 24; 428/5110 raw bits)
ok:   boot 6 (5% noise): same K_attest  (BCH 3,5 of 24; 465/5110 raw bits)
ok:   software reset: no key (state: WARM_RESET)
ok:   require_signed + unsigned record: refused (state: BAD_RECORD)
ok:   require_signed + valid signature: READY (BCH 0,1 of 24; 364/5110 raw bits)
ok:   invalid signature: refused (state: BAD_RECORD)
ok:   cloned flash on another chip: FAILED, no key (rc=-5, block errors -1,0)

DEVICE MOCK TEST PASSED
```

### C. On-Device ESP32-S3 Verification (`fe_on_device.log` — 4 Cold Boots)
- **Hardware:** ESP32-S3-WROOM-1, production SRAM window `0x3FCF4000–0x3FCF4400` reserved via `SOC_RESERVE_MEMORY_REGION`, `puf_device_capture()` as first line of `app_main()`, `puf_device_init(&puf_cfg)` after `nvs_flash_init()` and `psa_crypto_init()`.
- **Current mode:** Development mode (`.require_signed = false, .auto_enroll = true`); `bootloader.bin` is 22,288 bytes (32% free) with the temporary `PUF_HANDOFF_HASH` diagnostic hook still enabled.

```text
# Boot 1 — Enrollment
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=3fcb3a5abfcb323085435c7e275cc42de9565e93d8571e86130273968d1c5f94
W (474) PUF: no helper record: ENROLLING this chip (single-sample, development mode)
[PUF_BODY] BEGIN 711 ... [PUF_BODY] END
I (624) PUF: key fingerprint e2db2c5068053172 (public, for comparing boots)
I (634) PUF: state: ENROLLED

# Boot 2 — Reconstruction
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=8dc247ab0027668876269f95b5ed3a73b96d390da81fd6e9a11495c43ed7e1ed
W (464) PUF: helper record is UNSIGNED (development only)
I (474) PUF: key reconstructed: BCH corrected 1,0 of 24 per block; 241 of 5110 raw bits
I (484) PUF: key fingerprint e2db2c5068053172 (public, for comparing boots)
I (484) PUF: state: READY

# Boot 3 — Reconstruction
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=72be0c8da9ad22c9ec4979f8989e95fddda9ce103435c16109d0bd57affdca1a
W (464) PUF: helper record is UNSIGNED (development only)
I (474) PUF: key reconstructed: BCH corrected 1,0 of 24 per block; 242 of 5110 raw bits
I (484) PUF: key fingerprint e2db2c5068053172 (public, for comparing boots)
I (484) PUF: state: READY

# Boot 4 — Reconstruction
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=13c478b8f1fa51f4885f612b2f601af882fb3404ce6fd710797f781b83463745
W (464) PUF: helper record is UNSIGNED (development only)
I (474) PUF: key reconstructed: BCH corrected 2,0 of 24 per block; 257 of 5110 raw bits
I (484) PUF: key fingerprint e2db2c5068053172 (public, for comparing boots)
I (484) PUF: state: READY
```

---

## 2. New Feature Spec to Add (PUF + PQC)

**Goal:** Upgrade our classical ECDSA P-256 OTA flow to NIST-standardized Post-Quantum Cryptography while storing zero persistent private keys in flash:

- **Quantum-Safe Login / Session Handshake (`ML-KEM-512`):** Derive deterministic `(pk_device, sk_device)` in RAM on boot from the PUF root secret (`K_dev`), register `pk_device` once on the server, run ML-KEM-512 decapsulation on server ciphertext to recover `shared_secret`, authenticate/encrypt the OTA session (AES-256-GCM / HMAC-SHA256), and wipe `sk_device` + seed immediately via `mbedtls_platform_zeroize()`.
- **Quantum-Safe Update Check (`ML-DSA-44`):** Host CLI signs firmware manifests (`target_id`, `monotonic_version`, `sha256_digest`) with a vendor ML-DSA-44 private key. The ESP32-S3 embeds `vendor_pk.bin` and verifies the ML-DSA-44 signature + monotonic version before activating Bank B, preserving dual-bank rollback.

### Track A (Hardware & Firmware — ESP32-S3 / ESP-IDF)
1. **Finalize PUF -> PQC Seed:** Extend `puf_device.c` to derive a domain-separated ML-KEM-512 seed (`coins[64]` for FIPS 203 `ML-KEM.KeyGen_internal(d, z)`, or whatever the chosen C library requires) from `K_dev`, wipe after use, finalize signed helper records (`require_signed = true`), disable `PUF_HANDOFF_HASH`, and run a 20-cold-boot stability test.
2. **Integrate PQC Library:** Recommend and integrate `espressif/esp-pqc` vs. standalone `mlkem-native` / `mldsa-native` for ML-KEM-512 and ML-DSA-44, raising `CONFIG_ESP_MAIN_TASK_STACK_SIZE` to `20480` (20 KB).
3. **Seeded Keygen & Client Handshake:** Deterministic ML-KEM-512 keygen in RAM, one-time `pk_device` export, decapsulation handshake, and immediate zeroization.
4. **ML-DSA-44 Firmware Verification:** Embed `vendor_pk.bin` and verify the manifest signature + monotonic version before activating Bank B (evaluate **app-side pre-activation verification** vs. **2nd-stage bootloader verification** given our 22 KB `bootloader.bin` and stack budget).

### Track B (Host Server & Cryptography — Python on macOS)
1. **Host PQC Environment:** Set up `liboqs-python` (or clean fallback) and generate vendor ML-DSA-44 keypair (`vendor_pk.bin`, `vendor_sk.bin`).
2. **PQC Manifest Signer CLI:** Package compiled `.bin` + metadata header (`target_id`, `monotonic_version`, `sha256_digest`) + ML-DSA-44 signature.
3. **Attestation & OTA Server:** Python HTTP server with JSON/SQLite `device_id -> pk_device` registry performing ML-KEM-512 encapsulation + AES-256-GCM/HMAC-SHA256 authenticated OTA delivery.
4. **Local Mock Client Testing:** Python mock client with fixed seed `b"\x42" * 32` to validate ML-KEM handshake, ML-DSA verification, and tamper/downgrade rejection before hardware integration.

---

## 3. What I Need From You Now
1. A phased implementation roadmap clearly separating completed work, Track A milestones, Track B milestones, and the integration milestone.
2. Exact wire formats (ML-KEM handshake, authenticated session framing, and ML-DSA-44 signed manifest) so Track A and Track B are 100% interoperable.
3. Concrete verification gates for each phase (host tests first, then on-device).
4. Explicit callouts for any pitfalls (FIPS 203 64-byte `(d, z)` seed vs. 32-byte seed, `esp-pqc` / `liboqs` vs. `mlkem-native` compatibility, bootloader vs. app ML-DSA-44 verification, and helper-record signing).