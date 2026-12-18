# PQC + SRAM-PUF upgrade: engineering plan (v1)

**Project:** secure-iot, ESP32-S3-WROOM-1, ESP-IDF v6.1, 8 MB flash, PSRAM off
**Date:** 2026-12-13
**Builds on:** `puf_tools/components/puf_fe` (host-tested, 4 cold boots on device), `PHASE4_FUZZY_EXTRACTOR_DESIGN.md`, `secure-iot-claude/PLAN.md`, existing ECDSA P-256 A/B OTA in `main/main.c`.

This document is the interop contract between Track A (firmware) and Track B (host). Section 3 (wire formats) is normative: if code and this document disagree, fix the code or bump the protocol version. Do not change a byte layout silently.

---

## 0. Decisions in one page

| Topic | Decision | Why |
| --- | --- | --- |
| Device PQC library | **mlkem-native + mldsa-native** (PQ Code Package), vendored as two ESP-IDF components, one parameter set each, portable C backend | Standard FIPS 203/204 APIs, ACVP + Wycheproof tested, `keypair_derand` takes 64-byte `d‖z`, verify works with mbedTLS/PSA untouched |
| Not chosen | `espressif/esp-pqc` | Espressif calls it "designed for evaluation and benchmarking". It ships a liboqs fork **plus an mbedTLS override**, which would sit under our existing PSA ECDSA code (OTA + helper record). Its docs name ML-KEM-768 / ML-DSA-65 only |
| Host PQC library | **liboqs-python 0.16.x** (latest 0.16.0.2, Oct 2026) with the matching liboqs, plus **kyber-py / dilithium-py** as an independent second implementation for cross-checks | liboqs-python has `generate_keypair_seed()` for ML-KEM. `pyca/cryptography` only supports ML-KEM-768/1024, not 512 |
| KEM seed | `seed64 = HKDF-Expand(K_dev, "secure-iot/pqc/mlkem512/static/v1", 64)`, `d = seed64[0:32]`, `z = seed64[32:64]` | FIPS 203 `KeyGen_internal(d, z)` needs both. Never feed a 32-byte seed to any API |
| Server authentication | Server signs its handshake message with an **online ML-DSA-44 "handshake" key** whose public key is compiled into firmware | The KEM alone authenticates only the device (implicitly). See §3.2 |
| Forward secrecy | Device sends a fresh **ephemeral ML-KEM-512 key** in every handshake; server encapsulates to both static and ephemeral keys | A future physical PUF extraction should not decrypt recorded sessions. Costs one extra keygen + decaps (milliseconds) |
| Session crypto | AES-256-GCM records with per-direction keys and sequence-number nonces; HMAC-SHA256 only for Finished messages | AES hardware on S3, PSA already in use |
| Manifest | New binary **manifest v2**, 128-byte body, **ML-DSA-44 + ECDSA P-256 (hybrid)** during migration | Keeps today's classical guarantee while PQC code matures |
| Where ML-DSA verify runs | **App side, before `esp_ota_set_boot_partition()`**. Not in the 2nd-stage bootloader | See §5, pitfall P7 |
| Helper record | Keep the ECDSA P-256 record signature for now, but change the signed message to v2 (domain tag + chip MAC). Optional ML-DSA record signature later (A4b) | Closes `require_signed` without waiting for PQC; binds the record to one chip |
| Device ID | `device_id = SHA-256("secure-iot/devid/v1" ‖ ek_static)[0:16]` | `HARDWARE_ID` is the same string on every board, so it cannot identify a device |

---

## 1. Roadmap

### 1.0 Completed (do not redo)

- **Phases 0 to 3a:** board facts, hook, capture tooling, PUF characterization (BER 3.6 %, warm 4.1 %, HW 0.501).
- **Phase 4:** fuzzy extractor rep-5 + 2×BCH(511,304,t=24), HKDF-SHA256, 775-B helper record in NVS (`puf/helper`), bootloader→app handoff by reserved heap hole `0x3FCF4000–0x3FCF4400`.
- **Phase 4a C port:** `host_test` bit-exact with `fe_reference.py`; `device_mock_test` (noise, warm reset, signed/unsigned/invalid record, cloned flash); on device 4 cold boots, same fingerprint `e2db2c5068053172`, BCH ≤ 2/24.
- **Classical OTA:** ECDSA P-256 manifest, streamed SHA-256, A/B with rollback.

Still open from earlier phases and folded in below: signed helper records (`require_signed = true`), removal of `PUF_HANDOFF_HASH`, 20-cold-boot stability run, Phase 3b (software-reset control), second board.

### 1.1 Order of work

```
Track B (host only, start now)        Track A (firmware)
B0 env + KATs ─────────┐              A1 PUF finalization (start now, no PQC lib needed)
B1 keys                │                    │
B2 manifest v2 signer  ├── vectors ──▶ A2 PQC library + on-device KATs
B4 mock client+vectors ┘                    │
B3 server ──────────────────────────▶ A3 seeded keygen + handshake client
                                      A4 manifest v2 verify + OTA flow
                 └──────────── I1 integration on hardware ────────────┘
                                      I2 hardening (Secure Boot V2, flash enc, 2nd board)
```

B0, B1, B2, B4 and A1 are independent and can run in parallel. A2 needs B0's vectors. I1 needs everything.

### 1.2 Track A: firmware

**A1. PUF finalization and KEM seed** (no PQC library yet)
1. Add `puf_hkdf_expand(prk, info, info_len, out, out_len)` to `puf_fe.c` (RFC 5869 Expand, any `out_len ≤ 8160`). Keep `puf_hkdf_expand32` as a wrapper so existing vectors still pass.
2. In `puf_device.c`, at the point where `K_attest` is derived (today just before `puf_fe_zeroize(k_dev, …)` at line ~146), also derive `s_kem_seed[64]` per §2. Keep it in a static like `s_k_attest`; same exposure class, same lifetime (this boot). New API:
   ```c
   /* Copies the 64-byte ML-KEM seed d||z if the PUF is READY/ENROLLED. Caller must wipe. Never log. */
   bool puf_device_get_kem_seed(uint8_t out[64]);
   void puf_device_wipe_secrets(void);   /* zeroize K_attest and kem seed (e.g. after the session) */
   ```
3. Helper record signature message v2 (§3.6): `"secure-iot/puf-record/v2" ‖ base_MAC(6) ‖ hwid ‖ body`. Update `verify_record_sig()` and `fe_reference.py sign_record/verify_record`. Sign with a **separate provisioning P-256 key** (`keys/provisioning_*.pem`), not the firmware vendor key.
4. Provision: boot once with `auto_enroll = true`, capture `[PUF_BODY]`, sign on host, write the 775-B record with `nvs_partition_gen` or a small provisioning command, then build with `require_signed = true, auto_enroll = false`.
5. Remove `PUF_HANDOFF_HASH` from the bootloader hook and reflash **only** `bootloader.bin` at `0x0` (keep `~/puf_phase0/recovery_bootloader.bin` at hand).
6. **Deep-sleep fresh-sample experiment** (important, see P8): call `esp_deep_sleep(1 s)` / `(5 s)` instead of `esp_restart()` and log BCH error counts after wake. If errors stay in the 3–5 % range, deep sleep gives a fresh PUF sample and becomes the post-OTA restart path; allow `ESP_RST_DEEPSLEEP` in the check at `puf_device.c:165`. If errors are near zero (remanence), keep treating it as warm.

*Gate A1:* `host_test` + `device_mock_test` still pass; new HKDF-64 vector matches Python; mock test "record signed for MAC A refused on MAC B"; on device **20 cold boots** (RESET taps count, per Phase 2), all READY with fingerprint `e2db2c5068053172`, worst BCH ≤ 8/24; unsigned and tampered records refused with `require_signed`; bootloader log no longer prints `[PUF_HANDOFF]`; deep-sleep result recorded either way.
Note: step 3 does **not** change `K_dev` (the record signature is not an input to HKDF), so the fingerprint stays the same.

**A2. PQC library integration**
1. Vendor two components under `components/`: `mlkem_native` (pin a release tag/commit) with `MLK_CONFIG_PARAMETER_SET=512`, and `mldsa_native` with `MLD_CONFIG_PARAMETER_SET=44` and `MLD_CONFIG_REDUCE_RAM`. Portable C backend only. Set a namespace prefix so symbols cannot collide with anything else. Route `randombytes()` to `esp_fill_random()` (only the ephemeral keygen uses it) and the library zeroize hook to `mbedtls_platform_zeroize()`.
2. Do not raise `CONFIG_ESP_MAIN_TASK_STACK_SIZE` to 20 KB for this. Run all PQC work in a **dedicated task created with `xTaskCreateStatic`**, stack 32 KB to start, then shrink to measured high-water mark + 4 KB. Main task stays small and the PQC stack can be wiped after use. (The `sdkconfig` copy in project files still says main stack 3584; check the local one.)
3. On-device self test (`pqc_selftest()`, build flag): 3 ML-KEM-512 `keypair_derand/enc_derand/dec` vectors and 3 ML-DSA-44 verify vectors from B0 (one valid, one bit-flipped signature, one wrong ctx).

*Gate A2:* self test passes on device; log app size delta, stack HWM per operation, and time per operation (keygen, encaps, decaps, verify) at 240 MHz; free internal heap after Wi-Fi up ≥ 60 KB. Expect single-digit to low tens of ms per operation, but there is no published ESP32-S3 number, so measure.

**A3. Seeded keygen and handshake client** (`components/pqc_session/`)
- Portable C core (no ESP-IDF includes, like `puf_fe`) for message build/parse, key schedule and records; thin ESP glue for HTTP.
- `ek_static` derivation: `keypair_derand(ek, dk, seed64)`, keep `ek` (public, 800 B) in RAM, **wipe `dk` and the seed copy immediately**. For each handshake: derive `dk` again from the seed, decapsulate, wipe `dk`. Ephemeral pair: `keypair(ek_eph, dk_eph)` from RNG, wiped after decaps.
- Provisioning print: `[PQC_EK] BEGIN 800 … END` plus `device_id`, only when built with `PQC_PROVISION=1`.

*Gate A3 (host first):* host build reproduces B4's vectors byte for byte (ClientHello with fixed nonce and fixed ephemeral coins, decaps result, key schedule outputs, first record); negative vectors refused (bad server sig, wrong session_id, reordered seq, flipped tag). *On device:* handshake with B3 server on LAN, 20 consecutive handshakes, no heap leak (free heap stable ±1 KB).

**A4. ML-DSA-44 manifest verification and OTA v2**
- Embed `vendor_mldsa_pk.h` (1312 B), `server_mldsa_pk.h` (1312 B), keep `vendor_public_key.h` (P-256) for the hybrid signature.
- New flow inside the session (§3.4): get manifest v2 → verify (all checks in §3.5) → stream chunks into `esp_ota_write` + PSA SHA-256 → compare size and digest → `esp_ota_end` → `esp_ota_set_boot_partition` → restart path from A1 step 6.
- Store highest accepted version in NVS `ota/max_ver` only after `esp_ota_mark_app_valid_cancel_rollback()` on the new image. Accept only `version > max(CURRENT_FIRMWARE_VERSION, ota/max_ver)`.
- **A4b (optional):** add an ML-DSA-44 signature to the helper record (record grows to 775 + 2420 B; NVS has room) once A2 is solid.

*Gate A4:* host test with B2 vectors (valid, flipped sig, flipped body byte, wrong target, wrong key_id, ECDSA missing when required, version = current, version < max_ver, nonzero reserved). On device: v9 → v10 OTA succeeds and confirms; each negative case refused **before** any `esp_ota_begin` side effect on the boot partition; rollback test (v10 that never confirms) returns to v9.

### 1.3 Track B: host (Python on macOS)

Directory: `secure-iot-claude/server/pqc/`.

**B0. Environment and known-answer tests**
- `pip install liboqs-python==0.16.0.2` (first `import oqs` will build liboqs if it is missing; needs git, CMake, clang; set `DYLD_LIBRARY_PATH` if it cannot find the dylib). Record the liboqs version string in every output file.
- `pip install kyber-py dilithium-py` as a second implementation.
- Write `pqc_kat.py`: for 10 random 64-byte seeds, check that liboqs `generate_keypair_seed(seed)` and kyber-py `ML_KEM_512.key_derive(seed)` (or equivalent `_keygen_internal(d, z)`) give the same `ek`/`dk`; cross encaps/decaps; ML-DSA-44 sign in liboqs with ctx, verify in dilithium-py, and the reverse.
- Check the ctx-string API exists on both (`sign_with_ctx_str` / `verify_with_ctx_str` in liboqs-python; `ctx=` in dilithium-py). If either lacks it, **stop and tell Track A**; the protocol requires ctx.

*Gate B0:* all cross checks pass; `pqc_vectors_lib.json` written (feeds A2 self test).

**B1. Keys**
- `vendor_mldsa` (offline, signs manifests): `vendor_mldsa_pk.bin` (1312 B raw), `vendor_mldsa_sk.bin` (2560 B raw, FIPS 204 encoding). Keep sk outside the repo, `chmod 600`, back it up offline.
- `server_mldsa` (online, signs ServerHello): same formats, lives on the OTA server.
- `provisioning_p256` (signs helper records; A1 step 3).
- `gen_headers.py` writes `vendor_mldsa_pk.h`, `server_mldsa_pk.h` and prints each key's `key_id = SHA-256(pk)[0:8]`.

**B2. Manifest v2 signer CLI** `sign_manifest_v2.py --bin build/secure_iot_device.bin --version 10 --target ESP32-S3-WROOM-1 --build-id $(git rev-parse --short HEAD) --mldsa-sk … --ecdsa-key keys/vendor_private.pem --out server/signed_v2/`
Outputs `firmware.bin`, `firmware.mf2` (§3.5), and `firmware.mf2.json` (human-readable). Refuses if version ≤ last released (reads `server/signed_v2/released.txt`).

*Gate B2:* round-trip verify in liboqs and dilithium-py; negative vector set `manifest_vectors.json` + `manifest_vectors.h` for A4.

**B3. Handshake and OTA server** `pqc_ota_server.py` (stdlib `http.server`, threaded, SQLite)
- Registry table `devices(device_id BLOB PK, ek_static BLOB(800), mac TEXT, fingerprint TEXT, status TEXT, max_ver INT, enrolled_at, last_seen)`. Import from the `[PQC_EK]` serial print with `register_device.py`. Verify `device_id` recomputes from `ek` and run the FIPS 203 encapsulation-key check (decoded coefficients < q) on import.
- Endpoints in §3.3. Session table in memory, TTL 300 s, at most 3 handshakes per device per minute.

**B4. Mock client and interop vectors** `mock_client.py`
- Plays the device: `K_dev = b"\x42" * 32` stands in for the PUF output (it is the **K_dev**, not the KEM seed), then derives `seed64` exactly as in §2. Fixed `nonce_c`, fixed ephemeral coins, fixed server nonce/coins in a `--deterministic` mode.
- Runs full flows against B3: handshake, check, download, install-verify; and tamper cases: modified ServerHello byte, ServerHello signed by an unknown key, replayed ServerHello from an earlier session, record replay/reorder, downgrade manifest, wrong-target manifest, unregistered device, registered device with the wrong `K_dev` (clone).
- Emits `pqc_session_vectors.json` and `pqc_session_vectors.h` for A3.

*Gate B4:* every positive flow passes, every tamper case is refused **at the step named in the vector**, vectors are deterministic (two runs, identical bytes).

### 1.4 Integration

**I1. Hardware end to end**
1. Last classical OTA: build v9 (contains A1–A4 code and the PQC public keys) and ship it through the **old** text-manifest flow (remember the v7/v8 trap from PLAN.md: v9 must really be newer than `ota_0`).
2. Register the device from its `[PQC_EK]` print (one-time, over serial, not over the network).
3. v9 → v10 via the PQC flow; confirm, rollback test, all negative cases from B4 against the real device.
4. Clone test: copy NVS (helper record) to a second ESP32-S3 if available; it must fail the handshake at ClientFinished (server cannot verify), and fail earlier with the v2 record signature (MAC mismatch).
5. 20 cold boots each followed by a handshake; plus the deep-sleep restart path if A1 step 6 passed.

*Gate I1:* all of the above, with logs saved under `server/pqc/logs/`.

**I2. Hardening (later, separate decision):** Secure Boot V2 (RSA-3072 or ECDSA on S3) and flash encryption, JTAG off, optional eFuse anti-rollback (`CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK` + `security_version` field already reserved in manifest v2), second board for inter-device distance. Without Secure Boot, anyone with flash write access can replace the app and skip every check in this plan.

---

## 2. Key hierarchy (device)

```
R (5110 PUF bits) --FE--> K_dev (32 B, this boot only)
   K_attest  = HKDF-Expand(K_dev, "secure-iot/puf/attest/v1", 32)          [existing]
   seed64    = HKDF-Expand(K_dev, "secure-iot/pqc/mlkem512/static/v1", 64)  [new]
               d = seed64[0:32], z = seed64[32:64]
   (ek_static, dk_static) = ML-KEM-512.KeyGen_internal(d, z)     # mlkem-native keypair_derand(coins = d||z)
                                                                  # liboqs generate_keypair_seed(d||z)
   device_id = SHA-256("secure-iot/devid/v1" || ek_static)[0:16]
```
- HKDF-Expand here is RFC 5869 Expand with PRK = K_dev (same convention as `K_attest` today). L = 64 is **one** Expand call producing T(1)‖T(2), not two separate 32-byte calls.
- Every label is ASCII, no terminator.
- Changing `HARDWARE_ID`, `INFO_PREFIX` or any label changes `K_dev` or `seed64` and therefore `ek_static`: re-enroll and re-register.

---

## 3. Wire formats (normative)

Conventions: all integers **big-endian**. Byte strings are raw. Sizes: ML-KEM-512 ek 800, dk 1632, ct 768, ss 32; ML-DSA-44 pk 1312, sk 2560, sig 2420. `‖` = concatenation. ML-DSA is **pure ML-DSA-44 with a context string** (FIPS 204 §5.2: M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M), not HashML-DSA.

### 3.1 Common handshake header (8 bytes)

| Off | Len | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | magic | `"SIOT"` (53 49 4F 54) |
| 4 | 1 | proto_ver | `0x01` |
| 5 | 1 | msg_type | 0x01 ClientHello, 0x02 ServerHello, 0x03 ClientFinished, 0x04 ServerFinished, 0x0F Alert |
| 6 | 1 | flags | `0x00` (reserved, must be 0) |
| 7 | 1 | reserved | `0x00` |

### 3.2 Handshake messages

**Msg1 ClientHello** (device → server), 860 bytes

| Off | Len | Field |
| --- | --- | --- |
| 0 | 8 | header, type 0x01 |
| 8 | 16 | device_id |
| 24 | 4 | fw_version (u32, running image) |
| 28 | 32 | nonce_c (RNG) |
| 60 | 800 | ek_eph (fresh ML-KEM-512 encapsulation key) |

**Msg2 ServerHello** (server → device), 4012 bytes

| Off | Len | Field |
| --- | --- | --- |
| 0 | 8 | header, type 0x02 |
| 8 | 16 | session_id (RNG) |
| 24 | 32 | nonce_s (RNG) |
| 56 | 768 | ct_static = Encaps(ek_static from registry) |
| 824 | 768 | ct_eph = Encaps(ek_eph from Msg1) |
| 1592 | 2420 | sig_s = ML-DSA-44.Sign(sk_server, M = Msg1 ‖ Msg2[0:1592], ctx = `"secure-iot/hs/v1/server"`) |

Device processing, in this order, stopping at the first failure (no reply on failure; just abort):
1. Length = 4012, header valid.
2. Verify `sig_s` with the compiled `server_mldsa_pk`. **This is server authentication:** only the holder of the server key can produce it, and it covers the device's fresh `nonce_c` and `ek_eph`, so an old ServerHello cannot be replayed.
3. `ss_s = Decaps(dk_static, ct_static)`, `ss_e = Decaps(dk_eph, ct_eph)`; wipe both `dk`.

**Key schedule** (both sides)
```
TH   = SHA-256(Msg1 || Msg2)                                   # full Msg2 including sig_s
PRK  = HKDF-Extract(salt = TH, IKM = ss_s || ss_e)             # 64-byte IKM
OKM  = HKDF-Expand(PRK, "secure-iot/hs/v1/keys", 152)
k_c2s = OKM[0:32]    k_s2c = OKM[32:64]
iv_c2s = OKM[64:76]  iv_s2c = OKM[76:88]
k_cf  = OKM[88:120]  k_sf  = OKM[120:152]
```
Wipe `ss_s`, `ss_e`, `PRK`, `OKM` after slicing.

**Msg3 ClientFinished** (device → server), 56 bytes: header type 0x03 (8) ‖ session_id (16) ‖ `HMAC-SHA256(k_cf, "client finished" ‖ TH)` (32).
Server verifies in constant time. **This is device authentication:** only a device that can decapsulate `ct_static`, which needs `dk_static`, which needs this chip's PUF, gets `k_cf` right. A cloned flash on another chip fails here. On failure: Alert, delete session, count it against the device.

**Msg4 ServerFinished** (server → device), 56 bytes: header type 0x04 ‖ session_id ‖ `HMAC-SHA256(k_sf, "server finished" ‖ TH)`. Device verifies; only then is the session open.

**Alert** (either way), 26 bytes: header type 0x0F ‖ session_id (16, zeros if none) ‖ code (u8) ‖ reserved (u8). Codes: 1 unknown device, 2 bad signature, 3 bad finished, 4 rate limited, 5 bad record, 6 session expired. Alerts are unauthenticated: the device treats them as "abort and retry later", never as a reason to change state.

Why the server needs its own signature: the KEM shares a secret only with whoever holds `ek_static`'s partner key. Without `sig_s`, anyone who knows the device's public `ek_static` (it is public) can encapsulate to it and run a full session as "the server": feed fake "no update" answers, fake attestation challenges, or old manifests. Firmware itself is still protected by the vendor manifest signature, but freshness and control messages are not. `sig_s` closes that, and binding it to `nonce_c` gives freshness.

### 3.3 HTTP mapping

All bodies `application/octet-stream`. HTTP is fine as transport: everything after the handshake is encrypted and authenticated in records.

| Request | Body | Response body |
| --- | --- | --- |
| `POST /pqc/v1/hs/init` | Msg1 | Msg2, or Alert |
| `POST /pqc/v1/hs/finish` | Msg3 | Msg4, or Alert |
| `POST /pqc/v1/s/<session_id hex>` | 1+ c2s records | 1+ s2c records, or Alert |

### 3.4 Session records

**Record** = header (12) ‖ ciphertext (len) ‖ tag (16)

| Off | Len | Field |
| --- | --- | --- |
| 0 | 1 | rec_type |
| 1 | 1 | flags = 0 |
| 2 | 2 | len (u16, plaintext length, ≤ 16384) |
| 4 | 8 | seq (u64) |

- `AAD = session_id (16) ‖ dir (1: 0x01 c2s, 0x02 s2c) ‖ record header (12)` = 29 bytes.
- `nonce = iv_dir XOR (00 00 00 00 ‖ seq as u64)`; AES-256-GCM with `k_dir`, 16-byte tag.
- `seq` starts at 0 in each direction and must be exactly previous + 1; anything else is a fatal `bad record`. Session ends at 2^32 records or 300 s idle.

| rec_type | Direction | Plaintext |
| --- | --- | --- |
| 0x10 CTRL_REQ | c2s | UTF-8 JSON, e.g. `{"op":"check"}`, `{"op":"get","off":0,"max":65536}`, `{"op":"report","ver":10,"state":"confirmed"}` |
| 0x11 CTRL_RESP | s2c | UTF-8 JSON, e.g. `{"update":true,"ver":10,"size":1048576}` or `{"update":false}` |
| 0x20 MANIFEST | s2c | manifest v2 blob (§3.5) |
| 0x21 FW_CHUNK | s2c | offset (u32) ‖ data (≤ 4096 B) |
| 0x22 FW_END | s2c | total_size (u32) ‖ sha256 (32), informational; the device trusts only the manifest |
| 0x30 ATTEST_CHAL / 0x31 ATTEST_RESP | s2c / c2s | 32-B challenge / `HMAC-SHA256(K_attest, "attest" ‖ session_id ‖ challenge)` (optional, keeps the existing K_attest useful) |
| 0x7F CLOSE | both | empty |

OTA inside a session: CTRL_REQ check → CTRL_RESP + MANIFEST → device verifies manifest (all checks below) → CTRL_REQ get (repeat with increasing `off`) → FW_CHUNKs (≤ 16 per HTTP response, so the device needs one 4 KB + header buffer) → FW_END → device finalizes → CTRL_REQ report.

### 3.5 Manifest v2 (`firmware.mf2`)

**Body, 128 bytes**

| Off | Len | Field | Rule on device |
| --- | --- | --- | --- |
| 0 | 4 | magic `"SIMF"` | exact |
| 4 | 2 | fmt = 0x0002 | exact |
| 6 | 2 | body_len = 128 | exact |
| 8 | 32 | target_id, ASCII, zero padded (`"ESP32-S3-WROOM-1"`) | equals compiled `HARDWARE_ID`, padding all zero |
| 40 | 4 | monotonic_version (u32) | `> max(CURRENT_FIRMWARE_VERSION, nvs ota/max_ver)` |
| 44 | 4 | fw_size (u32) | `0 < fw_size ≤` OTA partition size (0x180000) |
| 48 | 32 | fw_sha256 | compared after download, constant time |
| 80 | 16 | build_id, ASCII, zero padded | logged only |
| 96 | 8 | vendor_key_id = SHA-256(vendor_mldsa_pk)[0:8] | equals compiled key id |
| 104 | 4 | flags (u32): bit0 HAS_ECDSA | v9/v10 firmware requires bit0 = 1; other bits must be 0 |
| 108 | 4 | security_version (u32) | 0 for now; reserved for eFuse anti-rollback |
| 112 | 16 | reserved | all zero |

**Signatures** (follow the body)

| Off | Len | Field |
| --- | --- | --- |
| 128 | 2420 | ML-DSA-44 sig over M = body[0:128], ctx = `"secure-iot/manifest/v2"` |
| 2548 | 64 | ECDSA P-256 r‖s (raw, as PSA wants) over SHA-256(`"secure-iot/manifest/v2"` ‖ body), present iff flags bit0 |

Total 2612 bytes with ECDSA. Device order of checks: length → magic/fmt/body_len/reserved/flags → target_id → key_id → **ML-DSA verify → ECDSA verify** → version → size. Only then `esp_ota_begin`.

### 3.6 Helper record signature v2

Record layout is unchanged (775 B: 711-B body ‖ 64-B signature). Only the signed message changes:
```
msg_v2 = "secure-iot/puf-record/v2" || base_MAC (6 B, esp_efuse_mac_get_default) || hwid || body(711)
sig    = ECDSA-P256-SHA256(provisioning key, msg_v2), raw r||s
```
The body (magic `PUFH`, version byte `body[4] = 1`) stays exactly as it is, so `puf_fe_reconstruct()` and all existing vectors are untouched. Firmware from A1 on always rebuilds `msg_v2`; the existing enrolled record just gets re-signed on the host. No device ever needs to accept both message forms.

---

## 4. Verification gates summary

| Gate | Host evidence | Device evidence |
| --- | --- | --- |
| A1 | host_test, device_mock_test, HKDF-64 vector, MAC-binding mock | 20 cold boots same fingerprint, BCH ≤ 8/24, signed-only, no `[PUF_HANDOFF]`, deep-sleep result |
| B0 | liboqs ↔ kyber-py/dilithium-py cross checks, ctx support | — |
| A2 | — | self test, size/stack/time table, free heap ≥ 60 KB |
| B2 | round-trip + negative manifest vectors | — |
| B4 | all flows + tamper cases, deterministic vectors | — |
| A3 | C core reproduces B4 vectors byte for byte | 20 handshakes, stable heap |
| A4 | C manifest checks pass all B2 vectors | v9→v10 OTA, negatives refused before boot partition change, rollback |
| I1 | server logs | full flow, clone test, cold-boot loop |

Rule: no hardware step starts before its host gate is green.

---

## 5. Pitfalls

**P1. 64-byte `(d, z)`, never a 32-byte seed.** FIPS 203 `KeyGen_internal(d, z)` takes two 32-byte values. mlkem-native `crypto_kem_keypair_derand(pk, sk, coins)` takes `coins = d ‖ z` (64 B); liboqs `generate_keypair_seed()` takes the same 64 B. Some wrappers accept 32 bytes and either generate `z` randomly or stretch the 32 bytes with SHAKE. The public key depends only on `d`, so a random `z` still registers the "right" pk and the bug hides until implicit-rejection outputs or KATs differ. Rule: the device derives 64 bytes itself (§2), the host mock does the same from `K_dev = b"\x42"*32`, and B0 checks key equality across two implementations.

**P2. Kyber round 3 ≠ ML-KEM.** FIPS 203 adds the domain byte `k` in `G(d ‖ k)` and changed encapsulation; old "Kyber512" code gives different keys from the same seed. Same for Dilithium round 3 vs ML-DSA-44 (different sizes and hashing). Use only libraries that say FIPS 203/204, and let the cross-implementation KATs prove it.

**P3. ML-DSA flavours.** Pure ML-DSA with ctx, HashML-DSA (pre-hash), and "external mu" all produce valid-looking 2420-byte signatures that do not verify across modes. This plan uses pure ML-DSA-44 with the ctx strings above. Hedged vs deterministic signing does not matter for verification.

**P4. esp-pqc / liboqs / mlkem-native compatibility.** They interoperate at the algorithm level (same FIPS bytes), and recent liboqs builds take their ML-KEM code from mlkem-native. What does not interoperate is the build: esp-pqc replaces mbedTLS, which our OTA and helper-record ECDSA verification depend on. Also check key encodings: liboqs ML-DSA `sk` is the 2560-B FIPS encoding; some tools store only the 32-B seed. We only ship public keys to the device, so only `pk` encoding (1312 B) must match.

**P5. Encapsulation key check.** FIPS 203 requires checking `ek` before encapsulating (coefficients reduce mod q). Do it at registration (B3) and confirm liboqs does it at encaps.

**P6. Stack.** ML-DSA verify and ML-KEM decaps are stack-heavy, and the 20 KB main-task bump in the spec is a guess. A dedicated static-stack PQC task (A2) gives a measured number, can be wiped, and leaves Wi-Fi and HTTP tasks untouched. `CONFIG_FREERTOS_CHECK_STACKOVERFLOW_CANARY` is on; keep it on during A2–A4.

**P7. Bootloader vs app-side ML-DSA verify.** Recommendation: app side, before `esp_ota_set_boot_partition()`. Reasons:
- The bootloader sits in `0x0–0x8000`; at 22,288 B only ~10 KB is left, and mldsa-native verify plus SHAKE needs more code than that plus several KB of stack. Growing it means moving `CONFIG_PARTITION_TABLE_OFFSET`, which needs a full reflash of every device. The bootloader also cannot be updated over the air, so a PQC bug there is permanent.
- Espressif's own PQC bootloader work targets ESP32-C3/C5/C6 with ML-DSA-65 and a 72 KB temporary RAM pool; S3 is not listed.
- What protects the boot chain on S3 is Secure Boot V2 (classical, ROM-verified). App-side PQC verify protects the update channel; Secure Boot protects the flash. Without I2, an attacker with flash access bypasses both approaches anyway.

**P8. No PUF key after a software restart.** After OTA, `esp_restart()` gives `ESP_RST_SW`, `puf_device` correctly reports `WARM_RESET`, and there is no key on that boot. So:
- `esp_ota_mark_app_valid_cancel_rollback()` must **not** depend on the PUF or on a handshake (confirm on local self-checks, or the device rolls back after every OTA).
- The first PQC handshake on the new image happens after the next cold boot, unless the deep-sleep experiment (A1 step 6) shows deep sleep gives a fresh SRAM power-up. If it does, end OTA with `esp_deep_sleep(1 s)` instead of `esp_restart()`.

**P9. Helper-record signing.**
- Turn on `require_signed` **before** registering `ek_static`; an unsigned record lets an attacker try modified `W` values (helper-data manipulation) and watch whether the key still works.
- The current signed message is `hwid ‖ body`, and `hwid` is the same on every board, so a record signed for one chip is accepted by any chip (it then fails KCV: DoS, not key leak). v2 binds the MAC.
- Use a separate provisioning key. Today the same vendor P-256 key signs firmware manifests and helper records; a domain tag separates the messages, but a separate key also limits who can sign what.
- Signature verification at boot is classical. A quantum adversary who can forge it still needs physical flash write access; A4b moves it to ML-DSA if wanted.

**P10. HKDF lengths and labels.** `HKDF-Expand(K_dev, info, 64)` ≠ `expand32(info) ‖ expand32(info')`. One typo in a label silently creates a different key that still "works" on one side. The B4 vectors include every intermediate (seed64, ek_static hash, TH, OKM) so the C port can diff step by step.

**P11. Zeroization.** Use `mbedtls_platform_zeroize()` (or the existing `puf_fe_zeroize()`) on `dk_static`, `dk_eph`, `seed64` copies, `ss_s`, `ss_e`, PRK/OKM, and the PQC task stack after use. Library-internal stack temporaries are why the dedicated task matters.

**P12. No forward secrecy without the ephemeral key.** With only `ek_static`, anyone who later extracts `K_dev` (e.g. reads SRAM power-up state with lab equipment) decrypts every recorded session. The ephemeral key costs about 800 B up and 768 B down plus one keygen and decaps.

**P13. Privacy.** `device_id` is sent in clear in ClientHello, so a network observer can track a device across sessions. Acceptable for this project; note it.

**P14. Migration order.** Devices on v7 understand only the text manifest. v9 must arrive through the old flow and carry both public keys. Keep the old manifest endpoint until no device runs < v9. Do not forget the v7/v8 manifest trap from PLAN.md.

**P15. Parameter choice.** ML-KEM-512 / ML-DSA-44 are NIST category 1/2 and fine for this device. Note that much of the ecosystem (pyca/cryptography, esp-pqc examples, TLS hybrids) defaults to ML-KEM-768. Moving later costs constants and sizes only (ek 1184, ct 1088) if the code uses the size macros instead of literals.

---

## 6. File plan

```
puf_tools/components/puf_fe/          (A1: hkdf_expand, kem seed, record v2)
components/mlkem_native/              (A2, vendored, pinned)
components/mldsa_native/              (A2, vendored, pinned)
components/pqc_session/               (A3/A4: portable core + esp glue + test/ host tests)
main/vendor_mldsa_pk.h, main/server_mldsa_pk.h
server/pqc/pqc_kat.py, gen_headers.py, sign_manifest_v2.py, register_device.py,
           pqc_ota_server.py, mock_client.py, vectors/*.json|*.h
keys/ (public keys only in git; sk files offline)
```

## 7. Sources (checked 2026-12-13)

- Espressif blog, PQC on ESP32 (esp-pqc: evaluation/benchmarking, liboqs fork + mbedTLS override, IDF ≥ 6.0): https://developer.espressif.com/blog/2026/10/esp32-post-quantum-cryptography/
- Espressif hybrid PQC secure boot (C3/C5/C6, ML-DSA-65, 72 KB pool): https://preview-developer.espressif.com/pr691/blog/2026/03/hybrid-pqc-secure-boot-esp32/
- mldsa-native (FIPS 204, ACVP/Wycheproof, `MLD_CONFIG_REDUCE_RAM`, `MLD_CONFIG_PARAMETER_SET`): https://github.com/pq-code-package/mldsa-native
- liboqs-python 0.16.0.2, `generate_keypair_seed()`: https://pypi.org/project/liboqs-python/
- pyca/cryptography ML-KEM (768/1024 only, 64-B seed): https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/
- liboqs ML-KEM / ML-DSA notes: https://openquantumsafe.org/liboqs/algorithms/kem/ml-kem , https://openquantumsafe.org/liboqs/algorithms/sig/ml-dsa
- Third-party component (KEM only, v0.1.0, not chosen): https://components.espressif.com/components/david-cermak/liboqs_mlkem

Not verified online and to confirm in B0/A2: the exact mlkem-native release tag to pin, the exact ctx-string method names in liboqs-python 0.16, and per-operation timings on ESP32-S3.
