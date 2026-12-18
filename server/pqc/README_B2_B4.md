# Track B2–B4 on macOS: manifest v2 signer, PQC OTA server, mock device, interop vectors

Contract: `pqc/PQC_PUF_UPGRADE_PLAN.md` §2–§3 (normative). Same venv as B0/B1 (`README_B0_B1.md`).

| File | Purpose |
| --- | --- |
| `pqc_manifest.py` | manifest v2 build / sign / **device-order verify** (§3.5) |
| `pqc_proto.py` | handshake messages, key schedule, Finished, Alerts, AES-256-GCM records (§3.1–3.4) |
| `sign_manifest_v2.py` | **B2** CLI: `sign`, `verify`, `vectors` |
| `register_device.py` | **B3** SQLite registry: import `[PQC_EK]` serial print, FIPS 203 ek check, device_id check |
| `pqc_ota_server.py` | **B3** HTTP server, port 8001 (the classical server keeps 8000) |
| `mock_client.py` | **B4** mock device (`K_dev = 0x42*32`): `run`, `selftest`, `vectors` |
| `run_b_gates.sh` | runs B0 + B2 + B4 gates and both determinism checks |
| `vectors/manifest_vectors.{json,h}` | 21 manifest vectors for A4 |
| `vectors/pqc_session_vectors.{json,h}` | full handshake + records transcript and 15 negatives for A3 |

## 1. Update the venv (one new requirement: cryptography ≥ 44 for RFC 6979 ECDSA)

```bash
cd $REPO/server/pqc && source ~/.venvs/secure-iot-pqc/bin/activate
pip install -r requirements.txt
```

## 2. Gates B2 + B4 (host only, synthetic test keys, nothing touches your real keys)

```bash
./run_b_gates.sh
```
Expected last lines (Linux reference run):
```
37f43b603cafce6e55dd70df4aaace9b9609dac48104a6396aab330ede565b00  vectors/manifest_vectors.json
ebb6ec82cf140dc56808946b41e08ef56c8b23a2abfa2dbc891d68c2925a3147  vectors/pqc_session_vectors.json
9c8d8f7419bae135ab845ab35f40e68156d955e8351e12e94f52035dcb4dce0a  vectors/pqc_vectors_lib.json
c8395d036e678f82e0ad0fe07fc57d9c413cd2573d3ff6d7aa8fe8660954cf58  vectors/manifest_vectors.h
82867c93b28e06dbb6a166310d060d005fe90bedc7531f15e4a61dbdb2812f66  vectors/pqc_session_vectors.h
9c1529c6cddf39d447ed56c5321bd418d2783e7c76012ddd23f7f50837f0ba1c  vectors/pqc_vectors_lib.h
ALL TRACK B HOST GATES PASSED
```
`mock_client.py selftest` = 4 positive flows (one over real HTTP) + 21 tamper/negative cases, each refused at
the named step: modified / wrong-type / unknown-key / replayed ServerHello, tampered ServerFinished, unregistered,
revoked, clone (registered device_id, wrong K_dev → Alert 3 at ClientFinished), rate limit, wrong session_id,
idle expiry, c2s replay / reorder / flipped tag, s2c reorder / replay, downgrade, below-NVS-max, wrong target,
image ≠ manifest, untrusted vendor key.

## 3. Real end-to-end on the Mac with your real B1 keys (mock device over HTTP)

```bash
cd $REPO/server/pqc && source ~/.venvs/secure-iot-pqc/bin/activate

# B2: sign a release (needs the built image; keys default to ~/secure-iot-keys + keys/vendor_private.pem)
python sign_manifest_v2.py sign \
  --bin ../../esp32s3/secure_iot_device/build/secure_iot_device.bin \
  --version 10 --build-id "$(git -C ../.. rev-parse --short HEAD)"
python sign_manifest_v2.py verify --mf2 ../signed_v2/firmware.mf2 --bin ../signed_v2/firmware.bin --current-version 9

# B3: register the mock device, start the server (terminal 1)
python register_device.py add --mock-kdev $(python -c "print('42'*32)") --mac 02:00:00:00:00:01
python pqc_ota_server.py --port 8001

# B4: mock device run (terminal 2)
python mock_client.py run --url http://127.0.0.1:8001                  # expect: OTA OK: v10 ... reported confirmed
python mock_client.py run --url http://127.0.0.1:8001 --fw-version 10  # expect: no update offered
python register_device.py list                                         # mock device max_ver=10
```
`sign` refuses a version ≤ the last line in `server/signed_v2/released.txt`. If you only want to test, sign
into another folder: `--out /tmp/signed_v2_test` and start the server with `--release-dir /tmp/signed_v2_test`.
macOS asks once whether Python may accept incoming connections: allow it, so the ESP32 can reach port 8001 later.

Suggested `.gitignore` lines: `server/pqc/state/`, `server/signed_v2/firmware.bin`.

## 4. Interop notes for Track A3 / A4 (all normative bytes come from the plan; these fix the rest)

- **Manifest check order and step names** (`manifest_vectors.h`, `expect_fail_at`): `length` (2548 or 2612) →
  `format` (magic, fmt, body_len, reserved = 0, no unknown flag bits, HAS_ECDSA required, length matches flags,
  security_version = 0) → `target` (exact, zero padding) → `key_id` → `mldsa` → `ecdsa` → `version`
  (`> max(current, nvs max_ver)`) → `size` (`0 < size ≤ 0x180000`) → after download `digest`.
  Vectors use synthetic vendor keys `mfv_vendor_mldsa_pk` / `mfv_vendor_ecdsa_pub`; context current_version 9.
- **Handshake step names** (`pqc_session_vectors.h`): `sh_length` → `sh_header` → `server_sig`;
  `sf_length` → `sf_header` → `sf_session` → `server_finished`; records `rec_header` → `rec_seq` → `rec_auth`.
- **Records:** GCM nonce = `iv XOR (00 00 00 00 ‖ seq_u64)`, AAD = `session_id ‖ dir ‖ 12-byte header`. Header checks:
  flags = 0, len ≤ 16384, known type. Seq must be exactly the next one.
- **CTRL JSON** sent by the mock (compact): `{"op":"check"}`, `{"op":"get","off":0,"max":65536}`,
  `{"op":"report","ver":10,"state":"confirmed"}`. The server accepts any valid JSON with these keys.
  Server replies: `{"update":true,"ver":10,"size":N}` + MANIFEST record, or `{"update":false}`; `{"ok":true}` for report.
  A `get` response holds ≤ 16 FW_CHUNKs of ≤ 4096 B and ends with FW_END once the image is complete.
- **Deterministic transcript:** device RNG call 1 = `eph_seed64` (64 B, `keypair_derand`), call 2 = `nonce_c`.
  Server RNG order: `session_id`, `nonce_s`, `enc_coins_static`, `enc_coins_eph` (`encaps_derand`).
  ServerHello signature is FIPS 204 deterministic (verifies like any hedged signature).
- **`[PQC_EK]` provisioning print** (A3, firmware built with `PQC_PROVISION=1`), parsed by `register_device.py --log`:
  ```
  [PQC_EK] BEGIN 800
  [PQC_EK] <64 hex chars>        25 lines, 32 bytes each (any chunking accepted)
  [PQC_EK] END device_id=<32 hex>
  ```
  ESP log prefixes and colours before `[PQC_EK]` are ignored. Import refuses a modulus-check failure or a
  printed device_id that does not match the ek.
- **Alerts:** 1 unknown/revoked device, 3 bad ClientFinished (failure logged in `hs_failures`), 4 rate limit
  (> 3 handshakes/min/device), 5 bad record or malformed message, 6 unknown/expired session (idle > 300 s).
- **Report timing (P8):** the mock reports `confirmed` in the same session after the digest check. On hardware the
  device reports after `esp_ota_mark_app_valid_cancel_rollback()` on the new image, in its next session.
- ATTEST_CHAL/RESP (optional in §3.4) is not implemented: the server has no copy of `K_attest`.

## 5. Hardware negative tests for Gate A4 (test-only server flags)

`pqc_ota_server.py` has three test-only flags. All are off by default and print a large warning banner:
`--no-self-check` (offer whatever is in `--release-dir`, even a manifest that fails verification),
`--offer-any` (offer even when not newer: downgrade test), `--corrupt-image` (serve an image that does not match
the manifest digest). `make_tampered_releases.py` builds one release dir per real-key negative case from your
good signed release, checks with the real public keys that each case fails at exactly its step, and writes
`EXPECTED.txt` next to it (the server prints it at startup).

```bash
cd $REPO/server/pqc && source ~/.venvs/secure-iot-pqc/bin/activate
python make_tampered_releases.py --from ../signed_v2 --out ../signed_v2_negative --current-version 9

# one case at a time (Ctrl-C between cases); the board must refuse BEFORE esp_ota_begin
python pqc_ota_server.py --no-self-check --release-dir ../signed_v2_negative/mldsa-sig-bitflip      # mldsa
python pqc_ota_server.py --no-self-check --release-dir ../signed_v2_negative/body-byte-flip         # mldsa
python pqc_ota_server.py --no-self-check --release-dir ../signed_v2_negative/ecdsa-sig-bitflip      # ecdsa
python pqc_ota_server.py --no-self-check --release-dir ../signed_v2_negative/wrong-target           # target
python pqc_ota_server.py --no-self-check --release-dir ../signed_v2_negative/wrong-key-id           # key_id
python pqc_ota_server.py --no-self-check --offer-any --release-dir ../signed_v2_negative/version-equal-current  # version
python pqc_ota_server.py --corrupt-image --release-dir ../signed_v2   # digest (after download, before esp_ota_end)
python pqc_ota_server.py --release-dir ../signed_v2                   # back to normal: good v10 is accepted
```
`--current-version` is the `CURRENT_FIRMWARE_VERSION` running on the board. The board's NVS `ota/max_ver`
and the registry's `max_ver` must both be below the good release's version, or the server/device will (correctly)
treat it as not newer. `make_tampered_releases.py` does not touch `released.txt`; the `wrong-key-id` case
uses a throwaway ML-DSA key that is discarded after the run. Each case was checked here with the mock device:
every one is refused at its step, and the good release still installs without flags.
