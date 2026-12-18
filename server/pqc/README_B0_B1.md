# Track B0 + B1 on macOS: PQC environment, KATs, keys, headers

Contract: `pqc/PQC_PUF_UPGRADE_PLAN.md` §2 (key hierarchy) and §3 (wire formats).
Files in `server/pqc/`:

| File | Purpose |
| --- | --- |
| `requirements.txt` | pinned Python packages (pins keep the vectors byte-identical across machines) |
| `pqc_common.py` | sizes, labels, ctx strings, HKDF, liboqs wrappers (incl. `encaps_derand` via ctypes), C array writer. B2–B4 reuse it |
| `pqc_kat.py` | **B0**: liboqs ↔ kyber-py / dilithium-py cross checks, writes `vectors/pqc_vectors_lib.json` + `.h` |
| `gen_headers.py` | **B1**: creates/validates keys, writes public keys + firmware headers, prints key ids |
| `vectors/pqc_vectors_lib.{json,h}` | reference output from the Linux run (you should reproduce the same SHA-256) |

## 0. One-time prerequisites

```bash
xcode-select --install            # clang, git (skip if already installed)
brew install cmake ninja          # build tools for liboqs
brew list liboqs 2>/dev/null && echo "WARNING: Homebrew liboqs found, see note below"
```

Note: liboqs-python searches the system library path *before* `~/_oqs`, so a Homebrew `liboqs` of another
version would be loaded instead. `pqc_kat.py` fails its first check if liboqs is not 0.16.x. If you hit that,
`brew uninstall liboqs` (or `brew unlink liboqs`).

## 1. Build liboqs 0.16.0 into ~/_oqs (explicit, instead of the auto-build on first import)

```bash
cd /tmp && rm -rf liboqs
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -G Ninja \
  -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX="$HOME/_oqs"
cmake --build liboqs/build --parallel
cmake --install liboqs/build
ls ~/_oqs/lib/liboqs*.dylib       # expect liboqs.dylib (plus versioned names)
```

liboqs-python loads `~/_oqs/lib/liboqs.dylib` by absolute path, so **no `DYLD_LIBRARY_PATH` is needed**.
If you install elsewhere, set `export OQS_INSTALL_PATH=/that/prefix` (not `DYLD_LIBRARY_PATH`, which
macOS SIP strips from many processes anyway). If you skip this step, the first `import oqs` clones and
builds the same tag into `~/_oqs` itself (needs git + cmake; takes a minute or two).

## 2. Python environment

```bash
REPO=$REPO          # your local repo root (the folder with server/, keys/, esp32s3/)
cd "$REPO/server/pqc"
python3 -m venv ~/.venvs/secure-iot-pqc
source ~/.venvs/secure-iot-pqc/bin/activate
pip install -U pip
pip install -r requirements.txt
python -c "import oqs; print(oqs.oqs_version(), oqs.oqs_python_version())"   # expect: 0.16.0 0.16.0.2
```

## 3. Gate B0: KATs and vectors

```bash
cd "$REPO/server/pqc" && source ~/.venvs/secure-iot-pqc/bin/activate
python pqc_kat.py                      # 10 seeds / 10 signing rounds; exit code 0 = Gate B0 PASS
shasum -a 256 vectors/pqc_vectors_lib.json vectors/pqc_vectors_lib.h
```

Expected (Linux reference run, same pinned versions):
```
9c8d8f7419bae135ab845ab35f40e68156d955e8351e12e94f52035dcb4dce0a  vectors/pqc_vectors_lib.json
9c1529c6cddf39d447ed56c5321bd418d2783e7c76012ddd23f7f50837f0ba1c  vectors/pqc_vectors_lib.h
mock device_id = 78cf674fbcbaa31369a35a8bfb85efb3
```
Matching hashes prove your Mac build computes exactly what this run did. The vectors are synthetic
(SHA-256 of fixed labels), not real keys. Hand `pqc_vectors_lib.h` to Track A2 (`pqc_selftest()`).

What it checks: see the docstring at the top of `pqc_kat.py` (ek/dk equality from 64-byte `d‖z`, cross
encaps/decaps, `encaps_derand` equality, implicit rejection, ek modulus check, ML-DSA-44 pure+ctx both
directions, sk-encoding agreement, 8 negative cases per round, A1's `seed64` for mock `K_dev`).

## 4. Gate B1: keys and headers

```bash
cd "$REPO/server/pqc" && source ~/.venvs/secure-iot-pqc/bin/activate
python gen_headers.py                  # default --keydir ~/secure-iot-keys
ls -la ~/secure-iot-keys               # drwx------ and -rw------- on every file
```

Writes:
- private (never commit): `~/secure-iot-keys/{vendor_mldsa_sk.bin, server_mldsa_sk.bin, provisioning_p256.pem}` (+ pk copies)
- public: `keys/vendor_mldsa_pk.bin`, `keys/server_mldsa_pk.bin`, `keys/provisioning_public.pem`, `keys/pqc_public_keys.json`
- headers: `esp32s3/secure_iot_device/main/{vendor_mldsa_pk.h, server_mldsa_pk.h, provisioning_public_key.h}`
  - `vendor_mldsa_pk[1312]`, `vendor_mldsa_key_id[8]`; `server_mldsa_pk[1312]`, `server_mldsa_key_id[8]`;
    `provisioning_public_key[65]` (0x04‖X‖Y, same layout as `vendor_public_key.h`)

Prints `key_id = SHA-256(pk)[0:8]` for each ML-DSA key (the vendor one goes into manifest v2 offset 96).

**Provisioning key, one source of truth.** `gen_headers.py` and Track A1's `puf_tools/puf_provision.py keygen`
use the same private key path, public PEM path and byte-identical header (verified with `cmp`). Whichever runs
first creates `~/secure-iot-keys/provisioning_p256.pem`; the other only reuses it and rewrites the same public
files. Neither tool ever overwrites an existing private key. If you prefer A1's tool to own it, run
`python gen_headers.py --skip-provisioning`.

Safety behaviour: refuses a `--keydir` inside the repo; never overwrites or rotates a key; refuses to change a
`keys/*_pk.bin` that differs from the key dir (protects compiled-in keys); re-running is idempotent.

Back up `~/secure-iot-keys/vendor_mldsa_sk.bin` offline (encrypted USB / password manager). `server_mldsa_sk.bin`
moves to the OTA server host in B3. Add to `.gitignore` if you keep a git repo: `*_sk.bin`, `*private*.pem`,
`provisioning_p256.pem`.
