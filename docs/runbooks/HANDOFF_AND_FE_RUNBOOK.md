# Phase 4: corrected stats, reference fuzzy extractor, hash-only handoff test (2026-12-12)

## 0. Duplicates and corrected Phase 3a numbers (host only, 1 min)
174 of the 254 dumps were duplicates, from logs parsed more than once (`parse-log` appends, and `tee -a` keeps growing the log). What changes:
- **Barely affected:** BER vs majority (3.61 %), warm BER (4.06 %), pairwise (5.1 %), HW, autocorrelation. Duplicates only reweight samples, and the majority reference is still a majority. The fe-sim results already used the 80 unique dumps.
- **Overstated:** the sample count. You have **80 unique boots** (about 58 room + 22 warm, if the warm log wasn't duplicated), not 254. The "unstable cells 21 %" figure counts flips over ~58 boots, not 232. Fine for Phase 3; just quote n = 80.

`parse-log` now skips dumps already in the output file and tells you how many it skipped, so this can't happen again. Please rerun once and paste the top block:
```bash
T=$REPO/tools/puf_capture.py
$PY $T analyze ~/puf_phase3/dumps.jsonl --ref-label en_tap | head -16
```

## 1. Reference fuzzy extractor (host only, ~2 min)
`fe_reference.py` is the spec for the C port:
- BCH encode/decode (Berlekamp–Massey + Chien), repetition code, code-offset sketch
- HKDF-SHA256, the helper-record format (72-B header + W + 64-B vendor signature)
- KCV check, and ECDSA P-256 sign/verify of the record

Copy it next to `puf_capture.py`, then:
```bash
F=$REPO/tools/fe_reference.py
$PY $F selftest                                                           # SELFTEST PASSED
# enroll on dump 0, reconstruct on every other unique dump (characterization window, offset 0)
$PY $F eval ~/puf_phase3/dumps.jsonl --enroll 0
# a second, independent slice of the window, majority-of-15 enrollment
$PY $F eval ~/puf_phase3/dumps.jsonl --enroll majority:15 --offset-bits 16384
```
Expect `Reconstructions: N OK, 0 failed`, the mean raw bit errors corrected (~5 % for single enrollment), and the worst BCH errors per block well under t = 24. K_dev is never printed. Paste both outputs.

## 2. Hash-only handoff test (two separate flashes)
Question: can the app read the production window `0x3FCF4000–0x3FCF4280` intact in `app_main`, so the fuzzy extractor can run in the app? The bootloader and the app each print only `SHA-256` of those 640 bytes. **Equal hashes in the same boot** mean nothing wrote the window in between. Raw production bits are never printed.

Reference hashes (if you see these, the window is all zeros / all 0xFF):
- 640 × `0x00`: `9e132485d5107211de325a45e7917cbe3e4b5b9cde3e4ee91d7d2102317759ee`
- 640 × `0xFF`: `19ec806316e644d8865311c13826f0e5ffe27b39af49471137b3fbae4103b44b`

The C SHA-256 in the hook was compiled on a host and matches Python's `hashlib` on a 640-B buffer. Both the host-test and device code paths compile cleanly with `-Wall -Wextra -Werror`. It has not been built with the Xtensa toolchain yet; that's step H1.2.

### H1 — bootloader only
1. Keep a copy of the current hook, then replace it:
   ```bash
   cd $REPO/esp32s3/secure_iot_device
   cp bootloader_components/sram_puf_hook/sram_puf_hook.c ~/puf_phase3/sram_puf_hook.phase3.c
   cp <downloaded>/handoff_test/sram_puf_hook.c bootloader_components/sram_puf_hook/sram_puf_hook.c
   grep -nE "define PUF_(DIAG_ENABLE_READ|HANDOFF_HASH)" bootloader_components/sram_puf_hook/sram_puf_hook.c   # READ 0, HASH 1
   ```
2. Build and check:
   ```bash
   idf.py bootloader
   ls -l build/bootloader/bootloader.bin           # expect ~22 KB, under 32768
   xtensa-esp32s3-elf-objdump -d build/bootloader/bootloader.elf | grep -A2 -E "<(bootloader_before_init|puf_sha256_region|puf_sha256_block)>:"
   ```
   Each `entry a1, N` should be ≤ ~160 (the SHA block function keeps a 64-B schedule on the stack).
3. **Pause: board on the `UART` connector only.** Flash the bootloader only, as in B.1 (`-b 230400 --before default-reset --after no-reset write-flash ... 0x0 build/bootloader/bootloader.bin`).
4. Open `miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a ~/puf_phase4/h1.log` and tap RESET **3 times**.
   Expect one `[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=…` line per boot, with a **different value every boot** (the raw bits are noisy, so the hash changes). The app keeps running as before.
   - Same hash every boot, or one of the reference hashes above → the window is cleared or filled before the hook runs. Tell me before going on.
5. Recovery if needed: B.5 with `~/puf_phase0/recovery_bootloader.bin`, or reflash the previous hook from `~/puf_phase3/sram_puf_hook.phase3.c`.

### H2 — app only (after H1 passes)
1. Copy `puf_handoff_check.c` into `main/`.
2. `main/CMakeLists.txt`: change `SRCS "main.c"` to `SRCS "main.c" "puf_handoff_check.c"`.
3. `main/main.c`: add the prototype above `app_main` and make the call the **first line** of `app_main`:
   ```c
   void puf_handoff_check(void);

   void app_main(void)
   {
       puf_handoff_check();
       esp_err_t result = nvs_flash_init();
       ...
   ```
4. Build, then flash **app only** (the CH343 needs 230400):
   ```bash
   idf.py build
   $PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m 0x20000 build/secure_iot_device.bin
   ```
   `idf.py build` also rebuilds the bootloader from the same source. Don't flash it; it's identical to what H1 flashed.
5. Monitor (`tee -a ~/puf_phase4/h2.log`) and tap RESET **5 times**. For every boot, check:
   - `[PUF_HANDOFF] bl  sha256(…)=X` and later `[PUF_HANDOFF] app sha256(…)=X`: **same X within the boot**.
   - The `heap_init` lines show a region ending at `3FCF4000` and the next one starting at `3FCF4400` (the reservation worked).
6. Quick checker:
   ```bash
   grep -o "PUF_HANDOFF\] [a-z]* *sha256([^)]*)=[0-9a-f]*" ~/puf_phase4/h2.log | awk '{print $2, $NF}' | sed 's/.*=//' | paste - - | awk '{print ($1==$2)?"MATCH":"MISMATCH", $1}'
   ```
7. Recovery for the app: reflash the Phase 0 copy `~/puf_phase0/ota0.bin` at `0x20000`, same command.

### Outcomes
| Result | Meaning | Next |
| --- | --- | --- |
| All boots MATCH, heap lines show the hole | The app can read the untouched window | Fuzzy extractor runs in the app (C port of `fe_reference.py` + PSA HKDF), enrollment mode, helper record in NVS |
| MISMATCH | Something (startup code, Core 1 boot, a ROM/IDF buffer) writes the window before `app_main` | Try another production offset or run the extractor in the bootloader (fallback design) |
| `app sha256 FAILED` | PSA init issue that early | Move the call after `psa_crypto_init()` in `app_main` and retest |

Paste back: §0 output, both §1 `eval` outputs, H1 objdump lines + bootloader size + 3 bl hash lines, H2 checker output + the `heap_init` lines.
