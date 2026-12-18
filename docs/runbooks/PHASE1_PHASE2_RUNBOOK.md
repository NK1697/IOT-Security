# Phase 0 verdict, Phase 1 runbook, Phase 2 capture plan

Board: ESP32-S3 (QFN56) rev v0.2, 8 MB quad flash, 2 MB in-package PSRAM, CH343 UART bridge.
`UART_PORT=/dev/cu.wchusbserialXXXXXXXXXXX`. esptool v5.6.0: use `-b 230400` (460800 failed on the CH343).

---

## Part A — What Phase 0 tells us

| Item | Verdict | Action |
| --- | --- | --- |
| **2 MB PSRAM in eFuse** | The chip is an ESP32-S3R2 (module likely `WROOM-1-N8R2`). `sdkconfig` has no `CONFIG_SPIRAM` → PSRAM is present but unused. It is DRAM inside the package, not a PUF candidate, and it doesn't change the internal SRAM map. | No change. **Keep `CONFIG_SPIRAM` off during all PUF work**: enabling it changes heap layout and adds MMU/cache setup. Docs saying "no PSRAM" should read "PSRAM present, disabled". |
| **ota_1 bad checksum** (`2a6d03d-dirty`, Oct 27) | `otadata` has only entry0 (`seq=1`, `VALID`) → `ota_0` is active and the bootloader never looks at `ota_1`. Most likely a half-written or deliberately corrupted image from earlier OTA tests. | Harmless now. Note: rollback has **no fallback**: if `ota_0` were ever marked invalid there is nothing bootable. Phase 5's first OTA will overwrite `ota_1`. Don't flash anything there now. |
| **`ota_0` = `835a371-dirty`, Oct 29** | This is the stack-fixed v7 build, not the old crashing one (the crashing `2a6d03d` is the dead `ota_1`). It ran 40 s with no panic, only `Wi-Fi disconnected; retrying` every ~2.4 s. | The "old ota_0 interferes" worry is resolved. **No app flash needed.** The Wi-Fi retry lines are harmless serial noise; the capture tool ignores them. |
| **Bootloader hashes differ but `cmp -n` matched** | Expected: the readback is the full 32 KB slot (`0x0–0x8000`); everything after the real image is erased flash (`0xFF`). The SHA covers the padding, `cmp -n` only the image length. | Confirm with A.1 below, then use the git baseline as the exact recovery image. |
| **Cold plug on UART missed ROM + bootloader** | Confirms the review: the CH343 enumerates after the hook has already run. | Phase 1/2 use the **hold-RESET-while-plugging** cold boot (Part C). It needs no extra hardware. |
| **Native USB: port dies on RESET** (`Errno 6`) | Confirms USB-Serial-JTAG is unusable for capture. | Use the `UART` connector only from now on. |
| **eFuses** | ROM printing enabled on UART and USB; no secure boot / encryption / JTAG disables. | OK for Phase 1–3. |

### A.1 Confirm the padding explanation and stage the recovery image (host only)
```bash
cd ~/puf_phase0
N=$(stat -f%z baseline_git.bin); echo "baseline size: $N"
tail -c +$((N+1)) bootloader_readback.bin | LC_ALL=C tr -d '\377' | wc -c      # expect 0
head -c $N bootloader_readback.bin | shasum -a 256                            # expect 86779f27...
cp baseline_git.bin recovery_bootloader.bin && shasum -a 256 recovery_bootloader.bin
```
If the first number is `0` and the second hash is `86779f27…`, the chip is running exactly the git baseline. `~/puf_phase0/recovery_bootloader.bin` is now the recovery image (it lives outside the repo, so the deleted `build/bootloader/bootloader_flashed.bin` in your working tree doesn't matter; don't `git clean` anyway).

---

## Part B — Phase 1: flash the hook bootloader (`PUF_DIAG_ENABLE_READ = 0`)

Goal: show `[PUF_HOOK]` prints before the 2nd-stage bootloader banner, and boot is otherwise unchanged. One variable: **bootloader at `0x0` only**.

### B.0 Pre-flight (host, board unplugged)
```bash
cd $REPO/esp32s3/secure_iot_device
source $REPO/v6.1/esp-idf/export.sh
export PY=~/.espressif/python_env/idf6.1_py3.15_env/bin/python
export UART_PORT=/dev/cu.wchusbserialXXXXXXXXXXX
grep -n "define PUF_DIAG_ENABLE_READ" bootloader_components/sram_puf_hook/sram_puf_hook.c   # must show 0
shasum -a 256 build/bootloader/bootloader.bin    # must be 09c330be65ae6e47...
ls -l ~/puf_phase0/recovery_bootloader.bin
mkdir -p ~/puf_phase1
```
Do **not** rebuild; we flash the exact binary you already checked in Phase 0.

### B.1 Flash bootloader only
**Pause: plug ONLY the `UART` connector.** Then:
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 \
  --before default-reset --after no-reset \
  write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
  0x0 build/bootloader/bootloader.bin 2>&1 | tee ~/puf_phase1/flash.log
```
Expect `Wrote 21312 bytes ... at 0x00000000` and `Hash of data verified.` `--after no-reset` leaves the chip waiting in download mode so you can open the monitor first and see the whole boot.

### B.2 Watch the first boot
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee ~/puf_phase1/boot_rst1.log
```
With the monitor open, **tap RESET once**. Let it run ~15 s, then quit with `Ctrl+]`.

Pass criteria, in this order:
1. `ESP-ROM:esp32s3-20210327`, `rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)`
2. ROM loader lines ending in `entry 0x403c8908`
3. `[PUF_HOOK] Diagnostic hook bootloader_before_init executed (Target: 0x3FCF1000)`
4. `ESP-IDF v6.1 2nd stage bootloader` with a **new** compile time (not `Oct 27 2026 21:36:48`)
5. `Loaded app from partition at offset 0x20000`, then the same app lines as Phase 0 (`835a371-dirty`, ECDSA self-tests passed, Wi-Fi retry lines)

Repeat B.2 twice more (two more RESET taps, `boot_rst2.log`, `boot_rst3.log`). `[PUF_HOOK]` must appear exactly once per boot.

### B.3 Rehearse the Phase 2 cold boot (still PUF_DIAG=0)
This checks that hold-RESET-while-plugging catches the boot from the very first ROM byte.
1. Quit the monitor. **Unplug the UART cable. Wait 10 s** (nothing else connected).
2. In the terminal, start this waiting command (it opens the port the moment it appears):
   ```bash
   while [ ! -e $UART_PORT ]; do sleep 0.05; done; sleep 0.3; \
   $PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee ~/puf_phase1/boot_coldh.log
   ```
3. **Press and HOLD RESET** (not BOOT), and while holding it plug the UART cable in.
4. Keep holding until the miniterm banner (`--- Miniterm on ...`) appears, then wait one more second and **release RESET**.
5. Let it run 10 s, quit.

Pass: the log starts with `ESP-ROM:esp32s3-20210327` and `rst:0x1 (POWERON)`, followed by `[PUF_HOOK]`.

### B.4 What to paste back
- `flash.log` last ~8 lines
- From `boot_rst1.log`: the lines for pass criteria 1–5
- Whether `[PUF_HOOK]` appeared once in each of rst1/2/3
- First ~12 lines of `boot_coldh.log`

### B.5 If anything goes wrong (no output, boot loop, `invalid header`)
1. **Hold BOOT, tap RESET, release BOOT** (ROM download mode).
2. ```bash
   $PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before no-reset --after hard-reset \
     write-flash --flash-mode dio --flash-size 8MB --flash-freq 80m \
     0x0 ~/puf_phase0/recovery_bootloader.bin
   ```
3. Open miniterm, tap RESET, confirm the old compile time `Oct 27 2026 21:36:48` and that the app boots. Paste me the log.

---

## Part C — Phase 2 plan (after Phase 1 passes)

### C.1 Install and self-test the tool (no board)
Copy `puf_capture.py` into your repo, e.g. `$REPO/tools/puf_capture.py`, then:
```bash
$PY $REPO/tools/puf_capture.py selftest     # must end with SELFTEST PASSED
```

### C.2 Enable the read loop and rebuild only the bootloader
1. Edit `bootloader_components/sram_puf_hook/sram_puf_hook.c` line 21: `#define PUF_DIAG_ENABLE_READ    1`
2. ```bash
   idf.py bootloader
   ls -l build/bootloader/bootloader.bin     # must stay well under 0x8000 (32768)
   xtensa-esp32s3-elf-objdump -d build/bootloader/bootloader.elf | grep -A2 -E "<(bootloader_before_init|puf_diag_read_window)>:"
   ```
   The `entry a1, N` value in each function should be small (≤ 64). Paste it to me.
3. Flash exactly as B.1 (bootloader only, `--after no-reset`). **Discard the first boot after flashing**: the esptool stub ran in SRAM.
4. Sanity check: miniterm + one RESET tap; you should see `--- BEGIN PUF DIAGNOSTIC DUMP ... (64 WORDS) ---`, 16 rows, `--- END ... SUM=... XOR=... ---`. Same recovery as B.5.

### C.3 The 5 + 1 (+3) capture session (SUPERSEDED by Part D: cold_h lands in download mode on this board)
```bash
mkdir -p ~/puf_phase2; T=$REPO/tools/puf_capture.py
TAG="$(git -C $REPO rev-parse --short HEAD)+PUF_READ=1"

# 5 true cold boots (tool walks you through unplug -> wait -> hold RESET -> plug -> release)
$PY $T capture --port $UART_PORT --label cold_h --count 5 --off-time 10 \
   --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG" --temp 24

# 1 warm-ish control: cable stays in, quick RESET tap
$PY $T capture --port $UART_PORT --label en_tap --count 1 --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG"

# 3 exploratory long EN holds (tests whether a 10 s RESET hold = cold boot)
$PY $T capture --port $UART_PORT --label en_hold_10s --count 3 --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG"

$PY $T analyze ~/puf_phase2/dumps.jsonl --csv ~/puf_phase2/bits.csv | tee ~/puf_phase2/analysis.txt
```
(`--temp` is optional; give a room-temperature guess if you have no thermometer.)

Notes:
- The tool opens the port with DTR/RTS low so the auto-reset circuit doesn't reset the chip.
- It keeps only the **first** dump after each prompted boot. Anything later in the same boot (e.g. a crash reboot) is saved as `unsolicited` and excluded from analysis.
- Every serial byte is also saved to `dumps.jsonl.raw.log` with timestamps.
- A cycle with no complete dump within 30 s is not recorded; rerun it.

### C.4 Reading the decision gate
- `SCRUBBED` (all `0x00`/`0xFF`) or `DETERMINISTIC` (identical every cold boot) → ROM touches this window. We switch the hook to the CAND-04 backup `0x3FCB0000` and repeat C.2–C.3.
- `PUF_CANDIDATE_PASS` → retention is very likely; next is Phase 3 scaling (bigger window, more boots, off-time sweep, EN-hold validation).
- `en_tap` distance near 0 means RAM survived the tap (true warm). Near the cold BER means the tap powered SRAM down. `en_hold_10s` close to the cold BER is the first sign that we can automate Phase 3.

### C.5 Paste back
- `analysis.txt` (statistics only, no raw bits)
- The `objdump` entry lines and the new `bootloader.bin` size

Keep `dumps.jsonl` local. This window's bits are characterization data and will never be used as the real key.


---

## Part D — Revised Phase 2 capture (2026-12-12, after Phase 1)

### D.0 What happened in B.3, and what it means
Phase 1 passed. The hold-RESET cold plug reached the first ROM byte but strapped `boot:0x0 (DOWNLOAD)`: GPIO0 was low when RESET was released. On DevKitC boards GPIO0 and EN are driven by two transistors from the bridge's DTR/RTS lines, so the likely cause is the CH343 macOS driver leaving DTR/RTS in a "GPIO0 low" combination on the **first open after enumeration** (your plug-then-open-then-tap test used a later open and worked). That's my best explanation, not a measured one.

Two ways forward, run in this order in one session:
1. **One more try at true cold boots** with the updated tool: after opening the port it closes and reopens it and walks DTR/RTS through a known sequence ending with both released, all while you still hold RESET. Cheap; may fix it.
2. **EN-hold sweep** (works today): holding RESET drives `CHIP_PU` low, which per the datasheet powers the chip down. If SRAM really loses state, dumps will settle into a stable fingerprint plus a few % noise once the hold is long enough. If SRAM keeps its content, every dump will look like leftover data from the previous boot. The sweep tells these apart without any extra hardware.

### D.1 Update the tool
Copy the updated `puf_capture.py` over your repo copy (new: download-mode detection, cold-plug line fix, timed EN-hold countdown, within-class statistics), then:
```bash
T=$REPO/tools/puf_capture.py
$PY $T selftest            # must end with SELFTEST PASSED
```
C.1/C.2 still apply: flip `PUF_DIAG_ENABLE_READ` to `1`, `idf.py bootloader`, flash bootloader only as in B.1, check one dump with a RESET tap.

### D.2 Cold-plug retry (DONE 2026-12-12: failed, every attempt hit download mode; skip)
```bash
mkdir -p ~/puf_phase2
TAG="$(git -C $REPO rev-parse --short HEAD)+PUF_READ=1"
$PY $T capture --port $UART_PORT --label cold_h --count 2 --keep-going --off-time 10 \
   --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG"
```
Follow the prompts: unplug → wait → **hold RESET** → plug UART → keep holding until **"PORT OPEN -> RELEASE RESET NOW"** (this now takes ~1.5 s longer) → release.
- If either cycle records a dump: run `--count 5` again (so you have ≥5 `cold_h`), then go to D.3.
- If both say **DOWNLOAD MODE**: try once more with `--count 1 --plug-settle 2`. If that also fails, stop trying cold plugs: D.3 alone is enough for Phase 2.

After a download-mode cycle, tap RESET once (cable in, nothing held) to return to normal boot.

### D.3 EN-hold sweep (SUPERSEDED by Part E: run through miniterm instead)
Each `en_hold_*` cycle: press and hold RESET, hit Enter with your other hand, keep holding through the countdown, release on **RELEASE RESET NOW**. `--settle 10` lets the app run 10 s between cycles so every boot starts from the same kind of RAM state.
```bash
for spec in "en_hold_30s 3" "en_hold_10s 5" "en_hold_3s 3" "en_hold_1s 3"; do
  set -- $spec
  $PY $T capture --port $UART_PORT --label $1 --count $2 --settle 10 --keep-going \
     --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG"
done
$PY $T capture --port $UART_PORT --label en_tap --count 3 --settle 10 --keep-going \
   --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG"
```
(zsh: the `set -- $spec` split works in bash; in zsh use `for l n in en_hold_30s 3 en_hold_10s 5 en_hold_3s 3 en_hold_1s 3; do ... --label $l --count $n ...; done`.)

### D.4 Analyze
```bash
# If you got >= 5 cold_h dumps:
$PY $T analyze ~/puf_phase2/dumps.jsonl --ref-label cold_h | tee ~/puf_phase2/analysis_cold.txt
# Always:
$PY $T analyze ~/puf_phase2/dumps.jsonl --ref-label en_hold_30s --csv ~/puf_phase2/bits.csv | tee ~/puf_phase2/analysis_hold.txt
```

### D.5 How I'll read it
| Pattern | Meaning | Next |
| --- | --- | --- |
| `en_hold_30s` gate = `PUF_CANDIDATE_PASS`; 10 s and 3 s classes have the same distance-to-ref and within-class pairwise as 30 s; `en_tap` much closer to the previous dump | EN hold powers SRAM down; long holds give real power-up states. If `cold_h` exists, it matches too. | Phase 3 uses `en_hold_10s` (or 3× the plateau start), automatable later with a scripted RTS hold. |
| Every class (even 30 s) `DETERMINISTIC`, or dumps ~identical to the previous dump | EN doesn't drop SRAM power; this window keeps leftover app data. | We need real power removal: a ~$5 3.3 V USB-UART adapter (wire GND + its RX to GPIO43 only) plus a USB power switch. I'll write that setup. |
| `SCRUBBED` in every class | ROM clears this window at every boot. | Move the hook to CAND-04 (`0x3FCB0000`) and repeat. |
| Distances keep rising from 1 s → 30 s with no plateau | Slow decay; 30 s may still be partial. | Add a 60 s class before deciding. |

### D.6 Paste back
`analysis_hold.txt` (and `analysis_cold.txt` if it exists), the D.2 outcome (how many cycles hit download mode), and the `objdump` entry lines plus the new `bootloader.bin` size from C.2. Keep `dumps.jsonl` local.


---

## Part E — Phase 2 capture through a miniterm pipe (RETIRED: the pipe crashed on macOS; use miniterm + tee + parse-log, Part F)

### E.0 What changed
When the tool opened the CH343 itself, every boot strapped download mode, even plain RESET taps. `miniterm --raw --dtr 0 --rts 0` on the same port boots cleanly. Both use pyserial and set DTR/RTS to 0 before opening, so I can't see why from here. Instead of guessing, the tool now has a **`--stdin` mode**: miniterm owns the port (the setup you've proven works), and the tool only reads miniterm's output through a pipe. It never touches the port or DTR/RTS.

Other changes:
- `--plan` runs several blocks in one session, so you only start miniterm once.
- The EN-hold prompt no longer needs Enter. It counts down "get ready", then **PRESS AND HOLD**, then **RELEASE**.
- Cold plugs (`cold_h`) are dropped for now. The EN-hold sweep answers the Phase 2 question on its own (D.5 table).

### E.1 Update and self-test
Copy the new `puf_capture.py` over your repo copy, then:
```bash
T=$REPO/tools/puf_capture.py
$PY $T selftest                                   # SELFTEST PASSED
mkdir -p ~/puf_phase2 && mv ~/puf_phase2/dumps.jsonl.raw.log ~/puf_phase2/failed_downloadmode.raw.log 2>/dev/null
TAG="$(git -C $REPO rev-parse --short HEAD)+PUF_READ=1"
```

### E.2 Pipe check (one RESET tap, ~30 s)
Board plugged in by the `UART` connector only. The bootloader with `PUF_DIAG_ENABLE_READ=1` is already flashed.
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 \
 | $PY $T capture --stdin --plan en_tap:1 --settle 5 --out ~/puf_phase2/pipecheck.jsonl --bootloader-tag "$TAG"
```
Tap RESET when told to. Expect `got dump 0x3fcf1000..0x3fcf1100 rst=0x1 (POWERON) HW=0.xxx  OK`, then `Recorded 1 dump(s)`. **Press `Ctrl+]` to close miniterm.**
Don't type anything else in that terminal while it runs: miniterm sends your keystrokes to the chip. Prompts and serial output share the window; that's expected.

### E.3 Full sweep (~7 min, one session, cable stays plugged)
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 \
 | $PY $T capture --stdin \
     --plan en_hold_30s:3,en_hold_10s:5,en_hold_3s:3,en_hold_1s:3,en_tap:3 \
     --settle 10 --keep-going --out ~/puf_phase2/dumps.jsonl --bootloader-tag "$TAG"
```
Follow the prompts: keep your hand on RESET (never BOOT), press and hold at **PRESS AND HOLD RESET NOW**, let go at **RELEASE RESET NOW**, and tap once for `en_tap`. When it prints `Recorded N dump(s)`, press `Ctrl+]`.
If a cycle reports DOWNLOAD MODE, tap RESET once as it says; the cycle is skipped and the session continues.

### E.4 Analyze
```bash
$PY $T analyze ~/puf_phase2/dumps.jsonl --ref-label en_hold_30s --csv ~/puf_phase2/bits.csv | tee ~/puf_phase2/analysis_hold.txt
```
Paste back `analysis_hold.txt` and the count of download-mode cycles. I'll read it with the D.5 table.

### E.5 If the pipe also lands in download mode
That would mean download mode isn't about who opens the port. Send me the first 20 lines of `~/puf_phase2/dumps.jsonl.raw.log`, and do one manual check: plain `miniterm --raw --dtr 0 --rts 0` + RESET tap, exactly as in your sanity check, right after the failure.


---

## Part F — Phase 2 verdict and Phase 3 plan (2026-12-12)

### F.0 What the sweep shows
**Every RESET press, even a quick tap, gives a fresh SRAM power-up state. It is not retained data.** Reasons:
1. **Retained SRAM would not have bit noise.** If the window kept its content through the reset, two back-to-back dumps would be identical (0 % apart) when nothing wrote the window, or completely different (~50 %) if the app wrote it. You measured **5.1–5.9 % between consecutive boots**, and every dump sits around one fixed pattern. That's what an SRAM power-up looks like: most cells always pick the same value and a few percent are noisy.
2. **It doesn't depend on hold time.** Partial power loss would give results that change with hold length. Tap, 1 s, 3 s, 10 s and 30 s all land at 4.3–4.6 % from the reference, with ~5 % within each class. So the SRAM fully loses its state in under the ~0.1–0.2 s of a tap.
3. This matches the datasheet: `EN` is `CHIP_PU`, and pulling it low powers down the chip's internal supplies, even though the board's 3.3 V stays on.

Numbers, as statistics only:
- **Bias:** HW 0.497, autocorrelation ≈ 0, incompressible. Looks unbiased with no layout structure, but that's from one chip.
- **Noise:** per-boot BER ≈ **2.5–3 %**. Pairwise distance between boots is ~5 %, which is about 2× the per-boot BER. That's lower than the 3–15 % the plan assumed, which is good news.
- **Unstable cells:** 8.4 % over only 3 reference dumps. This number will grow with more dumps.
- The `en_tap` line saying "low = RAM content survived" is wrong for this data. That label assumed taps were warm resets. They aren't, so 0.045 just means "same as the others".

What it means:
- **Phase 3 needs no new hardware and no automation.** A RESET tap counts as a cold sample, so 50–100 samples take ~20 minutes of tapping.
- **There is still no true warm-reset control.** Only a software reset (`esp_restart()`) keeps SRAM powered. We need that for the Phase 4 warm-boot policy: after an OTA restart the window will hold either leftover data or zeros, and we need to know which.
- **One cross-check stays open:** a dump after removing power from outside. Do it once if you ever get a 3.3 V USB-UART adapter. It isn't blocking.
- **ECC sizing (on paper, at a 1-in-a-million failure target, using the one-chip entropy proxy):**
  - At 3 % BER, one BCH(1023) block (~128 bytes of SRAM, t ≈ 60) leaves roughly 400 bits after helper-data leakage, which is enough for a 256-bit key.
  - At 5 % it needs two blocks.
  - At ≥ 8 % plain BCH doesn't work, and you need repetition coding or masking out unstable bits first.
  - So the **worst-case BER (temperature, aging)** is what decides the design, not the 2.7 % you see at room temperature. That's the main job of Phase 3.

### F.1 Phase 3a — 4 KB window, 50 taps (~30 min)
**Window plan:** characterize on `0x3FCF1000–0x3FCF2000` (4 KB, gets printed). Keep `0x3FCF4000–0x3FCF8000` (16 KB) **reserved for the production key and never dumped**.

1. Edit `sram_puf_hook.c` (one line):
   `#define PUF_WINDOW_END_ADDR     0x3FCF2000U`
2. Rebuild and check (host):
   ```bash
   idf.py bootloader
   ls -l build/bootloader/bootloader.bin                     # expect ~21.6 KB, well under 32768
   xtensa-esp32s3-elf-objdump -d build/bootloader/bootloader.elf | grep -A2 "<bootloader_before_init>:"   # entry a1, ~48
   ```
3. **Pause: board on the `UART` connector only.** Flash the bootloader only, exactly as in B.1 (`-b 230400`, `--after no-reset`, `0x0`).
4. **Smoke test, one tap:**
   ```bash
   mkdir -p ~/puf_phase3
   T=$REPO/tools/puf_capture.py
   TAG="$(git -C $REPO rev-parse --short HEAD)+PUF_READ=1"
   $PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a ~/puf_phase3/smoke.log
   ```
   Tap RESET. Expect `BEGIN ... (1024 WORDS)`, 256 rows, `END ... SUM= XOR=`, then the normal bootloader banner and app. The dump takes ~1–2 s.
   **Watch for a watchdog reset during the dump.** If the rows stop and a new `rst:0x7 (TG0WDT_SYS_RST)` / `rst:0x10 (RTCWDT_RTC_RST)` banner appears, the ROM's boot watchdog fired. Nothing is harmed (no flash writes). Set the end to `0x3FCF1800U` (2 KB), rebuild and reflash, and tell me. I'll then add a few lines to the hook that turn off the boot-time watchdogs the way the bootloader does later anyway.
   Quit with `Ctrl+]`, then:
   ```bash
   $PY $T parse-log ~/puf_phase3/smoke.log --label smoke --out ~/puf_phase3/smoke.jsonl     # expect 1 dump, framing OK
   ```
5. **50-tap run (one log):**
   ```bash
   $PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee -a ~/puf_phase3/taps_room.log
   ```
   Tap RESET, wait for the first `Wi-Fi disconnected; retrying` line (~4 s), tap again. Repeat 50 times. A tally sheet helps. Exact count doesn't matter; the parser counts. `Ctrl+]` when done.
   ```bash
   $PY $T parse-log ~/puf_phase3/taps_room.log --label en_tap --note "room temp, ~5s spacing" \
      --bootloader-tag "$TAG 4KB" --out ~/puf_phase3/dumps.jsonl
   $PY $T analyze ~/puf_phase3/dumps.jsonl --ref-label en_tap --csv ~/puf_phase3/bits.csv | tee ~/puf_phase3/analysis_room.txt
   ```
6. **Optional warm corner (adds the most information per minute):** run the board untouched for 15 minutes so it warms up, then do 20 more taps into `taps_warm.log` and parse them with `--label en_tap_warm`. If you have any heat source you trust (e.g. a hair dryer on low, held ~30 cm away for a minute, never touching the board), note it in `--note`. Then:
   ```bash
   $PY $T analyze ~/puf_phase3/dumps.jsonl --ref-label en_tap | tee ~/puf_phase3/analysis_all.txt
   ```
   The `en_tap_warm` line's distance-to-ref is the first temperature-drift number.

**Paste back:** the `analysis_room.txt` (or `analysis_all.txt`) text, including the new per-1 KB block lines, plus any watchdog-reset lines from the smoke test.

### F.2 Coming after 3a (no action yet)
- **3b, software-reset control:** a throwaway app build that calls `esp_restart()` 10 s after boot, flashed **app-only** at `0x20000`. Every reboot is then a true warm reset, and the bootloader dumps it automatically. This answers what the window holds on an OTA restart, which drives the Phase 4 warm-boot policy. Afterwards you reflash the real app.
- **Second board:** needed for any uniqueness claim (target inter-chip distance ≈ 50 %).
- **Chip temperature logging:** the ESP32-S3 has an internal temperature sensor. A later app build can log it so temperature corners get real numbers.

### F.3 Tool changes in this revision
- Pipe mode (`--stdin`) is removed. The supported flow on your Mac is `miniterm --raw --dtr 0 --rts 0 ... | tee -a run.log`, then `parse-log`.
- `analyze` now prints per-1 KB block statistics for windows ≥ 2 KB, so a partly scrubbed or structured sub-region shows up.
