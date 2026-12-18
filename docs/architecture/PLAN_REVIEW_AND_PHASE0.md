# PLAN.md critical review + Phase 0 runbook

Reviewed: `CLAUDE_MASTER_PROMPT.md`, `PLAN.md`, `AGENTS.md`, `ESP_HARDWARE_RUNBOOK.md`, `sram_puf_hook.c`, `sdkconfig`, `partitions.csv`, `main.c` (handoff copy). Nothing was changed and no commands were run against hardware.

Legend: **[Fact]** = checked in the files. **[Datasheet]** = from Espressif docs. **[Hypothesis]** = my reasoning, must be tested on silicon.

---

## Part 1 — Top findings (read these first)

1. **The "UART port stays open across cold boots" claim in the runbook is wrong for a one-cable setup.** On a DevKitC-style board the CP2102/CH343 bridge is powered by the same USB cable that powers the ESP32-S3. Unplugging that cable for a cold boot also removes `/dev/cu.usbserial-*`; it re-enumerates ~0.3–1 s after replug, while `bootloader_before_init()` runs within roughly the first 100 ms. You will miss the dump on UART too, not only on native USB. Fix: separate *power* from *data* (see §2.3).
2. **The `RST`/`EN` button is probably not a "warm reset" in the PUF sense.** [Datasheet] On ESP32-S3, `EN` is `CHIP_PU`: driving it low powers the chip off internally (the ROM even reports `rst:0x1 (POWERON)` after an EN press). [Hypothesis] A short tap likely leaves SRAM mostly intact through remanence; a long hold (seconds) may give a genuine power-up SRAM state with all cables still connected. This (a) makes the planned "1 warm reset control" ambiguous and (b) could be a big shortcut: if a ≥10 s EN hold is statistically equivalent to an unplug cycle, the DevKitC's RTS→EN auto-reset transistor lets a Python script automate 100+ cold boots unattended. Must be validated against real unplug cycles before trusting it.
3. **Use a software reset as the true warm control**, not the RST tap: the old `ota_0` crash (`rst:0xc`/`0x3`-type software/panic reset) or `esp_restart()` gives a reset where `VDD` definitely stayed up. Its dump should be near-identical to the previous boot's *final RAM contents*, not to the cold pattern.
4. **Clone resistance is impossible without Secure Boot V2 (and JTAG disabled).** [Fact] `# CONFIG_SECURE_BOOT is not set`, USB-Serial-JTAG enabled. Anyone with the board can flash a bootloader that dumps SRAM — which is literally what Phase B does — then run `Rep(S', W)` with the public helper data and get `K_dev`. The PUF only protects the key if the boot chain is authenticated. Add an explicit Phase 6 "lock down" (Secure Boot V2, flash encryption, `DIS_USB_JTAG`/`DIS_PAD_JTAG`, consider `DIS_DOWNLOAD_MODE`/secure download). These are irreversible eFuse burns: decide later, but design for them now (bootloader size, signing flow).
5. **Bits you print during characterization are no longer secret.** Every Phase B/3 dump goes out over serial. Characterize one window (e.g. `0x3FCF1000–0x3FCF3000`) and reserve a *disjoint* window in the same SRAM2 macro (e.g. `0x3FCF4000+`) for the production key that is never printed. Statistics transfer; secrets don't leak. Or treat this dev board as never-production.
6. **256 bytes is a smoke test only.** 2,048 raw bits at 3–15 % BER with biased cells will not yield 256 bits of post-ECC min-entropy. Expect to need several KB of raw SRAM after Phase 3 sizing. CAND-13 interior (16 KB) has room; printing 4 KB as hex at 115200 takes ~1 s, well under the 9 s bootloader WDT. [Fact: `CONFIG_BOOTLOADER_WDT_TIME_MS=9000`]
7. **Min-entropy cannot be measured from one board.** Repeated cold boots of one chip measure *reliability* (BER, unstable-cell map). *Uniqueness/min-entropy* is an inter-device property (bias per cell across chips). One-board proxies (fraction of ones, spatial autocorrelation, compressibility of the majority-voted fingerprint) are useful but not proof. Also NIST SP 800-90B's `ea_non_iid` expects ~1 M samples; 100 dumps of a few KB won't meet that — use it as an indicator only. Get at least a second ESP32-S3 board before claiming clone resistance (target inter-device fractional HD ≈ 0.5).
8. **Bootloader-to-app handoff: there is an IDF-native option, plus a cleaner one to test** (details §3). Do not pass raw SRAM or `K_dev` through an ad-hoc DRAM buffer: the bootloader loads app segments and the app's startup/heap will overwrite it.
9. **OTA rollback + PUF interaction trap.** After OTA, `esp_restart()` is a warm reset, so no PUF on the trial boot. If the new image's "mark valid" self-test ever requires `K_dev`/attestation, every OTA will fail self-test and roll back. Decide the warm-boot policy before Phase 5.
10. **Recovery image may not exist where the runbook says.** `git show 835a371:esp32s3/secure_iot_device/build/bootloader/bootloader_flashed.bin` assumes `build/` was committed (usually gitignored). Phase 0 checks this and, more importantly, reads back the *actual* flashed bootloader from the chip as the primary recovery image.

---

## Part 2 — USB-Serial-JTAG vs UART0 for early-boot capture

### 2.1 What the config says [Fact]
- `CONFIG_ESP_CONSOLE_UART_DEFAULT=y`, `CONFIG_ESP_CONSOLE_UART_NUM=0`, 115200; `CONFIG_ESP_CONSOLE_SECONDARY_USB_SERIAL_JTAG=y`; `CONFIG_BOOT_ROM_LOG_ALWAYS_ON=y`.
- In `bootloader_before_init()` only the ROM's console routing exists. `esp_rom_output_tx_wait_idle(0)` waits on UART0 only.
- eFuses `UART_PRINT_CONTROL` and `DIS_USB_SERIAL_JTAG_ROM_PRINT` can silence ROM output on either channel; never checked so far → Phase 0 step 8.

### 2.2 Why native USB (`/dev/cu.usbmodem*`) is the wrong capture path
- Every cold boot re-enumerates the CDC device; macOS needs hundreds of ms; the port node disappears and any open handle dies.
- [Hypothesis, fairly confident] Even an EN press resets the USB-Serial-JTAG peripheral, so the port drops on "warm" EN resets too.
- With no host reading, the USJ FIFO (64 B) fills and ROM output is dropped/time-limited. A 256-B+ dump is guaranteed lossy.
- Conclusion: use USB only for flashing if you must; capture on UART0.

### 2.3 Recommended capture topologies (pick one in Phase 0, finalize in Phase 2)
**A. Gold standard (true unplug cold boots, zero missed bytes)**
- A separate 3.3 V USB-UART adapter stays plugged into the Mac permanently.
- Wire only **GND** and **adapter RX ← GPIO43 (U0TXD)**. Do **not** connect adapter TX → GPIO44: an idle-high TX line phantom-powers the chip through the ESD diode, exactly the failure the runbook warns about.
- Power the board through a switchable source (USB cable with inline switch or a switchable hub port) on either USB connector.
- Check: with board power off but adapter connected, measure 3V3–GND < 50 mV. Some adapters pull RX up internally; if you see voltage, add a ~10 kΩ series resistor on the RX wire and re-measure.

**B. Convenience, must be validated against A: EN-held cold boot on the onboard UART connector**
- Onboard UART cable stays plugged (port never disappears). Board stays powered.
- Hold `RST` (or let the script hold `RTS`→EN low) for N seconds, release, capture.
- Phase 2/3 experiment: compare N = 0.1 s, 1 s, 10 s EN holds against ≥5 topology-A unplug boots. If N = 10 s gives the same BER distribution to the cold reference, automate Phase 3 with it.

**C. Not recommended:** onboard UART connector as both power and data with unplug cycles (misses the dump), or native USB.

### 2.4 Capture-tool requirements to add to Phase 2 step 1
- Open the port with `dtr=False, rts=False` set *before* `open()`; macOS asserts both on open, and the DevKitC auto-reset circuit will otherwise reset or bootstrap the chip.
- Parse the ROM banner `rst:0x.. (...)` and tag each dump; reject dumps after software/panic resets from the cold set. Note `rst:0x1` alone does **not** prove an unplug cycle (EN press also gives it) → the operator/automation label is authoritative.
- Log off-time, method (unplug / EN-hold N s / SW reset), ambient temperature, timestamp.
- Discard the first boot after any `esptool` operation: the flasher stub ran in SRAM and the boot after `--after hard-reset` is warm.

---

## Part 3 — Will the old `ota_0` image interfere with Phase 1/2?

Short answer: it can't stop the hook (the hook runs before any app code), but it contaminates data and adds noise unless you handle it.

1. **Panic loop = extra warm dumps.** [Fact] `CONFIG_ESP_SYSTEM_PANIC_PRINT_REBOOT=y`, delay 0. The old image overflows its stack ~6 s after boot *if* it reaches the failing network path, reboots, runs the hook again, and prints a dump full of the previous boot's heap residue. Harmless if the tool keeps only the first dump after a labelled cold boot; dangerous if it averages everything.
2. **Rollback may change which slot boots.** [Fact] `CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE=y`. If `ota_0` is `PENDING_VERIFY` and keeps crashing before `esp_ota_mark_app_valid_cancel_rollback()`, the bootloader may switch to `ota_1`. No effect on the hook, but it changes boot logs and timing. Phase 0 decodes `otadata` to know.
3. **OTA server must be off during PUF work.** If `server/ota_http_server.py` is running with the current v7-in-v8 manifest, any app (old or fixed) can download and `esp_restart()` → more warm boots and flash writes mid-experiment.
4. **Recommendation:** do **not** reflash `ota_0` before Phase 1. That keeps one variable at a time and avoids coupling PUF work to OTA work. Make the capture tool reset-aware instead. Only if Phase 0 shows a tight reboot loop that floods UART, do a standalone `app-flash` of the fixed v7 as its own step (OTA server off), verify it boots quietly, then continue.
5. Minor: Wi-Fi activity warms the die between cold boots; record temperature, and keep off-time consistent.

---

## Part 4 — Bootloader-to-app key handoff (Phase 4 design notes)

**Constraints** [Fact from your audit + IDF behavior]: `heap_caps_init()` overwrites CAND-13/CAND-04; the bootloader loads app segments into DRAM before jumping; bootloader `.bss` is cleared *after* `bootloader_before_init()`.

Options, in my order of preference to evaluate:

1. **Reserve the PUF window from the app heap and run `Rep()` in the app.** [Hypothesis to test] Declare the window reserved in the app (`SOC_RESERVE_MEMORY_REGION(...)`-style reservation) so `heap_caps_init()` never touches it. Then `app_main` (with mbedTLS/PSA, normal stack, logging) reads the raw cells, runs the fuzzy extractor + HKDF, and zeroizes the window. No copy, no bootloader crypto, no bootloader size pressure. Test: in one boot, hash the window in the bootloader hook and again in `app_main`; they must match bit-for-bit across many boots. Cost: the reserved KB leave the heap (watch Wi-Fi headroom given your recent stack issues).
2. **Run `Rep()` + HKDF in the bootloader, pass only a derived key via IDF's reserved RTC area.** IDF provides `CONFIG_BOOTLOADER_CUSTOM_RESERVE_RTC` (+ `..._SIZE`) for exactly bootloader→app data in RTC FAST memory [Datasheet/IDF docs]. Currently `CONFIG_BOOTLOADER_RESERVE_RTC_SIZE=0`. Pass a purpose-specific subkey (`K_attest = HKDF(K_dev, "attest")`), add magic+CRC, and have the app zeroize after copying. Downsides: bootloader has no mbedTLS (use ROM/bootloader SHA-256 to build HMAC/HKDF), ~10 KB free for BCH decoder; RTC memory survives warm resets and is readable via JTAG until locked down.
3. **Also test reading later, in `bootloader_after_init()`.** [Hypothesis] DCache lives at `0x3FCF8000+` and the bootloader's DRAM is below `0x3FCF0000`, so CAND-13 may still be untouched after `bootloader_init()`. If a dump from `after_init` matches `before_init` bit-for-bit, any bootloader-side processing gets a normal environment (cleared .bss, console, timers).

**Warm-boot policy (decide before Phase 5):**
- Cold boot: derive key, zeroize raw bits, keep only subkeys.
- Warm boot (`esp_restart()`, panic, WDT): no PUF. Options: (a) keep `K_attest` in the reserved RTC area across *software* resets only, with reset-reason check; (b) run unattested until next power cycle; (c) [Hypothesis worth one Phase 3 experiment] replace post-OTA `esp_restart()` with a short deep sleep (`esp_deep_sleep()` for a few seconds): main SRAM is powered down in deep sleep, so the wake might give a valid PUF sample. Measure BER of deep-sleep wakes vs enrollment and sweep the sleep duration.
- Never make rollback's "mark valid" depend on PUF availability (Finding 9).

**Other Phase 4 gaps:** helper data `W` needs integrity (MAC or signed by vendor) to stop helper-data manipulation attacks; version the `W` format; plan for re-enrollment if BER drifts with aging; account for helper-data leakage in the entropy budget (already in PLAN, keep it).

---

## Part 5 — Smaller improvements to PLAN.md
- Phase 2 gate: besides "all 0x00/0xFF/deterministic", also flag "matches previous boot's content" (remanence) and "identical across cold boots" (ROM fill pattern).
- Phase 3: add an off-time sweep (1, 3, 10, 30 s) to find where remanence ends; add a temperature corner if possible (e.g. room vs ~50 °C with a hair dryer at distance, logged with a thermometer) because worst-case BER drives ECC choice.
- Phase 2 step 2: the `objdump` stack check is good; also confirm `bootloader.bin` size stays < `0x8000` minus margin and run `esptool image-info` on it.
- Use esptool v5 command spelling (`write-flash`, `read-flash`, `--flash-mode`, `--before default-reset`); underscore forms in the runbook still work but print deprecation warnings.
- Keep `.dirty` builds out of measurement runs; record the bootloader git hash + `PUF_DIAG_ENABLE_READ` value in every capture log header.

---

## Part 6 — Phase 0, exact steps (read-only, nothing gets flashed)

Everything below only *reads* the board. Some esptool commands reset the chip into download mode; that's harmless.

### Step 0 — Host prep (no board yet)
```bash
mkdir -p ~/puf_phase0 && cd ~/puf_phase0
cd $REPO/esp32s3/secure_iot_device
source $REPO/v6.1/esp-idf/export.sh
export PY=~/.espressif/python_env/idf6.1_py3.15_env/bin/python
cd ~/puf_phase0
$PY -m esptool version
lsof -nP -iTCP:8000 -sTCP:LISTEN ; lsof -nP -iUDP:9000   # should print nothing: stop OTA server / log receiver if running
```
Paste back: esptool version, and confirm both `lsof` lines are empty.

### Step 1 — Physical inspection (board unplugged)
1. Look at the silkscreen next to each USB connector: note which says `UART` and which says `USB`.
2. Read the small chip next to the `UART` connector (CP2102N → Silicon Labs, CH343/CH9102 → WCH).
3. Note any jumper wires on GPIO pins, and whether you own a separate 3.3 V USB-UART adapter (needed for topology A) and a multimeter.

### Step 2 — Baseline port list (nothing plugged)
```bash
$PY -m serial.tools.list_ports -v | tee ports_none.txt
```

### Step 3 — Identify the UART port
**Pause: plug ONLY the `UART` connector into the Mac.** Wait 3 s.
```bash
$PY -m serial.tools.list_ports -v | tee ports_uart.txt
```
Expect a new `/dev/cu.usbserial-*` or `/dev/cu.wchusbserial-*` with VID `10C4` (Silabs) or `1A86` (WCH).
```bash
export UART_PORT=/dev/cu.usbserial-XXXX   # the new entry
```
**Unplug it.**

### Step 4 — Identify the native USB port
**Pause: plug ONLY the `USB` connector.** Wait 3 s.
```bash
$PY -m serial.tools.list_ports -v | tee ports_usb.txt
```
Expect `/dev/cu.usbmodem*` with VID `303A` (Espressif). Note the name. **Unplug it.**

### Step 5 — Observe the current boot log on UART (warm, via RST)
**Pause: plug ONLY the `UART` connector.** Then:
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 $UART_PORT 115200 2>&1 | tee boot_uart_rst.log
```
1. With miniterm open, **press and release `RST` once** (quick tap).
2. Let it run **40 seconds** without touching anything (to see whether the old app crashes/reboots and how often).
3. Quit with `Ctrl+]`.

Look for and paste back:
- `ESP-ROM:esp32s3-...` line and `rst:0x.. (...)`, `boot:0x..` line
- `2nd stage bootloader` + `ESP-IDF v...` line
- `Loaded app from partition at offset 0x20000` (or `0x1a0000`)
- app version / `2a6d03d-dirty` / `Project name` / `App version` lines
- any `Guru Meditation`, `Stack canary`, `rst:0xc` / `rst:0x3` lines and how many seconds after boot they appear

### Step 6 — Does a cold plug on the UART connector lose the start? (expected: yes)
1. Quit miniterm. **Unplug the UART cable, wait 10 s.**
2. Have the miniterm command ready (same as Step 5 but `tee boot_uart_coldplug.log`). **Plug in, then press Enter on the command as fast as you can.**
3. Wait 10 s, quit. Paste back: does the log start with the `ESP-ROM` banner, or mid-way (bootloader/app lines only)?

### Step 7 — Same check on native USB
**Unplug UART. Plug ONLY `USB`.** Open:
```bash
$PY -m serial.tools.miniterm --raw --dtr 0 --rts 0 /dev/cu.usbmodemXXXX 115200 2>&1 | tee boot_usb_rst.log
```
Press `RST` once. Note whether (a) the port disconnects (miniterm errors out), (b) any ROM/bootloader lines appear. Quit, **unplug USB**.

### Step 8 — Chip, security & eFuse inventory (UART port)
**Plug ONLY the `UART` connector.**
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT chip-id        2>&1 | tee chip_id.txt
$PY -m esptool --chip esp32s3 -p $UART_PORT flash-id       2>&1 | tee flash_id.txt
$PY -m esptool --chip esp32s3 -p $UART_PORT get-security-info 2>&1 | tee security_info.txt
$PY -m espefuse --chip esp32s3 -p $UART_PORT summary       2>&1 | tee efuse_summary.txt
grep -E "UART_PRINT_CONTROL|DIS_USB_SERIAL_JTAG|DIS_USB_JTAG|DIS_PAD_JTAG|USB_PHY_SEL|DIS_DOWNLOAD_MODE|SECURE_BOOT_EN|SPI_BOOT_CRYPT_CNT|DIS_USB_OTG|FLASH_TYPE|PSRAM" efuse_summary.txt
```
(If your esptool says the hyphenated command is unknown, use `chip_id`, `flash_id`, `get_security_info`.)
Expect: flash size 8 MB, secure boot and flash encryption disabled, no PSRAM eFuse.
**Do not run any `espefuse burn-*` command.**

### Step 9 — Full flash backup (≈3–4 min)
```bash
$PY -m esptool --chip esp32s3 -p $UART_PORT -b 460800 read-flash 0x0 0x800000 flash_backup_full.bin
shasum -a 256 flash_backup_full.bin | tee flash_backup_full.sha256
```
This file contains your NVS (Wi-Fi credentials) and app: keep it local, never upload it.
**You can unplug the board now; the rest is offline.**

### Step 10 — Slice and inspect the backup (offline)
```bash
dd if=flash_backup_full.bin of=bootloader_readback.bin bs=4096 skip=0   count=8
dd if=flash_backup_full.bin of=ptable.bin            bs=4096 skip=8   count=1
dd if=flash_backup_full.bin of=otadata.bin           bs=4096 skip=15  count=2
dd if=flash_backup_full.bin of=ota0.bin              bs=4096 skip=32  count=384
dd if=flash_backup_full.bin of=ota1.bin              bs=4096 skip=416 count=384

$PY $IDF_PATH/components/partition_table/gen_esp32part.py ptable.bin | tee ptable.txt
$PY -m esptool --chip esp32s3 image-info bootloader_readback.bin 2>&1 | tee img_bootloader.txt
$PY -m esptool --chip esp32s3 image-info ota0.bin 2>&1 | tee img_ota0.txt
$PY -m esptool --chip esp32s3 image-info ota1.bin 2>&1 | tee img_ota1.txt
strings -n 6 ota0.bin | grep -m8 -E "dirty|secure_iot|v6\.|^v[0-9]" ; echo ---; strings -n 6 ota1.bin | grep -m8 -E "dirty|secure_iot|v6\.|^v[0-9]"

$PY - <<'PY'
import struct
d=open("otadata.bin","rb").read()
names={0:"NEW",1:"PENDING_VERIFY",2:"VALID",3:"INVALID",4:"ABORTED",0xFFFFFFFF:"UNDEFINED"}
for i,off in enumerate((0x0,0x1000)):
    seq,=struct.unpack_from("<I",d,off); state,crc=struct.unpack_from("<II",d,off+24)
    print(f"entry{i}: ota_seq={seq:#x} state={names.get(state,hex(state))} crc={crc:#x}")
PY
```
(If `image-info` reports an error on `ota1.bin`, the slot is probably empty: fine, just report it.)

### Step 11 — Verify recovery images
```bash
cd $REPO
git cat-file -e 835a371:esp32s3/secure_iot_device/build/bootloader/bootloader_flashed.bin && echo "baseline in git: YES" || echo "baseline in git: NO"
git show 835a371:esp32s3/secure_iot_device/build/bootloader/bootloader_flashed.bin > ~/puf_phase0/baseline_git.bin 2>/dev/null
cd ~/puf_phase0
[ -s baseline_git.bin ] && cmp -n $(stat -f%z baseline_git.bin) baseline_git.bin bootloader_readback.bin && echo "git baseline == flashed bootloader"
shasum -a 256 bootloader_readback.bin baseline_git.bin 2>/dev/null
```
From now on, `~/puf_phase0/bootloader_readback.bin` is the primary recovery image (it is exactly what boots today).

### Step 12 — Confirm the Phase A bootloader build (host only, nothing flashed)
```bash
cd $REPO/esp32s3/secure_iot_device
git rev-parse --short HEAD; git status --short | head -20
grep -n "define PUF_DIAG_ENABLE_READ" bootloader_components/sram_puf_hook/sram_puf_hook.c
ls -l build/bootloader/bootloader.bin && shasum -a 256 build/bootloader/bootloader.bin
xtensa-esp32s3-elf-nm build/bootloader/bootloader.elf | grep -E "bootloader_before_init|bootloader_hooks_include"
$PY -m esptool --chip esp32s3 image-info build/bootloader/bootloader.bin 2>&1 | head -30
grep -c "PUF_HOOK" build/bootloader/bootloader.bin   # binary match count, expect >=1
```
Expect: `PUF_DIAG_ENABLE_READ    0`, size 21312, both symbols with type `T` (strong).

### What to paste back
1. Board silkscreen labels + bridge chip; whether you have a separate 3.3 V USB-UART adapter and a multimeter.
2. `UART_PORT` and USB port names (+ VID:PID).
3. Key lines from Steps 5, 6, 7 (banner/rst lines, which slot booted, crash timing).
4. `security_info.txt`, the `grep` output from Step 8.
5. `ptable.txt`, otadata decode, the version/`strings` lines for ota0/ota1, `image-info` header lines.
6. Step 11 result (git baseline yes/no, match yes/no) and Step 12 output.

Do **not** paste: `flash_backup_full.bin`, NVS contents, Wi-Fi credentials, or anything from `keys/`.

With those, I'll give you Phase 1 (bootloader-only flash at `0x0`, `[PUF_HOOK]` confirmation, recovery path) tailored to your port/topology, plus the Phase 2 capture/analyzer script.

---
Sources: [esptool v5 migration guide](https://docs.espressif.com/projects/esptool/en/latest/esp32s3/migration-guide.html), [ESP-IDF v6.1 ESP32-S3 bootloader guide (custom RTC reserve, hooks)](https://docs.espressif.com/projects/esp-idf/en/v6.1/esp32s3/api-guides/bootloader.html).
