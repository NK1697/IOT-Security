Here are my complete Phase 0 results (read-only; nothing flashed):

### Step 0 — Host Prep
- **ESP-IDF:** v6.1 activated (Python 3.15.0)
- **esptool:** v5.6.0
- **Ports 8000 (TCP) / 9000 (UDP):** Empty (no OTA server or log receiver running)

### Step 1 — Physical Inspection
- **Module / Board:** ESP32-S3-WROOM-1 DevKitC-style board
- **Silkscreen labels:** Left USB-C = `UART`, Right USB-C = `USB` (buttons: `RESET`, `BOOT`, `KEY`)
- **UART bridge chip:** WCH CH343 (confirmed via `VID:PID=1A86:55D3`)
- **Jumper wires attached:** None
- **Separate 3.3V USB-UART adapter:** No
- **Multimeter:** No

### Steps 2–4 — Serial Ports
- **`UART_PORT`:** `/dev/cu.wchusbserialXXXXXXXXXXX` (`USB VID:PID=1A86:55D3`, `SER=58FB009796`)
- **Native USB port:** `/dev/cu.usbmodem1101` (`USB VID:PID=303A:1001`, `SER=8C:BF:EA:73:6E:28`)

### Steps 5–7 — Boot Logs
- **Step 5 (UART warm `RESET`, 40s run):**
  - `ESP-ROM:esp32s3-20210327` / `rst:0x1 (POWERON),boot:0x8 (SPI_FAST_FLASH_BOOT)`
  - `ESP-IDF v6.1 2nd stage bootloader` (compile time `Oct 27 2026 21:36:48`)
  - `Loaded app from partition at offset 0x20000` (`ota_0`)
  - `Project name: secure_iot_device`, `App version: 835a371-dirty`, `Compiled firmware version: 7`, ECDSA self-tests passed.
  - **No crash/panic/reboot loop** during the 40s run (only `W SECURE_IOT: Wi-Fi disconnected; retrying` every ~2.4 s).
- **Step 6 (UART cold plug, 10s off):**
  - Missed ROM and bootloader completely; `miniterm` joined mid-app at `W (3917) SECURE_IOT: Wi-Fi disconnected; retrying`.
- **Step 7 (Native USB `RESET`):**
  - Initial boot printed full ROM/bootloader log (`rst:0x15 (USB_UART_CHIP_RESET)`), then pressing `RESET` immediately disconnected the port (`OSError: [Errno 6] Device not configured`).

### Step 8 — Chip, Security & eFuse Inventory
- **Chip / Flash:** `ESP32-S3 (QFN56) (revision v0.2)`, 8 MB Quad flash (`Manufacturer: c8`, `Device: 4017`, 3.3V), **Embedded PSRAM 2MB (`AP_3v3`)** *(note: PSRAM eFuses are set)*.
- **Security Info:**
  - `Flags: 0x00000000`, `Secure Boot: Disabled`, `Flash Encryption: Disabled`, `SPI_BOOT_CRYPT_CNT: 0x0`, `BLOCK_KEY0–5: USER/EMPTY`.
- **eFuse grep:**
  - `UART_PRINT_CONTROL = Enable (0b00)`
  - `DIS_USB_SERIAL_JTAG_ROM_PRINT = Enable (0b0)`
  - `FLASH_TYPE = 4 data lines (0b0)`
  - `PSRAM_CAP = 2M (0b10)`, `PSRAM_VENDOR = AP_3v3`, `PSRAM_CAPACITY = 2`
  - `SECURE_BOOT_EN`, `DIS_PAD_JTAG`, `DIS_USB_JTAG`, `DIS_USB_SERIAL_JTAG`, `DIS_DOWNLOAD_MODE`, `DIS_USB_OTG`, `DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE`, `DIS_USB_OTG_DOWNLOAD_MODE` = all `False`
  - `SPI_BOOT_CRYPT_CNT = Disable (0b000)`

### Step 9 — Flash Backup Note
- `read-flash` at `460800` baud failed on CH343 (`Invalid head of packet (0x00)`), succeeded cleanly at **`230400` baud**. Full 8 MB backup (`flash_backup_full.bin`) saved locally.

### Step 10 — Partition Table, OTA Data & Image Info
- **`ptable.txt`:**
  - `nvs,data,nvs,0x9000,24K`
  - `otadata,data,ota,0xf000,8K`
  - `phy_init,data,phy,0x11000,4K`
  - `ota_0,app,ota_0,0x20000,1536K`
  - `ota_1,app,ota_1,0x1a0000,1536K`
- **`otadata` decode:**
  - `entry0: ota_seq=0x1 state=VALID crc=0x4743989a`
  - `entry1: ota_seq=0xffffffff state=UNDEFINED crc=0xffffffff`
- **`bootloader_readback.bin`:** 32768 B (8 sectors), 3 segments, 8MB/80m/DIO, valid checksum (`0x09`) & validation hash (`e2ef9b41...`), ESP-IDF v6.1, compile time `Oct 27 2026 21:36:48`.
- **`ota0.bin`:** 6 segments, valid checksum (`0x36`) & hash, `secure_iot_device`, `835a371-dirty`, compile time `Oct 29 2026 21:39:31`.
- **`ota1.bin`:** 6 segments, **invalid checksum (`0x29`, calculated `0x28`) & invalid validation hash**, `secure_iot_device`, `2a6d03d-dirty`, compile time `Oct 27 2026 21:36:36`.

### Step 11 — Recovery Image Verification
- `baseline in git: YES` (`835a371:esp32s3/secure_iot_device/build/bootloader/bootloader_flashed.bin`).
- `cmp -n` against `bootloader_readback.bin` reported no byte differences (hit EOF on `baseline_git.bin`).
- `bootloader_readback.bin` SHA-256: `91661398e3d486a08375de4625384e5f213e17847faab61212e871718d805062`
- `baseline_git.bin` SHA-256: `86779f2720818cb4b2b70fbf1d228bc1415d1592825fc8fe20bb2ca444971c4d`

### Step 12 — Phase A Bootloader Build Check
- **Git HEAD:** `835a371` (build artifacts modified; `build/bootloader/bootloader_flashed.bin` deleted in working tree)
- **`PUF_DIAG_ENABLE_READ`:** `21:#define PUF_DIAG_ENABLE_READ    0`
- **`bootloader.bin`:** `21312` bytes, SHA-256 `09c330be65ae6e4756ac7248548e3c48888d9820b9b7553cc8ac16a66491f4b7`
- **`nm` symbols:** `403c8974 T bootloader_before_init`, `403c94b8 T bootloader_hooks_include`
- **`image-info`:** 21312 bytes, 3 segments, Entry `0x403c8908`, 8MB/80m/DIO
- **`grep -c "PUF_HOOK"`:** `1`

Ready for Phase 1 instructions tailored to this port/topology (note: use `-b 230400` on CH343) and the Phase 2 capture/analyzer script.