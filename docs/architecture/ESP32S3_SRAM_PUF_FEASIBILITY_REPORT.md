# ESP32-S3 SRAM PUF Feasibility: Comprehensive Source-Code Audit Report

**Target Platform**: ESP32-S3-WROOM-1 (Xtensa dual-core LX7, 512 KB Internal SRAM + 16 KB RTC RAM, no PSRAM)  
**SDK / Environment**: ESP-IDF v6.1 (`$REPO/v6.1/esp-idf`)  
**Target Application**: `esp32s3/secure_iot_device`  
**Date**: October 2026  
**Audit Type**: Read-Only Source-Code Static Analysis & Memory Map Verification  

---

## 1. Executive Summary

This report delivers a source-backed static analysis evaluating the feasibility of extracting an SRAM Physical Unclonable Function (PUF) from an ESP32-S3-WROOM-1 module using ESP-IDF v6.1. The investigation focused on identifying physical SRAM regions that retain uninitialized, power-on SRAM cell states following a cold hardware boot, without being modified or overwritten by silicon ROM routines, the second-stage bootloader, or application startup code.

### 1.1 Core Findings

1. **Physical SRAM Architecture & Virtual Aliasing**:
   - The ESP32-S3 contains **512 KB of internal High-Performance SRAM** (SRAM0: 32 KB, SRAM1: 416 KB, SRAM2: 64 KB) plus **16 KB of Low-Power RTC SRAM** (8 KB RTC FAST and 8 KB RTC SLOW).
   - **SRAM1 (416 KB)** is dual-ported and mapped concurrently to the Data Bus (`0x3FC88000–0x3FCF0000`) and Instruction Bus (`0x40378000–0x403E0000`) with a constant offset of `0x6F0000`. Memory capacity **cannot be double-counted** across these buses; writing or reading via either alias addresses identical physical 6T SRAM cells.

2. **Impact of Startup Software Writes**:
   - **ROM Bootloader**: Uses static `.data`/`.bss` in `0x3FCED710–0x3FCF0000`, executes on a stack in `0x3FCE9710–0x3FCEB710`, and loads the second-stage bootloader into SRAM1 (`0x3FCD8700–0x3FCE3D10`).
   - **Second-Stage Bootloader**: `bootloader_init()` explicitly zeroes its `.bss` (`0x3FCE2700–0x3FCE2818`), initializes UART/console on the ROM stack, enables cache controllers, and subsequently loads application RAM segments from flash into SRAM0 (`0x40374000–0x40378000`), SRAM1 (`0x40378000–0x40387BB8` / `0x3FC88000–0x3FC97BB8`), and SRAM1 DRAM (`0x3FC97C00–0x3FC9CD84`).
   - **Application Startup (`cpu_start.c`)**: Explicitly clears `.bss` (`0x3FC9CD88–0x3FCA14E0`, 18,264 bytes) via `memset`, launches Core 1 (which consumes stack `0x3FCEB710–0x3FCED710`), configures and locks hardware Permission Management System (PMS) memory protection, and executes `heap_caps_init()`, which writes TLSF allocation headers across all unreserved DRAM regions (`0x3FCA14E0` upwards and `0x3FCF0000–0x3FCF8000`).

3. **Earliest Practical Capture Points**:
   - **`bootloader_before_init()` Hook**: Located in `components/bootloader/subproject/main/bootloader_start.c:30`. Runs immediately upon entry into the second-stage bootloader before hardware initialization, clock gating, cache activation, console initialization, or `.bss` clearing. At this point, **~319.5 KB of SRAM1 (`0x3FC88000–0x3FCD7E00`)**, **32 KB of SRAM2 DRAM (`0x3FCF0000–0x3FCF8000`)**, and **16 KB of RTC RAM** have not experienced any software writes from either ROM or the bootloader.
   - **Application-Level `.noinit` Section**: Placed in DRAM (`0x3FC9CD84`) or RTC Slow memory (`0x50000000`). While accessible in normal C code at `app_main()`, it requires linker script guarantees and captures memory much later in the execution timeline.

4. **Feasibility Verdict**:
   - **Software Feasibility**: **PROVEN**. Plausible capture paths exist where significant contiguous blocks of SRAM remain entirely untouched by software between cold reset and execution of `bootloader_before_init()`.
   - **PUF Hardware Suitability**: **UNPROVEN**. Static code analysis confirms the absence of software writes, but cannot resolve hardware-level questions such as silicon power-on reset state auto-clearing, power-rail decay times, bit-error rate (BER) across operating temperatures, or inter-device uniqueness. Physical measurement on hardware is required.

---

## 2. Complete Memory Map and Alias Analysis

### 2.1 Physical SRAM Banks vs. Virtual Address Aliases

The ESP32-S3 contains **528 KB** of total on-chip static RAM across three distinct power and bus domains:

```
+==================================================================================================+
|                                    ESP32-S3 PHYSICAL SRAM BANKS                                  |
+==================================================================================================+
|  Bank Name  | Physical Size | Bus Architecture       | Virtual Address Space(s)                  |
+-------------+---------------+------------------------+-------------------------------------------+
| SRAM0       | 32 KB         | Instruction Bus (IBUS) | 0x40370000 - 0x40378000                   |
+-------------+---------------+------------------------+-------------------------------------------+
| SRAM1       | 416 KB        | Dual-Ported (DBUS/IBUS)| DBUS: 0x3FC88000 - 0x3FCF0000             |
|             |               |                        | IBUS: 0x40378000 - 0x403E0000             |
+-------------+---------------+------------------------+-------------------------------------------+
| SRAM2       | 64 KB         | Data Bus (DBUS)        | DBUS: 0x3FCF0000 - 0x3FD00000             |
+-------------+---------------+------------------------+-------------------------------------------+
| RTC FAST    | 8 KB          | Low-Power Domain (RTC) | 0x600FE000 - 0x60100000 (Data & Code)     |
+-------------+---------------+------------------------+-------------------------------------------+
| RTC SLOW    | 8 KB          | Low-Power Domain (RTC) | 0x50000000 - 0x50002000 (Data / ULP)      |
+==================================================================================================+
```

```mermaid
flowchart TD
    subgraph CPU ["Xtensa LX7 Dual-Core Processor"]
        IBUS["Instruction Bus (IBUS)"]
        DBUS["Data Bus (DBUS)"]
        RTCBUS["RTC Bus"]
    end

    subgraph SRAM0_PHYS ["Physical SRAM0 (32 KB)"]
        ICACHE["ICache: 16 KB (0x40370000 - 0x40374000)"]
        IRAM_L1["IRAM Level 1: 16 KB (0x40374000 - 0x40378000)"]
    end

    subgraph SRAM1_PHYS ["Physical SRAM1 (416 KB) - DUAL PORTED"]
        SRAM1_CELLS["416 KB Physical 6T SRAM Cells
        (Levels 2-8: 0x3FC88000 - 0x3FCF0000)"]
    end

    subgraph SRAM2_PHYS ["Physical SRAM2 (64 KB)"]
        DRAM_L9["DRAM Level 9: 32 KB (0x3FCF0000 - 0x3FCF8000)"]
        DCACHE["DCache: 32 KB (0x3FCF8000 - 0x3FD00000)"]
    end

    subgraph RTC_PHYS ["Physical RTC SRAM (16 KB)"]
        RTC_FAST["RTC FAST: 8 KB (0x600FE000 - 0x60100000)"]
        RTC_SLOW["RTC SLOW: 8 KB (0x50000000 - 0x50002000)"]
    end

    IBUS -->|0x40370000 - 0x40378000| SRAM0_PHYS
    IBUS -->|"IBUS Alias: 0x40378000 - 0x403E0000 (+0x6F0000)"| SRAM1_CELLS
    DBUS -->|"DBUS Primary: 0x3FC88000 - 0x3FCF0000"| SRAM1_CELLS
    DBUS -->|0x3FCF0000 - 0x3FD00000| SRAM2_PHYS
    RTCBUS --> RTC_PHYS
```

#### Verification & Address Alias Rules
- **IBUS–DBUS Alias Offset**: Defined in `components/soc/esp32s3/include/soc/soc.h:187-189` and `components/bootloader/subproject/main/ld/esp32s3/bootloader.memory.ld.in:23`:
  $$\text{Offset} = \text{SOC\_DIRAM\_IRAM\_LOW} - \text{SOC\_DIRAM\_DRAM\_LOW} = \text{0x40378000} - \text{0x3FC88000} = \text{0x6F0000}$$
  $$\text{Vaddr}_{\text{IRAM}} = \text{Vaddr}_{\text{DRAM}} + \text{0x6F0000}$$
- **Physical Alias Constraint**: Any access to address $A \in [\text{0x3FC88000}, \text{0x3FCF0000})$ and address $(A + \text{0x6F0000}) \in [\text{0x40378000}, \text{0x403E0000})$ references the identical physical memory cell. Therefore, capacity in IRAM and DRAM aliases **must never be summed**.

### 2.2 Segment Breakdown by Hardware PMS Level

In accordance with `components/soc/esp32s3/include/soc/memprot_defs.h:24-39` and `components/heap/port/esp32s3/memory_layout.c:86-110`, the internal SRAM is managed in discrete blocks:

| Bank | Region / Level | Virtual DRAM Range | Virtual IRAM Range | Size (Bytes) | Role & Build Configuration Usage |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **SRAM0** | Level 1 (Cache) | — | `0x40370000 - 0x40374000` | 16,384 (16 KB) | Instruction Cache (`CONFIG_ESP32S3_INSTRUCTION_CACHE_16KB=y`) |
| **SRAM0** | Level 1 (IRAM) | — | `0x40374000 - 0x40378000` | 16,384 (16 KB) | Application `.iram0.text` (starts at `0x40374000`) |
| **SRAM1** | Level 2 | `0x3FC88000 - 0x3FC90000` | `0x40378000 - 0x40380000` | 32,768 (32 KB) | Application `.iram0.text` / `.dram0.dummy` |
| **SRAM1** | Level 3 | `0x3FC90000 - 0x3FCA0000` | `0x40380000 - 0x40390000` | 65,536 (64 KB) | App `.iram0.text` (to `0x40387BB8`), `.data` (`0x3FC97C00`), `.bss` (`0x3FC9CD88`) |
| **SRAM1** | Level 4 | `0x3FCA0000 - 0x3FCB0000` | `0x40390000 - 0x403A0000` | 65,536 (64 KB) | App `.bss` ends at `0x3FCA14E0`; Heap (`_heap_low_start`) starts |
| **SRAM1** | Level 5 | `0x3FCB0000 - 0x3FCC0000` | `0x403A0000 - 0x403B0000` | 65,536 (64 KB) | Application Runtime Heap |
| **SRAM1** | Level 6 | `0x3FCC0000 - 0x3FCD0000` | `0x403B0000 - 0x403C0000` | 65,536 (64 KB) | Application Runtime Heap |
| **SRAM1** | Level 7 (Lower) | `0x3FCD0000 - 0x3FCD7E00` | `0x403C0000 - 0x403C7E00` | 32,256 (31.5 KB)| Application Runtime Heap |
| **SRAM1** | Level 7 (Mid) | `0x3FCD7E00 - 0x3FCD8700` | `0x403C7E00 - 0x403C8700` | 2,304 (2.25 KB) | ROM Shared Buffers (download mode); unallocated in bootloader |
| **SRAM1** | Level 7 (Upper) | `0x3FCD8700 - 0x3FCE0000` | `0x403C8700 - 0x403D0000` | 30,976 (30.25 KB)| Bootloader `.iram.text` (`0x403C8700`) & `.iram_loader.text` (`0x403CB700`) |
| **SRAM1** | Level 8 (Lower) | `0x3FCE0000 - 0x3FCE2700` | `0x403D0000 - 0x403D2700` | 9,984 (9.75 KB)  | Bootloader `.iram_loader.text` ends at `0x403CE6A0` (`0x3FCE16A0`) |
| **SRAM1** | Level 8 (Mid) | `0x3FCE2700 - 0x3FCE7700` | `0x403D2700 - 0x403D7700` | 20,480 (20 KB)   | Bootloader `.bss` (`0x3FCE2700`), `.data` (`0x3FCE2820`), `.rodata` (`0x3FCE2888`) |
| **SRAM1** | Level 8 (Overhead)|`0x3FCE7700 - 0x3FCE9710` | `0x403D7700 - 0x403D9710` | 8,208 (8.01 KB)  | Bootloader stack overhead safety margin (`bootloader_stack_overhead`) |
| **SRAM1** | Level 8 (ROM Stk)| `0x3FCE9710 - 0x3FCEB710` | `0x403D9710 - 0x403DB710` | 8,192 (8 KB)     | PRO CPU Startup Stack (`SOC_ROM_STACK_START`) |
| **SRAM1** | Level 8 (App Stk)| `0x3FCEB710 - 0x3FCED710` | `0x403DB710 - 0x403DD710` | 8,192 (8 KB)     | APP CPU Startup Stack (`__stack_app`) |
| **SRAM1** | Level 8 (ROM Res)| `0x3FCED710 - 0x3FCF0000` | `0x403DD710 - 0x403E0000` | 10,480 (10.23 KB)| ROM `.data` and `.bss` (`_dram0_rtos_reserved_start` to end) |
| **SRAM2** | Level 9 (DRAM) | `0x3FCF0000 - 0x3FCF8000` | —                      | 32,768 (32 KB)   | Unused by static allocation; reclaimed as heap by `heap_caps_init` |
| **SRAM2** | Level 9 (Cache)| `0x3FCF8000 - 0x3FD00000` | —                      | 32,768 (32 KB)   | Data Cache (`CONFIG_ESP32S3_DATA_CACHE_32KB=y`) |
| **RTC**   | RTC FAST       | `0x600FE000 - 0x60100000` | `0x600FE000 - 0x60100000`| 8,192 (8 KB)    | Deep-sleep retention / wake stub; 24 bytes reserved for timer |
| **RTC**   | RTC SLOW       | `0x50000000 - 0x50002000` | —                      | 8,192 (8 KB)     | ULP Coprocessor / RTC Data; 36 bytes initialized in current build |

---

## 3. Startup Sequence Timeline

The execution timeline from power-on through `app_main()` progresses through five distinct phases:

```mermaid
sequenceDiagram
    autonumber
    participant HW as Silicon Hardware / POR
    participant ROM as First-Stage Bootloader (ROM)
    participant BL as Second-Stage Bootloader
    participant APP as Application Startup (cpu_start.c)
    participant MAIN as app_main() Task

    HW->>ROM: Cold Power-On / Reset vector at 0x40000000
    Note over ROM: Initializes ROM stack (0x3FCE9710 - 0x3FCEB710)<br/>Uses ROM .bss/.data (0x3FCED710 - 0x3FCF0000)<br/>Reads strapping pins (SPI Boot)
    ROM->>ROM: Reads flash header & loads Bootloader segments
    Note over ROM: Loads iram_seg (0x403C8700), iram_loader (0x403CB700)<br/>Loads dram_seg (0x3FCE2820)
    ROM->>BL: Jumps to call_start_cpu0 (0x403C8904)
    
    rect rgb(240, 248, 255)
    Note over BL: CAPTURE POINT 1: bootloader_before_init()
    BL->>BL: bootloader_before_init() hook (Weak Symbol)
    end

    BL->>BL: bootloader_init()
    Note over BL: 1. bootloader_clear_bss_section() (0x3FCE2700 - 0x3FCE2818)<br/>2. bootloader_clock_configure() & console_init()<br/>3. bootloader_init_ext_mem() (Cache/MMU init)
    
    rect rgb(240, 255, 240)
    Note over BL: CAPTURE POINT 2: bootloader_after_init()
    BL->>BL: bootloader_after_init() hook (Weak Symbol)
    end

    BL->>BL: bootloader_utility_load_boot_image()
    Note over BL: Reads partition table from flash<br/>Loads App segments: IRAM (0x40374000), DRAM (0x3FC97C00)<br/>Configures MMU for Flash DROM/IROM
    BL->>APP: Jumps to App entry call_start_cpu0 (0x403756e4)

    Note over APP: 1. init_cpu() & get_reset_reason()<br/>2. init_bss(): memset(&_bss_start, 0, 18264 bytes)<br/>3. system_early_init(): starts Core 1, locks PMS Memprot<br/>4. heap_caps_init(): registers heaps, writes TLSF headers
    APP->>MAIN: FreeRTOS starts, launches app_main()
    
    rect rgb(255, 240, 245)
    Note over MAIN: CAPTURE POINT 3: app_main() (.noinit sections)
    MAIN->>MAIN: User code executes
    end
```

### 3.1 Timeline Stage Breakdown

1. **Hardware Power-On Reset (POR)**:
   - High-voltage regulator stabilizes; digital power domain (`VDD_DIG`) and RTC power domain (`VDD_RTC`) come up.
   - Core 0 (PRO CPU) exits reset and jumps to the Xtensa reset vector at `0x40000000`.
   - Core 1 (APP CPU) remains gated in hardware reset.

2. **First-Stage Bootloader (ROM)**:
   - Sets its stack pointer to `SOC_ROM_STACK_START` (`0x3FCEB710` as defined in `soc.h:209`).
   - Uses static data in `0x3FCED710–0x3FCF0000` (`bootloader.memory.ld.in:19`).
   - Samples strapping pins (GPIO0, etc.) and determines SPI flash boot mode.
   - Configures the MSPI interface to read sector 0 of flash.
   - Reads the second-stage bootloader binary header (`build/bootloader/bootloader.bin`, magic `0xE9`, 3 segments) and copies:
     - **Segment 0**: `5,360` bytes to `0x3FCE2820` (DRAM data/rodata).
     - **Segment 1**: `3,556` bytes to `0x403C8700` (IRAM text; DRAM alias `0x3FCD8700`).
     - **Segment 2**: `12,192` bytes to `0x403CB700` (IRAM loader text; DRAM alias `0x3FCDB700`).
   - Calls the bootloader entry point `0x403C8904` (`call_start_cpu0`).

3. **Second-Stage Bootloader Pre-Init Hook (`bootloader_before_init()`)**:
   - `components/bootloader/subproject/main/bootloader_start.c:26-31`:
     ```c
     void __attribute__((noreturn)) call_start_cpu0(void)
     {
         if (bootloader_before_init) {
             bootloader_before_init();
         }
     ```
   - Hardware state: Flash cache is disabled, MMU is unconfigured, clocks are running from crystal/default PLL, Core 1 is in reset, and bootloader `.bss` has **not** been cleared.

4. **Second-Stage Bootloader Initialization (`bootloader_init()`)**:
   - `components/bootloader_support/src/esp32s3/bootloader_esp32s3.c:134-180`:
     - Calls `bootloader_clear_bss_section()` (`bootloader_init.c:38`), clearing `0x3FCE2700–0x3FCE2818` (280 bytes) to zero.
     - Calls `bootloader_clock_configure()`, switching the CPU clock to 80 MHz.
     - Calls `bootloader_console_init()` and `bootloader_print_banner()`, utilizing the startup stack.
     - Calls `bootloader_init_ext_mem()` (`bootloader_init.c:139`), calling `cache_hal_init()` and `mmu_hal_init()`.

5. **Second-Stage Bootloader Post-Init Hook (`bootloader_after_init()`)**:
   - `components/bootloader/subproject/main/bootloader_start.c:39-41`: Executed immediately following `bootloader_init()`.

6. **Application Loading (`bootloader_utility_load_boot_image()`)**:
   - Parses the partition table and locates the active partition (`esp32s3/secure_iot_device/partitions.csv`).
   - Reads the application image (`build/secure_iot_device.bin`, 6 segments) and loads into RAM:
     - **Segment 1**: `20,868` bytes to `0x3FC97C00` (DRAM `.data`).
     - **Segment 2**: `37,536` bytes to `0x40374000` (IRAM text, SRAM0 + SRAM1).
     - **Segment 4**: `43,288` bytes to `0x4037D2A0` (IRAM text continuation, ending at `0x40387BB8`).
     - **Segment 5**: `36` bytes to `0x50000000` (RTC SLOW memory).
   - Maps DROM (`0x3C0B0020`) and IROM (`0x42000020`) through the flash MMU.
   - De-initializes console (`bootloader_atexit()`) and executes `(*entry)()` (`bootloader_utility.c:1153`), jumping to `0x403756E4`.

7. **Application Startup (`cpu_start.c:call_start_cpu0`)**:
   - `components/esp_system/port/cpu_start.c:975-1019`:
     - `init_bss()` (`cpu_start.c:454-479`): Executes `memset(&_bss_start, 0, (uintptr_t)&_bss_end - (uintptr_t)&_bss_start)`, zeroing `0x3FC9CD88–0x3FCA14E0` (18,264 bytes).
     - `system_early_init()`: Unstalls and starts Core 1 at `call_start_cpu1` (`cpu_start.c:337`), which sets its stack to `0x3FCED710`.
     - `system_early_init()`: Configures and permanently locks hardware PMS memory protection (`cpu_start.c:889-894`).
     - `SYS_STARTUP_FN()`: Calls `heap_caps_init()` (`heap_caps_init.c:104`), registering all available DRAM segments with `multi_heap_register()` (`multi_heap.c:138`), which writes TLSF pool metadata headers at `_heap_low_start` (`0x3FCA14E0`).
     - Launches FreeRTOS scheduler; `heap_caps_enable_nonos_stack_heaps()` (`heap_caps_init.c:81`) reclaims the startup stack (`0x3FCE9710–0x3FCEB710`) as active heap.

8. **Application Entry (`app_main`)**:
   - `main/main.c:app_main` begins execution in the `main_task` context.

---

## 4. Startup Memory-Write Analysis with Evidence

The following table provides verified source code citations for every software operation that modifies SRAM contents during the startup lifecycle:

| Subsystem / Operation | Exact Target Address Range | Size | Triggering Mechanism / Function | File & Exact Line Citation | Evidence & Overwrite Description |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **ROM Stack Allocation** | `0x3FCE9710 - 0x3FCEB710` | 8,192 B | Silicon ROM reset handler | `soc.h:209-210`, `bootloader.memory.ld.in:14` | ROM sets `SP = 0x3FCEB710`. Stack frames grow downward during ROM flash access. |
| **ROM Static Data / BSS** | `0x3FCED710 - 0x3FCF0000` | 10,480 B| Silicon ROM C runtime | `bootloader.memory.ld.in:16, 81-90` | Internal static state, RTOS interface table, and operations pointers (`ets_ops_table_ptr = 0x3FCEFFFC`). |
| **Bootloader Image Load** | `0x3FCD8700 - 0x3FCD94E4` | 3,556 B | ROM Flash loader routine | `bootloader.bin` (Seg 1), `bootloader.map` | Overwrites physical SRAM1 with bootloader `.iram.text` instructions. |
| **Bootloader Loader Load**| `0x3FCDB700 - 0x3FCE16A0` | 12,192 B| ROM Flash loader routine | `bootloader.bin` (Seg 2), `bootloader.map` | Overwrites physical SRAM1 with bootloader `.iram_loader.text` instructions. |
| **Bootloader Data/Rodata** | `0x3FCE2820 - 0x3FCE3D10` | 5,360 B | ROM Flash loader routine | `bootloader.bin` (Seg 0), `bootloader.map` | Overwrites physical SRAM1 with bootloader `.dram0.data` and `.rodata`. |
| **Bootloader BSS Zeroing**| `0x3FCE2700 - 0x3FCE2818` | 280 B   | `bootloader_clear_bss_section()` | `bootloader_init.c:36-39`, `bootloader_esp32s3.c:160` | Explicit `memset(&_bss_start, 0, len)`. Occurs *after* `bootloader_before_init()`. |
| **Bootloader Stack Usage**| `0x3FCE9710 - 0x3FCEB710` | Variable| Bootloader C functions | `bootloader_start.c:26`, `bootloader_esp32s3.c:134` | Reuses ROM stack. Stack frames clobber uninitialized words during console formatting, clock init, and banner logging. |
| **ICache Enablement**     | `0x40370000 - 0x40374000` | 16,384 B| `cache_hal_init()` | `cache_hal.c:80-95`, `bootloader_init.c:153` | Cache tags and memory lines activated in hardware. SRAM0 cells become tag/data storage. |
| **DCache Enablement**     | `0x3FCF8000 - 0x3FD00000` | 32,768 B| `cache_hal_init()` | `cache_hal.c:80-95`, `memory.ld:51-54` | Data cache controllers bind to upper 32 KB of SRAM2 (`CONFIG_ESP32S3_DATA_CACHE_32KB=y`). |
| **App IRAM Load**         | `0x40374000 - 0x40387BB8` | 80,824 B| `bootloader_load_image()` | `esp_image_format.c:764, 825`, `secure_iot_device.bin` | Flash segment copy overwrites SRAM0 (`0x40374000–0x40378000`) and SRAM1 (`0x3FC88000–0x3FC97BB8`). |
| **App Data Load**         | `0x3FC97C00 - 0x3FC9CD84` | 20,868 B| `bootloader_load_image()` | `esp_image_format.c:764, 825`, `secure_iot_device.bin` | Flash segment copy overwrites DRAM `.data` initialized variables. |
| **App RTC Data Load**     | `0x50000000 - 0x50000024` | 36 B    | `bootloader_load_image()` | `esp_image_format.c:764, 825`, `secure_iot_device.bin` | Flash segment copy overwrites first 36 bytes of RTC SLOW RAM. |
| **App BSS Zeroing**       | `0x3FC9CD88 - 0x3FCA14E0` | 18,264 B| `init_bss()` | `cpu_start.c:454-461, 986` | Explicit `memset(&_bss_start, 0, len)` zeroes entire application uninitialized data section. |
| **App Core 1 Stack Usage**| `0x3FCEB710 - 0x3FCED710` | 8,192 B | `call_start_cpu1()` | `cpu_start.c:225, 337`, `bootloader.memory.ld.in:15` | Core 1 released from reset; initial stack frame initialized at `0x3FCED710`, clobbering region. |
| **Heap Allocator Headers**| `0x3FCA14E0 - 0x3FCA2000+`| ~3-4 KB | `heap_caps_init()` | `heap_caps_init.c:168`, `multi_heap.c:138-160` | `multi_heap_register_impl()` writes `heap_t` structures, TLSF root pool, and fl-bitmap headers at the head of each heap region. |
| **Heap Runtime Allocations**| `0x3FCA2000+`           | Variable| FreeRTOS task & heap init| `heap_caps_init.c:192`, `tasks.c` | Immediate allocation for `heaps_array`, FreeRTOS idle tasks, timer tasks, and main task stack. |

---

## 5. Candidate-Region Ranking Table

Memory ranges are ranked and classified based on the source audit findings:
- **Excluded**: Explicitly cleared, initialized, reserved, or clobbered prior to capture.
- **Uncertain**: Evidence of hardware modification or retention ambiguity exists, but no explicit software zeroing was found.
- **Possible Candidate**: No pre-capture software write detected; retention feasibility is contingent on capture timing.
- **Promising**: Substantial capacity supported by multiple independent code paths with an identified, non-destructive capture hook.

| Candidate ID | Start Address | End Address | Size (Bytes) | Physical SRAM Bank | Virtual Alias | Read/Write at Capture? | Initialization Evidence | Write Evidence (Pre-Capture) | Earliest Capture Point | Classification | Confidence & Key Unresolved Questions | Source Code Citations |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **CAND-01** | `0x3FC88000` | `0x3FC97C00` | 64,512 (63.0 KB) | SRAM1 (Level 2 & part of 3) | IBUS: `0x40378000 - 0x40387C00` | RW on DBUS (byte/word); R on IBUS (word-only) | Uninitialized at ROM boot. Later overwritten by app `.iram0.text`. | None found prior to `bootloader_utility_load_boot_image()`. | `bootloader_before_init()` | **Promising** | High confidence untouched prior to app loading. Overwritten once app image loads. | `memory_layout.c:90`, `bootloader.memory.ld.in:38`, `secure_iot_device.map` |
| **CAND-02** | `0x3FC97C00` | `0x3FC9CD84` | 20,868 (20.38 KB)| SRAM1 (Level 3) | IBUS: `0x40387C00 - 0x4038CD84` | RW on DBUS | Uninitialized at ROM boot. Later overwritten by app `.dram0.data`. | None found prior to `bootloader_utility_load_boot_image()`. | `bootloader_before_init()` | **Promising** | High confidence untouched prior to app loading. Overwritten by flash segment 1. | `sections.ld:521-610`, `esp_image_format.c:764`, `secure_iot_device.map` |
| **CAND-03** | `0x3FC9CD88` | `0x3FCA14E0` | 18,264 (17.84 KB)| SRAM1 (Level 3 & 4) | IBUS: `0x4038CD88 - 0x403914E0` | RW on DBUS | Explicitly zeroed in application startup via `memset`. | None found in ROM or Bootloader. Cleared in `cpu_start.c`. | `bootloader_before_init()` | **Promising** (at bootloader) / **Excluded** (at app) | Untouched throughout entire bootloader stage. Destroyed during `cpu_start.c:init_bss()`. | `cpu_start.c:460, 986`, `sections.ld:628-641`, `secure_iot_device.map` |
| **CAND-04** | `0x3FCA14E0` | `0x3FCD7E00` | 223,520 (218.28 KB)| SRAM1 (Levels 4, 5, 6, 7) | IBUS: `0x403914E0 - 0x403C7E00` | RW on DBUS | Uninitialized at boot. Assigned to runtime heap (`_heap_low_start`). | None in ROM or Bootloader. TLSF metadata written at `0x3FCA14E0` during `heap_caps_init()`. | `bootloader_before_init()` | **Promising** (Largest Block: ~218 KB) | Largest contiguous untouched block in SRAM1 during bootloader. Corrupted by heap in `app_main`. | `memory_layout.c:92-95`, `heap_caps_init.c:168`, `bootloader.memory.ld.in:60` |
| **CAND-05** | `0x3FCD7E00` | `0x3FCD8700` | 2,304 (2.25 KB)  | SRAM1 (Level 7) | IBUS: `0x403C7E00 - 0x403C8700` | RW on DBUS | Documented as ROM shared buffers for download mode. | Unused in SPI flash boot mode. Pre-bootloader margin. | `bootloader_before_init()` | **Possible Candidate** | Small margin. Need to verify whether ROM SPI boot touched lower download buffers. | `bootloader.memory.ld.in:13, 60-63` |
| **CAND-06** | `0x3FCD8700` | `0x3FCE7700` | 61,440 (60.0 KB) | SRAM1 (Level 7 & 8) | IBUS: `0x403C8700 - 0x403D7700` | RW on DBUS | Overwritten by Bootloader image (`.iram`, `.data`, `.rodata`, `.bss`). | Explicitly overwritten by ROM loading bootloader and bootloader zeroing `.bss`. | None (Clobbered) | **Excluded** | Loaded and executed by bootloader prior to `call_start_cpu0`. Unusable. | `bootloader.memory.ld:30-45`, `bootloader.map`, `bootloader_init.c:38` |
| **CAND-07** | `0x3FCE7700` | `0x3FCE9710` | 8,208 (8.01 KB)  | SRAM1 (Level 8) | IBUS: `0x403D7700 - 0x403D9710` | RW on DBUS | Defined as `bootloader_stack_overhead`. Safety margin. | Potential stack growth clobber from ROM and bootloader. | `bootloader_before_init()` | **Uncertain** | Buffer zone between bootloader data and ROM stack sentry. Stack may enter this boundary. | `bootloader.memory.ld.in:31, 66` |
| **CAND-08** | `0x3FCE9710` | `0x3FCEB710` | 8,192 (8.0 KB)   | SRAM1 (Level 8) | IBUS: `0x403D9710 - 0x403DB710` | RW on DBUS | Startup PRO CPU Stack (`SOC_ROM_STACK_START`). | Explicitly modified by ROM and bootloader execution stack frames. | None (Clobbered) | **Excluded** | Active execution stack during ROM and bootloader runtime. Contains call frames. | `soc.h:209-210`, `bootloader.memory.ld.in:14, 66-70` |
| **CAND-09** | `0x3FCEB710` | `0x3FCED710` | 8,192 (8.0 KB)   | SRAM1 (Level 8) | IBUS: `0x403DB710 - 0x403DD710` | RW on DBUS | Startup APP CPU Stack (`__stack_app`). | None during bootloader (Core 1 in reset). Clobbered when Core 1 starts. | `bootloader_before_init()` | **Possible Candidate** (Bootloader-only) | Core 1 is in reset throughout bootloader. Untouched until `cpu_start.c:call_start_cpu1`. | `bootloader.memory.ld.in:15, 70`, `cpu_start.c:337` |
| **CAND-10** | `0x3FCED710` | `0x3FCF0000` | 10,480 (10.23 KB)| SRAM1 (Level 8) | IBUS: `0x403DD710 - 0x403E0000` | RW on DBUS | ROM `.data` and `.bss` interface reservation. | Explicitly populated and modified by silicon ROM routines. | None (Clobbered) | **Excluded** | ROM static state. Reclaimed only much later after RTOS boot. Unusable for PUF. | `bootloader.memory.ld.in:16, 81-90` |
| **CAND-11** | `0x40370000` | `0x40374000` | 16,384 (16.0 KB) | SRAM0 (Instruction Bank) | No DRAM alias | IBUS-only (word-load) | Reserved for Instruction Cache (`16KB`). | Overwritten by cache hardware lines and tags once cache is enabled. | None (Clobbered) | **Excluded** | Dedicated cache tag/data storage. Hardware manages lines. | `memory.ld:45, 63`, `cache_hal.c:80-95` |
| **CAND-12** | `0x40374000` | `0x40378000` | 16,384 (16.0 KB) | SRAM0 (Instruction Bank) | No DRAM alias | IBUS-only (word-load via `l32i`) | Uninitialized at ROM boot. Overwritten by app `.iram0.text` start. | None found in ROM or Bootloader prior to app image copy. | `bootloader_before_init()` | **Possible Candidate** | IBUS-only access. Word-aligned loads required. Potential cache controller interaction. | `memory_layout.c:88`, `sections.ld:209`, `secure_iot_device.map` |
| **CAND-13** | `0x3FCF0000` | `0x3FCF8000` | 32,768 (32.0 KB) | SRAM2 (Data Bank) | No IRAM alias | RW on DBUS (byte/word); DMA-capable | Unused by static linker allocations; added to heap by `heap_caps_init`. | None found in ROM or Bootloader. | `bootloader_before_init()` | **Promising** | Entire 32 KB block in SRAM2 is untouched throughout ROM and bootloader. Heap clobbers it in app. | `memory_layout.c:99`, `memory.ld:51-54`, `heap_caps_init.c:168` |
| **CAND-14** | `0x3FCF8000` | `0x3FD00000` | 32,768 (32.0 KB) | SRAM2 (Data Bank) | No IRAM alias | DBUS-only | Reserved for Data Cache (`32KB`). | Overwritten by data cache controller lines and tags once DCache is enabled. | None (Clobbered) | **Excluded** | Hardware cache storage for external bus access. Unusable for PUF. | `memory.ld:51-54`, `sdkconfig:CONFIG_ESP32S3_DATA_CACHE_32KB` |
| **CAND-15** | `0x600FE000` | `0x60100000` | 8,192 (8.0 KB)   | RTC FAST SRAM | Code & Data on same bus | RW (byte/word); executable | Holds wake stubs; 24 B reserved for `s_rtc_timer_retain_mem`. Current map: 0 B code. | None found during cold power-on reset. | `bootloader_before_init()` | **Uncertain** | Software does not touch it on cold boot. Hardware power rail (RTC domain) may retain charge. | `memory.ld:90-101, 138-146`, `secure_iot_device.map` |
| **CAND-16** | `0x50000024` | `0x50002000` | 8,156 (7.96 KB)  | RTC SLOW SRAM | Data / ULP Bus | RW (byte/word); ULP coproc | Uninitialized. First 36 B loaded with app RTC data (`0x50000000–0x50000024`). | None found in remaining 8,156 bytes. | `bootloader_before_init()` | **Uncertain** | Same RTC power-domain caveat as CAND-15. Potential long decay time across power cycles. | `memory.ld:112-134, 151`, `secure_iot_device.bin` |

---

## 6. Capture-Point Comparison

Evaluating candidate capture points requires balancing **how early** the hook executes (minimizing software corruption) against **what hardware services are available** (UART, stack safety, registers, memory protection).

```
Timeline:
ROM Startup ---> [Point A: bootloader_before_init()] ---> bootloader_init() ---> [Point B: bootloader_after_init()] ---> App Loading ---> cpu_start.c ---> [Point C: app_main()]
```

### 6.1 Point A: `bootloader_before_init()`

- **Code Location**: `components/bootloader/subproject/main/bootloader_start.c:29-31`.
- **Preceding Execution**:
  - Silicon ROM has booted, loaded the 3 bootloader segments into SRAM1 (`0x3FCD8700–0x3FCE3D10`), and called `call_start_cpu0`.
  - Core 0 is running; Core 1 is in reset.
- **Touched Memory**:
  - Only the bootloader image footprint and the ROM stack (`0x3FCE9710–0x3FCEB710`).
  - Bootloader `.bss` (`0x3FCE2700–0x3FCE2818`) is **not** cleared yet.
- **Available Hardware & SDK Services**:
  - **Stack**: Points to `0x3FCEB6F0` (ROM stack). Safe for modest C function calls ($<512$ bytes of stack frame).
  - **Flash MMU / Cache**: **DOWN**. Any access to flash-mapped virtual memory (`0x3C000000` or `0x42000000`) triggers an immediate CPU exception.
  - **Console / Logging**: `ESP_LOG` functions are **unavailable** (will crash or fault). Low-level `esp_rom_printf()` or polling `esp_rom_output_to_uart()` can be used via ROM vector table (`0x400005E8`).
  - **Interrupts**: Disabled.
  - **Clocks**: Default crystal/boot PLL frequency (20/40/80 MHz).
- **Feasibility & Corruption Risks**:
  - **Best candidate capture point in software**.
  - **Capture Routine Rules**: The capture routine must be compiled with `-O2/-Os`, avoid large stack allocations (must not exceed ~500 bytes on stack to avoid hitting `bootloader_stack_overhead`), never call high-level IDF APIs, read target SRAM using explicit 32-bit volatile pointers (`*(volatile uint32_t *)`), and stream raw words out directly via the UART FIFO register (`UART_FIFO_AHB_REG(0)` at `0x60000000`).

### 6.2 Point B: `bootloader_after_init()`

- **Code Location**: `components/bootloader/subproject/main/bootloader_start.c:39-41`.
- **Preceding Execution**:
  - `bootloader_init()` has fully executed (`bootloader_esp32s3.c:134`).
  - `bootloader_clear_bss_section()` has run (`bootloader_init.c:38`), zeroing `0x3FCE2700–0x3FCE2818` (280 bytes).
  - `bootloader_console_init()` has configured the UART console driver.
  - `bootloader_print_banner()` has formatted strings and emitted logs.
  - `cache_hal_init()` and `mmu_hal_init()` have configured the external memory cache controllers.
- **Touched Memory**:
  - Bootloader `.bss` is zeroed.
  - Significant stack activity in `0x3FCE9710–0x3FCEB710` from banner formatting and UART printing.
  - ICache (`0x40370000–0x40374000`) and DCache (`0x3FCF8000–0x3FD00000`) active.
- **Available Hardware & SDK Services**:
  - Console logging (`ESP_LOGI`) is operational.
  - CPU running at 80 MHz.
  - MMU hardware initialized, but partition segments not yet mapped.
- **Feasibility & Corruption Risks**:
  - Viable for sampling SRAM1 candidates `CAND-01`, `CAND-02`, `CAND-03`, `CAND-04`, and SRAM2 `CAND-13`, because application image loading has **not** started.
  - Slightly higher risk of stack creep into `bootloader_stack_overhead` (`0x3FCE7700–0x3FCE9700`) due to nested bootloader library calls.

### 6.3 Point C: Earliest Practical Application Startup (`cpu_start.c` / `app_main`)

- **Code Location**:
  - Early Hook: `cpu_start.c:985` (immediately before `init_bss()`).
  - Standard User Entry: `main/main.c:app_main`.
- **Preceding Execution**:
  - Bootloader has loaded application `.iram0.text` into SRAM0 and lower SRAM1 (`0x40374000–0x40387BB8` / `0x3FC88000–0x3FC97BB8`), overwriting `CAND-01`.
  - Bootloader has loaded application `.dram0.data` into `0x3FC97C00–0x3FC9CD84`, overwriting `CAND-02`.
  - `cpu_start.c:init_bss()` has zeroed `0x3FC9CD88–0x3FCA14E0`, destroying `CAND-03`.
  - Core 1 has booted, using stack `0x3FCEB710–0x3FCED710`, clobbering `CAND-09`.
  - Hardware PMS memory protection is permanently configured and locked (`cpu_start.c:889-894`).
  - `heap_caps_init()` has registered all remaining DRAM (`0x3FCA14E0` to top) and written TLSF headers, corrupting the base of `CAND-04` and `CAND-13`.
- **Available Hardware & SDK Services**:
  - Full C runtime, RTOS, Wi-Fi, peripheral drivers, and flash access.
- **Feasibility & Corruption Risks**:
  - Standard heap and BSS memory are completely corrupted for PUF purposes.
  - **The only surviving mechanism at this point is a dedicated `.noinit` buffer**:
    By declaring `__NOINIT_ATTR uint8_t puf_buffer[4096];` (placed in `sections.ld:617-626` at `0x3FC9CD84`) or `RTC_NOINIT_ATTR uint8_t rtc_puf_buffer[4096];` (placed in `sections.ld:120-130` at `0x50000000`), the linker marks the section `NOLOAD`. The bootloader does not load data into it, and `cpu_start.c` skips it during `.bss` zeroing.
  - **Limitation**: `puf_buffer` in `.noinit` must be statically sized at link time; it cannot capture the broad uninitialized SRAM map.

### Capture-Point Comparison Matrix

| Evaluation Dimension | `bootloader_before_init()` | `bootloader_after_init()` | `app_main()` with `.noinit` |
| :--- | :--- | :--- | :--- |
| **Execution Order** | Earliest available software entry | Middle of bootloader | Late (post-RTOS startup) |
| **Surviving Candidate SRAM** | **> 330 KB** (SRAM1 + SRAM2 + RTC) | **> 330 KB** (SRAM1 + SRAM2 + RTC) | Only statically allocated `.noinit` buffer |
| **Bootloader BSS Status** | Untouched | Cleared (280 bytes zeroed) | Cleared |
| **App BSS / Data Status** | Untouched | Untouched | Data loaded; BSS zeroed |
| **Heap Allocator Status** | Uninitialized (zero headers written)| Uninitialized | TLSF metadata written across DRAM |
| **CPU Stack in Use** | ROM Stack (`0x3FCEB6F0`) | ROM Stack (deeper call depth) | FreeRTOS Task Stack |
| **Core 1 (APP CPU) State** | Gated in Hardware Reset | Gated in Hardware Reset | Running / Active |
| **Console Logging** | Raw UART polling / ROM printf only | Standard `ESP_LOGI` operational | Full logging & FreeRTOS print |
| **Flash MMU / Cache** | Inactive (Safe DRAM reads only) | Active (Ext RAM mapped) | Active |
| **Memory Protection (PMS)**| Unlocked | Unlocked | Configured & Locked |
| **Primary Risk** | Stack frame clobber if hook is complex| Accidental heap/cache side-effects | Flash/BSS overwrite during app load |

---

## 7. Hardware Uncertainties That Source Code Cannot Resolve

A complete static code audit can definitively prove where software **does not write**, but it cannot prove that uninitialized SRAM functions as an information-theoretically secure PUF. The following hardware uncertainties require experimental measurement on physical silicon:

1. **Silicon Auto-Zeroing / Hardware BIST**:
   - *Uncertainty*: Does the ESP32-S3 silicon include undocumented hardware Built-In Self-Test (BIST) or hardware memory-zeroing logic triggered by power-on reset before the ROM reset vector at `0x40000000` is fetched?
   - *Impact*: If the memory controller zeroes SRAM banks in hardware on POR, all candidate regions will read all-zeros (`0x00000000`) regardless of software innocence.

2. **Power-Rail Decay Times & Cold vs. Warm Reset Behavior**:
   - *Uncertainty*: The ESP32-S3 internal SRAM cells depend on internal capacitance across `VDD_DIG`. On a brief power interruption or software reboot (`esp_restart()`), residual charge on on-chip decoupling capacitors can preserve cell states for hundreds of milliseconds or seconds.
   - *Impact*: What appears to be a "stable PUF" across soft resets may actually be standard RAM data retention rather than a power-on physical settling state. The hardware bleed-off time to reach true 0.0V must be characterized.

3. **RTC Domain vs. Core Domain Physical Differences**:
   - *Uncertainty*: RTC FAST and RTC SLOW SRAM reside on the `VDD_RTC` power domain, which is intentionally optimized for ultra-low-leakage retention across deep sleep.
   - *Impact*: The RTC domain capacitor network has significantly longer discharge constants than the digital core domain, requiring much longer unpowered intervals to achieve genuine cold power-on state randomization.

4. **Inter-Device Uniqueness & Bit Bias**:
   - *Uncertainty*: Modern foundry SRAM often exhibits systematic design bias toward specific states (e.g., preference for 0 due to asymmetric bitline pull-down parasitics).
   - *Impact*: If candidate regions exhibit an average bias of 95% zeros across all physical chips, the fractional inter-device Hamming Distance will be close to 0, providing near-zero min-entropy.

5. **Intra-Device Bit Stability Across Operating Temperatures**:
   - *Uncertainty*: How does the startup state of candidate cells vary as temperature shifts across the industrial range ($-40^\circ\text{C}$ to $+85^\circ\text{C}$) or as supply voltage varies by $\pm 5\%$?
   - *Impact*: If the Bit Error Rate (BER) exceeds 20–25%, standard lightweight Fuzzy Extractors (e.g., BCH codes) cannot reconstruct cryptographic keys without incurring unacceptably large helper data leakage or decode failure rates.

6. **Instruction Bus (IBUS) Read Constraints on SRAM0**:
   - *Uncertainty*: SRAM0 (`0x40374000–0x40378000`) has no DRAM bus alias. The Xtensa CPU can perform 32-bit aligned loads (`l32i`) from IBUS, but reading via the instruction pipeline could interact with instruction prefetch buffers or cause instruction alignment faults if byte-accessed.

---

## 8. Recommended Next Experiment

To advance from software feasibility to physical validation, execute the following empirical measurement methodology:

### 8.1 Hardware Test Rig Setup
1. **Physical Power Interruption**: Do not use `esp_restart()` or software commands. Connect the `VDD3V3` supply line of the ESP32-S3 module through a solid-state relay or MOSFET power-switching circuit controlled by an external host (e.g., Raspberry Pi or host PC GPIO).
2. **Rail Discharge Assurance**: Place a $100\,\Omega$ pull-down bleed resistor across the ESP32-S3 `3V3` and `GND` rails to rapidly discharge all onboard decoupling capacitors. Ensure power is held at $0.0\,\text{V}$ for a minimum off-dwell time of **5.0 seconds** between cycles.
3. **Multiple DUTs**: Prepare a minimum of **5 separate physical ESP32-S3-WROOM-1 devices** from different manufacturing batches to evaluate inter-device uniqueness.

### 8.2 Firmware Capture Implementation
1. **Hook Implementation**: Implement `bootloader_before_init()` in a dedicated bootloader component file:
   - Must be declared with `void bootloader_before_init(void)` (matching `bootloader_hooks.h:30`).
   - Must be compiled with `-O2` and `-fno-stack-protector`.
   - Must use **no dynamic stack buffers** $> 64$ bytes.
2. **Raw Polling UART Transmission**:
   - Directly initialize UART0 baud rate registers if needed, or rely on default ROM baud rate (115,200 baud).
   - Stream raw 32-bit words from Candidate **CAND-04** (`0x3FCA14E0–0x3FCD7E00`, sampling a 16 KB test slice) and **CAND-13** (`0x3FCF0000–0x3FCF4000`, 16 KB) directly through `UART_FIFO_AHB_REG(0)` at `0x60000000`, checking FIFO full flags in `UART_STATUS_REG(0)`.
   - Do **not** call `printf`, `ESP_LOG`, or any string formatting routine.
3. **Stream Protocol**: Prefix the output with a fixed 8-byte framing magic (`0xAA55AA5555AA55AA`) followed by 32-bit big-endian raw words and a hardware CRC32.

### 8.3 Data Acquisition Protocol
- **Repeatability (Intra-Device Stability)**: On Device 1, record $N = 100$ cold power cycles at room temperature ($25^\circ\text{C}$).
- **Uniqueness (Inter-Device Independence)**: On Devices 2 through 5, record $N = 20$ cold power cycles per device under identical conditions.
- **Environmental Robustness**: On Device 1, record $N = 50$ cycles at low temperature ($0^\circ\text{C}$ or $-20^\circ\text{C}$) and high temperature ($+60^\circ\text{C}$ or $+85^\circ\text{C}$) using a thermal chamber or hot-air/cooling enclosure.

### 8.4 Statistical Analysis & Evaluation Metrics
1. **Raw Zero/One Balance (Bias)**:
   For every bit position $i$, compute the marginal probability $P(b_i = 1)$ across $N$ power cycles.
   $$\text{Bias} = \left| \frac{1}{M}\sum_{i=1}^M P(b_i = 1) - 0.5 \right|$$
   *Threshold*: Bias must be $< 0.15$ for healthy SRAM PUF behavior.
2. **Intra-Device Fractional Hamming Distance (Bit Error Rate - BER)**:
   Compare pairwise runs $k$ and $j$ on the same physical chip:
   $$\text{HD}_{\text{intra}} = \frac{1}{M} \sum_{i=1}^{M} \left( b_i^{(k)} \oplus b_i^{(j)} \right)$$
   *Threshold*: Nominal $\text{HD}_{\text{intra}}$ should fall between $3\%$ and $12\%$. If $\text{HD}_{\text{intra}} > 25\%$, standard error correction will fail. If $\text{HD}_{\text{intra}} = 0.0\%$, suspect that software or hardware is writing a fixed pattern.
3. **Inter-Device Fractional Hamming Distance (Uniqueness)**:
   Compare reference enrollment vectors across different physical chips $A$ and $B$:
   $$\text{HD}_{\text{inter}} = \frac{1}{M} \sum_{i=1}^{M} \left( b_i^{(A)} \oplus b_i^{(B)} \right)$$
   *Threshold*: Nominal $\text{HD}_{\text{inter}}$ should cluster closely around $49.5\% - 50.5\%$.
4. **Min-Entropy ($H_{\infty}$)**:
   Evaluate the per-cell min-entropy:
   $$H_{\infty} = -\log_2 \left( \max(p_{\max}, 1 - p_{\max}) \right)$$
   Verify using the NIST SP 800-90B Non-IID entropy test suite.

---

## 9. Appendix of Inspected Files, Symbols, and Source References

### 9.1 Inspected Project & SDK Source Files

| File Path | Description / Purpose | Key Lines Inspected |
| :--- | :--- | :--- |
| `esp32s3/secure_iot_device/sdkconfig` | Active project build configuration | Lines 6-50, 461, 844-856 |
| `build/bootloader/ld/bootloader.memory.ld` | Generated 2nd-stage bootloader memory map | Lines 12-55, 56-90 |
| `build/bootloader/ld/bootloader.sections.ld` | Generated 2nd-stage bootloader section placements | Lines 18-80, 81-120 |
| `build/bootloader/bootloader.map` | Generated 2nd-stage bootloader linker symbol map | Memory Configuration, Symbol Table |
| `build/esp-idf/esp_system/ld/memory.ld` | Generated application linker script memory layout | Lines 45-54, 55-80, 81-172 |
| `build/esp-idf/esp_system/ld/sections.ld` | Generated application linker script section placements | Lines 42-120, 513-644, 940-955 |
| `build/secure_iot_device.map` | Generated application linker symbol map | Memory Configuration, Symbol Table |
| `v6.1/esp-idf/components/soc/esp32s3/include/soc/soc.h` | ESP32-S3 memory boundaries & bus offsets | Lines 155-212 |
| `v6.1/esp-idf/components/soc/esp32s3/include/soc/memprot_defs.h` | Hardware PMS memory protection levels & split masks | Lines 15-67 |
| `v6.1/esp-idf/components/soc/esp32s3/register/soc/syscon_reg.h` | SRAM power-down and clock-gating registers | Lines 430-445, 560-610 |
| `v6.1/esp-idf/components/heap/port/esp32s3/memory_layout.c` | Heap allocator region descriptors for ESP32-S3 | Lines 30-71, 80-112, 120-155 |
| `v6.1/esp-idf/components/heap/heap_caps_init.c` | Heap initialization, coalescing, and TLSF registration | Lines 30-80, 81-100, 104-200 |
| `v6.1/esp-idf/components/heap/multi_heap.c` | Multi-heap and TLSF pool creation | Lines 80-115, 138-165 |
| `v6.1/esp-idf/components/bootloader/subproject/main/bootloader_start.c`| Second-stage bootloader entry & hook invocations | Lines 21-65 |
| `v6.1/esp-idf/components/bootloader/subproject/main/bootloader_hooks.h`| Hook function prototypes (`bootloader_before_init`) | Lines 25-35 |
| `v6.1/esp-idf/components/bootloader_support/src/esp32s3/bootloader_esp32s3.c`| ESP32-S3 hardware bootloader initialization | Lines 134-180 |
| `v6.1/esp-idf/components/bootloader_support/src/bootloader_init.c` | Bootloader memory & BSS clearing implementation | Lines 36-40, 139-164 |
| `v6.1/esp-idf/components/bootloader_support/src/bootloader_utility.c` | Application image verification, mapping, & jumping | Lines 470-485, 576-628, 798, 1033-1155 |
| `v6.1/esp-idf/components/bootloader_support/src/esp_image_format.c` | Image loading, segment copying, and obfuscation | Lines 173-245, 587-614, 616-670, 746-850, 931-970 |
| `v6.1/esp-idf/components/esp_system/port/cpu_start.c` | Application C startup, BSS clear, Core 1 boot, PMS | Lines 321-348, 454-479, 866-900, 960-1019 |
| `v6.1/esp-idf/components/esp_hw_support/port/esp32s3/cpu_region_protect.c`| CPU MPU illegal region protection configuration | Lines 10-22 |
| `v6.1/esp-idf/components/hal/cache_hal.c` | Cache hardware initialization and bus enabling | Lines 80-105 |

### 9.2 Key Configuration Flags (`sdkconfig`)

- `CONFIG_IDF_TARGET="esp32s3"`: Xtensa dual-core LX7 target.
- `CONFIG_SPIRAM is not set`: No external PSRAM attached; internal SRAM only.
- `CONFIG_ESP32S3_INSTRUCTION_CACHE_16KB=y` (`0x4000`): First 16 KB of SRAM0 dedicated to ICache.
- `CONFIG_ESP32S3_DATA_CACHE_32KB=y` (`0x8000`): Upper 32 KB of SRAM2 (`0x3FCF8000–0x3FD00000`) dedicated to DCache.
- `CONFIG_ESP_SYSTEM_MEMPROT=y` / `CONFIG_ESP_SYSTEM_MEMPROT_PMS=y` / `CONFIG_ESP_SYSTEM_MEMPROT_PMS_LOCK=y`: Hardware PMS protection enabled and locked in `cpu_start.c`.
- `CONFIG_FREERTOS_UNICORE is not set`: Dual-core mode active (Core 1 enabled).
- `CONFIG_BOOTLOADER_RESERVE_RTC_SIZE=0`: No RTC memory reserved for custom bootloader retention.
- `CONFIG_ESP32S3_RTCDATA_IN_FAST_MEM is not set`: RTC data placed in RTC SLOW memory (`0x50000000`).
- `CONFIG_ULP_COPROC_ENABLED is not set`: ULP coprocessor uninitialized.
- `CONFIG_ESP32S3_TRACEMEM_RESERVE_DRAM=0x0`: No memory reserved for hardware trace memory.

### 9.3 Linker Symbols & Concrete Address Cross-Reference

| Symbol Name | Defined In File | Concrete Address | Role / Significance |
| :--- | :--- | :--- | :--- |
| `_loader_text_start` | `bootloader.map` | `0x403CB700` | Start of bootloader IRAM loader code |
| `call_start_cpu0` (BL) | `bootloader.map` | `0x403C8904` | Entry point of second-stage bootloader |
| `_bss_start` (BL) | `bootloader.map` | `0x3FCE2700` | Start of bootloader BSS (cleared by `bootloader_init`) |
| `_bss_end` (BL) | `bootloader.map` | `0x3FCE2818` | End of bootloader BSS (size: 280 bytes) |
| `_data_start` (BL) | `bootloader.map` | `0x3FCE2820` | Start of bootloader initialized data |
| `_data_end` (BL) | `bootloader.map` | `0x3FCE2888` | End of bootloader initialized data |
| `_rodata_start` (BL) | `bootloader.map` | `0x3FCE2888` | Start of bootloader read-only data |
| `_rodata_end` (BL) | `bootloader.map` | `0x3FCE3D10` | End of bootloader read-only data |
| `SOC_ROM_STACK_START` | `soc.h` | `0x3FCEB710` | Top of ROM / Bootloader startup stack |
| `call_start_cpu0` (App)| `secure_iot_device.map` | `0x403756E4` | Entry point of application (in IRAM) |
| `_iram_start` (App) | `secure_iot_device.map` | `0x40374000` | Start of application IRAM (SRAM0) |
| `_iram_end` (App) | `secure_iot_device.map` | `0x40387C00` | End of application IRAM (SRAM1 alias) |
| `_diram_i_start` | `memory.ld` | `0x40378000` | Boundary between SRAM0 and SRAM1 in IRAM |
| `_data_start` (App) | `secure_iot_device.map` | `0x3FC97C00` | Start of application `.dram0.data` |
| `_data_end` (App) | `secure_iot_device.map` | `0x3FC9CD83` | End of application `.dram0.data` |
| `_noinit_start` | `secure_iot_device.map` | `0x3FC9CD84` | Start of application `.noinit` section |
| `_noinit_end` | `secure_iot_device.map` | `0x3FC9CD84` | End of application `.noinit` section (0 bytes allocated) |
| `_bss_start` (App) | `secure_iot_device.map` | `0x3FC9CD88` | Start of application BSS (cleared by `cpu_start.c`) |
| `_bss_end` (App) | `secure_iot_device.map` | `0x3FCA14E0` | End of application BSS (size: 18,264 bytes) |
| `_heap_low_start` | `secure_iot_device.map` | `0x3FCA14E0` | Lowest possible start address for application heap |
| `_rtc_data_start` | `secure_iot_device.map` | `0x50000000` | Start of RTC SLOW data |
| `_rtc_force_slow_end` | `secure_iot_device.map` | `0x50000024` | End of RTC SLOW data (size: 36 bytes) |
