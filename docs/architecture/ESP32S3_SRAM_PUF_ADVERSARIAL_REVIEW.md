# Final Adversarial Review: ESP32-S3 SRAM PUF Feasibility (CAND-13)

**Target Platform**: ESP32-S3-WROOM-1 (Xtensa dual-core LX7, 512 KB Internal SRAM, no external PSRAM)  
**SDK / Environment**: ESP-IDF v6.1 (`$REPO/v6.1/esp-idf`)  
**Target Application**: `esp32s3/secure_iot_device`  
**Primary Candidate**: `0x3FCF0000–0x3FCF8000` (CAND-13, 32 KB in SRAM2)  
**Proposed Initial Slice**: `0x3FCF0000–0x3FCF1000` (4 KB)  
**Backup Candidate**: `0x3FCB0000–0x3FCC0000` (64 KB slice in SRAM1 Level 5 / CAND-04)  
**Audit Role**: Independent Skeptical Technical Reviewer  
**Audit Mode**: Read-Only Source Code Analysis (Zero file modifications, zero device flashing)  

---

## 1. Executive Summary & Audit Mandate

This adversarial review independently re-examines the static software feasibility of utilizing internal SRAM power-on states on the ESP32-S3-WROOM-1 as a Physical Unclonable Function (PUF). 

Rather than repeating prior assertions, this audit subjects the primary candidate (**CAND-13**, `0x3FCF0000–0x3FCF8000`), its proposed 4 KB initial slice (`0x3FCF0000–0x3FCF1000`), and the backup candidate (**CAND-04 slice**, `0x3FCB0000–0x3FCC0000`) to rigorous adversarial scrutiny.

### Key Audit Findings
1. **Memory Mapping Proven**: Physical SRAM2 is confirmed as 64 KB of dedicated internal data RAM on DBUS (`0x3FCF0000–0x3FD00000`) with no IRAM alias. Under `CONFIG_ESP32S3_DATA_CACHE_32KB=y`, the DCache controller reserves exactly `0x3FCF8000–0x3FD00000` (32 KB), leaving `0x3FCF0000–0x3FCF8000` (32 KB) as accessible DRAM Level 9.
2. **The "ROM Gap" Unmasked**: Linker symbol `_data_end_interface = 0x3FCF0000` **does not prove** that ROM never writes to `0x3FCF0000–0x3FCF8000`. The ESP32-S3 ROM is closed-source binary silicon microcode; hardware BIST, power-on zeroing, memory test loops, and undocumented scratchpad usage cannot be established from open-source code alone and are strictly **UNKNOWN**.
3. **Capture Point Qualified**: `bootloader_before_init()` in `bootloader_start.c:29-31` is verified as the earliest viable software entry point. At this juncture, Core 1 is in reset, external cache/MMU is disabled, and hardware PMS memory protection is unlocked. A 32-bit aligned read from `0x3FCF0000` directly accesses DBUS without cache side effects.
4. **Application Heap Destruction Proven**: CAND-13 is **definitively destroyed during early application startup** by `heap_caps_init()` (`heap_caps_init.c:168`), which calls `multi_heap_register()` and writes `heap_t` and TLSF pool metadata headers directly starting at `0x3FCF0000`. Capture is impossible in `app_main()` without linker `.noinit` modifications.
5. **Initial Slice Risk Identified**: The proposed initial slice `0x3FCF0000–0x3FCF1000` abuts the ROM interface data boundary (`ets_ops_table_ptr = 0x3FCEFFFC`, 4 bytes below). Any word-alignment spillover or ROM data extension will directly contaminate this 4 KB slice. An interior offset window (`0x3FCF1000–0x3FCF5000`) or the backup region (`0x3FCB0000–0x3FCC0000`) eliminates this boundary hazard.
6. **Entropy Fallacy Corrected**: The claim that 32,768 raw bits provide sufficient entropy for a 256-bit key is **mathematically refuted**. Due to silicon manufacturing bias (0/1 skew, $p_{\max} > 0.5$) and spatial correlations, min-entropy $H_\infty$ is significantly lower than Shannon entropy. Crucially, raw SRAM is noisy (BER 3–15%), requiring error-correcting codes (BCH/Golay) whose public helper data leaks entropy.
7. **Dangerous Electrical Advice Retracted**: Recommending a $100\,\Omega$ pull-down resistor across 3.3V is **retracted**. It draws 33 mA continuously (109 mW), exceeding ratings of standard small surface-mount resistors, and completely fails to stop parasitic "phantom powering" through host UART/JTAG ESD clamp diodes. A safe high-side switched power bench with complete digital I/O tristating is specified.

---

## 2. Investigation 1: Physical Memory Mapping, Bank Proving & Cache Reservations

### 2.1 Silicon Architecture & SRAM Bank Identity

The ESP32-S3 Technical Reference Manual (System Memory Architecture) and ESP-IDF v6.1 header files establish that internal High-Performance SRAM consists of three distinct physical memory macros:

```
+==================================================================================================+
|                                    ESP32-S3 PHYSICAL SRAM BANKS                                  |
+==================================================================================================+
|  Bank Name  | Physical Size | Bus Architecture       | Address Space(s)                          |
+-------------+---------------+------------------------+-------------------------------------------+
| SRAM0       | 32 KB         | Instruction Bus (IBUS) | 0x40370000 - 0x40378000                   |
| SRAM1       | 416 KB        | Dual-Ported (DBUS/IBUS)| DBUS: 0x3FC88000 - 0x3FCF0000             |
|             |               |                        | IBUS: 0x40378000 - 0x403E0000 (Offset +0x6F0000)|
| SRAM2       | 64 KB         | Data Bus (DBUS only)   | DBUS: 0x3FCF0000 - 0x3FD00000             |
+==================================================================================================+
```

#### Evidence from ESP-IDF Source Code:
1. **DIRAM Bounds & Alias Offset**:
   In `components/soc/esp32s3/include/soc/soc.h:181-189`:
   ```c
   #define SOC_DIRAM_IRAM_LOW    0x40378000
   #define SOC_DIRAM_IRAM_HIGH   0x403E0000
   #define SOC_DIRAM_DRAM_LOW    0x3FC88000
   #define SOC_DIRAM_DRAM_HIGH   0x3FCF0000

   #define SOC_I_D_OFFSET (SOC_DIRAM_IRAM_LOW - SOC_DIRAM_DRAM_LOW) // 0x6F0000
   ```
   **Proof**: Dual-port I/D aliasing terminates at `SOC_DIRAM_DRAM_HIGH = 0x3FCF0000` / `SOC_DIRAM_IRAM_HIGH = 0x403E0000`. Memory above `0x3FCF0000` (SRAM2) has **no IRAM alias**.

2. **DRAM Overall Boundaries**:
   In `components/soc/esp32s3/include/soc/soc.h:162-163, 199-201`:
   ```c
   #define SOC_DRAM_LOW    0x3FC88000
   #define SOC_DRAM_HIGH   0x3FD00000
   #define SOC_BYTE_ACCESSIBLE_LOW     0x3FC88000
   #define SOC_BYTE_ACCESSIBLE_HIGH    0x3FD00000
   ```
   **Proof**: `0x3FCF0000–0x3FD00000` is 64 KB of internal data memory connected directly to the CPU Data Bus (DBUS) matrix. It is byte-accessible, halfword-accessible, and word-accessible.

### 2.2 Cache Reservation Boundaries in `secure_iot_device`

In `esp32s3/secure_iot_device/sdkconfig`:
- Line 1930: `CONFIG_ESP32S3_DATA_CACHE_32KB=y`
- Line 1934: `CONFIG_ESP32S3_DATA_CACHE_SIZE=0x8000`
- Line 1938: `CONFIG_ESP32S3_DATA_CACHE_8WAYS=y`
- Line 1944: `CONFIG_ESP32S3_DATA_CACHE_LINE_32B=y`

In `components/esp_system/ld/esp32s3/memory.ld.in:51-54` and generated `build/esp-idf/esp_system/ld/memory.ld:51-54`:
```text
/*
 * D cache use the memory from high address, so when it's configured to 16K/32K, the region
 * 0x3FCF0000 ~ (3FD00000 - DATA_CACHE_SIZE) should be available. This region is not used as
 * static memory, leaving to the heap.
 */
```
In `components/heap/port/esp32s3/memory_layout.c:98-100`:
```c
#if CONFIG_ESP32S3_DATA_CACHE_16KB || CONFIG_ESP32S3_DATA_CACHE_32KB
    { 0x3FCF0000,           0x8000,                                     SOC_MEMORY_TYPE_DRAM,   0,                                      false}, //Level 9, DRAM, DMA is accessible but retention DMA is inaccessible
#endif
```

#### Verification Analysis:
- Total SRAM2 size: `0x3FD00000 - 0x3FCF0000 = 0x10000` (64 KB).
- DCache consumes high address space: `0x3FD00000 - 0x8000 = 0x3FCF8000` to `0x3FD00000` (32 KB).
- CAND-13 occupies: `0x3FCF0000` to `0x3FCF8000` (32 KB = 32,768 bytes).
- **Physical distinction from cache ways**: The 8 cache ways (associative sets) and tag arrays reside strictly within the hardware DCache block `0x3FCF8000–0x3FD00000`. `0x3FCF0000–0x3FCF8000` does not hold cache ways; it is ordinary physical 6T SRAM bitcells.
- **Ordinary DRAM accessibility at hook**: At `bootloader_before_init()`, `EXTMEM_DCACHE_ENABLE` is `0` (`soc/extmem_reg.h:31`). Internal DBUS access to `0x3FCF0000` does not route through the cache controller; it addresses the internal SRAM macro directly via the AHB/AXI internal crossbar.

---

## 3. Investigation 2: The ROM Gap & Deconstruction of Linker Proofs

### 3.1 Refutation of the `_data_end_interface` Argument

The previous report cited line 89 of `build/bootloader/ld/bootloader.memory.ld`:
```text
0x3fcef81c ------------------> _data_start_interface
           |               |
           |               |   5. End of DRAM is the 'interface' data with constant addresses (ECO compatible)
           |               |
0x3fcf0000 ------------------> _data_end_interface
```
and concluded that because the ROM static interface data ends at `0x3FCF0000`, the ROM never touches `0x3FCF0000–0x3FCF8000`.

**Adversarial Verdict: REFUTED.**

#### Forensic Reasons:
1. **Linker Scope Limitation**: `_data_end_interface` is merely an exported symbol defined in `esp32s3.rom.ld` to map fixed ROM functions and lookup tables (e.g., `ets_ops_table_ptr = 0x3FCEFFFC`) accessible to the SDK. It defines where the *ROM static data structures terminate in SRAM1*, not where ROM CPU execution instructions are constrained.
2. **ROM Closed-Source Black Box**: The ESP32-S3 ROM bootloader resides in 384 KB of internal mask ROM (`0x40000000–0x4005FFFF`). It executes proprietary binary firmware burned into silicon. ESP-IDF contains **zero source code** for this boot sequence—only disassembled function stubs and link-time symbols.
3. **Plausible ROM Write Scenarios**:
   - **Hardware BIST / Memory Testing**: Silicon power-on routines frequently run walking-1/walking-0 or March tests across internal SRAM macros to verify chip integrity before attempting flash loading.
   - **Power-On Zeroing / Memory Scrubbing**: Internal ROM code may execute explicit zeroing loops across unallocated memory blocks to clear residual power transients or enforce clean security states.
   - **Flash/USB Decryption & Decompression Buffers**: If secure boot, flash encryption, or SPI transfer modes utilize temporary scratchpad memory, undocumented routines inside ROM could allocate working buffers anywhere in SRAM2 before handing control to `call_start_cpu0`.
   - **Cache Subsystem Reset**: ROM code initializes cache registers (`EXTMEM_DCACHE_*`), which may perform tag invalidation or pipeline flushes that affect SRAM2 macros.
4. **Classification**: Whether the ESP32-S3 ROM writes to or zeroes `0x3FCF0000–0x3FCF8000` prior to `call_start_cpu0` is fundamentally **UNKNOWN** and unprovable from source code alone.

---

## 4. Investigation 3: Hook & Runtime Execution Safety at `bootloader_before_init()`

### 4.1 Trace of Hook Call Site

In `components/bootloader/subproject/main/bootloader_start.c:26-36`:
```c
void __attribute__((noreturn)) call_start_cpu0(void)
{
    // (0. Call the before-init hook, if available)
    if (bootloader_before_init) {
        bootloader_before_init();
    }

    // 1. Hardware initialization
    if (bootloader_init() != ESP_OK) {
        bootloader_reset();
    }
```
In `components/bootloader/subproject/main/bootloader_hooks.h:30`:
```c
void __attribute__((weak)) bootloader_before_init(void);
```
In `components/bootloader/subproject/main/CMakeLists.txt:7`:
```cmake
target_link_libraries(${COMPONENT_LIB} INTERFACE "-u bootloader_hooks_include")
```

### 4.2 Machine State at Hook Invocation

| Subsystem | State at `bootloader_before_init()` | Impact on Candidate Access |
| :--- | :--- | :--- |
| **CPU Core 0 (PRO CPU)** | Running at default boot clock (crystal / 20–40 MHz XTAL). | Fully operational; can execute arithmetic, memory loads, and register I/O. |
| **CPU Core 1 (APP CPU)** | **Held in hardware reset** (`bootloader_start.c:23`). | Zero concurrency hazard. Core 1 stack (`0x3FCEB710–0x3FCED710`) is untouched. |
| **CPU Stack Pointer (`SP`)** | Set to `SOC_ROM_STACK_START` (`0x3FCEB710`). Active SP is $\approx \text{0x3FCEB6E0}$. | Safe for shallow call frames ($< 512$ bytes). Growing downwards in SRAM1. |
| **Bootloader `.bss`** | **Not yet cleared**. `bootloader_clear_bss_section()` runs later at `bootloader_init.c:38`. | Hook must not rely on zero-initialized C global variables. |
| **Memory Protection (PMS)**| **Inactive / Unconfigured**. | Hardware MPU/PMS registers have not locked any SRAM ranges (`bootloader_mem.c:22`). Aligned reads will not trigger PMS faults. |
| **Cache & MMU** | **Disabled** (`CACHE_LL_LEVEL_EXT_MEM` is down). | Any access to flash-mapped virtual memory (`0x3C000000`, `0x42000000`) will crash. Internal DRAM reads (`0x3FCF0000`) bypass cache and succeed. |
| **UART & Console** | **Uninitialized** (`bootloader_console_init()` has not run). | Standard `ESP_LOG` / `printf` calls **will fault or lock up**. Only raw register polling of UART0 FIFO (`0x60000000`) is valid. |
| **Interrupts** | **Disabled** in CPU PS register. | No ISRs can fire. No context switches. |

### 4.3 Runtime Safety Verdict
- **Minimal Aligned Read-Only Access**: **SAFE**. Executing `*(volatile uint32_t *)0x3FCF0000` via Xtensa `l32i` generates a standard 32-bit internal DBUS transaction. It does not violate PMS protection, does not trigger cache line faults, and does not collide with the stack.
- **Skeptical Runtime Constraints**:
  - The hook function **must not** make function calls into logging libraries.
  - The hook function **must not** declare local stack arrays $> 64$ bytes (must stay well within the ROM stack margin).
  - The hook function **must not** access uninitialized `.bss` global variables.

---

## 5. Investigation 4: Application & Heap Startup Overwrite Timeline

### 5.1 Reconstructed Startup Call Order

```mermaid
sequenceDiagram
    autonumber
    participant BL as Bootloader (bootloader_utility.c)
    participant CPU0 as cpu_start.c (call_start_cpu0)
    participant PMS as Memory Protection (PMS)
    participant HEAP as heap_caps_init.c
    participant TLSF as multi_heap.c
    participant APP as app_main Task

    BL->>CPU0: Jump to (*entry)() at 0x403756E4
    CPU0->>CPU0: init_cpu() & get_reset_reason() (line 983)
    CPU0->>CPU0: init_bss() -> memset(&_bss_start, 0, 18264 bytes) (line 986)
    Note over CPU0: Clears 0x3FC9CD88 - 0x3FCA14E0.<br/>CAND-13 (0x3FCF0000) is NOT cleared by init_bss.
    CPU0->>CPU0: ext_mem_init() -> Cache & MMU enabled (line 1000)
    CPU0->>CPU0: system_early_init() -> Core 1 starts, PMS locked (line 1017)
    CPU0->>HEAP: SYS_STARTUP_FN() -> heap_caps_init() (line 1018)
    HEAP->>TLSF: register_heap(heap_t *region) (line 168)
    Note over TLSF: multi_heap_register_impl(0x3FCF0000, 0x8000)<br/>WRITES heap_t structure at 0x3FCF0000!<br/>WRITES TLSF pool metadata headers!
    HEAP->>APP: Launch FreeRTOS scheduler -> app_main()
    Note over APP: CAND-13 IS ALREADY OVERWRITTEN AT 0x3FCF0000
```

### 5.2 Forensic Evidence of App Startup Overwrite

1. **Application BSS Clearing Does Not Touch CAND-13**:
   `components/esp_system/port/cpu_start.c:454-461, 986`:
   ```c
   void init_bss(const soc_reset_reason_t *rst_reas)
   {
       memset(&_bss_start, 0, (&_bss_end - &_bss_start));
   ```
   In `build/secure_iot_device.map`:
   - `_bss_start = 0x3FC9CD88`
   - `_bss_end = 0x3FCA14E0` (Size: 18,264 bytes in SRAM1)
   `0x3FCF0000` is located in SRAM2, far above `_bss_end`. Therefore, `init_bss()` does **not** overwrite CAND-13.

2. **Heap Registration Overwrites CAND-13 Before `app_main`**:
   In `components/esp_system/system_init_fn.txt:35`:
   ```text
   CORE: 100: init_heap in components/heap/heap_caps_init.c on BIT(0)
   ```
   In `components/heap/heap_caps_init.c:168`:
   ```c
   register_heap(heap); // for region 0x3FCF0000, len 0x8000
   ```
   In `components/heap/heap_caps_init.c:75`:
   ```c
   region->heap = multi_heap_register((void *)region->start, heap_size);
   ```
   In `components/heap/multi_heap.c:146-152`:
   ```c
   multi_heap_handle_t multi_heap_register_impl(void *start_ptr, size_t size)
   {
       heap_t *result = (heap_t *)start_ptr;
       size -= sizeof(heap_t);
       result->heap_data = tlsf_create_with_pool(start_ptr + sizeof(heap_t), size, max_bytes);
   ```
   **Proof**: `multi_heap_register_impl` executes during `SYS_STARTUP_FN()` prior to RTOS scheduling. It casts `0x3FCF0000` to `(heap_t *)` and immediately writes allocator header words, followed by the TLSF control structure and first free block header.

3. **Reconciliation of Prior Report**:
   Any notion that CAND-13 could be captured as uninitialized SRAM in `app_main()` without linker script interventions is **completely refuted**. CAND-13 is actively corrupted by heap initialization metadata before user application code ever begins.

---

## 6. Investigation 5: Candidate Boundaries & Slicing Risk Analysis

### 6.1 Exact Generated Boundaries

From `build/esp-idf/esp_system/ld/memory.ld:51-54` and `memory_layout.c:98-100`:
- **CAND-13 Start**: `0x3FCF0000`
- **CAND-13 End**: `0x3FCF8000` (Length: 32,768 bytes / 32 KB)
- **DCache Reserved Start**: `0x3FCF8000`
- **DCache Reserved End**: `0x3FD00000` (Length: 32,768 bytes / 32 KB)

The boundary between CAND-13 and the hardware DCache is verified at **`0x3FCF8000`**.

### 6.2 Unique Risks of Proposed Initial Slice (`0x3FCF0000–0x3FCF1000`)

The proposed initial test slice spans the first 4 KB (`0x3FCF0000` to `0x3FCF1000`). This slice carries severe boundary risks:

1. **Direct Abutment to ROM Interface Table**:
   In `build/bootloader/ld/bootloader.memory.ld:85-90`:
   - `0x3fcef81c ------------------> _data_start_interface`
   - `0x3fcf0000 ------------------> _data_end_interface`
   The symbol `ets_ops_table_ptr` is located at `0x3FCEFFFC`—literally **4 bytes below `0x3FCF0000`**!
   If ROM routines use 16-byte alignment, 32-byte cacheline zeroing, or dynamic write buffers at the end of their interface tables, writes will spill across `0x3FCF0000` into the first 4 KB slice.
2. **Immediate Heap Allocation Metadata Target**:
   When application startup executes, the first bytes overwritten by `multi_heap_register()` are located exactly at `0x3FCF0000` (`sizeof(heap_t)` + TLSF headers $\approx 3\,\text{KB}$).
3. **Physical Bank Controller Boundary**:
   `0x3FCF0000` is the exact dividing line between the SRAM1 memory controller and the SRAM2 memory controller.

### 6.3 Risk Mitigation: Interior Slice vs. Backup Candidate

- **Interior CAND-13 Slice**: If testing CAND-13, an interior window such as **`0x3FCF1000–0x3FCF5000` (16 KB)** or `0x3FCF2000–0x3FCF6000` avoids the lower 4 KB ROM boundary hazard and stays well clear of the upper `0x3FCF8000` DCache boundary.
- **Backup Candidate (CAND-04 slice: `0x3FCB0000–0x3FCC0000`)**:
  - Located in the center of SRAM1 Level 5.
  - Distance from application `.bss` (`0x3FCA14E0`): **58.7 KB away**.
  - Distance from bootloader image (`0x3FCD8700`): **95.7 KB away**.
  - Distance from ROM stack (`0x3FCE9710`): **187 KB away**.
  - Distance from DCache (`0x3FCF8000`): Resides in a completely separate physical bank (SRAM1 vs SRAM2).
  - **Verdict on Boundaries**: BACKUP has **zero boundary proximity hazards**, whereas the initial slice of CAND-13 has **severe lower-boundary proximity hazards**.

---

## 7. Investigation 6: Entropy Claims, Min-Entropy ($H_\infty$) & Fuzzy Extractor Realities

### 7.1 Refutation of the "32,768 Raw Bits = 256-Bit Key" Claim

The assertion that 32,768 raw SRAM bits inherently guarantee sufficient entropy to derive a 256-bit cryptographic key is **mathematically and cryptographically refuted**.

#### 1. Non-Uniform Distribution & Silicon Manufacturing Bias
SRAM bitcells are cross-coupled CMOS inverters. Due to lithographic mismatch (threshold voltage variations $\Delta V_{th}$ in pull-up PMOS and pull-down NMOS transistors), cells possess an inherent physical preference to power up as a `0` or a `1`.
- In standard foundry SRAM arrays, average bit bias is rarely 50/50. Real-world silicon often displays systemic bias of 70%, 80%, or even 95% zeros across certain banks.
- If a cell powers up with probability $p = 0.90$ for state `0`, the **Shannon entropy** is:
  $$H(X) = - (0.90 \log_2 0.90 + 0.10 \log_2 0.10) \approx 0.469 \text{ bits/cell}$$
- However, cryptographic security under worst-case guessing attacks is governed strictly by **min-entropy ($H_\infty$)** per NIST SP 800-90B:
  $$H_\infty = -\log_2(p_{\max}) = -\log_2(0.90) \approx 0.152 \text{ bits/cell}$$
  If systemic bias reaches $p_{\max} = 0.98$, min-entropy collapses to:
  $$H_\infty = -\log_2(0.98) \approx 0.029 \text{ bits/cell}$$
  Under such bias, 32,768 raw bits provide only $32,768 \times 0.029 \approx \mathbf{950 \text{ bits of min-entropy}}$, even before considering spatial correlation or noise leakage!

#### 2. Spatial Correlations
Neighboring SRAM cells share common bitlines, wordline drivers, well contacts, and power rails. Cell states are not independent. Spatial autocorrelation (streaks of identical values) further reduces the true entropy rate.

#### 3. Thermal Noise & Bit Error Rate (BER)
PUFs must reproduce the **identical cryptographic key** on every boot across operating conditions (temperature $-40^\circ\text{C}$ to $+85^\circ\text{C}$, supply voltage $\pm 5\%$, and silicon aging).
- While cells with large $\Delta V_{th}$ are stable ("dark bits"), cells with near-zero $\Delta V_{th}$ flip probabilistically due to thermal noise ("gray bits").
- Real SRAM arrays typically exhibit an intra-device Bit Error Rate ($\text{BER}$) of **$3\%$ to $15\%$**.
- A single bit error causes complete failure of any symmetric key (AES, HMAC). Therefore, an Error-Correcting Code (ECC) is mandatory.

#### 4. Fuzzy Extractor & Helper Data Entropy Loss
To extract a deterministic key from noisy, non-uniform SRAM, a **Fuzzy Extractor** (Dodis et al.) consisting of a **Secure Sketch** and a **Universal Hash Function** (Privacy Amplification) is required:
1. **Enrollment**: Generates a public helper data string $W$ and reference secret $R$:
   $$\text{Gen}(S) \to (R, W)$$
2. **Reconstruction**: Uses noisy SRAM sample $S'$ and public helper data $W$ to recover $R$:
   $$\text{Rep}(S', W) = R$$
3. **Entropy Loss Theorem**: By the information-theoretic properties of Secure Sketches, publishing helper data $W$ leaks up to the redundancy of the code:
   $$\widetilde{H}_\infty(R \mid W) \ge H_\infty(S) - \text{redundancy}(ECC)$$
   If an error-correcting code (such as a concatenated BCH, Golay, or Reed-Muller code) requires 1,200 parity bits to correct a $12\%$ BER across the block, **1,200 bits of min-entropy are directly destroyed** by helper data exposure.
4. **Privacy Amplification**: The remaining min-entropy $\widetilde{H}_\infty$ must exceed 256 bits with a safety margin (e.g. $\ge 384$ bits) to allow a Leftover Hash Lemma extractor (e.g. HMAC-SHA256 with an enrollment salt) to output a uniform 256-bit key.

#### Required Measurements to Qualify Entropy:
To prove cryptographic viability, physical testing must execute:
- NIST SP 800-90B Non-IID entropy estimator suite across $\ge 1,000$ power cycles.
- Intra-device Hamming Distance ($\text{HD}_{\text{intra}}$) across $-20^\circ\text{C}$ to $+85^\circ\text{C}$.
- Inter-device Hamming Distance ($\text{HD}_{\text{inter}}$) across $\ge 10$ physical chips to prove uniqueness.

---

## 8. Investigation 7: Electrical Power-Cycling Methodology & Retraction of Bleed Resistor

### 8.1 Retraction of 100-Ohm Resistor Recommendation

The previous report suggested placing a $100\,\Omega$ pull-down bleed resistor across the board's 3.3V and GND rails.

**Adversarial Verdict: DANGEROUS & RETRACTED.**

#### Reasons for Retraction:
1. **Excessive Power & Thermal Stress**:
   $$I = \frac{3.3\,\text{V}}{100\,\Omega} = 33\,\text{mA}, \quad P = 3.3\,\text{V} \times 33\,\text{mA} = 108.9\,\text{mW}$$
   A standard 0402 or 0603 SMD resistor is rated for $1/16\,\text{W}$ ($62.5\,\text{mW}$) or $1/10\,\text{W}$ ($100\,\text{mW}$). Drawing 109 mW continuously will cause thermal overheating and potential resistor destruction. It also imposes an unnecessary 33 mA continuous load on the board's onboard LDO regulator.
2. **Failure to Address Parasitic "Phantom Powering"**:
   Connecting a bleed resistor across 3.3V does **not** ensure power-on SRAM reset if the board is connected to a PC or host via USB-UART or JTAG.
   - Host UART TX, CTS, and RTS lines remain driven high (3.3V).
   - Current flows through the ESP32-S3's internal electrostatic discharge (ESD) protection clamp diodes on GPIO pins directly into the internal `VDD33` rail.
   - This "phantom powering" keeps internal SRAM cells partially energized (e.g. at 1.8–2.2V) even when the main 3.3V supply is switched off, completely preventing SRAM bitcells from settling into their natural power-on states!

### 8.2 Safe Conceptual Power-Cycling Methodology

A scientifically valid test rig must implement full electrical isolation:

```
[Host Controller (PC / Lab MCU)]
       │
       ├────> [High-Side Power Switch (P-MOSFET / Load Switch with Active Discharge)] ──> ESP32-S3 VDD33
       │
       └────> [Bidirectional Digital Isolator / Tristate Buffer (74LVC244 / ADuM1201)] ──> ESP32-S3 GPIOs (UART/EN)
```

1. **High-Side Switched Power**:
   - Cut power to the module using a dedicated high-side P-channel MOSFET or integrated load switch with internal slew-rate control and active reverse-current blocking.
2. **Strict Digital I/O Tristating**:
   - Before de-asserting power, the host test rig must drive all digital communication lines (UART TX/RX, EN, BOOT/GPIO0, JTAG) to **high impedance (Hi-Z)** or $0.0\,\text{V}$.
   - This eliminates parasitic diode conduction and guarantees zero phantom current enters the silicon die.
3. **Controlled Off-Dwell Interval**:
   - The unpowered interval must be maintained for $\ge 10.0$ seconds to allow complete decay of internal decoupling capacitors.
4. **Oscilloscope Voltage Verification**:
   - Probe the `VDD33` pin on the ESP32-S3 module with an oscilloscope to confirm that rail voltage drops below $50\,\text{mV}$ before the next cycle is initiated.

---

## 9. Forensic Claims Verification Table

The following table categorizes each primary claim from the technical investigation, supported by concrete local file paths, exact line numbers, and forensic evidence:

| # | Claim / Technical Proposition | Status | Local File & Line Citation | Forensic Evidence / Rationale |
| :-: | :--- | :---: | :--- | :--- |
| **1** | Primary candidate CAND-13 (`0x3FCF0000–0x3FCF8000`) resides in physical SRAM2 and has no IRAM alias. | **VERIFIED** | `soc.h:181-189`, `memory_layout.c:98-100` | Dual-port alias terminates at `SOC_DIRAM_DRAM_HIGH = 0x3FCF0000`. SRAM2 is dedicated DBUS data RAM; `memory_layout.c` registers it with IRAM offset `0`. |
| **2** | In the active build, DCache occupies `0x3FCF8000–0x3FD00000` (32 KB), leaving `0x3FCF0000–0x3FCF8000` as DRAM Level 9. | **VERIFIED** | `sdkconfig:1930, 1934`, `memory.ld:51-54`, `memory_layout.c:98-100` | `CONFIG_ESP32S3_DATA_CACHE_32KB=y`. DCache consumes upper 32 KB of SRAM2 (`0x3FD00000 - 0x8000 = 0x3FCF8000`). Lower 32 KB is unreserved DRAM. |
| **3** | `_data_end_interface = 0x3FCF0000` proves that silicon ROM code never writes to `0x3FCF0000–0x3FCF8000`. | **REFUTED** | `bootloader.memory.ld:89`, `esp32s3.rom.ld` | `_data_end_interface` merely bounds the static ROM interface lookup table in SRAM1. It provides zero visibility into closed-source ROM runtime execution, BIST, or zeroing loops. |
| **4** | Silicon ROM routines perform no memory tests, zeroing loops, or scratchpad writes in internal SRAM at power-on. | **UNKNOWN** | Closed-source ROM (`0x40000000–0x4005FFFF`) | ESP-IDF contains no ROM source code. ROM runtime behavior cannot be proven or disproven via static source analysis; physical measurement is required. |
| **5** | Aligned 32-bit read-only access to `0x3FCF0000` at `bootloader_before_init()` is software-safe. | **VERIFIED** | `bootloader_start.c:26-31`, `bootloader_mem.c:22` | Core 1 in reset, stack in SRAM1 (`0x3FCEB710`), cache disabled (bypasses cache directly to DBUS), PMS unconfigured/unlocked, interrupts disabled. |
| **6** | CAND-13 survives into application runtime and can be sampled in `app_main()` without linker script modification. | **REFUTED** | `cpu_start.c:1018`, `heap_caps_init.c:168`, `multi_heap.c:146-160` | `heap_caps_init()` invokes `multi_heap_register(0x3FCF0000, 0x8000)`, immediately writing `heap_t` and TLSF pool headers at `0x3FCF0000` before `app_main` runs. |
| **7** | Application `.bss` clearing in `cpu_start.c` overwrites CAND-13. | **REFUTED** | `cpu_start.c:454-461, 986`, `secure_iot_device.map` | `init_bss()` zeroes `0x3FC9CD88–0x3FCA14E0` (18,264 bytes in SRAM1). CAND-13 is in SRAM2 (`0x3FCF0000`), so `.bss` clearing does not touch it. |
| **8** | The first 4 KB slice of CAND-13 (`0x3FCF0000–0x3FCF1000`) has no unique boundary risks compared to the rest of CAND-13. | **REFUTED** | `bootloader.memory.ld:89-90`, `multi_heap.c:146` | Abuts ROM interface table (`ets_ops_table_ptr = 0x3FCEFFFC`, 4 bytes below). Receives TLSF metadata headers on app boot. Carries severe lower-boundary contamination risk. |
| **9** | Backup candidate slice (`0x3FCB0000–0x3FCC0000`, 64 KB in SRAM1) is completely untouched by bootloader code/data. | **VERIFIED** | `bootloader.map`, `bootloader.memory.ld:30-45` | Bootloader image ends at `0x3FCE3D10`; stack is at `0x3FCE9710`. Backup region is separated by $>58\,\text{KB}$ below and $>95\,\text{KB}$ above from any bootloader/ROM code. |
| **10** | 32,768 raw bits inherently provide sufficient entropy to derive a 256-bit cryptographic key. | **REFUTED** | NIST SP 800-90B, Dodis et al. (Fuzzy Extractors) | Fails to account for manufacturing bias ($p_{\max} > 0.5$), spatial correlation, intra-device BER noise (3–15%), and helper data entropy loss in the Secure Sketch. |
| **11** | Connecting a 100-ohm resistor across 3.3V and GND is a recommended and safe discharge procedure. | **REFUTED** | Basic circuit analysis ($P = 109\,\text{mW}$), ESD diode topology | Exceeds SMD resistor power ratings (causes thermal stress) and completely fails to stop parasitic phantom powering through host UART/JTAG clamp diodes. |

---

## 10. Comparative Candidate Evaluation & Final Verdict

### Candidate Comparison

| Dimension | Primary Candidate: CAND-13 (`0x3FCF0000–0x3FCF8000`) | Backup Candidate: CAND-04 Slice (`0x3FCB0000–0x3FCC0000`) |
| :--- | :--- | :--- |
| **Physical Bank** | SRAM2 (64 KB dedicated Data RAM) | SRAM1 (416 KB Dual-Ported RAM) |
| **IRAM Aliasing** | **None** (Pure DBUS). Zero instruction prefetch hazard. | Dual-ported (`0x403A0000–0x403B0000`). Same physical cells. |
| **Size** | 32 KB (32,768 bytes) | 64 KB (65,536 bytes) |
| **DCache Proximity** | Resides in same physical macro (DCache at `0x3FCF8000`). | Resides in separate physical macro (No cache in SRAM1). |
| **ROM Boundary Hazard** | **High at `0x3FCF0000`** (abuts `_data_end_interface`). | **Zero** ($> 100\,\text{KB}$ distance from ROM data). |
| **Bootloader Image Proximity**| Absent from bootloader linker scripts. | Buffered by $>95\,\text{KB}$ of unallocated space. |
| **Earliest Safe Capture** | `bootloader_before_init()` | `bootloader_before_init()` |
| **Recommended Test Slice** | **Interior slice: `0x3FCF1000–0x3FCF5000` (16 KB)** | Entire 64 KB block (`0x3FCB0000–0x3FCC0000`) |

### Final Technical Evaluation
- Both candidates represent unallocated internal SRAM that experiences **zero software writes in ESP-IDF** prior to `bootloader_before_init()`.
- Primary candidate **CAND-13** has the distinct architectural advantage of being pure DRAM with no instruction bus alias, eliminating any bus cross-coupling or instruction prefetch artifacts.
- The skepticism regarding the "ROM gap" applies equally to all internal SRAM on the chip due to closed-source ROM microcode.
- While the initial slice `0x3FCF0000–0x3FCF1000` is exposed to boundary risk, CAND-13 as a 32 KB entity (`0x3FCF0000–0x3FCF8000`) is software-verified as unreserved DRAM, distinct from cache ways, and readable at the pre-init hook.
- If physical experimentation reveals ROM boundary leakage at `0x3FCF0000`, the backup candidate `0x3FCB0000–0x3FCC0000` provides an uncompromised, zero-boundary-risk fallback.

---

SOFTWARE-QUALIFIED CANDIDATE: CAND-13
