# Phase 4 Complete Report (§0, §1, H1, and H2)

Here are all of my Phase 4 results: corrected Phase 3a stats (§0), `fe_reference.py` evaluation (§1), and the hash-only handoff test (H1 bootloader + H2 app).

---

## §0 — Corrected Phase 3a Stats (`analyze | head -16`)

```text
NOTE: dropped 174 exact duplicate dump(s) (same log parsed twice or overlapping logs?)
Dumps loaded: 80  framing OK: 80  rejected: 0

================ Window 0x3fcf1000 - 0x3fcf2000 ================
  en_tap        : 58 dump(s)
  en_tap_warm   : 22 dump(s)

  -- Reference = majority vote of 58 'en_tap' dumps (32768 bits)
  Hamming weight (fraction of 1s): ref 0.5009; per dump mean 0.5024 min 0.5006 max 0.5041
  Intra-device BER, dump vs ref : mean 0.0361  sd 0.0009  max 0.0382
  Intra-device BER, pairwise    : mean 0.0516  min 0.0473  max 0.0555
  Bit stability across all cold : stable0 12823  stable1 13011  unstable 6934 (21.16%)
  Noise min-entropy per bit (reliability, NOT uniqueness): 0.0625
  Bias-based min-entropy proxy per bit of ref: 0.9973 -> ~32679 bits for this window (single-device proxy; true value needs >= 2 chips)
  Autocorrelation of ref (|r| >> 0.05 suggests layout structure): lag1=+0.010, lag2=+0.013, lag8=+0.017, lag16=+0.013, lag32=+0.005, lag64=+0.002, lag128=-0.009
  Per-bit-position HW (bit-in-word), most biased: b17=0.54, b20=0.47, b22=0.53, b29=0.47
```

---

## §1 — `fe_reference.py` (`selftest` + `eval` runs)

- `selftest`: **SELFTEST PASSED**

### Single-Sample Enrollment (`--enroll 0`, bit offset `0`)
```text
repetition-5 + 2 x BCH(511,304,t=24) = 5110 raw bits (639 B); 80 unique dumps; bit offset 0
Enrolled on 0; helper record 711 B (+64 B signature)
Reconstructions: 79 OK, 0 failed (every success re-derived the identical K_dev)
Raw bit errors corrected per query: mean 280.7 of 5110 (5.49%), max 318
Worst BCH errors per block: [2, 3] (t = 24)
K_dev is never printed by this tool.
```

### Majority-of-15 Enrollment (`--enroll majority:15 --offset-bits 16384`)
```text
repetition-5 + 2 x BCH(511,304,t=24) = 5110 raw bits (639 B); 80 unique dumps; bit offset 16384
Enrolled on majority:15; helper record 711 B (+64 B signature)
Reconstructions: 65 OK, 0 failed (every success re-derived the identical K_dev)
Raw bit errors corrected per query: mean 212.0 of 5110 (4.15%), max 255
Worst BCH errors per block: [2, 2] (t = 24)
K_dev is never printed by this tool.
```

---

## H1 — Bootloader Only (`0x0`)

- **`bootloader.bin` size:** `22288` bytes (`0x5710`, 32% free)
- **`objdump` entry lines:**
```text
403c89a4 <puf_sha256_block>:
403c89a4:	016136        	entry	a1, 176
--
403c8b5c <puf_sha256_region>:
403c8b5c:	004136        	entry	a1, 32
--
403c8bb4 <bootloader_before_init>:
403c8bb4:	00c136        	entry	a1, 96
```

- **3 Bootloader Hashes (3 RESET taps):**
```text
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=3ffac07f8c3c86e2dce87f722e7b973b356c0a91d1c2d8be871e393bf1ea25b3
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=a9dc4d909c7c7ad449ce698ac030052a13f9242df247796e306de3d36c4801ae
[PUF_HANDOFF] bl  sha256(0x3FCF4000,+640)=c2666572601b8721e86cb1e2d271ab68224f0608a5478ea85c152c8ddf0c4376
```

---

## H2 — App Only (`0x20000`, 5-Tap Match & `heap_init`)

- **Handoff Match Checker (5/5 MATCH):**
```text
MATCH 4857b4e4e6b88c679017f1f26b5f6544c2dfd8b81e80a99f77b6c1a70258e84f
MATCH 9fdeb46e84b1379ad01401eec262ad7bf2e05c7f982c80636c05feb8556a640b
MATCH 63e320b5703d6a1561871543fdde0cebf38581c9fb66a8255929095f9556407
MATCH 037ea4e599b6c6d9b92a6eea2c62097fa2670980e9fc17c7660b393d8e15fa75
MATCH 101caa53654f6e1d8578feaaa854eb1d7d6406312741eca631c371bfde28f9cc
```

- **`heap_init` Reservation Check (clean hole at `0x3FCF4000–0x3FCF4400`):**
```text
I (361) heap_init: Initializing. RAM available for dynamic allocation:
I (367) heap_init: At 3FCA14E0 len 00048230 (288 KiB): RAM
I (372) heap_init: At 3FCE9710 len 00005724 (21 KiB): RAM
I (377) heap_init: At 3FCF0000 len 00004000 (16 KiB): DRAM
I (382) heap_init: At 3FCF4400 len 00003C00 (15 KiB): DRAM
I (388) heap_init: At 600FE000 len 00001FE8 (7 KiB): RTCRAM
```

---

Ready for the C port of the fuzzy extractor (app-side) and NVS helper-record integration!