# Phase 3a review and Phase 4 fuzzy-extractor parameters (2026-12-12)

## 1. Phase 3a review (4 KB window `0x3FCF1000–0x3FCF2000`, 232 cold taps + 22 warm)

| Metric | Value | Read |
| --- | --- | --- |
| BER, single dump vs 232-dump majority | mean **3.61 %**, sd 0.09 %, max 3.82 % | Very consistent from boot to boot |
| Warm boots vs same reference | mean **4.06 %**, max 4.66 % | Warming adds about +0.5 points. Temperature wasn't measured, so this is only an indication. |
| Pairwise (dump vs dump) | mean 5.1 % (warm 5.3 %) | This is the error a design sees if enrollment uses **one** dump instead of a majority vote |
| Cells that flipped at least once in 232 boots | 21 % | Most of them flip rarely; on average a flaky cell is wrong ~17 % of the time |
| Hamming weight / autocorrelation / compressibility | 0.501 / ≈ 0 / 1.00 | No bias and no layout structure; all four 1 KB blocks look alike |
| Min-entropy proxy | 0.997 bits/bit | Measured on one chip only; I assume **0.95** in the design until a second board is measured |

- **The `pairwise min 0.0000` means one dump appears twice**, most likely a log parsed twice or two overlapping logs. With 232 dumps it barely moves the statistics. The tool now drops exact duplicates and prints how many it removed. Rerun `analyze` once to see the count.
- **Phase 3 conclusion: the SRAM PUF works on this chip at room and warm temperature.** Still open and not blocking Phase 4: temperature extremes, aging, a second board (uniqueness), one external power-off cross-check, and what the window holds after a software reset (Phase 3b).

## 2. Recommended fuzzy-extractor parameters

**Construction:** code-offset secure sketch with a concatenated code: repetition (inner) + BCH (outer), then HKDF-SHA256.

**Design point:**
- Bit error rate **p_design = 12 %**. That's ~2.3× the worst *single-sample-enrollment* error seen (5.3 % warm) and ~3× the majority-enrollment error (4.1 %), as margin for temperature extremes and aging.
- Min-entropy **h = 0.95 bits/bit**.
- Key failure target **≤ 1e-6** per reconstruction.

**Recommended: repetition-5 + 2 × BCH(511, k ≥ 295, t = 24)**
- Raw bits: 5 × 511 × 2 = **5,110 bits (640 B)**, taken from the never-printed production window starting at `0x3FCF4000` (`0x3FCF4000–0x3FCF4280`).
- Leakage (public helper data): 5,110 − 2 × 295 = 4,520 bits. Remaining min-entropy ≥ 2 × 295 − 5,110 × 0.05 ≈ **334 bits ≥ 256**.
- Inner error after repetition-5 at p = 12 %: 1.4 %. BCH t = 24 per 511-bit block gives ≤ 1e-6 per key.
- On today's data (≈ 3.6–5 %), the margin is very large. `fe-sim` below measures it.

Alternatives (same method; raw size is minimal for each design point):

| p_design | h = 0.95 | h = 0.98 |
| --- | --- | --- |
| 5 % | rep-3 + BCH(511,367,t=16) ×1, 192 B | rep-3 + BCH(255,159,t=12) ×2, 191 B |
| 8 % | rep-5 + BCH(511,403,t=12) ×1, 319 B | rep-3 + BCH(255,111,t=18) ×3, 287 B |
| 10 % | rep-3 + BCH(1023,453,t=57) ×1, 384 B | rep-5 + BCH(255,159,t=12) ×2, 319 B |
| **12 %** | **rep-5 + BCH(511,295,t=24) ×2, 639 B** | rep-7 + BCH(255,175,t=10) ×2, 446 B |

`k` uses the standard BCH bound k ≥ n − m·t (the real k can be slightly higher). There is plenty of raw SRAM (the production window is 16 KB), so I'm spending bits on margin.

**Key derivation and helper data**
- `R` = 5,110 raw bits. Enrollment: pick a random BCH codeword pair `c`, store `W = R ⊕ Rep5(c)`.
- Reconstruction: `c' = Decode(R' ⊕ W)`, then `R = W ⊕ Rep5(c')`.
- `K_dev = HKDF-SHA256(IKM = R, salt = salt_W (32 B random, public), info = "secure-iot/puf/v1" || hardwareID)`.
- Subkeys only from `K_dev`: `K_attest = HKDF-Expand(K_dev, "attest", 32)`, and so on. Zeroize `R`, `R'`, `c'` and `K_dev` once the subkeys exist.
- Helper record in NVS (namespace `puf`, one blob ~750 B): version, code params, window address, `salt_W`, `W` (640 B), key-check value `KCV = HMAC(K_dev, "kcv")[0:16]`, and a vendor **ECDSA P-256 signature** over all of it plus hardwareID. The signature reuses the existing vendor key and PSA verify code. It stops helper-data manipulation attacks, where an attacker edits `W` and watches whether reconstruction still works.
- On a KCV mismatch: don't use the key, mark attestation unavailable, and retry on the next cold boot. Never fall back to anything stored.

**Enrollment mode (decide later):** single-sample enrollment is simplest, and the p = 12 % design already covers it. Majority-vote enrollment gives ~1.5 points better error, but it needs per-cell counts stored across several cold boots for the production window without printing them. That needs a scratch area that gets erased after enrollment, possibly a partition change. Recommendation: single-sample, unless `fe-sim` shows a thin margin.

**Where it runs:** first choice is still the app. Reserve `0x3FCF4000–0x3FCF4280` from the heap and decode in `app_main` with mbedTLS/PSA available. Validate that handoff without printing any production bits: the bootloader prints only `SHA-256(window)`, the app prints the same hash, and they must match on every boot. A hash of high-entropy data reveals nothing usable. Fallback is decoding in the bootloader (34 % / ~11 KB free; a BCH(511, t = 24) decoder plus SHA-256/HMAC should fit) with the RTC reserved-memory handoff. Note that EN resets power down RTC memory too, so that handoff only lives within one boot.

## 3. Next steps

**You, now (host only, ~2 min):** copy the updated `puf_capture.py` (adds `fe-sim` and duplicate removal), then:
```bash
T=$REPO/tools/puf_capture.py
$PY $T analyze ~/puf_phase3/dumps.jsonl --ref-label en_tap | head -3          # shows the duplicate NOTE
# recommended design, single-sample enrollment (10 different dumps tried as the enrollment)
$PY $T fe-sim ~/puf_phase3/dumps.jsonl --rep 5 --n 511 --t 24 --blocks 2 --enroll single --single-trials 10
# 10 % alternative
$PY $T fe-sim ~/puf_phase3/dumps.jsonl --rep 3 --n 1023 --t 57 --blocks 1 --enroll single --single-trials 10
# recommended design with majority-of-15 enrollment
$PY $T fe-sim ~/puf_phase3/dumps.jsonl --rep 5 --n 511 --t 24 --blocks 2 --enroll majority:15
```
Each run reports block trials, failures, the worst error count compared with t, and the post-repetition error rate. Paste all three outputs back.

**Me, next:** a host-side Python reference fuzzy extractor with real BCH encode/decode, the helper-record format and HKDF, tested end to end on your characterization dumps. That becomes the test-vector source for the C port. After that: the hash-only handoff test (bootloader + app, flashed one at a time).

**Still recommended in parallel:** Phase 3b (software-reset control, app-only flash) and a second ESP32-S3 board.
