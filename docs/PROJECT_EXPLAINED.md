# Secure IoT, Explained From Zero

**Who this is for:** anyone. You do not need to know anything about electronics, microcontrollers, or cryptography. Every technical word is explained the first time it appears, usually with an everyday comparison.

**What this is:** a start-to-finish tour of this project: what problem it solves, how every piece works, how we tested it on a real chip, what the numbers were, and what is still left to do.

If you only want to *use* the project (build it, flash it, run the server), go to the [README](../README.md). This document explains *why* and *how*.

---

## Contents

1. [The one-paragraph summary](#1-the-one-paragraph-summary)
2. [The problem: why ordinary IoT devices get hacked, cloned, or broken](#2-the-problem-why-ordinary-iot-devices-get-hacked-cloned-or-broken)
3. [Basic vocabulary you will need](#3-basic-vocabulary-you-will-need)
4. [The big picture (architecture diagram)](#4-the-big-picture)
5. [Part 1: A fingerprint made of silicon (SRAM-PUF)](#5-part-1-a-fingerprint-made-of-silicon-sram-puf)
6. [Part 2: Talking safely, even against future quantum computers](#6-part-2-talking-safely-even-against-future-quantum-computers)
7. [Part 3: Updating the firmware without bricking or hijacking the device (OTA)](#7-part-3-updating-the-firmware-safely-ota)
8. [Attacks we block, and exactly where](#8-attacks-we-block-and-exactly-where)
9. [How we proved it: the complete test history](#9-how-we-proved-it-the-complete-test-history)
10. [Honest limitations and the I2 roadmap](#10-honest-limitations-and-the-i2-roadmap)
11. [Glossary (all terms in one place)](#11-glossary)

---

## 1. The one-paragraph summary

This project turns a small, cheap computer chip (an **ESP32-S3**) into a device that (a) can prove *which exact physical chip it is* using a "fingerprint" that comes from tiny manufacturing imperfections in its memory, so that copying its storage onto another chip does not create a working copy; (b) talks to its update server through an encrypted, mutually authenticated channel built from **post-quantum** cryptography, meaning the math is designed to resist attacks by future quantum computers; and (c) installs software updates only if they carry two valid digital signatures (one classic, one post-quantum), are newer than anything it has run before, and pass a full integrity check, with an automatic "undo" if a new version fails to start properly. All of this was tested on a real ESP32-S3 board, not just in simulation.

---

## 2. The problem: why ordinary IoT devices get hacked, cloned, or broken

**IoT** ("Internet of Things") means everyday objects with a small computer and a network connection: smart plugs, door locks, thermostats, sensors in factories, medical monitors. There are billions of them, and most are built cheaply. Three things go wrong again and again.

### 2.1 They get hacked through updates

Devices receive new software over the network. This is called an **OTA update** ("Over The Air"), just like your phone downloading a new system version overnight. If the device does not carefully check *who* made the update and *whether it was changed on the way*, an attacker can send their own malicious software and the device will happily install it.

> **Analogy:** a building that accepts any package left at the door and plugs it into the electrical system, without checking the sender or whether the box was opened.

### 2.2 They get cloned

Most devices identify themselves with a secret key stored in their **flash memory** (the chip's long-term storage, like a tiny USB stick soldered inside). Anyone who can open the device and copy that memory gets the key. They can then flash the same contents onto a thousand cheap chips, and every one of them looks like the original to the server.

> **Analogy:** your house key is printed on a sticker inside the door. Anyone who visits once can photograph it and make copies.

### 2.3 Their cryptography will be broken by quantum computers

Today's internet security mostly relies on two kinds of math problems (factoring big numbers, and a related problem on "elliptic curves") that ordinary computers cannot solve in any reasonable time. A large enough **quantum computer** (a very different kind of computer that uses quantum physics) could solve them quickly using a method called Shor's algorithm. Such machines do not exist yet at the needed size, but:

- IoT devices often stay in service for 10 to 20 years, and
- an attacker can **record encrypted traffic today and decrypt it later** ("harvest now, decrypt later").

So a device shipped today with only classic cryptography may become readable, and forgeable, during its lifetime.

> **Analogy:** a safe that is strong against every crowbar that exists, but there are blueprints for a new tool that will open it in seconds. If the safe must stay closed for 15 years, you should change the lock now.

### 2.4 What this project does about each problem

| Problem | Our answer | Section |
| --- | --- | --- |
| Hacked through updates | Updates must be signed twice (classic + post-quantum), be newer than anything seen before, match a hash, and prove they work after install, or they are rolled back | [7](#7-part-3-updating-the-firmware-safely-ota) |
| Cloned | The device's master key is never stored. It is re-grown each power-up from the chip's own physical randomness (SRAM-PUF) | [5](#5-part-1-a-fingerprint-made-of-silicon-sram-puf) |
| Quantum computers | Key exchange with **ML-KEM**, signatures with **ML-DSA** (both U.S. federal post-quantum standards from 2024) | [6](#6-part-2-talking-safely-even-against-future-quantum-computers) |

---

## 3. Basic vocabulary you will need

These words come up everywhere below. Each has a one-line meaning and an analogy.

- **Microcontroller / ESP32-S3:** a whole small computer on one chip (processor, memory, Wi-Fi radio). The ESP32-S3 is made by Espressif. Our board is an **ESP32-S3-WROOM-1** module with 8 MB of flash. *Analogy: the brain of a smart gadget, about the size of a postage stamp.*
- **Firmware:** the software that runs on the microcontroller. *Analogy: the "operating system plus app" of the gadget, all in one file.*
- **Flash memory:** storage that keeps its contents when the power is off. *Analogy: a notebook.*
- **SRAM (Static RAM):** fast working memory that is wiped when the power goes off. *Analogy: a whiteboard that is blank (or rather, random) every morning.*
- **Bit / byte:** a bit is a single 0 or 1; a byte is 8 bits. 1 KB is 1,024 bytes.
- **Key:** a secret number used by cryptography. A 256-bit key is a number with 256 binary digits; guessing it is hopeless (there are more possibilities than atoms in the observable universe).
- **Hash (SHA-256):** a function that turns any amount of data into a fixed 32-byte "digest". Change one bit of the input and the digest changes completely, and nobody can construct two inputs with the same digest. *Analogy: a fingerprint of a document. You cannot rebuild the document from it, but you can instantly tell if the document was changed.*
- **Digital signature:** a value made with a *private* key that anyone holding the matching *public* key can check. Only the owner of the private key can make a valid one. *Analogy: a wax seal with a unique stamp. Everyone knows what the seal looks like; only the owner has the stamp.*
- **Encryption:** scrambling data so only someone with the right key can read it. *Analogy: a locked box.*
- **Server:** a computer on the network that devices talk to. In this project it is a Python program (`pqc_ota_server.py`) that runs on a laptop and offers updates.
- **ESP-IDF:** Espressif's official software toolkit for building ESP32 firmware. We use version 6.1.

---

## 4. The big picture

```
 ┌──────────────────────────── ESP32-S3 device ─────────────────────────────┐
 │                                                                          │
 │  ROM boot code (burned into the chip at the factory, cannot change)      │
 │        │                                                                 │
 │        ▼                                                                 │
 │  Our 2nd-stage bootloader  ── contains the SRAM-PUF hook                 │
 │        │   (leaves the 640-byte PUF window at 0x3FCF4000 untouched)      │
 │        ▼                                                                 │
 │  Application firmware (in slot ota_0 or ota_1)                           │
 │   ┌───────────────┐   ┌────────────────────┐   ┌──────────────────────┐  │
 │   │ PUF + fuzzy   │──▶│ Key derivation     │──▶│ PQC client           │  │
 │   │ extractor     │   │ (HKDF-SHA256)      │   │ ML-KEM-512 handshake │  │
 │   │ K_dev rebuilt │   │ ML-KEM key pair,   │   │ ML-DSA-44 verify     │  │
 │   │ every boot    │   │ device_id          │   │ AES-256-GCM records  │  │
 │   └───────▲───────┘   └────────────────────┘   └──────────┬───────────┘  │
 │           │ helper record (public, signed, MAC-bound)     │              │
 │   ┌───────┴───────┐                            ┌──────────▼───────────┐  │
 │   │ NVS storage   │◀── ota/max_ver ────────────│ OTA writer + checker │  │
 │   │ (flash)       │                            │ (A/B slots, rollback)│  │
 │   └───────────────┘                            └──────────────────────┘  │
 └───────────────────────────────────────┬──────────────────────────────────┘
                                         │  Wi-Fi, plain HTTP carrying
                                         │  encrypted + authenticated records
                                         ▼
 ┌──────────────────────────── PQC OTA server (laptop, Python) ─────────────┐
 │  pqc_ota_server.py                                                       │
 │   ├─ device registry (which device_id has which public key, max_ver)     │
 │   ├─ server ML-DSA-44 signing key (proves "I am the real server")        │
 │   ├─ release directory: firmware.bin + manifest v2                       │
 │   │     manifest signed OFFLINE by the vendor (ML-DSA-44 + ECDSA P-256)  │
 │   └─ rate limit + failure log (e.g. "BAD ClientFinished" = clone)        │
 └──────────────────────────────────────────────────────────────────────────┘
```

Read it from the top: the chip boots, rebuilds its secret from its own silicon, uses that secret to prove who it is to the server over a quantum-resistant encrypted channel, asks for an update, and installs it only if every check passes.

There are **three separate keys on the vendor side**, each with a single job, so stealing one does not give you everything:

| Key | Where the private half lives | What it signs | Where the public half lives |
| --- | --- | --- | --- |
| Vendor manifest key (ML-DSA-44 + ECDSA P-256) | Offline, on the release machine | Firmware manifests | Compiled into firmware |
| Server handshake key (ML-DSA-44) | On the OTA server | Each handshake reply | Compiled into firmware |
| Provisioning key (ECDSA P-256) | Offline, on the provisioning machine | Each device's PUF helper record | Compiled into firmware |

Private keys are never stored in the repository. New users generate their own with the key-generation command described in the README.

---

## 5. Part 1: A fingerprint made of silicon (SRAM-PUF)

### 5.1 The idea: memory that wakes up "messy" in a unique way

When SRAM loses power, it forgets everything. When power comes back, each memory cell has to "fall" to either 0 or 1 before any program writes to it. Which way it falls is decided by microscopic differences between the two tiny transistors inside each cell, differences that come from random variation during manufacturing. Nobody controls them, not even the factory.

The result: if you power up the chip and immediately read a block of SRAM, you see a pattern of 0s and 1s that is

- **mostly the same** every time you power up *this* chip (about 95% of bits match), and
- **completely different** on any other chip (about 50% of bits differ, the same as random).

That pattern is a **PUF** ("Physical Unclonable Function"): a physical feature that acts like a fingerprint. "Unclonable" means you cannot manufacture a second chip with the same pattern, because nobody controls the variation that created it.

> **Analogy:** drop a handful of rice on a table. The pattern is random, and you cannot reproduce it on purpose. Now imagine a table where the rice always lands *almost* the same way, because the table has tiny invisible dents. Each table has its own dents. The dent map is the PUF.

### 5.2 Why the key is never stored in flash

Normal devices store their secret key in flash. Anyone who reads the flash has the key.

Here, the master key, called **K_dev**, is **recomputed from the SRAM power-up pattern every time the chip starts**, used, and then erased from memory. Flash only stores *helper data* (explained below), which is public and useless on its own. If an attacker copies the entire flash to another chip, that chip's SRAM has a different pattern, so it computes a different key (or, as we will see, refuses to compute any key at all).

> **Analogy:** instead of writing your password on a sticky note, you remember it by looking at a scar on your hand. Someone who steals your notebook does not get your scar.

### 5.3 Why a custom bootloader hook exists

A **bootloader** is the small program that runs first when the chip powers up and decides which firmware to start. *Analogy: the receptionist who opens the building in the morning and sends you to the right office.* On the ESP32-S3 there are two: one in **ROM** (permanently burned in at the factory) and a **2nd-stage bootloader** in flash that we can replace.

The power-up pattern only exists until something writes to that memory. If any code (the bootloader, the operating system, a Wi-Fi driver) uses those addresses first, the fingerprint is destroyed for that boot. So we had to answer two questions on real hardware:

1. *Which SRAM addresses are still untouched at the very start?* We added a function at **`bootloader_before_init()`**, the earliest point ESP-IDF lets custom code run (a "hook"), that could print raw SRAM before anything else happened. That is how we measured candidate windows like `0x3FCF1000–0x3FCF1100` (called CAND-13 in early notes) and picked a production window.
2. *Does the window survive untouched until our application reads it?* In a handoff test the hook printed a hash of the production window and the application printed a hash of the same window. They matched 5 out of 5 times, so nothing in between writes there.

The production window is **640 bytes at address `0x3FCF4000`** (5,110 bits are used). The application tells the memory allocator to never hand out `0x3FCF4000–0x3FCF4400` to anyone (a "reserved hole" in the heap), so nothing can overwrite it.

In the production build the hook still exists but **never prints or reads raw production bits** (diagnostic dumps are compiled out). For characterization we only ever dumped a *different*, sacrificial window, so the production bits were never exposed on a serial cable.

### 5.4 Turning a noisy fingerprint into an exact key: the fuzzy extractor

A cryptographic key must be **exactly** the same every time. Even one wrong bit gives a completely different key. But the PUF is noisy: on our board, about **5% of bits flip** between cold power-ups, and about **9%** after waking from deep sleep. The tool that turns "almost the same" into "exactly the same" is a **fuzzy extractor**. Ours has two halves.

**Enrollment (once, at the factory or during setup):**

1. Read the PUF bits, call them **R**.
2. Pick a random secret and encode it with an **error-correcting code** (ECC) into a codeword **C**.
3. Store **helper data W = R XOR C** in flash. (XOR is "flip the bits of one where the other has a 1".) W alone reveals almost nothing, because R is random.
4. Derive the key from R with **HKDF-SHA256** and store a short **KCV** (Key Check Value) so we can later confirm we got the right key.

**Reconstruction (every boot):**

1. Read the noisy PUF bits **R'** (5% of them differ from R).
2. Compute **W XOR R'**. That gives C with 5% of its bits wrong.
3. The error-correcting code fixes the wrong bits and gives back the exact C, which gives back the exact R.
4. Derive K_dev again; check the KCV; only then is the key accepted.

> **Analogy:** you are given a crossword with a few letters smudged. The rules of the crossword (each word must be a real word that fits the clues) let you restore the smudged letters exactly. The helper data is the crossword grid; the PUF provides the letters.

**What is an error-correcting code?** Extra structured information that lets you detect and fix mistakes. CDs, QR codes, and phone calls use them. *Analogy: spelling your name on the phone as "N as in November, I as in India..." so that even if a sound is garbled, the listener gets it right.*

We use two layers:

- **Repetition code (rep-5):** each bit of the codeword is spread over 5 PUF bits, and we take a majority vote. Cheap and handles most noise. *Analogy: asking five people and going with what most of them say.*
- **BCH code** (named after its inventors Bose, Chaudhuri and Hocquenghem), two blocks of **BCH(511, 304, t=24)**: each block of 511 bits can correct up to **24** wrong bits. This cleans up whatever the majority vote got wrong.

When the logs say **`BCH 3/24`**, it means: "in the worst block, the BCH decoder had to fix 3 errors, out of a maximum of 24 it can fix." Smaller is better; anything up to 24 still gives the exact key. The design was sized for a raw error rate up to 12%, more than double the 5% we see on cold boots.

**What is HKDF?** "HMAC-based Key Derivation Function" with SHA-256. It turns some secret material into one or more strong, independent keys, each labeled for one purpose (for example `"secure-iot/pqc/mlkem512/static/v1"`). *Analogy: a master key cutting machine. Feed it one master blank and a label, and it cuts a different, unrelated key for each label. Knowing one cut key tells you nothing about the others or the blank.*

**What is a KCV?** A Key Check Value: a short tag computed from the correct key and stored with the helper data. After reconstruction we compute it again and compare. If it differs, the key is wrong, and the device refuses to use it. This means **the device can fail to get a key, but it can never silently use a wrong key.** *Analogy: the last four digits of a card number printed on a receipt, so you can check you are holding the right card without writing down the whole number.*

### 5.5 The signed, MAC-bound helper record (version 2)

The helper data lives in **NVS** ("Non-Volatile Storage"), a small key-value area of flash that keeps settings between reboots. *Analogy: the device's little filing cabinet with labeled folders, such as `puf/helper` and `ota/max_ver`.*

The helper record is 775 bytes: a 711-byte body (helper data, salt, KCV, parameters) plus a 64-byte signature. The signature is made by the **provisioning key** over this message:

```
"secure-iot/puf-record/v2" || chip MAC address (6 bytes) || hardware id || body
```

A **MAC address** here is the unique network hardware address burned into each ESP32-S3 at the factory (in its eFuses, see §10). Because the MAC is inside the signed message, **a helper record signed for chip A is invalid on chip B.** If someone copies chip A's NVS onto chip B, chip B checks the signature against *its own* MAC, the check fails, and the PUF state becomes **`BAD_RECORD`**. No key, no session.

The firmware is set to `require_signed = true`: unsigned or tampered records are refused (proven in Gate A1).

> **Analogy:** a membership card that has your photo printed on it and is stamped by the club. Copying the card does not help someone with a different face.

### 5.6 How different kinds of restarts behave

The fingerprint only appears when the SRAM has really lost power. The ESP32-S3 has several ways to restart, and they are not equal:

| Kind of start | What it means in plain English | What happens to the SRAM window | What the PUF code does | Measured on our board |
| --- | --- | --- | --- | --- |
| **Cold boot** (power-on, or pressing the RESET button) | Like turning the device off and on again | Fresh random power-up pattern | Reconstructs K_dev; state `READY` | 21/21 READY, worst **BCH 3/24**, raw errors 245–293 of 5,110 bits (4.8–5.7%) |
| **Deep-sleep wake** | The chip turns almost everything off to save battery, then a timer wakes it. *Analogy: a hibernating bear, not a napping cat.* | Powered down during sleep, so a fresh (but noisier) pattern on wake | Reconstructs K_dev (allowed by `accept_deep_sleep_wake = true`); state `READY` | 21/21 READY, worst **BCH 8/24**, raw errors 443–497 of 5,110 (8.7–9.7%) |
| **Warm reset** (`esp_restart()` in software, crash, watchdog) | The program restarts itself without cutting power. *Analogy: closing your eyes and opening them again; the whiteboard still has yesterday's writing.* | **Not** powered down; contains leftover data, not the fingerprint | Refuses to try. State `WARM_RESET (no PUF this boot)`; the network client reports `NO_KEY` | Observed in Gate I1 right after the classical update to v12 |

Why refuse on a warm reset instead of trying anyway? Because leftover data is not the fingerprint. The KCV would catch the wrong key, but it is cleaner and safer not to feed garbage into the extractor at all. In the release firmware a `NO_KEY` boot simply skips the secure update check for that boot; the next cold boot or deep-sleep wake is normal again.

This is also why **the OTA install ends with a 1-second deep sleep instead of `esp_restart()`**: it gives the new firmware a fresh fingerprint on its very first boot, so it can immediately open a secure session and confirm itself (see §7).

### 5.7 Boot and key reconstruction flow

```
 Power on / RESET / deep-sleep wake
        │
        ▼
 ROM bootloader ──▶ 2nd-stage bootloader
                     └─ bootloader_before_init() hook
                        (production: does not read or print the window)
        │
        ▼
 Application starts. PUF window 0x3FCF4000 (640 B) is reserved,
 nobody has written to it yet.
        │
        ▼
 What kind of reset was this?
   ├─ software reset / crash / watchdog ──▶ state WARM_RESET ──▶ NO_KEY
   │                                         (device keeps running;
   │                                          no PQC session this boot)
   └─ power-on / RESET pin / deep-sleep wake
        │
        ▼
 Load helper record "puf/helper" from NVS
   ├─ missing ─────────────────────────────▶ NO_RECORD (needs provisioning)
   └─ present
        │
        ▼
 Check ECDSA signature over "puf-record/v2" ‖ THIS chip's MAC ‖ hwid ‖ body
   ├─ bad / unsigned / copied from another chip ─▶ BAD_RECORD
   └─ good
        │
        ▼
 Read 5,110 noisy PUF bits R'  ─▶  W XOR R'  ─▶  rep-5 majority vote
        │
        ▼
 2 × BCH(511, t=24) error correction   (logs "BCH a,b" = errors fixed)
   ├─ more than 24 errors in a block ───────────▶ FAILED
   └─ corrected
        │
        ▼
 K_dev = HKDF-SHA256(R, ...)   ─▶  compare KCV
   ├─ mismatch ─────────────────────────────────▶ FAILED (never a wrong key)
   └─ match ─────────────────────────────────────▶ READY
        │
        ▼
 Derive per-purpose keys with HKDF, then ERASE K_dev:
   K_attest  = HKDF(K_dev, "secure-iot/puf/attest/v1")
   seed64    = HKDF(K_dev, "secure-iot/pqc/mlkem512/static/v1", 64 bytes)
   (ek_static, dk_static) = ML-KEM-512 key pair from seed64
   device_id = SHA-256("secure-iot/devid/v1" ‖ ek_static)[0:16]
```

The device's public identity (`device_id`) is a hash of its post-quantum public key, which comes from the PUF. Same chip, same fingerprint, same `device_id`, every boot. Our board's key fingerprint was `e2db2c5068053172` on every single READY boot across all gates.

### 5.8 How we chose the PUF parameters (the measurement phases)

Before trusting the PUF, we measured it:

- **Phase 0:** read-only inspection of the board and its flash. Saved a recovery copy of the original bootloader.
- **Phase 1:** proved our custom bootloader hook runs exactly once per boot.
- **Phase 2:** dumped a 256-byte candidate window over many RESET presses. Found that even a short RESET tap gives a fresh power-up pattern on this board. Per-boot error rate about 2.5–3%, ones and zeros balanced (49.7% ones).
- **Phase 3a:** a bigger 4 KB window, 80 unique captures (58 at room temperature plus 22 "warm" ones). Average bit error rate **3.61%** (worst 3.82%), warm 4.06%; **50.1% ones** (ideal is 50%); about 21% of cells flipped at least once; no visible structure. Estimated **min-entropy** about 0.997 bits per bit from bias. (*Min-entropy* measures how unpredictable each bit is in the worst case; 1.0 is a perfect coin flip. The design conservatively assumes 0.95.)
- **Phase 4:** simulated the fuzzy extractor on the real captures: 79/79 successful reconstructions from a single enrollment, worst BCH 3/24 errors. Proved the handoff from bootloader to app (5/5 matching hashes).
- **Phase 4a:** ported the extractor to C for the device, tested bit-for-bit against the Python reference.

---

## 6. Part 2: Talking safely, even against future quantum computers

### 6.1 The three post-quantum building blocks

**ML-KEM-512** ("Module-Lattice Key Encapsulation Mechanism", U.S. standard FIPS 203). A way for two parties to agree on a shared secret over a public network. One side publishes a *public key*; the other side uses it to lock a random secret in a small box called a *ciphertext*; only the holder of the matching private key can open it. Its security rests on "lattice" math problems that no known quantum algorithm solves efficiently.
> *Analogy:* you hand out open padlocks (public keys). Anyone can put a note in a box and snap your padlock shut, but only you have the key to open it.

**ML-DSA-44** ("Module-Lattice Digital Signature Algorithm", FIPS 204). A post-quantum digital signature. Signatures are bigger than classic ones (2,420 bytes versus 64) but quantum-resistant.
> *Analogy:* a wax seal whose stamp cannot be forged even with tomorrow's tools.

**AES-256-GCM** ("Advanced Encryption Standard", 256-bit key, Galois/Counter Mode). The workhorse cipher for the actual data. It both **encrypts** (nobody can read) and **authenticates** (any change is detected via a 16-byte "tag"). With a 256-bit key it stays strong against quantum computers too (the best known quantum attack only halves the effective key length). The ESP32-S3 has AES hardware, so it is fast.
> *Analogy:* a locked, tamper-evident envelope: you cannot read the letter, and if anyone steams it open, the seal shows it.

Classic algorithms you will also see:

**ECDSA P-256** ("Elliptic Curve Digital Signature Algorithm" on the P-256 curve). The classic signature used across the internet today. Small and fast, but breakable by a future large quantum computer. We keep it *alongside* ML-DSA (see §6.4).

### 6.2 Mutual authentication: both sides prove who they are

"Authentication" means proving identity. "Mutual" means *both* directions:

- **The server proves it is the real server** by signing its reply with its ML-DSA-44 server key. The device has the matching public key compiled in. The signature also covers the device's fresh random number, so an attacker cannot replay an old server reply.
- **The device proves it is the real chip** by being able to open the ML-KEM box that the server locked with the device's *registered* public key. Opening it requires the private key, which requires K_dev, which requires *this chip's* SRAM fingerprint. A clone cannot open it, so it computes the wrong session keys and its "Finished" message fails.

On top of that, each handshake uses a second, **ephemeral** (single-use, thrown away afterwards) ML-KEM key. This gives **forward secrecy**: even if someone someday extracts a device's long-term key, they still cannot decrypt sessions recorded in the past.

### 6.3 The handshake, step by step

```
  ESP32-S3 device                                      PQC OTA server
  ───────────────                                      ──────────────
  K_dev from PUF → (ek_static, dk_static), device_id
  make fresh ephemeral ML-KEM key (ek_eph, dk_eph)
  random nonce_c

  ── POST /pqc/v1/hs/init ── ClientHello (860 B) ──────────────▶
     [device_id | fw_version | nonce_c | ek_eph]
                                                        look up device_id → ek_static
                                                        ct_static = Encaps(ek_static) → ss_s
                                                        ct_eph    = Encaps(ek_eph)    → ss_e
                                                        sign (ClientHello ‖ reply)
                                                          with server ML-DSA-44 key
  ◀──────────────────────── ServerHello (4,012 B) ──────────────
     [session_id | nonce_s | ct_static | ct_eph | ML-DSA signature]

  1. verify server signature (compiled public key)   ✗ → abort
  2. ss_s = Decaps(dk_static, ct_static)  ← needs THIS chip's PUF
     ss_e = Decaps(dk_eph,    ct_eph)
  3. both sides: TH = SHA-256(ClientHello ‖ ServerHello)
                 keys = HKDF(ss_s ‖ ss_e, salt = TH)
                 → AES keys each way + "Finished" MAC keys

  ── POST /pqc/v1/hs/finish ── ClientFinished (56 B) ──────────▶
     [HMAC(k_cf, "client finished" ‖ TH)]
                                                        check in constant time
                                                        ✗ → Alert 3 "bad finished",
                                                            log "BAD ClientFinished"
  ◀──────────────────────── ServerFinished (56 B) ─────────────
  verify → session OPEN

  ══════ every later message is an AES-256-GCM record ══════
  ── POST /pqc/v1/s/<id> ── {"op":"check"} ────────────────────▶
  ◀── {"update":true,"ver":14,...} + MANIFEST v2 ───────────────
  ── {"op":"get","off":0} ... ─────────────────────────────────▶
  ◀── FW_CHUNK, FW_CHUNK, ... FW_END ───────────────────────────
  ── {"op":"report","ver":14,"state":"confirmed"} ─────────────▶
```

Every record carries a **sequence number** that must go up by exactly one. A replayed, dropped or reordered record is a fatal error. *Analogy: numbered pages in a contract; a missing or repeated page is noticed immediately.*

**What is "Alert 3"?** The protocol has short error messages called *alerts*. Code 3 means **"bad finished"**: the device's proof at the `hs/finish` step was wrong. In practice that means the device does not hold the private key that belongs to its claimed `device_id`. That is exactly what a clone looks like. (Other codes: 1 unknown device, 2 bad signature, 4 rate limited, 5 bad record, 6 session expired.) Alerts are not signed, so the device treats them only as "stop and try later", never as an instruction to change anything.

Measured on the board: the device needs about **49–56 ms** to process the ServerHello (signature check plus two decapsulations); a full session from first message to "open" took **0.3 to 1.5 seconds**, mostly Wi-Fi and network time.

### 6.4 Hybrid dual-signed manifests

A **manifest** is a small "label" that travels with each firmware update and says what it is. *Analogy: the shipping label and customs form on a parcel.* Our **manifest v2** has a 128-byte body:

| Field | Plain meaning |
| --- | --- |
| magic `SIMF`, format 2 | "this really is one of our manifests" |
| target_id `ESP32-S3-WROOM-1` | which hardware it is for |
| monotonic_version | the version number; must always go up |
| fw_size, fw_sha256 | exact size and SHA-256 fingerprint of the firmware file |
| build_id | human-readable build label (logged only) |
| vendor_key_id | which vendor key signed it |
| flags, security_version, reserved | for future use (e.g. eFuse anti-rollback) |

The body is signed **twice**, with different algorithms:

1. **ML-DSA-44** (post-quantum), and
2. **ECDSA P-256** (classic).

The device requires **both** to be valid. This is called a **hybrid** signature. Why both? ML-DSA is new; if a flaw is ever found in it (or in our use of it), ECDSA still protects us today. If quantum computers break ECDSA, ML-DSA still protects us. An attacker would need to break *both* at once.

> *Analogy:* a bank vault that needs two keys from two different lock makers. A master thief who can pick one brand still cannot get in.

The full manifest is 2,612 bytes. Verifying it on the board (both signatures plus all field checks) took **460 ms** for the v14 release.

**Anti-downgrade:** the device refuses any manifest whose version is not **strictly greater** than both the version it is running and the highest version it has ever confirmed (`ota/max_ver` in NVS). An attacker who replays an old, genuinely signed manifest for a buggy older version gets refused at the `version` check.

> *Analogy:* a passport office that will only issue a passport with a later expiry date than the one you already hold, even if someone shows up with a real, older passport.

---

## 7. Part 3: Updating the firmware safely (OTA)

### 7.1 The partition table and A/B slots

Flash is divided into named regions by a **partition table**. *Analogy: the floor plan of a warehouse, saying which shelves hold what.* Ours:

| Partition | Size | What it holds |
| --- | --- | --- |
| `nvs` | 24 KB | Settings: PUF helper record, `ota/max_ver`, Wi-Fi data |
| `otadata` | 8 KB | A note saying which app slot to boot next, and its state |
| `phy_init` | 4 KB | Radio calibration data |
| `ota_0` | 1.5 MB | App slot A |
| `ota_1` | 1.5 MB | App slot B |

Having two app slots is called **A/B updating**. The device always runs from one slot and writes an update into the *other*, inactive slot. If anything goes wrong during download, the running firmware is untouched.

> *Analogy:* repainting a house by building a second, freshly painted house next door. You only move in once it is finished, and you keep the keys to the old one.

The v14 release image is 977,664 bytes, about 62% of a slot.

### 7.2 PENDING_VERIFY and rollback

When the device switches to a freshly installed slot, the bootloader marks it **`PENDING_VERIFY`**: "on probation". The new firmware has to run its self-tests and then explicitly say "I am fine" (`esp_ota_mark_app_valid_cancel_rollback()`). Only then is it marked valid.

If the new firmware crashes or restarts before confirming, the bootloader sees an unconfirmed image, marks it invalid, and boots the **previous slot** instead. This is **rollback**.

> *Analogy:* a new employee on a trial day. If they do not sign the contract by the end of the day, the old employee is called back in automatically.

Only after confirming does the device raise **`ota/max_ver`** in NVS to the new version and report "confirmed" to the server. That ordering matters: a version that never proved itself cannot raise the downgrade floor.

### 7.3 The full update lifecycle

```
 1. Boot (cold or deep-sleep wake) ─▶ PUF READY ─▶ PQC handshake ─▶ session open
 2. Device: {"op":"check"}   Server: {"update":true,"ver":N} + manifest v2
 3. Verify manifest BEFORE touching flash, in this order:
      length → magic/format/flags → target_id → vendor key_id
      → ML-DSA-44 signature → ECDSA P-256 signature
      → version > max(running version, ota/max_ver) → size fits a slot
    any failure ─▶ "manifest REFUSED at <step>", nothing written, keep running
 4. esp_ota_begin() on the INACTIVE slot (ota_0 or ota_1)
 5. Stream FW_CHUNKs (each inside an encrypted, authenticated record),
    write to flash, feed every byte into a running SHA-256
 6. Compare final SHA-256 with manifest.fw_sha256 (constant time)
    mismatch ─▶ "refused at digest", boot slot NOT changed, keep running
 7. esp_ota_set_boot_partition(new slot)  → slot is PENDING_VERIFY
 8. Deep sleep 1 s (NOT esp_restart: gives the new image a fresh PUF sample)
 9. New image boots: self-tests (ECDSA known-good / known-bad) pass
      ├─ confirm  → slot VALID, ota/max_ver = N, report "confirmed" to server
      └─ no confirm (crash / reset first)
            → bootloader marks it invalid → boots the OLD slot (rollback)
```

### 7.4 A/B swap and rollback flow

```
             otadata says: boot ota_0 (VALID)
   ┌──────────────┐                       ┌──────────────┐
   │ ota_0  v13   │  ◀── running          │ ota_1 (old)  │
   └──────────────┘                       └──────────────┘
          │  manifest OK, write v14 into ota_1, digest OK
          ▼
             otadata says: boot ota_1 (PENDING_VERIFY)
   ┌──────────────┐                       ┌──────────────┐
   │ ota_0  v13   │                       │ ota_1  v14   │ ◀── deep sleep 1 s, boot
   └──────────────┘                       └──────────────┘
                                                 │
                     ┌───────────────────────────┴──────────────────────────┐
                     ▼                                                      ▼
         v14 self-tests pass,                                 v14 crashes or resets
         marks itself VALID                                   before confirming
                     │                                                      │
                     ▼                                                      ▼
   otadata: boot ota_1 (VALID)                         bootloader: ota_1 INVALID
   ota/max_ver = 14                                    → boot ota_0 (v13) again
   server told "v14 confirmed"                         ota/max_ver unchanged
```

We proved the right-hand path in Gate A4: a deliberately non-confirming v11 was installed, a RESET brought back v10, and `max_ver` stayed at 10.

---

## 8. Attacks we block, and exactly where

| Attack | What the attacker tries | Where it is stopped | Proven in |
| --- | --- | --- | --- |
| Tampered manifest | Flip a byte in the manifest body (e.g. change the hash) | ML-DSA verify fails (`REFUSED at mldsa`) before any flash write | A4 (body-byte-flip) |
| Forged PQ signature | Corrupt the ML-DSA signature | `REFUSED at mldsa` | A4 (mldsa-sig-bitflip) |
| Forged classic signature | Corrupt only the ECDSA part, hoping ML-DSA is enough | `REFUSED at ecdsa` (both are required) | A4 (ecdsa-sig-bitflip) |
| Wrong device type | Firmware for different hardware | `REFUSED at target` | A4 (wrong-target) |
| Wrong signer | Manifest signed by some other key | `REFUSED at key_id` | A4 (wrong-key-id) |
| Downgrade / replay | Re-send a real, signed but older (or same) version | `REFUSED at version` (must exceed `max_ver`) | A4 (version-equal-current) |
| Bit-flipped firmware | Correct manifest, corrupted firmware bytes in transit or on the server | SHA-256 mismatch → `refused at digest`, boot slot never switched | A4 (corrupt image) |
| Bad update that boots but misbehaves | Signed image that fails to start properly | No self-confirmation → automatic rollback | A4 (v11 rollback) |
| Fake server | Impersonate the server to give fake "no update" answers or old manifests | ServerHello ML-DSA signature over the device's fresh nonce | A3 (on-device vectors: modified/replayed ServerHello, wrong signer) |
| Record tampering / replay | Change, replay or reorder encrypted records | AES-GCM tag + strict sequence numbers | A3 (on-device vectors) |
| Clone with copied NVS | Copy the whole flash (incl. helper record) to another chip | Helper-record signature includes the chip MAC → `BAD_RECORD`, no key | A1 (tampered/unsigned record refused); design for second chip |
| Clone with a wrong key | A device that claims the real `device_id` but has a different K_dev | Cannot decapsulate `ct_static` → wrong Finished → **Alert 3 at `hs/finish`**, server logs `BAD ClientFinished` | I1 (clone simulation) |
| Channel downgrade | Block the PQC server, hoping the device falls back to the old classic update path | Release profile has classic fallback **off**: logs `PQC OTA failed (NET); no classical fallback` | I1 (release step) |

On the host side, the test suite also checks 14 device-side handshake negatives and 21 manifest vectors, each refused at the exact named step, and we deliberately broke the code (wrong nonce, skipped sequence check, `<` instead of `<=`) to confirm the tests catch it.

---

## 9. How we proved it: the complete test history

All hardware numbers are from one real **ESP32-S3-WROOM-1** (chip revision v0.2, 8 MB flash, PSRAM disabled) running at **160 MHz**, ESP-IDF v6.1. Work was split into two tracks that met at the end:

- **Track B (B0–B4):** host side, Python on a Mac.
- **Track A (A1–A4):** firmware on the board.
- **I1:** integration of both, end to end on hardware.

The rule was: no hardware step starts until its host-side test is green.

### 9.1 Track B: the host tools (all PASSED on the Mac)

| Gate | What it checks | Result |
| --- | --- | --- |
| **B0** Environment + KATs | liboqs (0.16) and a second, independent implementation (kyber-py / dilithium-py) produce identical keys, ciphertexts and signatures (**KAT** = "Known Answer Test", fixed inputs with known correct outputs) | Pass; reference vectors fixed by hash |
| **B1** Keys | Vendor, server and provisioning keys generated; public halves exported as C headers | Pass |
| **B2** Manifest v2 signer | Round-trip and 21 negative manifest vectors | Pass, byte-identical on Linux and Mac |
| **B3** Server | Registry, handshake, encrypted records, OTA over HTTP | Pass |
| **B4** Mock client + vectors | A software "device" runs every flow and tamper case | 25/25 self-test cases; full OTA to the mock |

### 9.2 Track A: the firmware

**Gate A1: PUF finalization (PASSED)**
- 22/22 cold RESETs: PUF `READY`, same key fingerprint every time, worst **BCH 3/24**.
- Signed v2 helper record accepted; unsigned and tampered records refused with `BAD_RECORD`; good record restored afterwards.
- Deep sleep discovery: 10/10 wakes (1 s and 5 s) gave a *fresh* sample and the right key; raw error about 9–9.7% versus about 5% cold; worst **BCH 8/24**. This is why OTA now restarts via deep sleep.
- Bootloader size 21,312 bytes, no diagnostic output.

**Gate A2: post-quantum libraries on the chip (PASSED)**

| Measure | Result at 160 MHz |
| --- | --- |
| Full self-test (all known-answer tests) | **228 ms** |
| ML-KEM-512 key generation (from seed) | 5.8 ms |
| ML-KEM-512 encapsulation | 6.5 ms |
| ML-KEM-512 decapsulation | 8.1 ms (8.1 ms for the "reject" case too, so timing leaks nothing) |
| ML-DSA-44 signature verify | 21.6 ms |
| Peak stack used | 16,364 bytes |
| Free heap before / after self-test | about 291.6 KB both, no leak |
| Firmware size added | about 51 KB (ML-KEM 13.3 KB, ML-DSA 12.1 KB, test vectors 21 KB) |

(*Stack* is the scratch memory a function uses while it runs; *heap* is the shared pool of memory programs borrow from and return. A *leak* is memory borrowed and never returned.) The libraries are **mlkem-native** and **mldsa-native** v2.1.0 from the PQ Code Package, vendored unmodified.

**Gate A3: the handshake client (PASSED)**
- The device reproduced the host's reference handshake **byte for byte** using the chip's own crypto engine (PSA). Stack peak 18,036 of a 24,576-byte task.
- Device registered with the server from its PUF-derived public key.
- **20-session soak** (20 handshakes in a row in one boot): 20/20 succeeded, stack peak 18,196 bytes. Free internal heap went from 176,616 to 173,948 bytes, a drift of about **2.7 KB** (see §10.4).

**Gate A4: the OTA flow (PASSED)**
- **7/7 negatives refused** at the expected step (six manifest attacks with no flash write at all, plus a corrupted image refused at the digest check).
- **Live v9 → v10 over PQC:** 1,141,632 bytes in about 21 s, verify, deep sleep, PUF READY on wake, self-confirm, `max_ver` 10.
- **v11 rollback:** a deliberately non-confirming v11 was installed; after a RESET the bootloader returned to v10, `max_ver` stayed 10.

### 9.3 Gate I1: everything together on hardware (PASSED)

| Step | What happened | Result |
| --- | --- | --- |
| **Migration** v11 (classic only) → v12 (PQC) via the *old* classic OTA | Classic update installed v12 and restarted with `esp_restart()`; first v12 boot showed `puf=WARM_RESET`, `NO_KEY`, clean fallback to the classic check. Next cold boot: PUF READY, PQC session, v12 confirmed | Pass. Lesson: after a classic update, the first PQC session needs a cold boot |
| **21 cold boots** on v12 | Each: PUF READY, full PQC handshake, "no update" | **21/21**, one fingerprint, worst **BCH 3/24**, device processing 49–53 ms, stack ≤ 18,196, free internal heap 228,276–229,152 B (spread 876 B) |
| **v12 → v13 over PQC**, then clone simulation | v13 pretends to be a clone (right `device_id`, wrong private key) | **Alert 3 at `hs/finish`** on the device, server logged `BAD ClientFinished` |
| **21 deep-sleep wakes** on v13 (30 s sleeps) | Each wake: fresh PUF sample + handshake | **21/21**, same fingerprint, worst **BCH 8/24**, heap 226,384–229,132 B |
| **v13 → v14 release over PQC** | Final locked-down image: test switches off, classic fallback off | Manifest checks 460 ms, 977,664 B downloaded and verified in 18.5 s, deep sleep, confirm, `max_ver` 14 on device and server |
| **Fallback-off check** | PQC server stopped, board RESET | `PQC OTA failed (NET); no classical fallback after this`, kept running v14 |

The board now runs the **v14 release** firmware.

### 9.4 Size and memory summary

| Item | Value |
| --- | --- |
| Bootloader (with PUF hook) | 21,312 bytes |
| App before PQC | 928,224 bytes |
| App v14 release | 977,664 bytes (+49,440, about 62% of a 1.5 MB slot) |
| PQC task stack | 24 KB static, peak used 18,196 bytes |
| Free internal heap after a session | about 228–229 KB |
| PUF production window | 640 bytes at `0x3FCF4000` (5,110 bits) |
| Helper record in NVS | 775 bytes |

---

## 10. Honest limitations and the I2 roadmap

Everything above works and was tested on hardware. It is **not yet a fully hardened product**. The remaining steps are grouped as **Gate I2**, which was deliberately deferred.

### 10.1 Why I2 is deferred: one board, and eFuses are forever

Most I2 steps involve **eFuses**: tiny one-time-programmable fuses inside the chip. Once "burned", a bit can never be changed back. *Analogy: writing in permanent ink, or a fuse in an old fuse box that, once blown, stays blown.* A mistake (wrong key, wrong setting) can permanently lock the chip or make it unable to boot new firmware. With only **one** ESP32-S3 board, one mistake ends all further testing, so I2 waits for spare hardware.

### 10.2 What I2 adds

- **Secure Boot V2:** the ROM checks a signature on the bootloader, and the bootloader checks the app, before running them. Without it, someone with physical access could flash a modified bootloader or app over the USB cable. *Analogy: a building that checks the badge of the receptionist, too, not just the visitors.*
- **Flash Encryption:** everything in flash is encrypted with a key held in eFuses, so reading the chip's flash with a programmer gives only noise. (The PUF key is already never in flash, but the firmware and helper data would no longer be readable either.)
- **JTAG off:** JTAG is a hardware debugging port that lets an engineer pause the chip and read its memory. Great during development, dangerous in the field. Burning the "JTAG disable" eFuse closes it. Together with Secure Boot, this is what makes the PUF truly clone-resistant against a skilled attacker with the device in hand.
- **eFuse anti-rollback:** today, the "never go backwards" rule lives in NVS (`ota/max_ver`). With eFuse anti-rollback, the minimum allowed `security_version` is burned into the chip, so even erasing the flash cannot reset it. The manifest already has a `security_version` field ready for this.
- **Second board for inter-device PUF distance:** we have shown that *one* chip produces the same fingerprint reliably. We have not yet measured *how different two chips are* (expected about 50% of bits differ). This also allows a real clone test: copy board A's NVS onto board B and watch it get `BAD_RECORD`.

### 10.3 The `nvs_flash_erase()` hazard (fixed in this release)

The original application code followed a common ESP-IDF example: if NVS reported `ESP_ERR_NVS_NO_FREE_PAGES` or `ESP_ERR_NVS_NEW_VERSION_FOUND`, it **erased the whole NVS partition** and started fresh. That is fine for Wi-Fi settings, but here NVS holds the **PUF helper record** and **`ota/max_ver`**. An automatic erase would silently destroy the device's identity (it could no longer reconstruct its key until re-provisioned over USB) *and* reset the downgrade floor.

In this release the automatic erase was removed: on those errors the firmware logs a clear message and refuses to wipe NVS, so a human decides what to do (for example, back up the record and re-provision over USB). For I2, the recommended next step is to move the helper record into its **own dedicated, read-only NVS partition**, so no settings problem can ever touch it.

### 10.4 The 2.7 KB heap drift question (optional 50-session soak)

In the Gate A3 soak (20 sessions in one boot without rebooting), free internal heap dropped by about 2.7 KB. The I1 tests reboot between sessions, so they could not answer whether this keeps growing (a slow leak) or levels off (normal caches being filled, for example by the Wi-Fi or HTTP stack). In normal operation the device reboots or deep-sleeps between update checks, so this is low-risk, but to close it: run a test image with 50 back-to-back sessions (about 18 minutes) and check that the heap numbers flatten out.

### 10.5 Other known limits

- **Provisioning needs a USB cable once.** The PUF bootloader and the signed helper record cannot be installed over the air; each device needs one serial session (flash bootloader, enroll the PUF, sign the record, register with the server). Wi-Fi provisioning via Bluetooth (BLE) or a temporary access point (SoftAP) is a future option for Wi-Fi credentials only, not for the PUF enrollment.
- **First PQC session after a classic update needs a cold boot** (warm restart = `NO_KEY`). Only relevant when migrating older classic-only devices.
- **Transport is plain HTTP** carrying encrypted, authenticated records. This is a deliberate design choice (everything that matters is protected inside the records), but metadata such as timing and sizes are visible on the network.
- **Temperature and aging** were not tested over a wide range; the error-correction margin (design for 12% raw errors versus 5–9.7% observed) is our buffer.
- **One board tested.** All PUF statistics describe this one chip.

---

## 11. Glossary

| Term | Plain English | Everyday analogy |
| --- | --- | --- |
| **A/B partitions** (`ota_0` / `ota_1`) | Two app slots; update the one you are not using | Building a new house next door before moving |
| **AES-256-GCM** | Fast encryption that also detects any change | Locked, tamper-evident envelope |
| **Alert 3** | Protocol error "bad finished": the device could not prove it holds the right key | Wrong answer to the security question |
| **BCH code** | Error-correcting code; ours fixes up to 24 wrong bits per 511-bit block | Spelling with "N as in November" |
| **`BCH a/24`** | In the worst block, `a` errors were fixed (max 24) | How many smudged crossword letters were restored |
| **`BAD_RECORD`** | Helper record missing a valid signature for *this* chip | A membership card with someone else's photo |
| **Bootloader** | First program that runs; picks and starts the firmware | Morning receptionist |
| **Cold boot** | Start after real power loss or RESET; SRAM gives a fresh fingerprint | Turning it off and on again |
| **Deep sleep** | Almost everything powered off to save energy; timer wakes it; fresh (noisier) fingerprint | Hibernating bear |
| **device_id** | 16-byte public name derived from the PUF-based public key | A license plate that is cast from the car's own engine |
| **ECDSA P-256** | Classic digital signature (not quantum-safe) | Today's wax seal |
| **eFuses** | One-time-programmable bits inside the chip | Permanent ink / a blown fuse |
| **Firmware** | The software on the chip | The gadget's operating system |
| **Flash** | Storage that survives power-off | Notebook |
| **Forward secrecy** | Old recorded sessions stay safe even if a key leaks later | Burning each letter's envelope key after use |
| **Fuzzy extractor** | Turns a noisy fingerprint into an exact key using public helper data | Restoring a smudged crossword |
| **Hash / SHA-256** | 32-byte fingerprint of data | Fingerprint of a document |
| **Helper data / helper record** | Public data that lets the device correct its noisy PUF reading | The crossword grid without the letters |
| **HKDF** | Turns one secret into many independent purpose-labeled keys | Key-cutting machine with labels |
| **Hybrid signature** | Two signatures from different families; both must pass | Vault needing keys from two lock makers |
| **JTAG** | Hardware debug port | A service hatch into the engine room |
| **K_dev** | The device master key, rebuilt from the PUF each boot, never stored | A password you "remember" from a scar |
| **KAT** | Known Answer Test: fixed inputs with known correct outputs | A practice exam with the answer key |
| **KCV** | Short check value proving the rebuilt key is the right one | Last four digits on a receipt |
| **Manifest** | Signed label describing an update (version, size, hash) | Shipping label and customs form |
| **`max_ver`** (`ota/max_ver`) | Highest version this device ever confirmed; updates must exceed it | Passport office only issuing later expiry dates |
| **ML-DSA-44** | Post-quantum digital signature (FIPS 204) | A seal nobody can forge, even tomorrow |
| **ML-KEM-512** | Post-quantum way to agree on a shared secret (FIPS 203) | Handing out open padlocks |
| **NO_KEY** | No PUF key this boot (e.g. warm reset), so no secure session | Couldn't find your ID this morning; try after a proper wake-up |
| **NVS** | Small key-value settings store in flash | Filing cabinet with labeled folders |
| **OTA** | Over-the-air software update | Phone updating overnight |
| **Partition table** | Map of what lives where in flash | Warehouse floor plan |
| **`PENDING_VERIFY`** | New firmware on probation until it confirms itself | Trial day for a new employee |
| **PQC** | Post-quantum cryptography: math believed safe against quantum computers | New locks designed for tomorrow's tools |
| **PUF / SRAM-PUF** | Physical fingerprint from random power-up state of memory cells | Rice that always falls the same way on *your* table |
| **Rollback** | Bootloader returns to the previous firmware if the new one never confirms | Calling the old employee back |
| **Secure Boot (V2)** | Chip checks signatures on bootloader and firmware before running them | Checking the receptionist's badge too |
| **SRAM** | Fast memory wiped at power-off | Whiteboard |
| **Warm reset / `WARM_RESET`** | Restart without power loss (`esp_restart()`, crash); SRAM holds leftovers, so the PUF is skipped | Blinking; yesterday's writing is still on the whiteboard |

---

## Further reading

When you want the engineering detail behind a section of this guide:

| Topic | Document |
| --- | --- |
| Full PQC + PUF design, wire formats, key hierarchy | [architecture/PQC_PUF_UPGRADE_PLAN.md](architecture/PQC_PUF_UPGRADE_PLAN.md) |
| Fuzzy extractor parameters | [architecture/PHASE4_FUZZY_EXTRACTOR_DESIGN.md](architecture/PHASE4_FUZZY_EXTRACTOR_DESIGN.md) |
| Why an SRAM PUF on the ESP32-S3 is feasible, and how it can be attacked | [architecture/ESP32S3_SRAM_PUF_FEASIBILITY_REPORT.md](architecture/ESP32S3_SRAM_PUF_FEASIBILITY_REPORT.md), [architecture/ESP32S3_SRAM_PUF_ADVERSARIAL_REVIEW.md](architecture/ESP32S3_SRAM_PUF_ADVERSARIAL_REVIEW.md) |
| Original plan review and Phase 0 board facts | [architecture/PLAN_REVIEW_AND_PHASE0.md](architecture/PLAN_REVIEW_AND_PHASE0.md) |
| Step-by-step hardware runbooks for every gate | [runbooks/](runbooks/) (PUF phases, A1, A2, A3/A4, I1) |
| Host-side gate notes (B0–B4) | [server/pqc/README_B0_B1.md](../server/pqc/README_B0_B1.md), [server/pqc/README_B2_B4.md](../server/pqc/README_B2_B4.md) |
| Raw I1 reports (one row per boot) | [I1_REPORT_cold.md](../server/pqc/logs/I1_REPORT_cold.md), [I1_REPORT_ds.md](../server/pqc/logs/I1_REPORT_ds.md) |

Wi-Fi name, password and server address are set with `idf.py menuconfig` (the `CONFIG_SECURE_IOT_*` options), not by editing source code; the [README](../README.md) walks through it.

---

*This document describes the project as of the v14 release (Gates A1–A4, B0–B4 and I1 passed on hardware; I2 deferred). For build, flash, and server commands, see the [README](../README.md).*
