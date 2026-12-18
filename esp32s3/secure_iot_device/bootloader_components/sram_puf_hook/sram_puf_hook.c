/*
 * SPDX-FileCopyrightText: 2026
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * ESP32-S3 SRAM PUF bootloader hook (A1 production build: no dumps, no hashes)
 * Target: ESP32-S3-WROOM-1, ESP-IDF v6.1
 *
 *  - PUF_DIAG_ENABLE_READ : Phase 2/3 characterization dump of 0x3FCF1000-0x3FCF2000 (printed!)
 *  - PUF_HANDOFF_HASH     : Phase 4 handoff test. Prints ONLY SHA-256 of the production window
 *                           0x3FCF4000-0x3FCF4280 (640 B). Raw production bits are never printed.
 *                           The app prints the same hash; equal hashes in the same boot prove that
 *                           nothing between bootloader_before_init() and app_main() wrote the window.
 */

#include <stdint.h>
#include <stdbool.h>
#include "esp_rom_sys.h"
#include "esp_rom_serial_output.h"

#define PUF_DIAG_ENABLE_READ    0   /* characterization done: never dump in A1+ builds */
#define PUF_HANDOFF_HASH        0   /* A1: handoff validated (Phase 4); off in production builds */

#define PUF_WINDOW_START_ADDR   0x3FCF1000U
#define PUF_WINDOW_END_ADDR     0x3FCF2000U
#define PUF_WINDOW_NUM_WORDS    ((PUF_WINDOW_END_ADDR - PUF_WINDOW_START_ADDR) / sizeof(uint32_t))

#define PUF_PROD_START_ADDR     0x3FCF4000U   /* never dump raw bits from here */
#define PUF_PROD_LEN_BYTES      640U          /* rep-5 x 2 x BCH(511): 5110 bits -> 640 B */

void bootloader_hooks_include(void);
void bootloader_before_init(void);

void bootloader_hooks_include(void)
{
}

#if PUF_DIAG_ENABLE_READ
static void puf_diag_read_window(void)
{
    const volatile uint32_t *src = (const volatile uint32_t *)PUF_WINDOW_START_ADDR;
    uint32_t sum = 0;
    uint32_t xor_acc = 0;

    esp_rom_printf("\r\n--- BEGIN PUF DIAGNOSTIC DUMP: 0x%08X - 0x%08X (%u WORDS) ---\r\n",
                   (unsigned int)PUF_WINDOW_START_ADDR,
                   (unsigned int)PUF_WINDOW_END_ADDR,
                   (unsigned int)PUF_WINDOW_NUM_WORDS);

    for (uint32_t i = 0; i < PUF_WINDOW_NUM_WORDS; i += 4) {
        uint32_t w0 = src[i + 0];
        uint32_t w1 = src[i + 1];
        uint32_t w2 = src[i + 2];
        uint32_t w3 = src[i + 3];

        sum += (w0 + w1 + w2 + w3);
        xor_acc ^= (w0 ^ w1 ^ w2 ^ w3);

        esp_rom_printf("[%08X] %08X %08X %08X %08X\r\n",
                       (unsigned int)(PUF_WINDOW_START_ADDR + (i * sizeof(uint32_t))),
                       (unsigned int)w0, (unsigned int)w1, (unsigned int)w2, (unsigned int)w3);
    }

    esp_rom_printf("--- END PUF DIAGNOSTIC DUMP (SUM=%08X XOR=%08X) ---\r\n\r\n",
                   (unsigned int)sum, (unsigned int)xor_acc);
    esp_rom_output_tx_wait_idle(0);
}
#endif /* PUF_DIAG_ENABLE_READ */

#if PUF_HANDOFF_HASH
/*
 * Minimal software SHA-256 (FIPS 180-4) over a word-aligned SRAM region.
 * No .bss/.data writes (everything on the stack), no peripherals, no flash access.
 * Stack: 8-word state + 16-word rolling schedule + locals, ~150 B.
 * The input length must be a multiple of 64 bytes (640 is); padding block built in place.
 */
static const uint32_t s_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32U - (n))))

/* Big-endian load of the i-th 32-bit word of the message, from little-endian SRAM words. */
static inline uint32_t puf_be32(const volatile uint32_t *p, uint32_t i)
{
    uint32_t v = p[i];
    return (v >> 24) | ((v >> 8) & 0x0000FF00U) | ((v << 8) & 0x00FF0000U) | (v << 24);
}

static void puf_sha256_block(uint32_t st[8], const volatile uint32_t *blk, bool is_pad, uint32_t bitlen)
{
    uint32_t w[16];
    uint32_t a = st[0], b = st[1], c = st[2], d = st[3], e = st[4], f = st[5], g = st[6], h = st[7];

    for (uint32_t i = 0; i < 64; i++) {
        uint32_t wi;
        if (i < 16) {
            if (is_pad) {
                wi = (i == 0) ? 0x80000000U : (i == 15) ? bitlen : 0U;
            } else {
                wi = puf_be32(blk, i);
            }
            w[i] = wi;
        } else {
            uint32_t w15 = w[(i + 1) & 15], w2 = w[(i + 14) & 15];
            uint32_t s0 = ROR32(w15, 7) ^ ROR32(w15, 18) ^ (w15 >> 3);
            uint32_t s1 = ROR32(w2, 17) ^ ROR32(w2, 19) ^ (w2 >> 10);
            wi = w[i & 15] + s0 + w[(i + 9) & 15] + s1;
            w[i & 15] = wi;
        }
        uint32_t S1 = ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25);
        uint32_t ch = (e & f) ^ (~e & g);
        uint32_t t1 = h + S1 + ch + s_k[i] + wi;
        uint32_t S0 = ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22);
        uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + mj;
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0] += a; st[1] += b; st[2] += c; st[3] += d; st[4] += e; st[5] += f; st[6] += g; st[7] += h;
}

/* Exposed (non-static) only so the host test can call it. */
void puf_sha256_region(uint32_t out[8], const volatile uint32_t *src, uint32_t len_bytes);
void puf_sha256_region(uint32_t out[8], const volatile uint32_t *src, uint32_t len_bytes)
{
    out[0] = 0x6a09e667; out[1] = 0xbb67ae85; out[2] = 0x3c6ef372; out[3] = 0xa54ff53a;
    out[4] = 0x510e527f; out[5] = 0x9b05688c; out[6] = 0x1f83d9ab; out[7] = 0x5be0cd19;
    for (uint32_t off = 0; off < len_bytes; off += 64) {
        puf_sha256_block(out, src + off / 4, false, 0);
    }
    puf_sha256_block(out, 0, true, len_bytes * 8U);
}

#ifndef PUF_HOST_TEST
static void puf_handoff_hash(void)
{
    uint32_t d[8];
    puf_sha256_region(d, (const volatile uint32_t *)PUF_PROD_START_ADDR, PUF_PROD_LEN_BYTES);
    esp_rom_printf("[PUF_HANDOFF] bl  sha256(0x%08X,+%u)=%08x%08x%08x%08x%08x%08x%08x%08x\r\n",
                   (unsigned int)PUF_PROD_START_ADDR, (unsigned int)PUF_PROD_LEN_BYTES,
                   (unsigned int)d[0], (unsigned int)d[1], (unsigned int)d[2], (unsigned int)d[3],
                   (unsigned int)d[4], (unsigned int)d[5], (unsigned int)d[6], (unsigned int)d[7]);
    esp_rom_output_tx_wait_idle(0);
}
#endif
#endif /* PUF_HANDOFF_HASH */

#ifndef PUF_HOST_TEST
void bootloader_before_init(void)
{
    esp_rom_printf("\r\n[PUF_HOOK] Diagnostic hook bootloader_before_init executed (Target: 0x3FCF1000)\r\n");
    esp_rom_output_tx_wait_idle(0);

#if PUF_HANDOFF_HASH
    puf_handoff_hash();
#endif
#if PUF_DIAG_ENABLE_READ
    puf_diag_read_window();
#endif
}
#endif
