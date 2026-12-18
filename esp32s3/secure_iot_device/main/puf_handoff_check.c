/*
 * puf_handoff_check.c - Phase 4 handoff test, application side (add to main/).
 *
 * 1. Reserves the production PUF window 0x3FCF4000-0x3FCF4400 from the heap allocator, so
 *    heap_caps_init() never places TLSF metadata or allocations there.
 * 2. puf_handoff_check() hashes the first 640 B with PSA SHA-256 and prints ONLY the digest.
 *    Compare with the bootloader's "[PUF_HANDOFF] bl  sha256..." line of the same boot.
 *
 * Note: heap_memory_layout.h says SOC_RESERVE_MEMORY_REGION is meant for components/OS code;
 * we use it deliberately because the PUF window is a fixed physical address range.
 */
#include <stdint.h>
#include <stdio.h>
#include "heap_memory_layout.h"
#include "psa/crypto.h"

#define PUF_PROD_START_ADDR  0x3FCF4000U
#define PUF_PROD_RESERVE_END 0x3FCF4400U
#define PUF_PROD_LEN_BYTES   640U

SOC_RESERVE_MEMORY_REGION(PUF_PROD_START_ADDR, PUF_PROD_RESERVE_END, puf_prod_window);

void puf_handoff_check(void)
{
    uint8_t d[32];
    size_t dlen = 0;
    psa_status_t st = psa_crypto_init();   /* idempotent; app_main calls it again later */

    if (st == PSA_SUCCESS) {
        st = psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)PUF_PROD_START_ADDR,
                              PUF_PROD_LEN_BYTES, d, sizeof(d), &dlen);
    }
    if (st != PSA_SUCCESS || dlen != sizeof(d)) {
        printf("[PUF_HANDOFF] app sha256 FAILED (psa %d)\n", (int)st);
        return;
    }
    printf("[PUF_HANDOFF] app sha256(0x%08X,+%u)=", (unsigned int)PUF_PROD_START_ADDR,
           (unsigned int)PUF_PROD_LEN_BYTES);
    for (int i = 0; i < 32; i++) {
        printf("%02x", d[i]);
    }
    printf("\n");
}
