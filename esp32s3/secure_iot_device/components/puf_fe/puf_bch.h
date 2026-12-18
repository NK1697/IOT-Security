/* puf_bch.h - binary BCH(511, 304, t=24) over GF(2^9), x^9 + x^4 + 1 (internal to puf_fe). */
#pragma once
#include <stdint.h>
#include "puf_fe.h"

typedef struct {
    uint16_t S[2 * PUF_FE_BCH_T];
    uint16_t C[2 * PUF_FE_BCH_T + 1];
    uint16_t B[2 * PUF_FE_BCH_T + 1];
    uint16_t T[2 * PUF_FE_BCH_T + 1];
} puf_bch_ws;

void puf_bch_init(void);
/* msg: PUF_FE_BCH_K bits (one per byte, 0/1). cw: PUF_FE_BCH_N bits = [parity(207) | msg(304)]. */
void puf_bch_encode(const uint8_t *msg, uint8_t *cw);
/* In-place correction of r (PUF_FE_BCH_N bits). Returns number of corrected errors, or -1. */
int puf_bch_decode(uint8_t *r, puf_bch_ws *ws);
