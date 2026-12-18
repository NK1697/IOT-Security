# Gate I1 report

Serial logs: $REPO/server/pqc/logs/i1_cold.log
Server log: $REPO/server/pqc/logs/i1_server.log

| # | fw | reset | DS round | PUF | BCH (blk0,blk1) | raw err | fp | sessions | total ms | sh ms | stack peak | result | free_internal | notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 12 | POWERON | 0 | READY | 2,0 | 259/5110 | e2db2c5068053172 | 1 | 1521 | 50 | 18004 | NO_UPDATE | 228436 |  |
| 2 | 12 | POWERON | 0 | READY | 2,1 | 271/5110 | e2db2c5068053172 | 1 | 522 | 49 | 18004 | NO_UPDATE | 229108 |  |
| 3 | 12 | POWERON | 0 | READY | 1,0 | 273/5110 | e2db2c5068053172 | 1 | 535 | 53 | 18196 | NO_UPDATE | 228276 |  |
| 4 | 12 | POWERON | 0 | READY | 2,1 | 278/5110 | e2db2c5068053172 | 1 | 808 | 51 | 18004 | NO_UPDATE | 228776 |  |
| 5 | 12 | POWERON | 0 | READY | 0,2 | 279/5110 | e2db2c5068053172 | 1 | 423 | 53 | 18196 | NO_UPDATE | 229116 |  |
| 6 | 12 | POWERON | 0 | READY | 0,1 | 277/5110 | e2db2c5068053172 | 1 | 526 | 51 | 18004 | NO_UPDATE | 228924 |  |
| 7 | 12 | POWERON | 0 | READY | 1,1 | 283/5110 | e2db2c5068053172 | 1 | 524 | 52 | 18004 | NO_UPDATE | 228988 |  |
| 8 | 12 | POWERON | 0 | READY | 1,0 | 252/5110 | e2db2c5068053172 | 1 | 593 | 53 | 18004 | NO_UPDATE | 228568 |  |
| 9 | 12 | POWERON | 0 | READY | 1,2 | 271/5110 | e2db2c5068053172 | 1 | 739 | 50 | 18004 | NO_UPDATE | 229112 |  |
| 10 | 12 | POWERON | 0 | READY | 1,0 | 245/5110 | e2db2c5068053172 | 1 | 1023 | 53 | 18004 | NO_UPDATE | 228936 |  |
| 11 | 12 | POWERON | 0 | READY | 1,0 | 259/5110 | e2db2c5068053172 | 1 | 291 | 51 | 18004 | NO_UPDATE | 228872 |  |
| 12 | 12 | POWERON | 0 | READY | 0,1 | 272/5110 | e2db2c5068053172 | 1 | 285 | 51 | 18196 | NO_UPDATE | 228924 |  |
| 13 | 12 | POWERON | 0 | READY | 3,2 | 257/5110 | e2db2c5068053172 | 1 | 287 | 52 | 18004 | NO_UPDATE | 228932 |  |
| 14 | 12 | POWERON | 0 | READY | 1,0 | 270/5110 | e2db2c5068053172 | 1 | 1305 | 51 | 18004 | NO_UPDATE | 228924 |  |
| 15 | 12 | POWERON | 0 | READY | 1,0 | 259/5110 | e2db2c5068053172 | 1 | 281 | 52 | 18004 | NO_UPDATE | 228556 |  |
| 16 | 12 | POWERON | 0 | READY | 1,0 | 293/5110 | e2db2c5068053172 | 1 | 288 | 51 | 18004 | NO_UPDATE | 229152 |  |
| 17 | 12 | POWERON | 0 | READY | 1,1 | 265/5110 | e2db2c5068053172 | 1 | 522 | 52 | 18004 | NO_UPDATE | 228924 |  |
| 18 | 12 | POWERON | 0 | READY | 0,0 | 267/5110 | e2db2c5068053172 | 1 | 522 | 52 | 18004 | NO_UPDATE | 229152 |  |
| 19 | 12 | POWERON | 0 | READY | 2,1 | 268/5110 | e2db2c5068053172 | 1 | 521 | 50 | 18004 | NO_UPDATE | 228928 |  |
| 20 | 12 | POWERON | 0 | READY | 3,0 | 268/5110 | e2db2c5068053172 | 1 | 1312 | 51 | 18196 | NO_UPDATE | 229152 |  |
| 21 | 12 | POWERON | 0 | READY | 1,0 | 257/5110 | e2db2c5068053172 | 1 | 495 | 50 | 18004 | NO_UPDATE | 228312 |  |

Boots: 21 (cold/other 21, deep-sleep wakes 0). Fingerprints seen: e2db2c5068053172. Worst BCH block: 3/24.
Server: 22 sessions opened, 0 BAD ClientFinished, confirmed versions 12, offered -.

## Checks

- PASS cold boots with PUF READY + handshake + OK result >= 20 (21 of 21)
- PASS one key fingerprint across all READY boots (e2db2c5068053172)
- PASS no PUF state other than READY (READY)
- PASS no crash / brownout / heap corruption
- PASS PQC task stack peak < 24576 (max 18196)
- PASS free internal heap after session >= 60 KB (min 228276, max 229152, spread 876)
- PASS server: no rate-limit or unknown-device refusals (rate_limit 0, unknown 0)

RESULT: PASS
