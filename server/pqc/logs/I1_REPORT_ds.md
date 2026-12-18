# Gate I1 report

Serial logs: $REPO/server/pqc/logs/i1_ds.log
Server log: $REPO/server/pqc/logs/i1_server.log

| # | fw | reset | DS round | PUF | BCH (blk0,blk1) | raw err | fp | sessions | total ms | sh ms | stack peak | result | free_internal | notes |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 12 | POWERON | 0 | READY | 0,2 | 254/5110 | e2db2c5068053172 | 1 | 521 | 50 | 18196 | INSTALLED | 226384 | manifest v13; installed v13 |
| 2 | 13 | DEEPSLEEP | 0 | READY | 3,1 | 474/5110 | e2db2c5068053172 | 1 | 1301 | 49 | 18004 | NO_UPDATE | 228940 | clone=ALERT alert3=1 |
| 3 | 13 | DEEPSLEEP | 1 | READY | 2,1 | 443/5110 | e2db2c5068053172 | 1 | 9814 | 52 | 18004 | NO_UPDATE | 228912 |  |
| 4 | 13 | DEEPSLEEP | 2 | READY | 4,3 | 466/5110 | e2db2c5068053172 | 1 | 2031 | 51 | 18004 | NO_UPDATE | 226620 |  |
| 5 | 13 | DEEPSLEEP | 3 | READY | 4,5 | 486/5110 | e2db2c5068053172 | 1 | 1331 | 50 | 18004 | NO_UPDATE | 229112 |  |
| 6 | 13 | DEEPSLEEP | 4 | READY | 7,8 | 482/5110 | e2db2c5068053172 | 1 | 274 | 52 | 18196 | NO_UPDATE | 228324 |  |
| 7 | 13 | DEEPSLEEP | 5 | READY | 4,6 | 477/5110 | e2db2c5068053172 | 1 | 1023 | 52 | 18004 | NO_UPDATE | 228888 |  |
| 8 | 13 | DEEPSLEEP | 6 | READY | 8,2 | 461/5110 | e2db2c5068053172 | 1 | 3056 | 52 | 18196 | NO_UPDATE | 228624 |  |
| 9 | 13 | DEEPSLEEP | 7 | READY | 2,4 | 465/5110 | e2db2c5068053172 | 1 | 282 | 56 | 18196 | NO_UPDATE | 228636 |  |
| 10 | 13 | DEEPSLEEP | 8 | READY | 4,2 | 457/5110 | e2db2c5068053172 | 1 | 3034 | 52 | 18004 | NO_UPDATE | 228916 |  |
| 11 | 13 | DEEPSLEEP | 9 | READY | 6,5 | 460/5110 | e2db2c5068053172 | 1 | 483 | 49 | 18196 | NO_UPDATE | 228664 |  |
| 12 | 13 | DEEPSLEEP | 10 | READY | 4,5 | 497/5110 | e2db2c5068053172 | 1 | 488 | 52 | 18196 | NO_UPDATE | 228468 |  |
| 13 | 13 | DEEPSLEEP | 11 | READY | 6,2 | 483/5110 | e2db2c5068053172 | 1 | 535 | 50 | 18004 | NO_UPDATE | 228640 |  |
| 14 | 13 | DEEPSLEEP | 12 | READY | 3,6 | 473/5110 | e2db2c5068053172 | 1 | 403 | 50 | 18196 | NO_UPDATE | 228652 |  |
| 15 | 13 | DEEPSLEEP | 13 | READY | 2,5 | 459/5110 | e2db2c5068053172 | 1 | 793 | 51 | 18196 | NO_UPDATE | 228916 |  |
| 16 | 13 | DEEPSLEEP | 14 | READY | 5,5 | 480/5110 | e2db2c5068053172 | 1 | 522 | 53 | 18004 | NO_UPDATE | 229132 |  |
| 17 | 13 | DEEPSLEEP | 15 | READY | 5,4 | 482/5110 | e2db2c5068053172 | 1 | 1306 | 52 | 18196 | NO_UPDATE | 228888 |  |
| 18 | 13 | DEEPSLEEP | 16 | READY | 5,2 | 471/5110 | e2db2c5068053172 | 1 | 1022 | 49 | 18196 | NO_UPDATE | 228920 |  |
| 19 | 13 | DEEPSLEEP | 17 | READY | 2,4 | 479/5110 | e2db2c5068053172 | 1 | 520 | 52 | 18004 | NO_UPDATE | 229116 |  |
| 20 | 13 | DEEPSLEEP | 18 | READY | 5,4 | 467/5110 | e2db2c5068053172 | 1 | 523 | 52 | 18196 | NO_UPDATE | 228440 |  |
| 21 | 13 | DEEPSLEEP | 19 | READY | 4,3 | 469/5110 | e2db2c5068053172 | 1 | 295 | 52 | 18196 | NO_UPDATE | 228540 |  |
| 22 | 13 | DEEPSLEEP | 20 | READY | 2,4 | 458/5110 | e2db2c5068053172 | 1 | 520 | 52 | 18196 | NO_UPDATE | 228904 | DS DONE 20 |

Boots: 22 (cold/other 1, deep-sleep wakes 21). Fingerprints seen: e2db2c5068053172. Worst BCH block: 8/24.
Server: 46 sessions opened, 1 BAD ClientFinished, confirmed versions 12,13, offered 13.

## Checks

- PASS deep-sleep wakes with PUF READY + handshake + OK result >= 20 (21 of 21)
- PASS one key fingerprint across all READY boots (e2db2c5068053172)
- PASS no PUF state other than READY (READY)
- PASS clone simulation refused with Alert 3 at hs/finish (1 clone attempts)
- PASS server logged BAD ClientFinished for the clone (1)
- PASS no crash / brownout / heap corruption
- PASS PQC task stack peak < 24576 (max 18196)
- PASS free internal heap after session >= 60 KB (min 226384, max 229132, spread 2748)
- PASS server: no rate-limit or unknown-device refusals (rate_limit 0, unknown 0)

RESULT: PASS
