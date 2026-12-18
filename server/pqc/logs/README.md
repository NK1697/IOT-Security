# Gate I1 proof logs

Raw serial and server captures from the Gate I1 hardware run (ESP32-S3-WROOM-1, ESP-IDF v6.1,
firmware v11 -> v14), and the reports `tools/i1_report.py` produced from them.

| File | What |
| --- | --- |
| `i1_migration.log` | v11 `legacy` (classical only) -> v12 `i1` via the old text-manifest OTA; PUF after a warm `esp_restart()` |
| `i1_classical_server.log` | classical HTTP server during the migration |
| `i1_cold.log` + `I1_REPORT_cold.md` | 21 cold boots on v12: PUF READY + full PQC handshake every boot |
| `i1_ds.log` + `I1_REPORT_ds.md` | v13 `i1-ds`: clone simulation (Alert 3 at `hs/finish`) + 21 deep-sleep wakes |
| `i1_release.log` | v13 -> v14 `release` over PQC OTA, then the locked-down release image running |
| `i1_server.log` | PQC OTA server for the whole run |

**Sanitized for publication.** Only these strings were replaced; every other byte is as captured:
Wi-Fi SSID -> `<wifi-ssid>`, the board's Wi-Fi MAC -> `02:00:00:00:00:01`, the access point
BSSID -> `02:00:00:00:00:02`, LAN addresses -> `192.0.2.x` (RFC 5737 documentation range:
server `192.0.2.10`, board `192.0.2.62`, gateway `192.0.2.1`), local paths -> `$REPO` / `~`.
Re-running `tools/i1_report.py` on the sanitized logs gives the same per-boot tables and the same
PASS checks. The device_id, key fingerprint (`SHA-256`-derived, not the key) and public helper
data printed in the logs are public by design.

Regenerate a report:
```bash
python3 tools/i1_report.py --serial server/pqc/logs/i1_cold.log --server server/pqc/logs/i1_server.log \
    --expect-cold 20 --out /tmp/I1_REPORT_cold.md
```
