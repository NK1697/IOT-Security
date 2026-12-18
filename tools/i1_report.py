#!/usr/bin/env python3
"""Gate I1 log report: reads serial captures (miniterm | tee) and, optionally, the PQC server's
stdout capture, splits them into boots at each "[I1] boot" line, and writes a markdown report
with one row per boot plus the gate checks.

Usage:
  python3 tools/i1_report.py --serial server/pqc/logs/i1_cold.log [--serial more.log ...] \
      [--server server/pqc/logs/i1_server.log] [--expect-cold 20] [--expect-ds 20] \
      [--expect-clone] [--out server/pqc/logs/I1_REPORT.md]
  python3 tools/i1_report.py --selftest

Exit status 0 when every requested check passes, 1 otherwise. Only public values are in the logs
(device_id, key fingerprint, session ids); nothing here reads or prints secrets.
"""
import argparse, re, sys

ANSI = re.compile(r"\x1b\[[0-9;]*m")
OK_RESULTS = {"NO_UPDATE", "INSTALLED", "DRY_RUN_OK"}

PAT = {
    "boot": re.compile(r"\[I1\] boot fw=(\d+) reset=(\w+) puf=(\w+) ds_round=(-?\d+)"),
    "bch": re.compile(r"key reconstructed: BCH corrected (\d+),(\d+) of (\d+) per block; (\d+) of (\d+) raw bits"),
    "fp": re.compile(r"key fingerprint ([0-9a-f]{16})"),
    "open": re.compile(r"\[PQC\] session open id=([0-9a-f]+) device_id=([0-9a-f]+) total_ms=(\d+) sh_process_ms=(\d+)"),
    "stack": re.compile(r"\[PQC\] session: task stack used_peak=(\d+) of (\d+)"),
    "sess": re.compile(r"\[I1\] session result=(\w+) free_internal=(\d+) min_ever_internal=(\d+)"),
    "clone": re.compile(r"\[I1_CLONE\] result=(\w+)"),
    "alert3": re.compile(r"\[PQC\] hs/finish alert 3"),
    "installed": re.compile(r"\[PQC_OTA\] PASS v(\d+) selected for next boot"),
    "manifest": re.compile(r"\[PQC_OTA\] PASS manifest v(\d+)"),
    "refused": re.compile(r"(REFUSED at \w+|refused at \w+)"),
    "fallback": re.compile(r"PQC OTA unavailable \((\w+)\); classical manifest check"),
    "ds_done": re.compile(r"\[I1_DS\] DONE (\d+)"),
    "crash": re.compile(r"Guru Meditation|abort\(\) was called|Brownout detector|stack overflow|"
                        r"assert failed|CORRUPT HEAP"),
}


def parse_serial(lines):
    boots, cur = [], None
    for raw in lines:
        line = ANSI.sub("", raw.rstrip("\r\n"))
        m = PAT["boot"].search(line)
        if m:
            cur = {"fw": int(m.group(1)), "reset": m.group(2), "puf": m.group(3), "round": int(m.group(4)),
                   "bch": None, "fp": None, "opens": [], "stack": [], "result": None, "free": None,
                   "min_ever": None, "clone": None, "alert3": 0, "installed": None, "manifest": None,
                   "refused": [], "fallback": None, "ds_done": None, "crash": []}
            boots.append(cur)
            continue
        if cur is None:
            continue
        m = PAT["open"].search(line)
        if m:
            cur["opens"].append((m.group(2), int(m.group(3)), int(m.group(4))))
        m = PAT["stack"].search(line)
        if m:
            cur["stack"].append(int(m.group(1)))
        m = PAT["sess"].search(line)
        if m:
            cur["result"], cur["free"], cur["min_ever"] = m.group(1), int(m.group(2)), int(m.group(3))
        for key in ("clone", "installed", "manifest", "fallback", "ds_done"):
            m = PAT[key].search(line)
            if m:
                cur[key] = m.group(1)
        if PAT["alert3"].search(line):
            cur["alert3"] += 1
        m = PAT["refused"].search(line)
        if m:
            cur["refused"].append(m.group(1))
        m = PAT["crash"].search(line)
        if m:
            cur["crash"].append(m.group(0))
    return boots


def parse_serial_with_puf(lines):
    """PUF lines are printed before "[I1] boot" (puf_device_init runs first). Attach the most
    recent bch/fp seen since the previous boot line to the boot that follows."""
    boots, pend = [], {}
    cleaned = [ANSI.sub("", l.rstrip("\r\n")) for l in lines]
    chunk = []
    for line in cleaned:
        for key in ("bch", "fp"):
            m = PAT[key].search(line)
            if m:
                pend[key] = m.groups()
        if PAT["boot"].search(line):
            if chunk:
                boots.extend(_close(chunk))
            chunk = [("PUF", dict(pend)), line]
            pend = {}
        elif chunk:
            chunk.append(line)
    if chunk:
        boots.extend(_close(chunk))
    return boots


def _close(chunk):
    puf, lines = chunk[0][1], chunk[1:]
    b = parse_serial(lines)
    if b:
        if "bch" in puf:
            g = puf["bch"]
            b[0]["bch"] = (int(g[0]), int(g[1]), int(g[2]), int(g[3]), int(g[4]))
        if "fp" in puf:
            b[0]["fp"] = puf["fp"][0]
    return b


def parse_server(lines):
    t = "\n".join(lines)
    return {
        "open": len(re.findall(r"hs/finish: session [0-9a-f]+ open", t)),
        "bad_finished": len(re.findall(r"BAD ClientFinished", t)),
        "rate_limit": len(re.findall(r"hs/init: rate limit", t)),
        "unknown": len(re.findall(r"hs/init: unknown or revoked", t)),
        "confirmed": re.findall(r"device [0-9a-f]+ confirmed v(\d+)", t),
        "offering": re.findall(r"offering v(\d+)", t),
    }


def report(boots, server, a):
    out, checks = [], []

    def check(name, ok, detail=""):
        checks.append((name, bool(ok), detail))

    out.append("# Gate I1 report\n")
    out.append("Serial logs: %s" % ", ".join(a.serial))
    if a.server:
        out.append("Server log: %s" % a.server)
    out.append("")
    out.append("| # | fw | reset | DS round | PUF | BCH (blk0,blk1) | raw err | fp | sessions | total ms | sh ms | stack peak | result | free_internal | notes |")
    out.append("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|")
    for i, b in enumerate(boots, 1):
        bch = "%d,%d" % (b["bch"][0], b["bch"][1]) if b["bch"] else "-"
        raw = "%d/%d" % (b["bch"][3], b["bch"][4]) if b["bch"] else "-"
        tot = ",".join(str(o[1]) for o in b["opens"]) or "-"
        sh = ",".join(str(o[2]) for o in b["opens"]) or "-"
        notes = []
        if b["clone"]:
            notes.append("clone=%s alert3=%d" % (b["clone"], b["alert3"]))
        if b["manifest"]:
            notes.append("manifest v%s" % b["manifest"])
        if b["installed"]:
            notes.append("installed v%s" % b["installed"])
        if b["fallback"]:
            notes.append("classical fallback (%s)" % b["fallback"])
        if b["refused"]:
            notes.append("refused: " + "; ".join(b["refused"]))
        if b["ds_done"]:
            notes.append("DS DONE %s" % b["ds_done"])
        if b["crash"]:
            notes.append("**CRASH: %s**" % "; ".join(b["crash"]))
        out.append("| %d | %d | %s | %d | %s | %s | %s | %s | %d | %s | %s | %s | %s | %s | %s |" % (
            i, b["fw"], b["reset"], b["round"], b["puf"], bch, raw, b["fp"] or "-", len(b["opens"]), tot, sh,
            max(b["stack"]) if b["stack"] else "-", b["result"] or "-", b["free"] if b["free"] else "-",
            "; ".join(notes)))

    cold = [b for b in boots if b["reset"] != "DEEPSLEEP"]
    ds = [b for b in boots if b["reset"] == "DEEPSLEEP"]
    fps = sorted({b["fp"] for b in boots if b["fp"]})
    worst = max((max(b["bch"][0], b["bch"][1]) for b in boots if b["bch"]), default=None)
    out.append("")
    out.append("Boots: %d (cold/other %d, deep-sleep wakes %d). Fingerprints seen: %s. Worst BCH block: %s/24." % (
        len(boots), len(cold), len(ds), ", ".join(fps) or "none", worst))

    if a.expect_cold:
        good = [b for b in cold if b["puf"] == "READY" and b["result"] in OK_RESULTS and b["opens"]]
        check("cold boots with PUF READY + handshake + OK result >= %d" % a.expect_cold,
              len(good) >= a.expect_cold, "%d of %d" % (len(good), len(cold)))
    if a.expect_ds:
        good = [b for b in ds if b["puf"] == "READY" and b["result"] in OK_RESULTS and b["opens"]]
        check("deep-sleep wakes with PUF READY + handshake + OK result >= %d" % a.expect_ds,
              len(good) >= a.expect_ds, "%d of %d" % (len(good), len(ds)))
    if a.expect_cold or a.expect_ds:
        check("one key fingerprint across all READY boots", len(fps) == 1, ", ".join(fps))
        check("no PUF state other than READY", all(b["puf"] == "READY" for b in boots),
              ", ".join(sorted({b["puf"] for b in boots})))
    if a.expect_clone:
        cl = [b for b in boots if b["clone"]]
        check("clone simulation refused with Alert 3 at hs/finish",
              cl and all(b["clone"] == "ALERT" and b["alert3"] >= 1 for b in cl),
              "%d clone attempts" % len(cl))
        if server is not None:
            check("server logged BAD ClientFinished for the clone", server["bad_finished"] >= len(cl),
                  "%d" % server["bad_finished"])
    check("no crash / brownout / heap corruption", not any(b["crash"] for b in boots))
    stacks = [s for b in boots for s in b["stack"]]
    if stacks:
        check("PQC task stack peak < 24576", max(stacks) < 24576, "max %d" % max(stacks))
    frees = [b["free"] for b in boots if b["free"]]
    if frees:
        check("free internal heap after session >= 60 KB", min(frees) >= 60 * 1024,
              "min %d, max %d, spread %d" % (min(frees), max(frees), max(frees) - min(frees)))
    if server is not None:
        check("server: no rate-limit or unknown-device refusals", server["rate_limit"] == 0 and server["unknown"] == 0,
              "rate_limit %d, unknown %d" % (server["rate_limit"], server["unknown"]))
        out.append("Server: %d sessions opened, %d BAD ClientFinished, confirmed versions %s, offered %s." % (
            server["open"], server["bad_finished"], ",".join(server["confirmed"]) or "-",
            ",".join(sorted(set(server["offering"]))) or "-"))

    out.append("\n## Checks\n")
    for name, ok, detail in checks:
        out.append("- %s %s%s" % ("PASS" if ok else "FAIL", name, " (%s)" % detail if detail else ""))
    verdict = all(ok for _, ok, _ in checks)
    out.append("\nRESULT: %s" % ("PASS" if verdict else "FAIL"))
    return "\n".join(out) + "\n", verdict


def read(path):
    with open(path, "rb") as f:
        return f.read().decode("utf-8", "replace").splitlines()


def selftest():
    def boot(reset, rnd, res="NO_UPDATE", fp="e2db2c5068053172", clone=False, free=174000):
        l = ["I (280) PUF: key reconstructed: BCH corrected 3,2 of 24 per block; 250 of 5120 raw bits",
             "I (281) PUF: key fingerprint %s (public, for comparing boots)" % fp,
             "I (282) PUF: state: READY",
             "\x1b[0;32mI (286) SECURE_IOT: [I1] boot fw=13 reset=%s puf=READY ds_round=%d\x1b[0m" % (reset, rnd),
             "I (900) pqc: [PQC] session open id=%s device_id=f56263de5b7a2147616e6f37bc3faf6f total_ms=230 sh_process_ms=52" % ("ab" * 16),
             "I (901) pqc: [PQC] session: task stack used_peak=18196 of 24576",
             "I (902) pqc: [PQC_OTA] result %s" % res,
             "I (903) SECURE_IOT: [I1] session result=%s free_internal=%d min_ever_internal=150000" % (res, free)]
        if clone:
            l += ["E (990) pqc: [PQC] hs/finish alert 3 (3 = server could not verify ClientFinished)",
                  "I (991) pqc: [PQC_OTA] result ALERT",
                  "W (992) SECURE_IOT: [I1_CLONE] result=ALERT (expected ALERT after hs/finish alert 3)"]
        return l

    class A:
        serial, server, expect_cold, expect_ds, expect_clone = ["synthetic"], None, 2, 3, True
    lines = boot("EXT", 0) + boot("POWERON", 0, clone=True) + sum((boot("DEEPSLEEP", i) for i in range(1, 4)), [])
    boots = parse_serial_with_puf(lines)
    assert len(boots) == 5 and boots[0]["bch"][:2] == (3, 2) and boots[0]["fp"] == "e2db2c5068053172"
    text, ok = report(boots, None, A)
    assert ok, text
    # negatives: a second fingerprint, a failed session, a crash, a clone that got in
    bad = boot("EXT", 0) + boot("EXT", 0, fp="0000000000000000") + boot("DEEPSLEEP", 1, res="HANDSHAKE_FAIL") \
        + boot("DEEPSLEEP", 2) + ["Guru Meditation Error: Core 1 panic'ed"] + boot("POWERON", 0, clone=False)
    bb = parse_serial_with_puf(bad + ["W (1) SECURE_IOT: [I1_CLONE] result=NO_UPDATE"])
    text, ok = report(bb, None, A)
    for must in ("FAIL one key fingerprint", "FAIL deep-sleep wakes", "FAIL no crash", "FAIL clone simulation"):
        assert must in text, (must, text)
    assert not ok
    srv = parse_server(["  hs/finish: session %s open" % ("cd" * 16),
                        "  hs/finish: BAD ClientFinished for f562 (clone or wrong K_dev)",
                        "  device f562 confirmed v13"])
    assert srv["open"] == 1 and srv["bad_finished"] == 1 and srv["confirmed"] == ["13"]
    print("i1_report selftest PASSED (positive report + 4 negative checks + server parser)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--serial", action="append", default=[])
    ap.add_argument("--server")
    ap.add_argument("--expect-cold", type=int, default=0)
    ap.add_argument("--expect-ds", type=int, default=0)
    ap.add_argument("--expect-clone", action="store_true")
    ap.add_argument("--out")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        selftest()
        return 0
    if not a.serial:
        ap.error("--serial is required")
    lines = []
    for p in a.serial:
        lines += read(p)
    boots = parse_serial_with_puf(lines)
    server = parse_server(read(a.server)) if a.server else None
    text, ok = report(boots, server, a)
    if a.out:
        with open(a.out, "w") as f:
            f.write(text)
    print(text)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
