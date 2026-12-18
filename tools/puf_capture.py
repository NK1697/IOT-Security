#!/usr/bin/env python3
"""
puf_capture.py - ESP32-S3 SRAM PUF capture + analysis tool (Phase 2/3).

Pure Python 3 + pyserial (already in the ESP-IDF Python env). No numpy needed.

Subcommands
  capture    Guided capture that opens the port itself (pyserial). On the macOS +
             CH343 setup this strapped download mode on every boot, so there use:
               miniterm --raw --dtr 0 --rts 0 PORT 115200 2>&1 | tee -a run.log
               puf_capture.py parse-log run.log --label en_tap --out d.jsonl
  parse-log  Extract dumps from an existing raw serial log (e.g. a miniterm tee)
             into JSONL, with a label you give.
  analyze    BER / stability / bias / spatial statistics and a Phase 2 decision gate.
  fe-sim     Empirical check of a repetition + BCH code-offset design on real dumps.
  export     Write reference bits (or all dumps) as a byte-per-bit file for NIST
             SP 800-90B ea_non_iid (indicator only: sample count will be small).
  selftest   Synthetic end-to-end test of parser + analyzer (no hardware).

Dump format expected (sram_puf_hook.c, PUF_DIAG_ENABLE_READ=1):
  --- BEGIN PUF DIAGNOSTIC DUMP: 0x3FCF1000 - 0x3FCF1100 (64 WORDS) ---
  [3FCF1000] XXXXXXXX XXXXXXXX XXXXXXXX XXXXXXXX
  ...
  --- END PUF DIAGNOSTIC DUMP (SUM=XXXXXXXX XOR=XXXXXXXX) ---

Boot labels (method of the boot that produced the dump):
  cold_h        True cold boot: all cables out >= OFF seconds, then plug the UART
                cable while HOLDING RESET, release RESET when the tool says so.
  en_hold_<N>s  Cable stays in; hold RESET for N seconds, release.
  en_tap        Cable stays in; quick RESET tap (~0.1 s). Warm-ish control.
  other         Anything else (describe with --note).

Bit order: each 32-bit word is expanded LSB-first (bit 0 of word 0 = bit 0).
"""

import argparse
import datetime as _dt
import json
import lzma
import math
import os
import re
import sys
import time
import zlib

BEGIN_RE = re.compile(
    r"---\s*BEGIN PUF DIAGNOSTIC DUMP:\s*0x([0-9A-Fa-f]{8})\s*-\s*0x([0-9A-Fa-f]{8})\s*\((\d+)\s*WORDS\)")
ROW_RE = re.compile(
    r"^\s*\[([0-9A-Fa-f]{8})\]\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})\s*$")
END_RE = re.compile(
    r"---\s*END PUF DIAGNOSTIC DUMP\s*\(SUM=([0-9A-Fa-f]{8})\s+XOR=([0-9A-Fa-f]{8})\)")
RST_RE = re.compile(r"rst:(0x[0-9A-Fa-f]+)\s*\(([^)]*)\)(?:,\s*boot:(0x[0-9A-Fa-f]+))?")
DL_RE = re.compile(r"waiting for download|\(DOWNLOAD")


class DownloadMode(Exception):
    pass
HOOK_RE = re.compile(r"\[PUF_HOOK\]")
BL_RE = re.compile(r"2nd stage bootloader")
COMPILE_RE = re.compile(r"compile time (.+)$")

M32 = 0xFFFFFFFF


def now_iso():
    return _dt.datetime.now().astimezone().isoformat(timespec="seconds")


# --------------------------------------------------------------------------- parser
class DumpParser:
    """Line-oriented state machine. Feed lines, collect finished dump records."""

    def __init__(self):
        self.last_rst = None
        self.last_boot = None
        self.hook_seen = False
        self.bl_compile = None
        self._cur = None
        self.errors = []

    def feed(self, line):
        """Returns a finished dump dict, or None."""
        m = RST_RE.search(line)
        if m:
            self.last_rst = f"{m.group(1)} ({m.group(2).strip()})"
            self.last_boot = m.group(3)
            self.hook_seen = False
            self.bl_compile = None
            if self._cur is not None:
                self.errors.append("reset during dump; partial dump discarded")
                self._cur = None
            return None
        if HOOK_RE.search(line):
            self.hook_seen = True
        m = COMPILE_RE.search(line)
        if m and self.bl_compile is None:
            self.bl_compile = m.group(1).strip()
        m = BEGIN_RE.search(line)
        if m:
            start, end, nwords = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3))
            self._cur = {"start": start, "end": end, "nwords": nwords, "words": [], "problems": []}
            return None
        if self._cur is None:
            return None
        m = ROW_RE.match(line)
        if m:
            addr = int(m.group(1), 16)
            expect = self._cur["start"] + 4 * len(self._cur["words"])
            if addr != expect:
                self._cur["problems"].append(f"row addr {addr:#010x} != expected {expect:#010x}")
            self._cur["words"].extend(int(m.group(i), 16) for i in range(2, 6))
            return None
        m = END_RE.search(line)
        if m:
            cur, self._cur = self._cur, None
            words = cur["words"]
            s = 0
            x = 0
            for w in words:
                s = (s + w) & M32
                x ^= w
            rep_sum, rep_xor = int(m.group(1), 16), int(m.group(2), 16)
            probs = cur["problems"]
            if len(words) != cur["nwords"]:
                probs.append(f"word count {len(words)} != header {cur['nwords']}")
            if (cur["end"] - cur["start"]) // 4 != cur["nwords"]:
                probs.append("header range/word count mismatch")
            if s != rep_sum:
                probs.append(f"SUM mismatch calc {s:08X} reported {rep_sum:08X}")
            if x != rep_xor:
                probs.append(f"XOR mismatch calc {x:08X} reported {rep_xor:08X}")
            return {
                "start": f"{cur['start']:#010x}",
                "end": f"{cur['end']:#010x}",
                "nwords": cur["nwords"],
                "words": [f"{w:08X}" for w in words],
                "framing_ok": not probs,
                "problems": probs,
                "rst": self.last_rst,
                "boot": self.last_boot,
                "hook_seen": self.hook_seen,
            }
        # any other line while inside a dump = interleaved noise; tolerate but note
        if line.strip():
            self._cur["problems"].append(f"unexpected line inside dump: {line.strip()[:60]!r}")
        return None


# --------------------------------------------------------------------------- bits
def words_to_bits(words_hex):
    bits = []
    for wh in words_hex:
        w = int(wh, 16)
        for b in range(32):
            bits.append((w >> b) & 1)
    return bits


def bits_to_bytes(bits):
    out = bytearray()
    for i in range(0, len(bits) - len(bits) % 8, 8):
        v = 0
        for j in range(8):
            v |= bits[i + j] << j
        out.append(v)
    return bytes(out)


def hd(a, b):
    return sum(x != y for x, y in zip(a, b))


def mean(xs):
    return sum(xs) / len(xs) if xs else float("nan")


def stdev(xs):
    if len(xs) < 2:
        return 0.0
    m = mean(xs)
    return math.sqrt(sum((x - m) ** 2 for x in xs) / (len(xs) - 1))


def h_min_bit(p):
    q = max(p, 1 - p)
    return -math.log2(q) if q > 0 else 0.0


# --------------------------------------------------------------------------- io
def load_jsonl(path):
    recs = []
    with open(path) as f:
        for ln in f:
            ln = ln.strip()
            if ln:
                recs.append(json.loads(ln))
    return recs


def dedupe(recs, out=print):
    """Drop exact duplicate dumps (same window + same words), e.g. a log parsed twice."""
    seen = set()
    keep = []
    for r in recs:
        key = (r.get("start"), tuple(r.get("words", [])))
        if key in seen:
            continue
        seen.add(key)
        keep.append(r)
    if len(keep) != len(recs):
        out(f"NOTE: dropped {len(recs) - len(keep)} exact duplicate dump(s) "
            "(same log parsed twice or overlapping logs?)")
    return keep


def append_jsonl(path, rec):
    with open(path, "a") as f:
        f.write(json.dumps(rec) + "\n")
        f.flush()
        os.fsync(f.fileno())


def git_tag_meta(args):
    return {
        "label": args.label,
        "off_time_s": args.off_time,
        "temp_c": args.temp,
        "note": args.note,
        "bootloader_tag": args.bootloader_tag,
    }


# --------------------------------------------------------------------------- capture
def open_port(port, baud, dtr=False, rts=False):
    import serial  # pyserial
    s = serial.Serial()
    s.port = port
    s.baudrate = baud
    s.timeout = 0.05
    # Set BEFORE open, exactly like `miniterm --dtr 0 --rts 0`.
    s.dtr = dtr
    s.rts = rts
    s.open()
    return s


def wait_port(port, present, timeout=None):
    t0 = time.time()
    while os.path.exists(port) != present:
        if timeout and time.time() - t0 > timeout:
            return False
        time.sleep(0.02)
    return True


class PortSource:
    """Lines from a serial port opened by this tool (pyserial)."""

    def __init__(self, ser):
        self.ser = ser
        self.buf = b""

    def get_line(self, timeout):
        t_end = time.time() + timeout
        while b"\n" not in self.buf:
            if time.time() >= t_end:
                return None
            try:
                chunk = self.ser.read(512)
            except Exception as e:  # port vanished
                raise EOFError(f"serial error: {e}")
            self.buf += chunk
        raw, self.buf = self.buf.split(b"\n", 1)
        return raw.decode("utf-8", "replace").rstrip("\r")

    def close(self):
        self.ser.close()


def read_until_dump(src, parser, rawlog, timeout_s):
    """Read lines until one dump completes or timeout. Returns dump or None.
    Raises DownloadMode if the ROM reports a download-mode strap, EOFError on end of input."""
    t_end = time.time() + timeout_s
    while time.time() < t_end:
        line = src.get_line(t_end - time.time())
        if line is None:
            continue
        rawlog.write(f"{time.time():.3f} {line}\n")
        rawlog.flush()
        if DL_RE.search(line):
            raise DownloadMode(line.strip())
        d = parser.feed(line)
        if d is not None:
            return d
    return None


def drain(src, parser, rawlog, seconds):
    """Read and log for `seconds`, return any extra dumps seen (unsolicited)."""
    extras = []
    t_end = time.time() + seconds
    while time.time() < t_end:
        try:
            d = read_until_dump(src, parser, rawlog, max(0.05, t_end - time.time()))
        except DownloadMode:
            continue
        if d:
            extras.append(d)
    return extras


def settle_lines(ser, port, baud):
    """Cold-plug workaround (experimental; did NOT help on the CH343 / macOS)."""
    ser.close()
    time.sleep(0.3)
    ser = open_port(port, baud)
    for dtr, rts in ((True, True), (False, False), (True, True), (False, False)):
        ser.dtr = dtr
        ser.rts = rts
        time.sleep(0.15)
    time.sleep(0.3)
    ser.reset_input_buffer()
    return ser


def countdown(seconds, msg):
    t0 = time.time()
    while True:
        left = seconds - (time.time() - t0)
        if left <= 0:
            break
        print(f"     {msg} {left:5.1f} s ", end="\r", flush=True)
        time.sleep(0.05)
    print(flush=True)


def hold_seconds(label):
    m = re.match(r"en_hold_(\d+(?:\.\d+)?)s$", label)
    return float(m.group(1)) if m else None


def cmd_capture(args):
    if not args.port:
        sys.exit("give --port. On the macOS/CH343 setup use miniterm + tee + parse-log instead (see docstring)")
    rawlog_path = args.out + ".raw.log"
    rawlog = open(rawlog_path, "a")
    n_ok = 0
    n_dl = 0
    src = None
    parser = DumpParser()
    if args.plan:
        plan = []
        for item in args.plan.split(","):
            lab, _, cnt = item.strip().partition(":")
            plan.append((lab, int(cnt or 1)))
    elif args.label:
        plan = [(args.label, args.count)]
    else:
        sys.exit("give --label (with --count) or --plan")
    for lab, _ in plan:
        if lab.startswith("en_hold_") and hold_seconds(lab) is None:
            sys.exit(f"bad label {lab}: en_hold labels look like en_hold_10s or en_hold_0.5s")
    print(f"Writing dumps to {args.out}, raw serial log to {rawlog_path}")
    print(f"Plan={plan} source={args.port}\n", flush=True)
    try:
      for label, count in plan:
        args.label = label
        meta = git_tag_meta(args)
        hold = hold_seconds(label)
        print(f"##### Block: {label} x {count} #####", flush=True)
        for cyc in range(1, count + 1):
            print(f"=== Cycle {cyc}/{count} ({label}) ===", flush=True)
            actual_off = None
            actual_hold = None
            if args.label == "cold_h":
                if src is not None:
                    src.close()
                    src = None
                print("  1. UNPLUG every cable from the board now (UART and USB).")
                print(f"  waiting for {args.port} to disappear ...", flush=True)
                wait_port(args.port, present=False)
                t_off = time.time()
                print(f"  2. Port gone. Keep everything unplugged >= {args.off_time} s.")
                countdown(args.off_time, "unplugged, wait")
                print("  3. PRESS AND HOLD the RESET button, then plug ONLY the UART cable back in.")
                print("     Keep holding RESET.", flush=True)
                wait_port(args.port, present=True)
                time.sleep(args.plug_settle)
                ser = open_port(args.port, args.baud, bool(args.dtr), bool(args.rts))
                if args.line_fix:
                    ser = settle_lines(ser, args.port, args.baud)
                ser.reset_input_buffer()
                src = PortSource(ser)
                actual_off = time.time() - t_off
                print("  4. PORT OPEN -> RELEASE RESET NOW.", flush=True)
            else:
                if src is None:
                    wait_port(args.port, present=True)
                    src = PortSource(open_port(args.port, args.baud, bool(args.dtr), bool(args.rts)))
                drain(src, parser, rawlog, 0.5)  # log + discard anything pending
                if hold is not None:
                    print("  Hand on RESET. Do NOT touch BOOT.")
                    countdown(args.get_ready, "get ready, press & HOLD RESET at 0 ...")
                    print("  >>> PRESS AND HOLD RESET NOW <<<", flush=True)
                    t_h = time.time()
                    countdown(hold, "keep HOLDING RESET")
                    print("  >>> RELEASE RESET NOW <<<", flush=True)
                    actual_hold = time.time() - t_h
                elif args.label == "en_tap":
                    print("  TAP RESET once now (quick press/release).", flush=True)
                else:
                    print("  Trigger the boot now.", flush=True)
            parser.hook_seen = False
            try:
                d = read_until_dump(src, parser, rawlog, args.timeout)
            except DownloadMode as e:
                n_dl += 1
                print(f"  ! Chip strapped into DOWNLOAD MODE ({e}). Cycle wasted, not recorded.")
                if args.label != "cold_h":
                    print("    Tap RESET once (nothing else held) to get back to normal boot.", flush=True)
                    time.sleep(3)
                if not args.keep_going:
                    break
                continue
            if d is None:
                print(f"  ! No complete dump within {args.timeout} s. Cycle NOT recorded.", flush=True)
                if not args.keep_going:
                    break
                continue
            rec = dict(meta)
            rec.update(d)
            rec["cycle"] = cyc
            rec["captured_at"] = now_iso()
            rec["measured_off_s"] = round(actual_off, 1) if actual_off else None
            rec["measured_hold_s"] = round(actual_hold, 1) if actual_hold else None
            append_jsonl(args.out, rec)
            n_ok += 1
            ones = sum(words_to_bits(d["words"]))
            nb = 32 * len(d["words"])
            flag = "OK" if d["framing_ok"] else "FRAMING PROBLEM: " + "; ".join(d["problems"])
            print(f"  got dump {d['start']}..{d['end']} rst={d['rst']} HW={ones/nb:.3f}  {flag}")
            # Watch the rest of this boot briefly so later (warm) dumps are logged, not used.
            try:
                extras = drain(src, parser, rawlog, args.settle)
            except EOFError:
                extras = []
            for e in extras:
                e2 = dict(meta)
                e2.update(e)
                e2["label"] = "unsolicited"
                e2["note"] = f"extra dump after {args.label} cycle {cyc}"
                e2["captured_at"] = now_iso()
                append_jsonl(args.out, e2)
                print(f"  (logged an extra dump as 'unsolicited', rst={e['rst']})")
    except KeyboardInterrupt:
        print("\nStopped by user.")
    except EOFError as e:
        print(f"\nInput ended: {e}")
    finally:
        if src is not None:
            src.close()
        rawlog.close()
    print(f"\nRecorded {n_ok} dump(s) in {args.out}"
          + (f"; {n_dl} cycle(s) lost to download mode" if n_dl else ""))


def cmd_parse_log(args):
    parser = DumpParser()
    meta = git_tag_meta(args)
    n = 0
    with open(args.log, errors="replace") as f:
        for line in f:
            line = line.rstrip("\r\n")
            # tolerate "timestamp line" format of our own raw logs
            m = re.match(r"^\d+\.\d{3} (.*)$", line)
            if m:
                line = m.group(1)
            d = parser.feed(line)
            if d:
                rec = dict(meta)
                rec.update(d)
                rec["captured_at"] = "parsed:" + os.path.basename(args.log)
                append_jsonl(args.out, rec)
                n += 1
    print(f"Parsed {n} dump(s) from {args.log} into {args.out} (label {args.label})")


# --------------------------------------------------------------------------- analysis
def autocorr(bits, lag):
    n = len(bits) - lag
    if n <= 0:
        return float("nan")
    xs = [2 * b - 1 for b in bits]
    return sum(xs[i] * xs[i + lag] for i in range(n)) / n


def analyze(recs, ref_label="cold_h", out=print, csv_path=None):
    good = [r for r in recs if r.get("framing_ok")]
    bad = len(recs) - len(good)
    out(f"Dumps loaded: {len(recs)}  framing OK: {len(good)}  rejected: {bad}")
    if not good:
        out("Nothing to analyze.")
        return {"verdict": "NO_DATA"}
    # group by window
    windows = {}
    for r in good:
        windows.setdefault((r["start"], r["end"]), []).append(r)
    result = {}
    for (st, en), rs in sorted(windows.items()):
        out("")
        out(f"================ Window {st} - {en} ================")
        nbits = 32 * rs[0]["nwords"]
        labels = {}
        for r in rs:
            labels.setdefault(r.get("label", "?"), []).append(r)
        for lab, lr in sorted(labels.items()):
            out(f"  {lab:14s}: {len(lr)} dump(s)")
        refs = labels.get(ref_label, [])
        if len(refs) < 2:
            out(f"  Need >= 2 '{ref_label}' dumps for a reference; have {len(refs)}.")
            result[(st, en)] = {"verdict": "INSUFFICIENT_COLD"}
            continue
        rb = [words_to_bits(r["words"]) for r in refs]
        nref = len(rb)

        # trivial-content checks
        allz = [all(b == 0 for b in x) for x in rb]
        allf = [all(b == 1 for b in x) for x in rb]
        identical = all(x == rb[0] for x in rb[1:])

        # per-bit one-probability across cold boots, majority-vote reference
        p1 = [sum(col) / nref for col in zip(*rb)]
        ref = [1 if p > 0.5 else 0 for p in p1]
        stable0 = sum(1 for p in p1 if p == 0.0)
        stable1 = sum(1 for p in p1 if p == 1.0)
        unstable = nbits - stable0 - stable1

        # intra-device distances
        pair = []
        for i in range(nref):
            for j in range(i + 1, nref):
                pair.append(hd(rb[i], rb[j]) / nbits)
        to_ref = [hd(x, ref) / nbits for x in rb]
        hw_ref = sum(ref) / nbits
        hw_each = [sum(x) / nbits for x in rb]

        out("")
        out(f"  -- Reference = majority vote of {nref} '{ref_label}' dumps ({nbits} bits)")
        out(f"  Hamming weight (fraction of 1s): ref {hw_ref:.4f}; per dump mean {mean(hw_each):.4f} "
            f"min {min(hw_each):.4f} max {max(hw_each):.4f}")
        out(f"  Intra-device BER, dump vs ref : mean {mean(to_ref):.4f}  sd {stdev(to_ref):.4f}  "
            f"max {max(to_ref):.4f}")
        out(f"  Intra-device BER, pairwise    : mean {mean(pair):.4f}  min {min(pair):.4f}  max {max(pair):.4f}")
        out(f"  Bit stability across all cold : stable0 {stable0}  stable1 {stable1}  "
            f"unstable {unstable} ({unstable / nbits:.2%})")
        noise_h = mean([h_min_bit(p) for p in p1])
        out(f"  Noise min-entropy per bit (reliability, NOT uniqueness): {noise_h:.4f}")
        out(f"  Bias-based min-entropy proxy per bit of ref: {h_min_bit(hw_ref):.4f} "
            f"-> ~{h_min_bit(hw_ref) * nbits:.0f} bits for this window "
            f"(single-device proxy; true value needs >= 2 chips)")

        # spatial structure
        ac = {lag: autocorr(ref, lag) for lag in (1, 2, 8, 16, 32, 64, 128)}
        out("  Autocorrelation of ref (|r| >> 0.05 suggests layout structure): " +
            ", ".join(f"lag{k}={v:+.3f}" for k, v in ac.items()))
        pos_hw = []
        for b in range(32):
            col = ref[b::32]
            pos_hw.append(sum(col) / len(col))
        worst = sorted(range(32), key=lambda b: abs(pos_hw[b] - 0.5), reverse=True)[:4]
        out("  Per-bit-position HW (bit-in-word), most biased: " +
            ", ".join(f"b{b}={pos_hw[b]:.2f}" for b in worst))
        rbytes = bits_to_bytes(ref)
        if len(rbytes) >= 64:
            zr = len(zlib.compress(rbytes, 9)) / len(rbytes)
            lr_ = len(lzma.compress(rbytes)) / len(rbytes)
            out(f"  Compressibility of ref (>=1.0 means incompressible; small windows inflate this): "
                f"zlib {zr:.2f}  lzma {lr_:.2f}")

        # per-1KB block stats (catches a partly scrubbed or structured sub-region)
        blk = 8192
        if nbits >= 2 * blk:
            out("  -- Per 1 KB block: HW of ref, mean BER (dump vs ref), unstable fraction")
            base = int(st, 16)
            for k in range(0, nbits - nbits % blk, blk):
                hwb = sum(ref[k:k + blk]) / blk
                berb = mean([hd(x[k:k + blk], ref[k:k + blk]) / blk for x in rb])
                unb = sum(1 for p in p1[k:k + blk] if 0.0 < p < 1.0) / blk
                flag = ""
                if not 0.3 <= hwb <= 0.7:
                    flag = "  <-- biased/filled?"
                elif berb < 0.002:
                    flag = "  <-- no noise: deterministic/retained?"
                elif berb > 0.25:
                    flag = "  <-- very noisy"
                out(f"     {base + k // 8:#010x}: HW {hwb:.3f}  BER {berb:.4f}  unstable {unb:.3f}{flag}")

        # other classes vs ref
        out("")
        out("  -- Other boot classes vs cold reference")
        cls = {}
        for lab, lr in sorted(labels.items()):
            if lab == ref_label:
                continue
            lb = [words_to_bits(r["words"]) for r in lr]
            d = [hd(x, ref) / nbits for x in lb]
            cls[lab] = d
            pw = [hd(lb[i], lb[j]) / nbits for i in range(len(lb)) for j in range(i + 1, len(lb))]
            pw_s = f"  within-class pairwise {mean(pw):.4f}" if pw else ""
            hwc = mean([sum(x) / nbits for x in lb])
            out(f"  {lab:14s}: n={len(d):3d}  dist-to-ref mean {mean(d):.4f} sd {stdev(d):.4f} "
                f"min {min(d):.4f} max {max(d):.4f}  HW {hwc:.3f}{pw_s}")
        # remanence check: consecutive dumps in capture order
        seq = sorted(rs, key=lambda r: r.get("captured_at", ""))
        rem = []
        for a, b in zip(seq, seq[1:]):
            if b.get("label") == ref_label:
                rem.append(hd(words_to_bits(a["words"]), words_to_bits(b["words"])) / nbits)
        if rem:
            out(f"  Cold dump vs immediately previous dump: mean {mean(rem):.4f} min {min(rem):.4f}")

        # decision gate
        out("")
        reasons = []
        if any(allz) or any(allf):
            verdict = "SCRUBBED"
            reasons.append("cold dumps all 0x00 or all 0xFF -> ROM/hardware clears this window")
        elif identical:
            verdict = "DETERMINISTIC"
            reasons.append("all cold dumps bit-identical -> fixed fill pattern or remanence, not a PUF")
        else:
            ok_hw = 0.2 <= hw_ref <= 0.8
            ok_ber = 0.005 <= mean(to_ref) <= 0.25
            if ok_hw and ok_ber:
                verdict = "PUF_CANDIDATE_PASS"
                reasons.append("cold dumps differ slightly from each other and look random-ish")
            else:
                verdict = "SUSPICIOUS"
                if not ok_hw:
                    reasons.append(f"ref Hamming weight {hw_ref:.3f} outside 0.2-0.8")
                if not ok_ber:
                    reasons.append(f"mean cold BER {mean(to_ref):.4f} outside 0.005-0.25")
        if rem and min(rem) < 0.002 and verdict == "PUF_CANDIDATE_PASS":
            reasons.append("WARNING: some cold dump is ~identical to the previous dump -> possible remanence;"
                           " lengthen off time and re-check")
        if "en_tap" in cls:
            reasons.append(f"en_tap distance {mean(cls['en_tap']):.4f} (low = RAM content survived the tap)")
        out(f"  DECISION GATE: {verdict}")
        for r_ in reasons:
            out(f"    - {r_}")
        out("  Reminder: everything printed here is no longer secret; never reuse this window for the real key.")
        result[(st, en)] = {"verdict": verdict, "hw_ref": hw_ref, "ber_mean": mean(to_ref),
                            "pair_mean": mean(pair), "unstable_frac": unstable / nbits}
        if csv_path:
            with open(csv_path, "w") as f:
                f.write("bit_index,address,bit_in_word,p_one,ref\n")
                base = int(st, 16)
                for i, p in enumerate(p1):
                    f.write(f"{i},{base + 4 * (i // 32):#010x},{i % 32},{p:.4f},{ref[i]}\n")
            out(f"  per-bit CSV written to {csv_path}")
    return result


def cmd_analyze(args):
    recs = []
    for p in args.jsonl:
        recs.extend(load_jsonl(p))
    if args.only:
        recs = [r for r in recs if r.get("label") in set(args.only) | {args.ref_label}]
    recs = [r for r in recs if r.get("label") != "unsolicited" or args.include_unsolicited]
    recs = dedupe(recs)
    analyze(recs, ref_label=args.ref_label, csv_path=args.csv)


def cmd_export(args):
    recs = [r for r in load_jsonl(args.jsonl) if r.get("framing_ok") and r.get("label") == args.label]
    if not recs:
        sys.exit("no matching dumps")
    with open(args.out, "wb") as f:
        if args.all:
            for r in recs:
                f.write(bytes(words_to_bits(r["words"])))
        else:
            rb = [words_to_bits(r["words"]) for r in recs]
            ref = [1 if sum(c) * 2 > len(rb) else 0 for c in zip(*rb)]
            f.write(bytes(ref))
    print(f"Wrote byte-per-bit file {args.out} (use: ea_non_iid -v {args.out} 1). "
          "Sample count is far below 800-90B's 1M recommendation: indicator only.")



# --------------------------------------------------------------------------- fuzzy-extractor simulation
def cmd_fe_sim(args):
    """Empirical check of a repetition(r) + BCH(n, k, t) code-offset design on real dumps.
    No BCH decoding is needed: a block fails exactly when the number of inner (repetition-decoded)
    bit errors exceeds t. Each disjoint segment of the window is an independent trial set."""
    recs = []
    for pth in args.jsonl:
        recs.extend(load_jsonl(pth))
    recs = [r for r in recs if r.get("framing_ok") and r.get("label") in set(args.labels)]
    recs = dedupe(recs)
    if len(recs) < 3:
        sys.exit("need >= 3 dumps")
    starts = {r["start"] for r in recs}
    if len(starts) != 1:
        sys.exit(f"dumps from several windows {starts}; filter with --labels")
    bits = [words_to_bits(r["words"]) for r in recs]
    labels = [r["label"] for r in recs]
    nb = len(bits[0])
    r_, n_, t_, b_ = args.rep, args.n, args.t, args.blocks
    seg = r_ * n_ * b_
    if seg > nb:
        sys.exit(f"design needs {seg} raw bits, window has {nb}")
    nseg = nb // seg
    print(f"Design: repetition-{r_} + BCH(n={n_}, t={t_}) x {b_} blocks = {seg} raw bits; "
          f"{nseg} disjoint segment(s) in this {nb}-bit window; {len(bits)} dumps")

    if args.enroll.startswith("majority:"):
        k = int(args.enroll.split(":")[1])
        enroll_sets = [list(range(k))]
    else:
        k = 1
        enroll_sets = [[i] for i in range(min(args.single_trials, len(bits)))]
    print(f"Enrollment: {args.enroll} ({len(enroll_sets)} enrollment(s)); queries = all other dumps\n")

    trials = fails = 0
    worst = 0
    inner_err = inner_tot = 0
    per_label_worst = {}
    for es in enroll_sets:
        eset = set(es)
        for sgi in range(nseg):
            o = sgi * seg
            if len(es) == 1:
                ref = bits[es[0]][o:o + seg]
            else:
                ref = [1 if sum(bits[i][o + j] for i in es) * 2 > len(es) else 0 for j in range(seg)]
            for qi, q in enumerate(bits):
                if qi in eset:
                    continue
                qs = q[o:o + seg]
                inner = []
                for g in range(0, seg, r_):
                    e = sum(1 for j in range(g, g + r_) if qs[j] != ref[j])
                    inner.append(1 if e * 2 > r_ else 0)
                inner_err += sum(inner)
                inner_tot += len(inner)
                for bi in range(b_):
                    ne = sum(inner[bi * n_:(bi + 1) * n_])
                    trials += 1
                    worst = max(worst, ne)
                    lab = labels[qi]
                    per_label_worst[lab] = max(per_label_worst.get(lab, 0), ne)
                    if ne > t_:
                        fails += 1
    p_in = inner_err / inner_tot
    print(f"Block trials: {trials}   failures (errors > t={t_}): {fails}")
    print(f"Worst block errors seen: {worst} of t={t_}  (margin {t_ - worst})")
    print("Worst per query label: " + ", ".join(f"{k_}={v}" for k_, v in sorted(per_label_worst.items())))
    print(f"Observed inner (post-repetition) bit error rate: {p_in:.5f}")
    from math import comb
    tail = sum(comb(n_, i) * p_in ** i * (1 - p_in) ** (n_ - i) for i in range(t_ + 1, n_ + 1))
    print(f"Binomial block-failure estimate at that inner rate: {max(tail, 0):.2e} per block, "
          f"{min(1.0, max(tail, 0) * b_):.2e} per key")
    print("Caveat: room/warm data only; temperature extremes and aging not covered.")

# --------------------------------------------------------------------------- selftest
def _fake_dump_lines(words, start=0x3FCF1000, rst="0x1 (POWERON)"):
    lines = [f"ESP-ROM:esp32s3-20210327", f"rst:{rst},boot:0x8 (SPI_FAST_FLASH_BOOT)",
             "[PUF_HOOK] Diagnostic hook bootloader_before_init executed (Target: 0x3FCF1000)"]
    end = start + 4 * len(words)
    lines.append(f"--- BEGIN PUF DIAGNOSTIC DUMP: 0x{start:08X} - 0x{end:08X} ({len(words)} WORDS) ---")
    s = x = 0
    for i in range(0, len(words), 4):
        w = words[i:i + 4]
        lines.append(f"[{start + 4 * i:08X}] " + " ".join(f"{v:08X}" for v in w))
        for v in w:
            s = (s + v) & M32
            x ^= v
    lines.append(f"--- END PUF DIAGNOSTIC DUMP (SUM={s:08X} XOR={x:08X}) ---")
    lines.append("I (31) boot: ESP-IDF v6.1 2nd stage bootloader")
    return lines


def cmd_selftest(_args):
    import random
    rng = random.Random(1234)
    nwords = 64
    nbits = nwords * 32
    # "silicon": per-cell skew; most cells strongly biased, ~10% weak
    skew = []
    for _ in range(nbits):
        if rng.random() < 0.10:
            skew.append(rng.uniform(0.2, 0.8))
        else:
            skew.append(0.98 if rng.random() < 0.55 else 0.02)

    def sample(noise=1.0):
        bits = [1 if rng.random() < (p if noise else round(p)) else 0 for p in skew]
        return [sum(bits[w * 32 + b] << b for b in range(32)) for w in range(nwords)]

    log = []
    for _ in range(6):
        log += _fake_dump_lines(sample())
    last = sample()
    log += _fake_dump_lines(last)
    tap = list(last)
    tap[0] ^= 0x1
    log += _fake_dump_lines(tap)  # warm: nearly identical to previous
    # a corrupted dump (dropped row) must be rejected
    bad = _fake_dump_lines(sample())
    del bad[5]
    log += bad

    p = DumpParser()
    dumps = [d for d in (p.feed(l) for l in log) if d]
    assert len(dumps) == 9, len(dumps)
    for d in dumps[:8]:
        assert d["framing_ok"], d["problems"]
    assert not dumps[8]["framing_ok"], "corrupt dump not detected"
    recs = []
    for i, d in enumerate(dumps):
        r = dict(d)
        r["label"] = "cold_h" if i < 7 else ("en_tap" if i == 7 else "cold_h")
        r["captured_at"] = f"2026-01-01T00:00:{i:02d}"
        recs.append(r)
    lines = []
    res = analyze(recs, out=lines.append)
    print("\n".join(lines))
    v = list(res.values())[0]["verdict"]
    assert v == "PUF_CANDIDATE_PASS", v

    # scrubbed window must be flagged
    z = []
    for _ in range(3):
        z += _fake_dump_lines([0] * nwords)
    p = DumpParser()
    zd = [dict(d, label="cold_h", captured_at="x") for d in (p.feed(l) for l in z) if d]
    res = analyze(zd, out=lambda *_: None)
    assert list(res.values())[0]["verdict"] == "SCRUBBED"
    # deterministic fill must be flagged
    fill = [0xA5A5A5A5 ^ i for i in range(nwords)]
    z = []
    for _ in range(3):
        z += _fake_dump_lines(fill)
    p = DumpParser()
    zd = [dict(d, label="cold_h", captured_at="x") for d in (p.feed(l) for l in z) if d]
    res = analyze(zd, out=lambda *_: None)
    assert list(res.values())[0]["verdict"] == "DETERMINISTIC"
    print("\nSELFTEST PASSED")


# --------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def meta_args(p, required=True):
        p.add_argument("--label", required=required, help="cold_h | en_hold_<N>s | en_tap | other")
        p.add_argument("--off-time", type=float, default=10.0, help="cold_h: seconds unplugged (default 10)")
        p.add_argument("--temp", type=float, default=None, help="ambient temperature in C, if known")
        p.add_argument("--note", default="")
        p.add_argument("--bootloader-tag", default="", help="e.g. git hash + PUF_DIAG_ENABLE_READ=1")

    p = sub.add_parser("capture")
    p.add_argument("--port", help="serial port to open (NOT usable on the macOS/CH343 setup: use parse-log)")
    p.add_argument("--baud", type=int, default=115200)
    p.add_argument("--dtr", type=int, choices=(0, 1), default=0, help="--port mode: DTR state set before open")
    p.add_argument("--rts", type=int, choices=(0, 1), default=0, help="--port mode: RTS state set before open")
    p.add_argument("--out", required=True, help="JSONL file (appended)")
    p.add_argument("--count", type=int, default=5)
    p.add_argument("--timeout", type=float, default=30.0, help="seconds to wait for a dump per cycle")
    p.add_argument("--settle", type=float, default=3.0, help="seconds to keep logging after each dump")
    p.add_argument("--get-ready", type=float, default=3.0, help="en_hold: countdown before 'press and hold'")
    p.add_argument("--keep-going", action="store_true", help="continue after a missed cycle")
    p.add_argument("--plug-settle", type=float, default=0.3,
                   help="cold_h: seconds to wait after the port appears before opening it")
    p.add_argument("--line-fix", action="store_true",
                   help="cold_h: close/reopen + DTR/RTS sequence before RESET release (experimental)")
    p.add_argument("--plan", help="several blocks in one session, e.g. en_hold_30s:3,en_hold_10s:5,en_tap:3")
    meta_args(p, required=False)
    p.set_defaults(fn=cmd_capture)

    p = sub.add_parser("parse-log")
    p.add_argument("log")
    p.add_argument("--out", required=True)
    meta_args(p)
    p.set_defaults(fn=cmd_parse_log)

    p = sub.add_parser("analyze")
    p.add_argument("jsonl", nargs="+")
    p.add_argument("--ref-label", default="cold_h")
    p.add_argument("--only", nargs="*", help="restrict to these labels (plus the ref label)")
    p.add_argument("--include-unsolicited", action="store_true")
    p.add_argument("--csv", help="write per-bit stability CSV")
    p.set_defaults(fn=cmd_analyze)

    p = sub.add_parser("export")
    p.add_argument("jsonl")
    p.add_argument("--label", default="cold_h")
    p.add_argument("--out", required=True)
    p.add_argument("--all", action="store_true", help="concatenate every dump instead of the reference")
    p.set_defaults(fn=cmd_export)

    p = sub.add_parser("fe-sim", help="empirical check of a repetition+BCH design on real dumps")
    p.add_argument("jsonl", nargs="+")
    p.add_argument("--labels", nargs="+", default=["en_tap", "en_tap_warm"])
    p.add_argument("--rep", type=int, default=5)
    p.add_argument("--n", type=int, default=511)
    p.add_argument("--t", type=int, default=24)
    p.add_argument("--blocks", type=int, default=2)
    p.add_argument("--enroll", default="single", help="single | majority:K (first K dumps)")
    p.add_argument("--single-trials", type=int, default=5, help="single: how many dumps to try as enrollment")
    p.set_defaults(fn=cmd_fe_sim)

    p = sub.add_parser("selftest")
    p.set_defaults(fn=cmd_selftest)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
