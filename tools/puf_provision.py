#!/usr/bin/env python3
"""
puf_provision.py - Track A1 host provisioning for the SRAM PUF helper record (signature v2).

Runs on the developer Mac. Needs `cryptography` (installed with esptool) and, for the NVS image,
ESP-IDF's NVS generator (`pip install esp-idf-nvs-partition-gen`, or $IDF_PATH with the IDF env active).
This tool never opens the serial port: you capture the log with miniterm and flash with esptool.

Signed message (PQC_PUF_UPGRADE_PLAN.md 3.6), raw r||s appended to the 711-byte body -> 775-byte record:
    ECDSA-P256-SHA256(provisioning key, "secure-iot/puf-record/v2" || base_MAC(6) || hwid || body)

Subcommands
  keygen  [--priv ~/secure-iot-keys/provisioning_p256.pem] [--pub keys/provisioning_public.pem]
          [--header esp32s3/secure_iot_device/main/provisioning_public_key.h]   (run from the repo root)
          creates the key only if missing; always rewrites the public PEM + header from it
  header  --pub keys/provisioning_public.pem --out .../provisioning_public_key.h
  sign    --log run.log [--key ~/secure-iot-keys/provisioning_p256.pem] [--mac AA:BB:..] --out record.bin
  verify  --record record.bin --pub keys/provisioning_public.pem --mac AA:BB:..
  nvs     --record record.bin --out puf_nvs.bin [--variant good|unsigned|tampered]
  selftest                                  temp keys only, nothing written outside a temp dir

Key files (shared convention with Track B's gen_headers.py, which writes byte-identical outputs):
  private  ~/secure-iot-keys/provisioning_p256.pem   PKCS8 PEM, unencrypted, chmod 600, dir 700, outside the repo
  public   keys/provisioning_public.pem              SubjectPublicKeyInfo PEM (mirrors vendor_public.pem)
  header   provisioning_public_key.h                 same layout as vendor_public_key.h
"""

import argparse
import csv
import hashlib
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fe_reference as fe  # noqa: E402

BODY_LEN = 711
RECORD_LEN = BODY_LEN + fe.SIG_LEN            # 775
NVS_NS, NVS_KEY = "puf", "helper"             # puf_device.c
NVS_OFFSET, NVS_SIZE = 0x9000, 0x6000         # partitions.csv
DEFAULT_PRIV = os.path.join(os.environ.get("SECURE_IOT_KEYDIR") or "~/secure-iot-keys", "provisioning_p256.pem")
DEFAULT_PUB = "keys/provisioning_public.pem"
DEFAULT_HDR = "esp32s3/secure_iot_device/main/provisioning_public_key.h"
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


# ------------------------------------------------------------------ keys
def pub_raw65(pub):
    from cryptography.hazmat.primitives import serialization
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def key_id(raw65):
    return hashlib.sha256(raw65).hexdigest()[:16]


def c_header(raw65):
    """Same layout as main/vendor_public_key.h. Track B's gen_headers.py writes the identical bytes."""
    lines = []
    for i in range(0, len(raw65), 8):
        chunk = ", ".join(f"0x{b:02x}" for b in raw65[i:i + 8])
        lines.append("    " + chunk + ("," if i + 8 < len(raw65) else ""))
    return ("#ifndef PROVISIONING_PUBLIC_KEY_H\n#define PROVISIONING_PUBLIC_KEY_H\n#include <stdint.h>\n"
            f"static const uint8_t provisioning_public_key[{len(raw65)}] = {{\n" + "\n".join(lines)
            + "\n};\n#endif\n")


def load_pub(path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    pub = serialization.load_pem_public_key(open(path, "rb").read())
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp256r1":
        sys.exit(f"{path}: not a P-256 public key")
    return pub


def cmd_keygen(args):
    """Create the provisioning key if it does not exist; always (re)write the public PEM and C header
    from the private key. Never overwrites an existing private key."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    priv_p = os.path.expanduser(args.priv)
    d = os.path.dirname(os.path.abspath(priv_p))
    os.makedirs(d, mode=0o700, exist_ok=True)
    os.chmod(d, 0o700)
    if os.path.exists(priv_p):
        key = serialization.load_pem_private_key(open(priv_p, "rb").read(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
            sys.exit(f"{priv_p} exists but is not a P-256 key")
        print(f"private key : {priv_p} exists, reusing it (not overwritten)")
    else:
        key = ec.generate_private_key(ec.SECP256R1())
        pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
        fd = os.open(priv_p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(pem)
        print(f"private key : {priv_p} (new; chmod 600, dir 700; never commit, never share)")
    os.chmod(priv_p, stat.S_IRUSR | stat.S_IWUSR)
    pub = key.public_key()
    for path in (args.pub, args.header):
        if os.path.dirname(path):
            os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(args.pub, "wb") as f:
        f.write(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    raw = pub_raw65(pub)
    with open(args.header, "w") as f:
        f.write(c_header(raw))
    print(f"public key  : {args.pub}")
    print(f"C header    : {args.header}")
    print(f"key_id      : {key_id(raw)}   (SHA-256 of the 65-byte point, first 8 bytes)")


def cmd_header(args):
    raw = pub_raw65(load_pub(args.pub))
    with open(args.out, "w") as f:
        f.write(c_header(raw))
    print(f"wrote {args.out} (key_id {key_id(raw)})")


# ------------------------------------------------------------------ log parsing
def parse_log(path):
    """Returns (bodies, macs) in log order. Accepts miniterm output with \\r, ANSI colours, prefixes."""
    bodies, macs, cur = [], [], None
    with open(path, "r", errors="replace") as f:
        for line in f:
            line = ANSI.sub("", line).replace("\r", "").strip()
            m = re.search(r"\[PUF_MAC\]\s+([0-9A-Fa-f:]{17})", line)
            if m:
                macs.append(fe.parse_mac(m.group(1)))
                continue
            i = line.find("[PUF_BODY]")
            if i < 0:
                continue
            rest = line[i + len("[PUF_BODY]"):].strip()
            if rest.startswith("BEGIN"):
                cur = ""
            elif rest.startswith("END"):
                if cur is not None:
                    try:
                        b = bytes.fromhex(cur)
                    except ValueError:
                        b = b""
                    if len(b) == BODY_LEN:
                        bodies.append(b)
                    else:
                        print(f"warning: skipped a truncated/garbled [PUF_BODY] block ({len(cur)} hex chars)")
                cur = None
            elif cur is not None:
                cur += rest
    return bodies, macs


def check_body(body, hwid):
    h = fe.FuzzyExtractor.parse(body + b"\0" * fe.SIG_LEN)
    want = (5, 9, 24, 2, 5110, 304)
    got = (h["rep"], h["m"], h["t"], h["blocks"], h["nbits"], h["k"])
    if got != want:
        sys.exit(f"body parameters {got} != expected {want}")
    if h["window_addr"] != fe.DEFAULT_WINDOW:
        sys.exit(f"body window 0x{h['window_addr']:08X} != 0x{fe.DEFAULT_WINDOW:08X}")
    return h


def pick(items, index, what):
    uniq = []
    for it in items:
        if it not in uniq:
            uniq.append(it)
    if not uniq:
        return None
    if len(uniq) == 1:
        return uniq[0]
    if index is None:
        lines = "\n".join(f"  [{i}] {u.hex()[:48]}..." for i, u in enumerate(uniq))
        sys.exit(f"log has {len(uniq)} DIFFERENT {what} values; choose one with --index:\n{lines}\n"
                 "(the record stored in NVS is the one printed by the most recent boot)")
    return uniq[index]


def mac_str(mac):
    return ":".join(f"{b:02x}" for b in mac)


# ------------------------------------------------------------------ sign / verify
def cmd_sign(args):
    from cryptography.hazmat.primitives import serialization
    bodies, macs = parse_log(args.log)
    body = pick(bodies, args.index, "[PUF_BODY]")
    if body is None:
        sys.exit("no complete [PUF_BODY] BEGIN 711 ... END block in the log")
    check_body(body, args.hwid)
    log_mac = pick(macs, None, "[PUF_MAC]")
    if args.mac:
        mac = fe.parse_mac(args.mac)
        if log_mac is not None and log_mac != mac:
            sys.exit(f"--mac {mac_str(mac)} differs from the device's [PUF_MAC] {mac_str(log_mac)}: refusing")
    elif log_mac is not None:
        mac = log_mac
    else:
        sys.exit("no [PUF_MAC] line in the log: pass --mac from `esptool read-mac`")
    if os.path.abspath(args.key).startswith("/mnt/") or "/project-files" in os.path.abspath(args.key):
        print("warning: the private key looks like it lives in a shared folder; keep it on this Mac only")
    record = fe.sign_record(body, args.hwid, mac, os.path.expanduser(args.key))
    key = serialization.load_pem_private_key(open(os.path.expanduser(args.key), "rb").read(), password=None)
    pub = key.public_key()
    tmp_pub = None
    try:
        with tempfile.NamedTemporaryFile("wb", suffix=".pem", delete=False) as t:
            t.write(pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
            tmp_pub = t.name
        assert fe.verify_record(record, args.hwid, mac, tmp_pub), "self-verify failed"
    finally:
        if tmp_pub:
            os.unlink(tmp_pub)
    if args.pub:
        if pub_raw65(load_pub(args.pub)) != pub_raw65(pub):
            sys.exit(f"--pub {args.pub} does not match the private key")
    assert len(record) == RECORD_LEN
    with open(args.out, "wb") as f:
        f.write(record)
    print(f"signed 775-byte record -> {args.out}")
    print(f"  MAC     {mac_str(mac)}   hwid {args.hwid}   key_id {key_id(pub_raw65(pub))}")
    print(f"  salt    {body[24:32].hex()}...   (public)")
    print(f"  sha256  {hashlib.sha256(record).hexdigest()}")


def cmd_verify(args):
    rec = open(args.record, "rb").read()
    if len(rec) != RECORD_LEN:
        sys.exit(f"record is {len(rec)} bytes, expected {RECORD_LEN}")
    check_body(rec[:BODY_LEN], args.hwid)
    mac = fe.parse_mac(args.mac)
    ok = fe.verify_record(rec, args.hwid, mac, args.pub)
    print(f"signature v2 for MAC {mac_str(mac)}, hwid {args.hwid}: {'VALID' if ok else 'INVALID'}")
    sys.exit(0 if ok else 1)


# ------------------------------------------------------------------ NVS image
def find_nvs_gen():
    try:
        import esp_idf_nvs_partition_gen  # noqa: F401
        return [sys.executable, "-m", "esp_idf_nvs_partition_gen"]
    except ImportError:
        pass
    idf = os.environ.get("IDF_PATH")
    if idf:
        p = os.path.join(idf, "components", "nvs_flash", "nvs_partition_generator", "nvs_partition_gen.py")
        if os.path.exists(p):
            return [sys.executable, p]
    return None


def build_nvs(record, out, size):
    gen = find_nvs_gen()
    if not gen:
        sys.exit("NVS generator not found: `pip install esp-idf-nvs-partition-gen`, or run inside the IDF env")
    with tempfile.TemporaryDirectory() as td:
        rec_p = os.path.join(td, "record.bin")
        csv_p = os.path.join(td, "puf_nvs.csv")
        with open(rec_p, "wb") as f:
            f.write(record)
        with open(csv_p, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["key", "type", "encoding", "value"])
            w.writerow([NVS_NS, "namespace", "", ""])
            w.writerow([NVS_KEY, "file", "binary", rec_p])
        r = subprocess.run(gen + ["generate", csv_p, out, hex(size)], capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"NVS generator failed:\n{r.stdout}\n{r.stderr}")
    img = open(out, "rb").read()
    if len(img) != size or record not in img:
        sys.exit("generated NVS image does not contain the record contiguously; do not flash it")
    return img


def cmd_nvs(args):
    rec = bytearray(open(args.record, "rb").read())
    if len(rec) != RECORD_LEN:
        sys.exit(f"record is {len(rec)} bytes, expected {RECORD_LEN}")
    if args.variant == "unsigned":
        rec[BODY_LEN:] = b"\0" * fe.SIG_LEN            # negative test: require_signed must refuse
    elif args.variant == "tampered":
        rec[400] ^= 0x01                               # one helper-data bit, signature unchanged
    build_nvs(bytes(rec), args.out, args.size)
    print(f"NVS image ({args.variant}) -> {args.out}  [{args.size:#x} bytes, ns '{NVS_NS}' key '{NVS_KEY}']")
    print("This image REPLACES the whole nvs partition (IDF recreates Wi-Fi/PHY data on boot). Flash with:")
    print(f"  $PY -m esptool --chip esp32s3 -p $UART_PORT -b 230400 --before default-reset --after no-reset "
          f"write-flash {NVS_OFFSET:#x} {args.out}")


# ------------------------------------------------------------------ selftest
def cmd_selftest(_args):
    import json
    import random
    print("Track A1 provisioning selftest (temporary keys in a temp dir; nothing else is written)")
    fx = fe.FuzzyExtractor()
    rng = random.Random(7)
    R = [rng.getrandbits(1) for _ in range(fx.nbits)]
    body, _ = fx.enroll(R, os.urandom)
    mac_a, mac_b = fe.TV_MAC_A, fe.TV_MAC_B
    with tempfile.TemporaryDirectory() as td:
        kd = os.path.join(td, "home", "secure-iot-keys")
        priv = os.path.join(kd, "provisioning_p256.pem")
        pub = os.path.join(td, "repo", "keys", "provisioning_public.pem")
        hdr_p = os.path.join(td, "repo", "main", "provisioning_public_key.h")
        a = argparse.Namespace(priv=priv, pub=pub, header=hdr_p)
        cmd_keygen(a)
        assert stat.S_IMODE(os.stat(priv).st_mode) == 0o600 and stat.S_IMODE(os.stat(kd).st_mode) == 0o700
        first = open(priv, "rb").read()
        hdr = open(hdr_p).read()
        cmd_keygen(a)
        assert open(priv, "rb").read() == first and open(hdr_p).read() == hdr, "keygen must reuse the key"
        print("ok: keygen is idempotent (private key never overwritten, header byte-identical)")
        assert hdr.startswith("#ifndef PROVISIONING_PUBLIC_KEY_H\n") and "provisioning_public_key[65] = {\n    0x04," in hdr
        cmd_header(argparse.Namespace(pub=pub, out=hdr_p + ".2"))
        assert open(hdr_p + ".2").read() == hdr
        print("ok: header from public PEM == header from keygen")
        # a miniterm-style log with ANSI colours and \r\n, two identical boots
        log = os.path.join(td, "run.log")
        with open(log, "w") as f:
            for _ in range(2):
                f.write("\x1b[0;33mW (412) PUF: helper record is UNSIGNED (development only)\x1b[0m\r\n")
                f.write(f"[PUF_MAC] {mac_str(mac_a)}\r\n[PUF_BODY] BEGIN 711\r\n")
                hx = body.hex()
                for i in range(0, len(hx), 96):
                    f.write(f"[PUF_BODY] {hx[i:i + 96]}\r\n")
                f.write("[PUF_BODY] END\r\n")
        out = os.path.join(td, "record.bin")
        cmd_sign(argparse.Namespace(log=log, index=None, mac=None, key=priv, pub=pub, hwid=fe.DEFAULT_HWID, out=out))
        rec = open(out, "rb").read()
        assert len(rec) == RECORD_LEN and rec[:BODY_LEN] == body
        assert fe.verify_record(rec, fe.DEFAULT_HWID, mac_a, pub), "MAC A"
        print("ok: signed for MAC A verifies on MAC A")
        assert not fe.verify_record(rec, fe.DEFAULT_HWID, mac_b, pub)
        print("ok: record signed for MAC A refused on MAC B")
        assert not fe.verify_record(rec, "ESP32-S3-OTHER", mac_a, pub)
        print("ok: other hwid refused")
        t = bytearray(rec); t[400] ^= 1
        assert not fe.verify_record(bytes(t), fe.DEFAULT_HWID, mac_a, pub)
        print("ok: tampered body refused")
        o = os.path.join(td, "other")
        cmd_keygen(argparse.Namespace(priv=os.path.join(o, "p.pem"), pub=os.path.join(o, "pub.pem"),
                                      header=os.path.join(o, "h.h")))
        assert not fe.verify_record(rec, fe.DEFAULT_HWID, mac_a, os.path.join(o, "pub.pem"))
        print("ok: other provisioning key refused")
        try:
            cmd_sign(argparse.Namespace(log=log, index=None, mac=mac_str(mac_b), key=priv, pub=None,
                                        hwid=fe.DEFAULT_HWID, out=out))
            raise AssertionError("signed with a MAC that contradicts the log")
        except SystemExit:
            print("ok: --mac that contradicts [PUF_MAC] refused")
        # v1 message (hwid || body) must not verify under v2
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
        k = serialization.load_pem_private_key(open(priv, "rb").read(), password=None)
        r_, s_ = decode_dss_signature(k.sign(fe.DEFAULT_HWID.encode() + body, ec.ECDSA(hashes.SHA256())))
        v1 = body + r_.to_bytes(32, "big") + s_.to_bytes(32, "big")
        assert not fe.verify_record(v1, fe.DEFAULT_HWID, mac_a, pub)
        print("ok: old v1-style signature (hwid||body) refused by v2 check")
        # C-vector cross check: message hash for the synthetic vector body
        vj = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fe_vectors_a1.json")
        if os.path.exists(vj):
            v = json.load(open(vj))
            m = fe.record_msg_v2(bytes.fromhex(v["record_body"]), v["hwid"], bytes.fromhex(v["record_mac_a"]))
            assert hashlib.sha256(m).hexdigest() == v["record_msg_v2_sha256_mac_a"]
            print("ok: v2 message hash matches fe_vectors_a1.json (same value the C mock test checks)")
        if find_nvs_gen():
            img = os.path.join(td, "nvs.bin")
            build_nvs(rec, img, NVS_SIZE)
            print(f"ok: NVS image {NVS_SIZE:#x} B built, record stored contiguously")
        else:
            print("skip: NVS generator not installed (pip install esp-idf-nvs-partition-gen)")
    print("\nPROVISION SELFTEST PASSED")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("keygen")
    p.add_argument("--priv", default=DEFAULT_PRIV)
    p.add_argument("--pub", default=DEFAULT_PUB)
    p.add_argument("--header", default=DEFAULT_HDR)
    p.set_defaults(fn=cmd_keygen)
    p = sub.add_parser("header"); p.add_argument("--pub", required=True); p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_header)
    p = sub.add_parser("sign")
    p.add_argument("--log", required=True, help="miniterm log with [PUF_BODY] (and [PUF_MAC]) lines")
    p.add_argument("--key", default=DEFAULT_PRIV, help="provisioning private PEM (on this Mac only)")
    p.add_argument("--pub", help="optional: check the private key matches this public PEM")
    p.add_argument("--mac", help="base MAC from `esptool read-mac`; default: the log's [PUF_MAC]")
    p.add_argument("--index", type=int, help="which body, if the log has several different ones")
    p.add_argument("--hwid", default=fe.DEFAULT_HWID)
    p.add_argument("--out", required=True)
    p.set_defaults(fn=cmd_sign)
    p = sub.add_parser("verify")
    p.add_argument("--record", required=True); p.add_argument("--pub", required=True)
    p.add_argument("--mac", required=True); p.add_argument("--hwid", default=fe.DEFAULT_HWID)
    p.set_defaults(fn=cmd_verify)
    p = sub.add_parser("nvs")
    p.add_argument("--record", required=True); p.add_argument("--out", required=True)
    p.add_argument("--variant", choices=["good", "unsigned", "tampered"], default="good")
    p.add_argument("--size", type=lambda x: int(x, 0), default=NVS_SIZE)
    p.set_defaults(fn=cmd_nvs)
    p = sub.add_parser("selftest"); p.set_defaults(fn=cmd_selftest)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
