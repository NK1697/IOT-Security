#!/usr/bin/env python3
"""
register_device.py - Track B3: device registry (SQLite) for the PQC OTA server.

Registration is one-time and over serial, never over the network (plan I1 step 2). Sources for ek_static:
  --log FILE         serial log captured from firmware built with PQC_PROVISION=1. Format (Track A3 prints it):
                         [PQC_EK] BEGIN 800
                         [PQC_EK] <64 hex chars>          (25 lines, 32 bytes each; any chunking is accepted)
                         [PQC_EK] END device_id=<32 hex>
                     Anything before "[PQC_EK]" on a line (ESP log prefix, timestamps, ANSI colours) is ignored.
  --ek-hex HEX / --ek-file FILE (raw 800 B)
  --mock-kdev HEX    derive from a mock K_dev exactly as plan section 2 (B4 mock client: 42 repeated 32 times)

Checks on import: 800 bytes; FIPS 203 section 7.2 encapsulation-key modulus check (every 12-bit coefficient
< q = 3329, i.e. ByteEncode12(ByteDecode12(ek)) == ek); device_id recomputed as
SHA-256("secure-iot/devid/v1" || ek)[0:16] and compared to the printed one; a liboqs test encapsulation.

  python register_device.py add --log boot.log --mac 8c:bf:ea:73:6e:28 --fingerprint e2db2c5068053172
  python register_device.py add --mock-kdev 4242...42 --mac 02:00:00:00:00:01
  python register_device.py list
  python register_device.py set-status <device_id hex> revoked|active
"""

import argparse
import datetime
import os
import re
import sqlite3
import sys

import pqc_common as P

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_DB = os.environ.get("SECURE_IOT_REGISTRY_DB") or os.path.join(HERE, "state", "registry.sqlite3")  # git-ignored
MLKEM_Q = 3329
ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
    device_id   BLOB PRIMARY KEY,
    ek_static   BLOB NOT NULL,
    mac         TEXT,
    fingerprint TEXT,
    status      TEXT NOT NULL DEFAULT 'active',
    max_ver     INT  NOT NULL DEFAULT 0,
    enrolled_at TEXT,
    last_seen   TEXT
);
CREATE TABLE IF NOT EXISTS hs_failures(
    device_id BLOB, at TEXT, reason TEXT
);
"""


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def open_db(path=DEFAULT_DB):
    d = os.path.dirname(os.path.abspath(path))
    os.makedirs(d, exist_ok=True)
    db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
    db.executescript(SCHEMA)
    return db


def ek_modulus_ok(ek: bytes) -> bool:
    """FIPS 203 7.2 check on the 768-byte t_hat part (k = 2 for ML-KEM-512); rho (last 32 B) is free."""
    if len(ek) != P.MLKEM512_EK:
        return False
    t = ek[:384 * 2]
    for i in range(0, len(t), 3):
        b0, b1, b2 = t[i], t[i + 1], t[i + 2]
        if (b0 | (b1 & 0x0F) << 8) >= MLKEM_Q or (b1 >> 4 | b2 << 4) >= MLKEM_Q:
            return False
    return True


def validate_ek(ek: bytes, printed_device_id: bytes = None) -> bytes:
    if len(ek) != P.MLKEM512_EK:
        raise ValueError("ek_static must be 800 bytes, got %d" % len(ek))
    if not ek_modulus_ok(ek):
        raise ValueError("ek_static fails the FIPS 203 modulus check (coefficient >= q)")
    P.mlkem_encaps(ek)                       # liboqs performs the same check; raises if it refuses
    did = P.device_id_from_ek(ek)
    if printed_device_id is not None and did != printed_device_id:
        raise ValueError("device_id printed by the device (%s) != SHA-256(label||ek)[0:16] (%s)"
                         % (printed_device_id.hex(), did.hex()))
    return did


def parse_pqc_ek_log(text: str):
    text = ANSI.sub("", text)
    hexbuf, printed, state, last = [], None, "before", None
    for line in text.splitlines():
        i = line.find("[PQC_EK]")
        if i < 0:
            continue
        rest = line[i + len("[PQC_EK]"):].strip()
        if rest.startswith("BEGIN"):
            hexbuf, printed, state = [], None, "in"
        elif rest.startswith("END"):
            if state == "in":
                m = re.search(r"device_id=([0-9a-fA-F]{32})", rest)
                printed = bytes.fromhex(m.group(1)) if m else None
                state = "done"           # keep scanning: the LAST complete block wins
                last = (bytes.fromhex("".join(hexbuf)), printed)
        elif state == "in":
            if not re.fullmatch(r"[0-9a-fA-F\s]+", rest):
                raise ValueError("unexpected text inside [PQC_EK] block: %r" % rest[:60])
            hexbuf.append(re.sub(r"\s", "", rest))
    if last is None:
        raise ValueError("no complete [PQC_EK] BEGIN ... END block found")
    return last


def add_device(db, ek, mac=None, fingerprint=None, replace=False):
    did = validate_ek(ek)
    row = db.execute("SELECT ek_static FROM devices WHERE device_id=?", (did,)).fetchone()
    if row and not replace:
        if bytes(row[0]) == ek:
            return did, "already registered (unchanged)"
        raise ValueError("device_id %s exists with a different ek (impossible unless hash collision)" % did.hex())
    db.execute("INSERT OR REPLACE INTO devices(device_id, ek_static, mac, fingerprint, status, max_ver, enrolled_at,"
               " last_seen) VALUES(?,?,?,?, 'active', COALESCE((SELECT max_ver FROM devices WHERE device_id=?),0),"
               " ?, NULL)", (did, ek, mac, fingerprint, did, now()))
    return did, "registered"


def get_device(db, device_id: bytes):
    r = db.execute("SELECT device_id, ek_static, mac, fingerprint, status, max_ver, enrolled_at, last_seen "
                   "FROM devices WHERE device_id=?", (device_id,)).fetchone()
    if not r:
        return None
    keys = ("device_id", "ek_static", "mac", "fingerprint", "status", "max_ver", "enrolled_at", "last_seen")
    d = dict(zip(keys, r))
    d["device_id"], d["ek_static"] = bytes(d["device_id"]), bytes(d["ek_static"])
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", default=DEFAULT_DB)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("add")
    src = a.add_mutually_exclusive_group(required=True)
    src.add_argument("--log")
    src.add_argument("--ek-hex")
    src.add_argument("--ek-file")
    src.add_argument("--mock-kdev", help="64 hex chars; derive ek_static as in plan section 2")
    a.add_argument("--mac")
    a.add_argument("--fingerprint")
    a.add_argument("--replace", action="store_true")
    sub.add_parser("list")
    s = sub.add_parser("set-status")
    s.add_argument("device_id")
    s.add_argument("status", choices=["active", "revoked"])
    args = ap.parse_args()
    db = open_db(args.db)

    if args.cmd == "add":
        printed = None
        try:
            if args.log:
                ek, printed = parse_pqc_ek_log(open(args.log, errors="replace").read())
            elif args.ek_hex:
                ek = bytes.fromhex(args.ek_hex)
            elif args.ek_file:
                ek = open(args.ek_file, "rb").read()
            else:
                ek, _ = P.mlkem_keypair_derand(P.kem_seed_from_kdev(bytes.fromhex(args.mock_kdev)))
            validate_ek(ek, printed)
            did, what = add_device(db, ek, args.mac, args.fingerprint, args.replace)
        except ValueError as e:
            sys.exit("register_device.py: REFUSED: %s" % e)
        print("%s: device_id %s (ek checks passed%s)" % (what, did.hex(),
                                                          ", printed device_id matches" if printed else ""))
    elif args.cmd == "list":
        for r in db.execute("SELECT hex(device_id), mac, fingerprint, status, max_ver, enrolled_at, last_seen "
                            "FROM devices ORDER BY enrolled_at"):
            print("%s  mac=%s fp=%s status=%s max_ver=%s enrolled=%s last_seen=%s" % (r[0].lower(), *r[1:]))
    elif args.cmd == "set-status":
        n = db.execute("UPDATE devices SET status=? WHERE device_id=?",
                       (args.status, bytes.fromhex(args.device_id))).rowcount
        print("updated %d device(s)" % n)
        return 0 if n else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
