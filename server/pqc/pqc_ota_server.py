#!/usr/bin/env python3
"""
pqc_ota_server.py - Track B3: PQC handshake + OTA server (plan sections 3.2-3.4), stdlib HTTP + SQLite.

Endpoints (application/octet-stream):
  POST /pqc/v1/hs/init            Msg1 ClientHello (860)  -> Msg2 ServerHello (4012) or Alert (26)
  POST /pqc/v1/hs/finish          Msg3 ClientFinished (56) -> Msg4 ServerFinished (56) or Alert
  POST /pqc/v1/s/<session_id hex> 1+ c2s records           -> 1+ s2c records or Alert

Server side of the protocol:
  hs/init   parse -> registry lookup (unknown or revoked: Alert 1) -> rate limit 3/min/device (Alert 4)
            -> ek_eph FIPS 203 check -> encaps to ek_static and ek_eph -> ML-DSA-44 sign with the online
            server key, ctx "secure-iot/hs/v1/server", over Msg1 || Msg2[0:1592] -> key schedule
  hs/finish session lookup (unknown/expired: Alert 6) -> constant-time HMAC check (Alert 3, session deleted,
            failure counted against the device) -> ServerFinished; session open
  records   strict seq, AES-256-GCM, any error: Alert 5 and the session is deleted. Idle > 300 s: Alert 6.
  CTRL_REQ  {"op":"check"}                       -> CTRL_RESP {"update":true,"ver":N,"size":S} + MANIFEST,
                                                    or {"update":false}
            {"op":"get","off":O,"max":M}         -> up to 16 FW_CHUNKs (<= 4096 B each, <= M bytes), FW_END at the end
            {"op":"report","ver":N,"state":"confirmed"} -> registry max_ver = N; CTRL_RESP {"ok":true}
  CLOSE     -> CLOSE, session deleted

Release served: <release-dir>/firmware.mf2 + firmware.bin from sign_manifest_v2.py (re-read on every check,
self-verified against the vendor public keys before it is offered).

  python pqc_ota_server.py --port 8001
"""

import argparse
import collections
import json
import os
import re
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pqc_common as P
import pqc_manifest as M
import pqc_proto as X
import register_device as R

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))
MAX_BODY = 1 << 20


class Release:
    def __init__(self, blob, image):
        self.blob, self.image = blob, image
        self.fields = M.parse_body(blob[:M.BODY_LEN])


class PqcServer:
    """Transport-independent server. rng(n) -> bytes; clock() -> seconds. Tests inject both."""

    def __init__(self, db, server_sk, release_dir, vendor_mldsa_pk=None, vendor_ecdsa_pub65=None,
                 rng=P.os_rng, clock=time.monotonic, deterministic=False, log=print,
                 test_hooks=None):
        self.db, self.sk, self.release_dir = db, server_sk, release_dir
        self.vendor_pk, self.vendor_ec = vendor_mldsa_pk, vendor_ecdsa_pub65
        self.rng, self.clock, self.det, self.log = rng, clock, deterministic, log
        self.sessions = {}
        self.hs_times = collections.defaultdict(collections.deque)
        self.lock = threading.Lock()
        self.serial = threading.RLock()     # HTTP threads are serialized: one SQLite connection, tiny traffic
        # Test-only behaviour (B4 tamper suite, and the --offer-any / --corrupt-image CLI flags for hardware tests):
        #   offer_any: offer the release even if it is not newer (malicious-server downgrade test)
        #   corrupt_image: serve an image that does not match the manifest
        self.hooks = dict(test_hooks or {})

    # ------------------------------------------------------------------ release
    def load_release(self):
        mf, bn = os.path.join(self.release_dir, "firmware.mf2"), os.path.join(self.release_dir, "firmware.bin")
        if not (os.path.exists(mf) and os.path.exists(bn)):
            return None
        rel = Release(open(mf, "rb").read(), open(bn, "rb").read())
        if self.vendor_pk is not None:      # never offer something the device will refuse for signature reasons
            try:
                M.verify_manifest(rel.blob, hardware_id=P.HARDWARE_ID, vendor_mldsa_pk=self.vendor_pk,
                                  vendor_ecdsa_pub65=self.vendor_ec, current_version=0, cross_check=False,
                                  require_ecdsa=self.vendor_ec is not None)
                M.check_image(rel.fields, rel.image)
            except M.ManifestError as e:
                self.log("  release in %s fails self-check (%s); not offering it" % (self.release_dir, e))
                return None
        return rel

    # ------------------------------------------------------------------ helpers
    def _fail(self, device_id, reason):
        self.db.execute("INSERT INTO hs_failures(device_id, at, reason) VALUES(?,?,?)", (device_id, R.now(), reason))

    def _get_session(self, sid, want_state):
        s = self.sessions.get(sid)
        if s is None:
            return None
        if self.clock() - s["last"] > X.SESSION_IDLE_S:
            del self.sessions[sid]
            return None
        if s["state"] != want_state:
            return None
        s["last"] = self.clock()
        return s

    # ------------------------------------------------------------------ hs/init
    def hs_init(self, msg1: bytes) -> bytes:
        try:
            ch = X.parse_client_hello(msg1)
        except X.ProtoError as e:
            self.log("  hs/init refused: %s" % e)
            return X.build_alert(e.alert)
        did = ch["device_id"]
        dev = R.get_device(self.db, did)
        if dev is None or dev["status"] != "active":
            self.log("  hs/init: unknown or revoked device %s" % did.hex())
            return X.build_alert(X.ALERT_UNKNOWN_DEVICE)
        with self.lock:
            q, t = self.hs_times[did], self.clock()
            while q and t - q[0] >= 60:
                q.popleft()
            if len(q) >= X.HS_PER_MINUTE:
                self.log("  hs/init: rate limit for %s" % did.hex())
                return X.build_alert(X.ALERT_RATE_LIMITED)
            q.append(t)
        if not R.ek_modulus_ok(ch["ek_eph"]):
            self._fail(did, "bad ek_eph")
            return X.build_alert(X.ALERT_BAD_RECORD)
        sid, nonce_s = self.rng(X.SID_LEN), self.rng(X.NONCE_LEN)
        ct_s, ss_s = P.mlkem_encaps_derand(dev["ek_static"], self.rng(32))
        ct_e, ss_e = P.mlkem_encaps_derand(ch["ek_eph"], self.rng(32))
        msg2 = X.build_server_hello(msg1, sid, nonce_s, ct_s, ct_e, self.sk, self.det)
        ks = X.key_schedule(msg1, msg2, ss_s, ss_e)
        with self.lock:
            self.sessions[sid] = {"device_id": did, "fw_version": ch["fw_version"], "ks": ks, "state": "hs",
                                  "last": self.clock(), "rec": None, "release": None}
        self.db.execute("UPDATE devices SET last_seen=? WHERE device_id=?", (R.now(), did))
        self.log("  hs/init: device %s fw %d -> session %s" % (did.hex(), ch["fw_version"], sid.hex()))
        return msg2

    # ------------------------------------------------------------------ hs/finish
    def hs_finish(self, msg3: bytes) -> bytes:
        try:
            sid, mac = X.parse_client_finished(msg3)
        except X.ProtoError as e:
            return X.build_alert(e.alert)
        with self.lock:
            s = self._get_session(sid, "hs")
            if s is None:
                return X.build_alert(X.ALERT_SESSION_EXPIRED, sid)
            try:
                X.server_check_client_finished(mac, s["ks"])
            except X.ProtoError:
                del self.sessions[sid]
                self._fail(s["device_id"], "bad client finished")
                self.log("  hs/finish: BAD ClientFinished for %s (clone or wrong K_dev)" % s["device_id"].hex())
                return X.build_alert(X.ALERT_BAD_FINISHED, sid)
            s["state"] = "open"
            s["rec"] = X.RecordLayer(sid, s["ks"], "server")
            ks = s["ks"]
        self.log("  hs/finish: session %s open" % sid.hex())
        return X.build_server_finished(sid, ks)

    # ------------------------------------------------------------------ records
    def records(self, sid_hex: str, body: bytes) -> bytes:
        if not re.fullmatch(r"[0-9a-f]{32}", sid_hex):
            return X.build_alert(X.ALERT_SESSION_EXPIRED)
        sid = bytes.fromhex(sid_hex)
        with self.lock:
            s = self._get_session(sid, "open")
            if s is None:
                return X.build_alert(X.ALERT_SESSION_EXPIRED, sid)
            try:
                recs = s["rec"].open_all(body)
                out = b"".join(self._handle(s, sid, t, pt) for t, pt in recs)
            except X.ProtoError as e:
                self.sessions.pop(sid, None)
                self._fail(s["device_id"], "record: %s" % e.step)
                self.log("  session %s: %s -> Alert %d" % (sid.hex(), e, e.alert or X.ALERT_BAD_RECORD))
                return X.build_alert(e.alert or X.ALERT_BAD_RECORD, sid)
            if s.get("closed"):
                self.sessions.pop(sid, None)
            return out

    def _resp(self, s, obj):
        return s["rec"].seal(X.R_CTRL_RESP, json.dumps(obj, separators=(",", ":")).encode())

    def _handle(self, s, sid, rtype, pt):
        rec = s["rec"]
        if rtype == X.R_CLOSE:
            s["closed"] = True
            return rec.seal(X.R_CLOSE, b"")
        if rtype != X.R_CTRL_REQ:
            raise X.ProtoError("rec_type", X.REC_NAMES.get(rtype, hex(rtype)), X.ALERT_BAD_RECORD)
        try:
            req = json.loads(pt.decode("utf-8"))
            op = req["op"]
        except (ValueError, KeyError, TypeError):
            raise X.ProtoError("ctrl_json", "bad CTRL_REQ", X.ALERT_BAD_RECORD)
        dev = R.get_device(self.db, s["device_id"])
        if op == "check":
            rel = self.load_release()
            floor = max(s["fw_version"], dev["max_ver"])
            if rel and (rel.fields["monotonic_version"] > floor or self.hooks.get("offer_any")):
                s["release"] = rel
                v = rel.fields["monotonic_version"]
                self.log("  session %s: offering v%d (device fw %d, max_ver %d)" % (sid.hex(), v, s["fw_version"],
                                                                                   dev["max_ver"]))
                return (self._resp(s, {"update": True, "ver": v, "size": rel.fields["fw_size"]})
                        + rec.seal(X.R_MANIFEST, rel.blob))
            return self._resp(s, {"update": False})
        if op == "get":
            rel = s["release"]
            if rel is None:
                return self._resp(s, {"error": "check first"})
            image = rel.image
            if self.hooks.get("corrupt_image"):
                image = image[:-1] + bytes([image[-1] ^ 1])
            try:
                off, mx = int(req.get("off", 0)), int(req.get("max", 65536))
            except (TypeError, ValueError):
                raise X.ProtoError("ctrl_json", "bad get", X.ALERT_BAD_RECORD)
            if not 0 <= off <= len(image) or mx <= 0:
                return self._resp(s, {"error": "bad range"})
            out, n, end = b"", 0, min(len(image), off + mx)
            while off < end and n < X.CHUNKS_PER_RESPONSE:
                chunk = image[off:min(end, off + X.FW_CHUNK_MAX)]
                out += rec.seal(X.R_FW_CHUNK, struct.pack(">I", off) + chunk)
                off += len(chunk)
                n += 1
            if off >= len(image):
                import hashlib
                out += rec.seal(X.R_FW_END, struct.pack(">I", len(image)) + hashlib.sha256(image).digest())
            return out
        if op == "report":
            ver, state = req.get("ver"), req.get("state")
            if state == "confirmed" and isinstance(ver, int) and ver > dev["max_ver"]:
                self.db.execute("UPDATE devices SET max_ver=? WHERE device_id=?", (ver, s["device_id"]))
                self.log("  device %s confirmed v%d" % (s["device_id"].hex(), ver))
            return self._resp(s, {"ok": True})
        return self._resp(s, {"error": "unknown op"})


def make_handler(server: PqcServer):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY:
                self.send_error(400)
                return
            body = self.rfile.read(n)
            with server.serial:
                out = self.dispatch(body)
            if out is None:
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def dispatch(self, body):
            if self.path == "/pqc/v1/hs/init":
                out = server.hs_init(body)
            elif self.path == "/pqc/v1/hs/finish":
                out = server.hs_finish(body)
            elif self.path.startswith("/pqc/v1/s/"):
                out = server.records(self.path[len("/pqc/v1/s/"):], body)
            else:
                return None
            return out

        def log_message(self, fmt, *args):
            server.log("%s - %s" % (self.address_string(), fmt % args))

    return Handler


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8001, help="default 8001 (the classical server keeps 8000)")
    ap.add_argument("--db", default=R.DEFAULT_DB)
    ap.add_argument("--release-dir", default=os.path.join(REPO, "server", "signed_v2"))
    ap.add_argument("--server-sk", default=P.key_path("server_mldsa_sk.bin"))
    ap.add_argument("--server-pk", default=os.path.join(REPO, "keys", "server_mldsa_pk.bin"))
    ap.add_argument("--vendor-mldsa-pk", default=os.path.join(REPO, "keys", "vendor_mldsa_pk.bin"))
    ap.add_argument("--vendor-ecdsa-pub", default=os.path.join(REPO, "keys", "vendor_public.pem"))
    t = ap.add_argument_group("TEST ONLY (hardware negative tests, A4 gate). Never use in production")
    t.add_argument("--no-self-check", action="store_true",
                   help="offer whatever is in --release-dir, even a manifest that fails verification")
    t.add_argument("--offer-any", action="store_true",
                   help="offer the release even if it is not newer than the device (downgrade test)")
    t.add_argument("--corrupt-image", action="store_true",
                   help="serve an image whose last byte differs from the manifest digest")
    a = ap.parse_args()
    from dilithium_py.ml_dsa import ML_DSA_44 as DPY
    from cryptography.hazmat.primitives import serialization
    sk = open(os.path.expanduser(a.server_sk), "rb").read()
    pk = open(a.server_pk, "rb").read()
    if DPY.pk_from_sk(sk) != pk:
        sys.exit("pqc_ota_server.py: --server-sk does not match %s (server_mldsa_pk.h)" % a.server_pk)
    vpk = open(a.vendor_mldsa_pk, "rb").read()
    vec = P.p256_raw65(serialization.load_pem_public_key(open(a.vendor_ecdsa_pub, "rb").read()))
    hooks = {"offer_any": a.offer_any, "corrupt_image": a.corrupt_image}
    if a.no_self_check:
        vpk = vec = None                    # load_release() skips verification when no vendor key is given
    tests = [n for n, on in (("--no-self-check", a.no_self_check), ("--offer-any", a.offer_any),
                             ("--corrupt-image", a.corrupt_image)) if on]
    if tests:
        bar = "!" * 78
        print("%s\n!!! TEST MODE: %s\n!!! This server will offer releases a real device must REFUSE. Never use it for\n"
              "!!! production updates. Restart without these flags afterwards.\n%s" % (bar, " ".join(tests), bar))
    srv = PqcServer(R.open_db(a.db), sk, a.release_dir, vpk, vec, test_hooks=hooks)
    rel = srv.load_release()
    print("PQC OTA server on %s:%d, server key_id %s, registry %s" % (a.host, a.port, P.key_id(pk).hex(), a.db))
    print("Release: %s" % ("v%d, %d B, target %r, key_id %s" % (
        rel.fields["monotonic_version"], rel.fields["fw_size"], rel.fields["target_id"],
        rel.fields["vendor_key_id"].hex()) if rel else "none in %s" % a.release_dir))
    if tests:
        expected = os.path.join(a.release_dir, "EXPECTED.txt")
        if os.path.exists(expected):
            print("Expected device result: %s" % open(expected).read().strip())
    ThreadingHTTPServer((a.host, a.port), make_handler(srv)).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
