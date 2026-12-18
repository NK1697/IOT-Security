#!/usr/bin/env python3
"""
mock_client.py - Track B4: mock device, end-to-end flows, tamper suite, and A3 session vectors.

The mock plays the ESP32-S3 exactly as plan section 2 says: K_dev = 0x42 * 32 stands in for the PUF output
(it is K_dev, NOT the KEM seed), seed64 = HKDF-Expand(K_dev, "secure-iot/pqc/mlkem512/static/v1", 64),
(ek_static, dk_static) = ML-KEM-512.KeyGen_internal(d, z), device_id = SHA-256("secure-iot/devid/v1"||ek)[0:16].
dk_static is re-derived for every handshake and dropped after decapsulation, like the firmware will.

  run       full flow against a running pqc_ota_server.py (handshake, check, verify manifest, download,
            digest, report, close). Register the mock first:  register_device.py add --mock-kdev 42*32
  selftest  Gate B4: every positive flow and tamper case, in-process server + real HTTP, synthetic test keys
  vectors   deterministic vectors/pqc_session_vectors.{json,h} for Track A3 (run twice: identical bytes)

  python mock_client.py selftest
  python mock_client.py vectors
  python mock_client.py run --url http://127.0.0.1:8001
"""

import argparse
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import threading
import urllib.request

import pqc_common as P
import pqc_manifest as M
import pqc_proto as X
import register_device as R

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


class AlertError(Exception):
    def __init__(self, code, phase):
        super().__init__("server Alert %d (%s) during %s" % (code, X.ALERT_NAMES.get(code, "?"), phase))
        self.code, self.phase = code, phase


# ============================================================================ transports
class HttpTransport:
    def __init__(self, base_url):
        self.base = base_url.rstrip("/")

    def post(self, path, body):
        req = urllib.request.Request(self.base + path, data=body, method="POST",
                                     headers={"Content-Type": "application/octet-stream"})
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.read()


class LocalTransport:
    def __init__(self, server):
        self.s = server

    def post(self, path, body):
        if path == "/pqc/v1/hs/init":
            return self.s.hs_init(body)
        if path == "/pqc/v1/hs/finish":
            return self.s.hs_finish(body)
        return self.s.records(path[len("/pqc/v1/s/"):], body)


class MitmTransport:
    """Network attacker between device and server: may rewrite requests and responses."""

    def __init__(self, inner, on_request=None, on_response=None):
        self.inner, self.on_req, self.on_resp = inner, on_request, on_response
        self.log = []

    def post(self, path, body):
        if self.on_req:
            body = self.on_req(path, body)
        resp = self.inner.post(path, body)
        self.log.append((path, body, resp))
        return self.on_resp(path, resp) if self.on_resp else resp


# ============================================================================ mock device
class MockDevice:
    def __init__(self, k_dev, server_pk, vendor_pk, vendor_ec65, transport, fw_version=9, nvs_max_ver=0,
                 rng=P.os_rng, hwid=P.HARDWARE_ID, claim_identity=None):
        self.k_dev, self.server_pk, self.vendor_pk, self.vendor_ec = k_dev, server_pk, vendor_pk, vendor_ec65
        self.t, self.fw_version, self.nvs_max_ver, self.rng, self.hwid = transport, fw_version, nvs_max_ver, rng, hwid
        self.seed64 = P.kem_seed_from_kdev(k_dev)
        self.ek_static, _ = P.mlkem_keypair_derand(self.seed64)
        self.device_id = P.device_id_from_ek(self.ek_static)
        if claim_identity:                   # clone: copies the public device_id, keeps its own (wrong) PUF key
            self.device_id = claim_identity
        self.trace = {}

    def _post(self, path, body, phase):
        resp = self.t.post(path, body)
        code = X.parse_alert(resp)
        if code is not None:
            raise AlertError(code, phase)
        return resp

    def handshake(self):
        tr = self.trace = {}
        tr["eph_seed64"] = self.rng(64)
        ek_eph, dk_eph = P.mlkem_keypair_derand(tr["eph_seed64"])
        tr["nonce_c"] = self.rng(32)
        msg1 = X.build_client_hello(self.device_id, self.fw_version, tr["nonce_c"], ek_eph)
        tr["ek_eph"], tr["msg1"] = ek_eph, msg1
        msg2 = self._post("/pqc/v1/hs/init", msg1, "hs/init")
        sh = X.device_check_server_hello(msg1, msg2, self.server_pk)
        _, dk_static = P.mlkem_keypair_derand(self.seed64)          # re-derive, use once, drop
        ss_s = P.mlkem_decaps(dk_static, sh["ct_static"])
        ss_e = P.mlkem_decaps(dk_eph, sh["ct_eph"])
        del dk_static, dk_eph
        ks = X.key_schedule(msg1, msg2, ss_s, ss_e)
        tr.update(msg2=msg2, ss_s=ss_s, ss_e=ss_e, ks=ks, session_id=sh["session_id"], sh=sh)
        msg3 = X.build_client_finished(sh["session_id"], ks)
        tr["msg3"] = msg3
        msg4 = self._post("/pqc/v1/hs/finish", msg3, "hs/finish")
        X.device_check_server_finished(msg4, sh["session_id"], ks)
        tr["msg4"] = msg4
        self.sid, self.rec = sh["session_id"], X.RecordLayer(sh["session_id"], ks, "client")
        tr["exchanges"] = []
        return self.sid

    def exchange(self, records, raw_body=None):
        body = raw_body if raw_body is not None else b"".join(self.rec.seal(t, pt) for t, pt in records)
        resp = self._post("/pqc/v1/s/" + self.sid.hex(), body, "records")
        got = self.rec.open_all(resp)
        self.trace.setdefault("exchanges", []).append({"c2s": body, "c2s_records": list(records),
                                                       "s2c": resp, "s2c_records": got})
        return got

    @staticmethod
    def _ctrl(obj):
        return (X.R_CTRL_REQ, json.dumps(obj, separators=(",", ":")).encode())

    def ota(self):
        """check -> manifest verify -> download -> digest -> 'install' -> report -> close."""
        res = {"updated": False}
        got = self.exchange([self._ctrl({"op": "check"})])
        if got[0][0] != X.R_CTRL_RESP:
            raise X.ProtoError("ctrl", "expected CTRL_RESP")
        resp = json.loads(got[0][1])
        if not resp.get("update"):
            self.exchange([(X.R_CLOSE, b"")])
            return res
        if len(got) < 2 or got[1][0] != X.R_MANIFEST:
            raise X.ProtoError("ctrl", "update without MANIFEST")
        fields = M.verify_manifest(got[1][1], hardware_id=self.hwid, vendor_mldsa_pk=self.vendor_pk,
                                   vendor_ecdsa_pub65=self.vendor_ec, current_version=self.fw_version,
                                   nvs_max_ver=self.nvs_max_ver)
        # only now would firmware call esp_ota_begin()
        image, off, done = b"", 0, False
        while not done:
            for t, pt in self.exchange([self._ctrl({"op": "get", "off": off, "max": 65536})]):
                if t == X.R_FW_CHUNK:
                    o = struct.unpack(">I", pt[:4])[0]
                    if o != off:
                        raise X.ProtoError("fw_offset", "%d != %d" % (o, off))
                    image += pt[4:]
                    off += len(pt) - 4
                    if off > fields["fw_size"]:
                        raise M.ManifestError("digest", "more data than fw_size")
                elif t == X.R_FW_END:
                    done = True
                else:
                    raise X.ProtoError("ctrl", "unexpected %s" % X.REC_NAMES.get(t))
        M.check_image(fields, image)
        ver = fields["monotonic_version"]
        self.fw_version = ver                 # esp_ota_end + set_boot_partition + reboot + mark_app_valid
        self.nvs_max_ver = max(self.nvs_max_ver, ver)
        self.exchange([self._ctrl({"op": "report", "ver": ver, "state": "confirmed"})])
        self.exchange([(X.R_CLOSE, b"")])
        res.update(updated=True, version=ver, size=len(image), sha256=hashlib.sha256(image).hexdigest(),
                   image=image)
        return res


# ============================================================================ test world (synthetic keys)
class World:
    """Temp registry + release + server with synthetic TEST keys (same vendor test keys as manifest_vectors)."""

    def __init__(self, deterministic=False, release_version=10, image_len=6000, target=P.HARDWARE_ID):
        from pqc_ota_server import PqcServer
        self.tmp = tempfile.mkdtemp(prefix="pqc_b4_")
        self.server_pk, self.server_sk = P.test_mldsa_key("server")
        self.vendor_pk, self.vendor_sk = P.test_mldsa_key("vendor")
        self.vendor_ec = P.test_p256_key("vendor-ecdsa")
        self.vendor_ec65 = P.p256_raw65(self.vendor_ec)
        self.image = b"\xE9" + P.det_bytes("session/test-image", image_len - 1)
        self.rel_dir = os.path.join(self.tmp, "signed_v2")
        self.publish(release_version, target)
        self.db = R.open_db(os.path.join(self.tmp, "registry.sqlite3"))
        self.now = [1000.0]
        self.server_rng = P.DetRng("server") if deterministic else P.os_rng
        self.server = PqcServer(self.db, self.server_sk, self.rel_dir, rng=self.server_rng,
                                clock=lambda: self.now[0], deterministic=deterministic, log=lambda *_: None)

    def publish(self, version, target=P.HARDWARE_ID, image=None):
        image = image or self.image
        os.makedirs(self.rel_dir, exist_ok=True)
        body = M.build_body(target, version, len(image), hashlib.sha256(image).digest(), "b4-test",
                            P.key_id(self.vendor_pk))
        blob = M.sign_manifest(body, self.vendor_sk, self.vendor_ec, deterministic=True)
        open(os.path.join(self.rel_dir, "firmware.mf2"), "wb").write(blob)
        open(os.path.join(self.rel_dir, "firmware.bin"), "wb").write(image)
        return blob

    def register(self, k_dev):
        ek, _ = P.mlkem_keypair_derand(P.kem_seed_from_kdev(k_dev))
        return R.add_device(self.db, ek, "02:00:00:00:00:01", "mock")[0]

    def device(self, k_dev=P.MOCK_K_DEV, transport=None, rng=P.os_rng, **kw):
        return MockDevice(k_dev, self.server_pk, self.vendor_pk, self.vendor_ec65,
                          transport or LocalTransport(self.server), rng=rng, **kw)

    def close(self):
        self.db.close()
        shutil.rmtree(self.tmp, ignore_errors=True)


def expect_fail(fn, want):
    """Run fn; return the failure label. Labels: step name, or 'alert<N>@phase'."""
    try:
        fn()
    except AlertError as e:
        got = "alert%d@%s" % (e.code, e.phase)
    except (X.ProtoError, M.ManifestError) as e:
        got = e.step
    else:
        got = "no failure"
    return got == want, got


# ============================================================================ selftest (Gate B4)
def cmd_selftest(_a):
    from pqc_ota_server import make_handler
    from http.server import ThreadingHTTPServer
    results = []

    def rep(name, ok, detail=""):
        results.append(ok)
        print("  %s  %-44s %s" % ("PASS" if ok else "FAIL", name, detail))

    print("Positive flows")
    w = World()
    try:
        w.register(P.MOCK_K_DEV)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(w.server))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        url = "http://127.0.0.1:%d" % httpd.server_address[1]
        dev = w.device(transport=HttpTransport(url), fw_version=9)
        dev.handshake()
        r = dev.ota()
        rep("HTTP: handshake + OTA v9 -> v10", r["updated"] and r["image"] == w.image,
            "%d B, sha256 %s..." % (r.get("size", 0), r.get("sha256", "")[:16]))
        rep("registry max_ver = 10 after report", R.get_device(w.db, dev.device_id)["max_ver"] == 10)
        dev.handshake()
        rep("HTTP: second session, no update offered", dev.ota() == {"updated": False})
        w.now[0] += 61
        for i in range(3):
            d = w.device(fw_version=10)
            d.handshake()
            d.exchange([(X.R_CLOSE, b"")])
        rep("3 handshakes in one minute allowed", True)
        httpd.shutdown()
    finally:
        w.close()

    print("Tamper and negative cases (failure step must match)")

    def case(name, want, setup):
        w = World()
        try:
            w.register(P.MOCK_K_DEV)
            ok, got = expect_fail(lambda: setup(w), want)
            rep(name, ok, "-> " + got)
        finally:
            w.close()

    def flip_resp(path_want, idx):
        def f(path, resp):
            if path.startswith(path_want) and X.parse_alert(resp) is None:
                b = bytearray(resp)
                b[idx] ^= 0x01
                return bytes(b)
            return resp
        return f

    def c_modified_sh(w):
        d = w.device(transport=MitmTransport(LocalTransport(w.server), on_response=flip_resp("/pqc/v1/hs/init", 900)))
        d.handshake()
    case("modified ServerHello byte", "server_sig", c_modified_sh)

    def c_sh_header(w):
        d = w.device(transport=MitmTransport(LocalTransport(w.server), on_response=flip_resp("/pqc/v1/hs/init", 5)))
        d.handshake()
    case("ServerHello wrong msg_type", "sh_header", c_sh_header)

    def c_unknown_server_key(w):
        rogue_pk, rogue_sk = P.mldsa_keypair()
        w.server.sk = rogue_sk
        w.device().handshake()
    case("ServerHello signed by unknown key", "server_sig", c_unknown_server_key)

    def c_replayed_sh(w):
        first = w.device()
        first.handshake()
        old = first.trace["msg2"]
        d = w.device(transport=MitmTransport(LocalTransport(w.server),
                                             on_response=lambda p, r: old if p == "/pqc/v1/hs/init" else r))
        d.handshake()
    case("replayed ServerHello from earlier session", "server_sig", c_replayed_sh)

    def c_bad_sf(w):
        d = w.device(transport=MitmTransport(LocalTransport(w.server), on_response=flip_resp("/pqc/v1/hs/finish", 40)))
        d.handshake()
    case("tampered ServerFinished", "server_finished", c_bad_sf)

    def c_unregistered(w):
        w.device(k_dev=b"\x43" * 32).handshake()
    case("unregistered device", "alert1@hs/init", c_unregistered)

    def c_revoked(w):
        did = P.device_id_from_ek(P.mlkem_keypair_derand(P.kem_seed_from_kdev(P.MOCK_K_DEV))[0])
        w.db.execute("UPDATE devices SET status='revoked' WHERE device_id=?", (did,))
        w.device().handshake()
    case("revoked device", "alert1@hs/init", c_revoked)

    def c_clone(w):
        real = w.device()
        w.device(k_dev=b"\x99" * 32, claim_identity=real.device_id).handshake()
    case("clone: registered device_id, wrong K_dev", "alert3@hs/finish", c_clone)

    def c_rate(w):
        for _ in range(4):
            w.device().handshake()
    case("4th handshake within a minute", "alert4@hs/init", c_rate)

    def c_wrong_sid(w):
        d = w.device(transport=MitmTransport(LocalTransport(w.server), on_request=lambda p, b: (
            b[:8] + bytes(16) + b[24:] if p == "/pqc/v1/hs/finish" else b)))
        d.handshake()
    case("ClientFinished with wrong session_id", "alert6@hs/finish", c_wrong_sid)

    def c_expired(w):
        d = w.device()
        d.handshake()
        w.now[0] += X.SESSION_IDLE_S + 1
        d.exchange([MockDevice._ctrl({"op": "check"})])
    case("session idle > 300 s", "alert6@records", c_expired)

    def c_c2s_replay(w):
        d = w.device()
        d.handshake()
        body = d.rec.seal(*MockDevice._ctrl({"op": "check"}))
        d.exchange([], raw_body=body)
        d.exchange([], raw_body=body)
    case("c2s record replay", "alert5@records", c_c2s_replay)

    def c_c2s_reorder(w):
        d = w.device()
        d.handshake()
        r0 = d.rec.seal(*MockDevice._ctrl({"op": "check"}))
        r1 = d.rec.seal(X.R_CLOSE, b"")
        d.exchange([], raw_body=r1 + r0)
    case("c2s records reordered", "alert5@records", c_c2s_reorder)

    def c_c2s_tag(w):
        d = w.device()
        d.handshake()
        body = bytearray(d.rec.seal(*MockDevice._ctrl({"op": "check"})))
        body[-1] ^= 1
        d.exchange([], raw_body=bytes(body))
    case("c2s record flipped GCM tag", "alert5@records", c_c2s_tag)

    def c_s2c_reorder(w):
        def swap(path, resp):
            if path.startswith("/pqc/v1/s/") and X.parse_alert(resp) is None and len(resp) > 1000:
                n0 = X.REC_HDR_LEN + struct.unpack(">H", resp[2:4])[0] + X.TAG_LEN
                return resp[n0:] + resp[:n0]
            return resp
        d = w.device(transport=MitmTransport(LocalTransport(w.server), on_response=swap))
        d.handshake()
        d.ota()
    case("s2c records reordered", "rec_seq", c_s2c_reorder)

    def c_s2c_replay(w):
        saved = {}

        def replay(path, resp):
            if path.startswith("/pqc/v1/s/") and X.parse_alert(resp) is None:
                if "first" not in saved:
                    saved["first"] = resp
                else:
                    return saved["first"]
            return resp
        d = w.device(transport=MitmTransport(LocalTransport(w.server), on_response=replay))
        d.handshake()
        d.ota()
    case("s2c response replayed", "rec_seq", c_s2c_replay)

    def c_downgrade(w):
        w.publish(8)
        w.server.hooks["offer_any"] = True      # compromised server pushes an older, validly signed image
        d = w.device(fw_version=9)
        d.handshake()
        d.ota()
    case("downgrade manifest (v8 to a v9 device)", "version", c_downgrade)

    def c_below_nvs(w):
        w.server.hooks["offer_any"] = True
        d = w.device(fw_version=9, nvs_max_ver=10)
        d.handshake()
        d.ota()
    case("manifest v10 when nvs max_ver = 10", "version", c_below_nvs)

    def c_target(w):
        w.publish(10, target="ESP32-S3-WROOM-2")
        d = w.device(fw_version=9)
        d.handshake()
        d.ota()
    case("wrong-target manifest", "target", c_target)

    def c_corrupt(w):
        w.server.hooks["corrupt_image"] = True
        d = w.device(fw_version=9)
        d.handshake()
        d.ota()
    case("image does not match manifest", "digest", c_corrupt)

    def c_wrong_vendor(w):
        w.vendor_pk = P.test_mldsa_key("other-vendor")[0]   # device compiled with another vendor key
        d = w.device(fw_version=9)
        d.handshake()
        d.ota()
    case("manifest by key the device does not trust", "key_id", c_wrong_vendor)

    n_ok = sum(results)
    print("\nGate B4 selftest: %s (%d/%d)" % ("PASS" if n_ok == len(results) else "FAIL", n_ok, len(results)))
    return 0 if n_ok == len(results) else 1


# ============================================================================ vectors (for A3)
def build_session_vectors():
    w = World(deterministic=True, image_len=6000)
    try:
        w.register(P.MOCK_K_DEV)
        srv_rng_log = []
        inner = w.server.rng
        w.server.rng = lambda n: srv_rng_log.append(inner(n)) or srv_rng_log[-1]
        d = w.device(rng=P.DetRng("device"), fw_version=9)
        d.handshake()
        res = d.ota()
        assert res["updated"] and res["image"] == w.image
        tr = d.trace
        ks = tr["ks"]
        sid, nonce_s, coins_s, coins_e = srv_rng_log[:4]
        sh = tr["sh"]
        # sanity: server-side coins reproduce the ciphertexts
        assert P.mlkem_encaps_derand(d.ek_static, coins_s)[0] == sh["ct_static"]
        assert P.mlkem_encaps_derand(tr["ek_eph"], coins_e)[0] == sh["ct_eph"]

        # ---- negatives (device side, evaluated in the main session context; s2c ones on a fresh record layer)
        def dev_fail_msg2(m2):
            try:
                X.device_check_server_hello(tr["msg1"], m2, w.server_pk)
            except X.ProtoError as e:
                return e.step
            return None

        def dev_fail_msg4(m4):
            try:
                X.device_check_server_finished(m4, sid, ks)
            except X.ProtoError as e:
                return e.step
            return None

        def dev_fail_s2c(body, session_id=sid):
            try:
                X.RecordLayer(session_id, ks, "client").open_all(body)
            except X.ProtoError as e:
                return e.step
            return None

        def flip(b, i, bit=0):
            x = bytearray(b)
            x[i] ^= 1 << bit
            return bytes(x)

        m2 = tr["msg2"]
        other_pk, other_sk = P.test_mldsa_key("rogue-server")
        m2_other_key = m2[:X.SH_SIGNED_LEN] + P.mldsa_sign_det(other_sk, tr["msg1"] + m2[:X.SH_SIGNED_LEN],
                                                               P.CTX_HS_SERVER)
        d2 = w.device(rng=P.DetRng("device-session-b"), fw_version=9)
        w.now[0] += 61
        d2.handshake()
        m2_replay = d2.trace["msg2"]
        s2c0 = tr["exchanges"][0]["s2c"]                    # CTRL_RESP (seq 0) + MANIFEST (seq 1)
        n0 = X.REC_HDR_LEN + struct.unpack(">H", s2c0[2:4])[0] + X.TAG_LEN
        other_sid_rec = X.RecordLayer(b"\xAA" * 16, ks, "server").seal(X.R_CTRL_RESP, b'{"update":false}')
        neg = [
            ("sh-truncated", "msg2", m2[:-1], "sh_length"),
            ("sh-wrong-type", "msg2", flip(m2, 5, 2), "sh_header"),
            ("sh-ct-static-bitflip", "msg2", flip(m2, 100), "server_sig"),
            ("sh-signature-bitflip", "msg2", flip(m2, 2000, 4), "server_sig"),
            ("sh-signed-by-unknown-key", "msg2", m2_other_key, "server_sig"),
            ("sh-replayed-from-other-session", "msg2", m2_replay, "server_sig"),
            ("sf-bad-mac", "msg4", flip(tr["msg4"], 50), "server_finished"),
            ("sf-wrong-session-id", "msg4", tr["msg4"][:8] + bytes(16) + tr["msg4"][24:], "sf_session"),
            ("s2c-flipped-tag", "s2c", flip(s2c0, n0 - 1), "rec_auth"),
            ("s2c-flipped-ciphertext", "s2c", flip(s2c0, X.REC_HDR_LEN + 2), "rec_auth"),
            ("s2c-reordered", "s2c", s2c0[n0:] + s2c0[:n0], "rec_seq"),
            ("s2c-replayed-record", "s2c", s2c0[:n0] + s2c0[:n0], "rec_seq"),
            ("s2c-other-session-aad", "s2c", other_sid_rec, "rec_auth"),
            ("s2c-nonzero-flags", "s2c", flip(s2c0, 1), "rec_header"),
        ]
        neg_out = []
        for name, target, data, want in neg:
            got = {"msg2": dev_fail_msg2, "msg4": dev_fail_msg4, "s2c": dev_fail_s2c}[target](data)
            if got != want:
                raise AssertionError("negative %s: want %s got %s" % (name, want, got))
            neg_out.append({"name": name, "target": target, "data": data.hex(), "expect_fail_at": want})
        # server-side: clone's ClientFinished
        clone_ks = X.key_schedule(tr["msg1"], m2, b"\x00" * 32, tr["ss_e"])
        clone_msg3 = X.build_client_finished(sid, clone_ks)
        try:
            X.server_check_client_finished(clone_msg3[24:], ks)
            raise AssertionError("clone ClientFinished accepted")
        except X.ProtoError as e:
            assert e.step == "client_finished"
        neg_out.append({"name": "cf-wrong-ss-static (clone, server-side check)", "target": "msg3_server",
                        "data": clone_msg3.hex(), "expect_fail_at": "client_finished"})

        ex_out = []
        for ex in tr["exchanges"]:
            ex_out.append({"c2s": ex["c2s"].hex(),
                           "c2s_records": [{"type": t, "type_name": X.REC_NAMES[t], "plaintext": pt.hex()}
                                           for t, pt in ex["c2s_records"]],
                           "s2c": ex["s2c"].hex(),
                           "s2c_records": [{"type": t, "type_name": X.REC_NAMES[t], "plaintext": pt.hex()}
                                           for t, pt in ex["s2c_records"]]})
        versions = P.lib_versions()
        versions.pop("cryptography", None)
        return {
            "format": "secure-iot/pqc-session-vectors/v1",
            "generator": "server/pqc/mock_client.py vectors",
            "plan": "pqc/PQC_PUF_UPGRADE_PLAN.md v1, sections 2-3.4",
            "versions": versions,
            "note": "Synthetic TEST keys (server, vendor). device RNG = DetRng('device'): call 1 -> eph_seed64 (64), "
                    "call 2 -> nonce_c (32). Server RNG calls in order: session_id, nonce_s, enc_coins_static, "
                    "enc_coins_eph. CTRL JSON is compact (separators ',' ':').",
            "keys": {"server_mldsa_pk": w.server_pk.hex(), "server_key_id": P.key_id(w.server_pk).hex(),
                     "vendor_mldsa_pk": w.vendor_pk.hex(), "vendor_key_id": P.key_id(w.vendor_pk).hex(),
                     "vendor_ecdsa_pub65": w.vendor_ec65.hex()},
            "device": {"k_dev": d.k_dev.hex(), "seed64": d.seed64.hex(), "ek_static": d.ek_static.hex(),
                       "ek_static_sha256": hashlib.sha256(d.ek_static).hexdigest(),
                       "device_id": d.device_id.hex(), "fw_version": 9, "hardware_id": P.HARDWARE_ID},
            "handshake": {
                "eph_seed64": tr["eph_seed64"].hex(), "ek_eph": tr["ek_eph"].hex(), "nonce_c": tr["nonce_c"].hex(),
                "msg1": tr["msg1"].hex(),
                "session_id": sid.hex(), "nonce_s": nonce_s.hex(),
                "enc_coins_static": coins_s.hex(), "enc_coins_eph": coins_e.hex(),
                "ct_static": sh["ct_static"].hex(), "ct_eph": sh["ct_eph"].hex(), "msg2": m2.hex(),
                "ss_s": tr["ss_s"].hex(), "ss_e": tr["ss_e"].hex(),
                "TH": ks["TH"].hex(), "PRK": ks["PRK"].hex(), "OKM": ks["OKM"].hex(),
                "k_c2s": ks["k_c2s"].hex(), "k_s2c": ks["k_s2c"].hex(), "iv_c2s": ks["iv_c2s"].hex(),
                "iv_s2c": ks["iv_s2c"].hex(), "k_cf": ks["k_cf"].hex(), "k_sf": ks["k_sf"].hex(),
                "msg3": tr["msg3"].hex(), "msg4": tr["msg4"].hex()},
            "ota": {"image": w.image.hex(), "image_sha256": hashlib.sha256(w.image).hexdigest(), "version": 10},
            "exchanges": ex_out,
            "negative": neg_out,
        }
    finally:
        w.close()


def write_session_header(path, d):
    L = ["/* pqc_session_vectors.h - generated by server/pqc/mock_client.py vectors. Do not edit.",
         " * Handshake + record vectors for the Track A3 host test (plan 3.2-3.4). SYNTHETIC test keys.",
         " * " + d["note"],
         " * Negative vectors are checked in the main session context (msg1 below, keys below);",
         " * target \"s2c\" = feed to a FRESH client record layer (recv seq 0). \"msg3_server\" is a server-side check.",
         " */", "#ifndef PQC_SESSION_VECTORS_H", "#define PQC_SESSION_VECTORS_H",
         "#include <stdint.h>", "#include <stddef.h>", ""]
    b = lambda h: bytes.fromhex(h)
    for k, v in d["keys"].items():
        L.append(P.c_byte_array("psv_" + k, b(v)))
    dev = d["device"]
    for k in ("k_dev", "seed64", "ek_static", "device_id"):
        L.append(P.c_byte_array("psv_" + k, b(dev[k])))
    L.append("#define PSV_FW_VERSION %d" % dev["fw_version"])
    L.append("#define PSV_HARDWARE_ID %s\n" % P.c_string(dev["hardware_id"]))
    for k, v in d["handshake"].items():
        L.append(P.c_byte_array("psv_" + k.lower(), b(v)))
    L.append(P.c_byte_array("psv_ota_image", b(d["ota"]["image"])))
    L.append("#define PSV_OTA_VERSION %d\n" % d["ota"]["version"])

    rec_rows = []
    ex_rows = []
    for i, ex in enumerate(d["exchanges"]):
        L.append(P.c_byte_array("psv_ex%d_c2s" % i, b(ex["c2s"])))
        L.append(P.c_byte_array("psv_ex%d_s2c" % i, b(ex["s2c"])))
        for dirn, key in ((1, "c2s_records"), (2, "s2c_records")):
            for j, r in enumerate(ex[key]):
                nm = "psv_ex%d_%s_pt%d" % (i, "c2s" if dirn == 1 else "s2c", j)
                pt = b(r["plaintext"])
                if pt:
                    L.append(P.c_byte_array(nm, pt))
                rec_rows.append("    { %d, 0x%02x, 0x%02x, %s, %d }" % (i, dirn, r["type"], nm if pt else "NULL", len(pt)))
        ex_rows.append("    { psv_ex%d_c2s, sizeof psv_ex%d_c2s, psv_ex%d_s2c, sizeof psv_ex%d_s2c, %d, %d }"
                       % (i, i, i, i, len(ex["c2s_records"]), len(ex["s2c_records"])))
    L += ["typedef struct { const uint8_t *c2s; size_t c2s_len; const uint8_t *s2c; size_t s2c_len;",
          "                uint8_t n_c2s_records; uint8_t n_s2c_records; } psv_exchange_t;",
          "#define PSV_EXCHANGE_COUNT %d" % len(ex_rows),
          "static const psv_exchange_t psv_exchanges[PSV_EXCHANGE_COUNT] = {", ",\n".join(ex_rows), "};", "",
          "/* every record in transmission order; seq restarts at 0 per direction and counts up across exchanges */",
          "typedef struct { uint8_t exchange; uint8_t dir; uint8_t rec_type; const uint8_t *plaintext;",
          "                size_t plaintext_len; } psv_record_t;",
          "#define PSV_RECORD_COUNT %d" % len(rec_rows),
          "static const psv_record_t psv_records[PSV_RECORD_COUNT] = {", ",\n".join(rec_rows), "};", ""]
    neg_rows = []
    for i, n in enumerate(d["negative"]):
        L.append("/* negative %d: %s */" % (i, n["name"]))
        L.append(P.c_byte_array("psv_neg%d" % i, b(n["data"])))
        neg_rows.append("    { %s, %s, psv_neg%d, sizeof psv_neg%d, %s }" % (
            P.c_string(n["name"]), P.c_string(n["target"]), i, i, P.c_string(n["expect_fail_at"])))
    L += ["typedef struct { const char *name; const char *target; const uint8_t *data; size_t len;",
          "                const char *expect_fail_at; } psv_negative_t;",
          "#define PSV_NEGATIVE_COUNT %d" % len(neg_rows),
          "static const psv_negative_t psv_negatives[PSV_NEGATIVE_COUNT] = {", ",\n".join(neg_rows), "};", "",
          "#endif /* PQC_SESSION_VECTORS_H */", ""]
    with open(path, "w") as f:
        f.write("\n".join(L))


def cmd_vectors(a):
    d = build_session_vectors()
    os.makedirs(a.out_dir, exist_ok=True)
    jp, hp = os.path.join(a.out_dir, "pqc_session_vectors.json"), os.path.join(a.out_dir, "pqc_session_vectors.h")
    with open(jp, "w") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
    write_session_header(hp, d)
    print("Session vectors: device_id %s, %d exchanges, %d negatives (all reproduced)" % (
        d["device"]["device_id"], len(d["exchanges"]), len(d["negative"])))
    for p in (jp, hp):
        print("  wrote %s  sha256=%s" % (p, hashlib.sha256(open(p, "rb").read()).hexdigest()))
    return 0


# ============================================================================ run against a live server
def cmd_run(a):
    from cryptography.hazmat.primitives import serialization
    spk = open(a.server_pk, "rb").read()
    vpk = open(a.vendor_mldsa_pk, "rb").read()
    vec = P.p256_raw65(serialization.load_pem_public_key(open(a.vendor_ecdsa_pub, "rb").read()))
    d = MockDevice(bytes.fromhex(a.kdev), spk, vpk, vec, HttpTransport(a.url), fw_version=a.fw_version,
                   nvs_max_ver=a.max_ver)
    print("mock device_id %s, fw %d -> %s" % (d.device_id.hex(), a.fw_version, a.url))
    try:
        d.handshake()
        print("  handshake OK, session %s (server key_id %s)" % (d.sid.hex(), P.key_id(spk).hex()))
        r = d.ota()
    except AlertError as e:
        print("  FAILED: %s" % e)
        return 1
    except (X.ProtoError, M.ManifestError) as e:
        print("  REFUSED by device at step '%s': %s" % (e.step, e.detail))
        return 1
    if r["updated"]:
        print("  OTA OK: v%d, %d B, sha256 %s, reported confirmed" % (r["version"], r["size"], r["sha256"]))
    else:
        print("  no update offered")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--url", default="http://127.0.0.1:8001")
    r.add_argument("--kdev", default=P.MOCK_K_DEV.hex())
    r.add_argument("--fw-version", type=int, default=9)
    r.add_argument("--max-ver", type=int, default=0)
    r.add_argument("--server-pk", default=os.path.join(REPO, "keys", "server_mldsa_pk.bin"))
    r.add_argument("--vendor-mldsa-pk", default=os.path.join(REPO, "keys", "vendor_mldsa_pk.bin"))
    r.add_argument("--vendor-ecdsa-pub", default=os.path.join(REPO, "keys", "vendor_public.pem"))
    sub.add_parser("selftest")
    v = sub.add_parser("vectors")
    v.add_argument("--out-dir", default=os.path.join(HERE, "vectors"))
    a = ap.parse_args()
    return {"run": cmd_run, "selftest": cmd_selftest, "vectors": cmd_vectors}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main())
