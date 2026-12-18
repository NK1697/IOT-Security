"""
pqc_proto.py - handshake messages, key schedule, and session records (plan sections 3.1-3.4).

Shared by pqc_ota_server.py (server role) and mock_client.py (device role) so both sides use one
implementation of every byte layout. All integers big-endian.

Device-side ServerHello processing order (failure step names used in the vectors):
  sh_length -> sh_header -> server_sig -> (decaps)                       ... ServerFinished: sf_length/sf_header/
  sf_session/server_finished.  Records: rec_header/rec_seq/rec_auth.
Server-side: ch_length/ch_header -> unknown_device -> rate_limited -> ek_eph check; ClientFinished:
  cf_length/cf_header -> session (unknown/expired) -> client_finished.
"""

import hashlib
import hmac
import struct

import pqc_common as P

MAGIC = b"SIOT"
PROTO_VER = 0x01
T_CLIENT_HELLO, T_SERVER_HELLO, T_CLIENT_FINISHED, T_SERVER_FINISHED, T_ALERT = 0x01, 0x02, 0x03, 0x04, 0x0F
HDR_LEN = 8
SID_LEN = 16
NONCE_LEN = 32

CH_LEN = 860
SH_LEN = 4012
SH_SIGNED_LEN = 1592
FIN_LEN = 56
ALERT_LEN = 26

ALERT_UNKNOWN_DEVICE, ALERT_BAD_SIGNATURE, ALERT_BAD_FINISHED = 1, 2, 3
ALERT_RATE_LIMITED, ALERT_BAD_RECORD, ALERT_SESSION_EXPIRED = 4, 5, 6
ALERT_NAMES = {1: "unknown device", 2: "bad signature", 3: "bad finished", 4: "rate limited",
               5: "bad record", 6: "session expired"}

KS_LEN = 152
LBL_CF = b"client finished"
LBL_SF = b"server finished"

# records (3.4)
REC_HDR_LEN = 12
TAG_LEN = 16
REC_MAX_PLAIN = 16384
DIR_C2S, DIR_S2C = 0x01, 0x02
R_CTRL_REQ, R_CTRL_RESP, R_MANIFEST, R_FW_CHUNK, R_FW_END = 0x10, 0x11, 0x20, 0x21, 0x22
R_ATTEST_CHAL, R_ATTEST_RESP, R_CLOSE = 0x30, 0x31, 0x7F
REC_NAMES = {0x10: "CTRL_REQ", 0x11: "CTRL_RESP", 0x20: "MANIFEST", 0x21: "FW_CHUNK", 0x22: "FW_END",
             0x30: "ATTEST_CHAL", 0x31: "ATTEST_RESP", 0x7F: "CLOSE"}
FW_CHUNK_MAX = 4096
CHUNKS_PER_RESPONSE = 16
SESSION_IDLE_S = 300
SESSION_MAX_RECORDS = 2 ** 32
HS_PER_MINUTE = 3


class ProtoError(Exception):
    """step: where it failed (vector step names); alert: alert code the server sends, if any."""

    def __init__(self, step, detail="", alert=None):
        super().__init__("%s: %s" % (step, detail))
        self.step, self.detail, self.alert = step, detail, alert


# ----------------------------------------------------------------------------- 3.1 header
def header(msg_type: int) -> bytes:
    return MAGIC + bytes([PROTO_VER, msg_type, 0x00, 0x00])


def check_header(msg: bytes, msg_type: int) -> bool:
    return msg[:HDR_LEN] == header(msg_type)


# ----------------------------------------------------------------------------- 3.2 messages
def build_client_hello(device_id: bytes, fw_version: int, nonce_c: bytes, ek_eph: bytes) -> bytes:
    assert len(device_id) == 16 and len(nonce_c) == 32 and len(ek_eph) == P.MLKEM512_EK
    m = header(T_CLIENT_HELLO) + device_id + struct.pack(">I", fw_version) + nonce_c + ek_eph
    assert len(m) == CH_LEN
    return m


def parse_client_hello(m: bytes) -> dict:
    if len(m) != CH_LEN:
        raise ProtoError("ch_length", "%d" % len(m), ALERT_BAD_RECORD)
    if not check_header(m, T_CLIENT_HELLO):
        raise ProtoError("ch_header", m[:8].hex(), ALERT_BAD_RECORD)
    return {"device_id": m[8:24], "fw_version": struct.unpack(">I", m[24:28])[0],
            "nonce_c": m[28:60], "ek_eph": m[60:860]}


def build_server_hello(msg1: bytes, session_id: bytes, nonce_s: bytes, ct_static: bytes, ct_eph: bytes,
                       server_sk: bytes, deterministic=False) -> bytes:
    assert len(session_id) == 16 and len(nonce_s) == 32
    assert len(ct_static) == P.MLKEM512_CT and len(ct_eph) == P.MLKEM512_CT
    signed = header(T_SERVER_HELLO) + session_id + nonce_s + ct_static + ct_eph
    assert len(signed) == SH_SIGNED_LEN
    sign = P.mldsa_sign_det if deterministic else P.mldsa_sign
    sig = sign(server_sk, msg1 + signed, P.CTX_HS_SERVER)
    return signed + sig


def device_check_server_hello(msg1: bytes, msg2: bytes, server_pk: bytes) -> dict:
    """Device steps 1-2 (3.2). Step 3 (decaps) is done by the caller with its dk."""
    if len(msg2) != SH_LEN:
        raise ProtoError("sh_length", "%d" % len(msg2))
    if not check_header(msg2, T_SERVER_HELLO):
        raise ProtoError("sh_header", msg2[:8].hex())
    if not P.mldsa_verify(server_pk, msg1 + msg2[:SH_SIGNED_LEN], msg2[SH_SIGNED_LEN:], P.CTX_HS_SERVER):
        raise ProtoError("server_sig", "ML-DSA-44 verify failed")
    return {"session_id": msg2[8:24], "nonce_s": msg2[24:56], "ct_static": msg2[56:824],
            "ct_eph": msg2[824:1592]}


def key_schedule(msg1: bytes, msg2: bytes, ss_s: bytes, ss_e: bytes) -> dict:
    th = hashlib.sha256(msg1 + msg2).digest()
    prk = P.hkdf_extract(th, ss_s + ss_e)
    okm = P.hkdf_expand(prk, P.LABEL_HS_KEYS, KS_LEN)
    return {"TH": th, "PRK": prk, "OKM": okm,
            "k_c2s": okm[0:32], "k_s2c": okm[32:64], "iv_c2s": okm[64:76], "iv_s2c": okm[76:88],
            "k_cf": okm[88:120], "k_sf": okm[120:152]}


def _fin_mac(key, label, th):
    return hmac.new(key, label + th, hashlib.sha256).digest()


def build_client_finished(session_id: bytes, ks: dict) -> bytes:
    return header(T_CLIENT_FINISHED) + session_id + _fin_mac(ks["k_cf"], LBL_CF, ks["TH"])


def build_server_finished(session_id: bytes, ks: dict) -> bytes:
    return header(T_SERVER_FINISHED) + session_id + _fin_mac(ks["k_sf"], LBL_SF, ks["TH"])


def parse_client_finished(m: bytes):
    if len(m) != FIN_LEN:
        raise ProtoError("cf_length", "%d" % len(m), ALERT_BAD_FINISHED)
    if not check_header(m, T_CLIENT_FINISHED):
        raise ProtoError("cf_header", m[:8].hex(), ALERT_BAD_FINISHED)
    return m[8:24], m[24:56]


def server_check_client_finished(mac: bytes, ks: dict):
    if not hmac.compare_digest(mac, _fin_mac(ks["k_cf"], LBL_CF, ks["TH"])):
        raise ProtoError("client_finished", "HMAC mismatch", ALERT_BAD_FINISHED)


def device_check_server_finished(m: bytes, session_id: bytes, ks: dict):
    if len(m) != FIN_LEN:
        raise ProtoError("sf_length", "%d" % len(m))
    if not check_header(m, T_SERVER_FINISHED):
        raise ProtoError("sf_header", m[:8].hex())
    if not hmac.compare_digest(m[8:24], session_id):
        raise ProtoError("sf_session", "session_id mismatch")
    if not hmac.compare_digest(m[24:56], _fin_mac(ks["k_sf"], LBL_SF, ks["TH"])):
        raise ProtoError("server_finished", "HMAC mismatch")


def build_alert(code: int, session_id: bytes = b"\x00" * 16) -> bytes:
    return header(T_ALERT) + session_id + bytes([code, 0])


def parse_alert(m: bytes):
    """Returns the alert code if m is a well-formed Alert, else None."""
    if len(m) == ALERT_LEN and check_header(m, T_ALERT):
        return m[24]
    return None


# ----------------------------------------------------------------------------- 3.4 records
def _nonce(iv: bytes, seq: int) -> bytes:
    s = b"\x00\x00\x00\x00" + struct.pack(">Q", seq)
    return bytes(a ^ b for a, b in zip(iv, s))


class RecordLayer:
    """One direction of protection per instance pair. send_seq/recv_seq start at 0 and must be exactly +1."""

    def __init__(self, session_id: bytes, ks: dict, role: str):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.sid = session_id
        if role == "client":
            self.tx = (AESGCM(ks["k_c2s"]), ks["iv_c2s"], DIR_C2S)
            self.rx = (AESGCM(ks["k_s2c"]), ks["iv_s2c"], DIR_S2C)
        else:
            self.tx = (AESGCM(ks["k_s2c"]), ks["iv_s2c"], DIR_S2C)
            self.rx = (AESGCM(ks["k_c2s"]), ks["iv_c2s"], DIR_C2S)
        self.send_seq = 0
        self.recv_seq = 0

    def seal(self, rec_type: int, plaintext: bytes, seq: int = None) -> bytes:
        if len(plaintext) > REC_MAX_PLAIN:
            raise ValueError("record too long")
        if seq is None:
            seq = self.send_seq
            self.send_seq += 1
        aead, iv, d = self.tx
        hdr = bytes([rec_type, 0]) + struct.pack(">HQ", len(plaintext), seq)
        return hdr + aead.encrypt(_nonce(iv, seq), plaintext, self.sid + bytes([d]) + hdr)

    def open_all(self, data: bytes):
        """Parse and decrypt 1+ concatenated records. Raises ProtoError on the first bad one."""
        from cryptography.exceptions import InvalidTag
        out, pos = [], 0
        aead, iv, d = self.rx
        if not data:
            raise ProtoError("rec_header", "empty body", ALERT_BAD_RECORD)
        while pos < len(data):
            if len(data) - pos < REC_HDR_LEN + TAG_LEN:
                raise ProtoError("rec_header", "truncated", ALERT_BAD_RECORD)
            hdr = data[pos:pos + REC_HDR_LEN]
            rtype, flags = hdr[0], hdr[1]
            ln, seq = struct.unpack(">HQ", hdr[2:12])
            if flags != 0 or ln > REC_MAX_PLAIN or rtype not in REC_NAMES:
                raise ProtoError("rec_header", "type/flags/len", ALERT_BAD_RECORD)
            end = pos + REC_HDR_LEN + ln + TAG_LEN
            if end > len(data):
                raise ProtoError("rec_header", "length beyond body", ALERT_BAD_RECORD)
            if seq != self.recv_seq:
                raise ProtoError("rec_seq", "got %d want %d" % (seq, self.recv_seq), ALERT_BAD_RECORD)
            try:
                pt = aead.decrypt(_nonce(iv, seq), data[pos + REC_HDR_LEN:end], self.sid + bytes([d]) + hdr)
            except InvalidTag:
                raise ProtoError("rec_auth", "GCM tag", ALERT_BAD_RECORD)
            self.recv_seq += 1
            if self.recv_seq >= SESSION_MAX_RECORDS:
                raise ProtoError("rec_seq", "record limit", ALERT_BAD_RECORD)
            out.append((rtype, pt))
            pos = end
        return out
