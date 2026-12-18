#!/usr/bin/env python3
"""
fe_reference.py - Host reference implementation of the secure-iot SRAM PUF fuzzy extractor.

Construction (PHASE4_FUZZY_EXTRACTOR_DESIGN.md):
  code-offset secure sketch, inner repetition-r, outer binary BCH(n = 2^m - 1, t), `blocks` blocks
  K_dev = HKDF-SHA256(IKM = R, salt = salt_W, info = "secure-iot/puf/v1|" + hardwareID)
  KCV   = HMAC-SHA256(K_dev, "secure-iot/puf/kcv/v1")[0:16]
  Helper record (little-endian). Signature v2 (PQC_PUF_UPGRADE_PLAN.md 3.6), PROVISIONING key, raw r||s:
    ECDSA-P256-SHA256("secure-iot/puf-record/v2" || base_MAC(6) || hardwareID || record_body(711))
  Body layout:
    0  magic "PUFH" | 4 version=1 | 5 rep | 6 m | 7 t | 8 blocks | 9..11 reserved(0)
    12 window_addr u32 | 16 nbits u32 | 20 k_per_block u16 | 22 reserved u16
    24 salt[32] | 56 kcv[16] | 72 W[ceil(nbits/8)] | then sig[64] (raw r||s, zeros = unsigned)

Bit order everywhere: SRAM words are little-endian uint32, expanded LSB-first (same as puf_capture.py);
bit i of a byte string is (byte[i // 8] >> (i % 8)) & 1.

This file is the source of truth for the C port: `vectors` writes deterministic SYNTHETIC test
vectors (never real chip data). Pure Python 3; `cryptography` (installed with esptool) is only
needed for signing/verifying helper records.

Subcommands:
  selftest                       BCH/repetition/HKDF/record tests (no hardware, no data)
  eval DUMPS.jsonl [...]         enroll on one dump (or majority of K), reconstruct on all others
  vectors --out FILE.json        synthetic end-to-end vectors for the C implementation
  kem-seed --k-dev-hex HEX       print seed64 for a GIVEN test K_dev (e.g. 42*32 mock); never real keys

Provisioning (key generation, signing a [PUF_BODY], NVS image) lives in puf_provision.py.
"""

import argparse
import hashlib
import hmac
import json
import os
import random
import struct
import sys

MAGIC = b"PUFH"
VERSION = 1
HDR_LEN = 72
SIG_LEN = 64
INFO_PREFIX = b"secure-iot/puf/v1|"
KCV_LABEL = b"secure-iot/puf/kcv/v1"
FP_LABEL = b"secure-iot/puf/fp/v1"          # public 8-byte fingerprint for test logs
ATTEST_INFO = b"secure-iot/puf/attest/v1"   # K_attest = HKDF-Expand(PRK = K_dev, info, 32)
KEM_SEED_INFO = b"secure-iot/pqc/mlkem512/static/v1"   # seed64 = HKDF-Expand(PRK = K_dev, info, 64)
RECORD_SIG_LABEL = b"secure-iot/puf-record/v2"       # helper record signature domain (v2, MAC-bound)
DEFAULT_HWID = "ESP32-S3-WROOM-1"   # HARDWARE_ID in main.c
DEFAULT_WINDOW = 0x3FCF4000          # production window: never print raw bits from it

# Synthetic MACs for vectors/tests (locally administered, not a real chip)
TV_MAC_A = bytes.fromhex("02a1a1a1a1a1")
TV_MAC_B = bytes.fromhex("02b2b2b2b2b2")
RFC5869_C1_PRK = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
RFC5869_C1_OKM = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
RFC5869_C2_PRK = "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
RFC5869_C2_OKM = ("b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09"
                  "da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87")

PRIM_POLY = {4: 0x13, 5: 0x25, 6: 0x43, 7: 0x89, 8: 0x11D, 9: 0x211, 10: 0x409, 11: 0x805}


# ============================================================================ GF(2^m) + BCH
class GF:
    def __init__(self, m):
        self.m = m
        self.n = (1 << m) - 1
        poly = PRIM_POLY[m]
        self.exp = [0] * (2 * self.n)
        self.log = [-1] * (self.n + 1)
        x = 1
        for i in range(self.n):
            self.exp[i] = x
            self.log[x] = i
            x <<= 1
            if x & (1 << m):
                x ^= poly
        for i in range(self.n, 2 * self.n):
            self.exp[i] = self.exp[i - self.n]

    def mul(self, a, b):
        if a == 0 or b == 0:
            return 0
        return self.exp[self.log[a] + self.log[b]]

    def inv(self, a):
        return self.exp[self.n - self.log[a]]

    def pow_alpha(self, e):
        return self.exp[e % self.n]


def _pmul2(a, b):
    """Multiply two GF(2) polynomials given as int bitmasks (bit i = coeff of x^i)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        b >>= 1
    return r


def _pmod2(a, g):
    dg = g.bit_length() - 1
    while a and a.bit_length() - 1 >= dg:
        a ^= g << (a.bit_length() - 1 - dg)
    return a


class BCH:
    """Narrow-sense primitive binary BCH(n = 2^m - 1, k, designed distance 2t+1), systematic.
    Codeword bit order: c = [parity (n-k bits) | message (k bits)], c(x) = sum c_i x^i."""

    def __init__(self, m, t):
        self.gf = GF(m)
        self.m, self.t, self.n = m, t, self.gf.n
        g = 1
        done = set()
        for i in range(1, 2 * t + 1):
            # cyclotomic coset of i
            coset = []
            j = i
            while j not in coset:
                coset.append(j)
                j = (j * 2) % self.n
            key = min(coset)
            if key in done:
                continue
            done.add(key)
            # minimal polynomial: prod (x - alpha^j) over coset, coefficients in GF(2^m) -> GF(2)
            poly = [1]
            for j in coset:
                a = self.gf.pow_alpha(j)
                new = [0] * (len(poly) + 1)
                for d, c in enumerate(poly):
                    new[d + 1] ^= c
                    new[d] ^= self.gf.mul(c, a)
                poly = new
            assert all(c in (0, 1) for c in poly), "minimal polynomial not binary"
            mp = sum(c << d for d, c in enumerate(poly))
            g = _pmul2(g, mp)
        self.g = g
        self.nk = g.bit_length() - 1
        self.k = self.n - self.nk
        if self.k <= 0:
            raise ValueError("t too large for this n")

    def encode(self, msg_bits):
        assert len(msg_bits) == self.k
        m = sum(b << i for i, b in enumerate(msg_bits))
        par = _pmod2(m << self.nk, self.g)
        cw = par | (m << self.nk)
        return [(cw >> i) & 1 for i in range(self.n)]

    def message(self, cw_bits):
        return cw_bits[self.nk:]

    def decode(self, r_bits):
        """Returns (corrected codeword bits, n_errors) or (None, -1) on decoding failure."""
        gf, n, t = self.gf, self.n, self.t
        ones = [i for i, b in enumerate(r_bits) if b]
        S = []
        for j in range(1, 2 * t + 1):
            s = 0
            for i in ones:
                s ^= gf.pow_alpha(i * j)
            S.append(s)
        if not any(S):
            return list(r_bits), 0
        # Berlekamp-Massey
        C = [1] + [0] * (2 * t)
        B = [1] + [0] * (2 * t)
        L, mm, b = 0, 1, 1
        for nn in range(2 * t):
            d = S[nn]
            for i in range(1, L + 1):
                d ^= gf.mul(C[i], S[nn - i])
            if d == 0:
                mm += 1
            elif 2 * L <= nn:
                T = C[:]
                coef = gf.mul(d, gf.inv(b))
                for i in range(len(B) - mm):
                    C[i + mm] ^= gf.mul(coef, B[i])
                L, B, b, mm = nn + 1 - L, T, d, 1
            else:
                coef = gf.mul(d, gf.inv(b))
                for i in range(len(B) - mm):
                    C[i + mm] ^= gf.mul(coef, B[i])
                mm += 1
        if L > t:
            return None, -1
        # Chien search: error at position i iff Lambda(alpha^-i) == 0
        pos = []
        for i in range(n):
            x = gf.pow_alpha(-i)
            v, xp = 0, 1
            for c in C[:L + 1]:
                v ^= gf.mul(c, xp)
                xp = gf.mul(xp, x)
            if v == 0:
                pos.append(i)
        if len(pos) != L:
            return None, -1
        out = list(r_bits)
        for i in pos:
            out[i] ^= 1
        return out, L


# ============================================================================ repetition
def rep_encode(bits, r):
    return [b for b in bits for _ in range(r)]


def rep_decode(bits, r):
    return [1 if sum(bits[i:i + r]) * 2 > r else 0 for i in range(0, len(bits), r)]


# ============================================================================ crypto helpers
def hkdf_sha256(ikm, salt, info, length=32):
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def hkdf_expand_sha256(prk, info, length=32):
    if not 0 < length <= 255 * 32:
        raise ValueError("HKDF-Expand length must be 1..8160")
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def key_fingerprint(k_dev):
    return hmac.new(k_dev, FP_LABEL, hashlib.sha256).digest()[:8]


def attest_key(k_dev):
    return hkdf_expand_sha256(k_dev, ATTEST_INFO, 32)


def kem_seed(k_dev):
    """ML-KEM-512 static seed d||z: ONE HKDF-Expand call with L = 64 (T(1)||T(2))."""
    return hkdf_expand_sha256(k_dev, KEM_SEED_INFO, 64)


def parse_mac(text):
    """'7c:df:a1:00:11:22', '7C-DF-A1-00-11-22' or '7cdfa1001122' -> 6 bytes."""
    hx = text.strip().replace(":", "").replace("-", "").lower()
    if len(hx) != 12 or any(c not in "0123456789abcdef" for c in hx):
        raise ValueError(f"bad MAC address: {text!r}")
    return bytes.fromhex(hx)


def record_msg_v2(body, hwid, mac):
    """Signed message for the helper record (v2): label || base_MAC(6) || hwid || body(711)."""
    if len(mac) != 6:
        raise ValueError("MAC must be 6 bytes")
    return RECORD_SIG_LABEL + bytes(mac) + hwid.encode() + bytes(body)


def bits_to_bytes(bits):
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


def bytes_to_bits(data, nbits):
    return [(data[i // 8] >> (i % 8)) & 1 for i in range(nbits)]


def words_to_bits(words_hex):
    return [(int(w, 16) >> b) & 1 for w in words_hex for b in range(32)]


# ============================================================================ fuzzy extractor
class FuzzyExtractor:
    def __init__(self, rep=5, m=9, t=24, blocks=2):
        self.rep, self.m, self.t, self.blocks = rep, m, t, blocks
        self.bch = BCH(m, t)
        self.n, self.k = self.bch.n, self.bch.k
        self.nbits = rep * self.n * blocks

    def describe(self):
        return (f"repetition-{self.rep} + {self.blocks} x BCH({self.n},{self.k},t={self.t}) "
                f"= {self.nbits} raw bits ({(self.nbits + 7) // 8} B)")

    def _derive(self, R_bits, salt, hwid):
        ikm = bits_to_bytes(R_bits)
        k_dev = hkdf_sha256(ikm, salt, INFO_PREFIX + hwid.encode())
        kcv = hmac.new(k_dev, KCV_LABEL, hashlib.sha256).digest()[:16]
        return k_dev, kcv

    def enroll(self, R_bits, rng_bytes, hwid=DEFAULT_HWID, window_addr=DEFAULT_WINDOW, msg_bits=None):
        """rng_bytes(n) -> n random bytes (os.urandom on the host; esp_fill_random on device).
        Returns (record_body_bytes, k_dev)."""
        assert len(R_bits) == self.nbits
        if msg_bits is None:
            rb = rng_bytes((self.k * self.blocks + 7) // 8)
            msg_bits = bytes_to_bits(rb, self.k * self.blocks)
        c = []
        for b in range(self.blocks):
            c += self.bch.encode(msg_bits[b * self.k:(b + 1) * self.k])
        W = [x ^ y for x, y in zip(R_bits, rep_encode(c, self.rep))]
        salt = rng_bytes(32)
        k_dev, kcv = self._derive(R_bits, salt, hwid)
        hdr = MAGIC + struct.pack("<BBBBB3sIIHH", VERSION, self.rep, self.m, self.t, self.blocks,
                                  b"\0\0\0", window_addr, self.nbits, self.k, 0)
        body = hdr + salt + kcv + bits_to_bytes(W)
        assert len(hdr) + 48 == HDR_LEN
        return body, k_dev

    @staticmethod
    def parse(record):
        if record[:4] != MAGIC:
            raise ValueError("bad magic")
        ver, rep, m, t, blocks, _r, waddr, nbits, k, _r2 = struct.unpack_from("<BBBBB3sIIHH", record, 4)
        if ver != VERSION:
            raise ValueError("unsupported version")
        wlen = (nbits + 7) // 8
        salt = record[24:56]
        kcv = record[56:72]
        W = record[72:72 + wlen]
        sig = record[72 + wlen:72 + wlen + SIG_LEN]
        return dict(rep=rep, m=m, t=t, blocks=blocks, window_addr=waddr, nbits=nbits, k=k,
                    salt=salt, kcv=kcv, W=W, sig=sig, body=record[:72 + wlen])

    def reconstruct(self, Rp_bits, record, hwid=DEFAULT_HWID):
        """Returns (k_dev, info) on success, (None, info) on failure. info has per-block error counts."""
        h = self.parse(record)
        if (h["rep"], h["m"], h["t"], h["blocks"], h["nbits"], h["k"]) != \
                (self.rep, self.m, self.t, self.blocks, self.nbits, self.k):
            raise ValueError("record parameters do not match this extractor")
        W = bytes_to_bits(h["W"], self.nbits)
        noisy = rep_decode([x ^ y for x, y in zip(Rp_bits, W)], self.rep)
        c = []
        errs = []
        for b in range(self.blocks):
            cw, ne = self.bch.decode(noisy[b * self.n:(b + 1) * self.n])
            if cw is None:
                return None, {"block_errors": errs + [-1], "reason": "BCH decoding failure"}
            errs.append(ne)
            c += cw
        R = [x ^ y for x, y in zip(W, rep_encode(c, self.rep))]
        k_dev, kcv = self._derive(R, h["salt"], hwid)
        if not hmac.compare_digest(kcv, h["kcv"]):
            return None, {"block_errors": errs, "reason": "KCV mismatch (miscorrection)"}
        raw_flips = sum(1 for x, y in zip(R, Rp_bits) if x != y)
        return k_dev, {"block_errors": errs, "raw_bit_errors": raw_flips}


# ============================================================================ signing (optional)
def sign_record(body, hwid, mac, key_pem_path):
    """v2: returns body || r || s, signed with the PROVISIONING private key over record_msg_v2()."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    key = serialization.load_pem_private_key(open(key_pem_path, "rb").read(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("provisioning key must be ECDSA P-256")
    der = key.sign(record_msg_v2(body, hwid, mac), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return bytes(body) + r.to_bytes(32, "big") + s.to_bytes(32, "big")


def verify_record(record, hwid, mac, pub_pem_path):
    """v2 check, as the device does it. True if the signature is valid for this MAC + hwid + body."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    from cryptography.exceptions import InvalidSignature
    h = FuzzyExtractor.parse(record)
    sig = h["sig"]
    pub = serialization.load_pem_public_key(open(pub_pem_path, "rb").read())
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, record_msg_v2(h["body"], hwid, mac), ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ============================================================================ CLI
def load_dumps(paths, labels):
    recs, seen = [], set()
    for p in paths:
        with open(p) as f:
            for ln in f:
                if not ln.strip():
                    continue
                r = json.loads(ln)
                if not r.get("framing_ok") or (labels and r.get("label") not in labels):
                    continue
                key = (r["start"], tuple(r["words"]))
                if key in seen:
                    continue
                seen.add(key)
                recs.append(r)
    return recs


def cmd_eval(args):
    fe = FuzzyExtractor(args.rep, args.m, args.t, args.blocks)
    recs = load_dumps(args.jsonl, set(args.labels) if args.labels else None)
    if len(recs) < 3:
        sys.exit("need >= 3 unique dumps")
    allbits = [words_to_bits(r["words"]) for r in recs]
    o = args.offset_bits
    if o + fe.nbits > len(allbits[0]):
        sys.exit(f"window has {len(allbits[0])} bits; need offset+{fe.nbits}")
    seg = [b[o:o + fe.nbits] for b in allbits]
    print(f"{fe.describe()}; {len(seg)} unique dumps; bit offset {o}")
    if args.enroll.startswith("majority:"):
        kk = int(args.enroll.split(":")[1])
        enroll_idx = list(range(kk))
        R = [1 if sum(seg[i][j] for i in enroll_idx) * 2 > kk else 0 for j in range(fe.nbits)]
    else:
        enroll_idx = [int(args.enroll)]
        R = seg[enroll_idx[0]]
    rec, k_ref = fe.enroll(R, os.urandom, args.hwid)
    print(f"Enrolled on {args.enroll}; helper record {len(rec)} B (+{SIG_LEN} B signature)")
    ok = fail = 0
    worst = [0] * fe.blocks
    raw = []
    for i, q in enumerate(seg):
        if i in enroll_idx:
            continue
        k, info = fe.reconstruct(q, rec + b"\0" * SIG_LEN, args.hwid)
        if k is not None and k == k_ref:
            ok += 1
            worst = [max(a, b) for a, b in zip(worst, info["block_errors"])]
            raw.append(info["raw_bit_errors"])
        else:
            fail += 1
            print(f"  dump {i}: FAIL ({info.get('reason')}, block errors {info['block_errors']})")
    print(f"Reconstructions: {ok} OK, {fail} failed (every success re-derived the identical K_dev)")
    if raw:
        print(f"Raw bit errors corrected per query: mean {sum(raw) / len(raw):.1f} of {fe.nbits} "
              f"({sum(raw) / len(raw) / fe.nbits:.2%}), max {max(raw)}")
        print(f"Worst BCH errors per block: {worst} (t = {fe.t})")
    print("K_dev is never printed by this tool.")


def cmd_vectors(args):
    fe = FuzzyExtractor(args.rep, args.m, args.t, args.blocks)
    rng = random.Random(args.seed)
    R = [rng.getrandbits(1) for _ in range(fe.nbits)]           # SYNTHETIC response
    stream = bytearray()

    def rb(n):
        b = bytes(rng.getrandbits(8) for _ in range(n))
        stream.extend(b)
        return b
    rec, k_dev = fe.enroll(R, rb, args.hwid)
    cases = []
    for ber in (0.0, 0.03, 0.06, 0.10):
        Rp = [b ^ (1 if rng.random() < ber else 0) for b in R]
        k, info = fe.reconstruct(Rp, rec + b"\0" * SIG_LEN, args.hwid)
        cases.append({"ber": ber, "R_prime": bits_to_bytes(Rp).hex(), "expect_ok": k == k_dev,
                      "block_errors": info["block_errors"]})
    # a deliberately undecodable case (too many inner errors in block 0)
    Rp = list(R)
    for i in range(0, fe.rep * (fe.t + 6), fe.rep):
        for j in range(fe.rep // 2 + 1):
            Rp[i + j] ^= 1
    k, info = fe.reconstruct(Rp, rec + b"\0" * SIG_LEN, args.hwid)
    cases.append({"ber": "t+6 inner errors in block 0", "R_prime": bits_to_bytes(Rp).hex(),
                  "expect_ok": False, "block_errors": info["block_errors"]})
    out = {
        "note": "SYNTHETIC vectors (not chip data). Bit i of a byte string = (byte[i//8] >> (i%8)) & 1.",
        "params": {"rep": fe.rep, "m": fe.m, "t": fe.t, "blocks": fe.blocks, "n": fe.n, "k": fe.k,
                   "nbits": fe.nbits, "bch_generator_hex": hex(fe.bch.g), "prim_poly_hex": hex(PRIM_POLY[fe.m])},
        "hwid": args.hwid,
        "R": bits_to_bytes(R).hex(),
        "record_body": rec.hex(),
        "K_dev": k_dev.hex(),
        "fingerprint": key_fingerprint(k_dev).hex(),
        "K_attest": attest_key(k_dev).hex(),
        "kem_seed": kem_seed(k_dev).hex(),
        "mock_k_dev_42_kem_seed": kem_seed(b"\x42" * 32).hex(),
        "record_mac_a": TV_MAC_A.hex(),
        "record_msg_v2_sha256_mac_a": hashlib.sha256(record_msg_v2(rec, args.hwid, TV_MAC_A)).hexdigest(),
        "rng_stream": bytes(stream).hex(),
        "cases": cases,
    }
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    print(f"Wrote {args.out}: {fe.describe()}, {len(cases)} reconstruction cases")
    if args.c_header:
        def carr(name, hx):
            b = bytes.fromhex(hx)
            body = ",".join(f"0x{x:02x}" for x in b)
            return f"static const uint8_t {name}[{len(b)}] = {{{body}}};\n"
        with open(args.c_header, "w") as f:
            f.write("/* Generated by fe_reference.py vectors: SYNTHETIC test data, not chip data. */\n")
            f.write("#pragma once\n#include <stdint.h>\n")
            f.write(f'#define TV_HWID "{args.hwid}"\n')
            f.write(carr("tv_R", out["R"]) + carr("tv_record_body", out["record_body"]))
            f.write(carr("tv_K_dev", out["K_dev"]) + carr("tv_fp", out["fingerprint"]))
            f.write(carr("tv_K_attest", out["K_attest"]) + carr("tv_rng_stream", out["rng_stream"]))
            f.write(f"#define TV_NCASES {len(cases)}\n")
            for i, c in enumerate(cases):
                f.write(carr(f"tv_case{i}_Rp", c["R_prime"]))
            f.write("static const uint8_t *const tv_case_Rp[TV_NCASES] = {"
                    + ",".join(f"tv_case{i}_Rp" for i in range(len(cases))) + "};\n")
            f.write("static const int tv_case_ok[TV_NCASES] = {"
                    + ",".join("1" if c["expect_ok"] else "0" for c in cases) + "};\n")
            f.write(f'static const char tv_bch_g_hex[] = "{fe.bch.g:x}";\n')
            f.write("/* A1: KEM seed = HKDF-Expand(K_dev, KEM_SEED_INFO, 64); record signature v2 message hash */\n")
            f.write(carr("tv_kem_seed", out["kem_seed"]))
            f.write("/* B4 mock client K_dev = 0x42 * 32 (shared with Track B) */\n")
            f.write(carr("tv_mock42_kem_seed", out["mock_k_dev_42_kem_seed"]))
            f.write(carr("tv_mac_a", out["record_mac_a"]) + carr("tv_mac_b", TV_MAC_B.hex()))
            f.write(carr("tv_msg_v2_sha256_mac_a", out["record_msg_v2_sha256_mac_a"]))
        print(f"Wrote C header {args.c_header}")


def cmd_selftest(_args):
    rng = random.Random(42)
    # HKDF RFC 5869 test case 1
    okm = hkdf_sha256(bytes.fromhex("0b" * 22), bytes.fromhex("000102030405060708090a0b0c"),
                      bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
    assert okm.hex() == ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                         "34007208d5b887185865"), "HKDF mismatch"
    print("HKDF-SHA256 RFC 5869 case 1: OK")
    # Expand alone (PRK given), RFC 5869 case 1 (L=42) and case 2 (L=82, 3 blocks)
    assert hkdf_expand_sha256(bytes.fromhex(RFC5869_C1_PRK), bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42).hex() \
        == RFC5869_C1_OKM
    assert hkdf_expand_sha256(bytes.fromhex(RFC5869_C2_PRK), bytes(range(0xb0, 0x100)), 82).hex() == RFC5869_C2_OKM
    # L=64 is T(1)||T(2), and its first half is the 32-byte expand
    kd = b"\x42" * 32
    t1 = hmac.new(kd, KEM_SEED_INFO + b"\x01", hashlib.sha256).digest()
    t2 = hmac.new(kd, t1 + KEM_SEED_INFO + b"\x02", hashlib.sha256).digest()
    assert kem_seed(kd) == t1 + t2 and kem_seed(kd)[:32] == hkdf_expand_sha256(kd, KEM_SEED_INFO, 32)
    print("HKDF-Expand RFC 5869 cases 1+2 (L=42, 82) and KEM seed (L=64 = T1||T2): OK")
    msg = record_msg_v2(b"\x00" * 711, DEFAULT_HWID, TV_MAC_A)
    assert len(msg) == 24 + 6 + len(DEFAULT_HWID) + 711 and msg.startswith(RECORD_SIG_LABEL + TV_MAC_A)
    print("Record signature v2 message layout: OK")
    # BCH: known k values, random error patterns up to t, beyond-t detection rate
    for m, t, k_expect in ((9, 24, 295), (10, 57, 453), (8, 12, 159), (9, 16, 367)):
        bch = BCH(m, t)
        assert bch.k >= k_expect, (m, t, bch.k)
        for trial in range(30):
            msg = [rng.getrandbits(1) for _ in range(bch.k)]
            cw = bch.encode(msg)
            ne = rng.randint(0, t)
            r = list(cw)
            for i in rng.sample(range(bch.n), ne):
                r[i] ^= 1
            dec, got = bch.decode(r)
            assert dec == cw and got == ne, (m, t, ne, got)
            assert bch.message(dec) == msg
        print(f"BCH({bch.n},{bch.k},t={t}): 30 random patterns with 0..t errors corrected: OK")
    bch = BCH(9, 24)
    detected = 0
    for trial in range(40):
        cw = bch.encode([rng.getrandbits(1) for _ in range(bch.k)])
        r = list(cw)
        for i in rng.sample(range(bch.n), bch.t + 8):
            r[i] ^= 1
        dec, _ = bch.decode(r)
        if dec is None or dec != cw:
            detected += 1 if dec is None else 0
    print(f"BCH(511,t=24) with t+8 errors: {detected}/40 reported as decoding failure "
          "(rest miscorrect; the KCV catches those)")
    # end-to-end
    fe = FuzzyExtractor()
    R = [rng.getrandbits(1) for _ in range(fe.nbits)]
    rec, k = fe.enroll(R, os.urandom)
    full = rec + b"\0" * SIG_LEN
    for ber in (0.0, 0.05, 0.10):
        Rp = [b ^ (1 if rng.random() < ber else 0) for b in R]
        k2, info = fe.reconstruct(Rp, full)
        assert k2 == k, (ber, info)
        print(f"End-to-end {fe.describe()} at BER {ber:.0%}: OK, block errors {info['block_errors']}")
    Rp = [b ^ (1 if rng.random() < 0.30 else 0) for b in R]
    k3, info = fe.reconstruct(Rp, full)
    assert k3 is None
    print(f"End-to-end at BER 30%: correctly rejected ({info['reason']})")
    # wrong hardware ID must not reproduce the key
    k4, info = fe.reconstruct(R, full, hwid="OTHER")
    assert k4 is None and "KCV" in info["reason"]
    print("Wrong hardwareID: rejected by KCV: OK")
    print("\nSELFTEST PASSED")


def cmd_kem_seed(args):
    k = bytes.fromhex(args.k_dev_hex)
    if len(k) != 32:
        sys.exit("K_dev must be 32 bytes (64 hex chars)")
    print("TEST VALUE ONLY: never run this on a real device key.")
    print(f"seed64 = {kem_seed(k).hex()}")
    print(f"d      = {kem_seed(k)[:32].hex()}\nz      = {kem_seed(k)[32:].hex()}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def code_args(p):
        p.add_argument("--rep", type=int, default=5)
        p.add_argument("--m", type=int, default=9, help="BCH n = 2^m - 1 (default 9 -> 511)")
        p.add_argument("--t", type=int, default=24)
        p.add_argument("--blocks", type=int, default=2)
        p.add_argument("--hwid", default=DEFAULT_HWID)

    p = sub.add_parser("selftest")
    p.set_defaults(fn=cmd_selftest)
    p = sub.add_parser("eval")
    p.add_argument("jsonl", nargs="+")
    p.add_argument("--labels", nargs="*", default=["en_tap", "en_tap_warm"])
    p.add_argument("--enroll", default="0", help="dump index, or majority:K")
    p.add_argument("--offset-bits", type=int, default=0)
    code_args(p)
    p.set_defaults(fn=cmd_eval)
    p = sub.add_parser("vectors")
    p.add_argument("--out", required=True)
    p.add_argument("--seed", type=int, default=20261212)
    p.add_argument("--c-header", help="also write the vectors as a C header for the host test")
    code_args(p)
    p.set_defaults(fn=cmd_vectors)
    p = sub.add_parser("kem-seed")
    p.add_argument("--k-dev-hex", default="42" * 32, help="test K_dev (default: the B4 mock 0x42*32)")
    p.set_defaults(fn=cmd_kem_seed)
    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
