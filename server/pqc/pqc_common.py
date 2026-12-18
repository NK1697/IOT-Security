"""
pqc_common.py - shared constants and helpers for the secure-iot PQC host tools (Track B).

Normative source: pqc/PQC_PUF_UPGRADE_PLAN.md, section 2 (key hierarchy) and section 3 (wire formats).
If this file and the plan disagree, the plan wins: fix this file, never the byte layout.

Primary implementation: liboqs (via liboqs-python). Independent cross-check: kyber-py / dilithium-py.
"""

import ctypes as ct
import hashlib
import hmac
import importlib.metadata as _md
import os
import warnings

# liboqs-python prints a line about faulthandler on import; keep tool output clean.
os.environ.setdefault("PYTHONFAULTHANDLER", "0")
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import oqs  # noqa: E402

# ----------------------------------------------------------------------------- algorithm names / sizes (plan §3)
KEM_ALG = "ML-KEM-512"
SIG_ALG = "ML-DSA-44"

MLKEM512_EK = 800
MLKEM512_DK = 1632
MLKEM512_CT = 768
MLKEM512_SS = 32
MLKEM512_SEED = 64          # d || z, never 32 (pitfall P1)
MLKEM512_ENC_COINS = 32     # m in FIPS 203 Encaps_internal

MLDSA44_PK = 1312
MLDSA44_SK = 2560
MLDSA44_SIG = 2420

# ----------------------------------------------------------------------------- labels (plan §2, §3). ASCII, no terminator.
LABEL_KEM_SEED = b"secure-iot/pqc/mlkem512/static/v1"
LABEL_DEVID = b"secure-iot/devid/v1"
LABEL_ATTEST = b"secure-iot/puf/attest/v1"
LABEL_HS_KEYS = b"secure-iot/hs/v1/keys"
CTX_HS_SERVER = b"secure-iot/hs/v1/server"
CTX_MANIFEST = b"secure-iot/manifest/v2"
LABEL_PUF_RECORD_V2 = b"secure-iot/puf-record/v2"

MOCK_K_DEV = b"\x42" * 32   # B4 mock device: stands in for the PUF output K_dev (not the KEM seed)
# Cross-thread check value from Track A1 (C puf_fe, fe_reference.py and pyca HKDFExpand agree):
MOCK_SEED64_HEX = ("6cfed31d05759a8359c7c6a8096f67da49842c9a220d35894323eba4718bdbb4"
                   "8d460cc3966b07af49fbbf5db79bfa42f02ea6ec7265b83603f89bd000dd9a96")

HARDWARE_ID = "ESP32-S3-WROOM-1"


# ----------------------------------------------------------------------------- versions
def lib_versions():
    """Exact versions of everything that produced an output file. Recorded in every JSON we write."""
    v = {"liboqs": oqs.oqs_version(), "liboqs-python": oqs.oqs_python_version()}
    for pkg in ("kyber-py", "dilithium-py", "cryptography"):
        try:
            v[pkg] = _md.version(pkg)
        except _md.PackageNotFoundError:
            v[pkg] = None
    return v


# ----------------------------------------------------------------------------- HKDF-SHA256 (RFC 5869)
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """One RFC 5869 Expand call. L=64 is T(1)||T(2), not two 32-byte calls (pitfall P10)."""
    if length > 255 * 32:
        raise ValueError("HKDF-Expand length too large")
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


# ----------------------------------------------------------------------------- key hierarchy (plan §2)
def kem_seed_from_kdev(k_dev: bytes) -> bytes:
    if len(k_dev) != 32:
        raise ValueError("K_dev must be 32 bytes")
    return hkdf_expand(k_dev, LABEL_KEM_SEED, MLKEM512_SEED)


def device_id_from_ek(ek: bytes) -> bytes:
    if len(ek) != MLKEM512_EK:
        raise ValueError("ek must be 800 bytes")
    return hashlib.sha256(LABEL_DEVID + ek).digest()[:16]


def key_id(pk: bytes) -> bytes:
    """key_id = SHA-256(pk)[0:8] (manifest v2 vendor_key_id, plan §3.5)."""
    return hashlib.sha256(pk).digest()[:8]


# ----------------------------------------------------------------------------- liboqs wrappers
def _kem():
    return oqs.KeyEncapsulation(KEM_ALG)


def mlkem_keypair_derand(seed64: bytes):
    """FIPS 203 KeyGen_internal(d, z) with seed64 = d || z. Returns (ek, dk)."""
    if len(seed64) != MLKEM512_SEED:
        raise ValueError("ML-KEM seed must be 64 bytes (d||z)")
    with _kem() as k:
        ek = k.generate_keypair_seed(seed64)
        dk = k.export_secret_key()
    return bytes(ek), bytes(dk)


def mlkem_encaps(ek: bytes):
    """Randomized encapsulation. Returns (ct, ss)."""
    with _kem() as k:
        c, s = k.encap_secret(ek)
    return bytes(c), bytes(s)


def mlkem_encaps_derand(ek: bytes, coins: bytes):
    """FIPS 203 Encaps_internal(ek, m) with fixed 32-byte m. liboqs-python has no wrapper, so call C."""
    if len(ek) != MLKEM512_EK or len(coins) != MLKEM512_ENC_COINS:
        raise ValueError("bad ek or coins length")
    with _kem() as k:
        ctb = ct.create_string_buffer(MLKEM512_CT)
        ssb = ct.create_string_buffer(MLKEM512_SS)
        rv = oqs.native().OQS_KEM_encaps_derand(
            k._kem, ct.byref(ctb), ct.byref(ssb),
            ct.create_string_buffer(ek, MLKEM512_EK), ct.create_string_buffer(coins, MLKEM512_ENC_COINS))
        if rv != 0:
            raise RuntimeError("OQS_KEM_encaps_derand failed (rv=%d)" % rv)
        return bytes(ctb.raw), bytes(ssb.raw)


def mlkem_decaps(dk: bytes, ctxt: bytes) -> bytes:
    with oqs.KeyEncapsulation(KEM_ALG, secret_key=dk) as k:
        return bytes(k.decap_secret(ctxt))


def mldsa_keypair():
    with oqs.Signature(SIG_ALG) as s:
        pk = s.generate_keypair()
        sk = s.export_secret_key()
    return bytes(pk), bytes(sk)


def mldsa_sign(sk: bytes, msg: bytes, ctx: bytes) -> bytes:
    """Pure ML-DSA-44 with context string (FIPS 204 §5.2), hedged."""
    with oqs.Signature(SIG_ALG, secret_key=sk) as s:
        return bytes(s.sign_with_ctx_str(msg, ctx))


def mldsa_verify(pk: bytes, msg: bytes, sig: bytes, ctx: bytes) -> bool:
    with oqs.Signature(SIG_ALG) as s:
        return bool(s.verify_with_ctx_str(msg, sig, ctx, pk))


def ctx_support():
    """True if this liboqs build signs/verifies ML-DSA-44 with ctx strings (required by the protocol)."""
    with oqs.Signature(SIG_ALG) as s:
        d = s.details
    return bool(d.get("sig_with_ctx_support") or d.get("supports_context_signing"))


# ----------------------------------------------------------------------------- C header writer
def c_array_lines(data: bytes, per_line: int = 8, indent: str = "    ") -> str:
    """Same layout as main/vendor_public_key.h: 8 bytes per line, lowercase 0x.., last line without comma."""
    rows = [", ".join("0x%02x" % b for b in data[i:i + per_line]) for i in range(0, len(data), per_line)]
    return ",\n".join(indent + r for r in rows)


def c_byte_array(name: str, data: bytes) -> str:
    return "static const uint8_t %s[%d] = {\n%s\n};\n" % (name, len(data), c_array_lines(data))


# ----------------------------------------------------------------------------- key locations
# Private keys live OUTSIDE the repository, in SECURE_IOT_KEYDIR (default ~/secure-iot-keys, 0700).
# Public halves live in <repo>/keys/ and the firmware headers. See .env.example and `make keygen`.
KEYDIR = os.environ.get("SECURE_IOT_KEYDIR") or "~/secure-iot-keys"


def key_path(name: str) -> str:
    """Default path of a private key file in the key dir (not expanded; argparse callers expanduser)."""
    return os.path.join(KEYDIR, name)


def write_private(path, data: bytes):
    """Write a secret file with mode 0600, refusing to overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(path, 0o600)


# ----------------------------------------------------------------------------- synthetic TEST keys (vectors only)
def det_bytes(label: str, n: int) -> bytes:
    """Deterministic synthetic bytes: SHA-256 counter stream over a label. Never a real key."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"secure-iot/kat/v1|" + label.encode() + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


def test_mldsa_key(label: str):
    """Deterministic ML-DSA-44 TEST key pair (pk, sk) from a label (FIPS 204 KeyGen from 32-byte xi)."""
    from dilithium_py.ml_dsa import ML_DSA_44 as DPY
    return DPY.key_derive(det_bytes("mldsa44-testkey/" + label, 32))


def mldsa_sign_det(sk: bytes, msg: bytes, ctx: bytes) -> bytes:
    """FIPS 204 deterministic variant (rnd = 0^32). Verifies like any hedged signature; used for vectors."""
    from dilithium_py.ml_dsa import ML_DSA_44 as DPY
    return DPY.sign(sk, msg, ctx=ctx, deterministic=True)


def test_p256_key(label: str):
    """Deterministic ECDSA P-256 TEST private key from a label."""
    from cryptography.hazmat.primitives.asymmetric import ec
    n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
    d = int.from_bytes(det_bytes("p256-testkey/" + label, 32), "big") % (n - 1) + 1
    return ec.derive_private_key(d, ec.SECP256R1())


def p256_raw65(key_or_pub) -> bytes:
    from cryptography.hazmat.primitives import serialization
    pub = key_or_pub.public_key() if hasattr(key_or_pub, "public_key") else key_or_pub
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def c_string(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


class DetRng:
    """Deterministic byte source for --deterministic modes and vectors: SHA-256 counter stream over a label.
    Every call consumes the next n bytes, so the call order is part of the vector definition."""

    def __init__(self, label: str):
        self.label, self.ctr = label, 0

    def __call__(self, n: int) -> bytes:
        out = det_bytes("%s/%d" % (self.label, self.ctr), n)
        self.ctr += 1
        return out


def os_rng(n: int) -> bytes:
    return os.urandom(n)
