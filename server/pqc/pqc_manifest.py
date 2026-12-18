"""
pqc_manifest.py - manifest v2 (plan section 3.5): build, sign, and verify exactly as the device will.

Body, 128 bytes, big-endian:
    0  magic "SIMF" | 4 fmt=0x0002 | 6 body_len=128 | 8 target_id[32] ASCII zero-padded
   40  monotonic_version u32 | 44 fw_size u32 | 48 fw_sha256[32] | 80 build_id[16] ASCII zero-padded
   96  vendor_key_id[8] = SHA-256(vendor_mldsa_pk)[0:8] | 104 flags u32 (bit0 HAS_ECDSA)
  108  security_version u32 (0 for now) | 112 reserved[16] = 0
Signatures:
  128  ML-DSA-44 sig (2420) over M = body, ctx "secure-iot/manifest/v2"
 2548  ECDSA P-256 raw r||s (64) over SHA-256("secure-iot/manifest/v2" || body), present iff flags bit0
Total 2612 bytes with ECDSA, 2548 without.

Device check order (verify_manifest reproduces it, and the failing step name is what the vectors record):
  length -> format (magic/fmt/body_len/reserved/flags/security_version/length-vs-flags)
  -> target -> key_id -> mldsa -> ecdsa -> version -> size        ... then after download: digest
"""

import hashlib
import hmac
import struct

import pqc_common as P

MAGIC = b"SIMF"
FMT = 0x0002
BODY_LEN = 128
FLAG_HAS_ECDSA = 0x00000001
ECDSA_SIG_LEN = 64
LEN_NO_ECDSA = BODY_LEN + P.MLDSA44_SIG          # 2548
LEN_WITH_ECDSA = LEN_NO_ECDSA + ECDSA_SIG_LEN    # 2612
OTA_PARTITION_SIZE = 0x180000                    # partitions.csv ota_0/ota_1

STEPS = ("length", "format", "target", "key_id", "mldsa", "ecdsa", "version", "size", "digest")


class ManifestError(Exception):
    def __init__(self, step, detail):
        super().__init__("%s: %s" % (step, detail))
        self.step = step
        self.detail = detail


def _pad(s: str, n: int, what: str) -> bytes:
    b = s.encode("ascii")
    if len(b) > n:
        raise ValueError("%s longer than %d bytes" % (what, n))
    return b + b"\x00" * (n - len(b))


def build_body(target_id, version, fw_size, fw_sha256, build_id, vendor_key_id, flags=FLAG_HAS_ECDSA,
               security_version=0, reserved=b"\x00" * 16) -> bytes:
    body = (MAGIC + struct.pack(">HH", FMT, BODY_LEN) + _pad(target_id, 32, "target_id")
            + struct.pack(">II", version, fw_size) + fw_sha256 + _pad(build_id, 16, "build_id")
            + vendor_key_id + struct.pack(">II", flags, security_version) + reserved)
    assert len(body) == BODY_LEN
    return body


def parse_body(body: bytes) -> dict:
    magic, fmt, blen = body[0:4], *struct.unpack(">HH", body[4:8])
    version, fw_size = struct.unpack(">II", body[40:48])
    flags, secver = struct.unpack(">II", body[104:112])
    return {"magic": magic, "fmt": fmt, "body_len": blen,
            "target_id_raw": body[8:40], "target_id": body[8:40].rstrip(b"\x00").decode("ascii", "replace"),
            "monotonic_version": version, "fw_size": fw_size, "fw_sha256": body[48:80],
            "build_id": body[80:96].rstrip(b"\x00").decode("ascii", "replace"),
            "vendor_key_id": body[96:104], "flags": flags, "security_version": secver,
            "reserved": body[112:128]}


def ecdsa_sign(ecdsa_key, body: bytes, deterministic=False) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    algo = ec.ECDSA(hashes.SHA256(), deterministic_signing=True) if deterministic else ec.ECDSA(hashes.SHA256())
    r, s = decode_dss_signature(ecdsa_key.sign(P.CTX_MANIFEST + body, algo))
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def ecdsa_verify(raw65_pub: bytes, body: bytes, sig: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    try:
        pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw65_pub)
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                   P.CTX_MANIFEST + body, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def sign_manifest(body: bytes, mldsa_sk: bytes, ecdsa_key=None, deterministic=False) -> bytes:
    """deterministic=True: FIPS 204 deterministic ML-DSA (dilithium-py) + RFC 6979 ECDSA, for vectors."""
    if deterministic:
        from dilithium_py.ml_dsa import ML_DSA_44 as DPY
        sig = DPY.sign(mldsa_sk, body, ctx=P.CTX_MANIFEST, deterministic=True)
    else:
        sig = P.mldsa_sign(mldsa_sk, body, P.CTX_MANIFEST)
    blob = body + sig
    if ecdsa_key is not None:
        blob += ecdsa_sign(ecdsa_key, body, deterministic)
    return blob


def verify_manifest(blob: bytes, *, hardware_id: str, vendor_mldsa_pk: bytes, vendor_ecdsa_pub65: bytes,
                    current_version: int, nvs_max_ver: int = 0, require_ecdsa: bool = True,
                    ota_partition_size: int = OTA_PARTITION_SIZE, cross_check: bool = True) -> dict:
    """Device-side checks in the device's order. Raises ManifestError(step) at the first failure."""
    # 1. length
    if len(blob) not in (LEN_NO_ECDSA, LEN_WITH_ECDSA):
        raise ManifestError("length", "%d bytes" % len(blob))
    body = blob[:BODY_LEN]
    f = parse_body(body)
    # 2. format
    if f["magic"] != MAGIC or f["fmt"] != FMT or f["body_len"] != BODY_LEN:
        raise ManifestError("format", "magic/fmt/body_len")
    if f["reserved"] != b"\x00" * 16:
        raise ManifestError("format", "reserved not zero")
    if f["flags"] & ~FLAG_HAS_ECDSA:
        raise ManifestError("format", "unknown flag bits 0x%08x" % f["flags"])
    if require_ecdsa and not f["flags"] & FLAG_HAS_ECDSA:
        raise ManifestError("format", "HAS_ECDSA required")
    has_ecdsa = bool(f["flags"] & FLAG_HAS_ECDSA)
    if len(blob) != (LEN_WITH_ECDSA if has_ecdsa else LEN_NO_ECDSA):
        raise ManifestError("format", "length does not match flags")
    if f["security_version"] != 0:
        raise ManifestError("format", "security_version must be 0")
    # 3. target (exact string, padding all zero)
    if f["target_id_raw"] != _pad(hardware_id, 32, "hardware_id"):
        raise ManifestError("target", repr(f["target_id_raw"].rstrip(b"\x00")))
    # 4. key id
    if not hmac.compare_digest(f["vendor_key_id"], P.key_id(vendor_mldsa_pk)):
        raise ManifestError("key_id", f["vendor_key_id"].hex())
    # 5. ML-DSA-44
    sig = blob[BODY_LEN:LEN_NO_ECDSA]
    ok = P.mldsa_verify(vendor_mldsa_pk, body, sig, P.CTX_MANIFEST)
    if cross_check:
        from dilithium_py.ml_dsa import ML_DSA_44 as DPY
        if DPY.verify(vendor_mldsa_pk, body, sig, ctx=P.CTX_MANIFEST) != ok:
            raise AssertionError("liboqs and dilithium-py disagree on a manifest signature")
    if not ok:
        raise ManifestError("mldsa", "signature invalid")
    # 6. ECDSA
    if has_ecdsa and not ecdsa_verify(vendor_ecdsa_pub65, body, blob[LEN_NO_ECDSA:LEN_WITH_ECDSA]):
        raise ManifestError("ecdsa", "signature invalid")
    # 7. version
    floor = max(current_version, nvs_max_ver)
    if f["monotonic_version"] <= floor:
        raise ManifestError("version", "%d <= %d" % (f["monotonic_version"], floor))
    # 8. size
    if not 0 < f["fw_size"] <= ota_partition_size:
        raise ManifestError("size", str(f["fw_size"]))
    return f


def check_image(fields: dict, image: bytes):
    """After download: size and SHA-256 (constant time compare)."""
    if len(image) != fields["fw_size"] or not hmac.compare_digest(hashlib.sha256(image).digest(),
                                                                  fields["fw_sha256"]):
        raise ManifestError("digest", "image size or SHA-256 mismatch")


def manifest_json(blob: bytes) -> dict:
    f = parse_body(blob[:BODY_LEN])
    return {"format": "secure-iot manifest v2", "total_len": len(blob),
            "target_id": f["target_id"], "monotonic_version": f["monotonic_version"],
            "fw_size": f["fw_size"], "fw_sha256": f["fw_sha256"].hex(), "build_id": f["build_id"],
            "vendor_key_id": f["vendor_key_id"].hex(), "flags": f["flags"],
            "security_version": f["security_version"],
            "body_hex": blob[:BODY_LEN].hex(), "mldsa_sig_sha256": hashlib.sha256(blob[BODY_LEN:LEN_NO_ECDSA]).hexdigest(),
            "ecdsa_sig_hex": blob[LEN_NO_ECDSA:].hex() or None, "manifest_sha256": hashlib.sha256(blob).hexdigest()}
