#!/usr/bin/env python3
"""
pqc_kat.py - Track B0: cross-implementation known-answer tests and library vectors.

Checks liboqs (via liboqs-python) against kyber-py / dilithium-py, the two independent
FIPS 203 / FIPS 204 implementations, and writes the vectors Track A2 compiles into its
on-device self test.

  ML-KEM-512  (N random 64-byte d||z seeds)
    - liboqs generate_keypair_seed(d||z) == kyber-py key_derive(d||z), for ek AND dk (dk contains z)
    - cross encaps/decaps in both directions
    - derandomized encaps: liboqs OQS_KEM_encaps_derand == kyber-py Encaps_internal (same ct, same ss)
    - implicit rejection: a tampered ct decapsulates to the same pseudo-random ss in both (proves z is used)
    - encapsulation-key check (FIPS 203 §7.2): both refuse an ek with a coefficient >= q
  ML-DSA-44 (pure, with context string)
    - ctx API present: liboqs sign_with_ctx_str / verify_with_ctx_str, dilithium-py ctx=
    - liboqs sign(ctx) -> dilithium-py verify(ctx), and the reverse
    - sk encodings agree: dilithium-py pk_from_sk(liboqs sk) == liboqs pk, each lib signs with the other's sk
    - negatives in both libs: wrong ctx, empty ctx, bit-flipped signature, modified message
  Key hierarchy (plan §2)
    - seed64 for mock K_dev = 0x42*32 equals the value Track A1 computed in C and fe_reference.py

Outputs (deterministic: re-running gives identical bytes for the same library versions):
  vectors/pqc_vectors_lib.json   3 ML-KEM-512 keypair_derand/enc_derand/dec vectors,
                                 3 ML-DSA-44 verify vectors (valid, bit-flipped sig, wrong ctx)
  vectors/pqc_vectors_lib.h      the same as a C header for the A2 self test

Exit status 0 only if every check passes (Gate B0).
"""

import argparse
import hashlib
import json
import os
import random
import sys

import pqc_common as P

from kyber_py.ml_kem import ML_KEM_512 as KPY
from dilithium_py.ml_dsa import ML_DSA_44 as DPY

FAILS = []


def check(cond, what):
    if cond:
        print("  PASS  " + what)
    else:
        print("  FAIL  " + what)
        FAILS.append(what)
    return cond


def det(label: str, n: int) -> bytes:
    """Deterministic test bytes: SHA-256 counter stream over a label. Synthetic, never a real key."""
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(b"secure-iot/kat/v1|" + label.encode() + i.to_bytes(4, "big")).digest()
        i += 1
    return out[:n]


def flip_bit(b: bytes, byte_idx: int, bit: int = 0) -> bytes:
    x = bytearray(b)
    x[byte_idx] ^= 1 << bit
    return bytes(x)


# ============================================================================ ML-KEM-512
def kem_cross(seed64: bytes, rnd) -> bool:
    ok = True
    ek_o, dk_o = P.mlkem_keypair_derand(seed64)
    ek_k, dk_k = KPY.key_derive(seed64)
    ok &= ek_o == ek_k and dk_o == dk_k
    ok &= len(ek_o) == P.MLKEM512_EK and len(dk_o) == P.MLKEM512_DK
    ok &= dk_o[-32:] == seed64[32:]                     # z is the last 32 bytes of dk (FIPS 203 Alg. 16)

    ct1, ss1 = P.mlkem_encaps(ek_o)                     # liboqs -> kyber-py
    ok &= KPY.decaps(dk_k, ct1) == ss1
    ss2, ct2 = KPY.encaps(ek_k)                         # kyber-py -> liboqs
    ok &= P.mlkem_decaps(dk_o, ct2) == ss2

    m = bytes(rnd.getrandbits(8) for _ in range(32))    # derandomized encaps
    ct3, ss3 = P.mlkem_encaps_derand(ek_o, m)
    ss3k, ct3k = KPY._encaps_internal(ek_k, m)
    ok &= ct3 == ct3k and ss3 == ss3k

    bad = flip_bit(ct3, 5)                              # implicit rejection uses z
    rej_o = P.mlkem_decaps(dk_o, bad)
    ok &= rej_o == KPY.decaps(dk_k, bad) and rej_o != ss3
    return ok


def kem_bad_ek_refused(seed64: bytes) -> bool:
    ek, _ = P.mlkem_keypair_derand(seed64)
    bad = bytearray(ek)
    bad[0] = 0xFF                                       # first 12-bit coefficient := 0xFFF = 4095 >= q (3329)
    bad[1] |= 0x0F
    bad = bytes(bad)
    oqs_refused = kpy_refused = False
    try:
        P.mlkem_encaps(bad)
    except Exception:
        oqs_refused = True
    try:
        KPY.encaps(bad)
    except Exception:
        kpy_refused = True
    return oqs_refused and kpy_refused


def kem_vector(i: int) -> dict:
    seed64 = det("mlkem512/seed/%d" % i, 64)
    coins = det("mlkem512/enc/%d" % i, 32)
    ek, dk = P.mlkem_keypair_derand(seed64)
    ct, ss = P.mlkem_encaps_derand(ek, coins)
    ct_bad = flip_bit(ct, 100 + i)
    ss_rej = P.mlkem_decaps(dk, ct_bad)
    # every field re-derived by the second implementation
    ek_k, dk_k = KPY.key_derive(seed64)
    ss_k, ct_k = KPY._encaps_internal(ek_k, coins)
    assert (ek, dk, ct, ss) == (ek_k, dk_k, ct_k, ss_k), "kyber-py disagrees on vector %d" % i
    assert P.mlkem_decaps(dk, ct) == ss and KPY.decaps(dk_k, ct) == ss
    assert KPY.decaps(dk_k, ct_bad) == ss_rej
    return {
        "name": "mlkem512-kat-%d" % i,
        "seed64": seed64.hex(), "enc_coins": coins.hex(),
        "ek": ek.hex(), "dk": dk.hex(), "ct": ct.hex(), "ss": ss.hex(),
        "ct_tampered": ct_bad.hex(), "ss_implicit_reject": ss_rej.hex(),
    }


# ============================================================================ ML-DSA-44
def dsa_cross(rnd) -> bool:
    ok = True
    msg = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(1, 300)))
    ctx = P.CTX_MANIFEST if rnd.random() < 0.5 else P.CTX_HS_SERVER
    other = P.CTX_HS_SERVER if ctx == P.CTX_MANIFEST else P.CTX_MANIFEST

    pk_o, sk_o = P.mldsa_keypair()                          # liboqs key, liboqs sig -> dilithium-py
    sig_o = P.mldsa_sign(sk_o, msg, ctx)
    ok &= len(pk_o) == P.MLDSA44_PK and len(sk_o) == P.MLDSA44_SK and len(sig_o) == P.MLDSA44_SIG
    ok &= DPY.verify(pk_o, msg, sig_o, ctx=ctx)
    ok &= P.mldsa_verify(pk_o, msg, sig_o, ctx)

    pk_d, sk_d = DPY.keygen()                               # dilithium-py key, dilithium-py sig -> liboqs
    sig_d = DPY.sign(sk_d, msg, ctx=ctx)
    ok &= P.mldsa_verify(pk_d, msg, sig_d, ctx)

    ok &= DPY.pk_from_sk(sk_o) == pk_o                      # sk encoding agrees (pitfall P4)
    ok &= P.mldsa_verify(pk_o, msg, DPY.sign(sk_o, msg, ctx=ctx), ctx)
    ok &= DPY.verify(pk_d, msg, P.mldsa_sign(sk_d, msg, ctx), ctx=ctx)

    for pk, sig in ((pk_o, sig_o), (pk_d, sig_d)):          # negatives, both libs
        bad_sig = flip_bit(sig, rnd.randrange(P.MLDSA44_SIG), rnd.randrange(8))
        bad_msg = flip_bit(msg, rnd.randrange(len(msg)))
        for m_, s_, c_ in ((msg, sig, other), (msg, sig, b""), (msg, bad_sig, ctx), (bad_msg, sig, ctx)):
            ok &= not P.mldsa_verify(pk, m_, s_, c_)
            ok &= not DPY.verify(pk, m_, s_, ctx=c_)
    return ok


def dsa_vectors() -> dict:
    xi = det("mldsa44/keyseed", 32)
    pk, sk = DPY.key_derive(xi)
    msg = det("mldsa44/msg", 128)                           # same size as a manifest v2 body
    ctx = P.CTX_MANIFEST
    sig = DPY.sign(sk, msg, ctx=ctx, deterministic=True)
    assert P.mldsa_verify(pk, msg, sig, ctx), "liboqs refuses the dilithium-py deterministic signature"
    assert P.mldsa_verify(pk, msg, P.mldsa_sign(sk, msg, ctx), ctx), "liboqs cannot sign with the derived sk"
    vec = [
        ("mldsa44-valid", msg, sig, ctx, True),
        ("mldsa44-sig-bitflip", msg, flip_bit(sig, 1000, 3), ctx, False),
        ("mldsa44-wrong-ctx", msg, sig, P.CTX_HS_SERVER, False),
    ]
    out = []
    for name, m, s, c, expect in vec:
        r_o, r_d = P.mldsa_verify(pk, m, s, c), DPY.verify(pk, m, s, ctx=c)
        assert r_o == expect and r_d == expect, "%s: liboqs=%s dilithium-py=%s" % (name, r_o, r_d)
        out.append({"name": name, "msg": m.hex(), "ctx": c.decode(), "ctx_hex": c.hex(),
                    "sig": s.hex(), "expect_valid": expect})
    return {"pk": pk.hex(), "key_seed_xi": xi.hex(), "key_id": P.key_id(pk).hex(), "vectors": out}


# ============================================================================ outputs
def mock_device() -> dict:
    seed = P.kem_seed_from_kdev(P.MOCK_K_DEV)
    ek, _ = P.mlkem_keypair_derand(seed)
    return {"note": "mock K_dev = 0x42*32 (stands in for the PUF output), plan section 2",
            "k_dev": P.MOCK_K_DEV.hex(), "seed64": seed.hex(), "ek_static": ek.hex(),
            "ek_static_sha256": hashlib.sha256(ek).hexdigest(),
            "device_id": P.device_id_from_ek(ek).hex()}


def write_c_header(path, data, versions):
    kem, dsa = data["mlkem512"], data["mldsa44"]
    n = len(kem)
    L = ["/* pqc_vectors_lib.h - generated by server/pqc/pqc_kat.py. Do not edit.",
         " * Synthetic test vectors for the Track A2 on-device self test (pqc_selftest()).",
         " * liboqs %s, liboqs-python %s, kyber-py %s, dilithium-py %s" % (
             versions["liboqs"], versions["liboqs-python"], versions["kyber-py"], versions["dilithium-py"]),
         " * ML-KEM-512: keypair_derand(seed64) -> ek, dk; enc_derand(ek, coins) -> ct, ss; dec(dk, ct) == ss;",
         " *             dec(dk, ct_tampered) == ss_implicit_reject.",
         " * ML-DSA-44:  pure ML-DSA with context string; verify(pk, msg, sig[i], ctx[i]) == expect_valid[i]. */",
         "#ifndef PQC_VECTORS_LIB_H", "#define PQC_VECTORS_LIB_H", "#include <stdint.h>", "#include <stdbool.h>",
         "#include <stddef.h>", "",
         "#define PQC_KAT_MLKEM512_COUNT %d" % n,
         "#define PQC_KAT_MLDSA44_COUNT %d" % len(dsa["vectors"]), ""]

    def arr2(name, field, size):
        body = ",\n".join("    {\n%s\n    }" % P.c_array_lines(bytes.fromhex(v[field]), indent="        ")
                          for v in kem)
        return "static const uint8_t %s[%d][%d] = {\n%s\n};\n" % (name, n, size, body)

    L.append(arr2("pqc_kat_mlkem512_seed64", "seed64", 64))
    L.append(arr2("pqc_kat_mlkem512_enc_coins", "enc_coins", 32))
    L.append(arr2("pqc_kat_mlkem512_ek", "ek", P.MLKEM512_EK))
    L.append(arr2("pqc_kat_mlkem512_dk", "dk", P.MLKEM512_DK))
    L.append(arr2("pqc_kat_mlkem512_ct", "ct", P.MLKEM512_CT))
    L.append(arr2("pqc_kat_mlkem512_ss", "ss", P.MLKEM512_SS))
    L.append(arr2("pqc_kat_mlkem512_ct_tampered", "ct_tampered", P.MLKEM512_CT))
    L.append(arr2("pqc_kat_mlkem512_ss_implicit_reject", "ss_implicit_reject", P.MLKEM512_SS))

    v = dsa["vectors"]
    L.append(P.c_byte_array("pqc_kat_mldsa44_pk", bytes.fromhex(dsa["pk"])))
    msg = bytes.fromhex(v[0]["msg"])
    assert all(x["msg"] == v[0]["msg"] for x in v)
    L.append(P.c_byte_array("pqc_kat_mldsa44_msg", msg))
    body = ",\n".join("    {\n%s\n    }" % P.c_array_lines(bytes.fromhex(x["sig"]), indent="        ") for x in v)
    L.append("static const uint8_t pqc_kat_mldsa44_sig[%d][%d] = {\n%s\n};\n" % (len(v), P.MLDSA44_SIG, body))
    L.append("static const char *const pqc_kat_mldsa44_ctx[%d] = { %s };" % (
        len(v), ", ".join('"%s"' % x["ctx"] for x in v)))
    L.append("static const size_t pqc_kat_mldsa44_ctx_len[%d] = { %s };" % (
        len(v), ", ".join(str(len(x["ctx"])) for x in v)))
    L.append("static const bool pqc_kat_mldsa44_expect_valid[%d] = { %s };" % (
        len(v), ", ".join("true" if x["expect_valid"] else "false" for x in v)))
    L.append("static const char *const pqc_kat_mldsa44_name[%d] = { %s };" % (
        len(v), ", ".join('"%s"' % x["name"] for x in v)))
    L += ["", "#endif /* PQC_VECTORS_LIB_H */", ""]
    with open(path, "w") as f:
        f.write("\n".join(L))


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=10, help="random seeds / signing rounds (default 10)")
    ap.add_argument("--rng-seed", type=int, help="seed the random cross checks (default: os.urandom)")
    ap.add_argument("--out-dir", default=os.path.join(here, "vectors"))
    args = ap.parse_args()

    versions = P.lib_versions()
    versions.pop("cryptography", None)     # not used for vectors; keeps outputs identical across machines
    print("Versions: " + ", ".join("%s %s" % kv for kv in versions.items()))
    rng_seed = args.rng_seed if args.rng_seed is not None else int.from_bytes(os.urandom(8), "big")
    rnd = random.Random(rng_seed)
    print("Random cross-check seed: %d (re-run with --rng-seed %d)" % (rng_seed, rng_seed))

    print("\n[1] API and version checks")
    check(versions["liboqs"].startswith("0.16"), "liboqs is 0.16.x (%s)" % versions["liboqs"])
    check(P.ctx_support(), "liboqs ML-DSA-44 supports context strings (sign_with_ctx_str/verify_with_ctx_str)")
    import inspect
    check("ctx" in inspect.signature(DPY.sign).parameters and "ctx" in inspect.signature(DPY.verify).parameters,
          "dilithium-py sign/verify take ctx=")
    with P.oqs.KeyEncapsulation(P.KEM_ALG) as k:
        d = k.details
    check(d.get("version") == "FIPS203" and d.get("length_keypair_seed") == 64,
          "liboqs ML-KEM-512 is FIPS 203 with a 64-byte keypair seed (got %s, %s)"
          % (d.get("version"), d.get("length_keypair_seed")))
    with P.oqs.Signature(P.SIG_ALG) as s:
        d = s.details
    check(d.get("version") == "FIPS204" and (d["length_public_key"], d["length_secret_key"], d["length_signature"])
          == (P.MLDSA44_PK, P.MLDSA44_SK, P.MLDSA44_SIG), "liboqs ML-DSA-44 is FIPS 204, sizes 1312/2560/2420")

    print("\n[2] ML-KEM-512 cross-implementation, %d random 64-byte (d, z) seeds" % args.n)
    for i in range(args.n):
        seed = bytes(rnd.getrandbits(8) for _ in range(64))
        check(kem_cross(seed, rnd), "seed %d: ek/dk equal, cross encaps/decaps, encaps_derand, implicit reject" % i)
    check(kem_bad_ek_refused(bytes(64)), "encapsulation-key check: both libs refuse ek with coefficient >= q")

    print("\n[3] ML-DSA-44 pure + ctx, both directions, %d rounds" % args.n)
    for i in range(args.n):
        check(dsa_cross(rnd), "round %d: liboqs<->dilithium-py sign/verify, sk encoding, 8 negatives" % i)

    print("\n[4] Key hierarchy (plan section 2)")
    md = mock_device()
    check(md["seed64"] == P.MOCK_SEED64_HEX, "seed64(K_dev=0x42*32) matches Track A1 value")
    ek_k, _ = KPY.key_derive(bytes.fromhex(md["seed64"]))
    check(ek_k.hex() == md["ek_static"], "mock ek_static identical in both libs")
    print("        mock device_id = %s" % md["device_id"])

    print("\n[5] Vectors")
    data = None
    try:
        data = {
            "format": "secure-iot/pqc-vectors-lib/v1",
            "generator": "server/pqc/pqc_kat.py",
            "plan": "pqc/PQC_PUF_UPGRADE_PLAN.md v1, sections 2-3",
            "versions": versions,
            "mlkem512": [kem_vector(i) for i in range(3)],
            "mldsa44": dsa_vectors(),
            "mock_device": md,
        }
        check(True, "3 ML-KEM-512 + 3 ML-DSA-44 vectors built and re-checked in both libs")
    except AssertionError as e:
        check(False, "vector generation: %s" % e)

    if FAILS:
        print("\nGate B0: FAIL (%d checks). No vectors written." % len(FAILS))
        return 1
    os.makedirs(args.out_dir, exist_ok=True)
    jpath = os.path.join(args.out_dir, "pqc_vectors_lib.json")
    hpath = os.path.join(args.out_dir, "pqc_vectors_lib.h")
    with open(jpath, "w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")
    write_c_header(hpath, data, versions)
    for p in (jpath, hpath):
        print("  wrote %s  sha256=%s" % (p, hashlib.sha256(open(p, "rb").read()).hexdigest()))
    print("\nGate B0: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
