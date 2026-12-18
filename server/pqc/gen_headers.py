#!/usr/bin/env python3
"""
gen_headers.py - Track B1: PQC signing keys, provisioning key, and the C headers firmware compiles in.

Keys (private halves only ever live in --keydir, default ~/secure-iot-keys, dir 0700, files 0600):
  vendor_mldsa       ML-DSA-44, OFFLINE, signs manifest v2 (ctx "secure-iot/manifest/v2")
                     vendor_mldsa_sk.bin (2560 B, FIPS 204 encoding) + vendor_mldsa_pk.bin (1312 B raw)
  server_mldsa       ML-DSA-44, ONLINE on the OTA server, signs ServerHello (ctx "secure-iot/hs/v1/server")
                     server_mldsa_sk.bin + server_mldsa_pk.bin
  vendor_ecdsa       ECDSA P-256, OFFLINE, second (classical) signature of manifest v2 and the legacy
                     text manifest: vendor_private.pem (PKCS8) -> keys/vendor_public.pem + vendor_public_key.h
  provisioning_p256  ECDSA P-256, signs PUF helper records v2 (plan section 3.6)
                     provisioning_p256.pem (PKCS8, unencrypted)
                     Same files and byte-identical outputs as puf_tools/puf_provision.py keygen (Track A1).
                     Whichever tool runs first creates the key; the other reuses it.

Public outputs (safe to commit / share):
  <repo>/keys/vendor_mldsa_pk.bin, <repo>/keys/server_mldsa_pk.bin, <repo>/keys/provisioning_public.pem
  <repo>/keys/pqc_public_keys.json        key ids and SHA-256 of each public key, plus tool versions
  <header-dir>/vendor_mldsa_pk.h          vendor_mldsa_pk[1312], vendor_mldsa_key_id[8]
  <header-dir>/server_mldsa_pk.h          server_mldsa_pk[1312], server_mldsa_key_id[8]
  <header-dir>/provisioning_public_key.h  provisioning_public_key[65] (0x04||X||Y)

Idempotent: existing keys are never overwritten or rotated; re-running just re-validates them and rewrites
the public files and headers (identical bytes). key_id = SHA-256(pk)[0:8] is printed for each ML-DSA key.
A public file in the repo that differs from the key dir stops the run, unless --fresh (first key generation
on a new clone: the committed public keys are the upstream author's, and yours replace them).
"""

import argparse
import hashlib
import json
import os
import stat
import sys

import pqc_common as P

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))     # <repo>/server/pqc -> <repo>

FRESH, PUBLIC_DIR = False, os.path.join(REPO, "keys")   # set from the command line in main()

MLDSA_KEYS = {
    "vendor_mldsa": ("offline manifest v2 signing key", P.CTX_MANIFEST),
    "server_mldsa": ("online ServerHello signing key", P.CTX_HS_SERVER),
}


def die(msg):
    sys.exit("gen_headers.py: ERROR: " + msg)


def is_inside(path, root):
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def prepare_keydir(keydir):
    if is_inside(keydir, REPO):
        die("--keydir %s is inside the repository %s; private keys must live outside it" % (keydir, REPO))
    for shared in ("/mnt/project-files",):
        if is_inside(keydir, shared):
            die("--keydir %s is inside a shared folder" % keydir)
    os.makedirs(keydir, mode=0o700, exist_ok=True)
    mode = stat.S_IMODE(os.stat(keydir).st_mode)
    if mode != 0o700:
        print("  note: %s had mode %o, setting 0700" % (keydir, mode))
        os.chmod(keydir, 0o700)


def fix_private_mode(path):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    if mode != 0o600:
        print("  note: %s had mode %o, setting 0600" % (path, mode))
        os.chmod(path, 0o600)


def write_public(path, data, mode="wb"):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, mode) as f:
        f.write(data)


# ---------------------------------------------------------------------------- ML-DSA-44
def validate_mldsa(name, pk, sk, ctx):
    from dilithium_py.ml_dsa import ML_DSA_44 as DPY
    if len(pk) != P.MLDSA44_PK or len(sk) != P.MLDSA44_SK:
        die("%s: wrong sizes pk=%d sk=%d (want 1312/2560)" % (name, len(pk), len(sk)))
    if DPY.pk_from_sk(sk) != pk:
        die("%s: pk does not match sk (dilithium-py pk_from_sk)" % name)
    msg = b"gen_headers.py self-check " + name.encode()
    sig = P.mldsa_sign(sk, msg, ctx)
    if not (P.mldsa_verify(pk, msg, sig, ctx) and DPY.verify(pk, msg, sig, ctx=ctx)):
        die("%s: sign/verify round trip failed" % name)
    if P.mldsa_verify(pk, msg, sig, b"wrong-ctx"):
        die("%s: signature verified under the wrong ctx" % name)


def mldsa_key(name, keydir):
    sk_p = os.path.join(keydir, name + "_sk.bin")
    pk_p = os.path.join(keydir, name + "_pk.bin")
    have_sk, have_pk = os.path.exists(sk_p), os.path.exists(pk_p)
    if not have_sk and not have_pk and not FRESH and os.path.exists(os.path.join(PUBLIC_DIR, name + "_pk.bin")):
        die("%s: no key in %s, but %s/%s_pk.bin is compiled into the firmware. Restore the key pair from "
            "your backup (or set SECURE_IOT_KEYDIR), or run with --fresh (make keygen) to replace it"
            % (name, keydir, PUBLIC_DIR, name))
    if have_sk != have_pk:
        die("%s: only one of %s / %s exists; restore the pair from backup or remove both deliberately"
            % (name, sk_p, pk_p))
    if have_sk:
        fix_private_mode(sk_p)
        sk, pk = open(sk_p, "rb").read(), open(pk_p, "rb").read()
        state = "existing, reused"
    else:
        pk, sk = P.mldsa_keypair()
        P.write_private(sk_p, sk)
        write_public(pk_p, pk)
        state = "NEW"
    validate_mldsa(name, pk, sk, MLDSA_KEYS[name][1])
    return pk, sk_p, state


def mldsa_header(name, pk):
    guard = name.upper() + "_PK_H"
    kid = P.key_id(pk)
    return ("#ifndef %s\n#define %s\n#include <stdint.h>\n"
            "/* ML-DSA-44 public key (FIPS 204, 1312 B raw). %s.\n"
            " * key_id = SHA-256(pk)[0:8] = %s. Generated by server/pqc/gen_headers.py. */\n"
            "%s%s#endif\n") % (guard, guard, MLDSA_KEYS[name][0], kid.hex(),
                              P.c_byte_array(name + "_pk", pk), P.c_byte_array(name + "_key_id", kid))


# ---------------------------------------------------------------------------- provisioning P-256
def provisioning_header(raw65):
    """Byte-identical to puf_tools/puf_provision.py c_header() (agreed with Track A1)."""
    return ("#ifndef PROVISIONING_PUBLIC_KEY_H\n#define PROVISIONING_PUBLIC_KEY_H\n#include <stdint.h>\n"
            + P.c_byte_array("provisioning_public_key", raw65) + "#endif\n")


def vendor_ecdsa_header(raw65):
    """Same bytes as the hand-made main/vendor_public_key.h this project started with."""
    return ("#ifndef VENDOR_PUBLIC_KEY_H\n#define VENDOR_PUBLIC_KEY_H\n#include <stdint.h>\n"
            + P.c_byte_array("vendor_public_key", raw65) + "#endif\n")


def p256_key(keydir, filename):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    path = os.path.join(keydir, filename)
    if os.path.exists(path):
        fix_private_mode(path)
        key = serialization.load_pem_private_key(open(path, "rb").read(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
            die("%s exists but is not a P-256 private key" % path)
        state = "existing, reused"
    else:
        key = ec.generate_private_key(ec.SECP256R1())
        P.write_private(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
        state = "NEW"
    pub = key.public_key()
    pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    raw65 = pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    return path, state, pem, raw65


# ---------------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--keydir", default=P.KEYDIR,
                    help="private key folder, outside the repo (default $SECURE_IOT_KEYDIR or ~/secure-iot-keys)")
    ap.add_argument("--public-dir", default=os.path.join(REPO, "keys"), help="public key outputs")
    ap.add_argument("--header-dir", default=os.path.join(REPO, "esp32s3", "secure_iot_device", "main"),
                    help="where the firmware headers go")
    ap.add_argument("--skip-provisioning", action="store_true",
                    help="do not touch the P-256 provisioning key / header (if Track A1's tool owns it)")
    ap.add_argument("--fresh", action="store_true",
                    help="replace public files in the repo that differ (new clone, first keygen)")
    args = ap.parse_args()
    global FRESH, PUBLIC_DIR
    FRESH, PUBLIC_DIR = args.fresh, args.public_dir
    keydir = os.path.abspath(os.path.expanduser(args.keydir))

    os.umask(0o077)               # anything created before an explicit chmod starts private
    prepare_keydir(keydir)
    os.umask(0o022)

    summary = {"generator": "server/pqc/gen_headers.py", "versions": P.lib_versions(), "keys": {}}
    print("Private key dir: %s (0700)\n" % keydir)

    for name in MLDSA_KEYS:
        os.umask(0o077)
        pk, sk_p, state = mldsa_key(name, keydir)
        os.umask(0o022)
        pub_p = os.path.join(args.public_dir, name + "_pk.bin")
        if os.path.exists(pub_p) and open(pub_p, "rb").read() != pk and not args.fresh:
            die("%s already exists and differs from %s_pk.bin in the key dir. Refusing to change a compiled-in "
                "key silently; if you really rotated it, delete %s and re-run." % (pub_p, name, pub_p))
        write_public(pub_p, pk)
        hdr_p = os.path.join(args.header_dir, name + "_pk.h")
        write_public(hdr_p, mldsa_header(name, pk), "w")
        kid = P.key_id(pk).hex()
        summary["keys"][name] = {"alg": "ML-DSA-44", "role": MLDSA_KEYS[name][0],
                                 "ctx": MLDSA_KEYS[name][1].decode(), "pk_len": len(pk),
                                 "key_id": kid, "pk_sha256": hashlib.sha256(pk).hexdigest(),
                                 "pk_file": os.path.relpath(pub_p, REPO), "header": os.path.relpath(hdr_p, REPO)}
        print("%-17s %s (%s)" % (name, MLDSA_KEYS[name][0], state))
        print("  secret key : %s (0600, never commit, back up offline)" % sk_p)
        print("  public key : %s" % pub_p)
        print("  C header   : %s" % hdr_p)
        print("  key_id     : %s   = SHA-256(pk)[0:8]\n" % kid)

    vpriv = os.path.join(keydir, "vendor_private.pem")
    if not os.path.exists(vpriv) and os.path.exists(os.path.join(args.public_dir, "vendor_public.pem")) \
            and not args.fresh:
        legacy = os.path.join(REPO, "keys", "vendor_private.pem")
        die("vendor_ecdsa: %s is missing but keys/vendor_public.pem is compiled into the firmware.%s"
            % (vpriv, (" Move the old in-repo copy: mv %s %s && chmod 600 %s" % (legacy, vpriv, vpriv))
               if os.path.exists(legacy) else " Restore it from your backup, or use --fresh."))
    os.umask(0o077)
    priv_p, state, pem, raw65 = p256_key(keydir, "vendor_private.pem")
    os.umask(0o022)
    pub_p = os.path.join(args.public_dir, "vendor_public.pem")
    hdr_p = os.path.join(args.header_dir, "vendor_public_key.h")
    if os.path.exists(pub_p) and open(pub_p, "rb").read() != pem and not args.fresh:
        die("%s already exists and differs from vendor_private.pem in the key dir. Refusing to change a "
            "compiled-in key silently; use --fresh (make keygen FORCE=1) if you really mean it." % pub_p)
    write_public(pub_p, pem)
    write_public(hdr_p, vendor_ecdsa_header(raw65), "w")
    summary["keys"]["vendor_ecdsa"] = {"alg": "ECDSA P-256", "role": "manifest second signature (hybrid)",
                                       "key_id": hashlib.sha256(raw65).hexdigest()[:16],
                                       "pub_raw65_sha256": hashlib.sha256(raw65).hexdigest(),
                                       "pk_file": os.path.relpath(pub_p, REPO),
                                       "header": os.path.relpath(hdr_p, REPO)}
    print("%-17s manifest ECDSA P-256 signing key (%s)" % ("vendor_ecdsa", state))
    print("  private key: %s (PKCS8 PEM, 0600)" % priv_p)
    print("  public key : %s" % pub_p)
    print("  C header   : %s\n" % hdr_p)

    if not args.skip_provisioning:
        os.umask(0o077)
        priv_p, state, pem, raw65 = p256_key(keydir, "provisioning_p256.pem")
        os.umask(0o022)
        pub_p = os.path.join(args.public_dir, "provisioning_public.pem")
        hdr_p = os.path.join(args.header_dir, "provisioning_public_key.h")
        write_public(pub_p, pem)
        write_public(hdr_p, provisioning_header(raw65), "w")
        kid = hashlib.sha256(raw65).hexdigest()[:16]
        summary["keys"]["provisioning_p256"] = {"alg": "ECDSA P-256", "role": "PUF helper record v2 signing",
                                                "key_id": kid, "pub_raw65_sha256": hashlib.sha256(raw65).hexdigest(),
                                                "pk_file": os.path.relpath(pub_p, REPO),
                                                "header": os.path.relpath(hdr_p, REPO)}
        print("%-17s PUF helper record v2 signing key (%s)" % ("provisioning_p256", state))
        print("  private key: %s (PKCS8 PEM, 0600)" % priv_p)
        print("  public key : %s" % pub_p)
        print("  C header   : %s" % hdr_p)
        print("  key_id     : %s   = SHA-256(0x04||X||Y)[0:8], same as puf_provision.py\n" % kid)

    js = os.path.join(args.public_dir, "pqc_public_keys.json")
    write_public(js, json.dumps(summary, indent=2) + "\n", "w")
    print("Summary: %s" % js)
    print("Gate B1: PASS (all keys validated: sizes, pk<->sk, sign/verify in liboqs and dilithium-py)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
