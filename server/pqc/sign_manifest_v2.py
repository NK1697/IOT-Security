#!/usr/bin/env python3
"""
sign_manifest_v2.py - Track B2: manifest v2 signer, verifier, and A4 test vectors (plan section 3.5).

  sign     sign a firmware image -> <out>/firmware.bin, firmware.mf2, firmware.mf2.json
           ML-DSA-44 (vendor_mldsa, ctx "secure-iot/manifest/v2") + ECDSA P-256 (vendor_private.pem) hybrid.
           Refuses a version <= the last line of <out>/released.txt, then appends to it.
           Re-verifies the result in liboqs AND dilithium-py before writing anything.
  verify   run the device's checks on a .mf2 (and optionally the image)
  vectors  write deterministic vectors/manifest_vectors.{json,h} for Track A4 (synthetic TEST keys only)

Examples (from server/pqc, venv active):
  python sign_manifest_v2.py sign --bin ../../esp32s3/secure_iot_device/build/secure_iot_device.bin \\
         --version 10 --build-id $(git rev-parse --short HEAD)
  python sign_manifest_v2.py verify --mf2 ../signed_v2/firmware.mf2 --bin ../signed_v2/firmware.bin --current-version 9
  python sign_manifest_v2.py vectors
"""

import argparse
import datetime
import hashlib
import json
import os
import sys

import pqc_common as P
import pqc_manifest as M

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))


def die(msg):
    sys.exit("sign_manifest_v2.py: ERROR: " + msg)


def load_ecdsa_private(path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    path = os.path.expanduser(path)
    if not os.path.exists(path):
        legacy = os.path.join(REPO, "keys", "vendor_private.pem")
        hint = ""
        if os.path.exists(legacy):
            hint = ("; an old copy is inside the repo at %s: move it out with\n"
                    "  mkdir -p -m 700 %s && mv %s %s && chmod 600 %s"
                    % (legacy, os.path.dirname(path), legacy, path, path))
        die("ECDSA vendor key %s not found%s" % (path, hint))
    key = serialization.load_pem_private_key(open(path, "rb").read(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        die("%s is not a P-256 private key" % path)
    return key


def load_ecdsa_public65(path):
    from cryptography.hazmat.primitives import serialization
    return P.p256_raw65(serialization.load_pem_public_key(open(path, "rb").read()))


def last_released(path):
    if not os.path.exists(path):
        return 0
    vers = [int(l.split()[0]) for l in open(path) if l.strip() and not l.startswith("#")]
    return max(vers) if vers else 0


def write_atomic(path, data: bytes):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


# ============================================================================ sign
def cmd_sign(a):
    from dilithium_py.ml_dsa import ML_DSA_44 as DPY
    image = open(a.bin, "rb").read()
    if not image:
        die("empty image")
    if len(image) > M.OTA_PARTITION_SIZE:
        die("image %d B exceeds OTA partition 0x%x" % (len(image), M.OTA_PARTITION_SIZE))
    if image[0] != 0xE9:
        print("  warning: first byte is 0x%02x, not the ESP image magic 0xE9" % image[0])
    os.makedirs(a.out, exist_ok=True)
    rel = os.path.join(a.out, "released.txt")
    prev = last_released(rel)
    if a.version <= prev:
        die("version %d <= last released %d (%s)" % (a.version, prev, rel))

    if not os.path.exists(os.path.expanduser(a.mldsa_sk)):
        die("vendor ML-DSA key %s not found (set SECURE_IOT_KEYDIR, or run make keygen)" % a.mldsa_sk)
    sk = open(os.path.expanduser(a.mldsa_sk), "rb").read()
    pk = open(a.mldsa_pk, "rb").read()
    if len(sk) != P.MLDSA44_SK or len(pk) != P.MLDSA44_PK or DPY.pk_from_sk(sk) != pk:
        die("--mldsa-sk does not belong to --mldsa-pk (the key compiled into firmware)")
    ecdsa = None
    if not a.no_ecdsa:
        ecdsa = load_ecdsa_private(os.path.expanduser(a.ecdsa_key))
    pub65 = P.p256_raw65(ecdsa) if ecdsa else b""
    if ecdsa and a.ecdsa_pub and load_ecdsa_public65(a.ecdsa_pub) != pub65:
        die("--ecdsa-key does not match %s (vendor_public_key.h)" % a.ecdsa_pub)

    body = M.build_body(a.target, a.version, len(image), hashlib.sha256(image).digest(), a.build_id,
                        P.key_id(pk), M.FLAG_HAS_ECDSA if ecdsa else 0, a.security_version)
    blob = M.sign_manifest(body, sk, ecdsa)
    # Round trip exactly as the device would (both ML-DSA libraries via cross_check), before writing.
    try:
        f = M.verify_manifest(blob, hardware_id=a.target, vendor_mldsa_pk=pk, vendor_ecdsa_pub65=pub65,
                              current_version=a.version - 1, require_ecdsa=ecdsa is not None)
        M.check_image(f, image)
    except M.ManifestError as e:
        die("self-verify failed: %s" % e)

    write_atomic(os.path.join(a.out, "firmware.bin"), image)
    write_atomic(os.path.join(a.out, "firmware.mf2"), blob)
    js = M.manifest_json(blob)
    write_atomic(os.path.join(a.out, "firmware.mf2.json"), (json.dumps(js, indent=2) + "\n").encode())
    with open(rel, "a") as r:
        r.write("%d %s %s %s\n" % (a.version, js["fw_sha256"], a.build_id or "-",
                                   datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
    print("Signed manifest v2: version %d, %d B image, sha256 %s" % (a.version, len(image), js["fw_sha256"]))
    print("  vendor_key_id %s, flags 0x%x, manifest %d B" % (js["vendor_key_id"], js["flags"], len(blob)))
    print("  verified in liboqs + dilithium-py%s" % (" + ECDSA" if ecdsa else ""))
    print("  wrote %s/{firmware.bin, firmware.mf2, firmware.mf2.json}, appended released.txt" % a.out)


# ============================================================================ verify
def cmd_verify(a):
    blob = open(a.mf2, "rb").read()
    pk = open(a.mldsa_pk, "rb").read()
    pub65 = load_ecdsa_public65(a.ecdsa_pub)
    try:
        f = M.verify_manifest(blob, hardware_id=a.target, vendor_mldsa_pk=pk, vendor_ecdsa_pub65=pub65,
                              current_version=a.current_version, nvs_max_ver=a.max_ver)
        if a.bin:
            M.check_image(f, open(a.bin, "rb").read())
    except M.ManifestError as e:
        print("REFUSED at step '%s': %s" % (e.step, e.detail))
        return 1
    print("ACCEPTED: version %d, size %d, build_id %r%s" % (f["monotonic_version"], f["fw_size"], f["build_id"],
                                                          ", image digest OK" if a.bin else ""))
    return 0


# ============================================================================ vectors
CTX_DEVICE = {"hardware_id": P.HARDWARE_ID, "current_version": 9, "nvs_max_ver": 9, "require_ecdsa": True,
              "ota_partition_size": M.OTA_PARTITION_SIZE}


def build_vectors():
    vpk, vsk = P.test_mldsa_key("vendor")
    opk, osk = P.test_mldsa_key("other-vendor")
    ec_v = P.test_p256_key("vendor-ecdsa")
    ec_o = P.test_p256_key("other-ecdsa")
    image = b"\xE9" + P.det_bytes("manifest/test-image", 999)
    image_bad = image[:500] + bytes([image[500] ^ 1]) + image[501:]
    sha = hashlib.sha256(image).digest()
    kid = P.key_id(vpk)

    def body(**kw):
        args = dict(target_id=P.HARDWARE_ID, version=10, fw_size=len(image), fw_sha256=sha,
                    build_id="testvec", vendor_key_id=kid, flags=M.FLAG_HAS_ECDSA, security_version=0)
        args.update(kw)
        return M.build_body(**args)

    def signed(b, sk=vsk, ec=ec_v, ctx=P.CTX_MANIFEST):
        s = P.mldsa_sign_det(sk, b, ctx)
        out = b + s
        if ec is not None:
            out += M.ecdsa_sign(ec, b, deterministic=True)
        return out

    def flip(b, i, bit=0):
        x = bytearray(b)
        x[i] ^= 1 << bit
        return bytes(x)

    good = signed(body())
    target_pad = bytearray(body())
    target_pad[8 + 20] = ord("X")          # nonzero byte inside target_id padding
    target_pad = bytes(target_pad)
    V = [
        ("valid", good, {}, None, "good"),
        ("valid-image-tampered", good, {}, "digest", "tampered"),
        ("truncated", good[:-1], {}, "length", None),
        ("bad-magic", signed(b"SIMX" + body()[4:]), {}, "format", None),
        ("reserved-nonzero", signed(body()[:127] + b"\x01"), {}, "format", None),
        ("unknown-flag-bit", signed(body(flags=3)), {}, "format", None),
        ("ecdsa-missing", signed(body(flags=0), ec=None), {}, "format", None),
        ("security-version-nonzero", signed(body(security_version=1)), {}, "format", None),
        ("wrong-target", signed(body(target_id="ESP32-S3-WROOM-2")), {}, "target", None),
        ("target-padding-nonzero", signed(target_pad), {}, "target", None),
        ("wrong-key-id", signed(body(vendor_key_id=P.key_id(opk)), sk=osk), {}, "key_id", None),
        ("other-key-forged-key-id", signed(body(), sk=osk), {}, "mldsa", None),
        ("mldsa-sig-bitflip", flip(good, 128 + 1000, 3), {}, "mldsa", None),
        ("body-byte-flip", flip(good, 85), {}, "mldsa", None),          # build_id byte, after signing
        ("mldsa-wrong-ctx", signed(body(), ctx=P.CTX_HS_SERVER), {}, "mldsa", None),
        ("ecdsa-sig-bitflip", flip(good, M.LEN_NO_ECDSA + 10), {}, "ecdsa", None),
        ("ecdsa-other-key", signed(body(), ec=ec_o), {}, "ecdsa", None),
        ("version-equal-current", signed(body(version=9)), {}, "version", None),
        ("version-below-nvs-max", signed(body(version=11)), {"nvs_max_ver": 12}, "version", None),
        ("fw-size-zero", signed(body(fw_size=0)), {}, "size", None),
        ("fw-size-too-big", signed(body(fw_size=M.OTA_PARTITION_SIZE + 1)), {}, "size", None),
    ]
    out = []
    for name, blob, ctx_over, expect, img in V:
        ctx = dict(CTX_DEVICE, **ctx_over)
        got = None
        try:
            f = M.verify_manifest(blob, hardware_id=ctx["hardware_id"], vendor_mldsa_pk=vpk,
                                  vendor_ecdsa_pub65=P.p256_raw65(ec_v), current_version=ctx["current_version"],
                                  nvs_max_ver=ctx["nvs_max_ver"], require_ecdsa=ctx["require_ecdsa"])
            if img:
                M.check_image(f, image if img == "good" else image_bad)
        except M.ManifestError as e:
            got = e.step
        if got != expect:
            raise AssertionError("vector %s: expected %s, got %s" % (name, expect, got))
        out.append({"name": name, "manifest": blob.hex(), "current_version": ctx["current_version"],
                    "nvs_max_ver": ctx["nvs_max_ver"], "image": img, "expect_fail_at": expect})
    return {
        "format": "secure-iot/manifest-vectors/v1",
        "generator": "server/pqc/sign_manifest_v2.py vectors",
        "plan": "pqc/PQC_PUF_UPGRADE_PLAN.md v1, section 3.5",
        "versions": {k: v for k, v in P.lib_versions().items()},
        "steps_in_order": list(M.STEPS),
        "device": dict(CTX_DEVICE, test_vendor_mldsa_pk=vpk.hex(), test_vendor_key_id=kid.hex(),
                       test_vendor_ecdsa_pub65=P.p256_raw65(ec_v).hex(),
                       note="SYNTHETIC test keys. Compile these in for the A4 host test, not the real vendor keys."),
        "images": {"good": image.hex(), "tampered": image_bad.hex()},
        "vectors": out,
    }


def write_vectors_header(path, d):
    dev, vec = d["device"], d["vectors"]
    L = ["/* manifest_vectors.h - generated by server/pqc/sign_manifest_v2.py vectors. Do not edit.",
         " * Manifest v2 (plan 3.5) vectors for the Track A4 host test. SYNTHETIC test keys only.",
         " * Check order: " + " -> ".join(d["steps_in_order"]) + ".",
         " * expect_fail_at == NULL means: accept, and the image (if any) passes the digest check. */",
         "#ifndef MANIFEST_VECTORS_H", "#define MANIFEST_VECTORS_H",
         "#include <stdint.h>", "#include <stddef.h>", "",
         "#define MFV_HARDWARE_ID %s" % P.c_string(dev["hardware_id"]),
         "#define MFV_OTA_PARTITION_SIZE 0x%x" % dev["ota_partition_size"],
         "#define MFV_REQUIRE_ECDSA 1", "#define MFV_COUNT %d" % len(vec), ""]
    L.append(P.c_byte_array("mfv_vendor_mldsa_pk", bytes.fromhex(dev["test_vendor_mldsa_pk"])))
    L.append(P.c_byte_array("mfv_vendor_key_id", bytes.fromhex(dev["test_vendor_key_id"])))
    L.append(P.c_byte_array("mfv_vendor_ecdsa_pub", bytes.fromhex(dev["test_vendor_ecdsa_pub65"])))
    L.append(P.c_byte_array("mfv_image_good", bytes.fromhex(d["images"]["good"])))
    L.append(P.c_byte_array("mfv_image_tampered", bytes.fromhex(d["images"]["tampered"])))
    for i, v in enumerate(vec):
        L.append("/* %d: %s */" % (i, v["name"]))
        L.append(P.c_byte_array("mfv_manifest_%d" % i, bytes.fromhex(v["manifest"])))
    L += ["typedef struct {", "    const char *name;", "    const uint8_t *manifest;", "    size_t manifest_len;",
          "    uint32_t current_version;", "    uint32_t nvs_max_ver;",
          "    const uint8_t *image;        /* NULL: no download step */", "    size_t image_len;",
          "    const char *expect_fail_at;  /* NULL: accept */", "} manifest_vector_t;", "",
          "static const manifest_vector_t manifest_vectors[MFV_COUNT] = {"]
    rows = []
    for i, v in enumerate(vec):
        img = {"good": ("mfv_image_good", "sizeof mfv_image_good"),
               "tampered": ("mfv_image_tampered", "sizeof mfv_image_tampered"),
               None: ("NULL", "0")}[v["image"]]
        rows.append("    { %s, mfv_manifest_%d, sizeof mfv_manifest_%d, %d, %d, %s, %s, %s }" % (
            P.c_string(v["name"]), i, i, v["current_version"], v["nvs_max_ver"], img[0], img[1],
            P.c_string(v["expect_fail_at"]) if v["expect_fail_at"] else "NULL"))
    L.append(",\n".join(rows))
    L += ["};", "", "#endif /* MANIFEST_VECTORS_H */", ""]
    with open(path, "w") as f:
        f.write("\n".join(L))


def cmd_vectors(a):
    d = build_vectors()
    d["versions"].pop("cryptography", None)
    os.makedirs(a.out_dir, exist_ok=True)
    jp, hp = os.path.join(a.out_dir, "manifest_vectors.json"), os.path.join(a.out_dir, "manifest_vectors.h")
    with open(jp, "w") as f:
        json.dump(d, f, indent=2)
        f.write("\n")
    write_vectors_header(hp, d)
    print("%d manifest vectors, every expected failure step reproduced:" % len(d["vectors"]))
    for v in d["vectors"]:
        print("  %-26s -> %s" % (v["name"], v["expect_fail_at"] or "ACCEPT"))
    for p in (jp, hp):
        print("  wrote %s  sha256=%s" % (p, hashlib.sha256(open(p, "rb").read()).hexdigest()))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--bin", required=True)
    s.add_argument("--version", type=int, required=True)
    s.add_argument("--target", default=P.HARDWARE_ID)
    s.add_argument("--build-id", default="")
    s.add_argument("--security-version", type=int, default=0)
    s.add_argument("--mldsa-sk", default=P.key_path("vendor_mldsa_sk.bin"))
    s.add_argument("--mldsa-pk", default=os.path.join(REPO, "keys", "vendor_mldsa_pk.bin"))
    s.add_argument("--ecdsa-key", default=P.key_path("vendor_private.pem"))
    s.add_argument("--ecdsa-pub", default=os.path.join(REPO, "keys", "vendor_public.pem"))
    s.add_argument("--no-ecdsa", action="store_true", help="ML-DSA only (v9/v10 firmware will refuse this)")
    s.add_argument("--out", default=os.path.join(REPO, "server", "signed_v2"))
    v = sub.add_parser("verify")
    v.add_argument("--mf2", required=True)
    v.add_argument("--bin")
    v.add_argument("--target", default=P.HARDWARE_ID)
    v.add_argument("--current-version", type=int, required=True)
    v.add_argument("--max-ver", type=int, default=0)
    v.add_argument("--mldsa-pk", default=os.path.join(REPO, "keys", "vendor_mldsa_pk.bin"))
    v.add_argument("--ecdsa-pub", default=os.path.join(REPO, "keys", "vendor_public.pem"))
    x = sub.add_parser("vectors")
    x.add_argument("--out-dir", default=os.path.join(HERE, "vectors"))
    a = ap.parse_args()
    return {"sign": cmd_sign, "verify": cmd_verify, "vectors": cmd_vectors}[a.cmd](a) or 0


if __name__ == "__main__":
    sys.exit(main())
