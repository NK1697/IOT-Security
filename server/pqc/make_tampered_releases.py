#!/usr/bin/env python3
"""
make_tampered_releases.py - build negative release dirs from a GOOD signed release, for the A4 hardware gate.

Each case becomes its own release dir (firmware.mf2, firmware.bin, EXPECTED.txt). Serve one at a time with
pqc_ota_server.py --no-self-check (and --offer-any where EXPECTED.txt says so), and check that the board
refuses at the named step BEFORE esp_ota_begin. Same case names and steps as vectors/manifest_vectors.json.

  case                    how it is built                                              device must refuse at
  mldsa-sig-bitflip       flip one bit inside the ML-DSA-44 signature                  mldsa
  body-byte-flip          flip one build_id byte after signing                         mldsa
  ecdsa-sig-bitflip       flip one bit inside the ECDSA r||s                           ecdsa
  wrong-target            re-signed with the real vendor keys, target ESP32-S3-WROOM-2 target
  wrong-key-id            ML-DSA by a fresh throwaway key (its own key_id), real ECDSA key_id
  version-equal-current   re-signed with the real vendor keys, version = --current-version  version
                          (serve with --offer-any: an honest server would not offer it)

Each output is self-verified with the real public keys to fail at exactly that step before it is written.
The re-signed cases need the real vendor keys (same defaults as sign_manifest_v2.py sign). Nothing is added to
released.txt; the good release is only read.

  python make_tampered_releases.py --from ../signed_v2 --out ../signed_v2_negative --current-version 9
"""

import argparse
import os
import shutil
import sys

import pqc_common as P
import pqc_manifest as M
from sign_manifest_v2 import REPO, load_ecdsa_private, load_ecdsa_public65


def flip(b, i, bit=0):
    x = bytearray(b)
    x[i] ^= 1 << bit
    return bytes(x)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="src", default=os.path.join(REPO, "server", "signed_v2"))
    ap.add_argument("--out", default=os.path.join(REPO, "server", "signed_v2_negative"))
    ap.add_argument("--current-version", type=int, required=True,
                    help="CURRENT_FIRMWARE_VERSION of the image running on the board")
    ap.add_argument("--mldsa-sk", default=P.key_path("vendor_mldsa_sk.bin"))
    ap.add_argument("--mldsa-pk", default=os.path.join(REPO, "keys", "vendor_mldsa_pk.bin"))
    ap.add_argument("--ecdsa-key", default=P.key_path("vendor_private.pem"))
    ap.add_argument("--ecdsa-pub", default=os.path.join(REPO, "keys", "vendor_public.pem"))
    a = ap.parse_args()

    from dilithium_py.ml_dsa import ML_DSA_44 as DPY
    good = open(os.path.join(a.src, "firmware.mf2"), "rb").read()
    image = open(os.path.join(a.src, "firmware.bin"), "rb").read()
    pk = open(a.mldsa_pk, "rb").read()
    sk = open(os.path.expanduser(a.mldsa_sk), "rb").read()
    if DPY.pk_from_sk(sk) != pk:
        sys.exit("--mldsa-sk does not belong to --mldsa-pk")
    ec = load_ecdsa_private(os.path.expanduser(a.ecdsa_key))
    pub65 = load_ecdsa_public65(a.ecdsa_pub)
    if P.p256_raw65(ec) != pub65:
        sys.exit("--ecdsa-key does not match --ecdsa-pub")

    def verify(blob, img=image):
        f = M.verify_manifest(blob, hardware_id=P.HARDWARE_ID, vendor_mldsa_pk=pk, vendor_ecdsa_pub65=pub65,
                              current_version=a.current_version)
        M.check_image(f, img)

    try:
        verify(good)
    except M.ManifestError as e:
        sys.exit("the release in %s is not good for a board on v%d: %s" % (a.src, a.current_version, e))
    f = M.parse_body(good[:M.BODY_LEN])

    def resign(**over):
        args = dict(target_id=f["target_id"], version=f["monotonic_version"], fw_size=f["fw_size"],
                    fw_sha256=f["fw_sha256"], build_id=f["build_id"], vendor_key_id=f["vendor_key_id"],
                    flags=f["flags"], security_version=f["security_version"])
        args.update(over)
        return M.sign_manifest(M.build_body(**args), sk, ec)

    other_pk, other_sk = P.mldsa_keypair()           # throwaway, discarded after this run
    wrong_kid_body = M.build_body(f["target_id"], f["monotonic_version"], f["fw_size"], f["fw_sha256"],
                                  f["build_id"], P.key_id(other_pk), f["flags"], f["security_version"])
    cases = [
        ("mldsa-sig-bitflip", flip(good, M.BODY_LEN + 1000, 3), "mldsa", False),
        ("body-byte-flip", flip(good, 80), "mldsa", False),
        ("ecdsa-sig-bitflip", flip(good, M.LEN_NO_ECDSA + 10), "ecdsa", False),
        ("wrong-target", resign(target_id="ESP32-S3-WROOM-2"), "target", False),
        ("wrong-key-id", M.sign_manifest(wrong_kid_body, other_sk, ec), "key_id", False),
        ("version-equal-current", resign(version=a.current_version), "version", True),
    ]
    os.makedirs(a.out, exist_ok=True)
    print("Good release: v%d, %d B, key_id %s; board current_version %d\n" % (
        f["monotonic_version"], f["fw_size"], f["vendor_key_id"].hex(), a.current_version))
    for name, blob, step, offer_any in cases:
        try:
            verify(blob)
            got = None
        except M.ManifestError as e:
            got = e.step
        if got != step:
            sys.exit("BUG: case %s fails at %s, expected %s; nothing more written" % (name, got, step))
        d = os.path.join(a.out, name)
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "firmware.mf2"), "wb").write(blob)
        shutil.copyfile(os.path.join(a.src, "firmware.bin"), os.path.join(d, "firmware.bin"))
        flags = "--no-self-check" + (" --offer-any" if offer_any else "")
        open(os.path.join(d, "EXPECTED.txt"), "w").write(
            "case %s: device must refuse at step '%s' before esp_ota_begin (serve with %s)\n" % (name, step, flags))
        print("  %-24s -> %-7s  python pqc_ota_server.py %s --release-dir %s" % (name, step, flags, d))
    print("\nDigest case (no dir needed):  python pqc_ota_server.py --corrupt-image --release-dir %s"
          "   -> refuse at 'digest' after download, before esp_ota_end/set_boot_partition" % a.src)
    return 0


if __name__ == "__main__":
    sys.exit(main())
