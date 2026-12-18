#!/usr/bin/env python3
"""Set the build switches in main/main.c for one of the Gate I1 / release profiles, so no
#define is edited by hand. Run after apply_i1_main_patch.py. Prints what changed.

Usage: python3 set_fw_profile.py <path-to>/esp32s3/secure_iot_device <profile> --version N
       python3 set_fw_profile.py <path-to>/esp32s3/secure_iot_device --show

Profiles
  legacy    classical text-manifest OTA only (PQC_OTA_ENABLE 0): stands in for a pre-PQC field image
  i1        PQC first, classical fallback on, all self tests and test switches off
  i1-ds     i1 + PQC_I1_CLONE_SIM 1 + PQC_I1_DS_LOOP 20 (clone simulation + deep-sleep loop)
  release   i1 with PQC_CLASSICAL_FALLBACK 0 (every device is on PQC firmware now)
  provision one-time USB provisioning image: PUF_ENROLL_MODE 1 (enroll + print the unsigned
            [PUF_BODY]), PQC_PROVISION 1 (print [PQC_EK]), PQC_OTA_INSTALL 0 (never installs).
            Flash it once, capture the boot log, then go back to release (see `make provision`).
"""
import argparse, pathlib, re, sys

BASE = {
    "PQC_SELFTEST": 0, "PQC_A3_SELFTEST": 0, "PQC_PROVISION": 0, "PQC_HS_LOOP": 0,
    "OTA_TEST_NO_CONFIRM": 0, "PQC_OTA_INSTALL": 1, "PQC_OTA_ENABLE": 1,
    "PQC_CLASSICAL_FALLBACK": 1, "PQC_I1_CLONE_SIM": 0, "PQC_I1_DS_LOOP": 0, "PUF_DS_EXPERIMENT": 0,
    "PUF_ENROLL_MODE": 0,
}
PROFILES = {
    "legacy": dict(BASE, PQC_OTA_ENABLE=0),
    "i1": dict(BASE),
    "i1-ds": dict(BASE, PQC_I1_CLONE_SIM=1, PQC_I1_DS_LOOP=20),
    "release": dict(BASE, PQC_CLASSICAL_FALLBACK=0),
    "provision": dict(BASE, PUF_ENROLL_MODE=1, PQC_PROVISION=1, PQC_OTA_INSTALL=0),
}
NAMES = list(BASE) + ["CURRENT_FIRMWARE_VERSION"]


def define_re(name):
    # the first '#define NAME <int>' line (the default inside the #ifndef block)
    return re.compile(r"^(#define %s )(\d+)" % re.escape(name), re.M)


def current(s):
    out = {}
    for n in NAMES:
        m = define_re(n).search(s)
        out[n] = int(m.group(2)) if m else None
    return out


ap = argparse.ArgumentParser()
ap.add_argument("app_dir")
ap.add_argument("profile", nargs="?", choices=sorted(PROFILES))
ap.add_argument("--version", type=int)
ap.add_argument("--show", action="store_true")
ap.add_argument("--check", action="store_true",
                help="exit 1 unless main.c matches <profile> (version ignored); changes nothing")
a = ap.parse_args()

main_c = pathlib.Path(a.app_dir) / "main" / "main.c"
s = main_c.read_text()
cur = current(s)
missing = [n for n, v in cur.items() if v is None]
if missing:
    sys.exit("main.c: no '#define %s <n>' found; is this the current main.c?" % ", ".join(missing))

if a.check:
    if not a.profile:
        sys.exit("--check needs a profile")
    bad = ["%s=%d (want %d)" % (n, cur[n], v) for n, v in PROFILES[a.profile].items() if cur[n] != v]
    if bad:
        sys.exit("main.c is NOT the %s profile: %s" % (a.profile, ", ".join(bad)))
    print("main.c matches profile %s (v%d)" % (a.profile, cur["CURRENT_FIRMWARE_VERSION"]))
    sys.exit(0)
if a.show or not a.profile:
    for n in NAMES:
        print("  %-24s %d" % (n, cur[n]))
    sys.exit(0)
if a.version is None:
    sys.exit("--version N is required with a profile (it must be newer than what the board runs)")

want = dict(PROFILES[a.profile], CURRENT_FIRMWARE_VERSION=a.version)
for n, v in want.items():
    s, k = define_re(n).subn(lambda m: m.group(1) + str(v), s, count=1)
    assert k == 1, n
main_c.write_text(s)
print("main.c: profile %s, v%d" % (a.profile, a.version))
for n in NAMES:
    mark = "  <- was %d" % cur[n] if cur[n] != want[n] else ""
    print("  %-24s %d%s" % (n, want[n], mark))
