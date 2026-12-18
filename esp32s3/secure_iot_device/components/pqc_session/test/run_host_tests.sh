#!/usr/bin/env bash
# Track A3/A4 host test: portable session + manifest code against the B4/B2 vectors.
# Usage: bash esp32s3/secure_iot_device/components/pqc_session/test/run_host_tests.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
COMP="$HERE/.."
COMPS="$COMP/.."
REPO="$(cd "$COMPS/../../.." && pwd)"
VEC="$REPO/server/pqc/vectors"
CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/pqc_session_host_test"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }
check() { local got; got=$(sha "$VEC/$1"); [ "$got" = "$2" ] || { echo "$1 sha256 $got != $2"; exit 1; }; echo "vectors: $1 sha256 OK (${2:0:8}...)"; }
check pqc_session_vectors.h 82867c93b28e06dbb6a166310d060d005fe90bedc7531f15e4a61dbdb2812f66
check manifest_vectors.h    c8395d036e678f82e0ad0fe07fc57d9c413cd2573d3ff6d7aa8fe8660954cf58

CFLAGS=(-std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-function -Wno-unused-const-variable
        -DPQC_SESSION_TEST_HOOKS
        "-DMLK_CONFIG_FILE=\"siot_mlkem_config.h\"" "-DMLD_CONFIG_FILE=\"siot_mldsa_config.h\""
        -I"$COMPS/mlkem_native/mlkem" -I"$COMPS/mlkem_native/port"
        -I"$COMPS/mldsa_native/mldsa" -I"$COMPS/mldsa_native/port"
        -I"$COMP/include" -I"$HERE" -I"$VEC")
"$CC" --version | head -1
"$CC" "${CFLAGS[@]}" -c -o "$OUT.uecc.o" -w "$HERE/third_party/micro-ecc/uECC.c" -I"$HERE/third_party/micro-ecc"
"$CC" "${CFLAGS[@]}" -o "$OUT" \
    "$COMPS/mlkem_native/mlkem/mlkem_native.c" "$COMPS/mldsa_native/mldsa/mldsa_native.c" \
    "$COMP/pqc_session.c" "$COMP/pqc_manifest.c" "$COMP/pqc_vectors_test.c" \
    "$HERE/host_crypto.c" "$HERE/host_main.c" "$OUT.uecc.o"
"$OUT"
