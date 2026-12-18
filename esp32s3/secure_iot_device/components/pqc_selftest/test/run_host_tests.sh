#!/usr/bin/env bash
# Track A2 host test: builds the vendored ML-KEM-512 / ML-DSA-44 libraries with the project
# config headers and runs pqc_selftest_vectors() against server/pqc/vectors/pqc_vectors_lib.h.
# Usage (from anywhere):  bash esp32s3/secure_iot_device/components/pqc_selftest/test/run_host_tests.sh
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
COMP="$HERE/.."
COMPS="$COMP/.."
REPO="$(cd "$COMPS/../../.." && pwd)"
VEC="$REPO/server/pqc/vectors/pqc_vectors_lib.h"
WANT=9c1529c6cddf39d447ed56c5321bd418d2783e7c76012ddd23f7f50837f0ba1c
CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/pqc_host_selftest"

[ -f "$VEC" ] || { echo "missing $VEC"; exit 1; }
if command -v sha256sum >/dev/null; then GOT=$(sha256sum "$VEC" | cut -d' ' -f1); else GOT=$(shasum -a 256 "$VEC" | cut -d' ' -f1); fi
[ "$GOT" = "$WANT" ] || { echo "pqc_vectors_lib.h sha256 $GOT != $WANT"; exit 1; }
echo "vectors: pqc_vectors_lib.h sha256 OK (${WANT:0:8}...)"

CFLAGS=(-std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-function
        "-DMLK_CONFIG_FILE=\"siot_mlkem_config.h\"" "-DMLD_CONFIG_FILE=\"siot_mldsa_config.h\""
        -I"$COMPS/mlkem_native/mlkem" -I"$COMPS/mlkem_native/port"
        -I"$COMPS/mldsa_native/mldsa" -I"$COMPS/mldsa_native/port"
        -I"$COMP/include" -I"$(dirname "$VEC")")
"$CC" --version | head -1
"$CC" "${CFLAGS[@]}" -o "$OUT" \
    "$COMPS/mlkem_native/mlkem/mlkem_native.c" \
    "$COMPS/mldsa_native/mldsa/mldsa_native.c" \
    "$COMP/pqc_selftest_core.c" "$HERE/host_selftest.c"
# The public API must carry our namespace (no default PQCP_* symbols, no collisions).
if command -v nm >/dev/null; then
  nm "$OUT" | grep -E ' T _?(siot_mlkem512|siot_mldsa44)_' | awk '{print "  symbol: "$3}'
  if nm "$OUT" | grep -q PQCP_; then echo "FAIL: default PQCP_ namespace symbol present"; exit 1; fi
fi
"$OUT"
