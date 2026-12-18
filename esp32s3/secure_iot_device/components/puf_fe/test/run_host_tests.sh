#!/bin/sh
# Builds and runs the puf_fe host tests. macOS: Apple Clang (Xcode CLT). Linux: gcc or clang.
#   sh run_host_tests.sh            # -O2 -Wall -Wextra -Werror
#   SAN=1 sh run_host_tests.sh      # + AddressSanitizer/UBSan
#   CC=gcc-14 sh run_host_tests.sh  # pick a compiler
set -eu
cd "$(dirname "$0")"
CC="${CC:-cc}"
OUT="${TMPDIR:-/tmp}/puf_fe_host_tests"
mkdir -p "$OUT"
FLAGS="-O2 -Wall -Wextra -Werror"
if [ "${SAN:-0}" = 1 ]; then FLAGS="$FLAGS -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer"; fi
SRC="../puf_fe.c ../puf_bch.c ../puf_sha256.c"
echo "compiler: $($CC --version 2>&1 | head -1)"
$CC $FLAGS -I../include -I.. host_test.c $SRC -o "$OUT/host_test"
$CC $FLAGS -Iespstub -I../include -I.. -DPUF_DEVICE_WINDOW_PTR=g_window device_mock_test.c $SRC -o "$OUT/device_mock_test"
rc=0
"$OUT/host_test" > "$OUT/host_test.log" 2>&1 || rc=1
"$OUT/device_mock_test" > "$OUT/device_mock_test.log" 2>&1 || rc=1
grep -E "^(ok|FAIL):" "$OUT/host_test.log" "$OUT/device_mock_test.log" | sed "s|$OUT/||"
tail -n 1 "$OUT/host_test.log"; tail -n 1 "$OUT/device_mock_test.log"
[ $rc = 0 ] && echo "ALL HOST TESTS PASSED" || echo "HOST TESTS FAILED (full logs in $OUT)"
exit $rc
