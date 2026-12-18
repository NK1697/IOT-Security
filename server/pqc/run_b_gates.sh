#!/bin/bash
# run_b_gates.sh - run every Track B host gate (B0, B2, B4) and the determinism checks. Exit 0 = all green.
# Usage (venv active):  cd server/pqc && ./run_b_gates.sh
set -euo pipefail
cd "$(dirname "$0")"
export PYTHONDONTWRITEBYTECODE=1
sha() { if command -v shasum >/dev/null; then shasum -a 256 "$@"; else sha256sum "$@"; fi; }

echo "== Gate B0: cross-implementation KATs";      python pqc_kat.py --n 10 | tail -1
echo "== Gate B2: manifest vectors (twice)";       python sign_manifest_v2.py vectors | tail -2
a=$(sha vectors/manifest_vectors.json vectors/manifest_vectors.h)
python sign_manifest_v2.py vectors >/dev/null;   b=$(sha vectors/manifest_vectors.json vectors/manifest_vectors.h)
[ "$a" = "$b" ] && echo "   deterministic: yes" || { echo "   NOT deterministic"; exit 1; }
echo "== Gate B4: mock client flows + tamper suite"; python mock_client.py selftest | tail -1
echo "== Gate B4: session vectors (twice)";        python mock_client.py vectors | tail -2
a=$(sha vectors/pqc_session_vectors.json vectors/pqc_session_vectors.h)
python mock_client.py vectors >/dev/null;        b=$(sha vectors/pqc_session_vectors.json vectors/pqc_session_vectors.h)
[ "$a" = "$b" ] && echo "   deterministic: yes" || { echo "   NOT deterministic"; exit 1; }
echo; sha vectors/*.json vectors/*.h
echo "ALL TRACK B HOST GATES PASSED"
