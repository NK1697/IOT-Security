#!/bin/bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT"

MANIFEST="$ROOT/server/signed/firmware.manifest"
SOURCE="$ROOT/esp32s3/secure_iot_device/main/main.c"

if [ ! -f "$MANIFEST" ]; then
    echo "ERROR: No existing manifest to determine the previous version."
    exit 1
fi

CURRENT_VERSION="$(sed -n 's/^version=//p' "$MANIFEST" | head -n 1)"

if ! [[ "$CURRENT_VERSION" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Could not read the current version from the manifest."
    exit 1
fi

NEXT_VERSION=$((CURRENT_VERSION + 1))

echo "Preparing firmware version $NEXT_VERSION"

python3 - "$SOURCE" "$NEXT_VERSION" <<'PY'
from pathlib import Path
import re
import sys

path = Path(sys.argv[1])
version = sys.argv[2]
source = path.read_text()

pattern = r'(?m)^(\s*#\s*define\s+CURRENT_FIRMWARE_VERSION\s+)\d+([^\n]*)$'
updated, count = re.subn(
    pattern,
    lambda m: m.group(1) + version + m.group(2),
    source,
    count=1
)

if count != 1:
    sys.exit("ERROR: Could not find CURRENT_FIRMWARE_VERSION in main.c.")

path.write_text(updated)
print(f"Compiled firmware version set to {version}.")
PY

# Legacy classical (ECDSA text manifest) release. The PQC release flow is `make release`.
source "${IDF_PATH:?activate ESP-IDF v6.1 first (. $HOME/esp/esp-idf/export.sh) or set IDF_PATH}/export.sh"

idf.py -C "$ROOT/esp32s3/secure_iot_device" build

python3 "$ROOT/server/sign_firmware.py" "$NEXT_VERSION"

echo
echo "Release $NEXT_VERSION built and signed successfully."
echo "Published files:"
echo "  $ROOT/server/signed/firmware.bin"
echo "  $ROOT/server/signed/firmware.manifest"
echo
echo "Keep your HTTP server running, then reset the ESP32."
