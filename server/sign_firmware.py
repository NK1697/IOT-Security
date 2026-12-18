import hashlib
import os
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PRIVATE_KEY = pathlib.Path(os.path.expanduser(
    os.environ.get("SECURE_IOT_KEYDIR") or "~/secure-iot-keys")) / "vendor_private.pem"
FIRMWARE = ROOT / "esp32s3/secure_iot_device/build/secure_iot_device.bin"
OUTPUT = ROOT / "server/signed"

def run(*args):
    return subprocess.run(
        args, check=True, capture_output=True
    ).stdout

if not PRIVATE_KEY.exists():
    sys.exit("ERROR: Signing private key %s not found (set SECURE_IOT_KEYDIR or run make keygen)." % PRIVATE_KEY)

if not FIRMWARE.exists():
    sys.exit("ERROR: Build the ESP32-S3 firmware first.")

OUTPUT.mkdir(parents=True, exist_ok=True)

firmware = FIRMWARE.read_bytes()
digest = hashlib.sha256(firmware).hexdigest()
hardware_id = "ESP32-S3-WROOM-1"
if len(sys.argv) != 2 or not sys.argv[1].isdigit():
    sys.exit("Usage: python3 server/sign_firmware.py VERSION")
version = sys.argv[1]

message = f"{hardware_id}|{version}|{digest}".encode("ascii")
(OUTPUT / "signed_message.txt").write_bytes(message)

# OpenSSL produces a DER-encoded ECDSA signature.
run(
    "openssl", "dgst", "-sha256",
    "-sign", str(PRIVATE_KEY),
    "-out", str(OUTPUT / "signature.der"),
    str(OUTPUT / "signed_message.txt")
)

# Convert DER ECDSA signature (r,s) to PSA's raw r||s format.
der = (OUTPUT / "signature.der").read_bytes()

def read_length(data, pos):
    first = data[pos]
    pos += 1
    if first < 128:
        return first, pos
    count = first & 127
    length = int.from_bytes(data[pos:pos + count], "big")
    return length, pos + count

def read_integer(data, pos):
    if data[pos] != 0x02:
        raise ValueError("Invalid DER INTEGER")
    length, pos = read_length(data, pos + 1)
    value = data[pos:pos + length]
    return int.from_bytes(value, "big"), pos + length

if not der or der[0] != 0x30:
    sys.exit("ERROR: Invalid DER signature.")

_, pos = read_length(der, 1)
r, pos = read_integer(der, pos)
s, pos = read_integer(der, pos)

raw_signature = r.to_bytes(32, "big") + s.to_bytes(32, "big")
if len(raw_signature) != 64:
    sys.exit("ERROR: Unexpected ECDSA signature length.")

(OUTPUT / "signature.bin").write_bytes(raw_signature)
(OUTPUT / "firmware.bin").write_bytes(firmware)

manifest = (
    f"hardwareID={hardware_id}\n"
    f"version={version}\n"
    f"sha256={digest}\n"
    f"signature={raw_signature.hex()}\n"
)
(OUTPUT / "firmware.manifest").write_text(manifest)

print("Firmware signed successfully.")
print(f"Firmware size: {len(firmware)} bytes")
print(f"SHA-256: {digest}")
print(f"Manifest: {OUTPUT / 'firmware.manifest'}")
print(f"Signature: {OUTPUT / 'signature.bin'}")
