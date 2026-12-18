#!/usr/bin/env bash
# secret_scan.sh - check everything git would publish (tracked + staged + untracked-but-not-ignored)
# for private keys, Wi-Fi credentials, personal paths and private LAN IPs. Exit 1 on any finding.
# Usage: bash tools/secret_scan.sh        (or: make audit)
#
# Your real Wi-Fi SSID/password are read from the git-ignored local config (sdkconfig.local /
# sdkconfig) at run time and searched for literally, so they never have to be written here.
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
APP=esp32s3/secure_iot_device
fail=0
hit() { echo "FOUND: $1"; fail=1; }

# Candidate files: what `git add -A` would publish, minus the vendored third-party code.
files=$( { git ls-files -c; git ls-files -o --exclude-standard; } | sort -u | while read -r f; do
           [ -f "$f" ] && echo "$f"; done |
         grep -vE '^esp32s3/secure_iot_device/components/(mlkem_native|mldsa_native)/|/third_party/' )
[ -n "$files" ] || { echo "nothing to scan"; exit 0; }
echo "scanning $(echo "$files" | wc -l | tr -d ' ') files"

# 1. Files that must never be in git at all
bad_names=$(echo "$files" | grep -E '(_sk\.bin|private.*\.pem|provisioning_p256.*\.pem|\.sqlite3|(^|/)sdkconfig(\.old|\.local)?$|(^|/)\.env$|\.bak(_.*)?$|(^|/)build/)' || true)
[ -n "$bad_names" ] && hit "files that must stay local:"$'\n'"$bad_names"

# 2. Content patterns (text files only: grep -I skips binaries)
scan() {  # scan <label> <extended regex> [allow-regex]
    local out
    out=$(echo "$files" | tr '\n' '\0' | xargs -0 grep -nIE -- "$2" 2>/dev/null || true)
    [ -n "${3:-}" ] && out=$(echo "$out" | grep -vE -- "$3" || true)
    [ -n "$out" ] && hit "$1"$'\n'"$(echo "$out" | head -20)"
}
scan "private key block"   '-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'
scan "personal home path"  '/Users/[A-Za-z0-9._-]+|/home/[a-z][a-z0-9_-]+/' 'tools/secret_scan\.sh'
scan "private LAN IPv4"    '(^|[^0-9.])(10\.[0-9]{1,3}|172\.(1[6-9]|2[0-9]|3[01])|192\.168)\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)' \
     '\.example:|tools/secret_scan\.sh|README\.md:.*192\.168\.1\.50'
scan "hardcoded Wi-Fi define" '#define +WIFI_(SSID|PASS(WORD)?) +"[^"]+"'
scan "Wi-Fi value in sdkconfig.defaults" 'CONFIG_SECURE_IOT_WIFI_(SSID|PASSWORD)="[^"]+"' '\.example:'

# 3. Your own Wi-Fi values, looked up in the local config, searched in text AND binaries
for cfg in "$APP/sdkconfig.local" "$APP/sdkconfig"; do
    [ -f "$cfg" ] || continue
    for key in WIFI_SSID WIFI_PASSWORD; do
        val=$(sed -n "s/^CONFIG_SECURE_IOT_${key}=\"\(.*\)\"$/\1/p" "$cfg" | head -1)
        [ ${#val} -ge 4 ] || continue
        out=$(echo "$files" | tr '\n' '\0' | xargs -0 grep -lF -- "$val" 2>/dev/null || true)
        [ -n "$out" ] && hit "your $key (from $cfg) appears in:"$'\n'"$out"
    done
done

if [ $fail = 0 ]; then echo "secret scan: CLEAN"; else echo "secret scan: FAILED"; fi
exit $fail
