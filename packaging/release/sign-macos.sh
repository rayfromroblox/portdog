#!/usr/bin/env bash
set -euo pipefail

binary="${1:?usage: sign-macos.sh <binary> <arch> <status-file>}"
arch="${2:?usage: sign-macos.sh <binary> <arch> <status-file>}"
status_file="${3:?usage: sign-macos.sh <binary> <arch> <status-file>}"
signing_values=(
    "${MACOS_DEVELOPER_ID_CERTIFICATE_BASE64:-}"
    "${MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD:-}"
    "${MACOS_SIGNING_IDENTITY:-}"
)
notary_values=(
    "${APPLE_ID:-}"
    "${APPLE_APP_SPECIFIC_PASSWORD:-}"
    "${APPLE_TEAM_ID:-}"
)

mkdir -p "$(dirname "$status_file")"

any_value() {
    local value
    for value in "$@"; do
        [[ -n "$value" ]] && return 0
    done
    return 1
}

all_values() {
    local value
    for value in "$@"; do
        [[ -n "$value" ]] || return 1
    done
    return 0
}

if ! any_value "${signing_values[@]}" && ! any_value "${notary_values[@]}"; then
    printf 'unsigned-unnotarized\n' > "$status_file"
    printf 'No macOS signing secrets configured; %s remains unsigned and not notarized.\n' "$arch"
    exit 0
fi

all_values "${signing_values[@]}" || {
    printf 'Set all three signing secrets or leave them all unset.\n' >&2
    exit 1
}
if any_value "${notary_values[@]}"; then
    all_values "${notary_values[@]}" || {
        printf 'Set all three notarization secrets or leave them all unset.\n' >&2
        exit 1
    }
fi

temporary="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/portdog-signing.XXXXXX")"
keychain="$temporary/portdog.keychain-db"
keychain_password="$(openssl rand -hex 24)"
cleanup() {
    security delete-keychain "$keychain" >/dev/null 2>&1 || true
    rm -rf "$temporary"
}
trap cleanup EXIT

printf '%s' "$MACOS_DEVELOPER_ID_CERTIFICATE_BASE64" | base64 -D > "$temporary/developer-id.p12"
security create-keychain -p "$keychain_password" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$keychain_password" "$keychain"
security import "$temporary/developer-id.p12" -k "$keychain" -P "$MACOS_DEVELOPER_ID_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$keychain_password" "$keychain"
security list-keychains -d user -s "$keychain"
codesign --force --options runtime --timestamp --identifier com.github.rayfromroblox.portdog --sign "$MACOS_SIGNING_IDENTITY" "$binary"
codesign --verify --strict --verbose=2 "$binary"

if all_values "${notary_values[@]}"; then
    zip_file="$temporary/portdog-${arch}-notarization.zip"
    /usr/bin/zip -j "$zip_file" "$binary"
    xcrun notarytool store-credentials portdog-notary \
        --apple-id "$APPLE_ID" \
        --team-id "$APPLE_TEAM_ID" \
        --password "$APPLE_APP_SPECIFIC_PASSWORD" \
        --keychain "$keychain"
    xcrun notarytool submit "$zip_file" --keychain-profile portdog-notary --keychain "$keychain" \
        --wait --output-format json > "$temporary/notary-result.json"
    python3 - "$temporary/notary-result.json" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as result_file:
    result = json.load(result_file)
if result.get("status") != "Accepted":
    sys.exit(f"Notarization failed: {result.get('status')} (submission {result.get('id')})")
PYTHON
    printf 'signed-notarized\n' > "$status_file"
    printf 'Signed and notarized macOS binary: %s\n' "$arch"
else
    printf 'signed-unnotarized\n' > "$status_file"
    printf 'Signed but not notarized macOS binary: %s\n' "$arch"
fi
