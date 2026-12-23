#!/usr/bin/env bash
set -euo pipefail

arch="${1:?usage: package-macos.sh <arm64|x86_64>}"
case "$arch" in
    arm64|x86_64) ;;
    *) printf 'Unsupported macOS architecture: %s\n' "$arch" >&2; exit 1 ;;
esac

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
version="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$project_root/Cargo.toml" | head -n1)"
binary="${project_root}/target/release/portdog"
output_dir="${project_root}/dist"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

test -n "$version" || { printf 'Could not read the package version from Cargo.toml\n' >&2; exit 1; }
test -x "$binary" || { printf 'Missing macOS binary: %s\n' "$binary" >&2; exit 1; }
mkdir -p "$output_dir"
cp "$binary" "$stage/portdog"
cp "$project_root/README.md" "$stage/README.md"
cp "$project_root/LICENSE" "$stage/LICENSE"
tar -czf "$output_dir/portdog-${version}-macos-${arch}.tar.gz" -C "$stage" portdog README.md LICENSE
