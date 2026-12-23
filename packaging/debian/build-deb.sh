#!/usr/bin/env bash
set -euo pipefail

project_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
version="$(awk -F '"' '/^version = / { print $2; exit }' "${project_root}/Cargo.toml")"
deb_revision="${DEB_REVISION:-1}"
maintainer="${DEB_MAINTAINER:-Portdog local build <noreply@localhost>}"
dpkg_deb="${DPKG_DEB:-dpkg-deb}"
package_dir="${PORTDOG_PACKAGE_DIR:-${project_root}/target/packages}"

case "$(uname -m)" in
    x86_64) deb_arch=amd64 ;;
    aarch64) deb_arch=arm64 ;;
    *) printf 'Unsupported Debian architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac

if ! command -v "${dpkg_deb}" >/dev/null 2>&1; then
    printf 'dpkg-deb is required. Set DPKG_DEB to its path if it is not in PATH.\n' >&2
    exit 1
fi

export RUSTFLAGS="${RUSTFLAGS:--C link-arg=-fuse-ld=bfd}"
cargo build --manifest-path "${project_root}/Cargo.toml" --locked --release

stage="$(mktemp -d)"
trap 'rm -rf "${stage}"' EXIT
install -Dm0755 "${project_root}/target/release/portdog" "${stage}/usr/bin/portdog"
install -Dm0644 "${project_root}/README.md" "${stage}/usr/share/doc/portdog/README.md"
install -Dm0644 "${project_root}/LICENSE" "${stage}/usr/share/doc/portdog/copyright"
mkdir -p "${stage}/DEBIAN" "${package_dir}"

cat > "${stage}/DEBIAN/control" <<EOF
Package: portdog
Version: ${version}-${deb_revision}
Section: net
Priority: optional
Architecture: ${deb_arch}
Maintainer: ${maintainer}
Depends: libc6, libstdc++6, libbpf1
Description: Local read-only Linux network activity TUI
 Portdog shows current Linux TCP and UDP sockets, their process owners, and
 recent network events where the current user has permission to read them.
EOF

output="${package_dir}/portdog_${version}-${deb_revision}_${deb_arch}.deb"
"${dpkg_deb}" --root-owner-group --build "${stage}" "${output}"
printf 'Built %s\n' "${output}"
