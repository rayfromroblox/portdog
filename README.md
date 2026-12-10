# Portdog

Portdog is a local, read-only terminal tool for inspecting network sockets and the processes that own them.

## First increment

The Linux TUI groups current TCP and UDP sockets by process where ownership is readable. Each process row can be expanded with `Enter` to inspect its sockets, endpoints, state, and executable path where available. Shared and unattributed sockets stay in separate groups. It polls about every 500 ms while open and does not yet prove which process originally opened a connection or provide domains, saved history, alerts, reports, or Advanced mode.

The first Linux target is Arch, followed by Debian. Windows and macOS support will come later.

## Build requirements

Rust 1.88 or newer and a C++17 compiler.

## Run from source

Build and run as your normal user:

```sh
cargo run
```

If this Arch setup reports that `ld.lld` cannot load `libxml2.so.2`, choose the system BFD linker for the build:

```sh
RUSTFLAGS='-C link-arg=-fuse-ld=bfd' cargo run
```

This flag only affects compilation. After a successful build, run `./target/debug/portdog` directly without it. A normal Arch or Debian toolchain with a working default linker can use plain `cargo run`.

Portdog starts on Inspection. Use `Enter` to expand or collapse a process, `t` to cycle the TCP/UDP filter, `r` to refresh, and `q` to quit. Portdog does not block, redirect, or alter connections, and it sends no telemetry.

## Packages and releases

There are no prebuilt GitHub release downloads yet. These recipes build packages from the current checkout.

### Arch

Build and install the local package from the repository:

```sh
cd packaging/arch
makepkg -si
```

This `PKGBUILD` works from this checkout; it is not an AUR submission.

### Debian

Build a local `.deb` with `dpkg-deb`, then install it:

```sh
./packaging/debian/build-deb.sh
sudo apt install ./target/packages/portdog_*.deb
```

If `target/packages` contains older builds, install the exact `.deb` filename printed by the builder. After installation, run `portdog` as your normal user. The Debian builder uses a local maintainer placeholder for private testing; choose the public license and maintainer details before distributing packages.

## Current limits

This increment reports current socket snapshots. It does not capture packet payloads or preserve history after exit. Connections that start and end between snapshots may be missed. An unknown process owner can mean the process was inaccessible or ended while Portdog was collecting. Advanced mode and system-wide process attribution come later.
