# Portdog

Portdog is a local, read-only terminal tool for inspecting network sockets and the processes that own them.

## First increment

The Linux TUI groups current TCP and UDP sockets by process where ownership is readable. Each process row can be expanded with `Enter` to inspect its sockets, endpoints, state, and executable path where available. Shared and unattributed sockets stay in separate groups. It polls about every 500 ms while open and does not yet prove which process originally opened a connection or provide domains, saved history, alerts, reports, or Advanced mode.

The first Linux target is Arch, followed by Debian. Windows and macOS support will come later.

## Download and run

The intended user flow is to download a ready-to-use package for a supported Linux distribution, install it once, then run Portdog from any terminal:

```sh
portdog
```

The installed package puts `portdog` on `PATH`; users won't need Rust, a C++ compiler, or a source checkout. The repository is still private, so downloadable release packages aren't available yet.

## Development

Building from source requires Rust 1.88 or newer and a C++17 compiler.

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

## Local package builds

These commands build packages from the checkout for maintainers to verify. They aren't the end-user download flow.

### Arch

Build the local Arch package from the repository:

```sh
cd packaging/arch
makepkg
```

This `PKGBUILD` works from this checkout; it is not an AUR submission.

### Debian

Build a local `.deb` with `dpkg-deb`:

```sh
./packaging/debian/build-deb.sh
```

The builder writes the package under `target/packages/` and uses a local maintainer placeholder for private testing. Choose the public license and maintainer details before distributing packages.

## Current limits

This increment reports current socket snapshots. It does not capture packet payloads or preserve history after exit. Connections that start and end between snapshots may be missed. An unknown process owner can mean the process was inaccessible or ended while Portdog was collecting. Advanced mode and system-wide process attribution come later.
