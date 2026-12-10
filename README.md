# Portdog

Portdog is a local, read-only terminal app for seeing current network sockets and the processes that own them.

It shows TCP and UDP endpoints, groups sockets by process, and refreshes about every 500 ms. Press `Enter` on a process to inspect its sockets, state, and executable path when available. Portdog does not alter network traffic or send telemetry.

## Install and run

Download the package for your Linux distribution from the [private Releases page](https://github.com/rayfromroblox/portdog/releases), then install it:

```sh
# Arch Linux
sudo pacman -U ./portdog-*.pkg.tar.zst

# Debian or Ubuntu
sudo apt install ./portdog_*.deb
```

After installation, run Portdog from any terminal:

```sh
portdog
```

The private preview currently contains Arch x86_64 and Debian amd64 packages. Run Portdog as your normal user; Basic mode shows process details that your account can read.

## Run from source

Requirements: Rust 1.88 or newer and a C++17 compiler.

```sh
cargo run
```

If this Arch setup reports that `ld.lld` cannot load `libxml2.so.2`, use the system BFD linker for the build:

```sh
RUSTFLAGS='-C link-arg=-fuse-ld=bfd' cargo run
```

The flag only affects compilation. After building, run `./target/debug/portdog` directly without it. A toolchain with a working default linker can use plain `cargo run`.

## Controls

- `Up` / `Down` or `k` / `j`: select a row
- `Enter`: expand or collapse a process
- `t`: cycle the TCP/UDP filter
- `r`: refresh now
- `q` or `Esc`: quit

## Current limits

Portdog reads current socket snapshots. Connections that start and end between refreshes can be missed. This build does not keep history, map domains, raise alerts, generate reports, or support Windows and macOS.
