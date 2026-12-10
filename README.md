# Portdog

Portdog is a local, read-only terminal app for inspecting current network sockets and recent network events by process.

It shows TCP and UDP endpoints, groups activity by process, and refreshes current sockets about every 500 ms. Press `Enter` on a process to expand its current sockets, recent events, and an Advanced Details section. That section includes the user ID, parent process, start time, executable, and event-capture status when available. Its event timeline records connection attempts, send requests, socket close requests, DNS queries and answers, and supported TCP state changes. Portdog does not alter network traffic, inspect packet payloads, or send telemetry.

## Install and run

Download the package for your Linux distribution from the [private preview release](https://github.com/rayfromroblox/portdog/releases/tag/internal-preview-2026-12-10). These commands assume the browser saved it to `~/Downloads`.

Arch Linux x86_64:
```sh
cd ~/Downloads
sudo pacman -U ./portdog-0.1.0-6-x86_64.pkg.tar.zst
```

Debian or Ubuntu amd64:
```sh
cd ~/Downloads
sudo apt install ./portdog_0.1.0-5_amd64.deb
```

After installation, run Portdog from any terminal:

```sh
portdog
```

The private preview currently contains Arch x86_64 and Debian amd64 packages. Run Portdog as your normal user to inspect sockets your account can read. Linux event capture needs root or the `CAP_BPF` and `CAP_PERFMON` capabilities; run `sudo portdog` to enable the full system timeline. Each process's Advanced Details section reports when capture needs permission or drops events.

## Run from source

Requirements: Rust 1.88 or newer, a C++17 compiler, Clang, and libbpf development files.

On Arch Linux, install the native build dependencies with `sudo pacman -S clang libbpf`. On Debian or Ubuntu, use `sudo apt install clang libbpf-dev`. Event capture still requires root or the relevant capabilities at runtime.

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

The event list keeps the most recent 2,000 observations for the current run. Kernel tracepoint availability varies, and current socket snapshots can miss connections that start and end between refreshes. Domain-to-connection correlation, alerts, reports, Windows, and macOS support are planned for later increments.
