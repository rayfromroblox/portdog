# Portdog

Portdog is a local, read-only terminal app for inspecting current network sockets and recent network events by process.

It shows TCP and UDP endpoints, groups activity by process, and refreshes current sockets about every 500 ms. Press `Enter` on a process to expand its current sockets, recent events, and an Advanced Details section. That section includes the user ID, parent process, start time, executable, and event-capture status when available. The event timeline records connection attempts, `sendto` attempts, socket close requests, DNS queries and responses, and supported TCP state changes. Portdog maps a destination to a domain only when it observes a matching DNS response from the same process. First-seen markers mean a destination is new to this Portdog session; they are not a risk judgment. Portdog does not alter network traffic, inspect packet payloads, or send telemetry.

## Install and run

Download the package for your Linux distribution from the [private v0.5.0 release](https://github.com/rayfromroblox/portdog/releases/tag/v0.5.0). These commands assume the browser saved it to `~/Downloads`.

Arch Linux x86_64:
```sh
cd ~/Downloads
sudo pacman -U ./portdog-0.5.0-1-x86_64.pkg.tar.zst
```

Debian or Ubuntu amd64:
```sh
cd ~/Downloads
sudo apt install ./portdog_0.5.0-1_amd64.deb
```

After installation, run Portdog from any terminal:

```sh
portdog
```

The private v0.5.0 release contains Arch x86_64 and Debian amd64 packages. Run Portdog as your normal user to inspect sockets your account can read. Linux event capture needs root or the `CAP_BPF` and `CAP_PERFMON` capabilities; run `sudo portdog` to enable the full system timeline. Each process's Advanced Details section reports when capture needs permission or drops events.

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

The event list and DNS evidence stay in memory for the current run and are cleared when Portdog exits. Domain matches use same-process DNS responses, destination IP, and TTL; a shared address can serve other names, so treat a match as evidence rather than proof of application intent. Encrypted DNS, OS resolver services, and responses observed before Portdog starts can leave a connection unmapped. Kernel tracepoint availability varies, and current socket snapshots can miss connections that start and end between refreshes. Reports, Windows, and macOS support are planned for later increments.
