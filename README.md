# Portdog

[Website](https://rayfromroblox.github.io/portdog/) · [MIT License](LICENSE)

Portdog is a local, read-only terminal app for inspecting sockets and network events by process on Linux, macOS, and Windows.

Current TCP and UDP sockets refresh about every 500 ms. Expand a process with `Enter` to inspect its sockets, recent events, and available process details. Portdog associates domains only with a matching DNS response from the same process and a valid TTL. First-seen markers describe the current session.

## Install

Download the package for your platform from the [v0.7.2 release](https://github.com/rayfromroblox/portdog/releases/tag/v0.7.2). The release includes `SHA256SUMS` for the archives and Linux packages.

### Arch Linux, x86_64

```sh
cd ~/Downloads
sudo pacman -U ./portdog-0.7.2-1-x86_64.pkg.tar.zst
portdog
```

### Debian or Ubuntu, amd64

```sh
cd ~/Downloads
sudo apt install ./portdog_0.7.2-1_amd64.deb
portdog
```

### macOS, Apple Silicon or Intel

Choose `portdog-0.7.2-macos-arm64.tar.gz` for Apple Silicon or `portdog-0.7.2-macos-x86_64.tar.gz` for Intel. Replace the archive name below if needed.

```sh
mkdir -p ~/Downloads/portdog-0.7.2
tar -xzf ~/Downloads/portdog-0.7.2-macos-arm64.tar.gz -C ~/Downloads/portdog-0.7.2
sudo install -d /usr/local/bin
sudo install -m 755 ~/Downloads/portdog-0.7.2/portdog /usr/local/bin/portdog
portdog
```

Check the release notes for the signing and notarization status of each archive. macOS may warn on first launch of an unsigned build.

### Windows, x86_64

Extract the ZIP in PowerShell and run the included installer. It copies `portdog.exe` to your user directory and adds that directory to your user PATH.

```powershell
Expand-Archive -LiteralPath "$HOME\Downloads\portdog-0.7.2-windows-x86_64.zip" -DestinationPath "$HOME\Downloads\portdog-0.7.2"
& "$HOME\Downloads\portdog-0.7.2\install.ps1"
portdog
```

If your organization blocks PowerShell scripts, run the extracted `portdog.exe` directly.

## Event capture and privacy

Portdog keeps observations in memory for the current run and sends no telemetry. It reads the DNS fields needed for matching locally. It does not change traffic, routes, or firewall rules.

Run `portdog` normally for readable sockets. Linux event capture needs root or `CAP_BPF` and `CAP_PERFMON`. On macOS, run `sudo /usr/local/bin/portdog` for DTrace. On Windows, run `portdog` from an Administrator terminal for ETW and passive DNS capture.

macOS excludes SIP-protected processes. Windows socket tables do not expose UDP peers or Unix user IDs. Passive Windows DNS matching covers direct UDP DNS on initially active, supported non-loopback interfaces. Encrypted DNS, resolver services, inaccessible processes, and missing trace events can leave connections unattributed. TCP transitions may be sampled when native state events are unavailable. Advanced Details shows capture coverage and errors.

## Build from source

Install Rust 1.88 or newer and a C++17 compiler. Linux also needs Clang and libbpf development files. macOS needs Xcode command line tools. Windows needs the Visual Studio C++ build tools and Windows SDK.

```sh
cargo build --locked --release
```

On Arch, if the toolchain's `ld.lld` cannot load `libxml2.so.2`, build with `RUSTFLAGS='-C link-arg=-fuse-ld=bfd' cargo build --locked --release`.

## Controls

- `Up` / `Down` or `k` / `j` select a row
- `Enter` expands or collapses a process
- `t` cycles the TCP/UDP filter
- `r` refreshes now
- `q` or `Esc` quits

## License

Portdog is available under the [MIT License](LICENSE).
