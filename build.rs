use std::{env, fmt::Write as _, fs, path::Path, process::Command};

fn build_bpf(out_dir: &Path) {
    let compiler = env::var_os("PORTDOG_BPF_CLANG").unwrap_or_else(|| "clang".into());
    let object = out_dir.join("portdog_events.bpf.o");
    let mut command = Command::new(&compiler);
    command.args(["-target", "bpfel", "-O2", "-g", "-I", "include"]);
    // Clang's BPF target does not search Debian's architecture include directory.
    let target = env::var("TARGET").expect("Cargo sets the target triple");
    let multiarch = Path::new("/usr/include").join(target.replace("-unknown-", "-"));
    if multiarch.is_dir() {
        command.arg("-I").arg(multiarch);
    }
    let status = command
        .args(["-c", "src/collector_linux.bpf.c", "-o"])
        .arg(&object)
        .status()
        .unwrap_or_else(|error| panic!("failed to run BPF compiler: {error}"));
    assert!(status.success(), "BPF compilation failed");

    let bytes = fs::read(object).expect("could not read compiled BPF object");
    let mut header = String::from(
        "#pragma once\n#include <cstddef>\nstatic const unsigned char PORTDOG_BPF_OBJECT[] = {\n",
    );
    for byte in bytes {
        write!(header, "0x{byte:02x},").expect("could not write BPF object header");
    }
    header.push_str(
        "\n};\nstatic const std::size_t PORTDOG_BPF_OBJECT_SIZE = sizeof(PORTDOG_BPF_OBJECT);\n",
    );
    fs::write(out_dir.join("portdog_events.bpf.h"), header)
        .expect("could not write embedded BPF object");
}

fn main() {
    let out_dir = env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let out_dir = Path::new(&out_dir);
    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("Cargo sets the target OS");
    let mut collector = cxx_build::bridge("src/collector.rs");
    collector.include("include").std("c++17");
    match target_os.as_str() {
        "linux" => {
            build_bpf(out_dir);
            collector.file("src/collector_linux.cc").include(out_dir);
            println!("cargo:rerun-if-env-changed=PORTDOG_BPF_CLANG");
        }
        "macos" => {
            collector.file("src/collector_macos.cc");
            println!("cargo:rustc-link-lib=proc");
        }
        "windows" => {
            collector.file("src/collector_windows.cc");
            for library in ["iphlpapi", "ws2_32", "advapi32", "tdh"] {
                println!("cargo:rustc-link-lib={library}");
            }
        }
        _ => panic!("Portdog does not support target OS {target_os}"),
    }
    collector.compile("portdog-collector");
    if target_os == "linux" {
        println!("cargo:rustc-link-lib=bpf");
    }

    println!("cargo:rerun-if-changed=src/collector.rs");
    println!("cargo:rerun-if-changed=src/collector_linux.cc");
    println!("cargo:rerun-if-changed=src/collector_linux.bpf.c");
    println!("cargo:rerun-if-changed=src/collector_macos.cc");
    println!("cargo:rerun-if-changed=src/collector_windows.cc");
    println!("cargo:rerun-if-changed=src/dns_windows.hpp");
    println!("cargo:rerun-if-changed=src/dns_capture_windows.hpp");
    println!("cargo:rerun-if-changed=src/pktmon_stream_windows.hpp");
    println!("cargo:rerun-if-changed=include/portdog/collector.hpp");
    println!("cargo:rerun-if-changed=include/portdog/events.h");
}
