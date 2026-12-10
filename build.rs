use std::{env, fmt::Write as _, fs, path::Path, process::Command};

fn build_bpf(out_dir: &Path) {
    let compiler = env::var_os("PORTDOG_BPF_CLANG").unwrap_or_else(|| "clang".into());
    let object = out_dir.join("portdog_events.bpf.o");
    let status = Command::new(&compiler)
        .args([
            "-target",
            "bpfel",
            "-O2",
            "-g",
            "-I",
            "include",
            "-c",
            "src/collector_linux.bpf.c",
            "-o",
        ])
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
    build_bpf(out_dir);

    cxx_build::bridge("src/collector.rs")
        .file("src/collector_linux.cc")
        .include("include")
        .include(out_dir)
        .std("c++17")
        .compile("portdog-collector");

    println!("cargo:rerun-if-changed=src/collector.rs");
    println!("cargo:rerun-if-changed=src/collector_linux.cc");
    println!("cargo:rerun-if-changed=src/collector_linux.bpf.c");
    println!("cargo:rerun-if-changed=include/portdog/collector.hpp");
    println!("cargo:rerun-if-changed=include/portdog/events.h");
    println!("cargo:rerun-if-env-changed=PORTDOG_BPF_CLANG");
    println!("cargo:rustc-link-lib=bpf");
}
