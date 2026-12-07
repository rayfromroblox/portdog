fn main() {
    cxx_build::bridge("src/collector.rs")
        .file("src/collector_linux.cc")
        .include("include")
        .std("c++17")
        .compile("portdog-collector");

    println!("cargo:rerun-if-changed=src/collector.rs");
    println!("cargo:rerun-if-changed=src/collector_linux.cc");
    println!("cargo:rerun-if-changed=include/portdog/collector.hpp");
}
