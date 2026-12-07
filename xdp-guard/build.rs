use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_ebpf)");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let workspace_ebpf = manifest_dir
        .parent()
        .unwrap()
        .join("target/bpfel-unknown-none/release/xdp-guard-ebpf");

    println!("cargo:rerun-if-changed={}", workspace_ebpf.display());

    if workspace_ebpf.exists() {
        let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let dest = out_dir.join("xdp-guard-ebpf");
        std::fs::copy(&workspace_ebpf, &dest).expect("failed to copy eBPF ELF to OUT_DIR");
        println!("cargo:rustc-cfg=has_embedded_ebpf");
    }
}
