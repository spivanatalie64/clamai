fn main() {
    // libclamcore: the C core. Rust links it and owns every buffer
    // that crosses the FFI boundary.
    cc::Build::new()
        .file("../native/src/clamcore.c")
        .include("../native/include")
        .warnings(true)
        .compile("clamcore");
    println!("cargo:rerun-if-changed=../native/src/clamcore.c");
    println!("cargo:rerun-if-changed=../native/include/clamcore.h");
}
