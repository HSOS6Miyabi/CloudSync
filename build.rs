fn main() {
    // The native code of cloudsync-base uses TaskDialogIndirect, which needs the
    // Common Controls v6 manifest in the executable. Cargo does not pass link
    // arguments from a dependency, so every crate that links a program asks for it.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
