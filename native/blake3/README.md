# BLAKE3 C sources

Unmodified C implementation from the official `blake3` crate 1.8.9 in
`Cargo.lock`, under the upstream CC0 option. See [LICENSE_CC0](LICENSE_CC0).
The package checksum in the lock file identifies the source archive.
Refresh these files from its `c/` directory and keep the license from the
archive root. No network or Cargo registry access is needed by CMake.

`../cloudsync_blake3.c` selects the backend at compile time. The x64 build
uses AVX2 for batches and SSE4.1 for individual blocks. ARM64 uses NEON for
batches and the portable single-block code. Cargo renames the native SIMD
symbols to avoid collisions with the Rust crate's assembly implementations.
