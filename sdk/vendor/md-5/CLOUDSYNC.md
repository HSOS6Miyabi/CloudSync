# CloudSync patch to RustCrypto md-5 0.11.0

Source is the Cargo registry release of [RustCrypto hashes](https://github.com/RustCrypto/hashes/tree/b5051e5a5e7dc86a6c27c1ec7a390744ebcfb97a/md5). Both upstream licenses and the original README are included. Only library sources are vendored.

- The manifest drops upstream test dependencies and adds x64 `cpufeatures`.
- The x64 dispatcher in `src/compress.rs` checks BMI1 through the cached feature probe. Two inlining annotations in `src/compress/soft.rs` let LLVM emit ANDN inside that target-specific function. The round operations, padding, byte order and existing portable fallback are unchanged.
- The application workspace patches the registry dependency for third-party protocol clients. The shared `protocol-digest` crate also uses this source by path so standalone SDK builds keep the dispatch.

Recheck both forced software and normal builds after an upstream refresh. See [validation and measurements](../../../docs/CPU-ACCELERATION-ZH.md#必要的-sha-与-md). Keep MD5 confined to compatibility checks.
