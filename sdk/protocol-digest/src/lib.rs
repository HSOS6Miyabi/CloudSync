//! Compatibility checksums for protocols and legacy readers. CloudSync's own
//! content identifiers use BLAKE3. Never attach these to an internal receipt.
//!
//! AWS-LC handles CPU/OS detection, including optimized x86 code on
//! machines without SHA-NI. Its streaming context owns the partial block.
//! Use the same Digest trait for SHA and the BMI1-dispatched MD5 implementation.
#![forbid(unsafe_code)]

use aws_lc_rs::digest;
use md5::digest::{consts, FixedOutput, HashMarker, Output, OutputSizeUser, Update};
pub use md5::{Digest, Md5};
use std::io;

macro_rules! protocol_sha {
    ($ty:ident, $algorithm:ident, $size:ident) => {
        #[derive(Clone)]
        pub struct $ty(digest::Context);

        impl Default for $ty {
            fn default() -> Self {
                Self(digest::Context::new(&digest::$algorithm))
            }
        }

        impl HashMarker for $ty {}
        impl OutputSizeUser for $ty {
            type OutputSize = consts::$size;
        }
        impl Update for $ty {
            fn update(&mut self, bytes: &[u8]) {
                self.0.update(bytes);
            }
        }
        impl FixedOutput for $ty {
            fn finalize_into(self, out: &mut Output<Self>) {
                out.copy_from_slice(self.0.finish().as_ref());
            }
        }

        // io::copy can feed an existing reader directly without a second pass.
        impl io::Write for $ty {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.0.update(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
    };
}

protocol_sha!(Sha1, SHA1_FOR_LEGACY_USE_ONLY, U20);
protocol_sha!(Sha256, SHA256, U32);
