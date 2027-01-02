//! The sealed head of a data pack as an S3 store keeps it, and the bounds on what
//! such a store may return. The requests themselves belong to the store.
use serde::{Deserialize, Serialize};

pub const S3_STRONG_ETAG_MAX_BYTES:usize=256;
pub fn s3_preview_strong_etag(s:&str)->bool{
    s.len()>2&&s.len()<=S3_STRONG_ETAG_MAX_BYTES&&s.starts_with('"')&&s.ends_with('"')&&
        s.as_bytes()[1..s.len()-1].iter().all(|b|(0x21..=0x7e).contains(b)&&*b!=b'"'&&*b!=b','&&*b!=b'*')
}
pub const S3_PREVIEW_MANIFEST_MAX:u64=16*1024*1024+65536;
pub const S3_PREVIEW_PACK_MAX:u64=32*1024*1024;

pub fn digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes().any(|b| b != b'0')
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HistoricalSeal {
    pub generation: u64,
    pub digest: String,
    pub bytes: u64,
    pub etag: String,
}

impl HistoricalSeal {
    pub fn valid(&self) -> bool {
        self.generation > 0
            && digest(&self.digest)
            && self.bytes > 0
            && self.bytes <= S3_PREVIEW_MANIFEST_MAX
            && s3_preview_strong_etag(&self.etag)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Head {
    pub etag: String,
    pub pointer_digest: String,
    pub pointer_bytes: u64,
    pub manifest: HistoricalSeal,
}

impl Head {
    pub fn valid(&self) -> bool {
        s3_preview_strong_etag(&self.etag)
            && digest(&self.pointer_digest)
            && self.pointer_bytes > 0
            && self.pointer_bytes <= 65536
            && self.manifest.valid()
    }
}
