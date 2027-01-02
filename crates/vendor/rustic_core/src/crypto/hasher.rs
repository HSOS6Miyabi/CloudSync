use std::io::{ErrorKind, Read, Result};

use sha2::{Digest, Sha256};

use crate::id::Id;

// CS-vendor change: every repository chooses one immutable address digest.
// Standard public helpers below keep upstream SHA256 semantics; explicit
// private-mode callers carry this value through actual worker/backend state.
#[derive(Debug,Clone,Copy,PartialEq,Eq,Default,serde_derive::Serialize,serde_derive::Deserialize)]
#[serde(rename_all="snake_case")]
pub enum RepositoryHashAlgorithm{
    #[default]
    Sha256,
    Blake3,
}
impl RepositoryHashAlgorithm{
    #[must_use]
    pub fn hash(self,data:&[u8])->Id{
        #[cfg(feature="cs-hash-audit")]
        audit(self,false,data.len()as u64);
        match self{
            Self::Sha256=>Id::new(Sha256::digest(data).into()),
            Self::Blake3=>Id::new(*blake3::hash(data).as_bytes()),
        }
    }
    pub fn streaming(self)->RepositoryHasher{
        #[cfg(feature="cs-hash-audit")]
        audit(self,true,0);
        match self{
            Self::Sha256=>RepositoryHasher::Sha256(Sha256::default()),
            Self::Blake3=>RepositoryHasher::Blake3(blake3::Hasher::new()),
        }
    }
    pub fn hash_reader(self,mut reader:impl Read)->Result<Id>{
        let mut buffer=[0u8;4096];let mut h=self.streaming();
        loop{
            match reader.read(&mut buffer){
                Err(e) if e.kind()==ErrorKind::Interrupted=>continue,
                Err(e)=>return Err(e),
                Ok(0)=>return Ok(h.finalize()),
                Ok(n)=>h.update(&buffer[..n]),
            }
        }
    }
}
pub enum RepositoryHasher{
    Sha256(Sha256),
    Blake3(blake3::Hasher),
}
impl RepositoryHasher{
    pub fn update(&mut self,data:&[u8]){
        #[cfg(feature="cs-hash-audit")]
        audit_bytes(match self{Self::Sha256(_)=>RepositoryHashAlgorithm::Sha256,Self::Blake3(_)=>RepositoryHashAlgorithm::Blake3},data.len()as u64);
        match self{
            Self::Sha256(h)=>h.update(data),
            Self::Blake3(h)=>{h.update(data);}
        }
    }
    pub fn finalize(self)->Id{
        match self{
            Self::Sha256(h)=>Id::new(h.finalize().into()),
            Self::Blake3(h)=>Id::new(*h.finalize().as_bytes()),
        }
    }
}
/// Hashes the given data.
///
/// # Arguments
///
/// * `data` - The data to hash.
///
/// # Returns
///
/// The hash Id of the data.
#[must_use]
pub fn hash(data: &[u8]) -> Id {
    #[cfg(feature="cs-hash-audit")]
    audit(RepositoryHashAlgorithm::Sha256,false,data.len()as u64);
    Id::new(Sha256::digest(data).into())
}

pub struct Hasher(Sha256);

impl Hasher {
    pub fn new() -> Self {
        #[cfg(feature="cs-hash-audit")]
        audit(RepositoryHashAlgorithm::Sha256,true,0);
        Self(Sha256::default())
    }

    pub fn update(&mut self, data: &[u8]) {
        #[cfg(feature="cs-hash-audit")]
        audit_bytes(RepositoryHashAlgorithm::Sha256,data.len()as u64);
        self.0.update(data);
    }

    pub fn finalize(self) -> Id {
        Id::new(self.0.finalize().into())
    }
}

/// Hashes the data from a [`Read`]er.
///
/// # Arguments
///
/// * `reader` - The reader to read the data to hash from.
///
/// # Returns
///
/// # Errors
/// - if the reader encounters an error
///
/// The hash Id of the data.
pub fn hash_reader(mut reader: impl Read) -> Result<Id> {
    let mut buffer = [0; 4096];
    let mut hasher = Hasher::new();

    loop {
        match reader.read(&mut buffer) {
            Err(err) => {
                if err.kind() != ErrorKind::Interrupted {
                    break Err(err);
                }
            }
            Ok(count) => {
                if count == 0 {
                    break Ok(hasher.finalize());
                }
                hasher.update(&buffer[..count]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn hash_reader_is_identical_to_hash(bytes in prop::collection::vec(prop::num::u8::ANY, 0..65536))  {
            let hash1 = hash(&bytes);
            let hash2 = hash_reader(&*bytes).unwrap();
            prop_assert_eq!(hash1, hash2);
        }
    }
}
#[cfg(test)]
#[test]
fn selected_hash_algorithm_uses_only_its_own_stream_identity(){
    let data=b"actual independent repository digest fixture".repeat(1024);
    let sha=RepositoryHashAlgorithm::Sha256;
    let b3=RepositoryHashAlgorithm::Blake3;
    assert_eq!(sha.hash(&data),hash(&data));
    assert_eq!(b3.hash(&data),Id::new(*blake3::hash(&data).as_bytes()));
    assert_ne!(b3.hash(&data),sha.hash(&data));
    for algorithm in [sha,b3]{
        let mut h=algorithm.streaming();
        for part in data.chunks(37){h.update(part);}
        assert_eq!(h.finalize(),algorithm.hash_reader(&data[..]).unwrap());
    }
}
// Test feature only. Isolate the actual repo workflow in a dedicated process;
// these counters include all worker threads and all legacy address hash APIs.
#[cfg(feature="cs-hash-audit")]
mod audit_state{
    use std::sync::atomic::AtomicU64;
    pub static SHA_ONESHOT:AtomicU64=AtomicU64::new(0);
    pub static SHA_STREAM:AtomicU64=AtomicU64::new(0);
    pub static SHA_BYTES:AtomicU64=AtomicU64::new(0);
    pub static B3_ONESHOT:AtomicU64=AtomicU64::new(0);
    pub static B3_STREAM:AtomicU64=AtomicU64::new(0);
    pub static B3_BYTES:AtomicU64=AtomicU64::new(0);
}
#[cfg(feature="cs-hash-audit")]
fn audit(algorithm:RepositoryHashAlgorithm,stream:bool,bytes:u64){
    use audit_state::*;use std::sync::atomic::Ordering::Relaxed;
    let counter=match(algorithm,stream){
        (RepositoryHashAlgorithm::Sha256,false)=>&SHA_ONESHOT,
        (RepositoryHashAlgorithm::Sha256,true)=>&SHA_STREAM,
        (RepositoryHashAlgorithm::Blake3,false)=>&B3_ONESHOT,
        (RepositoryHashAlgorithm::Blake3,true)=>&B3_STREAM,
    };
    counter.fetch_add(1,Relaxed);audit_bytes(algorithm,bytes)
}
#[cfg(feature="cs-hash-audit")]
fn audit_bytes(algorithm:RepositoryHashAlgorithm,bytes:u64){
    use audit_state::*;use std::sync::atomic::Ordering::Relaxed;
    match algorithm{RepositoryHashAlgorithm::Sha256=>&SHA_BYTES,RepositoryHashAlgorithm::Blake3=>&B3_BYTES}.fetch_add(bytes,Relaxed);
}
#[cfg(feature="cs-hash-audit")]
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub struct RepositoryHashAudit{
    pub sha256_oneshot:u64,pub sha256_stream:u64,pub sha256_bytes:u64,
    pub blake3_oneshot:u64,pub blake3_stream:u64,pub blake3_bytes:u64,
}
#[cfg(feature="cs-hash-audit")]
pub fn reset_repository_hash_audit(){
    use audit_state::*;use std::sync::atomic::Ordering::SeqCst;
    for counter in [&SHA_ONESHOT,&SHA_STREAM,&SHA_BYTES,&B3_ONESHOT,&B3_STREAM,&B3_BYTES]{counter.store(0,SeqCst);}
}
#[cfg(feature="cs-hash-audit")]
pub fn repository_hash_audit()->RepositoryHashAudit{
    use audit_state::*;use std::sync::atomic::Ordering::SeqCst;
    RepositoryHashAudit{
      sha256_oneshot:SHA_ONESHOT.load(SeqCst),sha256_stream:SHA_STREAM.load(SeqCst),sha256_bytes:SHA_BYTES.load(SeqCst),
      blake3_oneshot:B3_ONESHOT.load(SeqCst),blake3_stream:B3_STREAM.load(SeqCst),blake3_bytes:B3_BYTES.load(SeqCst),
    }
}
