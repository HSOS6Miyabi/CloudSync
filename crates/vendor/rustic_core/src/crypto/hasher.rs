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
        match self{
            Self::Sha256=>Id::new(Sha256::digest(data).into()),
            Self::Blake3=>Id::new(*blake3::hash(data).as_bytes()),
        }
    }
    pub fn streaming(self)->RepositoryHasher{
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
    Id::new(Sha256::digest(data).into())
}

pub struct Hasher(Sha256);

impl Hasher {
    pub fn new() -> Self {
        Self(Sha256::default())
    }

    pub fn update(&mut self, data: &[u8]) {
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