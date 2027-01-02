//! Restic's authenticated unpacked-object encoding and repository key handling.
use aes256ctr_poly1305aes::{Aes256CtrPoly1305Aes, aead::{Aead, AeadInPlace, Nonce}};
use anyhow::{ensure, Context, Result};
use rustic_core::repofile::MasterKey;
use protocol_digest::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

pub(super) struct Key(Zeroizing<[u8;64]>);
impl Key {
    pub(super) fn new(mut master: MasterKey) -> Result<Self> {
        let valid=master.encrypt.len()==32&&master.mac.k.len()==16&&master.mac.r.len()==16;
        let mut key=Zeroizing::new([0u8;64]);
        if valid {
            key[..32].copy_from_slice(&master.encrypt);
            key[32..48].copy_from_slice(&master.mac.k);
            key[48..].copy_from_slice(&master.mac.r);
        }
        master.encrypt.zeroize();master.mac.k.zeroize();master.mac.r.zeroize();
        ensure!(valid,"invalid repository encryption key");
        Ok(Self(key))
    }
    pub(super) fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut nonce=Nonce::<Aes256CtrPoly1305Aes>::default();
        getrandom::fill(&mut nonce).context("generate repository object nonce")?;
        let cipher=Aes256CtrPoly1305Aes::new(aes256ctr_poly1305aes::Key::from_slice(self.0.as_ref()));
        let mut output=Vec::with_capacity(plaintext.len()+32);
        output.extend_from_slice(&nonce);
        output.extend_from_slice(plaintext);
        let tag=cipher.encrypt_in_place_detached(&nonce,&[],&mut output[16..])
            .map_err(|_|anyhow::anyhow!("repository object encryption failed"))?;
        output.extend_from_slice(&tag);
        Ok(output)
    }
    pub(super) fn decrypt(&self, ciphertext:&[u8])->Result<Vec<u8>> {
        ensure!(ciphertext.len()>=32,"truncated repository object");
        let cipher=Aes256CtrPoly1305Aes::new(aes256ctr_poly1305aes::Key::from_slice(self.0.as_ref()));
        cipher.decrypt(Nonce::<Aes256CtrPoly1305Aes>::from_slice(&ciphertext[..16]),&ciphertext[16..])
            .map_err(|_|anyhow::anyhow!("repository object authentication failed"))
    }
}
pub(super) fn hash(bytes:&[u8])->String { ::hex::encode(Sha256::digest(bytes)) }
pub(super) fn object_hash(algorithm:rustic_core::RepositoryHashAlgorithm,bytes:&[u8])->String{
    algorithm.hash(bytes).to_hex().as_str().to_owned()
}
pub(super) fn raw_id(id:&str)->Result<[u8;32]> {
    ensure!(crate::model::valid_hash(id),"invalid repository object ID");
    let mut out=[0;32];
    for (index,value) in out.iter_mut().enumerate() {
        *value=u8::from_str_radix(&id[index*2..index*2+2],16)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_objects_use_fresh_nonces_and_reject_tampering() {
        let key=Key::new(MasterKey::new()).unwrap();
        for size in [0,1,15,16,17,4096] {
            let plaintext=vec![0x5a;size];
            let sealed=key.encrypt(&plaintext).unwrap();
            assert_eq!(sealed.len(),size+32);
            assert_eq!(key.decrypt(&sealed).unwrap(),plaintext);
            assert_ne!(key.encrypt(&plaintext).unwrap(),sealed);
            for offset in [0,16,sealed.len()-1] {
                let mut changed=sealed.clone();changed[offset]^=1;
                assert!(key.decrypt(&changed).is_err());
            }
            assert!(key.decrypt(&sealed[..31]).is_err());
        }
    }
}
