//! Versioned immutable explicit CA trust-set snapshot; binding transitions do not migrate automatically.
use anyhow::{ensure,Context,Result};
use base64::Engine;
const MAX_CA_BYTES:usize=1024*1024;
const MAX_CA_CERTIFICATES:usize=64;
#[derive(Clone,Debug,Eq,PartialEq)]
pub struct TrustSnapshot{der:Vec<Vec<u8>>, digest:String}
impl TrustSnapshot{
 pub fn system_only()->Self{Self::from_der_set(Vec::new()).expect("empty system trust marker")}
 pub fn load(path:Option<&str>)->Result<Self>{
   let Some(path)=path.filter(|s|!s.trim().is_empty()) else{return Ok(Self::system_only())};
   use std::io::Read;
   let path=std::path::Path::new(path);
   ensure!(path.is_absolute(),"CA certificate requires an absolute local file");
   #[cfg(windows)]{
      use std::path::{Component,Prefix};
      ensure!(matches!(path.components().next(),Some(Component::Prefix(p)) if matches!(p.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_))),"CA certificate requires a local disk file");
   }
   let before=std::fs::symlink_metadata(path).context("read CA certificate metadata")?;
   ensure!(before.is_file()&&!before.file_type().is_symlink(),"CA certificate must be a regular local file");
   let mut options=std::fs::OpenOptions::new();options.read(true);
   #[cfg(windows)]{
     use std::os::windows::fs::{MetadataExt,OpenOptionsExt};ensure!(before.file_attributes()&0x400==0,"CA certificate cannot be a reparse point");options.custom_flags(0x00200000);
   }
   #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;options.custom_flags(libc::O_NOFOLLOW);}
   let f=options.open(path).context("open CA certificate file")?;let info=f.metadata().context("read CA certificate metadata")?;
   #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(info.file_attributes()&0x400==0,"CA certificate cannot be a reparse point");}
   ensure!(info.is_file()&&info.len()>0&&info.len()<=MAX_CA_BYTES as u64,"invalid CA certificate size");
   let mut bytes=Vec::new();f.take((MAX_CA_BYTES+1) as u64).read_to_end(&mut bytes).context("read CA certificate file")?;
   Self::from_bytes(&bytes)
 }
 pub fn has_explicit_roots(&self)->bool{!self.der.is_empty()}
 pub fn from_bytes(bytes:&[u8])->Result<Self>{
  ensure!(!bytes.is_empty()&&bytes.len()<=MAX_CA_BYTES,"certificate file is empty or too large");
  let mut certs=Vec::new();
  if bytes.iter().copied().find(|b|!b.is_ascii_whitespace())==Some(b'-')||bytes.windows(10).any(|w|w==b"-----BEGIN"){
    let text=std::str::from_utf8(bytes).context("invalid certificate PEM")?;let mut block:Option<String>=None;
    for raw in text.lines(){let line=raw.trim();if line=="-----BEGIN CERTIFICATE-----"{ensure!(block.is_none(),"invalid certificate PEM");block=Some(String::new());}
      else if line=="-----END CERTIFICATE-----"{let body=block.take().context("invalid certificate PEM")?;certs.push(base64::engine::general_purpose::STANDARD.decode(body)?);ensure!(certs.len()<=MAX_CA_CERTIFICATES,"too many certificates");}
      else if let Some(body)=block.as_mut(){ensure!(!line.is_empty()&&line.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'+'|b'/'|b'=')),"certificate file must contain certificates only");body.push_str(line);}
      else{ensure!(line.is_empty()||line.starts_with('#'),"certificate file must contain certificates only");}}
    ensure!(block.is_none()&&!certs.is_empty(),"invalid certificate PEM");
  }else{certs.push(bytes.to_vec());}
  Self::from_der_set(certs)
 }
 fn from_der_set(mut certs:Vec<Vec<u8>>)->Result<Self>{
  for der in &certs{let mut store=rustls::RootCertStore::empty();store.add(rustls::pki_types::CertificateDer::from(der.clone())).map_err(|_|anyhow::anyhow!("invalid certificate"))?;}
  certs.sort();certs.dedup();
  let mut h=blake3::Hasher::new();h.update(b"CloudSync trust set v1\0system-default+explicit\0");h.update(&(certs.len() as u64).to_be_bytes());
  for der in &certs{h.update(&(der.len() as u64).to_be_bytes());h.update(der);}
  Ok(Self{der:certs,digest:h.finalize().to_hex().to_string()})
 }
 pub fn identity(&self)->String{format!("cs-trust-v1:{}",self.digest)}
 /// Relaxed verification is a distinct immutable trust binding, even if the
 /// same explicit CA file is present. Preserve all existing strict markers.
 pub fn identity_for_connection_security(&self,security:cloudsync_transfer_io::connection_security::ConnectionSecurity)->String{
    if !security.ignore_tls_certificate_errors{return self.identity()}
    let mut h=blake3::Hasher::new();h.update(b"CloudSync trust set v1\0explicit certificate verification bypass\0");h.update(self.digest.as_bytes());
    format!("cs-trust-v1:{}",h.finalize().to_hex())
 }
 pub fn certificates(&self)->&[Vec<u8>]{&self.der}
}
#[derive(PartialEq,Eq,Debug)]
pub enum BindingMatch{Fresh,Exact,LegacyNeedsRevalidation,Changed}
/// Pure gate: does not write or migrate; caller must enforce before remote mutation.
/// Legacy records can be inspected, but no new trust is silently accepted.
pub fn binding_match(existing_workspace:bool,marker:Option<&str>,trust:&TrustSnapshot)->BindingMatch{
 match marker{None if !existing_workspace=>BindingMatch::Fresh,None=>BindingMatch::LegacyNeedsRevalidation,Some(m) if m==trust.identity()=>BindingMatch::Exact,Some(_)=>BindingMatch::Changed}
}
#[cfg(test)]
mod tests{
 use super::*;
 const A:&[u8]=include_bytes!("../../../tests/fixtures/trust-binding-a.der");const B:&[u8]=include_bytes!("../../../tests/fixtures/trust-binding-b.der");
 fn pem(d:&[u8])->String{format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",base64::engine::general_purpose::STANDARD.encode(d))}
 #[test]fn same_cert_different_order_representation_and_duplicates(){
    let one=TrustSnapshot::from_bytes(A).unwrap();assert_eq!(one,TrustSnapshot::from_bytes(pem(A).as_bytes()).unwrap());assert_eq!(one,TrustSnapshot::from_bytes(format!("{}{}",pem(A),pem(A)).as_bytes()).unwrap());
    let both=TrustSnapshot::from_bytes(format!("{}{}",pem(A),pem(B)).as_bytes()).unwrap();
    assert_eq!(both,TrustSnapshot::from_bytes(format!("{}{}{}",pem(B),pem(A),pem(B)).as_bytes()).unwrap());assert_ne!(both,one);
    assert_ne!(one,TrustSnapshot::system_only());
 }
 #[test]fn physical_same_path_replace_preserves_old_snapshot_and_rejects_binding(){
    let owned=tempfile::tempdir().unwrap();let root=owned.path().to_path_buf();
    let a=root.join("trust.der");let b=root.join("copy.der");
    std::fs::write(&a,A).unwrap();std::fs::write(&b,A).unwrap();
    let first=TrustSnapshot::load(a.to_str()).unwrap();let moved=TrustSnapshot::load(b.to_str()).unwrap();assert_eq!(first,moved);
    let marker=first.identity();assert_eq!(binding_match(false,None,&first),BindingMatch::Fresh);assert_eq!(binding_match(true,None,&first),BindingMatch::LegacyNeedsRevalidation);assert_eq!(binding_match(true,Some(&marker),&moved),BindingMatch::Exact);
    std::fs::write(&a,B).unwrap();let changed=TrustSnapshot::load(a.to_str()).unwrap();
    assert_eq!(first.certificates(),&[A.to_vec()]);assert_eq!(binding_match(true,Some(&marker),&changed),BindingMatch::Changed);assert_eq!(binding_match(true,None,&changed),BindingMatch::LegacyNeedsRevalidation);
    assert!(TrustSnapshot::from_bytes(b"not a certificate").is_err());
 }
}