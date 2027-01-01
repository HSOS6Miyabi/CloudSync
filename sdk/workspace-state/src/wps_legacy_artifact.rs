// Narrow read-only WPS migration aperture. The ordinary state DB whitelist
// does not change; no path-based reparse exception or delete authority.
use super::{LocalExcludedScope,ordinary,directory_identity_scoped};
use anyhow::{ensure,Context,Result};
use std::{fs::{self,File},io::Read,path::Path,time::SystemTime};

const LIMIT:u64=16*1024*1024;
fn lower_hex(s:&str,len:usize)->bool{s.len()==len&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))}
pub fn wps_legacy_artifact_name(leaf:&str)->bool{
    let Some(body)=leaf.strip_prefix("wps-block-session-").and_then(|s|s.strip_suffix(".json")) else{return false};
    let body=body.strip_prefix("b3-").unwrap_or(body);
    if lower_hex(body,64){return true;}
    if let Some((scope,suffix))=body.split_once(".unpublished-"){return lower_hex(scope,64)&&lower_hex(suffix,32)}
    false
}
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct WpsLegacyArtifactAnchor{
    pub file_id:String,pub directory_id:String,pub size:u64,pub created_ns:Option<i64>,pub modified_ns:i64,pub native_change:i64,
}
#[derive(Debug)]
pub struct WpsLegacyArtifact{pub anchor:WpsLegacyArtifactAnchor,pub raw:Vec<u8>}
fn ns(t:SystemTime)->Result<i64>{Ok(t.duration_since(SystemTime::UNIX_EPOCH)?.as_nanos().try_into()?)}
fn read_handle(dir:&Path,scope:Option<&LocalExcludedScope<'_>>,leaf:&str)->Result<(File,WpsLegacyArtifactAnchor)>{
    ensure!(wps_legacy_artifact_name(leaf),"unsupported WPS legacy leaf");
    if let Some(s)=scope{ensure!(s.state_dir==dir,"legacy receipt state scope differs");}
    let directory_id=directory_identity_scoped(dir,scope)?;
    let path=dir.join(leaf);
    ordinary(&path,false,scope)?;
    let mut o=fs::OpenOptions::new();o.read(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE);
    }
    #[cfg(unix)]{
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);
    }
    let f=o.open(&path)?;
    #[cfg(windows)]
    let file_id=super::win_id_mode(&f,&path,false,scope,Some(leaf))?;
    #[cfg(unix)]
    let file_id={use std::os::unix::fs::MetadataExt;let m=f.metadata()?;
        ensure!(m.is_file()&&m.nlink()==1,"legacy receipt is not ordinary single-link");
        format!("unix:{}:{}",m.dev(),m.ino())};
    #[cfg(not(any(windows,unix)))]
    anyhow::bail!("legacy receipt identity unsupported");
    #[cfg(windows)]
    let native_change={
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{FILE_BASIC_INFO,FileBasicInfo,GetFileInformationByHandleEx};
        let mut b:FILE_BASIC_INFO=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileBasicInfo,(&mut b as *mut FILE_BASIC_INFO).cast(),std::mem::size_of::<FILE_BASIC_INFO>() as u32)}!=0,"legacy receipt native generation unavailable");
        b.ChangeTime
    };
    #[cfg(unix)]
    let native_change={use std::os::unix::fs::MetadataExt;let m=f.metadata()?;m.ctime().checked_mul(1_000_000_000).and_then(|x|x.checked_add(m.ctime_nsec())).context("legacy native generation overflow")?};
    let m=f.metadata()?;
    let anchor=WpsLegacyArtifactAnchor{file_id,directory_id,size:m.len(),created_ns:m.created().ok().map(ns).transpose()?,modified_ns:ns(m.modified()?)?,native_change};
    ensure!(anchor.size>0&&anchor.size<=LIMIT,"legacy receipt extent invalid");
    Ok((f,anchor))
}
/// Metadata identity for a previously imported exact leaf; no JSON parsing or
/// content-based replay authority. Root and held path are rechecked.
pub fn observe_wps_legacy_artifact(dir:&Path,scope:Option<&LocalExcludedScope<'_>>,leaf:&str)->Result<WpsLegacyArtifactAnchor>{
    let (_hold,a)=read_handle(dir,scope,leaf)?;
    let (_another,b)=read_handle(dir,scope,leaf)?;
    ensure!(a==b,"legacy receipt identity changed");
    Ok(a)
}
/// Bounded exact bytes, two independent same-physical reads before import.
/// Caller validates actual scope/phase and computes/stores raw BLAKE3.
pub fn read_wps_legacy_artifact(dir:&Path,scope:Option<&LocalExcludedScope<'_>>,leaf:&str,max:u64)->Result<WpsLegacyArtifact>{
    ensure!(max>0&&max<=LIMIT,"legacy receipt budget invalid");
    let (first,anchor)=read_handle(dir,scope,leaf)?;
    ensure!(anchor.size<=max,"legacy receipt exceeds caller bound");
    let mut raw=Vec::with_capacity(anchor.size as usize);
    (&first).take(max+1).read_to_end(&mut raw)?;
    ensure!(raw.len() as u64==anchor.size,"legacy receipt changed extent");
    let (mut second,other)=read_handle(dir,scope,leaf)?;
    ensure!(anchor==other,"legacy receipt physical identity changed");
    let mut buf=[0u8;65536];let mut total=0usize;
    loop{
        let n=second.read(&mut buf)?;
        if n==0{break;}
        let end=total.checked_add(n).context("legacy receipt count overflow")?;
        ensure!(raw.get(total..end)==Some(&buf[..n]),"legacy receipt changed bytes");
        total=end;
    }
    ensure!(total==raw.len(),"legacy receipt changed EOF");
    let (_last,last)=read_handle(dir,scope,leaf)?;
    ensure!(anchor==last&&first.metadata()?.len()==anchor.size,"legacy receipt changed during read proof");
    Ok(WpsLegacyArtifact{anchor,raw})
}
#[cfg(test)]
mod tests{
 use super::*;
 fn leaf()->String{format!("wps-block-session-b3-{}.unpublished-{}.json","a".repeat(64),"b".repeat(32))}
 #[test]fn exact_leaf_only(){
    assert!(wps_legacy_artifact_name(&leaf()));
    assert!(wps_legacy_artifact_name(&format!("wps-block-session-{}.json","a".repeat(64))));
    for invalid in ["state.db","wps-block-cache.json","../wps-block-session-a.json","wps-block-session-b3-other.json"]{assert!(!wps_legacy_artifact_name(invalid));}
 }
 #[test]fn ordinary_reader_same_physical_and_observed_anchor()->Result<()>{
    let d=tempfile::tempdir()?;let l=leaf();let path=d.path().join(&l);fs::write(&path,b"synthetic receipt")?;
    let a=read_wps_legacy_artifact(d.path(),None,&l,LIMIT)?;
    assert_eq!(a.raw,b"synthetic receipt");assert_eq!(observe_wps_legacy_artifact(d.path(),None,&l)?,a.anchor);
    assert!(read_wps_legacy_artifact(d.path(),None,&l,2).is_err());
    assert!(read_wps_legacy_artifact(d.path(),None,"state.db",LIMIT).is_err());
    let parked=d.path().join("old");fs::rename(&path,&parked)?;fs::write(&path,b"synthetic receipt")?;
    assert_ne!(observe_wps_legacy_artifact(d.path(),None,&l)?,a.anchor);
    Ok(())
 }
 #[test]fn same_inode_hardlink_not_admitted()->Result<()>{
    let d=tempfile::tempdir()?;let l=leaf();let path=d.path().join(&l);fs::write(&path,b"receipt")?;
    fs::hard_link(&path,d.path().join("foreign"))?;
    assert!(read_wps_legacy_artifact(d.path(),None,&l,LIMIT).is_err());
    Ok(())
 }
 #[test]fn wrong_scope_never_qualifies_even_ordinary()->Result<()>{
    let d=tempfile::tempdir()?;let d2=tempfile::tempdir()?;let l=leaf();fs::write(d.path().join(&l),b"receipt")?;
    let allow=|_:&Path,_:&File,_:bool|Ok(());
    let scope=LocalExcludedScope::new(d2.path(),&allow)?;
    assert!(read_wps_legacy_artifact(d.path(),Some(&scope),&l,LIMIT).is_err());
    Ok(())
 }
}
