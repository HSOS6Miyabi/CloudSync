//! Read-only Windows OS Recycle Bin optimization admission.
//! No provider or local restore mutation is supplied by this module. A later
//! durable restore owner must requalify exact receipt before a native move;
//! absence/mismatch permits the normal download/hydration path, not overwrite.
use anyhow::{ensure,Context,Result};
use crate::model::{self,Workspace};
use std::{ffi::{CString,OsStr},fs,os::windows::ffi::OsStrExt,path::Path};

/// Native Shell MoveItem is deliberately not an actual no-copy production
/// capability. The published contract queues a virtual Shell operation and
/// reports progress; it does not guarantee no internal copy/delete fallback.
/// TSF_MOVE_AS_COPY_DELETE can reject an explicitly advertised copy path,
/// but absence of that flag or a later same-inode receipt is not sufficient.
/// No Windows Bin scan or dispatch is needed to decide this current limit.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum StrictOsRecycleMoveQualification{UnqualifiedNoMoveOnlyContract}
#[inline]
pub(crate) const fn strict_os_recycle_move_qualification()->StrictOsRecycleMoveQualification{
    StrictOsRecycleMoveQualification::UnqualifiedNoMoveOnlyContract
}

#[repr(C)]
#[derive(Default)]
struct Observed{
    volume:u64,file_id:[u8;16],deleted_filetime:u64,bytes:u64,
}
extern "C"{
    fn cs_os_recycle_lookup(parent:*const u16,leaf:*const u16,min_when:u64,max_when:u64,
        volume:u64,bytes:u64,digest:*const std::ffi::c_char,exact_file_id:*const u8,
        out:*mut Observed)->u32;
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct NativeRecycleCandidate{
    native_id:String,
    deletion_filetime:u64,
    bytes:u64,
    digest:blake3::Hash,
}
impl NativeRecycleCandidate{
    pub(crate) fn native_id(&self)->&str{&self.native_id}
    pub(crate) fn deletion_filetime(&self)->u64{self.deletion_filetime}
    pub(crate) fn bytes(&self)->u64{self.bytes}
    pub(crate) fn digest(&self)->blake3::Hash{self.digest}
}
fn wide(s:&OsStr)->Result<Vec<u16>>{
    let mut w=s.encode_wide().collect::<Vec<_>>();
    ensure!(!w.is_empty()&&w.len()<32767&&!w.contains(&0),"invalid Shell path extent");
    w.push(0);Ok(w)
}
fn dos_parent(path:&Path)->Result<Vec<u16>>{
    let mut w=wide(path.as_os_str())?;
    // Workspace roots often use the Win32 canonical verbatim prefix. Virtual
    // Recycle Bin original-location properties use ordinary absolute DOS
    // spelling. Never translate UNC paths, device namespaces or relative paths.
    if w.starts_with(&[92,92,63,92]){w.drain(..4);}
    ensure!(w.len()>=4&&((65..=90).contains(&w[0])||(97..=122).contains(&w[0]))
        &&w[1]==58&&w[2]==92,"OS recycle optimization requires local drive path");
    Ok(w)
}
fn native_id(raw:&str)->Result<(u64,[u8;16])>{
    ensure!(raw.len()==49&&raw.as_bytes()[16]==b':'&&raw.bytes().enumerate().all(|(i,b)|i==16||b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
        "invalid full native identity");
    let v=u64::from_str_radix(&raw[..16],16)?;
    let mut id=[0;16];for (i,b) in id.iter_mut().enumerate(){*b=u8::from_str_radix(&raw[17+i*2..19+i*2],16)?;}
    ensure!(v!=0&&id!=[0;16],"zero native identity");Ok((v,id))
}
fn absent(p:&Path)->Result<bool>{match fs::symlink_metadata(p){Ok(_)=>Ok(false),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}}
// The deletion time window must originate from the already-authorized local
// deletion/remote group receipt, not a current clock heuristic or filename.
// Filetime ticks are 100ns since 1601 UTC; caller supplies exact lower/upper
// inclusive window. Candidate discovery alone never creates local authority.
pub(crate) fn observe_candidate(w:&Workspace,relative:&str,bytes:u64,digest:blake3::Hash,
    deletion_filetime_min:u64,deletion_filetime_max:u64,prior_native_id:Option<&str>)->Result<Option<NativeRecycleCandidate>>{
    w.require_exclusive_owner()?;
    ensure!(deletion_filetime_min>0&&deletion_filetime_min<=deletion_filetime_max,"invalid deletion receipt window");
    let target=w.path(relative)?;
    if !absent(&target)?{return Ok(None)}
    let parent=target.parent().context("restore parent absent")?;
    // Explicitly ordinary existing chain, not even an approved user junction:
    // same-volume native move must be provable across the exact ancestor path.
    let mut before=Vec::new();let mut at=Some(parent);
    while let Some(p)=at{
        before.push((p.to_owned(),model::ordinary_directory_full_identity(p)?));
        if p==w.root{break;}at=p.parent();
    }
    ensure!(before.last().is_some_and(|(p,_)|p==&w.root),"restore parent not in workspace");
    let (volume,_)=native_id(&before[0].1)?;
    if before.iter().any(|(_,id)|native_id(id).map_or(true,|(v,_)|v!=volume)){return Ok(None)}
    let expected=prior_native_id.map(native_id).transpose()?;
    if expected.as_ref().is_some_and(|(v,_)|*v!=volume){return Ok(None)}
    let parent=dos_parent(parent)?;let leaf=wide(target.file_name().context("restore leaf absent")?)?;
    let digest_hex=CString::new(digest.to_hex().as_str())?;
    let mut observed=Observed::default();
    // The native bridge is read-only and bounded; invoke on a blocking STA
    // worker (the common restore coordinator owns scheduling).
    let status=unsafe{cs_os_recycle_lookup(parent.as_ptr(),leaf.as_ptr(),deletion_filetime_min,
        deletion_filetime_max,volume,bytes,digest_hex.as_ptr(),
        expected.as_ref().map_or(std::ptr::null(),|(_,id)|id.as_ptr()),&mut observed)};
    if status!=1{return Ok(None)}
    w.verify()?;
    for (path,id) in before{ensure!(model::ordinary_directory_full_identity(&path)?==id,"restore ancestor changed");}
    if !absent(&target)?{return Ok(None)}
    ensure!(observed.volume==volume&&observed.file_id!=[0;16]&&observed.bytes==bytes&&
        (deletion_filetime_min..=deletion_filetime_max).contains(&observed.deleted_filetime)&&
        expected.is_none_or(|(_,id)|id==observed.file_id),"invalid native recycle observation receipt");
    let native_id=format!("{:016x}:{}",observed.volume,observed.file_id.iter().map(|b|format!("{b:02x}")).collect::<String>());
    Ok(Some(NativeRecycleCandidate{native_id,deletion_filetime:observed.deleted_filetime,bytes,digest}))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn strict_os_recycle_move_remains_unqualified_without_api_contract(){
        assert_eq!(strict_os_recycle_move_qualification(),StrictOsRecycleMoveQualification::UnqualifiedNoMoveOnlyContract);
    }
    #[test]
    fn os_recycle_full_identity_and_dos_scope_are_exact(){
        assert!(native_id("0000000000000001:10000000000000000000000000000000").is_ok());
        assert!(native_id("0000000000000001:00000000000000000000000000000000").is_err());
        assert!(native_id("0000000000000001:1000000000000000000000000000000F").is_err());
        assert!(dos_parent(Path::new(r"\\?\D:\workspace")).is_ok());
        assert!(dos_parent(Path::new(r"\\server\share")).is_err());
        assert!(dos_parent(Path::new(r"\\?\UNC\server\share")).is_err());
        assert!(dos_parent(Path::new(r"D:relative")).is_err());
    }
}
