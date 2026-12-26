//! Test-only ordinary inherited-ACL staging qualification. Not a publish,
//! replacement, durable journal, scan exclusion, or production capability.
use super::*;
use std::os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo,FILE_ID_INFO,GetFileInformationByHandleEx,FILE_LIST_DIRECTORY,
    FILE_READ_ATTRIBUTES,READ_CONTROL,FILE_SHARE_READ,FILE_SHARE_WRITE,
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,
};
type FullId=(u64,[u8;16]);
const UNSAFE:u32=0x400|0x1000|0x40000|0x400000;
fn full(f:&fs::File,dir:bool)->Result<FullId>{
    let m=f.metadata()?;
    ensure!(m.is_dir()==dir && (dir||m.is_file()) && m.file_attributes()&UNSAFE==0,
        "unqualified held object");
    if !dir {security::locked_id(f)?;}
    let mut i:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileIdInfo,
        (&mut i as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&i.VolumeSerialNumber!=0&&i.FileId.Identifier!=[0;16],"full ID unavailable");
    Ok((i.VolumeSerialNumber,i.FileId.Identifier))
}
fn only_inherited_dacl(f:&fs::File)->Result<()>{
    use std::{ffi::c_void,ptr::null_mut};
    use windows_sys::Win32::{Foundation::LocalFree,Security::{ACL,ACE_HEADER,DACL_SECURITY_INFORMATION,
        GetAce,GetSecurityDescriptorControl,SE_DACL_PROTECTED},
        Security::Authorization::{GetSecurityInfo,SE_FILE_OBJECT}};
    struct Desc(*mut c_void);
    impl Drop for Desc {fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0)};}}}
    let (mut acl,mut sd):(*mut ACL,*mut c_void)=(null_mut(),null_mut());
    let status=unsafe{GetSecurityInfo(f.as_raw_handle() as _,SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,
        null_mut(),null_mut(),&mut acl,null_mut(),&mut sd)};
    let _desc=Desc(sd);
    ensure!(status==0&&!acl.is_null()&&!sd.is_null(),"inherited DACL unavailable");
    let (mut control,mut revision)=(0u16,0u32);
    ensure!(unsafe{GetSecurityDescriptorControl(sd,&mut control,&mut revision)}!=0
        && control&SE_DACL_PROTECTED==0,"DACL not inherited");
    let n=unsafe{(*acl).AceCount};
    ensure!(n>0,"empty DACL");
    for i in 0..u32::from(n){
        let mut ace:*mut c_void=null_mut();
        ensure!(unsafe{GetAce(acl,i,&mut ace)}!=0&&!ace.is_null(),"ACE unavailable");
        let header=unsafe{&*ace.cast::<ACE_HEADER>()};
        ensure!(header.AceFlags&0x10!=0,"explicit ACE not qualified; HOLD");
    }
    Ok(())
}
fn directory(path:&Path)->Result<fs::File>{
    security::ordinary(path,true)?;
    Ok(fs::OpenOptions::new().read(true).access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES|READ_CONTROL)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)
}
struct Parents(Vec<(PathBuf,fs::File,FullId)>);
impl Parents{
    fn acquire(parent:&Path)->Result<Self>{
        ensure!(parent.canonicalize()?==parent,"parent not canonical");
        security::local_ntfs(parent)?;
        let mut names:Vec<_>=parent.ancestors().filter(|p|p.has_root()).collect();
        names.reverse();
        let mut result=Self(Vec::new());
        for p in names{
            let f=directory(p)?;
            let id=full(&f,true)?;
            result.0.push((p.to_path_buf(),f,id));
        }
        result.verify()?;
        Ok(result)
    }
    fn verify(&self)->Result<()>{
        for (p,f,id) in &self.0{
            ensure!(p.canonicalize()?==*p && full(f,true)?==*id && full(&directory(p)?,true)?==*id,
                "held ancestor changed");
        }
        let volume=self.last()?.2.0;
        ensure!(self.0.iter().all(|x|x.2.0==volume),"ancestor volume differs");
        Ok(())
    }
    fn last(&self)->Result<&(PathBuf,fs::File,FullId)>{self.0.last().context("parent unavailable")}
}
struct HeldStage{_parents:Parents,old:fs::File,stage:fs::File,old_id:FullId,stage_id:FullId,acl:String,parent_acl:String}
impl HeldStage{
    fn verify(&self)->Result<()>{
        self._parents.verify()?;
        ensure!(full(&self.old,false)?==self.old_id&&full(&self.stage,false)?==self.stage_id
            &&self.old_id!=self.stage_id&&self.old_id.0==self._parents.last()?.2.0
            &&self.stage_id.0==self.old_id.0,"held sibling identity changed");
        only_inherited_dacl(&self.old)?;only_inherited_dacl(&self.stage)?;
        ensure!(!security::acl_is_protected(&self.old)?&&!security::acl_is_protected(&self.stage)?
            &&security::acl_fingerprint_handle(&self.old)?==self.acl
            &&security::acl_fingerprint_handle(&self.stage)?==self.acl
            &&security::acl_fingerprint_handle(&self._parents.last()?.1)?==self.parent_acl,
            "inherited owner/group/DACL changed; HOLD");
        Ok(())
    }
}
fn prepare(scope:&LocalApplyScope,intent:&LocalIntent,authority:&impl Fn(&str,u64)->bool,limit:u64)->Result<HeldStage>{
    let p=scope.paths_for(intent,authority)?;
    let Expected::File(expected)=&intent.expected else{anyhow::bail!("existing ordinary target required")};
    ensure!(expected.content.size<=limit,"prior bound");
    let parents=Parents::acquire(&p.parent)?;
    scope.check_apply(intent,&p.parent,authority)?;
    ensure!(reserved(p.stage.file_name().and_then(|x|x.to_str()).context("stage leaf")?),"stage outside reserved names");
    let parent_acl=security::acl_fingerprint_handle(&parents.last()?.1)?;
    let old=LocalApplyScope::lock_exact(&p.active,expected,false)?;
    let old_id=full(&old,false)?;only_inherited_dacl(&old)?;
    ensure!(!security::acl_is_protected(&old)?&&old_id.0==parents.last()?.2.0,
        "non-inherited or different-volume target; HOLD");
    // CREATE_NEW: never open or overwrite an occupied sibling. On any later
    // failure leave this empty/newly created object for inspection, no unlink.
    let stage=security::open_move_locked(&p.stage,true)?;
    let stage_id=full(&stage,false)?;
    let held=HeldStage{_parents:parents,old,stage,old_id,stage_id,acl:expected.acl.clone(),parent_acl};
    held.verify()?;
    ensure!(held.stage.metadata()?.len()==0,"stage is not empty");
    scope.check_apply(intent,&p.parent,authority)?;
    Ok(held)
}
#[test]
fn inherited_held_same_parent_reserved_sibling_only()->Result<()>{
    let tmp=tempfile::TempDir::new()?;
    let root=tmp.path().join("root");
    let state=tmp.path().join("state");
    security::fixture_inherited_workspace(&root)?;
    fs::create_dir(&state)?;
    let scope=LocalApplyScope::open(&root,&state,&"a".repeat(64),7,true)?;
    let root=scope.root().to_path_buf();
    let active=root.join("file.txt");
    fs::write(&active,b"old")?;
    let allow=|_:&str,r:u64|r==7;
    let LocalObservation::Exact(old)=scope.observe("file.txt",4096,&allow)? else{anyhow::bail!("fixture prior unqualified")};
    let want=LocalBytes{size:3,digest:blake3::hash(b"new").to_hex().to_string()};
    let intent=LocalIntent{id:"1".repeat(64),binding:"a".repeat(64),relative:"file.txt".into(),revision:7,
        parent_id:security::identity(&root,true)?,expected:Expected::File(old.clone()),desired:Desired::File(want.clone()),remove_approved:false};
    let paths=scope.paths_for(&intent,&allow)?;
    let mut stale=intent.clone();
    if let Expected::File(ref mut prior)=stale.expected {prior.acl="0".repeat(64);}
    assert!(prepare(&scope,&stale,&allow,4096).is_err());
    assert!(!paths.stage.exists());
    let mut held=prepare(&scope,&intent,&allow,4096)?;
    let stage_id=held.stage_id;
    assert!(fs::rename(&root,tmp.path().join("must-not-rename")).is_err());
    held.stage.write_all(b"new")?;
    held.stage.sync_all()?;
    let exact=LocalApplyScope::exact_handle(&mut held.stage,4096)?;
    assert_eq!(exact.content,want);
    assert_eq!(LocalApplyScope::exact_handle(&mut held.old,4096)?,old);
    held.verify()?;
    assert_eq!(held.stage_id,stage_id);
    drop(held);
    assert_eq!(fs::read(&active)?,b"old");
    assert_eq!(fs::read(&paths.stage)?,b"new");
    assert!(prepare(&scope,&intent,&allow,4096).is_err());
    assert_eq!(fs::read(&paths.stage)?,b"new");
    assert!(prepare(&scope,&intent,&|_,_|false,4096).is_err());
    assert_eq!(fs::read(&active)?,b"old");
    Ok(())
}
