// Process-only ordinary Local pair root guard, under crate::model.
// Shares the existing reserved Workspace process lock path. No persistent
// ownership migration: new profile admission remains separately disabled.
use super::{ordinary_directory,file_key,history_handle_key,make_directory,ExclusiveLock,WORK};
use anyhow::{Context,Result,ensure};
use std::{fs::{self,File,OpenOptions},path::{Path,PathBuf}};
#[derive(Clone)]
#[doc(hidden)] pub struct RootClaimSpec{pub canonical:PathBuf,pub identity:String}
struct HeldRoot{spec:RootClaimSpec,work:PathBuf,work_id:String,lock_path:PathBuf,lock_id:String,file:ExclusiveLock}
#[doc(hidden)] pub struct RootClaims{held:Vec<HeldRoot>}
fn root_id(p:&Path)->Result<String>{
    let m=ordinary_directory(p)?;let id=file_key(p,&m);
    ensure!(!id.is_empty(),"workspace root identity missing");Ok(id)
}
fn checked_spec(s:&RootClaimSpec)->Result<()>{
    ensure!(s.canonical.is_absolute()&&s.canonical.canonicalize()?==s.canonical&&root_id(&s.canonical)?==s.identity,"workspace root identity changed");
    Ok(())
}
fn is_ordinary_lock(p:&Path)->Result<()>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_file()&&!m.file_type().is_symlink(),"invalid workspace lock file");
    #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"invalid reparse workspace lock");}
    Ok(())
}
fn lock_id(p:&Path)->Result<String>{is_ordinary_lock(p)?;let id=file_key(p,&fs::symlink_metadata(p)?);ensure!(!id.is_empty(),"workspace lock identity missing");Ok(id)}
fn open_existing_lock(p:&Path)->Result<File>{
    match fs::symlink_metadata(p){Ok(_)=>is_ordinary_lock(p)?,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},Err(e)=>return Err(e.into())}
    let mut opts=OpenOptions::new();opts.create(true).truncate(false).read(true).write(true);
    #[cfg(windows)]{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ,FILE_SHARE_WRITE};
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE);
    }
    #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opts.custom_flags(libc::O_NOFOLLOW);}
    Ok(opts.open(p)?)
}
impl HeldRoot{
    fn acquire(spec:RootClaimSpec)->Result<Self>{
        checked_spec(&spec)?;
        let work=spec.canonical.join(WORK);make_directory(&work)?;let work_id=root_id(&work)?;
        let lock_path=work.join("instance.lock");let file=open_existing_lock(&lock_path)?;let expected=lock_id(&lock_path)?;
        let(id,links)=history_handle_key(&file)?;
        ensure!(id==expected&&links==1,"workspace lock identity changed or multiply linked");
        let file=ExclusiveLock::try_new(file).context("workspace already active")?;
        let held=Self{spec,work,work_id,lock_path,lock_id:id,file};
        held.verify()?;Ok(held)
    }
    fn verify(&self)->Result<()>{
        checked_spec(&self.spec)?;
        ensure!(root_id(&self.work)?==self.work_id&&lock_id(&self.lock_path)?==self.lock_id,"workspace root lock replaced");
        let(id,links)=history_handle_key(&self.file)?;
        ensure!(id==self.lock_id&&links==1,"workspace lock handle identity changed");
        Ok(())
    }
}
impl RootClaims{
    #[doc(hidden)] pub fn acquire(mut specs:[RootClaimSpec;2])->Result<Self>{
        for spec in &specs{checked_spec(spec)?;}
        ensure!(specs[0].identity!=specs[1].identity&&!specs[0].canonical.starts_with(&specs[1].canonical)&&!specs[1].canonical.starts_with(&specs[0].canonical),"overlapping workspace roots");
        // Stable physical ordering; never rely on caller local/peer direction.
        specs.sort_by(|a,b|a.identity.cmp(&b.identity));
        let mut held=Vec::with_capacity(2);
        for spec in specs{held.push(HeldRoot::acquire(spec)?);}
        // On any error, files in local Vec and current held item drop, releasing
        // only acquired locks. Never unlink a lock file or another owner's data.
        let claim=Self{held};claim.verify()?;
        #[cfg(windows)]
        for h in &claim.held{
            let _=super::workspace_shell_decoration::decorate_claimed_work(&h.spec.canonical,&h.work,&h.work_id);
        }
        Ok(claim)
    }
    #[doc(hidden)] pub fn verify(&self)->Result<()>{for h in &self.held{h.verify()?;}Ok(())}
}
#[cfg(test)]
mod tests{
use super::*;
fn fixture()->(tempfile::TempDir,[RootClaimSpec;2]){
 let t=tempfile::tempdir().unwrap();let mut specs=Vec::new();
 for name in ["L","R"]{let p=t.path().join(name);fs::create_dir(&p).unwrap();let p=p.canonicalize().unwrap();fs::create_dir(p.join(WORK)).unwrap();File::create(p.join(WORK).join("instance.lock")).unwrap();specs.push(RootClaimSpec{canonical:p.clone(),identity:root_id(&p).unwrap()});}
 specs.sort_by(|a,b|a.identity.cmp(&b.identity));(t,specs.try_into().ok().unwrap())
}
#[test]fn lock_order_failure_releases_first_and_reverse_contender_is_blocked(){
 let(_t,s)=fixture();let busy=open_existing_lock(&s[1].canonical.join(WORK).join("instance.lock")).unwrap();fs2::FileExt::try_lock_exclusive(&busy).unwrap();
 assert!(RootClaims::acquire(s.clone()).is_err());
 let first=open_existing_lock(&s[0].canonical.join(WORK).join("instance.lock")).unwrap();fs2::FileExt::try_lock_exclusive(&first).unwrap();drop(first);drop(busy);
 let both=RootClaims::acquire([s[1].clone(),s[0].clone()]).unwrap();both.verify().unwrap();assert!(RootClaims::acquire(s.clone()).is_err());drop(both);
 RootClaims::acquire(s).unwrap().verify().unwrap();
}
#[test]fn dropped_owner_releases_its_lock_while_a_copied_descriptor_survives(){
 let(t,s)=fixture();let root=s[0].canonical.clone();let state=t.path().join("state");
 // A process spawned elsewhere holds such copies between fork and exec.
 let workspace=super::super::Workspace::open(&root,&state).unwrap();
 let copies=workspace.copy_lock_descriptors();drop(workspace);
 let workspace=super::super::Workspace::open(&root,&state).unwrap();
 assert!(super::super::Workspace::open(&root,&state).is_err());drop(workspace);
 let claims=RootClaims::acquire(s.clone()).unwrap();let held=claims.held.iter().map(|h|h.file.try_clone().unwrap()).collect::<Vec<_>>();drop(claims);
 let claims=RootClaims::acquire(s.clone()).unwrap();assert!(RootClaims::acquire(s).is_err());
 drop((claims,held,copies));
}
#[test]fn duplicate_or_stale_root_is_rejected_before_claim(){
 let(_t,s)=fixture();assert!(RootClaims::acquire([s[0].clone(),s[0].clone()]).is_err());
 let mut bad=s.clone();bad[1].identity.push_str("x");assert!(RootClaims::acquire(bad).is_err());
 RootClaims::acquire(s).unwrap().verify().unwrap();
}
}