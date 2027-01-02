// Machine registration marker primitive. Call only after the installer-owned
// machine context has been physically/ACL qualified; never accept a path from
// a network request or environment. No root paths stored in machine state.
use anyhow::{ensure,Context,Result};
use protocol_digest::{Digest,Sha256};
use std::{fs::{self,File,OpenOptions},io::{Read,Write},path::{Path,PathBuf}};
use std::os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO,
    FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT};
use cloudsync_base::managed_local_security as security;
const PENDING:&[u8]=b"CloudSync machine registration pending v1\n";

fn root_identity(file:&File)->Result<(u64,[u8;16])>{
    let m=file.metadata()?;
    ensure!(m.is_dir(),"root must be a directory");
    let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,
        (&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&id.VolumeSerialNumber!=0&&id.FileId.Identifier!=[0;16],"root identity unavailable");
    Ok((id.VolumeSerialNumber,id.FileId.Identifier))
}
fn directory_handle(path:&Path)->Result<File>{
    let f=OpenOptions::new().access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    ensure!(f.metadata()?.is_dir(),"registry directory unavailable");
    Ok(f)
}
fn marker_name(id:(u64,[u8;16]))->String{
    let mut hash=blake3::Hasher::new();hash.update(b"CloudSync machine root v2\0");
    hash.update(&id.0.to_le_bytes());hash.update(&id.1);
    format!("{}.pending",hash.finalize().to_hex())
}
// An existing v1 witness still blocks removal. Never create a second marker
// or choose one to remove if both formats are present.
fn legacy_marker_name(id:(u64,[u8;16]))->String{
    let mut hash=Sha256::new();hash.update(b"CloudSync machine root v1\0");
    hash.update(id.0.to_le_bytes());hash.update(id.1);
    format!("{}.pending", ::hex::encode(hash.finalize()))
}
fn pending_content(file:&mut File)->Result<()>{
    security::private_file_locked(file)?;
    let mut bytes=Vec::new();file.take((PENDING.len()+1) as u64).read_to_end(&mut bytes)?;
    ensure!(bytes==PENDING,"unknown machine registration marker; retained");
    Ok(())
}
fn owned_sid(s:&str)->bool{s.starts_with("S-")&&s.len()<=184&&s.bytes().all(|b|b.is_ascii_digit()||b==b'S'||b==b'-')}
pub(super) fn acquire_admission(base:&Path)->Result<File>{
    let admission_path=base.join("admission.lock");
    security::ordinary(&admission_path,false)?;
    let admission=OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&admission_path)?;
    ensure!(admission.metadata()?.len()==0,"invalid machine admission lock");
    let _=security::locked_id(&admission)?;
    fs2::FileExt::try_lock_shared(&admission).context("machine removal is active; retry later")?;
    Ok(admission)
}
pub(super) struct MachineWitness{
    _admission:File,_base:File,_owner:File,root_handle:File,root:PathBuf,
    marker:PathBuf,id:(u64,[u8;16]),marker_handle:Option<File>,
}
impl MachineWitness{
    // Trusted installer adapter supplies only fixed qualified machine base
    // and actual process SID. Test callers use an independent own fixture.
    fn scope(base:&Path,sid:&str,root:&Path)->Result<Self>{
        ensure!(owned_sid(sid),"machine registration user is unavailable");
        security::ordinary(base,true)?;security::local_ntfs(base)?;
        let base=base.canonicalize()?;
        let base_handle=directory_handle(&base)?;
        ensure!(base_handle.metadata()?.file_attributes()&0x400==0,"machine registry reparse");
        let admission=acquire_admission(&base)?;
        let owner=base.join(sid);
        match fs::symlink_metadata(&owner){
            Ok(_)=>{},
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                // Concurrent owner creation either qualifies as our directory
                // below or refuses; no existing directory ACL is changed.
                if let Err(error)=security::create_private(&owner){
                    if fs::symlink_metadata(&owner).is_err(){return Err(error)}
                }
            }
            Err(e)=>return Err(e.into()),
        }
        security::private_dir(&owner).context("verify current-user machine owner directory")?;
        let owner_handle=directory_handle(&owner)?;
        ensure!(owner_handle.metadata()?.file_attributes()&0x400==0,"machine owner directory reparse");
        ensure!(owner.canonicalize()?==owner,"machine owner directory changed");
        let root=root.canonicalize()?;
        let root_handle=directory_handle(&root)?;
        let id=root_identity(&root_handle)?;
        let current=owner.join(marker_name(id));
        let legacy=owner.join(legacy_marker_name(id));
        let exists=|path:&Path| match fs::symlink_metadata(path) {
            Ok(_)=>Ok(true),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),
            Err(e)=>Err(e),
        };
        let marker=if exists(&legacy)? {
            ensure!(!exists(&current)?,"ambiguous machine registration markers; retained");
            legacy
        } else { current };
        Ok(Self{_admission:admission,_base:base_handle,_owner:owner_handle,root_handle,root,marker,id,marker_handle:None})
    }
    fn verify_root(&self)->Result<()>{
        ensure!(root_identity(&self.root_handle)?==self.id
            &&root_identity(&directory_handle(&self.root)?)?==self.id,"machine root identity changed");
        Ok(())
    }
    pub(super) fn arm(base:&Path,sid:&str,root:&Path,root_already_registered:bool,fresh_admit:impl FnOnce(&Path,&File)->Result<()>)->Result<Self>{
        Self::arm_inner(base,sid,root,root_already_registered,false,fresh_admit)
    }
    pub(super) fn arm_adopting_verified_owned(base:&Path,sid:&str,root:&Path,root_already_registered:bool,fresh_admit:impl FnOnce(&Path,&File)->Result<()>)->Result<Self>{
        Self::arm_inner(base,sid,root,root_already_registered,true,fresh_admit)
    }
    fn arm_inner(base:&Path,sid:&str,root:&Path,root_already_registered:bool,adopt_verified_owned:bool,fresh_admit:impl FnOnce(&Path,&File)->Result<()>)->Result<Self>{
        let mut witness=Self::scope(base,sid,root)?;
        witness.verify_root()?;
        if !root_already_registered{
            let verify_requested_root=||->Result<()>{
                security::ordinary(root,true)?;
                ensure!(root_identity(&directory_handle(root)?)?==witness.id,"fresh requested root identity changed");
                Ok(())
            };
            verify_requested_root()?;
            fresh_admit(&witness.root,&witness.root_handle)?;
            verify_requested_root()?;
            witness.verify_root()?;
        }
        let mut file=match fs::symlink_metadata(&witness.marker){
            Ok(_)=>{
                security::ordinary(&witness.marker,false)?;
                let mut f=OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
                    .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&witness.marker)?;
                pending_content(&mut f)?;f
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                if root_already_registered{
                    ensure!(adopt_verified_owned,"registered root has no machine witness; recover without creating a new binding");
                    witness.verify_root()?;
                    security::ordinary(root,true)?;
                    ensure!(witness.root_handle.metadata()?.file_attributes()&0x400==0,"registered root directory reparse");
                    ensure!(root_identity(&directory_handle(root)?)?==witness.id,"registered root identity changed");
                }
                let mut f=security::create_machine_pending_child(&witness.marker)
                    .context("create and verify current-user machine pending marker")?;
                security::private_file_locked(&f)?;
                f.write_all(PENDING)?;f.sync_all()?;
                use std::io::{Seek,SeekFrom};f.seek(SeekFrom::Start(0))?;pending_content(&mut f)?;
                f
            }
            Err(e)=>return Err(e.into()),
        };
        // Flush existing or new marker before the external registration call.
        // Existing handle is read-only: it was created/flushed previously;
        // reopen exact contents instead of rewriting or clearing on reconnect.
        use std::io::{Seek,SeekFrom};file.seek(SeekFrom::Start(0))?;pending_content(&mut file)?;
        witness.verify_root()?;
        witness.marker_handle=Some(file);
        Ok(witness)
    }
    pub(super) fn terminal_begin(base:&Path,sid:&str,root:&Path,registration_present:bool)->Result<Self>{
        Self::terminal_begin_inner(base,sid,root,registration_present,false)
    }
    pub(super) fn terminal_begin_adopting_verified_owned(base:&Path,sid:&str,root:&Path,registration_present:bool)->Result<Self>{
        Self::terminal_begin_inner(base,sid,root,registration_present,true)
    }
    fn terminal_begin_inner(base:&Path,sid:&str,root:&Path,registration_present:bool,adopt_verified_owned:bool)->Result<Self>{
        let mut witness=Self::scope(base,sid,root)?;
        witness.verify_root()?;
        match fs::symlink_metadata(&witness.marker){
            Ok(_)=>{
                let mut f=security::open_move_locked(&witness.marker,false)?;
                pending_content(&mut f)?;witness.marker_handle=Some(f);
            }
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                ensure!(!registration_present||adopt_verified_owned,"registered root has no machine witness; recover without guessing");
            }
            Err(e)=>return Err(e.into()),
        }
        Ok(witness)
    }
    // The caller must complete exact current-user CF and Shell absence and
    // plain-tree proof while the same root and admission handles remain held.
    // No marker clears on a connection failure, ambiguous result or Drop.
    pub(super) fn finish_terminal(mut self,verify_absence:impl FnOnce(&Path)->Result<()>)->Result<()>{
        self.verify_root()?;verify_absence(&self.root)?;self.verify_root()?;
        if let Some(file)=self.marker_handle.take(){
            security::private_file_locked(&file)?;
            if let Err(err)=security::delete_locked(&file){
                let access_denied=err.downcast_ref::<std::io::Error>()
                    .is_some_and(|e|e.kind()==std::io::ErrorKind::PermissionDenied);
                if !access_denied{return Err(err);}
                // An armed handle opened without DELETE right (fresh arm rollback
                // after confirmed CF/Shell absence) is upgraded to a locked
                // DELETE handle while admission, owner, and root remain held.
                let prior_id=security::locked_id(&file)?;
                drop(file);
                let mut deletable=security::open_move_locked(&self.marker,false)?;
                ensure!(security::locked_id(&deletable)?==prior_id,"machine witness identity changed");
                pending_content(&mut deletable)?;
                security::private_file_locked(&deletable)?;
                security::delete_locked(&deletable)?;
                drop(deletable);
            }else{
                drop(file);
            }
            ensure!(!self.marker.try_exists()?,"machine witness removal unconfirmed");
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn machine_pending_child_is_private_and_never_clobbers_existing_file(){
        let t=tempfile::tempdir().unwrap();
        let owner=t.path().canonicalize().unwrap().join("owner");
        security::create_private(&owner).unwrap();
        // Observe old CREATE_NEW behaviour on the same fresh private directory.
        // An elevated default-owner mismatch is expected to reject this leaf;
        // the production marker must qualify regardless. No owner is modified.
        let ordinary=owner.join("ordinary-owner-control");
        let control=OpenOptions::new().read(true).write(true).create_new(true).open(&ordinary).unwrap();
        println!("MACHINE_PENDING_OWNER_BASELINE old_create_new_private={}",security::private_file_locked(&control).is_ok());
        drop(control);
        let marker=owner.join(format!("{}.pending","a".repeat(64)));
        let mut f=security::create_machine_pending_child(&marker).unwrap();
        security::private_file_locked(&f).unwrap();
        f.write_all(PENDING).unwrap();f.sync_all().unwrap();drop(f);
        assert!(security::create_machine_pending_child(&marker).is_err());
        assert_eq!(fs::read(&marker).unwrap(),PENDING);
        let invalid=owner.join("not-a-marker.pending");
        assert!(security::create_machine_pending_child(&invalid).is_err());
        assert!(!invalid.exists());
    }
    #[test]
    fn machine_witness_reuses_v1_and_preserves_ambiguous_markers(){
        let t=tempfile::tempdir().unwrap();
        let base=t.path().join("machine");
        let root=t.path().join("root");
        fs::create_dir(&base).unwrap();
        fs::create_dir(&root).unwrap();
        File::create(base.join("admission.lock")).unwrap();
        let sid="S-1-5-21-1-2-3-6";
        let fresh=MachineWitness::arm(&base,sid,&root,false,|_,_|Ok(())).unwrap();
        let current=fresh.marker.clone();
        let legacy=current.with_file_name(legacy_marker_name(fresh.id));
        assert_ne!(legacy,current);
        drop(fresh);
        fs::rename(&current,&legacy).unwrap();
        let old=MachineWitness::terminal_begin(&base,sid,&root,true).unwrap();
        assert_eq!(old.marker,legacy);
        drop(old);
        let mut second=security::create_machine_pending_child(&current).unwrap();
        second.write_all(PENDING).unwrap();
        second.sync_all().unwrap();
        drop(second);
        assert!(MachineWitness::terminal_begin(&base,sid,&root,true).is_err());
        assert!(legacy.exists()&&current.exists());
    }
    #[test]
    fn machine_marker_unknown_survives_and_terminal_proof_is_required(){
        let t=tempfile::tempdir().unwrap();let base=t.path().join("machine");let root=t.path().join("root");
        fs::create_dir(&base).unwrap();fs::create_dir(&root).unwrap();
        File::create(base.join("admission.lock")).unwrap();
        // Own fixture directory name is only an opaque shape; production
        // obtains and verifies actual process SID in the installer adapter.
        let sid="S-1-5-21-1-2-3-4";
        assert!(MachineWitness::arm(&base,sid,&root,false,|_,_|anyhow::bail!("synthetic fresh admission refused")).is_err());
        let owner=base.join(sid);assert!(fs::read_dir(&owner).unwrap().next().is_none());
        let unknown=MachineWitness::arm(&base,sid,&root,false,|held_path,held_file|{
            assert_eq!(held_path,root.canonicalize().unwrap());
            assert_eq!(root_identity(held_file)?,root_identity(&directory_handle(held_path)?)?);
            Ok(())
        }).unwrap();
        let marker=unknown.marker.clone();assert!(marker.exists());drop(unknown);
        assert!(marker.exists());
        let again=MachineWitness::arm(&base,sid,&root,true,|_,_|panic!("existing root must not use fresh admission")).unwrap();drop(again);
        let terminal=MachineWitness::terminal_begin(&base,sid,&root,true).unwrap();
        assert!(terminal.finish_terminal(|_|anyhow::bail!("synthetic unknown")).is_err());
        assert!(marker.exists());
        let terminal=MachineWitness::terminal_begin(&base,sid,&root,true).unwrap();
        terminal.finish_terminal(|_|Ok(())).unwrap();assert!(!marker.exists());
        assert!(MachineWitness::arm(&base,sid,&root,true,|_,_|panic!("existing root must not use fresh admission")).is_err());
        let stop=OpenOptions::new().read(true).write(true).open(base.join("admission.lock")).unwrap();
        fs2::FileExt::try_lock_exclusive(&stop).unwrap();
        assert!(MachineWitness::arm(&base,sid,&root,false,|_,_|Ok(())).is_err());
        drop(stop);
    }
    #[test]
    fn machine_witness_adopts_verified_owned_root_and_clears_failed_fresh_arm(){
        let t=tempfile::tempdir().unwrap();let base=t.path().join("machine");let root=t.path().join("root");
        fs::create_dir(&base).unwrap();fs::create_dir(&root).unwrap();
        File::create(base.join("admission.lock")).unwrap();
        let sid="S-1-5-21-1-2-3-5";
        // Strict entrypoints still refuse registered root without witness.
        assert!(MachineWitness::arm(&base,sid,&root,true,|_,_|panic!("must not call fresh_admit")).is_err());
        assert!(MachineWitness::terminal_begin(&base,sid,&root,true).is_err());
        // Verified-owned terminal begin proceeds without a marker while still
        // requiring absence verification in finish_terminal.
        let adopt_term=MachineWitness::terminal_begin_adopting_verified_owned(&base,sid,&root,true).unwrap();
        assert!(adopt_term.finish_terminal(|_|anyhow::bail!("still registered")).is_err());
        let adopt_term=MachineWitness::terminal_begin_adopting_verified_owned(&base,sid,&root,true).unwrap();
        adopt_term.finish_terminal(|_|Ok(())).unwrap();
        // Verified-owned arm creates the missing .pending witness without running fresh_admit.
        let adopted=MachineWitness::arm_adopting_verified_owned(&base,sid,&root,true,|_,_|panic!("existing root must not use fresh admission")).unwrap();
        let marker=adopted.marker.clone();
        assert!(marker.exists());
        assert_eq!(fs::read(&marker).unwrap(),PENDING);
        drop(adopted);
        // Once adopted, both reconnect and terminal_begin see and clear the witness cleanly.
        let term=MachineWitness::terminal_begin_adopting_verified_owned(&base,sid,&root,true).unwrap();
        term.finish_terminal(|_|Ok(())).unwrap();
        assert!(!marker.exists());
        // Failed fresh registration can clean up its newly created .pending
        // marker via finish_terminal when absence is proven.
        let fresh=MachineWitness::arm_adopting_verified_owned(&base,sid,&root,false,|_,_|Ok(())).unwrap();
        assert!(marker.exists());
        fresh.finish_terminal(|_|Ok(())).unwrap();
        assert!(!marker.exists());
    }
}
