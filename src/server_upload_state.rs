//! Server upload descriptors and exact held-stage ownership in the common
//! workspace state.db. File contents stay entirely in one owned stage file.
//! This does not yet migrate Index publication/receipt authority.
use super::{Upload,expired_upload_description,UPLOAD_DESCRIPTION_LIMIT};
use crate::model::{self,Workspace};
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension};
use std::{fs::File,path::Path,sync::Mutex,time::{SystemTime,UNIX_EPOCH}};

#[derive(Clone,Debug,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StageOwner{pub(super) physical:String,pub(super) acl:String}
impl StageOwner{
    pub(super) fn from_handle(file:&File)->Result<Self>{
        #[cfg(windows)]{
            let physical=crate::managed_local_security::full_file_identity_handle(file)?;
            Ok(Self{physical,acl:crate::managed_local_security::acl_fingerprint_handle(file)?})
        }
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            let m=file.metadata()?;ensure!(m.is_file()&&m.nlink()==1&&m.ino()!=0,"stage physical ID unavailable");
            Ok(Self{physical:format!("{}:{}",m.dev(),m.ino()),acl:format!("{}:{}:{:o}",m.uid(),m.gid(),m.mode())})
        }
        #[cfg(not(any(unix,windows)))]{let _=file;anyhow::bail!("stage physical ID unsupported")}
    }
    pub(super) fn verify(&self,file:&File)->Result<()>{
        ensure!(Self::from_handle(file)?==*self,"upload stage ownership changed; retain");
        Ok(())
    }
}
#[derive(Clone,Debug)]
pub(super) struct Metadata{
    pub(super) digest:String,pub(super) owner:Option<StageOwner>,
    pub(super) ready:bool,pub(super) touched:i64,pub(super) data_version:i64,
}
pub(super) struct UploadState{connection:Mutex<Connection>}
fn now()->Result<i64>{Ok(i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?)}
impl UploadState{
    pub(super) fn open(w:&Workspace)->Result<Self>{
        w.require_exclusive_owner()?;w.verify()?;
        // Share the application-level exact CFAPI local-exclusion qualifier,
        // not a permissive reparse flag. External ordinary state stays strict.
        let proof=crate::workspace_policy_state::owned_state_scope_supplier(&w.state)?;
        let scope=proof.as_ref().map(|p|
            cloudsync_workspace_state::LocalExcludedScope::new(&w.state,p.as_ref())).transpose()?;
        let exists=match std::fs::symlink_metadata(w.state.join(cloudsync_workspace_state::DATABASE_FILE)){
            Ok(_)=>true,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,Err(e)=>return Err(e.into()),
        };
        let mut connection=match (exists,scope.as_ref()){
            (true,Some(s))=>cloudsync_workspace_state::open_existing_scoped(&w.state,s)?,
            (true,None)=>cloudsync_workspace_state::open_existing(&w.state)?,
            (false,Some(s))=>cloudsync_workspace_state::open_scoped(&w.state,s)?,
            (false,None)=>cloudsync_workspace_state::open(&w.state)?,
        };
        w.verify()?;
        cloudsync_workspace_state::ensure_schema(&mut connection,"server_upload",1,|tx|{
            tx.execute_batch("CREATE TABLE server_upload_intents(
                id TEXT PRIMARY KEY NOT NULL,
                descriptor BLOB NOT NULL CHECK(length(descriptor)<=67108864),
                digest TEXT NOT NULL CHECK(length(digest)=64),
                physical TEXT, acl TEXT, ready INTEGER NOT NULL DEFAULT 0 CHECK(ready IN (0,1)),
                touched INTEGER NOT NULL,
                CHECK((physical IS NULL)=(acl IS NULL)),
                CHECK(ready=0 OR physical IS NOT NULL)
              ) WITHOUT ROWID;
              CREATE INDEX server_upload_expiry ON server_upload_intents(touched,id);")?;Ok(())
        })?;
        w.verify()?;
        Ok(Self{connection:Mutex::new(connection)})
    }
    fn db(&self)->Result<std::sync::MutexGuard<'_,Connection>>{self.connection.lock().map_err(|_|anyhow::anyhow!("upload state unavailable"))}
    pub(super) fn get(&self,id:&str)->Result<Option<Metadata>>{
        ensure!(model::valid_hash(id),"invalid upload ID");
        let db=self.db()?;
        let data_version=db.pragma_query_value(None,"data_version",|r|r.get::<_,i64>(0))?;
        let row=db.query_row("SELECT digest,physical,acl,ready,touched FROM server_upload_intents WHERE id=?1",[id],|r|
            Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,bool>(3)?,r.get::<_,i64>(4)?))).optional()?;
        ensure!(data_version==db.pragma_query_value(None,"data_version",|r|r.get::<_,i64>(0))?,
            "upload state changed during metadata observation; rescan");
        row.map(|(digest,physical,acl,ready,touched)|->Result<_>{
            ensure!(model::valid_hash(&digest)&&physical.is_some()==acl.is_some()&&(!ready||physical.is_some()),"upload state corrupt; retain");
            let owner=physical.zip(acl).map(|(physical,acl)|StageOwner{physical,acl});
            Ok(Metadata{digest,owner,ready,touched,data_version})
        }).transpose()
    }
    pub(super) fn reserve(&self,u:&Upload)->Result<Metadata>{
        let id=&u.mutation.id;let raw=serde_json::to_vec(u)?;
        expired_upload_description(&raw,id)?;
        let digest=model::digest(&raw);let time=now()?;
        {
            let db=self.db()?;
            db.execute("INSERT INTO server_upload_intents(id,descriptor,digest,touched) VALUES (?1,?2,?3,?4) ON CONFLICT(id) DO NOTHING",
                (id,&raw,&digest,time))?;
        }
        let prior=self.get(id)?.context("upload reservation disappeared")?;
        ensure!(prior.digest==digest&&self.raw(id,&prior.digest)?==raw,"upload identity reused");
        Ok(prior)
    }
    pub(super) fn raw(&self,id:&str,digest:&str)->Result<Vec<u8>>{
        let db=self.db()?;
        let size:i64=db.query_row("SELECT length(descriptor) FROM server_upload_intents WHERE id=?1 AND digest=?2",(id,digest),|r|r.get(0))?;
        ensure!(size>=0&&size as u64<=UPLOAD_DESCRIPTION_LIMIT,"upload metadata size invalid");
        let raw:Vec<u8>=db.query_row("SELECT descriptor FROM server_upload_intents WHERE id=?1 AND digest=?2",(id,digest),|r|r.get(0))?;
        ensure!(raw.len() as i64==size&&model::digest(&raw)==digest,"upload descriptor changed; retain");
        expired_upload_description(&raw,id)?;Ok(raw)
    }
    pub(super) fn bind(&self,id:&str,digest:&str,owner:&StageOwner)->Result<()>{
        // Only caller holding a successful CREATE_NEW and its exact stage
        // handle can bind. A crash before bind leaves an unowned name, HOLD.
        ensure!(self.db()?.execute("UPDATE server_upload_intents SET physical=?3,acl=?4,touched=?5 WHERE id=?1 AND digest=?2 AND physical IS NULL AND ready=0",
            (id,digest,&owner.physical,&owner.acl,now()?))?==1,"upload reservation changed before stage bind");Ok(())
    }
    pub(super) fn ready(&self,id:&str,digest:&str,owner:&StageOwner)->Result<()>{
        ensure!(self.db()?.execute("UPDATE server_upload_intents SET ready=1,touched=?5 WHERE id=?1 AND digest=?2 AND physical=?3 AND acl=?4",
            (id,digest,&owner.physical,&owner.acl,now()?))?==1,"upload stage binding changed before ready");Ok(())
    }
    pub(super) fn touch(&self,id:&str,digest:&str)->Result<()>{
        let time=now()?;
        self.db()?.execute("UPDATE server_upload_intents SET touched=?3 WHERE id=?1 AND digest=?2 AND touched<=?4",
            (id,digest,time,time.saturating_sub(60)))?;Ok(())
    }
    pub(super) fn expiry_cutoff(seconds:u64)->Result<i64>{Ok(now()?.saturating_sub(i64::try_from(seconds).unwrap_or(i64::MAX)))}
    pub(super) fn expired_page(&self,cutoff:i64,after:&(i64,String))->Result<Vec<(i64,String)>>{
        let db=self.db()?;let mut stmt=db.prepare_cached("SELECT touched,id FROM server_upload_intents WHERE touched<=?1 AND (touched>?2 OR (touched=?2 AND id>?3)) ORDER BY touched,id LIMIT 512")?;
        let rows=stmt.query_map((cutoff,after.0,&after.1),|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<Vec<(i64,String)>>>()?;
        Ok(rows)
    }
    pub(super) fn is_expired(meta:&Metadata,seconds:u64)->Result<bool>{Ok(now()?.saturating_sub(meta.touched)>=i64::try_from(seconds).unwrap_or(i64::MAX))}
    pub(super) fn clear(&self,id:&str,digest:&str)->Result<()>{
        // Never clear based on an uncertain move: caller proves name absence
        // or exact held deletion first and respects the Index pending guard.
        self.db()?.execute("DELETE FROM server_upload_intents WHERE id=?1 AND digest=?2",(id,digest))?;Ok(())
    }
    #[cfg(test)]
    pub(super) fn fixture_connection(&self)->Result<std::sync::MutexGuard<'_,Connection>>{self.db()}
}
#[cfg(windows)]
pub(super) fn remove_owned_stage(w:&Workspace,path:&Path,owner:&StageOwner)->Result<()>{
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,DELETE,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE,FILE_FLAG_OPEN_REPARSE_POINT};
    w.verify()?;ensure!(path.parent()==Some(w.work.as_path()),"upload stage outside workspace");
    let file=std::fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    owner.verify(&file)?;crate::managed_local_security::locked_path_matches(&file,path)?;w.verify()?;
    crate::managed_local_security::delete_locked(&file)?;drop(file);Ok(())
}
/// POSIX removes names, not handles. Resolve the name in the held work folder
/// only, and remove it only while it still names the exact owned file.
#[cfg(unix)]
pub(super) fn remove_owned_stage(w:&Workspace,path:&Path,owner:&StageOwner)->Result<()>{
    use std::{ffi::CString,io::Error,os::{fd::{AsRawFd,FromRawFd},unix::{ffi::OsStrExt,fs::OpenOptionsExt}}};
    w.verify()?;ensure!(path.parent()==Some(w.work.as_path()),"upload stage outside workspace");
    let name=CString::new(path.file_name().context("upload stage name")?.as_bytes())?;
    let dir=std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW).open(&w.work)?;
    let fd=unsafe{libc::openat(dir.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err(Error::last_os_error().into())}
    let file=unsafe{File::from_raw_fd(fd)};
    owner.verify(&file)?;w.verify()?;
    let mut now:libc::stat=unsafe{std::mem::zeroed()};
    if unsafe{libc::fstatat(dir.as_raw_fd(),name.as_ptr(),&mut now,libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(Error::last_os_error().into())}
    ensure!(format!("{}:{}",now.st_dev as u64,now.st_ino as u64)==owner.physical,"upload stage name changed; retain");
    if unsafe{libc::unlinkat(dir.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(Error::last_os_error().into())}
    dir.sync_all()?;Ok(())
}
#[cfg(not(any(unix,windows)))]
pub(super) fn remove_owned_stage(_w:&Workspace,_path:&Path,_owner:&StageOwner)->Result<()>{
    anyhow::bail!("safe stage cleanup unavailable on this platform")
}
#[cfg(all(test,unix))]
#[test]
fn owned_stage_removal_refuses_every_other_object()->Result<()>{
    use std::fs;
    let t=tempfile::tempdir()?;let root=t.path().join("root");fs::create_dir(&root)?;
    let w=Workspace::open(&root,&t.path().join("state"))?;
    let stage=w.work.join("upload-owned");fs::write(&stage,b"body")?;
    let owner=StageOwner::from_handle(&File::open(&stage)?)?;
    // Same bytes in another file, a symbolic link to the owned file, a second name of it.
    let kept=w.work.join("kept");fs::rename(&stage,&kept)?;
    fs::write(&stage,b"body")?;
    assert!(remove_owned_stage(&w,&stage,&owner).is_err());assert_eq!(fs::read(&stage)?,b"body");
    fs::remove_file(&stage)?;std::os::unix::fs::symlink(&kept,&stage)?;
    assert!(remove_owned_stage(&w,&stage,&owner).is_err());assert!(fs::symlink_metadata(&stage)?.is_symlink());
    fs::remove_file(&stage)?;fs::hard_link(&kept,&stage)?;
    assert!(remove_owned_stage(&w,&stage,&owner).is_err());assert!(stage.exists()&&kept.exists());
    fs::remove_file(&kept)?;
    let outside=root.join("outside");fs::hard_link(&stage,&outside)?;fs::remove_file(&stage)?;
    assert!(remove_owned_stage(&w,&outside,&owner).is_err());assert_eq!(fs::read(&outside)?,b"body");
    fs::rename(&outside,&stage)?;
    remove_owned_stage(&w,&stage,&owner)?;assert!(!stage.exists());
    Ok(())
}
