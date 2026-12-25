// Windows ordinary local recovery relocation for an explicitly retired WPS
// workspace. Not a permanent deletion or a claim of freed disk space.
use super::*;
use std::{fs::{File,OpenOptions},io::{Read,Write},os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle}};
use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO,
    FILE_LIST_DIRECTORY,FILE_READ_ATTRIBUTES,FILE_SHARE_READ,FILE_SHARE_WRITE,
    FILE_FLAG_BACKUP_SEMANTICS,FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_WRITE_THROUGH};
use crate::managed_local_security as security;
use sha1::{Sha1,Digest as _};
const MAX_ITEMS:usize=100_000;
const MAX_DEPTH:usize=96;
const SPECIAL:u32=0x400|0x1000|0x40000|0x400000;

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
struct Id{volume:u64,file:[u8;16]}
fn identity(f:&File)->Result<Id>{
    let mut id:FILE_ID_INFO=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileIdInfo,
        (&mut id as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0
        &&id.VolumeSerialNumber!=0&&id.FileId.Identifier!=[0;16],"local physical identity unavailable");
    Ok(Id{volume:id.VolumeSerialNumber,file:id.FileId.Identifier})
}
fn dir_lease(p:&Path,allow_owned_cloud:bool)->Result<File>{
    let m=fs::symlink_metadata(p)?;
    ensure!(m.is_dir()&&(m.file_attributes()&SPECIAL==0||allow_owned_cloud&&cloud::owned_root(p)?)&&p.canonicalize()?==p,
        "unqualified ordinary directory");
    let f=OpenOptions::new().access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(p)?;
    let m=f.metadata()?;ensure!(m.is_dir()&&(m.file_attributes()&SPECIAL==0||allow_owned_cloud&&cloud::owned_root(p)?),"directory replaced");
    let _=identity(&f)?;
    Ok(f)
}
fn lease_ancestors(root:&Path,path:&Path,cloud_root:bool)->Result<Vec<File>>{
    let mut cur=path.parent().context("local parent unavailable")?;
    let mut dirs=Vec::new();
    loop{
        ensure!(cur.starts_with(root)&&dirs.len()<=MAX_DEPTH,"path leaves qualified root");
        dirs.push(dir_lease(cur,cloud_root&&cur==root)?);
        if cur==root{break}cur=cur.parent().context("local ancestor unavailable")?;
    }
    Ok(dirs)
}
fn retain_full_ancestors(path:&Path,cloud_root:bool)->Result<Vec<File>>{
    let ancestors=path.ancestors().filter(|p|p.is_absolute()).collect::<Vec<_>>();
    ensure!(!ancestors.is_empty()&&ancestors.len()<=MAX_DEPTH,"invalid local ancestor chain");
    let mut held=Vec::new();
    for p in ancestors.into_iter().rev(){held.push(dir_lease(p,cloud_root&&p==path)?);}
    Ok(held)
}
fn shield_blocks_recovery(shield:&LocalRecycleShield,relative:&str,base:&Baseline)->bool{
    shield.target(relative,base.group_id,base.parent_id,&base.remote_name,base.remote_id)
        ||shield.local_keys.contains(&base.local_file_key)
}
fn known_sha1(s:&str)->bool{s.len()==40&&s.bytes().all(|c|c.is_ascii_hexdigit())}
fn remote_exact(base:&Baseline,current:&wps365_sdk::client::CommitMetadataObservation)->bool{
    base.kind=="file"&&base.group_id>0&&base.remote_id>0&&base.parent_id>=0&&base.fver>0
        &&base.size==base.remote_size&&known_sha1(&base.fsha)
        &&current.group_id==base.group_id&&current.file_id==base.remote_id&&current.version==base.fver
        &&current.parent_id==Some(base.parent_id)&&current.name.as_deref()==Some(base.remote_name.as_str())
        &&current.kind.as_deref()==Some("file")&&current.deleted==Some(false)
        &&current.size==Some(base.remote_size)&&current.mtime==Some(base.remote_mtime)
        &&current.sha1.as_deref().is_some_and(|s|known_sha1(s)&&s.eq_ignore_ascii_case(&base.fsha))
}
fn verify_held_bytes(f:&mut File,base:&Baseline)->Result<Id>{
    let meta=f.metadata()?;let id=identity(f)?;
    ensure!(meta.is_file()&&meta.file_attributes()&SPECIAL==0&&meta.len()==base.size
        &&crate::ordinary_file::valid_digest(&base.hash)&&known_sha1(&base.fsha),"local file differs from baseline");
    let _=security::locked_id(f)?;
    // Compare the actual open handle to the old baseline file key, not a
    // fresh path query or merely same bytes. Legacy Windows key is unpadded
    // volume32:index64 hex, including the long-path fallback.
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
    let mut legacy:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
    ensure!(unsafe{GetFileInformationByHandle(f.as_raw_handle() as _,&mut legacy)}!=0
        &&legacy.dwVolumeSerialNumber!=0&&(legacy.nFileIndexHigh!=0||legacy.nFileIndexLow!=0)
        &&base.local_file_key==format!("{:x}:{:x}",legacy.dwVolumeSerialNumber,
            ((legacy.nFileIndexHigh as u64)<<32)|legacy.nFileIndexLow as u64),
        "local physical identity differs from the recorded baseline");
    let mut blake=blake3::Hasher::new();let mut sha=Sha1::new();let mut bytes=0u64;let mut buffer=vec![0u8;65536];
    loop{
        let n=f.read(&mut buffer)?;if n==0{break}
        bytes=bytes.checked_add(n as u64).context("local file size overflow")?;
        ensure!(bytes<=base.size,"local file grew");
        blake.update(&buffer[..n]);sha.update(&buffer[..n]);
    }
    let after=f.metadata()?;
    ensure!(bytes==base.size&&blake.finalize().to_hex().as_str()==base.hash
        &&format!("{:x}",sha.finalize()).eq_ignore_ascii_case(&base.fsha)
        &&identity(f)?==id&&after.len()==meta.len()&&after.modified()?==meta.modified()?,
        "local content or physical identity differs");
    Ok(id)
}
#[derive(Serialize,Debug,Default)]
pub(super) struct RecoveryReport{
    pub(super) moved_to_recovery:usize,
    pub(super) retained:usize,
    pub(super) unknown:usize,
    pub(super) remaining_observed:Option<usize>,
    pub(super) unknown_remaining_observed:Option<usize>,
    pub(super) recovery_directory:PathBuf,
    pub(super) remote_mutations:bool,
    pub(super) disk_space_freed:bool, pub(super) remaining_cloud_registration:bool,
}
struct RecoverySession{
    root:PathBuf,recovery:PathBuf,_root:File,_recovery:File,_chains:Vec<File>,journal:File,root_volume:u64,cloud_root:bool,
}
impl RecoverySession{
    fn create(root:&Path,recovery:&Path,expected_parent_key:&str,cloud_root:bool)->Result<Self>{
        ensure!(root.is_absolute()&&recovery.is_absolute(),"absolute local paths required");
        let root=root.canonicalize()?;let mut chains=retain_full_ancestors(&root,cloud_root)?;let root_lease=dir_lease(&root,cloud_root)?;
        let root_volume=identity(&root_lease)?.volume;
        let parent=recovery.parent().context("recovery parent unavailable")?.canonicalize()?;
        ensure!(recovery==parent.join(recovery.file_name().context("recovery leaf unavailable")?)
            &&!recovery.starts_with(&root)&&!root.starts_with(recovery),"recovery must be independent of workspace");
        chains.extend(retain_full_ancestors(&parent,false)?);let parent_lease=dir_lease(&parent,false)?;
        ensure!(identity(&parent_lease)?.volume==root_volume&&!expected_parent_key.is_empty()
            &&model::file_key(&parent,&fs::symlink_metadata(&parent)?)==expected_parent_key,
            "recovery parent physical identity or local volume changed");
        security::create_private(recovery)?;security::private_dir(recovery)?;
        let recovery_lease=dir_lease(recovery,false)?;
        ensure!(identity(&recovery_lease)?.volume==root_volume,"recovery volume changed");
        let journal=OpenOptions::new().write(true).create_new(true).share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_WRITE_THROUGH).open(recovery.join("recovery.jsonl"))?;
        security::private_file_locked(&journal)?;
        Ok(Self{root,recovery:recovery.to_owned(),_root:root_lease,_recovery:recovery_lease,_chains:chains,journal,root_volume,cloud_root})
    }
    fn log(&mut self,value:serde_json::Value)->Result<()>{
        serde_json::to_writer(&mut self.journal,&value)?;self.journal.write_all(b"\n")?;self.journal.sync_all()?;Ok(())
    }
    // Closure must obtain the live remote witness through the authenticated
    // read-only provider. No GET body/download, mutation, hydration or path
    // replacement occurs here. Remote state is observation, not a CAS lease.
    fn relocate(&mut self,relative:&str,base:&Baseline,observe:impl FnOnce()->Result<wps365_sdk::client::CommitMetadataObservation>)->Result<bool>{
        ensure!(model::valid_path(relative)&&!relative.split('/').any(|x|x.eq_ignore_ascii_case(model::WORK)),
            "invalid local recovery relative path");
        let source=self.root.join(relative);
        // Nothing has been armed or moved until this entire qualification
        // succeeds. Untracked/modified/unavailable files are preserved and
        // do not obstruct an independently qualified sibling.
        let qualified=(||->Result<Option<(Vec<File>,File,Id)>>{
            let ancestors=lease_ancestors(&self.root,&source,self.cloud_root)?;
            let m=fs::symlink_metadata(&source)?;
            if !m.is_file()||m.file_attributes()&SPECIAL!=0{return Ok(None)}
            let mut held=security::open_move_locked(&source,false)?;
            let id=verify_held_bytes(&mut held,base)?;
            ensure!(id.volume==self.root_volume,"local source volume changed");
            let current=observe()?;
            if !remote_exact(base,&current){return Ok(None)}
            Ok(Some((ancestors,held,id)))
        })();
        let (_ancestors,held,id)=match qualified{Ok(Some(v))=>v,_=>return Ok(false)};
        let mut random=[0u8;16];getrandom::fill(&mut random)?;
        let ext=source.extension().and_then(|v|v.to_str()).filter(|v|!v.is_empty()&&v.len()<=24&&v.bytes().all(|b|b.is_ascii_alphanumeric()))
            .map(|v|format!(".{v}")).unwrap_or_default();
        let leaf=format!("{}-recovered{ext}",random.iter().map(|c|format!("{c:02x}")).collect::<String>());
        let target=self.recovery.join(&leaf);
        ensure!(!target.try_exists()?,"recovery target collision");
        self.log(serde_json::json!({"phase":"armed","relative":relative,"recovery_leaf":leaf,
            "id":id,"local_hash":base.hash,"bytes":base.size,"remote_id":base.remote_id,"remote_version":base.fver}))?;
        security::rename_locked(&held,&target)?;
        ensure!(identity(&held)?==id&&!source.try_exists()?,"recovery relocation unconfirmed");
        // Rename helper already verified retained handle's exact target path.
        self.log(serde_json::json!({"phase":"moved","relative":relative,"recovery_leaf":leaf,"id":id}))?;
        Ok(true)
    }
}

fn local_census(root:&Path,cloud_root:bool)->Result<(Vec<String>,usize)>{
    fn walk(root:&Path,dir:&Path,cloud_root:bool,depth:usize,visited:&mut usize,paths:&mut Vec<String>,unknown:&mut usize)->Result<()>{
        ensure!(depth<=MAX_DEPTH,"local retirement census exceeds depth bound");
        let held=dir_lease(dir,cloud_root&&dir==root)?;
        let before=identity(&held)?;
        for item in fs::read_dir(dir)?{
            let item=item?;*visited+=1;ensure!(*visited<=MAX_ITEMS,"local retirement census exceeds item bound");
            let p=item.path();
            if dir==root&&item.file_name().to_string_lossy().eq_ignore_ascii_case(model::WORK){continue}
            let m=match fs::symlink_metadata(&p){Ok(m)=>m,Err(_)=>{*unknown+=1;continue}};
            if m.file_attributes()&SPECIAL!=0||m.file_type().is_symlink(){*unknown+=1;continue}
            if m.is_dir(){
                let before=paths.len();let old_unknown=*unknown;
                if walk(root,&p,cloud_root,depth+1,visited,paths,unknown).is_err(){paths.truncate(before);*unknown=old_unknown+1;}
                continue
            }
            if !m.is_file(){*unknown+=1;continue}
            let relative=match p.strip_prefix(root).ok().and_then(|p|p.to_str()){
                Some(path)=>path.replace('\\',"/"),None=>{*unknown+=1;continue}
            };
            if !model::valid_path(&relative){*unknown+=1;continue}
            paths.push(relative);
        }
        ensure!(identity(&held)?==before&&identity(&dir_lease(dir,cloud_root&&dir==root)?)?==before,"local retirement directory changed");
        Ok(())
    }
    let(mut paths,mut unknown,mut visited)=(Vec::new(),0,0);
    walk(root,root,cloud_root,0,&mut visited,&mut paths,&mut unknown)?;Ok((paths,unknown))
}

// Actual read-only WPS policy adapter for an already retired ordinary root.
// Caller retains lifecycle/instance locks until result; no WpsSync open/run.
pub(super) fn bound_keep_local_client(record:&crate::workspaces::Registration,config:&Config)->Result<Arc<WpsClient>>{
    ensure!(record.is_retired()&&record.cleanup_pending()&&record.cloud&&record.mode=="wps"&&config.backend=="wps",
        "only retired pending WPS qualifies");
    let db_path=record.state.join("wps-sync.db");verify_history_local_path(&db_path,false)?;
    let db=Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(3))?;
    let binding:String=db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
    let transform:Option<String>=db.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0)).optional()?;
    ensure!(transform.as_deref()==Some("off"),"original transform provenance unavailable");
    let options=Options::from_config(config)?;
    let client=WpsClient::from_config(config,Some(&record.state))?;
    ensure!(options.cloud_files&&client.transform_fingerprint().is_none(),"original Files-On-Demand selection unavailable");
    let info=client.authenticate().context("WPS current account unavailable")?;
    let spaces=client.list_spaces()?;let roots=resolve_roots(config,&options,&spaces,&client)?;
    ensure!(!roots.is_empty()&&scope_binding(&info,&options,&roots)?==binding,"WPS account or selection binding differs");
    Ok(Arc::new(client))
}
pub(super) fn recover_known(record:&crate::workspaces::Registration,config:&Config,target:&crate::workspaces::RecoveryTarget)->Result<RecoveryReport>{
    let recovery=target.path();
    ensure!(record.is_retired()&&record.mode=="wps"&&record.cloud==record.cleanup_pending()&&config.backend=="wps",
        "only an explicitly retired WPS workspace qualifies");
    let db_path=record.state.join("wps-sync.db");
    verify_history_local_path(&db_path,false)?;
    let db=Connection::open_with_flags(&db_path,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.busy_timeout(Duration::from_secs(3))?;
    let binding:String=db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
    let transform:Option<String>=db.query_row("SELECT value FROM wps_meta WHERE key='transform_fingerprint'",[],|r|r.get(0)).optional()?;
    ensure!(transform.as_deref()==Some("off"),"original transform provenance unavailable; retain local files");
    let options=Options::from_config(config)?;
    let client=WpsClient::from_config(config,Some(&record.state))?;
    ensure!(options.cloud_files==record.cloud&&client.transform_fingerprint().is_none()&&client.ordinary_commit_metadata_supported(),
        "ordinary provider evidence unavailable; retain local files");
    let info=client.authenticate().context("WPS current account unavailable")?;
    let spaces=client.list_spaces()?;
    let roots=resolve_roots(config,&options,&spaces,&client)?;
    ensure!(!roots.is_empty()&&scope_binding(&info,&options,&roots)?==binding,"WPS account or selection binding differs");
    let rules=Rules::read(&record.state)?;
    let shield=LocalRecycleShield::load(&db)?;
    let mut session=RecoverySession::create(&record.root,recovery,target.parent_id(),record.cloud)?;
    ensure!(model::file_key(&record.root,&fs::symlink_metadata(&record.root)?)==record.root_id(),
        "retired root identity changed before recovery");
    let (paths,unknown)=local_census(&record.root,record.cloud)?;
    let mut report=RecoveryReport{unknown,recovery_directory:recovery.to_owned(),remaining_cloud_registration:record.cloud,..RecoveryReport::default()};
    let mut attempted=0usize;
    let mut paths=paths.into_iter();while let Some(relative)=paths.next(){
        if rules.excludes(&relative){report.retained+=1;continue}
        let raw:Option<String>=db.query_row("SELECT data FROM wps_base WHERE path=?1",[&relative],|r|r.get(0)).optional()?;
        let Some(raw)=raw else{report.retained+=1;continue};
        let base:Baseline=serde_json::from_str(&raw)?;
        if base.kind!="file"||base.group_id<=0||base.remote_id<=0||base.parent_id<0||base.fver<=0
            ||base.remote_name.is_empty()||shield_blocks_recovery(&shield,&relative,&base)
            ||pending_upload_revision_for_target(&db,&relative,base.group_id,base.parent_id,&base.remote_name,base.remote_id)?.is_some(){
            report.retained+=1;continue
        }
        // Bounded explicit cleanup; do not automatically make another pass.
        if attempted>=1000{report.retained+=1;continue}attempted+=1;
        match session.relocate(&relative,&base,||client.observe_commit_metadata_exact(base.group_id,base.remote_id)){
            Ok(true)=>report.moved_to_recovery+=1,Ok(false)=>report.retained+=1,
            Err(_)=>{
                // A journal or same-handle publication failure may have
                // occurred after arm. Stop further relocation; retain all
                // remaining paths and ask for recovery readback, not replay.
                report.unknown+=1;report.retained+=paths.len();break
            }
        }
    }
    if let Ok((remaining,unknown))=local_census(&record.root,record.cloud){
        report.remaining_observed=Some(remaining.len());
        report.unknown_remaining_observed=Some(unknown);
    }
    Ok(report)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn exact_ordinary_recovery_moves_only_qualified_file_without_overwriting(){
        let t=tempfile::tempdir().unwrap();let outer=t.path().canonicalize().unwrap();
        let parent=outer.join("parent");fs::create_dir(&parent).unwrap();
        let root=parent.join("root");fs::create_dir(&root).unwrap();let recovery=parent.join("recovery");
        let payload=b"owned synthetic content";fs::write(root.join("known"),payload).unwrap();
        fs::write(root.join("unknown"),b"preserve me").unwrap();fs::write(root.join("changed"),b"changed").unwrap();
        let base=Baseline{upload_revision:None,kind:"file".into(),hash:model::digest(payload),size:payload.len() as u64,
            local_mtime:0,local_file_key:model::file_key(&root.join("known"),&fs::symlink_metadata(root.join("known")).unwrap()),group_id:3,remote_id:7,parent_id:4,remote_name:"known".into(),
            fver:2,remote_mtime:10,remote_size:payload.len() as u64,fsha:format!("{:x}",Sha1::digest(payload))};
        let observation=wps365_sdk::client::CommitMetadataObservation{file_id:7,version:2,group_id:3,parent_id:Some(4),
            name:Some("known".into()),size:Some(base.size),sha1:Some(base.fsha.clone()),mtime:Some(10),kind:Some("file".into()),deleted:Some(false)};
        let parent_key=model::file_key(&parent,&fs::symlink_metadata(&parent).unwrap());
        let mut session=RecoverySession::create(&root,&recovery,&parent_key,false).unwrap();
        let moved_parent=outer.join("renamed-parent");
        assert!(fs::rename(&parent,&moved_parent).is_err(),"held parent rename must be refused");
        assert!(fs::rename(&root,parent.join("renamed-root")).is_err(),"held root rename must be refused");
        assert!(fs::rename(&recovery,parent.join("renamed-recovery")).is_err(),"held recovery rename must be refused");
        assert_eq!(model::file_key(&parent,&fs::symlink_metadata(&parent).unwrap()),parent_key);
        assert!(!session.relocate("changed",&base,||panic!("changed local file must not read provider")).unwrap());
        let alias=Baseline{group_id:999,parent_id:888,remote_id:777,remote_name:"other".into(),..base.clone()};
        let mut shield=LocalRecycleShield::default();
        shield.local_keys.insert(base.local_file_key.clone());
        assert!(!shield.target("different",alias.group_id,alias.parent_id,&alias.remote_name,alias.remote_id));
        assert!(shield_blocks_recovery(&shield,"different",&alias));
        let missing_key=Baseline{local_file_key:String::new(),..base.clone()};
        assert!(!session.relocate("known",&missing_key,||panic!("missing key must not read provider")).unwrap());
        fs::write(root.join("same-bytes-other-id"),payload).unwrap();
        assert!(!session.relocate("same-bytes-other-id",&base,||panic!("different physical ID must not read provider")).unwrap());
        assert_eq!(fs::read(root.join("same-bytes-other-id")).unwrap(),payload);
        let mut missing_live=observation.clone();missing_live.deleted=None;
        assert!(!session.relocate("known",&base,||Ok(missing_live)).unwrap());
        assert_eq!(fs::read(root.join("known")).unwrap(),payload);
        assert!(session.relocate("known",&base,||Ok(observation)).unwrap());
        assert!(!root.join("known").exists());
        assert_eq!(fs::read(root.join("unknown")).unwrap(),b"preserve me");
        assert_eq!(fs::read(root.join("changed")).unwrap(),b"changed");
        drop(session);
        let files=fs::read_dir(&recovery).unwrap().map(|r|r.unwrap().path()).filter(|p|p.file_name().unwrap()!="recovery.jsonl").collect::<Vec<_>>();
        assert_eq!(files.len(),1);assert_eq!(fs::read(&files[0]).unwrap(),payload);
        let journal=fs::read_to_string(recovery.join("recovery.jsonl")).unwrap();
        assert_eq!(journal.lines().count(),2);
        fs::rename(&parent,&moved_parent).unwrap(); // own fixture after all leases released
        assert_eq!(fs::read(moved_parent.join("root").join("unknown")).unwrap(),b"preserve me");
    }
}
