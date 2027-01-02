//! Explicit stopped ordinary WPS replacement inspection. No provider, no
//! filesystem mutations, no writable SQLite open, no recovery replay.
//! A cold database with WAL/SHM/journal absent is required; never inspect an
//! incomplete live database through immutable mode and accidentally hide WAL.
use super::*;
use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_READ_ATTRIBUTES,READ_CONTROL};

const MAX_READ:u64=1u64<<40;
const NONRESIDENT:u32=0x400|0x1000|0x40000|0x400000;
pub(super) fn resident_attrs(attrs:u32)->bool{attrs&(NONRESIDENT|0x40)==0}
fn resident_ancestors(path:&Path)->Result<()>{
    for p in path.ancestors().filter(|p|p.is_absolute()){
        let m=fs::symlink_metadata(p)?;
        ensure!(m.is_dir()&&resident_attrs(m.file_attributes()),"WPS replacement ancestor is not ordinary resident");
    }
    Ok(())
}
fn read_only(path:&Path)->Result<ExclusiveStage>{
    let named=security::ordinary(path,false)?;
    ensure!(resident_attrs(named.file_attributes()),"WPS replacement leaf is not ordinary resident");
    let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL|
            windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OVERLAPPED).open(path)?;
    let held=f.metadata()?;
    ensure!(held.is_file()&&resident_attrs(held.file_attributes()),"WPS replacement held leaf is not ordinary resident");
    seed_only_source_identity(&f)?;
    seed_only_held_path_matches(&f,path)?;
    let named=security::ordinary(path,false)?;
    ensure!(resident_attrs(named.file_attributes()),"WPS replacement named leaf changed residency");
    // SAFETY: never reopen this no-recall handle for the content check.
    Ok(unsafe{ExclusiveStage::from_overlapped(f)}?)
}
struct StoppedLocks(Vec<(PathBuf,fs::File,(String,String))>);
impl StoppedLocks{
    fn open(work:&Path,state:&Path)->Result<Self>{
        let mut held=Vec::new();
        for path in [work.join("instance.lock"),state.join("instance.lock")]{
            let m=security::ordinary(&path,false)?;
            ensure!(m.len()==0&&resident_attrs(m.file_attributes()),"WPS replacement instance lock not ordinary resident");
            let file=fs::OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(&path)?;
            let id=seed_only_source_identity(&file)?;
            fs2::FileExt::try_lock_exclusive(&file).context("WPS workspace or index active")?;
            held.push((path,file,id));
        }
        let this=Self(held);this.verify()?;Ok(this)
    }
    fn verify(&self)->Result<()>{
        for (path,file,id) in &self.0{
            let held=file.metadata()?;let named=security::ordinary(path,false)?;
            ensure!(held.is_file()&&held.len()==0&&named.len()==0&&resident_attrs(held.file_attributes())
                &&resident_attrs(named.file_attributes())&&seed_only_source_identity(file)?==*id,
                "WPS replacement instance lock changed");
            seed_only_held_path_matches(file,path)?;
        }
        Ok(())
    }
}
fn identify_only(path:&Path)->Result<(String,String)>{
    let named=security::ordinary(path,false)?;
    ensure!(resident_attrs(named.file_attributes()),"WPS replacement leaf is not ordinary resident");
    let f=fs::OpenOptions::new().access_mode(FILE_READ_ATTRIBUTES|READ_CONTROL).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
    let m=f.metadata()?;
    ensure!(m.is_file()&&resident_attrs(m.file_attributes()),"WPS replacement held metadata is not ordinary resident");
    let id=seed_only_source_identity(&f)?;
    seed_only_held_path_matches(&f,path)?;Ok(id)
}
fn cold(state:&Path)->Result<()>{
    for leaf in ["wps-sync.db-wal","wps-sync.db-shm","wps-sync.db-journal"]{
        ensure!(absent(&state.join(leaf)),"WPS replacement inspection requires a stopped cold index; WAL/journal retained");
    }
    Ok(())
}
fn exact_row(db:&Connection)->Result<Option<Record>>{
    if !super::super::super::local_replace_guard::qualified_schema(db)?{return Ok(None)}
    ensure!(db.query_row("SELECT count(*) FROM main.wps_local_replace_receipt_v1",[],|r|r.get::<_,u64>(0))?==0,
        "WPS replacement receipt requires separate review");
    let count=db.query_row("SELECT count(*) FROM main.wps_local_replace_pending_v1",[],|r|r.get::<_,u64>(0))?;
    if count==0{return Ok(None)}
    ensure!(count==1,"WPS replacement inspection requires exactly one pending record");
    let (op,path,epoch,raw):(String,String,u64,Vec<u8>)=db.query_row(
        "SELECT op,path,epoch,record FROM main.wps_local_replace_pending_v1
         WHERE length(CAST(op AS BLOB))=64 AND length(CAST(path AS BLOB)) BETWEEN 1 AND 32768
           AND length(record) BETWEEN 1 AND 65536",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    let r:Record=serde_json::from_slice(&raw)?;
    let phase=match r.phase.as_str(){"planned"=>1,"directory"=>2,"prepared"=>3,
        "quarantine_armed"=>4,"publish_armed"=>5,"published"=>6,_=>0};
    ensure!(r.schema==1&&r.op==op&&r.path==path&&r.epoch==epoch&&epoch==phase&&phase!=0
        &&r.op.len()==64&&r.op.bytes().all(|b|b.is_ascii_hexdigit())
        &&model::valid_path(&r.path)&&!r.path.contains('\\')
        &&r.quarantine_directory.is_some()==(phase>=2)&&r.stage.is_some()==(phase>=3)
        &&r.quarantine_old_acl.as_ref().is_none_or(|a|phase>=5&&!a.is_empty()&&a!=&r.old.acl)
        &&r.parent_chain.len()<=192&&!r.parent_chain.is_empty()
        &&cloudsync_base::ordinary_file::valid_digest(&r.old.hash)&&cloudsync_base::ordinary_file::valid_digest(&r.new_hash)
        &&r.stage.as_ref().is_none_or(|s|s.hash==r.new_hash&&s.size==r.new_size&&s.physical!=r.old.physical&&s.acl==r.old.acl)
        &&record_bytes(&r)?==raw,"WPS replacement pending record is not exact");
    Ok(Some(r))
}
fn uri(path:&Path)->Result<reqwest::Url>{
    // The ordinary NTFS canonical path may use the Win32 verbatim prefix.
    // Convert only the verified local drive spelling to a file URI.
    let path_text=path.to_str().context("WPS index path cannot be represented")?;
    let drive=path_text.strip_prefix(r"\\?\").unwrap_or(path_text);
    ensure!(drive.as_bytes().get(1)==Some(&b':')&&Path::new(drive).canonicalize()?==path,
        "WPS index URI mapping changed");
    let mut url=reqwest::Url::from_file_path(Path::new(drive)).map_err(|_|anyhow!("WPS index URI unavailable"))?;
    url.set_query(Some("mode=ro&immutable=1"));Ok(url)
}
struct Observed{status:&'static str,held:Option<(ExclusiveStage,Fact)>}
fn observe(path:&Path,known:&[(&Fact,&'static str)],remaining:&mut u64)->Result<Observed>{
    if absent(path){return Ok(Observed{status:"absent",held:None})}
    // Unknown names and substituted identities may be legitimate user data.
    // Never read their content; never grant a recovery action by name/hash alone.
    // Inspect metadata only first; a metadata-only handle is not a durable
    // writer/deleter fence. Reopen actual matched file no-recall and rebind
    // its complete held identity before reading any content.
    let identity=match identify_only(path){Ok(id)=>id,Err(_)=>return Ok(Observed{status:"unavailable_or_nonordinary",held:None})};
    let Some((want,label))=known.iter().find(|(q,_)|q.physical==identity.1&&q.legacy==identity.0) else{
        return Ok(Observed{status:"unknown_identity_retained",held:None})
    };
    let mut f=match read_only(path){Ok(f)=>f,Err(_)=>return Ok(Observed{status:"unavailable_or_nonordinary",held:None})};
    if seed_only_source_identity(&f)?!=identity{return Ok(Observed{status:"unknown_identity_retained",held:None})}
    if f.metadata()?.len()!=want.size||security::acl_fingerprint_handle(&f).ok().as_deref()!=Some(want.acl.as_str()){
        return Ok(Observed{status:"recorded_identity_metadata_changed",held:None})
    }
    if want.size>*remaining{return Ok(Observed{status:"read_budget_exceeded",held:None})}
    *remaining-=want.size;
    let got=fact(&mut f,want.size)?;
    if &got!=*want{return Ok(Observed{status:"recorded_identity_bytes_or_stamp_changed",held:None})}
    Ok(Observed{status:*label,held:Some((f,got))})
}
impl Observed{
    fn verify(&mut self,path:&Path)->Result<()>{
        if let Some((f,want))=&mut self.held{ensure!(resident_attrs(f.metadata()?.file_attributes()),"WPS replacement held residency changed");check_fact(f,path,want)?}
        else if self.status=="absent"{ensure!(absent(path),"WPS replacement observation changed")}
        Ok(())
    }
}
pub(super) const UPLOAD_DDL:&str="CREATE TABLE wps_upload_revision(id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,hash TEXT NOT NULL,size INTEGER NOT NULL CHECK(size>=0),confirmed_id INTEGER,confirmed_ver INTEGER)";
struct Proposed{
    value:Baseline,source:&'static str,
    archive:Option<(PathBuf,HeldDirs,ExclusiveStage,Fact)>,
}
impl Proposed{
    fn verify(&mut self)->Result<()>{
        if let Some((path,dirs,f,want))=&mut self.archive{
            dirs.verify()?;security::private_file_locked(f)?;
            ensure!(resident_attrs(f.metadata()?.file_attributes()),"WPS upload archive residency changed");
            check_fact(f,path,want)?;dirs.verify()?;
        }
        Ok(())
    }
}
fn selected_revision(db:&Connection,r:&Record)->Result<(Option<UploadRevision>,&'static str)>{
    ensure!(r.phase=="published"&&r.remote.group>0&&r.remote.file>0&&r.remote.parent>=0&&r.remote.version>0
        &&r.remote.stored_size<=i64::MAX as u64,"WPS replacement proposed baseline scope invalid");
    let sql:String=db.query_row("SELECT sql FROM main.sqlite_master WHERE name='wps_upload_revision' AND type='table' AND tbl_name=name",
        [],|row|row.get(0))?;
    ensure!(sql==UPLOAD_DDL&&!db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_temp_master WHERE lower(name)='wps_upload_revision' OR lower(tbl_name)='wps_upload_revision')",
        [],|row|row.get::<_,bool>(0))?,"WPS upload history schema not qualified");
    let f=r.stage.as_ref().context("WPS replacement stage missing")?;
    let old=r.prior.as_ref().map(|raw|serde_json::from_str::<Baseline>(raw)).transpose()?;
    let prior_revision=old.as_ref().filter(|old|old.remote_id==r.remote.file&&old.group_id==r.remote.group)
        .and_then(|old|old.upload_revision.as_ref()).filter(|u|u.hash==f.hash&&u.size==f.size).cloned();
    // Use the existing normal synchronization selection rule. In addition,
    // refuse unresolved matching history even when a prior revision could
    // otherwise be copied. Never choose None merely because archive open failed.
    let matched=confirmed_upload_history_id(db,&r.path,r.remote.group,r.remote.parent,&r.remote.name,
        &f.hash,f.size,r.remote.file,r.remote.version)?;
    let (revision,source)=if let Some(prior)=prior_revision{
        (Some(prior),"prior_confirmed_archive")
    }else if let Some(id)=matched{
        (Some(UploadRevision{id,hash:f.hash.clone(),size:f.size}),"confirmed_archive")
    }else{(None,"exact_no_matching_revision")};
    if let Some(u)=&revision{
        ensure!(!metadata_only_upload_revision(db,&u.id)?,"metadata-only upload has no physical archive; replacement recovery requires explicit reconciliation");
        ensure!(u.id.len()==32&&u.id.bytes().all(|b|b.is_ascii_hexdigit())&&u.hash==f.hash&&u.size==f.size,
            "WPS upload history identity invalid");
        let exact:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_upload_revision
            WHERE id=?1 COLLATE BINARY AND path=?2 COLLATE BINARY AND group_id=?3 AND parent_id=?4
              AND remote_name=?5 COLLATE BINARY AND hash=?6 COLLATE BINARY AND size=?7
              AND confirmed_id=?8 AND confirmed_ver>0 AND confirmed_ver<=?9)",
            params![u.id,r.path,r.remote.group,r.remote.parent,r.remote.name,u.hash,u.size,r.remote.file,r.remote.version],|row|row.get(0))?;
        ensure!(exact,"WPS upload archive lacks exact current recorded provenance");
    }
    Ok((revision,source))
}
fn proposed_baseline(db:&Connection,state:&Path,r:&Record,remaining:&mut u64)->Result<Proposed>{
    let (revision,source)=selected_revision(db,r)?;
    let f=r.stage.as_ref().context("WPS replacement stage missing")?;
    let archive=if let Some(u)=&revision{
        let dir=state.join("wps-upload-history-v1");
        resident_ancestors(&dir)?;security::private_dir(&dir)?;
        let parents=HeldDirs::open(&[&dir])?;
        let path=dir.join(format!("{}.revision",u.id));
        let mut archive=read_only(&path)?;
        security::private_file_locked(&archive)?;
        ensure!(u.size<=*remaining,"WPS upload history read budget exceeded");*remaining-=u.size;
        let got=fact(&mut archive,u.size)?;
        ensure!(got.hash==u.hash&&got.size==u.size,"WPS upload archive bytes changed");
        parents.verify()?;
        Some((path,parents,archive,got))
    }else{None};
    // The v1 replacement journal does not persist a codec witness. Match
    // Baseline::from_parts: None means unknown/legacy, not known plaintext.
    let value=Baseline{upload_revision:revision,stored_codec:None,kind:"file".into(),hash:f.hash.clone(),size:f.size,
        local_mtime:f.modified,local_file_key:f.legacy.clone(),group_id:r.remote.group,remote_id:r.remote.file,
        parent_id:r.remote.parent,remote_name:r.remote.name.clone(),fver:r.remote.version,
        remote_mtime:r.remote.mtime,remote_size:r.remote.stored_size,fsha:r.remote.stored_sha1.clone()};
    Ok(Proposed{value,source,archive})
}
fn owner_identity(owners:&HeldDirs,path:&Path)->Result<String>{
    let (_,file,id,_)=owners.0.iter().find(|(p,_,_,_)|p==path).context("WPS replacement owner identity missing")?;
    ensure!(directory_full_id(file)?==*id,"WPS replacement owner identity changed");Ok(id.clone())
}
pub(in super::super) fn inspect_pending(root:&Path,state:&Path,inspect:bool,max_bytes:u64)->Result<serde_json::Value>{
    ensure!(inspect&&max_bytes>0&&max_bytes<=MAX_READ,"explicit WPS replacement inspection byte budget required");
    ensure!(root.is_absolute()&&state.is_absolute(),"explicit existing WPS root and index required");
    verify_history_local_path(root,false)?;verify_history_local_path(state,false)?;
    let root=security::existing_dir(root)?;let state=security::existing_dir(state)?;
    resident_ancestors(&root)?;resident_ancestors(&state)?;
    let work=root.join(model::WORK);resident_ancestors(&work)?;
    ensure!(root!=state&&work!=state,"WPS replacement index scope invalid");
    let owners=HeldDirs::open(&[&root,&state,&work])?;
    let locks=StoppedLocks::open(&work,&state)?;
    owners.verify()?;locks.verify()?;
    cold(&state)?;
    let db_path=state.join("wps-sync.db");
    let held_db=read_only(&db_path)?;
    seed_only_held_path_matches(&held_db,&db_path)?;
    let db=Connection::open_with_flags(uri(&db_path)?.as_str(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_URI)?;
    let Some(r)=exact_row(&db)? else{
        owners.verify()?;locks.verify()?;resident_ancestors(&root)?;resident_ancestors(&state)?;resident_ancestors(&work)?;cold(&state)?;seed_only_held_path_matches(&held_db,&db_path)?;
        return Ok(serde_json::json!({"status":"no_pending_replacement","inspection_only":true,
            "index_mutated":false,"files_mutated":false,"automatic_recovery":false}))
    };
    let active=root.join(&r.path);
    let parent=active.parent().context("WPS replacement parent missing")?;
    let names=Names{active:active.clone(),stage:parent.join(format!(".cloudsync-localapply-stage-{}.tmp",r.op)),
        dir:work.join(format!("wps-replace-{}",r.op)),old:work.join(format!("wps-replace-{}/original",r.op))};
    resident_ancestors(parent)?;
    let parents=HeldDirs::open(&[parent,&work,&root,&state])?;
    ensure!(parents.identities()==r.parent_chain,"WPS replacement recorded parent owner changed");
    let baseline_current=prior(&db,&r.path)?==r.prior&&meta(&db,"binding")?==r.scope
        &&meta(&db,"transform_fingerprint")?==r.transform;
    let quarantine=if let Some(expected)=&r.quarantine_directory{
        if absent(&names.dir){None}else{
            resident_ancestors(&names.dir)?;security::private_dir(&names.dir)?;
            let dir=HeldDirs::open(&[&names.dir])?;
            let f=security::wps_replace_directory_lease(&names.dir)?;
            ensure!(directory_full_id(&f)?==*expected,"WPS replacement quarantine owner changed");Some(dir)
        }
    }else{None};
    let mut known=vec![(&r.old,"recorded_original")];
    if let Some(stage)=&r.stage{known.push((stage,"recorded_download"))}
    let quarantined_old=r.quarantined_old();
    let mut quarantine_known=vec![(&quarantined_old,"recorded_original")];
    if let Some(stage)=&r.stage{quarantine_known.push((stage,"recorded_download"))}
    let mut remaining=max_bytes;
    let mut current=observe(&names.active,&known,&mut remaining)?;
    let mut staged=observe(&names.stage,&known,&mut remaining)?;
    let mut original=if quarantine.is_some(){observe(&names.old,&quarantine_known,&mut remaining)?}
        else{Observed{status:if absent(&names.dir){"absent"}else{"unqualified_quarantine_retained"},held:None}};
    current.verify(&names.active)?;staged.verify(&names.stage)?;
    if let Some(dir)=&quarantine{resident_ancestors(&names.dir)?;original.verify(&names.old)?;dir.verify()?}
    parents.verify()?;owners.verify()?;locks.verify()?;resident_ancestors(parent)?;resident_ancestors(&root)?;resident_ancestors(&state)?;resident_ancestors(&work)?;cold(&state)?;
    seed_only_held_path_matches(&held_db,&db_path)?;
    ensure!(exact_row(&db)?.as_ref()==Some(&r)&&baseline_current==(prior(&db,&r.path)?==r.prior
        &&meta(&db,"binding")?==r.scope&&meta(&db,"transform_fingerprint")?==r.transform),"WPS replacement pending observation changed");
    let published_candidate=r.phase=="published"&&baseline_current&&current.status=="recorded_download"
        &&staged.status=="absent"&&original.status=="recorded_original";
    let mut proof=if published_candidate{proposed_baseline(&db,&state,&r,&mut remaining).ok()}else{None};
    let (provenance,proposed_digest)=if let Some(p)=proof.as_mut(){
        p.verify()?;let raw=serde_json::to_vec(&p.value)?;
        (p.source,Some(model::digest(&raw)))
    }else{(if published_candidate{"upload_history_unqualified_retained"}else{"not_published_candidate"},None)};
    // Current owner and exact observation digest for a later explicit review,
    // not a settlement receipt, authorization, or durable CAS token.
    let root_id=owner_identity(&owners,&root)?;let state_id=owner_identity(&owners,&state)?;
    let pending_digest=model::digest(&record_bytes(&r)?);
    let observation_digest=model::digest(&serde_json::to_vec(&(
        &root_id,&state_id,&pending_digest,current.status,staged.status,original.status,
        baseline_current,provenance,&proposed_digest))?);
    parents.verify()?;owners.verify()?;locks.verify()?;resident_ancestors(parent)?;resident_ancestors(&root)?;resident_ancestors(&state)?;resident_ancestors(&work)?;cold(&state)?;
    current.verify(&names.active)?;staged.verify(&names.stage)?;
    if let Some(dir)=&quarantine{resident_ancestors(&names.dir)?;original.verify(&names.old)?;dir.verify()?}
    if let Some(p)=proof.as_mut(){p.verify()?}
    seed_only_held_path_matches(&held_db,&db_path)?;
    ensure!(exact_row(&db)?.as_ref()==Some(&r),"WPS replacement pending observation changed");
    Ok(serde_json::json!({"status":"pending_replacement_retained","phase":r.phase,"path":r.path,
        "operation":r.op,"epoch":r.epoch,"root_identity":root_id,"state_identity":state_id,
        "pending_digest":pending_digest,"observation_digest":observation_digest,
        "proposed_baseline_digest":proposed_digest,"upload_history_provenance":provenance,
        "active":{"path":names.active,"status":current.status},"download_stage":{"path":names.stage,"status":staged.status},
        "original_quarantine":{"path":names.old,"status":original.status},"baseline_current":baseline_current,
        "already_published_candidate":published_candidate,"read_budget_used_bytes":max_bytes-remaining,
        "inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false,
        "settlement_enabled":false,"action":"keep_workspace_stopped_preserve_all_paths_and_index"}))
}
#[path="local_replace_settlement.rs"]
mod settlement;
pub(in super::super) use settlement::settle_published;
#[cfg(test)]
pub(super) use settlement::{settle_with_hooks,Review};
