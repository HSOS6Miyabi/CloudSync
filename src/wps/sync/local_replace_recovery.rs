//! Explicit stopped ordinary WPS replacement inspection. No provider, no
//! filesystem mutations, no writable SQLite open, no recovery replay.
//! A cold database with WAL/SHM/journal absent is required; never inspect an
//! incomplete live database through immutable mode and accidentally hide WAL.
use super::*;
use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ};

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
fn read_only(path:&Path)->Result<fs::File>{
    let named=security::ordinary(path,false)?;
    ensure!(resident_attrs(named.file_attributes()),"WPS replacement leaf is not ordinary resident");
    let f=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
    let held=f.metadata()?;
    ensure!(held.is_file()&&resident_attrs(held.file_attributes()),"WPS replacement held leaf is not ordinary resident");
    seed_only_source_identity(&f)?;
    seed_only_held_path_matches(&f,path)?;
    let named=security::ordinary(path,false)?;
    ensure!(resident_attrs(named.file_attributes()),"WPS replacement named leaf changed residency");
    Ok(f)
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
        &&r.parent_chain.len()<=192&&!r.parent_chain.is_empty()
        &&crate::ordinary_file::valid_digest(&r.old.hash)&&crate::ordinary_file::valid_digest(&r.new_hash)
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
struct Observed{status:&'static str,held:Option<(fs::File,Fact)>}
fn observe(path:&Path,known:&[(&Fact,&'static str)],remaining:&mut u64)->Result<Observed>{
    if absent(path){return Ok(Observed{status:"absent",held:None})}
    // Unknown names and substituted identities may be legitimate user data.
    // Never read their content; never grant a recovery action by name/hash alone.
    let f=match read_only(path){Ok(f)=>f,Err(_)=>return Ok(Observed{status:"unavailable_or_nonordinary",held:None})};
    let identity=seed_only_source_identity(&f)?;
    let Some((want,label))=known.iter().find(|(q,_)|q.physical==identity.1&&q.legacy==identity.0) else{
        return Ok(Observed{status:"unknown_identity_retained",held:None})
    };
    let mut f=f;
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
pub(in super::super) fn inspect_pending(root:&Path,state:&Path,inspect:bool,max_bytes:u64)->Result<serde_json::Value>{
    ensure!(inspect&&max_bytes>0&&max_bytes<=MAX_READ,"explicit WPS replacement inspection byte budget required");
    ensure!(root.is_absolute()&&state.is_absolute(),"explicit existing WPS root and index required");
    verify_history_local_path(root,false)?;verify_history_local_path(state,false)?;
    let root=security::existing_dir(root)?;let state=security::existing_dir(state)?;
    resident_ancestors(&root)?;resident_ancestors(&state)?;
    let work=root.join(model::WORK);resident_ancestors(&work)?;
    ensure!(root!=state&&work!=state,"WPS replacement index scope invalid");
    for lock in [work.join("instance.lock"),state.join("instance.lock")]{security::ordinary(&lock,false)?;}
    let locks=crate::workspaces::Registry::lock_detach_pair(&root,&state)?;
    ensure!(!locks.unstarted,"WPS replacement inspection requires existing stopped workspace");
    let owners=HeldDirs::open(&[&root,&state,&work])?;
    cold(&state)?;
    let db_path=state.join("wps-sync.db");
    let held_db=read_only(&db_path)?;
    seed_only_held_path_matches(&held_db,&db_path)?;
    let db=Connection::open_with_flags(uri(&db_path)?.as_str(),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY|rusqlite::OpenFlags::SQLITE_OPEN_URI)?;
    let Some(r)=exact_row(&db)? else{
        owners.verify()?;cold(&state)?;seed_only_held_path_matches(&held_db,&db_path)?;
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
    let mut remaining=max_bytes;
    let mut current=observe(&names.active,&known,&mut remaining)?;
    let mut staged=observe(&names.stage,&known,&mut remaining)?;
    let mut original=if quarantine.is_some(){observe(&names.old,&known,&mut remaining)?}
        else{Observed{status:if absent(&names.dir){"absent"}else{"unqualified_quarantine_retained"},held:None}};
    current.verify(&names.active)?;staged.verify(&names.stage)?;
    if let Some(dir)=&quarantine{original.verify(&names.old)?;dir.verify()?}
    parents.verify()?;owners.verify()?;cold(&state)?;
    seed_only_held_path_matches(&held_db,&db_path)?;
    ensure!(exact_row(&db)?.as_ref()==Some(&r)&&baseline_current==(prior(&db,&r.path)?==r.prior
        &&meta(&db,"binding")?==r.scope&&meta(&db,"transform_fingerprint")?==r.transform),"WPS replacement pending observation changed");
    let published_candidate=r.phase=="published"&&baseline_current&&current.status=="recorded_download"
        &&staged.status=="absent"&&original.status=="recorded_original";
    // Even the exact already-published case is not an authorization to clear.
    // Reconstruct upload-history provenance and explicit settlement separately.
    Ok(serde_json::json!({"status":"pending_replacement_retained","phase":r.phase,"path":r.path,
        "active":{"path":names.active,"status":current.status},"download_stage":{"path":names.stage,"status":staged.status},
        "original_quarantine":{"path":names.old,"status":original.status},"baseline_current":baseline_current,
        "already_published_candidate":published_candidate,"verified_read_bytes":max_bytes-remaining,
        "inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false,
        "settlement_enabled":false,"action":"keep_workspace_stopped_preserve_all_paths_and_index"}))
}