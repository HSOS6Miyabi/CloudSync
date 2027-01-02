//! Internal processor policy snapshots share the durable workspace state DB.
//! The old JSON files are migration inputs only, never an active fallback.
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
use serde::{Serialize,Deserialize};
use std::{fs,io::{Read,Seek,SeekFrom},path::{Path,PathBuf}};
use cloudsync_base::allow_roots::Binding;
use crate::direct_s3_route_config::DirectS3RouteConfig;
use cloudsync_base::processor_policy::{Policy,ManagedWriteRecipe};
use cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2;
const MODULE:&str="processor_policy";
const OLD_POLICY:&str="explorer-processor-policy.json";
const OLD_SPLIT:&str="explorer-split-policy-v2.json";
const MAX_BYTES:u64=1024*1024;
#[derive(Clone,Debug,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplorerProcessorPolicyConfig{pub policy:Policy,pub policy_digest:String,pub control_generation:u64,pub key_ready:bool}
fn validate(cfg:&ExplorerProcessorPolicyConfig)->Result<()> {
    ensure!(cfg.policy.revision()>0&&cfg.control_generation>0,"invalid processor generation");
    let actual=ManagedWriteRecipe::policy_digest(&cfg.policy).map_err(|e|anyhow::anyhow!("compute processor digest: {e}"))?;
    ensure!(cfg.policy_digest==actual,"processor policy digest mismatch");Ok(())
}
pub use cloudsync_base::owned_workspace_state::{StateProof,owned_state_scope_supplier,with_owned_state_scope,with_observed_state_scope,open_owned_workspace_state};
use cloudsync_base::owned_workspace_state::scope;
fn present(path:&Path)->Result<bool>{match fs::symlink_metadata(path){
    Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}}
/// Existing complete bundle observation for same-state policy switch CAS;
/// actual external config/owner seal is independently re-observed by owner.
pub(crate) fn require_recycle_switch_policy_stamp(conn:&Connection,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp)->Result<ExplorerProcessorPolicyConfig>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
 ensure!(version==Some(2),"existing recycle policy authority absent");
 let(p,split)=read_bundle(conn)?;let p=p.context("existing recycle policy absent")?;
 ensure!(p.control_generation==stamp.control_generation&&p.policy.revision()==stamp.policy_revision&&p.policy_digest==stamp.policy_digest
  &&split.as_ref().map_or(0,|s|s.revision())==stamp.split_revision,"exact recycle switch current policy stamp differs");
 Ok(p)
}
fn parse_policy(raw:&[u8])->Result<ExplorerProcessorPolicyConfig>{
    ensure!(raw.len() as u64<=MAX_BYTES,"policy row exceeds bound");
    let cfg=serde_json::from_slice(raw).context("parse internal processor policy")?;validate(&cfg)?;Ok(cfg)
}
fn parse_split(raw:&[u8])->Result<LargeFileSplitPolicyV2>{
    ensure!(raw.len() as u64<=MAX_BYTES,"split row exceeds bound");
    Ok(serde_json::from_slice(raw).context("parse internal split policy")?)
}
fn check_pair(p:Option<&ExplorerProcessorPolicyConfig>,s:Option<&LargeFileSplitPolicyV2>)->Result<()>{
    if let (Some(p),Some(s))=(p,s){ensure!(p.policy.binding()==s.binding(),"processor/split binding mismatch");}Ok(())
}
fn verify_binding(p:Option<&ExplorerProcessorPolicyConfig>,s:Option<&LargeFileSplitPolicyV2>,owner:Option<&Binding>)->Result<()>{
    if let Some(owner)=owner{
        ensure!(p.is_none_or(|p|p.policy.binding()==owner)&&s.is_none_or(|s|s.binding()==owner),
            "processor policy belongs to another workspace");
    }Ok(())
}
fn read_bundle(conn:&Connection)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
    // Observe pending evidence and policy bytes in one actual SQLite snapshot,
    // whether this caller already owns a transaction or not.
    if conn.is_autocommit(){
        let tx=conn.unchecked_transaction()?;
        crate::external_config_edit::require_settled(&tx)?;
        let pair=read_bundle_raw(&tx)?;tx.commit()?;Ok(pair)
    }else{
        crate::external_config_edit::require_settled(conn)?;
        read_bundle_raw(conn)
    }
}
fn read_bundle_raw(conn:&Connection)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
    // One SQL snapshot: an oversized or racing BLOB never crosses the
    // SQLite/Rust allocation boundary, even between length and payload reads.
    let (n,m,p,s):(Option<i64>,Option<i64>,Option<Vec<u8>>,Option<Vec<u8>>)=conn.query_row(
        "SELECT length(policy),length(split),CASE WHEN length(policy)<=?1 THEN policy END,CASE WHEN length(split)<=?1 THEN split END FROM processor_policy_bundle WHERE id=1",
        [MAX_BYTES as i64],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    ensure!(n==p.as_ref().map(|v|v.len() as i64)&&m==s.as_ref().map(|v|v.len() as i64),
        "policy bundle row exceeds bound");
    let p=p.as_deref().map(parse_policy).transpose()?;let s=s.as_deref().map(parse_split).transpose()?;
    check_pair(p.as_ref(),s.as_ref())?;Ok((p,s))
}
/// A retained archive root is only usable when the current complete owner
/// policy is explicitly history OFF with the exact durable resulting stamp.
/// This is a noncreating read check, not permission to modify state.
pub(crate) fn require_retained_history_policy(conn:&Connection,stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp)->Result<()>{
 let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
 ensure!(version==Some(2),"retained history existing policy schema absent");
 let(p,split)=read_bundle(conn)?;let p=p.context("retained history current owner policy absent")?;
 ensure!(!p.policy.history_enabled()&&p.control_generation==stamp.control_generation&&p.policy.revision()==stamp.policy_revision
  &&split.as_ref().map_or(0,|s|s.revision())==stamp.split_revision&&p.policy_digest==stamp.policy_digest,"retained history current OFF policy stamp differs");
 Ok(())
}
#[derive(Debug,Clone)]
struct Legacy{ name:String,physical:String,digest:String,raw:Vec<u8> }
fn known_legacy_name(name:&str)->bool{matches!(name,OLD_POLICY|OLD_SPLIT)}
fn retired_name(name:&str,digest:&str)->String{format!("{name}.retired-{digest}")}
fn legacy_handle(path:&Path,proof:Option<&StateProof>,delete:bool)->Result<(fs::File,String)>{
    let m=fs::symlink_metadata(path)?;
    ensure!(m.is_file()&&!m.file_type().is_symlink()&&m.len()<=MAX_BYTES,"legacy state not ordinary/bounded");
    #[cfg(windows)]{
        use std::os::windows::fs::{OpenOptionsExt,MetadataExt};
        use windows_sys::Win32::Storage::FileSystem::{DELETE,FILE_READ_DATA,FILE_READ_ATTRIBUTES,
            FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_OPEN_NO_RECALL,FILE_SHARE_READ,FILE_SHARE_WRITE,FILE_SHARE_DELETE};
        let mut access=FILE_READ_DATA|FILE_READ_ATTRIBUTES;if delete{access|=DELETE}
        let f=fs::OpenOptions::new().access_mode(access).share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_OPEN_NO_RECALL).open(path)?;
        let attr=f.metadata()?.file_attributes();
        ensure!(attr&(0x40|0x1000|0x40000|0x400000)==0,"legacy state not resident");
        if attr&0x400!=0{
            proof.context("legacy policy reparse not owner-qualified")?(path,&f,false)?;
        }else{ensure!(attr&0x100000==0,"legacy state not ordinary");}
        let id=cloudsync_base::model::ordinary_handle_identity(&f,false)?;
        cloudsync_base::managed_local_security::locked_path_matches(&f,path)?;
        Ok((f,id))
    }
    #[cfg(unix)]{
        use std::os::unix::fs::{MetadataExt,OpenOptionsExt};
        let _=(proof,delete);let f=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(path)?;
        let m=f.metadata()?;ensure!(m.is_file()&&m.nlink()==1&&m.ino()!=0,"legacy physical identity unavailable");
        Ok((f,format!("{}:{}",m.dev(),m.ino())))
    }
    #[cfg(not(any(windows,unix)))]{let _=(proof,delete);anyhow::bail!("legacy physical identity unavailable")}
}
fn read_legacy_exact(file:&mut fs::File,path:&Path,physical:&str,proof:Option<&StateProof>)->Result<(Vec<u8>,String)>{
    let before=file.metadata()?;file.seek(SeekFrom::Start(0))?;
    let mut raw=Vec::new();(&mut *file).take(MAX_BYTES+1).read_to_end(&mut raw)?;
    let after=file.metadata()?;
    ensure!(raw.len() as u64==before.len()&&after.len()==before.len()&&before.modified()?==after.modified()?
        &&raw.len() as u64<=MAX_BYTES,"legacy policy changed during import");
    ensure!(legacy_handle(path,proof,false)?.1==physical,"legacy policy name identity changed");
    let digest=blake3::hash(&raw).to_hex().to_string();Ok((raw,digest))
}
fn old_bytes(dir:&Path,name:&str,proof:Option<&StateProof>)->Result<Option<Legacy>>{
    ensure!(known_legacy_name(name),"unknown legacy input");
    let path=dir.join(name);if !present(&path)?{return Ok(None)}
    let (mut f,physical)=legacy_handle(&path,proof,false)?;
    let (raw,digest)=read_legacy_exact(&mut f,&path,&physical,proof)?;
    Ok(Some(Legacy{name:name.to_owned(),physical,digest,raw}))
}
fn verify_imported_bytes(conn:&Connection,name:&str,digest:&str)->Result<()>{
    let q=match name{
        OLD_POLICY=>"SELECT CASE WHEN length(policy)<=?1 THEN policy END FROM processor_policy_bundle WHERE id=1",
        OLD_SPLIT=>"SELECT CASE WHEN length(split)<=?1 THEN split END FROM processor_policy_bundle WHERE id=1",
        _=>anyhow::bail!("unknown legacy receipt"),
    };
    let raw:Option<Vec<u8>>=conn.query_row(q,[MAX_BYTES as i64],|r|r.get(0))?;
    ensure!(raw.as_ref().is_some_and(|v|blake3::hash(v).to_hex().as_str()==digest),
        "committed legacy policy readback differs; retain original");
    Ok(())
}
/// Move and delete exactly the file behind the verified handle.
#[cfg(windows)]
fn retire_legacy(file:&fs::File,old:&Path,retired:&Path,physical:&str)->Result<()>{
    cloudsync_base::managed_local_security::locked_path_matches(file,old)?;
    cloudsync_base::managed_local_security::rename_locked(file,retired)?;
    ensure!(cloudsync_base::model::ordinary_handle_identity(file,false)?==physical,"retired physical identity changed");Ok(())
}
#[cfg(windows)]
fn delete_legacy(file:&fs::File,retired:&Path,_physical:&str,_digest:&str)->Result<()>{
    cloudsync_base::managed_local_security::locked_path_matches(file,retired)?;
    cloudsync_base::managed_local_security::delete_locked(file)
}
/// POSIX renames by name. The name must still be the verified file, and a
/// rename never replaces one; another file moved by mistake goes back.
#[cfg(not(windows))]
fn retire_legacy(_file:&fs::File,old:&Path,retired:&Path,physical:&str)->Result<()>{
    ensure!(legacy_handle(old,None,false)?.1==physical,"legacy policy name identity changed");
    crate::moves::rename_no_replace(old,retired)?;
    if !legacy_handle(retired,None,false).is_ok_and(|(_,id)|id==physical){
        crate::moves::rename_no_replace(retired,old).context("another file replaced the legacy policy; both retained")?;
        anyhow::bail!("another file replaced the legacy policy; retained");
    }
    Ok(())
}
#[cfg(unix)]
fn delete_legacy(_file:&fs::File,retired:&Path,physical:&str,digest:&str)->Result<()>{remove_retired(retired,physical,digest)}
#[cfg(unix)]
fn remove_retired(retired:&Path,physical:&str,digest:&str)->Result<()>{
    use std::os::unix::fs::MetadataExt;
    crate::owned_removal::remove_verified(retired,|file|{
        let m=file.metadata()?;ensure!(format!("{}:{}",m.dev(),m.ino())==physical,"retired physical identity changed");
        let mut raw=Vec::new();file.take(MAX_BYTES+1).read_to_end(&mut raw)?;
        ensure!(blake3::hash(&raw).to_hex().as_str()==digest,"retired receipt differs");Ok(())
    })
}
fn settle_legacy(conn:&mut Connection,dir:&Path,proof:Option<&StateProof>)->Result<()>{
    // Never read old files repeatedly. The finite migration receipt tracks
    // the exact captured identity/B3 until safe cleanup; normal reads stat
    // only the previously active names and refuse unsupported reappearance.
    let rows:Vec<(String,String,String,i64)>={
        let mut q=conn.prepare("SELECT name,digest,physical_id,phase FROM processor_legacy_import ORDER BY name")?;
        let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    for name in [OLD_POLICY,OLD_SPLIT]{
        if present(&dir.join(name))?{ensure!(rows.iter().any(|r|r.0==name&&r.3<2),"unsupported legacy policy writer");}
    }
    for (name,digest,physical,mut phase) in rows{
        ensure!(known_legacy_name(&name)&&cloudsync_base::model::valid_hash(&digest)&&!physical.is_empty()&&(0..=2).contains(&phase),
            "legacy retirement receipt lacks identity");
        let old=dir.join(&name);let retired=dir.join(retired_name(&name,&digest));
        if phase==2{ensure!(!present(&old)?&&!present(&retired)?,"legacy name reappeared after cleanup");continue}
        verify_imported_bytes(conn,&name,&digest)?;
        if phase==0 {
            match (present(&old)?,present(&retired)?){
                (true,false)=>{
                    let (mut file,id)=legacy_handle(&old,proof,true)?;
                    let (_,actual)=read_legacy_exact(&mut file,&old,&id,proof)?;
                    ensure!(id==physical&&actual==digest,"legacy input changed after import");
                    retire_legacy(&file,&old,&retired,&physical)?;
                    drop(file);cloudsync_base::model::sync_dir(dir)?;
                }
                (false,true)=>{
                    let (mut file,id)=legacy_handle(&retired,proof,false)?;
                    let (_,actual)=read_legacy_exact(&mut file,&retired,&id,proof)?;
                    ensure!(id==physical&&actual==digest,"retired provenance unknown");
                }
                _=>anyhow::bail!("legacy source/archive ambiguous; HOLD"),
            }
            ensure!(conn.execute("UPDATE processor_legacy_import SET phase=1 WHERE name=?1 AND phase=0",[&name])?==1,"legacy receipt changed");
            phase=1;
        }
        ensure!(phase==1&&!present(&old)?,"legacy active name reappeared");
        #[cfg(unix)] if crate::owned_removal::interrupted(&retired){remove_retired(&retired,&physical,&digest)?;}
        if present(&retired)?{
            let (mut file,id)=legacy_handle(&retired,proof,true)?;
            let (_,actual)=read_legacy_exact(&mut file,&retired,&id,proof)?;
            ensure!(id==physical&&actual==digest&&!present(&old)?,"retired receipt differs");
            delete_legacy(&file,&retired,&physical,&digest)?;drop(file);
            ensure!(!present(&retired)?,"legacy exact cleanup unconfirmed");
            cloudsync_base::model::sync_dir(dir)?;
        }
        ensure!(!present(&old)?&&!present(&retired)?,"legacy cleanup names changed");
        ensure!(conn.execute("UPDATE processor_legacy_import SET phase=2 WHERE name=?1 AND phase=1",[&name])?==1,"legacy receipt changed");
    }
    Ok(())
}
fn policy_db(dir:&Path,owner:Option<&Binding>,create:bool,initialize_empty:bool)->Result<Option<Connection>> {
    // Owner load is not an explicit initialization request.
    if !present(dir)?&&!initialize_empty{return Ok(None)}
    if initialize_empty{fs::create_dir_all(dir)?;}
    let dir=dir.canonicalize()?;
    let proof=owned_state_scope_supplier(&dir)?;
    let scope=scope(&dir,proof.as_ref())?;
    // Common noncreating probe preserves orphan initializer/journal evidence
    // and gives a competing first creator its bounded publication window.
    let exists=cloudsync_workspace_state::existing_authority_present_scoped(&dir,scope.as_ref())?;
    let legacy=present(&dir.join(OLD_POLICY))?||present(&dir.join(OLD_SPLIT))?;
    if !exists&&!legacy&&!initialize_empty{return Ok(None)}
    ensure!(exists||create&&owner.is_some(),"legacy policy requires actual owner migration");
    let mut conn=match (exists,scope.as_ref()){
        (true,Some(s))=>cloudsync_workspace_state::open_existing_scoped(&dir,s)?,
        (true,None)=>cloudsync_workspace_state::open_existing(&dir)?,
        (false,Some(s))=>cloudsync_workspace_state::open_scoped(&dir,s)?,
        (false,None)=>cloudsync_workspace_state::open(&dir)?,
    };
    crate::external_config_edit::require_settled(&conn)?;
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    if version.is_none()&&!create {
        ensure!(!legacy,"legacy policy requires actual owner migration");return Ok(None)
    }
    if version.is_none()&&!legacy&&!initialize_empty{return Ok(None)}
    // Schema 1 receipts without physical provenance cannot be automatically
    // cleaned or treated as fresh; qualification/migration is explicit.
    cloudsync_workspace_state::ensure_schema(&mut conn,MODULE,2,|tx|{
        crate::external_config_edit::require_settled(tx)?;
        ensure!(owner.is_some(),"missing processor owner for first migration");
        let policy=old_bytes(&dir,OLD_POLICY,proof.as_ref())?;let split=old_bytes(&dir,OLD_SPLIT,proof.as_ref())?;
        let p=policy.as_ref().map(|v|parse_policy(&v.raw)).transpose()?;
        let s=split.as_ref().map(|v|parse_split(&v.raw)).transpose()?;
        check_pair(p.as_ref(),s.as_ref())?;verify_binding(p.as_ref(),s.as_ref(),owner)?;
        tx.execute_batch("CREATE TABLE processor_policy_bundle(id INTEGER PRIMARY KEY CHECK(id=1),policy BLOB,split BLOB); CREATE TABLE processor_legacy_import(name TEXT PRIMARY KEY,digest TEXT NOT NULL,physical_id TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2)) WITHOUT ROWID;")?;
        tx.execute("INSERT INTO processor_policy_bundle(id,policy,split) VALUES(1,?1,?2)",
            (policy.as_ref().map(|v|&v.raw),split.as_ref().map(|v|&v.raw)))?;
        for legacy in [policy,split].into_iter().flatten(){tx.execute("INSERT INTO processor_legacy_import VALUES(?1,?2,?3,0)",
            (&legacy.name,&legacy.digest,&legacy.physical))?;}
        Ok(())
    })?;
    // Exact typed readback of the committed import, before file retirement.
    let (p,s)=read_bundle(&conn)?;verify_binding(p.as_ref(),s.as_ref(),owner)?;
    if create{settle_legacy(&mut conn,&dir,proof.as_ref())?;}
    else {
        ensure!(!legacy,"legacy policy retirement pending; owner must settle");
        let mut q=conn.prepare("SELECT name,digest,physical_id,phase FROM processor_legacy_import")?;
        let mut rows=q.query([])?;
        while let Some(row)=rows.next()?{
            let name:String=row.get(0)?;let digest:String=row.get(1)?;let physical:String=row.get(2)?;let phase:i64=row.get(3)?;
            ensure!(known_legacy_name(&name)&&cloudsync_base::model::valid_hash(&digest)&&!physical.is_empty()&&phase==2,
                "legacy policy retirement pending; owner must settle");
            ensure!(!present(&dir.join(retired_name(&name,&digest)))?,"retired policy name reappeared");
        }
    }
    Ok(Some(conn))
}
fn require_no_seed_legacy_paths(dir:&Path)->Result<()>{
    ensure!(!present(&dir.join(OLD_POLICY))?&&!present(&dir.join(OLD_SPLIT))?,"legacy processor input retained; seed held");
    // Explicit absent observation or initial seed only. Never treat a retired
    // name without its durable receipt as a new workspace or delete it.
    for entry in fs::read_dir(dir)?{
        let name=entry?.file_name();let name=name.to_string_lossy();
        ensure!(!name.starts_with("explorer-processor-policy.json.retired-")&&!name.starts_with("explorer-split-policy-v2.json.retired-"),"orphan retired policy evidence; seed held");
    }
    Ok(())
}
fn require_no_seed_evidence(conn:&Connection,dir:&Path)->Result<()>{
    crate::external_config_edit::require_settled(conn)?;
    crate::remote_history_journal::require_no_remote_management_evidence_for_policy_seed(conn)?;
    require_no_seed_legacy_paths(dir)
}
/// Owner observation never starts a writer connection, imports legacy bytes,
/// initializes a module, or creates WAL/SHM siblings. The SDK handles both
/// active WAL and checkpointed authority with its native physical proof.
#[cfg(windows)]
pub fn inspect_inactive_retention_evidence(w:&cloudsync_base::model::Workspace)->Result<()>{
    with_owned_state_scope(w,|dir,scope|{
        let(_,())=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|require_no_seed_evidence(tx,dir))?;
        Ok(())
    })
}
/// The stored pair of exactly this workspace; a shared reader may look at it too.
pub fn inspect_owned_pair_readonly(w:&cloudsync_base::model::Workspace,binding:&Binding)->Result<StoredPair>{
    inspect_pair_readonly(w,Some(binding))
}
pub(crate) type StoredPair=(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>);
/// Without a binding the caller decides whose policy it accepts.
fn inspect_pair_readonly(w:&cloudsync_base::model::Workspace,binding:Option<&Binding>)->Result<StoredPair>{
    with_observed_state_scope(w,|dir,scope|{
        ensure!(!present(&dir.join(OLD_POLICY))?&&!present(&dir.join(OLD_SPLIT))?,"legacy processor policy retained; explicit owner migration required");
        let (_,pair)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            crate::external_config_edit::require_settled(tx)?;
            let version:Option<i64>=tx.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
            if version.is_none(){
                ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name IN ('processor_policy_bundle','processor_legacy_import'))",[],|r|r.get::<_,bool>(0))?,"orphan processor policy evidence; HOLD");
                require_no_seed_evidence(tx,dir)?;return Ok((None,None))
            }
            ensure!(version==Some(2),"processor policy schema unavailable");
            let pair=read_bundle(tx)?;verify_binding(pair.0.as_ref(),pair.1.as_ref(),binding)?;
            let mut q=tx.prepare("SELECT name,digest,physical_id,phase FROM processor_legacy_import")?;let mut rows=q.query([])?;
            while let Some(row)=rows.next()?{
                let name:String=row.get(0)?;let digest:String=row.get(1)?;let physical:String=row.get(2)?;let phase:i64=row.get(3)?;
                ensure!(known_legacy_name(&name)&&cloudsync_base::model::valid_hash(&digest)&&!physical.is_empty()&&phase==2&&!present(&dir.join(retired_name(&name,&digest)))?,"processor legacy evidence not settled");
            }
            if pair.0.is_none(){
                ensure!(pair.1.is_none()&&!tx.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,"prior processor generation evidence; HOLD");
                require_no_seed_evidence(tx,dir)?;
            }
            Ok(pair)
        })?;
        ensure!(!present(&dir.join(OLD_POLICY))?&&!present(&dir.join(OLD_SPLIT))?,"legacy processor policy appeared during observation");
        Ok(pair)
    })
}
/// The generation under which the stored policy must be written so that it
/// describes `route`; None when it already does. An existing Pack/Split route
/// is the authority for what is missing, never for what differs.
fn route_policy_generation(route:&DirectS3RouteConfig,owner:&Binding,pair:&StoredPair)->Result<Option<u64>>{
    let (policy,split)=pair;
    let Some(policy)=policy else{
        ensure!(split.is_none(),"a split policy is stored without a processor policy; nothing was changed");
        return Ok(Some(1))
    };
    // The rule editor used to store the policy of a route under the identity
    // of that route. Only this very route is accepted.
    let moved=policy.policy.binding()==&route.binding;
    ensure!(moved||policy.policy.binding()==owner,"the stored processor policy belongs to another workspace; nothing was changed");
    ensure!(route.matches_stored(&policy.policy,split.as_ref())&&(!moved||split.is_some()),
        "the Pack/Split route and the stored policy of this workspace differ; nothing was changed. Route: {}. Stored: {}",
        describe(&route.policy,Some(&route.split)),describe(&policy.policy,split.as_ref()));
    if !moved&&split.is_some(){return Ok(None)}
    Ok(Some(policy.control_generation.checked_add(1).context("control generation exhausted")?))
}
fn describe(policy:&Policy,split:Option<&LargeFileSplitPolicyV2>)->String{
    let split=split.map_or("none".into(),|s|format!("revision {}, default {:?}, {} rules, checksums {:?}",s.revision(),s.default_setting(),s.rules().len(),s.checksum_compatibility()));
    format!("processor revision {}, default {:?}, {} rules; split {split}",policy.revision(),policy.default_effective(),policy.rules().len())
}
pub fn require_route_policy(w:&cloudsync_base::model::Workspace,owner:&Binding,route:&DirectS3RouteConfig)->Result<()>{
    let pair=inspect_owned_pair_readonly(w,owner)?;
    ensure!(route_policy_generation(route,owner,&pair)?.is_none(),"the Pack/Split policy of this workspace is no longer stored; nothing was changed");
    w.verify()
}
/// The current or, for a route not opened since, the first generation.
#[cfg(windows)]
pub fn read_route_policy_generation(dir:&Path,owner:&Binding,route:&DirectS3RouteConfig)->Result<u64>{
    let pair=load_pair(dir)?;
    let next=route_policy_generation(route,owner,&pair)?;
    Ok(pair.0.map(|p|p.control_generation).or(next).unwrap_or(1))
}
/// Opening a workspace whose route is older than the stored policy. `identity`
/// runs only before something is recorded.
pub fn settle_route_policy(w:&cloudsync_base::model::Workspace,owner:&Binding,route:&DirectS3RouteConfig,identity:impl FnOnce()->Result<()>)->Result<()>{
    let pair=inspect_pair_readonly(w,None)?;
    let Some(generation)=route_policy_generation(route,owner,&pair)? else{return w.verify()};
    identity()?;
    store_route_policy(w,owner,route,&pair,generation)
}
/// Settles the revision under which `route` is about to be enabled. Returns
/// what is stored now, and the generation to write if that must change.
pub fn prepare_route_policy(w:&cloudsync_base::model::Workspace,owner:&Binding,route:&mut DirectS3RouteConfig)->Result<(StoredPair,Option<u64>)>{
    let pair=inspect_pair_readonly(w,None)?;
    if let Some(stored)=&pair.0{
        let (stored,split)=(stored,pair.1.as_ref());
        ensure!(stored.policy.binding()==owner||stored.policy.binding()==&route.binding,"the stored processor policy belongs to another workspace; nothing was changed");
        ensure!(!stored.policy.history_enabled()&&stored.policy.recycle_enabled()!=Some(true),"version history or a recycle bin is active here; Pack/Split cannot be enabled");
        if let Some(split)=split{route.split=route.split.clone().with_checksum_compatibility_draft(split.checksum_compatibility());}
        if !route.matches_stored(&stored.policy,split){
            // An explicit request with other rules is a new revision of both.
            let next=|a:u64,b:u64|a.max(b).checked_add(1).context("policy revision exhausted");
            let revision=next(stored.policy.revision(),route.policy.revision())?;
            let policy=stored.policy.transform_rules_draft(route.policy.default_effective(),route.policy.rules().to_vec())
                .and_then(|p|p.materialize_owner_revision(revision)).map_err(|e|anyhow::anyhow!("new processor policy: {e}"))?;
            route.policy=policy.for_owner(route.binding.clone());
            route.split=LargeFileSplitPolicyV2::new(route.binding.clone(),next(split.map_or(0,|s|s.revision()),route.split.revision())?,
                route.split.default_setting(),route.split.rules().to_vec())?.with_checksum_compatibility_draft(route.split.checksum_compatibility());
            route.expected_policy_revision=route.policy.revision();
            route.expected_split_revision=route.split.revision();
            let generation=stored.control_generation.checked_add(1).context("control generation exhausted")?;
            return Ok((pair,Some(generation)))
        }
    }
    let generation=route_policy_generation(route,owner,&pair)?;
    Ok((pair,generation))
}
/// Exact complete next common policy projection. The journal stores only its
/// digest and generation, while the actual live owner retains these typed
/// values until independent route/catalog file readback and atomic settlement.
#[cfg(windows)]
pub(crate) struct InitialRoutePolicyProjection{
    policy:ExplorerProcessorPolicyConfig,split:LargeFileSplitPolicyV2,
}
#[cfg(windows)]
fn initial_route_revisions(pair:&StoredPair)->(u64,u64,u64){
    (pair.0.as_ref().map_or(0,|p|p.control_generation),pair.0.as_ref().map_or(0,|p|p.policy.revision()),pair.1.as_ref().map_or(0,|s|s.revision()))
}
#[cfg(windows)]
fn initial_route_pair_digest(pair:&StoredPair)->Result<String>{Ok(blake3::hash(&serde_json::to_vec(pair)?).to_hex().to_string())}
#[cfg(windows)]
fn initial_route_next_pair(next:&InitialRoutePolicyProjection)->StoredPair{(Some(next.policy.clone()),Some(next.split.clone()))}
/// The live owner supplies a reviewed exact route draft and current physical
/// owner binding. Ordinary dormant compatibility preference is retained by
/// the existing common route preparation; layout activation always advances
/// control generation, even if all selected policy settings already match.
#[cfg(windows)]
pub(crate) fn prepare_initial_route_promotion_policy(w:&cloudsync_base::model::Workspace,owner:&Binding,route:&mut DirectS3RouteConfig,
    original_digest:&str)->Result<(crate::external_config_edit::InitialRoutePolicyTransition,InitialRoutePolicyProjection)>{
    w.require_exclusive_owner()?;w.verify()?;
    let (seen,_)=prepare_route_policy(w,owner,route)?;
    verify_binding(seen.0.as_ref(),seen.1.as_ref(),Some(owner))?;
    ensure!(seen.0.is_some()||seen.1.is_none(),"initial route split exists without an owner policy");
    let old=initial_route_revisions(&seen);
    let (policy,split)=route.stored_policy(owner);
    let generation=old.0.checked_add(1).context("initial route owner generation exhausted")?;
    let policy_digest=ManagedWriteRecipe::policy_digest(&policy).map_err(|e|anyhow::anyhow!("compute processor policy digest: {e}"))?;
    let key_ready=seen.0.as_ref().map_or(route.key_params.is_some(),|p|p.key_ready);
    let next=InitialRoutePolicyProjection{policy:ExplorerProcessorPolicyConfig{policy,policy_digest,control_generation:generation,key_ready},split};
    validate(&next.policy)?;check_pair(Some(&next.policy),Some(&next.split))?;
    ensure!(!next.policy.policy.history_enabled()&&next.policy.policy.recycle_enabled()!=Some(true),"initial route cannot activate history/recycle");
    let selected=next.policy.policy.default_effective().pack||next.policy.policy.rules().iter().any(|r|r.patch.pack==Some(true))
        ||next.split.default_setting()!=cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off||next.split.rules().iter().any(|r|r.setting!=cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off);
    ensure!(selected,"explicit Pack or Split selection required; no Raw activation");
    let pair=initial_route_next_pair(&next);
    let transition=crate::external_config_edit::InitialRoutePolicyTransition{original_digest:original_digest.to_owned(),old_digest:initial_route_pair_digest(&seen)?,
        new_digest:initial_route_pair_digest(&pair)?,old_revisions:old,new_revisions:initial_route_revisions(&pair)};
    w.verify()?;Ok((transition,next))
}
/// Only the owner-confirmed initial route operation may read the raw policy
/// bundle while its common external-file reservation is pending.
#[cfg(windows)]
pub(crate) fn verify_initial_route_promotion(conn:&Connection,c:&crate::external_config_edit::InitialRoutePolicyTransition)->Result<()>{
    ensure!(!conn.is_autocommit(),"initial route policy requires actual receipt transaction");
    crate::direct_initial_layout::verify_for_promotion(conn,&c.original_digest)?;
    crate::remote_history_journal::require_no_remote_management_evidence_for_policy_seed(conn)?;
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    ensure!(version==Some(2),"initial route common policy schema not explicitly prepared");
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,"legacy policy evidence requires migration");
    let pair=read_bundle_raw(conn)?;
    ensure!(initial_route_revisions(&pair)==c.old_revisions&&initial_route_pair_digest(&pair)?==c.old_digest,"exact original common policy changed; initial route pending retained");
    ensure!(pair.0.as_ref().is_none_or(|p|!p.policy.history_enabled()&&p.policy.recycle_enabled()!=Some(true))&&(pair.0.is_some()||pair.1.is_none()),"initial route conflicts with current management policy");
    Ok(())
}
#[cfg(windows)]
pub(crate) fn apply_initial_route_promotion(conn:&Connection,c:&crate::external_config_edit::InitialRoutePolicyTransition,next:&InitialRoutePolicyProjection)->Result<()>{
    verify_initial_route_promotion(conn,c)?;
    let old=read_bundle_raw(conn)?;
    validate(&next.policy)?;check_pair(Some(&next.policy),Some(&next.split))?;
    verify_binding(Some(&next.policy),Some(&next.split),old.0.as_ref().map(|p|p.policy.binding()))?;
    ensure!(!next.policy.policy.history_enabled()&&next.policy.policy.recycle_enabled()!=Some(true),"initial route policy contains active management");
    let pair=initial_route_next_pair(next);
    ensure!(initial_route_pair_digest(&pair)?==c.new_digest&&initial_route_revisions(&pair)==c.new_revisions,"exact new initial route policy differs");
    let p=serde_json::to_vec(&next.policy)?;let s=serde_json::to_vec(&next.split)?;
    ensure!(p.len()as u64<=MAX_BYTES&&s.len()as u64<=MAX_BYTES,"initial route policy exceeds bound");
    ensure!(conn.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",rusqlite::params![p,s])?==1,"initial route common policy row absent");
    let current=read_bundle_raw(conn)?;ensure!(initial_route_pair_digest(&current)?==c.new_digest,"initial route common policy readback differs");
    crate::direct_initial_layout::consume_for_promotion(conn,&c.original_digest)?;
    Ok(())
}
/// One transaction, and only over exactly what the caller has seen.
pub fn store_route_policy(w:&cloudsync_base::model::Workspace,owner:&Binding,route:&DirectS3RouteConfig,seen:&StoredPair,generation:u64)->Result<()>{
    w.require_exclusive_owner()?;w.verify()?;
    let mut conn=match policy_db(&w.state,None,false,false)?{
        Some(conn)=>conn,
        // Creates the empty table. Interrupted after that, nothing is stored yet.
        None=>policy_db(&w.state,Some(owner),true,true)?.context("state database unavailable")?,
    };
    let (policy,split)=route.stored_policy(owner);
    let policy_digest=ManagedWriteRecipe::policy_digest(&policy).map_err(|e|anyhow::anyhow!("compute processor policy digest: {e}"))?;
    let key_ready=seen.0.as_ref().map_or(route.key_params.is_some(),|p|p.key_ready);
    let next=(ExplorerProcessorPolicyConfig{policy,policy_digest,control_generation:generation,key_ready},split);
    validate(&next.0)?;
    let (p,s)=(serde_json::to_vec(&next.0)?,serde_json::to_vec(&next.1)?);
    ensure!(p.len() as u64<=MAX_BYTES&&s.len() as u64<=MAX_BYTES,"policy exceeds bound");
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    crate::remote_history_journal::require_no_remote_management_evidence_for_policy_seed(&tx)?;
    ensure!(serde_json::to_vec(&read_bundle(&tx)?)?==serde_json::to_vec(seen)?,"the stored policy changed meanwhile; nothing was changed");
    ensure!(tx.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",rusqlite::params![p,s])?==1,"policy row missing");
    w.verify()?;tx.commit()?;Ok(())
}
/// Explicit initial owner request only. Existing workspace state authority is
/// mandatory; creation is limited to the policy module. Unknown evidence is
/// kept and neither legacy import nor external config replacement is invoked.
#[cfg(windows)]
pub(crate) fn open_initial_pair_for_owned_seed(w:&cloudsync_base::model::Workspace)->Result<Connection>{
    w.require_exclusive_owner()?;w.verify()?;
    let mut conn=open_owned_workspace_state(w,false)?.context("initial policy requires existing authority")?;
    require_no_seed_evidence(&conn,&w.state)?;
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    if version.is_none(){ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name IN ('processor_policy_bundle','processor_legacy_import'))",[],|r|r.get::<_,bool>(0))?,"orphan processor metadata; seed held");}
    cloudsync_workspace_state::ensure_schema(&mut conn,MODULE,2,|tx|{
        require_no_seed_evidence(tx,&w.state)?;
        tx.execute_batch("CREATE TABLE processor_policy_bundle(id INTEGER PRIMARY KEY CHECK(id=1),policy BLOB,split BLOB); CREATE TABLE processor_legacy_import(name TEXT PRIMARY KEY,digest TEXT NOT NULL,physical_id TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2)) WITHOUT ROWID;")?;
        tx.execute("INSERT INTO processor_policy_bundle(id,policy,split) VALUES(1,NULL,NULL)",[])?;Ok(())
    })?;
    w.verify()?;Ok(conn)
}
/// Only the exact original untouched seed may accompany a never-used family.
#[cfg(windows)]
pub fn verify_pristine_fresh_checksum_bundle(conn:&Connection,w:&cloudsync_base::model::Workspace,policy:&Policy,key_ready:bool,seed:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility)->Result<()>{
    require_no_seed_evidence(conn,&w.state)?;
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,"prior policy evidence prevents fresh index");
    let (p,s)=read_bundle(conn)?;
    let p=p.context("seeded policy absent")?;let s=s.context("seeded split absent")?;
    ensure!(p.control_generation==1&&p.policy.revision()==1&&p.key_ready==key_ready&&serde_json::to_vec(&p.policy)?==serde_json::to_vec(policy)?
        &&s.binding()==policy.binding()&&s.revision()==1&&s.checksum_compatibility()==seed&&s.rules().is_empty()&&s.default_setting()==cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off,
        "seeded policy is not untouched initial state");
    Ok(())
}
/// Called only inside the actual fresh registered family enrollment transaction.
#[cfg(windows)]
pub fn seed_fresh_checksum_bundle(conn:&Connection,w:&cloudsync_base::model::Workspace,policy:Policy,key_ready:bool,seed:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility)->Result<()>{
    ensure!(!conn.is_autocommit()&&policy.revision()==1,"fresh checksum policy requires actual enrollment transaction");
    w.require_exclusive_owner()?;w.verify()?;
    require_no_seed_evidence(conn,&w.state)?;
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM schema_versions WHERE module=?1) OR EXISTS(SELECT 1 FROM sqlite_master WHERE name IN ('processor_policy_bundle','processor_legacy_import'))",[MODULE],|r|r.get::<_,bool>(0))?,"existing processor metadata cannot admit a fresh checksum seed");
    conn.execute_batch("CREATE TABLE processor_policy_bundle(id INTEGER PRIMARY KEY CHECK(id=1),policy BLOB,split BLOB); CREATE TABLE processor_legacy_import(name TEXT PRIMARY KEY,digest TEXT NOT NULL,physical_id TEXT NOT NULL,phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2)) WITHOUT ROWID;")?;
    conn.execute("INSERT INTO schema_versions(module,version) VALUES (?1,2)",[MODULE])?;
    let split=LargeFileSplitPolicyV2::new(policy.binding().clone(),1,cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off,vec![])?.with_checksum_compatibility_draft(seed);
    let digest=ManagedWriteRecipe::policy_digest(&policy).map_err(|e|anyhow::anyhow!("initial policy digest: {e}"))?;
    let cfg=ExplorerProcessorPolicyConfig{policy,policy_digest:digest,control_generation:1,key_ready};validate(&cfg)?;
    let p=serde_json::to_vec(&cfg)?;let s=serde_json::to_vec(&split)?;
    ensure!(p.len()as u64<=MAX_BYTES&&s.len()as u64<=MAX_BYTES,"fresh checksum policy exceeds bounds");
    conn.execute("INSERT INTO processor_policy_bundle(id,policy,split) VALUES(1,?1,?2)",rusqlite::params![p,s])?;
    let (seen,q)=read_bundle(conn)?;
    ensure!(seen.is_some_and(|v|v.policy_digest==cfg.policy_digest&&v.control_generation==1&&v.key_ready==key_ready) && q.is_some_and(|v|v.revision()==1&&v.checksum_compatibility()==seed&&v.binding()==cfg.policy.binding()),"fresh policy readback differs");
    w.verify()
}
#[cfg(windows)]
pub(crate) fn insert_initial_pair(conn:&Connection,w:&cloudsync_base::model::Workspace,policy:Policy,key_ready:bool)->Result<()>{
    ensure!(!conn.is_autocommit()&&policy.revision()==1,"initial policy requires active owner transaction and revision one");
    require_no_seed_evidence(conn,&w.state)?;
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,"prior processor input receipt; seed held");
    let (old,split)=read_bundle(conn)?;ensure!(old.is_none()&&split.is_none(),"initial policy already exists; refresh current generation");
    let digest=ManagedWriteRecipe::policy_digest(&policy).map_err(|e|anyhow::anyhow!("initial policy digest: {e}"))?;
    let cfg=ExplorerProcessorPolicyConfig{policy,policy_digest:digest,control_generation:1,key_ready};validate(&cfg)?;
    let raw=serde_json::to_vec(&cfg)?;ensure!(raw.len() as u64<=MAX_BYTES,"initial processor policy exceeds bound");
    ensure!(conn.execute("UPDATE processor_policy_bundle SET policy=?1 WHERE id=1 AND policy IS NULL AND split IS NULL",[raw])?==1,"initial policy CAS changed");
    let (seen,split)=read_bundle(conn)?;ensure!(split.is_none()&&seen.as_ref().is_some_and(|p|p.control_generation==1&&p.policy_digest==cfg.policy_digest&&p.key_ready==cfg.key_ready),"initial policy readback differs");
    require_no_seed_evidence(conn,&w.state)?;Ok(())
}
/// Preview for the first explicitly qualified owned-management route only.
/// No operator action or storage mutation occurs when preparing this draft.
/// Existing history/trash inventories, native route changes, and retention
/// decreases need their separate complete-inventory/irreversible proof.
#[cfg(windows)]
pub struct InitialManagementPolicyDraft{
 old:ExplorerProcessorPolicyConfig,
 old_split:Option<LargeFileSplitPolicyV2>,
 next:ExplorerProcessorPolicyConfig,
}
#[cfg(windows)]
impl InitialManagementPolicyDraft{
 pub fn prepare(old:ExplorerProcessorPolicyConfig,old_split:Option<LargeFileSplitPolicyV2>,
    change:crate::owner_control_ipc::ManagementPolicyChange,revisions:(u64,u64,u64))->Result<Self>{
  use crate::owner_control_ipc::ManagementPolicyChange;
  use cloudsync_base::remote_recycle::RecycleStrategy;
  validate(&old)?;verify_binding(Some(&old),old_split.as_ref(),Some(old.policy.binding()))?;
  ensure!((old.control_generation,old.policy.revision(),old_split.as_ref().map_or(0,|s|s.revision()))==revisions,"management policy revision stale");
  let policy=match change{
   ManagementPolicyChange::ConfigureInactiveHistoryRetention{max_versions}=>{
    ensure!(!old.policy.history_enabled()&&old.policy.recycle_enabled()!=Some(true),"inactive preference edit requires no active management route");
    old.policy.clone().with_history(false,max_versions,old.policy.history_strategy())
   }
   ManagementPolicyChange::ConfigureInactiveRecycleRetention{retention}=>{
    ensure!(!old.policy.history_enabled()&&old.policy.recycle_enabled()!=Some(true),"inactive preference edit requires no active management route");
    old.policy.clone().with_recycle(old.policy.recycle_enabled(),old.policy.recycle_strategy(),retention)
   }
   ManagementPolicyChange::History{enabled:true,max_versions:Some(limit)}=>{
    ensure!(!old.policy.history_enabled()&&limit>0,"initial history route only; existing activation/retention edit held");
    // Existing retained origin/groups are excluded by the independently
    // qualified *actual absence* of the selected owned management root.
    old.policy.clone().with_history(true,Some(limit),old.policy.history_strategy())
   }
   ManagementPolicyChange::Recycle{enabled:true,strategy:RecycleStrategy::MoveToOwnedTrash,retention}=>{
    ensure!(old.policy.recycle_enabled()!=Some(true),"first managed recycle activation only; existing route edit held");
    old.policy.clone().with_recycle(Some(true),RecycleStrategy::MoveToOwnedTrash,retention)
   }
   _=>anyhow::bail!("actual transition authority not connected")
  }.map_err(|e|anyhow::anyhow!("management policy draft invalid: {e}"))?;
  // The content/write revision, levels, rules, split and compatibility window
  // are unchanged; full policy digest and owner control generation change.
  let digest=ManagedWriteRecipe::policy_digest(&policy).map_err(|e|anyhow::anyhow!("management policy digest: {e}"))?;
  ensure!(old.policy_digest!=digest&&policy.revision()==old.policy.revision()&&policy.default_effective()==old.policy.default_effective()
    &&policy.rules()==old.policy.rules()&&policy.levels==old.policy.levels&&policy.level_only_since==old.policy.level_only_since,"management draft changed content recipe");
  let next=ExplorerProcessorPolicyConfig{policy,policy_digest:digest,control_generation:old.control_generation.checked_add(1).context("owner generation exhausted")?,key_ready:old.key_ready};
  validate(&next)?;Ok(Self{old,old_split,next})
 }

 /// Internal future-capture OFF draft. Retention preference and every
 /// unrelated processor field remain exactly as before. It grants no
 /// operation; product must provide retained ordinary/group dispatch readiness.
 pub(crate) fn prepare_history_disable(old:ExplorerProcessorPolicyConfig,old_split:Option<LargeFileSplitPolicyV2>,revisions:(u64,u64,u64))->Result<Self>{
  validate(&old)?;verify_binding(Some(&old),old_split.as_ref(),Some(old.policy.binding()))?;
  ensure!((old.control_generation,old.policy.revision(),old_split.as_ref().map_or(0,|v|v.revision()))==revisions&&old.policy.history_enabled(),"history OFF current old policy/revisions differ");
  let policy=old.policy.clone().with_history(false,old.policy.history_max_versions(),old.policy.history_strategy())?;
  let digest=ManagedWriteRecipe::policy_digest(&policy)?;
  ensure!(digest!=old.policy_digest&&policy.revision()==old.policy.revision(),"history OFF metadata-only policy differs");
  let next=ExplorerProcessorPolicyConfig{policy,policy_digest:digest,control_generation:old.control_generation.checked_add(1).context("owner generation exhausted")?,key_ready:old.key_ready};
  validate(&next)?;Ok(Self{old,old_split,next})
 }
 /// Actual OFF transition only, *not* a public setter. Caller independently
 /// proves complete ordinary/retained group runtime and current native routes
 /// before creating the explicit owner confirmation. Existing archive/root
 /// and original positive proof stay; no native payload or vendor operation.
 /// Policy + retained disposition + remaining active restamp are atomic.
 pub(crate) fn commit_history_disabled_retained(&self,w:&cloudsync_base::model::Workspace,
  routes:&[crate::remote_history_transport::local::probe::VerifiedActiveManagementRoute],
  old_stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp,
  new_stamp:&crate::remote_history_journal::ActiveManagementPolicyStamp,confirmation:[u8;32])->Result<()>{
  let expected=self.old.policy.clone().with_history(false,self.old.policy.history_max_versions(),self.old.policy.history_strategy())?;
  ensure!(!routes.is_empty()&&confirmation!=[0;32]&&self.old.policy.history_enabled()&&self.next.policy==expected
   &&self.next.key_ready==self.old.key_ready&&old_stamp.control_generation==self.old.control_generation&&old_stamp.policy_digest==self.old.policy_digest
   &&old_stamp.policy_revision==self.old.policy.revision()&&old_stamp.split_revision==self.old_split.as_ref().map_or(0,|v|v.revision())
   &&new_stamp.control_generation==self.next.control_generation&&new_stamp.policy_digest==self.next.policy_digest
   &&new_stamp.policy_revision==self.next.policy.revision()&&new_stamp.split_revision==old_stamp.split_revision,
   "history OFF exact old/new policy or root stamps differ");
  let scope=routes[0].scope();let owner=routes[0].owner();
  w.require_exclusive_owner()?;w.verify()?;
  let mut conn=open_owned_workspace_state(w,false)?.context("history OFF existing owner authority absent")?;
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  self.compare_swap_in_tx(&tx,scope,owner)?;
  crate::remote_history_journal::retain_history_root_in_tx(&tx,routes,old_stamp,new_stamp,confirmation)?;
  ensure!(crate::remote_history_journal::require_retained_history_binding(&tx,scope,owner,new_stamp)?.is_some(),"history OFF exact retained root readback absent");
  w.verify()?;tx.commit()?;Ok(())
 }
 /// Exact shared switch preview from actual complete old/new route plan.
 /// Neither this draft nor base metadata is route permission.
 pub(crate) fn prepare_recycle_route_switch(old:ExplorerProcessorPolicyConfig,old_split:Option<LargeFileSplitPolicyV2>,revisions:(u64,u64,u64),
  plan:&cloudsync_base::remote_recycle_transition::RecycleRouteTransitionPlan)->Result<Self>{
  validate(&old)?;verify_binding(Some(&old),old_split.as_ref(),Some(old.policy.binding()))?;
  ensure!((old.control_generation,old.policy.revision(),old_split.as_ref().map_or(0,|v|v.revision()))==revisions&&plan.old_digest()==old.policy_digest,
   "recycle switch actual old draft differs");
  ensure!(plan.target()==cloudsync_base::remote_recycle_transition::RecycleRouteTarget::DisabledManaged,"new route activation unavailable");
  let(strategy,enabled)=plan.target().setting();
  let policy=old.policy.clone().with_recycle(Some(enabled),strategy,old.policy.recycle_retention())?;
  let digest=ManagedWriteRecipe::policy_digest(&policy)?;
  ensure!(digest==plan.new_digest()&&digest!=old.policy_digest&&policy.revision()==old.policy.revision(),"recycle switch exact new draft differs");
  let next=ExplorerProcessorPolicyConfig{policy,policy_digest:digest,control_generation:old.control_generation.checked_add(1).context("owner generation exhausted")?,key_ready:old.key_ready};
  validate(&next)?;Ok(Self{old,old_split,next})
 }
 /// Internal actual owner commit contract. Future adapter caller must
 /// independently qualify both source and target and produce the fresh
 /// plan under writer. No direct desktop/user entry point is connected.
 pub(crate) fn commit_recycle_route_switch(&self,w:&cloudsync_base::model::Workspace,writer:&cloudsync_store::remote_store::StorageLock,
  roots:&crate::remote_history_journal::VerifiedRecycleSwitchRoots<'_>,
  preview:&cloudsync_base::remote_recycle_transition::RecycleRouteTransitionPlan,fresh:&cloudsync_base::remote_recycle_transition::RecycleRouteTransitionPlan,
  old:&crate::remote_history_journal::ActiveManagementPolicyStamp,new:&crate::remote_history_journal::ActiveManagementPolicyStamp,
  approval:&crate::owner_control_ipc::ConfirmedManagementPolicy)->Result<crate::remote_history_journal::recycle_switch::RecycleSwitchReceipt>{
  ensure!(fresh.target()==cloudsync_base::remote_recycle_transition::RecycleRouteTarget::DisabledManaged,"new route activation unavailable");
  let(strategy,enabled)=fresh.target().setting();
  let expected=self.old.policy.clone().with_recycle(Some(enabled),strategy,self.old.policy.recycle_retention())?;
  ensure!(self.next.policy==expected&&self.next.key_ready==self.old.key_ready
   &&old.control_generation==self.old.control_generation&&old.policy_digest==self.old.policy_digest&&old.policy_revision==self.old.policy.revision()
   &&old.split_revision==self.old_split.as_ref().map_or(0,|v|v.revision())&&new.control_generation==self.next.control_generation
   &&new.policy_digest==self.next.policy_digest&&new.policy_revision==self.next.policy.revision()&&new.split_revision==old.split_revision,"recycle route switch old/new draft stamps differ");
  w.require_exclusive_owner()?;w.verify()?;writer.verify()?;
  let mut conn=open_owned_workspace_state(w,false)?.context("actual recycle switch existing state absent")?;
  crate::remote_history_journal::recycle_switch::initialize_after_confirm(&mut conn,preview,fresh,old,new,approval)?;
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  let prepared=crate::remote_history_journal::recycle_switch::prepare_in_tx(&tx,preview,fresh,old,new,approval)?;
  self.compare_swap_in_tx(&tx,fresh.scope(),fresh.owner())?;
  let receipt=prepared.finish_with_root_restamp(roots,writer)?;
  w.verify()?;writer.verify()?;tx.commit()?;Ok(receipt)
 }
 pub(crate) fn current(&self)->&ExplorerProcessorPolicyConfig{&self.old}
 pub fn next(&self)->&ExplorerProcessorPolicyConfig{&self.next}
 /// Internal last-CAS operation. The actual owner must independently prove
 /// selected root enrollment/dispatcher readiness before ever invoking this;
 /// it is deliberately not a public writer/IPC operation.
 pub fn commit_inactive_retention(&self,w:&cloudsync_base::model::Workspace,scope:[u8;32],owner:[u8;32])->Result<()>{
  ensure!(!self.old.policy.history_enabled()&&!self.next.policy.history_enabled()
    &&self.old.policy.recycle_enabled()!=Some(true)&&self.next.policy.recycle_enabled()==self.old.policy.recycle_enabled()
    &&self.next.policy.recycle_strategy()==self.old.policy.recycle_strategy()&&self.next.policy.history_strategy()==self.old.policy.history_strategy(),"inactive-only retention edit changed activation or strategy");
  w.require_exclusive_owner()?;w.verify()?;
  let mut conn=open_owned_workspace_state(w,false)?.context("existing inactive policy authority absent")?;
  let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
  require_no_seed_evidence(&tx,&w.state)?;
  self.compare_swap_in_tx(&tx,scope,owner)?;w.verify()?;tx.commit()?;Ok(())
 }
 fn compare_swap_in_tx(&self,tx:&rusqlite::Transaction<'_>,scope:[u8;32],owner:[u8;32])->Result<()>{
  crate::external_config_edit::require_settled(tx)?;
  crate::remote_delete_delay::require_remote_management_policy_transition_settled(tx,scope,owner,false)?;
  let current=read_bundle(tx)?;
  verify_binding(current.0.as_ref(),current.1.as_ref(),Some(self.old.policy.binding()))?;
  ensure!(serde_json::to_vec(&(current.0.as_ref(),current.1.as_ref()))?==serde_json::to_vec(&(Some(&self.old),self.old_split.as_ref()))?,"actual owner policy or split changed");
  let next=serde_json::to_vec(&self.next)?;ensure!(next.len() as u64<=MAX_BYTES,"management policy exceeds bound");
  // Existing state authority and row only. Split raw bytes are untouched.
  ensure!(tx.execute("UPDATE processor_policy_bundle SET policy=?1 WHERE id=1",[next])?==1,"management policy row absent");
  let readback=read_bundle(tx)?;
  ensure!(serde_json::to_vec(&(readback.0.as_ref(),readback.1.as_ref()))?==serde_json::to_vec(&(Some(&self.next),self.old_split.as_ref()))?,"management policy readback differs");Ok(())
 }
}

#[cfg(windows)]
fn require_inactive_checksum_evidence(conn:&Connection,w:&cloudsync_base::model::Workspace)->Result<()>{
    require_no_seed_evidence(conn,&w.state)?;
    ensure!(!present(&crate::direct_s3_route_config::DirectS3RouteConfig::config_path(&w.state))?
      &&!present(&w.state.join(crate::direct_s3_route_config::DIRECT_S3_ROUTE_STATE_DIR))?,
      "existing packed route evidence requires explicit projection intent");
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,
      "prior legacy policy evidence requires migration");
    Ok(())
}
#[cfg(windows)]
pub fn inspect_inactive_checksum_evidence(w:&cloudsync_base::model::Workspace,old:&ExplorerProcessorPolicyConfig,split:Option<&LargeFileSplitPolicyV2>)->Result<()>{
    with_owned_state_scope(w,|dir,scope|{
        let(_,())=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            require_inactive_checksum_evidence(tx,w)?;
            let current=read_bundle(tx)?;
            ensure!(serde_json::to_vec(&(current.0.as_ref(),current.1.as_ref()))?==serde_json::to_vec(&(Some(old),split))?,"current checksum preference observation changed");
            Ok(())
        })?;
        Ok(())
    })
}
/// Explicit owner editing of a future split checksum preference *before*
/// any packed route/catalog or history/recycle authority exists. No file
/// publication, external configuration rewrite or processor activation.
#[cfg(windows)]
pub fn commit_inactive_checksum_preference(w:&cloudsync_base::model::Workspace,
 old:&ExplorerProcessorPolicyConfig,old_split:Option<&LargeFileSplitPolicyV2>,requested:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility,
 check:impl Fn()->Result<()>)->Result<(ExplorerProcessorPolicyConfig,LargeFileSplitPolicyV2)>{
    use cloudsync_formats::large_file_chunk_policy::{SplitSettingV2,ExternalHashCompatibility};
    w.require_exclusive_owner()?;w.verify()?;
    ensure!(!old.policy.history_enabled()&&old.policy.recycle_enabled()!=Some(true),"active management policy requires full stamp restatement");
    let require_route_absent=||->Result<()>{
        ensure!(!present(&crate::direct_s3_route_config::DirectS3RouteConfig::config_path(&w.state))?
         &&!present(&w.state.join(crate::direct_s3_route_config::DIRECT_S3_ROUTE_STATE_DIR))?,"existing packed route evidence requires explicit projection intent");
        Ok(())
    };
    require_route_absent()?;check()?;
    let mut conn=open_owned_workspace_state(w,false)?.context("existing split policy authority absent")?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    require_inactive_checksum_evidence(&tx,w)?;
    let current=read_bundle(&tx)?;
    verify_binding(current.0.as_ref(),current.1.as_ref(),Some(old.policy.binding()))?;
    ensure!(serde_json::to_vec(&(current.0.as_ref(),current.1.as_ref()))?==serde_json::to_vec(&(Some(old),old_split))?,"actual policy pair changed");
    let previous=old_split.map_or(ExternalHashCompatibility::Off,LargeFileSplitPolicyV2::checksum_compatibility);
    let rev=old_split.map_or(0,LargeFileSplitPolicyV2::revision);
    // Explicit migration from no split row records even Off. A no-change
    // existing row returns the exact current generation without a write.
    if old_split.is_some()&&previous==requested{
        require_route_absent()?;check()?;w.verify()?;tx.commit()?;
        return Ok((old.clone(),old_split.unwrap().clone()))
    }
    let next=ExplorerProcessorPolicyConfig{policy:old.policy.clone(),policy_digest:old.policy_digest.clone(),key_ready:old.key_ready,
        control_generation:old.control_generation.checked_add(1).context("owner generation exhausted")?};validate(&next)?;
    let split=if let Some(previous)=old_split{previous.checksum_change_draft(requested)?}else{
        LargeFileSplitPolicyV2::new(old.policy.binding().clone(),rev.checked_add(1).context("split revision exhausted")?,SplitSettingV2::Off,vec![])?.with_checksum_compatibility_draft(requested)
    };
    let p=serde_json::to_vec(&next)?;let s=serde_json::to_vec(&split)?;
    ensure!(p.len()as u64<=MAX_BYTES&&s.len()as u64<=MAX_BYTES,"checksum policy exceeds bound");
    ensure!(tx.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",rusqlite::params![p,s])?==1,"policy authority row absent");
    let readback=read_bundle(&tx)?;
    ensure!(serde_json::to_vec(&(readback.0.as_ref(),readback.1.as_ref()))?==serde_json::to_vec(&(Some(&next),Some(&split)))?,"checksum policy readback differs");
    require_route_absent()?;check()?;w.verify()?;tx.commit()?;
    // A postcommit config drift or route appearance is unknown, never
    // rollback/replay a durable generation.
    require_route_absent()?;check()?;w.verify()?;Ok((next,split))
}

/// Existing active route read-only policy evidence. Actual P6 catalog and
/// exact route/file/remote owner proof are independently held by caller.
#[cfg(windows)]
pub fn inspect_active_checksum_projection_evidence(w:&cloudsync_base::model::Workspace,old:&ExplorerProcessorPolicyConfig,split:&LargeFileSplitPolicyV2)->Result<()>{
    ensure!(!old.policy.history_enabled()&&old.policy.recycle_enabled()!=Some(true),"active management stamps require exact restatement");
    with_owned_state_scope(w,|dir,scope|{
        let(_,())=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            require_no_seed_evidence(tx,&w.state)?;
            ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,"legacy policy evidence requires migration");
            let current=read_bundle(tx)?;
            ensure!(serde_json::to_vec(&(current.0.as_ref(),current.1.as_ref()))?==serde_json::to_vec(&(Some(old),Some(split)))?,"current active checksum projection observation changed");
            Ok(())
        })?;
        Ok(())
    })
}
fn checksum_projection_digest(p:&ExplorerProcessorPolicyConfig,s:&LargeFileSplitPolicyV2)->Result<String>{
    Ok(blake3::hash(&serde_json::to_vec(&(p,s))?).to_hex().to_string())
}
fn checksum_projection_next(old:&ExplorerProcessorPolicyConfig,split:&LargeFileSplitPolicyV2,
 requested:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility)->Result<(ExplorerProcessorPolicyConfig,LargeFileSplitPolicyV2)>{
    ensure!(!old.policy.history_enabled()&&old.policy.recycle_enabled()!=Some(true),"active management stamps require exact restatement; checksum route edit held");
    verify_binding(Some(old),Some(split),Some(old.policy.binding()))?;
    let next=ExplorerProcessorPolicyConfig{policy:old.policy.clone(),policy_digest:old.policy_digest.clone(),key_ready:old.key_ready,
        control_generation:old.control_generation.checked_add(1).context("owner generation exhausted")?};
    validate(&next)?;
    Ok((next,split.checksum_change_draft(requested)?))
}
/// Build only a checksum-mode projection change. Actual owner adapter
/// independently supplies the exact existing route/file/native proof.
#[cfg(windows)]
pub(crate) fn prepare_external_checksum_projection(old:&ExplorerProcessorPolicyConfig,split:&LargeFileSplitPolicyV2,
 requested:cloudsync_formats::large_file_chunk_policy::ExternalHashCompatibility)->Result<(crate::external_config_edit::ChecksumProjectionTransition,LargeFileSplitPolicyV2)>{
    let(next,changed)=checksum_projection_next(old,split,requested)?;
    let c=crate::external_config_edit::ChecksumProjectionTransition{
        old_digest:checksum_projection_digest(old,split)?,new_digest:checksum_projection_digest(&next,&changed)?,
        old_generation:old.control_generation,old_split_revision:split.revision(),requested};
    Ok((c,changed))
}
fn verify_external_checksum_projection_inner(conn:&Connection,c:&crate::external_config_edit::ChecksumProjectionTransition)->Result<(ExplorerProcessorPolicyConfig,LargeFileSplitPolicyV2)>{
    // Only the already exact pending operation may inspect raw policy rows.
    // Management roots/old unknown operations are not part of this narrow update.
    crate::remote_history_journal::require_no_remote_management_evidence_for_policy_seed(conn)?;
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|r|r.get::<_,bool>(0))?,"legacy policy evidence requires migration");
    let(old,split)=read_bundle_raw(conn)?;
    let old=old.context("checksum projection lost old policy")?;let split=split.context("checksum projection lost old split")?;
    ensure!(old.control_generation==c.old_generation&&split.revision()==c.old_split_revision&&checksum_projection_digest(&old,&split)?==c.old_digest,
        "exact checksum projection base changed; pending retained");
    let(next,changed)=checksum_projection_next(&old,&split,c.requested)?;
    ensure!(checksum_projection_digest(&next,&changed)?==c.new_digest,"exact checksum projection result differs");
    Ok((next,changed))
}
pub(crate) fn verify_external_checksum_projection(conn:&Connection,c:&crate::external_config_edit::ChecksumProjectionTransition)->Result<()>{
    ensure!(!conn.is_autocommit(),"checksum projection requires actual receipt transaction");
    verify_external_checksum_projection_inner(conn,c).map(|_|())
}
pub(crate) fn apply_external_checksum_projection(conn:&Connection,c:&crate::external_config_edit::ChecksumProjectionTransition)->Result<()>{
    ensure!(!conn.is_autocommit(),"checksum projection requires actual receipt transaction");
    let(next,changed)=verify_external_checksum_projection_inner(conn,c)?;
    let p=serde_json::to_vec(&next)?;let s=serde_json::to_vec(&changed)?;
    ensure!(p.len()as u64<=MAX_BYTES&&s.len()as u64<=MAX_BYTES,"checksum projection exceeds policy bound");
    ensure!(conn.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",rusqlite::params![p,s])?==1,"checksum projection policy row absent");
    let(p,s)=read_bundle_raw(conn)?;
    ensure!(checksum_projection_digest(&p.context("checksum policy readback absent")?,&s.context("checksum split readback absent")?)?==c.new_digest,"checksum projection readback differs");
    Ok(())
}

/// Old rows must be genuinely present and ordinary, not fabricated defaults.
/// Caller additionally qualifies actual owner, index/route absence and target.
pub(crate) fn fresh_route_bundle_digest(p:&ExplorerProcessorPolicyConfig,s:&LargeFileSplitPolicyV2)->Result<String>{
    checksum_projection_digest(p,s)
}
fn fresh_route_base(conn:&Connection,r:&crate::external_config_edit::FreshRouteReservation)->Result<(ExplorerProcessorPolicyConfig,LargeFileSplitPolicyV2)>{
    ensure!(!conn.is_autocommit(),"fresh route projection requires actual receipt transaction");
    crate::remote_history_journal::require_no_remote_management_evidence_for_policy_seed(conn)?;
    ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM processor_legacy_import)",[],|row|row.get::<_,bool>(0))?,"legacy policy retained");
    let (old,split)=read_bundle_raw(conn)?;
    let old=old.context("fresh route policy absent")?;
    let split=split.context("fresh route split absent")?;
    verify_binding(Some(&old),Some(&split),Some(old.policy.binding()))?;
    ensure!(old.control_generation==r.old_generation&&fresh_route_bundle_digest(&old,&split)?==r.old_bundle
        &&!old.policy.history_enabled()&&old.policy.recycle_enabled()!=Some(true)
        &&old.policy.default_effective()==Default::default()&&old.policy.rules().is_empty()
        &&split.default_setting()==cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off&&split.rules().is_empty(),
        "fresh route base changed or nonordinary; existing layout must be retained");
    Ok((old,split))
}
pub(crate) fn verify_fresh_route_base(conn:&Connection,r:&crate::external_config_edit::FreshRouteReservation)->Result<()>{
    fresh_route_base(conn,r).map(|_|())
}
pub fn draft_fresh_route_projection(old:&ExplorerProcessorPolicyConfig,split:&LargeFileSplitPolicyV2,
    requested_policy:&Policy,requested_split:&LargeFileSplitPolicyV2,key_ready:bool)->Result<(ExplorerProcessorPolicyConfig,LargeFileSplitPolicyV2)>{
    let policy=if old.policy.default_effective()==requested_policy.default_effective()&&old.policy.rules()==requested_policy.rules(){old.policy.clone()}else{
        old.policy.transform_rules_draft(requested_policy.default_effective(),requested_policy.rules().to_vec())?
            .materialize_owner_revision(old.policy.revision().checked_add(1).context("processor revision exhausted")?)?
    };
    let next_split=if split.default_setting()==requested_split.default_setting()&&split.rules()==requested_split.rules(){split.clone()}else{
        LargeFileSplitPolicyV2::new(split.binding().clone(),split.revision().checked_add(1).context("split revision exhausted")?,
            requested_split.default_setting(),requested_split.rules().to_vec())?.with_checksum_compatibility_draft(split.checksum_compatibility())
    };
    let next=ExplorerProcessorPolicyConfig{
        policy_digest:ManagedWriteRecipe::policy_digest(&policy)?,
        policy,key_ready,control_generation:old.control_generation.checked_add(1).context("owner generation exhausted")?,
    };
    validate(&next)?;
    Ok((next,next_split))
}
pub(crate) fn apply_fresh_route_projection(conn:&Connection,r:&crate::external_config_edit::FreshRouteReservation,
    next:&ExplorerProcessorPolicyConfig,split:&LargeFileSplitPolicyV2)->Result<()>{
    let(old,old_split)=fresh_route_base(conn,r)?;
    let (want,want_split)=draft_fresh_route_projection(&old,&old_split,&next.policy,split,next.key_ready)?;
    ensure!(fresh_route_bundle_digest(&want,&want_split)?==r.new_bundle
        &&fresh_route_bundle_digest(next,split)?==r.new_bundle,
        "fresh route policy projection differs from exact reserved result");
    let p=serde_json::to_vec(next)?;let s=serde_json::to_vec(split)?;
    ensure!(p.len()as u64<=MAX_BYTES&&s.len()as u64<=MAX_BYTES,"fresh route policy exceeds bound");
    ensure!(conn.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",rusqlite::params![p,s])?==1,"fresh route policy row lost");
    let (p,s)=read_bundle_raw(conn)?;
    ensure!(fresh_route_bundle_digest(&p.context("fresh route policy readback absent")?,&s.context("fresh route split readback absent")?)?==r.new_bundle,"fresh route policy readback differs");
    Ok(())
}

pub fn load_pair(dir:&Path)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
    let Some(conn)=policy_db(dir,None,false,false)?else{return Ok((None,None))};
    read_bundle(&conn)
}
/// Actual owner explicitly supplies physical workspace/route binding and
/// may import known legacy inputs; no automatic migration in a default reader.
pub fn load_pair_for_owner(dir:&Path,owner:&Binding)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
    // If there is no authority or old evidence, leave the workspace entirely
    // untouched until the first actual save.
    let Some(conn)=policy_db(dir,Some(owner),true,false)?else{return Ok((None,None))};
    read_bundle(&conn)
}
pub fn load_verified_explorer_processor_policy(dir:&Path)->Result<Option<ExplorerProcessorPolicyConfig>>{Ok(load_pair(dir)?.0)}
pub fn save_pair(dir:&Path,policy:Policy,generation:u64,key_ready:bool,split:Option<&LargeFileSplitPolicyV2>)->Result<PathBuf>{
    let owner=policy.binding().clone();
    let digest=ManagedWriteRecipe::policy_digest(&policy).map_err(|e|anyhow::anyhow!("compute processor policy digest: {e}"))?;
    let cfg=ExplorerProcessorPolicyConfig{policy,policy_digest:digest,control_generation:generation,key_ready};validate(&cfg)?;
    let raw=serde_json::to_vec(&cfg)?;ensure!(raw.len() as u64<=MAX_BYTES,"policy exceeds bound");
    let mut conn=policy_db(dir,Some(&owner),true,true)?.context("state database unavailable")?;
    let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (old,old_split)=read_bundle(&tx)?;
    verify_binding(old.as_ref(),old_split.as_ref(),Some(&owner))?;
    let next_split=split.or(old_split.as_ref());verify_binding(Some(&cfg),next_split,Some(&owner))?;
    check_pair(Some(&cfg),next_split)?;
    let raw_split=next_split.map(serde_json::to_vec).transpose()?;
    ensure!(raw_split.as_ref().is_none_or(|v|v.len() as u64<=MAX_BYTES),"split exceeds bound");
    if let Some(previous)=old.as_ref(){
        let previous_raw=serde_json::to_vec(&(previous,old_split.as_ref()))?;
        let new_raw=serde_json::to_vec(&(&cfg,next_split))?;
        if previous_raw==new_raw {tx.commit()?;return Ok(dir.join(cloudsync_workspace_state::DATABASE_FILE))}
        ensure!(cfg.control_generation==previous.control_generation.checked_add(1).context("control generation exhausted")?
            &&cfg.policy.revision()>=previous.policy.revision()
            &&next_split.map_or(0,|s|s.revision())>=old_split.as_ref().map_or(0,|s|s.revision()),
            "stale/regressing processor policy generation");
    }
    crate::remote_history_journal::require_no_retained_history_policy_writer(&tx)?;
    ensure!(tx.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",
        rusqlite::params![raw,raw_split])?==1,"policy row missing");
    tx.commit()?;Ok(dir.join(cloudsync_workspace_state::DATABASE_FILE))
}
#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::{allow_roots::Binding,processor_policy::Effective};
    fn fixture_policy(binding:Binding,revision:u64)->Policy{
        serde_json::from_value(serde_json::json!({"binding":binding,"revision":revision,"default":Effective::default(),"rules":[]})).unwrap()
    }
    #[cfg(windows)]
    #[test] fn actual_owned_inactive_retention_cas_preserves_content_and_prior_evidence()->Result<()>{
        use crate::owner_control_ipc::ManagementPolicyChange;
        let d=tempfile::tempdir()?;let root=d.path().join("root");fs::create_dir(&root)?;
        let state=d.path().join("state");let w=cloudsync_base::model::Workspace::open(&root,&state)?;
        let binding=Binding::new("direct","synthetic-instance","synthetic-root").unwrap();
        let policy=fixture_policy(binding.clone(),3);let split=LargeFileSplitPolicyV2::off(binding);
        save_pair(&w.state,policy,5,false,Some(&split))?;
        let conn=open_owned_workspace_state(&w,false)?.context("fixture existing authority")?;
        let(old,old_split)=read_bundle(&conn)?;let old=old.context("fixture old policy")?;drop(conn);
        let draft=InitialManagementPolicyDraft::prepare(old.clone(),old_split,ManagementPolicyChange::ConfigureInactiveHistoryRetention{max_versions:Some(7)},(5,3,split.revision()))?;
        draft.commit_inactive_retention(&w,[1;32],[2;32])?;
        assert!(draft.commit_inactive_retention(&w,[1;32],[2;32]).is_err());
        let conn=open_owned_workspace_state(&w,false)?.context("fixture existing authority")?;
        let(next,next_split)=read_bundle(&conn)?;let next=next.context("fixture next policy")?;
        assert_eq!(next.control_generation,6);assert_eq!(next.policy.revision(),3);
        assert_eq!(next.policy.history_max_versions(),Some(7));assert!(!next.policy.history_enabled());
        assert_eq!(next.policy.recycle_enabled(),old.policy.recycle_enabled());
        assert_eq!(next.policy.recycle_strategy(),old.policy.recycle_strategy());assert_eq!(next_split.as_ref(),Some(&split));
        let next_draft=InitialManagementPolicyDraft::prepare(next,next_split,ManagementPolicyChange::ConfigureInactiveRecycleRetention{retention:cloudsync_base::remote_recycle::RecycleRetention{days:Some(14),max_bytes:None}},(6,3,split.revision()))?;
        conn.execute_batch("CREATE TABLE remote_owned_capability_probe (orphan INTEGER)")?;drop(conn);
        assert!(next_draft.commit_inactive_retention(&w,[1;32],[2;32]).is_err());
        let conn=open_owned_workspace_state(&w,false)?.context("fixture existing authority")?;
        assert_eq!(read_bundle(&conn)?.0.unwrap().control_generation,6);Ok(())
    }
    #[cfg(windows)]
    #[test] fn initial_management_draft_preserves_content_and_stale_cas_holds()->Result<()>{
        use crate::owner_control_ipc::ManagementPolicyChange;
        let d=tempfile::tempdir()?;let binding=Binding::new("direct","synthetic-epoch","synthetic-root").unwrap();
        let policy=fixture_policy(binding.clone(),3);
        save_pair(d.path(),policy,5,false,None)?;
        let mut conn=policy_db(d.path(),Some(&binding),false,false)?.context("actual fixture state")?;
        let(old,split)=read_bundle(&conn)?;let old=old.context("fixture policy")?;
        let draft=InitialManagementPolicyDraft::prepare(old.clone(),split,ManagementPolicyChange::History{enabled:true,max_versions:Some(5)},(5,3,0))?;
        assert_eq!(draft.next().policy.revision(),3);assert_eq!(draft.next().control_generation,6);
        assert_ne!(draft.next().policy_digest,draft.current().policy_digest);
        assert!(draft.next().policy.history_enabled());
        assert_eq!(draft.next().policy.recycle_enabled(),draft.current().policy.recycle_enabled());
        let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        draft.compare_swap_in_tx(&tx,[1;32],[2;32])?;tx.commit()?;
        let tx=conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        assert!(draft.compare_swap_in_tx(&tx,[1;32],[2;32]).is_err());tx.rollback()?;
        let(actual,_)=read_bundle(&conn)?;assert_eq!(actual.unwrap().control_generation,6);
        Ok(())
    }
    #[test] fn owner_scoped_state_dispatch_is_noncreating_and_rejects_shared() -> Result<()> {
        let d=tempfile::tempdir()?;
        let root=d.path().join("root");fs::create_dir(&root)?;
        let state=d.path().join("state");
        let w=cloudsync_base::model::Workspace::open(&root,&state)?;
        assert!(open_owned_workspace_state(&w,false)?.is_none());
        assert!(!w.state.join(cloudsync_workspace_state::DATABASE_FILE).exists());
        let orphan=w.state.join(".cloudsync-state-init-AbCd12.sqlite");
        fs::write(&orphan,b"unknown candidate")?;
        // Both wait two seconds for another first start.
        std::thread::scope(|s|{
            let other=s.spawn(||open_owned_workspace_state(&w,false).is_err());
            assert!(open_owned_workspace_state(&w,true).is_err());assert!(other.join().unwrap());
        });
        assert_eq!(fs::read(&orphan)?,b"unknown candidate");
        assert!(!w.state.join(cloudsync_workspace_state::AUTHORITY_WITNESS).exists());
        fs::remove_file(orphan)?;
        let mut c=open_owned_workspace_state(&w,true)?.context("explicit creation missing")?;
        cloudsync_workspace_state::ensure_schema(&mut c,"scope_fixture",1,|tx|{
            tx.execute_batch("CREATE TABLE scope_fixture(value TEXT); INSERT INTO scope_fixture VALUES('kept');")?;Ok(())
        })?;
        drop(c);
        let c=open_owned_workspace_state(&w,false)?.context("existing authority missing")?;
        assert_eq!(c.query_row("SELECT value FROM scope_fixture",[],|r|r.get::<_,String>(0))?,"kept");drop(c);
        let shared=cloudsync_base::model::Workspace::open_shared(&root,&state)?;
        assert!(open_owned_workspace_state(&shared,true).is_err());
        assert!(open_owned_workspace_state(&shared,false).is_err());
        assert!(with_owned_state_scope(&shared,|_,_|Ok(())).is_err());
        Ok(())
    }
    #[test] fn policy_load_never_bypasses_orphan_state_authority() -> Result<()> {
        let d=tempfile::tempdir()?;
        let binding=Binding::new("test","state","root").unwrap();
        let absent=d.path().join("absent");
        assert!(load_pair(&absent)?.0.is_none());
        assert!(load_pair_for_owner(&absent,&binding)?.0.is_none());
        assert!(!absent.exists());
        for leaf in [".cloudsync-state-init-AbCd12.sqlite","state.db-wal"] {
            let evidence=d.path().join(leaf);
            fs::write(&evidence,b"unknown fixture")?;
            assert!(load_pair(d.path()).is_err());
            assert!(load_pair_for_owner(d.path(),&binding).is_err());
            assert_eq!(fs::read(&evidence)?,b"unknown fixture");
            assert!(!d.path().join(cloudsync_workspace_state::DATABASE_FILE).exists());
            assert!(!d.path().join(cloudsync_workspace_state::AUTHORITY_WITNESS).exists());
            fs::remove_file(evidence)?;
        }
        assert!(load_pair_for_owner(d.path(),&binding)?.0.is_none());
        assert_eq!(fs::read_dir(d.path())?.count(),0);
        Ok(())
    }
    #[test] fn one_state_db_atomic_policy_and_split() -> Result<()> {
        let dir=tempfile::tempdir()?;
        assert!(load_pair(dir.path())?.0.is_none());assert!(!dir.path().join(cloudsync_workspace_state::DATABASE_FILE).exists());
        let binding=Binding::new("test","state","root").unwrap();let p=fixture_policy(binding.clone(),1);let split=LargeFileSplitPolicyV2::off(binding.clone());
        save_pair(dir.path(),p,1,false,Some(&split))?;
        let (p,s)=load_pair(dir.path())?;assert_eq!(p.unwrap().control_generation,1);assert_eq!(s.unwrap(),split);
        let other=LargeFileSplitPolicyV2::off(Binding::new("test","other","root").unwrap());
        assert!(save_pair(dir.path(),fixture_policy(binding,2),2,false,Some(&other)).is_err());
        let (p,s)=load_pair(dir.path())?;assert_eq!(p.unwrap().control_generation,1);assert_eq!(s.unwrap(),split);assert!(!dir.path().join(OLD_POLICY).exists()&&!dir.path().join(OLD_SPLIT).exists());Ok(())
    }
    #[test] fn policy_generation_cas_and_missing_authority_hold() -> Result<()> {
        let dir=tempfile::tempdir()?;let b=Binding::new("test","state","root").unwrap();
        let p1=fixture_policy(b.clone(),1);let split=LargeFileSplitPolicyV2::off(b.clone());
        save_pair(dir.path(),p1.clone(),1,false,Some(&split))?;
        save_pair(dir.path(),p1,1,false,Some(&split))?; // exact idempotent
        save_pair(dir.path(),fixture_policy(b.clone(),2),2,true,Some(&split))?;
        assert!(save_pair(dir.path(),fixture_policy(b.clone(),2),2,false,Some(&split)).is_err());
        assert!(save_pair(dir.path(),fixture_policy(b.clone(),1),3,false,Some(&split)).is_err());
        assert_eq!(load_pair(dir.path())?.0.unwrap().control_generation,2);
        fs::remove_file(dir.path().join(cloudsync_workspace_state::DATABASE_FILE))?;
        assert!(load_pair(dir.path()).is_err());
        assert!(save_pair(dir.path(),fixture_policy(b,3),3,false,Some(&split)).is_err());
        assert!(!dir.path().join(cloudsync_workspace_state::DATABASE_FILE).exists());Ok(())
    }
    #[test] fn migrate_legacy_exact_pair_once() -> Result<()> {
        let dir=tempfile::tempdir()?;
        #[cfg(unix)] crate::owned_removal::require_capable(dir.path());
        let b=Binding::new("test","state","root").unwrap();let policy=fixture_policy(b.clone(),1);let split=LargeFileSplitPolicyV2::off(b.clone());
        let config=ExplorerProcessorPolicyConfig{policy_digest:ManagedWriteRecipe::policy_digest(&policy).unwrap(),policy,control_generation:1,key_ready:false};
        fs::write(dir.path().join(OLD_POLICY),serde_json::to_vec(&config)?)?;fs::write(dir.path().join(OLD_SPLIT),serde_json::to_vec(&split)?)?;
        let (p,s)=load_pair_for_owner(dir.path(),&b)?;assert_eq!(p.unwrap().control_generation,1);assert_eq!(s.unwrap(),split);
        assert!(!dir.path().join(OLD_POLICY).exists()&&!dir.path().join(OLD_SPLIT).exists());
        save_pair(dir.path(),fixture_policy(b,2),2,true,Some(&split))?;
        assert_eq!(load_pair(dir.path())?.0.unwrap().control_generation,2);
        // Old format is never read as live policy after the migration.
        fs::write(dir.path().join(OLD_POLICY),b"foreign-old-writer")?;assert!(load_pair(dir.path()).is_err());Ok(())
    }
}