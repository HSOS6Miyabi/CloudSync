//! Internal processor policy snapshots share the durable workspace state DB.
//! The old JSON files are migration inputs only, never an active fallback.
use anyhow::{ensure,Context,Result};
use rusqlite::{Connection,OptionalExtension,TransactionBehavior};
use serde::{Serialize,Deserialize};
use std::{fs,io::{Read,Seek,SeekFrom},path::{Path,PathBuf},sync::Arc};
use crate::allow_roots::Binding;
use crate::{processor_policy::{Policy,ManagedWriteRecipe},large_file_chunk_policy::LargeFileSplitPolicyV2};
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
pub(crate) type StateProof=Arc<dyn Fn(&Path,&fs::File,bool)->Result<()>+Send+Sync>;
fn present(path:&Path)->Result<bool>{match fs::symlink_metadata(path){
    Ok(_)=>Ok(true),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}}
/// The SDK never infers an exemption from a path substring. This adapter
/// supplies the exact, already-registered internal owner and held local-only
/// exclusion witness; standalone/external index opens remain strict.
pub(crate) fn owned_state_scope_supplier(dir:&Path)->Result<Option<StateProof>>{
    #[cfg(windows)]{
        let Some(work)=dir.parent() else{return Ok(None)};
        let Some(root)=work.parent() else{return Ok(None)};
        if dir.file_name().and_then(|v|v.to_str())!=Some(crate::model::INTERNAL_INDEX)
            ||work.file_name().and_then(|v|v.to_str())!=Some(crate::model::WORK){return Ok(None)}
        let root=root.canonicalize()?;
        let expected=root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        ensure!(dir.canonicalize()?==expected,"internal state actual path differs");
        if !crate::cloud::owned_root(&root)?{return Ok(None)}
        let (state,internal)=crate::model::prepare_state_directory(&root,&expected,false)?;
        ensure!(internal&&state==expected,"internal state owner marker unavailable");
        let w=crate::model::Workspace::open_shared(&root,&state)?;
        let proof:StateProof=Arc::new(move|path,held,directory|{
            w.verify()?;
            let (actual,internal)=crate::model::prepare_state_directory(&w.root,&w.state,false)?;
            ensure!(internal&&actual==w.state&&crate::cloud::owned_root(&w.root)?,"state root/marker changed");
            let actual_path=path.canonicalize()?;
            ensure!(if directory{actual_path==w.state}else{actual_path.parent()==Some(w.state.as_path())},
                "foreign state exclusion");
            crate::model::ordinary_handle_identity(held,directory)?;
            crate::managed_local_security::locked_path_matches(held,path)?;
            if crate::cloud::is_local_excluded_handle(held){return Ok(())}
            // Native CF may create a regular resident UNPINNED child before
            // its own placeholder exclusion is applied. A positive proof is
            // the already-qualified held immediate parent (or its exact work
            // parent if state directory itself was such a regular child).
            fn ordinary_unpinned(f:&fs::File)->Result<bool>{
                use std::os::windows::io::AsRawHandle;
                use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FILE_ATTRIBUTE_TAG_INFO,FileAttributeTagInfo};
                let mut i:FILE_ATTRIBUTE_TAG_INFO=unsafe{std::mem::zeroed()};
                ensure!(unsafe{GetFileInformationByHandleEx(f.as_raw_handle() as _,FileAttributeTagInfo,
                    (&mut i as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32)}!=0,
                    "owned inherited state metadata unavailable");
                Ok(i.ReparseTag==0&&i.FileAttributes&0x100000!=0&&i.FileAttributes&(0x400|0x40|0x1000|0x40000|0x400000)==0)
            }
            ensure!(ordinary_unpinned(held)?,"state object not exact local exclusion");
            let parent=if directory{&w.work}else{&w.state};
            let parent_lease=crate::model::ordinary_directory_lease(parent)?;
            crate::managed_local_security::locked_path_matches(&parent_lease,parent)?;
            w.verify()?;
            if crate::cloud::is_local_excluded_handle(&parent_lease){return Ok(())}
            ensure!(!directory&&ordinary_unpinned(&parent_lease)?,
                "state parent not positive local exclusion");
            let work_lease=crate::model::ordinary_directory_lease(&w.work)?;
            crate::managed_local_security::locked_path_matches(&work_lease,&w.work)?;
            w.verify()?;
            ensure!(crate::cloud::is_local_excluded_handle(&work_lease),
                "state work parent not positive local exclusion");
            Ok(())
        });
        Ok(Some(proof))
    }
    #[cfg(not(windows))]{let _=dir;Ok(None)}
}
fn scope<'a>(dir:&'a Path, proof:Option<&'a StateProof>)->Result<Option<cloudsync_workspace_state::LocalExcludedScope<'a>>>{
    proof.map(|p|cloudsync_workspace_state::LocalExcludedScope::new(dir,p.as_ref())).transpose()
}
/// Application-owned state operations share one exact CF/local directory scope.
/// A shared workspace reader cannot authorize migration, creation or recovery.
/// The SDK remains the only low-level authority opener/initializer.
pub(crate) fn with_owned_state_scope<T>(
    w:&crate::model::Workspace,
    callback:impl FnOnce(&Path,Option<&cloudsync_workspace_state::LocalExcludedScope<'_>>)->Result<T>,
)->Result<T>{
    w.require_exclusive_owner()?;
    let proof=owned_state_scope_supplier(&w.state)?;
    let scope=scope(&w.state,proof.as_ref())?;
    let result=callback(&w.state,scope.as_ref())?;
    w.verify()?;
    Ok(result)
}
/// Only a real owner mutation may request creation. False is existing writer
/// access (possibly SQLite recovery), not a read-only inspection. Pure probes
/// use with_owned_state_scope + existing_authority_present_scoped / inspect.
pub(crate) fn open_owned_workspace_state(w:&crate::model::Workspace,create:bool)->Result<Option<Connection>>{
    with_owned_state_scope(w,|dir,scope|{
        let exists=cloudsync_workspace_state::existing_authority_present_scoped(dir,scope)?;
        if !exists&&!create{return Ok(None)}
        let c=match (exists,scope){
            (true,Some(s))=>cloudsync_workspace_state::open_existing_scoped(dir,s)?,
            (true,None)=>cloudsync_workspace_state::open_existing(dir)?,
            (false,Some(s))=>cloudsync_workspace_state::open_scoped(dir,s)?,
            (false,None)=>cloudsync_workspace_state::open(dir)?,
        };
        Ok(Some(c))
    })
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
        let id=crate::model::ordinary_handle_identity(&f,false)?;
        crate::managed_local_security::locked_path_matches(&f,path)?;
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
    crate::managed_local_security::locked_path_matches(file,old)?;
    crate::managed_local_security::rename_locked(file,retired)?;
    ensure!(crate::model::ordinary_handle_identity(file,false)?==physical,"retired physical identity changed");Ok(())
}
#[cfg(windows)]
fn delete_legacy(file:&fs::File,retired:&Path,_physical:&str,_digest:&str)->Result<()>{
    crate::managed_local_security::locked_path_matches(file,retired)?;
    crate::managed_local_security::delete_locked(file)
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
        ensure!(known_legacy_name(&name)&&crate::model::valid_hash(&digest)&&!physical.is_empty()&&(0..=2).contains(&phase),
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
                    drop(file);crate::model::sync_dir(dir)?;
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
            crate::model::sync_dir(dir)?;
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
    let version:Option<i64>=conn.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    if version.is_none()&&!create {
        ensure!(!legacy,"legacy policy requires actual owner migration");return Ok(None)
    }
    if version.is_none()&&!legacy&&!initialize_empty{return Ok(None)}
    // Schema 1 receipts without physical provenance cannot be automatically
    // cleaned or treated as fresh; qualification/migration is explicit.
    cloudsync_workspace_state::ensure_schema(&mut conn,MODULE,2,|tx|{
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
            ensure!(known_legacy_name(&name)&&crate::model::valid_hash(&digest)&&!physical.is_empty()&&phase==2,
                "legacy policy retirement pending; owner must settle");
            ensure!(!present(&dir.join(retired_name(&name,&digest)))?,"retired policy name reappeared");
        }
    }
    Ok(Some(conn))
}
/// Owner observation never starts a writer connection, imports legacy bytes,
/// initializes a module, or creates WAL/SHM siblings. The SDK handles both
/// active WAL and checkpointed authority with its native physical proof.
#[cfg(windows)]
pub(crate) fn inspect_owned_pair_readonly(w:&crate::model::Workspace,binding:&Binding)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
    with_owned_state_scope(w,|dir,scope|{
        ensure!(!present(&dir.join(OLD_POLICY))?&&!present(&dir.join(OLD_SPLIT))?,"legacy processor policy retained; explicit owner migration required");
        let (_,pair)=cloudsync_workspace_state::inspect_live_or_checkpointed_authority_scoped(dir,scope,|tx,_|{
            crate::external_config_edit::require_settled(tx)?;
            let version:Option<i64>=tx.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
            if version.is_none(){
                ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name IN ('processor_policy_bundle','processor_legacy_import'))",[],|r|r.get::<_,bool>(0))?,"orphan processor policy evidence; HOLD");
                // Without the actual initial-evidence fence a missing module is
                // not an observed empty policy. Explicit seed uses that fence.
                anyhow::bail!("processor policy module absent; no qualified empty observation yet")
            }
            ensure!(version==Some(2),"processor policy schema unavailable");
            let pair=read_bundle(tx)?;verify_binding(pair.0.as_ref(),pair.1.as_ref(),Some(binding))?;
            let mut q=tx.prepare("SELECT name,digest,physical_id,phase FROM processor_legacy_import")?;let mut rows=q.query([])?;
            while let Some(row)=rows.next()?{
                let name:String=row.get(0)?;let digest:String=row.get(1)?;let physical:String=row.get(2)?;let phase:i64=row.get(3)?;
                ensure!(known_legacy_name(&name)&&crate::model::valid_hash(&digest)&&!physical.is_empty()&&phase==2&&!present(&dir.join(retired_name(&name,&digest)))?,"processor legacy evidence not settled");
            }
            ensure!(pair.0.is_some(),"processor policy generation absent; no qualified empty observation yet");
            Ok(pair)
        })?;
        ensure!(!present(&dir.join(OLD_POLICY))?&&!present(&dir.join(OLD_SPLIT))?,"legacy processor policy appeared during observation");
        Ok(pair)
    })
}
pub fn load_pair(dir:&Path)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
    let Some(conn)=policy_db(dir,None,false,false)?else{return Ok((None,None))};
    read_bundle(&conn)
}
/// Actual owner explicitly supplies physical workspace/route binding and
/// may import known legacy inputs; no automatic migration in a default reader.
pub(crate) fn load_pair_for_owner(dir:&Path,owner:&Binding)->Result<(Option<ExplorerProcessorPolicyConfig>,Option<LargeFileSplitPolicyV2>)>{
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
    ensure!(tx.execute("UPDATE processor_policy_bundle SET policy=?1,split=?2 WHERE id=1",
        rusqlite::params![raw,raw_split])?==1,"policy row missing");
    tx.commit()?;Ok(dir.join(cloudsync_workspace_state::DATABASE_FILE))
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{allow_roots::Binding,processor_policy::Effective};
    fn fixture_policy(binding:Binding,revision:u64)->Policy{
        serde_json::from_value(serde_json::json!({"binding":binding,"revision":revision,"default":Effective::default(),"rules":[]})).unwrap()
    }
    #[test] fn owner_scoped_state_dispatch_is_noncreating_and_rejects_shared() -> Result<()> {
        let d=tempfile::tempdir()?;
        let root=d.path().join("root");fs::create_dir(&root)?;
        let state=d.path().join("state");
        let w=crate::model::Workspace::open(&root,&state)?;
        assert!(open_owned_workspace_state(&w,false)?.is_none());
        assert!(!w.state.join(cloudsync_workspace_state::DATABASE_FILE).exists());
        let orphan=w.state.join(".cloudsync-state-init-AbCd12.sqlite");
        fs::write(&orphan,b"unknown candidate")?;
        assert!(open_owned_workspace_state(&w,false).is_err());
        assert!(open_owned_workspace_state(&w,true).is_err());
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
        let shared=crate::model::Workspace::open_shared(&root,&state)?;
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
        let dir=tempfile::tempdir()?;let b=Binding::new("test","state","root").unwrap();let policy=fixture_policy(b.clone(),1);let split=LargeFileSplitPolicyV2::off(b.clone());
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