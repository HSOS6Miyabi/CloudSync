//! Audit separately observed original recovery. Explicit ordinary recovery requires durable qualified local evidence; no shield release or replay.
use super::{ensure, Connection, OptionalExtension, Result};
#[cfg(any(test, windows))]
use super::{params, LocalRecycleShield};
#[cfg(any(test, windows))]
use rusqlite::TransactionBehavior;

pub(super) const DDL: &str = "CREATE TABLE wps_local_restore_verified_v1(
    path TEXT PRIMARY KEY, scope TEXT NOT NULL, nonce TEXT NOT NULL UNIQUE,
    receipt_digest TEXT NOT NULL, group_id INTEGER NOT NULL, parent_id INTEGER NOT NULL,
    remote_id INTEGER NOT NULL, remote_ver INTEGER NOT NULL, remote_name TEXT NOT NULL,
    local_key TEXT NOT NULL, full_key TEXT NOT NULL, hash TEXT NOT NULL,
    size INTEGER NOT NULL, base_data TEXT NOT NULL,
    UNIQUE(scope,group_id,remote_id), UNIQUE(scope,full_key)
) WITHOUT ROWID";

// Exact independent post-restore observations supplied by an admitted owner.
// No deserializer, user configuration or unqualified restore capability.
#[cfg(any(test, windows))]
pub(super) struct RestoreEvidence {
    pub(super) path: String,
    pub(super) scope: String,
    pub(super) nonce: String,
    pub(super) receipt_digest: String,
    pub(super) group: i64,
    pub(super) parent: i64,
    pub(super) remote_id: i64,
    pub(super) remote_ver: i64,
    pub(super) remote_name: String,
    pub(super) local_key: String,
    pub(super) full_key: String,
    pub(super) hash: String,
    pub(super) size: u64,
}

pub(super) fn check_history(db: &Connection) -> Result<bool> {
    let schema: Option<(String,String)> = db.query_row(
        "SELECT type,sql FROM main.sqlite_master WHERE name='wps_local_restore_verified_v1' COLLATE NOCASE",
        [], |row| Ok((row.get(0)?,row.get(1)?))).optional()?;
    let Some((kind, sql)) = schema else {
        return Ok(false);
    };
    ensure!(
        kind == "table" && sql == DDL,
        "WPS restore history schema differs"
    );
    let mismatch: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.wps_local_restore_verified_v1 r
         LEFT JOIN main.wps_local_recycle_intent_v1 i ON i.path=r.path
         LEFT JOIN main.wps_base b ON b.path=r.path
         WHERE i.phase IS NOT 'observed-current-only' OR i.scope IS NOT r.scope
            OR i.nonce IS NOT r.nonce OR i.receipt_digest IS NOT r.receipt_digest
            OR i.group_id IS NOT r.group_id OR i.parent_id IS NOT r.parent_id
            OR i.remote_id IS NOT r.remote_id OR i.remote_ver IS NOT r.remote_ver
            OR i.remote_name IS NOT r.remote_name OR i.local_key IS NOT r.local_key
            OR i.full_key IS NOT r.full_key OR i.hash IS NOT r.hash OR i.size IS NOT r.size
            OR i.base_data IS NOT r.base_data OR b.data IS NOT r.base_data)",
        [],
        |row| row.get(0),
    )?;
    ensure!(
        !mismatch,
        "WPS restore history lost its exact intent or baseline"
    );
    Ok(true)
}

#[cfg(test)]
pub(super) fn record_verified_restore(db: &mut Connection, e: &RestoreEvidence) -> Result<()> {
    persist_restore(db, e, None, None)
}

#[cfg(any(test, windows))]
fn persist_restore(db: &mut Connection, e: &RestoreEvidence, prior_raw: Option<&str>, attempt_raw: Option<&str>) -> Result<()> {
    let sync: i64 = db.query_row("PRAGMA main.synchronous", [], |r| r.get(0))?;
    let journal: String = db.query_row("PRAGMA main.journal_mode", [], |r| r.get(0))?;
    ensure!(
        sync >= 2 && matches!(journal.as_str(), "delete" | "persist" | "truncate" | "wal"),
        "WPS restore requires durable journaling and FULL synchronous mode"
    );
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let unsafe_schema: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_master
         WHERE type='trigger' AND tbl_name='wps_local_restore_verified_v1' COLLATE NOCASE)
         OR EXISTS(SELECT 1 FROM sqlite_temp_master WHERE lower(tbl_name) IN
         ('wps_local_restore_verified_v1','wps_local_recycle_intent_v1','wps_base','wps_meta'))",
        [],
        |r| r.get(0),
    )?;
    ensure!(!unsafe_schema, "WPS restore journal shadow or trigger");
    // Validates canonical IDs, digests, nonce, binding, schema and serialized baseline.
    ensure!(
        LocalRecycleShield::load(&tx)?.active(),
        "WPS restore intent missing"
    );
    if !check_history(&tx)? {
        tx.execute_batch(DDL)?;
    }
    let written = tx.execute(
        "INSERT INTO main.wps_local_restore_verified_v1
         SELECT i.path,i.scope,i.nonce,i.receipt_digest,i.group_id,i.parent_id,
                i.remote_id,i.remote_ver,i.remote_name,i.local_key,i.full_key,i.hash,i.size,i.base_data
         FROM main.wps_local_recycle_intent_v1 i
         JOIN main.wps_base b ON b.path=i.path AND b.data=i.base_data
         WHERE i.phase='observed-current-only' AND i.path=?1 AND i.scope=?2
            AND i.nonce=?3 AND i.receipt_digest=?4 AND i.group_id=?5 AND i.parent_id=?6
            AND i.remote_id=?7 AND i.remote_ver=?8 AND i.remote_name=?9 AND i.local_key=?10
            AND i.full_key=?11 AND i.hash=?12 AND i.size=?13
            AND (?14 IS NULL OR i.base_data=?14)
            AND NOT EXISTS(SELECT 1 FROM main.wps_local_recycle_intent_v1 other
                WHERE other.path<>i.path AND (other.nonce=i.nonce OR other.full_key=i.full_key
                    OR other.local_key=i.local_key OR (other.group_id=i.group_id AND
                    (other.remote_id=i.remote_id OR (other.parent_id=i.parent_id AND other.remote_name=i.remote_name)))))",
        params![e.path,e.scope,e.nonce,e.receipt_digest,e.group,e.parent,e.remote_id,
                e.remote_ver,e.remote_name,e.local_key,e.full_key,e.hash,e.size,prior_raw])?;
    ensure!(
        written == 1,
        "WPS restore observations do not uniquely match the original object and version"
    );
    if let Some(raw)=attempt_raw{
        ensure!(tx.execute("DELETE FROM main.wps_meta WHERE key=?1 AND value=?2",params![ATTEMPT_KEY,raw])?==1,
            "WPS restore attempt changed before verified history");
    }
    tx.commit()?;
    Ok(())
}

// Only the isolated Windows fixture may supply a fresh, independently
// enumerated provider item. No lookup by display name or inferred parent.
#[cfg(all(windows, debug_assertions, feature = "owned-wps-recycle-fixture"))]
pub(super) fn audit_round_trip(
    db: &mut Connection,
    owner: &crate::wps_local_recycle_host_adapter::QualifiedLocalRecycle,
    remote: &super::WpsFile,
    nonce: &str,
    receipt_digest: &str,
) -> Result<()> {
    ensure!(
        !remote.deleted
            && remote.ftype == "file"
            && remote.fsize >= 0
            && remote.id > 0
            && remote.fver > 0
            && remote.groupid > 0
            && remote.parentid >= 0,
        "WPS restore needs a live, versioned provider file"
    );
    owner.with_restored_original(|path, scope, local_key, full_key, hash, size| {
        let raw: String = db.query_row(
            "SELECT data FROM main.wps_base WHERE path=?1 AND length(CAST(data AS BLOB))<=1048576",
            [path],
            |row| row.get(0),
        )?;
        let prior: super::Baseline = serde_json::from_str(&raw)?;
        ensure!(
            prior.remote_size == remote.fsize as u64
                && prior.fsha == remote.fsha
                && prior.fver == remote.fver
                && prior.remote_id == remote.id,
            "WPS restored remote revision differs from original"
        );
        persist_restore(
            db,
            &RestoreEvidence {
                path: path.into(),
                scope: scope.into(),
                nonce: nonce.into(),
                receipt_digest: receipt_digest.into(),
                group: remote.groupid,
                parent: remote.parentid,
                remote_id: remote.id,
                remote_ver: remote.fver,
                remote_name: remote.fname.clone(),
                local_key: local_key.into(),
                full_key,
                hash: hash.into(),
                size,
            },
            Some(&raw),
            None,
        )
    })
}

const ATTEMPT_KEY:&str="local_original_restore_attempt_v1";
#[derive(Debug,Clone,Copy,PartialEq,Eq,serde::Serialize,serde::Deserialize,Default)]
#[serde(rename_all="snake_case")]
enum RestoreOrigin{#[default] LocalObserved,TerminalTombstone}
fn local_origin(o:&RestoreOrigin)->bool{*o==RestoreOrigin::LocalObserved}
#[derive(Debug,Clone,PartialEq,Eq,serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreAttempt{path:String,scope:String,nonce:String,receipt_digest:String,baseline_digest:String,#[serde(default,skip_serializing_if="local_origin")] origin:RestoreOrigin}

fn attempt_raw(db:&Connection)->Result<Option<String>>{
    let present:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE name='wps_meta' COLLATE NOCASE)",[],|r|r.get(0))?;
    if !present{return Ok(None)}
    let mut q=db.prepare("SELECT CASE WHEN length(CAST(value AS BLOB))<=16384 THEN value END FROM main.wps_meta WHERE key=?1 LIMIT 2")?;
    let mut rows=q.query([ATTEMPT_KEY])?;
    let raw=rows.next()?.map(|r|r.get::<_,String>(0)).transpose()?;
    ensure!(rows.next()?.is_none(),"ambiguous WPS original restore attempt");Ok(raw)
}
/// Called by the existing ordinary shield reader, including restart. An
/// unknown submission must not be orphaned by an absent/replaced intent.
pub(super) fn check_attempt(db:&Connection,has_intent_table:bool)->Result<()>{
    let Some(raw)=attempt_raw(db)? else{return Ok(())};

    let a:RestoreAttempt=serde_json::from_str(&raw)?;
    ensure!(super::model::valid_path(&a.path)&&a.path.len()<=8192&&cloudsync_base::ordinary_file::valid_digest(&a.scope)&&
        a.nonce.len()==32&&a.nonce.bytes().all(|c|c.is_ascii_digit()||matches!(c,b'a'..=b'f'))&&
        cloudsync_base::ordinary_file::valid_digest(&a.receipt_digest)&&cloudsync_base::ordinary_file::valid_digest(&a.baseline_digest),
        "WPS original restore attempt shape invalid");
    if a.origin==RestoreOrigin::TerminalTombstone{
        let r=super::remote_original_receipt::get_deleted(db,&a.path)?
            .ok_or_else(||anyhow::anyhow!("orphan WPS tombstone restore attempt"))?;
        ensure!(r.scope==a.scope&&r.nonce==a.nonce&&r.digest.as_deref()==Some(a.receipt_digest.as_str())&&
            blake3::hash(r.baseline_raw.as_bytes()).to_hex().as_str()==a.baseline_digest,
            "WPS tombstone restore attempt lost exact terminal receipt");
        let occupied:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_base WHERE path=?1)",[&a.path],|r|r.get(0))?;
        ensure!(!occupied,"WPS tombstone restore baseline unexpectedly occupied");return Ok(())
    }
    ensure!(has_intent_table,"orphan WPS original restore attempt");
    let baseline:Option<String>=db.query_row("SELECT i.base_data FROM main.wps_local_recycle_intent_v1 i JOIN main.wps_base b ON i.path=b.path AND i.base_data=b.data
        WHERE i.path=?1 AND i.scope=?2 AND i.nonce=?3 AND i.receipt_digest=?4 AND i.phase='observed-current-only'",
        rusqlite::params![a.path,a.scope,a.nonce,a.receipt_digest],|r|r.get(0)).optional()?;
    ensure!(baseline.as_deref().is_some_and(|b|blake3::hash(b.as_bytes()).to_hex().as_str()==a.baseline_digest),
        "WPS original restore attempt lost exact observed intent");
    if check_history(db)?{let verified:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_local_restore_verified_v1 WHERE path=?1)",[&a.path],|r|r.get(0))?;ensure!(!verified,"WPS verified restore history still has an armed attempt");}
    Ok(())
}

#[cfg(any(test,windows))]
fn arm_attempt(db:&mut Connection,a:&RestoreAttempt)->Result<String>{
    let raw=serde_json::to_string(a)?;
    let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    ensure!(tx.path().is_some_and(|p|!p.is_empty()),"WPS restore attempt requires a persistent index");
    let sync:i64=tx.query_row("PRAGMA main.synchronous",[],|r|r.get(0))?;
    let mode:String=tx.query_row("PRAGMA main.journal_mode",[],|r|r.get(0))?;
    ensure!(sync>=2&&matches!(mode.as_str(),"delete"|"persist"|"truncate"|"wal"),"WPS original restore requires durable journaling");
    let shield=LocalRecycleShield::load(&tx)?;
    ensure!(attempt_raw(&tx)?.is_none(),"WPS original restore cannot be replayed");
    match a.origin{
        RestoreOrigin::LocalObserved=>ensure!(shield.active(),"missing local observed recycle owner"),
        RestoreOrigin::TerminalTombstone=>{
            ensure!(!shield.active(),"separate local recycle recovery pending");
            let r=super::remote_original_receipt::get_deleted(&tx,&a.path)?.ok_or_else(||anyhow::anyhow!("WPS original tombstone unavailable before arm"))?;
            super::remote_original_receipt::ensure_unoccupied(&tx,&r)?;
        }
    }
    if check_history(&tx)?{
        let prior:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_local_restore_verified_v1 WHERE path=?1)",[&a.path],|r|r.get(0))?;
        ensure!(!prior,"WPS original restore was already verified; no second request");
    }
    ensure!(tx.execute("INSERT OR ABORT INTO main.wps_meta(key,value) VALUES(?1,?2)",params![ATTEMPT_KEY,raw])?==1,
        "WPS original restore attempt not armed");
    check_attempt(&tx,a.origin==RestoreOrigin::LocalObserved)?;
    ensure!(attempt_raw(&tx)?.as_deref()==Some(raw.as_str()),"WPS original restore arm readback changed");
    tx.commit()?;Ok(raw)
}

pub(super) fn pending_tombstone_path(db:&Connection)->Result<Option<String>>{
    let Some(raw)=attempt_raw(db)? else{return Ok(None)};
    let a:RestoreAttempt=serde_json::from_str(&raw)?;
    if a.origin!=RestoreOrigin::TerminalTombstone{return Ok(None)}
    check_attempt(db,false)?;Ok(Some(a.path))
}
#[cfg(any(test,windows))]
pub(super) fn clear_tombstone_attempt(db:&Connection,path:&str,raw:&str)->Result<()>{
    let a:RestoreAttempt=serde_json::from_str(raw)?;
    ensure!(a.origin==RestoreOrigin::TerminalTombstone&&a.path==path&&attempt_raw(db)?.as_deref()==Some(raw),
        "WPS exact tombstone restore attempt differs");
    ensure!(db.execute("DELETE FROM main.wps_meta WHERE key=?1 AND value=?2",params![ATTEMPT_KEY,raw])?==1,
        "WPS tombstone restore attempt removal differed");Ok(())
}
#[cfg(windows)]
struct ObservedOriginal{e:RestoreEvidence,baseline:super::Baseline,raw:String}
#[cfg(windows)]
fn observed_original(db:&Connection,path:&str)->Result<ObservedOriginal>{
    ensure!(super::model::valid_path(path)&&path.len()<=8192,"invalid WPS original restore path");
    ensure!(LocalRecycleShield::load(db)?.active(),"no observed WPS local recycle intent");
    let (e,raw)=db.query_row("SELECT i.path,i.scope,i.nonce,i.receipt_digest,i.group_id,i.parent_id,i.remote_id,i.remote_ver,i.remote_name,i.local_key,i.full_key,i.hash,i.size,i.base_data
        FROM main.wps_local_recycle_intent_v1 i JOIN main.wps_base b ON i.path=b.path AND i.base_data=b.data
        WHERE i.path=?1 AND i.phase='observed-current-only'",[path],|r|Ok((RestoreEvidence{
        path:r.get(0)?,scope:r.get(1)?,nonce:r.get(2)?,receipt_digest:r.get(3)?,group:r.get(4)?,parent:r.get(5)?,remote_id:r.get(6)?,
        remote_ver:r.get(7)?,remote_name:r.get(8)?,local_key:r.get(9)?,full_key:r.get(10)?,hash:r.get(11)?,size:r.get(12)?},r.get::<_,String>(13)?)))?;
    let baseline:super::Baseline=serde_json::from_str(&raw)?;
    ensure!(baseline.kind=="file"&&baseline.fsha.len()==40&&baseline.fsha.bytes().all(|c|c.is_ascii_hexdigit())&&
        baseline.remote_size<=i64::MAX as u64,"WPS original remote stored revision checksum unavailable");
    Ok(ObservedOriginal{e,baseline,raw})
}

#[cfg(windows)]
struct RestoredLocal{file:std::fs::File,path:std::path::PathBuf,_ancestors:Vec<std::fs::File>}
#[cfg(windows)]
impl RestoredLocal{
    fn open(sync:&super::WpsSync,o:&ObservedOriginal)->Result<Self>{
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT,FILE_SHARE_READ};
        let path=sync.w.path(&o.e.path)?;
        let parent=path.parent().ok_or_else(||anyhow::anyhow!("WPS restored parent unavailable"))?;
        cloudsync_base::managed_local_security::local_ntfs(parent)?;
        let paths:Vec<_>=parent.ancestors().filter(|p|p.is_absolute()).collect();
        ensure!(!paths.is_empty()&&paths.len()<=64,"WPS restored ancestor bound");
        let mut ancestors=Vec::new();for p in paths.into_iter().rev(){ancestors.push(cloudsync_base::model::ordinary_directory_lease(p)?);}
        ensure!(sync.w.path(&o.e.path)?==path,"WPS restored local path changed");
        let file=std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        let mut h=Self{file,path,_ancestors:ancestors};h.verify(sync,o)?;Ok(h)
    }
    fn verify(&mut self,sync:&super::WpsSync,o:&ObservedOriginal)->Result<()>{
        sync.w.verify()?;ensure!(sync.w.path(&o.e.path)?==self.path,"WPS restored local path changed");
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle,BY_HANDLE_FILE_INFORMATION};
        let mut info:BY_HANDLE_FILE_INFORMATION=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandle(self.file.as_raw_handle() as _,&mut info)}!=0&&info.nNumberOfLinks==1&&
            info.dwFileAttributes&(0x10|0x400|0x1000|0x40000|0x400000)==0,"WPS returned original is not an ordinary resident singleton");
        super::seed_only_held_path_matches(&self.file,&self.path)?;
        ensure!(super::seed_only_source_identity(&self.file)?==(o.e.local_key.clone(),o.e.full_key.clone()),
            "WPS restored local original physical identity differs");
        let bytes=super::recovery_bytes(&mut self.file,o.e.size)?;
        ensure!(bytes.size==o.e.size&&bytes.blake3==o.e.hash&&bytes.size==o.baseline.remote_size&&
            bytes.sha1.eq_ignore_ascii_case(&o.baseline.fsha),"WPS restored local original or untransformed stored content differs");
        Ok(())
    }
}
#[cfg(windows)]
pub(super) struct OriginalRestoreLease{
    owner:cloudsync_base::model::WpsSessionCacheOwner,db_file:std::fs::File,db_path:std::path::PathBuf,db_key:(String,String),
}
#[cfg(windows)]
impl OriginalRestoreLease{
    pub(super) fn retain(sync:&super::WpsSync,db_file:std::fs::File,db_key:(String,String))->Result<Self>{
        let owner=sync.w.qualify_wps_session_cache_owner()?;
        let db_path=sync.w.state.join("wps-sync.db");
        let out=Self{owner,db_file,db_path,db_key};out.verify(sync)?;Ok(out)
    }
    pub(super) fn verify(&self,sync:&super::WpsSync)->Result<()>{
        self.owner.verify()?;
        ensure!(sync.w.state.join("wps-sync.db")==self.db_path&&super::seed_only_source_identity(&self.db_file)?==self.db_key,
            "WPS original restore index physical identity changed");
        super::seed_only_held_path_matches(&self.db_file,&self.db_path)?;
        let active=std::path::Path::new(sync.db.path().ok_or_else(||anyhow::anyhow!("WPS restore active index path unavailable"))?).canonicalize()?;
        ensure!(active==self.db_path,"WPS original restore active index path differs");
        Ok(())
    }
}
#[cfg(windows)]
fn ordinary_scope(sync:&super::WpsSync,path:&str)->Result<()>{
    let lease=sync.original_restore_lease.as_ref().or_else(||{
        if sync.restore_returned_original&&sync.track_original_recovery{sync.original_tracking_lease.as_ref()}else{None}
    });
    lease.ok_or_else(||anyhow::anyhow!("WPS original restore existing owner unavailable"))?.verify(sync)?;
    ensure!(sync.seed_only_scope.is_none()&&sync.provider.is_none()&&!sync.options.cloud_files&&!super::cloud::owned_root(&sync.w.root)?,
        "WPS original restoration requires an ordinary resident workspace");
    ensure!(!sync.client.transform_active(),"WPS first original restore route requires unchanged ordinary stored bytes");
    super::remote_namespace::require_clear(&sync.db)?;
    ensure!(super::remote_delete::Intent::load(&sync.db)?.is_none(),"separate WPS remote deletion pending");
    super::super::local_replace_guard::require_sync_clear(&sync.db)?;
    let pending:bool=sync.db.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_upload_revision WHERE confirmed_id IS NULL)",[],|r|r.get(0))?;
    ensure!(!pending,"WPS unresolved upload; retain original restore intent");
    let rules=super::Rules::read(&sync.w.state)?;
    ensure!(sync.is_synced_path(&rules,path),"WPS original restored path outside current selection");
    sync.client.check_bound_sync_session()?;Ok(())
}
#[cfg(windows)]
pub(super) fn target_for_baseline(b:&super::Baseline)->Result<wps365_sdk::client::WpsRecycleTarget>{
    ensure!(b.kind=="file"&&b.fsha.len()==40&&b.fsha.bytes().all(|c|c.is_ascii_hexdigit()),"WPS original stored checksum unavailable");
    wps365_sdk::client::WpsRecycleTarget::new(b.group_id,b.remote_id,b.parent_id,b.remote_name.clone(),"file",b.fver,
        i64::try_from(b.remote_size)?,Some(b.fsha.clone()))
}
#[cfg(windows)]
fn target(o:&ObservedOriginal)->Result<wps365_sdk::client::WpsRecycleTarget>{target_for_baseline(&o.baseline)}
#[cfg(windows)]
fn require_absent_original(sync:&super::WpsSync,o:&ObservedOriginal)->Result<()>{
    // The existing strict parent observation supplies exact id/name absence.
    // A second complete compatible listing conservatively rejects case aliases.
    ensure!(sync.client.observe_delete_target(o.e.group,o.e.parent,o.e.remote_id,&o.e.remote_name)?.is_none(),
        "WPS original restore destination or original live");
    let folded=o.e.remote_name.to_lowercase();
    ensure!(!sync.client.list_children(o.e.group,o.e.parent)?.iter().any(|f|f.id==o.e.remote_id||f.fname.to_lowercase()==folded),
        "WPS original restore destination case alias exists");
    Ok(())
}
#[cfg(windows)]
fn qualified_candidate<'a>(scan:&'a wps365_sdk::client::WpsRecycleScan,want:&wps365_sdk::client::WpsRecycleTarget)->Result<&'a wps365_sdk::client::WpsRecycleEntry>{
    let entry=scan.find_unique_recoverable(want)?;
    ensure!(entry.deleted==Some(true)&&(entry.record_id.as_ref().is_some_and(|id|!id.is_empty())||entry.deleted_at.is_some())&&
        scan.same_path_candidate_count(want.group_id,want.parent_id,&want.name)==1&&
        scan.entries.iter().filter(|e|!e.expired&&e.group_id==Some(want.group_id)&&e.parent_id==Some(want.parent_id)&&e.name.as_ref().is_some_and(|n|n.to_lowercase()==want.name.to_lowercase())).count()==1,
        "WPS original restore exact recycle incarnation or name ambiguous");
    Ok(entry)
}
#[cfg(windows)]
fn verify_live(sync:&super::WpsSync,o:&ObservedOriginal)->Result<()>{
    let m=sync.client.observe_commit_metadata_exact(o.e.group,o.e.remote_id)?;
    ensure!(m.file_id==o.e.remote_id&&m.version==o.e.remote_ver&&m.group_id==o.e.group&&m.parent_id==Some(o.e.parent)&&
        m.name.as_deref()==Some(o.e.remote_name.as_str())&&m.kind.as_deref()==Some("file")&&m.deleted==Some(false)&&
        m.size==Some(o.baseline.remote_size)&&m.sha1.as_deref().is_some_and(|s|s.eq_ignore_ascii_case(&o.baseline.fsha)),
        "WPS live restored metadata differs from original revision");
    let f=sync.client.observe_delete_target(o.e.group,o.e.parent,o.e.remote_id,&o.e.remote_name)?
        .ok_or_else(||anyhow::anyhow!("WPS restored original absent from exact terminal parent"))?;
    ensure!(!f.deleted&&f.ftype=="file"&&f.groupid==o.e.group&&f.parentid==o.e.parent&&f.id==o.e.remote_id&&f.fver==o.e.remote_ver&&
        f.fname==o.e.remote_name&&f.fsize>=0&&f.fsize as u64==o.baseline.remote_size&&f.fsha.eq_ignore_ascii_case(&o.baseline.fsha),
        "WPS restored parent listing differs from original revision");
    let folded=o.e.remote_name.to_lowercase();
    let list=sync.client.list_children(o.e.group,o.e.parent)?;
    let matched:Vec<_>=list.iter().filter(|f|f.id==o.e.remote_id||f.fname.to_lowercase()==folded).collect();
    ensure!(matched.len()==1,"WPS restored original case alias or revision drift");
    let last=matched[0];ensure!(!last.deleted&&last.ftype=="file"&&last.groupid==o.e.group&&last.parentid==o.e.parent&&last.id==o.e.remote_id&&last.fver==o.e.remote_ver&&
        last.fname==o.e.remote_name&&last.fsize>=0&&last.fsize as u64==o.baseline.remote_size&&last.fsha.eq_ignore_ascii_case(&o.baseline.fsha),"WPS last restored parent observation differs");
    sync.client.check_bound_sync_session()?;Ok(())
}
#[cfg(windows)]
fn execute_original_attempt(sync:&mut super::WpsSync,o:&ObservedOriginal,local:&mut RestoredLocal,attempt:&RestoreAttempt,existing:Option<String>)->Result<(String,bool)>{
    let path=o.e.path.as_str();
    let submitted=existing.is_none();
    let raw=if let Some(raw)=existing{
        // An armed attempt may have reached the server. Readback only.
        raw
    }else{
        require_absent_original(sync,&o)?;
        let info=sync.client.login_info()?;
        let corp=if info.is_company_account{ensure!(info.companyid>0,"WPS recycle company identity unavailable");Some(info.companyid)}else{None};
        sync.client.check_bound_sync_session()?;
        let scan=sync.client.scan_recycles(corp,100,100,None)?;
        let want=target(&o)?;
        let entry=qualified_candidate(&scan,&want)?;
        local.verify(sync,&o)?;ordinary_scope(sync,path)?;
        require_absent_original(sync,&o)?;
        let raw=arm_attempt(&mut sync.db,&attempt)?;
        // Exact arm is durable before the one call. A provider error is
        // intentionally not replayed or converted to upload.
        local.verify(sync,&o)?;ordinary_scope(sync,path)?;
        require_absent_original(sync,&o)?;
        let refreshed=sync.client.scan_recycles(corp,100,100,None)?;
        let current=qualified_candidate(&refreshed,&want)?;
        ensure!(current.record_id==entry.record_id&&current.deleted_at==entry.deleted_at,
            "WPS recycle incarnation changed after arm; readback only");
        local.verify(sync,&o)?;ordinary_scope(sync,path)?;require_absent_original(sync,&o)?;
        ensure!(attempt_raw(&sync.db)?.as_deref()==Some(raw.as_str()),"WPS durable original restore arm changed before submission");
        check_attempt(&sync.db,attempt.origin==RestoreOrigin::LocalObserved)?;
        if attempt.origin==RestoreOrigin::TerminalTombstone{let r=super::remote_original_receipt::get_deleted(&sync.db,path)?.ok_or_else(||anyhow::anyhow!("WPS tombstone changed before submission"))?;super::remote_original_receipt::ensure_unoccupied(&sync.db,&r)?;}
        sync.client.recover_recycle_entry_once(current).map_err(|_|anyhow::anyhow!("WPS original restore submission uncertain; retained exact attempt; readback only"))?;
        raw
    };
    verify_live(sync,&o)?;local.verify(sync,&o)?;ordinary_scope(sync,path)?;
    ensure!(attempt_raw(&sync.db)?.as_deref()==Some(raw.as_str()),"WPS durable restore attempt changed before final readback commit");
    check_attempt(&sync.db,attempt.origin==RestoreOrigin::LocalObserved)?;
    Ok((raw,submitted))
}
/// Explicit product route for an already independently observed local recycle
/// journal, followed by the original physical local file returning. No path
/// or hash-only guess, no new upload, no automatic retry and no shield release.
/// Ordinary legacy deletions without an observed journal or terminal original receipt remain unsupported.
#[cfg(windows)]
pub(super) fn restore_observed_once(sync:&mut super::WpsSync,path:&str,expected_nonce:&str,expected_receipt:&str,execute:bool)->Result<serde_json::Value>{
    ordinary_scope(sync,path)?;
    if let Some(r)=super::remote_original_receipt::get_terminal(&sync.db,path)?{return restore_terminal_tombstone(sync,r,expected_nonce,expected_receipt,execute)}
    let o=observed_original(&sync.db,path)?;
    ensure!(sync.baseline.get(path)==Some(&o.baseline),"WPS restored original baseline changed");
    let mut local=RestoredLocal::open(sync,&o)?;
    let attempt=RestoreAttempt{path:o.e.path.clone(),scope:o.e.scope.clone(),nonce:o.e.nonce.clone(),receipt_digest:o.e.receipt_digest.clone(),baseline_digest:blake3::hash(o.raw.as_bytes()).to_hex().to_string(),origin:RestoreOrigin::LocalObserved};
    let existing=attempt_raw(&sync.db)?;
    if let Some(raw)=existing.as_deref(){ensure!(serde_json::from_str::<RestoreAttempt>(raw)?==attempt,"another WPS original restore attempt pending");}
    let verified=if check_history(&sync.db)?{sync.db.query_row("SELECT EXISTS(SELECT 1 FROM main.wps_local_restore_verified_v1 WHERE path=?1)",[path],|r|r.get::<_,bool>(0))?}else{false};
    if !execute{return Ok(serde_json::json!({"path":path,"original_group":o.e.group,"original_id":o.e.remote_id,"original_version":o.e.remote_ver,"nonce":o.e.nonce,"receipt_digest":o.e.receipt_digest,"local_original_verified":true,"attempt_pending":existing.is_some(),"history_verified":verified,"submitted":false,"shield_retained":true}));}
    ensure!(expected_nonce==o.e.nonce&&expected_receipt==o.e.receipt_digest,"WPS original restore explicit review changed");
    if verified{verify_live(sync,&o)?;local.verify(sync,&o)?;return Ok(serde_json::json!({"original_verified":true,"submitted":false,"shield_retained":true}));}
    let(raw,submitted)=execute_original_attempt(sync,&o,&mut local,&attempt,existing)?;
    persist_restore(&mut sync.db,&o.e,Some(&o.raw),Some(&raw))?;
    Ok(serde_json::json!({"original_verified":true,"submitted":submitted,"shield_retained":true}))
}

/// Enabled only by explicit normal opt-in. An already armed attempt is
/// reserved for explicit readback, never an automatically repeated call.
#[cfg(windows)]
pub(super) fn restore_detected_tombstone_once(sync:&mut super::WpsSync,local:&std::collections::BTreeMap<String,super::Entry>,remote:&std::collections::BTreeMap<String,super::RemoteNode>)->Result<bool>{
    ensure!(sync.restore_returned_original&&sync.track_original_recovery,"WPS automatic original restore not enabled");
    if attempt_raw(&sync.db)?.is_some(){return Ok(false)}
    let Some(r)=super::remote_original_receipt::detected_return(&sync.db,local,remote)? else{return Ok(false)};
    ordinary_scope(sync,&r.path)?;
    let nonce=r.nonce.clone();let digest=r.digest.clone().ok_or_else(||anyhow::anyhow!("WPS terminal original receipt digest missing"))?;
    // Same held identity and one-shot durable route as explicit execution.
    let outcome=restore_terminal_tombstone(sync,r,&nonce,&digest,true)?;
    ensure!(outcome.get("original_verified").and_then(|v|v.as_bool())==Some(true),"WPS automatic original restore terminal not verified");
    Ok(true)
}

#[cfg(windows)]
fn restore_terminal_tombstone(sync:&mut super::WpsSync,r:super::remote_original_receipt::Receipt,expected_nonce:&str,expected_receipt:&str,execute:bool)->Result<serde_json::Value>{
    ensure!(!LocalRecycleShield::load(&sync.db)?.active(),"separate observed local recycle recovery pending");
    let b=&r.baseline;
    let e=RestoreEvidence{path:r.path.clone(),scope:r.scope.clone(),nonce:r.nonce.clone(),
        receipt_digest:r.digest.clone().ok_or_else(||anyhow::anyhow!("WPS terminal original receipt digest missing"))?,
        group:b.group_id,parent:b.parent_id,remote_id:b.remote_id,remote_ver:b.fver,remote_name:b.remote_name.clone(),
        local_key:b.local_file_key.clone(),full_key:r.full_key.clone(),hash:b.hash.clone(),size:b.size};
    let o=ObservedOriginal{e,baseline:b.clone(),raw:r.baseline_raw.clone()};
    let mut local=RestoredLocal::open(sync,&o)?;
    let attempt=RestoreAttempt{path:o.e.path.clone(),scope:o.e.scope.clone(),nonce:o.e.nonce.clone(),receipt_digest:o.e.receipt_digest.clone(),
        baseline_digest:blake3::hash(o.raw.as_bytes()).to_hex().to_string(),origin:RestoreOrigin::TerminalTombstone};
    let existing=attempt_raw(&sync.db)?;
    if let Some(raw)=existing.as_deref(){ensure!(serde_json::from_str::<RestoreAttempt>(raw)?==attempt,"another WPS original restore attempt pending");}
    let verified=r.phase=="verified";
    ensure!(verified||sync.baseline.get(&r.path).is_none(),"WPS tombstone original baseline already occupied");
    if !verified{super::remote_original_receipt::ensure_unoccupied(&sync.db,&r)?;}
    if !execute{return Ok(serde_json::json!({"path":r.path,"original_group":o.e.group,"original_id":o.e.remote_id,"original_version":o.e.remote_ver,
        "nonce":o.e.nonce,"receipt_digest":o.e.receipt_digest,"local_original_verified":true,"remote_delete_terminal_observed":true,
        "recycle_membership_verified":false,"shell_restore_method_verified":false,"attempt_pending":existing.is_some(),
        "history_verified":verified,"submitted":false,"shield_retained":!verified,"origin":"ordinary_remote_delete_tombstone"}));}
    ensure!(expected_nonce==o.e.nonce&&expected_receipt==o.e.receipt_digest,"WPS tombstone original restore explicit review changed");
    if verified{
        ensure!(existing.is_none(),"WPS verified tombstone has pending attempt");
        verify_live(sync,&o)?;local.verify(sync,&o)?;
        return Ok(serde_json::json!({"original_verified":true,"submitted":false,"tombstone_verified":true,"shell_restore_method_verified":false,"remote_body_verified":false,"auto_sync_started":false}));
    }
    let(raw,submitted)=execute_original_attempt(sync,&o,&mut local,&attempt,existing)?;
    ensure!(!sync.baseline.contains_key(&r.path),"WPS original restored baseline occupied before commit");
    super::remote_original_receipt::commit_restored_tombstone(&mut sync.db,&r,&raw)?;
    ensure!(sync.baseline.insert(r.path.clone(),r.baseline.clone()).is_none(),"WPS original baseline already occupied after verified commit; inspect status");
    Ok(serde_json::json!({"original_verified":true,"submitted":submitted,"tombstone_verified":true,"shell_restore_method_verified":false,"remote_body_verified":false,"auto_sync_started":false,"original_baseline_inserted":true}))
}
#[cfg(test)]
mod explicit_attempt_tests{
    use super::*;
    #[test]
    fn observed_original_restore_attempt_is_durable_single_use_and_preserves_shield(){
        let temp=tempfile::tempdir().unwrap();let path=temp.path().join("index.db");
        let mut db=Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;
            CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
        db.execute_batch(super::super::LOCAL_RECYCLE_SHIELD_DDL).unwrap();
        let e=RestoreEvidence{path:"root/file".into(),scope:"a".repeat(64),nonce:"1".repeat(32),receipt_digest:"e".repeat(64),
            group:2,parent:3,remote_id:4,remote_ver:5,remote_name:"file".into(),local_key:"1:2".into(),
            full_key:format!("{:016x}:{:032x}",1,2),hash:"b".repeat(64),size:5};
        db.execute("INSERT INTO wps_meta VALUES('binding',?1)",[&e.scope]).unwrap();
        let b=super::super::Baseline{upload_revision:None,stored_codec:None,kind:"file".into(),hash:e.hash.clone(),size:e.size,local_mtime:1,
            local_file_key:e.local_key.clone(),group_id:e.group,remote_id:e.remote_id,parent_id:e.parent,remote_name:e.remote_name.clone(),
            fver:e.remote_ver,remote_mtime:2,remote_size:e.size,fsha:"c".repeat(40)};
        let raw=serde_json::to_string(&b).unwrap();
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![e.path,raw]).unwrap();
        db.execute("INSERT INTO wps_local_recycle_intent_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,'observed-current-only',?14)",
            params![e.path,e.scope,e.group,e.parent,e.remote_id,e.remote_ver,e.remote_name,raw,e.local_key,e.full_key,e.hash,e.size,e.nonce,e.receipt_digest]).unwrap();
        let a=RestoreAttempt{path:e.path.clone(),scope:e.scope.clone(),nonce:e.nonce.clone(),receipt_digest:e.receipt_digest.clone(),baseline_digest:blake3::hash(raw.as_bytes()).to_hex().to_string(),origin:RestoreOrigin::LocalObserved};
        let wrong=RestoreAttempt{receipt_digest:"f".repeat(64),..a.clone()};
        assert!(arm_attempt(&mut db,&wrong).is_err());assert!(attempt_raw(&db).unwrap().is_none());
        let armed=arm_attempt(&mut db,&a).unwrap();assert_eq!(attempt_raw(&db).unwrap().as_deref(),Some(armed.as_str()));
        drop(db);
        let mut db=Connection::open(&path).unwrap();db.execute_batch("PRAGMA synchronous=FULL").unwrap();
        assert!(LocalRecycleShield::load(&db).unwrap().active());
        assert!(arm_attempt(&mut db,&a).is_err());
        assert!(persist_restore(&mut db,&e,Some(&raw),Some("wrong")).is_err());
        assert!(!check_history(&db).unwrap());assert_eq!(attempt_raw(&db).unwrap().as_deref(),Some(armed.as_str()));
        persist_restore(&mut db,&e,Some(&raw),Some(&armed)).unwrap();
        assert!(check_history(&db).unwrap()&&LocalRecycleShield::load(&db).unwrap().active());
        assert!(attempt_raw(&db).unwrap().is_none()&&arm_attempt(&mut db,&a).is_err());
        assert_eq!(db.query_row("SELECT data FROM wps_base WHERE path=?1",[&e.path],|r|r.get::<_,String>(0)).unwrap(),raw);
    }
    #[test]
    fn tombstone_restore_attempt_reopens_and_commits_exact_baseline_insert_only(){
        use super::super::remote_original_receipt as receipts;
        let temp=tempfile::tempdir().unwrap();let path=temp.path().join("index.db");
        let mut db=Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;
            CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
            CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;").unwrap();
        let logical="root/file";
        let b=super::super::Baseline{upload_revision:None,stored_codec:None,kind:"file".into(),hash:"b".repeat(64),size:5,local_mtime:1,
            local_file_key:"1:2".into(),group_id:7,remote_id:8,parent_id:9,remote_name:"file".into(),fver:10,remote_mtime:2,remote_size:5,fsha:"c".repeat(40)};
        let raw=serde_json::to_string(&b).unwrap();db.execute("INSERT INTO wps_meta VALUES('binding',?1)",["a".repeat(64)]).unwrap();
        db.execute("INSERT INTO wps_meta VALUES('transform_fingerprint','off')",[]).unwrap();
        db.execute("INSERT INTO wps_base VALUES(?1,?2)",params![logical,raw]).unwrap();
        receipts::save_live(&mut db,logical,&b,"0000000000000001:00000000000000000000000000000002").unwrap();
        // Synthetic terminal deletion only. It models the exact existing
        // caller boundary, not a provider mutation or actual Shell restore.
        {let tx=db.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();receipts::arm_if_witnessed(&tx,logical,&b,true).unwrap();
         receipts::settle_if_armed(&tx,logical,&b).unwrap();tx.execute("DELETE FROM wps_base WHERE path=?1",[logical]).unwrap();tx.commit().unwrap();}
        let r=receipts::get_deleted(&db,logical).unwrap().unwrap();
        let a=RestoreAttempt{path:r.path.clone(),scope:r.scope.clone(),nonce:r.nonce.clone(),receipt_digest:r.digest.clone().unwrap(),
            baseline_digest:blake3::hash(r.baseline_raw.as_bytes()).to_hex().to_string(),origin:RestoreOrigin::TerminalTombstone};
        let arm=arm_attempt(&mut db,&a).unwrap();drop(db);
        let mut db=Connection::open(&path).unwrap();db.execute_batch("PRAGMA synchronous=FULL").unwrap();
        assert_eq!(pending_tombstone_path(&db).unwrap().as_deref(),Some(logical));
        assert!(arm_attempt(&mut db,&a).is_err());
        assert_eq!(db.query_row("SELECT COUNT(*) FROM wps_base",[],|v|v.get::<_,i64>(0)).unwrap(),0);
        let mut shield=LocalRecycleShield::default();
        receipts::protect_returned(&db,&Default::default(),&Default::default(),&Default::default(),&mut shield).unwrap();
        assert!(shield.retain_baseline(logical));
        assert!(receipts::commit_restored_tombstone(&mut db,&r,"wrong").is_err());
        assert!(db.query_row("SELECT COUNT(*) FROM wps_base",[],|v|v.get::<_,i64>(0)).unwrap()==0);
        assert_eq!(pending_tombstone_path(&db).unwrap().as_deref(),Some(logical));
        // Alias with the same exact original object may not be overwritten.
        db.execute("INSERT INTO wps_base VALUES('root/FILE',?1)",[&raw]).unwrap();
        assert!(receipts::commit_restored_tombstone(&mut db,&r,&arm).is_err());
        assert_eq!(db.query_row("SELECT data FROM wps_base WHERE path='root/FILE'",[],|v|v.get::<_,String>(0)).unwrap(),raw);
        db.execute("DELETE FROM wps_base WHERE path='root/FILE'",[]).unwrap();
        receipts::commit_restored_tombstone(&mut db,&r,&arm).unwrap();
        assert!(attempt_raw(&db).unwrap().is_none()&&!check_history(&db).unwrap());
        assert_eq!(receipts::get_terminal(&db,logical).unwrap().unwrap().phase,"verified");
        assert_eq!(db.query_row("SELECT data FROM wps_base WHERE path=?1",[logical],|v|v.get::<_,String>(0)).unwrap(),raw);
        assert!(arm_attempt(&mut db,&a).is_err()&&!receipts::has_deleted(&db).unwrap());
        let mut clear=LocalRecycleShield::default();
        receipts::protect_returned(&db,&Default::default(),&Default::default(),&Default::default(),&mut clear).unwrap();
        assert!(!clear.active());
    }
    #[test]
    fn original_attempt_absent_default_and_orphan_never_looks_clear(){
        let db=Connection::open_in_memory().unwrap();
        assert!(check_attempt(&db,false).is_ok());
        db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)").unwrap();
        db.execute("INSERT INTO wps_meta VALUES(?1,'{}')",[ATTEMPT_KEY]).unwrap();
        assert!(check_attempt(&db,false).is_err());
    }
}
