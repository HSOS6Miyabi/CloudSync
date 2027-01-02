//! Opt-in general Direct bidirectional synchronization across standard modern
//! storage backends (Local, S3, WebDAV, SFTP).
//!
//! Guarantees:
//! - Default `OneWay`, `--sync-additions`, and `--sync-local-updates` remain untouched.
//! - Dedicated mode marker `direct_reverse_required_v1 = 'bidirectional-v1'`.
//! - Never trusts size+mtime or unverified weak ETags alone: every file observation
//!   and download uses content-verified BLAKE3 digests plus conditional `If-Match`
//!   (where strong ETags exist) and pre/post metadata checks.
//! - Durable SQLite crash/disconnect intent journal (`direct_bidirectional_journal_v1`)
//!   with automatic idempotent recovery at the start of every pass.
//! - Local updates/deletes stage in `.cloudsync-work` with `sync_all()` + readback
//!   and archive prior versions under `.cloudsync-work/bidirectional-archive/`.
//! - Two-way concurrent conflicts never lose data (`preserved_both` by default, or
//!   side-by-side convergence with `--conflict-copy`).
//! - 1-to-1 verified renames use publish-before-remove (exercising SFTP OpenSSH
//!   `copy-data` server-side copy when available).

use super::*;
use cloudsync_base::sync_decision::{self,MissingChoice};
use cloudsync_base::allow_roots::Scope;
use cloudsync_base::ordinary_file::Identity;
use cloudsync_base::ordinary_reconcile::{self, DeletePolicy, Plan, Seen, Side};
use crate::remote_store::{DirectDispatch, DirectRemoteObservation};
use rusqlite::{params, Connection, TransactionBehavior};
use std::collections::{BTreeMap, BTreeSet};
#[cfg(windows)]
use cloudsync_transfer_io::file::Exclusive;
use std::path::{Path, PathBuf};

const MAX_BIDIR_FILE_BYTES: u64 = 4 * 1024 * 1024 * 1024; // 4 GiB bounded stream

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteArchiveBackend {
    LocalWindows,
    LocalUnix,
    Sftp { server_side_copy_available: bool },
    S3,
    Other,
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteArchiveQualification {
    /// Windows Local peer replacement handles archival via same-volume
    /// handle-bound `rename_locked` of the observed old inode (zero copy).
    WindowsPeerLease,
    /// SFTP verified server-side copy-data primitive (zero local work-dir spool).
    SftpServerSideCopy,
    /// S3 server-side conditional archive stream.
    S3ArchiveStream,
    /// Explicit HOLD: cannot prove safe no-copy archival; preserve predecessor,
    /// competitor, and unknown state without copying or faking atomic CAS.
    Hold { kind: &'static str, reason: &'static str },
}

fn qualify_remote_archive(backend: RemoteArchiveBackend) -> RemoteArchiveQualification {
    match backend {
        RemoteArchiveBackend::LocalWindows => RemoteArchiveQualification::WindowsPeerLease,
        RemoteArchiveBackend::LocalUnix => RemoteArchiveQualification::Hold {
            kind: "unix_local_archive_atomic_cas_unqualified",
            reason: "HOLD: Unix Local remote history archival cannot prove atomic target identity CAS without full-file copy; predecessor preserved",
        },
        RemoteArchiveBackend::Sftp { server_side_copy_available: true } => {
            RemoteArchiveQualification::SftpServerSideCopy
        }
        RemoteArchiveBackend::Sftp { server_side_copy_available: false } => {
            RemoteArchiveQualification::Hold {
                kind: "sftp_server_side_archive_unavailable",
                reason: "HOLD: SFTP server-side copy unavailable for remote history archival; refusing full-file local download/re-upload fallback and preserving predecessor",
            }
        }
        RemoteArchiveBackend::S3 => RemoteArchiveQualification::S3ArchiveStream,
        RemoteArchiveBackend::Other => RemoteArchiveQualification::Hold {
            kind: "remote_archive_backend_unsupported",
            reason: "HOLD: Direct bidirectional remote archiving is unsupported on this backend; predecessor preserved",
        },
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RemoteArchiveOutcome {
    Archived { used_sftp_copy: bool },
    AlreadyArchived,
    Hold { kind: &'static str, reason: &'static str },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BidirectionalOptions {
    pub delete_local: bool,
    pub delete_remote: bool,
    pub conflict_copy: bool,
}

#[derive(Clone, Debug)]
struct BaselineRow {
    kind: String,
    size: u64,
    digest: String,
    strong_etag: Option<String>,
    local_file_id: Option<String>,
}

impl BaselineRow {
    fn identity(&self) -> Identity {
        Identity {
            size: self.size,
            digest: self.digest.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct LocalObserved {
    identity: Identity,
    file_id: Option<String>,
}

struct ScannedSide<T> {
    files: BTreeMap<String, T>,
    dirs: BTreeSet<String>,
    traverse_dirs: BTreeSet<String>,
    guarded: BTreeSet<String>,
    source_deferred:bool,
}

impl<T> Default for ScannedSide<T> {
    fn default() -> Self {
        Self {
            files: BTreeMap::new(),
            dirs: BTreeSet::new(),
            traverse_dirs: BTreeSet::new(),
            guarded: BTreeSet::new(),
            source_deferred:false,
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
struct JournalRow {
    op_id: String,
    path: String,
    action: String,
    base_size: Option<u64>,
    base_digest: Option<String>,
    target_size: Option<u64>,
    target_digest: Option<String>,
    aux_path: Option<String>,
}

fn covers(parent: &str, path: &str) -> bool {
    parent.is_empty()
        || parent == path
        || path
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_guarded(prefixes: &BTreeSet<String>, path: &str) -> bool {
    // covers admits exactly the empty root, equal path, or a prefix
    // ending just before '/'. Enumerate those ancestors instead of scanning
    // every protected/conflict entry for every observed file. No folding or
    // normalization: preserve the original case-sensitive path semantics.
    prefixes.contains("")
        || prefixes.contains(path)
        || path.match_indices('/').any(|(i, _)| prefixes.contains(&path[..i]))
}

const BIDIR_PENDING_READ: &str = "SELECT op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path
             FROM direct_bidirectional_journal_v1 WHERE state='PENDING' ORDER BY op_id";

fn read_pending_row(r:&rusqlite::Row<'_>)->rusqlite::Result<JournalRow>{
    Ok(JournalRow {
        op_id:r.get(0)?,path:r.get(1)?,action:r.get(2)?,
        // rusqlite checked unsigned conversion rejects negative INTEGER.
        base_size:r.get(3)?,base_digest:r.get(4)?,
        target_size:r.get(5)?,target_digest:r.get(6)?,aux_path:r.get(7)?,
    })
}
fn read_baseline_row(r:&rusqlite::Row<'_>)->rusqlite::Result<(String,BaselineRow)>{
    Ok((r.get(0)?,BaselineRow {kind:r.get(1)?,size:r.get(2)?,digest:r.get(3)?,
        strong_etag:r.get(4)?,local_file_id:r.get(5)?}))
}
fn complete_identity(size:Option<u64>,digest:Option<&str>)->bool{
    match (size,digest){
        (None,None)=>true,
        (Some(_),Some(value))=>model::valid_hash(value),
        _=>false,
    }
}
fn validate_pending_row(row:&JournalRow)->Result<()>{
    ensure!(model::valid_path(&row.path)&&model::valid_path(&row.op_id)&&!row.op_id.contains('/') &&
        complete_identity(row.base_size,row.base_digest.as_deref()) &&
        complete_identity(row.target_size,row.target_digest.as_deref()),
        "malformed Direct bidirectional pending identity");
    let (base,target)=(row.base_size.is_some(),row.target_size.is_some());
    let shape=match row.action.as_str(){
        "PULL_CREATE"|"PUSH_CREATE"=>!base&&target,
        "PULL_UPDATE"|"PUSH_UPDATE"=>base&&target,
        "RENAME_TO_LOCAL"|"RENAME_TO_REMOTE"|"CONFLICT_COPY_PULL"=>target,
        "DELETE_LOCAL"|"DELETE_REMOTE"=>base&&!target,
        _=>false,
    };
    ensure!(shape,"malformed Direct bidirectional pending action/identity");
    Ok(())
}
fn validate_baseline_row(path:&str,row:&BaselineRow)->Result<()>{
    ensure!(model::valid_path(path)&&match row.kind.as_str(){
        "file"=>model::valid_hash(&row.digest),
        "dir"=>row.size==0&&row.digest.is_empty(),
        _=>false,
    },"malformed Direct bidirectional baseline identity");
    Ok(())
}
// Validate existing tables only (fresh pre-sync index has neither table).
// Stream rows before any provider lock/publication/recovery. Do not repair,
// remove, create or migrate tables, nor allocate a second full baseline map.
pub(super) fn validate_bidir_persisted_shape(db:&Connection)->Result<()>{
    let exists=|name:&str|->Result<bool>{
        let kind:Option<String>=db.query_row("SELECT type FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE",[name],|r|r.get(0)).optional()?;
        ensure!(kind.as_deref().is_none_or(|k|k=="table"),"malformed Direct bidirectional table identity");
        Ok(kind.is_some())
    };
    #[cfg(windows)]
    pull_receipt_schema(db,false)?;
    if exists("direct_bidirectional_journal_v1")?{
        let mut stmt=db.prepare(BIDIR_PENDING_READ)?;
        let mut rows=stmt.query([])?;
        while let Some(row)=rows.next()?{
            let pending=read_pending_row(row).context("malformed Direct bidirectional pending row")?;
            validate_pending_row(&pending)?;
        }
    }
    if exists("direct_bidirectional_baseline_v1")?{
        let mut stmt=db.prepare("SELECT path,kind,size,digest,strong_etag,local_file_id FROM direct_bidirectional_baseline_v1 ORDER BY path")?;
        let mut rows=stmt.query([])?;
        while let Some(row)=rows.next()?{
            let (path,baseline)=read_baseline_row(row).context("malformed Direct bidirectional baseline row")?;
            validate_baseline_row(&path,&baseline)?;
        }
    }
    Ok(())
}

#[cfg(windows)]
const PULL_RECEIPT_SCHEMA:&str="CREATE TABLE direct_bidirectional_pull_receipt_v1(op_id TEXT PRIMARY KEY,journal_digest TEXT NOT NULL,stage_fid TEXT NOT NULL,base_fid TEXT,root_fid TEXT NOT NULL,work_fid TEXT NOT NULL,parent_fid TEXT NOT NULL,archive_fid TEXT) WITHOUT ROWID";
#[cfg(windows)]
fn pull_receipt_schema(db:&Connection,create:bool)->Result<bool>{
    let exact:Option<i64>=db.query_row("SELECT CASE WHEN type='table' AND name='direct_bidirectional_pull_receipt_v1' AND tbl_name=name AND sql=?1 THEN 1 ELSE 0 END FROM main.sqlite_schema WHERE name='direct_bidirectional_pull_receipt_v1' COLLATE NOCASE",[PULL_RECEIPT_SCHEMA],|r|r.get(0)).optional()?;
    match exact{Some(1)=>{},Some(_)=>anyhow::bail!("invalid Direct pull receipt schema"),None if create=>db.execute_batch(PULL_RECEIPT_SCHEMA)?,None=>return Ok(false)}
    let others:i64=db.query_row("SELECT (SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='direct_bidirectional_pull_receipt_v1' AND name!='direct_bidirectional_pull_receipt_v1')+(SELECT count(*) FROM temp.sqlite_schema WHERE name='direct_bidirectional_pull_receipt_v1' COLLATE NOCASE OR tbl_name='direct_bidirectional_pull_receipt_v1' COLLATE NOCASE)",[],|r|r.get(0))?;
    ensure!(others==0,"unexpected Direct pull receipt schema object");Ok(true)
}
#[cfg(windows)]
#[derive(Debug,Eq,PartialEq)]
struct PullReceipt{journal_digest:String,stage_fid:String,base_fid:Option<String>,root_fid:String,work_fid:String,parent_fid:String,archive_fid:Option<String>}
#[cfg(windows)]
type PullBinding<'a>=Option<(&'a JournalRow,&'a PullReceipt)>;
#[cfg(not(windows))]
type PullBinding<'a>=Option<&'a JournalRow>;
#[cfg(windows)]
fn journal_digest(row:&JournalRow)->Result<String>{Ok(model::digest(&serde_json::to_vec(row)?))}
#[cfg(windows)]
fn pull_action(a:&str)->bool{matches!(a,"PULL_CREATE"|"PULL_UPDATE"|"RENAME_TO_LOCAL"|"CONFLICT_COPY_PULL")}
#[cfg(windows)]
fn pull_receipt(db:&Connection,row:&JournalRow)->Result<Option<PullReceipt>>{
    if !pull_receipt_schema(db,false)?{return Ok(None)}
    let receipt=db.query_row("SELECT journal_digest,stage_fid,base_fid,root_fid,work_fid,parent_fid,archive_fid FROM main.direct_bidirectional_pull_receipt_v1 WHERE op_id=?1 AND length(CAST(journal_digest AS BLOB))=64 AND length(CAST(stage_fid AS BLOB))=49 AND (base_fid IS NULL OR length(CAST(base_fid AS BLOB))=49) AND length(CAST(root_fid AS BLOB))=25 AND length(CAST(work_fid AS BLOB))=25 AND length(CAST(parent_fid AS BLOB))=25 AND (archive_fid IS NULL OR length(CAST(archive_fid AS BLOB))=25)",[&row.op_id],|r|Ok(PullReceipt{journal_digest:r.get(0)?,stage_fid:r.get(1)?,base_fid:r.get(2)?,root_fid:r.get(3)?,work_fid:r.get(4)?,parent_fid:r.get(5)?,archive_fid:r.get(6)?})).optional()?;
    if let Some(ref p)=receipt{ensure!(p.journal_digest==journal_digest(row)?&&pull_action(&row.action)&&row.base_size.is_some()==p.base_fid.is_some()&&p.base_fid.is_some()==p.archive_fid.is_some(),"Direct pull receipt journal mismatch");}
    Ok(receipt)
}
#[cfg(windows)]
fn held_directory_id(path:&Path)->Result<(File,String)>{
    let held=model::ordinary_directory_lease(path)?;let id=model::ordinary_handle_identity(&held,true)?;
    ensure!(cloudsync_base::managed_local_security::identity(path,true)?==id,"Direct pull parent changed");Ok((held,id))
}
#[cfg(windows)]
fn open_pull_recovery_locked(path:&Path)->Result<Exclusive>{
    use std::os::windows::fs::{MetadataExt,OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OVERLAPPED,FILE_FLAG_OPEN_NO_RECALL,FILE_FLAG_OPEN_REPARSE_POINT,FILE_GENERIC_READ,DELETE};
    let m=fs::symlink_metadata(path)?;
    ensure!(m.is_file()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"nonresident pull recovery object retained");
    let f=fs::OpenOptions::new().access_mode(FILE_GENERIC_READ|DELETE).share_mode(0)
        .custom_flags(FILE_FLAG_OVERLAPPED|FILE_FLAG_OPEN_NO_RECALL|FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
    let m=f.metadata()?;ensure!(m.is_file()&&m.file_attributes()&(0x400|0x1000|0x40000|0x400000)==0,"pull recovery object changed");
    let _=crate::remote_store::direct_local_file_id(&f)?;
    cloudsync_base::managed_local_security::locked_path_matches(&f,path)?;
    // SAFETY: fresh overlapped handle, still exclusive and never associated with a port.
    Ok(unsafe { Exclusive::from_overlapped(f) }?)
}
#[cfg(windows)]
fn held_pull_file(path:&Path,expected:&Identity,fid:&str)->Result<Option<Exclusive>>{
    use std::os::windows::fs::MetadataExt;
    let m=match fs::symlink_metadata(path){Err(e) if e.kind()==std::io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e.into()),Ok(m)=>m};
    if !m.is_file()||m.file_attributes()&(0x400|0x1000|0x40000|0x400000)!=0{return Ok(None)}
    let held=open_pull_recovery_locked(path)?;
    if held.metadata()?.file_attributes()&(0x400|0x1000|0x40000|0x400000)!=0{return Ok(None)}
    if crate::remote_store::direct_local_file_id(&held)?!=fid||held.metadata()?.len()!=expected.size{return Ok(None)}
    let bytes=cloudsync_base::ordinary_file::copy_checked(&mut held.reader(),&mut std::io::sink(),expected.size)?;
    if &bytes!=expected||crate::remote_store::direct_local_file_id(&held)?!=fid{return Ok(None)}
    cloudsync_base::managed_local_security::locked_path_matches(&held,path)?;
    Ok(Some(held))
}
#[cfg(windows)]
fn pull_name_absent(path:&Path)->Result<bool>{match fs::symlink_metadata(path){Ok(_)=>Ok(false),Err(e) if e.kind()==std::io::ErrorKind::NotFound=>Ok(true),Err(e)=>Err(e.into())}}

fn ensure_bidir_schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS direct_bidirectional_baseline_v1(
            path TEXT PRIMARY KEY,
            kind TEXT NOT NULL,
            size INTEGER NOT NULL,
            digest TEXT NOT NULL,
            strong_etag TEXT,
            local_file_id TEXT
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS direct_bidirectional_protected_v1(
            path TEXT PRIMARY KEY,
            reason TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS direct_bidirectional_journal_v1(
            op_id TEXT PRIMARY KEY,
            path TEXT NOT NULL,
            action TEXT NOT NULL,
            base_size INTEGER,
            base_digest TEXT,
            target_size INTEGER,
            target_digest TEXT,
            aux_path TEXT,
            state TEXT NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS direct_bidirectional_pending_op_v1
            ON direct_bidirectional_journal_v1(op_id) WHERE state='PENDING';
        CREATE TABLE IF NOT EXISTS direct_bidirectional_transform_v1(
            path TEXT PRIMARY KEY,
            codec TEXT NOT NULL,
            wire_size INTEGER NOT NULL,
            wire_digest TEXT NOT NULL
        ) WITHOUT ROWID;",
    )?;
    #[cfg(windows)]
    pull_receipt_schema(db,true)?;
    Ok(())
}

// All selection protection writes and the rescan acknowledgement use one
// short DB-only transaction after complete observations, before data-plane
// reconciliation. Keep the original file/dir and rule predicates verbatim.
fn update_selection_protection<L,R>(
    db: &Connection,
    rules: &Rules,
    changed: bool,
    base_files: &BTreeMap<String,BaselineRow>,
    base_dirs: &BTreeSet<String>,
    local_scan: &ScannedSide<L>,
    remote_scan: &ScannedSide<R>,
) -> Result<BTreeSet<String>> {
    let tx=db.unchecked_transaction()?;
    if changed {
        {
            let mut protect=tx.prepare(
                "INSERT OR IGNORE INTO direct_bidirectional_protected_v1 VALUES(?1,'selection-transition')",
            )?;
            for p in base_files.keys().chain(base_dirs.iter()) {
                let both_present = if base_dirs.contains(p) {
                    local_scan.dirs.contains(p) && remote_scan.dirs.contains(p)
                } else {
                    local_scan.files.contains_key(p) && remote_scan.files.contains_key(p)
                };
                if rules.excludes(p) || !both_present {
                    protect.execute([p])?;
                }
            }
        }
        // Same acknowledgement as clientdb::finish_rules_scan, but atomic
        // with the complete selection-protection update.
        tx.execute("DELETE FROM meta WHERE key='client_exclusions_rescan'", [])?;
    }
    {
        let mut q=tx.prepare("SELECT path FROM direct_bidirectional_protected_v1")?;
        let protected_now=q.query_map([],|r|r.get::<_,String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        let mut clear=tx.prepare("DELETE FROM direct_bidirectional_protected_v1 WHERE path=?1")?;
        for p in protected_now {
            if !rules.excludes(&p)
                && ((local_scan.files.contains_key(&p) && remote_scan.files.contains_key(&p))
                    || (local_scan.dirs.contains(&p) && remote_scan.dirs.contains(&p)))
            {
                clear.execute([&p])?;
            }
        }
    }
    let protected_set={
        let mut q=tx.prepare("SELECT path FROM direct_bidirectional_protected_v1")?;
        let rows=q.query_map([],|r|r.get::<_,String>(0))?
            .collect::<rusqlite::Result<BTreeSet<_>>>()?;
        rows
    };
    tx.commit()?;
    Ok(protected_set)
}

fn inspect_local_file_exact(path: &Path) -> Result<Option<LocalObserved>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(!meta.file_type().is_symlink(), "symbolic link rejected: {}", path.display());
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            meta.file_attributes() & 0x400 == 0,
            "reparse point rejected: {}",
            path.display()
        );
    }
    if meta.is_dir() {
        return Ok(None);
    }
    ensure!(meta.is_file(), "non-regular local entry: {}", path.display());
    let len = meta.len();
    ensure!(len <= MAX_BIDIR_FILE_BYTES, "local file exceeds bidirectional limit");
    let held=cloudsync_base::upload_source::StableUploadSource::open(path)?;
    if held.len()!=len{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
    let f=held.open_reader()?;
    #[cfg(windows)]
    let file_id = crate::remote_store::direct_local_file_id(&f).ok();
    #[cfg(not(windows))]
    let file_id = None;
    let identity = cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&f)?, &mut std::io::sink(), len)?;
    if identity.size!=len||f.metadata()?.len()!=len{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
    held.verify_unchanged()?;
    cloudsync_base::upload_source::scan_resolved(path,held.legacy_file_key(),identity.size);
    Ok(Some(LocalObserved { identity, file_id }))
}

// Hold the observed physical generation and its verified bytes across the
// same-handle no-replace archive rename, rather than reopen an observed name.
#[cfg(windows)]
fn archive_verified_local_delete(
    w: &Workspace, relative: &str, archive: &Path, observed: &LocalObserved,
) -> Result<bool> {
    archive_verified_local_version(w, relative, archive, observed, || Ok(()))
}

#[cfg(windows)]
fn archive_verified_local_version(
    w: &Workspace, relative: &str, archive: &Path, observed: &LocalObserved,
    after_archive: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    let Some(physical) = observed.file_id.as_deref() else { return Ok(false) };
    let Some((path, _source_parents)) =
        crate::remote_store::direct_local_path_lease(&w.root, relative)? else { return Ok(false) };
    let parent = archive.parent().context("missing local archive parent")?;
    ensure!(parent == w.work.join("bidirectional-archive"), "invalid local archive scope");
    let _work_parent = cloudsync_base::model::ordinary_directory_lease(&w.work)?;
    w.verify()?; // both source ancestors and stored workspace parent held
    fs::create_dir_all(parent)?;
    let _archive_parent = cloudsync_base::model::ordinary_directory_lease(parent)?;
    w.verify()?;
    let file = cloudsync_base::managed_local_security::open_move_io(&path, false)?;
    if crate::remote_store::direct_local_file_id(&file)? != physical
        || file.metadata()?.len() != observed.identity.size {
        return Ok(false);
    }
    let actual = cloudsync_base::ordinary_file::copy_checked(
        &mut file.reader(), &mut std::io::sink(), observed.identity.size,
    )?;
    if actual != observed.identity || crate::remote_store::direct_local_file_id(&file)? != physical {
        return Ok(false);
    }
    w.verify()?;
    cloudsync_base::managed_local_security::rename_locked(&file, archive)?;
    after_archive()?;
    Ok(true)
}

// Recovery uses one held verified source and a no-replace destination.
#[cfg(windows)]
fn publish_verified_recovery_stage(w: &Workspace, source: &Path, relative: &str, expected: &Identity) -> Result<()> {
    let parent=source.parent().context("missing recovery source parent")?;
    let _work=cloudsync_base::model::ordinary_directory_lease(&w.work)?;
    w.verify()?;
    let _archive=if parent==w.work { None } else {
        ensure!(parent==w.work.join("bidirectional-archive"), "invalid recovery source scope");
        Some(cloudsync_base::model::ordinary_directory_lease(parent)?)
    };
    let (target,_target_parents)=crate::remote_store::direct_local_path_lease(&w.root,relative)?.context("missing recovery destination parent")?;
    w.verify()?;
    let held=cloudsync_base::managed_local_security::open_move_io(source,false)?;
    let actual=cloudsync_base::ordinary_file::copy_checked(&mut held.reader(),&mut std::io::sink(),expected.size)?;
    ensure!(&actual==expected,"recovery stage content changed");
    w.verify()?;
    cloudsync_base::managed_local_security::rename_locked(&held,&target)
}

enum RemoteDeleteRecovery { Settled, RolledBack, ConflictHeld, HoldPending }
fn classify_remote_delete_recovery(
    conditional_http: bool, local_absent: bool, remote: Option<&Identity>, base: Option<&Identity>,
) -> RemoteDeleteRecovery {
    // The pending row has no durable dispatch success receipt or version
    // proof. A missing name (or same bytes at a recreated name) does not
    // establish that the version-bound DELETE completed or never applied.
    if conditional_http{return RemoteDeleteRecovery::HoldPending}
    if local_absent&&remote.is_none(){RemoteDeleteRecovery::Settled}
    else if remote==base{RemoteDeleteRecovery::RolledBack}
    else{RemoteDeleteRecovery::ConflictHeld}
}

enum SftpDeleteRecovery { Settled, RolledBack, HoldPending }
fn classify_sftp_delete_recovery(
    local_absent: bool, remote: Option<&Identity>, archive: Option<&Identity>, base: Option<&Identity>,
) -> SftpDeleteRecovery {
    let Some(base)=base else{return SftpDeleteRecovery::HoldPending};
    if local_absent&&remote.is_none()&&archive==Some(base){SftpDeleteRecovery::Settled}
    else if remote==Some(base)&&archive.is_none(){SftpDeleteRecovery::RolledBack}
    else{SftpDeleteRecovery::HoldPending}
}

fn conflict_copy_sibling(path: &str, remote_digest: &str) -> Result<String> {
    let short: String = remote_digest.chars().take(8).collect();
    let (dir, leaf) = match path.rsplit_once('/') {
        Some((d, l)) => (Some(d), l),
        None => (None, path),
    };
    let new_leaf = match leaf.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{stem}.conflict-remote-{short}.{ext}")
        }
        _ => format!("{leaf}.conflict-remote-{short}"),
    };
    let candidate = match dir {
        Some(d) => format!("{d}/{new_leaf}"),
        None => new_leaf,
    };
    ensure!(model::valid_path(&candidate), "invalid conflict copy path");
    Ok(candidate)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PullOutcome {
    Applied,
    ConcurrentLocalDrift,
    ConcurrentRemoteDrift,
}

fn is_concurrent_remote_read_drift(err: &anyhow::Error) -> bool {
    if cloudsync_base::upload_source::is_deferred(err.as_ref()){return true}
    for cause in err.chain() {
        if let Some(oe) = cause.downcast_ref::<opendal::Error>() {
            if matches!(
                oe.kind(),
                opendal::ErrorKind::ConditionNotMatch | opendal::ErrorKind::NotFound
            ) {
                return true;
            }
        }
        let msg = cause.to_string();
        if msg.contains("remote content changed during download")
            || msg.contains("remote strong ETag changed during download")
            || msg.contains("remote file disappeared after download")
            || msg.contains("remote file size changed after download")
            || msg.contains("storage changed during complete read")
            || msg.contains("storage file length changed")
            || msg.contains("storage file missing")
            || msg.contains("SFTP object changed during verified read")
            || msg.contains("Local storage file length changed while reading")
            || msg.contains("transformed storage object changed")
            || msg.contains("transformed wire generation changed")
            || msg.contains("transformed plaintext replay differs")
        {
            return true;
        }
    }
    false
}

impl Direct {
    fn archive_dir_local(&self) -> PathBuf {
        self.w.work.join("bidirectional-archive")
    }

    fn record_journal_begin(
        &self,
        path: &str,
        action: &str,
        base: Option<&Identity>,
        target: Option<&Identity>,
        aux_path: Option<&str>,
    ) -> Result<String> {
        let base_size=base.map(|b|i64::try_from(b.size)).transpose().context("Direct pending base size exceeds SQLite INTEGER")?;
        let target_size=target.map(|t|i64::try_from(t.size)).transpose().context("Direct pending target size exceeds SQLite INTEGER")?;
        let op_id = model::new_id();
        let tx = rusqlite::Transaction::new_unchecked(&self.db.db, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO direct_bidirectional_journal_v1(
                op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state
            ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,'PENDING')",
            params![
                op_id,
                path,
                action,
                base_size,
                base.map(|b| b.digest.as_str()),
                target_size,
                target.map(|t| t.digest.as_str()),
                aux_path,
            ],
        )?;
        tx.commit()?;
        Ok(op_id)
    }

    fn commit_file_baseline(
        &self,
        path: &str,
        identity: &Identity,
        strong_etag: Option<&str>,
        local_file_id: Option<&str>,
        stamp: &Stat,
        op_id: Option<&str>,
        webdav_attempt: Option<&direct_webdav_move::Attempt>,
    ) -> Result<()> {
        self.commit_file_baseline_with_pull(path,identity,strong_etag,local_file_id,stamp,op_id,webdav_attempt,None)
    }
    fn commit_file_baseline_with_pull(
        &self,path:&str,identity:&Identity,strong_etag:Option<&str>,local_file_id:Option<&str>,
        stamp:&Stat,op_id:Option<&str>,webdav_attempt:Option<&direct_webdav_move::Attempt>,binding:PullBinding<'_>,
    )->Result<()>{
        let sqlite_size=i64::try_from(identity.size).context("Direct baseline size exceeds SQLite INTEGER")?;
        let shard = model::prefix(path) as i64;
        let entry = Entry {
            kind: "file".into(),
            size: identity.size,
            hash: identity.digest.clone(),
            ..Entry::default()
        };
        let tx = rusqlite::Transaction::new_unchecked(&self.db.db, TransactionBehavior::Immediate)?;
        #[cfg(windows)]
        if let Some((reviewed,receipt))=binding{
            ensure!(op_id==Some(reviewed.op_id.as_str())&&reviewed.path==path&&pull_action(&reviewed.action),"Direct pull baseline binding mismatch");
            let row=tx.query_row("SELECT op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path FROM direct_bidirectional_journal_v1 WHERE op_id=?1 AND state='PENDING'",[&reviewed.op_id],read_pending_row)?;
            ensure!(journal_digest(&row)?==journal_digest(reviewed)?&&pull_receipt(&tx,&row)?.as_ref()==Some(receipt)
                &&row.target_size==Some(identity.size)&&row.target_digest.as_deref()==Some(identity.digest.as_str())
                &&local_file_id==Some(receipt.stage_fid.as_str()),"Direct pull baseline physical generation mismatch");
        }
        if let Some(attempt) = webdav_attempt {
            attempt.verify_before_commit(&tx)?;
        }
        tx.execute(
            "INSERT INTO direct_files(path,shard,entry,stamp) VALUES(?1,?2,?3,?4)
             ON CONFLICT(path) DO UPDATE SET shard=excluded.shard,entry=excluded.entry,stamp=excluded.stamp",
            params![
                path,
                shard,
                serde_json::to_string(&entry.wire())?,
                serde_json::to_string(stamp)?
            ],
        )?;
        tx.execute("DELETE FROM direct_delete_identity WHERE path=?1", [path])?;
        tx.execute(
            "INSERT INTO direct_bidirectional_baseline_v1(path,kind,size,digest,strong_etag,local_file_id)
             VALUES(?1,'file',?2,?3,?4,?5)
             ON CONFLICT(path) DO UPDATE SET kind='file',size=excluded.size,digest=excluded.digest,
                strong_etag=excluded.strong_etag,local_file_id=excluded.local_file_id",
            params![
                path,
                sqlite_size,
                identity.digest,
                strong_etag,
                local_file_id
            ],
        )?;
        tx.execute(
            "DELETE FROM direct_bidirectional_protected_v1 WHERE path=?1",
            [path],
        )?;
        tx.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)", [shard])?;
        tx.execute("DELETE FROM client_pending WHERE path=?1", [path])?;
        if let Some(id) = op_id {
            if binding.is_some() || webdav_attempt.is_some() || self.store.is_s3() || cfg!(windows) && matches!(self.store, Store::Local(_)) {
                ensure!(tx.execute("UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id=?1 AND path=?2 AND state='PENDING'", params![id,path])? == 1, "WebDAV bidirectional journal no longer matches pending operation");
            } else {
            tx.execute(
                "UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id=?1",
                [id],
            )?;
            }
        }
        if let Some(attempt) = webdav_attempt {
            attempt.retire(&tx)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn commit_dir_baseline(&self, path: &str) -> Result<()> {
        let shard = model::prefix(path) as i64;
        let entry = Entry::directory();
        let stamp = Stat {
            file: false,
            size: 0,
            modified: None,
        };
        let tx = rusqlite::Transaction::new_unchecked(&self.db.db, TransactionBehavior::Immediate)?;
        tx.execute(
            "INSERT INTO direct_files(path,shard,entry,stamp) VALUES(?1,?2,?3,?4)
             ON CONFLICT(path) DO UPDATE SET shard=excluded.shard,entry=excluded.entry,stamp=excluded.stamp",
            params![
                path,
                shard,
                serde_json::to_string(&entry.wire())?,
                serde_json::to_string(&stamp)?
            ],
        )?;
        tx.execute(
            "INSERT INTO direct_bidirectional_baseline_v1(path,kind,size,digest,strong_etag,local_file_id)
             VALUES(?1,'dir',0,'',NULL,NULL)
             ON CONFLICT(path) DO UPDATE SET kind='dir',size=0,digest='',strong_etag=NULL,local_file_id=NULL",
            [path],
        )?;
        tx.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)", [shard])?;
        tx.commit()?;
        Ok(())
    }

    fn load_bidir_transform(&self, path: &str) -> Result<Option<(String, Identity)>> {
        let row: Option<(String, i64, String)> = self
            .db
            .db
            .query_row(
                "SELECT codec,wire_size,wire_digest FROM direct_bidirectional_transform_v1 WHERE path=?1",
                [path],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        Ok(row.map(|(codec, sz, digest)| {
            (codec, Identity { size: u64::try_from(sz).unwrap_or(0), digest })
        }))
    }

    fn load_all_bidir_transforms(&self) -> Result<BTreeMap<String, (String, Identity)>> {
        let mut q = self
            .db
            .db
            .prepare("SELECT path,codec,wire_size,wire_digest FROM direct_bidirectional_transform_v1")?;
        let mut out = BTreeMap::new();
        for row in q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })? {
            let (p, codec, sz, digest) = row?;
            out.insert(p, (codec, Identity { size: u64::try_from(sz).unwrap_or(0), digest }));
        }
        Ok(out)
    }

    fn save_bidir_transform(&self, path: &str, wire: Option<&(String, Identity)>) -> Result<()> {
        if let Some((codec, id)) = wire {
            let sz = i64::try_from(id.size).context("wire size exceeds SQLite INTEGER")?;
            self.db.db.execute(
                "INSERT INTO direct_bidirectional_transform_v1(path,codec,wire_size,wire_digest)
                 VALUES(?1,?2,?3,?4)
                 ON CONFLICT(path) DO UPDATE SET codec=excluded.codec,wire_size=excluded.wire_size,wire_digest=excluded.wire_digest",
                params![path, codec, sz, id.digest],
            )?;
        } else {
            self.db.db.execute("DELETE FROM direct_bidirectional_transform_v1 WHERE path=?1", [path])?;
        }
        Ok(())
    }

    fn remove_baseline_row(&self, path: &str, op_id: Option<&str>) -> Result<()> {
        let shard = model::prefix(path) as i64;
        let tx = rusqlite::Transaction::new_unchecked(&self.db.db, TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM direct_files WHERE path=?1", [path])?;
        tx.execute("DELETE FROM direct_delete_identity WHERE path=?1", [path])?;
        tx.execute("DELETE FROM direct_bidirectional_transform_v1 WHERE path=?1", [path])?;
        tx.execute(
            "DELETE FROM direct_bidirectional_baseline_v1 WHERE path=?1",
            [path],
        )?;
        tx.execute(
            "DELETE FROM direct_bidirectional_protected_v1 WHERE path=?1",
            [path],
        )?;
        tx.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)", [shard])?;
        tx.execute("DELETE FROM client_pending WHERE path=?1", [path])?;
        if let Some(id) = op_id {
            if self.store.is_s3() || cfg!(windows) && matches!(self.store,Store::Local(_)){
                ensure!(tx.execute("UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id=?1 AND path=?2 AND state='PENDING'",params![id,path])?==1,
                    "Local peer deletion journal no longer matches pending operation");
            }else{
                tx.execute("UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id=?1",[id])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn mark_journal_state(&self, op_id: &str, state: &str) -> Result<()> {
        let tx = rusqlite::Transaction::new_unchecked(&self.db.db, TransactionBehavior::Immediate)?;
        tx.execute(
            "UPDATE direct_bidirectional_journal_v1 SET state=?2 WHERE op_id=?1",
            params![op_id, state],
        )?;
        tx.commit()?;
        Ok(())
    }

    // Exact pending operation and physical stage/predecessor generations
    // committed before first local rename. No old pending name adoption.
    #[cfg(windows)]
    fn record_windows_pull_receipt(&self,op:&str,path:&str,stage_fid:&str,base_fid:Option<&str>,target:&Path,archive:Option<&Path>)->Result<(JournalRow,PullReceipt)>{
        let (_root,root_fid)=held_directory_id(&self.w.root)?;
        let (_work,work_fid)=held_directory_id(&self.w.work)?;
        let (_parent,parent_fid)=held_directory_id(target.parent().context("pull parent")?)?;
        let archive_hold=archive.map(held_directory_id).transpose()?;
        let archive_fid=archive_hold.as_ref().map(|(_,id)|id.as_str());
        let tx=rusqlite::Transaction::new_unchecked(&self.db.db,TransactionBehavior::Immediate)?;
        ensure!(pull_receipt_schema(&tx,false)?,"missing Direct pull receipt schema");
        let full:i64=tx.query_row("PRAGMA synchronous",[],|r|r.get(0))?;ensure!(full>=2,"Direct pull receipt requires FULL durability");
        let row=tx.query_row("SELECT op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path FROM direct_bidirectional_journal_v1 WHERE op_id=?1 AND state='PENDING'",[op],read_pending_row)?;
        validate_pending_row(&row)?;
        ensure!(row.path==path&&pull_action(&row.action)&&row.base_size.is_some()==base_fid.is_some()&&base_fid.is_some()==archive_fid.is_some(),"Direct pull receipt binding");
        ensure!(tx.execute("INSERT INTO main.direct_bidirectional_pull_receipt_v1 VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![op,journal_digest(&row)?,stage_fid,base_fid,root_fid,work_fid,parent_fid,archive_fid])?==1,"Direct pull receipt insert");
        let receipt=pull_receipt(&tx,&row)?.context("Direct pull receipt insert readback")?;
        tx.commit().context("Direct pull receipt uncertain; retain stage; do not replay")?;Ok((row,receipt))
    }
    #[cfg(windows)]
    fn finish_windows_pull_recovery(&self,row:&JournalRow,receipt:&PullReceipt,outcome:&str)->Result<()>{
        let tx=rusqlite::Transaction::new_unchecked(&self.db.db,TransactionBehavior::Immediate)?;
        let current=tx.query_row("SELECT op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path FROM direct_bidirectional_journal_v1 WHERE op_id=?1 AND state='PENDING'",[&row.op_id],read_pending_row)?;
        ensure!(journal_digest(&current)?==journal_digest(row)?&&pull_receipt(&tx,&current)?.as_ref()==Some(receipt),"Direct pull recovery journal changed");
        ensure!(tx.execute("UPDATE direct_bidirectional_journal_v1 SET state=?2 WHERE op_id=?1 AND state='PENDING'",params![row.op_id,outcome])?==1,"Direct pull recovery CAS");
        tx.commit().context("Direct pull recovery settlement uncertain; do not replay")?;Ok(())
    }
    #[cfg(windows)]
    fn recover_windows_pull(&self,row:&JournalRow,remote:Option<&DirectRemoteObservation>)->Result<&'static str>{
        let Some(receipt)=pull_receipt(&self.db.db,row)? else{return Ok("HOLD_PENDING")};
        let desired=Identity{size:row.target_size.context("pull target size")?,digest:row.target_digest.clone().context("pull target digest")?};
        let base=row.base_size.zip(row.base_digest.clone()).map(|(size,digest)|Identity{size,digest});
        let Some((target,_parents))=crate::remote_store::direct_local_path_lease(&self.w.root,&row.path)? else{return Ok("HOLD_PENDING")};
        let (_root,root_fid)=held_directory_id(&self.w.root)?;
        let (_work,work_fid)=held_directory_id(&self.w.work)?;
        let (_parent,parent_fid)=held_directory_id(target.parent().context("pull parent")?)?;
        if root_fid!=receipt.root_fid||work_fid!=receipt.work_fid||parent_fid!=receipt.parent_fid{return Ok("HOLD_PENDING")}
        let archive=self.archive_dir_local();
        let _archive=if let Some(want)=receipt.archive_fid.as_ref(){
            let (h,id)=held_directory_id(&archive)?;if &id!=want{return Ok("HOLD_PENDING")}Some(h)
        }else{None};
        let stage=self.w.work.join(format!("bidir-stage-{}",row.op_id));
        let prev=archive.join(format!("previous-{}",row.op_id));
        let old=match (base.as_ref(),receipt.base_fid.as_deref()){
            (Some(identity),Some(fid))=>held_pull_file(&prev,identity,fid)?,
            (None,None)=>None,_=>return Ok("HOLD_PENDING"),
        };
        let old_retained=if base.is_some(){old.is_some()}else{pull_name_absent(&prev)?};
        let remote_current=remote.is_some_and(|r|r.identity==desired);
        // Already-published exact stage FID at active name, no stage-name
        // alias, and previous generation still held for an update.
        let mut published=if old_retained&&pull_name_absent(&stage)?{
            held_pull_file(&target,&desired,&receipt.stage_fid)?
        }else{None};
        // Complete exact held stage only into genuinely absent destination.
        if published.is_none()&&old_retained&&pull_name_absent(&target)?&&remote_current{
            if let Some(held)=held_pull_file(&stage,&desired,&receipt.stage_fid)?{
                self.w.verify()?;cloudsync_base::managed_local_security::rename_locked(&held,&target)?;cloudsync_base::managed_local_security::locked_path_matches(&held,&target)?;published=Some(held);
            }
        }
        if let Some(held)=published{
            if row.action!="CONFLICT_COPY_PULL"&&!remote_current{return Ok("HOLD_PENDING")}
            ensure!(cloudsync_base::ordinary_file::copy_checked(&mut held.reader(),&mut std::io::sink(),desired.size)?==desired
                &&crate::remote_store::direct_local_file_id(&held)?==receipt.stage_fid,"published recovery generation changed");
            cloudsync_base::managed_local_security::locked_path_matches(&held,&target)?;
            self.w.verify()?;
            if row.action=="CONFLICT_COPY_PULL"{self.finish_windows_pull_recovery(row,&receipt,"SETTLED")?;}
            else{
                let r=remote.context("missing exact remote recovery observation")?;
                let stamp=Stat{file:true,size:desired.size,modified:r.modified.clone()};
                self.commit_file_baseline_with_pull(&row.path,&desired,r.strong_etag.as_deref(),Some(&receipt.stage_fid),&stamp,Some(&row.op_id),None,Some((row,&receipt)))?;
            }
            return Ok("SETTLED")
        }
        // Safe old generation rollback only with known physical predecessor;
        // unknown bytes/objects remain under their existing names.
        if let (Some(identity),Some(fid))=(base.as_ref(),receipt.base_fid.as_deref()){
            if pull_name_absent(&prev)?{
                if let Some(_held)=held_pull_file(&target,identity,fid)?{
                    self.finish_windows_pull_recovery(row,&receipt,"ROLLED_BACK")?;return Ok("ROLLED_BACK")
                }
            }
            if pull_name_absent(&target)?{
                if let Some(held)=old{
                    let stage_hold=if !pull_name_absent(&stage)?{
                        use std::os::windows::fs::MetadataExt;
                        let m=fs::symlink_metadata(&stage)?;
                        if !m.is_file()||m.file_attributes()&(0x400|0x1000|0x40000|0x400000)!=0{return Ok("HOLD_PENDING")}
                        let s=open_pull_recovery_locked(&stage)?;
                        if s.metadata()?.file_attributes()&(0x400|0x1000|0x40000|0x400000)!=0{return Ok("HOLD_PENDING")}
                        if crate::remote_store::direct_local_file_id(&s)?!=receipt.stage_fid{return Ok("HOLD_PENDING")}
                        Some(s)
                    }else{None};
                    let _stage_hold=stage_hold;
                    self.w.verify()?;cloudsync_base::managed_local_security::rename_locked(&held,&target)?;
                    cloudsync_base::managed_local_security::locked_path_matches(&held,&target)?;
                    self.finish_windows_pull_recovery(row,&receipt,"ROLLED_BACK")?;return Ok("ROLLED_BACK")
                }
            }
        }
        Ok("HOLD_PENDING")
    }

    fn recover_bidirectional_journal(&self) -> Result<(usize, BTreeSet<String>)> {
        let mut q = self.db.db.prepare(BIDIR_PENDING_READ)?;
        let pending = q
            .query_map([], read_pending_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        for row in &pending { validate_pending_row(row)?; }

        let mut recovered = 0usize;
        let mut held_conflicts = BTreeSet::new();
        let archive_dir = self.archive_dir_local();
        for row in pending {
            #[cfg(windows)]
            if pull_action(&row.action){
                let result=if pull_receipt(&self.db.db,&row)?.is_none(){"HOLD_PENDING"}else{
                    let remote_path=if row.action=="CONFLICT_COPY_PULL"{row.aux_path.as_deref().context("missing conflict copy source")?}else{&row.path};
                    ensure!(model::valid_path(remote_path),"invalid pull recovery source");
                    let remote=self.store.observe_direct_verified(&Self::remote_file_path(remote_path)?,MAX_BIDIR_FILE_BYTES)?;
                    self.recover_windows_pull(&row,remote.as_ref())?
                };
                if result=="HOLD_PENDING"{held_conflicts.insert(row.path.clone());}else{recovered+=1;}
                println!("SYNC BIDIRECTIONAL RECOVERY {}",serde_json::json!({"op_id":row.op_id,"path":row.path,"action":row.action,"outcome":result}));
                continue
            }
            let base_id = row
                .base_size
                .zip(row.base_digest.clone())
                .map(|(size, digest)| Identity { size, digest });
            let target_id = row
                .target_size
                .zip(row.target_digest.clone())
                .map(|(size, digest)| Identity { size, digest });
            let local_path = self.w.path(&row.path)?;
            let remote_key = Self::remote_file_path(&row.path)?;
            let local_obs = inspect_local_file_exact(&local_path)?;
            let remote_obs = self
                .store
                .observe_direct_verified(&remote_key, MAX_BIDIR_FILE_BYTES)?;
            let stage_path = self.w.work.join(format!("bidir-stage-{}", row.op_id));
            let prev_path = archive_dir.join(format!("previous-{}", row.op_id));

            let outcome = match row.action.as_str() {
                "CONFLICT_COPY_PULL" => {
                    let desired = target_id.context("journal target identity missing")?;
                    if local_obs.as_ref().is_some_and(|l| l.identity == desired) {
                        #[cfg(not(windows))]
                        if stage_path.exists() {
                            let _ = fs::remove_file(&stage_path);
                        }
                        self.mark_journal_state(&row.op_id, "SETTLED")?;
                        "SETTLED"
                    } else if local_obs.is_none()
                        && inspect_local_file_exact(&stage_path)?
                            .as_ref()
                            .is_some_and(|s| s.identity == desired)
                    {
                        #[cfg(windows)]
                        publish_verified_recovery_stage(&self.w, &stage_path, &row.path, &desired)?;
                        #[cfg(not(windows))]
                        fs::rename(&stage_path, &local_path)?;
                        self.mark_journal_state(&row.op_id, "SETTLED")?;
                        "SETTLED"
                    } else {
                        #[cfg(not(windows))]
                        if stage_path.exists() {
                            let _ = fs::remove_file(&stage_path);
                        }
                        self.mark_journal_state(&row.op_id, "ROLLED_BACK")?;
                        "ROLLED_BACK"
                    }
                }
                "PULL_CREATE" | "PULL_UPDATE" | "RENAME_TO_LOCAL" => {
                    let desired = target_id.context("journal target identity missing")?;
                    if local_obs.as_ref().is_some_and(|l| l.identity == desired)
                        && remote_obs.as_ref().is_some_and(|r| r.identity == desired)
                    {
                        #[cfg(not(windows))]
                        if stage_path.exists() {
                            let _ = fs::remove_file(&stage_path);
                        }
                        let r = remote_obs.as_ref().unwrap();
                        let stamp = Stat {
                            file: true,
                            size: desired.size,
                            modified: r.modified.clone(),
                        };
                        self.commit_file_baseline(
                            &row.path,
                            &desired,
                            r.strong_etag.as_deref(),
                            local_obs.as_ref().and_then(|l| l.file_id.as_deref()),
                            &stamp,
                            Some(&row.op_id),
                            None,
                        )?;
                        "SETTLED"
                    } else if local_obs.is_none()
                        && base_id.is_none()
                        && inspect_local_file_exact(&stage_path)?
                            .as_ref()
                            .is_some_and(|s| s.identity == desired)
                        && remote_obs.as_ref().is_some_and(|r| r.identity == desired)
                    {
                        #[cfg(windows)]
                        publish_verified_recovery_stage(&self.w, &stage_path, &row.path, &desired)?;
                        #[cfg(not(windows))]
                        fs::rename(&stage_path, &local_path)?;
                        let after = inspect_local_file_exact(&local_path)?
                            .context("recovered created local file missing after rename")?;
                        ensure!(after.identity == desired, "recovered created local file drifted");
                        let r = remote_obs.as_ref().unwrap();
                        let stamp = Stat {
                            file: true,
                            size: desired.size,
                            modified: r.modified.clone(),
                        };
                        self.commit_file_baseline(
                            &row.path,
                            &desired,
                            r.strong_etag.as_deref(),
                            after.file_id.as_deref(),
                            &stamp,
                            Some(&row.op_id),
                            None,
                        )?;
                        "SETTLED"
                    } else if local_obs.is_none()
                        && base_id.is_some()
                        && inspect_local_file_exact(&prev_path)?
                            .as_ref()
                            .is_some_and(|p| Some(&p.identity) == base_id.as_ref())
                    {
                        // Interrupted right between moving old target to previous-<op_id> and moving stage to target!
                        if inspect_local_file_exact(&stage_path)?
                            .as_ref()
                            .is_some_and(|s| s.identity == desired)
                            && remote_obs.as_ref().is_some_and(|r| r.identity == desired)
                        {
                            #[cfg(windows)]
                        publish_verified_recovery_stage(&self.w, &stage_path, &row.path, &desired)?;
                        #[cfg(not(windows))]
                        fs::rename(&stage_path, &local_path)?;
                            let after = inspect_local_file_exact(&local_path)?
                                .context("recovered local file missing after rename")?;
                            ensure!(after.identity == desired, "recovered local file drifted");
                            let r = remote_obs.as_ref().unwrap();
                            let stamp = Stat {
                                file: true,
                                size: desired.size,
                                modified: r.modified.clone(),
                            };
                            self.commit_file_baseline(
                                &row.path,
                                &desired,
                                r.strong_etag.as_deref(),
                                after.file_id.as_deref(),
                                &stamp,
                                Some(&row.op_id),
                                None,
                            )?;
                            "SETTLED"
                        } else {
                            #[cfg(not(windows))]
                        if stage_path.exists() {
                                fs::create_dir_all(&archive_dir)?;
                                let _ = fs::rename(
                                    &stage_path,
                                    archive_dir.join(format!("retained-{}", row.op_id)),
                                );
                            }
                            #[cfg(windows)]
                            publish_verified_recovery_stage(&self.w, &prev_path, &row.path,
                                base_id.as_ref().context("missing recovery predecessor")?)?;
                            #[cfg(not(windows))]
                            fs::rename(&prev_path, &local_path)?;
                            self.mark_journal_state(&row.op_id, "ROLLED_BACK")?;
                            "ROLLED_BACK"
                        }
                    } else if local_obs.as_ref().map(|l| &l.identity) == base_id.as_ref() {
                        #[cfg(not(windows))]
                        if stage_path.exists() {
                            fs::create_dir_all(&archive_dir)?;
                            let _ = fs::rename(
                                &stage_path,
                                archive_dir.join(format!("retained-{}", row.op_id)),
                            );
                        }
                        self.mark_journal_state(&row.op_id, "ROLLED_BACK")?;
                        "ROLLED_BACK"
                    } else {
                        held_conflicts.insert(row.path.clone());
                        self.mark_journal_state(&row.op_id, "CONFLICT_HELD")?;
                        "CONFLICT_HELD"
                    }
                }
                "PUSH_CREATE" | "PUSH_UPDATE" | "RENAME_TO_REMOTE" if self.store.is_s3()=>{
                    // No durable dispatch-success receipt survived restart.
                    held_conflicts.insert(row.path.clone());
                    "HOLD_PENDING"
                }
                "PUSH_CREATE" | "PUSH_UPDATE" | "RENAME_TO_REMOTE" => {
                    let desired = target_id.context("journal push target missing")?;
                    #[cfg(windows)]
                    if matches!(self.store,Store::Local(_)) {
                        let archive_present=row.action=="PUSH_UPDATE" &&
                            self.store.local_peer_replacement_archive_present(&row.op_id)?;
                        // Pending journal has no durable physical-generation
                        // publication receipt. Equal desired bytes at a reopened
                        // pathname are not proof it is our published generation.
                        let may_have_published=remote_obs.as_ref().is_some_and(|r|r.identity==desired)
                            || archive_present;
                        if may_have_published {
                            held_conflicts.insert(row.path.clone());
                            println!("SYNC BIDIRECTIONAL RECOVERY {}",serde_json::json!({"op_id":row.op_id,"path":row.path,"outcome":"HOLD_PENDING"}));
                            continue;
                        }
                    }
                    if remote_obs.as_ref().is_some_and(|r| r.identity == desired)
                        && local_obs.as_ref().is_some_and(|l| l.identity == desired)
                    {
                        let r = remote_obs.as_ref().unwrap();
                        let stamp = Stat {
                            file: true,
                            size: desired.size,
                            modified: r.modified.clone(),
                        };
                        self.commit_file_baseline(
                            &row.path,
                            &desired,
                            r.strong_etag.as_deref(),
                            local_obs.as_ref().and_then(|l| l.file_id.as_deref()),
                            &stamp,
                            Some(&row.op_id),
                            None,
                        )?;
                        "SETTLED"
                    } else if remote_obs.as_ref().map(|r| &r.identity) == base_id.as_ref() {
                        self.mark_journal_state(&row.op_id, "ROLLED_BACK")?;
                        "ROLLED_BACK"
                    } else {
                        held_conflicts.insert(row.path.clone());
                        self.mark_journal_state(&row.op_id, "CONFLICT_HELD")?;
                        "CONFLICT_HELD"
                    }
                }
                "DELETE_LOCAL" => {
                    if local_obs.is_none() && remote_obs.is_none() {
                        self.remove_baseline_row(&row.path, Some(&row.op_id))?;
                        "SETTLED"
                    } else if local_obs.as_ref().map(|l| &l.identity) == base_id.as_ref() {
                        self.mark_journal_state(&row.op_id, "ROLLED_BACK")?;
                        "ROLLED_BACK"
                    } else {
                        held_conflicts.insert(row.path.clone());
                        self.mark_journal_state(&row.op_id, "CONFLICT_HELD")?;
                        "CONFLICT_HELD"
                    }
                }
                "DELETE_REMOTE" => {
                    #[cfg(windows)]
                    if matches!(self.store,Store::Local(_)) &&
                        (remote_obs.is_none()||self.store.local_peer_delete_archive_present(&row.op_id)?) {
                        // No durable physical generation/disposition receipt:
                        // absence or a recreated equal file cannot settle it.
                        held_conflicts.insert(row.path.clone());
                        println!("SYNC BIDIRECTIONAL RECOVERY {}",serde_json::json!({"op_id":row.op_id,"path":row.path,"outcome":"HOLD_PENDING"}));
                        continue;
                    }
                    let disposition=if self.store.is_sftp(){
                        let quarantine=self.store.sftp_delete_quarantine_observation(&remote_key,&row.op_id)?;
                        match classify_sftp_delete_recovery(local_obs.is_none(),remote_obs.as_ref().map(|r|&r.identity),quarantine.as_ref(),base_id.as_ref()){
                            SftpDeleteRecovery::Settled=>RemoteDeleteRecovery::Settled,
                            SftpDeleteRecovery::RolledBack=>RemoteDeleteRecovery::RolledBack,
                            SftpDeleteRecovery::HoldPending=>RemoteDeleteRecovery::HoldPending,
                        }
                    }else{
                        classify_remote_delete_recovery(self.store.is_s3()||self.store.is_webdav(),
                            local_obs.is_none(),remote_obs.as_ref().map(|r|&r.identity),base_id.as_ref())
                    };
                    #[cfg(not(windows))]
                    let disposition=if matches!(self.store,Store::Local(_)){
                        // An occupied archive rules out rollback and a fresh delete of
                        // a surviving or recreated peer. Only settle a verified move.
                        let key=format!(".cloudsync-direct/bidirectional-archive/deleted-{}",row.op_id);
                        match self.store.stat(&key)?{
                            None=>disposition, // pre-move or legacy unarchived delete
                            Some(s) if matches!(disposition,RemoteDeleteRecovery::Settled)
                                &&s.file&&Some(s.size)==row.base_size
                                &&self.store.observe_direct_verified(&key,MAX_BIDIR_FILE_BYTES)?
                                    .as_ref().map(|a|&a.identity)==base_id.as_ref()
                                &&self.store.stat(&remote_key)?.is_none()=>disposition,
                            Some(_)=>RemoteDeleteRecovery::ConflictHeld,
                        }
                    }else{disposition};
                    match disposition{
                        RemoteDeleteRecovery::Settled=>{
                            self.remove_baseline_row(&row.path,Some(&row.op_id))?;
                            "SETTLED"
                        }
                        RemoteDeleteRecovery::RolledBack=>{
                            self.mark_journal_state(&row.op_id,"ROLLED_BACK")?;
                            "ROLLED_BACK"
                        }
                        RemoteDeleteRecovery::ConflictHeld=>{
                            held_conflicts.insert(row.path.clone());
                            self.mark_journal_state(&row.op_id,"CONFLICT_HELD")?;
                            "CONFLICT_HELD"
                        }
                        RemoteDeleteRecovery::HoldPending=>{
                            // Both unknown HTTP dispatch and unproved SFTP
                            // quarantine remain guarded across every pass.
                            held_conflicts.insert(row.path.clone());
                            "HOLD_PENDING"
                        }
                    }
                }
                _ => {
                    let _ = row.aux_path;
                    held_conflicts.insert(row.path.clone());
                    self.mark_journal_state(&row.op_id, "CONFLICT_HELD")?;
                    "CONFLICT_HELD"
                }
            };
            if outcome != "HOLD_PENDING" { recovered += 1; }
            println!(
                "SYNC BIDIRECTIONAL RECOVERY {}",
                serde_json::json!({
                    "op_id": row.op_id,
                    "path": row.path,
                    "action": row.action,
                    "outcome": outcome
                })
            );
        }
        Ok((recovered, held_conflicts))
    }

    fn scan_local_bidirectional(&self, rules: &Rules) -> Result<ScannedSide<LocalObserved>> {
        fn walk(
            root: &Path,
            dir: &Path,
            prefix: &str,
            rules: &Rules,
            out: &mut ScannedSide<LocalObserved>,
        ) -> Result<()> {
            let iter = fs::read_dir(dir)?;
            for item in iter {
                let item = item?;
                let name = item
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("non-Unicode local filename"))?;
                if name.eq_ignore_ascii_case(model::WORK)
                    || name.to_ascii_lowercase().starts_with(".cloudsync-upload-")
                {
                    continue;
                }
                let logical = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                ensure!(model::valid_path(&logical), "invalid local path: {logical}");
                let scope = rules.scope(&logical);
                if scope == Scope::Exclude {
                    out.guarded.insert(logical);
                    continue;
                }
                let full = item.path();
                let meta = fs::symlink_metadata(&full)?;
                let approved_junction = cloudsync_base::links::is_approved_junction(&full, root);
                let approved_hardlink = !approved_junction && cloudsync_base::links::is_approved_hardlink(&full, root);
                if meta.file_type().is_symlink() {
                    if let Some((strm_rel, _bytes, strm_entry)) =
                        cloudsync_base::links::inspect_symlink_as_strm(&full, &logical, root)?
                    {
                        if rules.scope(&strm_rel) == Scope::Include {
                            out.files.insert(
                                strm_rel,
                                LocalObserved {
                                    identity: Identity { size: strm_entry.size, digest: strm_entry.hash },
                                    file_id: Some(strm_entry.file_key),
                                },
                            );
                        }
                        continue;
                    }
                }
                ensure!(
                    !meta.file_type().is_symlink(),
                    "symbolic link in workspace: {logical}"
                );
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    ensure!(
                        approved_junction || meta.file_attributes() & 0x400 == 0,
                        "reparse point in workspace: {logical}"
                    );
                }
                if approved_junction || meta.is_dir() {
                    if scope == Scope::Include {
                        out.dirs.insert(logical.clone());
                    } else {
                        out.traverse_dirs.insert(logical.clone());
                    }
                    walk(root, &full, &logical, rules, out)?;
                } else if meta.is_file() {
                    if scope == Scope::Include {
                        let obs:Result<Option<LocalObserved>>=if approved_hardlink{
                            (||{
                                let held=cloudsync_base::upload_source::StableUploadSource::open_approved_hardlink(&full,root)?;
                                let f=held.open_reader()?;let m=f.metadata()?;
                                let mut r=cloudsync_transfer_io::file::Reader::new(&f,0)?;
                                let id=cloudsync_base::ordinary_file::copy_checked(&mut r,&mut std::io::sink(),held.len())?;
                                if id.size!=held.len(){return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
                                held.verify_unchanged()?;
                                cloudsync_base::upload_source::scan_resolved(&full,held.legacy_file_key(),id.size);
                                Ok(Some(LocalObserved{identity:id,file_id:Some(model::file_key(&full,&m))}))
                            })()
                        }else{inspect_local_file_exact(&full)};
                        match obs{
                            Ok(Some(obs))=>{out.files.insert(logical,obs);}
                            Ok(None)=>{out.guarded.insert(logical);out.source_deferred=true;}
                            Err(error) if cloudsync_base::upload_source::scan_deferred(&full,error.as_ref()).is_some()=>{
                                out.guarded.insert(logical);out.source_deferred=true;
                            }
                            Err(error)=>return Err(error)
                        }
                    } else {
                        out.guarded.insert(logical);
                    }
                } else {
                    anyhow::bail!("unsupported local entry: {logical}");
                }
            }
            Ok(())
        }
        let mut out = ScannedSide::default();
        walk(&self.w.root, &self.w.root, "", rules, &mut out)?;
        Ok(out)
    }

    fn scan_remote_bidirectional(
        &self,
        rules: &Rules,
        empty_baseline: bool,
    ) -> Result<ScannedSide<DirectRemoteObservation>> {
        let mut out = ScannedSide::default();
        let mut todo = vec!["files".to_owned()];
        let mut seen_folded = BTreeSet::new();
        while let Some(dir) = todo.pop() {
            #[cfg(test)]
            tests::BEFORE_REMOTE_LIST.with_borrow(|hook| {
                if let Some(f) = hook { f(&dir); }
            });
            let Some(children) = self.store.direct_list_existing_children(&dir)? else {
                ensure!(dir == "files", "remote directory changed during discovery: {dir}; retry sync");
                ensure!(empty_baseline, "remote files directory is missing; nothing was deleted; restore it and retry sync");
                continue;
            };
            for (child, is_dir) in children {
                let raw_p = child
                    .strip_prefix("files/")
                    .context("remote listing outside Direct files namespace")?;
                let p_owned = if is_dir {
                    raw_p.to_owned()
                } else {
                    Self::logical_file_from_remote(raw_p)?
                };
                let p = p_owned.as_str();
                if p.split('/')
                    .any(|seg| seg.to_ascii_lowercase().starts_with(".cloudsync-upload-"))
                {
                    continue;
                }
                ensure!(model::valid_path(p), "invalid remote Direct path: {p}");
                ensure!(
                    seen_folded.insert(p.to_lowercase()),
                    "ambiguous case-colliding remote path: {p}"
                );
                ensure!(
                    seen_folded.len() <= 20_000_000,
                    "Direct bidirectional remote discovery limit exceeded"
                );
                let scope = rules.scope(p);
                if scope == Scope::Exclude {
                    out.guarded.insert(p.to_owned());
                    continue;
                }
                if is_dir {
                    if scope == Scope::Include {
                        out.dirs.insert(p.to_owned());
                    } else {
                        out.traverse_dirs.insert(p.to_owned());
                    }
                    todo.push(child);
                } else if scope == Scope::Include {
                    if let Some(obs) = self
                        .store
                        .observe_direct_verified(&child, MAX_BIDIR_FILE_BYTES)?
                    {
                        out.files.insert(p.to_owned(), obs);
                    }
                } else {
                    out.guarded.insert(p.to_owned());
                }
            }
        }
        Ok(out)
    }

    fn ensure_local_ancestors_for_pull(
        &self,
        path: &str,
        rules: &Rules,
        remote_dirs: &BTreeSet<String>,
        remote_traverse: &BTreeSet<String>,
    ) -> Result<()> {
        let mut prefix = String::new();
        for seg in path.split('/').take(path.matches('/').count()) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let dir_path = self.w.path(&prefix)?;
            match fs::symlink_metadata(&dir_path) {
                Ok(m) => {
                    ensure!(
                        m.is_dir() && !m.file_type().is_symlink(),
                        "local parent occupied by non-directory: {prefix}"
                    );
                    #[cfg(windows)]
                    {
                        use std::os::windows::fs::MetadataExt;
                        ensure!(
                            cloudsync_base::links::is_approved_junction(&dir_path, &self.w.root) || m.file_attributes() & 0x400 == 0,
                            "local parent is a reparse point: {prefix}"
                        );
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    let sc = rules.scope(&prefix);
                    ensure!(
                        (sc == Scope::Include && remote_dirs.contains(&prefix))
                            || (sc == Scope::TraverseOnly && remote_traverse.contains(&prefix)),
                        "unqualified structural local parent: {prefix}"
                    );
                    fs::create_dir(&dir_path)?;
                    if sc == Scope::Include {
                        self.commit_dir_baseline(&prefix)?;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn pull_remote_to_local(
        &self,
        path: &str,
        remote_obs: &DirectRemoteObservation,
        observed_local: Option<&LocalObserved>,
        rules: &Rules,
        remote_dirs: &BTreeSet<String>,
        remote_traverse: &BTreeSet<String>,
        action_override: Option<(&str, &str)>,
    ) -> Result<PullOutcome> {
        let expected_local = observed_local.map(|o| &o.identity);
        self.ensure_local_ancestors_for_pull(path, rules, remote_dirs, remote_traverse)?;
        let (action, aux) = match action_override {
            Some((act, a)) => (act, Some(a)),
            None => (
                if expected_local.is_some() {
                    "PULL_UPDATE"
                } else {
                    "PULL_CREATE"
                },
                None,
            ),
        };
        let remote_source_path = match action_override {
            Some(("CONFLICT_COPY_PULL", src)) => src,
            _ => path,
        };
        let recorded_transform = self.load_bidir_transform(remote_source_path)?;
        let recorded_codec = recorded_transform.as_ref().map(|(c, _)| c.as_str());
        let remote_key = Self::remote_file_path(remote_source_path)?;
        // Check header against the prior content observation. Self-describing
        // CSCOMP needs decoding even without a configured transform policy.
        // The actual staged plain body repeats the header check before commit.
        let prepared=(||->Result<_>{
            let reader=self.store.prepare_direct_decode_ranges(&remote_key,remote_obs)?;
            let stored=reader.stat()?.context("remote file disappeared after download")?;
            let head=reader.fetch(0,stored.size.min(wps365_sdk::transform::CRYPT_HEADER_SIZE as u64))?;
            Ok((reader,stored,head))
        })();
        let (reader,stored,head)=match prepared{
            Ok(v)=>v,Err(e) if is_concurrent_remote_read_drift(&e)=>return Ok(PullOutcome::ConcurrentRemoteDrift),
            Err(e)=>return Err(e),
        };
        let needs_decode=self.transforms.is_some()
            ||recorded_codec.is_some_and(|c|!c.is_empty()&&c!="plain")
            ||!matches!(wps365_sdk::transform::probe_self_describing_header(&head),
                wps365_sdk::transform::SelfDescribingKind::Plain);
        let decode=|r:&mut dyn std::io::Read,w:&mut dyn std::io::Write|
            cloudsync_base::storage_transforms::decode_any_reader_with_logical_limit(
                self.transforms.as_ref(),remote_source_path,recorded_codec,r,stored.size,w,Some(MAX_BIDIR_FILE_BYTES));
        let plan=if needs_decode{
            let result=cloudsync_base::store_stream_decode::plan_decode(&stored,
                |pos,len|reader.fetch(pos,len),||reader.stat(),0,0,&mut std::io::sink(),decode);
            let plan=match result{
                Ok(plan)=>plan,
                Err(error)=>{
                    if let Some(kind)=cloudsync_base::storage_transforms::classify_decrypt_failure(&error){
                        let lp=self.w.path(path).ok();
                        cloudsync_base::storage_transforms::report_decrypt_error(lp.as_deref(),path,kind,false);
                    }
                    if is_concurrent_remote_read_drift(&error){return Ok(PullOutcome::ConcurrentRemoteDrift)}
                    return Err(error)
                }
            };
            if plan.wire_len()!=remote_obs.identity.size||plan.wire_digest().to_hex().as_str()!=remote_obs.identity.digest{
                return Ok(PullOutcome::ConcurrentRemoteDrift)
            }
            Some(plan)
        }else{None};
        let target_identity=plan.as_ref().map(|plan|Identity{
            size:plan.logical_len(),digest:plan.logical_digest().to_hex().to_string(),
        }).unwrap_or_else(||remote_obs.identity.clone());
        let decoded_wire_meta=plan.as_ref().filter(|p|p.codec()!="plain")
            .map(|p|(p.codec().to_owned(),remote_obs.identity.clone()));
        let op_id = self.record_journal_begin(
            path,
            action,
            expected_local,
            Some(&target_identity),
            aux,
        )?;
        let stage_path = self.w.work.join(format!("bidir-stage-{op_id}"));

        #[cfg(windows)]
        let stage_file = cloudsync_base::managed_local_security::open_move_io(&stage_path, true)?;
        #[cfg(not(windows))]
        let stage_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&stage_path)?;

        let downloaded = (|| -> Result<DirectRemoteObservation> {
            let mut obs=remote_obs.clone();
            #[cfg(windows)]
            let mut output=stage_file.writer();
            #[cfg(not(windows))]
            let mut output=cloudsync_transfer_io::file::Writer::new(&stage_file,0)?;
            if let Some(plan)=plan.as_ref(){
                plan.replay(|pos,len|reader.fetch(pos,len),||reader.stat(),
                    0,plan.logical_len(),&mut output,decode)?;
                obs.identity=target_identity.clone();
            }else{
                obs=self.store.read_direct_verified(&remote_key,remote_obs,&mut output)?;
            }
            drop(output);cloudsync_transfer_io::file::sync(&stage_file)?;
            if plan.is_none(){
                use std::io::Read;
                #[cfg(windows)]
                let mut probe=stage_file.reader();
                #[cfg(not(windows))]
                let mut probe=cloudsync_transfer_io::file::Reader::new(&stage_file,0)?;
                let mut head=[0u8;wps365_sdk::transform::CRYPT_HEADER_SIZE];
                let mut filled=0;
                while filled<head.len(){
                    match probe.read(&mut head[filled..]){
                        Ok(0)=>break,Ok(n)=>filled+=n,
                        Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                        Err(e)=>return Err(e.into()),
                    }
                }
                // A late self-describing header must never overwrite a live
                // file with wire bytes or trigger two local full spools.
                // A changed probe is a concurrent generation; the next scan
                // will plan the correct logical identity.
                ensure!(matches!(wps365_sdk::transform::probe_self_describing_header(&head[..filled]),
                    wps365_sdk::transform::SelfDescribingKind::Plain),
                    "remote content changed during download: header drift");
                reader.stat()?.context("remote file disappeared after download")?;
            }
            #[cfg(windows)]
            let mut input = stage_file.reader();
            #[cfg(not(windows))]
            let mut input = cloudsync_transfer_io::file::Reader::new(&stage_file, 0)?;
            let readback = cloudsync_base::ordinary_file::copy_checked(
                &mut input,
                &mut std::io::sink(),
                target_identity.size,
            )?;
            ensure!(
                readback == target_identity,
                "local staged download readback mismatch: {path}"
            );
            self.w.verify()?;
            Ok(obs)
        })();
        let obs = match downloaded {
            Ok(v) => v,
            Err(e) => {
                #[cfg(windows)]
                let _ = cloudsync_base::managed_local_security::delete_locked(&stage_file);
                #[cfg(not(windows))]
                {
                    drop(stage_file);
                    let _ = fs::remove_file(&stage_path);
                }
                if is_concurrent_remote_read_drift(&e) {
                    self.mark_journal_state(&op_id, "CONFLICT_HELD")?;
                    return Ok(PullOutcome::ConcurrentRemoteDrift);
                }
                self.mark_journal_state(&op_id, "ROLLED_BACK")?;
                return Err(e);
            }
        };

        let target_path = self.w.path(path)?;
        #[cfg(windows)]
        let staged_id = crate::remote_store::direct_local_file_id(&stage_file)?;
        #[cfg(windows)]
        let _publish_work = cloudsync_base::model::ordinary_directory_lease(&self.w.work)?;
        #[cfg(windows)]
        let (leased_target, _publish_parents) = crate::remote_store::direct_local_path_lease(&self.w.root,path)?.context("missing pull destination parent")?;
        #[cfg(windows)]
        {
            ensure!(leased_target == target_path, "pull destination changed");
            self.w.verify()?;
        }
        let current_local = inspect_local_file_exact(&target_path)?;
        if current_local.as_ref().map(|l| &l.identity) != expected_local {
            // Preserve the verified staged data at its unique name on Windows.
            #[cfg(not(windows))]
            {
                drop(stage_file);
                fs::create_dir_all(self.archive_dir_local())?;
                let _ = fs::rename(
                    &stage_path,
                    self.archive_dir_local().join(format!("retained-{op_id}")),
                );
            }
            self.mark_journal_state(&op_id, "CONFLICT_HELD")?;
            return Ok(PullOutcome::ConcurrentLocalDrift);
        }

        #[cfg(windows)]
        let (_receipt_archive,receipt_binding)=if let Some(observed)=observed_local{
            let Some(fid)=observed.file_id.as_deref() else{
                self.mark_journal_state(&op_id,"CONFLICT_HELD")?;return Ok(PullOutcome::ConcurrentLocalDrift)
            };
            let archive=self.archive_dir_local();fs::create_dir_all(&archive)?;
            let lease=model::ordinary_directory_lease(&archive)?;
            let binding=self.record_windows_pull_receipt(&op_id,path,&staged_id,Some(fid),&target_path,Some(&archive))?;
            (Some(lease),binding)
        }else{
            let binding=self.record_windows_pull_receipt(&op_id,path,&staged_id,None,&target_path,None)?;
            (None,binding)
        };
        if expected_local.is_some() {
            let archive_dir = self.archive_dir_local();
            let prev_path = archive_dir.join(format!("previous-{op_id}"));
            #[cfg(windows)]
            {
                let observed = observed_local.context("missing observed local version")?;
                if !archive_verified_local_version(&self.w, path, &prev_path, observed, || {
                    self.w.verify()?;
                    cloudsync_base::managed_local_security::rename_locked(&stage_file, &target_path)
                })? {
                    self.mark_journal_state(&op_id, "CONFLICT_HELD")?;
                    return Ok(PullOutcome::ConcurrentLocalDrift);
                }
            }
            #[cfg(not(windows))]
            {
                fs::create_dir_all(&archive_dir)?;
                drop(stage_file);
                fs::rename(&target_path, &prev_path)?;
                fs::rename(&stage_path, &target_path)?;
            }
        } else {
            #[cfg(windows)]
            {
                self.w.verify()?;
                cloudsync_base::managed_local_security::rename_locked(&stage_file, &leased_target)?;
            }
            #[cfg(not(windows))]
            {
                drop(stage_file);
                fs::rename(&stage_path, &target_path)?;
            }
        }
        // Keep the same exclusive published object and its ancestor leases
        // through the durable baseline transaction; never reopen the pathname.
        #[cfg(windows)]
        let final_local = {
            self.w.verify()?;
            let identity=cloudsync_base::ordinary_file::copy_checked(&mut stage_file.reader(),&mut std::io::sink(),obs.identity.size)?;
            let file_id=crate::remote_store::direct_local_file_id(&stage_file)?;
            ensure!(file_id==staged_id,"published local generation changed before baseline commit: {path}");
            LocalObserved { identity, file_id:Some(file_id) }
        };
        #[cfg(not(windows))]
        let final_local = inspect_local_file_exact(&target_path)?
            .context("published local file missing after atomic rename")?;
        ensure!(
            final_local.identity == obs.identity,
            "published local file content drifted before baseline commit: {path}"
        );
        let stamp = Stat {
            file: true,
            size: obs.identity.size,
            modified: obs.modified,
        };
        if action == "CONFLICT_COPY_PULL" {
            #[cfg(windows)]
            self.finish_windows_pull_recovery(&receipt_binding.0,&receipt_binding.1,"SETTLED")?;
            #[cfg(not(windows))]
            self.mark_journal_state(&op_id, "SETTLED")?;
        } else {
            #[cfg(windows)]
            self.commit_file_baseline_with_pull(path,&obs.identity,obs.strong_etag.as_deref(),final_local.file_id.as_deref(),&stamp,Some(&op_id),None,Some((&receipt_binding.0,&receipt_binding.1)))?;
            #[cfg(not(windows))]
            self.commit_file_baseline(path,&obs.identity,obs.strong_etag.as_deref(),final_local.file_id.as_deref(),&stamp,Some(&op_id),None)?;
            self.save_bidir_transform(path, decoded_wire_meta.as_ref())?;
        }
        Ok(PullOutcome::Applied)
    }

    fn ensure_remote_ancestors(&self, remote_key_or_dir: &str, is_dir: bool) -> Result<()> {
        let mut prefix = String::new();
        let count = if is_dir {
            remote_key_or_dir.split('/').count()
        } else {
            remote_key_or_dir.matches('/').count()
        };
        for seg in remote_key_or_dir.split('/').take(count) {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            self.store.mkdir(&prefix)?;
        }
        Ok(())
    }

    fn archive_remote_before_mutation(
        &self,
        remote_key: &str,
        live_remote: &DirectRemoteObservation,
        archive_leaf: &str,
        dispatch: &DirectDispatch,
    ) -> Result<RemoteArchiveOutcome> {
        let archive_dir = ".cloudsync-direct/bidirectional-archive";
        let archive_key = format!("{archive_dir}/{archive_leaf}");
        if let Some(existing)=self.store.observe_direct_verified(&archive_key,MAX_BIDIR_FILE_BYTES)?{
            ensure!(existing.identity==live_remote.identity,"remote archive path already holds different content; both preserved");
            return Ok(RemoteArchiveOutcome::AlreadyArchived);
        }

        let mut used_sftp_copy = false;
        match &self.store {
            Store::GoogleDrive(_) => anyhow::bail!("use the native google-drive command"),
            Store::OneDrive(_) => anyhow::bail!("use the native onedrive command"),
            // Windows publication must retain the original generation lease
            // across archiving and commit. It is handled by the caller.
            #[cfg(windows)]
            Store::Local(_) => anyhow::bail!("local archive requires the observed Windows peer lease"),
            #[cfg(not(windows))]
            Store::Local(_) => {
                // P0 no-copy + no fake Unix atomic CAS red line:
                // Never copy the full predecessor through a NamedTempFile +
                // persist_noclobber, and never pretend stat+rename, advisory
                // locks, same-UID, or CoW prove atomic target identity CAS on
                // Unix. Explicitly HOLD before any mutation so the predecessor,
                // any competitor, and unknown state remain intact.
                let RemoteArchiveQualification::Hold { kind, reason } =
                    qualify_remote_archive(RemoteArchiveBackend::LocalUnix)
                else {
                    unreachable!("Unix Local archival must hold without atomic target CAS proof");
                };
                return Ok(RemoteArchiveOutcome::Hold { kind, reason });
            }
            Store::Sftp(_) => {
                self.ensure_remote_ancestors(&archive_key, false)?;
                if self.store.sftp_server_side_copy_verified(
                    remote_key,
                    &archive_key,
                    &live_remote.identity,
                    dispatch,
                )? {
                    used_sftp_copy = true;
                } else {
                    // P0 no-copy red line: never silently download the full
                    // predecessor into local `.cloudsync-work` and re-upload it
                    // when server-side copy is absent. Require a qualified
                    // server-side primitive or explicitly HOLD before mutation.
                    let RemoteArchiveQualification::Hold { kind, reason } =
                        qualify_remote_archive(RemoteArchiveBackend::Sftp {
                            server_side_copy_available: false,
                        })
                    else {
                        unreachable!("SFTP without server-side copy must hold");
                    };
                    return Ok(RemoteArchiveOutcome::Hold { kind, reason });
                }
            }
            Store::Remote { .. } => {
                self.ensure_remote_ancestors(&archive_key, false)?;
                ensure!(self.store.is_s3(),"Direct remote archive stream route unavailable; preserve predecessor");
                if let Some(tag)=self.store.direct_s3_archive_stream(&archive_key,remote_key,live_remote)?{
                    self.store.verify_direct_s3_receipt(&archive_key,&live_remote.identity,&tag)?;
                }
            }
            Store::Ftp(_) => {
                anyhow::bail!("Direct bidirectional remote archiving is unsupported on FTP/FTPS")
            }
        }

        let archived = self
            .store
            .observe_direct_verified(&archive_key, MAX_BIDIR_FILE_BYTES)?
            .with_context(|| format!("remote bidirectional archive missing after write: {archive_key}"))?;
        ensure!(
            archived.identity == live_remote.identity,
            "remote bidirectional archive digest mismatch after write: {archive_key}"
        );
        Ok(RemoteArchiveOutcome::Archived { used_sftp_copy })
    }

    // A failure before dispatch is not an unknown target outcome. Retire only
    // this attempt, preserving both errors if SQLite cannot record the rollback.
    fn remote_mutation_error(&self, op_id: &str, dispatch: &DirectDispatch, error: anyhow::Error) -> anyhow::Error {
        if dispatch.started() { return error; }
        match self.db.db.execute(
            "UPDATE direct_bidirectional_journal_v1 SET state='ROLLED_BACK' WHERE op_id=?1 AND state='PENDING'",
            [op_id],
        ) {
            Ok(1) => error,
            Ok(_) => error.context(format!("cannot roll back undispatched operation {op_id}: pending row missing")),
            Err(e) => error.context(format!("cannot roll back undispatched operation {op_id}: {e:#}")),
        }
    }

    fn push_local_to_remote(
        &self,
        path: &str,
        local_obs: &LocalObserved,
        observed_remote: Option<&DirectRemoteObservation>,
        sftp_copy_source: Option<&str>,
        action_override: Option<(&str, &str)>,
    ) -> Result<(bool, bool)> {
        let expected_remote=observed_remote.map(|o|&o.identity);
        let entry = Entry {
            kind: "file".into(),
            size: local_obs.identity.size,
            hash: local_obs.identity.digest.clone(),
            ..Entry::default()
        };
        let mut snapshot = self.source_for_upload(path, &entry,false)?;
        let mut wire_entry = entry.clone();
        let mut wire_identity = local_obs.identity.clone();
        let mut wire_meta: Option<(String, Identity)> = None;
        if let Some(tx) = &self.transforms {
            if let Some((codec,wid))=snapshot.prepare_wire(tx,path,&entry)?{
                ensure!(self.store.is_s3()||self.store.is_webdav()||matches!(&self.store,Store::Local(_)|Store::Ftp(_)),
                    "Direct conditional prepared wire route not qualified; preserve source and remote predecessor");
                wire_entry = Entry {
                    kind: "file".into(),
                    size: wid.size,
                    hash: wid.digest.clone(),
                    ..entry.clone()
                };
                wire_identity = wid.clone();
                wire_meta = Some((codec, wid));
            }
        }
        let (action, aux) = match action_override {
            Some((act, a)) => (act, Some(a)),
            None => (
                if expected_remote.is_some() {
                    "PUSH_UPDATE"
                } else {
                    "PUSH_CREATE"
                },
                None,
            ),
        };
        let op_id = self.record_journal_begin(
            path,
            action,
            expected_remote,
            Some(&local_obs.identity),
            aux,
        )?;
        let dispatch = DirectDispatch::default();
        let failed = |e| self.remote_mutation_error(&op_id, &dispatch, e);
        let conflict = || self.mark_journal_state(&op_id, "CONFLICT_HELD").map_err(failed);
        let remote_key = Self::remote_file_path(path)?;
        let live_remote = self
            .store
            .observe_direct_verified(&remote_key, MAX_BIDIR_FILE_BYTES).map_err(failed)?;
        if live_remote.as_ref().map(|r| &r.identity) != expected_remote {
            conflict()?;
            return Ok((false, false));
        }

        if self.store.is_webdav() && expected_remote.is_some() {
            conflict()?;
            println!("SYNC CONFLICT {}", serde_json::json!({
                "path": path,
                "kind": "webdav_atomic_replacement_unsupported",
                "resolution": "preserved_both"
            }));
            return Ok((false, false));
        }
        let s3_prior=observed_remote.and_then(|o|o.strong_etag.as_deref());
        if self.store.is_s3() && (expected_remote.is_some() && (s3_prior.is_none()
            || live_remote.as_ref().and_then(|o|o.strong_etag.as_deref())!=s3_prior)
            || !self.store.supports_direct_s3_conditional_publish(s3_prior,wire_identity.size)
            || expected_remote.is_some_and(|old|!self.store.supports_direct_s3_conditional_publish(None,old.size))) {
            conflict()?;
            println!("SYNC CONFLICT {}",serde_json::json!({"path":path,"kind":"s3_conditional_publication_unavailable","resolution":"preserved_both"}));
            return Ok((false,false));
        }
        self.ensure_remote_ancestors(&remote_key, false).map_err(failed)?;

        #[cfg(windows)]
        if matches!(self.store,Store::Local(_)) {
            // Preserve the original scan generation, not a refreshed identity
            // after another program may have replaced the peer pathname.
            let publication=if let Some(prior)=observed_remote{
                snapshot.held.verify_unchanged().map_err(|e|failed(e.into()))?;
                self.store.direct_publish_local_peer_replacement_checked(&remote_key,&snapshot.held,&wire_identity,prior,&op_id,&dispatch,
                    snapshot.wire.as_mut().map(|wire|wire as &mut dyn std::io::Read)).map_err(failed)?
            }else{
                if let Some(wire)=snapshot.wire.as_mut(){
                    self.store.direct_publish_local_new_wire(&remote_key,&snapshot.held,&wire_identity,&dispatch,wire).map_err(failed)?
                }else{self.store.direct_publish_local_new_checked(&remote_key,&snapshot.held,&wire_identity,&dispatch).map_err(failed)?}
            };
            let Some(lease)=publication else{
                conflict()?;
                return Ok((false,false));
            };
            let stamp=lease.baseline_stamp(&wire_identity)?;
            self.commit_file_baseline(path,&local_obs.identity,None,local_obs.file_id.as_deref(),&stamp,Some(&op_id),None)?;
            self.save_bidir_transform(path, wire_meta.as_ref())?;
            // Peer file, archive and all parents stay held through commit.
            drop(lease);
            return Ok((true,false));
        }

        let mut used_sftp_copy = false;
        let mut webdav_attempt = None;
        let mut webdav_published = None;
        let mut s3_receipt=None;
        if expected_remote.is_none() {
            if let Some(src_logical) = sftp_copy_source.filter(|_|snapshot.wire.is_none()) {
                let src_key = Self::remote_file_path(src_logical)?;
                if self.store.sftp_server_side_copy_verified(
                    &src_key,
                    &remote_key,
                    &local_obs.identity,
                    &dispatch,
                ).map_err(failed)? {
                    used_sftp_copy = true;
                }
            }
        }

        let mut progress = None;
        if !used_sftp_copy {
            if let Some(live_obs) = live_remote.as_ref() {
                let archive_observation=if self.store.is_s3(){observed_remote.context("missing original S3 scan observation").map_err(failed)?}else{live_obs};
                match self.archive_remote_before_mutation(
                    &remote_key,
                    archive_observation,
                    &format!("previous-{op_id}"),
                    &dispatch,
                ).map_err(failed)? {
                    RemoteArchiveOutcome::Archived { used_sftp_copy: copied } => {
                        if copied {
                            used_sftp_copy = true;
                        }
                    }
                    RemoteArchiveOutcome::AlreadyArchived => {}
                    RemoteArchiveOutcome::Hold { kind, reason } => {
                        conflict()?;
                        println!("SYNC CONFLICT {}", serde_json::json!({
                            "path": path,
                            "kind": kind,
                            "reason": reason,
                            "resolution": "preserved_both"
                        }));
                        return Ok((false, false));
                    }
                }
            }
            progress = Some(cloudsync_base::transfer::FileProgress::start(
                &self.w.root, path, true, wire_identity.size, local_obs.file_id.as_deref(),
            ));
            let old_entry = match expected_remote {
                Some(old) => Entry {
                    kind: "file".into(),
                    size: old.size,
                    hash: old.digest.clone(),
                    ..Entry::default()
                },
                None => Entry::default(),
            };
            if self.store.is_webdav() {
                if !self.store.direct_webdav_supported() {
                    return Err(failed(anyhow::anyhow!("Direct WebDAV MOVE scope unavailable")));
                }
                let stage=if let Some(wire)=snapshot.wire.take(){self.store.direct_webdav_stage_wire(&remote_key,&snapshot.held,&wire_identity,false,Box::new(wire))}
                    else{self.store.direct_webdav_stage_checked(&remote_key,&snapshot.held,&wire_identity,false)};
                let publish_res = stage.and_then(|stage| {
                      snapshot.held.verify_unchanged()?;
                      self.store.direct_webdav_finish(stage, |w| {
                        let attempt = direct_webdav_move::begin_bidirectional_with_wire(
                            &self.db.db, path, &op_id, action, aux, expected_remote, &entry, &wire_entry, w)?;
                        dispatch.begin();
                        Ok(attempt)
                      })
                    });
                let (attempt, published) = match publish_res {
                    Ok(v) => v,
                    Err(e) => {
                        if direct_webdav_move::gate(&self.db.db).is_err() {
                            return Err(failed(e.context(direct_webdav_move::Hold)));
                        }
                        return Err(failed(e));
                    }
                };
                if let Err(e) = self.store.verify_direct_webdav_published(&published) {
                    if direct_webdav_move::gate(&self.db.db).is_err() {
                        return Err(direct_webdav_move::Hold.into());
                    }
                    return Err(e);
                }
                webdav_attempt = Some(attempt);
                webdav_published = Some(published);
            } else if self.store.is_s3(){
                snapshot.held.verify_unchanged().map_err(|e|failed(e.into()))?;
                s3_receipt=self.store.direct_s3_conditional_publish_checked(&remote_key,&snapshot.held,&wire_identity,s3_prior,&dispatch,snapshot.wire.as_mut().map(|wire|wire as &mut(dyn std::io::Read+Send))).map_err(failed)?;
                if s3_receipt.is_none(){
                    conflict()?;
                    println!("SYNC CONFLICT {}",serde_json::json!({"path":path,"kind":"s3_precondition_changed","resolution":"preserved_both"}));
                    return Ok((false,false));
                }
            } else {
                let _lease =
                    self.publish_owned_file(&remote_key, &mut snapshot, &old_entry, &wire_entry, &entry, &dispatch, progress.as_mut()).map_err(failed)?;
            }
        }

        let confirmed=if self.store.is_s3(){
            let tag=s3_receipt.as_deref().context("S3 actual publication receipt missing; pending operation retained")?;
            self.store.verify_direct_s3_receipt(&remote_key,&wire_identity,tag)?
        }else{
            self.store.observe_direct_verified(&remote_key,MAX_BIDIR_FILE_BYTES)?
                .context("uploaded remote file missing on post-publish verification")?
        };
        ensure!(
            confirmed.identity == wire_identity,
            "uploaded remote file digest mismatch on post-publish verification: {path}"
        );
        let stamp = Stat {
            file: true,
            size: confirmed.identity.size,
            modified: confirmed.modified,
        };
        if let Some(published) = webdav_published.as_ref() {
            self.store.verify_direct_webdav_published(published)?;
        }
        self.commit_file_baseline(
            path,
            &local_obs.identity,
            confirmed.strong_etag.as_deref(),
            local_obs.file_id.as_deref(),
            &stamp,
            Some(&op_id),
            webdav_attempt.as_ref(),
        )?;
        self.save_bidir_transform(path, wire_meta.as_ref())?;
        if let Some(progress) = progress { progress.complete(); }
        Ok((true, used_sftp_copy))
    }

    fn delete_local_bidirectional(
        &self, path: &str, expected: &Identity, observed: &LocalObserved,
    ) -> Result<bool> {
        let op_id = self.record_journal_begin(path, "DELETE_LOCAL", Some(expected), None, None)?;
        if &observed.identity != expected {
            self.mark_journal_state(&op_id, "CONFLICT_HELD")?;
            return Ok(false);
        }
        #[cfg(not(windows))]
        let target_path = self.w.path(path)?;
        #[cfg(not(windows))]
        if inspect_local_file_exact(&target_path)?.as_ref().map(|c| &c.identity) != Some(expected) {
            self.mark_journal_state(&op_id, "CONFLICT_HELD")?;
            return Ok(false);
        }
        let archive_dir = self.archive_dir_local();
        #[cfg(not(windows))]
        fs::create_dir_all(&archive_dir)?;
        let archive_path = archive_dir.join(format!("deleted-{op_id}"));
        #[cfg(windows)]
        {
            if !archive_verified_local_delete(&self.w, path, &archive_path, observed)? {
                self.mark_journal_state(&op_id, "CONFLICT_HELD")?;
                return Ok(false);
            }
        }
        #[cfg(not(windows))]
        fs::rename(&target_path, &archive_path)?;
        self.remove_baseline_row(path, Some(&op_id))?;
        Ok(true)
    }

    fn delete_remote_bidirectional(&self, path: &str, observed: &DirectRemoteObservation) -> Result<bool> {
        let expected=&observed.identity;
        let op_id = self.record_journal_begin(path, "DELETE_REMOTE", Some(expected), None, None)?;
        let dispatch = DirectDispatch::default();
        let failed = |e| self.remote_mutation_error(&op_id, &dispatch, e);
        let conflict = || self.mark_journal_state(&op_id, "CONFLICT_HELD").map_err(failed);
        let remote_key = Self::remote_file_path(path)?;
        let current = self
            .store
            .observe_direct_verified(&remote_key, MAX_BIDIR_FILE_BYTES).map_err(failed)?;
        let Some(current_obs) = current.as_ref() else {
            conflict()?;
            return Ok(false);
        };
        if &current_obs.identity != expected {
            conflict()?;
            return Ok(false);
        }
        let original_tag=observed.strong_etag.as_deref();
        if self.store.is_s3() && (original_tag.is_none()||current_obs.strong_etag.as_deref()!=original_tag
            ||!self.store.supports_direct_s3_conditional_publish(None,expected.size)
            ||!self.store.supports_direct_s3_conditional_delete()){
            conflict()?;
            println!("SYNC CONFLICT {}",serde_json::json!({"path":path,"kind":"s3_conditional_delete_unqualified","resolution":"preserved_both"}));
            return Ok(false);
        }
        #[cfg(windows)]
        if matches!(self.store,Store::Local(_)) {
            let Some(lease)=self.store.direct_archive_local_peer_delete(&remote_key,observed,&op_id,&dispatch).map_err(failed)? else{
                conflict()?;
                return Ok(false);
            };
            self.remove_baseline_row(path,Some(&op_id))?;
            drop(lease);
            return Ok(true);
        }
        if self.store.is_webdav() {
            // Quoted HTTP syntax alone is not provider-proven version identity.
            // Generic WebDAV cannot authorize data deletion until an endpoint
            // adapter proves exact same-stat mutation/conditional stale refusal.
            conflict()?;
            println!("SYNC CONFLICT {}",serde_json::json!({"path":path,
                "kind":"webdav_delete_version_unqualified","resolution":"preserved_both"}));
            return Ok(false);
        }
        if !matches!(self.store, Store::Local(_) | Store::Sftp(_)) {
            match self.archive_remote_before_mutation(
                &remote_key,
                if self.store.is_s3(){observed}else{current_obs},
                &format!("deleted-{op_id}"),
                &dispatch,
            ).map_err(failed)? {
                RemoteArchiveOutcome::Archived { .. } | RemoteArchiveOutcome::AlreadyArchived => {}
                RemoteArchiveOutcome::Hold { kind, reason } => {
                    conflict()?;
                    println!("SYNC CONFLICT {}", serde_json::json!({
                        "path": path,
                        "kind": kind,
                        "reason": reason,
                        "resolution": "preserved_both"
                    }));
                    return Ok(false);
                }
            }
        }
        if !self.store.delete_direct_bidirectional_file(&remote_key, expected, &op_id, original_tag, &dispatch).map_err(failed)? {
            conflict()?;
            return Ok(false);
        }
        self.remove_baseline_row(path, Some(&op_id))?;
        Ok(true)
    }

    fn bidir_source_wait(&self,path:&str,error:&anyhow::Error)->Result<bool>{
        if !cloudsync_base::upload_source::is_deferred(error.as_ref()){return Ok(false)}
        direct_webdav_move::gate(&self.db.db)?;
        direct_s3_publication::gate(&self.db.db)?;
        // A pending operation at this exact path means actual publication
        // may already have occurred. Do not claim a safe source-only wait.
        ensure!(!self.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_bidirectional_journal_v1 WHERE path=?1 AND state='PENDING')",[path],|row|row.get::<_,bool>(0))?,
            "Direct bidirectional mutation remains unresolved; preserve pending operation");
        Ok(true)
    }
    pub(super) fn sync_bidirectional_pass(
        &mut self,
        rules: &Rules,
        changed: bool,
        timing: bool,
    ) -> Result<(usize, usize, usize, usize)> {
        ensure!(
            self.mode == DirectMode::Bidirectional,
            "Direct bidirectional pass called in incompatible mode"
        );
        direct_webdav_move::gate(&self.db.db)?;
        direct_s3_publication::gate(&self.db.db)?;
        let opts = self.bidir_opts.unwrap_or_default();
        ensure_bidir_schema(&self.db.db)?;

        let (recovered_ops, mut conflict_paths) = self.recover_bidirectional_journal()?;

        let local_scan = self.scan_local_bidirectional(rules)?;
        let mut source_deferred=local_scan.source_deferred;
        if !source_deferred {
            self.empty_file_guard
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .prune_absent(|rel| local_scan.files.contains_key(rel));
        }

        // Load baseline rows
        let mut base_files = BTreeMap::<String, BaselineRow>::new();
        let mut base_dirs = BTreeSet::<String>::new();
        {
            let mut q = self.db.db.prepare(
                "SELECT path,kind,size,digest,strong_etag,local_file_id
                 FROM direct_bidirectional_baseline_v1 ORDER BY path",
            )?;
            for row in q.query_map([], read_baseline_row)? {
                let (p, b) = row?;
                validate_baseline_row(&p,&b)?;
                if b.kind == "dir" {
                    base_dirs.insert(p);
                } else {
                    base_files.insert(p, b);
                }
            }
        }

        let transform_map = self.load_all_bidir_transforms()?;
        let remote_scan = self.scan_remote_bidirectional(rules, base_files.is_empty() && base_dirs.is_empty())?;

        // Selection transition protection: never turn rule changes into deletions.
        let protected_set=update_selection_protection(
            &self.db.db,rules,changed,&base_files,&base_dirs,&local_scan,&remote_scan,
        )?;

        let mut deferred_prefixes: BTreeSet<String> = local_scan
            .guarded
            .union(&remote_scan.guarded)
            .chain(protected_set.iter())
            .cloned()
            .collect();

        // Detect Windows case-only path collisions across sides before mutating
        {
            let mut case_map = BTreeMap::<String, String>::new();
            for p in local_scan
                .files
                .keys()
                .chain(local_scan.dirs.iter())
                .chain(remote_scan.files.keys())
                .chain(remote_scan.dirs.iter())
                .chain(base_files.keys())
                .chain(base_dirs.iter())
            {
                let folded = p.to_lowercase();
                if let Some(prev) = case_map.get(&folded) {
                    if prev != p {
                        conflict_paths.insert(prev.clone());
                        conflict_paths.insert(p.clone());
                    }
                } else {
                    case_map.insert(folded, p.clone());
                }
            }
        }

        // File-vs-Directory collisions
        for d in local_scan.dirs.iter() {
            if remote_scan.files.contains_key(d) {
                conflict_paths.insert(d.clone());
                println!(
                    "SYNC CONFLICT {}",
                    serde_json::json!({"path": d, "kind": "dir_vs_file", "resolution": "preserved_both"})
                );
            }
        }
        for d in remote_scan.dirs.iter() {
            if local_scan.files.contains_key(d) {
                conflict_paths.insert(d.clone());
                println!(
                    "SYNC CONFLICT {}",
                    serde_json::json!({"path": d, "kind": "file_vs_dir", "resolution": "preserved_both"})
                );
            }
        }

        let mut applied = 0usize;
        let mut sftp_server_copies = 0usize;

        // Create new included directories (parent-first)
        let mut all_dirs: Vec<String> = local_scan
            .dirs
            .union(&remote_scan.dirs)
            .chain(base_dirs.iter())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        all_dirs.sort_by_key(|p| p.matches('/').count());

        let mut remove_reviewed_dirs = BTreeSet::new();
        for dir in &all_dirs {
            if source_deferred&&base_dirs.contains(dir)&&(!local_scan.dirs.contains(dir)||!remote_scan.dirs.contains(dir)){continue;}
            if rules.excludes(dir)
                || is_guarded(&deferred_prefixes, dir)
                || is_guarded(&conflict_paths, dir)
            {
                continue;
            }
            let in_l = local_scan.dirs.contains(dir);
            let in_r = remote_scan.dirs.contains(dir);
            if self.review.active() && base_dirs.contains(dir) && !in_l && in_r {
                let prefix=format!("{dir}/");
                let children=remote_scan.files.range(prefix.clone()..).take_while(|(p,_)|p.starts_with(&prefix)).count()
                    + remote_scan.dirs.range(prefix.clone()..).take_while(|p|p.starts_with(&prefix)).count();
                let remote_path=Self::remote_path(dir);
                let stamp=self.store.stat_dir_or_file(&remote_path)?.filter(|s|!s.file)
                    .context("remote folder changed during review")?.modified;
                let blocked=if children!=0 {"nonempty"} else if !self.store.direct_nonrecursive_remove_supported()
                    || deferred_prefixes.iter().chain(conflict_paths.iter()).any(|p|covers(dir,p))
                    || stamp.is_none() || !self.store.direct_list_children(&remote_path)?.is_empty() {"protected"} else {""};
                match self.review.missing(dir,&(dir,&stamp),false,children,blocked,opts.delete_remote)? {
                    MissingChoice::Hold=>{deferred_prefixes.insert(dir.clone());}
                    MissingChoice::Restore=>{
                        self.ensure_local_ancestors_for_pull(&format!("{dir}/entry"),rules,&remote_scan.dirs,&remote_scan.traverse_dirs)?;
                        self.commit_dir_baseline(dir)?;
                        applied+=1;
                    }
                    MissingChoice::Remove=>{remove_reviewed_dirs.insert(dir.clone());}
                }
                continue;
            }
            if !base_dirs.contains(dir) {
                if in_l && !in_r {
                    self.ensure_remote_ancestors(&Self::remote_path(dir), true)?;
                    self.commit_dir_baseline(dir)?;
                    applied += 1;
                } else if !in_l && in_r {
                    self.ensure_local_ancestors_for_pull(
                        &format!("{dir}/placeholder"),
                        rules,
                        &remote_scan.dirs,
                        &remote_scan.traverse_dirs,
                    )?;
                    self.commit_dir_baseline(dir)?;
                    applied += 1;
                } else if in_l && in_r {
                    self.commit_dir_baseline(dir)?;
                }
            }
        }

        // Verified 1-to-1 Rename detection before general file reconciliation
        let mut handled_files = BTreeSet::<String>::new();

        // 1) Local rename (old_p missing locally, unchanged on remote; unique new_p locally, absent on remote)
        let local_new_candidates: Vec<(String, Identity)> = local_scan
            .files
            .iter()
            .filter(|(p, _)| {
                !base_files.contains_key(*p)
                    && !remote_scan.files.contains_key(*p)
                    && !rules.excludes(p)
                    && !is_guarded(&deferred_prefixes, p)
                    && !is_guarded(&conflict_paths, p)
            })
            .map(|(p, obs)| (p.clone(), obs.identity.clone()))
            .collect();

        let mut local_new_index: std::collections::HashMap<&Identity, Option<&str>> =
            std::collections::HashMap::with_capacity(local_new_candidates.len());
        for (p, id) in &local_new_candidates {
            local_new_index
                .entry(id)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(p.as_str()));
        }

        let mut claimed_new_local = BTreeSet::<String>::new();
        for (old_p, base) in &base_files {
            if source_deferred||rules.excludes(old_p)
                || is_guarded(&deferred_prefixes, old_p)
                || is_guarded(&conflict_paths, old_p)
            {
                continue;
            }
            if !local_scan.files.contains_key(old_p)
                && remote_scan
                    .files
                    .get(old_p)
                    .is_some_and(|r| r.identity == base.identity())
            {
                if let Some(new_p) = local_new_index.get(&base.identity()).copied().flatten()
                {
                    // Equal bytes at a different name do not prove a local move.
                    if self.review.active() && (base.local_file_id.is_none()
                        || local_scan.files[new_p].file_id!=base.local_file_id) { continue; }
                    if claimed_new_local.insert(new_p.to_owned()) {
                        let local_new_obs = &local_scan.files[new_p];
                        let (ok,sftp_copied)=match self.push_local_to_remote(
                            new_p,local_new_obs,None,Some(old_p),Some(("RENAME_TO_REMOTE",old_p)),
                        ){
                            Ok(value)=>value,
                            Err(error) if self.bidir_source_wait(new_p,&error)?=>{
                                source_deferred=true;deferred_prefixes.insert(old_p.clone());deferred_prefixes.insert(new_p.into());
                                continue
                            }
                            Err(error)=>return Err(error)
                        };
                        if sftp_copied {
                            sftp_server_copies += 1;
                        }
                        if ok {
                            applied += 1;
                            handled_files.insert(new_p.to_owned());
                            if opts.delete_remote {
                                if remote_scan.files.get(old_p).is_some_and(|o|o.identity==base.identity())
                                    && self.delete_remote_bidirectional(old_p,&remote_scan.files[old_p])? {
                                    applied += 1;
                                    handled_files.insert(old_p.clone());
                                } else if cfg!(not(windows)) && matches!(self.store, Store::Local(_)) {
                                    // Do not retry a refused archive with a new op_id below.
                                    conflict_paths.insert(old_p.clone());
                                }
                            } else {
                                handled_files.insert(old_p.clone());
                            }
                        }
                    }
                }
            }
        }

        // 2) Remote rename (old_p missing remotely, unchanged locally; unique new_p remotely, absent locally)
        let remote_new_candidates: Vec<(String, Identity)> = remote_scan
            .files
            .iter()
            .filter(|(p, _)| {
                !base_files.contains_key(*p)
                    && !local_scan.files.contains_key(*p)
                    && !handled_files.contains(*p)
                    && !rules.excludes(p)
                    && !is_guarded(&deferred_prefixes, p)
                    && !is_guarded(&conflict_paths, p)
            })
            .map(|(p, obs)| (p.clone(), obs.identity.clone()))
            .collect();

        let mut remote_new_index: std::collections::HashMap<&Identity, Option<&str>> =
            std::collections::HashMap::with_capacity(remote_new_candidates.len());
        for (p, id) in &remote_new_candidates {
            remote_new_index
                .entry(id)
                .and_modify(|slot| *slot = None)
                .or_insert(Some(p.as_str()));
        }

        let mut claimed_new_remote = BTreeSet::<String>::new();
        for (old_p, base) in &base_files {
            if source_deferred||handled_files.contains(old_p)
                || rules.excludes(old_p)
                || is_guarded(&deferred_prefixes, old_p)
                || is_guarded(&conflict_paths, old_p)
            {
                continue;
            }
            if !remote_scan.files.contains_key(old_p)
                && local_scan
                    .files
                    .get(old_p)
                    .is_some_and(|l| l.identity == base.identity())
            {
                if let Some(new_p) = remote_new_index.get(&base.identity()).copied().flatten()
                {
                    if claimed_new_remote.insert(new_p.to_owned()) {
                        let remote_new_obs = &remote_scan.files[new_p];
                        match self.pull_remote_to_local(
                            new_p,
                            remote_new_obs,
                            None,
                            rules,
                            &remote_scan.dirs,
                            &remote_scan.traverse_dirs,
                            Some(("RENAME_TO_LOCAL", old_p)),
                        )? {
                            PullOutcome::Applied => {
                                applied += 1;
                                handled_files.insert(new_p.to_owned());
                                if opts.delete_local {
                                    if self.delete_local_bidirectional(old_p, &base.identity(), &local_scan.files[old_p])? {
                                        applied += 1;
                                        handled_files.insert(old_p.clone());
                                    }
                                } else {
                                    handled_files.insert(old_p.clone());
                                }
                            }
                            outcome => {
                                let kind = match outcome {
                                    PullOutcome::ConcurrentLocalDrift => "concurrent_local_drift",
                                    PullOutcome::ConcurrentRemoteDrift => "concurrent_remote_drift",
                                    PullOutcome::Applied => unreachable!(),
                                };
                                conflict_paths.insert(new_p.to_owned());
                                conflict_paths.insert(old_p.clone());
                                handled_files.insert(new_p.to_owned());
                                handled_files.insert(old_p.clone());
                                println!(
                                    "SYNC CONFLICT {}",
                                    serde_json::json!({"path": new_p, "kind": kind, "resolution": "preserved_both"})
                                );
                            }
                        }
                    }
                }
            }
        }

        // General Three-Way File Reconciliation (new files first, then updates/deletes)
        let mut all_files: Vec<String> = local_scan
            .files
            .keys()
            .chain(remote_scan.files.keys())
            .chain(base_files.keys())
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        all_files.sort_by_key(|p| (base_files.contains_key(p), p.clone()));

        let delete_policy = DeletePolicy {
            local: opts.delete_local,
            remote: opts.delete_remote,
        };

        // Pre-index existing remote identities for SFTP server-side copy deduplication
        let mut remote_by_digest = BTreeMap::<(u64, String), String>::new();
        for (rp, robs) in &remote_scan.files {
            remote_by_digest
                .entry((robs.identity.size, robs.identity.digest.clone()))
                .or_insert_with(|| rp.clone());
        }

        for p in all_files {
            if handled_files.contains(&p)
                || rules.excludes(&p)
                || is_guarded(&deferred_prefixes, &p)
                || is_guarded(&conflict_paths, &p)
            {
                continue;
            }
            let base = base_files.get(&p).map(|b| b.identity());
            let left = match local_scan.files.get(&p) {
                Some(l) => Seen::File(l.identity.clone()),
                None => Seen::Missing,
            };
            let right = match remote_scan.files.get(&p) {
                Some(r) => match (base.as_ref(), transform_map.get(&p)) {
                    (Some(b), Some((_, wire_id))) if &r.identity == wire_id => Seen::File(b.clone()),
                    _ => Seen::File(r.identity.clone()),
                },
                None => Seen::Missing,
            };
            // A missing old name can be a held new rename destination.
            // Do not derive any absence action from an incomplete census.
            if source_deferred&&base.is_some()&&(left==Seen::Missing||right==Seen::Missing){continue;}
            let mut plan=ordinary_reconcile::plan(base.as_ref(), &left, &right, &delete_policy);
            let mut reviewed_edit=false;
            if self.review.active() && remote_scan.files.contains_key(&p) &&
                (plan==Plan::Conflict || (base.is_some() && left==Seen::Missing)) {
                let r=&remote_scan.files[&p];
                let l=local_scan.files.get(&p);
                let fp=self.w.path(&p)?;
                let modified=l.and_then(|_|sync_decision::modified(&fp));
                let stamp=r.modified.as_deref().unwrap_or_default();
                let remote_time=if matches!(self.store,Store::Local(_)){
                    stamp.parse::<u64>().unwrap_or(0)/1_000_000_000
                } else if self.store.is_sftp() {stamp.parse().unwrap_or(0)}
                else {cloudsync_drives::google_drive::parse_rfc3339(stamp)
                    .and_then(|t|t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0,|d|d.as_secs())};
                let tag=r.strong_etag.as_deref();
                let can_archive=!self.store.is_s3() || (tag.is_some() &&
                    self.store.supports_direct_s3_conditional_publish(None,r.identity.size));
                let can_update=!self.store.is_webdav() && can_archive && (!self.store.is_s3() ||
                    self.store.supports_direct_s3_conditional_publish(tag,l.map_or(0,|v|v.identity.size)));
                let can_delete=!self.store.is_webdav() && can_archive &&
                    (!self.store.is_s3() || self.store.supports_direct_s3_conditional_delete()) &&
                    base_files.get(&p).is_none_or(|b|b.strong_etag==r.strong_etag);
                let facts=(&r.strong_etag,&r.local_file_id,&r.modified,l.map(|v|&v.file_id),modified);
                let Some((selected,copy))=self.review.ordinary_plan(&p,base.as_ref(),&left,&right,plan,&facts,
                    modified.map_or(0,|d|d.as_secs()),remote_time as i64,can_update,can_delete)? else {
                    if l.is_some() {
                        cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::Conflict);
                        cloudsync_base::platform::refresh_file(&fp);
                    }
                    deferred_prefixes.insert(p);
                    continue;
                };
                if copy {
                    // Preserve the local edit without requiring overwrite
                    // support on WebDAV or a weakly versioned object store.
                    let sibling=sync_decision::sibling(&p)?;
                    ensure!(!rules.excludes(&sibling) && !remote_scan.files.contains_key(&sibling)
                        && !remote_scan.dirs.contains(&sibling) && !base_files.contains_key(&sibling),
                        "conflict copy outside selected namespace");
                    self.w.verify()?;
                    #[cfg(windows)]
                    let (dest,_lease)=crate::remote_store::direct_local_path_lease(&self.w.root,&sibling)?
                        .context("conflict parent changed")?;
                    #[cfg(not(windows))]
                    let dest=self.w.path(&sibling)?;
                    let temp=tempfile::tempdir_in(&self.w.work)?;
                    let area=cloudsync_base::ordinary_file::StagingArea::create(&temp.path().join("copy"))?;
                    let source=&l.context("conflict source missing")?.identity;
                    sync_decision::preserve_sibling(&area,&fp,&dest,source)?;
                    sync_protocol::emit_activity(&sibling,"conflict",sync_protocol::ItemKind::File,source.size,
                        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs());
                }
                reviewed_edit=l.is_some();
                plan=selected;
            }
            match plan {
                Plan::Adopt(Some(id)) => {
                    let r = remote_scan.files.get(&p);
                    let l = local_scan.files.get(&p);
                    let needs_commit = base_files
                        .get(&p)
                        .is_none_or(|b| b.identity() != id || b.strong_etag != r.and_then(|x| x.strong_etag.clone()));
                    if needs_commit {
                        let stamp = Stat {
                            file: true,
                            size: id.size,
                            modified: r.and_then(|x| x.modified.clone()),
                        };
                        self.commit_file_baseline(
                            &p,
                            &id,
                            r.and_then(|x| x.strong_etag.as_deref()),
                            l.and_then(|x| x.file_id.as_deref()),
                            &stamp,
                            None,
                            None,
                        )?;
                    }
                }
                Plan::Adopt(None) => {
                    if base_files.contains_key(&p) {
                        self.remove_baseline_row(&p, None)?;
                    }
                }
                Plan::Copy {
                    from: Side::Remote,
                    expected,
                    ..
                } => {
                    let r = &remote_scan.files[&p];
                    let observed = local_scan.files.get(&p);
                    ensure!(observed.map(|o| &o.identity) == expected.as_ref(), "pull plan local observation mismatch");
                    match self.pull_remote_to_local(
                        &p,
                        r,
                        observed,
                        rules,
                        &remote_scan.dirs,
                        &remote_scan.traverse_dirs,
                        None,
                    )? {
                        PullOutcome::Applied => {
                            applied += 1;
                        }
                        outcome => {
                            let kind = match outcome {
                                PullOutcome::ConcurrentLocalDrift => "concurrent_local_drift",
                                PullOutcome::ConcurrentRemoteDrift => "concurrent_remote_drift",
                                PullOutcome::Applied => unreachable!(),
                            };
                            conflict_paths.insert(p.clone());
                            println!(
                                "SYNC CONFLICT {}",
                                serde_json::json!({"path": p, "kind": kind, "resolution": "preserved_both"})
                            );
                        }
                    }
                }
                Plan::Copy {
                    from: Side::Local,
                    expected,
                    ..
                } => {
                    let l = &local_scan.files[&p];
                    let wire_size = if self.transforms.as_ref().is_some_and(|tx| tx.active_for_path(&p).unwrap_or(true)) {
                        1
                    } else {
                        l.identity.size
                    };
                    if let Ok(fp) = self.w.path(&p) {
                        if self.empty_file_guard.lock().unwrap_or_else(|e| e.into_inner()).should_skip_zero_byte_upload(
                            &p,
                            &fp,
                            l.file_id.as_deref().unwrap_or(""),
                            wire_size,
                            cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                        ) {
                            continue;
                        }
                    }
                    let sftp_donor = if expected.is_none() {
                        remote_by_digest
                            .get(&(l.identity.size, l.identity.digest.clone()))
                            .map(String::as_str)
                    } else {
                        None
                    };
                    let previous=remote_scan.files.get(&p);
                    let expected_wire=expected.as_ref().map(|e|transform_map.get(&p).filter(|_|base.as_ref()==Some(e)).map(|(_,w)|w).unwrap_or(e));
                    ensure!(previous.map(|o|&o.identity)==expected_wire,"push plan remote observation mismatch");
                    let (ok,sftp_copied)=match self.push_local_to_remote(&p,l,previous,sftp_donor,None){
                        Ok(value)=>value,
                        Err(error) if self.bidir_source_wait(&p,&error)?=>{
                            source_deferred=true;deferred_prefixes.insert(p.clone());continue
                        }
                        Err(error) if !self.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_bidirectional_journal_v1 WHERE path=?1 AND state='PENDING')",[&p],|row|row.get::<_,bool>(0)).unwrap_or(true)
                            && self.w.path(&p).ok().is_some_and(|fp|
                                self.empty_file_guard.lock().unwrap_or_else(|e| e.into_inner()).handle_upload_error(
                                    &p,
                                    &fp,
                                    l.file_id.as_deref().unwrap_or(""),
                                    wire_size,
                                    &error,
                                )
                            ) => {
                            continue
                        }
                        Err(error)=>return Err(error)
                    };
                    if sftp_copied {
                        sftp_server_copies += 1;
                    }
                    if ok {
                        if let Ok(fp) = self.w.path(&p) {
                            self.empty_file_guard.lock().unwrap_or_else(|e| e.into_inner()).clear_on_success(&p, &fp);
                        }
                        applied += 1;
                        remote_by_digest
                            .entry((l.identity.size, l.identity.digest.clone()))
                            .or_insert_with(|| p.clone());
                    } else {
                        conflict_paths.insert(p.clone());
                        println!(
                            "SYNC CONFLICT {}",
                            serde_json::json!({"path": p, "kind": "concurrent_remote_drift", "resolution": "preserved_both"})
                        );
                    }
                }
                Plan::Delete {
                    side: Side::Local,
                    expected,
                } => {
                    if self.delete_local_bidirectional(&p, &expected, &local_scan.files[&p])? {
                        applied += 1;
                    } else {
                        conflict_paths.insert(p.clone());
                        println!(
                            "SYNC CONFLICT {}",
                            serde_json::json!({"path": p, "kind": "delete_vs_local_edit", "resolution": "preserved_both"})
                        );
                    }
                }
                Plan::Delete {
                    side: Side::Remote,
                    expected,
                } => {
                    let observed=&remote_scan.files[&p];
                    let expected_wire=transform_map.get(&p).filter(|_|base.as_ref()==Some(&expected)).map(|(_,w)|w).unwrap_or(&expected);
                    ensure!(&observed.identity==expected_wire,"delete plan remote observation mismatch");
                    if self.review.active() {
                        self.w.verify()?;
                        ensure!(!self.w.inspect(&p,None,true)?.exists(),"Direct missing path reappeared");
                    }
                    if self.delete_remote_bidirectional(&p, observed)? {
                        applied += 1;
                    } else {
                        conflict_paths.insert(p.clone());
                        println!(
                            "SYNC CONFLICT {}",
                            serde_json::json!({"path": p, "kind": "delete_vs_remote_edit", "resolution": "preserved_both"})
                        );
                    }
                }
                Plan::Conflict => {
                    if opts.conflict_copy {
                        if let (Some(l), Some(r)) =
                            (local_scan.files.get(&p), remote_scan.files.get(&p))
                        {
                            let copy_rel = conflict_copy_sibling(&p, &r.identity.digest)?;
                            if !local_scan.files.contains_key(&copy_rel)
                                && !remote_scan.files.contains_key(&copy_rel)
                                && !rules.excludes(&copy_rel)
                            {
                                // 1. Materialize remote version into conflict_copy locally & remotely
                                if self.pull_remote_to_local(
                                    &copy_rel,
                                    r,
                                    None,
                                    rules,
                                    &remote_scan.dirs,
                                    &remote_scan.traverse_dirs,
                                    Some(("CONFLICT_COPY_PULL", &p)),
                                )? == PullOutcome::Applied
                                {
                                    // The pre-pass scans no longer describe this sibling, even if the primary push is refused.
                                    handled_files.insert(copy_rel.clone());
                                    let copy_local =
                                        inspect_local_file_exact(&self.w.path(&copy_rel)?)?
                                            .context("local conflict copy missing")?;
                                    let (pushed_copy,copied_sftp)=match self.push_local_to_remote(&copy_rel,&copy_local,None,Some(&p),None){
                                        Ok(value)=>value,
                                        Err(error) if self.bidir_source_wait(&copy_rel,&error)?=>{
                                            source_deferred=true;deferred_prefixes.insert(p.clone());continue
                                        }
                                        Err(error)=>return Err(error)
                                    };
                                    if copied_sftp {
                                        sftp_server_copies += 1;
                                    }
                                    // 2. Converge primary path `p` to local version `l`
                                    let (pushed_main,_)=match self.push_local_to_remote(&p,l,Some(r),None,None){
                                        Ok(value)=>value,
                                        Err(error) if self.bidir_source_wait(&p,&error)?=>{
                                            source_deferred=true;deferred_prefixes.insert(p.clone());continue
                                        }
                                        Err(error)=>return Err(error)
                                    };
                                    if pushed_copy && pushed_main {
                                        applied += 2;
                                        println!(
                                            "SYNC CONFLICT {}",
                                            serde_json::json!({
                                                "path": p,
                                                "kind": "two_way_edit",
                                                "resolution": "conflict_copy",
                                                "conflict_copy": copy_rel
                                            })
                                        );
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    conflict_paths.insert(p.clone());
                    println!(
                        "SYNC CONFLICT {}",
                        serde_json::json!({"path": p, "kind": "two_way_conflict", "resolution": "preserved_both"})
                    );
                }
                Plan::Deferred => {
                    deferred_prefixes.insert(p.clone());
                }
            }
            if reviewed_edit {
                ensure!(!conflict_paths.contains(&p),"Direct file changed while applying a reviewed conflict");
                let fp=self.w.path(&p)?;
                cloudsync_base::platform::publish_file_feedback(&fp,cloudsync_base::platform::FileFeedback::ResolvedWarning);
                cloudsync_base::platform::refresh_file(&fp);
            }
        }

        // Deepest-first non-recursive empty directory cleanup for tracked baseline directories
        all_dirs.sort_by_key(|p| std::cmp::Reverse(p.matches('/').count()));
        for dir in all_dirs {
            if source_deferred||!base_dirs.contains(&dir)
                || rules.excludes(&dir)
                || is_guarded(&deferred_prefixes, &dir)
                || is_guarded(&conflict_paths, &dir)
                || deferred_prefixes
                    .iter()
                    .chain(conflict_paths.iter())
                    .any(|c| covers(&dir, c))
            {
                continue;
            }
            let local_dir_path = self.w.path(&dir)?;
            let remote_dir_key = Self::remote_path(&dir);
            let l_exists = local_dir_path.is_dir();
            if l_exists && remote_scan.dirs.contains(&dir) {
                continue;
            }
            let r_exists = self
                .store
                .stat_dir_or_file(&remote_dir_key)?
                .is_some_and(|s| !s.file);

            if !l_exists && !r_exists {
                self.remove_baseline_row(&dir, None)?;
            } else if !l_exists && r_exists && (if self.review.active() {
                remove_reviewed_dirs.contains(&dir)
            } else {opts.delete_remote}) {
                if self.store.direct_nonrecursive_remove_supported()
                    && self.store.direct_list_children(&remote_dir_key)?.is_empty()
                {
                    self.store.direct_remove_empty_dir(&remote_dir_key)?;
                    self.remove_baseline_row(&dir, None)?;
                    applied += 1;
                }
            } else if l_exists && !r_exists && opts.delete_local {
                match fs::remove_dir(&local_dir_path) {
                    Ok(()) => {
                        self.remove_baseline_row(&dir, None)?;
                        applied += 1;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {
                        if self.review.active() {
                            let (children, has_special) = cloudsync_base::sync_decision::count_local_dir_children(&local_dir_path);
                            let blocked = if has_special { "reparse-or-symlink" } else { "" };
                            let key = std::fs::symlink_metadata(&local_dir_path)
                                .ok()
                                .map(|m| model::file_key(&local_dir_path, &m))
                                .unwrap_or_default();
                            if let Ok(info) = cloudsync_base::sync_decision::LocalRetainedInfo::capture(
                                &(dir.as_str(), key.as_str()),
                                children,
                                false,
                                blocked,
                            ) {
                                if let Ok(choice) = self.review.local_retained(&dir, info) {
                                    match choice {
                                        cloudsync_base::sync_decision::LocalRetainedChoice::KeepAndUpload => {
                                            self.store.mkdir(&remote_dir_key)?;
                                            self.remove_baseline_row(&dir, None)?;
                                            #[cfg(windows)]
                                            cloudsync_base::platform::publish_file_feedback(&local_dir_path, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                            applied += 1;
                                            continue;
                                        }
                                        cloudsync_base::sync_decision::LocalRetainedChoice::ExcludeLocal => {
                                            cloudsync_base::sync_decision::exclude_local_dir(&self.w.state, &dir)?;
                                            self.remove_baseline_row(&dir, None)?;
                                            #[cfg(windows)]
                                            cloudsync_base::platform::publish_file_feedback(&local_dir_path, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                            continue;
                                        }
                                        cloudsync_base::sync_decision::LocalRetainedChoice::RecycleLocal => {
                                            if cloudsync_base::sync_decision::move_dir_to_recycle_bin(&self.w.root, &dir, &key).is_ok() {
                                                self.remove_baseline_row(&dir, None)?;
                                                #[cfg(windows)]
                                                cloudsync_base::platform::publish_file_feedback(&local_dir_path, cloudsync_base::platform::FileFeedback::ResolvedWarning);
                                                applied += 1;
                                                continue;
                                            }
                                        }
                                        cloudsync_base::sync_decision::LocalRetainedChoice::Hold => {}
                                    }
                                }
                            }
                        }
                        conflict_paths.insert(dir);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        self.remove_baseline_row(&dir, None)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }

        if let Ok(jobs) = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::due_jobs(&self.w.state) {
            if !jobs.is_empty() {
                for (p, l_obs) in &local_scan.files {
                    if conflict_paths.contains(p) || rules.excludes(p) {
                        continue;
                    }
                    if !jobs.iter().any(|j| cloudsync_base::storage_transforms::job_matches_file(j, p)) {
                        continue;
                    }
                    let Some(r_obs) = remote_scan.files.get(p) else {
                        continue;
                    };
                    let recorded_codec = transform_map.get(p).map(|(c, _)| c.as_str());
                    let desired = self
                        .transforms
                        .as_ref()
                        .and_then(|t| t.codec_tag_for_path(p).ok())
                        .unwrap_or("plain");
                    if !cloudsync_base::storage_transforms::codec_mismatch(recorded_codec, desired) {
                        continue;
                    }
                    match self.push_local_to_remote(p,l_obs,Some(r_obs),None,None){
                        Ok((true,_))=>applied+=1,
                        Err(error) if self.bidir_source_wait(p,&error)?=>{source_deferred=true;},
                        _=>{}
                    }
                }
                if !source_deferred{let _=cloudsync_base::storage_transforms::PreprocessorReconcileQueue::complete_jobs(&self.w.state,&jobs);}
            }
        }

        self.publish_indexes("post-shards",timing)?;
        if source_deferred{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
        Ok((
            applied,
            conflict_paths.len(),
            recovered_ops,
            sftp_server_copies,
        ))
    }
}


#[cfg(test)]
mod tests {
    use crate::remote_store::OpenStore;
    use super::*;
    #[test]
    fn bidirectional_persisted_shape_rejects_negative_and_partial_without_repair()->Result<()>{
        let db=Connection::open_in_memory()?;
        validate_bidir_persisted_shape(&db)?; // missing tables, no bootstrap
        ensure_bidir_schema(&db)?;
        let digest=model::digest(b"synthetic");
        db.execute("INSERT INTO direct_bidirectional_baseline_v1 VALUES('valid','file',0,?1,NULL,NULL)",[&digest])?;
        db.execute("INSERT INTO direct_bidirectional_baseline_v1 VALUES('empty-dir','dir',0,'',NULL,NULL)",[])?;
        db.execute("INSERT INTO direct_bidirectional_journal_v1 VALUES('valid','valid','PUSH_UPDATE',0,?1,9,?1,NULL,'PENDING')",[&digest])?;
        validate_bidir_persisted_shape(&db)?;
        let cases=[
            "UPDATE direct_bidirectional_journal_v1 SET base_size=-1 WHERE op_id='valid'",
            "UPDATE direct_bidirectional_journal_v1 SET base_digest=NULL WHERE op_id='valid'",
            "UPDATE direct_bidirectional_journal_v1 SET target_size=NULL WHERE op_id='valid'",
            "UPDATE direct_bidirectional_journal_v1 SET target_digest='' WHERE op_id='valid'",
            "UPDATE direct_bidirectional_baseline_v1 SET size=-1 WHERE path='valid'",
            "UPDATE direct_bidirectional_baseline_v1 SET kind='unknown' WHERE path='valid'",
            "UPDATE direct_bidirectional_baseline_v1 SET size=1 WHERE path='empty-dir'",
        ];
        for sql in cases{
            db.execute_batch("SAVEPOINT malformed")?;
            db.execute_batch(sql)?;
            let before=db.total_changes();
            assert!(validate_bidir_persisted_shape(&db).is_err());
            assert_eq!(db.total_changes(),before);
            assert_eq!(db.query_row("SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id='valid'",[],|r|r.get::<_,String>(0))?,"PENDING");
            db.execute_batch("ROLLBACK TO malformed; RELEASE malformed")?;
            validate_bidir_persisted_shape(&db)?;
        }
        Ok(())
    }
    use std::collections::BTreeMap;

    #[test]
    fn selection_protection_batch_is_atomic_and_preserves_exact_rules() -> Result<()> {
        let db=Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL) WITHOUT ROWID;
            INSERT INTO meta VALUES('client_exclusions_rescan','1'),('unrelated','retain');")?;
        ensure_bidir_schema(&db)?;
        let rules=Rules::parse("@no-defaults\nglob:*.excluded")?;
        let mut base_files=BTreeMap::new();
        let mut base_dirs=BTreeSet::new();
        let mut local=ScannedSide::<()>::default();
        let mut remote=ScannedSide::<()>::default();
        let mut expected=BTreeMap::new();
        let mut initial=BTreeMap::new();
        {
            let tx=db.unchecked_transaction()?;
            let mut base=tx.prepare("INSERT INTO direct_bidirectional_baseline_v1 VALUES(?1,?2,?3,?4,?5,?6)")?;
            for i in 0..8192 {
                let suffix=if i%4==3 { ".excluded" } else { "" };
                let p=format!("item-{i:05}{suffix}");
                let row=BaselineRow{kind:"file".into(),size:1,digest:"old".into(),
                    strong_etag:Some("tag".into()),local_file_id:Some("id".into())};
                base.execute(params![&p,&row.kind,row.size,&row.digest,&row.strong_etag,&row.local_file_id])?;
                base_files.insert(p.clone(),row);
                if i%4!=0 {local.files.insert(p.clone(),());}
                if i%4!=1 {remote.files.insert(p.clone(),());}
                if i%4!=2 {expected.insert(p,"selection-transition".to_owned());}
            }
            for (p,l,r) in [("dir-missing-local",false,true),("dir-missing-remote",true,false),
                            ("dir-both",true,true),("dir-both.excluded",true,true)] {
                base.execute(params![p,"dir",0,"",Option::<String>::None,Option::<String>::None])?;
                base_dirs.insert(p.into());
                if l {local.dirs.insert(p.into());}
                if r {remote.dirs.insert(p.into());}
                if !l||!r||p.ends_with(".excluded") {expected.insert(p.into(),"selection-transition".into());}
            }
            drop(base);
            tx.commit()?;
        }
        // Existing reason must survive INSERT OR IGNORE; previously protected
        // included/both-present items are released, even without baseline.
        for (path,reason) in [("item-00000","prior-reason"),("item-00002","release"),
                              ("external-both","release"),("external-missing","keep")] {
            db.execute("INSERT INTO direct_bidirectional_protected_v1 VALUES(?1,?2)",[path,reason])?;
            initial.insert(path.to_owned(),reason.to_owned());
        }
        local.files.insert("external-both".into(),());
        remote.files.insert("external-both".into(),());
        expected.insert("item-00000".into(),"prior-reason".into());
        expected.insert("external-missing".into(),"keep".into());
        let rows=|| -> Result<BTreeMap<String,String>> {
            let mut q=db.prepare("SELECT path,reason FROM direct_bidirectional_protected_v1 ORDER BY path")?;
            let entries=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(entries)
        };
        let marker=|| -> Result<bool> {Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM meta WHERE key='client_exclusions_rescan' AND value='1')",[],|r|r.get(0))?)};
        let baseline=|| -> Result<Vec<(String,String,i64,String,Option<String>,Option<String>)>> {
            let mut q=db.prepare("SELECT path,kind,size,digest,strong_etag,local_file_id FROM direct_bidirectional_baseline_v1 ORDER BY path")?;
            let all=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?)))?
                .collect::<rusqlite::Result<_>>()?;
            Ok(all)
        };
        let before=baseline()?;
        db.execute_batch("CREATE TEMP TRIGGER fail_protect BEFORE INSERT ON direct_bidirectional_protected_v1
            WHEN NEW.path='item-04096' BEGIN SELECT RAISE(ABORT,'synthetic insert failure'); END;")?;
        assert!(update_selection_protection(&db,&rules,true,&base_files,&base_dirs,&local,&remote).is_err());
        assert_eq!(rows()?,initial);assert!(marker()?);assert_eq!(baseline()?,before);
        db.execute_batch("DROP TRIGGER fail_protect;
          CREATE TEMP TRIGGER fail_release BEFORE DELETE ON direct_bidirectional_protected_v1
            WHEN OLD.path='item-00002' BEGIN SELECT RAISE(ABORT,'synthetic release failure'); END;")?;
        assert!(update_selection_protection(&db,&rules,true,&base_files,&base_dirs,&local,&remote).is_err());
        assert_eq!(rows()?,initial);assert!(marker()?);assert_eq!(baseline()?,before);
        db.execute_batch("DROP TRIGGER fail_release;")?;
        let exact=expected.keys().cloned().collect::<BTreeSet<_>>();
        assert_eq!(update_selection_protection(&db,&rules,true,&base_files,&base_dirs,&local,&remote)?,exact);
        assert_eq!(rows()?,expected);assert!(!marker()?);assert_eq!(baseline()?,before);
        assert_eq!(update_selection_protection(&db,&rules,false,&base_files,&base_dirs,&local,&remote)?,exact);
        assert_eq!(rows()?,expected);assert_eq!(baseline()?,before);
        assert_eq!(db.query_row("SELECT value FROM meta WHERE key='unrelated'",[],|r|r.get::<_,String>(0))?,"retain");
        assert_eq!(db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?,"ok");
        Ok(())
    }

    #[test]
    fn guarded_ancestor_lookup_matches_existing_prefix_predicate() {
        let old = |prefixes: &BTreeSet<String>, path: &str| {
            prefixes.iter().any(|g| covers(g, path))
        };
        let mut guards = BTreeSet::new();
        for i in 0..4096 {
            guards.insert(format!("root-{i:04}/保护/child"));
        }
        for g in ["a","a/b","a//b","a/","/","Case","é/羊","literal\\backslash","trailing/"] {
            guards.insert(g.to_owned());
        }
        let mut paths = ["","a","ab","a/b","a/b/c","a//b","a//b/c","a/c","a/","a//",
            "/","//","/name","Case","Case/file","case","case/file","é/羊","é/羊/子",
            "e\u{301}/羊","é/羊suffix","literal\\backslash","literal\\backslash/x",
            "literal/backslash","trailing","trailing/","trailing//x"]
            .into_iter().map(str::to_owned).collect::<Vec<_>>();
        for i in 0..1024 {
            paths.push(format!("root-{i:04}/保护/child"));
            paths.push(format!("root-{i:04}/保护/child/λ"));
            paths.push(format!("root-{i:04}/保护/childish"));
            paths.push(format!("absent-{i:04}/保护/child"));
        }
        for path in &paths {
            assert_eq!(is_guarded(&guards,path),old(&guards,path),"{path:?}");
        }
        guards.insert(String::new());
        for path in &paths {
            assert!(is_guarded(&guards,path)&&old(&guards,path));
        }
        guards.clear();
        for path in &paths {
            assert!(!is_guarded(&guards,path)&&!old(&guards,path));
        }
        // Direct uses mutable guard sets between operations. Every invocation
        // observes current membership, without caching stale booleans.
        guards.insert("a".into());
        assert!(is_guarded(&guards,"a/child"));
        guards.remove("a");
        assert!(!is_guarded(&guards,"a/child"));
    }

    #[test]
    fn pending_journal_partial_index_migrates_without_changing_history_or_recovery_order() -> Result<()> {
        // Model an actual old database schema with a large historical journal
        // and sparse unresolved rows. No production file or provider access.
        let db=Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE direct_bidirectional_journal_v1(
            op_id TEXT PRIMARY KEY,path TEXT NOT NULL,action TEXT NOT NULL,
            base_size INTEGER,base_digest TEXT,target_size INTEGER,target_digest TEXT,
            aux_path TEXT,state TEXT NOT NULL) WITHOUT ROWID;
            BEGIN;
            WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<8192)
            INSERT INTO direct_bidirectional_journal_v1
                SELECT printf('history-%05d',n),'historical','PUSH_UPDATE',1,'before',2,'after',NULL,
                  CASE n%3 WHEN 0 THEN 'SETTLED' WHEN 1 THEN 'ROLLED_BACK' ELSE 'CONFLICT_HELD' END FROM seq;
            INSERT INTO direct_bidirectional_journal_v1 VALUES
                ('pending-z','z','DELETE_LOCAL',5,'old-z',NULL,NULL,NULL,'PENDING'),
                ('pending-a','a','PULL_CREATE',NULL,NULL,0,'new-a','aux-a','PENDING'),
                ('pending-m','m','PUSH_UPDATE',3,'old-m',7,'new-m','aux-m','PENDING');
            COMMIT;")?;
        type Pending=(String,String,String,Option<i64>,Option<String>,Option<i64>,Option<String>,Option<String>);
        let pending=||->Result<Vec<Pending>>{
            let mut q=db.prepare(BIDIR_PENDING_READ)?;
            let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        };
        let history=||->Result<Vec<(String,i64)>>{
            let mut q=db.prepare("SELECT state,count(*) FROM direct_bidirectional_journal_v1 GROUP BY state ORDER BY state")?;
            let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        };
        let all_rows=||->Result<Vec<(Pending,String)>>{
            let mut q=db.prepare("SELECT op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state FROM direct_bidirectional_journal_v1 ORDER BY op_id")?;
            let rows=q.query_map([],|r|Ok(((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?),r.get(8)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        };
        let before=pending()?;let states_before=history()?;let all_before=all_rows()?;
        assert_eq!(before.iter().map(|r|r.0.as_str()).collect::<Vec<_>>(),vec!["pending-a","pending-m","pending-z"]);
        assert_eq!(states_before.iter().map(|r|r.1).sum::<i64>(),8195);
        ensure_bidir_schema(&db)?;
        ensure_bidir_schema(&db)?; // repeat open/migration
        assert_eq!(pending()?,before);
        assert_eq!(history()?,states_before);assert_eq!(all_rows()?,all_before);
        let plan={
            let mut q=db.prepare(&format!("EXPLAIN QUERY PLAN {BIDIR_PENDING_READ}"))?;
            let rows=q.query_map([],|r|r.get::<_,String>(3))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.join("\n")
        };
        assert!(plan.contains("direct_bidirectional_pending_op_v1"),"{plan}");
        assert!(!plan.contains("TEMP B-TREE"),"{plan}");
        db.execute_batch("BEGIN;
            UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id='pending-m';
            INSERT INTO direct_bidirectional_journal_v1 VALUES
              ('pending-b','b','PUSH_CREATE',NULL,NULL,11,'new-b',NULL,'PENDING');
            COMMIT;")?;
        let after=pending()?;
        assert_eq!(after.iter().map(|r|r.0.as_str()).collect::<Vec<_>>(),vec!["pending-a","pending-b","pending-z"]);
        assert_eq!(after[0],before[0]);assert_eq!(after[2],before[2]);
        assert_eq!(after[1],("pending-b".to_owned(),"b".to_owned(),"PUSH_CREATE".to_owned(),None,None,Some(11),Some("new-b".to_owned()),None));
        assert_eq!(db.query_row("SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id='pending-m'",[],|r|r.get::<_,String>(0))?,"SETTLED");
        assert_eq!(history()?.iter().map(|r|r.1).sum::<i64>(),8196);
        db.execute_batch("BEGIN; UPDATE direct_bidirectional_journal_v1 SET state='SETTLED' WHERE op_id='pending-b'; ROLLBACK;")?;
        assert_eq!(pending()?,after);
        assert_eq!(db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?,"ok");
        Ok(())
    }

    #[test]
    fn bidirectional_malformed_owned_pending_stops_before_shard_and_recovery()->Result<()>{
        let fixture=tempfile::tempdir()?;
        let root=fixture.path().join("root");let state=fixture.path().join("state");let peer=fixture.path().join("peer");
        for p in [&root,&state,&peer]{fs::create_dir(p)?;}
        fs::write(root.join("item"),b"owned predecessor")?;
        let cfg=local_cfg(&peer);
        let mut d=open_bidir(&root,&state,&cfg,true,BidirectionalOptions::default())?;
        d.sync(true)?;
        let prior=inspect_local_file_exact(&root.join("item"))?.context("fixture predecessor")?.identity;
        fs::write(root.join("item"),b"owned desired local")?;
        let desired=inspect_local_file_exact(&root.join("item"))?.context("fixture desired")?.identity;
        let op=d.record_journal_begin("item","PUSH_UPDATE",Some(&prior),Some(&desired),None)?;
        d.db.db.execute("UPDATE direct_bidirectional_journal_v1 SET target_digest=NULL WHERE op_id=?1",[&op])?;
        let shard=model::prefix("item") as i64;
        d.db.db.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)",[shard])?;
        let shard_path=peer.join(format!(".cloudsync-direct/index/{shard:02x}.sqlite"));
        let original_shard=fs::read(&shard_path)?;
        let owner_path=peer.join(".cloudsync-direct/owner.json");let owner=fs::read(&owner_path)?;
        let before=d.db.db.total_changes();
        let error=d.sync(true).unwrap_err();
        assert!(format!("{error:#}").contains("malformed Direct bidirectional pending"));
        assert_eq!(d.db.db.total_changes(),before);
        assert_eq!(d.db.db.query_row("SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",[&op],|r|r.get::<_,String>(0))?,"PENDING");
        assert_eq!(d.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_dirty WHERE shard=?1)",[shard],|r|r.get::<_,bool>(0))?,true);
        assert_eq!(d.db.db.query_row("SELECT digest FROM direct_bidirectional_baseline_v1 WHERE path='item'",[],|r|r.get::<_,String>(0))?,prior.digest);
        assert_eq!(fs::read(&shard_path)?,original_shard);
        assert_eq!(fs::read(&owner_path)?,owner);
        assert_eq!(fs::read(root.join("item"))?,b"owned desired local");
        assert_eq!(fs::read(peer.join("files/item"))?,b"owned predecessor");
        drop(d);
        let error=open_bidir(&root,&state,&cfg,false,BidirectionalOptions::default()).err().context("malformed pending reopened")?;
        assert!(format!("{error:#}").contains("malformed Direct bidirectional pending"));
        assert_eq!(fs::read(&shard_path)?,original_shard);
        assert_eq!(fs::read(peer.join("files/item"))?,b"owned predecessor");
        Ok(())
    }

    fn local_cfg(peer: &Path) -> Config {
        let mut options = BTreeMap::new();
        options.insert("root".into(), peer.to_string_lossy().into_owned());
        Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options,
            credentials: BTreeMap::new(),
        }
    }

    fn open_bidir(
        root: &Path,
        state: &Path,
        cfg: &Config,
        init: bool,
        opts: BidirectionalOptions,
    ) -> Result<Direct> {
        let pre = Direct::preflight_index(root, state, init)?;
        Direct::open_bidirectional(root, state, cfg, init, opts, pre)
    }

    thread_local! {
        pub(super) static BEFORE_REMOTE_LIST: std::cell::RefCell<Option<Box<dyn Fn(&str)>>> = const { std::cell::RefCell::new(None) };
    }

    #[test]
    fn bidirectional_missing_child_during_discovery_preserves_local_files() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for dir in [&root, &state, &peer] { fs::create_dir(dir)?; }
        let opts = BidirectionalOptions { delete_local: true, ..Default::default() };
        fs::create_dir_all(root.join("projects/alpha"))?;
        let paths = ["projects/alpha/a.txt", "projects/alpha/b.txt"];
        for path in paths { fs::write(root.join(path), path)?; }
        let mut d = open_bidir(&root, &state, &local_cfg(&peer), true, opts)?;
        d.sync(true)?;

        let child = peer.join("files/projects/alpha");
        let moved = tmp.path().join("moved");
        let (src, dst) = (child.clone(), moved.clone());
        BEFORE_REMOTE_LIST.set(Some(Box::new(move |dir| {
            if dir == "files/projects/alpha" { fs::rename(&src, &dst).unwrap(); }
        })));
        let result = d.sync(true);
        BEFORE_REMOTE_LIST.set(None);
        assert!(moved.is_dir());
        let err = result.unwrap_err();
        assert!(err.to_string().contains("remote directory changed during discovery: files/projects/alpha"), "{err:#}");
        for path in paths {
            assert_eq!(fs::read_to_string(root.join(path))?, path);
            let digest: String = d.db.db.query_row(
                "SELECT digest FROM direct_bidirectional_baseline_v1 WHERE path=?1", [path], |r| r.get(0))?;
            assert_eq!(digest, model::digest(path.as_bytes()));
        }
        assert!(!d.archive_dir_local().exists());
        fs::rename(moved, child)?;
        d.sync(true)?;
        for path in paths {
            assert_eq!(fs::read_to_string(peer.join("files").join(path))?, path);
            assert_eq!(fs::read_to_string(root.join(path))?, path);
        }
        Ok(())
    }

    #[test]
    fn bidirectional_missing_files_root_requires_empty_baseline() -> Result<()> {
        for directory_only in [false, true] {
            let tmp = tempfile::tempdir()?;
            let root = tmp.path().join("root");
            let state = tmp.path().join("state");
            let peer = tmp.path().join("peer");
            for dir in [&root, &state, &peer] { fs::create_dir(dir)?; }
            let opts = BidirectionalOptions { delete_local: true, ..Default::default() };
            let item = root.join("item");
            if directory_only { fs::create_dir(&item)?; } else { fs::write(&item, b"original")?; }
            let mut d = open_bidir(&root, &state, &local_cfg(&peer), true, opts)?;
            assert!(!peer.join("files").exists());
            d.sync(true)?;
            assert!(peer.join("files/item").exists());
            fs::rename(peer.join("files"), tmp.path().join("moved"))?;
            let err = d.sync(true).unwrap_err().to_string();
            assert!(err.contains("remote files directory is missing") && err.contains("nothing was deleted"), "{err}");
            if directory_only { assert!(item.is_dir()); } else { assert_eq!(fs::read(&item)?, b"original"); }
            assert!(!d.archive_dir_local().exists());
            assert!(d.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_bidirectional_baseline_v1 WHERE path='item')",
                [], |r| r.get::<_, bool>(0))?);
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn bidirectional_rollback_failure_preserves_preflight_error() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for dir in [&root, &state, &peer] { fs::create_dir(dir)?; }
        fs::write(root.join("item"), b"old")?;
        let mut d = open_bidir(&root, &state, &local_cfg(&peer), true, Default::default())?;
        d.sync(true)?;
        fs::write(root.join("item"), b"new")?;
        std::os::unix::fs::symlink("blocked", peer.join(".cloudsync-direct/bidirectional-archive"))?;
        d.db.db.execute_batch("CREATE TEMP TRIGGER refuse_rollback BEFORE UPDATE ON direct_bidirectional_journal_v1
            WHEN NEW.state='ROLLED_BACK' BEGIN SELECT RAISE(ABORT,'rollback refused'); END;")?;
        let err = d.sync(true).unwrap_err();
        assert!(err.to_string().contains("rollback refused"), "{err:#}");
        assert!(err.root_cause().to_string().contains("symbolic link"), "{err:#}");
        assert_eq!(fs::read(peer.join("files/item"))?, b"old");
        Ok(())
    }

    #[test]
    #[ignore = "requires a fresh owned standard S3 fixture known to reject multipart qualification"]
    fn bidirectional_s3_unqualified_large_archive_holds_each_path_and_syncs_neighbor() -> Result<()> {
        let required=|name:&str|std::env::var(name).context("owned S3 fixture input required");
        let endpoint=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ENDPOINT")?;
        let addr=endpoint.strip_prefix("http://").context("literal loopback only")?
            .parse::<std::net::SocketAddrV4>()?;
        ensure!(*addr.ip()==std::net::Ipv4Addr::LOCALHOST && addr.port()!=0 &&
            endpoint==format!("http://{addr}"),"literal owned IPv4 fixture required");
        let nonce=required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_NONCE")?;
        ensure!(nonce.len()==32&&nonce.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)),
            "owned nonce required");
        for name in ["HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","http_proxy","https_proxy","all_proxy",
            "AWS_PROFILE","AWS_DEFAULT_PROFILE","AWS_SHARED_CREDENTIALS_FILE","AWS_CONFIG_FILE",
            "AWS_SESSION_TOKEN","AWS_SECURITY_TOKEN","AWS_WEB_IDENTITY_TOKEN_FILE","AWS_ROLE_ARN",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI","AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_ACCESS_KEY_ID","AWS_SECRET_ACCESS_KEY"]{
            ensure!(std::env::var_os(name).is_none(),"unexpected ambient fixture setting");
        }
        ensure!(!required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS")?.is_empty()&&
            !required("CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET")?.is_empty(),"synthetic credentials required");
        let cfg=Config{
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend:"s3".into(),
            options:BTreeMap::from([
                ("endpoint".into(),endpoint),("bucket".into(),format!("dot-preview-{nonce}")),
                ("root".into(),format!("/preview-fixture-{nonce}/")),("region".into(),"us-east-1".into()),
                ("enable_virtual_host_style".into(),"false".into()),("disable_config_load".into(),"true".into()),
                ("disable_ec2_metadata".into(),"true".into()),("multipart_part_mib".into(),"5".into()),
                ("multipart_concurrency".into(),"1".into()),
            ]),
            credentials:BTreeMap::from([
                ("access_key_id".into(),"CLOUDSYNC_DEFENSIVE_PREVIEW_S3_ACCESS".into()),
                ("secret_access_key".into(),"CLOUDSYNC_DEFENSIVE_PREVIEW_S3_SECRET".into()),
            ]),
        };
        let tmp=tempfile::tempdir()?;
        let root=tmp.path().join("root");let state=tmp.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let opts=BidirectionalOptions{delete_local:true,delete_remote:true,conflict_copy:false};
        let mut direct=open_bidir(&root,&state,&cfg,true,opts)?;
        // An independent, ordinary synthetic peer seeds two different large objects.
        // These are the only expected ordinary multipart writes in the wire witness;
        // the subsequent production Direct scheduler must not mutate either target.
        let peer=cfg.open()?;
        let shrink="a-shrink.bin";let delete="b-delete.bin";let neighbor="z-neighbor.bin";
        let first=vec![0x61u8;5*1024*1024+17];
        let second=vec![0x62u8;5*1024*1024+23];
        let source=tmp.path().join("seed");
        for (path,bytes) in [(shrink,&first),(delete,&second)]{
            let key=Direct::remote_path(path);
            ensure!(peer.stat(&key)?.is_none(),"fresh synthetic destination required");
            fs::write(&source,bytes)?;
            peer.publish(&key,&source)?;
        }
        let old_first=peer.observe_direct_verified(&Direct::remote_path(shrink),MAX_BIDIR_FILE_BYTES)?
            .context("first seed missing")?;
        let old_second=peer.observe_direct_verified(&Direct::remote_path(delete),MAX_BIDIR_FILE_BYTES)?
            .context("second seed missing")?;
        assert_eq!(old_first.identity.digest,cloudsync_base::model::digest(&first));
        assert_eq!(old_second.identity.digest,cloudsync_base::model::digest(&second));
        assert!(old_first.strong_etag.is_some()&&old_second.strong_etag.is_some());
        direct.sync(true)?;
        assert_eq!(fs::read(root.join(shrink))?,first);
        assert_eq!(fs::read(root.join(delete))?,second);

        fn baseline(d:&Direct,path:&str)->Result<(u64,String,Option<String>)>{
            Ok(d.db.db.query_row(
                "SELECT size,digest,strong_etag FROM direct_bidirectional_baseline_v1 WHERE path=?1",
                [path],|r|Ok((r.get::<_,i64>(0)? as u64,r.get(1)?,r.get(2)?)))?)
        }
        let first_base=baseline(&direct,shrink)?;
        let second_base=baseline(&direct,delete)?;
        assert_eq!(first_base,(old_first.identity.size,old_first.identity.digest.clone(),old_first.strong_etag.clone()));
        assert_eq!(second_base,(old_second.identity.size,old_second.identity.digest.clone(),old_second.strong_etag.clone()));

        // Same pass: archive would require unqualified multipart for both old
        // predecessors; new local content/neighbor is small. Held conflict must
        // not abort the scheduler or permit deletion, overwrite or archive.
        let smaller=b"owned local shrink";let nearby=b"owned independent small neighbor";
        fs::write(root.join(shrink),smaller)?;
        fs::remove_file(root.join(delete))?;
        fs::write(root.join(neighbor),nearby)?;
        direct.sync(true)?;
        assert_eq!(fs::read(root.join(shrink))?,smaller);
        assert!(!root.join(delete).exists());
        assert_eq!(fs::read(root.join(neighbor))?,nearby);
        for (path,old,bytes) in [(shrink,&old_first,&first),(delete,&old_second,&second)]{
            let key=Direct::remote_path(path);
            let current=peer.observe_direct_verified(&key,MAX_BIDIR_FILE_BYTES)?.context("predecessor missing")?;
            assert_eq!(current.identity,old.identity);
            assert_eq!(current.strong_etag,old.strong_etag);
            assert_eq!(peer.read_all(&key)?,*bytes);
        }
        let near=peer.observe_direct_verified(&Direct::remote_path(neighbor),MAX_BIDIR_FILE_BYTES)?
            .context("unrelated small work did not publish")?;
        assert_eq!(near.identity.digest,cloudsync_base::model::digest(nearby));
        assert_eq!(peer.read_all(&Direct::remote_path(neighbor))?,nearby);
        assert_eq!(baseline(&direct,shrink)?,first_base);
        assert_eq!(baseline(&direct,delete)?,second_base);
        assert_eq!(baseline(&direct,neighbor)?,(near.identity.size,near.identity.digest,near.strong_etag));
        for (path,action,state) in [(shrink,"PUSH_UPDATE","CONFLICT_HELD"),
            (delete,"DELETE_REMOTE","CONFLICT_HELD"),(neighbor,"PUSH_CREATE","SETTLED")]{
            let count:i64=direct.db.db.query_row(
                "SELECT COUNT(*) FROM direct_bidirectional_journal_v1 WHERE path=?1 AND action=?2 AND state=?3",
                params![path,action,state],|r|r.get(0))?;
            assert_eq!(count,1,"actual scheduler journal disposition {path}");
        }
        for (path,prefix) in [(shrink,"previous-"),(delete,"deleted-")]{
            let op_id:String=direct.db.db.query_row(
                "SELECT op_id FROM direct_bidirectional_journal_v1 WHERE path=?1 AND state='CONFLICT_HELD'",
                [path],|r|r.get(0))?;
            assert!(peer.stat(&format!(".cloudsync-direct/bidirectional-archive/{prefix}{op_id}"))?.is_none(),
                "unqualified predecessor archive must not be created");
        }
        let pending:i64=direct.db.db.query_row(
            "SELECT COUNT(*) FROM direct_bidirectional_journal_v1 WHERE state='PENDING'",[],|r|r.get(0))?;
        assert_eq!(pending,0);
        Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn bidirectional_local_delete_rejects_replaced_or_changed_observed_file() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &state)?;
        let archive = w.work.join("bidirectional-archive");
        let file = root.join("item");
        let prior = root.join("prior");
        let neighboring = root.join("neighbor");
        let retired = archive.join("retired");
        fs::write(&file, b"oldA")?;
        fs::write(&neighboring, b"untouched")?;
        let observed = inspect_local_file_exact(&file)?.unwrap();
        ensure!(observed.file_id.is_some(), "physical identity fixture unavailable");

        // Even equal bytes at the same pathname do not prove the observed file.
        fs::rename(&file, &prior)?;
        fs::write(&file, b"oldA")?;
        ensure!(inspect_local_file_exact(&file)?.unwrap().file_id != observed.file_id,
            "replacement fixture did not change generation");
        assert!(!archive_verified_local_delete(&w, "item", &retired, &observed)?);
        assert_eq!(fs::read(&file)?, b"oldA");
        assert_eq!(fs::read(&prior)?, b"oldA");
        assert!(!retired.exists());

        let replacement = inspect_local_file_exact(&file)?.unwrap();
        fs::write(&file, b"newA")?;
        assert_eq!(inspect_local_file_exact(&file)?.unwrap().file_id, replacement.file_id);
        assert!(!archive_verified_local_delete(&w, "item", &retired, &replacement)?);
        assert_eq!(fs::read(&file)?, b"newA");
        assert!(!retired.exists());

        let valid = inspect_local_file_exact(&file)?.unwrap();
        fs::write(&retired, b"occupied")?;
        assert!(archive_verified_local_delete(&w, "item", &retired, &valid).is_err());
        assert_eq!(fs::read(&retired)?, b"occupied");
        assert_eq!(fs::read(&file)?, b"newA");
        let valid_archive = archive.join("qualified");
        assert!(archive_verified_local_delete(&w, "item", &valid_archive, &valid)?);
        assert!(!file.exists());
        let final_archive = inspect_local_file_exact(&valid_archive)?.unwrap();
        assert_eq!(final_archive.file_id, valid.file_id);
        assert_eq!(final_archive.identity, valid.identity);
        assert_eq!(fs::read(&prior)?, b"oldA");
        assert_eq!(fs::read(&neighboring)?, b"untouched");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn bidirectional_pull_rejects_replaced_local_generation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for directory in [&root,&state,&peer] { fs::create_dir(directory)?; }
        let item=root.join("item");
        fs::write(&item,b"prior")?;
        let cfg=local_cfg(&peer);
        let mut d=open_bidir(&root,&state,&cfg,true,BidirectionalOptions::default())?;
        d.sync(true)?;
        let observed=inspect_local_file_exact(&item)?.context("missing old local generation")?;
        let previous=tmp.path().join("previous");
        fs::rename(&item,&previous)?;
        fs::write(&item,b"prior")?;
        fs::write(peer.join("files/item"),b"remote-new")?;
        let remote=d.store.observe_direct_verified("files/item",MAX_BIDIR_FILE_BYTES)?.context("missing remote")?;
        let rules=d.read_rules()?;
        let result=d.pull_remote_to_local("item",&remote,Some(&observed),&rules,&BTreeSet::new(),&BTreeSet::new(),None)?;
        assert_eq!(result,PullOutcome::ConcurrentLocalDrift);
        assert_eq!(fs::read(&item)?,b"prior");
        assert_eq!(fs::read(&previous)?,b"prior");
        assert_eq!(fs::read(peer.join("files/item"))?,b"remote-new");
        let (op,status):(String,String)=d.db.db.query_row("SELECT op_id,state FROM direct_bidirectional_journal_v1 WHERE path='item' AND action='PULL_UPDATE'",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
        assert_eq!(status,"CONFLICT_HELD");
        assert_eq!(fs::read(d.w.work.join(format!("bidir-stage-{op}")))?,b"remote-new");
        Ok(())
    }

    /// A change of the same size that could not be stored is still missing. It
    /// must come again, and a later local edit must not replace it.
    #[cfg(debug_assertions)]
    #[test]
    fn a_same_size_change_that_failed_locally_is_not_taken_as_received() -> Result<()> {
        use cloudsync_transfer_io::fault::{arm, Fault};
        // None: on Windows another program holds the file open.
        for fault in [Some(Fault::Full(0)), Some(Fault::Sync), None] {
            if fault.is_none() && !cfg!(windows) { continue; }
            for edited in [false, true] {
                let tmp = tempfile::tempdir()?;
                let [root, state, peer] = ["root", "state", "peer"].map(|name| tmp.path().join(name));
                for directory in [&root, &state, &peer] { fs::create_dir(directory)?; }
                fs::write(root.join("note.txt"), b"old!")?;
                let mut d = open_bidir(&root, &state, &local_cfg(&peer), true, BidirectionalOptions::default())?;
                d.sync(true)?;
                fs::write(peer.join("files/note.txt"), b"new!")?;
                {
                    #[cfg(windows)]
                    let _held = fault.is_none().then(|| cloudsync_transfer_io::fault::hold_open(&root.join("note.txt"))).transpose()?;
                    let disk = fault.map(|fault| arm(&root, fault));
                    let failed = d.sync(true);
                    assert!(failed.is_err(), "{fault:?} must be reported");
                    assert!(disk.is_none_or(|disk| disk.hits() > 0), "{fault:?} did not happen: {failed:?}");
                    assert_eq!(fs::read(root.join("note.txt"))?, b"old!");
                }
                if !edited {
                    d.sync(true)?;
                    assert_eq!(fs::read(root.join("note.txt"))?, b"new!", "{fault:?}");
                    continue;
                }
                fs::write(root.join("note.txt"), b"mine")?;
                let result = d.sync(true);
                let mut kept = Vec::new();
                for folder in [root.clone(), peer.join("files")] {
                    for entry in fs::read_dir(folder)? {
                        let path = entry?.path();
                        if path.is_file() { kept.push(fs::read(path)?); }
                    }
                }
                for version in [b"new!", b"mine"] {
                    assert!(kept.iter().any(|bytes| bytes == version), "{fault:?} lost {version:?}: {result:?}");
                }
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    #[test]
    fn bidirectional_local_peer_delete_archives_only_verified_bytes_without_clobber() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for dir in [&root, &state, &peer] { fs::create_dir(dir)?; }
        let cfg = local_cfg(&peer);
        let opts = BidirectionalOptions { delete_remote: true, ..Default::default() };
        let names = ["moved", "edited", "occupied"];
        for name in names { fs::write(root.join(name), b"prior")?; }
        let mut d = open_bidir(&root, &state, &cfg, true, opts)?;
        d.sync(true)?;
        for name in names { fs::remove_file(root.join(name))?; }
        let base = d.store.observe_direct_verified("files/moved", 64)?.context("missing peer file")?.identity;
        let begin = |name| d.record_journal_begin(name, "DELETE_REMOTE", Some(&base), None, None);
        let archive = |op: &str| peer.join(format!(".cloudsync-direct/bidirectional-archive/deleted-{op}"));

        let moved = begin("moved")?;
        assert!(d.store.delete_direct_bidirectional_file("files/moved", &base, &moved, None, &Default::default())?);
        assert!(!peer.join("files/moved").exists());
        assert_eq!(fs::read(archive(&moved))?, b"prior");

        let edited = begin("edited")?;
        fs::write(peer.join("files/edited"), b"other")?;
        assert!(!d.store.delete_direct_bidirectional_file("files/edited", &base, &edited, None, &Default::default())?);
        assert_eq!(fs::read(peer.join("files/edited"))?, b"other");
        assert!(!archive(&edited).exists());

        let occupied = begin("occupied")?;
        fs::write(archive(&occupied), b"saved")?;
        assert!(!d.store.delete_direct_bidirectional_file("files/occupied", &base, &occupied, None, &Default::default())?);
        assert_eq!(fs::read(peer.join("files/occupied"))?, b"prior");
        assert_eq!(fs::read(archive(&occupied))?, b"saved");

        // Restart before any of the three journal dispositions were committed.
        drop(d);
        let mut d = open_bidir(&root, &state, &cfg, false, opts)?;
        d.sync(true)?;
        for (op, expected) in [(&moved, "SETTLED"), (&edited, "CONFLICT_HELD"), (&occupied, "CONFLICT_HELD")] {
            let (status, baseline): (String, bool) = d.db.db.query_row(
                "SELECT state, path IN (SELECT path FROM direct_bidirectional_baseline_v1)
                 FROM direct_bidirectional_journal_v1 WHERE op_id=?1", [op], |r| Ok((r.get(0)?, r.get(1)?)))?;
            assert_eq!(status, expected);
            assert_eq!(baseline, expected == "CONFLICT_HELD");
        }
        assert!(!root.join("moved").exists() && !peer.join("files/moved").exists());
        assert_eq!(fs::read(archive(&moved))?, b"prior");
        assert_eq!(fs::read(peer.join("files/occupied"))?, b"prior");
        assert_eq!(fs::read(archive(&occupied))?, b"saved");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn bidirectional_local_peer_restart_does_not_adopt_same_bytes_new_generation()->Result<()>{
        let temp=tempfile::tempdir()?;
        let root=temp.path().join("root");let state=temp.path().join("state");let peer=temp.path().join("peer");
        for directory in [&root,&state,&peer]{fs::create_dir(directory)?;}
        fs::write(root.join("item"),b"prior")?;
        fs::write(root.join("untouched"),b"old-untouched")?;
        let cfg=local_cfg(&peer);
        let mut d=open_bidir(&root,&state,&cfg,true,BidirectionalOptions::default())?;
        d.sync(true)?;
        let prior=d.store.observe_direct_verified("files/item",64)?.context("missing prior")?;
        let untouched=d.store.observe_direct_verified("files/untouched",64)?.context("missing untouched")?;
        fs::write(root.join("item"),b"new-version")?;
        let desired=inspect_local_file_exact(&root.join("item"))?.context("missing desired")?.identity;
        let op=d.record_journal_begin("item","PUSH_UPDATE",Some(&prior.identity),Some(&desired),None)?;
        let rollback=d.record_journal_begin("untouched","PUSH_UPDATE",Some(&untouched.identity),Some(&desired),None)?;
        let lease=d.store.direct_publish_local_peer_replacement("files/item",&root.join("item"),&desired,&prior,&op,&Default::default())?.context("publication missing")?;
        drop(lease); // actual publication completed, but baseline transaction did not.
        let published=peer.join("files/item");let original_generation=temp.path().join("published");
        fs::rename(&published,&original_generation)?;fs::write(&published,b"new-version")?;
        drop(d);
        let d=open_bidir(&root,&state,&cfg,false,BidirectionalOptions::default())?;
        let (_,held)=d.recover_bidirectional_journal()?;
        assert!(held.contains("item"));
        let state_of=|id:&str|->Result<String>{Ok(d.db.db.query_row("SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",[id],|r|r.get(0))?)};
        assert_eq!(state_of(&op)?,"PENDING");assert_eq!(state_of(&rollback)?,"ROLLED_BACK");
        let baseline:String=d.db.db.query_row("SELECT digest FROM direct_bidirectional_baseline_v1 WHERE path='item'",[],|r|r.get(0))?;
        assert_eq!(baseline,prior.identity.digest);
        assert_eq!(fs::read(&published)?,b"new-version");assert_eq!(fs::read(&original_generation)?,b"new-version");
        assert_eq!(d.store.local_peer_replacement_archive(&op)?.context("missing retained peer archive")?,prior.identity);
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn bidirectional_local_delete_marks_stale_generation_conflict_without_baseline_loss() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for directory in [&root, &state, &peer] { fs::create_dir(directory)?; }
        let item = root.join("item");
        let previous = tmp.path().join("previous");
        fs::write(&item, b"prior")?;
        let cfg = local_cfg(&peer);
        let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
        d.sync(true)?;
        let observed = inspect_local_file_exact(&item)?.unwrap();
        fs::remove_file(peer.join("files/item"))?;
        fs::rename(&item, &previous)?;
        fs::write(&item, b"prior")?;
        assert!(!d.delete_local_bidirectional("item", &observed.identity, &observed)?);
        let baseline: u64 = d.db.db.query_row(
            "SELECT COUNT(*) FROM direct_bidirectional_baseline_v1 WHERE path='item'", [], |r| r.get(0))?;
        let journal: u64 = d.db.db.query_row(
            "SELECT COUNT(*) FROM direct_bidirectional_journal_v1 WHERE path='item' AND action='DELETE_LOCAL' AND state='CONFLICT_HELD'", [], |r| r.get(0))?;
        assert_eq!(baseline, 1);
        assert_eq!(journal, 1);
        assert_eq!(fs::read(&item)?, b"prior");
        assert_eq!(fs::read(&previous)?, b"prior");
        assert!(!peer.join("files/item").exists());
        Ok(())
    }

    #[test]
    fn conditional_remote_delete_recovery_never_settles_without_durable_receipt(){
        let a=Identity{size:3,digest:model::digest(b"old")};
        let b=Identity{size:3,digest:model::digest(b"new")};
        for remote in [None,Some(&a),Some(&b)]{
            for local_absent in [true,false]{
                assert!(matches!(classify_remote_delete_recovery(true,local_absent,remote,Some(&a)),RemoteDeleteRecovery::HoldPending));
            }
        }
        // Do not change the existing nonconditional Local behavior.
        assert!(matches!(classify_remote_delete_recovery(false,true,None,Some(&a)),RemoteDeleteRecovery::Settled));
        assert!(matches!(classify_remote_delete_recovery(false,true,Some(&a),Some(&a)),RemoteDeleteRecovery::RolledBack));
        assert!(matches!(classify_remote_delete_recovery(false,true,Some(&b),Some(&a)),RemoteDeleteRecovery::ConflictHeld));
    }

    #[test]
    fn sftp_delete_recovery_requires_verified_archive_or_intact_predecessor(){
        let a=Identity{size:3,digest:model::digest(b"old")};
        let b=Identity{size:3,digest:model::digest(b"new")};
        assert!(matches!(classify_sftp_delete_recovery(true,None,Some(&a),Some(&a)),SftpDeleteRecovery::Settled));
        assert!(matches!(classify_sftp_delete_recovery(true,Some(&a),None,Some(&a)),SftpDeleteRecovery::RolledBack));
        for (local,remote,archive,base) in [
            (true,None,None,Some(&a)),
            (true,None,Some(&b),Some(&a)),
            (true,Some(&b),Some(&a),Some(&a)),
            (false,None,Some(&a),Some(&a)),
            (true,Some(&a),Some(&a),Some(&a)),
            (true,None,None,None),
        ]{
            assert!(matches!(classify_sftp_delete_recovery(local,remote,archive,base),SftpDeleteRecovery::HoldPending));
        }
    }

    #[test]
    fn bidirectional_two_way_create_update_same_stat_and_rename() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);
        let opts = BidirectionalOptions {
            delete_local: true,
            delete_remote: true,
            conflict_copy: false,
        };

        fs::create_dir_all(root.join("alpha"))?;
        fs::write(root.join("alpha/local.txt"), b"hello-local")?;
        let mut d = open_bidir(&root, &state, &cfg, true, opts)?;
        d.sync(true)?;
        assert_eq!(fs::read(peer.join("files/alpha/local.txt"))?, b"hello-local");

        // Remote creates beta/remote.txt; Local does in-place same-size + same-mtime edit on alpha/local.txt
        fs::create_dir_all(peer.join("files/beta"))?;
        fs::write(peer.join("files/beta/remote.txt"), b"hello-remote")?;
        let local_file = root.join("alpha/local.txt");
        let old_mtime = fs::metadata(&local_file)?.modified()?;
        {
            use std::io::Write;
            let mut f = fs::OpenOptions::new().write(true).open(&local_file)?;
            f.write_all(b"HELLO-local")?;
            f.sync_all()?;
            f.set_modified(old_mtime)?;
        }
        d.sync(true)?;
        assert_eq!(fs::read(root.join("beta/remote.txt"))?, b"hello-remote");
        assert_eq!(fs::read(peer.join("files/alpha/local.txt"))?, b"HELLO-local");

        // 1-to-1 rename in both directions: local renames alpha/local.txt -> alpha/renamed_l.txt,
        // remote renames beta/remote.txt -> beta/renamed_r.txt
        fs::rename(root.join("alpha/local.txt"), root.join("alpha/renamed_l.txt"))?;
        fs::rename(
            peer.join("files/beta/remote.txt"),
            peer.join("files/beta/renamed_r.txt"),
        )?;
        d.sync(true)?;
        assert!(!peer.join("files/alpha/local.txt").exists());
        assert_eq!(fs::read(peer.join("files/alpha/renamed_l.txt"))?, b"HELLO-local");
        assert!(!root.join("beta/remote.txt").exists());
        assert_eq!(fs::read(root.join("beta/renamed_r.txt"))?, b"hello-remote");
        Ok(())
    }

    /// A file deleted by the peer and restored here looks like a file the peer has
    /// just deleted, if the entries about the first deletion are lost.
    #[cfg(windows)]
    #[test]
    fn a_journal_cut_from_outside_is_held_before_it_deletes_a_restored_file() -> Result<()> {
        for damage in ["none", "cut", "emptied", "cut, shared file gone", "emptied, shared file gone"] {
            let tmp = tempfile::tempdir()?;
            let (root, state, peer) = (tmp.path().join("root"), tmp.path().join("state"), tmp.path().join("peer"));
            for d in [&root, &state, &peer] { fs::create_dir_all(d)?; }
            let cfg = local_cfg(&peer);
            let opts = BidirectionalOptions { delete_local: true, delete_remote: true, conflict_copy: false };
            for f in ["restored", "other"] { fs::write(root.join(f), b"v1")?; }
            let (wal, shm) = (state.join("direct.db-wal"), state.join("direct.db-shm"));
            let mut d = open_bidir(&root, &state, &cfg, true, opts)?;
            d.sync(true)?;
            d.sync(true)?;
            let before = fs::metadata(&wal)?.len();
            fs::remove_file(peer.join("files/restored"))?;
            d.sync(true)?;
            assert!(!root.join("restored").exists() && fs::metadata(&wal)?.len() > before);
            // The files as a hard kill leaves them.
            let names = ["direct.db", "direct.db-wal", "direct.db-shm"];
            let killed = names.iter().map(|n| Ok(fs::read(state.join(n))?)).collect::<Result<Vec<_>>>()?;
            drop(d);
            for (n, bytes) in names.iter().zip(&killed) { fs::write(state.join(n), bytes)?; }
            match damage {
                "none" => {}
                "emptied" | "emptied, shared file gone" => fs::write(&wal, b"")?,
                _ => fs::OpenOptions::new().write(true).open(&wal)?.set_len(before)?,
            }
            if damage.ends_with("gone") { fs::remove_file(&shm)?; }
            fs::write(root.join("restored"), b"v1")?;
            let opened = open_bidir(&root, &state, &cfg, false, opts);
            if damage == "none" {
                opened?.sync(true)?;
                assert_eq!(fs::read(peer.join("files/restored"))?, b"v1");
            } else {
                let error = match opened { Err(e) => format!("{e:#}"), Ok(_) => panic!("{damage}: admitted") };
                // An emptied journal leaves a main file without the first entries at all.
                assert!(error.contains("lost its latest entries") || damage.starts_with("emptied"), "{damage}: {error}");
                assert!(!peer.join("files/restored").exists());
            }
            assert_eq!(fs::read(root.join("restored"))?, b"v1", "{damage}");
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn checkpointed_old_index_with_empty_wal_and_no_shared_header_is_held()->Result<()> {
        let tmp=tempfile::tempdir()?;
        let (root,state,peer)=(tmp.path().join("root"),tmp.path().join("state"),tmp.path().join("peer"));
        for path in [&root,&state,&peer]{fs::create_dir(path)?;}
        let cfg=local_cfg(&peer);let opts=BidirectionalOptions{delete_local:true,delete_remote:true,conflict_copy:false};
        fs::write(root.join("restored"),b"v1")?;fs::write(root.join("kept"),b"kept")?;
        let mut d=open_bidir(&root,&state,&cfg,true,opts)?;d.sync(true)?;d.sync(true)?;
        let (busy,_,_):(i64,i64,i64)=d.db.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
        assert_eq!(busy,0);let main=state.join("direct.db");let wal=state.join("direct.db-wal");let shm=state.join("direct.db-shm");
        assert_eq!(fs::metadata(&wal)?.len(),0);let known_old=fs::read(&main)?;
        fs::remove_file(peer.join("files/restored"))?;d.sync(true)?;
        assert!(!root.join("restored").exists()&&fs::metadata(&wal)?.len()>32);
        drop(d);
        // Restore only the already-valid old checkpoint. The later committed
        // frames are gone and their shared-header witness is independently lost.
        fs::write(&main,&known_old)?;fs::write(&wal,b"")?;
        if shm.exists(){fs::remove_file(&shm)?;}
        fs::write(root.join("restored"),b"v1")?;
        let error=match open_bidir(&root,&state,&cfg,false,opts){Err(e)=>format!("{e:#}"),Ok(_)=>panic!("older valid checkpoint admitted")};
        assert!(error.contains("lost its latest entries"),"wrong admission failure: {error}");
        assert_eq!(fs::read(&main)?,known_old);assert_eq!(fs::metadata(&wal)?.len(),0);assert!(!shm.exists());
        assert_eq!(fs::read(root.join("restored"))?,b"v1");assert!(!peer.join("files/restored").exists());
        assert_eq!(fs::read(peer.join("files/kept"))?,b"kept");Ok(())
    }

    #[test]
    fn bidirectional_recreated_conflict_copy_keeps_baseline() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for dir in [&root, &state, &peer] { fs::create_dir(dir)?; }
        let opts = BidirectionalOptions { conflict_copy: true, ..Default::default() };
        let mut d = open_bidir(&root, &state, &local_cfg(&peer), true, opts)?;
        // The extensionless primary sorts before its sibling among baseline paths.
        fs::write(root.join("doc"), b"base")?;
        d.sync(true)?;
        let digest = model::digest(b"remote");
        let copy = conflict_copy_sibling("doc", &digest)?;
        for local in ["first", "second"] {
            if local == "second" {
                // Same remote edit recreates this name before the old row is visited.
                fs::remove_file(root.join(&copy))?;
                fs::remove_file(peer.join("files").join(&copy))?;
            }
            fs::write(root.join("doc"), local)?;
            fs::write(peer.join("files/doc"), b"remote")?;
            d.sync(true)?;
            assert_eq!(fs::read_to_string(peer.join("files/doc"))?, local);
            assert_eq!(fs::read(root.join(&copy))?, b"remote");
            assert_eq!(fs::read(peer.join("files").join(&copy))?, b"remote");
            let row: Option<String> = d.db.db.query_row(
                "SELECT digest FROM direct_bidirectional_baseline_v1 WHERE path=?1", [&copy], |r| r.get(0)).optional()?;
            assert_eq!(row.as_ref(), Some(&digest), "{local} conflict copy");
        }
        Ok(())
    }

    #[test]
    fn bidirectional_conflict_preserved_both_and_conflict_copy_convergence() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        fs::write(root.join("doc.txt"), b"v0")?;
        {
            let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
            d.sync(true)?;
        }

        // Concurrent edits on both sides
        fs::write(root.join("doc.txt"), b"local-v1")?;
        fs::write(peer.join("files/doc.txt"), b"remote-v1")?;
        {
            let mut d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
        }
        // Default mode preserves both without overwriting either side
        assert_eq!(fs::read(root.join("doc.txt"))?, b"local-v1");
        assert_eq!(fs::read(peer.join("files/doc.txt"))?, b"remote-v1");

        // Now opt into conflict_copy: remote version preserved alongside, primary converges
        {
            let mut d = open_bidir(
                &root,
                &state,
                &cfg,
                false,
                BidirectionalOptions {
                    delete_local: false,
                    delete_remote: false,
                    conflict_copy: true,
                },
            )?;
            d.sync(true)?;
        }
        assert_eq!(fs::read(root.join("doc.txt"))?, b"local-v1");
        assert_eq!(fs::read(peer.join("files/doc.txt"))?, b"local-v1");
        let remote_short = &model::digest(b"remote-v1")[..8];
        let copy_name = format!("doc.conflict-remote-{remote_short}.txt");
        assert_eq!(fs::read(root.join(&copy_name))?, b"remote-v1");
        assert_eq!(fs::read(peer.join("files").join(&copy_name))?, b"remote-v1");
        Ok(())
    }

    #[cfg(windows)]
    fn record_owned_pull_fixture(d:&Direct,op:&str,path:&str,has_base:bool)->Result<String>{
        let target=d.w.path(path)?;
        let stage=d.w.work.join(format!("bidir-stage-{op}"));
        let held=cloudsync_base::managed_local_security::open_move_locked(&stage,false)?;
        let stage_fid=crate::remote_store::direct_local_file_id(&held)?;
        let base=if has_base{
            let f=cloudsync_base::managed_local_security::open_move_locked(&target,false)?;
            let id=crate::remote_store::direct_local_file_id(&f)?;Some((f,id))
        }else{None};
        let archive=d.archive_dir_local();
        if has_base{fs::create_dir_all(&archive)?;}
        d.record_windows_pull_receipt(op,path,&stage_fid,base.as_ref().map(|(_,id)|id.as_str()),&target,has_base.then_some(archive.as_path()))?;
        Ok(stage_fid)
    }
    #[cfg(windows)]
    #[test]
    fn bidirectional_windows_pull_recovery_requires_recorded_physical_generation()->Result<()>{
        let tmp=tempfile::tempdir()?;let root=tmp.path().join("root");let state=tmp.path().join("state");let peer=tmp.path().join("peer");
        for folder in [&root,&state,&peer]{fs::create_dir(folder)?;}
        let cfg=local_cfg(&peer);let mut d=open_bidir(&root,&state,&cfg,true,BidirectionalOptions::default())?;
        fs::write(root.join("same"),b"old")?;fs::write(root.join("exact"),b"old")?;d.sync(true)?;
        let mut ops=Vec::new();
        for path in ["same","exact"]{
            let dest=root.join(path);let old=inspect_local_file_exact(&dest)?.context("old")?;
            fs::write(peer.join("files").join(path),b"new-bytes")?;
            let desired=Identity{size:9,digest:model::digest(b"new-bytes")};
            let op=d.record_journal_begin(path,"PULL_UPDATE",Some(&old.identity),Some(&desired),None)?;
            let stage=d.w.work.join(format!("bidir-stage-{op}"));fs::write(&stage,b"new-bytes")?;
            let fid=record_owned_pull_fixture(&d,&op,path,true)?;
            let prev=d.archive_dir_local().join(format!("previous-{op}"));
            fs::rename(&dest,&prev)?;fs::rename(&stage,&dest)?;
            assert_eq!(inspect_local_file_exact(&dest)?.context("published")?.file_id.as_deref(),Some(fid.as_str()));
            ops.push((path,op,fid,prev));
        }
        // Same bytes from a later physical file must not settle the previous
        // pending operation. Preserve both original and replacement.
        let retained=tmp.path().join("retained-published");fs::rename(root.join("same"),&retained)?;
        fs::write(root.join("same"),b"new-bytes")?;
        let replacement=inspect_local_file_exact(&root.join("same"))?.context("replacement")?.file_id.context("replacement FID")?;
        assert_ne!(replacement,ops[0].2);
        // Legacy unreceipted ambiguous active bytes still cannot settle.
        fs::write(peer.join("files/legacy"),b"legacy")?;fs::write(root.join("legacy"),b"legacy")?;
        let legacy=Identity{size:6,digest:model::digest(b"legacy")};
        let legacy_op=d.record_journal_begin("legacy","PULL_CREATE",None,Some(&legacy),None)?;
        drop(d);
        let d=open_bidir(&root,&state,&cfg,false,BidirectionalOptions::default())?;
        let (_,held)=d.recover_bidirectional_journal()?;
        assert!(held.contains("same")&&held.contains("legacy")&&!held.contains("exact"));
        let status=|op:&str|->Result<String>{Ok(d.db.db.query_row("SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",[op],|r|r.get(0))?)};
        assert_eq!(status(&ops[0].1)?,"PENDING");assert_eq!(status(&ops[1].1)?,"SETTLED");assert_eq!(status(&legacy_op)?,"PENDING");
        let baseline=|path:&str|->Result<(String,Option<String>)>{Ok(d.db.db.query_row("SELECT digest,local_file_id FROM direct_bidirectional_baseline_v1 WHERE path=?1",[path],|r|Ok((r.get(0)?,r.get(1)?)))?)};
        assert_eq!(baseline("same")?.0,model::digest(b"old"));assert_eq!(baseline("exact")?,(model::digest(b"new-bytes"),Some(ops[1].2.clone())));
        assert_eq!(fs::read(&retained)?,b"new-bytes");assert_eq!(fs::read(root.join("same"))?,b"new-bytes");
        assert_eq!(inspect_local_file_exact(&root.join("same"))?.context("replacement retained")?.file_id.as_deref(),Some(replacement.as_str()));
        for (_,_,_,prev) in &ops{assert_eq!(fs::read(prev)?,b"old");}
        assert_eq!(fs::read(root.join("legacy"))?,b"legacy");
        let (_,again)=d.recover_bidirectional_journal()?;assert!(again.contains("same")&&again.contains("legacy"));
        Ok(())
    }
    #[test]
    fn bidirectional_journal_recovery_settles_and_rolls_back_interrupted_update() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        fs::write(root.join("item.txt"), b"old-bytes")?;
        {
            let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
            d.sync(true)?;
        }

        // Case 1: Simulate crash right after moving local item.txt -> previous-op1, with verified stage ready
        fs::write(peer.join("files/item.txt"), b"new-remote-bytes")?;
        let old_id = Identity {
            size: 9,
            digest: model::digest(b"old-bytes"),
        };
        let new_id = Identity {
            size: 16,
            digest: model::digest(b"new-remote-bytes"),
        };
        {
            let d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            ensure_bidir_schema(&d.db.db)?;
            let op_id = "op_settle_1";
            d.db.db.execute(
                "INSERT INTO direct_bidirectional_journal_v1(op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state)
                 VALUES(?1,'item.txt','PULL_UPDATE',?2,?3,?4,?5,NULL,'PENDING')",
                params![op_id, old_id.size as i64, old_id.digest, new_id.size as i64, new_id.digest],
            )?;
            let archive = d.archive_dir_local();
            fs::create_dir_all(&archive)?;
            fs::write(d.w.work.join(format!("bidir-stage-{op_id}")), b"new-remote-bytes")?;
            #[cfg(windows)]
            record_owned_pull_fixture(&d,op_id,"item.txt",true)?;
            fs::rename(root.join("item.txt"), archive.join(format!("previous-{op_id}")))?;
        }
        {
            let mut d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
            let state_str: String = d.db.db.query_row(
                "SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id='op_settle_1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(state_str, "SETTLED");
        }
        assert_eq!(fs::read(root.join("item.txt"))?, b"new-remote-bytes");

        // Case 2: Simulate crash where stage was corrupted/missing after old file moved to previous-op2 -> must ROLL_BACK!
        fs::write(peer.join("files/item.txt"), b"unverified-v3")?;
        let v3_id = Identity {
            size: 13,
            digest: model::digest(b"unverified-v3"),
        };
        {
            let d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            let op_id = "op_rollback_2";
            d.db.db.execute(
                "INSERT INTO direct_bidirectional_journal_v1(op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state)
                 VALUES(?1,'item.txt','PULL_UPDATE',?2,?3,?4,?5,NULL,'PENDING')",
                params![op_id, new_id.size as i64, new_id.digest, v3_id.size as i64, v3_id.digest],
            )?;
            let archive = d.archive_dir_local();
            #[cfg(windows)]
            {
                fs::write(d.w.work.join(format!("bidir-stage-{op_id}")),b"unverified-v3")?;
                record_owned_pull_fixture(&d,op_id,"item.txt",true)?;
            }
            fs::rename(root.join("item.txt"), archive.join(format!("previous-{op_id}")))?;
            // Write corrupted stage bytes so stage verification fails -> rolls back previous-op2 cleanly, then syncs v3 cleanly!
            fs::write(d.w.work.join(format!("bidir-stage-{op_id}")), b"corrupt!!")?;
        }
        {
            let mut d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
            let state_str: String = d.db.db.query_row(
                "SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id='op_rollback_2'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(state_str, "ROLLED_BACK");
        }
        assert_eq!(fs::read(root.join("item.txt"))?, b"unverified-v3");
        Ok(())
    }

    #[test]
    fn bidirectional_rejects_ftp_and_legacy_mode_mismatch() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;

        for legacy in ["ftp", "ftps"] {
            let cfg = Config {
                processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
                restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
                backend: legacy.into(),
                options: BTreeMap::from([("endpoint".into(), "127.0.0.1:21".into())]),
                credentials: BTreeMap::new(),
            };
            let pre = Direct::preflight_index(&root, &state, true)?;
            let err = match Direct::open_bidirectional(
                &root,
                &state,
                &cfg,
                true,
                BidirectionalOptions::default(),
                pre,
            ) {
                Ok(_) => panic!("expected {legacy} rejection"),
                Err(e) => e,
            };
            assert!(err.to_string().contains("FTP/FTPS are not supported"), "{err}");
        }

        let cfg = local_cfg(&peer);
        {
            let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
            d.sync(true)?;
        }
        // Legacy OneWay open on a bidirectional index must be held!
        let err = match Direct::open(&root, &state, &cfg, false, false, false) {
            Ok(_) => panic!("expected legacy mode gate hold"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("Direct reverse state requires explicit qualified recovery"),
            "{err}"
        );
        Ok(())
    }

    #[test]
    fn bidirectional_fresh_same_name_same_timestamp_different_content_and_archives() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        // Initialize empty bidirectional workspace
        {
            let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
            d.sync(true)?;
        }

        // Fresh two-way add with SAME filename, SAME size (20B), and IDENTICAL timestamp, DIFFERENT content
        let l_path = root.join("same_name.txt");
        let r_path = peer.join("files/same_name.txt");
        fs::create_dir_all(peer.join("files"))?;
        fs::write(&l_path, b"SAME-STAMP-LOCAL-V01")?;
        let fixed_stamp = fs::metadata(&l_path)?.modified()?;
        fs::write(&r_path, b"SAME-STAMP-REMOT-V01")?;
        fs::OpenOptions::new()
            .write(true)
            .open(&r_path)?
            .set_modified(fixed_stamp)?;
        assert_eq!(fs::metadata(&l_path)?.modified()?, fixed_stamp);
        assert_eq!(fs::metadata(&r_path)?.modified()?, fixed_stamp);

        // Default mode: preserve both untouched
        {
            let mut d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
        }
        assert_eq!(fs::read(&l_path)?, b"SAME-STAMP-LOCAL-V01");
        assert_eq!(fs::read(&r_path)?, b"SAME-STAMP-REMOT-V01");

        // Opt-in conflict_copy: keep remote copy alongside AND archive replaced remote bytes
        {
            let mut d = open_bidir(
                &root,
                &state,
                &cfg,
                false,
                BidirectionalOptions {
                    delete_local: false,
                    delete_remote: false,
                    conflict_copy: true,
                },
            )?;
            d.sync(true)?;
        }
        let remote_short = &model::digest(b"SAME-STAMP-REMOT-V01")[..8];
        let copy_name = format!("same_name.conflict-remote-{remote_short}.txt");
        assert_eq!(fs::read(&l_path)?, b"SAME-STAMP-LOCAL-V01");
        assert_eq!(fs::read(&r_path)?, b"SAME-STAMP-LOCAL-V01");
        assert_eq!(fs::read(root.join(&copy_name))?, b"SAME-STAMP-REMOT-V01");
        assert_eq!(fs::read(peer.join("files").join(&copy_name))?, b"SAME-STAMP-REMOT-V01");

        // Verify remote bidirectional archive holds the replaced remote payload
        let r_arch_dir = peer.join(".cloudsync-direct/bidirectional-archive");
        let mut found_prev = false;
        for item in fs::read_dir(&r_arch_dir)? {
            let item = item?;
            if item.file_name().to_string_lossy().starts_with("previous-")
                && fs::read(item.path())? == b"SAME-STAMP-REMOT-V01"
            {
                found_prev = true;
            }
        }
        assert!(found_prev, "expected remote previous-* archive for overwritten conflict target");
        Ok(())
    }

    #[test]
    fn bidirectional_delete_switches_archive_readback_and_pull_create_crash_recovery() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        fs::write(root.join("l_del.txt"), b"local-delete-archive-check")?;
        {
            let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
            fs::create_dir_all(peer.join("files"))?;
            fs::write(peer.join("files/r_del.txt"), b"remote-delete-archive-check")?;
            d.sync(true)?;
        }
        assert_eq!(fs::read(peer.join("files/l_del.txt"))?, b"local-delete-archive-check");
        assert_eq!(fs::read(root.join("r_del.txt"))?, b"remote-delete-archive-check");

        // Delete one on each side with delete switches OFF -> must defer without resurrecting or deleting
        fs::remove_file(root.join("l_del.txt"))?;
        fs::remove_file(peer.join("files/r_del.txt"))?;
        {
            let mut d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
        }
        assert!(!root.join("l_del.txt").exists());
        assert_eq!(fs::read(peer.join("files/l_del.txt"))?, b"local-delete-archive-check");
        assert!(!peer.join("files/r_del.txt").exists());
        assert_eq!(fs::read(root.join("r_del.txt"))?, b"remote-delete-archive-check");

        // Turn delete switches ON -> propagate both deletions & verify archives on both sides
        {
            let mut d = open_bidir(
                &root,
                &state,
                &cfg,
                false,
                BidirectionalOptions {
                    delete_local: true,
                    delete_remote: true,
                    conflict_copy: false,
                },
            )?;
            d.sync(true)?;
        }
        assert!(!peer.join("files/l_del.txt").exists());
        assert!(!root.join("r_del.txt").exists());

        let has_archive = |dir: &Path, prefix: &str, expected: &[u8]| -> Result<bool> {
            for item in fs::read_dir(dir)? {
                let item = item?;
                if item.file_name().to_string_lossy().starts_with(prefix)
                    && fs::read(item.path())? == expected
                {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        assert!(has_archive(
            &root.join(".cloudsync-work/bidirectional-archive"),
            "deleted-",
            b"remote-delete-archive-check"
        )?);
        assert!(has_archive(
            &peer.join(".cloudsync-direct/bidirectional-archive"),
            "deleted-",
            b"local-delete-archive-check"
        )?);

        // Simulate PULL_CREATE crash with complete verified stage ready -> must SETTLE directly
        fs::write(peer.join("files/fresh_crash.txt"), b"fresh-create-staged-bytes")?;
        let target_id = Identity {
            size: 25,
            digest: model::digest(b"fresh-create-staged-bytes"),
        };
        {
            let d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            let op_id = "op_pull_create_1";
            d.db.db.execute(
                "INSERT INTO direct_bidirectional_journal_v1(op_id,path,action,base_size,base_digest,target_size,target_digest,aux_path,state)
                 VALUES(?1,'fresh_crash.txt','PULL_CREATE',NULL,NULL,?2,?3,NULL,'PENDING')",
                params![op_id, target_id.size as i64, target_id.digest],
            )?;
            fs::write(
                d.w.work.join(format!("bidir-stage-{op_id}")),
                b"fresh-create-staged-bytes",
            )?;
            #[cfg(windows)]
            record_owned_pull_fixture(&d,op_id,"fresh_crash.txt",false)?;
        }
        {
            let mut d = open_bidir(&root, &state, &cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
            let st: String = d.db.db.query_row(
                "SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id='op_pull_create_1'",
                [],
                |r| r.get(0),
            )?;
            assert_eq!(st, "SETTLED");
        }
        assert_eq!(fs::read(root.join("fresh_crash.txt"))?, b"fresh-create-staged-bytes");
        Ok(())
    }

    #[test]
    fn bidirectional_mid_read_remote_replacement_preserves_both_originals() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&state)?;
        fs::create_dir_all(&peer)?;
        let cfg = local_cfg(&peer);

        fs::write(root.join("guarded.txt"), b"local-original-v0")?;
        let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
        d.sync(true)?;

        // Remote first updates to v1 (observed during discovery), then swaps to v2 right before download
        fs::write(peer.join("files/guarded.txt"), b"remote-observed-v1")?;
        let stale_obs = d
            .store
            .observe_direct_verified("files/guarded.txt", MAX_BIDIR_FILE_BYTES)?
            .context("expected remote v1")?;
        fs::write(peer.join("files/guarded.txt"), b"remote-swapped-mid-read-v2")?;

        let v0_id = inspect_local_file_exact(&root.join("guarded.txt"))?.context("missing local v0")?;
        let rules = d.read_rules()?;
        let outcome = d.pull_remote_to_local(
            "guarded.txt",
            &stale_obs,
            Some(&v0_id),
            &rules,
            &BTreeSet::new(),
            &BTreeSet::new(),
            None,
        )?;
        assert_eq!(outcome, PullOutcome::ConcurrentRemoteDrift);
        // Neither side was overwritten!
        assert_eq!(fs::read(root.join("guarded.txt"))?, b"local-original-v0");
        assert_eq!(
            fs::read(peer.join("files/guarded.txt"))?,
            b"remote-swapped-mid-read-v2"
        );

        // Also verify typed OpenDAL ConditionNotMatch (HTTP 412 If-Match) classification
        let cond_err = anyhow::Error::from(opendal::Error::new(
            opendal::ErrorKind::ConditionNotMatch,
            "412 Precondition Failed",
        ));
        assert!(is_concurrent_remote_read_drift(&cond_err));
        Ok(())
    }

    #[test]
    fn direct_bidirectional_dynamic_transforms_roundtrip() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root_a = tmp.path().join("root_a");
        let state_a = tmp.path().join("state_a");
        let root_b = tmp.path().join("root_b");
        let state_b = tmp.path().join("state_b");
        let peer = tmp.path().join("peer");
        for p in [&root_a, &state_a, &root_b, &state_b, &peer] {
            fs::create_dir_all(p)?;
        }

        let plain_cfg = local_cfg(&peer);
        let plain_a = b"direct bidir plaintext a".to_vec();
        fs::write(root_a.join("a.txt"), &plain_a)?;
        {
            let mut d = open_bidir(&root_a, &state_a, &plain_cfg, true, BidirectionalOptions::default())?;
            d.sync(true)?;
        }
        assert_eq!(fs::read(peer.join("files/a.txt"))?, plain_a);

        let mut on_cfg = local_cfg(&peer);
        on_cfg.options.insert("transform_compress".into(), "zstd".into());
        on_cfg.options.insert("transform_encrypt".into(), "true".into());
        on_cfg.options.insert("transform_crypt_password".into(), "direct-bidir-key-1234".into());
        let plain_b = b"direct bidir encrypted zstd payload; ".repeat(64);
        fs::write(root_a.join("b.txt"), &plain_b)?;
        {
            let mut d = open_bidir(&root_a, &state_a, &on_cfg, false, BidirectionalOptions::default())?;
            d.sync(true)?;
            let wire_b = fs::read(peer.join("files/b.txt"))?;
            assert!(wire_b.starts_with(wps365_sdk::transform::CRYPT_MAGIC), "peer must store ciphertext");
            assert_ne!(wire_b, plain_b);
            let (applied, _, _, _) = d.sync_bidirectional_pass(&d.read_rules()?, false, false)?;
            assert_eq!(applied, 0, "transformed file must stay settled on subsequent pass");
        }

        let mut off_cfg = local_cfg(&peer);
        off_cfg.options.insert("transform_compress".into(), "off".into());
        off_cfg.options.insert("transform_encrypt".into(), "false".into());
        off_cfg.options.insert("transform_crypt_password".into(), "direct-bidir-key-1234".into());
        {
            let mut d = open_bidir(&root_a, &state_a, &off_cfg, false, BidirectionalOptions::default())?;
            let (applied, _, _, _) = d.sync_bidirectional_pass(&d.read_rules()?, false, false)?;
            assert_eq!(applied, 0, "toggling transforms off must keep existing files settled");
        }

        {
            let mut d = open_bidir(&root_a, &state_a, &off_cfg, false, BidirectionalOptions::default())?;
            let rules = d.read_rules()?;
            let obs_a = d.store.observe_direct_verified("files/a.txt", MAX_BIDIR_FILE_BYTES)?.context("missing remote a.txt")?;
            let obs_b = d.store.observe_direct_verified("files/b.txt", MAX_BIDIR_FILE_BYTES)?.context("missing remote b.txt")?;
            fs::remove_file(root_a.join("a.txt"))?;
            fs::remove_file(root_a.join("b.txt"))?;
            assert_eq!(d.pull_remote_to_local("a.txt", &obs_a, None, &rules, &BTreeSet::new(), &BTreeSet::new(), None)?, PullOutcome::Applied);
            assert_eq!(d.pull_remote_to_local("b.txt", &obs_b, None, &rules, &BTreeSet::new(), &BTreeSet::new(), None)?, PullOutcome::Applied);
        }
        assert_eq!(fs::read(root_a.join("a.txt"))?, plain_a);
        assert_eq!(fs::read(root_a.join("b.txt"))?, plain_b);
        Ok(())
    }
    // Proposed test insertion into direct_bidirectional::tests after shared
    // StoreDecodePlan caller landing. Real Local backend at CI or qualification size, no user files.
    #[test]
    fn direct_transformed_pull_64mib_uses_only_final_private_inode()->Result<()>{direct_transformed_pull_at_size(64,24)}
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn direct_transformed_pull_512mib_uses_only_final_private_inode()->Result<()>{direct_transformed_pull_at_size(512,64)}
    fn direct_transformed_pull_at_size(mib:u64,min_wire_mib:u64)->Result<()>{
        use std::io::{Read,Write};
        use std::sync::{Arc,atomic::{AtomicBool,AtomicU64,Ordering}};
        use std::time::Duration;
        let tmp=tempfile::tempdir()?;
        let root=tmp.path().join("root");let state=tmp.path().join("state");let peer=tmp.path().join("peer");
        for p in [&root,&state,&peer]{fs::create_dir_all(p)?;}
        const M:usize=1024*1024;let len=mib*M as u64;
        let source=root.join("large.bin");
        let mut f=fs::OpenOptions::new().write(true).create_new(true).open(&source)?;
        let mut expected=blake3::Hasher::new();
        let mut block=vec![0u8;M];let mut prng=0x238582fa_6cd94b13u64;
        for _ in 0..mib{
            // Mixed entropy: sizeable real wire despite compressible stripes.
            for (i,byte) in block.iter_mut().enumerate(){
                if i/4096%2==0{*byte=b'B';}
                else{prng^=prng<<13;prng^=prng>>7;prng^=prng<<17;*byte=prng as u8;}
            }
            f.write_all(&block)?;expected.update(&block);
        }
        f.sync_all()?;drop(f);let expected=expected.finalize().to_hex().to_string();
        let mut cfg=local_cfg(&peer);
        cfg.options.insert("transform_compress".into(),"zstd".into());
        cfg.options.insert("transform_encrypt".into(),"true".into());
        cfg.options.insert("transform_crypt_password".into(),"direct-large-owned-fixture-key".into());
        let mut d=open_bidir(&root,&state,&cfg,true,BidirectionalOptions::default())?;
        d.sync(true)?;
        let obs=d.store.observe_direct_verified("files/large.bin",MAX_BIDIR_FILE_BYTES)?.context("fixture remote absent")?;
        assert!(obs.identity.size>min_wire_mib*M as u64,"fixture wire unexpectedly tiny");
        let mut wire=File::open(peer.join("files/large.bin"))?;
        let mut magic=[0u8;8];wire.read_exact(&mut magic)?;assert_eq!(&magic,wps365_sdk::transform::CRYPT_MAGIC);
        drop(wire);
        fs::remove_file(&source)?; // exact synthetic old local source only
        let rules=d.read_rules()?;
        let baseline:std::collections::BTreeSet<_>=fs::read_dir(&d.w.work)?.filter_map(|e|e.ok().map(|e|e.file_name())).collect();
        let stop=Arc::new(AtomicBool::new(false));let peak_bytes=Arc::new(AtomicU64::new(0));let peak_large_files=Arc::new(AtomicU64::new(0));
        let work=d.w.work.clone();let stop_reader=stop.clone();let peak_b=peak_bytes.clone();let peak_f=peak_large_files.clone();
        let monitor=std::thread::spawn(move||{
            while !stop_reader.load(Ordering::Acquire){
                if let Ok(entries)=fs::read_dir(&work){
                    let mut bytes=0u64;let mut count=0u64;
                    for e in entries.flatten(){
                        if baseline.contains(&e.file_name()){continue}
                        if let Ok(m)=e.metadata(){
                            if m.is_file()&&m.len()>M as u64{bytes=bytes.saturating_add(m.len());count+=1;}
                        }
                    }
                    peak_b.fetch_max(bytes,Ordering::Relaxed);peak_f.fetch_max(count,Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(4));
            }
        });
        let pull=d.pull_remote_to_local("large.bin",&obs,None,&rules,&BTreeSet::new(),&BTreeSet::new(),None);
        stop.store(true,Ordering::Release);monitor.join().map_err(|_|anyhow::anyhow!("fixture monitor panicked"))?;
        assert_eq!(pull?,PullOutcome::Applied);
        let actual=cloudsync_base::ordinary_file::copy_checked(&mut File::open(&source)?,&mut std::io::sink(),len)?;
        assert_eq!(actual.size,len);assert_eq!(actual.digest,expected);
        let peak=peak_bytes.load(Ordering::Relaxed);let files=peak_large_files.load(Ordering::Relaxed);
        assert!(peak>0&&peak<=len&&files==1,"observed extra full spool: peak={peak},files={files}");
        println!("DIRECT-{mib}-PULL wire={} logical={} peak-private={} max-large-files={}",obs.identity.size,len,peak,files);
        Ok(())
    }

    #[test]
    fn remote_archive_qualification_holds_unqualified_unix_local_and_sftp_without_copy() {
        assert_eq!(
            qualify_remote_archive(RemoteArchiveBackend::LocalWindows),
            RemoteArchiveQualification::WindowsPeerLease
        );
        assert!(matches!(
            qualify_remote_archive(RemoteArchiveBackend::LocalUnix),
            RemoteArchiveQualification::Hold {
                kind: "unix_local_archive_atomic_cas_unqualified",
                ..
            }
        ));
        assert_eq!(
            qualify_remote_archive(RemoteArchiveBackend::Sftp {
                server_side_copy_available: true,
            }),
            RemoteArchiveQualification::SftpServerSideCopy
        );
        assert!(matches!(
            qualify_remote_archive(RemoteArchiveBackend::Sftp {
                server_side_copy_available: false,
            }),
            RemoteArchiveQualification::Hold {
                kind: "sftp_server_side_archive_unavailable",
                ..
            }
        ));
        assert_eq!(
            qualify_remote_archive(RemoteArchiveBackend::S3),
            RemoteArchiveQualification::S3ArchiveStream
        );
        assert!(matches!(
            qualify_remote_archive(RemoteArchiveBackend::Other),
            RemoteArchiveQualification::Hold {
                kind: "remote_archive_backend_unsupported",
                ..
            }
        ));
    }

    #[test]
    fn remote_archive_hold_and_unknown_dispatch_preserve_predecessor_and_journal() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for p in [&root, &state, &peer] {
            fs::create_dir_all(p)?;
        }
        let cfg = local_cfg(&peer);
        fs::write(root.join("guard.txt"), b"predecessor-v1")?;
        let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
        d.sync(true)?;

        let obs = d
            .store
            .observe_direct_verified("files/guard.txt", MAX_BIDIR_FILE_BYTES)?
            .context("expected remote predecessor")?;
        let work_before: BTreeSet<_> = fs::read_dir(&d.w.work)?
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();

        // 1. Direct archive_remote_before_mutation on Windows Local must refuse
        //    bypassing the observed Windows peer lease; on Unix Local it must HOLD
        //    without creating any copy or temp file.
        let dispatch_hold = DirectDispatch::default();
        let res = d.archive_remote_before_mutation(
            "files/guard.txt",
            &obs,
            "previous-0123456789abcdef0123456789abcdef",
            &dispatch_hold,
        );
        #[cfg(windows)]
        {
            let err = res.expect_err("Windows Local must require observed peer lease");
            assert!(
                err.to_string().contains("Windows peer lease"),
                "unexpected error: {err:#}"
            );
        }
        #[cfg(not(windows))]
        {
            assert!(matches!(
                res?,
                RemoteArchiveOutcome::Hold {
                    kind: "unix_local_archive_atomic_cas_unqualified",
                    ..
                }
            ));
        }
        assert!(!dispatch_hold.started(), "HOLD/refusal must not mark dispatch started");
        assert_eq!(fs::read(peer.join("files/guard.txt"))?, b"predecessor-v1");
        assert!(
            !peer
                .join(".cloudsync-direct/bidirectional-archive/previous-0123456789abcdef0123456789abcdef")
                .exists(),
            "HOLD/refusal must not create archive copy"
        );
        let work_after: BTreeSet<_> = fs::read_dir(&d.w.work)?
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        assert_eq!(work_before, work_after, "work dir must have zero spooled temp files");

        // 2. Verify unknown-state preservation when dispatch has already started
        //    (e.g. SFTP server-side copy-data or publish error after dispatch.begin()).
        let target_id = Identity {
            size: 12,
            digest: cloudsync_base::model::digest(b"successor-v2"),
        };
        let op_unknown = d.record_journal_begin(
            "guard.txt",
            "PUSH_UPDATE",
            Some(&obs.identity),
            Some(&target_id),
            None,
        )?;
        let dispatch_unknown = DirectDispatch::default();
        dispatch_unknown.begin();
        let err = d.remote_mutation_error(
            &op_unknown,
            &dispatch_unknown,
            anyhow::anyhow!("simulated unknown SFTP server-side copy outcome"),
        );
        assert!(err.to_string().contains("simulated unknown"));
        let st_unknown: String = d.db.db.query_row(
            "SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",
            [&op_unknown],
            |r| r.get(0),
        )?;
        assert_eq!(
            st_unknown, "PENDING",
            "dispatched unknown outcome must remain PENDING, never ROLLED_BACK"
        );

        // 3. Verify pre-dispatch error cleanly rolls back PENDING -> ROLLED_BACK.
        let op_predispatch = d.record_journal_begin(
            "guard2.txt",
            "PUSH_UPDATE",
            Some(&obs.identity),
            Some(&target_id),
            None,
        )?;
        let dispatch_clean = DirectDispatch::default();
        let _ = d.remote_mutation_error(
            &op_predispatch,
            &dispatch_clean,
            anyhow::anyhow!("pre-dispatch refusal"),
        );
        let st_clean: String = d.db.db.query_row(
            "SELECT state FROM direct_bidirectional_journal_v1 WHERE op_id=?1",
            [&op_predispatch],
            |r| r.get(0),
        )?;
        assert_eq!(st_clean, "ROLLED_BACK");
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn direct_local_peer_replacement_archive_64mib_no_copy_same_inode() -> Result<()> {
        direct_local_peer_replacement_archive_at_size(64)
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "explicit production-scale 512 MiB acceptance; excluded from routine unit tests"]
    fn direct_local_peer_replacement_archive_512mib_no_copy_same_inode() -> Result<()> {
        direct_local_peer_replacement_archive_at_size(512)
    }

    #[cfg(windows)]
    fn direct_local_peer_replacement_archive_at_size(mib: u64) -> Result<()> {
        use std::io::Write;
        use std::sync::{
            atomic::{AtomicBool, AtomicU64, Ordering},
            Arc,
        };
        use std::time::Duration;

        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        let state = tmp.path().join("state");
        let peer = tmp.path().join("peer");
        for p in [&root, &state, &peer] {
            fs::create_dir_all(p)?;
        }
        const M: usize = 1024 * 1024;
        let len = mib * M as u64;
        let source = root.join("large_archive.bin");

        let write_mixed = |path: &Path, seed: u64, stripe: u8| -> Result<String> {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(path)?;
            let mut hasher = blake3::Hasher::new();
            let mut block = vec![0u8; M];
            let mut prng = seed;
            for _ in 0..mib {
                for (i, byte) in block.iter_mut().enumerate() {
                    if i / 4096 % 2 == 0 {
                        *byte = stripe;
                    } else {
                        prng ^= prng << 13;
                        prng ^= prng >> 7;
                        prng ^= prng << 17;
                        *byte = prng as u8;
                    }
                }
                f.write_all(&block)?;
                hasher.update(&block);
            }
            f.sync_all()?;
            Ok(hasher.finalize().to_hex().to_string())
        };

        // 1. Seed v1 predecessor and sync to Local peer.
        let v1_digest = write_mixed(&source, 0x51a7_2027_0102_0001u64, b'A')?;
        let cfg = local_cfg(&peer);
        let mut d = open_bidir(&root, &state, &cfg, true, BidirectionalOptions::default())?;
        d.sync(true)?;

        let obs_v1 = d
            .store
            .observe_direct_verified("files/large_archive.bin", MAX_BIDIR_FILE_BYTES)?
            .context("v1 peer file missing after initial sync")?;
        assert_eq!(obs_v1.identity.size, len);
        assert_eq!(obs_v1.identity.digest, v1_digest);
        let v1_native_id = obs_v1
            .local_file_id
            .clone()
            .context("v1 peer native file ID missing")?;

        // 2. Replace local source with distinct v2 payload and monitor all dirs
        //    during replacement sync to prove zero extra full-file copy.
        let v2_digest = write_mixed(&source, 0x99f3_2027_0102_0002u64, b'Z')?;
        assert_ne!(v1_digest, v2_digest);

        let work_baseline: BTreeSet<_> = fs::read_dir(&d.w.work)?
            .filter_map(|e| e.ok().map(|e| e.file_name()))
            .collect();
        let stop = Arc::new(AtomicBool::new(false));
        let peak_work_large_files = Arc::new(AtomicU64::new(0));
        let peak_work_large_bytes = Arc::new(AtomicU64::new(0));
        let peak_archive_large_files = Arc::new(AtomicU64::new(0));
        let peak_peer_large_files = Arc::new(AtomicU64::new(0));

        let work_dir = d.w.work.clone();
        let archive_dir = peer.join(".cloudsync-direct/bidirectional-archive");
        let peer_files_dir = peer.join("files");
        let stop_r = stop.clone();
        let pwf = peak_work_large_files.clone();
        let pwb = peak_work_large_bytes.clone();
        let paf = peak_archive_large_files.clone();
        let ppf = peak_peer_large_files.clone();

        let monitor = std::thread::spawn(move || {
            while !stop_r.load(Ordering::Acquire) {
                if let Ok(entries) = fs::read_dir(&work_dir) {
                    let mut count = 0u64;
                    let mut bytes = 0u64;
                    for e in entries.flatten() {
                        if work_baseline.contains(&e.file_name()) {
                            continue;
                        }
                        if let Ok(m) = e.metadata() {
                            if m.is_file() && m.len() > M as u64 {
                                count += 1;
                                bytes = bytes.saturating_add(m.len());
                            }
                        }
                    }
                    pwf.fetch_max(count, Ordering::Relaxed);
                    pwb.fetch_max(bytes, Ordering::Relaxed);
                }
                if let Ok(entries) = fs::read_dir(&archive_dir) {
                    let mut count = 0u64;
                    for e in entries.flatten() {
                        if let Ok(m) = e.metadata() {
                            if m.is_file() && m.len() > M as u64 {
                                count += 1;
                            }
                        }
                    }
                    paf.fetch_max(count, Ordering::Relaxed);
                }
                if let Ok(entries) = fs::read_dir(&peer_files_dir) {
                    let mut count = 0u64;
                    for e in entries.flatten() {
                        if let Ok(m) = e.metadata() {
                            if m.is_file() && m.len() > M as u64 {
                                count += 1;
                            }
                        }
                    }
                    ppf.fetch_max(count, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_millis(4));
            }
        });

        let sync_res = d.sync(true);
        stop.store(true, Ordering::Release);
        monitor
            .join()
            .map_err(|_| anyhow::anyhow!("census monitor thread panicked"))?;
        sync_res?;

        // 3. Verify v2 published at peer/files/large_archive.bin with a new inode.
        let obs_v2 = d
            .store
            .observe_direct_verified("files/large_archive.bin", MAX_BIDIR_FILE_BYTES)?
            .context("v2 peer file missing after replacement sync")?;
        assert_eq!(obs_v2.identity.size, len);
        assert_eq!(obs_v2.identity.digest, v2_digest);
        let v2_native_id = obs_v2
            .local_file_id
            .clone()
            .context("v2 peer native file ID missing")?;
        assert_ne!(
            v2_native_id, v1_native_id,
            "published successor must be a distinct native object"
        );

        // 4. Verify archived predecessor is the EXACT SAME native inode (zero copy).
        let mut archived_entries: Vec<PathBuf> = fs::read_dir(peer.join(".cloudsync-direct/bidirectional-archive"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("previous-"))
            })
            .collect();
        assert_eq!(
            archived_entries.len(),
            1,
            "expected exactly one retired predecessor archive"
        );
        let archived_path = archived_entries.pop().unwrap();
        let archived_file = File::open(&archived_path)?;
        let archived_native_id = crate::remote_store::direct_local_file_id(&archived_file)?;
        assert_eq!(
            archived_native_id, v1_native_id,
            "archived predecessor must retain the exact original Windows native file ID (same-inode move, zero copy)"
        );
        let archived_readback = cloudsync_base::ordinary_file::copy_checked(
            &mut cloudsync_transfer_io::file::input(&archived_file)?,
            &mut std::io::sink(),
            len,
        )?;
        assert_eq!(archived_readback.size, len);
        assert_eq!(archived_readback.digest, v1_digest);

        let wf = peak_work_large_files.load(Ordering::Relaxed);
        let wb = peak_work_large_bytes.load(Ordering::Relaxed);
        let af = peak_archive_large_files.load(Ordering::Relaxed);
        let pf = peak_peer_large_files.load(Ordering::Relaxed);
        assert_eq!(
            wf, 0,
            "work dir must not spool any full-file copy during peer replacement: files={wf} bytes={wb}"
        );
        assert!(
            af <= 1,
            "archive dir must never hold more than 1 large file (no NamedTempFile copy): af={af}"
        );
        assert!(
            pf <= 2,
            "peer/files must hold at most old target + single candidate: pf={pf}"
        );
        println!(
            "DIRECT-ARCHIVE-{mib}MIB v1_id={v1_native_id} archive_id={archived_native_id} v2_id={v2_native_id} same_inode=true v1_bytes={len} v2_bytes={len} peak_work_large_files={wf} peak_work_large_bytes={wb} peak_archive_files={af} peak_peer_files={pf}"
        );
        Ok(())
    }
}
