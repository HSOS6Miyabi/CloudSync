//! Client-owned, one-way file synchronization with sharded remote SQLite indexes.
use crate::remote_store::OpenDirectStore;
use cloudsync_engine::{clientdb,index::Index,journal};
use cloudsync_base::{exclusions::Rules,model::{self,Entry,Workspace},observer::Scan,sync_protocol::{self,ItemKind},sync_runtime::ControlFiles};
use crate::remote_store::{Config,Stat,Store};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension};
use std::{fs::{self,File},io::{Read,Write},path::Path,sync::atomic::{AtomicBool,Ordering},time::{Duration,SystemTime,UNIX_EPOCH}};

#[cfg(windows)] use cloudsync_engine::remote_history_transport::DirectRemoteManagementOwner;
fn now_unix_secs()->u64{
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Pass-boundary SFTP auto-reconnect state machine.
///
/// Treats pre-mutation transport disconnects (`SftpLockParentDisconnected` or
/// `Direct::sftp_reconnect_transport`) as reconnectable on the next pass
/// boundary instead of permanently latching `safe = false` for the process
/// lifetime, while still refusing automatic reconnect after an ambiguous
/// mid-mutation failure or host identity rejection.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
struct SftpReconnectState{
    pending:bool,
    safe:bool,
}
impl Default for SftpReconnectState{
    fn default()->Self{Self{pending:false,safe:true}}
}
impl SftpReconnectState{
    fn on_pass_result(&mut self,result:&Result<()>,mutated_in_pass:bool){
        match result{
            Ok(())=>{
                self.pending=false;
                self.safe=true;
            }
            Err(e)=>{
                if Direct::sftp_identity_rejection(e).is_some(){
                    self.pending=false;
                    self.safe=false;
                }else if !mutated_in_pass&&self.safe&&(e.downcast_ref::<crate::remote_store::SftpLockParentDisconnected>().is_some()||Direct::sftp_reconnect_transport(e)){
                    self.pending=true;
                }else if mutated_in_pass{
                    self.pending=false;
                    self.safe=false;
                }else{
                    self.pending=false;
                }
            }
        }
    }
    fn on_reconnect_err(&mut self,error:&anyhow::Error){
        if Direct::sftp_identity_rejection(error).is_some()||!Direct::sftp_reconnect_transport(error){
            self.pending=false;
            self.safe=false;
        }
    }
}

#[path="direct_history.rs"] mod direct_history;
#[cfg(windows)] #[path="direct_management_dispatch.rs"] mod direct_management_dispatch;
#[cfg(windows)] #[path="direct_initial_route_activation.rs"] mod direct_initial_route_activation;
#[path="direct_transfer_window.rs"] mod direct_transfer_window;
#[path="direct_additions.rs"] mod direct_additions;
#[cfg(windows)] #[path="direct_local_updates.rs"] mod direct_local_updates;
#[path="direct_bidirectional.rs"] mod direct_bidirectional;
#[path="direct_missing_review.rs"] mod direct_missing_review;
pub use direct_bidirectional::BidirectionalOptions;
#[path="direct_index_preflight.rs"] mod direct_index_preflight;
#[path="direct_key_check.rs"] mod direct_key_check;
#[path="direct_webdav_move.rs"] mod direct_webdav_move;
#[path="direct_s3_publication.rs"] mod direct_s3_publication;
#[cfg(windows)] #[path="direct_processor_catalog.rs"] pub(crate) mod direct_processor_catalog;
#[cfg(windows)] #[path="direct_processor_dispatch.rs"] #[doc(hidden)] pub mod direct_processor_dispatch;
#[cfg(windows)] #[path="direct_processor_entry.rs"] mod direct_processor_entry;
#[cfg(windows)] pub use direct_processor_entry::run as run_processor_first;
#[cfg(windows)] pub use direct_processor_entry::run_v2 as run_processor_physical_v2_first;
#[cfg(windows)] pub use direct_processor_entry::run_crypt_split_v2 as run_processor_physical_v2_crypt_split;
#[cfg(windows)] pub use direct_processor_entry::run_zstd_split_v2 as run_processor_physical_v2_zstd_split;
#[cfg(windows)] pub use direct_processor_entry::inspect_physical_v2 as inspect_processor_physical_v2;
#[cfg(test)]
#[path="direct_shard_parallel_model.rs"] mod direct_shard_parallel_model;
pub use direct_index_preflight::DirectIndexPreflight;
const OWNER:&str=".cloudsync-direct/owner.json";
const PAGE:i64=256;
// A paused pass does not admit pending manual work; an unpause or stop wakes the bounded wait.
fn direct_manual_ready(paused:bool,requested:bool)->bool{!paused&&requested}
fn direct_wait_wake(paused:bool,observed_pause:bool,stop:bool,manual:bool)->bool{stop||paused!=observed_pause||direct_manual_ready(paused,manual)}
// Until local alignment and independently verified version fencing exist,
// any recycle schema/required marker means ordinary workspace-wide HOLD.
// Do not selectively skip paths: ancestors, pending queue and pre-shard
// publication are also dangerous. Old default creates neither object.
fn direct_recycle_ordinary_gate(c:&Connection)->Result<()>{
    let held:bool=c.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='direct_recycle_v1' COLLATE NOCASE)
         OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name='direct_recycle_v1' COLLATE NOCASE)
         OR EXISTS(SELECT 1 FROM main.meta WHERE key='direct_recycle_required_v1' COLLATE NOCASE)",
        [],|r|r.get(0))?;
    ensure!(!held,"Direct recycle state requires explicit qualified recovery; ordinary synchronization held");
    Ok(())
}

// Legacy Direct must never resume ordinary publication/deletion over an
// explicit reverse journal or required marker. Each opt-in discovery
// mode admits its exact marker. Reserved pull and gap tables always hold
// both modes, even if empty.
// Old default creates neither object and continues unchanged.
fn direct_reverse_legacy_gate(c:&Connection)->Result<()>{direct_mode_gate(c,DirectMode::OneWay)}
// Recovery must honor the same incompatible-state fences before writable
// index bootstrap, not only before remote ownership is checked.
#[cfg(windows)]
fn direct_local_recovery_other_gates(c:&Connection)->Result<()>{
    direct_recycle_ordinary_gate(c)?;
    direct_webdav_move::gate(c)?;
    direct_s3_publication::gate(c)?;
    Ok(())
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum DirectMode{OneWay,Additions,LocalUpdates,LocalRecovery,Bidirectional}
impl DirectMode{
    fn marker(self)->Option<&'static str>{
        match self{Self::OneWay=>None,Self::Additions=>Some("additions-v1"),Self::LocalUpdates|Self::LocalRecovery=>Some("local-updates-v1"),Self::Bidirectional=>Some("bidirectional-v1")}
    }
    fn discovers(self)->bool{self.marker().is_some()}
}
fn direct_mode_gate(c:&Connection,mode:DirectMode)->Result<()>{
    let pending:bool=c.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key='direct_local_update_pending_v1' COLLATE NOCASE)",[],|r|r.get(0))?;
    if mode==DirectMode::LocalRecovery{
        ensure!(pending&&c.query_row("SELECT COUNT(*)=1 AND MIN(key)='direct_local_update_pending_v1' COLLATE BINARY FROM main.meta WHERE key='direct_local_update_pending_v1' COLLATE NOCASE",[],|r|r.get::<_,bool>(0))?,"No unique pending Direct Local update to recover");
    }else{
        ensure!(!pending,"Direct Local update interrupted; retain archive and stage and use --recover-local-update");
    }
    let held:bool=c.query_row(
        "SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name COLLATE NOCASE IN('direct_pull_intent_v1','direct_gap_intent_v1','direct_reverse_baseline_v1'))
         OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name COLLATE NOCASE IN('direct_pull_intent_v1','direct_gap_intent_v1','direct_reverse_baseline_v1'))
         OR EXISTS(SELECT 1 FROM main.meta WHERE key='direct_reverse_required_v1' COLLATE NOCASE AND NOT (?1 IS NOT NULL AND key='direct_reverse_required_v1' COLLATE BINARY AND value IS ?1))",
        [mode.marker()],|r|r.get(0))?;
    ensure!(!held,"Direct reverse state requires explicit qualified recovery; ordinary synchronization held");
    Ok(())
}

// Fixed, non-secret diagnostic for the desktop child. Persisted state and
// normal CLI error text/exit status are unchanged.
#[derive(Debug,Clone,Copy)]
pub enum StartupIssue{
    RootUnavailable,IndexRequired,IndexUnverified,ConfigUnreadable,DestinationOverlap,
    DestinationUninitialized,DestinationNotEmpty,DestinationOwnedElsewhere,
    DestinationUnverified,SftpHostIdentityRejected,WebdavMoveUnresolved,RegistrationRejected,
    EncryptionKeyMismatch,
    EncryptionKeyUnconfirmed,
}
impl StartupIssue{
    pub fn event(self)->(&'static str,&'static str){match self{
        Self::RootUnavailable=>("root","ROOT_UNAVAILABLE"),
        Self::IndexRequired=>("index","INDEX_REQUIRED"),
        Self::IndexUnverified=>("index","INDEX_UNVERIFIED"),
        Self::ConfigUnreadable=>("configuration","CONFIG_UNREADABLE"),
        Self::DestinationOverlap=>("destination","DESTINATION_OVERLAP"),
        Self::DestinationUninitialized=>("destination","DESTINATION_UNINITIALIZED"),
        Self::DestinationNotEmpty=>("destination","DESTINATION_NOT_EMPTY"),
        Self::DestinationOwnedElsewhere=>("destination","DESTINATION_OWNED_ELSEWHERE"),
        Self::DestinationUnverified=>("destination","DESTINATION_UNVERIFIED"), Self::SftpHostIdentityRejected=>("destination","SFTP_HOST_IDENTITY_REJECTED"),
        Self::WebdavMoveUnresolved=>("index","WEBDAV_MOVE_UNRESOLVED"),
        Self::RegistrationRejected=>("registration","REGISTRATION_REJECTED"),
        Self::EncryptionKeyMismatch=>("configuration","ENCRYPTION_KEY_MISMATCH"),
        Self::EncryptionKeyUnconfirmed=>("configuration","ENCRYPTION_KEY_UNCONFIRMED"),
    }}
    pub fn report<T>(result:Result<T>,fallback:Self,desktop:bool)->Result<T>{
        if desktop{
            if let Err(error)=&result{
                let issue=if error.downcast_ref::<crate::remote_store::SftpHostIdentityError>().is_some(){Self::SftpHostIdentityRejected}else if cloudsync_base::content_key_check::is_unconfirmed(error){Self::EncryptionKeyUnconfirmed}else if cloudsync_base::content_key_check::is_mismatch(error){Self::EncryptionKeyMismatch}else if error.downcast_ref::<direct_webdav_move::Hold>().is_some(){Self::WebdavMoveUnresolved}else if error.downcast_ref::<crate::remote_store::DestinationOverlap>().is_some(){Self::DestinationOverlap}else{error.downcast_ref::<Self>().copied().unwrap_or(fallback)};let (stage,code)=if error.downcast_ref::<direct_s3_publication::Hold>().is_some(){("index","S3_PUBLICATION_UNRESOLVED")}else{issue.event()};
                eprintln!("DIRECT-STARTUP 1 {stage} {code}");
            }
        }
        result
    }
}
impl std::fmt::Display for StartupIssue{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str(match self{
        Self::RootUnavailable=>"open workspace",
        Self::IndexRequired=>"Direct index missing; explicit fresh initialization required",
        Self::DestinationOverlap=>"storage, source and state must not overlap",
        Self::DestinationUninitialized=>"destination is not initialized; use --initialize for an empty storage root",
        Self::DestinationNotEmpty=>"initialization requires an empty storage root",
        Self::DestinationOwnedElsewhere=>"storage is owned by another synchronization instance",
        Self::IndexUnverified=>"Direct preflight could not verify the index",
        Self::ConfigUnreadable=>"Direct storage configuration could not be read",
        Self::DestinationUnverified=>"Direct destination could not be opened", Self::SftpHostIdentityRejected=>"SFTP host identity rejected",
        Self::WebdavMoveUnresolved=>"Direct WebDAV MOVE outcome unresolved; preserve both versions",
        Self::RegistrationRejected=>"Direct workspace registration did not complete",
        Self::EncryptionKeyMismatch=>"the encryption key does not match the files stored by this workspace",
        Self::EncryptionKeyUnconfirmed=>"the encryption key cannot be confirmed for every file stored by this workspace",
    })}
}
impl std::error::Error for StartupIssue{}


// Additional phase-level measurement is off by default and only used for Local Direct.
// Do not route fixed diagnostic lines through the protocol/progress stdout.
pub fn direct_gap_timing_requested()->bool{
    std::env::var_os("CLOUDSYNC_DIRECT_PHASE_TIMING").as_deref()==Some(std::ffi::OsStr::new("1"))
}
fn gap_lap(at:&mut Option<std::time::Instant>)->u128{
    at.as_mut().map_or(0,|previous|{
        let now=std::time::Instant::now();
        let elapsed=now.duration_since(*previous).as_micros();
        *previous=now;
        elapsed
    })
}
fn gap_line(args:std::fmt::Arguments<'_>){
    let _=writeln!(std::io::stderr().lock(),"DIRECT PHASE TIMING {args}");
}
#[derive(Default)]
struct ApplyGap{
    verified_files:u64,
    verify_us:u128,
    publish_us:u128,
    stat_us:u128,
    commit_calls:u64,
    commit_us:u128,
}

// Derived, process-only summary. Cache hit is limited to unchanged same-
// connection prefix and a whole pass with no direct_files apply call.
// Never introduces a database write or changes the on-disk schema.
#[derive(Clone,Copy,PartialEq,Eq)]
struct SummaryReadStamp{other_writes:i64,total_changes:i64}
fn summary_read_stamp(db:&Connection)->Option<SummaryReadStamp>{
    let stamp=SummaryReadStamp{
        other_writes:db.query_row("PRAGMA data_version",[],|r|r.get(0)).ok()?,
        total_changes:db.query_row("SELECT total_changes()",[],|r|r.get(0)).ok()?,
    };
    (stamp.other_writes>=0&&stamp.total_changes>=0).then_some(stamp)
}
#[derive(Clone,Copy)]
struct SummaryReadCache{stamp:SummaryReadStamp,files:u64,bytes:u64}
fn summary_cache_hit(prior:Option<SummaryReadCache>,start:Option<SummaryReadStamp>,end:Option<SummaryReadStamp>,may_have_applied:bool)->Option<(u64,u64)>{
    let c=prior?;let a=start?;let b=end?;
    (!may_have_applied&&c.stamp==a&&a.other_writes==b.other_writes).then_some((c.files,c.bytes))
}
fn small_direct_shard_layout(db:&Connection,shard:i64)->bool{
    // Bounded indexed probe. Unknown/oversize retain the exact old layout.
    db.query_row("SELECT COUNT(*),COALESCE(SUM(length(CAST(path AS BLOB))+length(CAST(entry AS BLOB))+length(CAST(stamp AS BLOB))),0) FROM (SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path LIMIT 5)",[shard],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).ok().is_some_and(|(rows,bytes)|(0..=4).contains(&rows)&&(0..=1024).contains(&bytes))
}
// Borrow source SQLite TEXT only during one insert on a distinct destination
// connection. Preserve query/order, binding, error and transaction boundaries.
fn direct_shard_text<'a>(row:&'a rusqlite::Row<'_>,index:usize)->rusqlite::Result<&'a str>{
    let value=row.get_ref(index)?;
    value.as_str().map_err(|error|match error{
        rusqlite::types::FromSqlError::InvalidType=>rusqlite::Error::InvalidColumnType(
            index,row.as_ref().column_name(index).unwrap_or_default().to_owned(),value.data_type()),
        other=>rusqlite::Error::FromSqlConversionFailure(index,value.data_type(),Box::new(other)),
    })
}
fn copy_direct_shard_rows(source:&Connection,dest:&rusqlite::Transaction<'_>,shard:i64)->Result<()>{
    let mut src=source.prepare_cached("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path")?;
    let mut rows=src.query([shard])?;
    let mut dst=dest.prepare_cached("INSERT INTO files VALUES(?1,?2,?3)")?;
    while let Some(row)=rows.next()?{
        let path=direct_shard_text(row,0)?;
        let entry=direct_shard_text(row,1)?;
        let stamp=direct_shard_text(row,2)?;
        dst.execute(params![path,entry,stamp])?;
    }
    Ok(())
}
// A retained baseline entry is not proof of current remote existence. Count only
// still-unobserved, currently selected protected entries; no new file scan/stat.
// Exact bounded directory baseline and its protection bit in one SQL cursor.
// Remote namespace observation still rechecks the current protection.
const DIRECT_PROTECTED_PATH_QUERY:&str="SELECT EXISTS(SELECT 1 FROM direct_protected_missing WHERE path=?1)";
const DIRECT_DIRECTORY_PLAN_QUERY:&str="SELECT f.path,f.entry,EXISTS(SELECT 1 FROM direct_protected_missing p WHERE p.path=f.path) FROM direct_files f WHERE f.path>=?1 AND f.path<?2 ORDER BY f.path";
fn selected_protected_missing_count(db:&Connection)->Option<u64>{
    db.query_row("SELECT COUNT(*) FROM direct_protected_missing p WHERE NOT cloudsync_excluded(p.path) AND EXISTS(SELECT 1 FROM direct_files f WHERE f.path=p.path) AND NOT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=p.path)",[],|r|r.get(0)).ok()
}
// A shared read-only source replaces the full plaintext tempfile. A small
// generated link projection or actual transformed wire representation may
// own its own generated bytes; ordinary untransformed files are never copied
// into the work directory. The stable-source lease does not exclude writers.
struct DirectUploadInput {
    held:std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>,
    _generated:Option<tempfile::NamedTempFile>,
    wire:Option<cloudsync_base::storage_transforms::SequentialUploadWire>,
}
impl DirectUploadInput {
    fn ordinary(path:&Path,root:&Path)->Result<Self>{
        let held=cloudsync_base::upload_source::StableUploadSource::open_workspace(path,root,
            cloudsync_base::upload_source::WorkspaceSourcePolicy{resident_cloud:true,approved_hardlinks:true})?;
        Ok(Self{held:std::sync::Arc::new(held),_generated:None,wire:None})
    }
    fn generated(temp:tempfile::NamedTempFile)->Result<Self>{
        let held=cloudsync_base::upload_source::StableUploadSource::open(temp.path())?;
        Ok(Self{held:std::sync::Arc::new(held),_generated:Some(temp),wire:None})
    }
    fn path(&self)->&Path{self.held.path()}
    fn prepare_wire(&mut self,tx:&cloudsync_base::storage_transforms::WorkspaceTransforms,path:&str,entry:&Entry)->Result<Option<(String,cloudsync_base::ordinary_file::Identity)>>{
        let Some((wire,size,codec,digest))=tx.prepare_upload_for_path(path,self.held.clone(),&entry.hash)? else{return Ok(None)};
        self.held.verify_unchanged()?;
        self.wire=Some(wire.into_sequential_reader());
        Ok(Some((codec.into(),cloudsync_base::ordinary_file::Identity{size,digest})))
    }
}
// Observe what an ordinary pending file publication would replace, before any
// remote stage or rename. This detects existing divergence; it is not a
// conditional update. `true`: the destination already holds exactly the new
// content, because a run ended between publishing it and recording it here.
// Only one-way mode owns its destination, so only there that is no conflict.
fn already_published(mode:DirectMode,store:&Store,dest:&str,old:&Entry,new:&Entry,p:&str)->Result<bool>{
    ensure!(old.valid()&&(!old.exists()||old.kind=="file"),"invalid Direct file baseline: {p}");
    let conflict=if old.exists(){"content"}else{"create"};
    let at=if old.exists(){store.stat(dest)}else{store.stat_dir_or_file(dest)}
        .with_context(||format!("Direct cannot verify previous remote file: {p}"))?;
    let Some(at)=at else{
        ensure!(!old.exists(),"Direct remote file is missing: {p}");
        return Ok(false)
    };
    ensure!(at.file&&((old.exists()&&at.size==old.size)||at.size==new.size),"Direct remote {conflict} conflict: {p}");
    let actual=store.copy_full_checked(dest,at.size,&mut std::io::sink())
        .with_context(||format!("Direct cannot verify previous remote file: {p}"))?;
    if old.exists()&&actual.size==old.size&&actual.digest==old.hash{return Ok(false)}
    ensure!(mode==DirectMode::OneWay&&actual.size==new.size&&actual.digest==new.hash,"Direct remote {conflict} conflict: {p}");
    Ok(true)
}
// An acknowledged standard FTP rename is not a verified final target.
// Read the complete actual published ordinary file before advancing the Direct
// baseline; a failure leaves local pending/baseline unchanged. This is not an
// atomic compare-and-swap or a guarantee of the target after this observation.
fn verified_ftp_published_stamp(store:&Store,dest:&str,new:&Entry,p:&str)->Result<Stat>{
    ensure!(new.kind=="file"&&new.valid(),"invalid Direct FTP published file: {p}");
    let before=store.stat_dir_or_file(dest)?.context("Direct FTP published file missing")?;
    ensure!(before.file&&before.size==new.size,"Direct FTP published target extent differs: {p}");
    let actual=store.copy_full_checked(dest,new.size,&mut std::io::sink())
        .with_context(||format!("Direct cannot verify published FTP target: {p}"))?;
    ensure!(actual.size==new.size&&actual.digest==new.hash,"Direct FTP published target content differs: {p}");
    let after=store.stat_dir_or_file(dest)?.context("Direct FTP published file missing after read")?;
    ensure!(after==before,"Direct FTP published target changed during read: {p}");
    Ok(after)
}
/// Runtime choices for an already qualified registered workspace route.
pub enum RegisteredDirectMode{OneWay,Additions,LocalUpdates,LocalRecovery,Bidirectional(BidirectionalOptions)}
/// Typed immutable route/config failure, distinct from a failed candidate
/// transform recipe. A changed actual storage/family must never be ignored
/// while another sync pass commits data under an outdated route.
#[derive(Debug)]
struct DirectFamilyRouteHold;
impl std::fmt::Display for DirectFamilyRouteHold{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str("Direct workspace storage or processor family changed; explicit revalidation required")
    }
}
impl std::error::Error for DirectFamilyRouteHold{}
#[cfg(windows)]
type DirectOwnerReadBrowse=cloudsync_engine::owner_control_ipc::OwnerReadBrowse<
    cloudsync_engine::remote_history_transport::local::DetachedLocalHistoryRead,
    cloudsync_engine::remote_history_transport::local::DetachedLocalRecycleRead>;
pub struct Direct{#[cfg(windows)] browse_invalidation:Option<cloudsync_engine::owner_control_ipc::OwnerBrowseInvalidation>,key_gate:cloudsync_base::content_key_check::KeyGate,#[cfg(windows)] management_requested:Option<bool>,#[cfg(windows)] management_due_ms:Option<u64>,#[cfg(windows)] initial_layout:Option<cloudsync_engine::direct_initial_layout::PendingPristine>,#[cfg(windows)] promoted_catalog:Option<(String,String)>,#[cfg(windows)] initial_promotion_hold:bool,review:cloudsync_base::sync_decision::Review,w:Workspace,registered_family:Option<cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>,#[cfg(windows)] admitted_config:Option<Config>,db:Index,store:Store,owner:Vec<u8>,#[cfg(windows)] local_update_owner:Option<direct_local_updates::LocalUpdateOwnerLease>,mode:DirectMode,bidir_opts:Option<BidirectionalOptions>,check_remote:bool,delete_remote:bool,selection_binding:cloudsync_base::allow_roots::Binding,s3_processor_route:Option<crate::direct_s3_processor_route::DirectS3RouteAttachment>,transforms:Option<cloudsync_base::storage_transforms::WorkspaceTransforms>,reloader:cloudsync_base::storage_transforms::TransformReloader,badges:cloudsync_base::storage_transforms::ExplorerBadgeCache,badges_dirty:bool,empty_file_guard:std::sync::Mutex<cloudsync_base::empty_file_policy::EmptyFileUploadGuard>,summary_cache:Option<SummaryReadCache>,registered_route_activation_hold:AtomicBool,mutated_in_pass:AtomicBool,#[cfg(test)] last_summary_reused:bool,#[cfg(test)] publication_before_commit:Option<Box<dyn Fn(&crate::remote_store::DirectPublishedLease)->Result<()>+Send+Sync>>}
impl cloudsync_engine::workspaces::DirectOwnerPaths for Direct{
    fn registration_paths(&self)->Result<(&Path,&Path)>{self.registration_paths()}
}
impl Direct{
    pub fn preflight_index(root:&Path,state:&Path,initialize:bool)->Result<DirectIndexPreflight>{DirectIndexPreflight::inspect(root,state,initialize,false)}
    pub fn preflight_desktop_index(root:&Path,state:&Path,initialize:bool,profile:&str)->Result<DirectIndexPreflight>{
        if !state.join("direct.db").try_exists()?{cloudsync_engine::workspaces::Registry::user()?.check_direct_fresh(profile,root,state)?;}
        cloudsync_engine::workspaces::Registry::user()?.check_reconnect(profile,root,state)?;
        Self::preflight_registered_index(root,state,initialize)
    }
    /// Index part of [`Self::preflight_desktop_index`], for a caller whose
    /// pending registration already checked the binding and holds the registry.
    pub fn preflight_registered_index(root:&Path,state:&Path,initialize:bool)->Result<DirectIndexPreflight>{
        DirectIndexPreflight::inspect(root,state,initialize,true)
    }
    pub fn open(root:&Path,state:&Path,config:&Config,initialize:bool,check_remote:bool,delete_remote:bool)->Result<Self>{
        let preflight=Self::preflight_index(root,state,initialize)?;
        Self::open_preflight(root,state,config,initialize,check_remote,delete_remote,preflight)
    }
    pub fn open_preflight(root:&Path,state:&Path,config:&Config,initialize:bool,check_remote:bool,delete_remote:bool,preflight:DirectIndexPreflight)->Result<Self>{
        Self::open_mode(root,state,config,initialize,check_remote,delete_remote,preflight,DirectMode::OneWay)
    }
    pub fn open_additions(root:&Path,state:&Path,config:&Config,initialize:bool,preflight:DirectIndexPreflight)->Result<Self>{
        ensure!(cfg!(windows)&&matches!(config.backend.as_str(),"local"|"s3"|"webdav"),"Direct additions requires Windows and Local, S3 or WebDAV");
        Self::open_mode(root,state,config,initialize,false,false,preflight,DirectMode::Additions)
    }
    pub fn open_local_updates(root:&Path,state:&Path,config:&Config,initialize:bool,preflight:DirectIndexPreflight)->Result<Self>{
        ensure!(cfg!(windows)&&config.backend=="local","Direct guarded updates require Windows Local storage");
        Self::open_mode(root,state,config,initialize,false,false,preflight,DirectMode::LocalUpdates)
    }
    pub fn recover_local_update(root:&Path,state:&Path,config:&Config,preflight:DirectIndexPreflight)->Result<()>{
        ensure!(cfg!(windows)&&config.backend=="local","Direct Local recovery requires Windows Local storage");
        Self::open_mode(root,state,config,false,false,false,preflight,DirectMode::LocalRecovery).map(drop)
    }
    pub fn open_bidirectional(root:&Path,state:&Path,config:&Config,initialize:bool,options:BidirectionalOptions,preflight:DirectIndexPreflight)->Result<Self>{
        ensure!(matches!(config.backend.as_str(),"local"|"s3"|"webdav"|"sftp"),"Direct bidirectional synchronization requires Local, S3, WebDAV or SFTP storage (FTP/FTPS are not supported)");
        let mut d=Self::open_mode(root,state,config,initialize,false,options.delete_remote,preflight,DirectMode::Bidirectional)?;
        d.bidir_opts=Some(options);
        Ok(d)
    }
    fn open_mode(root:&Path,state:&Path,config:&Config,initialize:bool,check_remote:bool,delete_remote:bool,preflight:DirectIndexPreflight,mode:DirectMode)->Result<Self>{
        // Preserve local workspace/index and remote state on unsupported Direct scope.
        config.require_ordinary_direct_admission()?;
        let w=Workspace::open(root,state)?;
        Self::open_mode_owned(w,config,initialize,check_remote,delete_remote,preflight,mode,None,false)
    }
    /// Direct performs its existing index census before any new registration
    /// can create the family metadata. Existing registrations cannot fill a
    /// missing Direct index; that is an incomplete/ambiguous prior workspace.
    pub fn preflight_family_route(profile:&str,root:&Path,state:&Path,config:&Config,initialize:bool,enroll:bool)
        ->Result<(cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,DirectIndexPreflight)>{
        config.require_ordinary_direct_admission()?;
        let preflight=Self::preflight_index(root,state,initialize)?;
        ensure!(preflight.is_fresh()==enroll,"Direct fresh index requires explicit new workspace enrollment; existing index requires existing owner");
        let route=cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute::preflight(
            profile,root,state,"direct",false,cloudsync_base::processor_family::ProcessorFamily::CloudSync,config,enroll)?;
        Ok((route,preflight))
    }
    /// Existing typed Direct owner is retained while disabling its routing
    /// policy; never remove a state-only configuration by an arbitrary path.
    pub fn disable_registered_s3_route(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,config:&Config,
        preflight:DirectIndexPreflight,key:Option<String>)->Result<bool>{
        config.require_ordinary_direct_admission()?;
        ensure!(!preflight.is_fresh(),"Direct route disable requires an existing exact index");
        let (w,verified)=route.open(config)?;verified.cloudsync()?;
        preflight.verify_locked_registered(&w,config,&verified)?;
        #[cfg(windows)] cloudsync_engine::direct_initial_layout::require_no_promoted_route(&w)?;
        if crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(&w.state)?.is_none(){
            #[cfg(windows)]
            cloudsync_engine::external_config_edit_native::require_no_missing_route_enrollment(&w)?;
            return Ok(false)
        }
        // Do not instantiate the active route adapter to disable its own
        // configuration. Preserve existing authority, avoid a nested catalog
        // lock, and use only the independently read status/pending proof.
        let store=config.open_direct()?;store.check_disjoint(&w.root,&w.state)?;
        let disabled=crate::direct_s3_processor_route::disable_workspace_route(&w.state,Some(&store),key)?;
        w.verify()?;Ok(disabled)
    }
    /// Explicitly registered CLI/runtime: consume the same exclusive owner
    /// established by the family gate, never drop and open the pathname again.
    pub fn open_registered(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,config:&Config,
        initialize:bool,check_remote:bool,delete_remote:bool,preflight:DirectIndexPreflight,options:RegisteredDirectMode)->Result<Self>{
        Self::open_registered_with_initial_layout(route,config,initialize,check_remote,delete_remote,preflight,options,false)
    }
    /// Ordinary runtime only. Explicit fresh Pack/Split bootstrap keeps its own
    /// admission. An existing or restored index can never create this receipt.
    pub fn open_registered_ordinary(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,config:&Config,
        initialize:bool,check_remote:bool,delete_remote:bool,preflight:DirectIndexPreflight,options:RegisteredDirectMode)->Result<Self>{
        Self::open_registered_with_initial_layout(route,config,initialize,check_remote,delete_remote,preflight,options,true)
    }
    fn open_registered_with_initial_layout(route:cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute,config:&Config,
        initialize:bool,check_remote:bool,delete_remote:bool,preflight:DirectIndexPreflight,options:RegisteredDirectMode,record_original:bool)->Result<Self>{
        config.require_ordinary_direct_admission()?;
        let (mode,bidir)=match options{
            RegisteredDirectMode::OneWay=>(DirectMode::OneWay,None),
            RegisteredDirectMode::Additions=>{ensure!(cfg!(windows)&&matches!(config.backend.as_str(),"local"|"s3"|"webdav"),"Direct additions requires Windows and Local, S3 or WebDAV");(DirectMode::Additions,None)},
            RegisteredDirectMode::LocalUpdates=>{ensure!(cfg!(windows)&&config.backend=="local","Direct guarded updates require Windows Local storage");(DirectMode::LocalUpdates,None)},
            RegisteredDirectMode::LocalRecovery=>{ensure!(cfg!(windows)&&config.backend=="local"&&!initialize&&!preflight.is_fresh(),"Direct Local recovery requires an existing Windows Local index");(DirectMode::LocalRecovery,None)},
            RegisteredDirectMode::Bidirectional(o)=>{ensure!(matches!(config.backend.as_str(),"local"|"s3"|"webdav"|"sftp"),"Direct bidirectional requires a qualified transport");(DirectMode::Bidirectional,Some(o))},
        };
        let (w,verified)=route.open(config)?;
        verified.cloudsync()?;
        let actual_delete=if mode==DirectMode::OneWay{delete_remote}else{bidir.as_ref().is_some_and(|o|o.delete_remote)};
        let mut d=Self::open_mode_owned(w,config,initialize,if mode==DirectMode::OneWay{check_remote}else{false},actual_delete,preflight,mode,Some(&verified),record_original)?;
        d.bidir_opts=bidir;d.registered_family=Some(verified);Ok(d)
    }
    fn open_mode_owned(w:Workspace,config:&Config,initialize:bool,check_remote:bool,delete_remote:bool,preflight:DirectIndexPreflight,mode:DirectMode,family:Option<&cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>,record_original:bool)->Result<Self>{
        #[cfg(not(windows))] let _=record_original;
        let mut at=(config.backend=="local"&&direct_gap_timing_requested()).then(std::time::Instant::now);
        let never_used=preflight.never_used();
        // Snapshot the actual preflight fresh fact before consuming its
        // native witness; verify_locked_registered below must still succeed.
        #[cfg(windows)] let fresh_index=preflight.is_fresh();
        // One-way sync compares again with the local files, which alone count. In
        // two-way sync an old entry can turn a restored file into a deletion.
        ensure!(mode!=DirectMode::Bidirectional||!preflight.older(),
            "the Direct index has lost its latest entries; two-way sync could delete files, so nothing was changed");
        match family{Some(verified)=>preflight.verify_locked_registered(&w,config,verified)?,None=>preflight.verify_locked(&w)?};
        #[cfg(windows)]
        if mode==DirectMode::LocalRecovery{
            // Reject malformed historical schema read-only before storage
            // opening or Index::open can create/repair any schema objects.
            // Match the existing independently read-only Direct preflight.
            use rusqlite::{OpenFlags,functions::FunctionFlags};
            let snap=tempfile::Builder::new().prefix("cs-local-recovery-proof-").tempdir()?;
            fs::copy(w.state.join("direct.db"),snap.path().join("direct.db"))?;
            let wal=w.state.join("direct.db-wal");
            let has_wal=wal.exists();
            if has_wal{fs::copy(&wal,snap.path().join("direct.db-wal"))?;}
            let proof_flags=if has_wal{OpenFlags::SQLITE_OPEN_READ_WRITE}else{OpenFlags::SQLITE_OPEN_READ_ONLY}|OpenFlags::SQLITE_OPEN_NO_MUTEX;
            let proof=Connection::open_with_flags(snap.path().join("direct.db"),proof_flags)?;
            proof.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
            let flags=FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC|FunctionFlags::SQLITE_INNOCUOUS;
            proof.create_scalar_function("cloudsync_fold",1,flags,|ctx|Ok(ctx.get::<String>(0)?.to_lowercase()))?;
            proof.create_scalar_function("cloudsync_leaf",1,flags,|ctx|Ok(i64::from(cloudsync_engine::range_tree::leaf(&ctx.get::<String>(0)?))))?;
            direct_local_updates::qualify_recovery_schema(&proof)?;
            direct_mode_gate(&proof,mode)?;
            direct_local_recovery_other_gates(&proof)?;
            direct_local_updates::qualify_recovery_binding(&proof,config)?;
            ensure!(proof.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key='direct_reverse_required_v1' AND value='local-updates-v1')",[],|r|r.get::<_,bool>(0))?,"Direct Local recovery binding missing");
        }
        let workspace_preflight_us=gap_lap(&mut at);
        let store=config.open_direct()?;
        store.check_disjoint(&w.root,&w.state)?;
        // Before the empty index gets an epoch of its own: an owner here means
        // that this or another workspace already worked with the storage.
        if never_used{ensure!(store.stat(OWNER)?.is_none(),StartupIssue::DestinationOwnedElsewhere);}
        let store_overlap_us=gap_lap(&mut at);

        let db=Index::open(&w.state.join("direct.db"),&w.root)?;
        direct_recycle_ordinary_gate(&db.db)?; // before remote owner/lock and ordinary Direct bootstrap
        direct_mode_gate(&db.db,mode)?; // never legacy-write with pending or required reverse state
        direct_webdav_move::gate(&db.db)?; // unresolved file MOVE must precede remote owner/lock
        direct_s3_publication::gate(&db.db)?; // checked earlier by qualified snapshot too
        if mode==DirectMode::Bidirectional{direct_bidirectional::validate_bidir_persisted_shape(&db.db)?;}
        db.db.execute_batch("
            CREATE TABLE IF NOT EXISTS direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;
            CREATE INDEX IF NOT EXISTS direct_shard ON direct_files(shard,path);
            CREATE TABLE IF NOT EXISTS direct_dirty(shard INTEGER PRIMARY KEY);
            CREATE TABLE IF NOT EXISTS direct_protected_missing(path TEXT PRIMARY KEY) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS direct_retained_remote_dirs(path TEXT PRIMARY KEY,reason TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS direct_delete_identity(path TEXT PRIMARY KEY,physical TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS direct_oneway_transform_v1(path TEXT PRIMARY KEY,codec TEXT NOT NULL,wire_size INTEGER NOT NULL,wire_digest TEXT NOT NULL) WITHOUT ROWID;
        ")?;
        let fingerprint=config.fingerprint()?;
        let existing:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='direct_storage'",[],|r|r.get(0)).optional()?;
        if mode.discovers()&&existing.is_some(){
            ensure!(db.db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='direct_reverse_required_v1' AND value=?1)",[mode.marker()],|r|r.get::<_,bool>(0))?,"Direct discovery requires a dedicated index with the same mode");
        }
        let destination=config.destination_fingerprint()?;
        // The trust marker must be the exact DER snapshot used by this HTTPS Store.
        // No remote lock, owner read or write occurs before the local trust gate.
        let previous_trust:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='direct_ca_trust'",[],|r|r.get(0)).optional()?;
        let trust=store.tls_trust_binding();
        if let Some((marker,explicit))=trust{
            match previous_trust.as_deref(){
                Some(prior)=>ensure!(prior==marker,"storage certificate trust has changed; explicit revalidation is required"),
                None if existing.is_some()=>{
                    // A legacy default-trust profile can only keep its existing
                    // known configuration; explicit CA identity was never recorded.
                    ensure!(!explicit&&!config.credentials.contains_key("tls_ca_file")&&existing.as_deref()==Some(fingerprint.as_str()),"legacy storage certificate trust requires explicit revalidation");
                }
                None=>{}
            }
        }else{
            ensure!(previous_trust.is_none(),"storage certificate trust is no longer established");
        }
        // Stable local-workspace and destination identity, independent of
        // credentials and transfer tuning. A changed binding fails closed.
        let root_identity=model::digest(format!("{}\0{destination}",w.root.display()).as_bytes());
        let selection_binding=cloudsync_base::allow_roots::Binding::new("direct",&db.epoch()?,&root_identity)
            .map_err(|e|anyhow::anyhow!("invalid Direct selection binding: {e:?}"))?;
        let bound:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0)).optional()?;
        ensure!(bound.as_deref().is_none_or(|x|x==destination),"state belongs to different storage");
        if mode==DirectMode::LocalRecovery{
            ensure!(existing.as_deref()==Some(fingerprint.as_str())&&bound.as_deref()==Some(destination.as_str()),"Direct Local recovery requires original storage binding");
        }
        // A legacy index can adopt new credentials only after the remote owner
        // record below matches its existing workspace ID. It cannot initialize
        // another destination using an existing index.
        let owner=serde_json::to_vec(&serde_json::json!({"version":1,"workspace":db.epoch()?}))?;
        let db_config_binding_us=gap_lap(&mut at);
        let writer=store.lock(".cloudsync-direct/write.lock")?;
        let writer_lock_us=gap_lap(&mut at);
        let created_owner=if store.stat(OWNER)?.is_none(){
            ensure!(initialize&&existing.is_none(),StartupIssue::DestinationUninitialized);
            ensure!(store.list("")?.iter().all(|p|p==".cloudsync-direct")&&store.list(".cloudsync-direct")?.iter().all(|p|p==".cloudsync-direct/write.lock"),StartupIssue::DestinationNotEmpty);
            store.put_bytes(OWNER,&owner)?;
            true
        }else{false};
        ensure!(store.direct_owner_marker_matches(OWNER,&owner)?,StartupIssue::DestinationOwnedElsewhere);
        #[cfg(not(windows))] let _=created_owner;
        #[cfg(windows)] let observe_original=||->Result<cloudsync_engine::direct_initial_layout::NativeIndexProof>{
            let scope=cloudsync_engine::direct_initial_layout::authenticated_owner_scope(&db.epoch()?,&destination,&owner)?;
            cloudsync_engine::direct_initial_layout::NativeIndexProof::observe(&w,&db,&scope)
        };
        // Inspect existing authority only after actual remote owner verification.
        // A mismatched original index cannot regain pristine eligibility even if
        // an old file is subsequently restored. Non-ordinary recovery is also
        // never eligible to retain an original one-way layout.
        #[cfg(windows)] let (mut initial_layout,promoted_receipt)=if family.is_some()&&!fresh_index{
            cloudsync_engine::direct_initial_layout::observe_registered(&w,||observe_original())?
        }else{(None,None)};
        #[cfg(windows)] ensure!(promoted_receipt.is_none()||mode==DirectMode::OneWay,"promoted Direct route cannot enter ordinary recovery mode");
        #[cfg(windows)] let mut promoted_catalog=None;
        #[cfg(windows)] if let Some(mark)=initial_layout.as_ref(){
            if mode!=DirectMode::OneWay||mark.require_eligible().is_err(){
                cloudsync_engine::direct_initial_layout::consume_before_ordinary(&w,mark)?;
                initial_layout=None;
            }
        }
        #[cfg(windows)]
        let local_update_owner=if matches!(mode,DirectMode::LocalUpdates|DirectMode::LocalRecovery){
            Some(direct_local_updates::LocalUpdateOwnerLease::open(&store,&owner)?)
        }else{None};
        #[cfg(windows)]
        if mode==DirectMode::LocalRecovery{
            let reloader=cloudsync_base::storage_transforms::TransformReloader::new(w.state.clone(),None);
            let d=Self{#[cfg(windows)] browse_invalidation:None,key_gate:Default::default(),#[cfg(windows)] management_requested:None,#[cfg(windows)] management_due_ms:None,#[cfg(windows)] initial_layout,#[cfg(windows)] promoted_catalog,#[cfg(windows)] initial_promotion_hold:false,review:Default::default(),w,registered_family:None,#[cfg(windows)] admitted_config:None,db,store,owner,local_update_owner,mode,bidir_opts:None,check_remote,delete_remote,selection_binding,s3_processor_route:None,reloader,badges:cloudsync_base::storage_transforms::ExplorerBadgeCache::default(),badges_dirty:true,empty_file_guard:std::sync::Mutex::new(cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new()),transforms:None,summary_cache:None,registered_route_activation_hold:AtomicBool::new(false),mutated_in_pass:AtomicBool::new(false),#[cfg(test)] last_summary_reused:false,#[cfg(test)] publication_before_commit:None};
            writer.verify()?;
            let outcome=d.reconcile_local_update()?;
            writer.release().context("Direct Local recovery committed; writer release not confirmed")?;
            println!("DIRECT LOCAL RECOVERY {outcome}");
            return Ok(d)
        }
        let owner_us=gap_lap(&mut at);
        let binding=db.db.unchecked_transaction()?;
        if let Some(marker)=mode.marker(){
            binding.execute("INSERT OR IGNORE INTO meta VALUES('direct_reverse_required_v1',?1)",[marker])?;
        }
        binding.execute("INSERT INTO meta VALUES('direct_storage',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[fingerprint])?;
        binding.execute("INSERT OR IGNORE INTO meta VALUES('direct_destination',?1)",[&destination])?;
        if let Some((marker,_))=trust{
            binding.execute("INSERT OR IGNORE INTO meta VALUES('direct_ca_trust',?1)",[marker])?;
        }
        binding.commit()?;
        let binding_commit_us=gap_lap(&mut at);
        // The actual fresh registered ordinary owner, not an old empty index,
        // just created its remote OWNER and committed the exact local binding.
        // Persist before releasing this writer, before any ordinary dispatch.
        #[cfg(windows)] if record_original&&mode==DirectMode::OneWay&&fresh_index&&created_owner{
            if let Some(verified)=family.filter(|v|v.was_fresh_enrollment()){
                writer.verify()?;
                ensure!(!db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_files) OR EXISTS(SELECT 1 FROM direct_dirty)",[],|r|r.get::<_,bool>(0))?,"new Direct index already contains ordinary evidence");
                let proof=observe_original()?;
                cloudsync_engine::direct_initial_layout::create_original(&w,verified,config,&proof)?;
                let mark=cloudsync_engine::direct_initial_layout::inspect(&w,||observe_original())?.context("initial layout marker missing after creation")?;
                mark.require_eligible()?;initial_layout=Some(mark);
            }
        }
        writer.release().context("Direct initialization committed; writer release not confirmed")?;
        let writer_release_us=gap_lap(&mut at);
        if at.is_some(){gap_line(format_args!("phase=open workspace_preflight_us={workspace_preflight_us} store_overlap_us={store_overlap_us} db_config_binding_us={db_config_binding_us} writer_lock_us={writer_lock_us} owner_us={owner_us} binding_commit_us={binding_commit_us} writer_release_us={writer_release_us}"));}
        // Settled before the route is attached: a refusal leaves nothing behind.
        #[allow(unused_mut)] let mut receipted_attachment=None;
        let route_present=crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(&w.state)?;
        if let Some(route)=route_present.as_ref().filter(|r|r.enabled){
            #[cfg(windows)] ensure!(initial_layout.is_none(),"unsettled pristine Direct route promotion; retain existing authority");
            ensure!(mode==DirectMode::OneWay,"Direct S3 Pack/Split route requires ordinary Direct OneWay workspace mode");
            #[cfg(windows)] if let Some(receipt)=promoted_receipt.as_ref(){
                use crate::direct_s3_processor_route::{P6SessionCatalogAdapter,DirectS3RouteAttachment,resolve_master_key};
                let scope=cloudsync_engine::direct_initial_layout::authenticated_owner_scope(&db.epoch()?,&destination,&owner)?;
                ensure!(route.binding==selection_binding&&route.destination_digest==blake3::hash(destination.as_bytes()).to_hex().as_str(),"promoted route belongs to another destination");
                let catalog=cloudsync_engine::external_config_edit_native::verify_initial_route_receipt(&w,&scope,route,receipt)?;
                // Phase 2 positively settled policy in the same authority. It
                // cannot repair/reseed an absent bundle or a missing catalog.
                cloudsync_engine::workspace_policy_state::require_route_policy(&w,&Self::s3_policy_owner(&w)?,route)?;
                let key=resolve_master_key(route,None);
                let adapter=std::sync::Arc::new(P6SessionCatalogAdapter::open_receipted_route(store.clone(),route.clone(),&w.state,key.clone(),false,&catalog.0,&catalog.1)?);
                promoted_catalog=Some(catalog);
                receipted_attachment=Some(DirectS3RouteAttachment{config:route.clone(),master_key:key,adapter,cached_qualification:None,last_report:None});
            }
            if family.is_some()&&receipted_attachment.is_none(){
                cloudsync_engine::workspace_policy_state::settle_route_policy(&w,&Self::s3_policy_owner(&w)?,route,||{
                    use crate::direct_s3_processor_route::{DirectS3DurableCatalogAdapter,P6SessionCatalogAdapter};
                    ensure!(route.binding==selection_binding&&route.destination_digest==blake3::hash(config.destination_fingerprint()?.as_bytes()).to_hex().as_str(),
                        "the Pack/Split route belongs to another workspace or destination; nothing was changed");
                    P6SessionCatalogAdapter::new(store.clone(),route.clone(),&w.state,None)?.list_committed().map(drop)
                })?;
            }
        }
        #[cfg(windows)] ensure!(promoted_receipt.is_none()||receipted_attachment.is_some(),"promoted Direct route metadata missing or disabled; no Raw fallback");
        #[cfg(windows)]
        let enrolled_fresh_catalog=if family.is_some()&&receipted_attachment.is_none(){cloudsync_engine::external_config_edit_native::has_registered_route_enrollment(&w)?}else{false};
        #[cfg(not(windows))]
        let enrolled_fresh_catalog=false;
        let s3_processor_route=match receipted_attachment{
            Some(a)=>Some(a),
            None=>crate::direct_s3_processor_route::DirectS3RouteAttachment::load_default_if_enabled_checked(&store,&w.state,None,family.is_some(),enrolled_fresh_catalog,|route|{
                ensure!(mode==DirectMode::OneWay,"Direct S3 Pack/Split route requires ordinary Direct OneWay workspace mode");
                if family.is_some(){
                    cloudsync_engine::workspace_policy_state::require_route_policy(&w,&Self::s3_policy_owner(&w)?,route)?;
                    #[cfg(windows)]
                    if enrolled_fresh_catalog{
                        let dest:String=db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0))?;
                        let scope=cloudsync_engine::direct_initial_layout::authenticated_owner_scope(&db.epoch()?,&dest,&owner)?;
                        cloudsync_engine::external_config_edit_native::require_registered_route_catalog(&w,route,&scope)?;
                    }
                }
                Ok(())
            })?,
        };
        #[cfg(windows)]
        if family.is_some()&&route_present.is_none(){cloudsync_engine::external_config_edit_native::require_no_missing_route_enrollment(&w)?;}
        let transforms=if s3_processor_route.is_none(){
            cloudsync_base::storage_transforms::WorkspaceTransforms::from_config(&config.options,&config.credentials)?
        }else{None};
        let reloader=cloudsync_base::storage_transforms::TransformReloader::new(w.state.clone(),None);
        Ok(Self{#[cfg(windows)] browse_invalidation:None,key_gate:Default::default(),#[cfg(windows)] management_requested:None,#[cfg(windows)] management_due_ms:None,#[cfg(windows)] initial_layout,#[cfg(windows)] promoted_catalog,#[cfg(windows)] initial_promotion_hold:false,review:Default::default(),w,registered_family:None,#[cfg(windows)] admitted_config:None,db,store,owner,#[cfg(windows)] local_update_owner,mode,bidir_opts:None,check_remote,delete_remote,selection_binding,s3_processor_route,reloader,badges:cloudsync_base::storage_transforms::ExplorerBadgeCache::default(),badges_dirty:true,empty_file_guard:std::sync::Mutex::new(cloudsync_base::empty_file_policy::EmptyFileUploadGuard::new()),transforms,summary_cache:None,registered_route_activation_hold:AtomicBool::new(false),mutated_in_pass:AtomicBool::new(false),#[cfg(test)] last_summary_reused:false,#[cfg(test)] publication_before_commit:None})
    }
    pub(crate) fn registration_paths(&self)->Result<(&Path,&Path)>{self.w.verify()?;Ok((&self.w.root,&self.w.state))}
    #[cfg(windows)]
    #[inline]
    fn consume_original_before_dispatch(&mut self)->Result<()>{
        // Retain one in-memory witness from the actual exclusive owner's open.
        // After the single CAS, subsequent files/passes have no extra metadata IO.
        if let Some(mark)=self.initial_layout.as_ref(){
            cloudsync_engine::direct_initial_layout::consume_before_ordinary(&self.w,mark)?;
            self.initial_layout=None;
        }
        Ok(())
    }
    pub fn set_storage_config_path(&mut self, path: std::path::PathBuf) {
        self.reloader.set_storage_path(path);
    }

    fn verify_runtime_config(&self,config:&Config)->Result<()>{
        self.verify_runtime_config_with(config,|verified,w,cfg|verified.verify_workspace(w,cfg))
    }
    fn verify_runtime_config_with(&self,config:&Config,
        verify:impl FnOnce(&cloudsync_engine::processor_family_gate::VerifiedProcessorFamily,&Workspace,&Config)->Result<()>)->Result<()>{
        let checked=(||->Result<()>{
            config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
            self.w.verify()?;
            if let Some(v)=self.registered_family.as_ref(){verify(v,&self.w,config)?;}
            let fingerprint:String=self.db.db.query_row("SELECT value FROM meta WHERE key='direct_storage'",[],|r|r.get(0))?;
            let destination:String=self.db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0))?;
            ensure!(fingerprint==config.fingerprint()?&&destination==config.destination_fingerprint()?,"Direct actual destination or configuration changed");
            Ok(())
        })();
        checked.context(DirectFamilyRouteHold)
    }
    pub fn load_transforms_from_storage(&mut self, storage: &Path, config: &Config) -> Result<()> {
        self.verify_runtime_config(config)?;
        self.reloader.set_storage_path_verified(storage.to_path_buf(),config)
            .context(DirectFamilyRouteHold)?;
        if self.s3_processor_route.is_some() {
            // The registered explicit Pack runtime retains its actual config
            // for read-only owner observation, not ordinary mutation policy.
            // Active history or recycling is still refused, by the pass itself.
            #[cfg(windows)]
            if self.registered_family.is_some(){self.admitted_config=Some(config.clone());self.refresh_management_request()?;}
            return Ok(());
        }
        self.transforms = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            Some(storage),
            &config.backend,
            &config.options,
            &config.credentials,
        )?;
        self.key_gate.reset();
        if let Err(error)=self.check_encryption_key(){
            if cloudsync_base::content_key_check::is_mismatch(&error){return Err(error);}
            // The first pass checks again and, like every pass, is retried.
            eprintln!("Direct encryption key not checked yet; nothing is transferred before that: {error:#}");
        }
        #[cfg(windows)]
        if self.registered_family.is_some(){self.admitted_config=Some(config.clone());self.refresh_management_request()?;}
        self.badges.clear();
        self.badges_dirty = true;
        Ok(())
    }

    #[cfg(windows)]
    fn publish_preprocessor_badges(&mut self) {
        if !self.badges_dirty && !self.mutated_in_pass.load(Ordering::Relaxed) {
            return;
        }
        if !cloudsync_engine::cloud::owned_root(&self.w.root).unwrap_or(false) {
            return;
        }
        self.badges_dirty = false;
        let Ok(rules) = self.read_rules() else {
            return;
        };
        let is_bidir = self.mode == DirectMode::Bidirectional;
        let sql = if is_bidir {
            "SELECT d.path,d.kind,t.codec FROM direct_bidirectional_baseline_v1 d LEFT JOIN direct_bidirectional_transform_v1 t ON t.path=d.path"
        } else {
            "SELECT d.path,json_extract(d.entry,'$.kind'),t.codec FROM direct_files d LEFT JOIN direct_oneway_transform_v1 t ON t.path=d.path"
        };
        let Ok(mut stmt) = self.db.db.prepare(sql) else {
            return;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<String>>(1)?,
                r.get::<_, Option<String>>(2)?,
            ))
        }) else {
            return;
        };
        let rows: Vec<_> = rows.flatten().collect();
        drop(stmt);
        for (rel, kind, codec) in rows {
            let Ok(full) = self.w.path(&rel) else {
                continue;
            };
            if rules.excludes(&rel) {
                self.badges.update(&full, 0);
                continue;
            }
            let mask = if let Some(route) = self.s3_processor_route.as_ref() {
                let probe = if kind.as_deref() == Some("dir") {
                    format!("{rel}/__badge_probe__")
                } else {
                    rel.clone()
                };
                route
                    .config
                    .policy
                    .resolve(&route.config.binding, &probe, true, true)
                    .ok()
                    .map(|eff| {
                        let split = route
                            .config
                            .split
                            .resolve(&route.config.binding, &probe)
                            .unwrap_or(cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off);
                        let m = cloudsync_engine::workspace_policy_binding::mask_from_policy_and_split(eff, split);
                        if kind.as_deref() != Some("dir") && wps365_sdk::transform::is_high_entropy_extension(&rel) {
                            m & !cloudsync_base::storage_transforms::BADGE_COMPRESS
                        } else {
                            m
                        }
                    })
                    .unwrap_or(0)
            } else if kind.as_deref() == Some("dir") {
                self.transforms
                    .as_ref()
                    .and_then(|t| t.policy().resolve_directory(&rel).ok())
                    .map(|eff| cloudsync_base::storage_transforms::mask_from_effective(eff, false, false, false))
                    .unwrap_or(0)
            } else {
                cloudsync_base::storage_transforms::mask_from_codec_for_path(&rel, codec.as_deref(), false, false, false)
            };
            self.badges.update(&full, mask);
        }
    }

    fn reload_transforms_if_changed(&mut self) -> Result<()> {
        let Some(prepared) = self.reloader.prepare_reload().context(DirectFamilyRouteHold)? else {
            return Ok(());
        };
        let cfg = &prepared.config;
        self.verify_runtime_config(cfg)?;
        if self.s3_processor_route.is_some() {
            // The active Pack/Split route has its own authoritative policy.
            // Never acknowledge a candidate ordinary recipe that did not apply.
            return Ok(());
        }
        let storage_path = self.reloader.storage_path().map(Path::to_path_buf);
        let next = cloudsync_base::storage_transforms::WorkspaceTransforms::from_config_with_context(
            storage_path.as_deref(),
            &cfg.backend,
            &cfg.options,
            &cfg.credentials,
        )?;
        self.admit_encryption_key(next.as_ref())?;
        self.transforms = next;
        self.badges.clear();
        self.badges_dirty = true;
        #[cfg(windows)]
        if self.registered_family.is_some(){self.admitted_config=Some(cfg.clone());self.refresh_management_request()?;}
        self.reloader.confirm_reload(prepared);
        eprintln!("Direct transparent preprocessor policy hot-reloaded.");
        Ok(())
    }

    fn reconcile_due_oneway_transforms(&self) -> Result<()> {
        #[cfg(windows)] if self.management_requested==Some(true){return Ok(())}
        if self.mode != DirectMode::OneWay || self.s3_processor_route.is_some() {
            return Ok(());
        }
        let jobs = cloudsync_base::storage_transforms::PreprocessorReconcileQueue::due_jobs(&self.w.state)?;
        if jobs.is_empty() {
            return Ok(());
        }
        let rules = self.read_rules()?;
        let mut q = self.db.db.prepare(
            "SELECT d.path,d.entry,t.codec FROM direct_files d LEFT JOIN direct_oneway_transform_v1 t ON t.path=d.path WHERE json_extract(d.entry,'$.kind')='file'",
        )?;
        let rows = q
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(q);
        for (p, entry_json, recorded_codec) in rows {
            if rules.excludes(&p) {
                continue;
            }
            if !jobs.iter().any(|j| cloudsync_base::storage_transforms::job_matches_file(j, &p)) {
                continue;
            }
            let desired = self
                .transforms
                .as_ref()
                .and_then(|t| t.codec_tag_for_path(&p).ok())
                .unwrap_or("plain");
            if !cloudsync_base::storage_transforms::codec_mismatch(recorded_codec.as_deref(), desired) {
                continue;
            }
            let old: Entry = serde_json::from_str(&entry_json)?;
            if !old.exists() {
                continue;
            }
            let Ok(cur) = self.w.inspect(&p, None, true) else { continue };
            if cur.kind == "file" {
                self.apply_measured_inner(&p, &cur, &old, &rules, None, true)?;
            }
        }
        cloudsync_base::storage_transforms::PreprocessorReconcileQueue::complete_jobs(&self.w.state, &jobs)?;
        Ok(())
    }
    pub fn selection_binding(&self)->&cloudsync_base::allow_roots::Binding{&self.selection_binding}
    pub fn epoch(&self)->Result<String>{self.db.epoch()}
    pub fn destination_fingerprint(&self)->Result<String>{
        Ok(self.db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0))?)
    }
    pub fn qualify_s3_pack_split_backend(&self,label:&str)->crate::remote_store::direct_s3_pack_split::DirectBackendMatrixRow{
        crate::remote_store::direct_s3_pack_split::qualify_direct_pack_split_store(&self.store,label)
    }
    /// The stored policy of a registered workspace is the authority; the route
    /// file is checked against it before every pass.
    fn require_current_s3_policy(&self)->Result<()>{
        match &self.s3_processor_route{
            Some(route) if self.registered_family.is_some()=>cloudsync_engine::workspace_policy_state::require_route_policy(&self.w,&Self::s3_policy_owner(&self.w)?,&route.config),
            _=>Ok(()),
        }
    }
    fn s3_policy_owner(w:&Workspace)->Result<cloudsync_base::allow_roots::Binding>{
        #[cfg(windows)]{cloudsync_engine::workspace_policy_binding::workspace_explorer_policy_binding(&w.root,&w.state)}
        // The same directory identity the registration of the workspace holds.
        #[cfg(not(windows))]{
            let id=|dir:&Path|Ok::<_,anyhow::Error>(blake3::hash(cloudsync_engine::processor_family_gate::full_directory_identity(dir)?.as_bytes()).to_hex().to_string());
            cloudsync_base::allow_roots::Binding::new("cloudsync-workspace",&id(&w.state)?,&id(&w.root)?).map_err(|e|anyhow::anyhow!("invalid workspace policy binding: {e:?}"))
        }
    }
    fn owned_s3_policy_projection(w:&Workspace)->Result<(cloudsync_engine::workspace_policy_state::ExplorerProcessorPolicyConfig,cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2)>{
        w.require_exclusive_owner()?;w.verify()?;
        let binding=Self::s3_policy_owner(w)?;
        let(policy,split)=cloudsync_engine::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;
        let policy=policy.context("owned processor policy absent; explicit policy enrollment required")?;
        let split=split.context("owned split policy absent; explicit policy migration required")?;
        w.verify()?;Ok((policy,split))
    }
    fn require_exact_s3_policy_projection(route:&crate::direct_s3_processor_route::DirectS3RouteConfig,
        policy:&cloudsync_engine::workspace_policy_state::ExplorerProcessorPolicyConfig,split:&cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2)->Result<()>{
        ensure!(route.matches_stored(&policy.policy,Some(split)),"the Pack/Split route and the stored policy of this workspace differ; nothing was changed");
        Ok(())
    }
    /// Explicit first enrollment only. A merely empty rebuilt index is
    /// never authority to change an existing ordinary destination layout.
    #[cfg(windows)]
    fn fresh_s3_layout_absence(&self,owner:&DirectRemoteManagementOwner<'_>,selection_revision:u64)->Result<String>{
        ensure!(owner.verified().was_fresh_enrollment()&&self.s3_processor_route.is_none()&&self.mode==DirectMode::OneWay,
            "existing Direct layout requires separately qualified migration");
        self.w.require_exclusive_owner()?;self.w.verify()?;
        ensure!(self.db.epoch()?==owner.epoch()&&self.destination_fingerprint()?==owner.destination()
            &&self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"Direct owner changed");
        direct_s3_publication::gate(&self.db.db)?;
        direct_recycle_ordinary_gate(&self.db.db)?;direct_webdav_move::gate(&self.db.db)?;
        // Exact known initial schema. Unknown tables/records are evidence, even
        // if the ordinary file index happens to be empty.
        let empty_tables=["entries","changes","receipts","groups","dirty_groups","client_entries","activity",
          "client_operations","move_receipts","content_manifests","content_chunks","content_paths","snapshot_symbols",
          "history","client_pending","client_cache_requests","client_cloud_remark","client_scan_deferred","client_move_origins",
          "range_leaves","range_branches","range_dirty","direct_files","direct_dirty","direct_protected_missing",
          "direct_retained_remote_dirs","direct_delete_identity","direct_oneway_transform_v1"];
        let db=&self.db.db;
        let tables=db.prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")?
            .query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(tables.len()==empty_tables.len()+4&&tables.iter().all(|n|empty_tables.contains(&n.as_str())
            ||matches!(n.as_str(),"meta"|"history_checkpoints"|"client_totals"|"usage")),"unknown Direct index schema; layout retained");
        for t in empty_tables{
            ensure!(!db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM {t})"),[],|r|r.get::<_,bool>(0))?,"Direct prior index evidence retained");
        }
        let meta=db.prepare("SELECT key,value FROM meta ORDER BY key")?.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?
          .collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(meta.iter().all(|(k,v)| match k.as_str(){
            "root"|"root_identity"|"epoch"|"direct_storage"|"direct_destination"|"direct_ca_trust"=>!v.is_empty(),
            "history_checkpoint_version"|"usage_version"|"content_catalog"|"sketch_version"|"client_disk_plan"|"client_totals_version"|"range_tree_v1"=>v=="1",
            _=>false,
        }),"unknown prior Direct index metadata retained");
        let checkpoints=db.prepare("SELECT seq,hash FROM history_checkpoints")?.query_map([],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(checkpoints.len()==1&&checkpoints[0].0==0&&cloudsync_base::model::valid_hash(&checkpoints[0].1)
            &&db.query_row("SELECT COUNT(*)=1 AND SUM(CASE WHEN id=1 AND files=0 AND bytes=0 THEN 1 ELSE 0 END)=1 FROM client_totals",[],|r|r.get::<_,bool>(0))?
            &&db.query_row("SELECT COUNT(*)=1 AND SUM(CASE WHEN id=1 AND bytes=0 THEN 1 ELSE 0 END)=1 FROM usage",[],|r|r.get::<_,bool>(0))?,
            "Direct index is not positively unused");
        let local_selection=cloudsync_base::allow_roots::LocalPolicyStore::open(self.w.state.clone(),self.selection_binding.clone())
            .map_err(|e|anyhow::anyhow!("Direct selection state: {e:?}"))?;
        let selected=local_selection.load().map_err(|e|anyhow::anyhow!("Direct selection policy: {e:?}"))?;
        ensure!(selected.revision()==selection_revision,"Direct selection changed");
        let mut root=self.store.list("")?;root.sort();
        let mut control=self.store.list(".cloudsync-direct")?;control.sort();
        ensure!(root==[".cloudsync-direct"]&&control==[OWNER,".cloudsync-direct/write.lock"],"Direct destination is not positively unused; existing data retained");
        Ok(blake3::hash(&serde_json::to_vec(&("CS/P6/fresh-direct-layout/v1",owner.config_scope(),owner.epoch(),
            owner.destination(),self.selection_binding.clone(),selection_revision,selected,meta,checkpoints,root,control))?).to_hex().to_string())
    }
    #[cfg(windows)]
    fn begin_registered_route_activation(&self)->Result<()>{
        ensure!(self.registered_family.is_some()&&self.s3_processor_route.is_none(),"registered first route attempt unavailable");
        ensure!(self.registered_route_activation_hold.compare_exchange(false,true,Ordering::Relaxed,Ordering::Relaxed).is_ok(),
            "registered Direct route activation already held");
        Ok(())
    }
    pub fn enable_s3_processor_route(&mut self,mut request:crate::direct_s3_processor_route::DirectS3RouteEnableRequest)->Result<crate::direct_s3_processor_route::DirectS3RouteConfig>{
        ensure!(!self.registered_route_activation_hold.load(Ordering::Relaxed),"registered Direct route activation held; reopen exact owner before proceeding");
        use crate::direct_s3_processor_route::{DirectS3DurableCatalogAdapter,DirectS3RouteAttachment,DirectS3RouteRuntimeStatus,P6SessionCatalogAdapter,Admission,resolve_master_key};
        ensure!(self.mode==DirectMode::OneWay,"Direct S3 Pack/Split opt-in requires ordinary Direct workspace mode");
        #[cfg(windows)] ensure!(self.promoted_catalog.is_none(),"promoted route changes require its actual live owner policy CAS");
        let prior=crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(&self.w.state)?;
        // Existing route continuation and explicitly fresh bootstrap keep their
        // established contract. Later activation of an ordinary registered owner
        // requires a live owner promotion and its one-time phase-2 receipt; never
        // qualify by empty index or silently repurpose this shell entry.
        if prior.is_none(){
            if let Some(verified)=self.registered_family.as_ref(){
                ensure!(verified.was_fresh_enrollment(),"later Pack/Split activation requires explicit qualified live owner promotion");
                #[cfg(windows)] ensure!(self.initial_layout.is_none(),"ordinary original layout requires its live owner promotion receipt");
            }
        }
        let qual=self.qualify_s3_pack_split_backend("direct-s3-route-enable");
        ensure!(qual.support.remote_pack_split_enabled(),"Direct S3 Pack/Split opt-in rejected (0 Raw fallback): backend '{}' unsupported: {:?}",qual.backend_scheme,qual.support);
        let sel_store=cloudsync_base::allow_roots::LocalPolicyStore::open(self.w.state.clone(),self.selection_binding.clone())
            .map_err(|e|anyhow::anyhow!("Direct selection state: {e:?}"))?;
        let sel_policy=sel_store.load().map_err(|e|anyhow::anyhow!("Direct selection policy: {e:?}"))?;
        ensure!(sel_policy.revision()==request.expected_selection_revision,"Direct selection revision mismatch (live {}, expected {})",sel_policy.revision(),request.expected_selection_revision);
        let dest=self.destination_fingerprint()?;
        if let Some(prior)=prior.as_ref(){
            prior.continue_into(&self.selection_binding,&dest,&mut request)?;
        }
        let mut cfg=request.build_config(&self.selection_binding,&dest)?;
        let resolved_key=resolve_master_key(&cfg,request.master_key_override);
        #[cfg(windows)]
        let fresh_seeded_owner=if self.registered_family.is_some()&&prior.is_none(){
            let owner_binding=Self::s3_policy_owner(&self.w)?;
            let (p,s)=cloudsync_engine::workspace_policy_state::inspect_owned_pair_readonly(&self.w,&owner_binding)?;
            p.is_some()||s.is_some()
        }else{false};
        #[cfg(not(windows))]
        let fresh_seeded_owner=false;
        let (adapter,committed)=if fresh_seeded_owner{
            #[cfg(windows)]{
                let owner=self.observe_actual_direct_owner()?;
                ensure!(owner.verified().was_fresh_enrollment(),"prior Direct workspace requires separately qualified initial layout migration");
                let writer=self.store.lock(".cloudsync-direct/write.lock")?;
                let actual=Self::owned_s3_policy_projection(&self.w)?;
                ensure!(cfg.key_params.is_some()&&resolved_key.as_deref().is_some_and(|k|!k.is_empty()&&k.len()<=1024),
                    "fresh authenticated processor catalog key unavailable");
                let (next,split)=cloudsync_engine::workspace_policy_state::draft_fresh_route_projection(&actual.0,&actual.1,&cfg.policy,&cfg.split,true)?;
                cfg.policy=next.policy.project_for_binding(&cfg.binding);
                cfg.split=split.project_for_binding(&cfg.binding);
                cfg.expected_policy_revision=cfg.policy.revision();
                cfg.expected_split_revision=cfg.split.revision();
                Self::require_exact_s3_policy_projection(&cfg,&next,&split)?;
                let check=||{writer.verify()?;self.fresh_s3_layout_absence(&owner,cfg.expected_selection_revision)};
                // Once external metadata publication could begin, an error
                // must never let this still-live object run its old Raw path.
                self.begin_registered_route_activation()?;
                cloudsync_engine::external_config_edit_native::publish_owned_fresh_route(&self.w,owner.verified(),owner.storage(),owner.config(),
                    owner.config_scope(),&cfg,&actual.0,&actual.1,&next,&split,check,
                    crate::direct_s3_processor_route::P6SessionCatalogAdapter::initial_empty_catalog_bytes)?;
                writer.release()?;
                let adapter=std::sync::Arc::new(P6SessionCatalogAdapter::reopen_registered_catalog_root(self.store.clone(),cfg.clone(),&self.w.state,resolved_key.clone(),true)?);
                let committed=adapter.list_committed()?;
                (adapter,committed)
            }
            #[cfg(not(windows))]{unreachable!()}
        }else{
            let stored=if self.registered_family.is_some(){
                let owner=Self::s3_policy_owner(&self.w)?;
                let (seen,generation)=cloudsync_engine::workspace_policy_state::prepare_route_policy(&self.w,&owner,&mut cfg)?;
                generation.map(|g|(owner,seen,g))
            }else{None};
            #[cfg(windows)]
            let strict_catalog=if self.registered_family.is_some()&&prior.is_some(){
                let enrolled=cloudsync_engine::external_config_edit_native::has_registered_route_enrollment(&self.w)?;
                if enrolled{
                    let owner=self.observe_actual_direct_owner()?;
                    cloudsync_engine::external_config_edit_native::require_registered_route_catalog(&self.w,&cfg,owner.config_scope())?;
                }
                enrolled
            }else{false};
            #[cfg(not(windows))]
            let strict_catalog=false;
            let adapter=std::sync::Arc::new(if strict_catalog{
                P6SessionCatalogAdapter::reopen_registered_catalog_root(self.store.clone(),cfg.clone(),&self.w.state,resolved_key.clone(),true)?
            }else{
                P6SessionCatalogAdapter::new_with_qualified(self.store.clone(),cfg.clone(),&self.w.state,resolved_key.clone(),true)?
            });
            let committed=adapter.list_committed()
                .context("packed files of an earlier Pack/Split route exist here, but its identity is no longer stored; nothing was changed")?;
            // Policy first: interrupted in between, the route is simply not enabled
            // yet and enabling it again completes both.
            if let Some((owner,seen,generation))=stored{cloudsync_engine::workspace_policy_state::store_route_policy(&self.w,&owner,&cfg,&seen,generation)?;}
            cfg.save_atomic(&self.w.state)?;
            (adapter,committed)
        };
        let status=DirectS3RouteRuntimeStatus{
            schema:1,
            enrolled:true,
            admission:Admission::ExplicitOptIn,
            binding:Some(cfg.binding.clone()),
            repo_id:Some(cfg.repo_id.clone()),
            expected_selection_revision:Some(cfg.expected_selection_revision),
            expected_policy_revision:Some(cfg.expected_policy_revision),
            expected_split_revision:Some(cfg.expected_split_revision),
            qualification:Some(qual.clone()),
            unresolved_hold:None,
            committed_count:committed.len(),
            committed_records:committed,
            last_pass:None,
            raw_fallback_count:0,
        };
        adapter.record_runtime_status(&status)?;
        self.s3_processor_route=Some(DirectS3RouteAttachment{
            config:cfg.clone(),
            master_key:resolved_key,
            adapter,
            cached_qualification:Some(qual),
            last_report:None,
        });
        self.registered_route_activation_hold.store(false,Ordering::Relaxed);
        Ok(cfg)
    }
    pub fn attach_s3_processor_route(&mut self,attachment:crate::direct_s3_processor_route::DirectS3RouteAttachment)->Result<()>{
        ensure!(self.mode==DirectMode::OneWay,"Direct S3 Pack/Split attachment requires ordinary Direct workspace mode");
        attachment.config.validate()?;
        ensure!(self.registered_family.is_none(),"registered Direct route must be attached by its actual owner enrollment/reopen");
        self.s3_processor_route=Some(attachment);
        Ok(())
    }
    fn route_adapter(&self,config:crate::direct_s3_processor_route::DirectS3RouteConfig,key:Option<String>,prequalified:bool)->Result<crate::direct_s3_processor_route::P6SessionCatalogAdapter>{
        use crate::direct_s3_processor_route::P6SessionCatalogAdapter;
        #[cfg(windows)] if let Some((root,acl))=self.promoted_catalog.as_ref(){
            return P6SessionCatalogAdapter::open_receipted_route(self.store.clone(),config,&self.w.state,key,prequalified,root,acl)
        }
        #[cfg(windows)]
        if self.registered_family.is_some()&&cloudsync_engine::external_config_edit_native::has_registered_route_enrollment(&self.w)?{
            let owner=self.observe_actual_direct_owner()?;
            cloudsync_engine::external_config_edit_native::require_registered_route_catalog(&self.w,&config,owner.config_scope())?;
            return P6SessionCatalogAdapter::reopen_registered_catalog_root(self.store.clone(),config,&self.w.state,key,prequalified)
        }
        P6SessionCatalogAdapter::new_with_qualified(self.store.clone(),config,&self.w.state,key,prequalified)
    }
    pub fn set_s3_processor_route_master_key(&mut self,master_key:Option<String>)->Result<()>{
        ensure!(!self.registered_route_activation_hold.load(Ordering::Relaxed),"registered Direct route activation held; reopen exact owner");
        if let Some(att)=self.s3_processor_route.as_ref(){
            let key=crate::direct_s3_processor_route::resolve_master_key(&att.config,master_key);
            let adapter=std::sync::Arc::new(self.route_adapter(att.config.clone(),key.clone(),false)?);
            if let Some(att)=self.s3_processor_route.as_mut(){att.master_key=key;att.adapter=adapter;}
        }
        Ok(())
    }
    /// Explicit read-only registered status. Offline reports local
    /// persisted evidence only; online additionally reads actual owner marker.
    pub(crate) fn inspect_registered_s3_route_status(w:&Workspace,config:&Config,store:Option<&Store>,
        master_key:Option<String>)->Result<crate::direct_s3_processor_route::DirectS3RouteRuntimeStatus>{
        #[cfg(windows)]{
            use crate::direct_s3_processor_route::{DirectS3RouteConfig,inspect_workspace_route_status_with_config};
            w.verify()?;
            let Some(route)=DirectS3RouteConfig::load_if_present(&w.state)?else{
                cloudsync_engine::external_config_edit_native::require_no_missing_route_enrollment(w)?;
                return inspect_workspace_route_status_with_config(&w.state,store,None,true)
            };
            ensure!(route.enabled,"registered Direct route disabled without qualified layout transition");
            let(epoch,dest)=Index::inspect_direct_status_noncreating(w,|db|{
                let epoch=db.epoch()?;
                let dest:String=db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0))?;
                Ok((epoch,dest))
            })?;
            ensure!(dest==config.destination_fingerprint()?&&route.destination_digest==model::digest(dest.as_bytes()),
                "registered Direct route status destination differs");
            let root_identity=model::digest(format!("{}\0{dest}",w.root.display()).as_bytes());
            let selection=cloudsync_base::allow_roots::Binding::new("direct",&epoch,&root_identity)
                .map_err(|e|anyhow::anyhow!("invalid Direct status selection binding: {e:?}"))?;
            ensure!(route.binding==selection,"registered Direct route status index owner differs");
            let binding=cloudsync_engine::workspace_policy_binding::workspace_explorer_policy_binding(&w.root,&w.state)?;
            let(p,s)=cloudsync_engine::workspace_policy_state::inspect_owned_pair_readonly(w,&binding)?;
            Self::require_exact_s3_policy_projection(&route,&p.context("registered route policy absent")?,&s.context("registered route split absent")?)?;
            let expected=serde_json::to_vec(&serde_json::json!({"version":1,"workspace":&epoch}))?;
            if let Some(store)=store{
                ensure!(store.direct_owner_marker_matches(OWNER,&expected)?,"registered Direct route remote owner differs");
            }
            let scope=Self::direct_authenticated_scope(&epoch,&dest,&expected)?;
            let enrolled_fresh_catalog=cloudsync_engine::external_config_edit_native::has_registered_route_enrollment(w)?;
            if enrolled_fresh_catalog{
                cloudsync_engine::external_config_edit_native::require_registered_route_catalog(w,&route,&scope)?;
            }
            let mut status=inspect_workspace_route_status_with_config(&w.state,store,Some(route),enrolled_fresh_catalog)?;
            if store.is_none()&&status.unresolved_hold.is_none(){status.unresolved_hold=Some("offline local catalog snapshot; live Direct owner not observed".into());}
            let _=master_key;w.verify()?;return Ok(status)
        }
        // The index cannot be read here without creating sidecars, so only the
        // stored route, its catalog and the last pass are reported.
        #[cfg(not(windows))]{
            use crate::direct_s3_processor_route::{DirectS3RouteConfig,inspect_workspace_route_status_with_config};
            let _=(config,master_key);w.verify()?;
            inspect_workspace_route_status_with_config(&w.state,store,DirectS3RouteConfig::load_if_present(&w.state)?,false)
        }
    }
    pub fn s3_processor_route_status(&self)->Result<crate::direct_s3_processor_route::DirectS3RouteRuntimeStatus>{
        ensure!(!self.registered_route_activation_hold.load(Ordering::Relaxed),"registered Direct route activation held; status unknown until owner reopen");
        if let Some(att)=self.s3_processor_route.as_ref(){
            if let Some(saved)=att.adapter.load_runtime_status()?{
                return Ok(saved);
            }
        }
        crate::direct_s3_processor_route::inspect_workspace_route_status(&self.w.state,Some(&self.store),self.s3_processor_route.as_ref().and_then(|a|a.master_key.clone()))
    }
    pub fn last_s3_processor_route_report(&self)->Option<&crate::direct_s3_processor_route::DirectS3RoutePassReport>{
        self.s3_processor_route.as_ref().and_then(|a|a.last_report.as_ref())
    }
    /// Finds the packs that only long superseded generations name. With `apply`
    /// they are removed under the destination lock; older versions of files, and
    /// files deleted before `keep`, can then no longer be restored.
    pub fn prune_s3_packs(&self,keep:Duration,apply:bool,master_key_override:Option<String>)->Result<crate::remote_store::direct_s3_pack_split::PackPruneReport>{
        if apply{cloudsync_formats::immutable_pack::require_pack_gc_authority(None)?;}
        let att=self.s3_processor_route.as_ref().context("Direct S3 Pack/Split route is not enabled on this workspace")?;
        let adapter=self.route_adapter(att.config.clone(),master_key_override.or_else(||att.master_key.clone()),false)?;
        let local=std::time::SystemTime::now();
        if !apply{return adapter.prune_packs(keep,local,false,&||Ok(()))}
        let writer=self.store.lock(".cloudsync-direct/write.lock")?;
        let check=||->Result<()>{
            self.w.verify()?;writer.verify()?;
            ensure!(self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"remote destination changed");Ok(())
        };
        let report=crate::remote_store::direct_s3_pack_split::confirmed_time(local,writer.stored_at())
            .and_then(|now|adapter.prune_packs(keep,now,true,&check));
        // What was removed has to be reported even if the release fails.
        let released=writer.release();
        let mut report=report?;
        report.lock_not_released=released.err().map(|e|format!("{e:#}"));
        Ok(report)
    }
    pub fn cold_read_s3_routed_file(&self,relative_path:&str,output_path:&Path,master_key_override:Option<&str>)->Result<crate::direct_s3_processor_route::ColdReadVerificationReceipt>{
        let canonical=relative_path.to_lowercase();
        let att=self.s3_processor_route.as_ref().context("Direct S3 Pack/Split route is not enabled on this workspace")?;
        let record=att.adapter.lookup_committed(&canonical)?.with_context(||format!("no committed Direct S3 Pack/Split record for '{relative_path}'"))?;
        if let Some(override_key)=master_key_override{
            let prequalified=att.cached_qualification.as_ref().is_some_and(|q|q.support.remote_pack_split_enabled());
            let adapter=self.route_adapter(att.config.clone(),Some(override_key.to_owned()),prequalified)?;
            return crate::direct_s3_processor_route::DirectS3DurableCatalogAdapter::cold_read_committed(&adapter,&record,output_path);
        }
        att.adapter.cold_read_committed(&record,output_path)
    }
    fn read_rules(&self)->Result<Rules>{
        let store=cloudsync_base::allow_roots::LocalPolicyStore::open(self.w.state.clone(),self.selection_binding.clone())
            .map_err(|e|anyhow::anyhow!("Direct selection state: {e:?}"))?;
        let policy=store.load().map_err(|e|anyhow::anyhow!("Direct selection policy: {e:?}"))?;
        let rules=Rules::read(&self.w.state)?.with_selection_policy(&policy);
        Ok(rules)
    }
    fn remote_path(p:&str)->String{format!("files/{p}")}
    #[inline]
    fn remote_file_path(p:&str)->Result<String>{cloudsync_base::extension_rules::ordinary_files_namespace_path(p)}
    fn logical_file_from_remote(raw:&str)->Result<String>{
        let (parent,leaf)=match raw.rsplit_once('/'){Some((d,f))=>(d,f),None=>("",raw)};
        let logical=cloudsync_base::extension_rules::project_leaf(leaf,false,None)?;
        Ok(if parent.is_empty(){logical.to_owned()}else{format!("{parent}/{logical}")})
    }
    fn direct_publish_timing(phase:&str,done:usize,planned:usize,started:std::time::Instant,build:u128,publish:u128,ack:u128){
        // Opt-in bounded diagnostics; diagnostic I/O failure does not change publication or acknowledgement.
        use std::io::Write;
        let _=writeln!(std::io::stderr().lock(),"DIRECT TIMING phase={phase} done={done} planned={planned} wall_us={} build_us={build} publish_us={publish} ack_us={ack}",started.elapsed().as_micros());
    }
    fn publish_indexes(&self,phase:&str,timing:bool)->Result<()>{
        let start=timing.then(std::time::Instant::now);
        let shards:Vec<i64>=self.db.db.prepare("SELECT shard FROM direct_dirty ORDER BY shard")?.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let planned=shards.len();
        let (mut build,mut publish,mut ack)=(0u128,0u128,0u128);
        if let Some(t)=start{Self::direct_publish_timing(phase,0,planned,t,build,publish,ack);}
        for (i,shard) in shards.into_iter().enumerate(){
            let begin=timing.then(std::time::Instant::now);
            let tmp=tempfile::NamedTempFile::new_in(&self.w.work)?;
            {
                let mut db=Connection::open(tmp.path())?;
                // Compact a freshly built, small non-SFTP shard only. Preserve
                // the existing bucket name/schema/owner and dirty protocol.
                // Do not change backend history or any pending SFTP
                // byte-identity evidence. Existing clean shards stay untouched.
                if !self.store.is_sftp()&&small_direct_shard_layout(&self.db.db,shard){
                    db.execute_batch("PRAGMA page_size=2048;")?;
                    ensure!(db.query_row("PRAGMA page_size",[],|r|r.get::<_,i64>(0))?==2048,"small shard page size was not applied");
                }
                db.execute_batch("PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;")?;
                let t=db.transaction()?;
                t.execute_batch("CREATE TABLE files(path TEXT PRIMARY KEY,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
                t.execute("INSERT INTO metadata VALUES('owner',?1)",[std::str::from_utf8(&self.owner)?])?;
                copy_direct_shard_rows(&self.db.db,&t,shard)?;
                t.commit()?;
            }
            if let Some(t)=begin{build+=t.elapsed().as_micros();}
            let begin=timing.then(std::time::Instant::now);
            self.mutated_in_pass.store(true,Ordering::Relaxed);
            self.publish_owned_index(&format!(".cloudsync-direct/index/{shard:02x}.sqlite"),tmp.path())?;
            if let Some(t)=begin{publish+=t.elapsed().as_micros();}
            let begin=timing.then(std::time::Instant::now);
            self.db.db.execute("DELETE FROM direct_dirty WHERE shard=?1",[shard])?;
            if let Some(t)=begin{ack+=t.elapsed().as_micros();}
            if let Some(t)=start{
                if (i+1)%8==0||i+1==planned {Self::direct_publish_timing(phase,i+1,planned,t,build,publish,ack);}
            }
        }
        Ok(())
    }
    fn verify_remote(&self)->Result<()>{
        let mut q=self.db.db.prepare("SELECT d.path,d.stamp,t.wire_size FROM direct_files d LEFT JOIN direct_oneway_transform_v1 t ON t.path=d.path WHERE json_extract(d.entry,'$.kind')='file' AND NOT cloudsync_excluded(d.path) ORDER BY d.path")?;
        let mut rows=q.query([])?;
        while let Some(r)=rows.next()?{
            let p:String=r.get(0)?;
            let mut old:Stat=serde_json::from_str(&r.get::<_,String>(1)?)?;
            if let Some(wire_size)=r.get::<_,Option<i64>>(2)?{
                old.size=u64::try_from(wire_size).context("invalid stored wire_size")?;
            }
            ensure!(old.modified.is_some(),"remote backend does not expose file mtime");
            ensure!(self.store.stat(&Self::remote_file_path(&p)?)?.as_ref()==Some(&old),"remote file changed externally: {p}");
        }
        Ok(())
    }
    fn load_oneway_transform(&self,p:&str)->Result<Option<(String,cloudsync_base::ordinary_file::Identity)>>{
        let row:Option<(String,i64,String)>=self.db.db.query_row(
            "SELECT codec,wire_size,wire_digest FROM direct_oneway_transform_v1 WHERE path=?1",[p],
            |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        Ok(row.map(|(codec,sz,digest)|(codec,cloudsync_base::ordinary_file::Identity{size:u64::try_from(sz).unwrap_or(0),digest})))
    }
    fn hash_staged_iocp(path:&Path,expected_len:u64)->Result<cloudsync_base::ordinary_file::Identity>{
        let f=File::open(path)?;
        let mut reader=cloudsync_transfer_io::file::Reader::new(&f,0)?;
        cloudsync_base::ordinary_file::copy_checked(&mut reader,&mut std::io::sink(),expected_len)
    }
    // Legacy test and destructive type-replacement preflight must prove exact
    // bytes before removing the existing remote directory. Ordinary upload
    // reads content only during transport (prepared transform proof is an
    // independent protocol requirement), never an extra verification pass.
    #[cfg(test)]
    fn verified_source(&self,p:&str,e:&Entry)->Result<DirectUploadInput>{
        self.source_for_upload(p,e,true).map_err(|error|{
            if cloudsync_base::upload_source::is_deferred(error.as_ref()){anyhow::anyhow!("local file changed during copy: {p}")}else{error}
        })
    }
    fn source_for_upload(&self,p:&str,e:&Entry,prehash:bool)->Result<DirectUploadInput>{
        if let Some((_,bytes,strm_entry))=cloudsync_base::links::read_symlink_strm_for_rel(&self.w.root,p)?{
            ensure!(strm_entry.size==e.size&&strm_entry.hash==e.hash,"local symlink projection changed during copy: {p}");
            let tmp=tempfile::NamedTempFile::new_in(&self.w.work)?;
            let mut output=cloudsync_transfer_io::file::Writer::new(tmp.as_file(),0)?;
            output.write_all(&bytes)?;
            output.flush()?;
            drop(output);
            return DirectUploadInput::generated(tmp);
        }
        let source=DirectUploadInput::ordinary(&self.w.path(p)?,&self.w.root)?;
        if source.held.len()!=e.size||!e.file_key.is_empty()&&source.held.legacy_file_key()!=e.file_key||
            e.modified!=0&&source.held.modified_ns()!=e.modified{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
        if !prehash{return Ok(source)}
        // This is the pre-dispatch admission (also protects directory type
        // replacements), not a retained copy. Publication itself rechecks
        // streamed bytes before commit because other apps may still write.
        source.held.verify_expected_entry(e)?;
        Ok(source)
    }

    fn protected_missing(&self,path:&str)->Result<bool>{
        Ok(self.db.db.prepare_cached(DIRECT_PROTECTED_PATH_QUERY)?.query_row([path],|r|r.get(0))?)
    }
    /// Plan only known, selected objects; reject a protected or unknown
    /// descendant before mutating a directory. The actual deletion then
    /// walks the verified baseline deepest-first, never recursive delete.
    fn remove_selected_directory(&self,p:&str,old:&Entry,rules:&Rules)->Result<bool>{
        use std::collections::{BTreeMap,BTreeSet};
        let lo=format!("{p}/");let hi=format!("{p}0");
        let mut known=BTreeMap::from([(p.to_owned(),old.clone())]);
        {
            let mut q=self.db.db.prepare_cached(DIRECT_DIRECTORY_PLAN_QUERY)?;
            let mut rows=q.query(params![lo,hi])?;
            while let Some(row)=rows.next()?{
                let child:String=row.get(0)?;
                if rules.excludes(&child)||row.get::<_,bool>(2)?{return Ok(false)}
                ensure!(known.len()<100_000,"remote directory deletion plan exceeds safe limit: {p}");
                let entry:Entry=serde_json::from_str(&row.get::<_,String>(1)?)?;
                ensure!(model::valid_path(&child)&&matches!(entry.kind.as_str(),"file"|"dir"),"invalid direct directory baseline");
                known.insert(child,entry);
            }
        }
        // Refuse a namespace operation where the provider cannot guarantee
        // that removal of an empty directory is not recursive.
        if !self.store.direct_nonrecursive_remove_supported(){
            self.db.db.execute("INSERT INTO direct_retained_remote_dirs(path,reason) VALUES(?1,'atomic-empty-collection-unavailable') ON CONFLICT(path) DO UPDATE SET reason=excluded.reason",[p])?;
            println!("SYNC RETAINED {{\"reason\":\"atomic-empty-collection-unavailable\"}}");return Ok(false)
        }
        let mut todo=vec![p.to_owned()];let mut seen=BTreeSet::new();
        while let Some(dir)=todo.pop(){
            ensure!(seen.insert(dir.clone())&&seen.len()<100_000,"invalid or excessive remote directory listing");
            let dest=Self::remote_path(&dir);
            if self.store.stat(&dest)?.is_some_and(|s|s.file){return Ok(false)}
            for (child,is_dir) in self.store.direct_list_children(&dest)?{
                let raw_logical=child.strip_prefix("files/").context("remote directory listing outside direct namespace")?;
                let logical_owned=if is_dir{raw_logical.to_owned()}else{Self::logical_file_from_remote(raw_logical)?};
                let logical=logical_owned.as_str();
                let Some(entry)=known.get(logical)else{return Ok(false)}; // unowned external object
                if rules.excludes(logical)||self.protected_missing(logical)?||is_dir!=(entry.kind=="dir"){return Ok(false)}
                if is_dir{todo.push(logical.to_owned());}
            }
        }
        let mut ordered=known.into_iter().collect::<Vec<_>>();
        ordered.sort_by(|(a,_),(b,_)|b.matches('/').count().cmp(&a.matches('/').count()).then_with(||b.cmp(a)));
        // Prepare every ordinary file before the first mutation. A late
        // divergent child cannot allow an earlier sibling to be removed.
        // Bound retained native handles; very large/unqualified plans HOLD.
        let mut prepared=Vec::new();let mut handles=0usize;
        for (path,entry) in &ordered {
            if entry.kind=="file" {
                if let Some(lease)=self.prepare_delete_owned_file(&Self::remote_file_path(path)?,entry)?{
                    handles=handles.checked_add(lease.held_handles()).context("Direct delete handle limit")?;
                    ensure!(handles<=4096,"Direct directory delete exceeds safe identity preflight handle limit");
                    prepared.push(lease);
                }
            }
        }
        for lease in prepared{lease.commit()?;}
        // Each removal is identity-bound, not an atomic subtree transaction.
        // Release file/ancestor leases first; only remove empty directories.
        for (path,entry) in ordered{
            match entry.kind.as_str(){
                "file"=>{},
                "dir"=>self.store.direct_remove_empty_dir(&Self::remote_path(&path))?,
                _=>anyhow::bail!("invalid direct directory baseline"),
            }
        }
        Ok(true)
    }
    fn retain_missing_directory(&self,p:&str)->Result<()>{
        self.db.db.execute("INSERT OR IGNORE INTO direct_protected_missing VALUES(?1)",[p])?;
        self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
        Ok(())
    }
    #[cfg(test)]
    fn apply(&self,p:&str,e:&Entry,old:&Entry,rules:&Rules)->Result<()>{self.apply_measured(p,e,old,rules,None)}
    fn apply_measured(&self,p:&str,e:&Entry,old:&Entry,rules:&Rules,gap:Option<&mut ApplyGap>)->Result<()>{
        self.apply_measured_inner(p,e,old,rules,gap,false)
    }
    fn apply_measured_inner(&self,p:&str,e:&Entry,old:&Entry,rules:&Rules,mut gap:Option<&mut ApplyGap>,force_reupload:bool)->Result<()>{
        let dest=if e.kind=="file"{Self::remote_file_path(p)?}else{Self::remote_path(p)};
        if self.mode.discovers(){
            ensure!(!p.split('/').any(|part|part.to_ascii_lowercase().starts_with(".cloudsync-upload-")),"reserved Direct stage name");
            ensure!(!old.exists()&&e.exists(),"Direct additions conflict (edit or deletion): {p}");
            ensure!(self.store.stat_dir_or_file(&dest)?.is_none(),"Direct additions destination occupied: {p}");
        }
        let type_changed=old.exists()&&e.exists()&&old.kind!=e.kind;
        // A type replacement removes the old remote entry only when deletion
        // propagation is explicitly enabled; otherwise the administrator must
        // resolve the existing remote path first.
        // WebDAV directory replacement is not yet a qualified transaction:
        // removing descendants before a file MOVE could lose the old tree.
        ensure!(!(self.store.is_webdav()&&type_changed&&old.kind=="dir"),
            "Direct WebDAV directory-to-file type change unresolved; preserve remote directory and resolve explicitly: {p}");
        ensure!(!(self.store.is_s3()&&type_changed&&old.kind=="dir"),
            "Direct S3 directory-to-file change is not a qualified publication transaction: {p}");
        if type_changed{ensure!(self.delete_remote,"remote path type changed: {p}");}
        let mut publication=None;
        let mut webdav_attempt=None;
        let mut s3_attempt=None;
        let mut webdav_published=None;
        let mut progress=None;
        let mut wire_meta:Option<(String,cloudsync_base::ordinary_file::Identity)>=None;
        let prior_wire=self.load_oneway_transform(p)?;
        let stamp=if e.kind=="file"{
            if type_changed&&old.kind=="file"{self.delete_owned_file(&dest,old)?;}
            if !old.same(e) || force_reupload{
                // Reject an unsupported authenticated Direct route before
                // any type-replacement directory mutation.
                ensure!(!self.store.is_webdav()||self.store.direct_webdav_supported(),"Direct WebDAV MOVE scope unavailable; preserve remote versions");
                let mut at=gap.is_some().then(std::time::Instant::now);
                let mut src=self.source_for_upload(p,e,type_changed&&old.kind=="dir")?;
                let mut wire_entry=e.clone();
                if self.s3_processor_route.is_none(){
                    if let Some(tx)=&self.transforms{
                        if let Some((codec,wire_id))=src.prepare_wire(tx,p,e)?{
                            ensure!(self.store.is_s3()||self.store.is_webdav()||matches!(&self.store,Store::Local(_)|Store::Ftp(_)),
                                "Direct prepared wire route unavailable; retain source and remote predecessor");
                            wire_entry=Entry{kind:"file".into(),size:wire_id.size,hash:wire_id.digest.clone(),..e.clone()};
                            wire_meta=Some((codec,wire_id));
                        }
                    }
                }
                // The single-target S3 PUT already needs a bounded payload
                // buffer. Consume and verify it once, before remote observation
                // or arming. Do not prehash multipart or transformed sources.
                let prepared_small_s3=if self.store.is_s3()&&src.wire.is_none(){
                    let expected=cloudsync_base::ordinary_file::Identity{size:wire_entry.size,digest:wire_entry.hash.clone()};
                    self.store.prepare_direct_s3_small(&dest,src.held.clone(),&expected,self.mode.discovers())?
                }else{None};
                if let Some(gap)=gap.as_deref_mut(){gap.verify_us+=gap_lap(&mut at);}
                // Only pending HTTP publications pay for a full predecessor
                // read, even with the optional pass-wide Stat scan disabled.
                // This detects existing divergence, not a race after the read.
                if self.store.is_webdav()||self.store.is_s3(){
                    if old.exists(){
                        ensure!(old.kind=="file"&&old.valid(),"invalid Direct HTTP file baseline: {p}");
                        let (exp_size,exp_digest)=prior_wire.as_ref().map(|(_,id)|(id.size,id.digest.as_str())).unwrap_or((old.size,old.hash.as_str()));
                        let actual=self.store.copy_full_checked(&dest,exp_size,&mut std::io::sink())
                            .with_context(||format!("Direct cannot verify previous remote file: {p}"))?;
                        ensure!(actual.digest==exp_digest,"Direct remote content conflict: {p}");
                    }else{
                        ensure!(self.store.stat(&dest)?.is_none(),"Direct remote create conflict: {p}");
                    }
                }
                // Ordinary Local replacements previously trusted the optional stat
                // scan and could overwrite a pre-existing same-stat peer edit.
                // Check only the pending file predecessor, not every remote file.
                // As with the HTTP check, this detects existing divergence; it
                // is not an atomic conditional replacement or reverse-sync proof.
                // FTP/FTPS verified upload stages do not qualify the previous
                // destination. Observe file replacements and first creates
                // even when the optional pass-wide Stat scan is disabled.
                // Existing explicit directory-to-file removal is a separate
                // path with its existing deletion guard; do not reclassify it.
                let published=if (matches!(&self.store,Store::Local(_))&&old.kind=="file")
                    ||(matches!(&self.store,Store::Ftp(_))&&(old.kind=="file"||!old.exists())){
                    let check_old=if let Some((_,id))=&prior_wire{
                        Entry{kind:"file".into(),size:id.size,hash:id.digest.clone(),..old.clone()}
                    }else{old.clone()};
                    already_published(self.mode,&self.store,&dest,&check_old,&wire_entry,p)?
                }else{false};
                // Keep the verified staged bytes alive before removing the old
                // remote directory. Failed source verification must not mutate it.
                if type_changed&&old.kind=="dir"{
                    ensure!(self.remove_selected_directory(p,old,rules)?,"remote directory contains retained or unverified data; resolve type change explicitly: {p}");
                    at=gap.is_some().then(std::time::Instant::now);
                }
                progress=Some(cloudsync_base::transfer::FileProgress::start(&self.w.root,p,true,wire_entry.size,Some(&e.file_key)));
                if published{src.held.verify_expected_entry(e)?;}
                else if self.store.is_webdav(){
                    self.mutated_in_pass.store(true,Ordering::Relaxed);
                    let expected=cloudsync_base::ordinary_file::Identity{size:wire_entry.size,digest:wire_entry.hash.clone()};
                    let stage=if let Some(wire)=src.wire.take(){
                        self.store.direct_webdav_stage_wire(&dest,&src.held,&expected,!self.mode.discovers(),Box::new(wire))?
                    }else{self.store.direct_webdav_stage_checked(&dest,&src.held,&expected,!self.mode.discovers())?};
                    src.held.verify_unchanged()?;
                    let (attempt,published)=self.store.direct_webdav_finish(stage,|w|direct_webdav_move::begin_with_wire(&self.db.db,p,old,e,&wire_entry,w))?;
                    webdav_attempt=Some(attempt);webdav_published=Some(published);
                }else if let Some(prepared)=prepared_small_s3{
                    // The prepared body owns the exact checked source and bytes.
                    // Its last local check precedes durable arm. Dispatch and
                    // independent readback below remain covered by that witness.
                    s3_attempt=Some(prepared.publish(||{
                        let attempt=direct_s3_publication::begin_with_wire(&self.db.db,p,&dest,old,e,&wire_entry,force_reupload,&self.owner)?;
                        self.mutated_in_pass.store(true,Ordering::Relaxed);
                        Ok(attempt)
                    })?);
                }else{
                    self.mutated_in_pass.store(true,Ordering::Relaxed);
                    if self.store.is_s3(){
                        // Local source verification above is pre-dispatch.
                        // Once armed even a crash before the first write is HOLD.
                        if self.mode.discovers(){self.store.qualify_s3_addition(wire_entry.size)?;}
                        s3_attempt=Some(direct_s3_publication::begin_with_wire(&self.db.db,p,&dest,old,e,&wire_entry,force_reupload,&self.owner)?);
                    }
                    if self.mode.discovers()&&self.store.is_s3(){
                        let expected=cloudsync_base::ordinary_file::Identity{size:wire_entry.size,digest:wire_entry.hash.clone()};
                        if let Some(wire)=src.wire.as_mut(){self.store.create_s3_addition_wire(&dest,&src.held,&expected,wire)?;}else{self.store.create_s3_addition_checked(&dest,&src.held,&expected)?;}
                    }else{
                        let old_wire=if let Some((_,id))=&prior_wire{
                            Entry{kind:"file".into(),size:id.size,hash:id.digest.clone(),..old.clone()}
                        }else{old.clone()};
                        publication=self.publish_owned_file(&dest,&mut src,&old_wire,&wire_entry,e,&Default::default(),progress.as_mut())?;
                    }
                }
                if let Some(gap)=gap.as_deref_mut(){gap.publish_us+=gap_lap(&mut at);gap.verified_files+=1;}
                let mut at=gap.is_some().then(std::time::Instant::now);
                let s=if let Some(lease)=publication.as_ref(){
                    let expected=cloudsync_base::ordinary_file::Identity{size:wire_entry.size,digest:wire_entry.hash.clone()};
                    lease.baseline_stamp(&expected)?
                }else if let Some(published)=webdav_published.as_ref(){published.stamp.clone()}
                else if self.store.is_s3(){
                    // Only a freshly published Direct S3 file requires this full
                    // readback. Failure returns before any baseline/pending commit.
                    let expected=cloudsync_base::ordinary_file::Identity{size:wire_entry.size,digest:wire_entry.hash.clone()};
                    self.store.direct_s3_published_stamp(&dest,&expected)?
                }
                else if matches!(&self.store,Store::Ftp(_)){
                    // Stage verification predates the server rename; independently
                    // verify the final target before the pending/baseline SQL.
                    verified_ftp_published_stamp(&self.store,&dest,&wire_entry,p)?
                }
                else{self.store.stat(&dest)?.context("uploaded file missing")?};
                if let Some(gap)=gap.as_deref_mut(){gap.stat_us+=gap_lap(&mut at);}
                ensure!(s.file&&s.size==wire_entry.size,"uploaded file length mismatch");
                s
            }else{
                let mut at=gap.is_some().then(std::time::Instant::now);
                let s=self.store.stat(&dest)?.context("uploaded file missing")?;
                let expected_size=prior_wire.as_ref().map(|(_,id)|id.size).unwrap_or(e.size);
                if let Some(gap)=gap.as_deref_mut(){gap.stat_us+=gap_lap(&mut at);}
                ensure!(s.file&&s.size==expected_size,"uploaded file length mismatch");
                wire_meta=prior_wire;
                s
            }
        }else if e.kind=="dir"{
            if type_changed&&old.kind=="file"{self.mutated_in_pass.store(true,Ordering::Relaxed);self.delete_owned_file(&dest,old)?;}
            self.mutated_in_pass.store(true,Ordering::Relaxed);
            self.store.mkdir(&dest)?;
            Stat{file:false,size:0,modified:None}
        }else{
            if old.exists(){
                if !self.delete_remote{
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
                    return Ok(())
                }
                match old.kind.as_str(){
                    "file"=>{
                        if !self.store.direct_identity_delete_supported(){
                            // S3/WebDAV/SFTP/FTP lack qualified identity-bound
                            // file deletion in one-way Direct mode: retain the
                            // remote object safely instead of stranding
                            // `client_pending` and blocking subsequent files.
                            self.retain_missing_directory(p)?;
                            sync_protocol::emit_provider_notice(
                                "direct",
                                "remote_delete_retained",
                                &serde_json::json!({"path":p,"reason":"identity-bound-delete-unavailable"}),
                            );
                            return Ok(());
                        }
                        self.mutated_in_pass.store(true,Ordering::Relaxed);
                        self.delete_owned_file(&dest,old)?;
                    }
                    "dir"=>{self.mutated_in_pass.store(true,Ordering::Relaxed);if !self.remove_selected_directory(p,old,rules)?{self.retain_missing_directory(p)?;return Ok(())}},
                    _=>anyhow::bail!("invalid direct baseline entry kind: {p}"),
                }
            }
            Stat{file:false,size:0,modified:None}
        };
        self.commit_publication(p,e,old,stamp,wire_meta,publication,webdav_published,webdav_attempt,s3_attempt,gap)?;
        if let Some(progress)=progress {progress.complete();}
        Ok(())
    }
    #[allow(clippy::too_many_arguments)]
    fn commit_publication(&self,p:&str,e:&Entry,old:&Entry,stamp:Stat,
        wire_meta:Option<(String,cloudsync_base::ordinary_file::Identity)>,
        publication:Option<crate::remote_store::DirectPublishedLease>,
        webdav_published:Option<crate::remote_store::DirectWebdavPublished>,
        webdav_attempt:Option<direct_webdav_move::Attempt>,
        s3_attempt:Option<direct_s3_publication::Attempt>,gap:Option<&mut ApplyGap>)->Result<()>{
        self.commit_publication_with_activity(p,e,old,stamp,wire_meta,publication,webdav_published,webdav_attempt,s3_attempt,gap,"upload")
    }
    #[allow(clippy::too_many_arguments)]
    fn commit_publication_with_activity(&self,p:&str,e:&Entry,old:&Entry,stamp:Stat,
        wire_meta:Option<(String,cloudsync_base::ordinary_file::Identity)>,
        publication:Option<crate::remote_store::DirectPublishedLease>,
        webdav_published:Option<crate::remote_store::DirectWebdavPublished>,
        webdav_attempt:Option<direct_webdav_move::Attempt>,
        s3_attempt:Option<direct_s3_publication::Attempt>,mut gap:Option<&mut ApplyGap>,file_activity:&str)->Result<()>{
        // Keep the actual publication lease, including its ancestor handles,
        // through the exact baseline transaction. No path stat after release.
        // Existing unqualified update publication keeps no deletion token.
        let physical=publication.as_ref().map(|p|p.physical().map(str::to_owned)).transpose()?;
        let shard=model::prefix(p) as i64;
        // Removing or replacing a baseline directory removes every baseline row
        // below it too; their remote objects were just removed recursively.
        let clear_subtree=self.delete_remote&&old.kind=="dir"&&old.kind!=e.kind;
        if let Some(published)=webdav_published.as_ref(){self.store.verify_direct_webdav_published(published)?;}
        let mut at=gap.is_some().then(std::time::Instant::now);
        let t=self.db.db.unchecked_transaction()?;
        if let Some(attempt)=webdav_attempt.as_ref(){attempt.verify_before_commit(&t)?;}
        if let Some(attempt)=s3_attempt.as_ref(){attempt.verify_before_commit(&t,&self.owner)?;}
        if clear_subtree{
            let lo=format!("{p}/");let hi=format!("{p}0");
            t.execute("INSERT OR IGNORE INTO direct_dirty SELECT DISTINCT shard FROM direct_files WHERE path>=?1 AND path<?2",[&lo,&hi])?;
            t.execute("DELETE FROM direct_files WHERE path>=?1 AND path<?2",[&lo,&hi])?;
            t.execute("DELETE FROM direct_delete_identity WHERE path>=?1 AND path<?2",[&lo,&hi])?;
            t.execute("DELETE FROM direct_oneway_transform_v1 WHERE path>=?1 AND path<?2",[&lo,&hi])?;
            t.execute("DELETE FROM client_pending WHERE path>=?1 AND path<?2",[&lo,&hi])?;
        }
        if e.exists(){
            t.execute("INSERT INTO direct_files VALUES(?1,?2,?3,?4) ON CONFLICT(path) DO UPDATE SET entry=excluded.entry,stamp=excluded.stamp",params![p,shard,serde_json::to_string(&e.wire())?,serde_json::to_string(&stamp)?])?;
        }else{t.execute("DELETE FROM direct_files WHERE path=?1",[p])?;}
        if let Some((codec,wire_id))=wire_meta.as_ref(){
            let sz=i64::try_from(wire_id.size).context("wire size overflow")?;
            t.execute("INSERT INTO direct_oneway_transform_v1 VALUES(?1,?2,?3,?4) ON CONFLICT(path) DO UPDATE SET codec=excluded.codec,wire_size=excluded.wire_size,wire_digest=excluded.wire_digest",params![p,codec,sz,wire_id.digest])?;
        }else{
            t.execute("DELETE FROM direct_oneway_transform_v1 WHERE path=?1",[p])?;
        }
        if let Some(physical)=physical{
            t.execute("INSERT INTO direct_delete_identity VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET physical=excluded.physical",params![p,physical])?;
        }else{
            t.execute("DELETE FROM direct_delete_identity WHERE path=?1",[p])?;
        }
        t.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)",[shard])?;
        t.execute("DELETE FROM client_pending WHERE path=?1",[p])?;
        #[cfg(test)]
        if let (Some(probe),Some(lease))=(&self.publication_before_commit,publication.as_ref()){probe(lease)?;}
        if let Some(lease)=publication.as_ref(){
            let expected=wire_meta.as_ref().map(|(_,id)|id.clone()).unwrap_or_else(||cloudsync_base::ordinary_file::Identity{size:e.size,digest:e.hash.clone()});
            ensure!(lease.baseline_stamp(&expected)?==stamp,"Direct held publication changed before baseline commit");
        }
        if let Some(attempt)=webdav_attempt.as_ref(){attempt.retire(&t)?;}
        if let Some(attempt)=s3_attempt.as_ref(){attempt.retire(&t,&stamp)?;}
        t.commit()?;
        // Even SQLite commit must run while the verified file is not replaceable.
        drop(publication);
        if e.kind=="file"{
            sync_protocol::emit_activity(p,file_activity,ItemKind::File,e.size,now_unix_secs());
        }else if e.kind=="dir"{
            sync_protocol::emit_activity(p,"create",ItemKind::Dir,0,now_unix_secs());
        }else if old.exists(){
            let kind=if old.kind=="dir"{ItemKind::Dir}else{ItemKind::File};
            sync_protocol::emit_activity(p,"delete",kind,old.size,now_unix_secs());
        }
        if let Some(gap)=gap.as_deref_mut(){gap.commit_us+=gap_lap(&mut at);gap.commit_calls+=1;}
        Ok(())
    }
    pub fn sync(&mut self,force:bool)->Result<()>{
        let result=self.sync_with_journal_boundary(force,false);
        self.classify_publication_result(result)
    }
    fn classify_publication_result(&self,result:Result<()>)->Result<()>{
        // Publication can fail after arming in several layers, including
        // final readback or the baseline transaction. Consult durable state,
        // never error strings. If WebDAV state cannot be read, stop too.
        if result.is_err()&&self.store.is_webdav(){
            direct_webdav_move::gate(&self.db.db).map_err(|_|direct_webdav_move::Hold)?;
        }
        if result.is_err()&&self.store.is_s3(){
            direct_s3_publication::gate(&self.db.db).map_err(|_|direct_s3_publication::Hold)?;
        }
        result
    }
    fn sync_with_journal_boundary(&mut self,force:bool,verify_boundary:bool)->Result<()>{
        ensure!(!self.registered_route_activation_hold.load(Ordering::Relaxed),"registered Direct route activation held; no Raw fallback");
        #[cfg(windows)] ensure!(!self.initial_promotion_hold,"initial layout promotion outcome unknown; ordinary dispatch held; reopen and inspect");
        if self.registered_family.is_some()&&self.s3_processor_route.is_none(){
            ensure!(crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(&self.w.state)?.is_none(),
                "registered Direct Pack/Split route is disabled; re-enable it before syncing (no Raw fallback)");
        }
        self.check_encryption_key()?;
        self.mutated_in_pass.store(false,Ordering::Relaxed);
        // Take the prior cache now: any early error invalidates it.
        let prior_summary=self.summary_cache.take();
        #[cfg(test)] {self.last_summary_reused=false;}
        let summary_start=summary_read_stamp(&self.db.db);
        let mut summary_may_have_applied=false;
        sync_protocol::emit_sync_start();
        let caps=self.file_capabilities();
        caps.publish();
        let phase_gap=matches!(&self.store,Store::Local(_))&&direct_gap_timing_requested();
        let mut at=phase_gap.then(std::time::Instant::now);
        self.w.verify()?;
        let verify_workspace_us=gap_lap(&mut at);
        direct_recycle_ordinary_gate(&self.db.db)?; // before writer lock/pre-shards/observation/pending
        direct_mode_gate(&self.db.db,self.mode)?;
        if self.mode.discovers(){
            ensure!(self.db.db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='direct_reverse_required_v1' AND value=?1)",[self.mode.marker()],|r|r.get::<_,bool>(0))?,"Direct discovery binding missing");
        }
        direct_webdav_move::gate(&self.db.db)?; // before pre-shards and pending observation
        direct_s3_publication::gate(&self.db.db)?; // before lock, rules, pending or provider I/O
        if self.mode==DirectMode::Bidirectional{direct_bidirectional::validate_bidir_persisted_shape(&self.db.db)?;}
        let writer=self.store.lock(".cloudsync-direct/write.lock")?;
        let writer_lock_us=gap_lap(&mut at);
        ensure!(self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"remote destination changed");
        let owner_read_us=gap_lap(&mut at);
        // A recovery/management pass or a dirty shard may issue an ordinary
        // remote mutation even before the first pending user path dispatch.
        // Empty ordinary scans have neither and preserve the original marker.
        #[cfg(windows)] if self.initial_layout.is_some()&&(self.management_requested==Some(true)||
            self.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_dirty)",[],|r|r.get::<_,bool>(0))?){
            self.consume_original_before_dispatch()?;
        }
        #[cfg(windows)]
        let mut management=self.prepare_management_pass(&writer)?;
        #[cfg(windows)] {self.management_due_ms=None;}
        #[cfg(windows)] let force=force||management.as_ref().is_some_and(|m|m.recovered);

        let timing=matches!(&self.store,Store::Local(_))
            &&std::env::var_os("CLOUDSYNC_DIRECT_TIMING").and_then(|x|x.into_string().ok()).as_deref()==Some("1");
        self.publish_indexes("pre-shards",timing)?;
        let pre_shards_us=gap_lap(&mut at); // Inclusive boundary only, not another shard profiler.
        let rules=self.read_rules()?;
        let _shell_results=rules.publish_shell_scope(&self.w.state,None);
        let changed=clientdb::configure_rules(&self.db,&rules)?;
        if self.s3_processor_route.is_some(){
            self.require_current_s3_policy()?;
            crate::direct_s3_processor_route::remove_stale_stages(&self.w.state);
            let (scan_mode,cursor)=journal::plan_client(&self.w,&self.db,Scan::Full(force||changed),!force&&!changed)?;
            let scan_mode=if verify_boundary&&cursor.is_none(){Scan::Full(true)}else{scan_mode};
            clientdb::observe_filtered(&self.w,&self.db,scan_mode,&rules)?;
            journal::save(&self.db,cursor.as_ref())?;
            if changed{clientdb::finish_rules_scan(&self.db)?;}
            let observed_files:Vec<String>={
                let mut q=self.db.db.prepare("SELECT path FROM client_entries WHERE scope=2 AND json_extract(entry,'$.kind')='file' ORDER BY path")?;
                let rows=q.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                let mut qualified=Vec::with_capacity(rows.len());
                for path in rows{if !clientdb::source_deferral_related(&self.db,&path)?{qualified.push(path);}}
                qualified
            };
            let epoch=self.db.epoch()?;
            let dest=self.destination_fingerprint()?;
            let pass_inputs=crate::direct_s3_processor_route::DirectPassInputs{
                workspace_root:&self.w.root,
                state_dir:&self.w.state,
                store:&self.store,
                selection_binding:&self.selection_binding,
                index_epoch:&epoch,
                destination_fingerprint:&dest,
                owner_bytes:&self.owner,
                rules:&rules,
                observed_files:&observed_files,
            };
            let report=crate::direct_s3_processor_route::execute_opted_in_direct_s3_pass(
                self.s3_processor_route.as_mut().unwrap(),
                &pass_inputs,
            )?;
            // The uploads are committed. A removal that fails must not hide them;
            // it is reported after the summary and tried again by the next pass.
            let dropped=crate::direct_s3_processor_route::missing_records(
                self.s3_processor_route.as_ref().unwrap(),&pass_inputs,&report)
                .and_then(|missing|self.settle_missing_packed(missing,changed,&report));
            writer.release().context("Direct S3 Pack/Split route pass committed; writer release not confirmed")?;
            self.review.summary(
                (report.packed_files+report.split_files+report.already_committed_files) as u64,
                0,
                Some(&serde_json::json!({
                    "mode":"direct_s3_pack_split_route",
                    "packed_files":report.packed_files,
                    "split_files":report.split_files,
                    "already_committed_files":report.already_committed_files,
                    "held_singletons":report.held_singletons,
                    "held_other":report.held_other,
                    "raw_fallback_count":report.raw_fallback_count,
                    "dropped_files":dropped.as_ref().map_or(0,Vec::len),
                    "counts_basis":"direct_s3_processor_route"
                })),
            );
            dropped.context("uploads are complete; deleted files still have to leave the current generation")?;
            if clientdb::source_deferrals(&self.db)?{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
            return Ok(());
        }
        if self.mode==DirectMode::Bidirectional{
            self.mutated_in_pass.store(true,Ordering::Relaxed);
            let (applied,conflicts,recovered,sftp_copies)=self.sync_bidirectional_pass(&rules,changed,timing)?;
            let (files,bytes):(u64,u64)=self.db.db.query_row(
                "SELECT COUNT(*),COALESCE(SUM(size),0) FROM direct_bidirectional_baseline_v1 WHERE kind='file'",
                [],|r|Ok((r.get(0)?,r.get(1)?)))?;
            writer.release().context("Direct bidirectional pass committed; writer release not confirmed")?;
            self.review.summary(
                files,
                bytes,
                Some(&serde_json::json!({
                    "bidirectional_applied":applied,
                    "conflicts":conflicts,
                    "recovered_operations":recovered,
                    "sftp_server_copies":sftp_copies,
                    "counts_basis":"direct_bidirectional_baseline_v1",
                    "remote_verification":"bidirectional_full_content_and_conditional_etag"
                })),
            );
            return Ok(());
        }
        if self.mode.discovers(){
            summary_may_have_applied=true;
            self.discover_additions(&rules)?;
        }
        if self.check_remote{self.verify_remote()?;}
        // Excluded rows are deliberately not observed. Remember their
        // missing-state protection before changing or clearing observations.
        self.db.db.execute("INSERT OR IGNORE INTO direct_protected_missing SELECT path FROM direct_files WHERE cloudsync_excluded(path)",[])?;
        let (mode,cursor)=journal::plan_client(&self.w,&self.db,Scan::Full(force||changed||self.mode.discovers()),!force&&!changed&&!self.mode.discovers())?;
        // At start or resume, an unproven journal cannot establish that a
        // same-size/same-mtime file retained its bytes. A readable checkpoint
        // keeps the normal journal path; otherwise verify the scoped tree once.
        let mode=if verify_boundary&&cursor.is_none(){Scan::Full(true)}else{mode};
        let observation_setup_us=gap_lap(&mut at);
        clientdb::observe_filtered(&self.w,&self.db,mode,&rules)?;
        let observe_us=gap_lap(&mut at);
        journal::save(&self.db,cursor.as_ref())?;
        if changed{
            // A rule/scope edit alone must never turn an absent observation
            // into a propagated deletion. Preserve until actually re-seen.
            self.db.db.execute("INSERT OR IGNORE INTO direct_protected_missing SELECT path FROM direct_files f WHERE NOT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=f.path)",[])?;
            clientdb::finish_rules_scan(&self.db)?;
        }
        self.db.db.execute("DELETE FROM direct_protected_missing WHERE NOT cloudsync_excluded(path) AND EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=direct_protected_missing.path)",[])?;
        self.db.db.execute("DELETE FROM direct_retained_remote_dirs WHERE NOT EXISTS(SELECT 1 FROM direct_files f WHERE f.path=direct_retained_remote_dirs.path) OR (NOT cloudsync_excluded(path) AND EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=direct_retained_remote_dirs.path))",[])?;
        if self.delete_remote{
            // Excluded paths retain their remote and baseline versions, so do
            // not requeue them on every pass just to clear them again.
            self.db.db.execute("INSERT OR IGNORE INTO client_pending SELECT path FROM direct_files WHERE NOT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=direct_files.path) AND NOT cloudsync_excluded(direct_files.path) AND NOT EXISTS(SELECT 1 FROM direct_protected_missing p WHERE p.path=direct_files.path)",[])?;
        }
        // Reject a selected directory-to-file conversion before the pending
        // loop can apply any descendant deletion or publication. In particular,
        // this does not rely on a parent row sorting before its children.
        if self.store.is_webdav()||self.store.is_s3(){
            let blocked:Option<String>=self.db.db.query_row(
                "SELECT r.path FROM direct_files r JOIN client_entries l ON l.scope=2 AND l.path=r.path WHERE json_extract(r.entry,'$.kind')='dir' AND json_extract(l.entry,'$.kind')='file' AND NOT cloudsync_excluded(r.path) LIMIT 1",
                [],|row|row.get(0)).optional()?;
            if let Some(p)=blocked{if self.store.is_s3(){anyhow::bail!("Direct S3 directory-to-file change is not a qualified publication transaction: {p}");}anyhow::bail!("Direct WebDAV directory-to-file type change unresolved; preserve remote directory and resolve explicitly: {p}");}
        }
        let queue_setup_us=gap_lap(&mut at);
        let mut apply_gap=phase_gap.then(ApplyGap::default);
        let mut apply_calls=0u64;
        let file_limit=if caps.files&&!phase_gap{cloudsync_base::transfer::limits().files}else{1};
        #[cfg(windows)] let file_limit=if management.is_some(){1}else{file_limit};
        let mut pool=cloudsync_base::transfer::FileBatches::default();
        let mut files=Vec::<(String,Entry,Entry)>::new();
        let scan_deferred=clientdb::source_deferrals(&self.db)?;
        let mut deferred=scan_deferred;
        let mut cursor:Option<String>=None;
        let mut deferred_subtrees=Vec::<String>::new();
        loop{
            let mut q=self.db.db.prepare_cached("SELECT p.path,l.entry,r.entry FROM client_pending p LEFT JOIN client_entries l ON l.scope=2 AND l.path=p.path LEFT JOIN direct_files r ON r.path=p.path WHERE (?1 IS NULL OR p.path>?1) ORDER BY p.path LIMIT ?2")?;
            let rows=q.query_map(params![cursor,PAGE],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            drop(q);
            if rows.is_empty(){break;}
            let mut subtree_may_have_changed=false;
            for(p,l,r)in rows{
                cursor=Some(p.clone());
                let folded=p.to_lowercase();
                if clientdb::source_deferral_related(&self.db,&p)?||
                    deferred_subtrees.iter().any(|parent|folded.starts_with(parent)){continue;}
                // Removing a directory also clears its descendants' pending rows
                // and physical identities. Never replay those stale page entries.
                if subtree_may_have_changed&&!self.db.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM client_pending WHERE path=?1)",[&p],|row|row.get::<_,bool>(0))?{
                    continue;
                }
                if rules.excludes(&p)||self.protected_missing(&p)?{
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;continue;
                }
                let l:Entry=l.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default();
                let r:Entry=r.map(|v|serde_json::from_str(&v)).transpose()?.unwrap_or_default();
                // Incomplete census cannot prove a missing old name; retain
                // absence/type-removal pending rows until a complete pass.
                if scan_deferred&&(!l.exists()&&r.exists()||r.kind=="dir"&&l.kind!="dir"){continue;}
                #[cfg(windows)]
                if let Some(active)=management.as_mut(){
                    // Never enter legacy overwrite/delete after active management
                    // admission. Waiting retains this pending row; healthy other
                    // managed paths continue, no per-file sleep.
                    if l.same(&r)&&r.kind!="file"{
                        self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;continue;
                    }
                    if !l.exists()&&r.exists()&&self.review.active()&&!self.review_mirror_missing(&p,&r)?{
                        self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;continue;
                    }
                    summary_may_have_applied=true;
                    self.consume_original_before_dispatch()?;
                    match active.dispatch(self,&writer,&p,&l,&r,apply_gap.as_mut()){
                        Ok(direct_management_dispatch::ManagedSingleOutcome::WaitingUntil(due))=>{
                            self.management_due_ms=Some(self.management_due_ms.map_or(due,|old|old.min(due)));
                        },
                        Ok(direct_management_dispatch::ManagedSingleOutcome::SourceRescan)=>{deferred=true;},
                        Ok(direct_management_dispatch::ManagedSingleOutcome::Projected)=>{},
                        Err(error) if cloudsync_base::upload_source::is_deferred(error.as_ref())=>{deferred=true;},
                        Err(error)=>return Err(error.context("qualified Direct management operation held")),
                    }
                    continue;
                }
                if l.same(&r){
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;continue;
                }
                if l.kind=="file" && !self.transforms.as_ref().is_some_and(|tx|tx.active_for_path(&p).unwrap_or(true)) && l.size==0 {
                    if let Ok(fp)=self.w.path(&p) {
                        if self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).should_skip_zero_byte_upload(
                            &p,
                            &fp,
                            &l.file_key,
                            0,
                            cloudsync_base::empty_file_policy::EmptyFileUploadSupport::Supported,
                        ) {
                            self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;
                            continue;
                        }
                    }
                }
                if file_limit>1 && l.kind=="file" && (!r.exists()||r.kind=="file") && self.plain_file_batch_eligible(&p)? {
                    #[cfg(windows)] self.consume_original_before_dispatch()?;
                    let key=p.to_lowercase();
                    if files.iter().any(|(prev,_,_)|{
                        let prev=prev.to_lowercase();
                        prev==key || prev.starts_with(&format!("{key}/")) || key.starts_with(&format!("{prev}/"))
                    }){ self.flush_files(&mut pool,&mut files,&rules,&mut deferred)?; }
                    summary_may_have_applied=true;
                    files.push((p,l,r));
                    if files.len()==file_limit{self.flush_files(&mut pool,&mut files,&rules,&mut deferred)?;}
                    continue;
                }
                self.flush_files(&mut pool,&mut files,&rules,&mut deferred)?;
                if self.review.active()&&self.mode==DirectMode::OneWay&&!l.exists()&&r.exists()
                    && !self.review_mirror_missing(&p,&r)? {
                    self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;
                    continue;
                }
                summary_may_have_applied=true;
                #[cfg(windows)] self.consume_original_before_dispatch()?;
                match self.classify_publication_result(self.apply_measured(&p,&l,&r,&rules,apply_gap.as_mut())){
                    Ok(())=>{
                        if l.kind=="file" {
                            if let Ok(fp)=self.w.path(&p) {
                                self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).clear_on_success(&p,&fp);
                            }
                        }
                    },
                    Err(error) if cloudsync_base::upload_source::is_deferred(error.as_ref())=>{
                        deferred=true;
                        if r.kind=="dir"&&l.kind=="file"{deferred_subtrees.push(format!("{}/",p.to_lowercase()));}
                        continue
                    }
                    Err(error) if l.kind=="file" && {
                        let wire_size=if self.transforms.as_ref().is_some_and(|tx|tx.active_for_path(&p).unwrap_or(true)){1}else{l.size};
                        self.w.path(&p).ok().is_some_and(|fp|
                            self.empty_file_guard.lock().unwrap_or_else(|e|e.into_inner()).handle_upload_error(&p,&fp,&l.file_key,wire_size,&error)
                        )
                    }=>{
                        self.db.db.execute("DELETE FROM client_pending WHERE path=?1",[&p])?;
                        continue
                    }
                    Err(error)=>return Err(error)
                }
                subtree_may_have_changed|=self.delete_remote&&r.kind=="dir"&&l.kind!="dir";
                if phase_gap{apply_calls+=1;}
            }
            self.flush_files(&mut pool,&mut files,&rules,&mut deferred)?;
        }
        let pending_loop_us=gap_lap(&mut at);
        #[cfg(windows)] if self.initial_layout.is_some()&&self.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_dirty)",[],|r|r.get::<_,bool>(0))?{
            self.consume_original_before_dispatch()?;
        }
        self.publish_indexes("post-shards",timing)?;
        let post_shards_us=gap_lap(&mut at); // Inclusive boundary only.
        let summary_before_read=summary_read_stamp(&self.db.db);
        let cached=summary_cache_hit(prior_summary,summary_start,summary_before_read,summary_may_have_applied)
            .filter(|_|summary_before_read==summary_read_stamp(&self.db.db));
        let full_summary=||->rusqlite::Result<(u64,u64,bool)>{
            self.db.db.query_row("SELECT COUNT(*),COALESCE(SUM(CAST(json_extract(entry,'$.size') AS INTEGER)),0),COALESCE(SUM(CASE WHEN typeof(json_extract(entry,'$.size'))!='integer' OR json_extract(entry,'$.size')<0 THEN 1 ELSE 0 END),0) FROM direct_files WHERE json_extract(entry,'$.kind')='file'",[],|r|Ok((r.get(0)?,r.get(1)?,r.get::<_,u64>(2)?==0)))
        };
        let retained_count=||->rusqlite::Result<u64>{
            self.db.db.query_row("SELECT COUNT(*) FROM direct_retained_remote_dirs r WHERE r.reason='atomic-empty-collection-unavailable' AND EXISTS(SELECT 1 FROM direct_files f WHERE f.path=r.path)",[],|r|r.get(0))
        };
        let (mut files,mut bytes,known_sizes)=match cached{
            Some((files,bytes))=>(files,bytes,true),
            None=>full_summary()?,
        };
        let mut retained=retained_count()?;
        let mut protected_selected_missing=selected_protected_missing_count(&self.db.db);
        let mut summary_query_us=gap_lap(&mut at);
        writer.release().context("Direct pass committed; writer release not confirmed")?;
        let writer_release_us=gap_lap(&mut at);
        let final_stamp=summary_read_stamp(&self.db.db);
        // If the cached observation cannot be confirmed at the last check,
        // obtain a real query snapshot once. Never emit the old cached result
        // on a known change or failed stamp read; full-query errors propagate.
        if cached.is_some()&&(final_stamp.is_none()||final_stamp!=summary_before_read){
            (files,bytes,_)=full_summary()?;
            retained=retained_count()?;
            protected_selected_missing=selected_protected_missing_count(&self.db.db);
            summary_query_us+=gap_lap(&mut at);
            // Do not cache this fallback: its stamp was unavailable or changed.
        }else if known_sizes {
            if let (Some(before),Some(after))=(summary_before_read,final_stamp){
                if before==after{self.summary_cache=Some(SummaryReadCache{stamp:after,files,bytes});}
            }
        }
        #[cfg(test)] {self.last_summary_reused=cached.is_some()&&final_stamp.is_some()&&final_stamp==summary_before_read;}
        self.review.summary(
            files,
            bytes,
            Some(&serde_json::json!({
                "retained_remote_directories":retained,
                "protected_missing_selected_entries":protected_selected_missing,
                "counts_basis":"direct_index",
                "remote_verification":if self.mode==DirectMode::LocalUpdates{"selected_local_updates_full_content"}else if self.mode.discovers(){"selected_additions_full_content"}else if self.check_remote{"selected_baseline_stat_before_pass"}else{"not_checked"}
            })),
        );
        let summary_output_us=gap_lap(&mut at);
        if let Some(apply)=apply_gap{
            gap_line(format_args!("phase=through-pending verify_workspace_us={verify_workspace_us} writer_lock_us={writer_lock_us} owner_read_us={owner_read_us} pre_shards_us={pre_shards_us} observation_setup_us={observation_setup_us} observe_us={observe_us} queue_setup_us={queue_setup_us} pending_loop_us={pending_loop_us} apply_calls={apply_calls} verified_files={} file_verify_us={} file_publish_us={} published_stat_us={} local_commit_calls={} local_commit_us={}",apply.verified_files,apply.verify_us,apply.publish_us,apply.stat_us,apply.commit_calls,apply.commit_us));
        }
        if at.is_some(){gap_line(format_args!("phase=finish post_shards_us={post_shards_us} summary_query_us={summary_query_us} writer_release_us={writer_release_us} summary_output_us={summary_output_us}"));}
        if deferred{return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into())}
        Ok(())
    }
    fn reconnect_sftp_at_pass_boundary(&mut self,config:&Config)->Result<()>{
        self.verify_runtime_config(config)?;
        direct_mode_gate(&self.db.db,self.mode)?; // verify reverse/legacy mode gate before SFTP reconnect
        self.w.verify()?;
        let original:String=self.db.db.query_row("SELECT value FROM meta WHERE key='direct_storage'",[],|r|r.get(0))?;
        let destination:String=self.db.db.query_row("SELECT value FROM meta WHERE key='direct_destination'",[],|r|r.get(0))?;
        ensure!(original==config.fingerprint()?&&destination==config.destination_fingerprint()?,"SFTP reconnect configuration binding changed");
        let candidate=config.reopen_sftp_direct(&self.store)?;
        ensure!(self.store.same_sftp_binding(&candidate),"SFTP reconnect identity or capabilities changed; reconnect explicitly");
        ensure!(candidate.direct_owner_marker_matches(OWNER,&self.owner)?,"remote destination changed");
        self.store=candidate;
        Ok(())
    }
    // Only the actual observed typed libssh2 socket-send failure is treated as
    // a lost established transport. No matching error strings or SFTP status.
    fn sftp_disconnected(error:&anyhow::Error)->bool{
        error.chain().any(|e|e.downcast_ref::<ssh2::Error>().is_some_and(|e|e.code()==ssh2::ErrorCode::Session(-7)))
    }
    fn sftp_reconnect_transport(error:&anyhow::Error)->bool{
        Self::sftp_disconnected(error)||error.chain().any(|e|e.downcast_ref::<std::io::Error>().is_some_and(|e|matches!(e.kind(),std::io::ErrorKind::ConnectionRefused|std::io::ErrorKind::ConnectionReset|std::io::ErrorKind::TimedOut|std::io::ErrorKind::NotConnected|std::io::ErrorKind::BrokenPipe)))
    }
    fn sftp_identity_rejection(error:&anyhow::Error)->Option<&crate::remote_store::SftpHostIdentityError>{error.downcast_ref::<crate::remote_store::SftpHostIdentityError>()}
    pub fn run(&mut self,interval:Duration)->Result<()>{self.run_internal(interval,None)}
    pub fn run_with_config(&mut self,interval:Duration,config:&Config)->Result<()>{
        self.verify_runtime_config(config)?;
        ensure!(matches!(&self.store,Store::Sftp(_))==(config.backend=="sftp"),"Direct reconnect configuration backend changed");
        self.run_internal(interval,(config.backend=="sftp").then_some(config))
    }
    fn has_local_change_for_scan(&self,scan:Scan)->bool{
        match scan{
            Scan::Unchanged=>false,
            Scan::Full(_)=>true,
            Scan::Paths(paths)=>{
                let Ok(rules)=self.read_rules() else{return true;};
                for (path,_) in paths{
                    if rules.excludes(&path){continue;}
                    let Ok(full)=self.w.path(&path) else{return true;};
                    let saved:Option<String>=self.db.db.query_row(
                        "SELECT entry FROM direct_files WHERE path=?1",[&path],|r|r.get(0)
                    ).optional().ok().flatten();
                    match fs::symlink_metadata(&full){
                        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                            if saved.is_some(){return true;}
                        }
                        Err(_)=>return true,
                        Ok(meta)=>{
                            let Some(saved_json)=saved else{return true;};
                            let Ok(base)=serde_json::from_str::<Entry>(&saved_json) else{return true;};
                            let is_dir=meta.is_dir();
                            if is_dir!=(base.kind=="dir"){return true;}
                            if !is_dir{
                                match self.w.inspect_by_time(&path,&base){
                                    Ok(cur) if base.same(&cur)=>{}
                                    _=>return true,
                                }
                            }
                        }
                    }
                }
                false
            }
        }
    }
    #[cfg(windows)]
    fn observe_remote_management_owner(&self)->Result<DirectRemoteManagementOwner<'_>>{
        // Dedicated packed/split owner catalog is not this ordinary
        // policy scope; never reinterpret its config or history.
        ensure!(self.s3_processor_route.is_none(),"Direct packed policy owner separate");
        self.observe_actual_direct_owner()
    }

    #[cfg(windows)]
    fn direct_authenticated_scope(epoch:&str,destination:&str,owner:&[u8])->Result<String>{
        let mut digest=blake3::Hasher::new();digest.update(b"CS/direct-authenticated-config-owner/v1");
        for v in [epoch.as_bytes(),destination.as_bytes(),owner]{
            digest.update(&u64::try_from(v.len())?.to_le_bytes());digest.update(v);
        }
        Ok(digest.finalize().to_hex().to_string())
    }
    #[cfg(windows)]
    fn observe_actual_direct_owner(&self)->Result<DirectRemoteManagementOwner<'_>>{
        let verified=self.registered_family.as_ref().context("Direct actual registered owner missing")?;
        let storage=self.reloader.storage_path().context("Direct actual configuration path missing")?;
        let config=self.admitted_config.as_ref().context("Direct admitted configuration missing")?;
        self.verify_runtime_config_with(config,|verified,w,cfg|verified.verify_workspace_readonly(w,cfg))?;
        direct_s3_publication::gate(&self.db.db)?;
        let current=Config::read(storage)?;
        ensure!(current.processor_family==config.processor_family&&current.backend==config.backend
            &&current.restic_native_compression==config.restic_native_compression&&current.restic_repository_format==config.restic_repository_format&&current.cloudsync_checksum_compatibility_seed==config.cloudsync_checksum_compatibility_seed&&current.options==config.options
            &&current.credentials==config.credentials,"Direct actual configuration changed; reload first");
        ensure!(self.store.direct_owner_marker_matches(OWNER,&self.owner)?,"Direct remote owner marker changed");
        let epoch=self.db.epoch()?;let destination=self.destination_fingerprint()?;
        // Authentication correlation only, never history root
        // qualification. Reuse current remote owner readback.
        let config_scope=cloudsync_engine::direct_initial_layout::authenticated_owner_scope(&epoch,&destination,&self.owner)?;
        Ok(DirectRemoteManagementOwner{workspace:&self.w,verified,config,store:&self.store,storage,
           owner_marker:&self.owner,epoch,destination,index:&self.db.db,one_way:self.mode==DirectMode::OneWay,config_scope})
    }
    /// Only at an actual safe watcher boundary, and only on a queued request.
    /// The actual Store owner marker/revision is independently checked before
    /// invoking the common policy owner. A backend advertisement never
    /// qualifies history/recycle group mutation.
    #[cfg(windows)]
    fn management_probe_subject(binding:[u8;32],purpose:cloudsync_engine::owner_control_ipc::QualificationPurpose)->Result<[u8;32]>{
        ensure!(binding!=[0;32],"current actual owner probe binding absent");
        let mut h=blake3::Hasher::new_derive_key("CloudSync owner management probe subject v1");
        h.update(&binding);h.update(&serde_json::to_vec(&purpose)?);Ok(*h.finalize().as_bytes())
    }
    #[cfg(windows)]
    fn service_explicit_management_qualification(&self,slot:&mut cloudsync_engine::owner_control_ipc::QualificationPreviewSlot,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->cloudsync_engine::owner_control_ipc::PolicyResult{
        use cloudsync_engine::owner_control_ipc::{PolicyResult,PolicyEditWire,QualificationEditWire,QualificationPurpose};
        use cloudsync_engine::remote_history_transport::{inspect_direct_local_probe_readiness,local::probe::{measure_explicit_owned_scope,ProbePurpose}};
        let PolicyEditWire::Qualification{request}=&command.edit else{return PolicyResult::HeldBeforeAttempt};
        let preview=matches!(request,QualificationEditWire::Preview{..});
        if preview{slot.invalidate();}
        if self.mode!=DirectMode::OneWay||!matches!(&self.store,Store::Local(_))||command.validate_wire().is_err(){slot.invalidate();return PolicyResult::HeldBeforeAttempt}
        // Matching nonce before any lock; then the real existing Direct writer
        // must be held through readiness recheck, durable arm, native probe
        // and post-proof readback. Preview performs no mutation or lock.
        let writer=if preview{None}else{
            if slot.precheck_confirmation(command).is_err(){return PolicyResult::HeldBeforeAttempt}
            match self.store.lock(".cloudsync-direct/write.lock"){Ok(w)=>Some(w),Err(_)=>{slot.invalidate();return PolicyResult::HeldBeforeAttempt}}
        };
        let mut settled_probe=None;
        let response=(||->PolicyResult{
        // Initially only actual ordinary OneWay Local Direct has the measured
        // native transport. Other modes/providers/packed routes never fall
        // back to copy/delete or provider-native recycle.
        let pre=(||->Result<_>{
            ensure!(self.mode==DirectMode::OneWay&&matches!(&self.store,Store::Local(_)),"actual qualified Local ordinary route required");
            let actual=self.observe_remote_management_owner()?;
            let readiness=inspect_direct_local_probe_readiness(&actual)?;
            let config=cloudsync_engine::workspace_policy_binding::qualification_current_owner_seal(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope(),command)?;
            let mut seal=blake3::Hasher::new_derive_key("CloudSync explicit owned capability preview v1");seal.update(&readiness.binding_proof());seal.update(&config);
            Ok((actual,readiness,*seal.finalize().as_bytes()))
        })();
        let Ok((actual,readiness,binding))=pre else{slot.invalidate();return PolicyResult::HeldBeforeAttempt};
        if preview{return match slot.issue(command,binding){Ok(snapshot)=>PolicyResult::QualificationPreviewed{snapshot},Err(_)=>PolicyResult::HeldBeforeAttempt}}
        let Ok(approval)=slot.consume(command,binding)else{return PolicyResult::HeldBeforeAttempt};
        // Gate owns durable arm-before-native-I/O. After entering that call,
        // any error/timeout/drift is unknown; retain evidence, never retry.
        let result=(||->Result<_>{
            ensure!(writer.is_some(),"actual Direct remote writer absent");
            let purpose=match approval.purpose(){QualificationPurpose::HistoryMoveAndArchive{..}=>ProbePurpose::HistoryMoveAndArchive,QualificationPurpose::ManagedRecycle{..}=>ProbePurpose::ManagedRecycle};
            let mut conn=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(actual.workspace(),false)?.context("actual capability state authority unavailable")?;
            let subject=Self::management_probe_subject(approval.binding(),approval.purpose())?;
            let measured=measure_explicit_owned_scope(&mut conn,actual.store(),readiness.scope(),readiness.owner(),readiness.root_id(),readiness.control_parent(),readiness.control_parent_id(),purpose,approval.nonce(),readiness.binding_proof(),subject)?;
            match purpose{ProbePurpose::HistoryMoveAndArchive=>{measured.history()?;},ProbePurpose::ManagedRecycle=>{measured.managed_recycle()?;}}
            drop(conn);drop(readiness);
            let after=self.observe_remote_management_owner()?;
            let readiness=inspect_direct_local_probe_readiness(&after)?;
            let config=cloudsync_engine::workspace_policy_binding::qualification_current_owner_seal(after.workspace(),after.verified(),after.storage(),after.config(),after.config_scope(),command)?;
            let mut seal=blake3::Hasher::new_derive_key("CloudSync explicit owned capability preview v1");seal.update(&readiness.binding_proof());seal.update(&config);
            ensure!(*seal.finalize().as_bytes()==approval.binding(),"owner readiness changed after capability probe");
            settled_probe=Some((subject,measured.proof()));
            Ok(serde_json::json!({"purpose":approval.purpose(),"probe_proof":hex::encode(measured.proof()),"synthetic_probe_qualified":true,"changes_policy":false,"native_provider_qualified":false,"expected_control_generation":command.expected_control_generation,"expected_revision":command.expected_revision,"expected_split_revision":command.expected_split_revision}))
        })();
        match result{Ok(snapshot)=>PolicyResult::QualificationCompleted{snapshot},Err(_)=>PolicyResult::UnknownAfterAttempt}
        })();
        if let Some(writer)=writer{if writer.release().is_err(){return PolicyResult::UnknownAfterAttempt}}
        if let Some((subject,proof))=settled_probe{
            if slot.remember_qualification(subject,proof).is_err(){return PolicyResult::UnknownAfterAttempt}
        }
        response
    }
    #[cfg(windows)]
    fn service_inactive_retention_setting(&self,slot:&mut cloudsync_engine::owner_control_ipc::QualificationPreviewSlot,
        command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->cloudsync_engine::owner_control_ipc::PolicyResult{
        use cloudsync_engine::owner_control_ipc::{PolicyEditWire,ManagementPolicyEditWire,PolicyResult};
        let PolicyEditWire::ManagementPolicy{request}=&command.edit else{return PolicyResult::HeldBeforeAttempt};
        let(change,preview)=match request{
            ManagementPolicyEditWire::Preview{change,..}=>(*change,true),
            ManagementPolicyEditWire::Confirm{change,..}=>(*change,false),
        };
        if !change.is_inactive_retention()||command.validate_wire().is_err()
            ||self.mode!=DirectMode::OneWay||self.s3_processor_route.is_some()||!matches!(&self.store,Store::Local(_)){return PolicyResult::HeldBeforeAttempt}
        if preview{slot.invalidate();}
        let writer=if preview{None}else{
            if slot.precheck_management(command).is_err(){return PolicyResult::HeldBeforeAttempt}
            match self.store.lock(".cloudsync-direct/write.lock"){Ok(w)=>Some(w),Err(_)=>{slot.invalidate();return PolicyResult::HeldBeforeAttempt}}
        };
        let response=(||->PolicyResult{
            let pre=(||->Result<_>{
                let actual=self.observe_remote_management_owner()?;
                let ready=cloudsync_engine::remote_history_transport::inspect_direct_local_probe_readiness(&actual)?;
                ensure!(ready.roots().history().is_none()&&ready.roots().trash().is_none(),"inactive setting requires actual owned-root absence");
                cloudsync_engine::workspace_policy_state::inspect_inactive_retention_evidence(actual.workspace())?;
                let snapshot=cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope())?;
                let revisions=(command.expected_control_generation,command.expected_revision,command.expected_split_revision);
                ensure!(snapshot.revisions()==revisions,"actual inactive policy revisions changed");
                let draft=cloudsync_engine::workspace_policy_state::InitialManagementPolicyDraft::prepare(snapshot.policy().clone(),snapshot.split().cloned(),change,revisions)?;
                let next_seal=snapshot.resulting_policy_seal(draft.next())?;
                let mut h=blake3::Hasher::new_derive_key("CS/inactive-retention-policy-preview/v1");
                h.update(&snapshot.seal());h.update(&ready.binding_proof());h.update(&next_seal);
                h.update(&serde_json::to_vec(&change)?);
                Ok((actual,ready,draft,next_seal,*h.finalize().as_bytes()))
            })();
            let Ok((actual,ready,draft,next_seal,binding))=pre else{slot.invalidate();return PolicyResult::HeldBeforeAttempt};
            if preview{return match slot.issue_management(command,binding,false){Ok(snapshot)=>PolicyResult::ManagementPolicyPreviewed{snapshot},Err(_)=>PolicyResult::HeldBeforeAttempt}}
            let Ok(approval)=slot.consume_management(command,binding) else{return PolicyResult::HeldBeforeAttempt};
            if approval.change()!=change||approval.probe_proof().is_some()||approval.native_warning_confirmed(){return PolicyResult::HeldBeforeAttempt}
            let committed=(||->Result<_>{
                writer.as_ref().context("actual inactive writer absent")?.verify()?;
                draft.commit_inactive_retention(actual.workspace(),ready.scope(),ready.owner())?;
                let after=self.observe_remote_management_owner()?;
                let after_ready=cloudsync_engine::remote_history_transport::inspect_direct_local_probe_readiness(&after)?;
                ensure!(after_ready.binding_proof()==ready.binding_proof(),"inactive setting actual root evidence changed during commit");
                let after_snapshot=cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot(after.workspace(),after.verified(),after.storage(),after.config(),after.config_scope())?;
                ensure!(after_snapshot.seal()==next_seal,"inactive setting actual policy/config readback differs");
                Ok(serde_json::json!({"changes_policy":true,"deletes_payload":false,"processor_enabled":false,"native_provider_retention_changed":false,
                    "history_max_versions":after_snapshot.policy().policy.history_max_versions(),"recycle_retention":after_snapshot.policy().policy.recycle_retention(),
                    "expected_control_generation":after_snapshot.revisions().0,"expected_revision":after_snapshot.revisions().1,"expected_split_revision":after_snapshot.revisions().2}))
            })();
            match committed{Ok(snapshot)=>PolicyResult::ManagementPolicyApplied{snapshot},Err(_)=>PolicyResult::UnknownAfterAttempt}
        })();
        if let Some(writer)=writer{if writer.release().is_err(){return PolicyResult::UnknownAfterAttempt}}
        response
    }
    /// Existing OP11 observation wire only. Actual packed route deliberately
    /// refuses every ordinary history/recycle mutation, qualification or
    /// policy seed. A missing/unknown reference catalog is null/HOLD, not an
    /// empty inventory or a provider-native capability.
    #[cfg(windows)]
    fn observe_packed_reference_owner(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->Result<cloudsync_engine::owner_control_ipc::PolicyResult>{
        use cloudsync_engine::owner_control_ipc::{PolicyEditWire,HistoryEditWire,RecycleEditWire,PolicyResult};
        use cloudsync_formats::immutable_pack::reference_readonly::ReferencePageQuery;
        use cloudsync_base::remote_recycle::RecycledGroupOrigin;
        let query=match &command.edit{
            PolicyEditWire::History{request:HistoryEditWire::Observe}|PolicyEditWire::Recycle{request:RecycleEditWire::Observe}=>None,
            PolicyEditWire::History{request:HistoryEditWire::ListVersions{logical_id,cursor,limit}}=>
                Some((ReferencePageQuery::HistoryVersions{logical_id:logical_id.clone()},cursor.as_deref(),*limit)),
            PolicyEditWire::History{request:HistoryEditWire::PreviewVersion{logical_id,version_token}}=>
                Some((ReferencePageQuery::HistoryMember{logical_id:logical_id.clone(),version_token:version_token.clone()},None,1)),
            PolicyEditWire::Recycle{request:RecycleEditWire::List{origin:RecycledGroupOrigin::Managed,cursor,limit}}=>
                Some((ReferencePageQuery::TrashGroups,cursor.as_deref(),*limit)),
            PolicyEditWire::Recycle{request:RecycleEditWire::PreviewGroup{origin:RecycledGroupOrigin::Managed,group_token}}=>
                Some((ReferencePageQuery::TrashMembers{group_token:group_token.clone()},None,32)),
            PolicyEditWire::Recycle{request:RecycleEditWire::ListMembers{origin:RecycledGroupOrigin::Managed,group_token,cursor,limit}}=>
                Some((ReferencePageQuery::TrashMembers{group_token:group_token.clone()},cursor.as_deref(),*limit)),
            _=>anyhow::bail!("packed reference owner currently exact readonly observation only"),
        };
        command.validate_wire()?;
        let mut base_command=command.clone();
        if query.is_some(){
            base_command.edit=if matches!(&command.edit,PolicyEditWire::History{..}){
                PolicyEditWire::History{request:HistoryEditWire::Observe}
            }else{PolicyEditWire::Recycle{request:RecycleEditWire::Observe}};
        }
        ensure!(self.mode==DirectMode::OneWay&&self.store.is_s3(),"actual packed reference observer route unavailable");
        let attachment=self.s3_processor_route.as_ref().context("actual attached Pack route absent")?;
        let actual=self.observe_actual_direct_owner()?;
        let config=&attachment.config;
        if query.is_some(){
            ensure!(command.expected_revision==config.expected_policy_revision&&command.expected_split_revision==config.expected_split_revision,
                "actual reference page owner policy generations differ from attached route");
        }
        let page_scope=blake3::hash(&serde_json::to_vec(&("CS/Pack/actual-owner-readonly-page/v1",actual.config_scope(),
            command.expected_control_generation,command.expected_revision,command.expected_split_revision))?).to_hex().to_string();
        let read_route=||->Result<_>{
            let stored=crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(&self.w.state)?.context("actual persisted Pack route absent")?;
            ensure!(&stored==config&&stored.enabled&&stored.binding==self.selection_binding&&stored.destination_digest==blake3::hash(actual.destination().as_bytes()).to_hex().as_str(),
                "actual persisted Pack route binding drift");
            let policy=cloudsync_base::allow_roots::LocalPolicyStore::open(self.w.state.clone(),self.selection_binding.clone()).map_err(|e|anyhow::anyhow!("reference selected owner state: {e:?}"))?
                .load().map_err(|e|anyhow::anyhow!("reference selected owner policy: {e:?}"))?;
            ensure!(policy.revision()==config.expected_selection_revision&&config.policy.revision()==config.expected_policy_revision&&config.split.revision()==config.expected_split_revision,"actual Pack route revisions changed");
            Ok(policy.selection().clone())
        };
        // Keep established wire generation/correlation. Ordinary capability
        // and management fields remain distinct from packed readonly evidence.
        let observe_base=|a:&DirectRemoteManagementOwner<'_>|cloudsync_engine::workspace_policy_binding::observe_owned_remote_management_unqualified(
            a.workspace(),a.verified(),a.storage(),a.config(),a.config_scope(),&base_command,a.store().recycle_advertisement(),a.store().history_transport_advertisement());
        let mut result=observe_base(&actual)?;
        let mut page=None;
        let inventory=match read_route(){
            Ok(selection)=>{
                let observed=if let Some((q,cursor,limit))=&query{
                    page=attachment.adapter.observe_reference_page(config,&selection,&page_scope,q,*cursor,*limit).ok().flatten();
                    Ok(page.as_ref().map(|p|crate::direct_s3_processor_route::ReferenceInventoryObservation{
                        head_generation:p.head_generation,head_pointer_digest:p.head_pointer_digest.clone(),
                        selected_history_versions:p.selected_history_versions,selected_trash_groups:p.selected_trash_groups,
                        selected_trash_members:p.selected_trash_members,complete_for_selected_scope:p.complete_for_selected_scope}))
                }else{attachment.adapter.observe_reference_inventory(config,&selection)};
                let after=self.observe_actual_direct_owner()?;
                ensure!(after.config_scope()==actual.config_scope()&&read_route()?==selection,"actual reference registered owner or selection changed");
                // Reobserve exact existing IPC policy generations; never
                // bless a response after the common owner policy changed.
                result=observe_base(&after)?;
                observed.ok().flatten()
            },
            Err(_)=>None,
        };
        let snapshot=match &mut result{
            PolicyResult::HistoryObserved{snapshot}|PolicyResult::RecycleObserved{snapshot}=>snapshot,
            _=>anyhow::bail!("unexpected reference Observe wire result"),
        };
        snapshot["reference_inventory_state"]=serde_json::json!(if inventory.is_some(){"verified_readonly"}else{"hold"});
        let page_ready=inventory.is_some()&&command.expected_control_generation>0&&command.expected_revision>0
            &&command.expected_revision==config.expected_policy_revision&&command.expected_split_revision==config.expected_split_revision;
        snapshot["reference_recycle_page_supported"]=serde_json::json!(page_ready);
        snapshot["reference_history_page_supported"]=serde_json::json!(page_ready);
        snapshot["reference_inventory"]=serde_json::to_value(inventory)?;
        snapshot["reference_inventory_origin"]=serde_json::json!("cloudsync_owned_pack_reference");
        if query.is_some(){
            snapshot["reference_page_state"]=serde_json::json!(if page.is_some(){"verified_readonly"}else{"hold"});
            snapshot["reference_page"]=serde_json::to_value(page)?;
        }
        snapshot["reference_management_mutation_supported"]=serde_json::json!(false);
        snapshot["initial_policy_seed_supported"]=serde_json::json!(false);
        snapshot["management_policy_inactive_retention_supported"]=serde_json::json!(false);
        snapshot["qualification_preview_supported"]=serde_json::json!(false);
        snapshot["qualification_purposes"]=serde_json::json!([]);
        Ok(result)
    }

    #[cfg(windows)]
    fn service_active_checksum_projection(&mut self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->cloudsync_engine::owner_control_ipc::PolicyResult{
        use cloudsync_engine::owner_control_ipc::{PolicyEditWire,PolicyResult};
        use cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot;
        use crate::direct_s3_processor_route::{DirectS3RouteAttachment,P6SessionCatalogAdapter};
        let requested=match &command.edit{
            PolicyEditWire::ObserveChecksumCompatibility=>None,
            PolicyEditWire::SetChecksumCompatibility{requested}=>Some(*requested),
            _=>return PolicyResult::HeldBeforeAttempt,
        };
        if command.validate_wire().is_err()||self.mode!=DirectMode::OneWay{return PolicyResult::HeldBeforeAttempt}
        let observe=|this:&Self|->Result<(cloudsync_engine::workspace_policy_binding::OwnedManagementPolicySnapshot,[u8;32])>{
            let actual=this.observe_actual_direct_owner()?;
            let route=this.s3_processor_route.as_ref().context("actual active route absent")?;
            let state=observe_owned_management_policy_snapshot(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope())?;
            ensure!(state.revisions()==(command.expected_control_generation,command.expected_revision,command.expected_split_revision),"actual active checksum owner generation changed");
            let split=state.split().context("actual active split policy absent")?;
            ensure!(route.config.matches_stored(&state.policy().policy,Some(split)),"the Pack/Split route and the stored policy of this workspace differ; nothing was changed");
            let persisted=crate::direct_s3_processor_route::DirectS3RouteConfig::load_if_present(&this.w.state)?.context("actual persisted route absent")?;
            ensure!(persisted==route.config&&persisted.binding==this.selection_binding,"actual route owner projection changed");
            cloudsync_engine::workspace_policy_state::inspect_active_checksum_projection_evidence(actual.workspace(),state.policy(),split)?;
            let readiness=route.adapter.checksum_projection_readiness(&route.config)?;
            Ok((state,readiness))
        };
        let snapshot=|state:&cloudsync_engine::workspace_policy_binding::OwnedManagementPolicySnapshot,editable:bool|serde_json::json!({
            "expected_control_generation":state.revisions().0,"expected_revision":state.revisions().1,"expected_split_revision":state.revisions().2,
            "split_checksum_compatibility":state.split().map(|s|s.checksum_compatibility()),
            "split_checksum_compatibility_editable":editable,"split_checksum_preference_only":false});
        let Some(requested)=requested else{
            return match observe(self){Ok((state,_))=>PolicyResult::ChecksumCompatibilityObserved{snapshot:snapshot(&state,true)},
                Err(_)=>PolicyResult::HeldBeforeAttempt};
        };
        // Same existing Direct writer scope, only this explicit policy
        // operation; never acquire it during ordinary read-only observation.
        let Ok(writer)=self.store.lock(".cloudsync-direct/write.lock")else{return PolicyResult::HeldBeforeAttempt};
        let prepared=observe(self);
        let result=match prepared{
            Err(_)=>PolicyResult::HeldBeforeAttempt,
            Ok((state,readiness))=>{
                let attempt=(||->Result<_>{
                    let actual=self.observe_actual_direct_owner()?;
                    let route=self.s3_processor_route.as_ref().context("actual active route absent")?;
                    let split=state.split().context("current actual split absent")?;
                    if split.checksum_compatibility()==requested{return Ok(None)}
                    let check=||->Result<()>{
                        writer.verify()?;self.w.verify()?;
                        ensure!(self.store.direct_owner_marker_matches(OWNER,&self.owner)?&&route.adapter.checksum_projection_readiness(&route.config)?==readiness,
                            "actual P6 catalog/owner changed during checksum projection");
                        Ok(())
                    };
                    check()?;
                    let next=cloudsync_engine::external_config_edit_native::publish_owned_route_checksum(
                       actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope(),&route.config,state.policy(),split,requested,check)?;
                    let key=route.master_key.clone();
                    let qualification=route.cached_qualification.clone();
                    let prequalified=qualification.as_ref().is_some_and(|q|q.support.remote_pack_split_enabled());
                    let adapter=std::sync::Arc::new(P6SessionCatalogAdapter::reopen_checksum_projection(self.store.clone(),next.clone(),&self.w.state,key.clone(),prequalified,readiness)?);
                    let current=observe_owned_management_policy_snapshot(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope())?;
                    ensure!(next.matches_stored(&current.policy().policy,Some(current.split().context("settled split absent")?)),"the Pack/Split route and the stored policy of this workspace differ; nothing was changed");
                    Ok(Some((DirectS3RouteAttachment{config:next,master_key:key,adapter,cached_qualification:qualification,last_report:None},snapshot(&current,true))))
                })();
                match attempt{
                    Ok(Some((attachment,receipt)))=>{self.s3_processor_route=Some(attachment);PolicyResult::Applied{snapshot:receipt}},
                    Ok(None)=>PolicyResult::Applied{snapshot:snapshot(&state,true)},
                    Err(_)=>PolicyResult::UnknownAfterAttempt,
                }
            }
        };
        if writer.release().is_ok(){result}else{PolicyResult::UnknownAfterAttempt}
    }
    #[cfg(windows)]
    fn observe_remote_management_status(&self,command:&cloudsync_engine::owner_control_ipc::PolicyEditCommand)->cloudsync_engine::owner_control_ipc::PolicyResult{
        use cloudsync_engine::owner_control_ipc::{PolicyResult,PolicyEditWire,HistoryEditWire,RecycleEditWire};
            let observe=matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe}
                |PolicyEditWire::Recycle{request:RecycleEditWire::Observe});
            if !observe{return PolicyResult::HeldBeforeAttempt}
            let Ok(actual)=self.observe_remote_management_owner() else{return PolicyResult::HeldBeforeAttempt};
            // Exact existing persisted root proof or positive native absence.
            // Missing adapter remains unknown; never a qualified inventory.
            let mut observed=match cloudsync_engine::workspace_policy_binding::observe_owned_remote_management_unqualified(
                actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope(),&command,actual.store().recycle_advertisement(),actual.store().history_transport_advertisement()){
                Ok(observed)=>observed,Err(_)=>return PolicyResult::HeldBeforeAttempt
            };
            match &mut observed{
                PolicyResult::HistoryObserved{snapshot}|PolicyResult::RecycleObserved{snapshot}=>{
                    // Qualification readiness includes exact persisted root proof.
                    // Use that one readback for the ordinary root facts as well.
                    let ready=if self.mode==DirectMode::OneWay&&matches!(&self.store,Store::Local(_))
                        &&cloudsync_engine::workspace_policy_binding::qualification_owner_revision_seal(
                            actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope(),
                            (command.expected_control_generation,command.expected_revision,command.expected_split_revision)).is_ok(){
                        cloudsync_engine::remote_history_transport::inspect_direct_local_probe_readiness(&actual).ok()
                    }else{None};
                    let supported=ready.is_some();
                    let roots=if let Some(ref ready)=ready{(Some(ready.roots().history().is_some()),Some(ready.roots().trash().is_some()))}else{
                        let roots=match cloudsync_engine::remote_history_transport::inspect_direct_management_roots(&actual){Ok(roots)=>roots,Err(_)=>return PolicyResult::HeldBeforeAttempt};
                        (roots.as_ref().map(|r|r.history().is_some()),roots.as_ref().map(|r|r.trash().is_some()))
                    };
                    if matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe}){
                        if let Ok(subject)=self.ordinary_history_metadata_readiness(&command){
                            if cloudsync_engine::owner_control_ipc::decorate_ordinary_history_metadata(snapshot,&subject).is_err(){return PolicyResult::HeldBeforeAttempt}
                        }else{
                            snapshot["ordinary_history_metadata_supported"]=serde_json::json!(false);
                            snapshot["ordinary_history_metadata_binding"]=serde_json::Value::Null;
                        }
                    }
                    snapshot["owned_history_root_verified"]=serde_json::json!(roots.0);
                    snapshot["owned_recycle_root_verified"]=serde_json::json!(roots.1);
                    let initial_seed=snapshot["initial_policy_seed_supported"].as_bool()==Some(true)
                        &&self.mode==DirectMode::OneWay&&matches!(&self.store,Store::Local(_))
                        &&roots.0==Some(false)&&roots.1==Some(false);
                    snapshot["initial_policy_seed_supported"]=serde_json::json!(initial_seed);
                    let inactive_retention=ready.as_ref().is_some_and(|r|r.roots().history().is_none()&&r.roots().trash().is_none())
                        &&cloudsync_engine::workspace_policy_state::inspect_inactive_retention_evidence(actual.workspace()).is_ok()
                        &&cloudsync_engine::workspace_policy_binding::observe_owned_management_policy_snapshot(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope())
                            .is_ok_and(|p|!p.policy().policy.history_enabled()&&p.policy().policy.recycle_enabled()!=Some(true));
                    snapshot["management_policy_inactive_retention_supported"]=serde_json::json!(inactive_retention);
                    snapshot["qualification_preview_supported"]=serde_json::json!(supported);
                    snapshot["qualification_purposes"]=if supported{serde_json::json!(["history_move_and_archive","managed_recycle"])}else{serde_json::json!([])};

                }
                _=>return PolicyResult::HeldBeforeAttempt
            }
            observed
    }
    #[cfg(windows)]
    fn invalidate_owner_browse_cache(&self){
        if let Some(invalidation)=self.browse_invalidation.as_ref(){invalidation.invalidate_cache();}
    }
    #[cfg(windows)]
    fn service_owner_read_browse(&self,browse:&mut DirectOwnerReadBrowse){
        use cloudsync_engine::owner_control_ipc::{PolicyEditCommand,PolicyEditWire,RecycleEditWire,PolicyResult,same_recycle_status_context};
        browse.service_with_recycle(|context,cancel|{
            ensure!(self.encryption_key_admitted()&&!cancel.is_cancelled(),"actual recycle status held");
            let command=PolicyEditCommand{expected_control_generation:context.revisions.0,expected_revision:context.revisions.1,
                expected_split_revision:context.revisions.2,target:None,edit:PolicyEditWire::Recycle{request:RecycleEditWire::Observe}};
            let before=self.recycle_status_browse_context(&command,context.workspace)?;
            ensure!(same_recycle_status_context(&before,context)&&!cancel.is_cancelled(),"actual recycle status context changed");
            let PolicyResult::RecycleObserved{snapshot}=self.observe_remote_management_status(&command) else{
                anyhow::bail!("actual recycle status unavailable")
            };
            let after=self.recycle_status_browse_context(&command,context.workspace)?;
            ensure!(same_recycle_status_context(&after,context)&&!cancel.is_cancelled(),"actual recycle status changed during observation");
            Ok(snapshot)
        },|context,cancel|self.capture_history_browse(context,cancel),
         |context,cancel,completed|self.finish_history_browse(context,cancel,completed),
         |context,origin,cancel|self.capture_recycle_browse(context,origin,cancel),
         |context,origin,cancel,completed|self.finish_recycle_browse(context,origin,cancel,completed));
    }
    #[cfg(windows)]
    fn service_remote_management_owner(&mut self,queue:&mut cloudsync_engine::owner_control_ipc::OwnerControlQueue,slot:&mut cloudsync_engine::owner_control_ipc::QualificationPreviewSlot,
        browse_status:&mut Option<DirectOwnerReadBrowse>,wake:&tokio::sync::mpsc::Sender<()>)->bool{
        use cloudsync_engine::owner_control_ipc::{PolicyResult,PolicyEditWire,HistoryEditWire,RecycleEditWire};
        if !self.encryption_key_admitted(){
            if let Some(browse)=browse_status.as_ref(){browse.invalidate();}
            return false
        }
        let mut refresh=false;
        queue.service_policy(|command|{
            let may_change=command.edit.may_change_durable_management_state();
            if may_change{if let Some(browse)=browse_status.as_ref(){browse.invalidate();}}
            let result=(||{
            if self.initial_promotion_hold{return PolicyResult::HeldBeforeAttempt}
            if matches!(&command.edit,PolicyEditWire::InitialRoutePromotion{..}){
                return self.service_initial_route_promotion(slot,&command)
            }
            if matches!(&command.edit,PolicyEditWire::ObserveChecksumCompatibility|PolicyEditWire::SetChecksumCompatibility{..}){
                if self.s3_processor_route.is_some(){return self.service_active_checksum_projection(&command)}
                if self.mode!=DirectMode::OneWay{return PolicyResult::HeldBeforeAttempt}
                let Ok(actual)=self.observe_actual_direct_owner()else{return PolicyResult::HeldBeforeAttempt};
                return cloudsync_engine::workspace_policy_binding::service_owned_checksum_preference(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope(),&command)
            }
            if self.s3_processor_route.is_some(){
                return self.observe_packed_reference_owner(&command).unwrap_or(PolicyResult::HeldBeforeAttempt)
            }
            if matches!(&command.edit,PolicyEditWire::Qualification{..}){return self.service_explicit_management_qualification(slot,&command)}
            if matches!(&command.edit,PolicyEditWire::ManagementPolicy{..}){return self.service_inactive_retention_setting(slot,&command)}
            if matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::ListVersions{..}|HistoryEditWire::PreviewVersion{..}|HistoryEditWire::PreviewPurge|HistoryEditWire::Purge{..}}){
                return self.service_direct_history_purge_owner(&command)
            }
            if matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::PreviewPermanentDelete{..}|RecycleEditWire::PermanentDelete{..}|RecycleEditWire::PreviewEmpty{..}|RecycleEditWire::Empty{..}}){
                return self.service_direct_purge_owner(&command)
            }
            if matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::List{..}|RecycleEditWire::PreviewGroup{..}|RecycleEditWire::PreviewRestore{..}|RecycleEditWire::Restore{..}}){
                return self.service_direct_restore_owner(&command)
            }
            if matches!(&command.edit,PolicyEditWire::InitializeOwnerPolicy){
                if self.mode!=DirectMode::OneWay||!matches!(&self.store,Store::Local(_))||command.validate_wire().is_err(){return PolicyResult::HeldBeforeAttempt}
                let Ok(writer)=self.store.lock(".cloudsync-direct/write.lock")else{return PolicyResult::HeldBeforeAttempt};
                let result=match self.observe_remote_management_owner(){
                    Ok(actual)=>{
                        // No row is not actual remote absence. An existing
                        // unowned or previously enrolled root cannot seed a
                        // new policy generation.
                        match cloudsync_engine::remote_history_transport::inspect_direct_management_roots(&actual){
                            Ok(Some(roots)) if roots.history().is_none()&&roots.trash().is_none()=>{
                                match cloudsync_engine::workspace_policy_binding::initialize_owned_ordinary_policy(actual.workspace(),actual.verified(),actual.storage(),actual.config(),actual.config_scope()){
                                    Ok(snapshot)=>PolicyResult::Applied{snapshot},Err(_)=>PolicyResult::UnknownAfterAttempt}
                            }
                            _=>PolicyResult::HeldBeforeAttempt,
                        }
                    }
                    Err(_)=>PolicyResult::HeldBeforeAttempt,
                };
                return if writer.release().is_ok(){result}else{PolicyResult::UnknownAfterAttempt}
            }
            let mut observed=self.observe_remote_management_status(&command);
            if matches!(&command.edit,PolicyEditWire::History{request:HistoryEditWire::Observe}){
                if let PolicyResult::HistoryObserved{snapshot}=&mut observed{
                    let capability=(||->Result<u64>{
                        let binding=snapshot["ordinary_history_metadata_binding"].as_str().context("actual history metadata binding absent")?;
                        ensure!(snapshot["ordinary_history_metadata_supported"].as_bool()==Some(true),"actual history metadata unavailable");
                        if let Some(browse)=browse_status.as_ref(){
                            let context=self.history_browse_context(&command,browse.workspace())?;
                            ensure!(context.metadata_subject==binding,"actual history metadata binding changed");
                            return browse.qualify_history(context);
                        }
                        let verified=self.registered_family.as_ref().context("actual registered owner absent")?;
                        let config=self.admitted_config.as_ref().context("actual admitted config absent")?;
                        let host=verified.owner_control_host(&self.w,config,"direct",false)?;
                        let context=self.history_browse_context(&command,host.endpoint().bytes())?;
                        ensure!(context.metadata_subject==binding,"actual history metadata binding changed");
                        let browse=DirectOwnerReadBrowse::start(host,wake.clone())?;
                        let generation=browse.qualify_history(context)?;
                        self.browse_invalidation=Some(browse.invalidation());
                        *browse_status=Some(browse);
                        Ok(generation)
                    })();
                    match capability{
                        Ok(generation)=>snapshot["browse_workspace_generation"]=serde_json::json!(generation),
                        Err(_)=>{if let Some(browse)=browse_status.as_ref(){browse.invalidate();}}
                    }
                }
            }
            if matches!(&command.edit,PolicyEditWire::Recycle{request:RecycleEditWire::Observe}){
                if let PolicyResult::RecycleObserved{snapshot}=&mut observed{
                    // Only a positively qualified active Local owner starts
                    // the status-only endpoint; no qualified inventory claim.
                    let capability=(||->Result<(u64,String)>{
                        if let Some(browse)=browse_status.as_ref(){
                            let context=self.recycle_status_browse_context(&command,browse.workspace())?;
                            let binding=cloudsync_engine::owner_control_ipc::recycle_browse_metadata_binding(context.owner,context.workspace,context.scope,context.revisions,&context.origin_label)?;
                            return Ok((browse.qualify_recycle_with_groups(context)?,binding));
                        }
                        let verified=self.registered_family.as_ref().context("actual registered owner absent")?;
                        let config=self.admitted_config.as_ref().context("actual admitted config absent")?;
                        let host=verified.owner_control_host(&self.w,config,"direct",false)?;
                        let context=self.recycle_status_browse_context(&command,host.endpoint().bytes())?;
                        let binding=cloudsync_engine::owner_control_ipc::recycle_browse_metadata_binding(context.owner,context.workspace,context.scope,context.revisions,&context.origin_label)?;
                        let browse=DirectOwnerReadBrowse::start(host,wake.clone())?;
                        let generation=browse.qualify_recycle_with_groups(context)?;
                        self.browse_invalidation=Some(browse.invalidation());
                        *browse_status=Some(browse);
                        Ok((generation,binding))
                    })();
                    match capability{
                        Ok((generation,binding))=>{
                            if cloudsync_engine::owner_control_ipc::decorate_recycle_browse_metadata(snapshot,&binding,"managed").is_ok(){
                                snapshot["browse_workspace_generation"]=serde_json::json!(generation);
                            }else if let Some(browse)=browse_status.as_ref(){browse.invalidate();}
                        }
                        Err(_)=>{if let Some(browse)=browse_status.as_ref(){browse.invalidate();}}
                    }
                }
            }
            observed
            })();
            // A definite no-attempt result does not invalidate anything.
            // Unknown after an admitted mutating command still refreshes so
            // durable uncertainty cannot fall through to an ordinary pass.
            refresh|=may_change&&!matches!(&result,PolicyResult::HeldBeforeAttempt);
            result
        });
        refresh
    }
    fn run_internal(&mut self,interval:Duration,sftp_config:Option<&Config>)->Result<()>{
        ensure!(!interval.is_zero(),"invalid interval");
        #[cfg(windows)]
        {self.browse_invalidation=None;}
        let (local_tx, mut local_rx) = cloudsync_base::observer::wake_channel();
        #[cfg(windows)]
        let mut qualification_slot=cloudsync_engine::owner_control_ipc::QualificationPreviewSlot::default();
        #[cfg(windows)]
        let mut browse_status:Option<DirectOwnerReadBrowse>=None;
        #[cfg(windows)]
        let browse_wake=local_tx.clone();
        #[cfg(windows)]
        let mut policy_queue=if matches!(self.mode,DirectMode::OneWay|DirectMode::Bidirectional){
            match (&self.registered_family,&self.admitted_config){
                (Some(verified),Some(config))=>verified.owner_control_host(&self.w,config,"direct",false)
                    .and_then(|host|cloudsync_engine::owner_control_ipc::OwnerControlQueue::start_policy_with_wake(host,Some(local_tx.clone()))).ok(),
                _=>None
            }
        }else{None};
        let observer=match cloudsync_base::observer::Observer::start(&self.w.root,move ||{
            let _=local_tx.try_send(());
        }){
            Ok(o)=>Some(o),
            Err(error)=>{
                eprintln!("Direct local filesystem watcher unavailable ({error:#}); using interval polling");
                None
            }
        };
        let mut sftp_state=SftpReconnectState::default();
        let mut sftp_identity_hold=false;let mut webdav_move_hold=false;let mut s3_publication_hold=false;
        let mut last=std::time::Instant::now();
        let controls=ControlFiles::new(&self.w.state);
        let sync=controls.sync_path().to_path_buf();
        let mut auto_repair=cloudsync_base::sync_autorepair::AutoRepair::new(
            sftp_config.map(|c|c.backend.as_str()).unwrap_or("direct"),
            self.w.state.clone(),
        );
        let mut pending_audit=cloudsync_engine::cloud::PendingAuditScheduler::new();
        let mut audit_startup_done=false;
        let mut backoff=cloudsync_base::sync_runtime::RetryBackoff::new(Duration::from_secs(300));
        let mut paused=false;
        let mut verify_boundary=true;
        let mut last_error=false;
        loop{
            if controls.take_stop()?{return Ok(())}
            // Only the typed host identity rejection below enters this in-process HOLD.
            // Do not poll, reconnect, touch index/remote data, or consume sync requests.
            // The ordinary stop marker above still lets the user disconnect.
            if sftp_identity_hold||webdav_move_hold||s3_publication_hold{cloudsync_transfer_io::sleep(Duration::from_millis(250));continue;}
            #[cfg(windows)]
            if let Some(queue)=policy_queue.as_mut(){if self.service_remote_management_owner(queue,&mut qualification_slot,&mut browse_status,&browse_wake)&&self.s3_processor_route.is_none(){self.refresh_management_request()?;}}
            #[cfg(windows)]
            if let Some(browse)=browse_status.as_mut(){self.service_owner_read_browse(browse);}
            if controls.observe_pause(&mut paused)?{
                if !paused{verify_boundary=true;}
                sync_protocol::emit_sync_paused(paused);
            }
            if !paused{
                // The persistent S3 fence must precede manual request consumption,
                // even if the current local profile uses another provider.
                if let Err(e)=direct_s3_publication::gate(&self.db.db){
                    sync_protocol::emit_sync_status_error("permanent-error",Some("S3_PUBLICATION_UNRESOLVED"),&format!("{e:#}"));
                    s3_publication_hold=true;continue;
                }
                if let Err(e)=self.reload_transforms_if_changed(){
                    if e.downcast_ref::<DirectFamilyRouteHold>().is_some(){
                        sync_protocol::emit_sync_status_error("permanent-error",Some("PROCESSOR_FAMILY_ROUTE_UNQUALIFIED"),&format!("{e:#}"));
                        return Err(e);
                    }
                    eprintln!("Direct transform reload skipped: {e:#}");
                }
                // Consume only when entering an admitted pass, never while paused or after a pass.
                // For WebDAV and S3 defer consuming an already queued request until
                // this pass is known not to have entered a durable publication HOLD.
                // A marker created or modified in the meantime remains queued.
                let guarded_manual=if (self.store.is_webdav()||self.store.is_s3())&&direct_manual_ready(paused,controls.sync_pending()?){
                    fs::symlink_metadata(&sync).ok().filter(|m|m.file_type().is_file()).map(|m|(m.len(),m.modified().ok(),model::file_key(&sync,&m)))
                }else{None};
                if !self.store.is_webdav()&&!self.store.is_s3()&&direct_manual_ready(paused,controls.sync_pending()?){let _=controls.take_sync(false);}
                local_rx.clear();
                if let Some(obs)=&observer{let _=obs.take(false);}
                if self.mode==DirectMode::Bidirectional||(self.mode==DirectMode::OneWay&&self.delete_remote){
                    self.review.begin(&self.w.root,&self.w.state,observer.as_ref());
                }
                let force=last.elapsed()>=Duration::from_secs(900);
                // Existing lock-parent STAT follows w.verify() before mkdir
                // or lock claims; no extra healthy round trip. A prior possibly
                // mutating failure must not trigger this automatic reconnect.
                let mut auto_retries=0u32;
                let mut hold_triggered=false;
                let mut result;
                loop{
                    result=if let Some(config)=sftp_config{
                        if sftp_state.pending{
                            match self.reconnect_sftp_at_pass_boundary(config){
                                Ok(())=>{
                                    sftp_state.pending=false;
                                    verify_boundary=true;
                                    let res=self.sync_with_journal_boundary(true,verify_boundary);
                                    let mutated=self.mutated_in_pass.load(Ordering::Relaxed);
                                    sftp_state.on_pass_result(&res,mutated);
                                    if res.is_ok(){last=std::time::Instant::now();}
                                    res
                                }
                                Err(e)=>{
                                    sftp_state.on_reconnect_err(&e);
                                    Err(e)
                                }
                            }
                        }else{
                            let res=self.sync_with_journal_boundary(force,verify_boundary);
                            let mutated=self.mutated_in_pass.load(Ordering::Relaxed);
                            sftp_state.on_pass_result(&res,mutated);
                            res
                        }
                    }else{self.sync_with_journal_boundary(force,verify_boundary)};
                    result=self.classify_publication_result(result);
                    #[cfg(windows)]
                    if self.mutated_in_pass.load(Ordering::Relaxed)||result.is_err(){
                        if let Some(browse)=browse_status.as_ref(){browse.invalidate_cache();}
                    }
                    if let Err(e)=&result{
                        if cloudsync_base::content_key_check::is_mismatch(e){return result}
                        if e.downcast_ref::<direct_webdav_move::Hold>().is_some(){
                            sync_protocol::emit_sync_status_error("permanent-error",Some("WEBDAV_MOVE_UNRESOLVED"),&format!("{e:#}"));
                            webdav_move_hold=true;hold_triggered=true;break;
                        }
                        if e.downcast_ref::<direct_s3_publication::Hold>().is_some(){
                            sync_protocol::emit_sync_status_error("permanent-error",Some("S3_PUBLICATION_UNRESOLVED"),&format!("{e:#}"));
                            s3_publication_hold=true;hold_triggered=true;break;
                        }
                        if let Some(identity)=Self::sftp_identity_rejection(e).filter(|_|sftp_config.is_some()){
                            sync_protocol::emit_sync_status_error("permanent-error",Some("SFTP_HOST_IDENTITY_REJECTED"),&format!("{identity}"));
                            sftp_identity_hold=true;hold_triggered=true;break;
                        }
                        if cloudsync_base::upload_source::is_deferred(e.as_ref()){verify_boundary=true;break;}
                        if auto_retries>=3{break;}
                        match auto_repair.plan(e){
                            cloudsync_base::sync_autorepair::RepairDecision::RetryAfter{kind,delay}=>{
                                verify_boundary=true;
                                match kind{
                                    cloudsync_base::sync_autorepair::ErrorKind::ConfigOrTransformDrift=>{
                                        // Never rewrite a newly proposed routing configuration
                                        // before the actual family/destination has been revalidated.
                                        // Valid transform hot reload is handled directly.
                                        if let Err(e)=self.reload_transforms_if_changed(){
                                            if e.downcast_ref::<DirectFamilyRouteHold>().is_some(){return Err(e)}
                                        }
                                    }
                                    cloudsync_base::sync_autorepair::ErrorKind::IndexBusyOrDiskStaging=>{let _=self.db.db.busy_timeout(Duration::from_secs(5));}
                                    cloudsync_base::sync_autorepair::ErrorKind::NetworkOrTransport
                                    |cloudsync_base::sync_autorepair::ErrorKind::RateLimitOrService
                                    |cloudsync_base::sync_autorepair::ErrorKind::TransientRemoteNotFound
                                    |cloudsync_base::sync_autorepair::ErrorKind::AuthExpired=>{
                                        if sftp_config.is_some()&&!self.mutated_in_pass.load(Ordering::Relaxed){
                                            sftp_state.pending=true;
                                        }
                                    }
                                    cloudsync_base::sync_autorepair::ErrorKind::CloudProviderOrShellDrift=>{self.badges.clear();self.badges_dirty=true;}
                                    _=>{}
                                }
                                auto_retries+=1;
                                if controls.stop_pending().unwrap_or(true){break;}
                                cloudsync_transfer_io::sleep(delay);
                                local_rx.clear();
                                if let Some(obs)=&observer{let _=obs.take(false);}
                                continue;
                            }
                            cloudsync_base::sync_autorepair::RepairDecision::BackoffWithPressure{..}=>{
                                verify_boundary=true;
                                break;
                            }
                            cloudsync_base::sync_autorepair::RepairDecision::Escalate{..}=>{break;}
                        }
                    }
                    break;
                }
                if hold_triggered{continue;}
                if let Some(before)=guarded_manual{
                    if fs::symlink_metadata(&sync).ok().filter(|m|m.file_type().is_file()).map(|m|(m.len(),m.modified().ok(),model::file_key(&sync,&m))).as_ref()==Some(&before){let _=ControlFiles::consume_request(&sync);}
                }
                match result{
                    Ok(())=>{
                        last_error=false;
                        backoff.record_ok();
                        auto_repair.record_ok();
                        verify_boundary=false;
                        if force{last=std::time::Instant::now();}
                        if let Err(e)=self.reconcile_due_oneway_transforms(){eprintln!("Direct reconcile skipped: {e:#}");}
                        #[cfg(windows)]
                        self.publish_preprocessor_badges();
                        sync_protocol::emit_sync_ok();
                        #[cfg(windows)]
                        if self.s3_processor_route.is_none()&&!audit_startup_done&&cloudsync_engine::cloud::owned_root(&self.w.root).unwrap_or(false){
                            audit_startup_done=true;
                            if let Ok(rules)=self.read_rules(){
                                let is_bidir=self.mode==DirectMode::Bidirectional;
                                let lookup=|rel:&str|->Option<cloudsync_base::model::Entry>{
                                    if is_bidir{
                                        self.db.db.query_row(
                                            "SELECT kind,size,digest,COALESCE(local_file_id,'') FROM direct_bidirectional_baseline_v1 WHERE path=?1",
                                            [rel],
                                            |r|Ok(cloudsync_base::model::Entry{kind:r.get(0)?,size:r.get::<_,i64>(1)?.max(0) as u64,hash:r.get(2)?,file_key:r.get(3)?,..cloudsync_base::model::Entry::default()}),
                                        ).ok()
                                    }else{
                                        let raw:String=self.db.db.query_row("SELECT entry FROM direct_files WHERE path=?1",[rel],|r|r.get(0)).ok()?;
                                        serde_json::from_str::<cloudsync_base::model::Entry>(&raw).ok()
                                    }
                                };
                                let _=cloudsync_engine::cloud::audit_pending_generic(
                                    "direct",&self.w.root,&rules,&mut pending_audit,true,
                                    lookup,
                                    |rel|self.transforms.as_ref().and_then(|t|t.policy().resolve(rel).ok()).map(|eff|cloudsync_base::storage_transforms::mask_from_effective_for_path(rel,eff,false,false,false)).unwrap_or(0),
                                    |rel|self.transforms.as_ref().and_then(|t|t.policy().resolve_directory(rel).ok()).map(|eff|cloudsync_base::storage_transforms::mask_from_effective(eff,false,false,false)).unwrap_or(0),
                                    cloudsync_engine::cloud::settle_synced_directory_now,
                                );
                            }
                        }
                    }
                    Err(e) if cloudsync_base::upload_source::is_deferred(e.as_ref())=>{
                        // File-local wait: don't launch repair, exponential
                        // provider outage or a misleading permanent error.
                        last_error=false;backoff.record_ok();verify_boundary=true;
                        cloudsync_base::upload_source::emit_sync_deferred();
                    }
                    Err(e)=>{
                        last_error=true;
                        backoff.record_err();
                        if cloudsync_base::sync_autorepair::is_offline_sync_error(&e){
                            sync_protocol::emit_sync_status_error("offline",None,&format!("{e:#}"));
                        }else{
                            sync_protocol::emit_sync_error(&format!("{e:#}"));
                        }
                    }
                }
            }
            let wait_started=std::time::Instant::now();
            let mut wait_dur=if paused{interval.min(Duration::from_secs(3600))}else{backoff.next_wait(interval).min(Duration::from_secs(3600))};
            if !paused{if let Some(due)=cloudsync_base::storage_transforms::PreprocessorReconcileQueue::next_due_delay(&self.w.state){wait_dur=wait_dur.min(due.max(Duration::from_millis(250)));}}
            #[cfg(windows)] if !paused{if let Some(due)=self.management_due_ms{
                let now=SystemTime::now().duration_since(UNIX_EPOCH).ok().map(|v|v.as_millis().min(u64::MAX as u128) as u64);
                if let Some(now)=now{wait_dur=wait_dur.min(Duration::from_millis(due.saturating_sub(now).max(250)));}
            }}
            let deadline=wait_started+wait_dur;
            while std::time::Instant::now()<deadline{
                let stopping=controls.stop_pending()?;
                let observed_pause=if stopping{paused}else{controls.pause_active()?};
                if direct_wait_wake(paused,observed_pause,stopping,controls.sync_pending()?||self.review.requested()||cloudsync_base::storage_transforms::policy_reload_pending(&self.w.state)){break;}
                #[cfg(windows)]
                if !paused&&!last_error&&self.s3_processor_route.is_none()&&pending_audit.should_run(std::time::Instant::now())&&cloudsync_engine::cloud::owned_root(&self.w.root).unwrap_or(false){
                    if let Ok(rules)=self.read_rules(){
                        let is_bidir=self.mode==DirectMode::Bidirectional;
                        let lookup=|rel:&str|->Option<cloudsync_base::model::Entry>{
                            if is_bidir{
                                self.db.db.query_row(
                                    "SELECT kind,size,digest,COALESCE(local_file_id,'') FROM direct_bidirectional_baseline_v1 WHERE path=?1",
                                    [rel],
                                    |r|Ok(cloudsync_base::model::Entry{kind:r.get(0)?,size:r.get::<_,i64>(1)?.max(0) as u64,hash:r.get(2)?,file_key:r.get(3)?,..cloudsync_base::model::Entry::default()}),
                                ).ok()
                            }else{
                                let raw:String=self.db.db.query_row("SELECT entry FROM direct_files WHERE path=?1",[rel],|r|r.get(0)).ok()?;
                                serde_json::from_str::<cloudsync_base::model::Entry>(&raw).ok()
                            }
                        };
                        if cloudsync_engine::cloud::audit_pending_generic(
                            "direct",&self.w.root,&rules,&mut pending_audit,false,
                            lookup,
                            |rel|self.transforms.as_ref().and_then(|t|t.policy().resolve(rel).ok()).map(|eff|cloudsync_base::storage_transforms::mask_from_effective_for_path(rel,eff,false,false,false)).unwrap_or(0),
                            |rel|self.transforms.as_ref().and_then(|t|t.policy().resolve_directory(rel).ok()).map(|eff|cloudsync_base::storage_transforms::mask_from_effective(eff,false,false,false)).unwrap_or(0),
                            cloudsync_engine::cloud::settle_synced_directory_now,
                        ).needs_resync{break;}
                    }
                }
                let signaled=local_rx.wait(Duration::from_millis(250));
                #[cfg(windows)]
                if signaled{
                    if let Some(queue)=policy_queue.as_mut(){if self.service_remote_management_owner(queue,&mut qualification_slot,&mut browse_status,&browse_wake)&&self.s3_processor_route.is_none(){self.refresh_management_request()?;}}
                    if let Some(browse)=browse_status.as_mut(){self.service_owner_read_browse(browse);}
                }
                if signaled&&!paused&&(!last_error||wait_started.elapsed()>=Duration::from_secs(2)){
                    local_rx.clear();
                    local_rx.debounce(
                        cloudsync_base::observer::LOCAL_DEBOUNCE,
                        cloudsync_base::observer::LOCAL_DEBOUNCE_MAX,
                        ||{
                            controls.stop_pending().unwrap_or(true)
                                ||controls.sync_pending().unwrap_or(false)
                                ||controls.pause_active().unwrap_or(true)!=paused
                        },
                    );
                    let scan=observer.as_ref().map(|o|o.take(false)).unwrap_or(Scan::Unchanged);
                    if self.has_local_change_for_scan(scan){break;}
                }
            }
        }
    }
}
#[cfg(test)]
mod tests{
    #[cfg(windows)]
    #[test]
    fn real_registered_direct_activation_failure_holds_same_live_object_no_raw_fallback()->Result<()>{
        use cloudsync_base::processor_family::ProcessorFamily;
        use cloudsync_engine::{processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
        use crate::direct_s3_processor_route::{DirectS3RouteEnableRequest,DirectS3RouteConfig,RouteLimitsConfig};
        use cloudsync_formats::large_file_chunk_policy::{LargeFileSplitPolicyV2,SplitSettingV2,SplitFormatV2};
        use cloudsync_base::processor_policy::{Policy,Effective};
        let t=tempfile::tempdir()?;let temp=t.path().canonicalize()?;
        let root=temp.join("root");let remote=temp.join("remote");let config_dir=temp.join("config");let state=temp.join("state");
        for p in [&root,&remote,&config_dir]{fs::create_dir(p)?;}
        let config:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
            "cloudsync_checksum_compatibility_seed":"off","options":{"root":remote.to_string_lossy()}}))?;
        let storage=config_dir.join("storage.json");fs::write(&storage,serde_json::to_vec(&config)?)?;
        let preflight=Direct::preflight_index(&root,&state,true)?;
        let route=RegisteredWorkspaceRoute::preflight_in(Registry::owned_fixture(&t)?,"direct-activation-failure",
            &root,&state,"direct",false,ProcessorFamily::CloudSync,&config,true)?;
        let mut d=Direct::open_registered(route,&config,true,false,false,preflight,RegisteredDirectMode::OneWay)?;
        d.load_transforms_from_storage(&storage,&config)?;
        let binding=d.selection_binding().clone();
        let requested=Policy::new(binding.clone(),Effective{pack:true,..Default::default()},vec![])?;
        let requested_split=LargeFileSplitPolicyV2::new(binding.clone(),0,SplitSettingV2::Configured{
            format:SplitFormatV2::OpenListFolder,threshold_bytes:16*1024*1024,part_bytes:4*1024*1024},vec![])?;
        let old=Direct::owned_s3_policy_projection(&d.w)?;
        let(next,split)=cloudsync_engine::workspace_policy_state::draft_fresh_route_projection(&old.0,&old.1,&requested,&requested_split,true)?;
        let request=DirectS3RouteEnableRequest{expected_selection_revision:0,policy:next.policy.project_for_binding(&binding),
            split:split.project_for_binding(&binding),pack_target_bytes:8*1024*1024,limits:RouteLimitsConfig::standard_large(),
            key_params:None,master_key_env:None,master_key_override:None,repo_id:None,owner_incarnation:None,remote_epoch:None};
        let after=request.build_config(&binding,&d.destination_fingerprint()?)?;
        // Actual isolated Local owner/marker and native metadata failure
        // exercise the same attempted-activation fence; no claim of S3
        // transport qualification or route activation by this fixture.
        let owner=d.observe_actual_direct_owner()?;
        let writer=d.store.lock(".cloudsync-direct/write.lock")?;
        let target=DirectS3RouteConfig::config_path(&d.w.state);
        let calls=std::cell::Cell::new(0);
        d.begin_registered_route_activation()?;
        let check=||->Result<String>{
            writer.verify()?;let actual=d.fresh_s3_layout_absence(&owner,0)?;
            calls.set(calls.get()+1);
            if calls.get()==3{fs::write(&target,b"foreign route retained")?;}
            Ok(actual)
        };
        let failed=cloudsync_engine::external_config_edit_native::publish_owned_fresh_route(&d.w,owner.verified(),owner.storage(),owner.config(),
            owner.config_scope(),&after,&old.0,&old.1,&next,&split,check,
                    crate::direct_s3_processor_route::P6SessionCatalogAdapter::initial_empty_catalog_bytes);
        assert!(failed.is_err());
        assert_eq!(fs::read(&target)?,b"foreign route retained");
        writer.release()?;drop(owner);
        fs::write(root.join("later.txt"),b"local bytes must not publish via Raw")?;
        assert!(d.sync(true).is_err());
        assert!(d.s3_processor_route_status().is_err());
        assert!(d.store.stat(&Direct::remote_file_path("later.txt")?)?.is_none());
        assert_eq!(fs::read(root.join("later.txt"))?,b"local bytes must not publish via Raw");
        assert_eq!(fs::read(&target)?,b"foreign route retained");
        let c=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&d.w,false)?.context("owned fixture state absent")?;
        assert!(cloudsync_engine::external_config_edit::require_settled(&c).is_err());
        assert!(d.s3_processor_route.is_none());
        Ok(())
    }
    use crate::remote_store::OpenDirectStore;
    #[cfg(windows)]
    #[test]
    fn registered_ordinary_original_layout_empty_reopen_first_dispatch()->anyhow::Result<()>{
        use cloudsync_base::processor_family::ProcessorFamily;
        use cloudsync_engine::{processor_family_gate::RegisteredWorkspaceRoute,workspaces::Registry};
        let temp=tempfile::tempdir()?;let base=temp.path().canonicalize()?;
        let root=base.join("root");let state=base.join("state");let remote=base.join("remote");
        std::fs::create_dir(&root)?;std::fs::create_dir(&remote)?;
        let cfg:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":{"root":remote.to_string_lossy()}}))?;
        let path=base.join("storage.json");std::fs::write(&path,serde_json::to_vec(&cfg)?)?;
        let registry=Registry::owned_fixture(&temp)?;
        let open=|fresh|->anyhow::Result<Direct>{
            let preflight=Direct::preflight_index(&root,&state,fresh)?;
            let route=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"first-ordinary-layout",&root,&state,"direct",false,ProcessorFamily::CloudSync,&cfg,fresh)?;
            let mut d=Direct::open_registered_ordinary(route,&cfg,fresh,false,false,preflight,RegisteredDirectMode::OneWay)?;
            d.load_transforms_from_storage(&path,&cfg)?;Ok(d)
        };
        let row=||->anyhow::Result<(String,i64)>{
            let conn=rusqlite::Connection::open_with_flags(state.join("state.db"),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            Ok(conn.query_row("SELECT digest,phase FROM direct_initial_layout WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?)
        };
        let mut d=open(true)?;let original=row()?;
        assert_eq!(original.1,0);assert_eq!(d.initial_layout.as_ref().unwrap().require_eligible()?,original.0);
        d.sync(true)?;assert_eq!(row()?,original);assert!(d.initial_layout.is_some());
        drop(d);
        let mut d=open(false)?;assert_eq!(d.initial_layout.as_ref().unwrap().require_eligible()?,original.0);
        d.sync(true)?;assert_eq!(row()?,original);
        std::fs::write(root.join("first.txt"),b"first ordinary payload")?;
        d.sync(true)?;
        assert_eq!(std::fs::read(remote.join("files").join("first.txt"))?,b"first ordinary payload");
        assert_eq!(row()?,(original.0.clone(),1));assert!(d.initial_layout.is_none());drop(d);
        let mut d=open(false)?;assert!(d.initial_layout.is_none());
        d.sync(true)?;assert_eq!(row()?,(original.0,1));Ok(())
    }
    #[test]
    fn direct_config_reload_changed_destination_holds_without_remote_dispatch()->anyhow::Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let first=t.path().join("first");let foreign=t.path().join("foreign");
        for p in [&root,&first,&foreign]{std::fs::create_dir(p)?;}
        let config:Config=serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync",
            "options":{"root":first.to_str().unwrap()}}))?;
        let path=t.path().join("config.json");std::fs::write(&path,serde_json::to_vec(&config)?)?;
        let mut direct=Direct::open(&root,&state,&config,true,false,false)?;
        direct.load_transforms_from_storage(&path,&config)?;
        let mut changed=config.clone();changed.options.insert("root".into(),foreign.to_str().unwrap().into());
        std::fs::write(&path,serde_json::to_vec(&changed)?)?;
        let e=direct.reload_transforms_if_changed().unwrap_err();
        assert!(e.downcast_ref::<DirectFamilyRouteHold>().is_some());
        assert!(std::fs::read_dir(&foreign)?.next().is_none());
        assert!(direct.verify_runtime_config(&config).is_ok());
        assert!(direct.verify_runtime_config(&changed).is_err());
        // Rejected change is not acknowledged; a subsequent safe trigger
        // still sees the candidate until explicit restoration.
        assert!(direct.reload_transforms_if_changed().is_err());
        Ok(())
    }

    #[test]
    fn direct_directory_protection_projection_matches_live_point_queries_and_rollback()->anyhow::Result<()>{
        use super::{DIRECT_DIRECTORY_PLAN_QUERY,DIRECT_PROTECTED_PATH_QUERY};
        let mut db=rusqlite::Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;
            CREATE TABLE direct_protected_missing(path TEXT PRIMARY KEY) WITHOUT ROWID;")?;
        {
            let tx=db.transaction()?;
            let mut baseline=tx.prepare("INSERT INTO direct_files VALUES(?1,0,?2,'stamp')")?;
            let mut protection=tx.prepare("INSERT INTO direct_protected_missing VALUES(?1)")?;
            for n in 0..8192{
                let path=format!("dir/{n:05}");
                baseline.execute(rusqlite::params![path,format!("entry-{n}")])?;
                if n%503==0{protection.execute([&path])?;}
            }
            for path in ["dir","dir0","dir/世界","dir/A","dir/a","dir/子/項","dir//nested","Dir/A","other","dir/unused"]{
                baseline.execute(rusqlite::params![path,format!("entry-{path}")])?;
            }
            for path in ["dir/A","dir/世界","dir/子/項","dir0","Dir/A","dir/missing-only"]{
                protection.execute([path])?;
            }
            drop(protection);drop(baseline);tx.commit()?;
        }
        let old=|db:&rusqlite::Connection,lo:&str,hi:&str|->anyhow::Result<Vec<(String,String,bool)>>{
            let mut q=db.prepare("SELECT path,entry FROM direct_files WHERE path>=?1 AND path<?2 ORDER BY path")?;
            let mut rows=q.query([lo,hi])?;let mut result=Vec::new();
            while let Some(row)=rows.next()?{
                let path:String=row.get(0)?;
                let bit=db.query_row(DIRECT_PROTECTED_PATH_QUERY,[&path],|r|r.get(0))?;
                result.push((path,row.get(1)?,bit));
            }
            Ok(result)
        };
        let projected=|db:&rusqlite::Connection,lo:&str,hi:&str|->anyhow::Result<Vec<(String,String,bool)>>{
            let mut q=db.prepare_cached(DIRECT_DIRECTORY_PLAN_QUERY)?;
            let result=q.query_map([lo,hi],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(result)
        };
        let point=|db:&rusqlite::Connection,p:&str|->anyhow::Result<bool>{
            Ok(db.prepare_cached(DIRECT_PROTECTED_PATH_QUERY)?.query_row([p],|r|r.get(0))?)
        };
        let before=projected(&db,"dir/","dir0")?;
        assert_eq!(before,old(&db,"dir/","dir0")?);
        assert_eq!(before.len(),8198);
        assert!(!before.iter().any(|(p,_,_)|p=="dir/missing-only"||p=="dir0"||p=="Dir/A"));
        assert!(point(&db,"dir/A")?&&!point(&db,"dir/a")?);
        assert_eq!(projected(&db,"dir/子/","dir/子0")?,old(&db,"dir/子/","dir/子0")?);
        assert!(projected(&db,"absent/","absent0")?.is_empty());
        {
            let tx=db.transaction()?;
            tx.execute("DELETE FROM direct_protected_missing WHERE path='dir/A'",[])?;
            tx.execute("INSERT INTO direct_protected_missing VALUES('dir/a')",[])?;
            assert!(!point(&tx,"dir/A")?&&point(&tx,"dir/a")?);
            assert_eq!(projected(&tx,"dir/","dir0")?,old(&tx,"dir/","dir0")?);
            tx.rollback()?;
        }
        assert_eq!(projected(&db,"dir/","dir0")?,before);
        assert!(point(&db,"dir/A")?&&!point(&db,"dir/a")?);
        {
            let tx=db.transaction()?;
            tx.execute("DELETE FROM direct_protected_missing WHERE path='dir/A'",[])?;
            tx.execute("INSERT INTO direct_protected_missing VALUES('dir/a')",[])?;
            tx.commit()?;
        }
        assert!(!point(&db,"dir/A")?&&point(&db,"dir/a")?);
        let after=projected(&db,"dir/","dir0")?;
        assert_eq!(after,old(&db,"dir/","dir0")?);
        let changed=before.iter().zip(&after).filter(|(a,b)|a!=b).count();
        assert_eq!(changed,2);
        assert_eq!(db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?,"ok");
        Ok(())
    }
    #[test]
    fn ftp_pending_file_predecessor_observation_rejects_old_content_and_occupied_create()->Result<()>{
        // The exact production helper receives a real ordinary owned Local
        // store here, to exercise complete read/metadata/absence with no FTP
        // service or actual publication. Transport coverage is separate.
        let t=tempfile::tempdir()?;
        let remote=t.path().join("remote");fs::create_dir(&remote)?;
        fs::create_dir(remote.join("files"))?;
        let store=Store::Local(remote.clone());
        let target=remote.join("files/item.bin");
        let neighbor=remote.join("files/neighbor.bin");
        fs::write(&neighbor,b"owned neighbor")?;
        let prior=b"owned old content";
        let divergent=b"owned new content";
        assert_eq!(prior.len(),divergent.len());
        let old=Entry{kind:"file".into(),hash:blake3::hash(prior).to_hex().to_string(),size:prior.len() as u64,..Entry::default()};
        let missing=Entry::default();
        let new=Entry{hash:blake3::hash(b"owned next content").to_hex().to_string(),size:18,..old.clone()};
        let check=|old:&Entry|already_published(DirectMode::OneWay,&store,"files/item.bin",old,&new,"item.bin");
        fs::write(&target,prior)?;
        assert!(!check(&old)?);
        assert_eq!(fs::read(&target)?,prior);
        fs::write(&target,divergent)?;
        let held=check(&old).expect_err("same-size pre-existing divergence must HOLD");
        assert!(held.to_string().contains("Direct remote content conflict"));
        assert_eq!(fs::read(&target)?,divergent);
        let held=check(&missing).expect_err("occupied first create must HOLD");
        assert!(held.to_string().contains("Direct remote create conflict"));
        assert_eq!(fs::read(&target)?,divergent);
        fs::remove_file(&target)?;
        check(&missing)?;
        assert!(check(&old).is_err(),"missing prior is not a confirmed old file");
        fs::create_dir(&target)?;
        assert!(check(&missing).is_err(),"occupied directory is not absence");
        assert!(check(&old).is_err(),"directory is not a verified prior file");
        assert!(target.is_dir());
        assert_eq!(fs::read(&neighbor)?,b"owned neighbor");
        assert_eq!(fs::read_dir(remote.join("files"))?.count(),2);
        Ok(())
    }
    #[test]
    fn ftp_published_target_readback_rejects_same_size_edits_before_ack()->Result<()>{
        // Actual ordinary own Local observer exercises the same final-target
        // helper without claiming a standard FTP server or running a product
        // publication/rename. The helper must not modify any observed bytes.
        let t=tempfile::tempdir()?;
        let remote=t.path().join("remote");fs::create_dir(&remote)?;
        fs::create_dir(remote.join("files"))?;
        let store=Store::Local(remote.clone());
        let target=remote.join("files/item.bin");let neighbor=remote.join("files/neighbor.bin");
        let intended=b"intended publication";let divergent=b"diverted publication";
        assert_eq!(intended.len(),divergent.len());fs::write(&neighbor,b"owned neighbor")?;
        let new=Entry{kind:"file".into(),hash:blake3::hash(intended).to_hex().to_string(),size:intended.len() as u64,..Entry::default()};
        let verify=||verified_ftp_published_stamp(&store,"files/item.bin",&new,"item.bin");
        fs::write(&target,intended)?;
        let stamp=verify()?;assert!(stamp.file&&stamp.size==new.size);
        assert_eq!(fs::read(&target)?,intended);
        fs::write(&target,divergent)?;
        let held=verify().expect_err("same-size final target divergence must HOLD");
        assert!(held.to_string().contains("Direct FTP published target content differs"));
        assert_eq!(fs::read(&target)?,divergent);
        fs::write(&target,b"short")?;
        assert!(verify().is_err());assert_eq!(fs::read(&target)?,b"short");
        fs::remove_file(&target)?;assert!(verify().is_err());
        fs::create_dir(&target)?;assert!(verify().is_err());assert!(target.is_dir());
        assert_eq!(fs::read(&neighbor)?,b"owned neighbor");
        assert_eq!(fs::read_dir(remote.join("files"))?.count(),2);
        Ok(())
    }
    include!("direct_s3_publication_readback_fixture.rs");
    use super::*;
    #[test]
    fn direct_additions_mode_only_accepts_its_exact_marker()->Result<()>{
        let c=Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);INSERT INTO meta VALUES('direct_reverse_required_v1','additions-v1');")?;
        assert!(direct_reverse_legacy_gate(&c).is_err());
        direct_mode_gate(&c,DirectMode::Additions)?;
        c.execute_batch("UPDATE meta SET value='other';")?;
        assert!(direct_mode_gate(&c,DirectMode::Additions).is_err());
        c.execute_batch("UPDATE meta SET value='additions-v1'; CREATE TABLE direct_pull_intent_v1(path TEXT);")?;
        assert!(direct_mode_gate(&c,DirectMode::Additions).is_err());
        Ok(())
    }
    #[test]
    fn direct_reverse_reserved_state_holds_legacy_without_new_schema(){
        let c=Connection::open_in_memory().unwrap();
        c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);").unwrap();
        direct_reverse_legacy_gate(&c).unwrap();
        for sql in [
            "CREATE TABLE DIRECT_PULL_INTENT_V1(scope BLOB);",
            "CREATE TABLE direct_gap_intent_v1(scope BLOB);",
            "CREATE TABLE direct_reverse_baseline_v1(scope BLOB);",
            "CREATE TEMP VIEW Direct_Pull_Intent_V1 AS SELECT 1;",
            "INSERT INTO meta VALUES('DIRECT_REVERSE_REQUIRED_V1','1');",
        ]{
            let db=Connection::open_in_memory().unwrap();
            db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT);").unwrap();
            db.execute_batch(sql).unwrap();
            assert!(direct_reverse_legacy_gate(&db).is_err());
        }
        assert_eq!(c.query_row("SELECT COUNT(*) FROM sqlite_schema WHERE name LIKE 'direct_reverse_%' OR name LIKE 'direct_pull_%' OR name LIKE 'direct_gap_%'",[],|r|r.get::<_,i64>(0)).unwrap(),0);
    }
    #[test]
    fn direct_paused_manual_request_waits_for_resume_or_stop(){
        let mut request=true;let mut admitted=0;
        for _ in 0..4{assert!(!direct_manual_ready(true,request));assert!(!direct_wait_wake(true,true,false,request));}
        assert!(request);assert!(direct_wait_wake(true,false,false,request));
        if direct_manual_ready(false,request){request=false;admitted+=1;}
        if direct_manual_ready(false,request){request=false;admitted+=1;}
        assert_eq!(admitted,1);assert!(!request);assert!(!direct_wait_wake(false,false,false,request));
        assert!(direct_wait_wake(false,false,false,true));assert!(direct_wait_wake(false,true,false,true));
        assert!(direct_wait_wake(true,true,true,true));assert!(direct_wait_wake(false,false,true,false));
        assert!(!direct_manual_ready(true,true));
    }
    #[test]
    fn sftp_reconnect_requires_typed_initial_lock_parent_failure(){
        assert!(Direct::sftp_identity_rejection(&anyhow::anyhow!("SSH host key verification failed")).is_none());
        let rejected=anyhow::Error::new(crate::remote_store::SftpHostIdentityError::Changed);
        assert!(matches!(Direct::sftp_identity_rejection(&rejected),Some(crate::remote_store::SftpHostIdentityError::Changed)));
        let same_text=anyhow::anyhow!("SFTP transport disconnected before lock parent mutation");
        assert!(same_text.downcast_ref::<crate::remote_store::SftpLockParentDisconnected>().is_none());
        let marked=anyhow::anyhow!("synthetic transport error").context(crate::remote_store::SftpLockParentDisconnected);
        assert!(marked.downcast_ref::<crate::remote_store::SftpLockParentDisconnected>().is_some());
        assert!(!Direct::sftp_reconnect_transport(&anyhow::anyhow!("authentication failed")));
        assert!(Direct::sftp_reconnect_transport(&std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into()));
    }
    #[test]
    fn direct_sftp_unqualified_confinement_holds_before_workspace_or_transport()->Result<()>{
        // Both ordinary POSIX-looking and Windows namespaces are unqualified.
        // No endpoint or credentials: an unintended network path cannot connect.
        let t=tempfile::tempdir()?;
        for (label,remote_root) in [("posix","/owned/posix-scope"),("windows","/D:/owned-scope")]{
            let root=t.path().join(label);let state=t.path().join(format!("state-{label}"));
            fs::create_dir(&root)?;fs::write(root.join("safe.txt"),b"SAFE_BASELINE")?;
            let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"sftp".to_owned(),options:std::collections::BTreeMap::from([("root".to_owned(),remote_root.to_owned())]),credentials:std::collections::BTreeMap::new()};
            let error=cfg.open_direct().err().context("Direct transport admission unexpectedly succeeded")?;
            ensure!(error.to_string().contains("SFTP_DIRECT_CONFINEMENT_UNAVAILABLE"),"wrong transport HOLD");
            let error=Direct::open(&root,&state,&cfg,true,false,false).err().context("ordinary Direct admission unexpectedly succeeded")?;
            ensure!(error.to_string().contains("SFTP_DIRECT_CONFINEMENT_UNAVAILABLE"),"wrong ordinary Direct HOLD");
            let preflight=Direct::preflight_index(&root,&state,true)?;
            let error=Direct::open_bidirectional(&root,&state,&cfg,true,BidirectionalOptions{delete_local:false,delete_remote:false,conflict_copy:false},preflight)
                .err().context("bidirectional Direct admission unexpectedly succeeded")?;
            ensure!(error.to_string().contains("SFTP_DIRECT_CONFINEMENT_UNAVAILABLE"),"wrong bidirectional Direct HOLD");
            ensure!(!state.exists()&&fs::read(root.join("safe.txt"))?==b"SAFE_BASELINE"&&fs::read_dir(&root)?.count()==1,
                "Direct confinement HOLD changed local workspace/state");
        }
        Ok(())
    }

    #[test]
    fn direct_destination_owner_marker_bounded_mismatch_retains_prior_state()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        for path in [&root,&remote]{fs::create_dir(path)?;}
        fs::write(root.join("sample.bin"),b"prior synthetic content")?;
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,false)?;
        d.sync(true)?;
        let owner_path=remote.join(OWNER);let owner=fs::read(&owner_path)?;
        let old_rows=local_delete_baseline_rows(&d);let old_indexes=local_delete_index_bytes(&remote);
        assert!(!owner.is_empty()&&!old_rows.is_empty()&&!old_indexes.is_empty());
        assert_eq!(d.store.direct_owner_marker_matches("no-such-synthetic-marker",&owner).unwrap_err().to_string(),"storage file missing");
        assert_eq!(d.store.direct_owner_marker_matches("files",&owner).unwrap_err().to_string(),"storage entry is not a file");
        let mut divergent=owner.clone();divergent[0]^=1;
        let mut oversized=owner.clone();oversized.resize(owner.len()+1024*1024,0x5a);
        let mut shorter=owner.clone();shorter.pop();
        for wrong in [divergent,oversized,shorter]{
            fs::write(&owner_path,&wrong)?;
            assert!(!d.store.direct_owner_marker_matches(OWNER,&owner)?);
            let e=d.sync(true).unwrap_err();
            assert!(e.to_string().contains("remote destination changed"));
            assert_eq!(local_delete_baseline_rows(&d),old_rows);
            assert_eq!(local_delete_index_bytes(&remote),old_indexes);
            assert_eq!(fs::read(&owner_path)?,wrong);
            assert_eq!(fs::read(remote.join("files/sample.bin"))?,b"prior synthetic content");
            assert_eq!(pending_count(&d),0);
            drop(d);
            let e=Direct::open(&root,&state,&cfg,false,false,false).err().context("wrong destination owner admitted")?;
            assert!(matches!(e.downcast_ref::<StartupIssue>(),Some(StartupIssue::DestinationOwnedElsewhere)));
            assert_eq!(fs::read(&owner_path)?,wrong);
            fs::write(&owner_path,&owner)?;
            d=Direct::open(&root,&state,&cfg,false,false,false)?;
            assert!(d.store.direct_owner_marker_matches(OWNER,&owner)?);
            assert_eq!(local_delete_baseline_rows(&d),old_rows);
        }
        d.sync(true)?;
        assert_eq!(local_delete_baseline_rows(&d),old_rows);
        assert_eq!(local_delete_index_bytes(&remote),old_indexes);
        assert_eq!(fs::read(&owner_path)?,owner);
        Ok(())
    }
    #[test]
    fn direct_small_local_shard_compacts_new_publication_preserves_owner_and_clean_bytes(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        for p in [&root,&remote]{fs::create_dir(p).unwrap();}
        fs::write(root.join("tiny.bin"),b"first compact synthetic bytes").unwrap();
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,true).unwrap();d.sync(true).unwrap();
        let shard=model::prefix("tiny.bin") as i64;
        assert!(small_direct_shard_layout(&d.db.db,shard));
        let p=remote.join(format!(".cloudsync-direct/index/{shard:02x}.sqlite"));
        let owner=fs::read(remote.join(OWNER)).unwrap();let first=fs::read(&p).unwrap();
        {
            let c=Connection::open_with_flags(&p,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            assert_eq!(c.query_row("PRAGMA page_size",[],|r|r.get::<_,u64>(0)).unwrap(),2048);
            assert_eq!(c.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0)).unwrap(),"ok");
            assert_eq!(c.query_row("SELECT value FROM metadata WHERE key='owner'",[],|r|r.get::<_,String>(0)).unwrap().as_bytes(),owner.as_slice());
            let rows:Vec<(String,String,String)>=c.prepare("SELECT path,entry,stamp FROM files ORDER BY path").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            let expected:Vec<(String,String,String)>=d.db.db.prepare("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path").unwrap().query_map([shard],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
            assert_eq!(rows,expected);
        }
        drop(d);let mut d=Direct::open(&root,&state,&cfg,false,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(&p).unwrap(),first);assert_eq!(pending_count(&d),0);
        assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(remote.join("files/tiny.bin")).unwrap(),b"first compact synthetic bytes");
        // Same public reader accepts legacy page size; no migration needed.
        let legacy=t.path().join("legacy-layout.sqlite");
        let c=Connection::open(&legacy).unwrap();
        c.execute_batch("PRAGMA page_size=4096;CREATE TABLE files(path TEXT PRIMARY KEY,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;CREATE TABLE metadata(key TEXT PRIMARY KEY,value TEXT NOT NULL);INSERT INTO metadata VALUES('owner','legacy-owner');INSERT INTO files VALUES('legacy','legacy-entry','legacy-stamp');").unwrap();drop(c);
        let c=Connection::open_with_flags(&legacy,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(c.query_row("PRAGMA page_size",[],|r|r.get::<_,u64>(0)).unwrap(),4096);
        assert_eq!(c.query_row("SELECT value FROM metadata WHERE key='owner'",[],|r|r.get::<_,String>(0)).unwrap(),"legacy-owner");
        assert_eq!(c.query_row("SELECT entry FROM files WHERE path='legacy'",[],|r|r.get::<_,String>(0)).unwrap(),"legacy-entry");drop(c);
        // Removing the only synthetic source must publish an owned empty
        // catalog, never omit the bucket or infer its deletion remotely.
        fs::remove_file(root.join("tiny.bin")).unwrap();
        if cfg!(windows){
        d.sync(true).unwrap();
        assert!(!remote.join("files/tiny.bin").exists());assert!(p.is_file());
        let c=Connection::open_with_flags(&p,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        assert_eq!(c.query_row("PRAGMA page_size",[],|r|r.get::<_,u64>(0)).unwrap(),2048);
        assert_eq!(c.query_row("SELECT COUNT(*) FROM files",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        assert_eq!(c.query_row("SELECT value FROM metadata WHERE key='owner'",[],|r|r.get::<_,String>(0)).unwrap().as_bytes(),owner.as_slice());drop(c);
        assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        }else{
            assert_unqualified_local_delete_holds(&mut d,&remote);
            assert_eq!(fs::read(remote.join("files/tiny.bin")).unwrap(),b"first compact synthetic bytes");
            assert_eq!(fs::read(&p).unwrap(),first);
            fs::write(root.join("tiny.bin"),b"first compact synthetic bytes").unwrap();
            d.sync(true).unwrap();assert_eq!(pending_count(&d),0);
        }
        let memory=Connection::open_in_memory().unwrap();
        assert!(!small_direct_shard_layout(&memory,0)); // unknown schema
        memory.execute_batch("CREATE TABLE direct_files(path TEXT,shard INTEGER,entry TEXT,stamp TEXT); INSERT INTO direct_files VALUES('a',0,'x','y')").unwrap();
        assert!(small_direct_shard_layout(&memory,0));
        memory.execute("UPDATE direct_files SET entry=?1",["x".repeat(1025)]).unwrap();
        assert!(!small_direct_shard_layout(&memory,0)); // oversized serialized row
        memory.execute_batch("DELETE FROM direct_files;INSERT INTO direct_files VALUES('a',0,'x','y'),('b',0,'x','y'),('c',0,'x','y'),('d',0,'x','y'),('e',0,'x','y');").unwrap();
        assert!(!small_direct_shard_layout(&memory,0)); // dense bucket
    }
    #[cfg(windows)]
    #[test]
    fn direct_additions_download_reopen_after_commit_failure_and_conflict()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root)?;
        let cfg=local_config(&remote);
        let open=|initialize|Direct::open_additions(&root,&state,&cfg,initialize,Direct::preflight_index(&root,&state,initialize)?);
        fs::write(root.join("out"),b"outgoing")?;
        let mut d=open(true)?;
        d.sync(true)?;
        assert_eq!(fs::read(remote.join("files/out"))?,b"outgoing");
        fs::create_dir(remote.join("files/nested"))?;
        let target=remote.join("files/nested/in");
        fs::write(&target,b"incoming")?;
        d.db.db.execute_batch("CREATE TEMP TRIGGER fail_addition BEFORE INSERT ON direct_files WHEN NEW.path='nested/in' BEGIN SELECT RAISE(ABORT,'fixture adoption failure'); END;")?;
        let error=d.sync(true).unwrap_err();
        assert!(format!("{error:#}").contains("fixture adoption failure"));
        assert_eq!(fs::read(root.join("nested/in"))?,b"incoming");
        assert!(!baseline_paths(&d).iter().any(|p|p=="nested/in"));
        drop(d);
        assert!(Direct::open(&root,&state,&cfg,false,false,false).is_err());
        let mut d=open(false)?;
        d.sync(true)?;
        assert_eq!(baseline_paths(&d),vec!["nested","nested/in","out"]);
        assert_eq!(pending_count(&d),0);
        let before=local_delete_baseline_rows(&d);
        let mtime=fs::metadata(&target)?.modified()?;
        fs::write(&target,b"external")?;
        File::options().write(true).open(&target)?.set_modified(mtime)?;
        assert!(d.sync(true).unwrap_err().to_string().contains("content conflict"));
        assert_eq!(fs::read(root.join("nested/in"))?,b"incoming");
        assert_eq!(fs::read(&target)?,b"external");
        assert_eq!(local_delete_baseline_rows(&d),before);
        Ok(())
    }
    fn local_config(remote:&Path)->Config{
        Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().unwrap().into())]),credentials:Default::default()}
    }
    fn baseline_paths(d:&Direct)->Vec<String>{
        d.db.db.prepare("SELECT path FROM direct_files ORDER BY path").unwrap().query_map([],|r|r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }
    fn pending_count(d:&Direct)->u64{
        d.db.db.query_row("SELECT COUNT(*) FROM client_pending",[],|r|r.get(0)).unwrap()
    }

    // A non-Windows Local backend has no qualified identity-bound delete lease.
    // Compare the acknowledged rows and published index bytes before and after
    // the exact expected refusal, not merely a generic error.
    fn local_delete_baseline_rows(d:&Direct)->Vec<(String,i64,String,String)>{
        d.db.db.prepare("SELECT path,shard,entry,stamp FROM direct_files ORDER BY path").unwrap().query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap()
    }
    fn local_delete_index_bytes(remote:&Path)->Vec<(std::ffi::OsString,Vec<u8>)>{
        let mut rows=Vec::new();
        for entry in fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap(){
            let entry=entry.unwrap();
            if entry.path().extension().and_then(|x|x.to_str())==Some("sqlite"){
                assert!(entry.file_type().unwrap().is_file());rows.push((entry.file_name(),fs::read(entry.path()).unwrap()));
            }
        }
        rows.sort_by(|a,b|a.0.cmp(&b.0));rows
    }
    fn assert_unqualified_local_delete_holds(d:&mut Direct,remote:&Path){
        assert!(!cfg!(windows));
        let rows=local_delete_baseline_rows(d);let indexes=local_delete_index_bytes(remote);let owner=fs::read(remote.join(OWNER)).unwrap();
        let error=d.sync(true).unwrap_err();
        assert!(format!("{error:#}").contains("Direct identity-bound delete unavailable for this backend"));
        assert_eq!(local_delete_baseline_rows(d),rows);
        assert_eq!(local_delete_index_bytes(remote),indexes);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert!(pending_count(d)>0);
    }
    fn remote_index_paths(remote:&Path)->Vec<String>{
        let mut out=Vec::new();
        for entry in fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap(){
            let path=entry.unwrap().path();
            if path.extension().and_then(|x|x.to_str())!=Some("sqlite"){continue;}
            let c=Connection::open(path).unwrap();
            out.extend(c.prepare("SELECT path FROM files ORDER BY path").unwrap().query_map([],|r|r.get::<_,String>(0)).unwrap().map(|r|r.unwrap()));
        }
        out.sort();out
    }
    fn directory_tree(root:&Path){
        for p in ["dir/sub/deeper","dir2","keep"]{fs::create_dir_all(root.join(p)).unwrap();}
        fs::write(root.join("dir/a.txt"),b"a").unwrap();
        fs::write(root.join("dir/sub/b.txt"),b"b").unwrap();
        fs::write(root.join("dir/sub/deeper/c.txt"),b"c").unwrap();
        fs::write(root.join("dir2/sibling.txt"),b"sibling").unwrap();
        fs::write(root.join("keep/kept.txt"),b"kept").unwrap();
    }

    /// Actual Direct API fixture; no backend/account outside its new TempDir.
    #[test]
    fn direct_summary_cache_real_noop_mutation_and_error_invalidation(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let remote=t.path().join("remote");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();fs::write(root.join("a"),b"old").unwrap();fs::write(root.join("neighbor"),b"sentinel").unwrap();
        let cfg=local_config(&remote);let mut d=Direct::open(&root,&state,&cfg,true,false,false).unwrap();
        d.sync(true).unwrap();assert!(!d.last_summary_reused);let c=d.summary_cache.unwrap();assert_eq!((c.files,c.bytes),(2,11));
        let owner=fs::read(remote.join(OWNER)).unwrap();let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("a")));
        let shard_bytes=fs::read(&shard).unwrap();assert_eq!(pending_count(&d),0);
        d.sync(true).unwrap();assert!(d.last_summary_reused);let c=d.summary_cache.unwrap();assert_eq!((c.files,c.bytes),(2,11));assert_eq!(fs::read(&shard).unwrap(),shard_bytes);
        // Ordinary actual file edit must use a fresh full query.
        fs::write(root.join("a"),b"longer revised fixture").unwrap();d.sync(true).unwrap();assert!(!d.last_summary_reused);assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"longer revised fixture");
        let expected=(2,fs::metadata(root.join("a")).unwrap().len()+8);let c=d.summary_cache.unwrap();assert_eq!((c.files,c.bytes),expected);d.sync(true).unwrap();assert!(d.last_summary_reused);
        // Separate ordinary SQLite connection commits to this exact synthetic
        // index only; a cache trained on the earlier stamp must not be reused.
        let ext=Connection::open(state.join("direct.db")).unwrap();ext.execute_batch("CREATE TABLE summary_external_fixture(n INTEGER); INSERT INTO summary_external_fixture VALUES(1);").unwrap();drop(ext);
        d.sync(true).unwrap();assert!(!d.last_summary_reused);assert_eq!((d.summary_cache.unwrap().files,d.summary_cache.unwrap().bytes),expected);
        d.sync(true).unwrap();assert!(d.last_summary_reused);
        // Intentional owned fixture fault, exactly the same raw-JSON style
        // used by the existing shard corruption tests. No trigger obstructs it.
        let old:String=d.db.db.query_row("SELECT entry FROM direct_files WHERE path='a'",[],|r|r.get(0)).unwrap();
        d.db.db.execute("UPDATE direct_files SET entry=?1 WHERE path='a'",[vec![255u8]]).unwrap();
        assert!(d.sync(true).is_err());assert!(d.summary_cache.is_none());assert!(!d.last_summary_reused);assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"longer revised fixture");
        d.db.db.execute("UPDATE direct_files SET entry=?1 WHERE path='a'",[old]).unwrap();d.sync(true).unwrap();assert!(!d.last_summary_reused);
        let c=d.summary_cache.unwrap();assert_eq!((c.files,c.bytes),expected);d.sync(true).unwrap();assert!(d.last_summary_reused);
        // An owner mismatch remains an early error and invalidates cache;
        // only restore our synthetic original marker afterwards.
        fs::write(remote.join(OWNER),b"fixture owner mismatch").unwrap();
        assert!(d.sync(true).is_err());assert!(d.summary_cache.is_none());assert!(!d.last_summary_reused);assert_eq!(fs::read(remote.join(OWNER)).unwrap(),b"fixture owner mismatch");
        fs::write(remote.join(OWNER),&owner).unwrap();drop(d);
        let mut reopened=Direct::open(&root,&state,&cfg,false,false,false).unwrap();assert!(reopened.summary_cache.is_none());reopened.sync(true).unwrap();assert!(!reopened.last_summary_reused);
        assert_eq!(pending_count(&reopened),0);assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);assert_eq!(fs::read(remote.join("files/neighbor")).unwrap(),b"sentinel");let c=reopened.summary_cache.unwrap();assert_eq!((c.files,c.bytes),expected);
    }
    /// Negative readiness gate, not bidirectional acceptance. Same profile,
    /// same index, delete OFF; a true two-way backend must pass equality
    /// rather than the current intentionally asserted divergence.
    #[test]
    fn direct_same_profile_offline_both_sides_is_not_bidirectional(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");fs::create_dir(&root).unwrap();
        fs::write(root.join("left-edit"),b"left baseline").unwrap();fs::write(root.join("right-edit"),b"right baseline").unwrap();
        let cfg=local_config(&remote);let hash=|p:&Path|blake3::hash(&fs::read(p).unwrap());
        let mut d=Direct::open(&root,&state,&cfg,true,false,false).unwrap();d.sync(true).unwrap();let owner=fs::read(remote.join(OWNER)).unwrap();
        for f in ["left-edit","right-edit"]{assert_eq!(hash(&root.join(f)),hash(&remote.join("files").join(f)));}drop(d);
        fs::write(root.join("left-edit"),b"local edited during outage").unwrap();fs::write(root.join("local-new"),b"local created during outage").unwrap();
        fs::write(remote.join("files/right-edit"),b"remote edited during outage").unwrap();fs::write(remote.join("files/remote-new"),b"remote created during outage").unwrap();
        let remote_edit=hash(&remote.join("files/right-edit"));let remote_new=hash(&remote.join("files/remote-new"));
        let mut d=Direct::open(&root,&state,&cfg,false,false,false).unwrap();d.sync(true).unwrap();
        for f in ["left-edit","local-new"]{assert_eq!(hash(&root.join(f)),hash(&remote.join("files").join(f)));}
        assert_ne!(hash(&root.join("right-edit")),remote_edit,"negative readiness: current Direct cannot download remote edit");
        assert!(!root.join("remote-new").exists(),"negative readiness: current Direct cannot discover remote create");
        assert_eq!(hash(&remote.join("files/right-edit")),remote_edit);assert_eq!(hash(&remote.join("files/remote-new")),remote_new);
        let owner_after=fs::read(remote.join(OWNER)).unwrap();assert_eq!(owner_after,owner);assert_eq!(pending_count(&d),0);
        let left_before=hash(&remote.join("files/left-edit"));let mtime=fs::metadata(remote.join("files/left-edit")).unwrap().modified().unwrap();assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|q|q.get::<_,u64>(0)).unwrap(),0);d.sync(true).unwrap();assert!(d.last_summary_reused);assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|q|q.get::<_,u64>(0)).unwrap(),0);assert_eq!(pending_count(&d),0);assert_eq!(hash(&remote.join("files/left-edit")),left_before);
        assert_eq!(fs::metadata(remote.join("files/left-edit")).unwrap().modified().unwrap(),mtime);assert_eq!(hash(&remote.join("files/right-edit")),remote_edit);assert_eq!(hash(&remote.join("files/remote-new")),remote_new);assert!(!root.join("remote-new").exists());
    }
    #[cfg(windows)]
    #[test]
    fn busy_source_retained_healthy_peer_uploads_and_release_retries()->Result<()>{
        use std::os::windows::fs::OpenOptionsExt;
        // Exact owned synthetic fixture only. A genuine sharing violation
        // (not a compatible read handle) simulates an unavailable source.
        let temporary=tempfile::tempdir()?;
        let root=temporary.path().join("local");let state=temporary.path().join("state");
        let remote=temporary.path().join("remote");fs::create_dir(&root)?;
        fs::write(root.join("a-blocked"),b"prior a")?;fs::write(root.join("z-healthy"),b"prior z")?;
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,false)?;d.sync(true)?;
        fs::write(root.join("a-blocked"),b"new unavailable a")?;
        fs::write(root.join("z-healthy"),b"new healthy z")?;
        let unavailable=fs::OpenOptions::new().read(true).share_mode(0).open(root.join("a-blocked"))?;
        let result=d.sync(true);
        if let Err(error)=result{ensure!(cloudsync_base::upload_source::is_deferred(error.as_ref()),"unexpected busy result: {error:#}");}
        assert_eq!(fs::read(remote.join("files/a-blocked"))?,b"prior a");
        assert_eq!(fs::read(remote.join("files/z-healthy"))?,b"new healthy z");
        drop(unavailable);d.sync(true)?;
        assert_eq!(fs::read(remote.join("files/a-blocked"))?,b"new unavailable a");
        assert_eq!(fs::read(remote.join("files/z-healthy"))?,b"new healthy z");
        Ok(())
    }
    #[test]
    fn verified_source_eof_drift_rejected_without_publication()->Result<()>{
        use std::io::{Seek,SeekFrom};
        #[cfg(windows)]
        assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
        let mut t=tempfile::tempdir()?;t.disable_cleanup(true);
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root)?;
        let guard=b"owned verified-source fixture guard";
        fs::write(root.join("guard.bin"),guard)?;
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,false)?;
        d.sync(true)?;
        let baseline=local_delete_baseline_rows(&d);
        let indexes=local_delete_index_bytes(&remote);
        let owner=fs::read(remote.join(OWNER))?;
        let peer=remote.join("files").join("guard.bin");
        let peer_id=model::file_key(&peer,&fs::symlink_metadata(&peer)?);
        ensure!(!peer_id.is_empty()&&fs::read(&peer)?==guard&&baseline.len()==1&&!indexes.is_empty(),"fixture baseline not established");
        let assert_unchanged=||->Result<()>{
            ensure!(local_delete_baseline_rows(&d)==baseline&&local_delete_index_bytes(&remote)==indexes&&fs::read(remote.join(OWNER))?==owner,"source verification changed baseline or published index");
            ensure!(pending_count(&d)==0&&d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|r|r.get::<_,u64>(0))?==0,"source verification changed pending state");
            let peer_entries=fs::read_dir(remote.join("files"))?.collect::<std::io::Result<Vec<_>>>()?;
            ensure!(peer_entries.len()==1&&peer_entries[0].file_name()==std::ffi::OsStr::new("guard.bin"),"source verification published a candidate");
            ensure!(fs::read(&peer)?==guard&&model::file_key(&peer,&fs::symlink_metadata(&peer)?)==peer_id,"source verification changed prior physical bytes");
            Ok(())
        };
        // Read the actual verified_source helper for unchanged file lengths
        // spanning the new buffer floor and original 1 MiB cap/EOF boundary.
        for size in [0usize,32,4096,4097,1024*1024-1,1024*1024,1024*1024+1]{
            let name=format!("owned-exact-{size}.bin");
            let path=root.join(&name);
            let payload:Vec<u8>=(0..size).map(|i|(i%251) as u8).collect();
            fs::write(&path,&payload)?;
            let expected=d.w.inspect(&name,None,true)?;
            let id=model::file_key(&path,&fs::symlink_metadata(&path)?);
            ensure!(!id.is_empty()&&expected.kind=="file"&&expected.size==size as u64&&expected.hash==model::digest(&payload),"fixture observation differs");
            let checked=d.verified_source(&name,&expected)?;
            ensure!(fs::canonicalize(checked.path())?==fs::canonicalize(&path)?&&checked._generated.is_none(),"verified ordinary source unexpectedly staged");
            let mut handle=checked.held.open_reader()?;handle.seek(SeekFrom::Start(0))?;
            let mut actual=Vec::new();handle.read_to_end(&mut actual)?;
            ensure!(actual==payload&&handle.metadata()?.len()==size as u64,"verified reader bytes differ");
            drop(checked);
            ensure!(fs::read(&path)?==payload&&model::file_key(&path,&fs::symlink_metadata(&path)?)==id,"verified copy changed original");
            assert_unchanged()?;
        }
        // Deterministic drift between observation and helper invocation, not
        // a claimed mid-read race. The observed entry is deliberately stale.
        for (label,old,new) in [
            ("empty-growth",vec![],vec![1]),
            ("growth",vec![2;32],vec![2;33]),
            ("shrink",vec![3;32],vec![3;31]),
            ("same-size",vec![4;32],vec![5;32]),
        ]{
            let name=format!("owned-drift-{label}.bin");let path=root.join(&name);
            fs::write(&path,&old)?;
            let expected=d.w.inspect(&name,None,true)?;
            let id=model::file_key(&path,&fs::symlink_metadata(&path)?);
            ensure!(!id.is_empty()&&expected.kind=="file"&&expected.size==old.len() as u64&&expected.hash==model::digest(&old),"stale fixture observation differs");
            fs::write(&path,&new)?;
            ensure!(model::file_key(&path,&fs::symlink_metadata(&path)?)==id&&fs::read(&path)?==new,"fixture drift changed identity or wrong bytes");
            let error=d.verified_source(&name,&expected).err().context("stale source accepted")?;
            ensure!(error.to_string()==format!("local file changed during copy: {name}"),"stale source error differs");
            ensure!(fs::read(&path)?==new&&model::file_key(&path,&fs::symlink_metadata(&path)?)==id,"failed copy changed original");
            assert_unchanged()?;
        }
        drop(d);t.disable_cleanup(false);Ok(())
    }
    #[test]
    fn direct_journal_unavailable_start_and_resume_verify_same_metadata_bytes(){
        // This dedicated fixture requests the ordinary full-scan fallback,
        // never changes global process env and never opens a real volume USN.
        #[cfg(windows)]
        assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"),"run this fixture with isolated child CLOUDSYNC_USN_ACCESS=off");
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();let path=root.join("a");fs::write(&path,b"aaa").unwrap();
        // A recent time alone would have the file read again.
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_modified(std::time::SystemTime::now()-Duration::from_secs(3600)).unwrap();
        let cfg=local_config(&remote);let mut d=Direct::open(&root,&state,&cfg,true,false,false).unwrap();d.sync(true).unwrap();
        let initial=fs::metadata(&path).unwrap();let stamp=initial.modified().unwrap();let identity=model::file_key(&path,&initial);
        let rewrite=|bytes:&[u8]|{
            fs::write(&path,bytes).unwrap();
            fs::OpenOptions::new().write(true).open(&path).unwrap().set_modified(stamp).unwrap();
            let m=fs::metadata(&path).unwrap();assert_eq!(m.modified().unwrap(),stamp);assert_eq!(m.len(),initial.len());assert_eq!(model::file_key(&path,&m),identity);
        };
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"aaa");drop(d);
        // Reopen exact profile and state. No journal is available, and
        // size/mtime/identity alone cannot reveal the changed contents.
        rewrite(b"bbb");let mut d=Direct::open(&root,&state,&cfg,false,false,false).unwrap();
        assert!(d.db.db.query_row("SELECT value FROM meta WHERE key='ntfs_usn_cursor'",[],|r|r.get::<_,String>(0)).optional().unwrap().is_none());
        d.sync_with_journal_boundary(false,true).unwrap();
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"bbb");
        // A non-boundary pass still uses the ordinary soft scan. The first
        // resume-equivalent call must perform verified hashing once.
        rewrite(b"ccc");d.sync_with_journal_boundary(false,false).unwrap();assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"bbb");
        d.sync_with_journal_boundary(false,true).unwrap();assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"ccc");
        d.sync_with_journal_boundary(false,false).unwrap();assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"ccc");assert_eq!(pending_count(&d),0);
    }
    /// The file system clock moves in steps, so an edit right after a pass can
    /// leave size and time as they were.
    #[test]
    fn an_edit_with_the_same_time_as_the_last_scan_is_uploaded(){
        let t=tempfile::tempdir().unwrap();let (root,remote)=(t.path().join("root"),t.path().join("remote"));
        fs::create_dir(&root).unwrap();let path=root.join("a");fs::write(&path,b"aaa").unwrap();
        let mut d=Direct::open(&root,&t.path().join("state"),&local_config(&remote),true,false,false).unwrap();d.sync(true).unwrap();
        let stamp=fs::metadata(&path).unwrap().modified().unwrap();
        fs::write(&path,b"bbb").unwrap();
        fs::OpenOptions::new().write(true).open(&path).unwrap().set_modified(stamp).unwrap();
        d.sync_with_journal_boundary(false,false).unwrap();
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"bbb");
    }
    // Ordinary Local regression: verified source must precede destructive type replacement.
    #[test]
    fn direct_directory_to_file_unavailable_source_keeps_prior_remote_tree(){
        #[cfg(windows)]
        assert_eq!(std::env::var("CLOUDSYNC_USN_ACCESS").as_deref(),Ok("off"));
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");
        let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir_all(root.join("item/sub")).unwrap();
        fs::write(root.join("item/sub/old.bin"),b"ordinary prior tree bytes").unwrap();
        fs::write(root.join("neighbor"),b"ordinary neighbor").unwrap();
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,true).unwrap();
        d.sync(true).unwrap();
        let baseline=baseline_paths(&d);
        let baseremote=remote_index_paths(&remote);
        let rows=|d:&Direct|->Vec<(String,i64,String,String)>{
            let mut q=d.db.db.prepare("SELECT path,shard,entry,stamp FROM direct_files ORDER BY path").unwrap();
            let v=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();v
        };
        let shard_bytes=||->Vec<(std::ffi::OsString,Vec<u8>)>{
            let mut v=Vec::new();
            for item in fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap(){
                let item=item.unwrap();let p=item.path();
                if p.extension().and_then(|x|x.to_str())==Some("sqlite"){
                    assert!(item.file_type().unwrap().is_file());v.push((item.file_name(),fs::read(p).unwrap()));
                }
            }
            v.sort_by(|a,b|a.0.cmp(&b.0));v
        };
        let baseline_rows=rows(&d);let baseline_shards=shard_bytes();assert!(!baseline_shards.is_empty());
        let baseline_pending=pending_count(&d);assert_eq!(baseline_pending,0);
        let old:Entry=serde_json::from_str(&d.db.db.query_row("SELECT entry FROM direct_files WHERE path='item'",[],|r|r.get::<_,String>(0)).unwrap()).unwrap();
        assert_eq!(old.kind,"dir");
        // Preserve the fixture's original local directory as a sibling of root.
        // Model observation followed by ordinary unavailability; no concurrent task.
        fs::rename(root.join("item"),t.path().join("prior-tree")).unwrap();
        fs::write(root.join("item"),b"ordinary new file").unwrap();
        let observed=d.w.inspect("item",None,true).unwrap();assert_eq!(observed.kind,"file");
        fs::rename(root.join("item"),t.path().join("new-file-retained")).unwrap();
        let rules=d.read_rules().unwrap();
        // The product normally holds this same cooperative writer lock around apply.
        let writer=d.store.lock(".cloudsync-direct/write.lock").unwrap();
        assert!(d.apply("item",&observed,&old,&rules).is_err());
        drop(writer);
        // Required invariant: no destructive replacement until new source is verified.
        assert_eq!(fs::read(remote.join("files/item/sub/old.bin")).unwrap(),b"ordinary prior tree bytes");
        assert_eq!(fs::read(remote.join("files/neighbor")).unwrap(),b"ordinary neighbor");
        assert_eq!(baseline_paths(&d),baseline);assert_eq!(remote_index_paths(&remote),baseremote);
        assert_eq!(rows(&d),baseline_rows);assert_eq!(shard_bytes(),baseline_shards);assert_eq!(pending_count(&d),baseline_pending);
        assert_eq!(fs::read(t.path().join("prior-tree/sub/old.bin")).unwrap(),b"ordinary prior tree bytes");
        assert_eq!(fs::read(t.path().join("new-file-retained")).unwrap(),b"ordinary new file");
        // Ordinary retry with the exact observed source available again.
        fs::rename(t.path().join("new-file-retained"),root.join("item")).unwrap();
        if cfg!(windows){
        d.sync(true).unwrap();assert_eq!(fs::read(remote.join("files/item")).unwrap(),b"ordinary new file");
        assert_eq!(fs::read(remote.join("files/neighbor")).unwrap(),b"ordinary neighbor");
        assert_eq!(pending_count(&d),0);
        }else{
            assert_unqualified_local_delete_holds(&mut d,&remote);
            assert_eq!(fs::read(remote.join("files/item/sub/old.bin")).unwrap(),b"ordinary prior tree bytes");
            assert_eq!(fs::read(remote.join("files/neighbor")).unwrap(),b"ordinary neighbor");
            assert_eq!(fs::read(root.join("item")).unwrap(),b"ordinary new file");
            assert_eq!(rows(&d),baseline_rows);assert_eq!(shard_bytes(),baseline_shards);
        }
    }
    #[test]
    fn direct_selected_scope_protects_excluded_descendants_and_type_changes(){
        use cloudsync_base::allow_roots::{LocalPolicyStore,Proposal,Selection,Outcome};
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        for p in ["dir/private","dir/manual","dir/active"]{fs::create_dir_all(root.join(p)).unwrap();}
        fs::write(root.join("dir/private/p.txt"),b"private retained").unwrap();
        fs::write(root.join("dir/manual/m.txt"),b"manual retained").unwrap();
        fs::write(root.join("dir/active/a.txt"),b"active remove").unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        let selection=d.selection_binding().clone();let store=LocalPolicyStore::open(state.clone(),selection.clone()).unwrap();
        let scope=Selection::Overrides{default_include:true,prefix:vec![("dir/private".into(),false)]};
        assert_eq!(store.apply(0,&selection,Proposal::Replace(scope)).unwrap(),Outcome::Committed(1));
        fs::write(state.join("exclusions.manual.txt"),b"path:dir/manual\n").unwrap();d.sync(true).unwrap();
        let owned=root.join("dir").canonicalize().unwrap();assert!(owned.starts_with(root.canonicalize().unwrap()));fs::remove_dir_all(&owned).unwrap();
        if cfg!(windows){d.sync(true).unwrap();}else{assert_unqualified_local_delete_holds(&mut d,&remote);}
        assert_eq!(fs::read(remote.join("files/dir/private/p.txt")).unwrap(),b"private retained");
        assert_eq!(fs::read(remote.join("files/dir/manual/m.txt")).unwrap(),b"manual retained");
        if cfg!(windows){assert!(!remote.join("files/dir/active/a.txt").exists());}
        else{assert_eq!(fs::read(remote.join("files/dir/active/a.txt")).unwrap(),b"active remove");}
        assert!(remote.join("files/dir").is_dir());
        let before=baseline_paths(&d);
        fs::write(root.join("dir"),b"replacement file").unwrap();
        assert!(d.sync(true).is_err());
        assert_eq!(fs::read(remote.join("files/dir/private/p.txt")).unwrap(),b"private retained");
        assert_eq!(fs::read(remote.join("files/dir/manual/m.txt")).unwrap(),b"manual retained");
        assert_eq!(baseline_paths(&d),before);
        assert!(remote.join("files/dir").is_dir());
    }
    #[test]
    fn direct_reinclude_missing_remote_requires_real_observation_before_delete(){
        use cloudsync_base::allow_roots::{LocalPolicyStore,Proposal,Selection,Outcome};
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir_all(root.join("skip")).unwrap();fs::write(root.join("skip/file.txt"),b"old").unwrap();
        fs::write(root.join("ordinary.txt"),b"ordinary").unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(selected_protected_missing_count(&d.db.db),Some(0));
        let binding=d.selection_binding().clone();let store=LocalPolicyStore::open(state.clone(),binding.clone()).unwrap();
        let excluded=Selection::Overrides{default_include:true,prefix:vec![("skip".into(),false)]};
        assert_eq!(store.apply(0,&binding,Proposal::Replace(excluded)).unwrap(),Outcome::Committed(1));
        fs::remove_file(root.join("ordinary.txt")).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/ordinary.txt")).unwrap(),b"ordinary"); // scope edit did not propagate concurrent absence
        assert_eq!(selected_protected_missing_count(&d.db.db),Some(1)); // excluded rows are not counted
        let owned=root.join("skip").canonicalize().unwrap();assert!(owned.starts_with(root.canonicalize().unwrap()));fs::remove_dir_all(&owned).unwrap();
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/skip/file.txt")).unwrap(),b"old");
        assert_eq!(store.apply(1,&binding,Proposal::Replace(Selection::All)).unwrap(),Outcome::Committed(2));
        d.sync(true).unwrap();
        assert_eq!(selected_protected_missing_count(&d.db.db),Some(3)); // entries: ordinary file, skip directory and file
        assert_eq!(fs::read(remote.join("files/skip/file.txt")).unwrap(),b"old");drop(d);
        let mut d=Direct::open(&root,&state,&config,false,false,true).unwrap();
        assert_eq!(d.selection_binding(),&binding);d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/skip/file.txt")).unwrap(),b"old");
        fs::create_dir_all(root.join("skip")).unwrap();fs::write(root.join("skip/file.txt"),b"observed again").unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/skip/file.txt")).unwrap(),b"observed again");
        assert_eq!(selected_protected_missing_count(&d.db.db),Some(1));
        // Re-observation allows the edit, but the legacy in-place
        // replacement has no same-stage physical delete token yet.
        fs::remove_file(root.join("skip/file.txt")).unwrap();assert!(d.sync(true).is_err());
        assert_eq!(fs::read(remote.join("files/skip/file.txt")).unwrap(),b"observed again");
        assert!(pending_count(&d)>0);
        assert_eq!(fs::read(remote.join("files/ordinary.txt")).unwrap(),b"ordinary");
        assert_eq!(selected_protected_missing_count(&d.db.db),Some(1));
        assert_eq!(selected_protected_missing_count(&Connection::open_in_memory().unwrap()),None); // unavailable, not zero
    }
    // Characterize path-based moves across selection boundaries. Selected
    // source disappearance is a deletion only under an already observed
    // stable scope and explicit delete enablement; this is not a remote rename.
    #[test]
    fn direct_selection_boundary_moves_keep_excluded_paths_and_scope_transition(){
        use cloudsync_base::allow_roots::{LocalPolicyStore,Proposal,Selection,Outcome};
        for delete_remote in [false,true]{
            for stable_scope in [false,true]{
                let t=tempfile::tempdir().unwrap();
                let root=t.path().join("root");let remote=t.path().join("remote");let state=t.path().join("state");
                for p in ["same","active","private"]{fs::create_dir_all(root.join(p)).unwrap();}
                let moves=[
                    ("same/old-selected.txt","same/new-excluded.txt",b"same-out".as_slice(),false),
                    ("same/old-excluded.txt","same/new-selected.txt",b"same-in".as_slice(),true),
                    ("active/old-selected.txt","private/new-excluded.txt",b"cross-out".as_slice(),false),
                    ("private/old-excluded.txt","active/new-selected.txt",b"cross-in".as_slice(),true),
                ];
                for (from,_,data,_) in moves{fs::write(root.join(from),data).unwrap();}
                fs::write(root.join("neighbor.txt"),b"unrelated own bytes").unwrap();
                let cfg=local_config(&remote);
                let mut d=Direct::open(&root,&state,&cfg,true,true,delete_remote).unwrap();d.sync(true).unwrap();
                let owner=fs::read(remote.join(OWNER)).unwrap();
                let binding=d.selection_binding().clone();let store=LocalPolicyStore::open(state.clone(),binding.clone()).unwrap();
                let scope=Selection::Overrides{default_include:true,prefix:vec![
                    ("same/new-excluded.txt".into(),false),("same/old-excluded.txt".into(),false),("private".into(),false),
                ]};
                assert_eq!(store.apply(0,&binding,Proposal::Replace(scope)).unwrap(),Outcome::Committed(1));
                if stable_scope{d.sync(true).unwrap();}
                // All moves are non-overwriting, inside the new fixture only.
                for (from,to,_,_) in moves{
                    assert!(!root.join(to).exists());fs::rename(root.join(from),root.join(to)).unwrap();
                }
                // The qualified Local held-delete lease is Windows-only. A
                // stable selected-source deletion on other platforms must hold.
                // Earlier sorted selected-target publications may still commit;
                // compare every prior acknowledged row, not a false full rollback.
                let old_rows=local_delete_baseline_rows(&d);
                for _ in 0..2{
                    if !cfg!(windows)&&stable_scope&&delete_remote{
                        let error=d.sync(true).unwrap_err();
                        assert!(format!("{error:#}").contains("Direct identity-bound delete unavailable for this backend"));
                        let after=local_delete_baseline_rows(&d);
                        for row in &old_rows{assert!(after.contains(row),"prior acknowledged row changed");}
                        let indexed=remote_index_paths(&remote);
                        for (from,to,data,into_selected) in moves{
                            assert_eq!(fs::read(root.join(to)).unwrap(),data);assert!(!root.join(from).exists());
                            let from_remote=remote.join("files").join(from);let to_remote=remote.join("files").join(to);
                            assert_eq!(fs::read(from_remote).unwrap(),data);assert!(indexed.contains(&from.to_owned()));
                            if into_selected{
                                if to_remote.exists(){assert_eq!(fs::read(to_remote).unwrap(),data);}
                                assert!(d.protected_missing(from).unwrap());
                            }else{
                                assert!(!to_remote.exists());assert!(!d.protected_missing(from).unwrap());
                            }
                        }
                        // active/new-selected sorts before the first blocked
                        // deletion (active/old-selected), so it must be published.
                        assert_eq!(fs::read(remote.join("files/active/new-selected.txt")).unwrap(),b"cross-in");
                        assert!(d.db.db.query_row("SELECT EXISTS(SELECT 1 FROM client_pending WHERE path='active/old-selected.txt')",[],|r|r.get::<_,bool>(0)).unwrap());
                        assert!(pending_count(&d)>0);
                        assert_eq!(fs::read(remote.join("files/neighbor.txt")).unwrap(),b"unrelated own bytes");
                        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
                        continue;
                    }
                    d.sync(true).unwrap();
                    for (from,to,data,into_selected) in moves{
                        assert_eq!(fs::read(root.join(to)).unwrap(),data);
                        assert!(!root.join(from).exists());
                        let from_remote=remote.join("files").join(from);let to_remote=remote.join("files").join(to);
                        if into_selected{
                            // Excluded source remains unchanged, selected target uploads.
                            assert_eq!(fs::read(&from_remote).unwrap(),data);
                            assert_eq!(fs::read(&to_remote).unwrap(),data);
                        }else{
                            // Excluded target must not upload; only explicit stable
                            // selected-source deletion can remove the old remote path.
                            assert!(!to_remote.exists());
                            if stable_scope&&delete_remote{assert!(!from_remote.exists());}
                            else{assert_eq!(fs::read(&from_remote).unwrap(),data);}
                            if !stable_scope{assert!(d.protected_missing(from).unwrap());}
                        }
                    }
                    assert_eq!(fs::read(remote.join("files/neighbor.txt")).unwrap(),b"unrelated own bytes");
                    assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
                    assert_eq!(pending_count(&d),0);
                    assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|r|r.get::<_,u64>(0)).unwrap(),0);
                }
            }
        }
    }
    #[test]
    fn direct_traversal_only_ancestor_does_not_upload_replacement_file(){
        use cloudsync_base::allow_roots::{LocalPolicyStore,Proposal,Selection};
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir_all(root.join("dir/selected")).unwrap();fs::create_dir_all(root.join("dir/unselected")).unwrap();
        fs::write(root.join("dir/selected/a.txt"),b"selected").unwrap();fs::write(root.join("dir/unselected/b.txt"),b"not selected").unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();
        let binding=d.selection_binding().clone();let store=LocalPolicyStore::open(state.clone(),binding.clone()).unwrap();
        store.apply(0,&binding,Proposal::Replace(Selection::Only(vec!["dir/selected".into()]))).unwrap();
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir/selected/a.txt")).unwrap(),b"selected");assert!(!remote.join("files/dir/unselected").exists());
        let owned=root.join("dir").canonicalize().unwrap();assert!(owned.starts_with(root.canonicalize().unwrap()));fs::remove_dir_all(&owned).unwrap();
        fs::write(root.join("dir"),b"unselected replacement").unwrap();
        if cfg!(windows){d.sync(true).unwrap();}else{assert_unqualified_local_delete_holds(&mut d,&remote);}
        assert!(!remote.join("files/dir").is_file());
        let observed:Option<String>=d.db.db.query_row("SELECT entry FROM client_entries WHERE scope=2 AND path='dir'",[],|r|r.get(0)).optional().unwrap();
        assert!(observed.is_none(),"traversal-only replacement was observed as a regular object");
        if cfg!(windows){assert!(!remote.join("files/dir/selected/a.txt").exists());}
        else{assert_eq!(fs::read(remote.join("files/dir/selected/a.txt")).unwrap(),b"selected");}
    }
    #[test]
    fn direct_unindexed_remote_descendant_never_removed_by_directory_operation(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir_all(root.join("dir")).unwrap();fs::write(root.join("dir/known.txt"),b"known").unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        fs::write(remote.join("files/dir/unknown.txt"),b"unindexed external fixture").unwrap();
        let owned=root.join("dir").canonicalize().unwrap();assert!(owned.starts_with(root.canonicalize().unwrap()));fs::remove_dir_all(&owned).unwrap();
        if cfg!(windows){d.sync(true).unwrap();assert!(!remote.join("files/dir/known.txt").exists());}
        else{assert_unqualified_local_delete_holds(&mut d,&remote);assert_eq!(fs::read(remote.join("files/dir/known.txt")).unwrap(),b"known");}
        assert_eq!(fs::read(remote.join("files/dir/unknown.txt")).unwrap(),b"unindexed external fixture");
        fs::write(root.join("dir"),b"replacement").unwrap();
        assert!(d.sync(true).is_err());assert_eq!(fs::read(remote.join("files/dir/unknown.txt")).unwrap(),b"unindexed external fixture");
    }
    #[test]
    fn direct_shard_schema_and_rows_commit_together_before_publication(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();let first="a";let shard=model::prefix(first);let second=(0..10000).map(|i|format!("z{i:04}")).find(|p|model::prefix(p)==shard).expect("same-shard synthetic name");assert!(first<second.as_str());
        fs::write(root.join(first),b"synthetic old a").unwrap();fs::write(root.join(&second),b"synthetic old z").unwrap();let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        let published=remote.join(format!(".cloudsync-direct/index/{shard:02x}.sqlite"));let old_bytes=fs::read(&published).unwrap();let owner=fs::read(remote.join(OWNER)).unwrap();
        let before:Vec<(String,String,String)>=d.db.db.prepare("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path").unwrap().query_map([shard],|q|Ok((q.get(0)?,q.get(1)?,q.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();assert_eq!(before.len(),2);assert_eq!(before[0].0,first);assert_eq!(before[1].0,second);
        // Real conversion error after the first valid row is inserted into
        // the private staging transaction; this is only the disposable test index.
        assert_eq!(d.db.db.execute("UPDATE direct_files SET entry=?1 WHERE path=?2",params![vec![255u8],&second]).unwrap(),1);
        d.db.db.execute("INSERT INTO direct_dirty(shard) VALUES(?1)",[shard]).unwrap();
        let writer=d.store.lock(".cloudsync-direct/write.lock").unwrap();assert_eq!(d.store.read_all(OWNER).unwrap(),d.owner);let err=d.publish_indexes("post-shards",false).unwrap_err();assert!(matches!(err.downcast_ref::<rusqlite::Error>(),Some(rusqlite::Error::InvalidColumnType(1,_,rusqlite::types::Type::Blob))),"must reach real second-column BLOB conversion error");writer.release().unwrap();
        assert_eq!(fs::read(&published).unwrap(),old_bytes);assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|q|q.get::<_,u64>(0)).unwrap(),1);assert_eq!(pending_count(&d),0);
        assert_eq!(fs::read(remote.join("files").join(first)).unwrap(),b"synthetic old a");assert_eq!(fs::read(remote.join("files").join(&second)).unwrap(),b"synthetic old z");
        // Repair only the intentional synthetic row, not the shard or dirty marker.
        assert_eq!(d.db.db.execute("UPDATE direct_files SET entry=?1 WHERE path=?2",params![&before[1].1,&second]).unwrap(),1);drop(d);
        let mut d=Direct::open(&root,&state,&config,false,false,true).unwrap();d.sync(true).unwrap();assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|q|q.get::<_,u64>(0)).unwrap(),0);assert_eq!(pending_count(&d),0);
        let copy=t.path().join("verified-shard.sqlite");fs::copy(&published,&copy).unwrap();let c=Connection::open_with_flags(&copy,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();let actual:Vec<(String,String,String)>=c.prepare("SELECT path,entry,stamp FROM files ORDER BY path").unwrap().query_map([],|q|Ok((q.get(0)?,q.get(1)?,q.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();assert_eq!(actual,before);let remote_owner:String=c.query_row("SELECT value FROM metadata WHERE key='owner'",[],|q|q.get(0)).unwrap();assert_eq!(remote_owner.as_bytes(),owner.as_slice());drop(c);assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);assert_eq!(fs::read(remote.join("files").join(first)).unwrap(),b"synthetic old a");assert_eq!(fs::read(remote.join("files").join(&second)).unwrap(),b"synthetic old z");
    }
    #[test]
    fn direct_post_index_publish_io_failure_retains_dirty_and_committed_file(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();
        let first="a";let first_shard=model::prefix(first);
        let second=(0..10000).map(|i|format!("post{i:04}")).find(|p|model::prefix(p)!=first_shard).expect("different-shard synthetic name");
        let shard=model::prefix(&second);
        let original=b"synthetic first file";let added=b"synthetic second file";
        fs::write(root.join(first),original).unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,false).unwrap();d.sync(true).unwrap();
        assert_eq!(pending_count(&d),0);
        assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|q|q.get::<_,u64>(0)).unwrap(),0);
        let first_index=remote.join(format!(".cloudsync-direct/index/{first_shard:02x}.sqlite"));
        let first_bytes=fs::read(&first_index).unwrap();
        let owner=fs::read(remote.join(OWNER)).unwrap();
        let target=remote.join(format!(".cloudsync-direct/index/{shard:02x}.sqlite"));
        assert!(!target.exists());fs::create_dir(&target).unwrap();
        fs::write(root.join(&second),added).unwrap();
        let err=d.sync(true).unwrap_err();
        assert!(err.chain().any(|e|e.downcast_ref::<std::io::Error>().is_some()),"expected actual local publish I/O failure: {err:#}");
        assert_eq!(fs::read(remote.join("files").join(&second)).unwrap(),added);
        let committed:Vec<(String,String,String)>=d.db.db.prepare("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path").unwrap().query_map([shard],|q|Ok((q.get(0)?,q.get(1)?,q.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(committed.len(),1);assert_eq!(committed[0].0,second);
        assert_eq!(pending_count(&d),0);
        let dirty:Vec<i64>=d.db.db.prepare("SELECT shard FROM direct_dirty ORDER BY shard").unwrap().query_map([],|q|q.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(dirty,vec![i64::from(shard)]);
        assert_eq!(fs::read(&first_index).unwrap(),first_bytes);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(remote.join("files").join(first)).unwrap(),original);
        assert!(target.is_dir());assert!(fs::read_dir(&target).unwrap().next().is_none());
        // Only remove the empty collision that this isolated fixture created.
        fs::remove_dir(&target).unwrap();drop(d);
        let mut d=Direct::open(&root,&state,&config,false,false,false).unwrap();d.sync(true).unwrap();
        assert_eq!(pending_count(&d),0);
        assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|q|q.get::<_,u64>(0)).unwrap(),0);
        let c=Connection::open_with_flags(&target,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let actual:Vec<(String,String,String)>=c.prepare("SELECT path,entry,stamp FROM files ORDER BY path").unwrap().query_map([],|q|Ok((q.get(0)?,q.get(1)?,q.get(2)?))).unwrap().collect::<rusqlite::Result<_>>().unwrap();
        assert_eq!(actual,committed);
        let remote_owner:String=c.query_row("SELECT value FROM metadata WHERE key='owner'",[],|q|q.get(0)).unwrap();
        assert_eq!(remote_owner.as_bytes(),owner.as_slice());drop(c);
        assert_eq!(fs::read(&first_index).unwrap(),first_bytes);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(remote.join("files").join(first)).unwrap(),original);
        assert_eq!(fs::read(remote.join("files").join(&second)).unwrap(),added);
        assert_eq!(fs::read(root.join(first)).unwrap(),original);assert_eq!(fs::read(root.join(&second)).unwrap(),added);
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "requires explicit empty ordinary synthetic D: parent to retain changed-shard evidence"]
    fn direct_dirty_shard_reopens_and_physically_publishes_changed_index_version(){
        use std::os::windows::fs::MetadataExt;
        fn ordinary(path:&Path)->fs::Metadata {
            let m=fs::symlink_metadata(path).unwrap();
            assert_eq!(m.file_attributes()&0x400,0,"owned fixture must not use a reparse point");
            m
        }
        fn file_id(path:&Path)->String{
            assert!(ordinary(path).is_file());
            let id=cloudsync_engine::cloud::file_id(path).unwrap();
            assert!(!id.is_empty());
            id
        }
        fn catalog_rows(db:&Connection,shard:i64)->Vec<(String,String,String)>{
            db.prepare("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path").unwrap()
                .query_map([shard],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
                .collect::<rusqlite::Result<_>>().unwrap()
        }
        fn remote_rows(shard:&Path)->(String,Vec<(String,String,String)>){
            let db=Connection::open_with_flags(shard,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
            let owner=db.query_row("SELECT value FROM metadata WHERE key='owner'",[],|r|r.get(0)).unwrap();
            let rows=db.prepare("SELECT path,entry,stamp FROM files ORDER BY path").unwrap()
                .query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).unwrap()
                .collect::<rusqlite::Result<_>>().unwrap();
            (owner,rows)
        }
        fn dirty_shards(db:&Connection)->Vec<i64>{
            db.prepare("SELECT shard FROM direct_dirty ORDER BY shard").unwrap()
                .query_map([],|r|r.get(0)).unwrap().collect::<rusqlite::Result<_>>().unwrap()
        }
        let parent=std::path::PathBuf::from(std::env::var_os("CLOUDSYNC_DIRECT_SHARD_REPUBLISH_PARENT")
            .expect("explicit empty local D: synthetic parent"));
        assert!(parent.is_absolute());
        assert!(parent.components().next().unwrap().as_os_str().to_string_lossy().eq_ignore_ascii_case("D:"));
        for p in parent.ancestors(){assert!(ordinary(p).is_dir());}
        let canonical=parent.canonicalize().unwrap();
        let canonical=canonical.to_str().unwrap();
        assert!(canonical.strip_prefix(r"\\?\").unwrap_or(canonical).eq_ignore_ascii_case(parent.to_str().unwrap()));
        assert!(parent.read_dir().unwrap().next().is_none());
        let lab=parent.join(format!("direct-shard-republish-{}",model::new_id()));
        fs::create_dir(&lab).unwrap();
        eprintln!("DIRECT_SHARD_REPUBLISH_FIXTURE {}",lab.display());
        let root=lab.join("root");let state=lab.join("state");let remote=lab.join("remote");
        fs::create_dir(&root).unwrap();
        let first="a";
        let shard=model::prefix(first);
        let second=(0..10000).map(|i|format!("z{i:04}")).find(|p|model::prefix(p)==shard).expect("same-shard synthetic second path");
        assert!(first<second.as_str());
        let old=b"first-v1";
        let new=b"ordinary same-type replacement version two";
        let sentinel=b"second ordinary file, untouched";
        fs::write(root.join(first),old).unwrap();
        fs::write(root.join(&second),sentinel).unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();
        d.sync(true).unwrap();
        assert!(dirty_shards(&d.db.db).is_empty());
        let published=remote.join(format!(".cloudsync-direct/index/{shard:02x}.sqlite"));
        let owner=fs::read(remote.join(OWNER)).unwrap();
        let old_shard_id=file_id(&published);
        let old_bytes=fs::read(&published).unwrap();
        let old_rows=catalog_rows(&d.db.db,i64::from(shard));
        assert_eq!(old_rows.len(),2);assert_eq!(old_rows[0].0,first);assert_eq!(old_rows[1].0,second);
        let original=remote_rows(&published);
        assert_eq!(original.0.as_bytes(),owner.as_slice());assert_eq!(original.1,old_rows);
        let neighbor=remote.join("files").join(&second);
        let neighbor_id=file_id(&neighbor);
        let neighbor_mtime=ordinary(&neighbor).modified().unwrap();
        let mut saved=fs::OpenOptions::new().write(true).create_new(true)
            .open(lab.join("published-v1.sqlite")).unwrap();
        saved.write_all(&old_bytes).unwrap();saved.sync_all().unwrap();drop(saved);

        // Execute the actual same-type ordinary Direct file apply while holding
        // the exact writer lock used by sync. It makes the *changed* catalog row
        // and dirty marker durably in its own existing transaction.
        fs::write(root.join(first),new).unwrap();
        let writer=d.store.lock(".cloudsync-direct/write.lock").unwrap();
        assert_eq!(d.store.read_all(OWNER).unwrap(),d.owner);
        let rules=d.read_rules().unwrap();
        assert!(!rules.excludes(first));
        let observed=d.w.inspect(first,None,true).unwrap();
        let prior:Entry=serde_json::from_str(&old_rows[0].1).unwrap();
        assert_eq!(prior.hash,model::digest(old));assert_eq!(observed.hash,model::digest(new));
        assert_eq!(prior.kind,"file");assert_eq!(observed.kind,"file");
        d.apply(first,&observed,&prior,&rules).unwrap();
        let pending=catalog_rows(&d.db.db,i64::from(shard));
        assert_ne!(pending,old_rows);assert_eq!(pending[1],old_rows[1]);
        let changed:Entry=serde_json::from_str(&pending[0].1).unwrap();
        assert_eq!(changed.hash,model::digest(new));assert_eq!(changed.size,new.len() as u64);
        assert_eq!(dirty_shards(&d.db.db),vec![i64::from(shard)]);
        assert_eq!(pending_count(&d),0); // file apply completed, only shard publish remains
        let applied_remote=remote.join("files").join(first);
        assert_eq!(fs::read(&applied_remote).unwrap(),new);
        let applied_id=file_id(&applied_remote);
        assert_eq!(file_id(&published),old_shard_id);
        assert_eq!(fs::read(&published).unwrap(),old_bytes);

        // Fault only the second owned fixture row. The new first data/version
        // is never backed out and the genuine marker is never set manually.
        assert_eq!(d.db.db.execute("UPDATE direct_files SET entry=?1 WHERE path=?2",params![vec![255u8],&second]).unwrap(),1);
        let e=d.publish_indexes("post-shards",false).unwrap_err();
        assert!(matches!(e.downcast_ref::<rusqlite::Error>(),Some(rusqlite::Error::InvalidColumnType(1,_,rusqlite::types::Type::Blob))));
        assert_eq!(dirty_shards(&d.db.db), vec![i64::from(shard)]);
        assert_eq!(file_id(&published),old_shard_id);
        assert_eq!(fs::read(&published).unwrap(),old_bytes);
        assert_eq!(fs::read(&applied_remote).unwrap(),new);
        assert_eq!(file_id(&applied_remote),applied_id);
        assert_eq!(fs::read(&neighbor).unwrap(),sentinel);
        assert_eq!(file_id(&neighbor),neighbor_id);
        assert_eq!(ordinary(&neighbor).modified().unwrap(),neighbor_mtime);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);

        // Only restore the deliberately injected fault, not any changed row,
        // dirty item, remote object, shard, or index database.
        assert_eq!(d.db.db.execute("UPDATE direct_files SET entry=?1 WHERE path=?2",params![&pending[1].1,&second]).unwrap(),1);
        assert_eq!(catalog_rows(&d.db.db,i64::from(shard)),pending);
        assert_eq!(dirty_shards(&d.db.db),vec![i64::from(shard)]);
        writer.release().unwrap();drop(d);
        let mut reopened=Direct::open(&root,&state,&config,false,false,true).unwrap();
        assert_eq!(dirty_shards(&reopened.db.db),vec![i64::from(shard)]);
        reopened.sync(true).unwrap();
        let new_shard_id=file_id(&published);
        assert_ne!(new_shard_id,old_shard_id,"clear-only is not successful shard publication");
        let new_bytes=fs::read(&published).unwrap();
        assert_ne!(new_bytes,old_bytes);
        let (embedded_owner,actual)=remote_rows(&published);
        assert_eq!(embedded_owner.as_bytes(),owner.as_slice());assert_eq!(actual,pending);
        assert!(dirty_shards(&reopened.db.db).is_empty());assert_eq!(pending_count(&reopened),0);
        assert_eq!(fs::read(root.join(first)).unwrap(),new);
        assert_eq!(fs::read(root.join(&second)).unwrap(),sentinel);
        assert_eq!(fs::read(&applied_remote).unwrap(),new);
        assert_eq!(file_id(&applied_remote),applied_id,"normal reopen must not re-upload the file");
        assert_eq!(fs::read(&neighbor).unwrap(),sentinel);
        assert_eq!(file_id(&neighbor),neighbor_id);assert_eq!(ordinary(&neighbor).modified().unwrap(),neighbor_mtime);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(lab.join("published-v1.sqlite")).unwrap(),old_bytes);
        let mut evidence=fs::OpenOptions::new().write(true).create_new(true).open(lab.join("verified-republish.json")).unwrap();
        serde_json::to_writer_pretty(&mut evidence,&serde_json::json!({
            "shard":shard,"old_shard_id":old_shard_id,"new_shard_id":new_shard_id,
            "old_shard_hash":model::digest(&old_bytes),"new_shard_hash":model::digest(&new_bytes),
            "file_id_preserved":applied_id,"neighbor_id_preserved":neighbor_id,
            "actual_changed_catalog_rows":actual.len(),"dirty":0,
        })).unwrap();
        evidence.sync_all().unwrap();
    }
    #[test]
    fn direct_local_copy_index_resume_and_exclusions(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();fs::write(root.join("a"),b"old").unwrap();fs::write(root.join("temp.tmp"),b"temporary").unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().unwrap().into())]),credentials:Default::default()};
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"old");assert!(!remote.join("files/temp.tmp").exists());
        let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("a")));
        let c=Connection::open(&shard).unwrap();
        assert_eq!(c.query_row("SELECT COUNT(*) FROM files",[],|r|r.get::<_,u64>(0)).unwrap(),1);drop(c);
        fs::write(root.join("a"),b"new").unwrap();drop(d);
        let mut d=Direct::open(&root,&state,&config,false,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"new");
        // An ordinary replacement is still uploaded, but does not carry the
        // qualified new-file stage token. Deleting it must preserve its data
        // and exact acknowledged index, not silently adopt the observed path.
        assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_delete_identity WHERE path='a'",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        let baseline=baseline_paths(&d);let shard_bytes=fs::read(&shard).unwrap();let owner=fs::read(remote.join(OWNER)).unwrap();
        fs::remove_file(root.join("a")).unwrap();let error=d.sync(true).unwrap_err();
        #[cfg(windows)] assert!(format!("{error:#}").contains("no verified physical delete identity"));
        #[cfg(not(windows))] assert!(format!("{error:#}").contains("identity-bound delete unavailable"));
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"new");assert_eq!(baseline_paths(&d),baseline);
        assert_eq!(fs::read(&shard).unwrap(),shard_bytes);assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);assert!(pending_count(&d)>0);
        // Restore identical local bytes; the existing no-op path resolves the
        // pending work without obtaining a new deletion authorization.
        fs::write(root.join("a"),b"new").unwrap();d.sync(true).unwrap();assert_eq!(pending_count(&d),0);
        assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_delete_identity WHERE path='a'",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        // Qualified fresh Local publication can still delete on Windows.
        // Other platforms explicitly retain, rather than falsely claiming CAS.
        fs::write(root.join("fresh.bin"),b"qualified new bytes").unwrap();d.sync(true).unwrap();
        let pin_count:u64=d.db.db.query_row("SELECT COUNT(*) FROM direct_delete_identity WHERE path='fresh.bin'",[],|r|r.get(0)).unwrap();
        assert_eq!(pin_count,if cfg!(windows){1}else{0});
        let fresh_baseline=baseline_paths(&d);let fresh_shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("fresh.bin")));
        let fresh_shard_bytes=fs::read(&fresh_shard).unwrap();
        fs::remove_file(root.join("fresh.bin")).unwrap();
        if cfg!(windows){
            d.sync(true).unwrap();assert!(!remote.join("files/fresh.bin").exists());assert_eq!(pending_count(&d),0);
            assert!(!baseline_paths(&d).contains(&"fresh.bin".to_owned()));
            assert_eq!(d.db.db.query_row("SELECT COUNT(*) FROM direct_delete_identity WHERE path='fresh.bin'",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        }else{
            let error=d.sync(true).unwrap_err();assert!(format!("{error:#}").contains("identity-bound delete unavailable"));
            assert_eq!(fs::read(remote.join("files/fresh.bin")).unwrap(),b"qualified new bytes");assert_eq!(baseline_paths(&d),fresh_baseline);
            assert_eq!(fs::read(&fresh_shard).unwrap(),fresh_shard_bytes);assert!(pending_count(&d)>0);
            fs::write(root.join("fresh.bin"),b"qualified new bytes").unwrap();d.sync(true).unwrap();assert_eq!(pending_count(&d),0);
        }
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        fs::write(root.join("b"),b"keep").unwrap();d.sync(true).unwrap();
        drop(d);
        let mut d=Direct::open(&root,&state,&config,false,true,false).unwrap();
        fs::write(remote.join("files/b"),b"external edit").unwrap();
        assert!(d.sync(true).is_err());assert_eq!(fs::read(remote.join("files/b")).unwrap(),b"external edit");
    }
    #[test]
    fn direct_remote_verification_preserves_both_edits_across_reopen(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a"),b"baseline").unwrap();
        fs::write(root.join("neighbor"),b"neighbor baseline").unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,true,false).unwrap();
        d.sync(true).unwrap();d.sync(true).unwrap();
        let baseline=|d:&Direct|d.db.db.query_row("SELECT entry,stamp FROM direct_files WHERE path='a'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap();
        let saved=baseline(&d);
        let owner=fs::read(remote.join(OWNER)).unwrap();
        let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("a")));
        let index_bytes=fs::read(&shard).unwrap();
        let pending=pending_count(&d);
        assert_eq!(pending,0);
        assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"baseline");
        // Two ordinary divergent edits in this fixture, before a new pass.
        // Different lengths make the existing stat mismatch deterministic.
        fs::write(root.join("a"),b"local user's new document").unwrap();
        fs::write(remote.join("files/a"),b"independent destination edit").unwrap();
        for attempt in 0..2{
            let error=d.sync(true).unwrap_err();
            assert!(format!("{error:#}").contains("remote file changed externally: a"));
            assert_eq!(fs::read(root.join("a")).unwrap(),b"local user's new document");
            assert_eq!(fs::read(remote.join("files/a")).unwrap(),b"independent destination edit");
            assert_eq!(fs::read(root.join("neighbor")).unwrap(),b"neighbor baseline");
            assert_eq!(fs::read(remote.join("files/neighbor")).unwrap(),b"neighbor baseline");
            assert_eq!(baseline(&d),saved);
            assert_eq!(pending_count(&d),pending); // verify precedes local observation
            assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
            assert_eq!(fs::read(&shard).unwrap(),index_bytes);
            if attempt==0{drop(d);d=Direct::open(&root,&state,&config,false,true,false).unwrap();}
        }
    }
    // A pending same-content target is only a no-body acknowledgement after
    // independent verification of the current actual logical source. Restore
    // mtime/length/identity after a local write before the guard even opens.
    #[cfg(windows)]
    #[test]
    fn direct_no_body_restart_ack_rejects_stale_logical_bytes()->Result<()>{
        for first in [false,true]{
            let t=tempfile::tempdir()?;
            let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
            fs::create_dir(&root)?;fs::write(root.join("kept"),b"kept")?;
            let path=root.join("f");if !first{fs::write(&path,b"old")?;}
            let cfg=local_config(&remote);let mut d=Direct::open(&root,&state,&cfg,true,false,false)?;d.sync(true)?;d.sync(true)?;
            let old=if first{Entry::default()}else{d.w.inspect("f",None,true)?};
            let before=local_delete_baseline_rows(&d);
            fs::write(&path,b"desired")?;
            let desired=d.w.inspect("f",None,true)?;
            let prior_mtime=fs::metadata(&path)?.modified()?;
            let target=remote.join("files/f");fs::write(&target,b"desired")?;
            let target_mtime=fs::metadata(&target)?.modified()?;
            // A same-length write whose timestamp and physical identity still
            // satisfy initial admission. The stale scan Entry remains desired.
            fs::write(&path,b"foreign")?;
            File::options().write(true).open(&path)?.set_modified(prior_mtime)?;
            let stale=d.source_for_upload("f",&desired,false)?;
            stale.held.verify_unchanged()?;drop(stale);
            // Check that the new upstream shortcut really would be selected.
            assert!(already_published(DirectMode::OneWay,&d.store,"files/f",&old,&desired,"f")?);
            let rules=Rules::read(&d.w.state)?;
            assert!(d.apply("f",&desired,&old,&rules).is_err());
            assert_eq!(local_delete_baseline_rows(&d),before);
            assert_eq!(fs::read(&path)?,b"foreign");assert_eq!(fs::read(&target)?,b"desired");
            assert_eq!(fs::metadata(&target)?.modified()?,target_mtime);
        }
        Ok(())
    }
    #[test]
    fn an_upload_that_was_not_recorded_is_recorded_by_the_next_start()->Result<()>{
        // One file takes the single route, three take the parallel one.
        for (count,known) in [(1,true),(3,true),(1,false),(3,false)]{
            let t=tempfile::tempdir()?;
            let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
            fs::create_dir(&root)?;
            let names:Vec<_>=(0..count).map(|n|format!("f{n}")).collect();
            fs::write(root.join("kept"),b"kept")?;
            if known{for n in &names{fs::write(root.join(n),b"old")?;}}
            let cfg=local_config(&remote);
            let mut d=Direct::open(&root,&state,&cfg,true,false,false)?;
            d.sync(true)?;d.sync(true)?;drop(d);
            // The process ended after the rename and before the index commit.
            for n in &names{fs::write(root.join(n),b"new content")?;fs::write(remote.join("files").join(n),b"new content")?;}
            let before=names.iter().map(|n|Ok(fs::metadata(remote.join("files").join(n))?.modified()?)).collect::<Result<Vec<_>>>()?;
            let mut d=Direct::open(&root,&state,&cfg,false,false,false)?;
            d.sync(true)?;d.sync(true)?;
            assert_eq!(pending_count(&d),0);
            let after=names.iter().map(|n|Ok(fs::metadata(remote.join("files").join(n))?.modified()?)).collect::<Result<Vec<_>>>()?;
            if known||cfg!(windows){assert_eq!(before,after,"published twice");}
            // The recorded state is usable: the next change goes up as usual.
            fs::write(root.join("f0"),b"third")?;d.sync(true)?;
            assert_eq!(fs::read(remote.join("files/f0"))?,b"third");
        }
        Ok(())
    }
    #[test]
    fn an_unregistered_stage_name_does_not_authorize_cleanup_after_restart()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir_all(root.join("dir"))?;fs::write(root.join("dir/a"),b"old")?;
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,false)?;d.sync(true)?;d.sync(true)?;
        d.db.db.execute("INSERT INTO client_pending VALUES('dir/a')",[])?;drop(d);
        let dir=remote.join("files/dir");let own=|n:u32|format!(".cloudsync-upload-{n:032x}");
        let old=std::time::SystemTime::now()-std::time::Duration::from_secs(60);
        let (newer,longer)=(own(2),own(3)+"-candidate");
        let kept=[newer.as_str(),longer.as_str(),".cloudsync-upload-notes",".tmpAbC123"];
        for name in [own(1).as_str()].iter().chain(&kept){fs::write(dir.join(name),b"part")?;File::options().write(true).open(dir.join(name))?.set_modified(old)?;}
        File::options().write(true).open(dir.join(&newer))?.set_modified(std::time::SystemTime::now()+std::time::Duration::from_secs(3600))?;
        fs::create_dir(dir.join(own(4)))?;
        fs::write(root.join("dir/a"),b"new")?;
        let mut d=Direct::open(&root,&state,&cfg,false,false,false)?;d.sync(true)?;
        // The fixture same-format older name was not created by an actual
        // durable owned-stage reservation; preserve it and all unrelated data.
        assert_eq!(fs::read(dir.join(own(1)))?,b"part");
        for name in kept{assert_eq!(fs::read(dir.join(name))?,b"part","{name}");}
        assert!(dir.join(own(4)).is_dir());assert_eq!(fs::read(dir.join("a"))?,b"new");
        Ok(())
    }
    #[test]
    fn direct_local_replacement_preserves_same_stat_peer_edit()->Result<()>{
        for check_remote in [false,true]{
            let t=tempfile::tempdir()?;
            let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
            fs::create_dir(&root)?;let old=b"base-A";let local=b"left-B";let peer=b"peer-C";
            fs::write(root.join("a"),old)?;
            let cfg=local_config(&remote);
            let mut d=Direct::open(&root,&state,&cfg,true,check_remote,false)?;
            d.sync(true)?;d.sync(true)?;
            let baseline=|d:&Direct|d.db.db.query_row("SELECT entry,stamp FROM direct_files WHERE path='a'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)));
            let saved=baseline(&d)?;let owner=fs::read(remote.join(OWNER))?;
            let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("a")));
            let index_bytes=fs::read(&shard)?;let dest=remote.join("files/a");
            let stamp=d.store.stat("files/a")?.unwrap();let mtime=fs::metadata(&dest)?.modified()?;
            drop(d);fs::write(root.join("a"),local)?;
            let mut f=fs::OpenOptions::new().write(true).open(&dest)?;
            f.write_all(peer)?;f.sync_all()?;f.set_modified(mtime)?;drop(f);
            let mut d=Direct::open(&root,&state,&cfg,false,check_remote,false)?;
            assert_eq!(d.store.stat("files/a")?.unwrap(),stamp);
            let error=d.sync(true).unwrap_err();
            assert!(format!("{error:#}").contains("Direct remote content conflict: a"));
            assert_eq!(fs::read(root.join("a"))?,local);assert_eq!(fs::read(&dest)?,peer);
            assert_eq!(baseline(&d)?,saved);assert_eq!(fs::read(&shard)?,index_bytes);
            assert_eq!(fs::read(remote.join(OWNER))?,owner);assert_eq!(pending_count(&d),1);
            drop(d);
            // Explicit operator resolution restoring the known predecessor
            // allows the existing pending local change to publish normally.
            let mut f=fs::OpenOptions::new().write(true).open(&dest)?;
            f.write_all(old)?;f.sync_all()?;f.set_modified(mtime)?;drop(f);
            let mut d=Direct::open(&root,&state,&cfg,false,check_remote,false)?;
            d.sync(true)?;assert_eq!(pending_count(&d),0);
            assert_eq!(fs::read(root.join("a"))?,local);assert_eq!(fs::read(&dest)?,local);
            assert_eq!(fs::read(remote.join(OWNER))?,owner);assert_ne!(baseline(&d)?,saved);
        }
        Ok(())
    }
    // Negative readiness: even an enabled legacy remote-stat check cannot
    // certify content identity. No reverse-sync acceptance is implied.
    #[test]
    fn direct_same_stat_remote_edit_is_not_a_reverse_version_witness(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();
        let prior=b"before";let changed=b"remote";
        assert_eq!(prior.len(),changed.len());
        fs::write(root.join("a"),prior).unwrap();
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,true,false).unwrap();
        d.sync(true).unwrap();d.sync(true).unwrap();
        let baseline=|d:&Direct|d.db.db.query_row("SELECT entry,stamp FROM direct_files WHERE path='a'",[],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).unwrap();
        let saved=baseline(&d);let owner=fs::read(remote.join(OWNER)).unwrap();
        let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",model::prefix("a")));
        let shard_before=fs::read(&shard).unwrap();let target=remote.join("files/a");
        let observed=d.store.stat("files/a").unwrap().unwrap();
        assert!(observed.modified.is_some());assert_eq!(fs::read(&target).unwrap(),prior);
        assert_eq!(pending_count(&d),0);
        let mtime=fs::metadata(&target).unwrap().modified().unwrap();
        drop(d);
        // Same ordinary fixture object and length, restored original mtime:
        // these are the same Stat fields, but not the same file content.
        let mut file=fs::OpenOptions::new().write(true).open(&target).unwrap();
        std::io::Write::write_all(&mut file,changed).unwrap();file.sync_all().unwrap();
        file.set_modified(mtime).unwrap();drop(file);
        assert_eq!(fs::metadata(&target).unwrap().modified().unwrap(),mtime);
        assert_ne!(blake3::hash(prior),blake3::hash(&fs::read(&target).unwrap()));
        let mut reopened=Direct::open(&root,&state,&config,false,true,false).unwrap();
        assert_eq!(reopened.store.stat("files/a").unwrap().unwrap(),observed);
        assert_eq!(baseline(&reopened),saved);
        // Legacy verification alone is not a strong version observation.
        // Its unchanged success must not be mislabeled as reverse adoption.
        reopened.verify_remote().unwrap();reopened.sync(true).unwrap();
        assert_eq!(fs::read(root.join("a")).unwrap(),prior);
        assert_eq!(fs::read(&target).unwrap(),changed);
        assert_eq!(reopened.store.stat("files/a").unwrap().unwrap(),observed);
        assert_eq!(baseline(&reopened),saved);
        assert_eq!(pending_count(&reopened),0);
        assert_eq!(reopened.db.db.query_row("SELECT COUNT(*) FROM direct_dirty",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(shard).unwrap(),shard_before);
    }
    #[test]
    fn direct_destination_binding_survives_configuration_changes(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();
        let mut config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().unwrap().into())]),credentials:Default::default()};
        let d=Direct::open(&root,&state,&config,true,false,false).unwrap();
        d.db.db.execute("DELETE FROM meta WHERE key='direct_destination'",[]).unwrap();drop(d);
        config.options.insert("extra".into(),"changed".into());
        let d=Direct::open(&root,&state,&config,false,false,false).unwrap();drop(d);
        config.options.insert("extra".into(),"changed-again".into());
        let d=Direct::open(&root,&state,&config,false,false,false).unwrap();drop(d);
        let other=t.path().join("other");
        config.options.insert("root".into(),other.to_str().unwrap().into());
        assert!(Direct::open(&root,&state,&config,true,false,false).is_err());
        assert!(!other.join(OWNER).exists());
    }
    #[cfg(windows)]
    #[test]
    fn direct_local_new_publication_is_held_through_baseline_commit(){
        let t=tempfile::tempdir().unwrap();let root=t.path().join("root");let remote=t.path().join("remote");let state=t.path().join("state");
        fs::create_dir(&root).unwrap();fs::write(root.join("new.txt"),b"same bytes").unwrap();
        let cfg=local_config(&remote);let mut d=Direct::open(&root,&state,&cfg,true,false,true).unwrap();
        let observed=std::sync::Arc::new(std::sync::Mutex::new(None::<String>));let found=observed.clone();
        let published=remote.join("files/new.txt");let check=published.clone();
        d.publication_before_commit=Some(Box::new(move|lease|{
            let mut slot=found.lock().unwrap();assert!(slot.is_none());
            // Test hook runs inside the actual baseline transaction. A
            // destructive pathname replacement must fail on the held file.
            assert!(fs::remove_file(&check).is_err());
            *slot=Some(lease.physical()?.to_owned());Ok(())
        }));
        d.sync(true).unwrap();d.publication_before_commit=None;
        let pin=observed.lock().unwrap().clone().unwrap();
        let persisted:String=d.db.db.query_row("SELECT physical FROM direct_delete_identity WHERE path='new.txt'",[],|r|r.get(0)).unwrap();
        assert_eq!(persisted,pin);assert_eq!(pending_count(&d),0);
        let stamp_json:String=d.db.db.query_row("SELECT stamp FROM direct_files WHERE path='new.txt'",[],|r|r.get(0)).unwrap();
        let stamp:Stat=serde_json::from_str(&stamp_json).unwrap();
        assert_eq!(d.store.stat("files/new.txt").unwrap(),Some(stamp),"held timestamp must match post-release observation");
        assert_eq!(fs::read(&published).unwrap(),b"same bytes");
        fs::write(remote.join("replacement"),b"same bytes").unwrap();fs::remove_file(&published).unwrap();
        fs::rename(remote.join("replacement"),&published).unwrap();
        fs::remove_file(root.join("new.txt")).unwrap();assert!(d.sync(true).is_err());
        assert_eq!(fs::read(&published).unwrap(),b"same bytes");assert!(pending_count(&d)>0);
        assert_eq!(d.db.db.query_row("SELECT physical FROM direct_delete_identity WHERE path='new.txt'",[],|r|r.get::<_,String>(0)).unwrap(),pin);

        let r2=t.path().join("root2");let v2=t.path().join("remote2");let s2=t.path().join("state2");
        fs::create_dir(&r2).unwrap();fs::write(r2.join("unacked.txt"),b"unacknowledged").unwrap();
        let cfg2=local_config(&v2);let mut failed=Direct::open(&r2,&s2,&cfg2,true,false,true).unwrap();
        failed.publication_before_commit=Some(Box::new(|_|anyhow::bail!("synthetic precommit refusal")));
        assert!(failed.sync(true).is_err());failed.publication_before_commit=None;
        assert!(baseline_paths(&failed).is_empty());assert!(pending_count(&failed)>0);
        assert_eq!(fs::read(v2.join("files/unacked.txt")).unwrap(),b"unacknowledged");
        // Other bytes at the destination are neither overwritten nor recorded.
        fs::write(v2.join("files/unacked.txt"),b"someone else's").unwrap();
        assert!(failed.sync(true).is_err());
        assert!(baseline_paths(&failed).is_empty());assert!(pending_count(&failed)>0);
        assert_eq!(fs::read(v2.join("files/unacked.txt")).unwrap(),b"someone else's");
        // Exactly the pending bytes are recorded, but without a proof of
        // origin: a later local deletion never removes that file.
        fs::write(v2.join("files/unacked.txt"),b"unacknowledged").unwrap();
        failed.sync(true).unwrap();
        assert_eq!(baseline_paths(&failed),["unacked.txt"]);assert_eq!(pending_count(&failed),0);
        assert_eq!(failed.db.db.query_row("SELECT COUNT(*) FROM direct_delete_identity",[],|r|r.get::<_,u64>(0)).unwrap(),0);
        fs::remove_file(r2.join("unacked.txt")).unwrap();let _=failed.sync(true);
        assert_eq!(fs::read(v2.join("files/unacked.txt")).unwrap(),b"unacknowledged");
    }
    #[cfg(windows)]
    #[test]
    fn direct_delete_remote_preserves_replaced_identity_and_directory_siblings(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir_all(root.join("dir")).unwrap();
        fs::write(root.join("dir/a.txt"),b"original").unwrap();
        fs::write(root.join("dir/z.txt"),b"z-safe").unwrap();
        fs::write(root.join("neighbor.txt"),b"neighbor exact").unwrap();
        let cfg=local_config(&remote);
        let mut d=Direct::open(&root,&state,&cfg,true,false,true).unwrap();
        d.sync(true).unwrap();
        let baseline=|d:&Direct|->Vec<(String,String,String,Option<String>)>{
            let mut q=d.db.db.prepare("SELECT f.path,f.entry,f.stamp,i.physical FROM direct_files f LEFT JOIN direct_delete_identity i ON i.path=f.path ORDER BY f.path").unwrap();
            let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            rows
        };
        let shards=|remote:&Path|->std::collections::BTreeMap<String,Vec<u8>>{
            fs::read_dir(remote.join(".cloudsync-direct/index")).unwrap().map(|x|x.unwrap().path())
                .filter(|p|p.extension().and_then(|x|x.to_str())==Some("sqlite"))
                .map(|p|(p.file_name().unwrap().to_str().unwrap().to_owned(),fs::read(&p).unwrap())).collect()
        };
        let before=baseline(&d);let before_shards=shards(&remote);let owner=fs::read(remote.join(OWNER)).unwrap();
        let physical:String=d.db.db.query_row("SELECT physical FROM direct_delete_identity WHERE path='dir/a.txt'",[],|r|r.get(0)).unwrap();
        assert!(!physical.is_empty());
        // Descending sort prepares z first; a is the late divergent leaf.
        // Construct replacement concurrently with original existence.
        fs::write(remote.join("replacement"),b"original").unwrap();
        fs::remove_file(remote.join("files/dir/a.txt")).unwrap();
        fs::rename(remote.join("replacement"),remote.join("files/dir/a.txt")).unwrap();
        fs::remove_file(root.join("dir/a.txt")).unwrap();
        fs::remove_file(root.join("dir/z.txt")).unwrap();
        fs::remove_dir(root.join("dir")).unwrap();
        assert!(d.sync(true).is_err());
        assert_eq!(fs::read(remote.join("files/dir/a.txt")).unwrap(),b"original");
        assert_eq!(fs::read(remote.join("files/dir/z.txt")).unwrap(),b"z-safe");
        assert_eq!(baseline(&d),before);assert_eq!(shards(&remote),before_shards);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(remote.join("files/neighbor.txt")).unwrap(),b"neighbor exact");
        assert!(pending_count(&d)>0);
        // A same-length differing object also must remain through retry.
        fs::write(remote.join("files/dir/a.txt"),b"replaced").unwrap();
        assert!(d.sync(true).is_err());
        assert_eq!(fs::read(remote.join("files/dir/a.txt")).unwrap(),b"replaced");
        assert_eq!(fs::read(remote.join("files/dir/z.txt")).unwrap(),b"z-safe");
        assert_eq!(baseline(&d),before);assert_eq!(shards(&remote),before_shards);
        assert_eq!(fs::read(remote.join(OWNER)).unwrap(),owner);
        assert_eq!(fs::read(remote.join("files/neighbor.txt")).unwrap(),b"neighbor exact");
        assert!(pending_count(&d)>0);
    }
    #[cfg(windows)]
    #[test]
    fn direct_delete_remote_legacy_missing_identity_holds_baseline(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        fs::create_dir(&root).unwrap();fs::write(root.join("owned.txt"),b"original").unwrap();
        let cfg=local_config(&remote);let mut d=Direct::open(&root,&state,&cfg,true,false,true).unwrap();
        d.sync(true).unwrap();let before=baseline_paths(&d);
        assert_eq!(d.db.db.execute("DELETE FROM direct_delete_identity WHERE path='owned.txt'",[]).unwrap(),1);
        fs::remove_file(root.join("owned.txt")).unwrap();
        assert!(d.sync(true).is_err());
        assert_eq!(fs::read(remote.join("files/owned.txt")).unwrap(),b"original");
        assert_eq!(baseline_paths(&d),before);assert!(pending_count(&d)>0);
    }
    #[test]
    fn direct_delete_remote_removes_directory_tree_and_baseline_rows(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        directory_tree(&root);
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir/sub/deeper/c.txt")).unwrap(),b"c");
        assert_eq!(fs::read(remote.join("files/dir2/sibling.txt")).unwrap(),b"sibling");
        let before=baseline_paths(&d);
        for p in ["dir","dir/a.txt","dir/sub","dir/sub/b.txt","dir/sub/deeper","dir/sub/deeper/c.txt","dir2/sibling.txt","keep/kept.txt"]{assert!(before.contains(&p.to_string()),"missing baseline {p}");}
        fs::remove_dir_all(root.join("dir")).unwrap();
        if cfg!(windows){
        d.sync(true).unwrap();
        for p in ["files/dir","files/dir/sub","files/dir/sub/deeper","files/dir/a.txt","files/dir/sub/b.txt","files/dir/sub/deeper/c.txt"]{
            assert!(!remote.join(p).exists(),"leftover remote path {p}");
        }
        assert_eq!(fs::read(remote.join("files/dir2/sibling.txt")).unwrap(),b"sibling");
        assert_eq!(fs::read(remote.join("files/keep/kept.txt")).unwrap(),b"kept");
        let after=baseline_paths(&d);
        assert!(after.iter().all(|p|p!="dir"&&!p.starts_with("dir/")),"stale baseline rows: {after:?}");
        assert_eq!(after,vec!["dir2","dir2/sibling.txt","keep","keep/kept.txt"]);
        assert_eq!(pending_count(&d),0);
        let indexed=remote_index_paths(&remote);
        assert!(indexed.iter().all(|p|p!="dir"&&!p.starts_with("dir/")),"stale remote index rows: {indexed:?}");
        assert!(indexed.iter().any(|p|p=="dir2/sibling.txt"));
        assert!(indexed.iter().any(|p|p=="keep/kept.txt"));
        // A second pass must neither resurrect pending rows nor recreate paths.
        d.sync(true).unwrap();
        assert_eq!(baseline_paths(&d),after);
        assert_eq!(pending_count(&d),0);
        assert!(!remote.join("files/dir").exists());
        // Unrelated stale pending rows are still drained.
        d.db.db.execute("INSERT OR IGNORE INTO client_pending VALUES('ghost')",[]).unwrap();
        d.sync(true).unwrap();
        assert_eq!(pending_count(&d),0);
        assert_eq!(baseline_paths(&d),after);
        }else{
            for _ in 0..2{
                assert_unqualified_local_delete_holds(&mut d,&remote);
                for (path,bytes) in [("files/dir/a.txt",b"a".as_slice()),("files/dir/sub/b.txt",b"b".as_slice()),("files/dir/sub/deeper/c.txt",b"c".as_slice()),("files/dir2/sibling.txt",b"sibling".as_slice()),("files/keep/kept.txt",b"kept".as_slice())]{
                    assert_eq!(fs::read(remote.join(path)).unwrap(),bytes);
                }
            }
        }
    }
    #[test]
    fn direct_without_delete_remote_retains_directory_baseline_and_pending_clean(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        directory_tree(&root);
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,false).unwrap();d.sync(true).unwrap();
        let before=baseline_paths(&d);
        fs::remove_dir_all(root.join("dir")).unwrap();
        d.sync(true).unwrap();
        for p in ["files/dir","files/dir/sub","files/dir/sub/deeper"]{assert!(remote.join(p).is_dir(),"remote directory {p} was removed");}
        assert_eq!(fs::read(remote.join("files/dir/sub/deeper/c.txt")).unwrap(),b"c");
        assert_eq!(baseline_paths(&d),before);
        assert_eq!(pending_count(&d),0);
        assert!(remote_index_paths(&remote).iter().any(|p|p=="dir/sub/deeper/c.txt"));
        // Repeating the scan keeps retaining the remote versions without a stuck queue.
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir/a.txt")).unwrap(),b"a");
        assert_eq!(baseline_paths(&d),before);
        assert_eq!(pending_count(&d),0);
    }
    #[test]
    fn direct_delete_remote_replaces_directory_with_file(){
        let t=tempfile::tempdir().unwrap();
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        directory_tree(&root);
        let config=local_config(&remote);
        let mut d=Direct::open(&root,&state,&config,true,false,true).unwrap();d.sync(true).unwrap();
        fs::remove_dir_all(root.join("dir")).unwrap();fs::write(root.join("dir"),b"now a file").unwrap();
        if cfg!(windows){
        d.sync(true).unwrap();
        assert_eq!(fs::read(remote.join("files/dir")).unwrap(),b"now a file");
        assert!(!remote.join("files/dir/sub").exists());
        let after=baseline_paths(&d);
        assert!(after.iter().all(|p|p!="dir/sub"&&!p.starts_with("dir/sub/")),"stale child baseline rows: {after:?}");
        assert!(after.iter().any(|p|p=="dir"));
        assert_eq!(pending_count(&d),0);
        assert!(remote_index_paths(&remote).iter().all(|p|p!="dir/sub"&&!p.starts_with("dir/sub/")));
        }else{
            assert_unqualified_local_delete_holds(&mut d,&remote);
            assert_eq!(fs::read(root.join("dir")).unwrap(),b"now a file");
            assert_eq!(fs::read(remote.join("files/dir/a.txt")).unwrap(),b"a");
            assert_eq!(fs::read(remote.join("files/dir/sub/b.txt")).unwrap(),b"b");
            assert_eq!(fs::read(remote.join("files/dir/sub/deeper/c.txt")).unwrap(),b"c");
            assert_eq!(fs::read(remote.join("files/dir2/sibling.txt")).unwrap(),b"sibling");
            assert_eq!(fs::read(remote.join("files/keep/kept.txt")).unwrap(),b"kept");
        }
        // Without --delete-remote a type change is still refused before any deletion.
        let root2=t.path().join("root2");let state2=t.path().join("state2");let remote2=t.path().join("remote2");
        directory_tree(&root2);
        let config2=local_config(&remote2);
        let mut d2=Direct::open(&root2,&state2,&config2,true,false,false).unwrap();d2.sync(true).unwrap();
        fs::remove_dir_all(root2.join("dir")).unwrap();fs::write(root2.join("dir"),b"file").unwrap();
        assert!(d2.sync(true).is_err());
        assert!(remote2.join("files/dir/sub/deeper/c.txt").is_file());
        assert!(!remote2.join("files/dir").is_file());
    }

}


// Direct's owned SFTP publication is separate from generic/Restic Store.
struct SftpDirectTransfer<'a>{store:&'a Store,work:&'a Path,dispatch:&'a crate::remote_store::DirectDispatch,held:Option<&'a cloudsync_base::upload_source::StableUploadSource>}
impl direct_history::OwnedTransfer for SftpDirectTransfer<'_>{
 fn observe(&self,p:&str,limit:u64)->Result<direct_history::Observed>{
    Ok(match self.store.sftp_owned_observe(p,limit)?{Some(v)=>direct_history::Observed::File(v),None=>direct_history::Observed::Missing})
 }
 fn stage_fresh(&self,p:&str,source:&Path,expected:&cloudsync_base::ordinary_file::Identity)->Result<()>{
    if let Some((parent,_))=p.rsplit_once('/'){self.store.mkdir(parent)?;}
    if let Some(held)=self.held{held.verify_unchanged()?;}
    self.store.sftp_owned_stage(p,self.work,source,expected)?;
    if let Some(held)=self.held{held.verify_unchanged()?;}
    Ok(())
 }
 fn publish_new(&self,stage:&str,target:&str,expected:&cloudsync_base::ordinary_file::Identity)->Result<()>{
    if let Some(held)=self.held{held.verify_unchanged()?;}
    self.store.sftp_owned_create_tracked(stage,target,expected,self.dispatch)
 }
 fn archive_replace(&self,job:&direct_history::HistoryJob,stage:&str)->Result<()>{
    if let Some(held)=self.held{held.verify_unchanged()?;}
    self.store.mkdir(".cloudsync-direct/history")?;
    if let Some(held)=self.held{held.verify_unchanged()?;}
    self.store.sftp_owned_replace(stage,&job.target,&job.archive,&job.new,&job.old,self.dispatch)
 }
}
impl Direct{
 fn publish_owned_file(&self,target:&str,source:&mut DirectUploadInput,old:&Entry,new:&Entry,logical:&Entry,dispatch:&crate::remote_store::DirectDispatch,
    progress:Option<&mut cloudsync_base::transfer::FileProgress>)->Result<Option<crate::remote_store::DirectPublishedLease>>{
   let entry=new;
   cloudsync_base::storage_capability::preflight_unsplit_upload_limit(target,entry.size,&self.store)?;
   let new=cloudsync_base::ordinary_file::Identity{size:new.size,digest:new.hash.clone()};
   if !self.store.is_sftp(){
      if let Some(wire)=source.wire.as_mut(){
         if old.kind!="file"{
             match self.store.direct_publish_local_new_wire(target,&source.held,&new,dispatch,wire){
                Ok(None)=>{}
                Err(_) if already_published(self.mode,&self.store,target,old,entry,target).unwrap_or(false)=>{source.held.verify_expected_entry(logical)?;return Ok(None)}
                done=>return done
            }
         }
         self.store.publish_direct_wire(target,&source.held,&new,dispatch,wire,progress)?;
         return Ok(None)
      }
      if old.kind!="file"{
         match self.store.direct_publish_local_new_checked(target,&source.held,&new,dispatch){
             Ok(None)=>{}
             Err(_) if already_published(self.mode,&self.store,target,old,entry,target).unwrap_or(false)=>{source.held.verify_expected_entry(logical)?;return Ok(None)}
             done=>return done
         }
      }
      // The ordinary replacement does not produce a deletion authorization;
      // it now checks the actual streamed source before destination commit.
      self.store.publish_direct_checked(target,&source.held,&new,dispatch,progress)?;
      return Ok(None)
   }
   ensure!(source.wire.is_none(),"SFTP prepared wire publication not qualified");
   let prior=if old.kind=="file"{Some(cloudsync_base::ordinary_file::Identity{size:old.size,digest:old.hash.clone()})}else{None};
   let work=source.path().parent().context("Direct source parent missing")?;
   direct_history::reconcile_owned(&self.db.db,&SftpDirectTransfer{store:&self.store,work,dispatch,held:Some(&source.held)},target,source.path(),prior.as_ref(),&new)?;
   Ok(None)
 }
 fn publish_owned_index(&self,target:&str,source:&Path)->Result<()>{
   if !self.store.is_sftp(){return self.store.publish(target,source)}
   let file=File::open(source)?;let limit=file.metadata()?.len();
   let new=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::input(&file)?,&mut std::io::sink(),limit)?;
   self.db.db.execute_batch("CREATE TABLE IF NOT EXISTS direct_remote_index_identity(path TEXT PRIMARY KEY,digest TEXT NOT NULL,size INTEGER NOT NULL)")?;
   let recorded:Option<(String,i64)>=self.db.db.query_row("SELECT digest,size FROM direct_remote_index_identity WHERE path=?1",[target],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
   let prior=if let Some(p)=direct_history::pending_for(&self.db.db,target)?{Some(p.old)}
      else if let Some((digest,size))=recorded{Some(cloudsync_base::ordinary_file::Identity{size:u64::try_from(size)?,digest})}
      else {
         // Initial adoption of an existing legacy index requires matching its
         // actual embedded workspace owner. Never overwrite an unknown object.
         let remote=self.store.sftp_owned_observe(target,128*1024*1024)?;
         if let Some(old)=&remote{
           if old!=&new{
             let tmp=tempfile::NamedTempFile::new_in(&self.w.work)?;
             let mut output=cloudsync_transfer_io::file::Writer::new(tmp.as_file(),0)?;
             let mut offset=0u64;let mut hash=blake3::Hasher::new();
             while offset<old.size{let n=(old.size-offset).min(1024*1024);let bytes=self.store.read(target,offset,n)?;output.write_all(&bytes)?;hash.update(&bytes);offset+=n;}
             output.flush()?;
             drop(output);
             ensure!(offset==old.size&&hash.finalize().to_hex().as_str()==old.digest&&self.store.sftp_owned_observe(target,old.size)?.as_ref()==Some(old),"legacy index changed while reading");
             let db=Connection::open_with_flags(tmp.path(),rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
             db.execute_batch("PRAGMA trusted_schema=OFF;PRAGMA query_only=ON")?;
             let embedded:String=db.query_row("SELECT value FROM metadata WHERE key='owner'",[],|r|r.get(0))?;
             ensure!(embedded.as_bytes()==self.owner.as_slice(),"legacy index owner mismatch");
           }
         }
         remote
      };
   direct_history::reconcile_owned(&self.db.db,&SftpDirectTransfer{store:&self.store,work:&self.w.work,dispatch:&Default::default(),held:None},target,source,prior.as_ref(),&new)?;
   self.db.db.execute("INSERT INTO direct_remote_index_identity VALUES(?1,?2,?3) ON CONFLICT(path) DO UPDATE SET digest=excluded.digest,size=excluded.size",params![target,new.digest,i64::try_from(new.size)?])?;
   Ok(())
 }
 fn prepare_delete_owned_file(&self,target:&str,old:&Entry)->Result<Option<crate::remote_store::DirectDeleteLease>>{
   ensure!(old.kind=="file","expected ordinary Direct baseline");
   let p=target.strip_prefix("files/").context("Direct deletion outside file namespace")?;
   ensure!(model::valid_path(p),"invalid Direct deletion path");
   let physical:Option<String>=self.db.db.query_row("SELECT physical FROM direct_delete_identity WHERE path=?1",[p],|r|r.get(0)).optional()?;
   let expected=cloudsync_base::ordinary_file::Identity{size:old.size,digest:old.hash.clone()};
   self.store.direct_prepare_delete(target,&expected,physical.as_deref())
 }
 fn delete_owned_file(&self,target:&str,old:&Entry)->Result<()>{
   if let Some(lease)=self.prepare_delete_owned_file(target,old)?{lease.commit()?;}
   Ok(())
 }
}


#[cfg(test)]
mod direct_two_way_observation_contract_tests {
    // A test-only proposed decision contract for future Direct reconciliation.
    // The existing one-way behavior is not modified. Missing means confirmed
    // absent only when the selected inventory completed successfully.
    use super::direct_history::Observed;
    use cloudsync_base::ordinary_file::Identity;

    #[derive(Debug,PartialEq,Eq)]
    enum Decision {
        HoldScope, HoldUncertain, AdoptEqual,
        ProposeStageLocal, ProposeStageRemote,
        HoldDeletion, PreserveConflict,
    }
    fn propose(selected:bool,complete:bool,base:&Observed,local:&Observed,remote:&Observed)->Decision {
        use Decision::*;
        use Observed::*;
        if !selected {return HoldScope}
        if !complete || [base,local,remote].into_iter().any(|v|matches!(v,Unknown)) {return HoldUncertain}
        match (base,local,remote) {
            (_,File(l),File(r)) if l==r=>AdoptEqual,
            (_,Missing,Missing)=>HoldDeletion,
            (Missing,File(_),Missing)=>ProposeStageRemote,
            (Missing,Missing,File(_))=>ProposeStageLocal,
            (File(b),File(l),File(r)) if b==l=>ProposeStageLocal,
            (File(b),File(l),File(r)) if b==r=>ProposeStageRemote,
            (File(b),Missing,File(r)) if b==r=>HoldDeletion,
            (File(b),File(l),Missing) if b==l=>HoldDeletion,
            _=>PreserveConflict,
        }
    }
    fn observed(bytes:&[u8])->Observed {
        Observed::File(Identity{size:bytes.len() as u64,digest:blake3::hash(bytes).to_hex().to_string()})
    }

    #[test]
    fn complete_selected_three_way_proposals_hold_unknown_and_preserve_conflicts() {
        use Decision::*;
        use Observed::*;
        let old=observed(b"baseline");
        let local=observed(b"local changed");
        let remote=observed(b"remote changed");
        let before=(old.clone(),local.clone(),remote.clone());
        assert_eq!(propose(false,true,&old,&local,&remote),HoldScope);
        assert_eq!(propose(true,false,&old,&local,&remote),HoldUncertain);
        for (b,l,r) in [(&Unknown,&local,&remote),(&old,&Unknown,&remote),(&old,&local,&Unknown)] {
            assert_eq!(propose(true,true,b,l,r),HoldUncertain);
        }
        assert_eq!(propose(true,true,&old,&old,&old),AdoptEqual);
        assert_eq!(propose(true,true,&old,&local,&local),AdoptEqual);
        assert_eq!(propose(true,true,&Missing,&local,&local),AdoptEqual);
        assert_eq!(propose(true,true,&old,&old,&remote),ProposeStageLocal);
        assert_eq!(propose(true,true,&old,&local,&old),ProposeStageRemote);
        assert_eq!(propose(true,true,&Missing,&Missing,&remote),ProposeStageLocal);
        assert_eq!(propose(true,true,&Missing,&local,&Missing),ProposeStageRemote);
        assert_eq!(propose(true,true,&old,&local,&remote),PreserveConflict);
        assert_eq!(propose(true,true,&Missing,&local,&remote),PreserveConflict);
        assert_eq!(propose(true,true,&old,&Missing,&old),HoldDeletion);
        assert_eq!(propose(true,true,&old,&old,&Missing),HoldDeletion);
        assert_eq!(propose(true,true,&old,&Missing,&remote),PreserveConflict);
        assert_eq!(propose(true,true,&old,&local,&Missing),PreserveConflict);
        assert_eq!(propose(true,true,&old,&Missing,&Missing),HoldDeletion);
        assert_eq!(propose(true,true,&Missing,&Missing,&Missing),HoldDeletion);
        // Identical bytes at a different path are not authority to infer a
        // move. These independent observations never propose a rename/delete.
        let old_path=propose(true,true,&old,&Missing,&old);
        let new_path=propose(true,true,&Missing,&old,&Missing);
        assert_eq!((old_path,new_path),(HoldDeletion,ProposeStageRemote));
        assert_eq!((old,local,remote),before);
    }
}

#[cfg(test)]
mod direct_recycle_ordinary_shield_tests{
    use super::*;
    #[test]
    fn direct_recycle_gate_absent_old_default_and_present_or_malformed_holds()->Result<()>{
        let c=Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        direct_recycle_ordinary_gate(&c)?;
        assert_eq!(c.query_row("SELECT COUNT(*) FROM main.sqlite_schema WHERE name='direct_recycle_v1'",[],|r|r.get::<_,i64>(0))?,0);
        c.execute("INSERT INTO meta VALUES('DIRECT_RECYCLE_REQUIRED_V1','unknown')",[])?;
        assert!(direct_recycle_ordinary_gate(&c).is_err());
        c.execute_batch("DELETE FROM meta; CREATE TABLE direct_recycle_v1(unexpected TEXT);")?;
        assert!(direct_recycle_ordinary_gate(&c).is_err());
        c.execute_batch("DROP TABLE direct_recycle_v1; CREATE VIEW direct_recycle_v1 AS SELECT 'malformed';")?;
        assert!(direct_recycle_ordinary_gate(&c).is_err());
        c.execute_batch("DROP VIEW direct_recycle_v1; CREATE TEMP TABLE direct_recycle_v1(x);")?;
        assert!(direct_recycle_ordinary_gate(&c).is_err());
        c.execute_batch("DROP TABLE temp.direct_recycle_v1; DROP TABLE meta;")?;
        assert!(direct_recycle_ordinary_gate(&c).is_err());
        Ok(())
    }

    #[test]
    #[ignore="requires explicit independently owned Local synthetic fixture slot"]
    fn direct_recycle_pending_local_holds_before_queue_and_shard_mutation()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        for p in [&root,&remote]{fs::create_dir(p)?;}
        fs::write(root.join("restored"),b"synthetic restored file")?;
        fs::write(root.join("neighbor"),b"untouched neighbor")?;
        let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().context("fixture path")?.into())]),credentials:Default::default()};
        let mut d=Direct::open(&root,&state,&cfg,true,false,true)?;
        d.sync(true)?;
        let key=model::prefix("restored") as i64;
        let shard=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",key));
        let old_shard=fs::read(&shard)?;
        // Simulated pending-local protection; no real recycler activated.
        d.db.db.execute_batch("CREATE TABLE direct_recycle_v1(
          operation TEXT PRIMARY KEY, original TEXT NOT NULL UNIQUE, immutable TEXT NOT NULL,
          phase INTEGER NOT NULL CHECK(phase BETWEEN 1 AND 4), retain_consent TEXT NOT NULL UNIQUE,
          restore_consent TEXT UNIQUE,
          CHECK((phase IN (1,2) AND restore_consent IS NULL) OR (phase IN (3,4) AND restore_consent IS NOT NULL))
        ) WITHOUT ROWID;
        INSERT INTO direct_recycle_v1 VALUES('fake-op','restored','fake-only',4,'fake-retain','fake-restore');
        INSERT INTO meta VALUES('direct_recycle_required_v1','1');")?;
        d.db.db.execute("INSERT OR IGNORE INTO direct_dirty VALUES(?1)",[key])?;
        d.db.db.execute("INSERT OR IGNORE INTO client_pending VALUES('restored')",[])?;
        fs::remove_file(root.join("restored"))?;
        fs::write(root.join("new"),b"new local candidate")?;
        let counts=|c:&Connection|->rusqlite::Result<(i64,i64,i64)>{
            c.query_row("SELECT (SELECT COUNT(*) FROM client_pending),(SELECT COUNT(*) FROM direct_dirty),(SELECT COUNT(*) FROM direct_files)",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))
        };
        let before=counts(&d.db.db)?;
        let err=d.sync(true).expect_err("ordinary sync unexpectedly proceeded");
        assert!(err.to_string().contains("ordinary synchronization held"));
        assert_eq!(counts(&d.db.db)?,before);assert_eq!(fs::read(&shard)?,old_shard);
        assert_eq!(fs::read(remote.join("files/restored"))?,b"synthetic restored file");
        assert_eq!(fs::read(remote.join("files/neighbor"))?,b"untouched neighbor");
        assert!(!remote.join("files/new").exists());
        drop(d);
        let reopen=Direct::open(&root,&state,&cfg,false,false,true);
        assert!(reopen.err().is_some_and(|e|e.to_string().contains("ordinary synchronization held")));
        assert_eq!(fs::read(&shard)?,old_shard);
        assert_eq!(fs::read(remote.join("files/restored"))?,b"synthetic restored file");
        assert_eq!(fs::read(remote.join("files/neighbor"))?,b"untouched neighbor");
        Ok(())
    }
}
#[cfg(test)]
mod direct_shard_borrowed_text_tests{
    use super::*;
    fn source()->Result<Connection>{
        let c=Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID; CREATE INDEX direct_shard ON direct_files(shard,path);")?;
        Ok(c)
    }
    fn dest()->Result<Connection>{
        let c=Connection::open_in_memory()?;
        c.execute_batch("CREATE TABLE files(path TEXT PRIMARY KEY,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID;")?;
        Ok(c)
    }
    fn old_copy(src:&Connection,dst:&rusqlite::Transaction<'_>,shard:i64)->Result<()>{
        let mut s=src.prepare_cached("SELECT path,entry,stamp FROM direct_files WHERE shard=?1 ORDER BY path")?;
        let mut rows=s.query([shard])?;
        let mut d=dst.prepare_cached("INSERT INTO files VALUES(?1,?2,?3)")?;
        while let Some(r)=rows.next()?{d.execute(params![r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?])?;}
        Ok(())
    }
    fn contents(c:&Connection)->Result<Vec<(Vec<u8>,Vec<u8>,Vec<u8>)>>{
        let mut q=c.prepare("SELECT CAST(path AS BLOB),CAST(entry AS BLOB),CAST(stamp AS BLOB) FROM files ORDER BY path")?;
        let rows=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?.collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }
    #[test]
    fn direct_shard_borrowed_text_exact_legacy_bytes()->Result<()>{
        let src=source()?;
        for (p,e,s,bucket) in [("z","unicode-\u{03b1}\u{4e2d}","x",7),
            ("a","a\0b","",7),("other","untouched","y",8)]{
            src.execute("INSERT INTO direct_files VALUES(?1,?2,?3,?4)",params![p,bucket,e,s])?;
        }
        let mut old=dest()?;let mut new=dest()?;
        {let t=old.transaction()?;old_copy(&src,&t,7)?;t.commit()?;}
        {let t=new.transaction()?;copy_direct_shard_rows(&src,&t,7)?;t.commit()?;}
        assert_eq!(contents(&old)?,contents(&new)?);
        assert_eq!(contents(&new)?.len(),2);
        assert_eq!(contents(&new)?[0].1,b"a\0b");
        Ok(())
    }
    #[test]
    fn direct_shard_borrowed_text_malformed_rolls_back_like_legacy()->Result<()>{
        for invalid in ["X'FF'", "CAST(X'FF' AS TEXT)"]{
            let src=source()?;
            src.execute("INSERT INTO direct_files VALUES('a',7,'ok','ok')",[])?;
            src.execute_batch(&format!("INSERT INTO direct_files VALUES('b',7,{invalid},'bad');"))?;
            let mut old=dest()?;let mut new=dest()?;
            {let t=old.transaction()?;assert!(old_copy(&src,&t,7).is_err());}
            {let t=new.transaction()?;assert!(copy_direct_shard_rows(&src,&t,7).is_err());}
            assert!(contents(&old)?.is_empty()&&contents(&new)?.is_empty());
        }
        Ok(())
    }
}
#[cfg(test)]
mod direct_task_f_safety_and_bench_tests{
    use super::*;
    #[test]
    fn direct_real_local_shard_publish_fault_retains_dirty_and_reopen_recovers()->Result<()>{
        let t=tempfile::tempdir()?;
        let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
        for p in [&root,&remote]{fs::create_dir(p)?;}
        fs::write(root.join("alpha.bin"),b"alpha-v1")?;
        fs::write(root.join("beta.bin"),b"beta-v1")?;
        let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().context("fixture path")?.into())]),credentials:Default::default()};
        let mut d=Direct::open(&root,&state,&cfg,true,false,true)?;
        d.sync(true)?;
        let shard_a=model::prefix("alpha.bin") as i64;
        let shard_b=model::prefix("beta.bin") as i64;
        let dirty_count=|c:&Connection|->rusqlite::Result<i64>{c.query_row("SELECT COUNT(*) FROM direct_dirty",[],|r|r.get(0))};
        assert_eq!(dirty_count(&d.db.db)?,0,"initial sync left dirty shards");
        let shard_a_path=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",shard_a));
        let prior_shard_a=fs::read(&shard_a_path)?;
        fs::write(root.join("alpha.bin"),b"alpha-v2-updated")?;
        fs::write(root.join("beta.bin"),b"beta-v2-updated")?;
        fs::remove_file(&shard_a_path)?;
        fs::create_dir(&shard_a_path)?;
        fs::write(shard_a_path.join("blocker"),b"obstacle")?;
        let err=d.sync(true).expect_err("shard publication unexpectedly succeeded over directory obstacle");
        let _=err;
        let still_dirty:bool=d.db.db.query_row("SELECT EXISTS(SELECT 1 FROM direct_dirty WHERE shard=?1)",[shard_a],|r|r.get(0))?;
        assert!(still_dirty,"failed shard publication falsely cleared direct_dirty");
        drop(d);
        fs::remove_dir_all(&shard_a_path)?;
        fs::write(&shard_a_path,&prior_shard_a)?;
        let mut reopened=Direct::open(&root,&state,&cfg,false,false,true)?;
        reopened.sync(true)?;
        assert_eq!(dirty_count(&reopened.db.db)?,0,"reopened sync did not clear recovered dirty shards");
        for shard in [shard_a,shard_b]{
            let p=remote.join(format!(".cloudsync-direct/index/{:02x}.sqlite",shard));
            let db=Connection::open_with_flags(&p,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            assert_eq!(db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0))?,"ok");
        }
        assert_eq!(fs::read(remote.join("files/alpha.bin"))?,b"alpha-v2-updated");
        assert_eq!(fs::read(remote.join("files/beta.bin"))?,b"beta-v2-updated");
        println!("DIRECT_REAL_LOCAL_PUBLISH_FAULT_RECOVERY_PASS shard_a={shard_a} shard_b={shard_b}");
        Ok(())
    }
    #[test]
    #[ignore]
    fn direct_real_local_fixed_1000_files_benchmark()->Result<()>{
        const RUNS:usize=3;
        const N:usize=1000;
        let mut walls=Vec::with_capacity(RUNS);
        let mut index_bytes_list=Vec::with_capacity(RUNS);
        let mut shard_counts=Vec::with_capacity(RUNS);
        for run in 1..=RUNS{
            let t=tempfile::tempdir()?;
            let root=t.path().join("root");let state=t.path().join("state");let remote=t.path().join("remote");
            for p in [&root,&remote]{fs::create_dir(p)?;}
            let mut concat=blake3::Hasher::new();
            let mut file_bytes=0u64;
            for i in 0..N{
                let name=format!("item-{i:05}.bin");
                let payload=blake3::hash(format!("direct-benchmark-v1:{i:05}").as_bytes());
                concat.update(payload.as_bytes());
                fs::write(root.join(&name),payload.as_bytes())?;
                file_bytes+=payload.as_bytes().len() as u64;
            }
            ensure!(concat.finalize().to_hex().as_str()=="2025d136f2599c219264f948eefb9bd1547e1a5eb034c658be232a4ce25782b9","benchmark dataset hash mismatch");
            let cfg=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),remote.to_str().context("fixture path")?.into())]),credentials:Default::default()};
            let mut d=Direct::open(&root,&state,&cfg,true,false,true)?;
            let start=std::time::Instant::now();
            d.sync(true)?;
            let wall_us=start.elapsed().as_micros();
            let idx_dir=remote.join(".cloudsync-direct/index");
            let mut shards=0usize;let mut idx_bytes=0u64;
            for entry in fs::read_dir(&idx_dir)?{
                let e=entry?;
                if e.path().extension().and_then(|s|s.to_str())==Some("sqlite"){
                    shards+=1;idx_bytes+=e.metadata()?.len();
                }
            }
            walls.push(wall_us);index_bytes_list.push(idx_bytes);shard_counts.push(shards);
            println!("DIRECT_REAL_BENCH_RUN run={run} files={N} shards={shards} wall_us={wall_us} file_bytes={file_bytes} index_bytes={idx_bytes}");
        }
        walls.sort_unstable();
        println!("DIRECT_REAL_BENCH_SUMMARY runs={RUNS} files={N} shards={} min_wall_us={} median_wall_us={} max_wall_us={} index_bytes={}",
            shard_counts[0],walls[0],walls[RUNS/2],walls[RUNS-1],index_bytes_list[0]);
        Ok(())
    }
}
#[cfg(test)]
mod sftp_reconnect_state_tests{
    use super::{Direct,SftpReconnectState};
    use crate::remote_store::{SftpHostIdentityError,SftpLockParentDisconnected};
    fn io_err(kind:std::io::ErrorKind)->anyhow::Error{
        anyhow::Error::new(std::io::Error::new(kind,"transport")).context("Direct SFTP pass failed")
    }
    #[test]
    fn transport_errors_are_classified_reconnectable(){
        for kind in [std::io::ErrorKind::ConnectionRefused,std::io::ErrorKind::ConnectionReset,std::io::ErrorKind::TimedOut,std::io::ErrorKind::NotConnected,std::io::ErrorKind::BrokenPipe]{
            assert!(Direct::sftp_reconnect_transport(&io_err(kind)),"{kind:?} must be reconnectable");
        }
        assert!(!Direct::sftp_reconnect_transport(&io_err(std::io::ErrorKind::PermissionDenied)));
        assert!(!Direct::sftp_reconnect_transport(&anyhow::anyhow!("Direct index owner mismatch")));
    }
    #[test]
    fn pre_mutation_transport_error_allows_reconnect_repeatedly_without_latching(){
        let mut s=SftpReconnectState::default();
        // An unrelated non-transport failure must not permanently disable reconnect.
        s.on_pass_result(&Err(anyhow::anyhow!("permission denied on local file")),false);
        assert_eq!(s,SftpReconnectState{pending:false,safe:true});
        for _ in 0..3{
            s.on_pass_result(&Err(io_err(std::io::ErrorKind::ConnectionReset)),false);
            assert_eq!(s,SftpReconnectState{pending:true,safe:true});
            // A transient transport failure while reconnecting keeps retrying.
            s.on_reconnect_err(&io_err(std::io::ErrorKind::ConnectionRefused));
            assert_eq!(s,SftpReconnectState{pending:true,safe:true});
            s.pending=false;
        }
        s.on_pass_result(&Err(anyhow::Error::new(SftpLockParentDisconnected)),false);
        assert!(s.pending&&s.safe);
        s.pending=false;
        s.on_pass_result(&Ok(()),false);
        assert_eq!(s,SftpReconnectState{pending:false,safe:true});
    }
    #[test]
    fn mid_mutation_or_identity_failures_refuse_automatic_reconnect(){
        let mut s=SftpReconnectState::default();
        s.on_pass_result(&Err(io_err(std::io::ErrorKind::BrokenPipe)),true);
        assert_eq!(s,SftpReconnectState{pending:false,safe:false});
        // Once ambiguous, even a later clean transport error does not auto-reconnect.
        s.on_pass_result(&Err(io_err(std::io::ErrorKind::ConnectionReset)),false);
        assert_eq!(s,SftpReconnectState{pending:false,safe:false});
        // A verified successful pass restores reconnect eligibility.
        s.on_pass_result(&Ok(()),false);
        assert_eq!(s,SftpReconnectState{pending:false,safe:true});
        s.on_pass_result(&Err(anyhow::Error::new(SftpHostIdentityError::Changed)),false);
        assert_eq!(s,SftpReconnectState{pending:false,safe:false});
        let mut s=SftpReconnectState{pending:true,safe:true};
        s.on_reconnect_err(&anyhow::Error::new(SftpHostIdentityError::Unverified));
        assert_eq!(s,SftpReconnectState{pending:false,safe:false});
        let mut s=SftpReconnectState{pending:true,safe:true};
        s.on_reconnect_err(&anyhow::anyhow!("authentication failed"));
        assert_eq!(s,SftpReconnectState{pending:false,safe:false});
    }
}
