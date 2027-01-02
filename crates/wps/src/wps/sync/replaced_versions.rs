//! The cloud has a newer version of an unchanged file that this computer
//! uploaded. Uploads keep no second copy, so the local file may be the last
//! one of its version. It is replaced only if the history in WPS still has
//! that version; otherwise it stays as a visible copy. Every replacement
//! leaves a row that names where the old version is. Nothing removes rows or
//! old versions automatically.
use super::*;

pub(super) const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS wps_replaced_version(
    id INTEGER PRIMARY KEY,path TEXT NOT NULL,replaced_at INTEGER NOT NULL,
    size INTEGER NOT NULL,modified INTEGER NOT NULL,hash TEXT NOT NULL,
    version INTEGER NOT NULL,in_history INTEGER NOT NULL,
    kept TEXT NOT NULL,copy TEXT NOT NULL,done INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS wps_replaced_version_proof(
      id INTEGER PRIMARY KEY,raw TEXT NOT NULL,b3 TEXT NOT NULL,
      move_armed INTEGER NOT NULL DEFAULT 0 CHECK(move_armed IN(0,1)),
      publish_armed INTEGER NOT NULL DEFAULT 0 CHECK(publish_armed IN(0,1)));";
#[cfg(debug_assertions)]
thread_local! { static STOP: std::cell::Cell<Option<i64>> = const { std::cell::Cell::new(None) }; }
/// Tests: the next replacement ends at this step as if the process had been
/// killed there. -1..=8 are the phases of the Windows journal (-1: downloaded,
/// not sealed), 10: row written, 11: old file moved, 12: new file in place,
/// 13: before the old version gets its visible name.
#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn stop_after(phase: i64) {
    STOP.set(Some(phase));
}
pub(super) fn stop_here(phase: i64) -> Result<()> {
    #[cfg(debug_assertions)]
    if STOP.get() == Some(phase) {
        STOP.set(None);
        bail!("replacement stopped by the test after phase {phase}");
    }
    let _ = phase;
    Ok(())
}

const PAGE: u32 = 100;
const MAX_PAGES: u32 = 50;

/// What replacing the local file would mean for a version uploaded from here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum OwnVersion {
    /// Not an upload from here, edited since, or the same bytes again.
    NotAtStake,
    InHistory { version: i64 },
    /// Only here: keep the file under `copy`.
    OnlyLocal { version: i64, copy: String },
}

impl OwnVersion {
    /// A known last local version needs an identity-bound native move. Use
    /// the same admission before a worker is submitted and again when the
    /// coordinator checks the current owner/history before publication.
    #[inline]
    pub(super) fn require_supported_replacement(&self) -> Result<()> {
        self.require_retention_capability(cfg!(windows))
    }
    #[inline]
    fn require_retention_capability(&self, identity_bound_rename: bool) -> Result<()> {
        ensure!(identity_bound_rename || !matches!(self, Self::OnlyLocal { .. }),
            "WPS retained local version HOLD: identity-bound native rename unavailable on this platform; old file retained");
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn retained_version_prefetch_admission_requires_native_rename_only_for_last_local_version() {
    let local=OwnVersion::OnlyLocal { version: 7, copy: ".cloudsync-retained/file".into() };
    let error=local.require_retention_capability(false).unwrap_err();
    assert!(format!("{error:#}").contains("retained local version HOLD"));
    assert!(local.require_retention_capability(true).is_ok());
    assert_eq!(local.require_supported_replacement().is_ok(),cfg!(windows));
    for version in [OwnVersion::NotAtStake,OwnVersion::InHistory { version: 7 }] {
        assert!(version.require_retention_capability(false).is_ok());
        assert!(version.require_retention_capability(true).is_ok());
        assert!(version.require_supported_replacement().is_ok());
    }
}

/// Why replacing a file loses no uploaded version that only this computer
/// has. Whoever settles a replacement must name one.
#[derive(Clone, Copy)]
pub(super) enum OldFile<'a> {
    /// `own_version_at_stake` looked at this file and found nothing at stake.
    Checked(&'a OwnVersion),
    /// There is no complete local file that could be replaced.
    NotOnDisk,
    /// The caller keeps the local file itself as a conflict copy.
    MovedAside,
}

/// One replaced version, for the listing.
#[derive(Debug, Serialize)]
pub struct ReplacedVersion {
    pub path: String,
    /// Seconds since 1970.
    pub replaced_at: u64,
    pub size: u64,
    /// Nanoseconds since 1970.
    pub modified: u64,
    pub blake3: String,
    pub wps_version: i64,
    pub in_wps_history: bool,
    /// Relative to the workspace; absent if only WPS has the old version.
    pub kept_at: Option<String>,
    /// False: the program stopped in between; the next pass finishes it.
    pub finished: bool,
}

/// Read only. An index from before this table has no replaced versions.
pub fn replaced_versions(state: &Path) -> Result<Vec<ReplacedVersion>> {
    let db = Connection::open_with_flags(state.join("wps-sync.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let known: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='wps_replaced_version')", [], |r| r.get(0))?;
    if !known { return Ok(Vec::new()) }
    let mut rows = db.prepare("SELECT path,replaced_at,size,modified,hash,version,in_history,kept,done FROM wps_replaced_version ORDER BY id")?;
    let list = rows.query_map([], |r| {
        let kept: String = r.get(7)?;
        Ok(ReplacedVersion {
            path: r.get(0)?, replaced_at: r.get(1)?, size: r.get(2)?, modified: r.get::<_, i64>(3)? as u64, blake3: r.get(4)?,
            wps_version: r.get(5)?, in_wps_history: r.get(6)?, kept_at: (!kept.is_empty()).then_some(kept), finished: r.get(8)?,
        })
    })?.collect::<rusqlite::Result<_>>()?;
    Ok(list)
}


#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedRemote{
    group:i64,id:i64,parent:i64,name:String,version:i64,mtime:i64,size:u64,sha1:String,
}
impl RetainedRemote{
    fn of(node:&RemoteNode)->Self{
        Self{group:node.group_id,id:node.id,parent:node.parent_id,name:node.remote_name.clone(),
            version:node.fver,mtime:node.mtime,size:node.size,sha1:node.fsha.clone()}
    }
    fn matches(&self,b:&Baseline)->bool{
        b.kind=="file"&&b.group_id==self.group&&b.remote_id==self.id&&b.parent_id==self.parent
            &&b.remote_name==self.name&&b.fver==self.version&&b.remote_mtime==self.mtime
            &&b.remote_size==self.size&&b.fsha==self.sha1&&!b.local_file_key.is_empty()
    }
}
#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedProof{
    scope:String,root:String,path:String,kept:String,copy:String,old_legacy:String,old_full:String,
    hash:String,size:u64,modified:u64,version:i64,in_history:bool,prior_b3:String,
    incoming:RetainedRemote,native_op:Option<String>,
}
impl RetainedProof{
    fn entry(&self)->Entry{Entry{kind:"file".into(),hash:self.hash.clone(),size:self.size,
        file_key:self.old_legacy.clone(),modified:self.modified,..Entry::default()}}
    fn validate(&self)->Result<()>{
        let hex=|s:&str,n|s.len()==n&&s.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'));
        let native=self.old_full.split_once(':').is_some_and(|(v,i)|hex(v,16)&&hex(i,32)&&
            v.bytes().any(|b|b!=b'0')&&i.bytes().any(|b|b!=b'0'));
        ensure!(hex(&self.scope,64)&&!self.root.is_empty()&&native&&!self.old_legacy.is_empty()
            &&hex(&self.hash,64)&&hex(&self.prior_b3,64)&&model::valid_path(&self.path)
            &&self.native_op.as_ref().is_none_or(|v|hex(v,64))&&self.version>0,
            "invalid retained version owner/native proof");
        ensure!(if self.in_history{self.copy.is_empty()}else{
            self.copy.starts_with(".cloudsync-retained/")&&model::valid_path(&self.copy)
        },"invalid retained copy path");
        ensure!(if self.native_op.is_some(){self.kept.strip_prefix(&format!("{}/retired-",model::WORK)).is_some_and(|v|hex(v,32))}else{self.kept==self.copy},"invalid retained version original location");
        Ok(())
    }
}
struct PendingRetained{proof:RetainedProof,raw:String,digest:String,move_armed:bool,publish_armed:bool}
fn pending_retained(db:&Connection,id:i64)->Result<PendingRetained>{
    let(path,size,modified,hash,version,in_history,kept,copy,raw,digest,move_armed,publish_armed):
        (String,u64,i64,String,i64,bool,String,String,Option<String>,Option<String>,Option<bool>,Option<bool>)=db.query_row(
        "SELECT v.path,v.size,v.modified,v.hash,v.version,v.in_history,v.kept,v.copy,p.raw,p.b3,p.move_armed,p.publish_armed
         FROM wps_replaced_version v LEFT JOIN wps_replaced_version_proof p ON p.id=v.id WHERE v.id=?1 AND v.done=0",[id],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?,r.get(10)?,r.get(11)?)))?;
    let raw=raw.context("legacy replaced version lacks native identity proof; retained HOLD")?;
    let digest=digest.context("retained proof digest absent")?;
    ensure!(raw.len()<=65536&&blake3::hash(raw.as_bytes()).to_hex().as_str()==digest,"retained proof digest changed");
    let proof:RetainedProof=serde_json::from_str(&raw)?;
    proof.validate()?;
    ensure!(serde_json::to_string(&proof)?==raw&&proof.path==path&&proof.size==size&&proof.modified==modified as u64
        &&proof.hash==hash&&proof.version==version&&proof.in_history==in_history&&proof.kept==kept&&proof.copy==copy,
        "retained row/proof binding changed");
    Ok(PendingRetained{proof,raw,digest,move_armed:move_armed.context("retained move phase missing")?,
        publish_armed:publish_armed.context("retained publish phase missing")?})
}
fn retained_present(path:&Path)->Result<bool>{
    match fs::symlink_metadata(path){Ok(_)=>Ok(true),Err(e)if e.kind()==std::io::ErrorKind::NotFound=>Ok(false),Err(e)=>Err(e.into())}
}
#[cfg(windows)]
pub(super) struct KeptVersionMove(cloudsync_base::native_replacement::NativeRetainedMove);
#[cfg(not(windows))]
pub(super) struct KeptVersionMove;

pub(super) enum RetainedCompletion<'a>{
    Recovery,
    Local(Option<&'a KeptVersionMove>),
    #[cfg(windows)] Native(&'a cloudsync_base::native_replacement::NativeReplacementReceipt),
}

impl WpsSync {
    /// Asks before the download, so that an unclear answer costs no transfer.
    pub(super) fn own_version_at_stake(&self, path: &str, local: &Entry, node: &RemoteNode) -> Result<OwnVersion> {
        let Some(base) = self.baseline.get(path) else { return Ok(OwnVersion::NotAtStake) };
        let Some(own) = base.upload_revision.as_ref() else { return Ok(OwnVersion::NotAtStake) };
        let same_bytes = !base.fsha.is_empty() && base.remote_size == node.size && base.fsha.eq_ignore_ascii_case(&node.fsha);
        if matches_base_remote(base, node) || same_bytes || local.hash != own.hash || local.size != own.size
            || !metadata_only_upload_revision(&self.db, &own.id)? {
            return Ok(OwnVersion::NotAtStake);
        }
        let (version, hash, size): (i64, String, u64) = self.db.query_row(
            "SELECT confirmed_ver,hash,size FROM wps_upload_revision WHERE id=?1 AND group_id=?2 AND confirmed_id=?3 AND confirmed_ver IS NOT NULL",
            params![own.id, base.group_id, base.remote_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?.context("upload revision identity changed")?;
        ensure!(hash == own.hash && size == own.size && version <= base.fver, "upload revision identity changed");
        // What WPS stores, which differs from the local bytes for a
        // compressed or encrypted file.
        let wire: Option<String> = self.db.query_row("SELECT value FROM wps_meta WHERE key=?1", [format!("upload_wire_v2_{}", own.id)], |r| r.get(0)).optional()?;
        let stored = match wire {
            Some(raw) => serde_json::from_str::<serde_json::Value>(&raw)?["sha1"].as_str().unwrap_or_default().to_owned(),
            None => base.fsha.clone(),
        };
        let found = self.history_has(base.group_id, base.remote_id, version, &stored)
            .map_err(|error| {
                let refused = error.downcast_ref::<wps365_sdk::client::ApiError>().map(|e| e.status).filter(|status| matches!(status, 401 | 403));
                error.context(OwnUploadKept { path: path.into(), refused })
            })?;
        Ok(if found { OwnVersion::InHistory { version } } else {
            OwnVersion::OnlyLocal { version, copy: retained_copy_path(path, &own.id)? }
        })
    }

    /// `Err` means that the answer is not known: nothing may be replaced yet.
    fn history_has(&self, group: i64, file: i64, version: i64, stored_sha1: &str) -> Result<bool> {
        if stored_sha1.len() != 40 { return Ok(false) }
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_PAGES {
            let page = match self.client.list_histories(group, file, seen.len() as u32, PAGE) {
                Ok(page) => page,
                // This server has no history at all.
                Err(error) if error.downcast_ref::<wps365_sdk::client::ApiError>()
                    .is_some_and(|e| matches!(e.status, 404 | 405 | 410 | 501)) => return Ok(false),
                Err(error) => return Err(error.context("WPS history unavailable")),
            };
            if page.iter().any(|e| !e.deleted && e.fver == version && e.fsha.eq_ignore_ascii_case(stored_sha1)) { return Ok(true) }
            // Only an empty page ends the list: a server may cap the page size.
            if page.is_empty() { return Ok(false) }
            let before = seen.len();
            seen.extend(page.iter().map(|e| (e.id, e.fver)));
            ensure!(seen.len() == before + page.len(), "WPS history listing repeats entries");
        }
        bail!("WPS history listing has no end")
    }


    fn retained_scope(&self)->Result<String>{
        self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0)).map_err(Into::into)
    }
    fn check_retained_owner(&self,p:&RetainedProof)->Result<()>{
        self.w.verify()?;self.client.check_bound_sync_session()?;
        ensure!(self.w.root_identity()==p.root&&self.retained_scope()?==p.scope,"retained version workspace owner changed");
        Ok(())
    }
    // Qualified resident placeholders are admitted only for the current
    // provider-owned original; retained archives/copies must be ordinary.
    fn retained_source(&self,path:&Path,resident:bool)->Result<cloudsync_base::upload_source::StableUploadSource>{
        let source=if resident&&cloud::is_placeholder(path){
            cloudsync_base::upload_source::StableUploadSource::open_qualified_resident_placeholder(path,&self.w.root)?
        }else{cloudsync_base::upload_source::StableUploadSource::open(path)?};Ok(source)
    }
    fn retained_native(&self,source:&cloudsync_base::upload_source::StableUploadSource)->Result<String>{
        if let Some(full)=source.cached_ordinary_native_id(){return Ok(full)}
        #[cfg(windows)] {
            // The preceding qualified ResidentCloud guard checks scope,
            // complete residency and single-link identity. Reuse its actual
            // opened handle, not a new lookup of a possibly replaced name.
            // Use `held_windows_identity` rather than `seed_only_source_identity`
            // because a qualified resident Cloud Files placeholder carries
            // `FILE_ATTRIBUTE_REPARSE_POINT` (0x400), which `locked_id` rejects.
            let f=source.open_reader()?;
            let(legacy,full)=held_windows_identity(&f)?;
            ensure!(legacy==source.legacy_file_key(),"retained resident identity changed");
            source.verify_unchanged()?;Ok(full)
        }
        #[cfg(not(windows))] bail!("retained old native identity unavailable")
    }
    fn retained_version_path(&self,p:&RetainedProof,name:&str)->Result<PathBuf>{
        ensure!(!name.is_empty()&&(name==p.path||name==p.kept||name==p.copy),"retained version path not in exact proof");
        if p.native_op.is_some()&&name==p.kept{
            #[cfg(windows)] return cloudsync_base::native_replacement::retained_archive_path(&self.w,name);
            #[cfg(not(windows))] bail!("native retained archive unavailable on this platform");
        }
        self.w.path(name)
    }
    fn verify_retained_source(&self,p:&RetainedProof,name:&str,resident:bool,content:bool)->Result<()>{
        let path=self.retained_version_path(p,name)?;
        let source=self.retained_source(&path,resident)?;
        ensure!(source.legacy_file_key()==p.old_legacy&&source.len()==p.size&&self.retained_native(&source)?==p.old_full,
            "retained old source is not the recorded native generation");
        if content{source.verify_expected_entry(&p.entry())?;}
        else if !resident{ensure!(source.modified_ns()==p.modified,"retained old generation was edited");}
        source.verify_unchanged()?;self.check_retained_owner(p)
    }
    pub(super) fn refresh_pending_retained(&self)->Result<()>{
        let mut rows=self.db.prepare("SELECT path FROM wps_replaced_version WHERE done=0")?;
        let names:Vec<String>=rows.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut pending=self.pending_replaced_paths.borrow_mut();pending.clear();
        for name in names{pending.insert(name.to_lowercase());}
        Ok(())
    }
    pub(super) fn retained_path_pending(&self,path:&str)->bool{
        let pending=self.pending_replaced_paths.borrow();
        if pending.is_empty(){return false}
        let path=path.to_lowercase();
        pending.iter().any(|p|p==&path||p.strip_prefix(path.as_str()).is_some_and(|s|s.starts_with('/'))
            ||path.strip_prefix(p.as_str()).is_some_and(|s|s.starts_with('/')))
    }
    pub(super) fn require_retained_path_clear(&self,path:&str)->Result<()>{
        ensure!(!self.retained_path_pending(path),"unsettled WPS retained old version overlaps action; retained HOLD");
        Ok(())
    }

    /// Create the old-version row and its authoritative native binding in
    /// one local transaction BEFORE any move. A legacy row has no such proof.
    /// Native replacement already measured the old file: reuse its exact
    /// identity instead of reading the whole old file again.
    pub(super) fn begin_replaced_version(&self,path:&str,old:&Entry,own:&OwnVersion,kept:&str,
        node:&RemoteNode,native:Option<(&str,&str)>)->Result<Option<i64>>{
        let(version,in_history,copy)=match own{
            OwnVersion::NotAtStake=>return Ok(None),
            OwnVersion::InHistory{version}=>(*version,true,""),
            OwnVersion::OnlyLocal{version,copy}=>(*version,false,copy.as_str()),
        };
        self.require_retained_path_clear(path)?;
        let (old_full, old_modified)=if let Some((_,full))=native{(full.to_owned(),old.modified)}else{
            let source=self.retained_source(&self.w.path(path)?,true)?;
            ensure!(source.legacy_file_key()==old.file_key&&source.len()==old.size,"retained old admission changed");
            (self.retained_native(&source)?,source.modified_ns())
        };
        let prior=exact_baseline_raw(&self.db,path)?.context("retained old prior baseline unavailable")?;
        let before:Baseline=serde_json::from_str(&prior)?;
        let incoming=RetainedRemote::of(node);
        ensure!(before.upload_revision.as_ref().is_some_and(|v|v.size==old.size&&v.hash==old.hash)
            &&!incoming.matches(&before),"retained old upload/remote generation differs");
        let proof=RetainedProof{scope:self.retained_scope()?,root:self.w.root_identity().into(),
            path:path.into(),kept:kept.into(),copy:copy.into(),old_legacy:old.file_key.clone(),old_full,
            hash:old.hash.clone(),size:old.size,modified:old_modified,version,in_history,
            prior_b3:blake3::hash(prior.as_bytes()).to_hex().to_string(),incoming,
            native_op:native.map(|(op,_)|op.to_owned())};
        proof.validate()?;self.check_retained_owner(&proof)?;
        let raw=serde_json::to_string(&proof)?;
        let digest=blake3::hash(raw.as_bytes()).to_hex().to_string();
        let now=SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let tx=self.db.unchecked_transaction()?;
        tx.execute("INSERT INTO wps_replaced_version(path,replaced_at,size,modified,hash,version,in_history,kept,copy,done)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0)",params![path,now,old.size,old_modified as i64,old.hash,version,in_history,kept,copy])?;
        let id=tx.last_insert_rowid();
        ensure!(tx.execute("INSERT INTO wps_replaced_version_proof(id,raw,b3) VALUES(?1,?2,?3)",params![id,raw,digest])?==1,
            "retained native proof insertion failed");
        tx.commit()?;self.refresh_pending_retained()?;
        Ok(Some(id))
    }
    fn arm_retained_move(&self,id:i64,record:&PendingRetained)->Result<()>{
        ensure!(self.db.execute("UPDATE wps_replaced_version_proof SET move_armed=1 WHERE id=?1 AND raw=?2 AND b3=?3",
            params![id,record.raw,record.digest])?==1,"retained move proof changed");
        Ok(())
    }
    /// Persist the fact that a direct ordinary/provider new-name operation is
    /// about to be dispatched. Absence after this boundary is unknown, never
    /// proof that the newer item was not created.
    pub(super) fn arm_replaced_version_publication(&self,id:i64)->Result<()>{
        let record=pending_retained(&self.db,id)?;self.check_retained_owner(&record.proof)?;
        ensure!(record.proof.native_op.is_none()&&(record.proof.copy.is_empty()||record.move_armed),"retained publication not qualified");
        ensure!(self.db.execute("UPDATE wps_replaced_version_proof SET publish_armed=1 WHERE id=?1 AND raw=?2 AND b3=?3 AND publish_armed=0",
            params![id,record.raw,record.digest])?==1,"retained publication already armed");
        Ok(())
    }
    #[cfg(windows)]
    fn prepare_retained_copy_parent(&self,p:&RetainedProof)->Result<()>{
        let root=self.retained_upload_root()?;let dest=self.w.path(&p.copy)?;
        let parent=dest.parent().context("retained upload parent")?;
        ensure!(parent.starts_with(&root),"retained copy outside private root");
        let mut current=root.clone();let mut held=vec![model::ordinary_directory_lease(&root)?];
        for part in parent.strip_prefix(&root)?.components(){
            current.push(part);
            if !retained_present(&current)?{cloudsync_base::managed_local_security::create_private_in_workspace(&current)?;}
            let dir=model::ordinary_directory_lease(&current)?;
            // Retained children are beneath the already qualified private
            // directory; reject links/reparse/changed physical names.
            cloudsync_base::managed_local_security::ordinary(&current,true)?;
            ensure!(model::ordinary_handle_identity(&dir,true)?==cloudsync_base::managed_local_security::identity(&current,true)?,
                "retained destination parent changed");
            held.push(dir);
        }
        ensure!(self.w.path(&p.copy)?==dest,"retained destination changed");
        self.check_retained_owner(p)?;Ok(())
    }
    #[cfg(windows)]
    fn retained_move_exact(&self,id:i64,record:&PendingRetained,from:&str,to:&str)->Result<KeptVersionMove>{
        let p=&record.proof;
        ensure!((from==p.path&&to==p.copy)||(from==p.kept&&to==p.copy)||(from==p.copy&&to==p.path),
            "retained move direction differs");
        let owner=||self.check_retained_owner(p);
        let arm=||self.arm_retained_move(id,record);
        if to==p.copy{self.prepare_retained_copy_parent(p)?;}else{self.retained_upload_root()?;}
        let moved=cloudsync_base::native_replacement::move_verified_retained_ordinary(&self.w,from,to,&p.old_full,&p.entry(),&owner,&arm)?;
        Ok(KeptVersionMove(moved))
    }
    #[cfg(not(windows))]
    fn retained_move_exact(&self,_id:i64,_record:&PendingRetained,_from:&str,_to:&str)->Result<KeptVersionMove>{
        // POSIX relative rename cannot atomically bind the source inode to
        // the pathname syscall. Do not move a possibly foreign object.
        bail!("WPS retained local version HOLD: identity-bound native rename unavailable on this platform")
    }
    #[cfg(windows)]
    pub(super) fn revert_retained_placeholder(&self,id:i64,provider:&WpsCloud,current:&WpsIdentity)->Result<()>{
        let record=pending_retained(&self.db,id)?;let p=&record.proof;
        self.check_retained_owner(p)?;
        ensure!(p.native_op.is_none()&&!p.copy.is_empty()&&!record.move_armed&&!record.publish_armed,
            "retained placeholder conversion not qualified");
        self.verify_retained_source(p,&p.path,true,false)?;
        provider.revert_retained_exact(&self.w.root,&self.w.path(&p.path)?,current,&p.old_full)?;
        // Conversion is metadata-only and must preserve this same inode.
        self.verify_retained_source(p,&p.path,false,false)
    }
    /// Initial direct placeholder/ordinary retained copy. The recorded
    /// native identity must survive provider revert to an ordinary file.
    pub(super) fn keep_as_copy(&self,id:i64)->Result<KeptVersionMove>{
        let record=pending_retained(&self.db,id)?;let p=&record.proof;self.check_retained_owner(p)?;
        ensure!(p.native_op.is_none()&&p.kept==p.copy&&!p.copy.is_empty()&&!record.publish_armed,"retained direct move not qualified");
        self.retained_move_exact(id,&record,&p.path,&p.copy)
    }

    #[cfg(windows)]
    fn retained_native_phase(&self,p:&RetainedProof,immediate:Option<&cloudsync_base::native_replacement::NativeReplacementReceipt>)->Result<i64>{
        use cloudsync_base::native_replacement::{NativeReplacementReservation,NativeBoundCandidate,NativeReplacementIntent,NativeReplacementReceipt};
        use cloudsync_base::native_replacement_journal::{ReplacementJournal,Phase};
        let op=p.native_op.as_deref().context("native retained replacement operation missing")?;
        let conn=cloudsync_engine::workspace_policy_state::open_owned_workspace_state(&self.w,false)?.context("native retained journal authority missing")?;
        let journal=ReplacementJournal::open_existing_module(conn,&p.scope)?.context("native retained journal missing")?;
        let(reservation,_,phase)=journal.inspect_candidate::<NativeReplacementReservation<serde_json::Value>,NativeBoundCandidate>(op,&p.path)?;
        ensure!(reservation.retained_old_native(&p.entry())?==p.old_full
            &&format!("{}/{}",model::WORK,reservation.history_leaf())==p.kept,"native retained reservation differs");
        if phase==Phase::Projected as i64{
            let record=journal.load::<NativeReplacementIntent,NativeReplacementReceipt>(op,&p.path)?;
            let receipt=record.receipt.context("native retained positive receipt missing")?;
            ensure!(record.phase==Phase::Projected&&immediate.is_none_or(|r|r==&receipt),"native retained receipt changed");
            let history=p.kept.strip_prefix(&format!("{}/",model::WORK)).context("native retained history path differs")?;
            record.intent.verify_retained_old_receipt(&receipt,op,&p.path,history,&p.entry(),&p.old_full)?;
        }
        Ok(phase)
    }
    fn retained_baseline(&self,p:&RetainedProof)->Result<(bool,bool)>{
        let Some(raw)=exact_baseline_raw(&self.db,&p.path)? else{return Ok((false,false))};
        let prior=blake3::hash(raw.as_bytes()).to_hex().as_str()==p.prior_b3;
        let baseline:Baseline=serde_json::from_str(&raw)?;
        Ok((prior,p.incoming.matches(&baseline)&&!prior))
    }
    fn finish_retained_row(&self,id:i64,record:&PendingRetained,done:bool)->Result<()>{
        self.check_retained_owner(&record.proof)?;
        let tx=self.db.unchecked_transaction()?;
        ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_replaced_version_proof WHERE id=?1 AND raw=?2 AND b3=?3)",
            params![id,record.raw,record.digest],|r|r.get::<_,bool>(0))?,"retained proof changed during settlement");
        let p=&record.proof;
        let modified=p.modified as i64;
        let row_args=params![id,p.path,p.size,modified,p.hash,p.version,p.in_history,p.kept,p.copy];
        if done{
            ensure!(tx.execute("UPDATE wps_replaced_version SET done=1,kept=CASE WHEN copy='' THEN kept ELSE copy END
                WHERE id=?1 AND done=0 AND path=?2 AND size=?3 AND modified=?4 AND hash=?5 AND version=?6 AND in_history=?7 AND kept=?8 AND copy=?9",row_args)?==1,
                "retained row settlement changed");
        }else{
            ensure!(tx.execute("DELETE FROM wps_replaced_version_proof WHERE id=?1 AND raw=?2 AND b3=?3",params![id,record.raw,record.digest])?==1,
                "retained rollback proof changed");
            ensure!(tx.execute("DELETE FROM wps_replaced_version WHERE id=?1 AND done=0 AND path=?2 AND size=?3 AND modified=?4 AND hash=?5 AND version=?6 AND in_history=?7 AND kept=?8 AND copy=?9",row_args)?==1,
                "retained rollback row changed");
        }
        tx.commit()?;self.refresh_pending_retained()
    }
    /// Only an exact positive replacement and exact retained old generation
    /// may finish the presentation row. A path's existence is not evidence.
    pub(super) fn finish_replaced_version(&self,id:i64,completion:RetainedCompletion<'_>)->Result<()>{
        let record=pending_retained(&self.db,id)?;let p=&record.proof;
        self.check_retained_owner(p)?;stop_here(13)?;
        if p.native_op.is_some(){
            #[cfg(windows)] {
                let immediate=match &completion{RetainedCompletion::Native(receipt)=>Some(*receipt),_=>None};
                ensure!(self.retained_native_phase(p,immediate)?==8,"native retained replacement not positively projected");
            }
            #[cfg(not(windows))] bail!("native retained replacement unavailable on this platform");
        }else{
            ensure!(record.publish_armed&&self.retained_baseline(p)?.1,"retained replacement has no exact positive new baseline");
        }
        if p.copy.is_empty(){
            if !p.kept.is_empty(){
                // Native freshly verified receipt already measured the actual
                // archive; no repeated full B3 in its immediate presentation
                // projection. Restart revalidates actual archived content.
                let content=match &completion{#[cfg(windows)] RetainedCompletion::Native(_)=>false,_=>true};
                self.verify_retained_source(p,&p.kept,false,content)?;
            }
        }else{
            let copy=self.w.path(&p.copy)?;
            let from=(!p.kept.is_empty()&&p.kept!=p.copy).then(||self.retained_version_path(p,&p.kept)).transpose()?;
            let from_present=from.as_ref().map(|v|retained_present(v)).transpose()?.unwrap_or(false);
            let copy_present=retained_present(&copy)?;
            ensure!(!(from_present&&copy_present),"both retained archive/copy names are occupied; HOLD");
            if from_present{
                let moved=self.retained_move_exact(id,&record,&p.kept,&p.copy)?;
                #[cfg(windows)] moved.0.verify_current(&copy,&p.old_full,&p.entry())?;
            }else{
                ensure!(copy_present&&record.move_armed,"retained old native copy missing or unarmed; HOLD");
                self.retained_upload_root()?;
                #[cfg(windows)]
                if let RetainedCompletion::Local(Some(moved))=&completion{
                    moved.0.verify_current(&copy,&p.old_full,&p.entry())?;
                }else{self.verify_retained_source(p,&p.copy,false,true)?;}
                #[cfg(not(windows))]
                self.verify_retained_source(p,&p.copy,false,true)?;
            }
        }
        self.finish_retained_row(id,&record,true)?;
        if p.copy.is_empty(){Self::activity(&p.path,"replaced",cloudsync_base::sync_protocol::ItemKind::File,p.size);}
        else{Self::activity(&p.copy,"conflict",cloudsync_base::sync_protocol::ItemKind::File,p.size);}
        Ok(())
    }
    /// Recovery requires native positive publication or exact current durable
    /// baseline, never mere copy/target existence. An unarmed new name may
    /// be restored only by an identity-bound move with no clobber.
    pub(super) fn settle_replaced_versions(&mut self)->Result<()>{
        self.refresh_pending_retained()?;
        let open:Vec<(i64,String)>={
            let mut rows=self.db.prepare("SELECT id,path FROM wps_replaced_version WHERE done=0 ORDER BY id")?;
            let rows=rows.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (id,path) in open{
            let settled=(||->Result<()>{
                let record=pending_retained(&self.db,id)?;let p=&record.proof;self.check_retained_owner(p)?;
                if p.native_op.is_some(){
                    #[cfg(windows)] {
                        let phase=self.retained_native_phase(p,None)?;
                        if phase==8{return self.finish_replaced_version(id,RetainedCompletion::Recovery)}
                        ensure!(phase==-3,"native retained replacement has no positive terminal; HOLD");
                        // Exact durably aborted native candidate; only when
                        // the original remains on its own native path.
                        ensure!(!retained_present(&self.retained_version_path(p,&p.kept)?)?
                            &&(p.copy.is_empty()||!retained_present(&self.w.path(&p.copy)?)?),"aborted native retained names occupied");
                        self.verify_retained_source(p,&p.path,false,true)?;
                        return self.finish_retained_row(id,&record,false)
                    }
                    #[cfg(not(windows))] bail!("native retained recovery unavailable on this platform")
                }
                let(prior,published)=self.retained_baseline(p)?;
                if published{return self.finish_replaced_version(id,RetainedCompletion::Recovery)}
                ensure!(prior&&!record.publish_armed,"retained replacement publication unknown; HOLD");
                let target=self.w.path(&p.path)?;
                let aside=if p.copy.is_empty(){false}else{retained_present(&self.w.path(&p.copy)?)?};
                if aside{
                    ensure!(record.move_armed&&!retained_present(&target)?,"retained restore target occupied or unarmed; HOLD");
                    let moved=self.retained_move_exact(id,&record,&p.copy,&p.path)?;
                    #[cfg(windows)] moved.0.verify_current(&target,&p.old_full,&p.entry())?;
                }else{self.verify_retained_source(p,&p.path,true,true)?;}
                self.finish_retained_row(id,&record,false)
            })();
            if let Err(error)=settled{
                eprintln!("WPS: the replaced version of {path} cannot be settled yet; all its files are kept: {error:#}");
            }
        }
        self.refresh_pending_retained()
    }

}

/// The visible name of a version that only this computer still has.
pub(super) fn retained_copy_path(path: &str, id: &str) -> Result<String> {
    let (parent, name) = split_parent(path);
    let (stem, suffix) = split_extension(name);
    let mut segment = format!("{stem} (conflict copy upload {id}){suffix}");
    if segment.encode_utf16().count() > 240 { segment = format!("conflict copy upload {id}.revision"); }
    let copy = if parent.is_empty() { format!(".cloudsync-retained/{segment}") } else { format!(".cloudsync-retained/{parent}/{segment}") };
    ensure!(model::valid_path(&copy), "cannot name retained upload revision");
    Ok(copy)
}
