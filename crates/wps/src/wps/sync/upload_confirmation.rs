//! Recheck ordinary WPS uploads without requesting another upload ticket.
//!
//! Recent attempts have an explicit marker. Only a validated commit response
//! permits late confirmation. An older index cannot prove receipt ownership.
//! For that case Windows can establish a separate, byte-verified observation
//! while preserving the unknown original receipt and its private archive.

use super::*;
use wps365_sdk::client::{CommitIdentityHint,CommitMetadataObservation};

// Only the exact selected existing raw target determines which content
// digest is needed. This observation is never an upload receipt.
pub(super) enum EqualUploadProbe{
    ProviderSha1(Option<CommitMetadataObservation>),
    Checksumless(CommitMetadataObservation),
}
impl EqualUploadProbe{
    pub(super) fn needs_sha1(&self)->bool{matches!(self,Self::ProviderSha1(_))}
}

#[derive(Debug)]
pub(super) struct MetadataMismatch(pub(super) &'static str);

impl std::fmt::Display for MetadataMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ordinary committed metadata not exact ({}), preserve pending revision",
            self.0
        )
    }
}
impl std::error::Error for MetadataMismatch {}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    file_id: i64,
    version: i64,
    sha1: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UploadAttempt {
    file_key: String,
    receipt: Option<Receipt>,
}

impl UploadAttempt {
    fn key(id: &str) -> String {
        format!("upload_attempt_v1_{id}")
    }

    pub(super) fn stage(db: &Connection, revision: &UploadRevision, file_key: &str) -> Result<()> {
        let attempt = Self {
            file_key: file_key.to_owned(),
            receipt: None,
        };
        db.execute(
            "INSERT INTO wps_meta(key,value) VALUES(?1,?2)",
            params![Self::key(&revision.id), serde_json::to_string(&attempt)?],
        )?;
        Ok(())
    }

    // A manually selected drive-root block retry can predate the marker.
    // Bind that attempt atomically with the existing single-use claim.
    pub(super) fn claim_block_recovery(
        db: &mut Connection,
        revision: &UploadRevision,
        file_key: &str,
    ) -> Result<()> {
        let tx = db.transaction()?;
        let claimed = tx.execute(
            "INSERT OR IGNORE INTO wps_meta(key,value) VALUES(?1,'claimed')",
            [format!("root_block_recovery_{}", revision.id)],
        )?;
        ensure!(claimed == 1, "WPS block recovery already attempted");
        let raw: Option<String> = tx
            .query_row(
                "SELECT value FROM wps_meta WHERE key=?1",
                [Self::key(&revision.id)],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = raw {
            let prior: Self = serde_json::from_str(&raw)?;
            ensure!(
                prior.file_key == file_key && prior.receipt.is_none(),
                "WPS block recovery source or receipt changed"
            );
        } else {
            Self::stage(&tx, revision, file_key)?;
        }
        tx.commit()?;
        Ok(())
    }

    pub(super) fn file_key(db: &Connection, id: &str) -> Result<Option<String>> {
        let raw: Option<String> = db
            .query_row(
                "SELECT value FROM wps_meta WHERE key=?1",
                [Self::key(id)],
                |r| r.get(0),
            )
            .optional()?;
        Ok(raw
            .and_then(|raw| serde_json::from_str::<Self>(&raw).ok())
            .map(|a| a.file_key))
    }

    pub(super) fn forget(db: &Connection, id: &str) -> Result<()> {
        db.execute("DELETE FROM wps_meta WHERE key=?1", [Self::key(id)])?;
        Ok(())
    }

    // Arm recovery before the first metadata request so a process exit
    // during that wait does not lose the positive response. Disarm it
    // before a required byte readback, which must succeed independently.
    pub(super) fn track_receipt(
        db: &Connection,
        revision: &UploadRevision,
        file_key: &str,
        hint: &CommitIdentityHint,
        sha1: &str,
        active: bool,
    ) -> Result<()> {
        let mut attempt = Self {
            file_key: file_key.to_owned(),
            receipt: None,
        };
        let before = serde_json::to_string(&attempt)?;
        attempt.receipt = Some(Receipt {
            file_id: hint.file_id,
            version: hint.version,
            sha1: sha1.to_owned(),
        });
        let with_receipt = serde_json::to_string(&attempt)?;
        let (from, to) = if active {
            (before, with_receipt)
        } else {
            (with_receipt, before)
        };
        let updated = db.execute(
            "UPDATE wps_meta SET value=?1 WHERE key=?2 AND value=?3",
            params![to, Self::key(&revision.id), from],
        )?;
        ensure!(updated == 1, "WPS pending upload revision marker changed");
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn active_receipt_cannot_be_replaced_claimed_or_disarmed_by_another_source() -> Result<()> {
    let mut db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);")?;
    let revision = UploadRevision {
        id: "id".into(),
        hash: "a".repeat(64),
        size: 42,
    };
    let hint = CommitIdentityHint {
        file_id: 12,
        version: 3,
        group_id: Some(7),
        parent_id: Some(0),
        name: Some("receipt.bin".into()),
        size: Some(42),
        sha1: None,
    };
    let sha = "b".repeat(40);
    let change = |db: &Connection, key: &str, active: bool| {
        UploadAttempt::track_receipt(db, &revision, key, &hint, &sha, active)
    };
    assert!(change(&db, "file-a", true).is_err());
    UploadAttempt::stage(&db, &revision, "file-a")?;
    change(&db, "file-a", true)?;
    assert!(change(&db, "file-b", false).is_err());
    assert!(change(&db, "file-a", true).is_err());
    assert!(UploadAttempt::claim_block_recovery(&mut db, &revision, "file-a").is_err());
    change(&db, "file-a", false)?;
    assert!(UploadAttempt::claim_block_recovery(&mut db, &revision, "file-b").is_err());
    // A legacy retry has no marker. Failed claims above must have rolled back.
    UploadAttempt::forget(&db, &revision.id)?;
    UploadAttempt::claim_block_recovery(&mut db, &revision, "file-a")?;
    assert!(UploadAttempt::claim_block_recovery(&mut db, &revision, "file-a").is_err());
    change(&db, "file-a", true)?;
    Ok(())
}

// Planning can visit hundreds of thousands of paths. Index pending targets
// once per snapshot instead of scanning the full revision history per file.
#[derive(Default)]
pub(super) struct UploadTargets {
    paths: BTreeSet<String>,
    names: BTreeMap<(i64, i64), BTreeSet<String>>,
    ids: BTreeSet<(i64, i64)>,
}

impl UploadTargets {
    pub(super) fn load(db: &Connection) -> Result<Self> {
        let mut index = Self::default();
        let mut stmt = db.prepare(
            "SELECT path,group_id,parent_id,remote_name,expected_id FROM wps_upload_revision
             WHERE confirmed_id IS NULL OR confirmed_ver IS NULL
                OR typeof(confirmed_id)<>'integer' OR typeof(confirmed_ver)<>'integer'
                OR confirmed_id<=0 OR confirmed_ver<=0",
        )?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let group = row.get(1)?;
            let id: i64 = row.get(4)?;
            index.paths.insert(row.get(0)?);
            index
                .names
                .entry((group, row.get(2)?))
                .or_default()
                .insert(row.get(3)?);
            if id > 0 {
                index.ids.insert((group, id));
            }
        }
        Ok(index)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.paths.is_empty()
    }

    fn matches(&self, group: i64, parent: i64, name: &str, id: i64) -> bool {
        self.ids.contains(&(group, id))
            || self
                .names
                .get(&(group, parent))
                .is_some_and(|names| names.contains(name))
    }

    pub(super) fn intersects(
        &self,
        path: &str,
        base: Option<&Baseline>,
        node: Option<&RemoteNode>,
    ) -> bool {
        self.paths.contains(path)
            || base
                .is_some_and(|b| self.matches(b.group_id, b.parent_id, &b.remote_name, b.remote_id))
            || node.is_some_and(|n| self.matches(n.group_id, n.parent_id, &n.remote_name, n.id))
    }
}

#[derive(Debug, Serialize)]
struct Pending {
    revision: UploadRevision,
    path: String,
    group: i64,
    parent: i64,
    name: String,
    expected_id: i64,
    expected_version: i64,
    attempt: Option<String>,
}

impl Pending {
    fn list(db: &Connection) -> Result<Vec<Self>> {
        let mut stmt = db.prepare(
            "SELECT r.id,r.path,r.group_id,r.parent_id,r.remote_name,r.expected_id,r.expected_ver,
                    r.hash,r.size,m.value FROM wps_upload_revision r
             LEFT JOIN wps_meta m ON m.key='upload_attempt_v1_' || r.id
             WHERE r.confirmed_id IS NULL AND r.confirmed_ver IS NULL ORDER BY r.rowid",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(Self {
                revision: UploadRevision {
                    id: r.get(0)?,
                    hash: r.get(7)?,
                    size: r.get(8)?,
                },
                path: r.get(1)?,
                group: r.get(2)?,
                parent: r.get(3)?,
                name: r.get(4)?,
                expected_id: r.get(5)?,
                expected_version: r.get(6)?,
                attempt: r.get(9)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    fn attempt(&self) -> Result<Option<UploadAttempt>> {
        Ok(self
            .attempt
            .as_deref()
            .map(serde_json::from_str)
            .transpose()?)
    }

    fn matches_local(&self, entry: &Entry) -> bool {
        entry.kind == "file"
            && entry.size == self.revision.size
            && entry.hash == self.revision.hash
            && !entry.file_key.is_empty()
            && self
                .attempt()
                .is_ok_and(|a| a.is_none_or(|a| a.file_key == entry.file_key))
    }

    #[cfg(windows)]
    fn matches_remote(&self, node: &RemoteNode) -> bool {
        node.kind == "file"
            && !node.is_root
            && node.group_id == self.group
            && node.parent_id == self.parent
            && node.remote_name == self.name
            && node.id > 0
            && node.fver > 0
            && node.size == self.revision.size
            && match (self.expected_id, self.expected_version) {
                (0, 0) => true,
                (id, v) => id == node.id && v > 0 && node.fver > v,
            }
    }
}

// A previously synced Team directory may itself be a Cloud Files
// placeholder. The ordinary (non-provider) lease deliberately rejects
// reparse points. Qualify the active CloudSync root, every parent marker
// and the exact previous WPS item instead of relaxing that lease.
#[cfg(windows)]
pub(super) struct ProviderSource {
    root: PathBuf,
    root_key: String,
    file_key: String,
    placeholder: Option<WpsIdentity>,
}

#[cfg(windows)]
impl ProviderSource {
    pub(super) fn open(
        w: &Workspace,
        path: &Path,
        entry: &Entry,
        prior: (i64, i64, i64),
    ) -> Result<(Self, fs::File, fs::File, String)> {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };
        w.verify()?;
        let parent = path.parent().context("WPS pending parent missing")?;
        let relative = path
            .strip_prefix(&w.root)?
            .to_str()
            .context("WPS pending path encoding")?
            .replace('\\', "/");
        ensure!(
            w.path(&relative)? == path && cloud::owned_root(&w.root)?,
            "WPS pending root changed"
        );
        cloudsync_base::managed_local_security::local_ntfs(parent)?;
        let placeholder = if fs::symlink_metadata(path)?.file_attributes() & 0x400 != 0 {
            let id =
                cloud::wps_identity_at(path)?.context("WPS pending source identity unavailable")?;
            ensure!(
                id.path == relative && prior == (id.group_id, id.file_id, id.fver),
                "WPS pending placeholder identity changed"
            );
            Some(id)
        } else {
            None
        };
        let source = Self {
            root: w.root.clone(),
            root_key: w.root_identity().to_owned(),
            file_key: entry.file_key.clone(),
            placeholder,
        };
        source.verify_paths(path)?;
        let parent_handle = fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(
                FILE_FLAG_BACKUP_SEMANTICS
                    | FILE_FLAG_OPEN_REPARSE_POINT
                    | FILE_FLAG_OPEN_NO_RECALL,
            )
            .open(parent)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL)
            .open(path)?;
        let physical = source.verify(path, &parent_handle, &file)?;
        ensure!(
            file.metadata()?.len() == entry.size,
            "WPS pending source length changed"
        );
        Ok((source, parent_handle, file, physical))
    }

    fn verify_paths(&self, path: &Path) -> Result<()> {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            path.starts_with(&self.root)
                && cloud::file_id(&self.root)? == self.root_key
                && cloud::owned_root(&self.root)?,
            "WPS pending provider root unavailable"
        );
        for dir in path
            .ancestors()
            .skip(1)
            .take_while(|p| *p != self.root.as_path())
        {
            let md = fs::symlink_metadata(dir)?;
            ensure!(
                md.is_dir()
                    && !md.file_type().is_symlink()
                    && (md.file_attributes() & 0x400 == 0 || cloud::synced_directory_marker(dir)?),
                "WPS pending directory is not a provider folder"
            );
        }
        let md = fs::symlink_metadata(path)?;
        ensure!(
            md.is_file()
                && !md.file_type().is_symlink()
                && !self.file_key.is_empty()
                && (md.file_attributes() & 0x400 != 0) == self.placeholder.is_some()
                && cloud::wps_identity_at(path)? == self.placeholder
                && cloud::file_id(path)? == self.file_key
                && cloud::local_thumbnail_available(path)?,
            "WPS pending source changed or not resident"
        );
        Ok(())
    }

    pub(super) fn verify(&self, path: &Path, parent: &fs::File, file: &fs::File) -> Result<String> {
        self.verify_paths(path)?;
        let dir = path.parent().context("WPS pending directory missing")?;
        held_final_path_matches(parent, dir)?;
        held_final_path_matches(file, path)?;
        let (key, physical) = held_windows_identity(file)?;
        ensure!(
            key == self.file_key && held_windows_identity(parent)?.0 == cloud::file_id(dir)?,
            "WPS pending physical identity changed"
        );
        Ok(physical)
    }
}

#[cfg(windows)]
enum BlockCheck { Ordinary, ReadBack, Replan }

impl WpsSync {
    // A version can first require full readback and only expose its SHA-1
    // on a later listing. Do not mistake this for a simultaneous remote edit.
    // Only the exact confirmed revision and its original stored receipt (or
    // explicitly archived historical bytes) may fill the missing checksum.
    // A changed ID, version, metadata or digest still goes
    // through normal conflict handling.
    #[cfg(windows)]
    pub(super) fn uploaded_checksum_arrived(
        &self,
        path: &str,
        base: &Baseline,
        node: &RemoteNode,
    ) -> Result<bool> {
        if !base.fsha.is_empty()
            || node.fsha.len() != 40
            || self.client.resolve_transform_for_path(path)?.active()
            || base.kind != "file"
            || node.kind != "file"
            || base.remote_name != node.remote_name
            || base.parent_id != node.parent_id
            || base.remote_id != node.id
            || base.group_id != node.group_id
            || base.fver != node.fver
            || base.remote_size != node.size
            || base.remote_mtime != node.mtime
        {
            return Ok(false);
        }
        let Some(revision) = &base.upload_revision else {
            return Ok(false);
        };
        if revision.size != node.size || node.id <= 0 || node.fver <= 0 {
            return Ok(false);
        }
        let exact: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND path=?2
               AND group_id=?3 AND parent_id=?4 AND remote_name=?5 AND confirmed_id=?6
               AND confirmed_ver=?7 AND hash=?8 AND size=?9)",
            params![
                revision.id,
                path,
                node.group_id,
                node.parent_id,
                node.remote_name,
                node.id,
                node.fver,
                revision.hash,
                revision.size
            ],
            |r| r.get(0),
        )?;
        if !exact {
            return Ok(false);
        }
        if metadata_only_upload_revision(&self.db,&revision.id)?{
            let raw:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{}",revision.id)],|r|r.get(0))?;
            let receipt:serde_json::Value=serde_json::from_str(&raw)?;
            if receipt.get("schema").is_some(){
                let source:transfer_intent::Source=serde_json::from_value(receipt)?;
                let journal=transfer_intent::Journal::open(&self.w,&self.db,false)?.context("late WPS checksum durable authority absent")?;
                let actual=journal.load(&revision.id)?;
                return Self::qualify_late_checksum_wire(&self.db,path,revision,base,node,&source,&actual);
            }
            // Exact historical raw provider comparison, no old digest
            // computation, no automatic migration of the prior record.
            return Ok(receipt["metadata_only"]==true&&receipt["revision"]["id"]==revision.id&&receipt["revision"]["hash"]==revision.hash&&receipt["revision"]["size"]==revision.size&&receipt["sha1"].as_str().is_some_and(|sha|sha.eq_ignore_ascii_case(&node.fsha)));
        }
        let archive = self.upload_archive_path(revision)?;
        let file = cloudsync_base::managed_local_security::private_archive_io(&archive)?;
        let digest = recovery_exclusive(&file, revision.size)?;
        ensure!(
            digest.size == revision.size && digest.blake3 == revision.hash,
            "WPS pending archive or listing differs"
        );
        Ok(node.fsha.eq_ignore_ascii_case(&digest.sha1))
    }

    // Native v2 has no logical SHA1. A late provider checksum is derived
    // from the exact durable original stored response, not new file reads.
    #[cfg(windows)]
    fn qualify_late_checksum_wire(
        index: &Connection, path: &str, revision: &UploadRevision,
        base: &Baseline, node: &RemoteNode, source: &transfer_intent::Source,
        actual: &cloudsync_workspace_state::transfer_intent::TransferIntent<transfer_intent::Source,serde_json::Value,serde_json::Value>,
    ) -> Result<bool> {
        use cloudsync_workspace_state::transfer_intent::TransferPhase;
        ensure!(source.legacy_sha1()?.is_none() && source.revision==*revision && source.path==path
            && source.group_id==node.group_id && source.parent_id==node.parent_id && source.remote_name==node.remote_name
            && node.path==path && node.kind=="file" && !node.is_root,
            "late WPS checksum source differs; retain");
        ensure!(actual.source==*source && actual.target==source.path && actual.slot==source.slot()?
            && actual.object==source.object()? && matches!(actual.phase,TransferPhase::Verified|TransferPhase::Projected),
            "late WPS checksum lacks exact verified receipt; retain");
        let verification=actual.verified.as_ref().context("late WPS checksum verification missing")?;
        let baseline:Baseline=serde_json::from_value(verification.get("baseline")
            .context("late WPS checksum verified baseline missing")?.clone())?;
        let hash_matches = baseline.hash == revision.hash
            || baseline.hash == wps365_sdk::client::WpsIdentity::synthetic_hash(
                baseline.group_id,
                baseline.remote_id,
                baseline.fver,
                baseline.remote_size,
                &baseline.fsha,
            );
        ensure!(baseline.upload_revision.as_ref()==Some(revision) && baseline.kind=="file"
            && hash_matches && baseline.size==revision.size
            && base.hash==baseline.hash && base.size==baseline.size
            && baseline.group_id==node.group_id && baseline.parent_id==node.parent_id
            && baseline.remote_name==node.remote_name && baseline.remote_id==node.id && baseline.fver==node.fver
            && baseline.remote_size==node.size && baseline.remote_mtime==node.mtime,
            "late WPS checksum verified baseline differs");
        let (hint,wire)=Self::shared_positive_projection(source,actual.outcome.as_ref().context("late WPS stored response missing")?)?;
        let derived:String=index.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_wire_v2_{}",revision.id)],|r|r.get(0))?;
        ensure!(serde_json::from_str::<serde_json::Value>(&derived)?==wire && hint.file_id==node.id && hint.version==node.fver
            && matches!(verification["kind"].as_str(),Some("exact-remote-and-local-confirmed"|"historical-exact-original-confirmed"))
            && verification["file_id"]==node.id && verification["version"]==node.fver && verification["group"]==node.group_id
            && verification["parent"]==node.parent_id && verification["name"]==node.remote_name
            && verification["size"]==wire["size"] && verification["stored_sha1"]==wire["sha1"]
            && baseline.stored_codec.as_deref()==wire["codec"].as_str(),
            "late WPS checksum derived wire receipt differs");
        Ok(wire["codec"]=="plain" && wire["size"]==node.size
            && wire["sha1"].as_str().is_some_and(|sha|sha.eq_ignore_ascii_case(&node.fsha)))
    }

    // A server may coalesce an identical update and return the old version.
    // Prove equality before staging a revision. This preserves the strict
    // version-advance requirement for every actual update request.
    // A listing without SHA1 cannot decide what the actual provider knows.
    // Inspect its exact scoped version before the first local content pass,
    // once the stable local source has already been admitted.
    pub(super) fn plan_equal_upload_probe(&self,path:&str,node:&RemoteNode,size:u64)->Result<EqualUploadProbe>{
        ensure!(size==node.size&&node.kind=="file"&&!node.is_root,"WPS equal update candidate differs");
        if !node.fsha.is_empty(){
            ensure!(node.fsha.len()==40&&node.fsha.bytes().all(|b|b.is_ascii_hexdigit()),"WPS equal update provider checksum invalid");
            return Ok(EqualUploadProbe::ProviderSha1(None));
        }
        ensure!(self.client.ordinary_commit_metadata_supported(),"WPS checksumless equal update metadata unavailable");
        self.require_upload_action_clear(path,node.group_id,node.parent_id,&node.remote_name,node.id,None)?;
        self.client.check_bound_sync_session()?;
        let current=self.observe_equal_upload_target(node,size)?;
        self.client.check_bound_sync_session()?;
        if current.sha1.as_deref().is_none_or(str::is_empty){Ok(EqualUploadProbe::Checksumless(current))}
        else{Ok(EqualUploadProbe::ProviderSha1(Some(current)))}
    }

    fn observe_equal_upload_target(&self,node:&RemoteNode,size:u64)->Result<CommitMetadataObservation>{
        let current=self.client.observe_upload_metadata_exact(node.group_id,node.parent_id,node.id,Duration::from_secs(15))?;
        Self::verify_equal_upload_target(node,size,&current)?;
        Ok(current)
    }

    fn verify_equal_upload_target(node:&RemoteNode,size:u64,current:&CommitMetadataObservation)->Result<()>{
        ensure!(node.kind=="file"&&!node.is_root&&current.file_id==node.id&&current.version==node.fver
            &&current.group_id==node.group_id&&current.parent_id==Some(node.parent_id)
            &&current.name.as_deref()==Some(node.remote_name.as_str())&&current.size==Some(size)
            &&current.mtime==Some(node.mtime)&&current.kind.as_deref()==Some("file")&&current.deleted==Some(false)
            &&current.sha1.as_deref().is_none_or(|s|s.is_empty()||(s.len()==40&&s.bytes().all(|b|b.is_ascii_hexdigit()))),
            "WPS observed update target changed");
        Ok(())
    }

    // Detached placeholder rebinding has no held source. Keep its independent
    // pathname/physical/content inspection exactly as before.
    pub(super) fn already_current_upload(&self,path:&str,entry:&Entry,node:&RemoteNode,hash:&str,sha1:&str,size:u64)->Result<bool>{
        if !self.compare_equal_upload_remote(path,entry,node,hash,Some(sha1),size,None)?{return Ok(false)}
        let fresh=self.w.inspect(path,None,true)?;
        ensure!(fresh.same(entry)&&!entry.file_key.is_empty()&&fresh.file_key==entry.file_key,"WPS observed local identity changed");
        self.client.check_bound_sync_session()?;
        Ok(true)
    }

    // An already admitted stable source can independently verify its actual
    // file identity and B3 after the remote observation. Do not additionally
    // reopen and hash the pathname for the same proof.
    pub(super) fn already_current_upload_held(&self,path:&str,entry:&Entry,node:&RemoteNode,hash:&str,sha1:Option<&str>,size:u64,
        probe:&EqualUploadProbe,verify_held:impl FnOnce()->Result<()>)->Result<bool>{
        ensure!(probe.needs_sha1()==sha1.is_some(),"WPS equal update digest plan changed");
        if !self.compare_equal_upload_remote(path,entry,node,hash,sha1,size,Some(probe))?{return Ok(false)}
        let _=self.w.path(path)?;
        verify_held()?;
        self.w.verify()?;
        self.client.check_bound_sync_session()?;
        Ok(true)
    }

    fn compare_equal_upload_remote(&self,path:&str,entry:&Entry,node:&RemoteNode,hash:&str,sha1:Option<&str>,size:u64,
        probe:Option<&EqualUploadProbe>)->Result<bool>{
        let valid_sha1=|s:&str|s.len()==40&&s.bytes().all(|b|b.is_ascii_hexdigit());
        if self.seed_only_scope.is_some()||!Self::placeholder_eligible(path)||self.client.resolve_transform_for_path(path)?.active()
            ||entry.kind!="file"||node.kind!="file"||node.is_root||entry.hash!=hash||entry.size!=size||size!=node.size
            ||(!node.fsha.is_empty()&&!sha1.is_some_and(|s|node.fsha.eq_ignore_ascii_case(s)))
        {return Ok(false)}
        // If a real checksum arrived before reading local bytes and differs,
        // nothing is coalesced. Normal upload still requalifies the target.
        if let Some(EqualUploadProbe::ProviderSha1(Some(prior)))=probe{
            if !sha1.zip(prior.sha1.as_deref()).is_some_and(|(local,remote)|local.eq_ignore_ascii_case(remote)){return Ok(false)}
        }
        let metadata_supported=self.client.ordinary_commit_metadata_supported();
        if !metadata_supported&&(!valid_sha1(&node.fsha)||!sha1.is_some_and(|s|node.fsha.eq_ignore_ascii_case(s))){return Ok(false)}
        self.require_upload_action_clear(path,node.group_id,node.parent_id,&node.remote_name,node.id,None)?;
        self.client.check_bound_sync_session()?;
        if metadata_supported{
            let current=match probe{
                // The SDK B3-only exact readback itself rechecks this same
                // metadata both before and after consuming the remote bytes.
                Some(EqualUploadProbe::Checksumless(prior))=>{Self::verify_equal_upload_target(node,size,prior)?;prior.clone()},
                Some(EqualUploadProbe::ProviderSha1(Some(prior)))=>{
                    let current=self.observe_equal_upload_target(node,size)?;
                    ensure!(current==*prior,"WPS equal update target changed during source admission");current
                }
                _=>self.observe_equal_upload_target(node,size)?,
            };
            if let Some(digest)=current.sha1.as_deref().filter(|s|!s.is_empty()){
                let sha1=sha1.context("WPS provider checksum requires actual local wire observation")?;
                if !digest.eq_ignore_ascii_case(sha1){
                    ensure!(node.fsha.is_empty(),"WPS observed update checksums differ");return Ok(false)
                }
            }else{
                let equal=if let Some(sha1)=sha1{
                    // A real provider checksum was previously available to
                    // the local observation or is required by the old caller.
                    self.client.current_version_matches_bytes(&current,size,hash,sha1)?
                }else{
                    ensure!(node.fsha.is_empty()&&matches!(probe,Some(EqualUploadProbe::Checksumless(_))),"WPS checksumless comparison authority absent");
                    self.client.current_version_matches_b3_without_provider_checksum(&current,wps365_sdk::client::LogicalUploadIdentity::from_hex(size,hash)?)?
                };
                if !equal{ensure!(node.fsha.is_empty(),"WPS observed update checksums differ");return Ok(false)}
            }
        }else{
            // A plain path in a transformed workspace still uses the exact
            // fresh scoped provider checksum, never a checksumless shortcut.
            let sha1=sha1.context("WPS observed update provider checksum unavailable")?;
            let children=self.client.list_children(node.group_id,node.parent_id)?;
            let matches:Vec<&WpsFile>=children.iter().filter(|f|f.fname==node.remote_name).collect();
            let [observed]=matches.as_slice() else{return Ok(false)};
            let Ok(expected_size)=i64::try_from(size) else{return Ok(false)};
            if observed.id!=node.id||observed.fver!=node.fver||observed.groupid!=node.group_id||observed.parentid!=node.parent_id
                ||observed.ftype!="file"||observed.deleted||observed.fsize!=expected_size||observed.mtime!=node.mtime
                ||!valid_sha1(&observed.fsha)||!observed.fsha.eq_ignore_ascii_case(sha1){return Ok(false)}
        }
        Ok(true)
    }

    /// Old builds could leave an unconfirmed row after only a part PUT.
    /// Qualify that journal against the locked archive and this exact row.
    /// A missing or unreadable journal never authorizes another upload.
    #[cfg(windows)]
    fn check_block_attempt(
        &mut self,
        row: &Pending,
        local: &BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
        requested: bool,
    ) -> Result<BlockCheck> {
        use protocol_digest::Digest;
        use wps365_sdk::client::{BlockPublication,ImportedBlockRecoveryDigest};
        let rev = &row.revision;
        if row.expected_id != 0 || row.expected_version != 0 || rev.size < 20 * 1024 * 1024
            || !row.attempt()?.is_some_and(|a| a.receipt.is_none())
            || self.baseline.contains_key(&row.path) || self.client.transform_active()
        {
            return Ok(BlockCheck::Ordinary);
        }
        let live = remote.get(&row.path);
        if !requested && (live.is_none() || self.automatic_readbacks.contains(&rev.id)) {
            return Ok(BlockCheck::Ordinary);
        }
        self.w.verify()?;
        // State authority must reveal a relevant imported receipt before
        // opening a private archive. An explicit Verify is needed for old
        // SHA256 receipt proof; native B3 recovery never constructs it.
        let Some(digest)=self.client.imported_block_recovery_digest(&self.w.state,row.group,row.parent,&row.name,
            rev.size,&rev.hash,&rev.id,requested)? else {return Ok(BlockCheck::Ordinary)};
        let archive_path = self.upload_archive_path(rev)?;
        let archive = cloudsync_base::managed_local_security::private_archive_io(&archive_path)?;
        let mut old_sha=(digest==ImportedBlockRecoveryDigest::ExplicitLegacySha256).then(protocol_digest::Sha256::new);
        let bytes=recovery_input(&archive,archive.reader(),rev.size,old_sha.as_mut())?;
        ensure!(bytes.blake3 == rev.hash && bytes.size == rev.size, "WPS block recovery archive changed");
        let archived_sha256=old_sha.map(|h|::hex::encode(h.finalize()));
        let Some(receipt)=self.client.imported_block_receipt_selected(&self.w.state,row.group,row.parent,&row.name,
            rev.size,&bytes.sha1,&bytes.blake3,archived_sha256.as_deref(),&rev.id)? else {
            return Ok(BlockCheck::Ordinary)
        };
        let archive_created_ns:i64=archive.metadata()?.created()?.duration_since(std::time::UNIX_EPOCH)?.as_nanos().try_into()?;
        ensure!(receipt.created_ns.is_some_and(|ns|ns>=archive_created_ns),"WPS imported block evidence predates this upload");
        let phase=receipt.publication;
        let retired=receipt.already_retired;
        if retired&&!requested{return Ok(BlockCheck::Ordinary)}
        if let Some(node) = live {
            if let BlockPublication::ResponseIdentity(id, version) = phase {
                ensure!((node.id, node.fver) == (id, version), "WPS block receipt version changed");
            }
            return Ok(if phase != BlockPublication::BeforeCommit && !retired && row.matches_remote(node) {
                BlockCheck::ReadBack
            } else {
                BlockCheck::Ordinary
            });
        }
        ensure!(requested && phase == BlockPublication::BeforeCommit
            && self.remote_parent_for(&row.path, local, remote)? == (row.group, row.parent)
            && exact_baseline_raw(&self.db, &row.path)?.is_none(),
            "WPS block publication remains uncertain");
        let fresh = self.client.observe_reviewed_children(row.group, row.parent)?;
        ensure!(fresh.iter().all(|item| item.fname.to_lowercase() != row.name.to_lowercase()
            && safe_segment(&item.fname, item.id).to_lowercase() != row.name.to_lowercase()),
            "WPS block create target occupied");
        self.client.check_bound_sync_session()?;
        self.w.verify()?;
        let current = self.w.inspect(&row.path, None, true)?;
        ensure!(row.matches_local(&current), "WPS block original changed");
        let tx = self.db.transaction()?;
        ensure!(exact_baseline_raw(&tx, &row.path)?.is_none()
            && tx.execute(
                "DELETE FROM wps_upload_revision WHERE id=?1 AND path=?2 AND group_id=?3
                 AND parent_id=?4 AND remote_name=?5 AND expected_id=0 AND expected_ver=0
                 AND hash=?6 AND size=?7 AND confirmed_id IS NULL AND confirmed_ver IS NULL
                 AND EXISTS(SELECT 1 FROM wps_meta WHERE key=?8 AND value=?9)",
                params![rev.id, row.path, row.group, row.parent, row.name, rev.hash, rev.size,
                    UploadAttempt::key(&rev.id), row.attempt],
            )? == 1, "WPS block pending evidence changed");
        tx.execute("INSERT INTO wps_meta(key,value) VALUES(?1,?2)",
            params![format!("unpublished_upload_v1_{}", rev.id), serde_json::to_string(row)?])?;
        UploadAttempt::forget(&tx, &rev.id)?;
        // state.db preserves the exact original imported receipt plus its
        // revision-ID anchor before this baseline transaction commits.
        // A crash between the databases re-finds the same anchor; never
        // manufacture another .unpublished file or reuse remote credentials.
        self.client.retire_imported_block_receipt_for_host(&self.w.state,&receipt,&rev.id)?;
        tx.commit()?;
        Ok(BlockCheck::Replan)
    }

    /// Confirm a pending upload target (or its shallowest absent baseline
    /// ancestor whose parent still exists remotely or is a selected root) is
    /// genuinely absent on WPS before archiving an unsubmitted upload row.
    #[cfg(windows)]
    fn verify_remote_absent_for_pending(
        &self,
        row: &Pending,
        remote: &BTreeMap<String, RemoteNode>,
    ) -> Result<bool> {
        self.client.check_bound_sync_session()?;
        let (group, parent, id, name) = if let Some((parent_rel, _)) = row.path.rsplit_once('/') {
            if remote.contains_key(parent_rel)
                || self.roots.iter().any(|r| r.display == parent_rel)
            {
                (row.group, row.parent, row.expected_id, row.name.as_str())
            } else {
                let mut cur = parent_rel;
                let mut target: Option<&Baseline> = self.baseline.get(cur);
                while let Some((anc, _)) = cur.rsplit_once('/') {
                    if remote.contains_key(anc) || self.roots.iter().any(|r| r.display == anc) {
                        break;
                    }
                    if let Some(anc_base) = self.baseline.get(anc) {
                        target = Some(anc_base);
                        cur = anc;
                    } else {
                        break;
                    }
                }
                if let Some(b) = target {
                    (b.group_id, b.parent_id, b.remote_id, b.remote_name.as_str())
                } else {
                    (row.group, row.parent, row.expected_id, row.name.as_str())
                }
            }
        } else {
            (row.group, row.parent, row.expected_id, row.name.as_str())
        };
        if id > 0 {
            let found = self
                .client
                .observe_delete_target(group, parent, id, name)?;
            self.client.check_bound_sync_session()?;
            return Ok(found.is_none());
        }
        // Unconfirmed new-file uploads record expected_id == 0, which
        // observe_delete_target rejects (ensure!(id > 0)). Confirm absence
        // through a fresh parent listing instead.
        let children = if parent > 0 {
            self.client.observe_reviewed_children(group, parent)?
        } else {
            self.client.list_children(group, parent)?
        };
        let exists = children.iter().any(|item| {
            !item.deleted
                && (item.fname.eq_ignore_ascii_case(name)
                    || safe_segment(&item.fname, item.id).eq_ignore_ascii_case(name))
        });
        self.client.check_bound_sync_session()?;
        Ok(!exists)
    }

    #[cfg(windows)]
    fn archive_unpublished_pending(&mut self, row: &Pending, reason: &str) -> Result<()> {
        let tx = self.db.transaction()?;
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND path=?2
                AND confirmed_id IS NULL AND confirmed_ver IS NULL)",
            params![row.revision.id, row.path],
            |r| r.get(0),
        )?;
        ensure!(exists, "WPS pending upload revision changed before archive");
        let evidence = serde_json::json!({
            "provenance": "verified_unpublished",
            "reason": reason,
            "original": row,
        });
        tx.execute(
            "INSERT OR REPLACE INTO wps_meta(key,value) VALUES(?1,?2)",
            params![
                format!("unpublished_upload_v1_{}", row.revision.id),
                evidence.to_string()
            ],
        )?;
        ensure!(
            tx.execute(
                "DELETE FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NULL AND confirmed_ver IS NULL",
                [&row.revision.id]
            )? == 1,
            "WPS pending upload row lost during archive"
        );
        UploadAttempt::forget(&tx, &row.revision.id)?;
        tx.commit()?;
        Ok(())
    }

    /// Reconcile the original positive upload independently of the current
    /// generation, without any local history payload. A fresh current file
    /// may be adopted only after actual shared full-BLAKE3 verification.
    #[cfg(windows)]
    fn reconcile_shared_historical_positive(&mut self,row:&Pending,entry:&Entry,target:&Path,remote:&BTreeMap<String,RemoteNode>,explicit_check:bool)->Result<()>{
        use cloudsync_workspace_state::transfer_intent::TransferPhase;
        let marker:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{}",row.revision.id)],|r|r.get(0))?;
        let source:transfer_intent::Source=serde_json::from_str(&marker)?;
        let legacy_sha1=source.legacy_sha1()?;
        ensure!(legacy_sha1.is_none()||explicit_check,"legacy WPS logical SHA1 evidence requires explicit Verify; retained");
        let mut journal=transfer_intent::Journal::open(&self.w,&self.db,false)?.context("new WPS durable source missing")?;
        let recorded=journal.load(&row.revision.id)?;
        let phase_ok=recorded.phase==TransferPhase::Positive
            ||(explicit_check&&recorded.phase==TransferPhase::Unknown);
        ensure!(phase_ok&&recorded.source==source&&source.revision==row.revision&&source.path==row.path&&
            source.group_id==row.group&&source.parent_id==row.parent&&source.remote_name==row.name&&
            source.expected_id==row.expected_id&&source.expected_ver==row.expected_version,"WPS prior upload lacks original positive durable response");
        source.verify_prior_baseline(&self.db)?;
        let outcome=recorded.outcome.context("actual original WPS response missing")?;
        let node=remote.get(&row.path).context("original WPS remote version absent")?;
        let (id,version,stored_size,stored_sha1,codec)=if recorded.phase==TransferPhase::Positive{
            ensure!(outcome["kind"]=="positive-response","original WPS upload response is not qualified positive");
            let id=outcome["file_id"].as_i64().context("original id")?;
            let version=outcome["version"].as_i64().context("original version")?;
            let stored_size=outcome["size"].as_u64().context("original stored size")?;
            let stored_sha1=outcome["stored_sha1"].as_str().context("original stored SHA1")?;
            let codec=outcome["codec"].as_str().context("original codec")?;
            (id,version,stored_size,stored_sha1,codec)
        }else{
            // Explicit user-triggered Verify/Restore after an ambiguous commit
            // reply (no file_id/version in the original response). Require exact
            // stored size/SHA-1/codec from the recorded transport outcome and
            // independently read back and verify the remote object's bytes.
            ensure!(explicit_check&&outcome["kind"]=="response-identity-unknown","original WPS upload response is not qualified for explicit verify");
            let stored_size=outcome["size"].as_u64().context("original stored size")?;
            let stored_sha1=outcome["stored_sha1"].as_str().context("original stored SHA1")?;
            let codec=outcome["codec"].as_str().context("original codec")?;
            ensure!(node.id>0&&node.fver>0,"original WPS remote identity unavailable");
            (node.id,node.fver,stored_size,stored_sha1,codec)
        };
        ensure!(node.kind=="file"&&!node.is_root&&node.group_id==row.group&&node.parent_id==row.parent&&node.remote_name==row.name&&
            node.id==id&&node.fver==version&&node.size==stored_size&&(node.fsha.eq_ignore_ascii_case(stored_sha1)||(codec=="plain"&&node.fsha.is_empty()))&&
            (row.expected_id==0||(row.expected_id==id&&version>row.expected_version)),"original WPS selected remote version differs");
        self.client.check_bound_sync_session()?;
        let first=self.client.observe_upload_metadata_exact(row.group,row.parent,id,Duration::from_secs(15))?;
        ensure!(first.file_id==id&&first.version==version&&first.group_id==row.group&&first.parent_id==Some(row.parent)&&
            first.name.as_deref()==Some(row.name.as_str())&&first.kind.as_deref()==Some("file")&&first.deleted==Some(false)&&
            first.size==Some(stored_size)&&first.mtime==Some(node.mtime)&&(first.sha1.as_deref().is_some_and(|s|s.eq_ignore_ascii_case(stored_sha1))||(codec=="plain"&&first.sha1.as_deref().is_none_or(str::is_empty))),
            "original WPS exact metadata differs");
        let actual=if let Some(legacy)=legacy_sha1.filter(|_|codec!="plain"){
            // Only explicit Verify of a real retained transformed old
            // receipt may recompute its historical logical checksum.
            let old=self.client.observe_logical_exact_size_for_path(row.group,id,&row.path,row.revision.size)?;
            ensure!(old.sha1.eq_ignore_ascii_case(legacy),"legacy WPS logical SHA1 evidence differs; retained");
            wps365_sdk::client::LogicalB3ObjectObservation{group_id:old.group_id,file_id:old.file_id,version:old.version,
                size:old.size,hash:old.hash,stored_size:old.stored_size,stored_sha1:old.stored_sha1,stored_hash:old.stored_hash,codec:old.codec}
        }else if codec=="plain"&&stored_size==row.revision.size{
            // Plain object with known expected BLAKE3 + stored SHA-1: stream
            // once into a digest sink via `current_version_matches_bytes` instead
            // of downloading the full body twice when provider SHA-1 is absent.
            if let Some(legacy)=legacy_sha1{
                ensure!(stored_sha1.eq_ignore_ascii_case(legacy),"legacy raw WPS protocol evidence differs; retained");
            }
            ensure!(self.client.current_version_matches_bytes(&first,stored_size,&row.revision.hash,stored_sha1)?,
                "original WPS actual logical/stored bytes differ");
            wps365_sdk::client::LogicalB3ObjectObservation{group_id:row.group,file_id:id,version,
                size:row.revision.size,hash:row.revision.hash.clone(),stored_size,stored_sha1:stored_sha1.to_owned(),
                stored_hash:row.revision.hash.clone(),codec:"plain"}
        }else{
            let actual=self.client.observe_logical_b3_exact_size_for_path(row.group,id,&row.path,row.revision.size)?;
            if let Some(legacy)=legacy_sha1{
                ensure!(codec=="plain"&&actual.stored_sha1.eq_ignore_ascii_case(legacy),"legacy raw WPS protocol evidence differs; retained");
            }
            actual
        };
        ensure!(actual.group_id==row.group&&actual.file_id==id&&actual.version==version&&actual.size==row.revision.size&&actual.hash==row.revision.hash&&
            actual.stored_size==stored_size&&actual.stored_sha1.eq_ignore_ascii_case(stored_sha1)&&actual.codec==codec,
            "original WPS actual logical/stored bytes differ");
        ensure!(self.client.observe_upload_metadata_exact(row.group,row.parent,id,Duration::from_secs(15))?==first,"original WPS remote version changed during digest");
        // The old submitted source facts come only from the durable source.
        // If current bytes differ, do not mark that current source in sync.
        let original=Entry{kind:"file".into(),hash:source.revision.hash.clone(),size:source.revision.size,modified:source.local_modified,file_key:source.file_key.clone(),..Entry::default()};
        let root=self.w.root.clone();
        let mut newly_proven=None;
        let mut hold=None;
        if entry.kind=="file"&&entry.hash==row.revision.hash&&entry.size==row.revision.size{
            if let Some((_,bytes,regenerated))=cloudsync_base::links::read_symlink_strm_for_rel(&root,&row.path)?{
                ensure!(regenerated.file_key==entry.file_key&&regenerated.hash==row.revision.hash&&regenerated.size==row.revision.size&&
                    model::digest(&bytes)==row.revision.hash,"current generated source bytes differ");
                newly_proven=Some(entry.clone());
            }else{
                let stable=if self.provider.is_some()&&cloud::is_placeholder(target)&&cloud::wps_identity_at(target)?.is_some(){
                    cloudsync_base::upload_source::StableUploadSource::open_qualified_resident_placeholder(target,&root)?
                }else if cloudsync_base::links::is_approved_hardlink(target,&root){cloudsync_base::upload_source::StableUploadSource::open_approved_hardlink(target,&root)?}
                else{cloudsync_base::upload_source::StableUploadSource::open(target)?};
                ensure!(stable.legacy_file_key()==entry.file_key,"current actual native source differs");
                stable.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(row.revision.size,blake3::Hash::from_hex(&row.revision.hash)?))?;
                newly_proven=Some(entry.clone());hold=Some(stable);
            }
        }
        source.verify_prior_baseline(&self.db)?;self.w.verify()?;self.client.check_bound_sync_session()?;
        if let Some(stable)=hold.as_ref(){stable.verify_unchanged()?;}
        if newly_proven.is_some()&&hold.is_none(){
            let Some((_,bytes,regenerated))=cloudsync_base::links::read_symlink_strm_for_rel(&root,&row.path)? else{bail!("current generated source disappeared")};
            ensure!(regenerated.file_key==entry.file_key&&model::digest(&bytes)==row.revision.hash,"current generated source changed");
        }
        let mut base=Baseline::from_parts(newly_proven.as_ref().unwrap_or(&original),&node.as_file(),node.parent_id);
        base.stored_codec=Some(codec.into());
        if recorded.phase==TransferPhase::Positive{
            base.upload_revision=Some(row.revision.clone());
        }
        let verification=serde_json::json!({"kind":if recorded.phase==TransferPhase::Positive{"historical-exact-original-confirmed"}else{"observed-content-verified"},"file_id":id,"version":version,"group":row.group,"parent":row.parent,
            "name":row.name,"size":stored_size,"stored_sha1":stored_sha1,"logical_b3":actual.hash,"stored_b3":actual.stored_hash,"baseline":base});
        if recorded.phase==TransferPhase::Positive{
            journal.verified(&source,&verification)?;
        }else{
            journal.verified_explicit(&source,&verification)?;
        }
        if let Some(stable)=hold.as_ref(){
            // Full independent digest before (never during) a write transaction.
            stable.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(row.revision.size,blake3::Hash::from_hex(&row.revision.hash)?))?;
        }
        let tx=self.db.transaction()?;
        source.verify_prior_baseline(&tx)?;
        if recorded.phase==TransferPhase::Positive{
            let changed=tx.execute("UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3 AND path=?4 AND group_id=?5 AND parent_id=?6 AND remote_name=?7 AND expected_id=?8 AND expected_ver=?9 AND hash=?10 AND size=?11 AND confirmed_id IS NULL AND confirmed_ver IS NULL AND EXISTS(SELECT 1 FROM wps_meta WHERE key=?12 AND value=?13)",
                params![id,version,row.revision.id,row.path,row.group,row.parent,row.name,row.expected_id,row.expected_version,row.revision.hash,row.revision.size,UploadAttempt::key(&row.revision.id),row.attempt])?;
            ensure!(changed==1,"historical WPS derived transfer changed");
        }else{
            let binding:String=tx.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0)).unwrap_or_default();
            let evidence=serde_json::json!({
                "provenance":"observed_content_verified","original":row,
                "confirmed_id":null,"confirmed_ver":null,
                "binding":blake3::hash(binding.as_bytes()).to_hex().to_string(),
                "observed":base,"sha1":stored_sha1,"blake3":actual.hash,
            });
            tx.execute("INSERT OR REPLACE INTO wps_meta(key,value) VALUES(?1,?2)",
                params![format!("observed_upload_v1_{}",row.revision.id),evidence.to_string()])?;
            let changed=tx.execute("DELETE FROM wps_upload_revision WHERE id=?1 AND path=?2 AND group_id=?3 AND parent_id=?4 AND remote_name=?5 AND expected_id=?6 AND expected_ver=?7 AND hash=?8 AND size=?9 AND confirmed_id IS NULL AND confirmed_ver IS NULL AND EXISTS(SELECT 1 FROM wps_meta WHERE key=?10 AND value=?11)",
                params![row.revision.id,row.path,row.group,row.parent,row.name,row.expected_id,row.expected_version,row.revision.hash,row.revision.size,UploadAttempt::key(&row.revision.id),row.attempt])?;
            ensure!(changed==1,"historical WPS derived transfer changed");
        }
        UploadAttempt::forget(&tx,&row.revision.id)?;
        tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",params![row.path,serde_json::to_string(&base)?])?;
        if let Some(stable)=hold.as_ref(){stable.verify_unchanged()?;}
        tx.commit()?;self.baseline.insert(row.path.clone(),base.clone());
        ensure!(exact_baseline_raw(&self.db,&row.path)?.as_deref()==Some(serde_json::to_string(&base)?.as_str()),"historical WPS baseline readback differs before native settlement");
        self.client.settle_confirmed_block_receipt(row.group,row.parent,&row.name,stored_size,stored_sha1,id,version)?;
        journal.projected(&self.db,&source,&verification,&base)?;
        Ok(())
    }

    /// Flexible reconciliation used when the strict ordinary metadata path is
    /// unavailable (e.g. any folder enables compression/encryption so
    /// `ordinary_commit_metadata_supported()` is false for the whole client),
    /// when a local pending file was edited/deleted, or when an explicit user
    /// click requests verification of an absent/mismatched remote target.
    // New no-copy uploads may only settle from an actual commit identity,
    // a fresh exact provider checksum and an independently rechecked, unchanged
    // source. Never retry an unconfirmed submission or infer a missing receipt.
    #[cfg(windows)]
    fn reconcile_metadata_only_upload(&mut self,row:&Pending,entry:&Entry,target:&Path,remote:&BTreeMap<String,RemoteNode>)->Result<()>{
        ensure!(metadata_only_upload_revision(&self.db,&row.revision.id)?&&row.matches_local(entry),
            "WPS metadata-only upload has no qualified unchanged clear source; HOLD");
        let raw_source:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{}",row.revision.id)],|r|r.get(0))?;
        let marker:serde_json::Value=serde_json::from_str(&raw_source)?;
        let shared_source=if marker.get("native_generation").is_some()||marker.get("generated_link").is_some(){
            Some(serde_json::from_value::<transfer_intent::Source>(marker)?)
        }else{None};
        let mut shared=if let Some(source)=shared_source.as_ref(){
            let j=transfer_intent::Journal::open(&self.w,&self.db,false)?.context("new WPS source authority missing")?;
            ensure!(source.revision==row.revision&&source.path==row.path&&j.load(&source.revision.id)?.source==*source,"durable WPS reconciliation source differs");
            Some(j)
        }else{None};
        let attempt=row.attempt()?.context("WPS metadata-only source marker absent")?;
        let receipt=attempt.receipt.context("WPS metadata-only original commit receipt absent; HOLD")?;
        ensure!(!attempt.file_key.is_empty()&&attempt.file_key==entry.file_key&&receipt.sha1.len()==40&&receipt.sha1.bytes().all(|b|b.is_ascii_hexdigit()),"WPS metadata-only receipt invalid");
        let node=remote.get(&row.path).context("WPS metadata-only remote target unavailable")?;
        let raw:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_wire_v2_{}",row.revision.id)],|r|r.get(0))?;
        let wire:serde_json::Value=serde_json::from_str(&raw)?;
        let stored_size=wire["size"].as_u64().context("metadata-only stored size unavailable")?;
        let codec=wire["codec"].as_str().filter(|c|matches!(*c,"plain"|"gzip"|"zstd"|"crypt"|"gzip+crypt"|"zstd+crypt")).context("metadata-only stored codec unavailable")?;
        ensure!(wire["revision_id"]==row.revision.id&&wire["group"]==row.group&&wire["parent"]==row.parent&&wire["name"]==row.name&&wire["file_id"]==receipt.file_id&&wire["version"]==receipt.version&&wire["sha1"].as_str().is_some_and(|v|v.eq_ignore_ascii_case(&receipt.sha1))&&
            node.kind=="file"&&!node.is_root&&node.group_id==row.group&&node.parent_id==row.parent&&node.remote_name==row.name&&node.id==receipt.file_id&&node.fver==receipt.version&&node.size==stored_size&&(node.fsha.eq_ignore_ascii_case(&receipt.sha1)||(codec=="plain"&&node.fsha.is_empty()))&&
            match(row.expected_id,row.expected_version){(0,0)=>true,(id,v)=>id==node.id&&v>0&&node.fver>v},
            "WPS metadata-only remote identity/checksum not exact; HOLD");
        let prior=exact_baseline_raw(&self.db,&row.path)?;
        let prior_base:Option<Baseline>=prior.as_deref().map(serde_json::from_str).transpose()?;
        ensure!(prior_base.as_ref()==self.baseline.get(&row.path)&&match prior_base.as_ref(){
            None=>row.expected_id==0&&row.expected_version==0,
            Some(base)=>base.kind=="file"&&base.group_id==row.group&&base.parent_id==row.parent&&base.remote_name==row.name&&base.remote_id==row.expected_id&&base.fver==row.expected_version,
        },"WPS metadata-only prior identity changed");
        // A STRM/STRMA logical projection has no ordinary file at its
        // remote-facing name. Independently regenerate and compare its
        // bounded representation instead of requiring a nonexistent archive.
        let root=self.w.root.clone();
        let projection=cloudsync_base::links::read_symlink_strm_for_rel(&root,&row.path)?;
        let stable=if projection.is_some(){None}else{
            Some(if self.provider.is_some()&&cloud::is_placeholder(target)&&cloud::wps_identity_at(target)?.is_some(){
                cloudsync_base::upload_source::StableUploadSource::open_qualified_resident_placeholder(target,&root)?
            }else if cloudsync_base::links::is_approved_hardlink(target,&root){
                cloudsync_base::upload_source::StableUploadSource::open_approved_hardlink(target,&root)?
            }else{cloudsync_base::upload_source::StableUploadSource::open(target)?})
        };
        if let Some(source)=shared_source.as_ref(){
            let actual=stable.as_ref().map(|s|s.generation_fingerprint()).transpose()?;
            source.verify_generation(actual.as_deref(),projection.is_some())?;
        }
        if let Some(stable)=stable.as_ref(){
            let file=stable.open_reader()?;
            let proof=cloudsync_base::ordinary_file::copy_checked(&mut cloudsync_transfer_io::file::Reader::new(&file,0)?,&mut std::io::sink(),row.revision.size)?;
            ensure!(proof.size==row.revision.size&&proof.digest==row.revision.hash&&stable.legacy_file_key()==entry.file_key,
                "WPS metadata-only source bytes or physical identity changed");
        }
        let verify_source=||->Result<()> {
            if let Some(stable)=stable.as_ref(){stable.verify_unchanged()?;}
            else {
                let Some((_,bytes,current))=cloudsync_base::links::read_symlink_strm_for_rel(&root,&row.path)? else{
                    bail!("WPS metadata-only generated source disappeared")
                };
                ensure!(current.file_key==entry.file_key&&current.hash==row.revision.hash&&current.size==row.revision.size&&
                    projection.as_ref().is_some_and(|(_,expected,_)|expected==&bytes),"WPS metadata-only generated source changed");
            }
            Ok(())
        };
        verify_source()?;
        self.client.check_bound_sync_session()?;
        let fresh=self.client.observe_upload_metadata_exact(row.group,row.parent,node.id,Duration::from_secs(15))?;
        ensure!(fresh.file_id==node.id&&fresh.version==node.fver&&fresh.group_id==row.group&&fresh.parent_id==Some(row.parent)&&
            fresh.name.as_deref()==Some(row.name.as_str())&&fresh.kind.as_deref()==Some("file")&&fresh.deleted==Some(false)&&fresh.size==Some(stored_size)&&
            fresh.mtime==Some(node.mtime)&&fresh.sha1.as_deref().is_none_or(|sha|sha.is_empty()||sha.eq_ignore_ascii_case(&receipt.sha1)),"WPS metadata-only remote observation changed");
        // Provider may omit a checksum on a real positive receipt. For raw
        // bytes the logical BLAKE3 is also the wire BLAKE3. Read the exact
        // remote version into a digest sink, never a second local file.
        if node.fsha.is_empty()||fresh.sha1.as_deref().is_none_or(str::is_empty){
            ensure!(codec=="plain"&&stored_size==row.revision.size&&
                self.client.current_version_matches_bytes(&fresh,stored_size,&row.revision.hash,&receipt.sha1)?,
                "WPS metadata-only missing stored checksum lacks exact wire proof; HOLD");
        }
        verify_source()?;self.w.verify()?;self.client.check_bound_sync_session()?;
        if let Some(stable)=stable.as_ref(){
            // Recovery sends no actual source body. Re-read before opening
            // the short baseline transaction; metadata/USN alone cannot
            // prove a same-length mapped writer left its bytes unchanged.
            stable.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(row.revision.size,blake3::Hash::from_hex(&row.revision.hash)?))?;
        }
        let mut base=Baseline::from_parts(entry,&node.as_file(),node.parent_id);
        base.stored_codec=Some(codec.into());
        base.upload_revision=Some(row.revision.clone());
        let durable_verification=if let (Some(journal),Some(source))=(shared.as_mut(),shared_source.as_ref()){
            let verification=serde_json::json!({"kind":"exact-remote-and-local-confirmed","file_id":node.id,"version":node.fver,"group":row.group,"parent":row.parent,
                "name":row.name,"size":stored_size,"stored_sha1":receipt.sha1,"baseline":base});
            let phase=journal.phase(source)?;
            if phase==cloudsync_workspace_state::transfer_intent::TransferPhase::Verified{
                ensure!(journal.load(&source.revision.id)?.verified.as_ref()==Some(&verification),"durable previous WPS verification differs");
            }else{journal.verified(source,&verification)?;}
            Some(verification)
        }else{None};
        let tx=self.db.transaction()?;
        ensure!(exact_baseline_raw(&tx,&row.path)?==prior&&metadata_only_upload_revision(&tx,&row.revision.id)?,
            "WPS metadata-only settlement changed");
        let changed=tx.execute("UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3 AND path=?4 AND group_id=?5 AND parent_id=?6 AND remote_name=?7 AND expected_id=?8 AND expected_ver=?9 AND hash=?10 AND size=?11 AND confirmed_id IS NULL AND confirmed_ver IS NULL AND EXISTS(SELECT 1 FROM wps_meta WHERE key=?12 AND value=?13)",
        params![node.id,node.fver,row.revision.id,row.path,row.group,row.parent,row.name,row.expected_id,row.expected_version,row.revision.hash,row.revision.size,UploadAttempt::key(&row.revision.id),row.attempt])?;
        ensure!(changed==1,"WPS metadata-only original attempt changed");
        UploadAttempt::forget(&tx,&row.revision.id)?;
        tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",params![row.path,serde_json::to_string(&base)?])?;
        verify_source()?;tx.commit()?;self.baseline.insert(row.path.clone(),base.clone());
        if let (Some(journal),Some(source))=(shared.as_mut(),shared_source.as_ref()){
            ensure!(exact_baseline_raw(&self.db,&row.path)?.as_deref()==Some(serde_json::to_string(&base)?.as_str()),"WPS recovered projection readback differs before native settlement");
            self.client.settle_confirmed_block_receipt(row.group,row.parent,&row.name,stored_size,&receipt.sha1,node.id,node.fver)?;
            journal.projected(&self.db,source,durable_verification.as_ref().context("durable WPS recovery verification missing")?,&base)?;
        }else if let Err(e)=self.client.settle_confirmed_block_receipt(row.group,row.parent,&row.name,stored_size,&receipt.sha1,node.id,node.fver){eprintln!("WPS durable block receipt retained: {e:#}");}
        if let Err(e)=self.retire_metadata_upload_source_journal(&row.revision.id){eprintln!("WPS metadata witness retained: {e:#}");}
        Ok(())
    }

    #[cfg(windows)]
    fn recheck_one_upload_flexible(
        &mut self,
        row: &Pending,
        entry: Option<&Entry>,
        same_content: bool,
        remote: &BTreeMap<String, RemoteNode>,
        explicit_check: bool,
    ) -> Result<bool> {
        let attempt = row.attempt()?;
        let receipt = attempt.as_ref().and_then(|a| a.receipt.as_ref());
        if !explicit_check && receipt.is_none() {
            return Ok(false);
        }
        let path = &row.path;
        let revision = &row.revision;
        if let Some(node) = remote.get(path) {
            ensure!(
                node.kind == "file"
                    && !node.is_root
                    && node.group_id == row.group
                    && node.parent_id == row.parent
                    && node.remote_name == row.name,
                "WPS pending upload target identity mismatch"
            );
            let children = self.client.list_children(row.group, row.parent)?;
            let matches: Vec<&WpsFile> = children
                .iter()
                .filter(|f| !f.deleted && f.ftype == "file" && f.fname == row.name)
                .collect();
            let [observed] = matches.as_slice() else {
                bail!("WPS pending upload target missing or ambiguous in fresh listing");
            };
            ensure!(
                observed.id == node.id && observed.fver == node.fver,
                "WPS pending upload target changed during fresh listing"
            );
            if let Some(r) = receipt {
                if (node.id != r.file_id || node.fver != r.version) && !explicit_check {
                    bail!("WPS commit version differs");
                }
            }
            let dl = self
                .client
                .observe_logical_b3_for_path(node.group_id, node.id, path)
                .context("WPS flexible pending upload readback failed")?;
            ensure!(dl.group_id==node.group_id&&dl.file_id==node.id&&dl.version==node.fver,
                "WPS flexible pending upload readback revision changed");
            if let Ok(archive_path) = self.upload_archive_path(revision) {
                if archive_path.is_file() {
                    let file = cloudsync_base::managed_local_security::private_archive_io(&archive_path)?;
                    let archive = recovery_logical_exclusive(&file,revision.size)?;
                    ensure!(
                        (revision.size,revision.hash.clone())==archive,
                        "WPS pending archive differs"
                    );
                }
            }
            if dl.size == revision.size && dl.hash == revision.hash {
                let base = if same_content {
                    let e = entry.context("missing local entry for verified upload")?;
                    let mut b = Baseline::from_parts(e, &node.as_file(), node.parent_id);
                    if receipt
                        .is_some_and(|r| node.id == r.file_id && node.fver == r.version)
                    {
                        b.upload_revision = Some(revision.clone());
                    }
                    b
                } else {
                    Baseline {
                        upload_revision: receipt
                            .filter(|r| node.id == r.file_id && node.fver == r.version)
                            .map(|_| revision.clone()),
                        stored_codec: None,
                        kind: "file".into(),
                        hash: revision.hash.clone(),
                        size: revision.size,
                        local_mtime: 0,
                        local_file_key: String::new(),
                        group_id: node.group_id,
                        remote_id: node.id,
                        parent_id: node.parent_id,
                        remote_name: node.remote_name.clone(),
                        fver: node.fver,
                        remote_mtime: node.mtime,
                        remote_size: node.size,
                        fsha: node.fsha.clone(),
                    }
                };
                let tx = self.db.transaction()?;
                let still_pending: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND path=?2
                        AND confirmed_id IS NULL AND confirmed_ver IS NULL)",
                    params![revision.id, path],
                    |r| r.get(0),
                )?;
                ensure!(still_pending, "WPS pending settlement changed");
                if receipt.is_some_and(|r| node.id == r.file_id && node.fver == r.version) {
                    ensure!(
                        tx.execute(
                            "UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3",
                            params![node.id, node.fver, revision.id]
                        )? == 1,
                        "WPS confirmation lost"
                    );
                } else {
                    let binding: String = tx
                        .query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| r.get(0))
                        .unwrap_or_default();
                    let evidence = serde_json::json!({
                        "provenance": "observed_content_verified_flexible",
                        "original": row,
                        "binding": blake3::hash(binding.as_bytes()).to_hex().to_string(),
                        "observed": base,
                    });
                    tx.execute(
                        "INSERT OR REPLACE INTO wps_meta(key,value) VALUES(?1,?2)",
                        params![
                            format!("observed_upload_v1_{}", revision.id),
                            evidence.to_string()
                        ],
                    )?;
                    ensure!(
                        tx.execute(
                            "DELETE FROM wps_upload_revision WHERE id=?1",
                            [&revision.id]
                        )? == 1,
                        "WPS original pending record lost"
                    );
                }
                UploadAttempt::forget(&tx, &revision.id)?;
                tx.execute(
                    "INSERT INTO wps_base(path,data) VALUES(?1,?2)
                        ON CONFLICT(path) DO UPDATE SET data=excluded.data",
                    params![path, serde_json::to_string(&base)?],
                )?;
                tx.commit()?;
                self.baseline.insert(path.to_owned(), base);
                return Ok(true);
            }
            if explicit_check {
                self.archive_unpublished_pending(row, "remote_content_differs")?;
                return Ok(true);
            }
            return Ok(false);
        }

        // Case B: remote object is absent. Only explicit user verification may
        // retire an unconfirmed upload row after confirming remote absence.
        if !explicit_check {
            return Ok(false);
        }
        if self.verify_remote_absent_for_pending(row, remote)? {
            self.archive_unpublished_pending(row, "remote_absent_verified")?;
            return Ok(true);
        }
        Ok(false)
    }

    fn shared_positive_projection(source:&transfer_intent::Source,outcome:&serde_json::Value)->Result<(CommitIdentityHint,serde_json::Value)>{
        ensure!(outcome["kind"]=="positive-response","durable WPS response identity not positive");
        let hint=CommitIdentityHint{file_id:outcome["file_id"].as_i64().context("response file id")?,version:outcome["version"].as_i64().context("response version")?,
            group_id:outcome["group"].as_i64(),parent_id:outcome["parent"].as_i64(),name:outcome["name"].as_str().map(str::to_owned),size:outcome["hint_size"].as_u64(),sha1:outcome["hint_sha1"].as_str().map(str::to_owned)};
        let size=outcome["size"].as_u64().context("response stored size")?;let sha=outcome["stored_sha1"].as_str().context("response stored SHA1")?;
        let codec=outcome["codec"].as_str().context("response actual codec")?;
        validate_observed_commit_hint(&hint,source.group_id,source.parent_id,&source.remote_name,size,sha)?;
        ensure!(source.expected_id==0||(hint.file_id==source.expected_id&&hint.version>source.expected_ver),"durable WPS update response identity changed");
        let wire=serde_json::json!({"revision_id":source.revision.id,"group":source.group_id,"parent":source.parent_id,"name":source.remote_name,
            "file_id":hint.file_id,"version":hint.version,"size":size,"sha1":sha,"codec":codec});Ok((hint,wire))
    }
    fn project_shared_wire(index:&Connection,id:&str,wire:&serde_json::Value)->Result<()>{
        let key=format!("upload_wire_v2_{id}");
        let old:Option<String>=index.query_row("SELECT value FROM wps_meta WHERE key=?1",[&key],|r|r.get(0)).optional()?;
        if let Some(raw)=old{ensure!(serde_json::from_str::<serde_json::Value>(&raw)?==*wire,"derived WPS wire proof differs")}
        else{index.execute("INSERT INTO wps_meta VALUES(?1,?2)",params![key,serde_json::to_string(wire)?])?;}
        Ok(())
    }
    // Rebuild only the derived WPS index projection of an exact shared row.
    // This runs before any new file window starts; Prepared never reached
    // dispatch. Armed/Unknown remain blocked even when no mirror survived.
    pub(super) fn restore_shared_upload_projections(&mut self)->Result<()>{
        use cloudsync_workspace_state::transfer_intent::TransferPhase;
        let mut journal=transfer_intent::Journal::open(&self.w,&self.db,false)?;
        // A new-style derived marker cannot stand in for its absent durable
        // source. Old file-based metadata has a different explicit shape.
        let markers={
            let mut q=self.db.prepare("SELECT m.value FROM wps_meta m JOIN wps_upload_revision r ON m.key='upload_source_v2_'||r.id WHERE r.confirmed_id IS NULL AND r.confirmed_ver IS NULL")?;
            let rows=q.query_map([],|r|r.get::<_,String>(0))?;rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        for raw in markers{
            let value:serde_json::Value=serde_json::from_str(&raw)?;
            if value.get("native_generation").is_some()||value.get("generated_link").is_some(){
                let source:transfer_intent::Source=serde_json::from_value(value)?;
                let j=journal.as_ref().context("new WPS durable transfer authority missing")?;
                // A previously compacted known-unpublished source may have a
                // derived historical marker but no unfinished revision.
                let found=j.find(&source.revision.id)?;
                let pending:bool=self.db.query_row("SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND confirmed_id IS NULL AND confirmed_ver IS NULL)",[&source.revision.id],|r|r.get(0))?;
                if let Some(row)=found{
                    ensure!(row.source==source,"derived WPS source differs from shared authority");
                    if row.phase==TransferPhase::KnownUnpublished&&pending{
                        // Never retire an already-positive derived receipt.
                        let attempt=Pending::list(&self.db)?.into_iter().find(|r|r.revision.id==source.revision.id).context("unfinished mirror unavailable")?;
                        ensure!(attempt.revision==source.revision&&attempt.path==source.path&&attempt.group==source.group_id&&attempt.parent==source.parent_id&&attempt.name==source.remote_name&&attempt.expected_id==source.expected_id&&attempt.expected_version==source.expected_ver&&
                            attempt.attempt()?.is_some_and(|a|a.file_key==source.file_key&&a.receipt.is_none()),"unpublished mirror contains foreign source or receipt");
                        self.discard_untransmitted_upload_revision(&source.revision);
                    }
                }else{ensure!(!pending,"unfinished new WPS source authority missing")}
            }
        }
        let Some(journal)=journal.as_mut() else{return Ok(())};
        for id in journal.active_operations()?{
            let row=journal.load(&id)?;let source=row.source;
            ensure!(source.revision.id==id&&row.target==source.path&&row.slot==source.slot()?&&row.object==source.object()?,"WPS transfer aliases/source mismatch");
            let marker=serde_json::to_string(&source)?;
            let marker_key=format!("upload_source_v2_{id}");
            let actual_marker:Option<String>=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[&marker_key],|r|r.get(0)).optional()?;
            ensure!(actual_marker.as_ref().is_none_or(|v|v==&marker),"foreign derived WPS upload source marker");
            type Mirror=(String,i64,i64,String,i64,i64,String,u64,Option<i64>,Option<i64>);
            let actual:Option<Mirror>=self.db.query_row("SELECT path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver FROM wps_upload_revision WHERE id=?1",[&id],
                |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?,r.get(7)?,r.get(8)?,r.get(9)?))).optional()?;
            let exact=|m:&Mirror|m.0==source.path&&m.1==source.group_id&&m.2==source.parent_id&&m.3==source.remote_name&&
                m.4==source.expected_id&&m.5==source.expected_ver&&m.6==source.revision.hash&&m.7==source.revision.size;
            ensure!(actual.as_ref().is_none_or(exact),"foreign derived WPS upload revision");
            let confirmed=actual.as_ref().and_then(|m|m.8.zip(m.9));
            ensure!(actual.as_ref().is_none_or(|m|m.8.is_some()==m.9.is_some()),"partial derived WPS receipt");
            if row.phase==TransferPhase::Prepared{
                ensure!(confirmed.is_none(),"unarmed WPS attempt has a derived confirmation");
                let old:Option<String>=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[UploadAttempt::key(&id)],|r|r.get(0)).optional()?;
                if let Some(raw)=old{let old:UploadAttempt=serde_json::from_str(&raw)?;
                    ensure!(old.file_key==source.file_key&&old.receipt.is_none(),"unarmed WPS attempt has a foreign derived receipt");}
                journal.abandon_prepared(&source)?;
                if actual.is_some(){self.discard_untransmitted_upload_revision(&source.revision)}
                continue
            }
            if row.phase==TransferPhase::Verified{
                let verified=row.verified.as_ref().context("verified WPS source lacks exact verification")?;
                let expected:Baseline=serde_json::from_value(verified.get("baseline").context("verified WPS projection missing")?.clone())?;
                ensure!(expected.upload_revision.as_ref()==Some(&source.revision)&&expected.group_id==source.group_id&&
                    expected.parent_id==source.parent_id&&expected.remote_name==source.remote_name&&expected.remote_id>0&&expected.fver>0,
                    "verified WPS baseline identity differs");
                if let Some((id,ver))=confirmed{
                    ensure!(expected.remote_id==id&&expected.fver==ver,"verified derived WPS receipt disagrees");
                }
                if actual.is_some(){
                    let raw=exact_baseline_raw(&self.db,&source.path)?;
                    let expected_raw=serde_json::to_string(&expected)?;
                    if raw.as_deref()!=Some(expected_raw.as_str()){
                        // A durable Verified receipt already proves the
                        // original publication. Restore only its exact prior
                        // projection, not a guess about the current file.
                        if raw.as_ref().map(|raw|model::digest(raw.as_bytes()))!=source.prior_baseline_b3{continue}
                    }
                    let tx=self.db.transaction()?;
                    let (hint,wire)=Self::shared_positive_projection(&source,row.outcome.as_ref().context("verified original response missing")?)?;
                    ensure!(hint.file_id==expected.remote_id&&hint.version==expected.fver,"verified baseline/original receipt differs");
                    if actual_marker.is_none(){tx.execute("INSERT INTO wps_meta VALUES(?1,?2)",params![marker_key,marker])?;}
                    Self::project_shared_wire(&tx,&id,&wire)?;
                    if confirmed.is_none(){
                        ensure!(tx.execute("UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3 AND path=?4 AND hash=?5 AND size=?6 AND confirmed_id IS NULL AND confirmed_ver IS NULL",
                            params![expected.remote_id,expected.fver,id,source.path,source.revision.hash,source.revision.size])?==1,"verified derived revision changed");
                        UploadAttempt::forget(&tx,&id)?;
                    }
                    if raw.as_deref()!=Some(expected_raw.as_str()){
                        ensure!(exact_baseline_raw(&tx,&source.path)?==raw,"verified prior projection changed");
                        let prefix=format!("{}/",source.path);
                        let child:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM wps_base WHERE substr(path,1,length(?1))=?1)",[&prefix],|r|r.get(0))?;
                        ensure!(!child,"verified upload projection would discard an unrelated child");
                        tx.execute("INSERT INTO wps_base(path,data) VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET data=excluded.data",params![source.path,expected_raw])?;
                    }
                    tx.commit()?;self.baseline.insert(source.path.clone(),expected.clone());
                    ensure!(exact_baseline_raw(&self.db,&source.path)?.as_deref()==Some(expected_raw.as_str()),"verified WPS projection readback differs before native settlement");
                    self.client.settle_confirmed_block_receipt(source.group_id,source.parent_id,&source.remote_name,
                        wire["size"].as_u64().context("original stored length missing")?,wire["sha1"].as_str().context("original stored SHA1 missing")?,hint.file_id,hint.version)?;
                    journal.projected(&self.db,&source,verified,&expected)?;
                    continue
                }
                // An absent derived row after dispatch is not automatically
                // a new history. Retain the verified native evidence.
                continue
            }
            ensure!(confirmed.is_none(),"unverified WPS durable transfer has derived confirmation");
            let tx=self.db.transaction()?;
            if actual.is_none(){
                ensure!(pending_upload_revision_for_target(&tx,&source.path,source.group_id,source.parent_id,&source.remote_name,source.expected_id)?.is_none(),
                    "another derived WPS attempt occupies the shared pending target");
                tx.execute("INSERT INTO wps_upload_revision(id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                    params![id,source.path,source.group_id,source.parent_id,source.remote_name,source.expected_id,source.expected_ver,source.revision.hash,source.revision.size])?;
            }
            if actual_marker.is_none(){tx.execute("INSERT INTO wps_meta VALUES(?1,?2)",params![marker_key,marker])?;}
            let attempt:Option<String>=tx.query_row("SELECT value FROM wps_meta WHERE key=?1",[UploadAttempt::key(&id)],|r|r.get(0)).optional()?;
            if attempt.is_none(){UploadAttempt::stage(&tx,&source.revision,&source.file_key)?;}
            if matches!(row.phase,TransferPhase::Positive|TransferPhase::Verified){
                let o=row.outcome.as_ref().context("positive durable WPS response missing")?;
                let (hint,wire)=Self::shared_positive_projection(&source,o)?;
                let sha=wire["sha1"].as_str().context("durable stored SHA1 missing")?;
                Self::project_shared_wire(&tx,&id,&wire)?;
                let current:String=tx.query_row("SELECT value FROM wps_meta WHERE key=?1",[UploadAttempt::key(&id)],|r|r.get(0))?;
                let current:UploadAttempt=serde_json::from_str(&current)?;
                ensure!(current.file_key==source.file_key,"derived WPS attempt source differs");
                if let Some(r)=current.receipt{ensure!(r.file_id==hint.file_id&&r.version==hint.version&&r.sha1==sha,"derived WPS response differs")}
                else{UploadAttempt::track_receipt(&tx,&source.revision,&source.file_key,&hint,sha,true)?;}
            }else{
                let current:String=tx.query_row("SELECT value FROM wps_meta WHERE key=?1",[UploadAttempt::key(&id)],|r|r.get(0))?;
                let current:UploadAttempt=serde_json::from_str(&current)?;
                ensure!(current.file_key==source.file_key&&current.receipt.is_none(),"unverified durable WPS attempt has foreign derived response");
            }
            tx.commit()?;
        }
        Ok(())
    }

    pub(super) fn recheck_pending_uploads(
        &mut self,
        local: &mut BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
        recycle: &LocalRecycleShield,
        requested: &BTreeSet<String>,
    ) -> Result<Option<anyhow::Error>> {
        self.restore_shared_upload_projections()?;
        if !has_pending_upload_revisions(&self.db)? {
            return Ok(None);
        }
        let mut first_failure = None;
        let pending = Pending::list(&self.db)?;
        let explorer = ExplorerPlan::new(&self.w.root, std::iter::empty(), self.provider.is_some());
        for row in &pending {
            let path = &row.path;
            let entry_opt = local.get(path).cloned();
            let same_content = entry_opt.as_ref().is_some_and(|e| row.matches_local(e));
            let same_key = entry_opt.as_ref().is_some_and(|e| {
                row.attempt().is_ok_and(|a| {
                    a.is_some_and(|a| !a.file_key.is_empty() && a.file_key == e.file_key)
                })
            });
            #[cfg(windows)]
            let check = requested.contains(&row.revision.id);
            #[cfg(windows)]
            let has_receipt = row
                .attempt()
                .ok()
                .flatten()
                .and_then(|a| a.receipt)
                .is_some();
            #[cfg(not(windows))]
            let (check, has_receipt) = (false, false);

            if !same_content && !same_key && !check && !has_receipt {
                continue;
            }
            let Ok(target) = self.w.path(path) else {
                continue;
            };
            let witness = entry_opt
                .as_ref()
                .and_then(|entry| explorer.failure_witness(&target, Some(&entry.file_key)));

            if metadata_only_upload_revision(&self.db,&row.revision.id)? {
                #[cfg(windows)] {
                    let raw:String=self.db.query_row("SELECT value FROM wps_meta WHERE key=?1",[format!("upload_source_v2_{}",row.revision.id)],|r|r.get(0))?;
                    let marker:serde_json::Value=serde_json::from_str(&raw)?;
                    let new_authority=marker.get("native_generation").is_some()||marker.get("generated_link").is_some();
                    if new_authority{
                        if !recycle.retain_baseline(path){if let Some(entry)=entry_opt.as_ref(){
                            match self.reconcile_shared_historical_positive(row,entry,&target,remote,check){
                                Ok(())=>{
                                    if self.provider.is_some() && same_content && remote.contains_key(path) {
                                        let mut representation_pending = false;
                                        if let Some(fresh) = self.mark_observed_file(
                                            path,
                                            entry,
                                            &remote[path],
                                            &mut representation_pending,
                                        )? {
                                            local.insert(path.to_owned(), fresh);
                                        }
                                        super::super::explorer_progress::resolve_action_feedback(
                                            &self.db,
                                            &target,
                                            witness.as_ref(),
                                            Some(&entry.file_key),
                                        );
                                        cloudsync_base::platform::refresh_file(&target);
                                        if representation_pending {
                                            super::super::explorer_progress::verified_unchanged_upload_feedback(
                                                &target,
                                                witness.as_ref(),
                                                Some(cloudsync_base::platform::FileFeedback::RepresentationPending),
                                            );
                                        }
                                    }
                                    Self::activity(path,"wps-upload-verified",cloudsync_base::sync_protocol::ItemKind::File,entry.size);
                                    continue;
                                },
                                Err(error)=>{first_failure.get_or_insert(error);}
                            }
                        }}
                        continue
                    }
                    if same_content && !recycle.retain_baseline(path) {
                        if let Some(entry)=entry_opt.as_ref(){
                            match self.reconcile_metadata_only_upload(row,entry,&target,remote){
                                Ok(())=>{
                                    if self.provider.is_some() && remote.contains_key(path) {
                                        let mut representation_pending = false;
                                        if let Some(fresh) = self.mark_observed_file(
                                            path,
                                            entry,
                                            &remote[path],
                                            &mut representation_pending,
                                        )? {
                                            local.insert(path.to_owned(), fresh);
                                        }
                                        super::super::explorer_progress::resolve_action_feedback(
                                            &self.db,
                                            &target,
                                            witness.as_ref(),
                                            Some(&entry.file_key),
                                        );
                                        cloudsync_base::platform::refresh_file(&target);
                                        if representation_pending {
                                            super::super::explorer_progress::verified_unchanged_upload_feedback(
                                                &target,
                                                witness.as_ref(),
                                                Some(cloudsync_base::platform::FileFeedback::RepresentationPending),
                                            );
                                        }
                                    }
                                    Self::activity(path,"wps-upload-verified",cloudsync_base::sync_protocol::ItemKind::File,entry.size);
                                    continue;
                                },
                                Err(error)=>{first_failure.get_or_insert(error);}
                            }
                        }
                    }
                }
                // Legacy paths expect an actual archive and can replan block
                // attempts. This metadata-only record must never use them.
                continue;
            }
            #[cfg(windows)]
            let mut strict_check = check;
            #[cfg(windows)]
            let mut block_valid = true;
            #[cfg(windows)]
            if same_content && !recycle.retain_baseline(path) && !self.client.transform_active() {
                // Evaluate pre-commit block journals even when the remote target
                // is absent so BlockCheck::Replan can retire them on Verify.
                match self.check_block_attempt(row, local, remote, strict_check) {
                    Ok(BlockCheck::Replan) => continue,
                    Ok(BlockCheck::ReadBack) => {
                        self.automatic_readbacks.insert(row.revision.id.clone());
                        strict_check = true;
                    }
                    Ok(BlockCheck::Ordinary) => {}
                    Err(error) => {
                        first_failure.get_or_insert(error);
                        block_valid = false;
                    }
                }
            }

            #[cfg(windows)]
            let strict_eligible = same_content
                && !recycle.retain_baseline(path)
                && self.client.ordinary_commit_metadata_supported()
                && !self
                    .client
                    .resolve_transform_for_path(path)
                    .map(|t| t.active())
                    .unwrap_or(true)
                && remote.contains_key(path);

            #[cfg(windows)]
            if strict_eligible && block_valid {
                if let Some(entry) = entry_opt.as_ref() {
                    match self.recheck_one_upload(
                        row,
                        entry,
                        &target,
                        local,
                        remote,
                        &pending,
                        strict_check,
                    ) {
                        Ok(()) => {
                            if self.provider.is_some() {
                                let mut representation_pending = false;
                                if let Some(fresh) = self.mark_observed_file(
                                    path,
                                    entry,
                                    &remote[path],
                                    &mut representation_pending,
                                )? {
                                    local.insert(path.to_owned(), fresh);
                                }
                                super::super::explorer_progress::resolve_action_feedback(
                                    &self.db,
                                    &target,
                                    witness.as_ref(),
                                    Some(&entry.file_key),
                                );
                                cloudsync_base::platform::refresh_file(&target);
                                if representation_pending {
                                    super::super::explorer_progress::verified_unchanged_upload_feedback(
                                        &target,
                                        witness.as_ref(),
                                        Some(cloudsync_base::platform::FileFeedback::RepresentationPending),
                                    );
                                }
                            }
                            Self::activity(
                                path,
                                "wps-upload-verified",
                                cloudsync_base::sync_protocol::ItemKind::File,
                                entry.size,
                            );
                            continue;
                        }
                        Err(error) => {
                            first_failure.get_or_insert(error);
                        }
                    }
                }
            }

            #[cfg(windows)]
            if !strict_eligible && block_valid && !recycle.retain_baseline(path) && (check || has_receipt) {
                match self.recheck_one_upload_flexible(
                    row,
                    entry_opt.as_ref(),
                    same_content,
                    remote,
                    check,
                ) {
                    Ok(true) => {
                        if self.provider.is_some() && entry_opt.is_some() {
                            let entry = entry_opt.as_ref().expect("checked");
                            if same_content
                                && !self.path_is_transformed(path)
                                && remote.contains_key(path)
                            {
                                let mut representation_pending = false;
                                if let Some(fresh) = self.mark_observed_file(
                                    path,
                                    entry,
                                    &remote[path],
                                    &mut representation_pending,
                                )? {
                                    local.insert(path.to_owned(), fresh);
                                }
                                if representation_pending {
                                    super::super::explorer_progress::verified_unchanged_upload_feedback(
                                        &target,
                                        witness.as_ref(),
                                        Some(cloudsync_base::platform::FileFeedback::RepresentationPending),
                                    );
                                }
                            }
                            super::super::explorer_progress::resolve_action_feedback(
                                &self.db,
                                &target,
                                witness.as_ref(),
                                Some(&entry.file_key),
                            );
                            cloudsync_base::platform::refresh_file(&target);
                        }
                        Self::activity(
                            path,
                            "wps-upload-verified",
                            cloudsync_base::sync_protocol::ItemKind::File,
                            entry_opt.as_ref().map_or(row.revision.size, |e| e.size),
                        );
                        continue;
                    }
                    Ok(false) => {}
                    Err(error) => {
                        first_failure.get_or_insert(error);
                    }
                }
            }

            if self.provider.is_some() {
                if let Some(entry) = entry_opt.as_ref() {
                    super::super::explorer_progress::action_failure_feedback(
                        &self.db,
                        &target,
                        witness.as_ref(),
                        Some(&entry.file_key),
                        true,
                    );
                }
            }
        }
        Ok(first_failure)
    }

    #[cfg(windows)]
    fn recheck_one_upload(
        &mut self,
        row: &Pending,
        entry: &Entry,
        target: &Path,
        local: &BTreeMap<String, Entry>,
        remote: &BTreeMap<String, RemoteNode>,
        pending: &[Pending],
        explicit_check: bool,
    ) -> Result<()> {
        let attempt = row.attempt()?;
        let receipt = attempt.as_ref().and_then(|a| a.receipt.as_ref());
        // Only a clicked revision or an exact commit-armed block journal
        // permits receipt-less readback. Never infer a lost acknowledgement
        // or bypass a contradictory positive receipt.
        ensure!(attempt.is_none() || receipt.is_some() || explicit_check,
            "WPS upload response not verified");
        let path = &row.path;
        let node = remote.get(path).context("WPS upload target not current")?;
        // Identical updates can leave the original object at its old version.
        // Never call that a commit. The no-receipt branch below must verify
        // the *entire* current object, original archive and held local bytes,
        // then retain the old row as an observation. A positive or conflicting
        // receipt must still meet the version-advance contract.
        let unchanged = receipt.is_none()
            && !node.is_root && node.kind == "file"
            && row.expected_id > 0 && row.expected_version > 0
            && node.id == row.expected_id && node.fver == row.expected_version
            && row.group == node.group_id && row.parent == node.parent_id
            && row.name == node.remote_name && row.revision.size == node.size
            && self.baseline.get(path).is_some_and(|base| matches_base_remote(base, node));
        ensure!(row.matches_remote(node) || unchanged, "WPS upload target not current");
        ensure!(
            self.remote_parent_for(path, local, remote)? == (row.group, row.parent)
                && !self.client.resolve_transform_for_path(path)?.active()
                && Self::placeholder_eligible(path),
            "WPS upload scope changed"
        );
        ensure!(
            pending
                .iter()
                .filter(|other| other.path == *path
                    || (other.group == row.group
                        && ((other.parent == row.parent && other.name == row.name)
                            || other.expected_id == node.id)))
                .count()
                == 1,
            "ambiguous pending upload"
        );
        ensure!(
            remote
                .values()
                .filter(|other| other.group_id == row.group
                    && (other.id == node.id
                        || (other.parent_id == row.parent
                            && other.remote_name.eq_ignore_ascii_case(&row.name))))
                .count()
                == 1,
            "ambiguous WPS upload target"
        );
        let prior = exact_baseline_raw(&self.db, path)?;
        let prior_base: Option<Baseline> =
            prior.as_deref().map(serde_json::from_str).transpose()?;
        ensure!(
            prior_base.as_ref() == self.baseline.get(path)
                && prior_base.as_ref().is_none_or(|base| base.kind == "file"
                    && base.group_id == row.group
                    && base.parent_id == row.parent
                    && base.remote_name == row.name
                    && base.remote_id == row.expected_id
                    && base.fver == row.expected_version),
            "WPS upload prior baseline changed"
        );
        if let Some(r) = receipt {
            ensure!(
                node.id == r.file_id && node.fver == r.version,
                "WPS commit version differs"
            );
        }
        let revision = &row.revision;
        let archive_path = self.upload_archive_path(revision)?;
        let archive = {
            let file = cloudsync_base::managed_local_security::private_archive_io(&archive_path)?;
            recovery_exclusive(&file, revision.size)?
        };
        ensure!(
            revision.hash == archive.blake3
                && revision.size == archive.size
                && (node.fsha.is_empty() || node.fsha.eq_ignore_ascii_case(&archive.sha1))
                && receipt.is_none_or(|r| r.sha1.eq_ignore_ascii_case(&archive.sha1)),
            "WPS pending archive or listing differs"
        );
        self.client.check_bound_sync_session()?;
        let meta = self.client.observe_upload_metadata_exact(
            row.group,
            row.parent,
            node.id,
            Duration::from_secs(15),
        )?;
        for (valid, field) in [
            (meta.file_id == node.id, "file-id"),
            (meta.version == node.fver, "version"),
            (meta.group_id == row.group, "group"),
            (meta.parent_id == Some(row.parent), "parent"),
            (meta.name.as_deref() == Some(&row.name), "name"),
            (meta.kind.as_deref() == Some("file"), "kind"),
            (meta.deleted == Some(false), "live"),
            (meta.size == Some(revision.size), "size"),
            (meta.mtime == Some(node.mtime), "mtime"),
            (meta.sha1.as_deref().is_none_or(|s| s.is_empty() || s.eq_ignore_ascii_case(&archive.sha1)), "checksum"),
        ] {
            if !valid {
                return Err(anyhow::Error::new(MetadataMismatch(field)).context("WPS pending metadata differs"));
            }
        }

        // A missing receipt requires a full authorized
        // GET between two exact metadata reads even when WPS supplies fsha.
        // Neither a cached local digest nor a same-name listing is enough.
        let readback = receipt.is_none() || meta.sha1.as_deref().is_none_or(str::is_empty);
        let prior_identity = (row.group, row.expected_id, row.expected_version);
        let (_, mut hold) = self.verify_ordinary_upload_bytes(
            meta,
            readback,
            Some(prior_identity),
            revision.size,
            &archive.sha1,
            target,
            entry,
            revision,
        )?;
        if let Some(lease) = hold.as_mut() {
            lease.verify()?;
        } else {
            let fresh = self.w.inspect(path, None, true)?;
            ensure!(
                row.matches_local(&fresh) && fresh.file_key == entry.file_key,
                "WPS pending local identity or content changed"
            );
        }
        self.w.verify()?;
        self.client.check_bound_sync_session()?;
        let mut base = Baseline::from_parts(entry, &node.as_file(), node.parent_id);
        let tx = self.db.transaction()?;
        let original: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM wps_upload_revision WHERE id=?1 AND path=?2
                AND group_id=?3 AND parent_id=?4 AND remote_name=?5 AND expected_id=?6
                AND expected_ver=?7 AND hash=?8 AND size=?9
                AND confirmed_id IS NULL AND confirmed_ver IS NULL)",
            params![
                revision.id,
                path,
                row.group,
                row.parent,
                row.name,
                row.expected_id,
                row.expected_version,
                revision.hash,
                revision.size
            ],
            |r| r.get(0),
        )?;
        let marker: Option<String> = tx
            .query_row(
                "SELECT value FROM wps_meta WHERE key=?1",
                [UploadAttempt::key(&revision.id)],
                |r| r.get(0),
            )
            .optional()?;
        ensure!(
            original && marker == row.attempt && exact_baseline_raw(&tx, path)? == prior,
            "WPS pending settlement changed"
        );
        if receipt.is_some() {
            ensure!(
                tx.execute(
                    "UPDATE wps_upload_revision SET confirmed_id=?1,confirmed_ver=?2 WHERE id=?3",
                    params![node.id, node.fver, revision.id]
                )? == 1,
                "WPS confirmation lost"
            );
            UploadAttempt::forget(&tx, &revision.id)?;
            base.upload_revision = Some(revision.clone());
        } else {
            let lease = hold
                .as_ref()
                .context("WPS original upload witness absent")?;
            let binding: String =
                tx.query_row("SELECT value FROM wps_meta WHERE key='binding'", [], |r| {
                    r.get(0)
                })?;
            let evidence = serde_json::json!({
                "provenance": "observed_content_verified", "original": row,
                "confirmed_id": null, "confirmed_ver": null,
                "binding": blake3::hash(binding.as_bytes()).to_hex().to_string(),
                "observed": base, "unchanged_prior_version": unchanged,
                "sha1": archive.sha1, "blake3": archive.blake3,
                "archive_physical": lease.archive_id, "local_physical": lease.local_id,
            });
            // Move the original pending record to provenance storage without
            // fabricating a commit or deleting its private history file.
            tx.execute(
                "INSERT INTO wps_meta(key,value) VALUES(?1,?2)",
                params![
                    format!("observed_upload_v1_{}", revision.id),
                    evidence.to_string()
                ],
            )?;
            ensure!(
                tx.execute(
                    "DELETE FROM wps_upload_revision WHERE id=?1",
                    [&revision.id]
                )? == 1,
                "WPS original pending record lost"
            );
            if attempt.is_some() {
                // The original row and its attempt remain in observed_upload_v1.
                UploadAttempt::forget(&tx, &revision.id)?;
            }
        }
        tx.execute(
            "INSERT INTO wps_base(path,data) VALUES(?1,?2)
                    ON CONFLICT(path) DO UPDATE SET data=excluded.data",
            params![path, serde_json::to_string(&base)?],
        )?;
        tx.commit()?;
        self.baseline.insert(path.to_owned(), base);
        Ok(())
    }
}

#[cfg(all(test, windows))]
#[test]
fn late_native_wps_checksum_requires_actual_sqlite_verified_wire_receipt() -> Result<()> {
    use cloudsync_workspace_state::transfer_intent::{TransferIntentJournal,TransportObservation};
    use serde_json::{json,Value};
    let revision=UploadRevision{id:"a".repeat(32),hash:"b".repeat(64),size:12};
    let sha="d".repeat(40);
    let path="Root/a";
    let file=WpsFile{id:71,fver:2,groupid:7,parentid:8,fname:"a".into(),fsize:12,ftype:"file".into(),mtime:9,..WpsFile::default()};
    let source=transfer_intent::Source::new(&revision,path,"physical",7,8,"a",0,0,Some("c".repeat(64)),false,9,None)?;
    assert!(serde_json::to_value(&source)?.get("sha1").is_none());
    let entry=Entry{kind:"file".into(),hash:revision.hash.clone(),size:revision.size,modified:9,file_key:"physical".into(),..Entry::default()};
    let mut baseline=Baseline::from_parts(&entry,&file,8);
    baseline.upload_revision=Some(revision.clone());
    baseline.stored_codec=Some("plain".into());
    let mut node=RemoteNode::from_file(path.into(),&file,8,false);
    node.fsha=sha.clone();
    let outcome=json!({"kind":"positive-response","file_id":71,"version":2,"group":7,"parent":8,"name":"a","hint_size":12,"hint_sha1":sha,"size":12,"stored_sha1":sha,"codec":"plain"});
    let verification=json!({"kind":"exact-remote-and-local-confirmed","file_id":71,"version":2,"group":7,"parent":8,"name":"a","size":12,"stored_sha1":sha,"baseline":baseline});
    // Use the same actual durable workspace-state schema/authority as the
    // production transfer journal, with an independent rebuildable index DB.
    let owned=tempfile::tempdir()?;
    let state=owned.path().join("state");
    std::fs::create_dir(&state)?;
    let index=Connection::open(owned.path().join("index.db"))?;
    index.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
    let wire=WpsSync::shared_positive_projection(&source,&outcome)?.1;
    WpsSync::project_shared_wire(&index,&revision.id,&wire)?;
    let mut journal=TransferIntentJournal::open(cloudsync_workspace_state::open(&state)?,&"e".repeat(64))?;
    journal.prepare(&revision.id,path,&source.slot()?,source.object()?.as_deref(),&source)?;
    journal.arm(&revision.id,&source)?;
    journal.record_outcome(&revision.id,&source,&outcome,TransportObservation::Positive)?;
    let qualify=|journal:&TransferIntentJournal,node:&RemoteNode,source:&transfer_intent::Source|->Result<bool>{
        let row=journal.load::<transfer_intent::Source,Value,Value>(&revision.id)?;
        WpsSync::qualify_late_checksum_wire(&index,path,&revision,&baseline,node,source,&row)
    };
    // Derived projection + an actual Positive outcome cannot substitute for verification.
    assert!(qualify(&journal,&node,&source).is_err());
    journal.verified(&revision.id,&source,&outcome,&verification)?;
    // A fresh existing-only state connection must see the actual durable
    // Verified receipt, not an in-memory instance or the derived index row.
    drop(journal);
    let mut journal=TransferIntentJournal::open(cloudsync_workspace_state::open_existing(&state)?,&"e".repeat(64))?;
    assert!(qualify(&journal,&node,&source)?);
    journal.projected(&revision.id,&verification,&model::digest(&serde_json::to_vec(&baseline)?))?;
    assert!(qualify(&journal,&node,&source)?);
    let mut foreign=node.clone();
    foreign.id+=1;
    assert!(qualify(&journal,&foreign,&source).is_err());
    foreign=node.clone();foreign.fver+=1;
    assert!(qualify(&journal,&foreign,&source).is_err());
    let mut stale=source.clone();stale.file_key="foreign".into();
    assert!(qualify(&journal,&node,&stale).is_err());
    // An exposed provider checksum really different from the stored one is not an arrival.
    foreign=node.clone();foreign.fsha="f".repeat(40);
    assert!(!qualify(&journal,&foreign,&source)?);
    let mut forged=wire.clone();forged["sha1"]=json!(foreign.fsha);
    index.execute("UPDATE wps_meta SET value=?1 WHERE key=?2",params![serde_json::to_string(&forged)?,format!("upload_wire_v2_{}",revision.id)])?;
    assert!(qualify(&journal,&foreign,&source).is_err());
    Ok(())
}
