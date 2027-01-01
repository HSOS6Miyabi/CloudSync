//! A delta cursor is meaningful only together with the exact tree and the
//! reconciled local baseline. Commit all three in one SQLite generation.
mod sqlite;
#[doc(hidden)] pub const SQLITE_INDEX_NAME: &str = sqlite::DB;
use super::{delta::Snapshot, local::Entry, Drive};
use cloudsync_base::model::{file_key, proposed_path, valid_hash, valid_path, Workspace};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
};

const INDEX: &str = "onedrive-v1.json";
pub(super) const TOKEN_CACHE: &str = "onedrive-token.json";
const TEMP: &str = ".onedrive-v1-stage-";
const MAX_INDEX_BYTES: u64 = 4 * 1024 * 1024 * 1024;
type Baseline = BTreeMap<String, Entry>;

#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    root: PathBuf,
    local_id: String,
    drive_id: String,
    root_id: String,
}

#[cfg(windows)]
pub(super) struct DurableNativeProjection{
    scope:String,paths:BTreeMap<String,super::Item>,baseline:Baseline,
}
#[cfg(windows)]
impl DurableNativeProjection{
    pub(super) fn contains_remote_id(&self,id:&str)->bool{
        self.paths.values().any(|item|item.id==id)
    }
    pub(super) fn row(&self,scope:&str,path:&str)->Result<(&Entry,&super::Item)>{
        ensure!(self.scope==scope,"OneDrive durable projection owner differs");
        Ok((self.baseline.get(path).context("OneDrive durable baseline row missing")?,
            self.paths.get(path).context("OneDrive durable remote row missing")?))
    }
}

pub(super) struct State {
    pub(super) workspace: Workspace,
    pub(super) snapshot: Option<Snapshot>,
    pub(super) baseline: Baseline,
    binding: Binding,
    state_id: String,
    #[cfg(windows)]
    _lease: File,
}

fn separate(a: &Path, b: &Path) -> Result<()> {
    #[cfg(any(windows, target_os = "macos"))]
    let (a, b) = (
        PathBuf::from(a.to_string_lossy().to_lowercase()),
        PathBuf::from(b.to_string_lossy().to_lowercase()),
    );
    ensure!(
        !a.starts_with(&b) && !b.starts_with(&a),
        "OneDrive requires a separate external state directory"
    );
    Ok(())
}

fn open_state_file(path: &Path) -> Result<File> {
    ordinary(path, false)?;
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL)
            .share_mode(FILE_SHARE_READ);
    }
    let file = options.open(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        cloudsync_base::model::ordinary_handle_identity(&file, false)?;
        cloudsync_base::managed_local_security::locked_path_matches(&file, path)?;
        ensure!(
            file.metadata()?.file_attributes() & (0x40 | 0x400 | 0x1000 | 0x40000 | 0x100000 | 0x400000)
                == 0,
            "unexpected OneDrive state file attributes"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1,
            "unexpected linked OneDrive state file"
        );
    }
    ensure!(
        file.metadata()?.len() <= MAX_INDEX_BYTES,
        "oversized OneDrive index"
    );
    Ok(file)
}

fn ordinary(path: &Path, dir: bool) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        if dir { m.is_dir() } else { m.is_file() },
        "invalid OneDrive state path"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & 0x400 == 0,
            "unexpected OneDrive reparse point"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            dir || m.nlink() == 1,
            "unexpected linked OneDrive state file"
        );
    }
    Ok(m)
}

fn directory_id(path: &Path) -> Result<String> {
    let key = file_key(path, &ordinary(path, true)?);
    ensure!(!key.is_empty(), "cannot verify OneDrive directory identity");
    Ok(key)
}

fn check_layout(path: &Path, initialize: bool) -> Result<()> {
    let _authority = sqlite::authority(path, initialize)?;
    let mut present = false;
    for child in fs::read_dir(path)? {
        let child = child?;
        let name = child.file_name();
        let name = name.to_str().context("unexpected OneDrive state entry")?;
        let m = match child.file_name().to_str() {
            Some("work") => ordinary(&child.path(), true)?,
            Some(n) if n.starts_with("corrupt-quarantine-") => {
                if let Ok(dm) = ordinary(&child.path(), true) { dm } else { ordinary(&child.path(), false)? }
            }
            _ => ordinary(&child.path(), false)?,
        };
        match name {
            INDEX | sqlite::DB => present = true,
            "onedrive-v2.sqlite-journal" | "onedrive-v2.sqlite-wal" | "onedrive-v2.sqlite-shm" => (),
            // Generic state.db ownership/shape validation is performed in its opener.
            "state.db" | "state.db-journal" | "state.db-wal" | "state.db-shm"
            | ".cloudsync-state-v1" => (),
            n if (n.starts_with(".cloudsync-state-init-")||n.starts_with(".cloudsync-state-witness-stage-"))&&n.ends_with(".tmp") => (),
            n if ["explorer-processor-policy.json.retired-","explorer-split-policy-v2.json.retired-"]
                .iter().any(|prefix|n.strip_prefix(prefix).is_some_and(valid_hash)) => (),
            TOKEN_CACHE => (),
            "instance.lock" if m.len() == 0 => (),
            "pause.request"
            | "sync.request"
            | "stop.request"
            | "detach.request"
            | "exclusions.txt"
            | "exclusions.manual.txt"
            | "exclusions.lock"
            | "explorer-processor-policy.json"
            | "explorer-split-policy-v2.json"
            | "preprocessor-reconcile-queue.json"
            | "preprocessor-reconcile.json"
            | "preprocessor-reconcile.lock"
            | "policy.reload"
            | "onedrive-v1.last-good.json"
            | "last-known-good-config.json"
            | "last-known-good-meta.json" => (),
            n if n.starts_with("repaired-config-backup-") && n.ends_with(".json") => (),
            n if n.starts_with("onedrive-v1.corrupt-") => (),
            n if n.starts_with(".cloudsync-allowroots-") => (),
            n if n.starts_with("preprocessor-reconcile.corrupt-") => (),
            n if n.ends_with(".bak") || n.contains(".bak-") => (),
            n if n.starts_with("corrupt-quarantine-") => { continue; }
            "work" if m.is_dir() => { continue; }
            // A process may have crashed before publishing its new cursor.
            // Never adopt, open or remove unpublished generations.
            n if n.starts_with(TEMP) => (),
            _ => anyhow::bail!("OneDrive requires a dedicated state directory"),
        }
    }
    ensure!(
        !initialize || !present,
        "OneDrive is already initialized, omit --initialize"
    );
    ensure!(
        initialize || present,
        "missing OneDrive index, use --initialize for a new workspace"
    );
    Ok(())
}

fn validate(root_id: &str, snapshot: &Snapshot, baseline: &Baseline) -> Result<()> {
    ensure!(!snapshot.cursor.is_empty(), "missing OneDrive delta cursor");
    let paths = snapshot.paths(root_id)?;
    for (path, prior) in &snapshot.review_base {
        ensure!(valid_path(path) && !prior.id.is_empty() && !prior.etag.is_empty()
            && cloudsync_base::extension_rules::bound_leaf(path.rsplit('/').next().unwrap_or(""),&prior.name,prior.folder)
            && baseline.contains_key(path) && paths.get(path).is_some_and(|r|r.folder==prior.folder),
            "inconsistent OneDrive review baseline");
    }
    for path in &snapshot.retained_remote_missing {
        ensure!(
            valid_path(path) && baseline.contains_key(path) && !paths.contains_key(path),
            "inconsistent OneDrive retained baseline entry"
        );
    }
    // Graph may send only the parent in a future delta. Keep excluded
    // metadata in the tree but never treat it as synchronized content.
    for (path, entry) in baseline {
        let Some(item) = snapshot.review_base.get(path).or_else(||paths.get(path)) else {
            ensure!(
                snapshot.retained_remote_missing.contains(path)
                    && valid_path(path)
                    && !entry.local_id.is_empty()
                    && if entry.folder {
                        entry.size == 0 && entry.hash.is_empty()
                    } else {
                        valid_hash(&entry.hash)
                    },
                "missing OneDrive baseline item"
            );
            continue;
        };
        ensure!(
            valid_path(&path)
                && !entry.local_id.is_empty()
                && item.folder == entry.folder
                && if item.folder {
                    // Graph may report the sum of the children's sizes.
                    entry.size == 0 && entry.hash.is_empty()
                } else {
                    item.size == entry.stored_size.unwrap_or(entry.size) && valid_hash(&entry.hash)
                },
            "inconsistent OneDrive baseline entry"
        );
    }
    Ok(())
}

// Both maps have deterministic BTreeMap order. Check for accidental damage
// without holding an extra serialized copy of a potentially large index.
fn checksum(data: &impl Serialize) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    serde_json::to_writer(&mut hasher, data)?;
    Ok(hasher.finalize().to_hex().to_string())
}

/// Historical legacy recovery regression primitive: replacement requires
/// successful quarantine. The v2 owner never calls this automatically; damaged
/// legacy migration and damaged SQLite authority both HOLD with originals intact.
#[cfg(test)]
fn restore_last_good<T>(
    state: &Path,
    primary: &Path,
    damaged: anyhow::Error,
    load: impl Fn(&Path) -> Result<T>,
) -> Result<T> {
    cloudsync_base::db_recovery::quarantine_file(state, primary, false)
        .with_context(|| format!("{damaged:#}; original kept, it could not be backed up"))?;
    let backup = state.join("onedrive-v1.last-good.json");
    if !backup.is_file() {
        return Err(damaged);
    }
    let Ok(recovered) = load(&backup) else {
        return Err(damaged);
    };
    fs::copy(&backup, primary).context("restore the last good OneDrive index")?;
    cloudsync_base::sync_protocol::emit_auto_repair(
        "onedrive-index",
        "restored-last-good-backup",
        true,
        "restored onedrive-v1.last-good.json",
    );
    Ok(recovered)
}

impl State {
    pub(super) fn open(root: &Path, state: &Path, drive: &Drive, initialize: bool) -> Result<Self> {
        Self::bind(root, state, &drive.drive_id, &drive.root_id, initialize)
    }
    pub(super) fn open_owned(workspace:Workspace,drive:&Drive,initialize:bool)->Result<Self>{
        let root=workspace.root.clone();let state=workspace.state.clone();
        Self::bind_impl(&root,&state,&drive.drive_id,&drive.root_id,initialize,Some(workspace))
    }

    fn bind(
        root: &Path,
        state: &Path,
        drive_id: &str,
        root_id: &str,
        initialize: bool,
    ) -> Result<Self> {
        Self::bind_impl(root,state,drive_id,root_id,initialize,None)
    }
    fn bind_impl(root:&Path,state:&Path,drive_id:&str,root_id:&str,initialize:bool,owned:Option<Workspace>)->Result<Self>{
        ordinary(root, true)?;
        let root = root.canonicalize()?;
        separate(&root, &proposed_path(state)?)?;
        if initialize&&owned.is_none() {
            fs::create_dir_all(state)?;
        }
        ordinary(state, true)?;
        let state = state.canonicalize()?;
        separate(&root, &state)?;
        check_layout(&state, initialize)?;
        #[cfg(windows)]
        let _lease = cloudsync_base::model::ordinary_directory_lease(&state)?;
        let workspace=match owned{Some(workspace)=>{workspace.require_exclusive_owner()?;workspace},None=>Workspace::open(&root,&state)?};
        ensure!(
            workspace.root == root && workspace.state == state,
            "OneDrive directories changed"
        );
        check_layout(&state, initialize)?;
        let binding = Binding {
            local_id: directory_id(&root)?,
            root,
            drive_id: drive_id.to_owned(),
            root_id: root_id.to_owned(),
        };
        let mut owner = Self {
            workspace,
            snapshot: None,
            baseline: Baseline::new(),
            binding,
            state_id: directory_id(&state)?,
            #[cfg(windows)]
            _lease,
        };
        // Once SQLite exists it is the only live index; never fall back to
        // a stale legacy JSON on an error. Legacy migration is an admitted
        // one-time operation under the same real Workspace owner lease.
        match sqlite::authority(&state,initialize)? {
            sqlite::Authority::Fresh => sqlite::initialize_fresh(&owner)?,
            sqlite::Authority::Legacy => sqlite::migrate(&owner)?,
            sqlite::Authority::Sqlite => {}
        }
        let (snapshot,baseline)=sqlite::load(&owner)?;
        owner.snapshot=snapshot;
        owner.baseline=baseline;
        Ok(owner)
    }

    pub(super) fn authenticated_config_scope(&self,drive:&Drive)->Result<String>{
        self.workspace.require_exclusive_owner()?;self.verify_state_directory()?;
        ensure!(self.binding.drive_id==drive.drive_id&&self.binding.root_id==drive.root_id,"OneDrive authenticated scope changed");
        Ok(cloudsync_base::model::digest(&serde_json::to_vec(&("onedrive-authenticated-config-v1",&self.binding,&self.state_id))?))
    }
    fn verify_state_directory(&self)->Result<()> {
        self.workspace.verify()?;
        ensure!(directory_id(&self.workspace.state)?==self.state_id,
            "OneDrive state directory replaced");
        check_layout(&self.workspace.state,false).or_else(|e|{
            // New explicitly-authorized initialization has no authority yet.
            // Only the initializer checks fresh layout. Do not swallow a layout
            // error when either authority exists or when unknown entries exist.
            if sqlite::authority(&self.workspace.state,true).ok()==Some(sqlite::Authority::Fresh)
                && self.snapshot.is_none() && self.baseline.is_empty() {
                    check_layout(&self.workspace.state,true)
            }else{Err(e)}
        })
    }

    #[cfg(windows)]
    pub(super) fn native_replacement_scope(&self,drive:&Drive)->Result<String>{
        self.workspace.require_exclusive_owner()?;
        self.verify_state_directory()?;
        ensure!(self.binding.drive_id==drive.drive_id&&self.binding.root_id==drive.root_id,
            "OneDrive native replacement remote owner differs");
        let root=cloudsync_base::model::ordinary_directory_full_identity(&self.workspace.root)?;
        let state=cloudsync_base::model::ordinary_directory_full_identity(&self.workspace.state)?;
        Ok(cloudsync_base::model::digest(&serde_json::to_vec(&("onedrive-native-replacement-v1",root,state,&self.binding.drive_id,&self.binding.root_id))?))
    }

    /// One actual durable existing SQLite readback per committed batch, not
    /// one full baseline load per file; the returned proof is not fabricable
    /// by the native replacement caller.
    #[cfg(windows)]
    pub(super) fn native_projection_readback(&self,drive:&Drive)->Result<DurableNativeProjection>{
        let scope=self.native_replacement_scope(drive)?;
        let (snapshot,baseline)=sqlite::load(self)?;
        let snapshot=snapshot.context("OneDrive durable snapshot missing")?;
        validate(&self.binding.root_id,&snapshot,&baseline)?;
        let paths=snapshot.paths(&self.binding.root_id)?;
        Ok(DurableNativeProjection{scope,paths,baseline})
    }

    pub(super) fn commit(&mut self, snapshot: Snapshot, baseline: Baseline) -> Result<()> {
        validate(&self.binding.root_id, &snapshot, &baseline)?;
        sqlite::commit(self,&snapshot,&baseline)?;
        self.snapshot = Some(snapshot);
        self.baseline = baseline;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_binding_consumes_same_workspace_and_never_reopens_lock()->Result<()>{
        let d=tempfile::tempdir()?;
        let root=d.path().join("root");let state=d.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let w=Workspace::open(&root,&state)?;
        let drive=Drive::offline();
        let owner=State::open_owned(w,&drive,true)?;
        assert!(Workspace::open(&root,&state).is_err());
        assert!(owner.snapshot.is_none());drop(owner);
        let w=Workspace::open(&root,&state)?;
        let owner=State::open_owned(w,&drive,false)?;
        assert!(owner.snapshot.is_none());drop(owner);Ok(())
    }

    #[test]
    fn damaged_index_is_replaced_only_after_it_was_quarantined() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("onedrive-v1.last-good.json"), b"good").unwrap();
        let load = |p: &Path| Ok(fs::read(p)?);
        let damaged = || anyhow::anyhow!("damaged");

        let index = dir.path().join(INDEX);
        fs::write(&index, b"bad").unwrap();
        assert_eq!(restore_last_good(dir.path(), &index, damaged(), load).unwrap(), b"good");
        assert_eq!(fs::read(&index).unwrap(), b"good");

        // A directory can neither be quarantined nor be replaced.
        let blocked = dir.path().join("blocked.json");
        fs::create_dir(&blocked).unwrap();
        assert!(restore_last_good(dir.path(), &blocked, damaged(), load).is_err());
        assert!(blocked.is_dir());
    }

    #[test]
    fn dynamic_transform_entry_equality_validate_and_layout() -> Result<()> {
        let dir = tempfile::tempdir()?;
        fs::write(dir.path().join(INDEX), b"{}")?;
        fs::write(dir.path().join("explorer-processor-policy.json"), b"{}")?;
        fs::write(dir.path().join("explorer-split-policy-v2.json"), b"{}")?;
        check_layout(dir.path(), false)?;

        let local_entry = Entry {
            local_id: "id-1".into(),
            folder: false,
            hash: "a".repeat(64),
            size: 100,
            stored_codec: None,
            stored_size: None,
        };
        let baseline_entry = Entry {
            local_id: "id-1".into(),
            folder: false,
            hash: "a".repeat(64),
            size: 100,
            stored_codec: Some("zstd+crypt".into()),
            stored_size: Some(148),
        };
        assert_eq!(local_entry, baseline_entry);

        let item = super::super::Item {
            id: "r1".into(),
            parent_id: "root".into(),
            name: "doc.txt".into(),
            etag: "e1".into(),
            ctag: None,
            folder: false,
            size: 148,
            modified: 1,
            hashes: super::super::hashes::FileHashes::default(),
        };
        let snapshot = Snapshot {
            cursor: "cursor-1".into(),
            items: BTreeMap::from([(item.id.clone(), item)]),
            logical_names: BTreeMap::new(),
            review_base: BTreeMap::new(),
            resync_upload: false,
            retained_remote_missing: std::collections::BTreeSet::new(),
        };
        let baseline = BTreeMap::from([("doc.txt".into(), baseline_entry)]);
        validate("root", &snapshot, &baseline)?;
        Ok(())
    }

    #[test]
    fn exclusive_binding_survives_interrupted_first_pass() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("files");
        let state = dir.path().join("state");
        fs::create_dir(&root)?;
        let open = |init| State::bind(&root, &state, "a", "b", init);
        let first = open(true)?;
        assert!(open(false).is_err());
        drop(first);
        assert!(open(true).is_err());
        assert!(State::bind(&root, &state, "other", "b", false).is_err());
        assert!(State::bind(&root, &state, "a", "other", false).is_err());
        let original = dir.path().join("original");
        fs::rename(&root, &original)?;
        fs::create_dir(&root)?;
        assert!(open(false).is_err());
        fs::rename(&root, dir.path().join("replacement"))?;
        fs::rename(original, &root)?;
        let mut owner = open(false)?;
        assert!(owner.snapshot.is_none());
        let snap = |cursor: &str| Snapshot {
            cursor: cursor.to_owned(),
            items: BTreeMap::new(),
            resync_upload: false,
            retained_remote_missing: std::collections::BTreeSet::new(),
            review_base: std::collections::BTreeMap::new(),
            logical_names: std::collections::BTreeMap::new(),
        };
        owner.commit(snap("old"), Baseline::new())?;
        let mut bad = Baseline::new();
        bad.insert(
            "extra".into(),
            Entry {
                local_id: "test".into(),
                folder: true,
                hash: String::new(),
                size: 0,
                stored_codec: None,
                stored_size: None,
            },
        );
        assert!(owner.commit(snap("new"), bad).is_err());
        drop(owner);
        assert_eq!(open(false)?.snapshot.unwrap().cursor, "old");
        let file = state.join(sqlite::DB);
        let db=rusqlite::Connection::open(&file)?;
        db.execute("UPDATE snapshot SET cursor='new' WHERE singleton=1",[])?;
        drop(db);
        assert!(open(false).is_err());
        Ok(())
    }

    #[test]
    fn check_layout_allows_recovery_files_but_never_falls_back_from_sqlite() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("files");
        let state = dir.path().join("state");
        fs::create_dir(&root)?;
        let mut owner = State::bind(&root, &state, "drive-1", "root-1", true)?;
        let snap = Snapshot {
            cursor: "cursor-lkg".into(),
            items: BTreeMap::new(),
            logical_names: BTreeMap::new(),
            review_base: BTreeMap::new(),
            resync_upload: false,
            retained_remote_missing: std::collections::BTreeSet::new(),
        };
        owner.commit(snap.clone(), Baseline::new())?;
        // A subsequent generation must be durable in the SQL authority.
        let mut snap2 = snap;
        snap2.cursor = "cursor-lkg-2".into();
        owner.commit(snap2, Baseline::new())?;
        drop(owner);

        // Allowed recovery & preprocessor files must pass check_layout.
        fs::write(state.join("preprocessor-reconcile.json"), b"[]")?;
        fs::write(state.join("policy.reload"), b"1")?;
        fs::write(state.join("last-known-good-meta.json"), b"{}")?;
        fs::write(state.join("last-known-good-config.json"), b"{}")?;
        fs::create_dir(state.join("corrupt-quarantine-1"))?;
        fs::create_dir_all(state.join("work"))?;
        check_layout(&state, false)?;

        // Create a correctly checksummed old generation and independent LKG.
        // The current SQL index remains the sole authority even if damaged.
        let binding=Binding{root:root.canonicalize()?,local_id:directory_id(&root)?,
            drive_id:"drive-1".into(),root_id:"root-1".into()};
        let stale=Snapshot{cursor:"cursor-lkg".into(),items:BTreeMap::new(),
            logical_names:BTreeMap::new(),review_base:BTreeMap::new(),resync_upload:false,
            retained_remote_missing:Default::default()};
        let data=(&binding,Some(stale),Baseline::new());
        let bytes=serde_json::to_vec(&(checksum(&data)?,&data))?;
        fs::write(state.join(INDEX),&bytes)?;
        fs::write(state.join("onedrive-v1.last-good.json"),&bytes)?;
        assert_eq!(State::bind(&root,&state,"drive-1","root-1",false)?.snapshot.unwrap().cursor,"cursor-lkg-2");
        fs::write(state.join(sqlite::DB),b"not a SQLite database")?;
        assert!(State::bind(&root,&state,"drive-1","root-1",false).is_err());
        assert_eq!(fs::read(state.join(INDEX))?,bytes);
        assert_eq!(fs::read(state.join("onedrive-v1.last-good.json"))?,bytes);
        Ok(())
    }

    #[test]
    fn legacy_sqlite_migration_preserves_snapshot_and_is_idempotent() -> Result<()> {
        let dir=tempfile::tempdir()?;
        let root=dir.path().join("files");let state=dir.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        let binding=Binding{root:root.canonicalize()?,local_id:directory_id(&root)?,
            drive_id:"drive-1".into(),root_id:"root-1".into()};
        let remote=|id:&str,name:&str,size:u64,etag:&str| super::super::Item{
            id:id.into(),parent_id:"root-1".into(),name:name.into(),etag:etag.into(),
            ctag:None,folder:false,size,modified:1,hashes:Default::default()};
        let snapshot=Snapshot{cursor:"legacy-opaque".into(),
            items:BTreeMap::from([("r1".into(),remote("r1","a.txt",10,"e1")),
                ("r2".into(),remote("r2","b.txt",47,"e2"))]),
            logical_names:BTreeMap::new(),
            review_base:BTreeMap::from([("b.txt".into(),remote("r2","b.txt",45,"e1"))]),
            resync_upload:true,retained_remote_missing:std::collections::BTreeSet::from(["old.txt".into()])};
        let entry=|id:&str,size:u64,stored_size:Option<u64>|Entry{
            local_id:id.into(),folder:false,hash:"a".repeat(64),size,
            stored_codec:stored_size.map(|_|"zstd+crypt".into()),stored_size};
        let baseline=Baseline::from([("a.txt".into(),entry("a",10,None)),
            ("b.txt".into(),entry("b",20,Some(45))),("old.txt".into(),entry("old",3,None))]);
        let data=(&binding,Some(snapshot),baseline);
        let expected=checksum(&data)?;
        let bytes=serde_json::to_vec(&(&expected,&data))?;
        fs::write(state.join(INDEX),&bytes)?;
        for _ in 0..2{
            let owner=State::bind(&root,&state,"drive-1","root-1",false)?;
            assert_eq!(owner.snapshot.as_ref().unwrap().cursor,"legacy-opaque");
            assert!(owner.snapshot.as_ref().unwrap().resync_upload);
            assert_eq!(owner.baseline["b.txt"].stored_size,Some(45));
            assert_eq!(checksum(&(&owner.binding,&owner.snapshot,&owner.baseline))?,expected);
            assert_eq!(fs::read(state.join(INDEX))?,bytes);
            assert!(state.join(sqlite::DB).is_file());
        }
        Ok(())
    }
    #[test]
    fn corrupt_legacy_does_not_create_new_sqlite() -> Result<()> {
        let dir=tempfile::tempdir()?;
        let root=dir.path().join("files");let state=dir.path().join("state");
        fs::create_dir(&root)?;fs::create_dir(&state)?;
        fs::write(state.join(INDEX),b"invalid legacy")?;
        assert!(State::bind(&root,&state,"drive-1","root-1",false).is_err());
        assert!(!state.join(sqlite::DB).exists());
        assert_eq!(fs::read(state.join(INDEX))?,b"invalid legacy");
        Ok(())
    }

    #[test]
    fn refuses_nested_and_foreign_indexes_before_lock_creation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("files");
        let state = dir.path().join("state");
        fs::create_dir(&root)?;
        fs::create_dir(&state)?;
        fs::write(state.join("foreign.sqlite"), b"untouched")?;
        for p in [state.clone(), root.join("state"), dir.path().to_owned()] {
            assert!(State::bind(&root, &p, "a", "b", true).is_err());
        }
        assert!(!state.join("instance.lock").exists());
        assert!(!root.join("state").exists());
        Ok(())
    }
}

// Separate legacy-v1 migration boundary: even a usable LKG must not silently
// replace a damaged primary as part of an implicit format upgrade.
#[cfg(test)]
#[test]
fn damaged_legacy_migration_holds_primary_and_last_good() -> Result<()> {
    let t=tempfile::tempdir()?;
    let root=t.path().join("root");let state=t.path().join("state");
    fs::create_dir(&root)?;fs::create_dir(&state)?;
    let binding=Binding{root:root.canonicalize()?,local_id:directory_id(&root)?,
        drive_id:"drive-1".into(),root_id:"root-1".into()};
    let data=(binding,None::<Snapshot>,Baseline::new());
    let lkg=serde_json::to_vec(&(checksum(&data)?,&data))?;
    fs::write(state.join(INDEX),b"damaged legacy")?;
    fs::write(state.join("onedrive-v1.last-good.json"),&lkg)?;
    assert!(State::bind(&root,&state,"drive-1","root-1",false).is_err());
    assert!(!state.join(sqlite::DB).exists());
    assert_eq!(fs::read(state.join(INDEX))?,b"damaged legacy");
    assert_eq!(fs::read(state.join("onedrive-v1.last-good.json"))?,lkg);
    Ok(())
}
