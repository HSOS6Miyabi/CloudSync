//! A delta cursor is meaningful only together with the exact tree and the
//! reconciled local baseline. Replace all three in a single durable file.
use super::{delta::Snapshot, local::Entry, Drive};
use crate::model::{file_key, proposed_path, sync_dir, valid_hash, valid_path, Workspace};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{BufReader, BufWriter, Write},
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
        crate::model::ordinary_handle_identity(&file, false)?;
        crate::managed_local_security::locked_path_matches(&file, path)?;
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
            INDEX => present = true,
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
            && crate::extension_rules::bound_leaf(path.rsplit('/').next().unwrap_or(""),&prior.name,prior.folder)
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

/// Replace a damaged index by the last good copy, once the damaged one is safe.
fn restore_last_good<T>(
    state: &Path,
    primary: &Path,
    damaged: anyhow::Error,
    load: impl Fn(&Path) -> Result<T>,
) -> Result<T> {
    crate::db_recovery::quarantine_file(state, primary, false)
        .with_context(|| format!("{damaged:#}; original kept, it could not be backed up"))?;
    let backup = state.join("onedrive-v1.last-good.json");
    if !backup.is_file() {
        return Err(damaged);
    }
    let Ok(recovered) = load(&backup) else {
        return Err(damaged);
    };
    fs::copy(&backup, primary).context("restore the last good OneDrive index")?;
    crate::sync_protocol::emit_auto_repair(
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

    fn bind(
        root: &Path,
        state: &Path,
        drive_id: &str,
        root_id: &str,
        initialize: bool,
    ) -> Result<Self> {
        ordinary(root, true)?;
        let root = root.canonicalize()?;
        separate(&root, &proposed_path(state)?)?;
        if initialize {
            fs::create_dir_all(state)?;
        }
        ordinary(state, true)?;
        let state = state.canonicalize()?;
        separate(&root, &state)?;
        check_layout(&state, initialize)?;
        #[cfg(windows)]
        let _lease = crate::model::ordinary_directory_lease(&state)?;
        let workspace = Workspace::open(&root, &state)?;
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
        if initialize {
            // Establish ownership even if the first network pass is interrupted.
            owner.publish(None, &owner.baseline, true)?;
        } else {
            type Saved = (String, (Binding, Option<Snapshot>, Baseline));
            let load_and_verify = |p: &Path| -> Result<(Binding, Option<Snapshot>, Baseline)> {
                let file = open_state_file(p)?;
                let (digest, data): Saved =
                    serde_json::from_reader(BufReader::new(file)).context("invalid OneDrive index")?;
                ensure!(checksum(&data)? == digest, "damaged OneDrive index");
                let (saved, snapshot, baseline) = data;
                ensure!(
                    saved == owner.binding,
                    "OneDrive drive, remote folder or local root changed"
                );
                match &snapshot {
                    Some(s) => validate(root_id, s, &baseline)?,
                    None => ensure!(baseline.is_empty(), "OneDrive baseline lacks a cursor"),
                }
                Ok((saved, snapshot, baseline))
            };
            let primary = state.join(INDEX);
            let (_saved, snapshot, baseline) = match load_and_verify(&primary) {
                Ok(ok) => ok,
                Err(damaged) => restore_last_good(&state, &primary, damaged, load_and_verify)?,
            };
            owner.snapshot = snapshot;
            owner.baseline = baseline;
        }
        Ok(owner)
    }

    fn publish(
        &self,
        snapshot: Option<&Snapshot>,
        baseline: &Baseline,
        initialize: bool,
    ) -> Result<()> {
        let state = &self.workspace.state;
        self.workspace.verify()?;
        ensure!(
            directory_id(state)? == self.state_id,
            "OneDrive state directory replaced"
        );
        check_layout(state, initialize)?;
        let mut stage = tempfile::Builder::new().prefix(TEMP).tempfile_in(state)?;
        let data = (&self.binding, snapshot, baseline);
        // Single-pass JSON serialization: serialize once, hash the exact wire
        // bytes, then write the identical `(digest, data)` JSON array tuple.
        let payload = serde_json::to_vec(&data)?;
        let digest = crate::model::digest(&payload);
        let mut out = BufWriter::new(stage.as_file_mut());
        out.write_all(b"[")?;
        serde_json::to_writer(&mut out, &digest)?;
        out.write_all(b",")?;
        out.write_all(&payload)?;
        out.write_all(b"]")?;
        out.flush()?;
        drop(out);
        stage.as_file().sync_all()?;
        let dest = state.join(INDEX);
        if !initialize && self.snapshot.is_some() && dest.is_file() {
            let _ = fs::copy(&dest, state.join("onedrive-v1.last-good.json"));
        }
        if initialize {
            stage.persist_noclobber(dest)
        } else {
            stage.persist(dest)
        }
        .map_err(|e| e.error)?;
        sync_dir(state)
    }

    pub(super) fn commit(&mut self, snapshot: Snapshot, baseline: Baseline) -> Result<()> {
        validate(&self.binding.root_id, &snapshot, &baseline)?;
        self.publish(Some(&snapshot), &baseline, false)?;
        self.snapshot = Some(snapshot);
        self.baseline = baseline;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let file = state.join(INDEX);
        fs::write(&file, fs::read_to_string(&file)?.replace("old", "new"))?;
        assert!(open(false).is_err());
        Ok(())
    }

    #[test]
    fn check_layout_allows_recovery_files_and_restores_last_good_backup() -> Result<()> {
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
        // Write a second commit so `onedrive-v1.last-good.json` is populated.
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

        // Truncate primary index -> must auto-restore from `onedrive-v1.last-good.json`.
        fs::write(state.join(INDEX), b"{truncated")?;
        let recovered = State::bind(&root, &state, "drive-1", "root-1", false)?;
        assert_eq!(recovered.snapshot.unwrap().cursor, "cursor-lkg");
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
