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
    kept TEXT NOT NULL,copy TEXT NOT NULL,done INTEGER NOT NULL);";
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

    /// Written before anything moves. `kept` is where the old version will be.
    pub(super) fn begin_replaced_version(&self, path: &str, old: &Entry, own: &OwnVersion, kept: &str) -> Result<Option<i64>> {
        let (version, in_history, copy) = match own {
            OwnVersion::NotAtStake => return Ok(None),
            OwnVersion::InHistory { version } => (*version, true, ""),
            OwnVersion::OnlyLocal { version, copy } => (*version, false, copy.as_str()),
        };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        self.db.execute("INSERT INTO wps_replaced_version(path,replaced_at,size,modified,hash,version,in_history,kept,copy,done)
            VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,0)",
            params![path, now, old.size, old.modified as i64, old.hash, version, in_history, kept, copy])?;
        Ok(Some(self.db.last_insert_rowid()))
    }

    /// Moves the file aside without overwriting, after checking its bytes.
    pub(super) fn keep_as_copy(&self, from: &Path, copy: &str, hash: &str, size: u64) -> Result<()> {
        self.retained_upload_root()?;
        let dest = self.w.path(copy)?;
        fs::create_dir_all(dest.parent().context("retained upload parent")?)?;
        let found = crate::ordinary_file::copy_checked(&mut fs::File::open(from)?, &mut std::io::sink(), size)?;
        ensure!(found.digest == hash && found.size == size, "the old version changed before it was kept");
        cloudsync_base::rename::rename_no_replace(from, &dest).with_context(|| format!("keep the old version as {copy}"))
    }

    /// The new version is in place. Gives the old one its visible name.
    pub(super) fn finish_replaced_version(&self, id: i64) -> Result<()> {
        let (path, size, hash, kept, copy): (String, u64, String, String, String) = self.db.query_row(
            "SELECT path,size,hash,kept,copy FROM wps_replaced_version WHERE id=?1", [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        stop_here(13)?;
        if !copy.is_empty() && kept != copy {
            let from = self.w.root.join(&kept);
            if from.exists() { self.keep_as_copy(&from, &copy, &hash, size)?; }
            ensure!(self.w.path(&copy)?.exists(), "the old version of {path} is not at {copy}");
        }
        self.db.execute("UPDATE wps_replaced_version SET done=1,kept=CASE WHEN copy='' THEN kept ELSE copy END WHERE id=?1", [id])?;
        if copy.is_empty() {
            Self::activity(&path, "replaced", crate::sync_protocol::ItemKind::File, size);
        } else {
            Self::activity(&copy, "conflict", crate::sync_protocol::ItemKind::File, size);
        }
        Ok(())
    }

    /// After a stop: either the replacement did not happen and its row goes,
    /// or it did and the row is finished. Runs before the local scan.
    pub(super) fn settle_replaced_versions(&mut self) -> Result<()> {
        let open: Vec<(i64, String, String, u64, String, String)> = {
            let mut rows = self.db.prepare("SELECT id,path,hash,size,kept,copy FROM wps_replaced_version WHERE done=0 ORDER BY id")?;
            let list = rows.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)))?;
            list.collect::<rusqlite::Result<_>>()?
        };
        for (id, path, hash, size, kept, copy) in open {
            let settled = (|| -> Result<()> {
                let target = self.w.path(&path)?;
                let aside = [&kept, &copy].into_iter().filter(|name| !name.is_empty())
                    .map(|name| self.w.root.join(name)).find(|file| file.exists());
                let replaced = match &aside {
                    // Moved directly to its copy, and the new version never
                    // arrived: undo, or the empty place looks like a deletion.
                    // An archive, in contrast, exists only once the new version
                    // was in place: then the user has deleted that one.
                    Some(file) if kept == copy && fs::symlink_metadata(&target).is_err() => {
                        cloudsync_base::rename::rename_no_replace(file, &target)?;
                        false
                    }
                    Some(_) => true,
                    None => kept.is_empty() && !self.w.inspect(&path, None, true).is_ok_and(|now| now.hash == hash && now.size == size),
                };
                if replaced { return self.finish_replaced_version(id) }
                self.db.execute("DELETE FROM wps_replaced_version WHERE id=?1", [id])?;
                Ok(())
            })();
            if let Err(error) = settled {
                eprintln!("WPS: the replaced version of {path} cannot be settled yet; all its files are kept: {error:#}");
            }
        }
        Ok(())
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
