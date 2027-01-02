//! The sync owner holds Workspace's instance locks. Local operations work on
//! ordinary files only. Never stream into a visible destination, and never
//! overwrite the path of a concurrent writer, including on rollback.
use super::validate_name;
use cloudsync_base::{
    model::{file_key, new_id, sync_dir, valid_path, WORK},
    rename::rename_no_replace,
    ordinary_file::copy_checked,
};
use anyhow::{ensure, Context, Result};
use cloudsync_transfer_io::file::Writer;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, File},
    io::{self, Seek, Write},
    path::{Path, PathBuf},
};

#[cfg(windows)]
const UNSUPPORTED_WINDOWS_ATTRS: u32 = 0x40 | 0x400 | 0x1000 | 0x40000 | 0x100000 | 0x400000;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Entry {
    pub(super) local_id: String,
    pub(super) folder: bool,
    pub(super) hash: String,
    pub(super) size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) stored_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) stored_size: Option<u64>,
}

// Ignore remote wire codec/size metadata when comparing freshly scanned local
// files against persisted baseline entries so transformed files never re-upload.
impl PartialEq for Entry {
    fn eq(&self, other: &Self) -> bool {
        self.local_id == other.local_id
            && self.folder == other.folder
            && self.hash == other.hash
            && self.size == other.size
    }
}
impl Eq for Entry {}

impl Entry {
    fn directory(path: &Path) -> Result<Self> {
        Ok(Self {
            local_id: directory_key(path)?,
            folder: true,
            hash: String::new(),
            size: 0,
            stored_codec: None,
            stored_size: None,
        })
    }

    fn read(file: &mut File, out: &mut impl Write) -> Result<Self> {
        file.rewind()?;
        let before = file.metadata()?;
        ensure!(before.is_file(), "expected ordinary file");
        let id = match copy_checked(file, out, before.len()) {
            Ok(id) => id,
            Err(error) => {
                if file.metadata().ok().is_some_and(|after| after.len() != before.len()
                    || after.modified().ok() != before.modified().ok()) {
                    return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
                }
                return Err(error);
            }
        };
        let after = file.metadata()?;
        if id.size != before.len() || after.len() != id.size || before.modified()? != after.modified()? {
            return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
        }
        #[cfg(windows)]
        let local_id = cloudsync_base::model::ordinary_handle_identity(file, false)?;
        #[cfg(not(windows))]
        let local_id = {
            let key = file_key(Path::new(""), &before);
            ensure!(!key.is_empty(), "cannot verify file identity");
            key
        };
        Ok(Self {
            local_id,
            folder: false,
            hash: id.digest,
            size: id.size,
            stored_codec: None,
            stored_size: None,
        })
    }
}

fn ordinary(path: &Path) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    ensure!(
        m.is_dir() || m.is_file(),
        "unsupported local item {}",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Device, reparse points (including junctions), offline, unpinned and recall-on-access.
        ensure!(
            m.file_attributes() & UNSUPPORTED_WINDOWS_ATTRS == 0,
            "OneDrive sync requires ordinary local files"
        );
    }
    Ok(m)
}

fn directory_key(path: &Path) -> Result<String> {
    let m = ordinary(path)?;
    ensure!(m.is_dir(), "expected directory {}", path.display());
    let key = file_key(path, &m);
    ensure!(!key.is_empty(), "cannot verify directory identity");
    Ok(key)
}

fn open_approved_hardlink(path: &Path) -> Result<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_NO_RECALL, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE};
        options
            .custom_flags(FILE_FLAG_OPEN_NO_RECALL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    let file = options.open(path)?;
    let m = file.metadata()?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink(),
        "expected approved hardlink regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & UNSUPPORTED_WINDOWS_ATTRS == 0,
            "OneDrive sync refuses reparse/offline hardlink"
        );
    }
    Ok(file)
}

fn read_file(path: &Path) -> Result<File> {
    ensure!(ordinary(path)?.is_file(), "expected regular file");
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
            FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_SHARE_DELETE,
        };
        options
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    let file = options.open(path)?;
    if cloudsync_base::model::history_handle_key(&file)?.1 > 1 {
        return Err(cloudsync_base::upload_source::UploadSourceError::Linked.into());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        cloudsync_base::model::ordinary_handle_identity(&file, false)?;
        ensure!(
            file.metadata()?.file_attributes() & UNSUPPORTED_WINDOWS_ATTRS == 0,
            "OneDrive sync requires ordinary local files"
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let m = file.metadata()?;
        ensure!(
            m.is_file() && m.nlink() == 1 && file_key(path, &m) == file_key(path, &ordinary(path)?),
            "linked or substituted local file"
        );
    }
    Ok(file)
}

// A named download can be open for a long time. Confirm that the name still
// denotes the file we wrote before moving the original out of the way.
fn verify_stage(stage: &tempfile::NamedTempFile) -> Result<()> {
    let opened = stage.as_file();
    #[cfg(windows)]
    {
        cloudsync_base::model::ordinary_handle_identity(opened, false)?;
        cloudsync_base::managed_local_security::locked_path_matches(opened, stage.path())?;
    }
    #[cfg(unix)]
    {
        let named = read_file(stage.path())?;
        ensure!(
            file_key(stage.path(), &opened.metadata()?)
                == file_key(stage.path(), &named.metadata()?),
            "download stage changed"
        );
    }
    #[cfg(not(any(windows, unix)))]
    anyhow::bail!("unsupported platform for stage verification");
    Ok(())
}

/// Single-pass streaming stage writer: writes downloaded bytes via IOCP
/// `Writer` while computing the exact logical BLAKE3 digest and byte count.
/// This stream receipt must match the independent pre-publish physical read;
/// no corrupted stage may replace the old visible file.
pub(super) struct StageWriter {
    inner: Writer,
    hasher: blake3::Hasher,
    size: u64,
}

impl StageWriter {
    fn new(file: &File) -> Result<Self> {
        Ok(Self {
            inner: Writer::new(file, 0)?,
            hasher: blake3::Hasher::new(),
            size: 0,
        })
    }
    fn finish(mut self) -> Result<(String, u64)> {
        self.inner.flush()?;
        Ok((self.hasher.finalize().to_hex().to_string(), self.size))
    }
}

impl Write for StageWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.size = self
            .size
            .checked_add(n as u64)
            .ok_or_else(|| io::Error::other("OneDrive stage size overflow"))?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

// Keep Windows parent directories pinned through child reads and moves.
struct Target {
    path: PathBuf,
    #[cfg(windows)]
    leases: Vec<File>,
}

impl Target {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            #[cfg(windows)]
            leases: Vec::new(),
        }
    }
    fn hold_directory(&mut self, workspace_root: &Path) -> Result<()> {
        if cloudsync_base::links::is_approved_junction(&self.path, workspace_root) {
            ensure!(
                fs::metadata(&self.path)?.is_dir(),
                "local approved junction target isn't a directory"
            );
            #[cfg(windows)]
            {
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
                };
                let lease = fs::OpenOptions::new()
                    .access_mode(0x0080) // FILE_READ_ATTRIBUTES
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                    .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                    .open(&self.path)?;
                self.leases.push(lease);
            }
            return Ok(());
        }
        ensure!(
            ordinary(&self.path)?.is_dir(),
            "local parent isn't a directory"
        );
        #[cfg(windows)]
        self.leases
            .push(cloudsync_base::model::ordinary_directory_lease(&self.path)?);
        Ok(())
    }
}

pub(super) struct Local {
    root: Target,
    work: Target,
    root_key: String,
    work_key: String,
}

impl Local {
    pub(super) fn root_path(&self) -> &Path {
        &self.root.path
    }
    pub(super) fn open(root: &Path) -> Result<Self> {
        let root_key = directory_key(root)?;
        let root_path = root.canonicalize()?;
        let mut root = Target::new(root_path.clone());
        root.hold_directory(&root_path)?;
        let mut work = Target::new(root.path.join(WORK));
        match fs::create_dir(&work.path) {
            Ok(()) => sync_dir(&root.path)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        work.hold_directory(&root_path)?;
        let work_key = directory_key(&work.path)?;
        let local = Self {
            root,
            work,
            root_key,
            work_key,
        };
        local.verify()?;
        Ok(local)
    }

    fn verify(&self) -> Result<()> {
        ensure!(
            directory_key(&self.root.path)? == self.root_key
                && directory_key(&self.work.path)? == self.work_key,
            "OneDrive local workspace changed"
        );
        Ok(())
    }

    fn target(&self, path: &str) -> Result<Target> {
        self.verify()?;
        ensure!(valid_path(path), "invalid local OneDrive path");
        let mut target = Target::new(self.root.path.clone());
        let mut parts = path.split('/').peekable();
        while let Some(part) = parts.next() {
            validate_name(part)?;
            target.path.push(part);
            if parts.peek().is_some() {
                target.hold_directory(&self.root.path)?;
            }
        }
        Ok(target)
    }

    #[cfg(test)]
    pub(super) fn scan(&self) -> Result<BTreeMap<String, Entry>> {
        self.scan_included(&cloudsync_base::exclusions::Rules::default())
    }

    pub(super) fn scan_included(
        &self,
        rules: &cloudsync_base::exclusions::Rules,
    ) -> Result<BTreeMap<String, Entry>> {
        let (entries, deferred) = self.scan_included_deferred(rules)?;
        if let Some((_, error)) = deferred.into_iter().next() { return Err(error.into()); }
        Ok(entries)
    }

    /// A denied/read-changing leaf is not an absent leaf. The sync planner
    /// consumes this separate set and guards structural actions accordingly.
    pub(super) fn scan_included_deferred(
        &self, rules: &cloudsync_base::exclusions::Rules,
    ) -> Result<(BTreeMap<String, Entry>, BTreeMap<String, cloudsync_base::upload_source::UploadSourceError>)> {
        self.scan_included_with_candidates(rules, |_,_|Ok(None))
    }

    pub(super) fn scan_included_with_candidates(
        &self, rules:&cloudsync_base::exclusions::Rules,
        mut qualify:impl FnMut(&str,&Path)->Result<Option<bool>>,
    )->Result<(BTreeMap<String,Entry>,BTreeMap<String,cloudsync_base::upload_source::UploadSourceError>)>{
        self.verify()?;
        let mut entries = BTreeMap::new();
        let mut deferred = BTreeMap::new();
        let mut pending = vec![String::new()];
        while let Some(parent) = pending.pop() {
            let dir = if parent.is_empty() {
                Target::new(self.root.path.clone())
            } else {
                let mut dir = self.target(&parent)?;
                dir.hold_directory(&self.root.path)?;
                dir
            };
            let mut names = HashSet::new();
            for child in fs::read_dir(&dir.path)? {
                let child = child?;
                let name = child
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("non-Unicode local file name"))?;
                if parent.is_empty() && name.eq_ignore_ascii_case(WORK) {
                    ensure!(
                        directory_key(&child.path())? == self.work_key,
                        "reserved work directory collision"
                    );
                    continue;
                }
                // Shell folder settings and Office lock files cannot be
                // published to OneDrive. Do not traverse directories or links
                // that happen to have one of these names.
                if (name.eq_ignore_ascii_case("desktop.ini") || name.starts_with("~$"))
                    && child.file_type()?.is_file()
                {
                    continue;
                }
                validate_name(&name)?;
                ensure!(
                    names.insert(name.to_lowercase()),
                    "OneDrive case collision at {}",
                    child.path().display()
                );
                let path = if parent.is_empty() {
                    name
                } else {
                    format!("{parent}/{name}")
                };
                ensure!(valid_path(&path), "invalid local path: {path}");
                let child_path = child.path();
                match qualify(&path,&child_path)? {
                    Some(true)=>continue,
                    Some(false)=>{
                        deferred.insert(path,cloudsync_base::upload_source::UploadSourceError::Unknown(
                            "native candidate ownership unqualified; retain".into()));
                        continue;
                    }
                    None=>{}
                }
                if rules.excludes(&path) {
                    continue;
                }
                let projection = match cloudsync_base::links::inspect_symlink_as_strm(&child_path, &path, &self.root.path) {
                    Ok(value) => value,
                    Err(error) if child.file_type().ok().is_some_and(|kind| kind.is_file()) => {
                        match cloudsync_base::upload_source::scan_deferred(&child_path, error.as_ref()) {
                            Some(waiting) => { deferred.insert(path, waiting); continue; }
                            None => return Err(error),
                        }
                    }
                    Err(error) => return Err(error),
                };
                if let Some((strm_rel, strm_bytes, strm_entry)) = projection {
                    if !rules.excludes(&strm_rel) {
                        ensure!(
                            !entries.contains_key(&strm_rel),
                            "OneDrive symlink projection collision at {strm_rel}"
                        );
                        entries.insert(
                            strm_rel,
                            Entry {
                                local_id: strm_entry.file_key,
                                folder: false,
                                hash: strm_entry.hash,
                                size: strm_bytes.len() as u64,
                                stored_codec: None,
                                stored_size: None,
                            },
                        );
                    }
                    continue;
                }
                let approved_junction = cloudsync_base::links::is_approved_junction(&child_path, &self.root.path);
                let approved_hardlink = !approved_junction && cloudsync_base::links::is_approved_hardlink(&child_path, &self.root.path);
                let is_dir = if approved_junction { true } else {
                    match ordinary(&child_path) {
                        Ok(metadata) => metadata.is_dir(),
                        Err(error) if child.file_type().ok().is_some_and(|kind| kind.is_file()) => {
                            match cloudsync_base::upload_source::scan_deferred(&child_path, error.as_ref()) {
                                Some(waiting) => { deferred.insert(path, waiting); continue; }
                                None => return Err(error),
                            }
                        }
                        Err(error) => return Err(error),
                    }
                };
                let entry = if is_dir {
                    pending.push(path.clone());
                    let m = fs::metadata(&child_path)?;
                    Entry {
                        local_id: file_key(&child_path, &m),
                        folder: true,
                        hash: String::new(),
                        size: 0,
                        stored_codec: None,
                        stored_size: None,
                    }
                } else {
                    let result = (|| -> Result<Entry> {
                        if approved_hardlink {
                            let file = open_approved_hardlink(&child_path).with_context(|| format!("open approved hardlink {path}"))?;
                            let m = file.metadata()?;
                            let mut reader = cloudsync_transfer_io::file::Reader::new(&file, 0)?;
                            let id = match copy_checked(&mut reader, &mut io::sink(), m.len()) {
                                Ok(id) => id,
                                Err(error) => {
                                    if file.metadata().ok().is_some_and(|after| after.len() != m.len()
                                        || after.modified().ok() != m.modified().ok()) {
                                        return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
                                    }
                                    return Err(error);
                                }
                            };
                            let after = file.metadata()?;
                            if id.size != m.len() || after.len() != id.size || after.modified()? != m.modified()? {
                                return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
                            }
                            Ok(Entry { local_id: file_key(&child_path, &m), folder: false, hash: id.digest,
                                size: id.size, stored_codec: None, stored_size: None })
                        } else {
                            let mut file = read_file(&child_path).with_context(|| format!("open {path}"))?;
                            Entry::read(&mut file, &mut io::sink())
                        }
                    })();
                    match result {
                        Ok(entry) => entry,
                        Err(error) => match cloudsync_base::upload_source::scan_deferred(&child_path, error.as_ref()) {
                            Some(waiting) => { deferred.insert(path, waiting); continue; }
                            None => return Err(error),
                        }
                    }
                };
                if !entry.folder && !approved_hardlink {
                    // The historic OneDrive key uses padded hexadecimal IDs;
                    // shared source admission exposes the legacy unpadded key.
                    #[cfg(windows)]
                    if let Some((volume, object)) = entry.local_id.split_once(':') {
                        if let (Ok(volume), Ok(object)) = (u64::from_str_radix(volume, 16), u64::from_str_radix(object, 16)) {
                            cloudsync_base::upload_source::scan_resolved(&child_path, &format!("{volume:x}:{object:x}"), entry.size);
                        }
                    }
                    #[cfg(not(windows))]
                    cloudsync_base::upload_source::scan_resolved(&child_path, &entry.local_id, entry.size);
                }
                entries.insert(path, entry);
            }
        }
        self.verify()?;
        Ok((entries, deferred))
    }

    pub(super) fn directory(&self, path: &str) -> Result<Entry> {
        Entry::directory(&self.target(path)?.path)
    }

    pub(super) fn mkdir(&self, path: &str) -> Result<Entry> {
        let dest = self.target(path)?;
        fs::create_dir(&dest.path)?;
        sync_dir(dest.path.parent().context("missing parent")?)?;
        Entry::directory(&dest.path)
    }

    pub(super) fn verify_file(&self, path: &str, expected: &Entry) -> Result<()> {
        if let Some((_, bytes, strm_entry)) =
            cloudsync_base::links::read_symlink_strm_for_rel(&self.root.path, path)?
        {
            let actual = Entry {
                local_id: strm_entry.file_key,
                folder: false,
                hash: strm_entry.hash,
                size: bytes.len() as u64,
                stored_codec: None,
                stored_size: None,
            };
            ensure!(actual == *expected, "local symlink projection changed: {path}");
            return Ok(());
        }
        let source = self.target(path)?;
        let mut file = if cloudsync_base::links::is_approved_hardlink(&source.path, &self.root.path) {
            open_approved_hardlink(&source.path)?
        } else {
            read_file(&source.path)?
        };
        ensure!(
            Entry::read(&mut file, &mut io::sink())? == *expected,
            "local file changed: {path}"
        );
        Ok(())
    }

    pub(super) fn stage(&self, path: &str, expected: &Entry) -> Result<super::upload::UploadSource> {
        ensure!(!expected.folder && expected.hash.len() == 64 && expected.hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid OneDrive upload intent");
        if let Some((_, bytes, strm_entry)) =
            cloudsync_base::links::read_symlink_strm_for_rel(&self.root.path, path)?
        {
            let actual = Entry {
                local_id: strm_entry.file_key,
                folder: false,
                hash: strm_entry.hash,
                size: bytes.len() as u64,
                stored_codec: None,
                stored_size: None,
            };
            ensure!(actual == *expected, "upload symlink projection changed: {path}");
            ensure!(bytes.len() <= 64 * 1024, "generated link projection exceeds 64 KiB");
            return Ok(super::upload::UploadSource::from_projection(bytes::Bytes::from(bytes)));
        }
        let source = self.target(path)?;
        let held = cloudsync_base::upload_source::StableUploadSource::open_workspace(
            &source.path, &self.root.path, cloudsync_base::upload_source::WorkspaceSourcePolicy {
                resident_cloud: false, approved_hardlinks: true,
            })?;
        // The old OneDrive index used zero-padded hex volume/file ID whereas
        // the shared legacy key is unpadded. Compare the same numeric identity.
        #[cfg(windows)]
        let same_key = {
            fn parse(key: &str) -> Option<(u64, u64)> {
                let (volume, object) = key.split_once(':')?;
                Some((u64::from_str_radix(volume, 16).ok()?, u64::from_str_radix(object, 16).ok()?))
            }
            parse(held.legacy_file_key()).is_some_and(|key| Some(key) == parse(&expected.local_id))
        };
        #[cfg(not(windows))]
        let same_key = held.legacy_file_key() == expected.local_id;
        ensure!(!expected.folder && same_key && held.len() == expected.size,
            "upload source identity changed: {path}");
        // The real transmitted BLAKE3 (or SDK plaintext stream digest) proves
        // scanned content at final commit. No duplicate preflight full hash.
        held.verify_unchanged()?;
        Ok(super::upload::UploadSource::from_stable(held, expected.hash.clone()))
    }

    fn stage_entry(file: &mut File, hash: String, size: u64) -> Result<Entry> {
        let entry = Entry::read(file, &mut io::sink())?;
        ensure!(entry.hash == hash && entry.size == size,
            "OneDrive download stage bytes differ from actual delivered stream before publish");
        Ok(entry)
    }

    pub(super) fn receive(
        &self,
        path: &str,
        expected: Option<&Entry>,
        modified: Option<i64>,
        download: impl FnOnce(&mut StageWriter) -> Result<()>,
    ) -> Result<Entry> {
        ensure!(
            !expected.is_some_and(|e| e.folder),
            "cannot replace directory with file"
        );
        self.target(path)?;
        let mut stage = tempfile::NamedTempFile::new_in(&self.work.path)?;
        let (hash, size) = {
            let mut writer = StageWriter::new(stage.as_file())?;
            download(&mut writer)?;
            writer.finish()?
        };
        cloudsync_transfer_io::file::sync(stage.as_file())?;
        if let Some(mtime) = modified.and_then(super::unix_to_system_time) {
            stage
                .as_file()
                .set_modified(mtime)
                .context("restore OneDrive local modification time")?;
        }
        // Compare the independent actual staged bytes with the stream receipt
        // BEFORE retiring the prior visible file. The later visible readback
        // remains mandatory across publication.
        let entry = Self::stage_entry(stage.as_file_mut(), hash, size)?;
        // Recheck all local preconditions after network I/O.
        let dest = self.target(path)?;
        verify_stage(&stage)?;
        let archive = expected.map(|old| self.archive(path, old)).transpose()?;
        if let Err(e) = stage.persist_noclobber(&dest.path) {
            if let (Some(old), Some(archive)) = (expected, &archive) {
                move_file(&archive.path, &dest.path, old).with_context(|| {
                    format!(
                        "publication failed, original retained at {}",
                        archive.path.display()
                    )
                })?;
            }
            return Err(e.error.into());
        }
        sync_dir(dest.path.parent().context("missing parent")?)?;
        ensure!(
            Entry::read(&mut read_file(&dest.path)?, &mut io::sink())? == entry,
            "published file changed"
        );
        Ok(entry)
    }

    /// Download once into a verified stage, preserve the divergent local file
    /// at `conflict_path`, and atomically publish the downloaded file to `path`.
    /// If the downloaded bytes match `expected.hash`, skip both rename and replace.
    pub(super) fn receive_conflict(
        &self,
        path: &str,
        expected: &Entry,
        conflict_path: &str,
        modified: Option<i64>,
        download: impl FnOnce(&mut StageWriter) -> Result<()>,
    ) -> Result<Entry> {
        ensure!(!expected.folder, "cannot replace directory with file");
        self.target(path)?;
        self.target(conflict_path)?;
        let mut stage = tempfile::NamedTempFile::new_in(&self.work.path)?;
        let (hash, size) = {
            let mut writer = StageWriter::new(stage.as_file())?;
            download(&mut writer)?;
            writer.finish()?
        };
        cloudsync_transfer_io::file::sync(stage.as_file())?;
        if let Some(mtime) = modified.and_then(super::unix_to_system_time) {
            stage
                .as_file()
                .set_modified(mtime)
                .context("restore OneDrive local modification time")?;
        }
        let entry = Self::stage_entry(stage.as_file_mut(), hash, size)?;
        if entry.hash == expected.hash && entry.size == expected.size {
            return Ok(expected.clone());
        }
        let dest = self.target(path)?;
        let conflict = self.target(conflict_path)?;
        verify_stage(&stage)?;
        move_file(&dest.path, &conflict.path, expected)?;
        if let Err(e) = stage.persist_noclobber(&dest.path) {
            move_file(&conflict.path, &dest.path, expected).with_context(|| {
                format!(
                    "conflict publication failed, local copy retained at {}",
                    conflict.path.display()
                )
            })?;
            return Err(e.error.into());
        }
        sync_dir(dest.path.parent().context("missing parent")?)?;
        ensure!(
            Entry::read(&mut read_file(&dest.path)?, &mut io::sink())? == entry,
            "published conflict file changed"
        );
        cloudsync_base::platform::publish_file_feedback(&conflict.path, cloudsync_base::platform::FileFeedback::Conflict);
        cloudsync_base::platform::refresh_file(&conflict.path);
        Ok(entry)
    }

    fn archive(&self, path: &str, expected: &Entry) -> Result<Target> {
        let source = self.target(path)?;
        let mut dest = Target::new(
            self.work
                .path
                .join(format!("onedrive-previous-{}", new_id())),
        );
        // Preserve the relative path so every retained version can be identified
        // independently of the index, including after a crash.
        for part in path.split('/') {
            fs::create_dir(&dest.path)?;
            dest.hold_directory(&self.root.path)?;
            sync_dir(dest.path.parent().context("missing archive parent")?)?;
            dest.path.push(part);
        }
        if expected.folder {
            ensure!(
                *expected == Entry::directory(&source.path)?,
                "directory identity changed"
            );
            require_empty(&source.path)?;
            rename_no_replace(&source.path, &dest.path)?;
            if let Err(e) = require_empty(&dest.path) {
                rename_no_replace(&dest.path, &source.path).with_context(|| {
                    format!("folder changed, retained at {}", dest.path.display())
                })?;
                return Err(e);
            }
        } else {
            move_file(&source.path, &dest.path, expected)?;
        }
        Ok(dest)
    }

    pub(super) fn retire(&self, path: &str, expected: &Entry) -> Result<()> {
        self.archive(path, expected)?;
        Ok(())
    }

    pub(super) fn rename(&self, from: &str, to: &str, expected: &Entry) -> Result<()> {
        let source = self.target(from)?;
        let dest = self.target(to)?;
        move_file(&source.path, &dest.path, expected)
    }
}

fn require_empty(path: &Path) -> Result<()> {
    ensure!(
        ordinary(path)?.is_dir() && fs::read_dir(path)?.next().transpose()?.is_none(),
        "can retire only an empty directory"
    );
    Ok(())
}

fn move_file(from: &Path, to: &Path, expected: &Entry) -> Result<()> {
    ensure!(!expected.folder, "expected file to move");
    #[cfg(windows)]
    let mut file = {
        use std::os::windows::fs::MetadataExt;
        let f = cloudsync_base::managed_local_security::open_move_locked(from, false)?;
        ensure!(
            f.metadata()?.file_attributes() & UNSUPPORTED_WINDOWS_ATTRS == 0,
            "OneDrive sync requires ordinary local files"
        );
        f
    };
    #[cfg(not(windows))]
    let mut file = read_file(from)?;
    ensure!(
        Entry::read(&mut file, &mut io::sink())? == *expected,
        "local file changed before move"
    );
    #[cfg(windows)]
    {
        cloudsync_base::managed_local_security::rename_locked(&file, to)?;
        sync_dir(from.parent().context("missing move source parent")?)?;
        sync_dir(to.parent().context("missing move destination parent")?)?;
    }
    #[cfg(not(windows))]
    {
        ensure!(
            file_key(from, &file.metadata()?) == file_key(from, &ordinary(from)?),
            "move source changed"
        );
        rename_no_replace(from, to)?;
        if !matches!(read_file(to).and_then(|mut f| Entry::read(&mut f, &mut io::sink())), Ok(e) if e == *expected)
        {
            rename_no_replace(to, from).context("changed file could not be restored")?;
            anyhow::bail!("file changed during move");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;


    #[test]
    fn strma_stage_preserves_native_link_text() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        fs::create_dir(&root)?;
        let target = dir.path().join("电影 %20%2F");
        fs::write(&target, b"external target")?;
        let link = root.join("video");
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(&target, &link).context("creating a symbolic link needs Windows developer mode or an administrator")?;
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link)?;
        let name = "video.strma";
        let local = Local::open(&root)?;
        let entries = local.scan()?;
        local.verify_file(name, &entries[name])?;
        let stage = local.stage(name, &entries[name])?;
        assert_eq!(stage.projection().unwrap(), format!("{}\n", target.display()).as_bytes());
        Ok(())
    }

    #[test]
    fn a_file_with_a_foreign_hard_link_is_deferred_not_absent() -> Result<()> {
        let (dir, outside) = (tempfile::tempdir()?, tempfile::tempdir()?);
        let local = Local::open(dir.path())?;
        fs::write(dir.path().join("healthy.bin"), b"healthy")?;
        fs::write(dir.path().join("linked.bin"), b"linked")?;
        fs::hard_link(dir.path().join("linked.bin"), outside.path().join("link"))?;
        let (entries, deferred) = local.scan_included_deferred(&cloudsync_base::exclusions::Rules::default())?;
        assert!(entries.contains_key("healthy.bin") && !entries.contains_key("linked.bin"));
        assert!(matches!(deferred.get("linked.bin"), Some(cloudsync_base::upload_source::UploadSourceError::Linked)));
        fs::remove_file(outside.path().join("link"))?;
        assert!(local.scan()?.contains_key("linked.bin"));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn occupied_scan_leaf_is_explicitly_deferred_not_absent() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir()?;
        let local = Local::open(dir.path())?;
        fs::write(dir.path().join("healthy.bin"), b"healthy")?;
        let occupied = dir.path().join("occupied.bin");
        fs::write(&occupied, b"occupied")?;
        let lock = fs::OpenOptions::new().read(true).share_mode(0).open(&occupied)?;
        let (entries, deferred) = local.scan_included_deferred(&cloudsync_base::exclusions::Rules::default())?;
        assert!(entries.contains_key("healthy.bin"));
        assert!(!entries.contains_key("occupied.bin"));
        assert!(matches!(deferred.get("occupied.bin"), Some(cloudsync_base::upload_source::UploadSourceError::Busy)));
        drop(lock);
        assert!(local.scan()?.contains_key("occupied.bin"));
        Ok(())
    }

    #[test]
    fn round_trip_retains_previous_versions_with_original_paths() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let local = Local::open(dir.path())?;
        local.mkdir("docs")?;
        let mtime = super::super::parse_rfc3339("2024-06-15T12:30:45Z")?;
        let first = local.receive("docs/文档", None, Some(mtime), |f| {
            Ok(f.write_all(b"first")?)
        })?;
        assert_eq!(
            super::super::system_time_to_unix(
                fs::metadata(dir.path().join("docs/文档"))?.modified()?
            ),
            Some(mtime)
        );
        assert_eq!(first.hash, blake3::hash(b"first").to_hex().to_string());
        let staged = local.stage("docs/文档", &first)?;
        assert_eq!(
            super::super::system_time_to_unix(staged.metadata()?.modified()?),
            Some(mtime)
        );
        let second = local.receive("docs/文档", Some(&first), None, |f| {
            Ok(f.write_all(b"next")?)
        })?;
        assert!(staged.reader_at(0).is_err(), "replaced source must defer instead of retaining a copy");
        assert!(local.stage("docs/文档", &first).is_err());
        assert!(local.retire("docs", &local.directory("docs")?).is_err());
        local.rename("docs/文档", "docs/report", &second)?;
        assert_eq!(local.scan()?["docs/report"], second);
        local.retire("docs/report", &second)?;
        local.retire("docs", &local.directory("docs")?)?;
        assert!(local.scan()?.is_empty());
        let mut retained = Vec::new();
        for archive in fs::read_dir(dir.path().join(WORK))? {
            let path = archive?.path();
            for name in ["docs/文档", "docs/report"] {
                if path.join(name).is_file() {
                    retained.push((name, fs::read(path.join(name))?));
                }
            }
        }
        retained.sort();
        assert_eq!(
            retained,
            vec![
                ("docs/report", b"next".to_vec()),
                ("docs/文档", b"first".to_vec())
            ]
        );
        Ok(())
    }

    #[test]
    fn download_failure_or_concurrent_change_preserves_local_writer() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let local = Local::open(dir.path())?;
        let path = dir.path().join("a");
        let old = local.receive("a", None, None, |f| Ok(f.write_all(b"old")?))?;
        assert!(local
            .receive("a", Some(&old), None, |f| {
                f.write_all(b"truncated")?;
                anyhow::bail!("synthetic connection failure")
            })
            .is_err());
        assert_eq!(fs::read(&path)?, b"old");
        assert!(local
            .receive("a", Some(&old), None, |f| {
                fs::write(&path, b"new")?;
                Ok(f.write_all(b"other side")?)
            })
            .is_err());
        assert!(local.receive("a", None, None, |_| Ok(())).is_err());
        assert!(local.retire("a", &old).is_err());
        let empty = local.receive("b", None, None, |_| Ok(()))?;
        assert!(local.rename("b", "a", &empty).is_err());
        assert_eq!(fs::read(&path)?, b"new");
        assert_eq!(fs::read(dir.path().join("b"))?, b"");
        Ok(())
    }

    #[test]
    fn cannot_escape_workspace_or_sync_linked_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let local = Local::open(dir.path())?;
        for path in [
            "../a",
            "/a",
            "a\\b",
            "x/..",
            ".cloudsync-work/secret",
            "X:stream",
        ] {
            assert!(local
                .receive(path, None, None, |_| panic!("download started for unsafe path"))
                .is_err());
        }
        let outside = tempfile::tempdir_in(dir.path().parent().unwrap())?;
        fs::write(outside.path().join("secret"), b"private")?;
        fs::hard_link(outside.path().join("secret"), dir.path().join("alias"))?;
        assert!(local.scan().is_err());
        assert_eq!(fs::read(outside.path().join("secret"))?, b"private");
        Ok(())
    }

    #[test]
    fn rejects_extended_windows_reserved_names_and_verifies_without_staging() -> Result<()> {
        for bad in [
            "CON .txt",
            "NUL  .log",
            "COM0",
            "COM0.txt",
            "LPT0",
            "LPT0.dat",
            "COM1 .txt",
            "COM¹",
            "COM².txt",
            "LPT³.log",
            "CLOCK$",
            "CLOCK$.txt",
        ] {
            assert!(validate_name(bad).is_err(), "should reject {bad:?}");
        }
        for good in ["console.txt", "com10.txt", "nul_backup.txt", "clock.txt"] {
            assert!(validate_name(good).is_ok(), "should accept {good:?}");
        }
        let dir = tempfile::tempdir()?;
        let local = Local::open(dir.path())?;
        let entry = local.receive("doc.txt", None, None, |f| Ok(f.write_all(b"payload")?))?;
        let work_before = fs::read_dir(dir.path().join(WORK))?.count();
        local.verify_file("doc.txt", &entry)?;
        assert_eq!(fs::read_dir(dir.path().join(WORK))?.count(), work_before);

        // Identical conflict fast path leaves no conflict file behind.
        let same = local.receive_conflict("doc.txt", &entry, "doc (conflict).txt", None, |f| {
            Ok(f.write_all(b"payload")?)
        })?;
        assert_eq!(same, entry);
        assert!(!dir.path().join("doc (conflict).txt").exists());

        // Divergent conflict preserves local bytes at conflict_path and publishes new bytes.
        let updated =
            local.receive_conflict("doc.txt", &entry, "doc (conflict).txt", None, |f| {
                Ok(f.write_all(b"remote")?)
            })?;
        assert_eq!(fs::read(dir.path().join("doc (conflict).txt"))?, b"payload");
        assert_eq!(fs::read(dir.path().join("doc.txt"))?, b"remote");
        assert_eq!(updated.size, 6);

        // Case-only rename on Windows/Unix preserves content cleanly.
        local.rename("doc.txt", "Doc.txt", &updated)?;
        assert_eq!(local.scan()?["Doc.txt"].hash, updated.hash);
        Ok(())
    }

    #[test]
    fn receive_stream_digest_rejects_actual_same_size_stage_tampering_before_publication() -> Result<()> {
        use std::cell::Cell;
        for mode in ["fresh","replace","conflict"] {
            let dir = tempfile::tempdir()?;
            let local = Local::open(dir.path())?;
            let work_dir = dir.path().join(WORK);
            let old=if mode!="fresh" {Some(local.receive("tampered.bin",None,None,|w|Ok(w.write_all(b"original")?))?)}else{None};
            let foreign=work_dir.join("foreign-unowned-sentinel");fs::write(&foreign,b"foreign retained")?;
            let foreign_before=Entry::read(&mut read_file(&foreign)?,&mut io::sink())?;
            let changed=Cell::new(false);
            let download=|writer:&mut StageWriter|->Result<()> {
                let original=b"authentic-payload-1234";let corrupt=b"CORRUPTED-payload-1234";
                assert_eq!(original.len(),corrupt.len());
                writer.write_all(original)?;writer.flush()?;
                let stages:Vec<_>=fs::read_dir(&work_dir)?.filter_map(|e|e.ok()).map(|e|e.path())
                    .filter(|p|p.metadata().is_ok_and(|m|m.is_file()&&m.len()==original.len() as u64)).collect();
                ensure!(stages.len()==1,"exact active fixture stage absent or ambiguous");
                let mut f=fs::OpenOptions::new().write(true).open(&stages[0])?;
                f.write_all(corrupt)?;f.sync_all()?;changed.set(true);Ok(())
            };
            let err=if mode=="conflict"{local.receive_conflict("tampered.bin",old.as_ref().unwrap(),"conflict.bin",None,download)}
                else{local.receive("tampered.bin",old.as_ref(),None,download)};
            assert!(changed.get(),"fixture must really mutate the actual same-size stage, not merely fail to open it");
            let error=err.err().context("mutated stage accepted")?;
            assert!(format!("{error:#}").contains("download stage bytes differ"));
            let target=dir.path().join("tampered.bin");
            if let Some(old)=old {
                assert_eq!(fs::read(&target)?,b"original");
                assert_eq!(Entry::read(&mut read_file(&target)?,&mut io::sink())?,old);
            }else{assert!(!target.exists(),"mutated unpublished stage must not become visible");}
            assert!(!dir.path().join("conflict.bin").exists(),"old visible bytes must not move into conflict storage");
            assert_eq!(Entry::read(&mut read_file(&foreign)?,&mut io::sink())?,foreign_before,"unowned evidence must be retained");
            assert!(!fs::read_dir(&work_dir)?.filter_map(|e|e.ok()).any(|e|e.file_name().to_string_lossy().starts_with("onedrive-previous-")),
                "no prior content may be retired after a failed physical stage proof");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlink_substitution_and_case_collisions() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let local = Local::open(dir.path())?;
        local.mkdir("docs")?;
        assert!(local
            .receive("docs/a", None, None, |_| {
                fs::remove_dir(dir.path().join("docs"))?;
                std::os::unix::fs::symlink(outside.path(), dir.path().join("docs"))?;
                Ok(())
            })
            .is_err());
        assert!(!outside.path().join("a").exists());
        // A link out of the root is listed as `.strma` text; its target is never read.
        fs::write(outside.path().join("private"), b"outside")?;
        assert_eq!(local.scan()?.into_keys().collect::<Vec<_>>(), ["docs.strma"]);
        fs::remove_file(dir.path().join("docs"))?;
        fs::write(dir.path().join("a"), b"one")?;
        if !dir.path().join("A").exists() {
            fs::write(dir.path().join("A"), b"two")?;
            assert!(local.scan().is_err());
        }
        Ok(())
    }
}
