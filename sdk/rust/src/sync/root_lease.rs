//! Retain the original directory and verify the path still names it.
//! A canonical path by itself survives replacement by an empty directory.
use super::*;

pub(super) struct RootLease {
    _directory: fs::File,
    identity: String,
}

impl RootLease {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Include FILE_LIST_DIRECTORY because an attributes-only handle
            // does not enforce delete sharing. FILE_SHARE_READ | FILE_SHARE_WRITE,
            // FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT.
            options
                .access_mode(0x81)
                .share_mode(3)
                .custom_flags(0x02200000);
        }
        let directory = options
            .open(path)
            .context("open WPS SDK local root identity")?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.is_dir() && path.canonicalize()? == path,
            "WPS SDK local root identity unavailable"
        );
        let identity = directory_id(&directory, &metadata)?;
        Ok(Self {
            _directory: directory,
            identity,
        })
    }

    pub(super) fn verify(&self, path: &Path) -> Result<()> {
        let current = Self::open(path)?;
        ensure!(
            current.identity == self.identity,
            "WPS SDK local root identity changed"
        );
        Ok(())
    }

    pub(super) fn bind(
        &self,
        db: &Connection,
        path: &Path,
        baseline: &BTreeMap<String, Baseline>,
    ) -> Result<()> {
        let key = digest(path.as_os_str().as_encoded_bytes());
        let tx = db.unchecked_transaction()?;
        let stored: Option<String> = tx
            .query_row(
                "SELECT value FROM sync_meta WHERE key='local_root_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(stored) = stored {
            ensure!(
                stored == key,
                "WPS SDK sync state belongs to a different local root"
            );
        } else {
            tx.execute("INSERT INTO sync_meta VALUES('local_root_v1',?1)", [key])?;
        }
        let saved: Option<String> = tx
            .query_row(
                "SELECT value FROM sync_meta WHERE key='local_root_id_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(saved) = saved {
            ensure!(
                saved == self.identity,
                "WPS SDK local root identity changed"
            );
        } else {
            // Legacy indexes have no directory ID. Do not auto-adopt an
            // empty replacement and propagate a mass deletion on upgrade.
            if !baseline.is_empty() {
                let mut found = false;
                for (relative, base) in baseline {
                    ensure!(valid_path(relative), "invalid WPS SDK baseline path");
                    let item = path.join(relative);
                    match fs::symlink_metadata(&item) {
                        Ok(m)
                            if ((m.is_file() && base.kind == "file")
                                || (m.is_dir() && base.kind == "dir"))
                                && item.canonicalize()? == item =>
                        {
                            found = true;
                            break;
                        }
                        Ok(_) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                ensure!(
                    found,
                    "WPS SDK legacy local root identity cannot be established; no tracked items remain"
                );
            }
            tx.execute(
                "INSERT INTO sync_meta VALUES('local_root_id_v1',?1)",
                [&self.identity],
            )?;
        }
        self.verify(path)?;
        tx.commit()?;
        Ok(())
    }
}

#[cfg(windows)]
fn directory_id(file: &fs::File, _: &fs::Metadata) -> Result<String> {
    let info = winapi_util::file::information(file)?;
    ensure!(
        info.file_attributes() & 0x400 == 0
            && info.volume_serial_number() != 0
            && info.file_index() != 0,
        "WPS SDK local root identity unavailable"
    );
    Ok(format!(
        "win:{}:{}",
        info.volume_serial_number(),
        info.file_index()
    ))
}

#[cfg(unix)]
fn directory_id(_: &fs::File, metadata: &fs::Metadata) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    ensure!(
        metadata.ino() != 0,
        "WPS SDK local root identity unavailable"
    );
    Ok(format!("unix:{}:{}", metadata.dev(), metadata.ino()))
}

#[cfg(not(any(unix, windows)))]
fn directory_id(_: &fs::File, _: &fs::Metadata) -> Result<String> {
    bail!("WPS SDK local root identity unavailable on this platform")
}
