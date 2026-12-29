//! Native Drive v3 storage and two-way synchronization of ordinary files.
use crate::{
    model::{Entry, Workspace},
    remote_store::Config,
};
use anyhow::{ensure, Context, Result};
use http::Client;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};
pub use store::Drive;
use sync::sync_once;

mod changes;
mod http;
mod index;
mod listing;
mod media;
mod store;
mod sync;
#[cfg(test)]
mod tests;
mod writes;

type Tree = BTreeMap<String, Item>;
const FOLDER: &str = "application/vnd.google-apps.folder";
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    id: String,
    name: String,
    mime_type: String,
    version: String,
    trashed: bool,
    #[serde(default)]
    parents: Vec<String>,
    #[serde(default)]
    size: Option<String>,
    #[serde(default)]
    sha256_checksum: Option<String>,
    #[serde(default)]
    md5_checksum: Option<String>,
    #[serde(default)]
    drive_id: Option<String>,
    #[serde(skip)]
    etag: Option<String>,
}
impl Item {
    fn folder(&self) -> bool {
        self.mime_type == FOLDER
    }
    fn unsupported(&self) -> bool {
        !self.folder() && self.mime_type.starts_with("application/vnd.google-apps.")
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Scope {
    root_id: String,
    drive_id: Option<String>,
}
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 256
        && id
            .bytes()
            .all(|v| v.is_ascii_alphanumeric() || matches!(v, b'-' | b'_'))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Record {
    local: Entry,
    remote: Item,
}

impl Item {
    // GET may include a transport validator not present in files.list.
    fn same(&self, other: &Self) -> bool {
        self.id == other.id
            && self.name == other.name
            && self.version == other.version
            && self.parents == other.parents
            && self.drive_id == other.drive_id
            && self.trashed == other.trashed
            && self.same_content(other)
    }
    fn same_content(&self, other: &Self) -> bool {
        self.mime_type == other.mime_type
            && self.size == other.size
            && self.sha256_checksum == other.sha256_checksum
            && self.md5_checksum == other.md5_checksum
    }
}

fn connect(config: &Config) -> Result<(Client, Scope, String)> {
    let client = Client::new(config)?;
    let account = client.account_id()?;
    let root = client.get(
        config
            .options
            .get("root_id")
            .context("missing Drive root")?,
    )?;
    let drive_id = config.options.get("drive_id").cloned();
    ensure!(
        root.folder() && !root.trashed && root.drive_id == drive_id,
        "Google Drive root is unavailable or belongs to another drive"
    );
    Ok((
        client,
        Scope {
            root_id: root.id,
            drive_id,
        },
        account,
    ))
}

/// Remote storage quota returned by Google Drive API v3 (`about.storageQuota`).
///
/// For personal My Drive accounts with a positive `limit`, `free_bytes` is
/// computed as `limit.saturating_sub(usage)` using total account `usage` (not
/// `usageInDrive`), so over-quota accounts report `free_bytes = Some(0)` and
/// always satisfy `free == total.saturating_sub(used)`.
///
/// For unlimited Google Workspace My Drive accounts (`limit` absent or `"0"`),
/// `total_bytes` and `free_bytes` are `None` while `used_bytes` reports
/// `storageQuota.usage` without fabricating a total.
///
/// For Shared Drives (`options.drive_id` configured), Google Drive's
/// `/drive/v3/about?fields=storageQuota` only reports the user's personal
/// My Drive quota, never the Shared Drive's quota; `is_shared_drive` is `true`
/// and all byte counts are `None`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuotaUsage {
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub drive_used_bytes: Option<u64>,
    pub trash_bytes: Option<u64>,
    pub is_shared_drive: bool,
}

/// Probe the selected folder and credentials without creating a test object.
pub fn test_connection(config: &Config) -> Result<()> {
    let (client, scope, _) = connect(config)?;
    client.check_listing(&scope)
}

/// Query remote storage quota via `GET /drive/v3/about?fields=storageQuota`.
pub fn storage_usage(config: &Config) -> Result<QuotaUsage> {
    let client = Client::new(config)?;
    let is_shared_drive = config.options.contains_key("drive_id");
    client.storage_usage(is_shared_drive)
}

impl Drive {
    /// A changes cursor only shortens the wait. The first pass after a restart
    /// always inventories both trees, including after a lost or invalid cursor.
    pub fn run(
        self,
        root: &Path,
        state: &Path,
        once: bool,
        interval: u64,
        delete_local: bool,
        delete_remote: bool,
    ) -> Result<()> {
        ensure!(
            (1..=86400).contains(&interval),
            "Google Drive interval must be 1..86400 seconds"
        );
        let Drive {
            client,
            scope,
            account,
        } = self;
        let w = Workspace::open(root, state)?;
        let stop = w.state.join("stop.request");
        let pause = w.state.join("pause.request");
        let wake = w.state.join("sync.request");
        let mut paused = false;
        let mut token = None;
        loop {
            w.verify()?;
            if stop.try_exists()? {
                std::fs::remove_file(&stop)?;
                ensure!(!once, "Google Drive sync stopped before the requested pass");
                return Ok(());
            }
            let active = crate::client::pause_active(&pause)?;
            ensure!(!once || !active, "Google Drive sync is paused");
            if paused != active {
                paused = active;
                println!(
                    "{}",
                    if active {
                        "SYNC PAUSED"
                    } else {
                        "SYNC RESUMED"
                    }
                );
            }
            if !paused {
                if !once {
                    crate::client::take_sync_request(&wake, false)?;
                    if interval > 5 && token.is_none() {
                        token = client.start_token(&scope).ok();
                    }
                }
                println!("SYNC START");
                let result = sync_once(&client, &w, &scope, &account, delete_local, delete_remote);
                match result {
                    Ok(()) => println!("SYNC OK"),
                    Err(e) if once => return Err(e),
                    Err(e) => eprintln!("SYNC ERROR: {e:#}"),
                }
            }
            if once {
                return Ok(());
            }
            let until = Instant::now() + Duration::from_secs(interval);
            let mut poll = Instant::now() + Duration::from_secs(5);
            while Instant::now() < until && !stop.try_exists()? && (paused || !wake.try_exists()?) {
                if crate::client::pause_active(&pause)? != paused {
                    break;
                }
                if !paused && Instant::now() >= poll {
                    if let Some(previous) = token.take() {
                        match client.changed(&scope, &previous) {
                            Ok((changed, next)) => {
                                token = Some(next);
                                if changed {
                                    break;
                                }
                            }
                            Err(e) => eprintln!(
                                "Google Drive changes unavailable, using scheduled scans: {e:#}"
                            ),
                        }
                    }
                    poll = Instant::now() + Duration::from_secs(5);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
}
