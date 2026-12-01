//! Repository-wide writer ownership for snapshot publication and maintenance.
use super::{local_path, Config, Store};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{fs::{self, File, OpenOptions}, time::{Duration, SystemTime, UNIX_EPOCH}};

const DIRECTORY: &str = "cloudsync/write-lock";
const OWNER: &str = "cloudsync/write-lock/owner.json";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriterInfo {
    pub version: u32,
    pub owner: String,
    pub backend: String,
    pub purpose: String,
    pub created_unix_seconds: u64,
}
#[derive(Debug, Serialize)]
pub struct WriterStatus {
    pub locked: bool,
    pub owner: Option<WriterInfo>,
}
struct LocalLock(File);
impl Drop for LocalLock {
    fn drop(&mut self) { let _ = fs2::FileExt::unlock(&self.0); }
}
fn local_lock(store: &Store) -> Result<Option<LocalLock>> {
    let Store::Local(root) = store else { return Ok(None) };
    let path = local_path(root, "cloudsync/writer.lock")?;
    if let Ok(metadata) = fs::symlink_metadata(&path) {
        ensure!(metadata.is_file() && !metadata.file_type().is_symlink(), "invalid repository writer lock");
    }
    let file = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
    fs2::FileExt::try_lock_exclusive(&file).context("another local repository writer is active")?;
    Ok(Some(LocalLock(file)))
}
fn object_store(store: &Store) -> bool {
    matches!(store, Store::Remote { op, .. } if op.info().scheme() == opendal::Scheme::S3)
}
fn read_owner(store: &Store) -> Result<Option<WriterInfo>> {
    let Some(metadata) = store.stat(OWNER)? else { return Ok(None) };
    ensure!(metadata.file && metadata.size <= 8192, "invalid repository lock record");
    let owner: WriterInfo = serde_json::from_slice(&store.read_all(OWNER)?)?;
    ensure!(owner.version == 1 && uuid::Uuid::parse_str(&owner.owner).is_ok(), "unsupported repository lock record");
    Ok(Some(owner))
}
pub fn writer_status(store: &Store) -> Result<WriterStatus> {
    let owner = read_owner(store)?;
    let locked = if object_store(store) { owner.is_some() } else { store.stat(DIRECTORY)?.is_some() };
    Ok(WriterStatus { locked, owner })
}
fn webdav_collection(config: &Config) -> Result<bool> {
    let mut options = config.options.clone();
    for (key, variable) in &config.credentials {
        options.insert(key.clone(), std::env::var(variable).with_context(|| format!("missing credential environment variable {variable}"))?);
    }
    let mut url = reqwest::Url::parse(options.get("endpoint").context("WebDAV endpoint required")?)?;
    ensure!(matches!(url.scheme(), "http" | "https") && url.username().is_empty() && url.password().is_none() && url.query().is_none() && url.fragment().is_none(), "invalid WebDAV endpoint");
    {
        let mut segments = url.path_segments_mut().map_err(|_| anyhow::anyhow!("invalid WebDAV endpoint path"))?;
        segments.pop_if_empty();
        for part in options.get("root").map_or("/", String::as_str).split('/').filter(|part| !part.is_empty()) {
            ensure!(part != "." && part != "..", "invalid WebDAV root");
            segments.push(part);
        }
        for part in DIRECTORY.split('/') { segments.push(part); }
        segments.push("");
    }
    let client = reqwest::blocking::Client::builder().connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(120)).redirect(reqwest::redirect::Policy::none()).build()?;
    let mut request = client.request(reqwest::Method::from_bytes(b"MKCOL")?, url).header(reqwest::header::CONTENT_LENGTH, 0);
    if let Some(token) = options.get("token").filter(|value| !value.is_empty()) {
        request = request.bearer_auth(token);
    } else if let Some(username) = options.get("username") {
        request = request.basic_auth(username, options.get("password"));
    }
    let status = request.send()?.status();
    match status {
        reqwest::StatusCode::CREATED => Ok(true),
        reqwest::StatusCode::METHOD_NOT_ALLOWED => Ok(false),
        _ => bail!("WebDAV exclusive collection creation returned HTTP {status}"),
    }
}
fn claim_directory(config: &Config, store: &Store) -> Result<bool> {
    match store {
        Store::Local(root) => match fs::create_dir(local_path(root, DIRECTORY)?) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error.into()),
        },
        Store::Sftp(remote) => match remote.session.mkdir(&remote.path(DIRECTORY), 0o700) {
            Ok(()) => Ok(true),
            Err(error) => if store.stat(DIRECTORY)?.is_some() { Ok(false) } else { Err(error.into()) },
        },
        Store::Remote { ftp: Some(remote), .. } => {
            let mut connection = remote.connect()?;
            match connection.mkdir(DIRECTORY) {
                Ok(()) => Ok(true),
                Err(error) => if store.stat(DIRECTORY)?.is_some() { Ok(false) } else { Err(error.into()) },
            }
        }
        Store::Remote { op, .. } if op.info().scheme() == opendal::Scheme::Webdav => webdav_collection(config),
        _ => bail!("storage backend has no exclusive repository lock operation"),
    }
}
fn remove_empty_directory(store: &Store) -> Result<()> {
    if object_store(store) { return Ok(()) }
    ensure!(store.list(DIRECTORY)?.is_empty(), "repository lock directory contains additional files");
    match store {
        Store::Local(root) => fs::remove_dir(local_path(root, DIRECTORY)?)?,
        Store::Sftp(remote) => remote.session.rmdir(&remote.path(DIRECTORY))?,
        Store::Remote { ftp: Some(remote), .. } => { remote.connect()?.rmdir(DIRECTORY)?; }
        Store::Remote { op, runtime, .. } => { runtime.block_on(op.delete(&format!("{DIRECTORY}/")))?; }
    }
    Ok(())
}
fn release_owner(store: &Store, expected: &str) -> Result<()> {
    let status = writer_status(store)?;
    if !status.locked { return Ok(()) }
    let owner = status.owner.context("repository lock has no owner record; inspect it before recovery")?;
    ensure!(owner.owner == expected, "repository lock ownership changed");
    if !object_store(store) {
        ensure!(store.list(DIRECTORY)?.iter().all(|path| path == OWNER), "repository lock directory contains additional files");
    }
    store.delete_file(OWNER)?;
    remove_empty_directory(store)
}

pub struct WriterLock {
    store: Store,
    owner: WriterInfo,
    _local: Option<LocalLock>,
}
impl WriterLock {
    pub fn acquire(config: &Config, store: &Store, purpose: &str) -> Result<Self> {
        ensure!(!purpose.is_empty() && purpose.len() <= 256, "invalid repository lock purpose");
        store.mkdir("cloudsync")?;
        let local = local_lock(store)?;
        // A successfully acquired filesystem lock proves that a previous local
        // owner has finished. Remote owners retain their exclusive directory.
        if local.is_some() {
            if let Some(previous) = read_owner(store)? {
                if previous.backend == "local" { release_owner(store, &previous.owner)?; }
            }
        }
        let owner = WriterInfo {
            version: 1,
            owner: uuid::Uuid::new_v4().to_string(),
            backend: config.backend.clone(),
            purpose: purpose.into(),
            created_unix_seconds: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
        };
        let bytes = serde_json::to_vec(&owner)?;
        let claimed = if let Store::Remote { op, runtime, .. } = store {
            if object_store(store) {
                ensure!(op.info().full_capability().write_with_if_not_exists, "S3 endpoint requires conditional object creation for repository writes");
                match runtime.block_on(op.write_with(OWNER, bytes.clone()).if_not_exists(true)) {
                    Ok(_) => true,
                    Err(error) if matches!(error.kind(), opendal::ErrorKind::ConditionNotMatch | opendal::ErrorKind::AlreadyExists) => false,
                    Err(error) => return Err(error).context("acquire repository writer lock"),
                }
            } else { claim_directory(config, store)? }
        } else { claim_directory(config, store)? };
        if !claimed {
            let existing = read_owner(store)?;
            if let Some(existing) = existing {
                bail!("repository writer lock is held by {} ({}, {}); retry after that operation finishes", existing.owner, existing.backend, existing.purpose);
            }
            bail!("repository writer lock has an incomplete owner record; stop all clients and inspect it with restic writer-lock");
        }
        if !object_store(store) {
            if let Err(error) = store.put_bytes(OWNER, &bytes) {
                let _ = remove_empty_directory(store);
                return Err(error).context("record repository writer ownership");
            }
        }
        Ok(Self { store: store.clone(), owner, _local: local })
    }
    pub fn info(&self) -> &WriterInfo { &self.owner }
}
impl Drop for WriterLock {
    fn drop(&mut self) {
        if let Err(error) = release_owner(&self.store, &self.owner.owner) {
            eprintln!("Repository writer lock {} requires recovery: {error:#}", self.owner.owner);
        }
    }
}

pub fn unlock_writer(store: &Store, expected: Option<&str>, incomplete: bool, exclusive: bool) -> Result<()> {
    ensure!(exclusive, "stop all repository clients and acknowledge --exclusive before unlocking");
    ensure!(expected.is_some() != incomplete, "provide exactly one of --owner or --incomplete");
    store.mkdir("cloudsync")?;
    let _local = local_lock(store)?;
    let status = writer_status(store)?;
    ensure!(status.locked, "repository has no writer lock");
    if let Some(expected) = expected {
        ensure!(uuid::Uuid::parse_str(expected).is_ok(), "invalid writer owner ID");
        release_owner(store, expected)
    } else {
        ensure!(status.owner.is_none() && !object_store(store), "repository has a recorded owner; use --owner");
        remove_empty_directory(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_writers_exclude_each_other_and_preserve_unknown_files() {
        let directory = tempfile::tempdir().unwrap();
        let config = Config { backend: "local".into(), options: std::collections::BTreeMap::from([("root".into(), directory.path().to_string_lossy().into_owned())]), credentials: Default::default() };
        let store = config.open().unwrap();
        let first = WriterLock::acquire(&config, &store, "test").unwrap();
        assert!(writer_status(&store).unwrap().locked);
        assert!(WriterLock::acquire(&config, &store, "contender").is_err());
        assert!(unlock_writer(&store, Some(&first.info().owner), false, true).is_err());
        drop(first);
        assert!(!writer_status(&store).unwrap().locked);
        let second = WriterLock::acquire(&config, &store, "second").unwrap();
        drop(second);
        store.mkdir(DIRECTORY).unwrap();
        store.put_bytes(&format!("{DIRECTORY}/unrelated"), b"keep").unwrap();
        assert!(unlock_writer(&store, None, true, true).is_err());
        assert_eq!(store.read_all(&format!("{DIRECTORY}/unrelated")).unwrap(), b"keep");
        store.delete_file(&format!("{DIRECTORY}/unrelated")).unwrap();
        unlock_writer(&store, None, true, true).unwrap();
        assert!(!writer_status(&store).unwrap().locked);
    }
}
