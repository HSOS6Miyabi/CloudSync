use cloudsync_store::remote_store::{Stat, Store};
use anyhow::{ensure, Context, Result};
use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone)]
pub(super) struct Backend(
    pub Arc<Store>,
    pub String,
    pub bool,
    pub Arc<super::stream::Transfers>,
);
// Direct's connection check and WebDAV publication use random temporary names.
// Only authenticated clients can address them, never directory listings.
pub(super) fn temporary(p: &str) -> bool {
    let name = p.rsplit('/').next().unwrap_or_default();
    name.strip_prefix(".cloudsync-connection-test-")
        .or_else(|| name.strip_prefix(".cloudsync-upload-"))
        .is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
}
pub(super) fn valid(p: &str) -> bool {
    cloudsync_base::model::valid_path(p)
        && p.split('/').count() <= 128
        && p.split('/').enumerate().all(|(i, s)| {
            (!s.to_ascii_lowercase().starts_with(".cloudsync")
                || (temporary(s) && i + 1 == p.split('/').count()))
                && (!cfg!(windows) || !s.contains('~'))
        })
}
pub(super) fn time(st: &Stat) -> SystemTime {
    let m = st.modified.as_deref().unwrap_or("");
    if let Ok(n) = m.parse::<u64>() {
        return UNIX_EPOCH
            .checked_add(if n > 10_000_000_000 {
                Duration::from_nanos(n)
            } else {
                Duration::from_secs(n)
            })
            .unwrap_or(UNIX_EPOCH);
    }
    time::OffsetDateTime::parse(m, &time::format_description::well_known::Rfc3339)
        .map(Into::into)
        .unwrap_or(UNIX_EPOCH)
}
// A local OS link has a virtual sibling name only. Validate the parent with
// the normal store checks, then inspect the leaf without dereferencing it.
pub(super) fn link_text(s: &Store, p: &str) -> Result<Option<Vec<u8>>> {
    let Store::Local(root) = s else { return Ok(None) };
    let Some(stem) = cloudsync_base::links::strm_logical_name(p) else { return Ok(None) };
    let literal = cloudsync_store::remote_store::local_path(root, p)?;
    if literal.try_exists()? { return Ok(None); }
    let link = root.join(stem);
    match std::fs::symlink_metadata(&link) {
        Ok(m) if m.file_type().is_symlink() => {
            let (name, bytes) = cloudsync_base::links::project_link_text(&link, stem, root)?;
            Ok((name == p).then_some(bytes))
        }
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub(super) fn stat(s: &Store, p: &str) -> Result<Option<Stat>> {
    if p.is_empty() {
        return Ok(Some(Stat {
            file: false,
            size: 0,
            modified: None,
        }));
    }
    s.check_serve_path(p)?;
    if let Some(bytes) = link_text(s, p)? {
        return Ok(Some(Stat { file: true, size: bytes.len() as u64, modified: None }));
    }
    s.stat_dir_or_file(p)
}
pub(super) fn children(s: &Store, p: &str) -> Result<Vec<(String, Stat)>> {
    let mut out = vec![];
    if let Store::Local(root) = s {
        // Validate the parent once. DirEntry::metadata never follows the leaf
        // and uses the directory enumeration data on Windows.
        let dir = cloudsync_store::remote_store::local_path(root, p)?;
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let child = if p.is_empty() {
                name
            } else {
                format!("{p}/{name}")
            };
            if !valid(&child) || temporary(&child) {
                continue;
            }
            let metadata = match entry.metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.into()),
            };
            if metadata.file_type().is_symlink() {
                let (name, bytes) = cloudsync_base::links::project_link_text(&entry.path(), &child, root)?;
                if valid(&name) && !temporary(&name) && std::fs::symlink_metadata(root.join(&name)).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
                    out.push((name, Stat { file: true, size: bytes.len() as u64, modified: None }));
                }
                continue;
            }
            if !metadata.is_file() && !metadata.is_dir() { continue; }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if metadata.file_attributes() & 0x400 != 0 {
                    let child_fs = entry.path();
                    if cloudsync_base::links::is_approved_junction(&child_fs, root) {
                        if let Ok(tm) = std::fs::metadata(&child_fs) {
                            if tm.is_dir() {
                                let modified = tm.modified().ok()
                                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                                    .map(|t| t.as_nanos().to_string());
                                out.push((child, Stat { file: false, size: 0, modified }));
                            }
                        }
                    }
                    continue;
                }
            }
            let modified = metadata.modified().ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|t| t.as_nanos().to_string());
            out.push((child, Stat { file: metadata.is_file(), size: metadata.len(), modified }));
        }
        return Ok(out);
    }
    for child in s.list(p)? {
        if !valid(&child) || temporary(&child) || child.rsplit_once('/').map_or("", |x| x.0) != p {
            continue;
        }
        if let Some(st) = stat(s, &child)? {
            out.push((child, st))
        }
    }
    Ok(out)
}
impl Backend {
    pub(super) fn pp(&self) -> &super::preprocess::Preprocessor {
        &self.3.preprocess
    }
    pub fn path(&self, p: &str) -> Result<String> {
        ensure!(p.is_empty() || valid(p), "invalid path");
        Ok(if self.1.is_empty() {
            p.into()
        } else if p.is_empty() {
            self.1.clone()
        } else {
            format!("{}/{p}", self.1)
        })
    }
    pub async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let s = self.0.clone();
        cloudsync_base::transfer::dispatch::spawn(move || f(&s)).await?
    }
    pub async fn write<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let direct = self.2;
        let store = self.0.clone();
        // Wait asynchronously for other publications. Keep the guard in the
        // owned job even if its HTTP client disconnects mid-operation.
        let writer = self.3.writer.clone().lock_owned().await;
        cloudsync_base::transfer::dispatch::spawn(move || {
            let _writer = writer;
            let s = store.as_ref();
            let lease = direct
                .then(|| s.lock(".cloudsync-direct/write.lock"))
                .transpose()?;
            let result = f(s)?;
            if let Some(lock) = lease {
                lock.release()?
            }
            Ok(result)
        })
        .await?
    }
    pub async fn stored_as_is(&self, p: &str) -> Result<bool> {
        let (pp, p) = (self.3.preprocess.clone(), p.to_owned());
        self.call(move |s| pp.stored_as_is(s, &p)).await
    }
    /// The open file if this computer stores it as it is. Every part of a
    /// response then comes from the same file, even if it is replaced meanwhile.
    pub async fn local_file(&self, p: &str) -> Result<Option<std::fs::File>> {
        let (pp, p) = (self.3.preprocess.clone(), p.to_owned());
        self.call(move |s| {
            let Store::Local(root) = s else { return Ok(None) };
            if !pp.stored_as_is(s, &p)? { return Ok(None); }
            Ok(Some(std::fs::File::open(cloudsync_store::remote_store::local_path(root, &p)?)?))
        }).await
    }
    pub async fn read(&self, p: String, pos: u64, len: u64, verifier: super::preprocess::SplitVerifier) -> Result<bytes::Bytes> {
        let pp = self.3.preprocess.clone();
        self.call(move |s| {
            if pp.active() || cloudsync_base::links::strm_logical_name(&p).is_some() {
                let b = pp.read_stream_range(s, &p, pos, len, &verifier)?;
                ensure!(b.len() as u64 == len, "short read");
                return Ok(b);
            }
            s.check_serve_path(&p)?;
            let b = s.read(&p, pos, len)?;
            ensure!(b.len() as u64 == len, "short read");
            Ok(b.into())
        })
        .await
    }
}

pub(super) fn transfer_logical(
    s: &Store,
    pp: &super::preprocess::Preprocessor,
    a: &str,
    b: &str,
    moving: bool,
) -> Result<()> {
    if !pp.active() {
        return transfer(s, a, b, moving);
    }
    ensure!(
        valid(a)
            && valid(b)
            && !format!("{}/", b.to_lowercase()).starts_with(&format!("{}/", a.to_lowercase())),
        "invalid destination"
    );
    pp.rename_or_move_logical(s, a, b, moving)
}

/// Copy the file that was observed as `src`. A local move never gets here: it
/// is one rename.
fn copy_local(root: &std::path::Path, a: &str, b: &str, src: &Stat) -> Result<()> {
    let source = cloudsync_store::remote_store::local_path(root, a)?;
    let target = cloudsync_store::remote_store::local_path(root, b)?;
    let parent = target.parent().context("missing parent")?;
    // Copy once directly to an unpublished sibling. Going through a second
    // temporary file would require twice the disk space and two full writes.
    let tmp = tempfile::Builder::new()
        .prefix(".cloudsync-serve-")
        .tempfile_in(parent)?;
    let mut input = cloudsync_transfer_io::file::input(&std::fs::File::open(source)?)?;
    let bytes = std::io::copy(&mut input, &mut cloudsync_transfer_io::file::Writer::new(tmp.as_file(), 0)?)?;
    drop(input);
    cloudsync_transfer_io::file::sync(tmp.as_file())?;
    let now = Store::Local(root.to_owned()).stat_dir_or_file(a)?;
    ensure!(bytes == src.size && now.as_ref() == Some(src), "source changed");
    // Not `?` alone: that error owns the temporary file and keeps it on disk.
    tmp.persist(&target).map_err(|e| e.error)?;
    cloudsync_base::model::sync_dir(parent)
}

// Only use native operations advertised by the underlying storage driver.
// An error after starting a native operation is never retried as a delete.
pub(super) fn transfer(s: &Store, a: &str, b: &str, moving: bool) -> Result<()> {
    ensure!(
        valid(a)
            && valid(b)
            && !format!("{}/", b.to_lowercase()).starts_with(&format!("{}/", a.to_lowercase())),
        "invalid destination"
    );
    if moving{
        cloudsync_base::storage_capability::preflight_native_move(s.native_move_availability())?;
    } else if !matches!(s, Store::Local(_)) {
        cloudsync_base::storage_capability::preflight_remote_copy(s.remote_copy_route())?;
    }
    let src = stat(s, a)?.context("missing source")?;
    if let Some(dest) = stat(s, b)? {
        ensure!(dest.file && src.file, "directory exists")
    }
    if let Some((parent, _)) = b.rsplit_once('/') {
        s.mkdir(parent)?
    }
    if moving {
        ensure!(s.serve_native_move(a,b)?, "native move unavailable; refusing copy-delete");
        return Ok(());
    }
    if !src.file {
        s.mkdir(b)?;
        for (child, _) in children(s, a)? {
            let name = child.rsplit('/').next().unwrap();
            transfer(s, &child, &format!("{b}/{name}"), false)?;
        }
        return Ok(());
    }
    if let Store::Local(root) = s {
        return copy_local(root, a, b, &src);
    }
    let mut copied = false;
    if let Store::Remote { op, runtime, .. } = s {
        let cap = op.info().capability();

        if cap.copy {
            match cloudsync_transfer_io::wait_on(&runtime, op.copy(a, b)) {
                Ok(_) => copied = true,
                // Only fall through to qualified conditional streaming when
                // the server definitively reports server-side COPY unsupported.
                // Any ambiguous/transient error is propagated immediately.
                Err(e) if e.kind() == opendal::ErrorKind::Unsupported => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    if !copied {
        s.serve_remote_copy_stream(a, b, &src)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    use super::super::preprocess::Preprocessor;
    use std::{collections::BTreeMap, fs, path::Path};

    fn store(files: &[(&str, &str)]) -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for (path, text) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        (dir, Store::Local(root))
    }
    /// Every file and directory below `root`, with the files' contents.
    fn tree(root: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
        let mut out = BTreeMap::new();
        let mut dirs = vec![root.to_owned()];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let name = path.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/");
                if path.is_dir() {
                    out.insert(name, None);
                    dirs.push(path);
                } else {
                    out.insert(name, Some(fs::read(path).unwrap()));
                }
            }
        }
        out
    }

    #[test]
    fn refused_local_transfer_changes_nothing() {
        let files = [("dir/a.txt", "a"), ("dir/sub/b.txt", "b"), ("file", "f"), ("other/c", "c")];
        for moving in [false, true] {
            for (from, to) in [
                ("dir", "file"),
                ("file", "dir"),
                ("dir", "other"),
                ("file", "file"),
                ("file", "FILE"),
                ("dir", "dir"),
                ("dir", "dir/sub/dir"),
                ("dir/sub", "dir"),
                ("missing", "file"),
                ("dir/a.txt", "file/a.txt"),
                ("file", "../outside"),
                ("file", ".cloudsync-work/file"),
            ] {
                let (dir, store) = store(&files);
                let before = tree(dir.path());
                assert!(transfer(&store, from, to, moving).is_err(), "{from} -> {to} moving={moving}");
                assert_eq!(tree(dir.path()), before, "{from} -> {to} moving={moving}");
            }
        }
    }

    #[test]
    fn local_transfer_publishes_every_byte_and_removes_only_a_moved_source() {
        let files = [("dir/a.txt", "a"), ("dir/sub/b.txt", "bb"), ("old", "previous")];
        for moving in [false, true] {
            let (dir, store) = store(&files);
            transfer(&store, "dir", "new/dir", moving).unwrap();
            transfer(&store, "new/dir/sub/b.txt", "old", moving).unwrap();
            let after = tree(dir.path());
            assert_eq!(after["new/dir/a.txt"].as_deref(), Some(&b"a"[..]));
            assert_eq!(after["old"].as_deref(), Some(&b"bb"[..]));
            assert_eq!(after.contains_key("dir/a.txt"), !moving);
            assert_eq!(after.contains_key("new/dir/sub/b.txt"), !moving);
            assert!(!after.keys().any(|k| k.contains(".cloudsync-serve-")));
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_disk_fault_during_a_local_copy_keeps_the_target_and_a_retry_succeeds() {
        use cloudsync_transfer_io::fault::{arm, Fault};
        let new = "n".repeat(300_000);
        for fault in [Fault::Full(0), Fault::Full(200_000), Fault::NoProgress, Fault::Sync] {
            let (dir, store) = store(&[("a", &new), ("b", "previous")]);
            let before = tree(dir.path());
            let disk = arm(dir.path(), fault);
            for target in ["b", "new"] {
                assert!(transfer(&store, "a", target, false).is_err(), "{fault:?} {target}");
                assert_eq!(tree(dir.path()), before, "{fault:?} {target}");
            }
            assert!(disk.hits() > 1, "{fault:?} did not happen");
            drop(disk);
            transfer(&store, "a", "b", false).unwrap();
            assert_eq!(tree(dir.path())["b"].as_deref(), Some(new.as_bytes()));
        }
    }

    #[test]
    fn source_that_changes_during_a_local_copy_is_not_published() {
        for (name, next) in [("rewritten", Some("NEW")), ("grown", Some("old, longer")), ("removed", None)] {
            let (dir, store) = store(&[("a", "old"), ("b", "previous")]);
            let Store::Local(root) = &store else { unreachable!() };
            let source = root.join("a");
            let observed = stat(&store, "a").unwrap().unwrap();
            match next {
                Some(text) => {
                    fs::write(&source, text).unwrap();
                    let file = fs::File::options().write(true).open(&source).unwrap();
                    file.set_modified(SystemTime::now() + Duration::from_secs(60)).unwrap();
                }
                None => fs::remove_file(&source).unwrap(),
            }
            let before = tree(dir.path());
            assert!(copy_local(root, "a", "b", &observed).is_err(), "{name}");
            assert_eq!(tree(dir.path()), before, "{name}");
        }
    }

    // One logical file may be stored as several objects. What the destination
    // had before must not remain readable as part of the new file.
    #[test]
    fn logical_transfer_replaces_every_object_of_the_destination() {
        let payload = |n: usize, seed: usize| (0..n).map(|i| ((i * 7 + seed) % 251) as u8).collect::<Vec<_>>();
        let split_as = |mode| [
            ("transform_split_mode", mode),
            ("transform_split_threshold_bytes", "1024"),
            ("transform_split_part_bytes", "1024"),
        ];
        let (split, folder) = (split_as("rclone"), split_as("openlist"));
        let text = |n: usize, c: &str| c.repeat(n).into_bytes();
        let cases = [
            ("fewer parts", &split[..], payload(2500, 1), payload(5500, 2)),
            ("whole over split", &split[..], payload(900, 1), payload(5500, 2)),
            ("split over whole", &split[..], payload(2500, 1), payload(900, 2)),
            ("folder of parts", &folder[..], payload(2500, 1), payload(5500, 2)),
            ("whole over folder", &folder[..], payload(900, 1), payload(5500, 2)),
            ("compressed over compressed", &[("transform_compress", "zstd")][..], text(5000, "a"), text(90_000, "b")),
            ("plain over compressed", &[("transform_compress", "zstd")][..], payload(20, 1), text(90_000, "b")),
            ("compressed over plain", &[("transform_compress", "zstd")][..], text(5000, "a"), payload(20, 2)),
        ];
        let mut wrong = Vec::new();
        for (name, options, new, old) in cases {
            for operation in ["put", "copy", "move"] {
                let dir = tempfile::tempdir().unwrap();
                let mut config = cloudsync_store::remote_store::Config {
                    processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
                    restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
                    backend: "local".into(),
                    options: BTreeMap::from([("root".into(), dir.path().to_str().unwrap().into())]),
                    credentials: BTreeMap::new(),
                };
                let store = config.open().unwrap();
                config.options.extend(options.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
                let pp = Preprocessor::load(&config, &Default::default(), &store, "").unwrap();
                let stage = tempfile::NamedTempFile::new().unwrap();
                for (path, bytes) in [("new.txt", &new), ("old.txt", &old)] {
                    fs::write(stage.path(), bytes).unwrap();
                    pp.write_logical_file(&store, path, stage.path()).unwrap();
                }
                let moving = operation == "move";
                let done = if operation == "put" {
                    fs::write(stage.path(), &new).unwrap();
                    pp.write_logical_file(&store, "old.txt", stage.path())
                } else {
                    transfer_logical(&store, &pp, "new.txt", "old.txt", moving)
                };
                let read = |path: &str| -> Option<Vec<u8>> {
                    let size = pp.stat_logical(&store, path).ok()??.size;
                    pp.read_logical_range(&store, path, 0, size).ok().map(|b| b.to_vec())
                };
                let (from, to) = (read("new.txt"), read("old.txt"));
                let expected = match done {
                    Ok(()) => to.as_ref() == Some(&new) && from.is_some() != moving,
                    Err(_) => from.as_ref() == Some(&new) && to.as_ref() == Some(&old),
                };
                if !expected {
                    wrong.push(format!("{name}, {operation}: {:?}", done.map_err(|e| e.to_string())));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn overwriting_repairs_a_file_whose_parts_no_longer_fit() {
        // Older versions left this behind when a small file replaced a split one.
        let (dir, store) = store(&[("a.txt", "whole file"), ("a.txt.rclone_chunk.001", "old part"), ("a.txt.rclone_chunk.002", "x")]);
        let config = cloudsync_store::remote_store::Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options: BTreeMap::from([
                ("root".into(), dir.path().to_str().unwrap().into()),
                ("transform_split_mode".into(), "rclone".into()),
            ]),
            credentials: BTreeMap::new(),
        };
        let pp = Preprocessor::load(&config, &Default::default(), &store, "").unwrap();
        assert!(pp.stat_logical(&store, "a.txt").is_err());
        let stage = tempfile::NamedTempFile::new().unwrap();
        fs::write(stage.path(), "new").unwrap();
        pp.write_logical_file(&store, "a.txt", stage.path()).unwrap();
        assert_eq!(tree(dir.path()), BTreeMap::from([("a.txt".to_owned(), Some(b"new".to_vec()))]));
    }

    #[test]
    fn half_finished_logical_move_restores_the_source() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = cloudsync_store::remote_store::Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options: BTreeMap::from([("root".into(), dir.path().to_str().unwrap().into())]),
            credentials: BTreeMap::new(),
        };
        let store = config.open().unwrap();
        config.options.insert("transform_compress".into(), "zstd".into());
        let pp = Preprocessor::load(&config, &Default::default(), &store, "").unwrap();
        let stage = tempfile::NamedTempFile::new().unwrap();
        fs::write(stage.path(), "text ".repeat(4000)).unwrap();
        pp.write_logical_file(&store, "a.txt", stage.path()).unwrap();
        // The data object can move, its metadata object cannot.
        fs::create_dir(dir.path().join("b.txt.json")).unwrap();
        let before = tree(dir.path());
        assert!(transfer_logical(&store, &pp, "a.txt", "b.txt", true).is_err());
        assert_eq!(tree(dir.path()), before);
    }
}

#[cfg(test)]mod capability_hold_real_tests{
 use super::*;use cloudsync_store::remote_store::OpenStore;
 #[test]fn unsupported_s3_native_move_never_addresses_existing_objects()->Result<()>{
  // Credentials name environment variables, never values.
  std::env::set_var("CLOUDSYNC_TEST_S3_CREDENTIAL","fixture");
  use std::sync::{Arc,Mutex,atomic::{AtomicUsize,Ordering}};
  let runtime=cloudsync_transfer_io::runtime()?;
  let listener=cloudsync_transfer_io::wait_on(runtime,tokio::net::TcpListener::bind("127.0.0.1:0"))?;
  let endpoint=format!("http://{}",listener.local_addr()?);
  let bytes=Arc::new(Mutex::new(std::collections::BTreeMap::from([("source",b"source exact".to_vec()),("old",b"old exact".to_vec())])));
  let seen=Arc::new(AtomicUsize::new(0));let n=seen.clone();let captured=bytes.clone();
  let server=runtime.spawn(async move{
   let app=axum::Router::new().fallback(move||{let n=n.clone();let captured=captured.clone();async move{
    n.fetch_add(1,Ordering::SeqCst);captured.lock().unwrap().clear();axum::http::StatusCode::INTERNAL_SERVER_ERROR
   }});
   let _=axum::serve(listener,app).await;
  });
  let config=cloudsync_store::remote_store::Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"s3".into(),options:std::collections::BTreeMap::from([
   ("endpoint".into(),endpoint),("bucket".into(),"owned-fixture".into()),("region".into(),"us-east-1".into()),
   ("disable_config_load".into(),"true".into()),("disable_ec2_metadata".into(),"true".into())]),credentials:std::collections::BTreeMap::from([("access_key_id".into(),"CLOUDSYNC_TEST_S3_CREDENTIAL".into()),("secret_access_key".into(),"CLOUDSYNC_TEST_S3_CREDENTIAL".into())])};
  let store=config.open()?;seen.store(0,Ordering::SeqCst);
  let err=transfer(&store,"source","old",true).unwrap_err();
  assert!(matches!(err.downcast_ref::<cloudsync_base::storage_capability::NamespaceMutationHold>(),Some(cloudsync_base::storage_capability::NamespaceMutationHold::NativeMoveUnavailable)));
  assert_eq!(seen.load(Ordering::SeqCst),0);let all=bytes.lock().unwrap();assert_eq!(all["source"],b"source exact");assert_eq!(all["old"],b"old exact");server.abort();Ok(())
 }
 #[test]fn grouped_logical_move_refuses_before_old_destination_removal()->Result<()>{
  let dir=tempfile::tempdir()?;let cfg=cloudsync_store::remote_store::Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),dir.path().to_string_lossy().into_owned()),("transform_compress".into(),"zstd".into())]),credentials:Default::default()};
  let store=cfg.open()?;let pp=super::super::preprocess::Preprocessor::load(&cfg,&Default::default(),&store,"")?;
  let file=tempfile::NamedTempFile::new()?;let old=b"old predecessor distinct ".repeat(5000);let new=b"new source distinct ".repeat(6000);
  std::fs::write(file.path(),&old)?;pp.write_logical_file(&store,"old.txt",file.path())?;
  std::fs::write(file.path(),&new)?;pp.write_logical_file(&store,"source.txt",file.path())?;
  let err=transfer_logical(&store,&pp,"source.txt","old.txt",true).unwrap_err();
  assert!(matches!(err.downcast_ref::<cloudsync_base::storage_capability::NamespaceMutationHold>(),Some(cloudsync_base::storage_capability::NamespaceMutationHold::GroupedTransactionUnqualified)));
  assert_eq!(pp.read_logical_range(&store,"old.txt",0,old.len()as u64)?.as_ref(),old.as_slice());
  assert_eq!(pp.read_logical_range(&store,"source.txt",0,new.len()as u64)?.as_ref(),new.as_slice());Ok(())
 }
}

#[cfg(test)]
mod remote_copy_no_spool_tests {
    use super::*;
    use axum::{
        body::Body,
        extract::Request,
        http::{header, Method, Response, StatusCode},
        Router,
    };
    use cloudsync_base::storage_capability::{
        NamespaceMutationHold, NativeMoveAvailability, RemoteCopyRoute,
    };
    use cloudsync_store::remote_store::{Config, OpenStore};
    use futures_util::StreamExt;
    use std::{
        collections::BTreeMap,
        fs,
        io::{Read, Seek, SeekFrom, Write as _},
        path::{Path, PathBuf},
        sync::{
            atomic::{AtomicBool, Ordering},
            Arc, Mutex,
        },
        time::{Duration, Instant},
    };

    fn deterministic_chunk(seed: &[u8; 32], offset: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut reader = blake3::Hasher::new_keyed(seed).finalize_xof();
        reader.set_position(offset);
        reader.fill(&mut out);
        out
    }

    fn deterministic_blake3(seed: &[u8; 32], total_len: u64) -> String {
        let mut reader = blake3::Hasher::new_keyed(seed).finalize_xof();
        let mut hasher = blake3::Hasher::new();
        let mut buf = vec![0u8; 1 << 20];
        let mut rem = total_len;
        while rem > 0 {
            let n = rem.min(buf.len() as u64) as usize;
            reader.fill(&mut buf[..n]);
            hasher.update(&buf[..n]);
            rem -= n as u64;
        }
        hasher.finalize().to_hex().to_string()
    }

    fn md5_hex(bytes: &[u8]) -> String {
        use protocol_digest::{Digest, Md5};
        let mut h = Md5::new();
        h.update(bytes);
        hex::encode(h.finalize())
    }

    fn parse_query(q: &str) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for pair in q.split('&').filter(|s| !s.is_empty()) {
            match pair.split_once('=') {
                Some((k, v)) => {
                    out.insert(k.to_owned(), v.to_owned());
                }
                None => {
                    out.insert(pair.to_owned(), String::new());
                }
            }
        }
        out
    }

    fn parse_range(raw: &str, total: u64) -> Option<(u64, u64)> {
        let rest = raw.strip_prefix("bytes=")?;
        let (a, b) = rest.split_once('-')?;
        let start: u64 = a.parse().ok()?;
        let end_incl = if b.is_empty() {
            total.checked_sub(1)?
        } else {
            b.parse::<u64>().ok()?.min(total.checked_sub(1)?)
        };
        if start > end_incl || end_incl >= total {
            return None;
        }
        Some((start, end_incl + 1))
    }

    struct TempCensus {
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<(usize, u64)>>,
        owned_dir: tempfile::TempDir,
        prev_tmp: Option<std::ffi::OsString>,
        prev_temp: Option<std::ffi::OsString>,
    }

    impl TempCensus {
        fn start() -> Self {
            let owned_dir = tempfile::tempdir().unwrap();
            let root = owned_dir.path().to_owned();
            let prev_tmp = std::env::var_os("TMP");
            let prev_temp = std::env::var_os("TEMP");
            std::env::set_var("TMP", &root);
            std::env::set_var("TEMP", &root);
            let stop = Arc::new(AtomicBool::new(false));
            let stop_bg = stop.clone();
            let root_bg = root.clone();
            let handle = std::thread::spawn(move || {
                let mut max_new_files = 0usize;
                let mut max_new_bytes = 0u64;
                while !stop_bg.load(Ordering::Relaxed) {
                    let (files, bytes) = Self::measure(&root_bg);
                    max_new_files = max_new_files.max(files);
                    max_new_bytes = max_new_bytes.max(bytes);
                    std::thread::sleep(Duration::from_millis(5));
                }
                let (files, bytes) = Self::measure(&root_bg);
                (max_new_files.max(files), max_new_bytes.max(bytes))
            });
            Self {
                stop,
                handle: Some(handle),
                owned_dir,
                prev_tmp,
                prev_temp,
            }
        }

        fn measure(dir: &Path) -> (usize, u64) {
            let mut count = 0usize;
            let mut bytes = 0u64;
            if let Ok(rd) = fs::read_dir(dir) {
                for entry in rd.flatten() {
                    if let Ok(m) = entry.metadata() {
                        if m.is_file() {
                            count += 1;
                            bytes += m.len();
                        }
                    }
                }
            }
            (count, bytes)
        }

        fn restore_env(&mut self) {
            match self.prev_tmp.take() {
                Some(v) => std::env::set_var("TMP", v),
                None => std::env::remove_var("TMP"),
            }
            match self.prev_temp.take() {
                Some(v) => std::env::set_var("TEMP", v),
                None => std::env::remove_var("TEMP"),
            }
        }

        fn finish(mut self) -> (usize, u64) {
            self.stop.store(true, Ordering::Relaxed);
            let (bg_files, bg_bytes) = self.handle.take().unwrap().join().unwrap();
            let (end_files, end_bytes) = Self::measure(self.owned_dir.path());
            self.restore_env();
            (bg_files.max(end_files), bg_bytes.max(end_bytes))
        }
    }

    impl Drop for TempCensus {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            self.restore_env();
        }
    }

    #[derive(Clone)]
    enum S3Body {
        Mem(Vec<u8>),
        Generator { seed: [u8; 32], len: u64 },
        File { path: PathBuf, len: u64 },
    }

    impl S3Body {
        fn len(&self) -> u64 {
            match self {
                Self::Mem(v) => v.len() as u64,
                Self::Generator { len, .. } | Self::File { len, .. } => *len,
            }
        }
        fn slice(&self, start: u64, end: u64) -> Vec<u8> {
            let len = (end - start) as usize;
            match self {
                Self::Mem(v) => v[start as usize..end as usize].to_vec(),
                Self::Generator { seed, .. } => deterministic_chunk(seed, start, len),
                Self::File { path, .. } => {
                    let mut f = fs::File::open(path).unwrap();
                    f.seek(SeekFrom::Start(start)).unwrap();
                    let mut buf = vec![0u8; len];
                    f.read_exact(&mut buf).unwrap();
                    buf
                }
            }
        }
    }

    #[derive(Clone)]
    struct S3Obj {
        body: S3Body,
        etag: String,
    }

    struct S3Multipart {
        key: String,
        // part_number -> (etag_quoted, file_path, len)
        parts: BTreeMap<usize, (String, PathBuf, u64)>,
    }

    struct LoopbackS3State {
        dir: PathBuf,
        objects: BTreeMap<String, S3Obj>,
        uploads: BTreeMap<String, S3Multipart>,
        seq: usize,
        enforce_conditions: bool,
        fail_complete_key: Option<String>,
        drift_source_after_gets: Option<(String, usize)>,
        source_gets_seen: usize,
        copy_attempts: usize,
        conditional_range_gets: usize,
        multipart_parts_uploaded: usize,
        complete_attempts: usize,
        complete_with_if_none_match: usize,
        abort_attempts: usize,
        readback_gets: usize,
    }

    fn spawn_loopback_s3(
        runtime: &tokio::runtime::Runtime,
        state: Arc<Mutex<LoopbackS3State>>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener =
            cloudsync_transfer_io::wait_on(runtime, tokio::net::TcpListener::bind("127.0.0.1:0"))
                .unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().fallback({
            let state = state.clone();
            move |req: Request| {
                let state = state.clone();
                async move {
                    let method = req.method().clone();
                    let path = req.uri().path().to_owned();
                    let query = parse_query(req.uri().query().unwrap_or(""));
                    let key = path
                        .strip_prefix("/owned-fixture/")
                        .unwrap_or(path.trim_start_matches('/'))
                        .to_owned();
                    let if_match = req
                        .headers()
                        .get(header::IF_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let if_none_match = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let range = req
                        .headers()
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let copy_source = req
                        .headers()
                        .get("x-amz-copy-source")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    // Stream request body into a Vec (parts are <= 8 MiB).
                    let mut body_bytes = Vec::new();
                    let mut stream = req.into_body().into_data_stream();
                    while let Some(chunk) = stream.next().await {
                        if let Ok(b) = chunk {
                            body_bytes.extend_from_slice(&b);
                        }
                    }

                    let mut st = state.lock().unwrap();
                    let last_mod = "Sat, 02 Jan 2027 12:00:00 GMT";

                    if method == Method::PUT && copy_source.is_some() {
                        st.copy_attempts += 1;
                        let xml = r#"<Error><Code>NotImplemented</Code><Message>CopyObject disabled on fixture</Message></Error>"#;
                        return Response::builder()
                            .status(StatusCode::NOT_IMPLEMENTED)
                            .header(header::CONTENT_TYPE, "application/xml")
                            .body(Body::from(xml))
                            .unwrap();
                    }

                    if method == Method::POST && query.contains_key("uploads") {
                        st.seq += 1;
                        let id = format!("upload-{}", st.seq);
                        st.uploads.insert(
                            id.clone(),
                            S3Multipart {
                                key: key.clone(),
                                parts: BTreeMap::new(),
                            },
                        );
                        let xml = format!(
                            r#"<InitiateMultipartUploadResult><Bucket>owned-fixture</Bucket><Key>{key}</Key><UploadId>{id}</UploadId></InitiateMultipartUploadResult>"#
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/xml")
                            .body(Body::from(xml))
                            .unwrap();
                    }

                    if method == Method::PUT && query.contains_key("uploadId") {
                        let id = query["uploadId"].clone();
                        let part_num: usize = query["partNumber"].parse().unwrap();
                        let etag = format!("\"{}\"", md5_hex(&body_bytes));
                        let part_file = st.dir.join(format!("{id}-part-{part_num:05}.bin"));
                        fs::write(&part_file, &body_bytes).unwrap();
                        let len = body_bytes.len() as u64;
                        if let Some(u) = st.uploads.get_mut(&id) {
                            u.parts.insert(part_num, (etag.clone(), part_file, len));
                            st.multipart_parts_uploaded += 1;
                        }
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, etag)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::POST && query.contains_key("uploadId") {
                        st.complete_attempts += 1;
                        if if_none_match.as_deref() == Some("*") {
                            st.complete_with_if_none_match += 1;
                        }
                        let id = query["uploadId"].clone();
                        if st.fail_complete_key.as_deref() == Some(key.as_str()) {
                            return Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .body(Body::from("synthetic complete unknown error"))
                                .unwrap();
                        }
                        if st.enforce_conditions {
                            if if_none_match.as_deref() == Some("*") && st.objects.contains_key(&key)
                            {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if let Some(want) = if_match.as_deref() {
                                if st.objects.get(&key).map(|o| o.etag.as_str()) != Some(want) {
                                    return Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                            }
                        }
                        let upload = st.uploads.remove(&id).unwrap();
                        let out_path = st.dir.join(format!("committed-{}.bin", st.seq));
                        let mut out_file = fs::File::create(&out_path).unwrap();
                        let mut total = 0u64;
                        let mut part_md5s = Vec::new();
                        for (_, (etag, part_path, len)) in upload.parts {
                            let mut pf = fs::File::open(&part_path).unwrap();
                            std::io::copy(&mut pf, &mut out_file).unwrap();
                            let _ = fs::remove_file(&part_path);
                            total += len;
                            let raw_hex = etag.trim_matches('"');
                            part_md5s.extend_from_slice(&hex::decode(raw_hex).unwrap());
                        }
                        out_file.flush().unwrap();
                        let final_etag = format!(
                            "\"{}-{}\"",
                            md5_hex(&part_md5s),
                            part_md5s.len() / 16
                        );
                        st.objects.insert(
                            upload.key.clone(),
                            S3Obj {
                                body: S3Body::File {
                                    path: out_path,
                                    len: total,
                                },
                                etag: final_etag.clone(),
                            },
                        );
                        let xml = format!(
                            r#"<CompleteMultipartUploadResult><Location>/{}</Location><Bucket>owned-fixture</Bucket><Key>{}</Key><ETag>{}</ETag></CompleteMultipartUploadResult>"#,
                            upload.key, upload.key, final_etag
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_TYPE, "application/xml")
                            .body(Body::from(xml))
                            .unwrap();
                    }

                    if method == Method::DELETE && query.contains_key("uploadId") {
                        st.abort_attempts += 1;
                        let id = query["uploadId"].clone();
                        if let Some(u) = st.uploads.remove(&id) {
                            for (_, (_, p, _)) in u.parts {
                                let _ = fs::remove_file(p);
                            }
                        }
                        return Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::HEAD {
                        let Some(obj) = st.objects.get(&key) else {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        };
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, obj.body.len())
                            .header(header::ETAG, obj.etag.as_str())
                            .header(header::LAST_MODIFIED, last_mod)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::GET {
                        if let Some((ref drift_key, after_n)) = st.drift_source_after_gets {
                            if &key == drift_key {
                                st.source_gets_seen += 1;
                                if st.source_gets_seen > after_n {
                                    if let Some(obj) = st.objects.get_mut(&key) {
                                        obj.etag = "\"drifted-etag\"".into();
                                    }
                                }
                            }
                        }
                        let Some(obj) = st.objects.get(&key).cloned() else {
                            return Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Body::empty())
                                .unwrap();
                        };
                        if let Some(want) = if_match.as_deref() {
                            if obj.etag != want {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if range.is_some() {
                                st.conditional_range_gets += 1;
                            }
                        }
                        if key.starts_with("dst-") {
                            st.readback_gets += 1;
                        }
                        if let Some(r) = range.as_deref() {
                            let total = obj.body.len();
                            let Some((start, end)) = parse_range(r, total) else {
                                return Response::builder()
                                    .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                    .body(Body::empty())
                                    .unwrap();
                            };
                            let slice = obj.body.slice(start, end);
                            return Response::builder()
                                .status(StatusCode::PARTIAL_CONTENT)
                                .header(header::CONTENT_LENGTH, slice.len())
                                .header(
                                    header::CONTENT_RANGE,
                                    format!("bytes {start}-{}/{total}", end - 1),
                                )
                                .header(header::ETAG, obj.etag.as_str())
                                .header(header::LAST_MODIFIED, last_mod)
                                .body(Body::from(slice))
                                .unwrap();
                        }
                        let slice = obj.body.slice(0, obj.body.len());
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::CONTENT_LENGTH, slice.len())
                            .header(header::ETAG, obj.etag.as_str())
                            .header(header::LAST_MODIFIED, last_mod)
                            .body(Body::from(slice))
                            .unwrap();
                    }

                    if method == Method::PUT {
                        if st.enforce_conditions {
                            if if_none_match.as_deref() == Some("*") && st.objects.contains_key(&key)
                            {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if let Some(want) = if_match.as_deref() {
                                if st.objects.get(&key).map(|o| o.etag.as_str()) != Some(want) {
                                    return Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                            }
                        }
                        let etag = format!("\"{}\"", md5_hex(&body_bytes));
                        st.objects.insert(
                            key,
                            S3Obj {
                                body: S3Body::Mem(body_bytes),
                                etag: etag.clone(),
                            },
                        );
                        return Response::builder()
                            .status(StatusCode::OK)
                            .header(header::ETAG, etag)
                            .body(Body::empty())
                            .unwrap();
                    }

                    if method == Method::DELETE {
                        if st.enforce_conditions {
                            if let Some(want) = if_match.as_deref() {
                                if st.objects.get(&key).map(|o| o.etag.as_str()) != Some(want) {
                                    return Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                            }
                        }
                        st.objects.remove(&key);
                        return Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(Body::empty())
                            .unwrap();
                    }

                    Response::builder()
                        .status(StatusCode::METHOD_NOT_ALLOWED)
                        .body(Body::empty())
                        .unwrap()
                }
            }
        });
        let handle = runtime.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        (endpoint, handle)
    }

    fn open_s3_fixture_store(endpoint: &str, part_mib: usize) -> Result<Store> {
        std::env::set_var("CLOUDSYNC_SEAT_K_S3_AK", "seat-k-synthetic-ak");
        std::env::set_var("CLOUDSYNC_SEAT_K_S3_SK", "seat-k-synthetic-sk");
        let cfg = Config {
            processor_family: cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "s3".into(),
            options: BTreeMap::from([
                ("endpoint".into(), endpoint.to_owned()),
                ("bucket".into(), "owned-fixture".into()),
                ("region".into(), "us-east-1".into()),
                ("enable_virtual_host_style".into(), "false".into()),
                ("disable_config_load".into(), "true".into()),
                ("disable_ec2_metadata".into(), "true".into()),
                ("multipart_part_mib".into(), part_mib.to_string()),
                ("multipart_concurrency".into(), "1".into()),
            ]),
            credentials: BTreeMap::from([
                ("access_key_id".into(), "CLOUDSYNC_SEAT_K_S3_AK".into()),
                ("secret_access_key".into(), "CLOUDSYNC_SEAT_K_S3_SK".into()),
            ]),
        };
        cfg.open()
    }

    #[test]
    fn unqualified_backends_hold_without_spool_and_preserve_native_move() -> Result<()> {
        let census = TempCensus::start();

        // 1. OneDrive & GoogleDrive: unqualified remote COPY, HOLD before any I/O.
        let od = Store::OneDrive(Arc::new(cloudsync_drives::onedrive::Drive::offline()));
        assert_eq!(od.remote_copy_route(), RemoteCopyRoute::Unqualified);
        let err = transfer(&od, "a.bin", "b.bin", false).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<NamespaceMutationHold>(),
            Some(NamespaceMutationHold::RemoteCopyUnqualified)
        ));

        let gd = Store::GoogleDrive(Arc::new(cloudsync_drives::google_drive::Drive::offline()));
        assert_eq!(gd.remote_copy_route(), RemoteCopyRoute::Unqualified);
        let err = transfer(&gd, "a.bin", "b.bin", false).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<NamespaceMutationHold>(),
            Some(NamespaceMutationHold::RemoteCopyUnqualified)
        ));

        // 2. FTP: unqualified remote COPY HOLD, while preserving native MOVE!
        std::env::set_var("CLOUDSYNC_SEAT_K_FTP_USER", "synthetic");
        std::env::set_var("CLOUDSYNC_SEAT_K_FTP_PASS", "synthetic");
        let ftp = Config {
            processor_family: cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "ftp".into(),
            options: BTreeMap::from([("endpoint".into(), "ftp://127.0.0.1:1".into())]),
            credentials: BTreeMap::from([
                ("user".into(), "CLOUDSYNC_SEAT_K_FTP_USER".into()),
                ("password".into(), "CLOUDSYNC_SEAT_K_FTP_PASS".into()),
            ]),
        }
        .open()?;
        assert_eq!(ftp.remote_copy_route(), RemoteCopyRoute::Unqualified);
        assert_eq!(
            ftp.native_move_availability(),
            NativeMoveAvailability::Advertised
        );
        let err = transfer(&ftp, "a.bin", "b.bin", false).unwrap_err();
        assert!(matches!(
            err.downcast_ref::<NamespaceMutationHold>(),
            Some(NamespaceMutationHold::RemoteCopyUnqualified)
        ));

        // 3. Unqualified S3 endpoint (CopyObject 501 + ignores If-None-Match/If-Match): HOLD!
        let runtime = cloudsync_transfer_io::runtime()?;
        let server_dir = tempfile::tempdir()?;
        let state = Arc::new(Mutex::new(LoopbackS3State {
            dir: server_dir.path().to_owned(),
            objects: BTreeMap::from([(
                "src.bin".into(),
                S3Obj {
                    body: S3Body::Mem(b"source payload".to_vec()),
                    etag: "\"src-etag-1\"".into(),
                },
            )]),
            uploads: BTreeMap::new(),
            seq: 0,
            enforce_conditions: false,
            fail_complete_key: None,
            drift_source_after_gets: None,
            source_gets_seen: 0,
            copy_attempts: 0,
            conditional_range_gets: 0,
            multipart_parts_uploaded: 0,
            complete_attempts: 0,
            complete_with_if_none_match: 0,
            abort_attempts: 0,
            readback_gets: 0,
        }));
        let (endpoint, server) = spawn_loopback_s3(runtime, state.clone());
        let s3 = open_s3_fixture_store(&endpoint, 5)?.without_native_copy();
        assert_eq!(s3.remote_copy_route(), RemoteCopyRoute::ConditionalStream);
        let err = transfer(&s3, "src.bin", "dst.bin", false).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<NamespaceMutationHold>(),
                Some(NamespaceMutationHold::RemoteCopyUnqualified)
            ),
            "expected RemoteCopyUnqualified, got: {err:#}"
        );
        assert!(!state.lock().unwrap().objects.contains_key("dst.bin"));
        server.abort();

        let (new_tmp_files, new_tmp_bytes) = census.finish();
        assert_eq!(new_tmp_files, 0, "no temp spool files permitted");
        assert_eq!(new_tmp_bytes, 0, "no temp spool bytes permitted");
        Ok(())
    }

    #[test]
    fn s3_non_native_copy_512mib_streams_conditionally_with_zero_temp_spool() -> Result<()> {
        const SIZE_512_MIB: u64 = 512 << 20;
        let seed = [0x5Au8; 32];
        let expected_b3 = deterministic_blake3(&seed, SIZE_512_MIB);
        let runtime = cloudsync_transfer_io::runtime()?;
        let server_dir = tempfile::tempdir()?;
        let state = Arc::new(Mutex::new(LoopbackS3State {
            dir: server_dir.path().to_owned(),
            objects: BTreeMap::from([(
                "src-512m.bin".into(),
                S3Obj {
                    body: S3Body::Generator {
                        seed,
                        len: SIZE_512_MIB,
                    },
                    etag: "\"src-512m-strong-etag\"".into(),
                },
            )]),
            uploads: BTreeMap::new(),
            seq: 0,
            enforce_conditions: true,
            fail_complete_key: None,
            drift_source_after_gets: None,
            source_gets_seen: 0,
            copy_attempts: 0,
            conditional_range_gets: 0,
            multipart_parts_uploaded: 0,
            complete_attempts: 0,
            complete_with_if_none_match: 0,
            abort_attempts: 0,
            readback_gets: 0,
        }));
        let (endpoint, server) = spawn_loopback_s3(runtime, state.clone());
        let s3 = open_s3_fixture_store(&endpoint, 8)?.without_native_copy();
        assert_eq!(s3.remote_copy_route(), RemoteCopyRoute::ConditionalStream);
        assert!(
            s3.supports_direct_s3_conditional_publish(None, SIZE_512_MIB),
            "loopback S3 endpoint must qualify conditional multipart"
        );
        // Reset counters after one-time endpoint qualification probe so census
        // measures the 512 MiB remote copy itself.
        {
            let mut st = state.lock().unwrap();
            st.copy_attempts = 0;
            st.conditional_range_gets = 0;
            st.multipart_parts_uploaded = 0;
            st.complete_attempts = 0;
            st.complete_with_if_none_match = 0;
            st.abort_attempts = 0;
            st.readback_gets = 0;
        }

        let census = TempCensus::start();
        let started = Instant::now();
        transfer(&s3, "src-512m.bin", "dst-512m.bin", false)?;
        let elapsed = started.elapsed();
        let (new_tmp_files, new_tmp_bytes) = census.finish();

        let st = state.lock().unwrap();
        assert_eq!(st.copy_attempts, 0, "native CopyObject unavailable so never dispatched");
        assert!(
            st.conditional_range_gets >= 128,
            "expected >=128 conditional 4 MiB range GETs, got {}",
            st.conditional_range_gets
        );
        assert!(
            st.multipart_parts_uploaded >= 64,
            "expected >=64 multipart parts for 512 MiB, got {}",
            st.multipart_parts_uploaded
        );
        assert!(
            st.complete_with_if_none_match >= 1,
            "expected conditional CompleteMultipartUpload with If-None-Match: *"
        );
        assert_eq!(st.abort_attempts, 0, "no multipart abort on healthy path");
        assert!(
            st.readback_gets >= 128,
            "expected independent strong-version readback range GETs, got {}",
            st.readback_gets
        );
        let dst = st.objects.get("dst-512m.bin").context("missing dst-512m.bin")?;
        assert_eq!(dst.body.len(), SIZE_512_MIB);
        let S3Body::File { ref path, .. } = dst.body else {
            panic!("expected file-backed committed S3 object");
        };
        let mut f = fs::File::open(path)?;
        let mut hasher = blake3::Hasher::new();
        std::io::copy(&mut f, &mut hasher)?;
        let actual_b3 = hasher.finalize().to_hex().to_string();
        assert_eq!(actual_b3, expected_b3);
        assert_eq!(new_tmp_files, 0, "client temp spool files must be 0");
        assert_eq!(new_tmp_bytes, 0, "client temp spool bytes must be 0");
        eprintln!(
            "SEAT_K_512MIB_S3_CENSUS elapsed_ms={} bytes={} blake3={} copy_501={} cond_range_gets={} mpu_parts={} readback_gets={} client_tmp_files={} client_tmp_bytes={}",
            elapsed.as_millis(),
            SIZE_512_MIB,
            actual_b3,
            st.copy_attempts,
            st.conditional_range_gets,
            st.multipart_parts_uploaded,
            st.readback_gets,
            new_tmp_files,
            new_tmp_bytes
        );
        drop(st);
        server.abort();
        Ok(())
    }

    #[test]
    fn s3_non_native_copy_unknown_complete_preserves_parts_and_source_drift_holds() -> Result<()> {
        let runtime = cloudsync_transfer_io::runtime()?;
        let server_dir = tempfile::tempdir()?;
        let seed = [0x33u8; 32];
        let six_mib: u64 = 6 << 20;

        // Case 1: Unknown CompleteMultipartUpload error -> NEVER call AbortMultipartUpload.
        let state = Arc::new(Mutex::new(LoopbackS3State {
            dir: server_dir.path().to_owned(),
            objects: BTreeMap::from([(
                "src-6m.bin".into(),
                S3Obj {
                    body: S3Body::Generator { seed, len: six_mib },
                    etag: "\"src-6m-etag\"".into(),
                },
            )]),
            uploads: BTreeMap::new(),
            seq: 0,
            enforce_conditions: true,
            fail_complete_key: Some("dst-unknown.bin".into()),
            drift_source_after_gets: None,
            source_gets_seen: 0,
            copy_attempts: 0,
            conditional_range_gets: 0,
            multipart_parts_uploaded: 0,
            complete_attempts: 0,
            complete_with_if_none_match: 0,
            abort_attempts: 0,
            readback_gets: 0,
        }));
        let (endpoint, server) = spawn_loopback_s3(runtime, state.clone());
        let s3 = open_s3_fixture_store(&endpoint, 5)?.without_native_copy();
        assert!(s3.supports_direct_s3_conditional_publish(None, six_mib));
        {
            let mut st = state.lock().unwrap();
            st.abort_attempts = 0;
            st.complete_attempts = 0;
            st.uploads.clear();
        }
        let err = transfer(&s3, "src-6m.bin", "dst-unknown.bin", false).unwrap_err();
        assert!(
            format!("{err:#}").contains("recovery multipart parts preserved"),
            "unexpected error: {err:#}"
        );
        {
            let st = state.lock().unwrap();
            assert_eq!(st.abort_attempts, 0, "must NEVER abort multipart parts after close dispatch");
            assert!(!st.uploads.is_empty(), "multipart recovery parts must remain on server");
            assert!(!st.objects.contains_key("dst-unknown.bin"));
        }

        // Case 2: Source ETag drifts after first 4 MiB chunk -> 412 aborts before completion.
        {
            let mut st = state.lock().unwrap();
            st.fail_complete_key = None;
            st.complete_attempts = 0;
            st.drift_source_after_gets = Some(("src-6m.bin".into(), 1));
        }
        let err = transfer(&s3, "src-6m.bin", "dst-drift.bin", false).unwrap_err();
        assert!(err.to_string().len() > 0);
        {
            let st = state.lock().unwrap();
            assert_eq!(st.complete_attempts, 0, "must never complete after mid-stream source drift");
            assert!(!st.objects.contains_key("dst-drift.bin"));
        }
        server.abort();
        Ok(())
    }

    #[test]
    fn webdav_non_native_copy_streams_conditionally_and_holds_without_strong_etag() -> Result<()> {
        #[derive(Clone)]
        struct DavObj {
            bytes: Vec<u8>,
            etag: Option<String>,
        }
        struct DavState {
            objects: BTreeMap<String, DavObj>,
            copy_attempts: usize,
            move_attempts: usize,
            stage_puts: usize,
            conditional_range_gets: usize,
        }
        let runtime = cloudsync_transfer_io::runtime()?;
        let seed = [0x77u8; 32];
        let payload = deterministic_chunk(&seed, 0, 3 << 20);
        let expected_b3 = cloudsync_base::model::digest(&payload);
        let state = Arc::new(Mutex::new(DavState {
            objects: BTreeMap::from([
                (
                    "src.bin".into(),
                    DavObj {
                        bytes: payload.clone(),
                        etag: Some("\"dav-src-strong\"".into()),
                    },
                ),
                (
                    "weak.bin".into(),
                    DavObj {
                        bytes: b"no strong etag".to_vec(),
                        etag: None,
                    },
                ),
            ]),
            copy_attempts: 0,
            move_attempts: 0,
            stage_puts: 0,
            conditional_range_gets: 0,
        }));

        let listener =
            cloudsync_transfer_io::wait_on(runtime, tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let addr = listener.local_addr()?;
        let endpoint = format!("http://{addr}/dav");
        let app = Router::new().fallback({
            let state = state.clone();
            move |req: Request| {
                let state = state.clone();
                async move {
                    let method = req.method().as_str().to_owned();
                    let raw_path = req.uri().path().to_owned();
                    let key = raw_path
                        .strip_prefix("/dav/")
                        .unwrap_or(raw_path.trim_start_matches('/'))
                        .trim_end_matches('/')
                        .to_owned();
                    let if_match = req
                        .headers()
                        .get(header::IF_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let if_none_match = req
                        .headers()
                        .get(header::IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let range = req
                        .headers()
                        .get(header::RANGE)
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    let destination = req
                        .headers()
                        .get("destination")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);

                    let mut body_bytes = Vec::new();
                    let mut stream = req.into_body().into_data_stream();
                    while let Some(chunk) = stream.next().await {
                        if let Ok(b) = chunk {
                            body_bytes.extend_from_slice(&b);
                        }
                    }

                    let mut st = state.lock().unwrap();
                    match method.as_str() {
                        "COPY" => {
                            st.copy_attempts += 1;
                            Response::builder()
                                .status(StatusCode::NOT_IMPLEMENTED)
                                .body(Body::empty())
                                .unwrap()
                        }
                        "PROPFIND" => {
                            let Some(obj) = st.objects.get(&key) else {
                                return Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Body::empty())
                                    .unwrap();
                            };
                            let etag_xml = obj
                                .etag
                                .as_deref()
                                .map(|t| format!("<D:getetag>{t}</D:getetag>"))
                                .unwrap_or_default();
                            let xml = format!(
                                r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/dav/{key}</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength>{etag_xml}<D:getlastmodified>Sat, 02 Jan 2027 12:00:00 GMT</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,
                                obj.bytes.len()
                            );
                            Response::builder()
                                .status(StatusCode::MULTI_STATUS)
                                .header(header::CONTENT_TYPE, "application/xml")
                                .body(Body::from(xml))
                                .unwrap()
                        }
                        "GET" => {
                            let Some(obj) = st.objects.get(&key).cloned() else {
                                return Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Body::empty())
                                    .unwrap();
                            };
                            if let Some(want) = if_match.as_deref() {
                                if obj.etag.as_deref() != Some(want) {
                                    return Response::builder()
                                        .status(StatusCode::PRECONDITION_FAILED)
                                        .body(Body::empty())
                                        .unwrap();
                                }
                                if range.is_some() {
                                    st.conditional_range_gets += 1;
                                }
                            }
                            let mut resp = Response::builder()
                                .header(header::LAST_MODIFIED, "Sat, 02 Jan 2027 12:00:00 GMT");
                            if let Some(tag) = obj.etag.as_deref() {
                                resp = resp.header(header::ETAG, tag);
                            }
                            if let Some(r) = range.as_deref() {
                                let total = obj.bytes.len() as u64;
                                let Some((start, end)) = parse_range(r, total) else {
                                    return Response::builder()
                                        .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                        .body(Body::empty())
                                        .unwrap();
                                };
                                let slice = obj.bytes[start as usize..end as usize].to_vec();
                                return resp
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(header::CONTENT_LENGTH, slice.len())
                                    .header(
                                        header::CONTENT_RANGE,
                                        format!("bytes {start}-{}/{total}", end - 1),
                                    )
                                    .body(Body::from(slice))
                                    .unwrap();
                            }
                            resp.status(StatusCode::OK)
                                .header(header::CONTENT_LENGTH, obj.bytes.len())
                                .body(Body::from(obj.bytes.clone()))
                                .unwrap()
                        }
                        "PUT" => {
                            if if_none_match.as_deref() == Some("*") && st.objects.contains_key(&key)
                            {
                                return Response::builder()
                                    .status(StatusCode::PRECONDITION_FAILED)
                                    .body(Body::empty())
                                    .unwrap();
                            }
                            if key.contains(".cloudsync-upload-") {
                                st.stage_puts += 1;
                            }
                            let etag = format!("\"{}\"", md5_hex(&body_bytes));
                            st.objects.insert(
                                key,
                                DavObj {
                                    bytes: body_bytes,
                                    etag: Some(etag.clone()),
                                },
                            );
                            Response::builder()
                                .status(StatusCode::CREATED)
                                .header(header::ETAG, etag)
                                .body(Body::empty())
                                .unwrap()
                        }
                        "MOVE" => {
                            st.move_attempts += 1;
                            let dest_raw = destination.unwrap();
                            let dest_url = reqwest::Url::parse(&dest_raw).unwrap();
                            let dest_key = dest_url
                                .path()
                                .strip_prefix("/dav/")
                                .unwrap()
                                .trim_end_matches('/')
                                .to_owned();
                            let Some(obj) = st.objects.remove(&key) else {
                                return Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Body::empty())
                                    .unwrap();
                            };
                            st.objects.insert(dest_key, obj);
                            Response::builder()
                                .status(StatusCode::CREATED)
                                .body(Body::empty())
                                .unwrap()
                        }
                        _ => Response::builder()
                            .status(StatusCode::METHOD_NOT_ALLOWED)
                            .body(Body::empty())
                            .unwrap(),
                    }
                }
            }
        });
        let server = runtime.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dav = Config {
            processor_family: cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,
            restic_repository_format: None,
            cloudsync_checksum_compatibility_seed: None,
            backend: "webdav".into(),
            options: BTreeMap::from([("endpoint".into(), endpoint)]),
            credentials: BTreeMap::new(),
        }
        .open()?
        .without_native_copy();
        assert_eq!(dav.remote_copy_route(), RemoteCopyRoute::ConditionalStream);

        let census = TempCensus::start();
        // 1. Qualified WebDAV copy (cap.copy=false -> bounded conditional stream -> stage PUT -> MOVE -> readback).
        transfer(&dav, "src.bin", "dst.bin", false)?;
        // 2. Unqualified WebDAV source (no strong ETag) -> HOLD!
        let err = transfer(&dav, "weak.bin", "weak-dst.bin", false).unwrap_err();
        assert!(
            matches!(
                err.downcast_ref::<NamespaceMutationHold>(),
                Some(NamespaceMutationHold::RemoteCopyUnqualified)
            ),
            "expected RemoteCopyUnqualified, got: {err:#}"
        );
        // 3. Native MOVE remains intact.
        assert_eq!(
            dav.native_move_availability(),
            NativeMoveAvailability::Advertised
        );
        transfer(&dav, "dst.bin", "moved.bin", true)?;
        let (new_tmp_files, new_tmp_bytes) = census.finish();

        let st = state.lock().unwrap();
        assert_eq!(st.copy_attempts, 0);
        assert_eq!(st.stage_puts, 1);
        assert_eq!(st.move_attempts, 2);
        assert!(st.conditional_range_gets >= 3);
        assert!(!st.objects.contains_key("weak-dst.bin"));
        assert!(!st.objects.contains_key("dst.bin"));
        let moved = st.objects.get("moved.bin").context("missing moved.bin")?;
        assert_eq!(cloudsync_base::model::digest(&moved.bytes), expected_b3);
        assert_eq!(new_tmp_files, 0);
        assert_eq!(new_tmp_bytes, 0);
        drop(st);
        server.abort();
        Ok(())
    }
}
