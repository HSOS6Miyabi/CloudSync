use cloudsync_store::remote_store::{Stat, Store};
use anyhow::{ensure, Context, Result};
use std::{
    io::Write,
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
            cloudsync_transfer_io::wait_on(&runtime, op.copy(a, b))?;
            copied = true
        }
    }
    if !copied {
        let tmp = tempfile::NamedTempFile::new()?;
        let mut output = cloudsync_transfer_io::file::Writer::new(tmp.as_file(), 0)?;
        let mut pos = 0;
        while pos < src.size {
            let n = (src.size - pos).min(4 << 20);
            let bytes = s.read(a, pos, n)?;
            ensure!(bytes.len() as u64 == n, "short read");
            output.write_all(&bytes)?;
            pos += n;
        }
        drop(output);
        ensure!(s.stat(a)?.as_ref() == Some(&src), "source changed");
        s.publish(b, tmp.path())?;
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
