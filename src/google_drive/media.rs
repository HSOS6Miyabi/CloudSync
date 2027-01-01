//! Stream the same bytes through the Drive checksums and the workspace digest.
use super::{
    http::{Client, RetryPolicy},
    parse_rfc3339, valid_id, Item,
};
use crate::model::{Entry, Workspace};
use anyhow::{ensure, Context, Result};
use protocol_digest::Md5;
use reqwest::{header, Method, StatusCode};
use protocol_digest::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
};

pub(super) struct Hashes {
    pub(super) entry: Entry,
    sha256: String,
    md5: String,
}

impl Hashes {
    pub(super) fn matches(&self, item: &Item) -> bool {
        !item.trashed
            && !item.folder()
            && !item.unsupported()
            && item.size.as_deref().and_then(|s| s.parse().ok()) == Some(self.entry.size)
            && (item.sha256_checksum.is_some() || item.md5_checksum.is_some())
            && item
                .sha256_checksum
                .as_ref()
                .is_none_or(|s| s.eq_ignore_ascii_case(&self.sha256))
            && item
                .md5_checksum
                .as_ref()
                .is_none_or(|s| s.eq_ignore_ascii_case(&self.md5))
    }
}

#[derive(Default)]
struct Checksums {
    local: blake3::Hasher,
    sha256: Sha256,
    md5: Md5,
}

impl Checksums {
    fn write(&mut self, dst: &mut impl Write, bytes: &[u8]) -> Result<()> {
        dst.write_all(bytes)?;
        self.local.update(bytes);
        self.sha256.update(bytes);
        self.md5.update(bytes);
        Ok(())
    }

    fn finish(self, size: u64) -> Hashes {
        Hashes {
            entry: Entry {
                kind: "file".into(),
                hash: self.local.finalize().to_hex().to_string(),
                size,
                ..Entry::default()
            },
            sha256: ::hex::encode(self.sha256.finalize()),
            md5: ::hex::encode(self.md5.finalize()),
        }
    }
}

pub(super) fn transfer(mut src: impl Read, mut dst: impl Write, size: u64) -> Result<Hashes> {
    let mut sums=Checksums::default();
    let mut left = size;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => anyhow::bail!("Google Drive transfer read failed"),
        };
        left = left
            .checked_sub(n as u64)
            .context("Google Drive transfer exceeds expected size")?;
        sums.write(&mut dst,&buf[..n])?;
    }
    ensure!(left == 0, "truncated Google Drive transfer");
    Ok(sums.finish(size))
}

/// Opens a regular local file without following symlinks, FIFOs, or Windows reparse points.
pub(super) fn open_ordinary_file(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        options.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let src = options.open(path)?;
    let metadata = src.metadata()?;
    ensure!(
        metadata.is_file() && !metadata.file_type().is_symlink(),
        "expected an ordinary regular file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "Google Drive refuses reparse points"
        );
    }
    Ok(src)
}

fn verify_ordinary_ancestors(w: &Workspace, target: &Path) -> Result<()> {
    for parent in target.ancestors().skip(1).take_while(|p| *p != w.root) {
        let md = fs::symlink_metadata(parent)?;
        if crate::links::is_approved_junction(parent, &w.root) {
            ensure!(
                fs::metadata(parent)?.is_dir(),
                "Google Drive approved junction target is not a directory"
            );
            continue;
        }
        ensure!(
            md.is_dir() && !md.file_type().is_symlink(),
            "Google Drive ancestor is not an ordinary directory"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                md.file_attributes() & 0x400 == 0,
                "Google Drive refuses reparse point ancestors"
            );
        }
    }
    Ok(())
}

fn read_local(w: &Workspace, path: &str, expected: &Entry, dst: impl Write) -> Result<Hashes> {
    ensure!(
        expected.kind == "file" && expected.valid(),
        "expected an ordinary local file"
    );
    if let Some((_, bytes, strm_entry)) = crate::links::read_symlink_strm_for_rel(&w.root, path)? {
        ensure!(
            strm_entry.same(expected),
            "local Google Drive symlink .strm changed"
        );
        let hashes = transfer(&bytes[..], dst, strm_entry.size)?;
        ensure!(
            hashes.entry.same(expected),
            "local Google Drive symlink .strm content changed during transfer"
        );
        return Ok(hashes);
    }
    let target = w.path(path)?;
    verify_ordinary_ancestors(w, &target)?;
    let src = if crate::links::is_approved_hardlink(&target, &w.root) {
        let f = File::open(&target)?;
        let md = f.metadata()?;
        ensure!(
            md.is_file() && !md.file_type().is_symlink(),
            "expected an approved hardlink regular file"
        );
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            ensure!(
                md.file_attributes() & 0x400 == 0,
                "Google Drive refuses reparse points"
            );
        }
        f
    } else {
        open_ordinary_file(&target)?
    };
    let metadata = src.metadata()?;
    ensure!(
        metadata.len() == expected.size,
        "local Google Drive source changed"
    );
    let hashes = transfer(src, dst, expected.size)?;
    ensure!(
        hashes.entry.same(expected),
        "local Google Drive content changed during transfer"
    );
    let current = w.inspect(path, None, true)?;
    ensure!(
        current.same(expected)
            && (expected.file_key.is_empty() || current.file_key == expected.file_key),
        "local Google Drive source changed during transfer"
    );
    Ok(hashes)
}

pub(super) fn hashes(w: &Workspace, path: &str, expected: &Entry) -> Result<Hashes> {
    read_local(w, path, expected, io::sink())
}

/// Send an immutable snapshot, so a writer cannot change the request mid-stream.
pub(super) fn snapshot(
    w: &Workspace,
    path: &str,
    expected: &Entry,
) -> Result<(super::writes::UploadSource, Hashes)> {
    w.verify()?;
    let stage = super::writes::UploadSource::create_temp(&w.work)?;
    let mut out = stage.writer()?;
    let hashes = read_local(w, path, expected, &mut out)?;
    drop(out);
    Ok((stage, hashes))
}

pub(super) fn hash_file(path: &Path) -> Result<Hashes> {
    let file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut reader = cloudsync_transfer_io::file::Reader::new(&file, 0)?;
    transfer(&mut reader, io::sink(), size)
}

pub(super) fn encode_snapshot(
    w: &Workspace,
    transforms: &crate::storage_transforms::WorkspaceTransforms,
    path: &str,
    source: &super::writes::UploadSource,
    plain_size: u64,
) -> Result<Option<(super::writes::UploadSource, Hashes, &'static str)>> {
    if !transforms.active_for_path(path)? {
        return Ok(None);
    }
    let plain_tmp = tempfile::NamedTempFile::new_in(&w.work)?;
    {
        let mut reader = source.reader_at(0)?;
        let mut writer = cloudsync_transfer_io::file::Writer::new(plain_tmp.as_file(), 0)?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
    }
    let _ = plain_size;
    let Some((enc_stage, wire_size, codec)) =
        transforms.encode_for_path(path, plain_tmp.path(), &w.work)?
    else {
        return Ok(None);
    };
    let wire_hashes = hash_file(enc_stage.path())?;
    ensure!(
        wire_hashes.entry.size == wire_size,
        "encoded Google Drive stage size mismatch"
    );
    let upload = super::writes::UploadSource::create_temp(&w.work)?;
    {
        let mut reader = cloudsync_transfer_io::file::Reader::new(enc_stage.as_file(), 0)?;
        let mut writer = upload.writer()?;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
    }
    Ok(Some((upload, wire_hashes, codec)))
}

pub(super) fn decode_stage_unconfigured(
    w: &Workspace,
    path: &str,
    item: &Item,
    wire: DownloadStage,
) -> Result<(DownloadStage, Entry, &'static str)> {
    let decoded_tmp = tempfile::Builder::new()
        .prefix("google-drive-download-")
        .rand_bytes(32)
        .tempfile_in(&w.work)?;
    let (_, detected) = match crate::storage_transforms::decode_any_file(
        None,
        path,
        None,
        &wire.path,
        decoded_tmp.path(),
    ) {
        Ok(v) => v,
        Err(err) => {
            if let Some(kind) = crate::storage_transforms::classify_decrypt_failure(&err) {
                let lp = w.path(path).ok();
                crate::storage_transforms::report_decrypt_error(lp.as_deref(), path, kind, false);
            }
            return Err(err);
        }
    };
    let hashes = hash_file(decoded_tmp.path())?;
    if let Some(modified) = item.modified_time.as_deref().and_then(parse_rfc3339) {
        decoded_tmp.as_file().set_modified(modified)?;
    }
    decoded_tmp.as_file().sync_all()?;
    w.verify()?;
    crate::model::sync_dir(&w.work)?;
    let leaf = decoded_tmp
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid decoded download stage name")?
        .to_owned();
    let (_, path_out) = decoded_tmp.keep().map_err(|err| err.error)?;
    let stage = DownloadStage {
        name: leaf,
        path: path_out,
        journaled: false,
    };
    drop(wire);
    Ok((stage, hashes.entry, detected))
}

pub(super) fn decode_stage(
    w: &Workspace,
    transforms: &crate::storage_transforms::WorkspaceTransforms,
    path: &str,
    recorded_codec: Option<&str>,
    item: &Item,
    wire: DownloadStage,
) -> Result<(DownloadStage, Entry, &'static str)> {
    let decoded_tmp = tempfile::Builder::new()
        .prefix("google-drive-download-")
        .rand_bytes(32)
        .tempfile_in(&w.work)?;
    let (_, detected) = match transforms.decode_to_file(path, recorded_codec, &wire.path, decoded_tmp.path()) {
        Ok(v) => v,
        Err(err) => {
            if let Some(kind) = crate::storage_transforms::classify_decrypt_failure(&err) {
                let lp = w.path(path).ok();
                crate::storage_transforms::report_decrypt_error(lp.as_deref(), path, kind, false);
            }
            return Err(err);
        }
    };
    let hashes = hash_file(decoded_tmp.path())?;
    if let Some(modified) = item.modified_time.as_deref().and_then(parse_rfc3339) {
        decoded_tmp.as_file().set_modified(modified)?;
    }
    decoded_tmp.as_file().sync_all()?;
    w.verify()?;
    crate::model::sync_dir(&w.work)?;
    let leaf = decoded_tmp
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid decoded download stage name")?
        .to_owned();
    let (_, path) = decoded_tmp.keep().map_err(|err| err.error)?;
    let stage = DownloadStage {
        name: leaf,
        path,
        journaled: false,
    };
    drop(wire);
    Ok((stage, hashes.entry, detected))
}

/// Own cleanup between NamedTempFile::keep and the durable apply journal.
pub(super) struct DownloadStage {
    pub(super) name: String,
    pub(super) path: PathBuf,
    pub(super) journaled: bool,
}

impl Drop for DownloadStage {
    fn drop(&mut self) {
        if !self.journaled {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Ownership of the stage passes to the caller only after both metadata and
/// bytes agree. Workspace::apply verifies the BLAKE3 again before publication,
/// and hard-linking preserves the native remote `modifiedTime` applied below.
pub(super) fn download(
    client: &Client,
    w: &Workspace,
    item: &Item,
    path: &str,
    previous: &Entry,
) -> Result<(DownloadStage, Entry, crate::transfer::FileProgress)> {
    super::listing::validate_metadata(item)?;
    ensure!(
        valid_id(&item.id)
            && !item.trashed
            && !item.folder()
            && !item.unsupported()
            && (item.sha256_checksum.is_some() || item.md5_checksum.is_some()),
        "expected a downloadable Google Drive file with a checksum"
    );
    let size: u64 = item
        .size
        .as_ref()
        .context("missing Google Drive file size")?
        .parse()?;
    let current = client.get(&item.id)?;
    ensure!(
        current.same(item),
        "Google Drive file changed before download"
    );
    let route = format!("/drive/v3/files/{}", item.id);
    let etag = current.etag.as_deref();
    let request = |range: Option<(u64, u64)>| client.send_with_retry(RetryPolicy::Read, || {
        let mut request = client
            .request(Method::GET, &route)?
            .query(&[("alt", "media"), ("supportsAllDrives", "true")])
            .header(header::ACCEPT_ENCODING, "identity");
        if let Some(tag) = etag {
            request = request.header(header::IF_MATCH, tag);
        }
        if let Some((start,end))=range {
            request=request.header(header::RANGE,format!("bytes={start}-{end}"));
        }
        Ok(request)
    });
    w.verify()?;
    let mut stage = tempfile::Builder::new()
        .prefix("google-drive-download-")
        .rand_bytes(32)
        .tempfile_in(&w.work)?;
    let mut progress = crate::transfer::FileProgress::start(&w.root, path, false, size,
        previous.exists().then_some(previous.file_key.as_str()));
    let mut sums = Checksums::default();
    let hashes = if crate::transfer::try_http_ranges(size,
        |start,end| request(Some((start,end))),
        |bytes| sums.write(&mut progress.writer(&mut stage),bytes))? {
        sums.finish(size)
    } else {
        let response=request(None)?;
        ensure!(
            response.status() == StatusCode::OK
                && response.content_length().is_none_or(|n| n == size)
                && response
                    .headers()
                    .get_all(header::CONTENT_ENCODING)
                    .iter()
                    .all(|v| v == "identity")
                && response
                    .headers()
                    .get_all(header::CONTENT_RANGE)
                    .iter()
                    .next()
                    .is_none(),
            "unexpected Google Drive media response"
        );
        transfer(response, progress.writer(&mut stage), size)?
    };
    ensure!(
        hashes.matches(item),
        "Google Drive download checksum mismatch"
    );
    if let Some(modified) = item.modified_time.as_deref().and_then(parse_rfc3339) {
        stage.as_file().set_modified(modified)?;
    }
    stage.as_file().sync_all()?;
    ensure!(
        client.get(&item.id)?.same(item),
        "Google Drive file changed during download"
    );
    w.verify()?;
    crate::model::sync_dir(&w.work)?;
    let leaf = stage
        .path()
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid download stage name")?
        .to_owned();
    let (_, path) = stage.keep().map_err(|err| err.error)?;
    let stage = DownloadStage {
        name: leaf,
        path,
        journaled: false,
    };
    Ok((stage, hashes.entry, progress))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_exact_length_and_every_supplied_checksum() {
        let mut item: Item = serde_json::from_value(serde_json::json!({
            "id":"file", "name":"file", "mimeType":"text/plain", "version":"1",
            "trashed":false, "size":"3", "md5Checksum":"900150983cd24fb0d6963f7d28e17f72"
        }))
        .unwrap();
        let hashes = transfer(&b"abc"[..], io::sink(), 3).unwrap();
        assert!(hashes.matches(&item));
        item.sha256_checksum = Some("0".repeat(64));
        assert!(!hashes.matches(&item));
        item.sha256_checksum =
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into());
        assert!(hashes.matches(&item));
        item.md5_checksum = None;
        assert!(hashes.matches(&item));
        item.sha256_checksum = None;
        assert!(!hashes.matches(&item));
        assert!(transfer(&b"abc"[..], io::sink(), 2).is_err());
        assert!(transfer(&b"abc"[..], io::sink(), 4).is_err());
        assert!(transfer(io::empty(), io::sink(), 0).is_ok());
    }

    #[test]
    fn snapshot_stays_stable_after_local_edit_and_rejects_stale_scan() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let root = temp.path().join("root");
        std::fs::create_dir(&root)?;
        let w = Workspace::open(&root, &temp.path().join("state"))?;
        let file = root.join("example.bin");
        let original = vec![0xab; 70_000];
        std::fs::write(&file, &original)?;
        let expected = w.inspect("example.bin", None, true)?;
        let (stage, _) = snapshot(&w, "example.bin", &expected)?;
        std::fs::write(&file, vec![0xcd; original.len()])?;
        let mut copied = Vec::new();
        stage.reader_at(0)?.read_to_end(&mut copied)?;
        assert_eq!(copied, original);
        assert!(snapshot(&w, "example.bin", &expected).is_err());
        Ok(())
    }

    #[test]
    fn transfer_retries_interrupted_reads_and_open_ordinary_rejects_dirs() -> Result<()> {
        struct FlakyReader<'a> {
            data: &'a [u8],
            pos: usize,
            interrupted: bool,
        }
        impl Read for FlakyReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if !self.interrupted {
                    self.interrupted = true;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                let n = buf.len().min(self.data.len() - self.pos);
                buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }
        }
        let mut out = Vec::new();
        let h = transfer(
            FlakyReader {
                data: b"hello",
                pos: 0,
                interrupted: false,
            },
            &mut out,
            5,
        )?;
        assert_eq!(out, b"hello");
        assert_eq!(h.entry.size, 5);

        let dir = tempfile::tempdir()?;
        assert!(open_ordinary_file(dir.path()).is_err());
        Ok(())
    }

    #[test]
    fn encode_decode_stage_and_record_codec_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &dir.path().join("state"))?;
        // Long enough to pass the minimum size for attempting compression.
        let plain = b"google drive dynamic transform payload\n".repeat(16);
        fs::write(root.join("note.txt"), &plain)?;
        let local = w.inspect("note.txt", None, true)?;
        let (src, _) = snapshot(&w, "note.txt", &local)?;

        let opts = std::collections::BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "true".into()),
            ("transform_crypt_password".into(), "gd-test-passphrase-1234".into()),
        ]);
        let tx = crate::storage_transforms::WorkspaceTransforms::from_config(
            &opts,
            &std::collections::BTreeMap::new(),
        )?
        .unwrap();
        let (enc, wire_hashes, codec) = encode_snapshot(&w, &tx, "note.txt", &src, local.size)?.unwrap();
        assert_eq!(codec, "zstd+crypt");

        let wire_leaf = format!("google-drive-download-{}", "a".repeat(32));
        let wire_path = w.work.join(&wire_leaf);
        {
            let mut r = enc.reader_at(0)?;
            let mut out = File::create(&wire_path)?;
            let mut buf = Vec::new();
            r.read_to_end(&mut buf)?;
            out.write_all(&buf)?;
            out.sync_all()?;
        }
        assert_ne!(fs::read(&wire_path)?, plain);
        let item: Item = serde_json::from_value(serde_json::json!({
            "id": "gd1", "name": "note.txt", "mimeType": "text/plain", "version": "1",
            "trashed": false, "parents": ["root"], "size": wire_hashes.entry.size.to_string(),
        }))?;
        let (dec_stage, dec_entry, detected) = decode_stage(
            &w,
            &tx,
            "note.txt",
            Some(codec),
            &item,
            DownloadStage { name: wire_leaf, path: wire_path, journaled: false },
        )?;
        assert_eq!(detected, "zstd+crypt");
        assert_eq!(dec_entry.size as usize, plain.len());
        assert_eq!(fs::read(&dec_stage.path)?, plain);

        let record = super::super::Record {
            local: dec_entry,
            remote: item,
            stored_codec: Some(codec.into()),
        };
        let encoded = serde_json::to_string(&record)?;
        let decoded: super::super::Record = serde_json::from_str(&encoded)?;
        assert_eq!(decoded.stored_codec.as_deref(), Some("zstd+crypt"));
        Ok(())
    }
}
