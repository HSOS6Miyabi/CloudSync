//! Graph content publication. Session URLs are capabilities and must never
//! receive Graph authorization or appear in diagnostics.
use super::{
    format_rfc3339, hashes::SentHashes, http, segment, system_time_to_unix, validate_name, Drive,
    Item,
};
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use cloudsync_transfer_io::http::Response;
use reqwest::{header, Method, StatusCode};
use serde_json::{json, Value};
use std::{
    fs::Metadata,
    io::{Read, Seek},
    time::Duration,
};
use zeroize::Zeroizing;

// Graph simple upload (/content PUT) is universally bounded to 4 MiB.
const SIMPLE_UPLOAD_LIMIT: u64 = 4 * 1024 * 1024;
// All non-final fragments must be multiples of 320 KiB and under 60 MiB.
const CHUNK: u64 = 32 * 320 * 1024;

pub(super) enum UploadSource {
    Stable(std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>, String),
    Projection(Bytes),
    Streaming(std::sync::Mutex<cloudsync_base::storage_transforms::UploadWire>, Option<std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>>),
    #[cfg(test)]
    File(std::fs::File),
    #[cfg(all(test, windows))]
    Exclusive(cloudsync_transfer_io::file::Exclusive),
}

impl UploadSource {
    pub(super) fn from_stable(source: cloudsync_base::upload_source::StableUploadSource, expected_digest: String) -> Self {
        Self::Stable(std::sync::Arc::new(source), expected_digest)
    }
    pub(super) fn from_stream(wire: cloudsync_base::storage_transforms::UploadWire, source: Option<std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>>) -> Self {
        Self::Streaming(std::sync::Mutex::new(wire), source)
    }
    pub(super) fn from_parts(parts: &[Bytes]) -> Result<Self> {
        Ok(Self::from_stream(cloudsync_base::storage_transforms::UploadWire::from_parts(parts)?, None))
    }
    pub(super) fn from_projection(bytes: Bytes) -> Self { Self::Projection(bytes) }
    pub(super) fn projection(&self) -> Option<&[u8]> {
        if let Self::Projection(bytes) = self { Some(bytes) } else { None }
    }
    fn stream_digest(&self) -> Result<Option<blake3::Hash>> {
        if let Self::Streaming(wire, _) = self {
            return Ok(Some(wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.verified_blake3()?));
        }
        Ok(None)
    }
    fn track_sent_blake3(&self) -> bool { !matches!(self, Self::Streaming(..)) }
    pub(super) fn stable(&self) -> Option<(std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>, &str)> {
        if let Self::Stable(source, digest) = self { Some((source.clone(), digest)) } else { None }
    }
    pub(super) fn size(&self) -> Result<u64> {
        if let Self::Projection(bytes) = self { return Ok(bytes.len() as u64); }
        if let Self::Streaming(wire, _) = self { return Ok(wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.len()); }
        Ok(self.metadata()?.len())
    }
    fn source_metadata(&self) -> Result<Option<Metadata>> {
        if matches!(self, Self::Streaming(_, None) | Self::Projection(_)) { return Ok(None); }
        Ok(Some(self.metadata()?))
    }
    fn verify_held(&self) -> Result<()> {
        if let Self::Stable(source, _) | Self::Streaming(_, Some(source)) = self { source.verify_unchanged()?; }
        Ok(())
    }
    fn verify_sent(&self, hasher: &blake3::Hasher) -> Result<()> {
        self.verify_held()?;
        if let Self::Stable(_, expected) = self {
            if hasher.finalize().to_hex().as_str() != expected {
                return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
            }
        }
        if let Self::Projection(bytes) = self {
            ensure!(hasher.finalize() == blake3::hash(bytes), "OneDrive generated wire BLAKE3 mismatch");
        }
        if let Self::Streaming(wire, _) = self { wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.verify_complete()?; }
        Ok(())
    }
    fn local_read_failure(&self, error: anyhow::Error) -> anyhow::Error {
        let held = match self {
            Self::Stable(source, _) | Self::Streaming(_, Some(source)) => source,
            _ => return error,
        };
        if matches!(self, Self::Stable(..)) && error.downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof) {
            return cloudsync_base::upload_source::UploadSourceError::Changed.into();
        }
        match cloudsync_base::upload_source::scan_deferred(held.path(), error.as_ref()) {
            Some(deferred) => deferred.into(), None => error,
        }
    }
    #[cfg(test)]
    pub(super) fn create_temp(dir: &std::path::Path) -> Result<Self> {
        #[cfg(windows)]
        {
            let path = dir.join(format!(".onedrive-stage-{}", cloudsync_base::model::new_id()));
            Ok(Self::Exclusive(
                cloudsync_transfer_io::file::Exclusive::create_temp(&path)?,
            ))
        }
        #[cfg(not(windows))]
        {
            Ok(Self::File(tempfile::tempfile_in(dir)?))
        }
    }

    pub(super) fn metadata(&self) -> std::io::Result<Metadata> {
        match self {
            Self::Projection(_) => Err(std::io::Error::other("generated projection has no file metadata")),
            Self::Streaming(_, Some(s)) => s.open_reader().map_err(std::io::Error::from)?.metadata(),
            Self::Streaming(_, None) => Err(std::io::Error::other("wire stream has no file metadata")),
            Self::Stable(s, _) => s.open_reader().map_err(std::io::Error::from)?.metadata(),
            #[cfg(test)]
            Self::File(f) => f.metadata(),
            #[cfg(all(test, windows))]
            Self::Exclusive(e) => e.metadata(),
        }
    }

    #[cfg(test)]
    pub(super) fn set_modified(&self, time: std::time::SystemTime) -> std::io::Result<()> {
        match self {
            Self::Projection(_) => Err(std::io::Error::other("generated projection is read-only")),
            Self::Streaming(..) => Err(std::io::Error::other("wire stream is read-only")),
            Self::Stable(_, _) => Err(std::io::Error::other("held upload source is read-only")),
            Self::File(f) => f.set_modified(time),
            #[cfg(windows)]
            Self::Exclusive(e) => e.set_modified(time),
        }
    }

    #[cfg(test)]
    pub(super) fn writer(&mut self) -> std::io::Result<Box<dyn std::io::Write + '_>> {
        match self {
            Self::Projection(_) => Err(std::io::Error::other("generated projection is read-only")),
            Self::Streaming(..) => Err(std::io::Error::other("wire stream is read-only")),
            Self::Stable(_, _) => Err(std::io::Error::other("held upload source is read-only")),
            Self::File(f) => Ok(Box::new(f)),
            #[cfg(windows)]
            Self::Exclusive(e) => Ok(Box::new(e.writer())),
        }
    }

    pub(super) fn reader_at(&self, at: u64) -> std::io::Result<cloudsync_transfer_io::file::Reader> {
        match self {
            Self::Projection(_) => Err(std::io::Error::other("generated projection is in memory")),
            Self::Streaming(..) => Err(std::io::Error::other("wire stream is sequential")),
            Self::Stable(s, _) => cloudsync_transfer_io::file::Reader::new(&s.open_reader().map_err(std::io::Error::from)?, at),
            #[cfg(test)]
            Self::File(f) => cloudsync_transfer_io::file::Reader::new(f, at),
            #[cfg(all(test, windows))]
            Self::Exclusive(e) => Ok(e.reader().at_offset(at)),
        }
    }

    #[cfg(test)]
    fn set_len(&self, len: u64) -> std::io::Result<()> {
        match self {
            Self::Projection(_) => Err(std::io::Error::other("generated projection is read-only")),
            Self::Streaming(..) => Err(std::io::Error::other("wire stream is read-only")),
            Self::Stable(_, _) => Err(std::io::Error::other("held upload source is read-only")),
            Self::File(f) => f.set_len(len),
            #[cfg(windows)]
            Self::Exclusive(e) => e.set_len(len),
        }
    }

    #[cfg(test)]
    fn write_all_at(&mut self, at: u64, data: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        match self {
            Self::Projection(_) => Err(std::io::Error::other("generated projection is read-only")),
            Self::Streaming(..) => Err(std::io::Error::other("wire stream is read-only")),
            Self::Stable(_, _) => Err(std::io::Error::other("held upload source is read-only")),
            Self::File(f) => {
                let mut w = cloudsync_transfer_io::file::Writer::new(f, at)?;
                let mut left = data;
                let mut off = at;
                while !left.is_empty() {
                    let chunk = &left[..left.len().min(128 * 1024)];
                    let n = cloudsync_transfer_io::wait(w.write_at(off, chunk.to_vec()))?;
                    off += n as u64;
                    left = &left[n..];
                }
                Ok(())
            }
            #[cfg(windows)]
            Self::Exclusive(e) => {
                let w = e.writer();
                let mut left = data;
                let mut off = at;
                while !left.is_empty() {
                    let chunk = &left[..left.len().min(128 * 1024)];
                    let n = cloudsync_transfer_io::wait(w.write_at(off, chunk.to_vec()))?;
                    off += n as u64;
                    left = &left[n..];
                }
                Ok(())
            }
        }
    }
}

fn read_block(file: &UploadSource, offset: u64, size: u64) -> Result<Bytes> {
    let len = size.min(CHUNK) as usize;
    if let UploadSource::Projection(bytes) = file {
        let off = usize::try_from(offset)?;
        let end = off.checked_add(len).context("projection range overflow")?;
        ensure!(end <= bytes.len(), "projection range exceeds bytes");
        // Projection bytes are already immutable. Share the exact checked
        // fragment, including on retries, rather than allocating and copying it.
        return Ok(bytes.slice(off..end));
    }
    let mut data = vec![0; len];
    let result = (|| -> Result<()> { if let UploadSource::Streaming(wire, _) = file {
        wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.read_at(offset, &mut data)?;
    } else {
        file.reader_at(offset)?.read_exact(&mut data)?;
    } Ok(()) })();
    result.map_err(|error| file.local_read_failure(error))?;
    Ok(data.into())
}

fn check_source(file: &UploadSource, before: &Metadata) -> Result<()> {
    file.verify_held()?;
    let after = file.metadata()?;
    if after.len() != before.len() || after.modified()? != before.modified()? {
        return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
    }
    Ok(())
}

fn check_source_optional(file: &UploadSource, before: Option<&Metadata>) -> Result<()> {
    if let Some(before) = before { check_source(file, before) } else { file.verify_held() }
}

fn response_json(response: Response) -> Result<Value> {
    http::read_json_bounded(response, 1024 * 1024, "invalid OneDrive upload response")
}

// Only sequential uploads are created here. An unexpected gap, an overlapping
// range, or a server offset beyond the attempted bytes cannot safely be resumed.
fn next_offset(status: &Value, total: u64) -> Result<u64> {
    let ranges = status["nextExpectedRanges"]
        .as_array()
        .context("missing OneDrive upload ranges")?;
    ensure!(ranges.len() == 1, "unexpected OneDrive upload gaps");
    let (start, end) = ranges[0]
        .as_str()
        .and_then(|s| s.split_once('-'))
        .context("invalid OneDrive upload range")?;
    let offset = start.parse::<u64>()?;
    ensure!(
        offset < total && (end.is_empty() || end.parse::<u64>()? == total - 1),
        "unexpected OneDrive upload range"
    );
    Ok(offset)
}

impl Drive {
    fn check_upload_target(&self, existing: Option<&Item>) -> Result<()> {
        if let Some(old) = existing {
            let now = self
                .get(&old.id)?
                .context("OneDrive upload target disappeared")?;
            ensure!(
                now.id == old.id
                    && now.etag == old.etag
                    && now.name == old.name
                    && now.parent_id == old.parent_id
                    && now.size == old.size
                    && !now.folder,
                "OneDrive upload target changed"
            );
        }
        Ok(())
    }

    pub(super) fn upload(
        &self,
        parent_id: &str,
        name: &str,
        existing: Option<&Item>,
        file: &mut UploadSource,
    ) -> Result<Item> {
        self.upload_observed(parent_id, name, existing, file, &mut |_| {})
    }

    pub(super) fn upload_observed(
        &self,
        parent_id: &str,
        name: &str,
        existing: Option<&Item>,
        file: &mut UploadSource,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Item> {
        validate_name(name)?;
        ensure!(!parent_id.is_empty(), "missing OneDrive upload parent");
        let before = file.source_metadata()?;
        ensure!(before.as_ref().is_none_or(|m| m.is_file()), "OneDrive upload requires a regular file");
        let size = file.size()?;
        cloudsync_base::storage_capability::preflight_unsplit_upload_limit_for_dir(
            parent_id,
            name,
            size,
            self,
        )?;
        let local_mtime = before.as_ref().and_then(|m| m.modified().ok())
            .and_then(system_time_to_unix)
            .and_then(|secs| format_rfc3339(secs).ok().map(|rfc| (secs, rfc)));
        let target = match existing {
            Some(old) => {
                ensure!(
                    !old.folder
                        && old.id != parent_id
                        && old.parent_id == parent_id
                        && old.name == name
                        && !old.etag.trim().is_empty()
                        && old.etag.trim() != "*",
                    "OneDrive replacement requires a matching file and eTag"
                );
                self.item_url(&old.id)
            }
            None => format!("{}:/{}:", self.item_url(parent_id), segment(name)),
        };
        let simple = size <= SIMPLE_UPLOAD_LIMIT;
        let mut sent = SentHashes::new();
        let response = if simple {
            let bytes = read_block(file, 0, size)?;
            sent.update(&bytes, file.track_sent_blake3());
            file.verify_sent(&sent.blake3)?;
            self.check_upload_target(existing)?;
            check_source_optional(file, before.as_ref())?;
            // Content PUT defaults to replacing a namesake. Opt out explicitly,
            // including for empty files which have no uploadable byte ranges.
            let url = if existing.is_some() {
                format!("{target}/content")
            } else {
                format!("{target}/content?@microsoft.graph.conflictBehavior=fail")
            };
            self.http.request(Method::PUT, &url, |request| {
                let request = match existing {
                    Some(old) => request.header(header::IF_MATCH, &old.etag),
                    None => request.header(header::IF_NONE_MATCH, "*"),
                };
                request
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(header::CONTENT_LENGTH, bytes.len())
                    .body(bytes.clone())
            })?
        } else {
            let url = format!("{target}/createUploadSession");
            self.check_upload_target(existing)?;
            let mut item_meta = serde_json::Map::new();
            if existing.is_none() {
                item_meta.insert("name".into(), json!(name));
                item_meta.insert("@microsoft.graph.conflictBehavior".into(), json!("fail"));
            }
            if let Some((_, ref rfc)) = local_mtime {
                item_meta.insert(
                    "fileSystemInfo".into(),
                    json!({ "lastModifiedDateTime": rfc }),
                );
            }
            let session_body = if item_meta.is_empty() {
                json!({})
            } else {
                json!({ "item": Value::Object(item_meta) })
            };
            let start = self
                .http
                .request(Method::POST, &url, |request| match existing {
                    Some(old) => request
                        .header(header::IF_MATCH, &old.etag)
                        .json(&session_body),
                    None => request.json(&session_body),
                })?;
            ensure!(
                start.status() == StatusCode::OK,
                "OneDrive upload session creation failed ({})",
                start.status()
            );
            let session = response_json(start)?;
            let signed = Zeroizing::new(
                session["uploadUrl"]
                    .as_str()
                    .context("missing OneDrive upload URL")?
                    .to_owned(),
            );
            drop(session);
            self.http.validate_external(signed.as_str())?;
            match self.upload_fragments(signed.as_str(), file, before.as_ref(), size, existing, progress, &mut sent) {
                Ok(response) => response,
                Err(err) => {
                    // Cancel only this private session, never the target item.
                    let _ = self.http.external(Method::DELETE, signed.as_str(), |r| r);
                    return Err(err);
                }
            }
        };
        ensure!(
            matches!(response.status(), StatusCode::OK | StatusCode::CREATED),
            "OneDrive upload failed ({})",
            response.status()
        );
        let (mut item, mut verify) = self.receipt(response_json(response)?)?;
        ensure!(
            !item.folder
                && item.id != parent_id
                && item.parent_id == parent_id
                && item.name == name
                && item.size == size
                && existing.is_none_or(|old| item.id == old.id),
            "OneDrive upload returned a different item or size"
        );
        // Simple PUT /content cannot carry fileSystemInfo in its raw body.
        // Preserve native fileSystemInfo.lastModifiedDateTime via conditional PATCH.
        if simple {
            if let Some((mtime_secs, ref mtime_rfc)) = local_mtime {
                if item.modified != mtime_secs {
                    let prior_hashes = item.hashes.clone();
                    let (mut patched, patch_verify) = self.set_modified(&item, mtime_rfc)?;
                    patched.hashes = prior_hashes.merge(&patched.hashes)?;
                    item = patched;
                    verify |= patch_verify;
                }
            }
        }
        let sent_digest = file.stream_digest()?.unwrap_or_else(|| sent.blake3.finalize());
        let native_verified=sent.verify(&item.hashes)?;
        if verify || !native_verified {
            let mut remote = blake3::Hasher::new();
            self.download(&item, 0, item.size, &mut remote)?;
            ensure!(
                sent_digest == remote.finalize(),
                "OneDrive upload readback differs"
            );
        }
        check_source_optional(file, before.as_ref())?;
        Ok(item)
    }

    fn upload_fragments(
        &self,
        signed: &str,
        file: &mut UploadSource,
        before: Option<&Metadata>,
        total: u64,
        existing: Option<&Item>,
        progress: &mut dyn FnMut(u64),
        sent: &mut SentHashes,
    ) -> Result<Response> {
        let mut offset = 0;
        while offset < total {
            let data = read_block(file, offset, total - offset)?;
            let next = offset + data.len() as u64;
            sent.update(&data, file.track_sent_blake3());
            if next == total { file.verify_sent(&sent.blake3)?; }
            let range = format!("bytes {offset}-{}/{total}", next - 1);
            let mut retries = 0;
            loop {
                if next == total {
                    // If-Match applies to session creation. Recheck the
                    // revision immediately before the auto-committing PUT.
                    self.check_upload_target(existing)?;
                    check_source_optional(file, before)?;
                    file.verify_sent(&sent.blake3)?;
                }
                let result = self.http.external(Method::PUT, signed, |r| {
                    r.header(header::CONTENT_RANGE, &range)
                        .header(header::CONTENT_LENGTH, data.len())
                        .body(data.clone())
                });
                match result {
                    Ok(r) if matches!(r.status(), StatusCode::OK | StatusCode::CREATED) => {
                        ensure!(next == total, "premature OneDrive upload completion");
                        return Ok(r);
                    }
                    Ok(r) if r.status() == StatusCode::ACCEPTED => {
                        ensure!(
                            next_offset(&response_json(r)?, total)? == next,
                            "unexpected OneDrive upload position"
                        );
                        break;
                    }
                    Ok(r)
                        if !r.status().is_server_error()
                            && r.status() != StatusCode::RANGE_NOT_SATISFIABLE =>
                    {
                        bail!("OneDrive upload fragment failed ({})", r.status());
                    }
                    _ => {}
                }
                // Never replay an ambiguous commit blindly. Recover only from
                // a live session confirming exactly what remains to send.
                ensure!(retries < 2, "OneDrive upload retry limit reached");
                cloudsync_transfer_io::sleep(Duration::from_millis(500 << retries));
                retries += 1;
                let status = self.http.external(Method::GET, signed, |r| r)?;
                ensure!(
                    status.status() == StatusCode::OK,
                    "OneDrive upload outcome unknown ({})",
                    status.status()
                );
                let resume = next_offset(&response_json(status)?, total)?;
                if resume == next {
                    break;
                }
                ensure!(resume == offset, "inconsistent OneDrive upload status");
            }
            offset = next;
            progress(offset);
        }
        bail!("missing OneDrive upload completion")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::io::Write;

    #[test]
    fn projection_read_block_shares_checked_fragments_on_retries() -> Result<()> {
        let chunk = CHUNK as usize;
        let mut payload = vec![0x6d; chunk + 3];
        payload[0] = 1;
        payload[chunk - 1] = 2;
        payload[chunk..].copy_from_slice(&[0xff, 0x00, 0x8a]);
        let original = Bytes::from(payload);
        let source = UploadSource::from_projection(original.clone());

        // A requested extent larger than CHUNK is capped exactly as before.
        // Retrying a fragment yields the same bytes and shares its storage.
        let first = read_block(&source, 0, u64::MAX)?;
        let retry = read_block(&source, 0, original.len() as u64)?;
        assert_eq!(first.len(), chunk);
        assert_eq!(first.as_ref(), &original[..chunk]);
        assert_eq!(retry, first);
        assert_eq!(first.as_ptr(), original.as_ptr());
        assert_eq!(retry.as_ptr(), first.as_ptr());

        let middle = read_block(&source, 1, 2)?;
        assert_eq!(middle.as_ref(), &original[1..3]);
        assert_eq!(middle.as_ptr(), original[1..].as_ptr());

        let tail = read_block(&source, CHUNK, 3)?;
        assert_eq!(tail.as_ref(), &[0xff, 0x00, 0x8a]);
        assert_eq!(tail.as_ptr(), original[chunk..].as_ptr());
        assert!(read_block(&source, original.len() as u64, 0)?.is_empty());
        assert!(read_block(&source, 0, 0)?.is_empty());
        assert!(read_block(&source, CHUNK, 4).is_err());
        assert!(read_block(&source, original.len() as u64 + 1, 0).is_err());
        assert!(read_block(&source, u64::MAX, 1).is_err());
        assert!(read_block(&source, u64::MAX, 0).is_err());

        let empty = UploadSource::from_projection(Bytes::new());
        assert!(read_block(&empty, 0, 0)?.is_empty());
        assert!(read_block(&empty, 0, 1).is_err());

        // The actual sent-byte digest remains a separate proof from the
        // projection source, including the final partial fragment.
        let mut sent = blake3::Hasher::new();
        sent.update(&first);
        sent.update(&tail);
        source.verify_sent(&sent)?;
        sent.update(b"foreign");
        assert!(source.verify_sent(&sent).is_err());
        Ok(())
    }

    #[test]
    fn held_source_rejects_wrong_transmitted_digest_without_snapshot() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().join("ordinary.bin");
        std::fs::write(&p, b"source")?;
        let stable = cloudsync_base::upload_source::StableUploadSource::open(&p)?;
        let source = UploadSource::from_stable(stable, blake3::hash(b"source").to_hex().to_string());
        let bytes = read_block(&source, 0, 6)?;
        let mut exact = blake3::Hasher::new(); exact.update(&bytes);
        source.verify_sent(&exact)?;
        let mut wrong = blake3::Hasher::new(); wrong.update(b"change");
        assert!(source.verify_sent(&wrong).is_err());
        assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    fn fixture_item(tag: &str) -> Value {
        json!({
            "id":"item", "name":"data.bin", "size": CHUNK+1, "file":{},
            "eTag":tag, "parentReference":{"driveId":"drive","id":"root"},
            "lastModifiedDateTime":"2026-01-02T03:04:05Z"
        })
    }

    #[test]
    fn upload_session_separates_credentials_and_cancels_stale_replacement() -> Result<()> {
        use super::super::http::Http;
        use axum::{
            extract::DefaultBodyLimit,
            http::{HeaderMap, Uri},
            Json, Router,
        };
        use std::{
            collections::HashMap,
            io::SeekFrom,
            sync::{Arc, Mutex},
        };

        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let http = Http::new(&HashMap::from([
            ("test_endpoint".into(), format!("{origin}/v1.0")),
            ("access_token".into(), "test".into()),
        ]))?;
        let drive = Drive {
            http,
            drive_id: "drive".into(),
            root_id: "root".into(),
            drive_root_id: "root".into(),
            actual_drive_type: None,
        };
        let calls = Arc::new(Mutex::new(0));
        let received = calls.clone();
        // The positive create receipt is derived from its actual accepted body.
        let observed = Arc::new(Mutex::new(super::super::hashes::QuickXorHash::new()));
        let router = Router::new()
            .fallback(
                move |method: Method, uri: Uri, headers: HeaderMap, data: Bytes| {
                    let received = received.clone();
                    let observed = observed.clone();
                    let signed = format!("{origin}/upload?token=private");
                    async move {
                        let mut count = received.lock().unwrap();
                        *count += 1;
                        let path = uri.path();
                        if path == "/upload" {
                            assert_eq!(uri.query(), Some("token=private"));
                            assert!(!headers.contains_key(header::AUTHORIZATION));
                        } else {
                            assert_eq!(headers[header::AUTHORIZATION], "Bearer test");
                        }
                        let (status, value) = match *count {
                            1 => {
                                assert_eq!(method, Method::POST);
                                assert_eq!(
                                    path,
                                    "/v1.0/drives/drive/items/root:/data.bin:/createUploadSession"
                                );
                                let body: Value = serde_json::from_slice(&data).unwrap();
                                assert_eq!(
                                    body["item"]["@microsoft.graph.conflictBehavior"],
                                    "fail"
                                );
                                assert_eq!(body["item"]["name"], "data.bin");
                                assert_eq!(
                                    body["item"]["fileSystemInfo"]["lastModifiedDateTime"],
                                    "2024-06-15T12:30:45Z"
                                );
                                (StatusCode::OK, json!({"uploadUrl":signed}))
                            }
                            2 | 6 => {
                                assert_eq!(method, Method::PUT);
                                assert_eq!(path, "/upload");
                                assert_eq!(
                                    headers[header::CONTENT_RANGE],
                                    "bytes 0-10485759/10485761"
                                );
                                assert_eq!(headers[header::CONTENT_LENGTH], "10485760");
                                assert_eq!(data.len(), CHUNK as usize);
                                assert!(data.iter().all(|b| *b == 0));
                                if *count == 2 { observed.lock().unwrap().update(&data); }
                                (
                                    StatusCode::ACCEPTED,
                                    json!({"nextExpectedRanges":["10485760-"]}),
                                )
                            }
                            3 => {
                                assert_eq!(method, Method::PUT);
                                assert_eq!(path, "/upload");
                                assert_eq!(
                                    headers[header::CONTENT_RANGE],
                                    "bytes 10485760-10485760/10485761"
                                );
                                assert_eq!(headers[header::CONTENT_LENGTH], "1");
                                assert_eq!(data.as_ref(), b"!");
                                let mut held = observed.lock().unwrap();
                                held.update(&data);
                                let digest = std::mem::take(&mut *held).finalize_base64();
                                let mut item = fixture_item("\"v1\"");
                                item["file"]["hashes"] = json!({"quickXorHash": digest});
                                (StatusCode::CREATED, item)
                            }
                            4 | 7 | 9 => {
                                assert_eq!(method, Method::GET);
                                assert_eq!(path, "/v1.0/drives/drive/items/item");
                                let tag = if *count == 4 { "\"v1\"" } else { "\"v2\"" };
                                (StatusCode::OK, fixture_item(tag))
                            }
                            5 => {
                                assert_eq!(method, Method::POST);
                                assert_eq!(
                                    path,
                                    "/v1.0/drives/drive/items/item/createUploadSession"
                                );
                                assert_eq!(headers[header::IF_MATCH], "\"v1\"");
                                let body: Value = serde_json::from_slice(&data).unwrap();
                                assert_eq!(
                                    body["item"]["fileSystemInfo"]["lastModifiedDateTime"],
                                    "2024-06-15T12:30:45Z"
                                );
                                (StatusCode::OK, json!({"uploadUrl":signed}))
                            }
                            8 => {
                                assert_eq!(method, Method::DELETE);
                                assert_eq!(path, "/upload");
                                (StatusCode::OK, json!({}))
                            }
                            _ => panic!("unexpected upload request"),
                        };
                        (status, Json(value))
                    }
                },
            )
            .layer(DefaultBodyLimit::max(CHUNK as usize));
        runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });

        let mut source = UploadSource::create_temp(&std::env::temp_dir())?;
        source.set_len(CHUNK)?;
        source.write_all_at(CHUNK, b"!")?;
        source.set_modified(
            super::super::unix_to_system_time(
                super::super::parse_rfc3339("2024-06-15T12:30:45Z")?,
            )
            .unwrap(),
        )?;
        let item = drive.upload("root", "data.bin", None, &mut source)?;
        assert_eq!(item.etag, "\"v1\"");
        for expected_calls in [8, 9] {
            let err = drive
                .upload("root", "data.bin", Some(&item), &mut source)
                .unwrap_err();
            assert!(err.to_string().contains("target changed"));
            assert_eq!(*calls.lock().unwrap(), expected_calls);
            source.set_len(0)?;
        }
        Ok(())
    }

    #[test]
    fn fragment_source_is_bounded_and_detects_changes() -> Result<()> {
        let mut f = UploadSource::create_temp(&std::env::temp_dir())?;
        f.set_len(CHUNK + 1)?;
        let before = f.metadata()?;
        assert_eq!(read_block(&f, 0, before.len())?.len() as u64, CHUNK);
        assert_eq!(read_block(&f, CHUNK, 1)?.len(), 1);
        assert!(read_block(&f, CHUNK + 1, 1).is_err());
        check_source(&f, &before)?;
        f.write_all_at(CHUNK + 1, &[1])?;
        assert!(check_source(&f, &before).is_err());
        Ok(())
    }

    #[test]
    fn accept_only_a_single_remaining_suffix() {
        for valid in ["16-", "16-31"] {
            assert_eq!(
                next_offset(&json!({"nextExpectedRanges": [valid]}), 32).unwrap(),
                16
            );
        }
        for invalid in [
            json!([]),
            json!(["16-17", "19-"]),
            json!(["32-"]),
            json!(["bad"]),
            json!(["16-10"]),
            json!(["16-32"]),
            json!([16]),
        ] {
            assert!(next_offset(&json!({"nextExpectedRanges": invalid}), 32).is_err());
        }
    }

    #[test]
    fn upload_session_rejects_untrusted_upload_url_without_leaking_secret() -> Result<()> {
        use super::super::http::Http;
        use axum::{Json, Router};
        use std::collections::HashMap;

        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let router = Router::new().fallback(|| async {
            (
                StatusCode::OK,
                Json(json!({"uploadUrl": "https://169.254.169.254/upload?cap=topsecret"})),
            )
        });
        runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });
        let drive = Drive {
            http: Http::new(&HashMap::from([
                ("test_endpoint".into(), format!("{origin}/v1.0")),
                ("access_token".into(), "test".into()),
            ]))?,
            drive_id: "drive".into(),
            root_id: "root".into(),
            drive_root_id: "root".into(),
            actual_drive_type: None,
        };
        let mut source = UploadSource::create_temp(&std::env::temp_dir())?;
        source.set_len(SIMPLE_UPLOAD_LIMIT + 1)?;
        let err = drive
            .upload("root", "large.bin", None, &mut source)
            .unwrap_err();
        assert!(!format!("{err:#}").contains("topsecret"));
        Ok(())
    }

    #[test]
    fn files_over_4_mib_use_upload_session_and_verify_returned_hashes() -> Result<()> {
        use super::super::http::Http;
        use axum::{
            extract::DefaultBodyLimit,
            http::{HeaderMap, Uri},
            Json, Router,
        };
        use std::{
            collections::HashMap,
            io::SeekFrom,
            sync::{Arc, Mutex},
        };

        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let drive = Drive {
            http: Http::new(&HashMap::from([
                ("test_endpoint".into(), format!("{origin}/v1.0")),
                ("access_token".into(), "test".into()),
            ]))?,
            drive_id: "drive".into(),
            root_id: "root".into(),
            drive_root_id: "root".into(),
            actual_drive_type: None,
        };
        let total = SIMPLE_UPLOAD_LIMIT + 1;
        let bad_hash = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let calls = Arc::new(Mutex::new(0usize));
        let router = Router::new()
            .fallback({
                let bad_hash = bad_hash.clone();
                let calls = calls.clone();
                move |method: Method, uri: Uri, headers: HeaderMap, data: Bytes| {
                    let signed = format!("{origin}/session");
                    let bad = bad_hash.load(std::sync::atomic::Ordering::SeqCst);
                    let calls = calls.clone();
                    async move {
                        *calls.lock().unwrap() += 1;
                        if method == Method::POST {
                            assert_eq!(
                                uri.path(),
                                "/v1.0/drives/drive/items/root:/five.bin:/createUploadSession"
                            );
                            return (StatusCode::OK, Json(json!({"uploadUrl": signed})));
                        }
                        assert_eq!(method, Method::PUT);
                        assert_eq!(uri.path(), "/session");
                        assert_eq!(
                            headers[header::CONTENT_RANGE],
                            format!("bytes 0-{}/{total}", total - 1)
                        );
                        let hashes = if bad {
                            json!({"quickXorHash": "AAAAAAAAAAAAAAAAAAAAAAAAAAA="})
                        } else {
                            super::super::hashes::compute_all(&data)
                        };
                        (
                            StatusCode::CREATED,
                            Json(json!({
                                "id": "five",
                                "name": "five.bin",
                                "size": total,
                                "file": {"hashes": hashes},
                                "eTag": "\"v1\"",
                                "parentReference": {"driveId": "drive", "id": "root"},
                                "fileSystemInfo": {"lastModifiedDateTime": "2026-01-02T03:04:05Z"}
                            })),
                        )
                    }
                }
            })
            .layer(DefaultBodyLimit::max(CHUNK as usize));
        runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });

        let mut source = UploadSource::create_temp(&std::env::temp_dir())?;
        source.set_len(SIMPLE_UPLOAD_LIMIT)?;
        source.write_all_at(SIMPLE_UPLOAD_LIMIT, b"X")?;
        let item = drive.upload("root", "five.bin", None, &mut source)?;
        assert_eq!(item.id, "five");
        assert!(item.hashes.quick_xor.is_some());
        assert_eq!(*calls.lock().unwrap(), 2);

        bad_hash.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = drive
            .upload("root", "five.bin", None, &mut source)
            .unwrap_err();
        assert!(err.to_string().contains("quickXorHash"));
        Ok(())
    }

    #[test]
    fn selected_upload_qx_or_exact_readback_no_unsafe_replay()->Result<()>{
        use super::super::http::Http;
        use axum::{body::Body,extract::Request,http::Response as AxumResponse,Router};
        use std::{collections::HashMap,sync::{Arc,atomic::{AtomicUsize,Ordering}}};
        cloudsync_base::storage_config::initialize_tls();
        let runtime=tokio::runtime::Runtime::new()?;
        let socket=runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1",0)))?;
        let origin=format!("http://{}",socket.local_addr()?);
        let mode=Arc::new(AtomicUsize::new(0));
        let put=Arc::new(AtomicUsize::new(0));
        let get=Arc::new(AtomicUsize::new(0));
        let app=Router::new().fallback({
            let (mode,put,get)=(mode.clone(),put.clone(),get.clone());
            move |req:Request|{
                let (mode,put,get)=(mode.load(Ordering::SeqCst),put.clone(),get.clone());
                async move{
                    assert_eq!(req.headers()[header::AUTHORIZATION],"Bearer test");
                    let path=req.uri().path().to_owned();
                    let method=req.method().clone();
                    let meta=json!({
                        "id":"owned","name":"owned.bin","size":7,"eTag":"\"v1\"",
                        "file":{"hashes":if mode==0{super::super::hashes::compute_all(b"payload")}else{json!({})}},
                        "parentReference":{"driveId":"drive","id":if mode==3{"foreign"}else{"root"}},
                        "fileSystemInfo":{"lastModifiedDateTime":"2026-01-02T03:04:05Z"}
                    });
                    if method==Method::PUT{
                        assert_eq!(path,"/v1.0/drives/drive/items/root:/owned.bin:/content");
                        put.fetch_add(1,Ordering::SeqCst);
                        let body=axum::body::to_bytes(req.into_body(),64).await.unwrap();
                        assert_eq!(&body[..],b"payload");
                        return AxumResponse::builder().status(201).body(Body::from(meta.to_string())).unwrap()
                    }
                    assert_eq!(method,Method::GET);
                    get.fetch_add(1,Ordering::SeqCst);
                    let body=if path.ends_with("/content"){
                        assert_eq!(path,"/v1.0/drives/drive/items/owned/content");
                        if mode==2{b"changed".to_vec()}else{b"payload".to_vec()}
                    }else{assert_eq!(path,"/v1.0/drives/drive/items/owned");meta.to_string().into_bytes()};
                    AxumResponse::builder().status(200).body(Body::from(body)).unwrap()
                }
            }
        });
        runtime.spawn(async move{axum::serve(socket,app).await.unwrap()});
        let drive=Drive{http:Http::new(&HashMap::from([
            ("test_endpoint".into(),format!("{origin}/v1.0")),("access_token".into(),"test".into())
        ]))?,drive_id:"drive".into(),root_id:"root".into(),drive_root_id:"root".into(),actual_drive_type:None};
        for (m,ok,gets) in [(0,true,0),(1,true,3),(2,false,3),(3,false,0)]{
            mode.store(m,Ordering::SeqCst);
            let before=get.load(Ordering::SeqCst);
            let mut source=UploadSource::from_projection(Bytes::from_static(b"payload"));
            assert_eq!(drive.upload("root","owned.bin",None,&mut source).is_ok(),ok);
            assert_eq!(get.load(Ordering::SeqCst)-before,gets,"mode {m}");
            assert_eq!(put.load(Ordering::SeqCst),m+1,"no retry after ambiguous receipt");
        }
        Ok(())
    }
    #[test]
    fn upload_session_resumes_from_next_expected_ranges_after_503() -> Result<()> {
        use super::super::http::Http;
        use axum::{
            extract::DefaultBodyLimit,
            http::{HeaderMap, Uri},
            Json, Router,
        };
        use std::{
            collections::HashMap,
            io::SeekFrom,
            sync::{Arc, Mutex},
        };

        cloudsync_base::storage_config::initialize_tls();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let socket = runtime.block_on(tokio::net::TcpListener::bind(("127.0.0.1", 0)))?;
        let origin = format!("http://{}", socket.local_addr()?);
        let drive = Drive {
            http: Http::new(&HashMap::from([
                ("test_endpoint".into(), format!("{origin}/v1.0")),
                ("access_token".into(), "test".into()),
            ]))?,
            drive_id: "drive".into(),
            root_id: "root".into(),
            drive_root_id: "root".into(),
            actual_drive_type: None,
        };
        let total = CHUNK + 1;
        let step = Arc::new(Mutex::new(0usize));
        // Server-side native receipt covers exactly the accepted request bodies.
        let observed = Arc::new(Mutex::new(super::super::hashes::QuickXorHash::new()));
        let router = Router::new()
            .fallback({
                let step = step.clone();
                let observed = observed.clone();
                move |method: Method, uri: Uri, headers: HeaderMap, data: Bytes| {
                    let signed = format!("{origin}/resume-session");
                    let step = step.clone();
                    let observed = observed.clone();
                    async move {
                        let mut s = step.lock().unwrap();
                        *s += 1;
                        match *s {
                            1 => {
                                assert_eq!(method, Method::POST);
                                (StatusCode::OK, Json(json!({"uploadUrl": signed})))
                            }
                            // First fragment fails with 503 after server actually received it.
                            2 => {
                                assert_eq!(method, Method::PUT);
                                assert_eq!(uri.path(), "/resume-session");
                                assert_eq!(
                                    headers[header::CONTENT_RANGE],
                                    format!("bytes 0-{}/{total}", CHUNK - 1)
                                );
                                assert!(!headers.contains_key(header::AUTHORIZATION));
                                assert_eq!(data.len(), CHUNK as usize);
                                assert!(data.iter().all(|byte| *byte == 0));
                                observed.lock().unwrap().update(&data);
                                (StatusCode::SERVICE_UNAVAILABLE, Json(json!({})))
                            }
                            // Client queries session status via GET {uploadUrl}; server confirms offset CHUNK.
                            3 => {
                                assert_eq!(method, Method::GET);
                                assert_eq!(uri.path(), "/resume-session");
                                assert!(!headers.contains_key(header::AUTHORIZATION));
                                (
                                    StatusCode::OK,
                                    Json(json!({"nextExpectedRanges": [format!("{CHUNK}-")]})),
                                )
                            }
                            // Client resumes cleanly at final 1-byte fragment without replaying chunk 0!
                            4 => {
                                assert_eq!(method, Method::PUT);
                                assert_eq!(uri.path(), "/resume-session");
                                assert_eq!(
                                    headers[header::CONTENT_RANGE],
                                    format!("bytes {CHUNK}-{CHUNK}/{total}")
                                );
                                assert_eq!(data.as_ref(), b"Z");
                                assert!(!headers.contains_key(header::AUTHORIZATION));
                                let mut held = observed.lock().unwrap();
                                held.update(&data);
                                let digest = std::mem::take(&mut *held).finalize_base64();
                                let mut item = fixture_item("\"resumed-v1\"");
                                item["file"]["hashes"] = json!({"quickXorHash": digest});
                                (StatusCode::CREATED, Json(item))
                            }
                            n => panic!("unexpected upload resume step {n}: {method} {uri}"),
                        }
                    }
                }
            })
            .layer(DefaultBodyLimit::max(CHUNK as usize));
        runtime.spawn(async move { axum::serve(socket, router).await.unwrap() });

        let mut source = UploadSource::create_temp(&std::env::temp_dir())?;
        source.set_len(CHUNK)?;
        source.write_all_at(CHUNK, b"Z")?;
        let item = drive.upload("root", "data.bin", None, &mut source)?;
        assert_eq!(item.etag, "\"resumed-v1\"");
        assert_eq!(*step.lock().unwrap(), 4);
        Ok(())
    }
}
