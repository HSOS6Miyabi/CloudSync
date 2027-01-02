//! Native Drive mutations: single-shot multipart (<= 5 MiB with CSPRNG
//! collision-checked boundaries), chunked resumable uploads (> 5 MiB with
//! `Location`, `Content-Range`, `308 Resume Incomplete`, `Range` resume,
//! `bytes */total` status probe, and `DELETE` abort cleanup), ID-addressed
//! moves/renames, and single-file trash.
use super::{
    http::{is_retryable_403, json, parse_retry_after, Client, RetryPolicy},
    listing::{validate_metadata, FIELDS},
    parse_rfc3339, valid_id, Item, FOLDER,
};
use anyhow::{bail, ensure, Context, Result};
use reqwest::{
    header::{HeaderMap, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, IF_MATCH, LOCATION, RANGE},
    Method, StatusCode,
};
use serde::Deserialize;
use serde_json::{json, Value};
use protocol_digest::Digest;
use std::{
    io::{self, Read},
};

const WRITE_QUERY: [(&str, &str); 2] = [("supportsAllDrives", "true"), ("fields", FIELDS)];
const BOUNDARY_SCAN_CHUNK: usize = 64 * 1024;
const MAX_BOUNDARY_ATTEMPTS: usize = 8;

/// Google Drive API v3 recommends resumable uploads for files larger than 5 MiB.
pub(super) const RESUMABLE_THRESHOLD: u64 = 5 * 1024 * 1024;
/// Drive API v3 requires non-final resumable chunks to be multiples of 256 KiB.
pub(super) const RESUMABLE_CHUNK_GRANULARITY: usize = 256 * 1024;
pub(super) const RESUMABLE_CHUNK_SIZE: usize = 32 * RESUMABLE_CHUNK_GRANULARITY;

fn check_target(id: &str, parent: &str, name: &str) -> Result<()> {
    ensure!(
        valid_id(id) && id != "root" && valid_id(parent) && parent != id,
        "invalid Google Drive mutation target"
    );
    ensure!(
        !name.contains('/') && cloudsync_base::model::valid_path(name),
        "invalid Google Drive child name"
    );
    Ok(())
}

fn verify_location(item: &Item, id: &str, parent: &str, name: &str) -> Result<()> {
    ensure!(
        item.id == id && item.name == name && item.parents == [parent] && !item.trashed,
        "Google Drive object identity or location changed"
    );
    Ok(())
}

fn verify_revision(result: &Item, previous: Option<&Item>) -> Result<()> {
    validate_metadata(result)?;
    if let Some(old) = previous {
        ensure!(
            result.drive_id == old.drive_id
                && result.version.parse::<u64>()? > old.version.parse::<u64>()?,
            "Google Drive did not confirm a new revision in the same drive"
        );
    }
    Ok(())
}

fn verify_metadata_change(result: &Item, old: &Item) -> Result<()> {
    verify_revision(result, Some(old))?;
    ensure!(
        result.id == old.id
            && result.mime_type == old.mime_type
            && result.size == old.size
            && result.sha256_checksum == old.sha256_checksum
            && result.md5_checksum == old.md5_checksum,
        "Google Drive object or content changed during metadata update"
    );
    Ok(())
}

fn check_mime(mime: &str) -> Result<()> {
    ensure!(
        !mime.trim().is_empty()
            && mime.len() <= 255
            && mime.bytes().all(|b| b == b' ' || b.is_ascii_graphic()),
        "invalid Google Drive media type"
    );
    Ok(())
}

fn generate_boundary() -> Result<String> {
    let mut raw = [0u8; 24];
    getrandom::fill(&mut raw).map_err(|_| anyhow::anyhow!("random boundary unavailable"))?;
    let mut out = String::with_capacity(raw.len() * 2);
    for b in raw {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && memchr::memmem::find(haystack, needle).is_some()
}

#[derive(Clone)]
pub(super) enum NativeSent {
    Sha256(protocol_digest::Sha256),
    Md5(protocol_digest::Md5),
}

#[derive(Default)]
pub(super) struct StableReceipt {
    native: Option<NativeSent>,
    // The HTTP layer intentionally redacts transport exception details. Retain
    // only actual local typed evidence when a streaming request body aborts.
    deferred: Option<cloudsync_base::upload_source::UploadSourceError>,
}
impl NativeSent {
    // Actual binary-upload contract: Drive publishes MD5; SHA256 is optional.
    #[inline]
    pub(super) fn new() -> Self { Self::Md5(protocol_digest::Md5::new()) }
    /// The actual version metadata precedes any body read; select one
    /// strongest published checksum, never fallback after selection.
    #[inline]
    pub(super) fn for_item(item:&Item)->Result<Self>{
        if item.sha256_checksum.is_some(){Ok(Self::Sha256(protocol_digest::Sha256::new()))}
        else if item.md5_checksum.is_some(){Ok(Self::Md5(protocol_digest::Md5::new()))}
        else{anyhow::bail!("Google Drive selected file has no native checksum")}
    }
    #[inline]
    pub(super) fn update(&mut self,data:&[u8]){
        match self{
            Self::Sha256(h)=>h.update(data),
            Self::Md5(h)=>h.update(data),
        }
    }
    #[inline]
    pub(super) fn verify(self,item:&Item)->Result<()>{
        match self{
            Self::Sha256(h)=>{
                let expected=item.sha256_checksum.as_deref().context("Google Drive selected SHA256 missing")?;
                ensure!(hex::encode(h.finalize()).eq_ignore_ascii_case(expected),"Google Drive wire SHA256 mismatch");
            }
            Self::Md5(h)=>{
                let expected=item.md5_checksum.as_deref().context("Google Drive selected MD5 missing")?;
                ensure!(hex::encode(h.finalize()).eq_ignore_ascii_case(expected),"Google Drive wire MD5 mismatch");
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(super) enum UploadSource {
    Stable(std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>, String, std::sync::Arc<std::sync::Mutex<StableReceipt>>),
    Projection(bytes::Bytes),
    Streaming(std::sync::Arc<std::sync::Mutex<cloudsync_base::storage_transforms::UploadWire>>, Option<std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>>),
    #[cfg(test)]
    File(std::sync::Arc<std::fs::File>),
    #[cfg(all(test, windows))]
    Exclusive(std::sync::Arc<cloudsync_transfer_io::file::Exclusive>),
}

impl UploadSource {
    pub(super) fn from_stable(source: cloudsync_base::upload_source::StableUploadSource, expected_digest: String) -> Self {
        Self::Stable(std::sync::Arc::new(source), expected_digest, std::sync::Arc::new(std::sync::Mutex::new(StableReceipt::default())))
    }
    pub(super) fn from_stream(wire: cloudsync_base::storage_transforms::UploadWire, source: Option<std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>>) -> Self {
        Self::Streaming(std::sync::Arc::new(std::sync::Mutex::new(wire.with_drive_md5())), source)
    }
    pub(super) fn from_parts(parts: &[bytes::Bytes]) -> Result<Self> {
        Ok(Self::from_stream(cloudsync_base::storage_transforms::UploadWire::from_parts(parts)?, None))
    }
    pub(super) fn from_projection(bytes: bytes::Bytes) -> Self { Self::Projection(bytes) }
    pub(super) fn projection(&self) -> Option<&[u8]> {
        if let Self::Projection(bytes) = self { Some(bytes) } else { None }
    }

    // Only an immutable projection can share its exact bytes with the HTTP
    // body. File and transform streams retain their existing read path.
    fn projection_slice(&self, offset: u64, len: usize) -> Result<Option<bytes::Bytes>> {
        if let Self::Projection(bytes) = self {
            let off = usize::try_from(offset)?;
            let end = off.checked_add(len).context("projection range overflow")?;
            ensure!(end <= bytes.len(), "projection range exceeds bytes");
            Ok(Some(bytes.slice(off..end)))
        } else {
            Ok(None)
        }
    }

    pub(super) fn stable(&self) -> Option<(std::sync::Arc<cloudsync_base::upload_source::StableUploadSource>, &str)> {
        if let Self::Stable(source, digest, _) = self { Some((source.clone(), digest)) } else { None }
    }
    pub(super) fn size(&self) -> Result<u64> {
        if let Self::Projection(bytes) = self { return Ok(bytes.len() as u64); }
        if let Self::Streaming(wire, _) = self { return Ok(wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.len()); }
        Ok(self.metadata()?.len())
    }
    pub(super) fn read_block(&self, offset: u64, out: &mut [u8]) -> Result<()> {
        let result = (|| -> Result<()> { if let Self::Projection(bytes) = self {
            let off = usize::try_from(offset)?;
            let end = off.checked_add(out.len()).context("projection range overflow")?;
            out.copy_from_slice(bytes.get(off..end).context("projection range exceeds bytes")?);
        } else if let Self::Streaming(wire, _) = self {
            wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.read_at(offset, out)?;
        } else { self.reader_at(offset)?.read_exact(out)?; } Ok(()) })();
        result.map_err(|error| self.local_read_failure(error))
    }
    fn verify_wire_receipt(&self, item: &Item) -> Result<()> {
        if let Self::Projection(bytes)=self{
            // Generated immutable bounded buffer, not another file read.
            let expected=item.md5_checksum.as_deref().context("Google Drive selected MD5 missing")?;
            ensure!(hex::encode(protocol_digest::Md5::digest(bytes)).eq_ignore_ascii_case(expected),"Google Drive wire MD5 mismatch");
        }
        if let Self::Stable(_, _, receipt) = self {
            receipt.lock().map_err(|_| anyhow::anyhow!("native wire receipt unavailable"))?
                .native.clone().context("native wire transfer incomplete")?.verify(item)?;
        }
        if let Self::Streaming(wire, _) = self {
            wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?
                .verify_drive_md5(item.md5_checksum.as_deref())?;
        }
        Ok(())
    }
    fn finish_native_sent(&self, sent: &NativeSent) -> Result<()> {
        if let Self::Stable(_, _, receipt) = self {
            receipt.lock().map_err(|_| anyhow::anyhow!("native wire receipt unavailable"))?.native = Some(sent.clone());
        }
        Ok(())
    }
    fn reset_stable_receipt(&self) -> Result<()> {
        if let Self::Stable(_, _, receipt) = self {
            *receipt.lock().map_err(|_| anyhow::anyhow!("native wire receipt unavailable"))? = StableReceipt::default();
        }
        Ok(())
    }
    fn take_deferred(&self) -> Option<cloudsync_base::upload_source::UploadSourceError> {
        if let Self::Stable(_, _, receipt) = self { receipt.lock().ok()?.deferred.take() } else { None }
    }
    fn local_read_failure(&self, error: anyhow::Error) -> anyhow::Error {
        use cloudsync_base::upload_source::UploadSourceError;
        let held = match self {
            Self::Stable(source, _, _) | Self::Streaming(_, Some(source)) => source,
            _ => return error,
        };
        let definite_eof = matches!(self, Self::Stable(..)) && error.downcast_ref::<io::Error>()
            .is_some_and(|e| e.kind() == io::ErrorKind::UnexpectedEof);
        let deferred = if definite_eof { Some(UploadSourceError::Changed) }
            else { cloudsync_base::upload_source::scan_deferred(held.path(), error.as_ref()) };
        let Some(deferred) = deferred else { return error; };
        if let Self::Stable(_, _, receipt) = self {
            let typed_copy = match &deferred {
                UploadSourceError::Busy => Some(UploadSourceError::Busy),
                UploadSourceError::Changed => Some(UploadSourceError::Changed),
                UploadSourceError::Linked => Some(UploadSourceError::Linked),
                UploadSourceError::Unknown(reason) => Some(UploadSourceError::Unknown(reason.clone())),
                UploadSourceError::Io(_) => None,
            };
            if let Ok(mut state) = receipt.lock() { state.deferred = typed_copy; }
        }
        deferred.into()
    }
    pub(super) fn verify_held(&self) -> Result<()> {
        if let Self::Stable(source, _, _) | Self::Streaming(_, Some(source)) = self { source.verify_unchanged()?; }
        Ok(())
    }
    fn verify_sent(&self, hasher: &blake3::Hasher) -> Result<()> {
        self.verify_held()?;
        if let Self::Stable(_, expected, _) = self {
            if hasher.finalize().to_hex().as_str() != expected {
                return Err(cloudsync_base::upload_source::UploadSourceError::Changed.into());
            }
        }
        if let Self::Projection(bytes) = self {
            ensure!(hasher.finalize() == blake3::hash(bytes), "Google Drive generated wire BLAKE3 mismatch");
        }
        if let Self::Streaming(wire, _) = self { wire.lock().map_err(|_| anyhow::anyhow!("wire stream unavailable"))?.verify_complete()?; }
        Ok(())
    }
    #[cfg(test)]
    pub(super) fn create_temp(dir: &std::path::Path) -> Result<Self> {
        #[cfg(windows)]
        {
            let path = dir.join(format!(".google-drive-stage-{}", cloudsync_base::model::new_id()));
            Ok(Self::Exclusive(std::sync::Arc::new(
                cloudsync_transfer_io::file::Exclusive::create_temp(&path)?,
            )))
        }
        #[cfg(not(windows))]
        {
            Ok(Self::File(std::sync::Arc::new(tempfile::tempfile_in(dir)?)))
        }
    }

    pub(super) fn metadata(&self) -> io::Result<std::fs::Metadata> {
        match self {
            Self::Projection(_) => Err(io::Error::other("generated projection has no file metadata")),
            Self::Streaming(_, Some(s)) => s.open_reader().map_err(io::Error::from)?.metadata(),
            Self::Streaming(_, None) => Err(io::Error::other("wire stream has no file metadata")),
            Self::Stable(s, _, _) => s.open_reader().map_err(io::Error::from)?.metadata(),
            #[cfg(test)]
            Self::File(f) => f.metadata(),
            #[cfg(all(test, windows))]
            Self::Exclusive(e) => e.metadata(),
        }
    }

    #[cfg(test)]
    pub(super) fn writer(&self) -> io::Result<Box<dyn io::Write + '_>> {
        match self {
            Self::Projection(_) => Err(io::Error::other("generated projection is read-only")),
            Self::Streaming(..) => Err(io::Error::other("wire stream is read-only")),
            Self::Stable(..) => Err(io::Error::other("held upload source is read-only")),
            Self::File(f) => Ok(Box::new(cloudsync_transfer_io::file::Writer::new(f, 0)?)),
            #[cfg(windows)]
            Self::Exclusive(e) => Ok(Box::new(e.writer())),
        }
    }

    pub(super) fn reader_at(&self, at: u64) -> io::Result<cloudsync_transfer_io::file::Reader> {
        match self {
            Self::Projection(_) => Err(io::Error::other("generated projection is in memory")),
            Self::Streaming(..) => Err(io::Error::other("wire stream is sequential")),
            Self::Stable(s, _, _) => cloudsync_transfer_io::file::Reader::new(&s.open_reader().map_err(io::Error::from)?, at),
            #[cfg(test)]
            Self::File(f) => cloudsync_transfer_io::file::Reader::new(f, at),
            #[cfg(all(test, windows))]
            Self::Exclusive(e) => Ok(e.reader().at_offset(at)),
        }
    }

    pub(super) fn stream_from_zero(
        self,
        length: u64,
    ) -> io::Result<futures_util::stream::BoxStream<'static, io::Result<bytes::Bytes>>> {
        use futures_util::{stream, StreamExt};
        if let Self::Projection(bytes) = &self {
            if bytes.len() as u64 != length { return Err(io::Error::other("projection size changed")); }
            // The body yields this very same immutable Bytes, not a
            // separately copied or reconstructed upload. Hashing it twice
            // here only compares the buffer with itself. Keep verify_sent
            // for resumable uploads, which copy blocks and track acknowledgments.
            self.verify_held().map_err(io::Error::other)?;
            let bytes = bytes.clone();
            return Ok(stream::once(async move { Ok(bytes) }).boxed());
        }
        self.reset_stable_receipt().map_err(io::Error::other)?;
        let reader = self.reader_at(0).map_err(|e|io::Error::other(self.local_read_failure(e.into())))?;
        let s = stream::try_unfold((self, reader, 0u64, blake3::Hasher::new(), NativeSent::new()), move |(held, reader, pos, mut sent, mut native)| async move {
            if pos >= length {
                held.verify_sent(&sent).map_err(|e|io::Error::other(held.local_read_failure(e)))?;
                held.finish_native_sent(&native).map_err(io::Error::other)?;
                return Ok(None);
            }
            let want = (length - pos).min(64 * 1024) as usize;
            let chunk = bytes::Bytes::from(reader.read_at(pos, want).await
                .map_err(|e|io::Error::other(held.local_read_failure(e.into())))?);
            if chunk.is_empty() {
                return Err(io::Error::other(held.local_read_failure(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short upload source",
                ).into())));
            }
            let end = pos + chunk.len() as u64;
            sent.update(&chunk);
            if matches!(&held, Self::Stable(..)) { native.update(&chunk); }
            // Do not emit the last payload block if the streamed bytes or
            // source identity no longer match the planned upload.
            if end == length {
                held.verify_sent(&sent).map_err(|e|io::Error::other(held.local_read_failure(e)))?;
                held.finish_native_sent(&native).map_err(io::Error::other)?;
            }
            Ok(Some((chunk, (held, reader, end, sent, native))))
        })
        .boxed();
        Ok(s)
    }
}

#[cfg(test)]
#[test]
fn held_source_stream_checks_digest_before_last_chunk() -> Result<()> {
    use futures_util::TryStreamExt;
    let dir = tempfile::tempdir()?;
    let p = dir.path().join("ordinary.bin");
    std::fs::write(&p, b"source")?;
    let make = |expected: &[u8]| -> Result<UploadSource> {
        Ok(UploadSource::from_stable(cloudsync_base::upload_source::StableUploadSource::open(&p)?,
            blake3::hash(expected).to_hex().to_string()))
    };
    let source = make(b"source")?;
    let mut exact = source.clone().stream_from_zero(6)?;
    assert_eq!(cloudsync_transfer_io::wait(exact.try_next())?.unwrap().as_ref(), b"source");
    assert!(cloudsync_transfer_io::wait(exact.try_next())?.is_none());
    let mut receipt: Item = serde_json::from_value(json!({
        "id":"fixture", "name":"ordinary.bin", "mimeType":"application/octet-stream",
        "version":"1", "trashed":false, "parents":["root"], "size":"6",
        "sha256Checksum":hex::encode(protocol_digest::Sha256::digest(b"source")),
        "md5Checksum":hex::encode(protocol_digest::Md5::digest(b"source"))
    }))?;
    source.verify_wire_receipt(&receipt)?;
    receipt.md5_checksum=Some("00".repeat(16));
    assert!(source.verify_wire_receipt(&receipt).is_err());
    receipt.md5_checksum=None;
    assert!(source.verify_wire_receipt(&receipt).is_err(),"optional SHA256 cannot replace selected MD5");
    let mut wrong = make(b"change")?.stream_from_zero(6)?;
    assert!(cloudsync_transfer_io::wait(wrong.try_next()).is_err());
    assert_eq!(std::fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

/// Streams through `source` with O(1) memory and an overlap window so a
/// boundary straddling a read chunk edge cannot escape detection.
fn file_contains_bytes(source: &UploadSource, size: u64, needle: &[u8]) -> Result<bool> {
    if let Some(bytes) = source.projection() { return Ok(contains_bytes(bytes, needle)); }
    if needle.is_empty() || size < needle.len() as u64 {
        return Ok(false);
    }
    let mut reader = source.reader_at(0).map_err(|e|source.local_read_failure(e.into()))?;
    let overlap = needle.len() - 1;
    let finder = memchr::memmem::Finder::new(needle);
    // Search starts at the carried suffix. Keep that origin cache-line
    // aligned without changing the Vec's allocation/deallocation layout.
    let len = overlap + BOUNDARY_SCAN_CHUNK;
    let mut storage = vec![0u8; len + 63];
    let start = storage.as_ptr().align_offset(64);
    let buf = &mut storage[start..start + len];
    let mut carried = 0usize;
    let mut left = size;
    while left > 0 {
        let want = (left as usize).min(BOUNDARY_SCAN_CHUNK);
        let n = match reader.read(&mut buf[carried..carried + want]) {
            Ok(0) => return Err(source.local_read_failure(io::Error::new(io::ErrorKind::UnexpectedEof,
                "upload source truncated during boundary scan").into())),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(source.local_read_failure(e.into())),
        };
        left -= n as u64;
        let total = carried + n;
        if finder.find(&buf[..total]).is_some() {
            return Ok(true);
        }
        if total >= overlap {
            buf.copy_within(total - overlap..total, 0);
            carried = overlap;
        } else {
            carried = total;
        }
    }
    Ok(false)
}

fn choose_boundary(
    source: &UploadSource,
    size: u64,
    metadata_bytes: &[u8],
    mut next_boundary: impl FnMut() -> Result<String>,
) -> Result<String> {
    for _ in 0..MAX_BOUNDARY_ATTEMPTS {
        let boundary = next_boundary()?;
        ensure!(
            !boundary.is_empty()
                && boundary.len() <= 70
                && boundary.bytes().all(|b| b.is_ascii_alphanumeric()),
            "invalid Google Drive multipart boundary"
        );
        let marker = format!("--{boundary}");
        if !contains_bytes(metadata_bytes, marker.as_bytes())
            && !file_contains_bytes(source, size, marker.as_bytes())?
        {
            return Ok(boundary);
        }
    }
    bail!("cannot generate collision-free Google Drive multipart boundary")
}

/// Parse Drive v3's `Range: bytes=0-<last>` header on `308 Resume Incomplete`
/// responses into the next byte offset (`last + 1`). Absence of `Range` means
/// zero bytes have been committed so far.
fn parse_committed_range(headers: &HeaderMap, total: u64) -> Result<u64> {
    let Some(raw) = headers.get(RANGE) else {
        return Ok(0);
    };
    let text = raw
        .to_str()
        .map_err(|_| anyhow::anyhow!("invalid Google Drive upload Range header"))?
        .trim();
    let rest = text
        .strip_prefix("bytes=0-")
        .context("unexpected Google Drive upload Range header")?;
    let last: u64 = rest
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid Google Drive upload Range offset"))?;
    ensure!(
        last < total,
        "Google Drive upload Range offset exceeds total size"
    );
    Ok(last + 1)
}

// reqwest's form helper writes multipart/form-data. Drive instead needs
// multipart/related with JSON first, followed by the unencoded file bytes.
struct Body {
    length:u64,
    stream:futures_util::stream::BoxStream<'static,io::Result<bytes::Bytes>>,
}
#[cfg(test)]
impl Body {
    fn as_bytes(&self) -> Option<&[u8]> { None }
    fn buffer(&mut self)->io::Result<Vec<u8>> {
        use futures_util::TryStreamExt;
        cloudsync_transfer_io::wait(async {
            let mut bytes=Vec::new();
            while let Some(next)=self.stream.try_next().await? { bytes.extend_from_slice(&next); }
            Ok(bytes)
        })
    }
}

fn multipart_with(
    source: UploadSource,
    size: u64,
    metadata: &Value,
    mime: &str,
    next_boundary: impl FnMut() -> Result<String>,
) -> Result<(String, Body)> {
    check_mime(mime)?;
    ensure!(
        source.size()? == size,
        "upload source size changed"
    );
    let metadata_json = serde_json::to_string(metadata)?;
    let boundary = choose_boundary(&source, size, metadata_json.as_bytes(), next_boundary)?;
    let prefix = format!(
        "--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata_json}\r\n\
         --{boundary}\r\nContent-Type: {mime}\r\n\r\n"
    );
    let suffix = format!("\r\n--{boundary}--\r\n");
    let length = size
        .checked_add((prefix.len() + suffix.len()) as u64)
        .context("Google Drive upload too large")?;
    use futures_util::{stream, StreamExt};
    let file_stream = source.stream_from_zero(size)?;
    let stream = stream::once(async move { Ok(bytes::Bytes::from(prefix)) })
        .chain(file_stream)
        .chain(stream::once(async move { Ok(bytes::Bytes::from(suffix)) }))
        .boxed();
    Ok((
        format!("multipart/related; boundary={boundary}"),
        Body { length, stream },
    ))
}

fn multipart(source: UploadSource, size: u64, metadata: &Value, mime: &str) -> Result<(String, Body)> {
    multipart_with(source, size, metadata, mime, generate_boundary)
}

enum ProbeResult {
    Complete(Item),
    ResumeAt(u64),
    Expired,
    Retryable(Option<std::time::Duration>),
}

impl cloudsync_base::storage_capability::DirectoryUploadLimit for Client {}

impl Client {
    pub(super) fn generate_id(&self) -> Result<String> {
        #[derive(Deserialize)]
        struct Generated {
            ids: Vec<String>,
        }
        let response = self.send_with_retry(RetryPolicy::Read, || {
            Ok(self
                .request(Method::GET, "/drive/v3/files/generateIds")?
                .query(&[("count", "1"), ("space", "drive")]))
        })?;
        let Generated { mut ids } = json(response)?;
        let id = ids.pop().context("missing generated Google Drive ID")?;
        ensure!(
            ids.is_empty() && valid_id(&id) && id != "root",
            "invalid generated Google Drive ID"
        );
        Ok(id)
    }

    pub(super) fn create_folder(&self, id: &str, parent: &str, name: &str) -> Result<Item> {
        check_target(id, parent, name)?;
        let body = json!({"id": id, "name": name, "parents": [parent], "mimeType": FOLDER});
        let response = self.send_with_retry(RetryPolicy::Write, || {
            Ok(self
                .request(Method::POST, "/drive/v3/files")?
                .query(&WRITE_QUERY)
                .json(&body))
        })?;
        let folder = json(response)?;
        verify_location(&folder, id, parent, name)?;
        verify_revision(&folder, None)?;
        ensure!(folder.folder(), "Google Drive did not create a folder");
        Ok(folder)
    }

    // v3's version is a revision counter, not an HTTP validator. The fresh
    // read cannot guarantee atomic exclusion against another Drive writer, but
    // supplies the latest strong ETag for native If-Match enforcement.
    fn prepare_patch(&self, item: &Item) -> Result<Option<String>> {
        ensure!(
            item.parents.len() == 1 && !item.trashed && !item.unsupported(),
            "unsupported Google Drive mutation"
        );
        check_target(&item.id, &item.parents[0], &item.name)?;
        validate_metadata(item)?;
        let current = self.get(&item.id)?;
        ensure!(
            item.same(&current),
            "Google Drive object changed before update"
        );
        Ok(current.etag)
    }

    fn cancel_resumable(&self, session_uri: &str) {
        if let Ok(req) = self.session_request(Method::DELETE, session_uri) {
            if let Ok(resp) = self.send_raw(req) {
                if resp.status() == StatusCode::UNAUTHORIZED {
                    self.invalidate_cached_token();
                }
            }
        }
    }

    /// Native Drive v3 resumable upload status check:
    /// `PUT <session_uri>` with `Content-Length: 0` and `Content-Range: bytes */<size>`.
    fn probe_resumable_status(&self, session_uri: &str, size: u64) -> Result<ProbeResult> {
        let req = self
            .session_request(Method::PUT, session_uri)?
            .header(CONTENT_LENGTH, "0")
            .header(CONTENT_RANGE, format!("bytes */{size}"))
            .body(Vec::new());
        let response = match self.send_raw(req) {
            Ok(resp) => resp,
            Err(_) => return Ok(ProbeResult::Retryable(None)),
        };
        let status = response.status();
        if status == StatusCode::OK || status == StatusCode::CREATED {
            return Ok(ProbeResult::Complete(json(response)?));
        }
        if status == StatusCode::PERMANENT_REDIRECT {
            return Ok(ProbeResult::ResumeAt(parse_committed_range(
                response.headers(),
                size,
            )?));
        }
        if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            return Ok(ProbeResult::Expired);
        }
        if status == StatusCode::UNAUTHORIZED {
            self.invalidate_cached_token();
        }
        let retry_after = parse_retry_after(response.headers());
        let retryable = match status {
            StatusCode::TOO_MANY_REQUESTS
            | StatusCode::INTERNAL_SERVER_ERROR
            | StatusCode::BAD_GATEWAY
            | StatusCode::SERVICE_UNAVAILABLE
            | StatusCode::GATEWAY_TIMEOUT => true,
            StatusCode::FORBIDDEN => is_retryable_403(response, true),
            _ => false,
        };
        if retryable {
            return Ok(ProbeResult::Retryable(retry_after));
        }
        bail!("Google Drive returned HTTP {}", status.as_u16());
    }

    fn upload_resumable(
        &self,
        existing: Option<&Item>,
        etag: Option<&str>,
        metadata: &Value,
        mime: &str,
        source: UploadSource,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Item> {
        check_mime(mime)?;
        ensure!(
            source.size()? == size,
            "upload source size changed"
        );
        let init_route = match existing {
            Some(item) => format!("/upload/drive/v3/files/{}", item.id),
            None => "/upload/drive/v3/files".to_owned(),
        };
        let init_method = if existing.is_some() {
            Method::PATCH
        } else {
            Method::POST
        };
        let meta_bytes = serde_json::to_vec(metadata)?;
        let size_header = size.to_string();
        let init_response = self.send_with_retry(RetryPolicy::Write, || {
            let mut req = self
                .request(init_method.clone(), &init_route)?
                .query(&WRITE_QUERY)
                .query(&[("uploadType", "resumable")])
                .header(CONTENT_TYPE, "application/json; charset=UTF-8")
                .header("X-Upload-Content-Type", mime)
                .header("X-Upload-Content-Length", &size_header)
                .body(meta_bytes.clone());
            if let Some(tag) = etag {
                req = req.header(IF_MATCH, tag);
            }
            Ok(req)
        })?;
        let session_uri = init_response
            .headers()
            .get(LOCATION)
            .context("missing Google Drive resumable upload Location header")?
            .to_str()
            .map_err(|_| anyhow::anyhow!("invalid Google Drive resumable Location header"))?
            .to_owned();
        self.validate_session_uri(&session_uri)?;

        let result = self.stream_resumable_chunks(&session_uri, mime, &source, size, progress);
        if result.is_err() {
            self.cancel_resumable(&session_uri);
        }
        result
    }

    fn stream_resumable_chunks(
        &self,
        session_uri: &str,
        mime: &str,
        source: &UploadSource,
        size: u64,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Item> {
        let chunk_size = self.resumable_chunk_size().max(1);
        let max_retries = self.max_retries();
        let mut offset: u64 = 0;
        let mut retries: usize = 0;
        let mut buf = if matches!(source, UploadSource::Projection(..)) {
            Vec::new()
        } else {
            vec![0u8; (size as usize).min(chunk_size)]
        };
        let mut accepted = blake3::Hasher::new();
        let mut native_accepted = NativeSent::new();

        // Handle 0-byte edge case if ever routed through resumable.
        if size == 0 {
            source.read_block(0, &mut [])?;
            source.verify_sent(&accepted)?;
            source.finish_native_sent(&native_accepted)?;
            let req = self
                .session_request(Method::PUT, session_uri)?
                .header(CONTENT_TYPE, mime)
                .header(CONTENT_LENGTH, "0")
                .header(CONTENT_RANGE, "bytes */0")
                .body(Vec::new());
            let resp = self.send_raw(req)?;
            if resp.status() == StatusCode::UNAUTHORIZED {
                self.invalidate_cached_token();
            }
            ensure!(
                resp.status() == StatusCode::OK || resp.status() == StatusCode::CREATED,
                "Google Drive returned HTTP {}",
                resp.status().as_u16()
            );
            return json(resp);
        }

        while offset < size {
            // Report only the prefix acknowledged by Drive, including a
            // successful status probe after an interrupted request.
            progress(offset);
            let len = (chunk_size as u64).min(size - offset) as usize;
            let end = offset + len as u64 - 1;
            let shared = source.projection_slice(offset, len)?;
            let chunk = if let Some(bytes) = &shared {
                bytes.as_ref()
            } else {
                source.read_block(offset, &mut buf[..len])?;
                &buf[..len]
            };
            if end + 1 == size {
                let mut candidate = accepted.clone();
                if !matches!(source, UploadSource::Streaming(..)) { candidate.update(chunk); }
                source.verify_sent(&candidate)?;
                let mut native = native_accepted.clone();
                if matches!(source, UploadSource::Stable(..)) { native.update(chunk); }
                source.finish_native_sent(&native)?;
            }
            let req = self
                .session_request(Method::PUT, session_uri)?
                .header(CONTENT_TYPE, mime)
                .header(CONTENT_LENGTH, len.to_string())
                .header(CONTENT_RANGE, format!("bytes {offset}-{end}/{size}"));
            // Retain the same payload for the acknowledged-prefix hashes
            // below. The immutable projection's body shares that storage;
            // file and transform reads still send the owned copy as before.
            let req = if let Some(bytes) = &shared {
                req.body(bytes.clone())
            } else {
                req.body(chunk.to_vec())
            };

            let retry_after = match self.send_raw(req) {
                Ok(resp) => {
                    let status = resp.status();
                    if status == StatusCode::OK || status == StatusCode::CREATED {
                        ensure!(end + 1 == size, "premature Google Drive upload completion");
                        source.verify_held()?;
                        return json(resp);
                    }
                    if status == StatusCode::UNAUTHORIZED {
                        self.invalidate_cached_token();
                    }
                    if status == StatusCode::PERMANENT_REDIRECT {
                        let next = parse_committed_range(resp.headers(), size)?;
                        ensure!(next >= offset, "Google Drive upload position went backwards");
                        ensure!(
                            next < size,
                            "Google Drive returned 308 Resume Incomplete after final byte"
                        );
                        if next > offset {
                            ensure!(next <= end + 1, "Google Drive acknowledged unsent bytes");
                            if !matches!(source, UploadSource::Streaming(..)) { accepted.update(&chunk[..(next - offset) as usize]); }
                            if matches!(source, UploadSource::Stable(..)) { native_accepted.update(&chunk[..(next - offset) as usize]); }
                            offset = next;
                            retries = 0;
                            continue;
                        }
                        retries += 1;
                        ensure!(
                            retries <= max_retries,
                            "Google Drive resumable upload made no progress"
                        );
                        cloudsync_transfer_io::sleep(self.backoff_delay(retries - 1, None));
                        offset = next;
                        continue;
                    }
                    let ra = parse_retry_after(resp.headers());
                    let transient = match status {
                        StatusCode::TOO_MANY_REQUESTS
                        | StatusCode::INTERNAL_SERVER_ERROR
                        | StatusCode::BAD_GATEWAY
                        | StatusCode::SERVICE_UNAVAILABLE
                        | StatusCode::GATEWAY_TIMEOUT => true,
                        StatusCode::FORBIDDEN => is_retryable_403(resp, true),
                        _ => false,
                    };
                    if !transient {
                        bail!("Google Drive returned HTTP {}", status.as_u16());
                    }
                    ra
                }
                Err(_) => None,
            };

            // Native Drive v3 recovery: backoff, then query exact server offset
            // with `PUT <session_uri>` + `Content-Range: bytes */<size>`.
            retries += 1;
            ensure!(
                retries <= max_retries,
                "Google Drive resumable upload retries exhausted"
            );
            cloudsync_transfer_io::sleep(self.backoff_delay(retries - 1, retry_after));
            loop {
                match self.probe_resumable_status(session_uri, size)? {
                    ProbeResult::Complete(item) => {
                        ensure!(end + 1 == size, "premature Google Drive upload completion");
                        source.verify_held()?;
                        return Ok(item);
                    }
                    ProbeResult::ResumeAt(next) => {
                        ensure!(
                            next < size,
                            "Google Drive resumable status returned full offset without completion"
                        );
                        if next > offset {
                            ensure!(next <= end + 1, "Google Drive acknowledged unsent bytes");
                            if !matches!(source, UploadSource::Streaming(..)) { accepted.update(&chunk[..(next - offset) as usize]); }
                            if matches!(source, UploadSource::Stable(..)) { native_accepted.update(&chunk[..(next - offset) as usize]); }
                            retries = 0;
                        }
                        ensure!(next >= offset, "Google Drive upload position went backwards");
                        offset = next;
                        break;
                    }
                    ProbeResult::Expired => {
                        bail!("Google Drive resumable upload session expired");
                    }
                    ProbeResult::Retryable(ra) => {
                        retries += 1;
                        ensure!(
                            retries <= max_retries,
                            "Google Drive resumable status retries exhausted"
                        );
                        cloudsync_transfer_io::sleep(self.backoff_delay(retries - 1, ra));
                    }
                }
            }
        }
        bail!("Google Drive resumable upload ended without completion receipt")
    }

    pub(super) fn upload(
        &self,
        id: &str,
        parent: &str,
        name: &str,
        existing: Option<&Item>,
        source: UploadSource,
        size: u64,
        modified_time: Option<&str>,
    ) -> Result<Item> {
        self.upload_observed(id, parent, name, existing, source, size, modified_time, &mut |_| {})
    }

    pub(super) fn upload_observed(
        &self,
        id: &str,
        parent: &str,
        name: &str,
        existing: Option<&Item>,
        source: UploadSource,
        size: u64,
        modified_time: Option<&str>,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Item> {
        check_target(id, parent, name)?;
        cloudsync_base::storage_capability::preflight_unsplit_upload_limit_for_dir(
            parent,
            name,
            size,
            self,
        )?;
        if let Some(mt) = modified_time {
            ensure!(
                parse_rfc3339(mt).is_some(),
                "invalid Google Drive upload modifiedTime"
            );
        }
        let (mut metadata, mime) = if let Some(item) = existing {
            verify_location(item, id, parent, name)?;
            ensure!(
                !item.folder() && !item.unsupported(),
                "not a Google Drive binary file"
            );
            (json!({}), item.mime_type.as_str())
        } else {
            (
                json!({"id": id, "name": name, "parents": [parent]}),
                "application/octet-stream",
            )
        };
        if let Some(mt) = modified_time {
            metadata["modifiedTime"] = json!(mt);
        }
        let etag = match existing {
            Some(item) => self.prepare_patch(item)?,
            None => None,
        };
        let uploaded: Item = if size > self.resumable_threshold() || matches!(&source, UploadSource::Streaming(..)) {
            self.upload_resumable(existing, etag.as_deref(), &metadata, mime, source.clone(), size, progress)?
        } else {
            let route = match existing {
                Some(item) => format!("/upload/drive/v3/files/{}", item.id),
                None => "/upload/drive/v3/files".to_owned(),
            };
            let method = if existing.is_some() {
                Method::PATCH
            } else {
                Method::POST
            };
            let result = self.send_with_retry(RetryPolicy::Write, || {
                let handle = source.clone();
                let (content_type, body) = multipart(handle, size, &metadata, mime)?;
                let mut req = self
                    .request(method.clone(), &route)?
                    .query(&WRITE_QUERY)
                    .query(&[("uploadType", "multipart")])
                    .header(CONTENT_TYPE, content_type)
                    .header(CONTENT_LENGTH,body.length)
                    .body(reqwest::Body::wrap_stream(body.stream));
                if let Some(tag) = etag.as_deref() {
                    req = req.header(IF_MATCH, tag);
                }
                Ok(req)
            });
            let response = match result {
                Ok(response) => response,
                Err(error) => {
                    if let Some(deferred) = source.take_deferred() { return Err(deferred.into()); }
                    return Err(error);
                }
            };
            json(response)?
        };
        source.verify_held()?;
        source.verify_wire_receipt(&uploaded)?;
        verify_location(&uploaded, id, parent, name)?;
        verify_revision(&uploaded, existing)?;
        ensure!(
            !uploaded.folder()
                && !uploaded.unsupported()
                && uploaded
                    .size
                    .as_deref()
                    .context("Google Drive upload size missing")?
                    .parse::<u64>()?
                    == size,
            "Google Drive did not confirm uploaded binary size"
        );
        Ok(uploaded)
    }

    pub(super) fn move_item(&self, item: &Item, parent: &str, name: &str) -> Result<Item> {
        check_target(&item.id, parent, name)?;
        let etag = self.prepare_patch(item)?;
        let route = format!("/drive/v3/files/{}", item.id);
        let body = json!({"name": name});
        let response = self.send_with_retry(RetryPolicy::Write, || {
            let mut request = self.request(Method::PATCH, &route)?.query(&WRITE_QUERY);
            if let Some(tag) = etag.as_deref() {
                request = request.header(IF_MATCH, tag);
            }
            if item.parents[0] != parent {
                request =
                    request.query(&[("addParents", parent), ("removeParents", &item.parents[0])]);
            }
            Ok(request.json(&body))
        })?;
        let moved = json(response)?;
        verify_location(&moved, &item.id, parent, name)?;
        verify_metadata_change(&moved, item)?;
        Ok(moved)
    }

    pub(super) fn trash(&self, item: &Item) -> Result<()> {
        ensure!(!item.folder(), "refusing recursive Google Drive trash");
        let etag = self.prepare_patch(item)?;
        let route = format!("/drive/v3/files/{}", item.id);
        let body = json!({"trashed": true});
        let response = self.send_with_retry(RetryPolicy::Write, || {
            let mut request = self.request(Method::PATCH, &route)?.query(&WRITE_QUERY);
            if let Some(tag) = etag.as_deref() {
                request = request.header(IF_MATCH, tag);
            }
            Ok(request.json(&body))
        })?;
        let trashed: Item = json(response)?;
        ensure!(trashed.trashed, "Google Drive trash not confirmed");
        verify_metadata_change(&trashed, item)
    }

    /// Safely trash a verified-empty synchronized folder (never recursive).
    pub(super) fn trash_empty_folder(&self, scope: &super::Scope, item: &Item) -> Result<()> {
        ensure!(
            item.folder() && item.id != scope.root_id,
            "expected non-root Google Drive folder"
        );
        ensure!(
            self.children(scope, &item.id)?.is_empty(),
            "refusing to trash non-empty Google Drive folder"
        );
        let etag = self.prepare_patch(item)?;
        let route = format!("/drive/v3/files/{}", item.id);
        let body = json!({"trashed": true});
        let response = self.send_with_retry(RetryPolicy::Write, || {
            let mut request = self.request(Method::PATCH, &route)?.query(&WRITE_QUERY);
            if let Some(tag) = etag.as_deref() {
                request = request.header(IF_MATCH, tag);
            }
            Ok(request.json(&body))
        })?;
        let trashed: Item = json(response)?;
        ensure!(trashed.trashed, "Google Drive folder trash not confirmed");
        verify_metadata_change(&trashed, item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn resumable_projection_slices_share_exact_acknowledged_prefixes() -> Result<()> {
        let original = bytes::Bytes::from_static(b"0123456789");
        let source = UploadSource::from_projection(original.clone());
        let first = source.projection_slice(0, 4)?.unwrap();
        assert_eq!(first.as_ref(), b"0123");
        assert_eq!(first.as_ptr(), original.as_ptr());

        // Accept only the first two bytes, then retry the suffix of that
        // request as a new fragment. Never hash the unacknowledged bytes.
        let mut accepted = blake3::Hasher::new();
        accepted.update(&first[..2]);
        let next = source.projection_slice(2, 4)?.unwrap();
        assert_eq!(next.as_ref(), b"2345");
        assert_eq!(next.as_ptr(), original[2..].as_ptr());
        let retry = source.projection_slice(2, 4)?.unwrap();
        assert_eq!(retry, next);
        assert_eq!(retry.as_ptr(), next.as_ptr());
        accepted.update(&next[..3]);
        assert_eq!(accepted.finalize(), blake3::hash(b"01234"));

        let last = source.projection_slice(5, 5)?.unwrap();
        assert_eq!(last.as_ref(), b"56789");
        assert_eq!(last.as_ptr(), original[5..].as_ptr());
        let mut candidate = accepted.clone();
        candidate.update(&last);
        source.verify_sent(&candidate)?;
        candidate.update(b"foreign");
        assert!(source.verify_sent(&candidate).is_err());

        assert!(source.projection_slice(10, 0)?.unwrap().is_empty());
        assert!(source.projection_slice(10, 1).is_err());
        assert!(source.projection_slice(11, 0).is_err());
        assert!(source.projection_slice(5, 6).is_err());
        assert!(source.projection_slice(u64::MAX, 1).is_err());
        assert!(source.projection_slice(u64::MAX, 0).is_err());

        let empty = UploadSource::from_projection(bytes::Bytes::new());
        assert!(empty.projection_slice(0, 0)?.unwrap().is_empty());
        assert!(empty.projection_slice(0, 1).is_err());
        assert!(UploadSource::create_temp(&std::env::temp_dir())?
            .projection_slice(0, 0)?.is_none());
        Ok(())
    }

    #[test]
    fn direct_projection_stream_preserves_exact_buffer_and_receipt_guards() -> Result<()> {
        use futures_util::TryStreamExt;

        for raw in [b"".as_slice(), b"\0\xff\r\n".as_slice()] {
            let bytes = bytes::Bytes::copy_from_slice(raw);
            let source = UploadSource::from_projection(bytes.clone());
            let size = bytes.len() as u64;
            assert!(source.clone().stream_from_zero(size + 1).is_err());
            if size > 0 {
                assert!(source.clone().stream_from_zero(size - 1).is_err());
            }

            let mut stream = source.clone().stream_from_zero(size)?;
            let chunk = cloudsync_transfer_io::wait(stream.try_next())?
                .context("missing projected body")?;
            assert_eq!(chunk.as_ref(), raw);
            if size > 0 {
                assert_eq!(chunk.as_ptr(), bytes.as_ptr(), "must emit a shared, not copied buffer");
            }
            assert!(cloudsync_transfer_io::wait(stream.try_next())?.is_none());

            // The distinct resumable path still has to prove its copied
            // blocks against the source, even though the direct body does not.
            let mut sent = blake3::Hasher::new();
            sent.update(raw);
            source.verify_sent(&sent)?;
            sent.update(b"different");
            assert!(source.verify_sent(&sent).is_err());

            let mut item: Item = serde_json::from_value(json!({
                "id":"fixture", "name":"projection.bin", "mimeType":"application/octet-stream",
                "version":"1", "trashed":false, "parents":["root"], "size":size.to_string(),
                "sha256Checksum":hex::encode(protocol_digest::Sha256::digest(raw)),
                "md5Checksum":hex::encode(protocol_digest::Md5::digest(raw))
            }))?;
            source.verify_wire_receipt(&item)?;
            item.md5_checksum = Some("0".repeat(32));
            assert!(source.verify_wire_receipt(&item).is_err());
            item.md5_checksum = None;
            assert!(
                source.verify_wire_receipt(&item).is_err(),
                "optional SHA256 cannot substitute for mandatory MD5"
            );
        }
        Ok(())
    }

    #[test]
    fn related_body_streams_exact_bytes_from_start() -> Result<()> {
        for data in [b"".as_slice(), b"\0\xff\r\n"] {
            let file = UploadSource::create_temp(&std::env::temp_dir())?;
            file.writer()?.write_all(data)?;
            let metadata = json!({"name":"文.txt"});
            let (content_type, mut body) =
                multipart(file, data.len() as u64, &metadata, "text/plain")?;
            let boundary = content_type
                .strip_prefix("multipart/related; boundary=")
                .unwrap();
            assert!(body.as_bytes().is_none());
            let expected = [
                format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: text/plain\r\n\r\n").into_bytes(),
                data.to_vec(),
                format!("\r\n--{boundary}--\r\n").into_bytes(),
            ].concat();
            assert_eq!(body.buffer()?, expected);
        }
        Ok(())
    }

    #[test]
    fn refuses_changed_size_and_malformed_media_header() -> Result<()> {
        assert!(multipart(UploadSource::create_temp(&std::env::temp_dir())?, 1, &json!({}), "image/png").is_err());
        assert!(multipart(UploadSource::create_temp(&std::env::temp_dir())?, 0, &json!({}), "image/png\r\nX: y").is_err());
        Ok(())
    }

    #[test]
    fn metadata_patch_requires_new_version_and_unchanged_content() -> Result<()> {
        let original: Item = serde_json::from_value(json!({
            "id":"one", "name":"old", "parents":["rootFolder"], "version":"9",
            "trashed": false, "mimeType":"text/plain", "size":"123",
            "md5Checksum":"a".repeat(32)
        }))?;
        let mut moved = original.clone();
        moved.name = "new".into();
        assert!(verify_metadata_change(&moved, &original).is_err());
        moved.version = "11".into();
        verify_metadata_change(&moved, &original)?;
        moved.md5_checksum = Some("b".repeat(32));
        assert!(verify_metadata_change(&moved, &original).is_err());
        Ok(())
    }

    #[test]
    fn multipart_detects_boundary_collision_across_chunk_edge_and_regenerates() -> Result<()> {
        // Place `--collide1` straddling the 64 KiB boundary scan chunk edge,
        // and `--collide2` inside the metadata JSON.
        let mut payload = vec![b'A'; BOUNDARY_SCAN_CHUNK - 4];
        payload.extend_from_slice(b"--collide1");
        payload.extend_from_slice(b"tail");
        let file = UploadSource::create_temp(&std::env::temp_dir())?;
        file.writer()?.write_all(&payload)?;
        let metadata = json!({"name": "contains--collide2"});
        let mut candidates = ["collide1", "collide2", "safeboundary3"].into_iter();
        let (content_type, mut body) = multipart_with(
            file,
            payload.len() as u64,
            &metadata,
            "application/octet-stream",
            || Ok(candidates.next().unwrap().to_owned()),
        )?;
        assert_eq!(content_type, "multipart/related; boundary=safeboundary3");
        let raw = body.buffer()?;
        assert!(contains_bytes(&raw, &payload));
        assert!(raw.ends_with(b"\r\n--safeboundary3--\r\n"));
        Ok(())
    }

    #[test]
    fn committed_range_header_validates_bounds_and_format() {
        let mut headers = HeaderMap::new();
        assert_eq!(parse_committed_range(&headers, 1024).unwrap(), 0);
        headers.insert(RANGE, "bytes=0-255".parse().unwrap());
        assert_eq!(parse_committed_range(&headers, 1024).unwrap(), 256);
        headers.insert(RANGE, "bytes=0-1023".parse().unwrap());
        assert_eq!(parse_committed_range(&headers, 1024).unwrap(), 1024);
        for bad in ["bytes=0-1024", "bytes=10-20", "items=0-10", "bytes=0-abc"] {
            headers.insert(RANGE, bad.parse().unwrap());
            assert!(
                parse_committed_range(&headers, 1024).is_err(),
                "expected invalid Range: {bad}"
            );
        }
        assert_eq!(RESUMABLE_CHUNK_SIZE % RESUMABLE_CHUNK_GRANULARITY, 0);
    }
}
