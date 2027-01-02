//! Request-scoped durable WebDAV PUT staging, ACL-preserving publication,
//! persistent receipt settlement, and live entity validator qualification.
//! dav-server 0.8 flushes before its final body-length validation: flush only
//! seals the private stage; a later successful handler response is required
//! before any publication, history capture, or persistent receipt commit.
use super::*;
use axum::http::HeaderValue;
use bytes::{Buf, Bytes};
use dav_server::fs::{
    DavFile, DavMetaData, FsError, FsFuture, FsResult, OpenOptions as DavOpenOptions,
};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct StageInner {
    stage: Option<ScopedUploadStage>,
    flushed: bool,
    failed: bool,
    body_bytes: u64,
}

fn verify_private_stage(w: &Workspace, stage: &ScopedUploadStage) -> Result<()> {
    stage.verify(w)?;
    #[cfg(windows)]
    cloudsync_base::managed_local_security::private_file_locked(&stage.file)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            stage.file.metadata()?.mode() & 0o077 == 0,
            "DAV stage private mode unavailable"
        );
    }
    Ok(())
}

fn verify_predecessor_writable(p: &Path) -> std::io::Result<()> {
    #[cfg(windows)]
    {
        cloudsync_base::managed_local_security::verify_existing_file_writable(p)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)?;
        let m = f.metadata()?;
        if !m.is_file() || m.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unsafe existing file",
            ));
        }
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = OpenOptions::new().write(true).open(p)?;
        Ok(())
    }
}

fn verify_parent_creatable(parent: &Path) -> FsResult<()> {
    if !parent.is_dir() {
        return Err(FsError::NotFound);
    }
    #[cfg(windows)]
    {
        cloudsync_base::managed_local_security::verify_parent_dir_creatable(parent)
            .map_err(|_| FsError::Forbidden)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        let c = std::ffi::CString::new(parent.as_os_str().as_bytes())
            .map_err(|_| FsError::Forbidden)?;
        if unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } != 0 {
            return Err(FsError::Forbidden);
        }
    }
    Ok(())
}

struct DavPutScope {
    w: Workspace,
    policy: Arc<crate::storage::Policy>,
    gate: Arc<Mutex<()>>,
    name: String,
    old: Entry,
    id: String,
    path: PathBuf,
    inner: Mutex<StageInner>,
}

/// Created only under the existing server write guard. The real DAV handler
/// must perform all If/lock checks and call open after accepting its options.
/// A generated upload leaf without a descriptor is intentionally not adoptable
/// by existing prepare/commit/expiry paths; a failed stage remains retained.
pub(super) struct DavPutStage {
    scope: Arc<DavPutScope>,
}

/// Held, verified bytes only. This is NOT a publication/receipt capability.
/// Server integration must verify current indexed epoch/revision, exact stage
/// identity, target ACL/inheritance semantics, and durable receipt commit
/// before returning a success response.
pub(super) struct CompletedDavPutStage {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) old: Entry,
    pub(super) manifest: Manifest,
    pub(super) stage: ScopedUploadStage,
}

impl DavPutScope {
    fn verify_old(&self) -> Result<()> {
        self.w.verify()?;
        let now = self.w.inspect(&self.name, None, true)?;
        ensure!(
            now.same(&self.old)
                && (self.old.kind != "file"
                    || (!self.old.file_key.is_empty()
                        && now.file_key == self.old.file_key
                        && now.modified == self.old.modified)),
            "DAV PUT predecessor drift; retain stage"
        );
        Ok(())
    }

    fn check_growth(&self, previous: u64, requested: u64) -> Result<()> {
        crate::storage::check_stage(&self.w, &self.policy, previous, requested)?;
        ensure!(
            fs2::available_space(&self.w.work)? >= requested.saturating_sub(previous),
            "DAV stage free space exhausted"
        );
        Ok(())
    }

    fn mutation<T>(
        &self,
        f: impl FnOnce(&mut ScopedUploadStage, &mut u64) -> FsResult<T>,
    ) -> FsResult<T> {
        let mut i = self.inner.lock().map_err(|_| FsError::GeneralFailure)?;
        if i.failed || i.flushed {
            return Err(FsError::GeneralFailure);
        }
        let StageInner {
            stage, body_bytes, ..
        } = &mut *i;
        let result = f(stage.as_mut().ok_or(FsError::GeneralFailure)?, body_bytes);
        if result.is_err() {
            i.failed = true;
        }
        result
    }
}

impl DavPutStage {
    pub(super) fn new(
        w: Workspace,
        policy: Arc<crate::storage::Policy>,
        gate: Arc<Mutex<()>>,
        name: &str,
        old: Entry,
    ) -> Result<Self> {
        ensure!(
            valid_path(name) && (!old.exists() || old.kind == "file"),
            "DAV PUT ordinary file scope required"
        );
        let id = digest(new_id().as_bytes());
        let path = w.work.join(format!("upload-{id}"));
        let scope = Arc::new(DavPutScope {
            w,
            policy,
            gate,
            name: name.to_owned(),
            old,
            id,
            path,
            inner: Mutex::new(StageInner {
                stage: None,
                flushed: false,
                failed: false,
                body_bytes: 0,
            }),
        });
        scope.verify_old()?;
        Ok(Self { scope })
    }

    /// The existing handler's create/create_new/truncate flags are retained.
    /// Content-Range PUT uses truncate=false: copy the exact predecessor first
    /// and honor seek/write on that independent copy, preserving untouched bytes.
    /// Whole-file overwrite (truncate=true) and new-file creation open a fresh
    /// private stage directly without exposing unpublished bytes.
    pub(super) fn open(&self, o: DavOpenOptions) -> FsFuture<'_, Box<dyn DavFile>> {
        let s = self.scope.clone();
        Box::pin(async move {
            let file_scope = s.clone();
            cloudsync_base::transfer::dispatch::indexed(move || -> FsResult<()> {
                if !o.write || o.read || o.append {
                    return Err(FsError::NotImplemented);
                }
                let mut i = s.inner.lock().map_err(|_| FsError::GeneralFailure)?;
                if i.stage.is_some() || i.failed || i.flushed {
                    return Err(FsError::GeneralFailure);
                }
                if o.create_new && s.old.exists() {
                    return Err(FsError::Exists);
                }
                if !o.create && !s.old.exists() {
                    return Err(FsError::NotFound);
                }
                s.verify_old().map_err(|_| FsError::Forbidden)?;
                let p = s.w.path(&s.name).map_err(|_| FsError::Forbidden)?;
                let parent = p.parent().ok_or(FsError::NotFound)?;
                if !parent.is_dir() {
                    return Err(FsError::NotFound);
                }
                if s.old.exists() {
                    if let Err(err) = verify_predecessor_writable(&p) {
                        i.failed = true;
                        return Err(if err.kind() == std::io::ErrorKind::PermissionDenied {
                            FsError::Forbidden
                        } else {
                            FsError::from(err)
                        });
                    }
                } else if let Err(err) = verify_parent_creatable(parent) {
                    i.failed = true;
                    return Err(err);
                }
                let _reserve = s.gate.lock().map_err(|_| FsError::GeneralFailure)?;
                let copy_predecessor = s.old.exists() && !o.truncate;
                let predecessor = if copy_predecessor { s.old.size } else { 0 };
                s.check_growth(0, predecessor.max(o.size.unwrap_or(0)))
                    .map_err(|_| FsError::InsufficientStorage)?;
                // Private independent copy is never the named live file.
                let result = (|| -> Result<ScopedUploadStage> {
                    let stage = if copy_predecessor {
                        s.w.independent_history_copy(&p, &s.path, &s.old, true, false)?;
                        ScopedUploadStage::open(&s.w, &s.path, true, false)?
                    } else {
                        ScopedUploadStage::open_private(&s.w, &s.path)?
                    };
                    verify_private_stage(&s.w, &stage)?;
                    ensure!(
                        stage.file.metadata()?.len() == predecessor,
                        "DAV stage predecessor extent"
                    );
                    s.verify_old()?;
                    Ok(stage)
                })();
                match result {
                    Ok(stage) => {
                        i.stage = Some(stage);
                        Ok(())
                    }
                    Err(_) => {
                        i.failed = true;
                        Err(FsError::GeneralFailure)
                    }
                }
            })
            .await
            .map_err(|_| FsError::GeneralFailure)??;
            Ok(Box::new(DavStagedFile { scope: file_scope }) as Box<dyn DavFile>)
        })
    }

    /// Called after the original handler returns. In particular, flush alone
    /// never proves complete input. A non-success never yields publishable
    /// stage bytes; the incomplete generated leaf is retained, not replayed.
    pub(super) fn finish_after_handler(self, status: StatusCode) -> Result<CompletedDavPutStage> {
        ensure!(
            matches!(status, StatusCode::CREATED | StatusCode::NO_CONTENT),
            "DAV handler did not accept the request; retain stage"
        );
        let s =
            Arc::try_unwrap(self.scope).map_err(|_| anyhow::anyhow!("DAV handler still holds stage"))?;
        s.verify_old()?;
        let mut i = s
            .inner
            .lock()
            .map_err(|_| anyhow::anyhow!("DAV stage lock poisoned"))?;
        ensure!(i.flushed && !i.failed, "DAV stage not completely flushed");
        let stage = i.stage.take().context("DAV stage absent")?;
        drop(i);
        verify_private_stage(&s.w, &stage)?;
        stage.file.sync_all()?;
        let manifest = manifest(cloudsync_transfer_io::file::input(&stage.file)?)?;
        ensure!(
            manifest.valid() && manifest.size == stage.file.metadata()?.len(),
            "DAV stage manifest extent differs"
        );
        verify_private_stage(&s.w, &stage)?;
        sync_dir(&s.w.work)?;
        s.verify_old()?;
        // No protocol response/ETag may be derived from this private file.
        // Caller must perform exact existing durable publication+receipt first.
        Ok(CompletedDavPutStage {
            id: s.id,
            name: s.name,
            old: s.old,
            manifest,
            stage,
        })
    }
}

struct DavStagedFile {
    scope: Arc<DavPutScope>,
}

impl std::fmt::Debug for DavStagedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DavStagedFile")
    }
}

impl DavStagedFile {
    fn write_owned(&self, mut data: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        let s = self.scope.clone();
        Box::pin(async move {
            cloudsync_base::transfer::dispatch::indexed(move || {
                s.mutation(|stage, body_bytes| {
                    let _reserve = s.gate.lock().map_err(|_| FsError::GeneralFailure)?;
                    verify_private_stage(&s.w, stage).map_err(|_| FsError::Forbidden)?;
                    let previous = stage.file.metadata().map_err(FsError::from)?.len();
                    let count: u64 = data
                        .remaining()
                        .try_into()
                        .map_err(|_| FsError::TooLarge)?;
                    let end = stage
                        .file
                        .stream_position()
                        .map_err(FsError::from)?
                        .checked_add(count)
                        .ok_or(FsError::TooLarge)?;
                    let requested = previous.max(end);
                    s.check_growth(previous, requested)
                        .map_err(|_| FsError::InsufficientStorage)?;
                    let mut output = cloudsync_transfer_io::file::Writer::new(&stage.file, end - count)
                        .map_err(FsError::from)?;
                    while data.has_remaining() {
                        let chunk = data.chunk();
                        if chunk.is_empty() {
                            return Err(FsError::GeneralFailure);
                        }
                        let n = chunk.len();
                        output.write_all(chunk).map_err(FsError::from)?;
                        data.advance(n);
                    }
                    // Positional writes leave the DAV seek cursor unchanged.
                    stage.file.seek(SeekFrom::Start(end)).map_err(FsError::from)?;
                    *body_bytes = body_bytes
                        .checked_add(count)
                        .ok_or(FsError::TooLarge)?;
                    verify_private_stage(&s.w, stage).map_err(|_| FsError::Forbidden)?;
                    Ok(())
                })
            })
            .await
            .map_err(|_| FsError::GeneralFailure)?
        })
    }
}

impl DavFile for DavStagedFile {
    // The handler's private-stage metadata must not be returned as live ETag.
    // After successful commit the outer request must qualify actual live headers.
    fn metadata(&mut self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async { Err(FsError::NotImplemented) })
    }
    fn write_buf(&mut self, data: Box<dyn Buf + Send>) -> FsFuture<'_, ()> {
        self.write_owned(data)
    }
    fn write_bytes(&mut self, data: Bytes) -> FsFuture<'_, ()> {
        self.write_owned(Box::new(data))
    }
    fn read_bytes(&mut self, _: usize) -> FsFuture<'_, Bytes> {
        Box::pin(async { Err(FsError::NotImplemented) })
    }
    fn seek(&mut self, pos: SeekFrom) -> FsFuture<'_, u64> {
        let s = self.scope.clone();
        Box::pin(async move {
            cloudsync_base::transfer::dispatch::indexed(move || {
                s.mutation(|stage, _| stage.file.seek(pos).map_err(FsError::from))
            })
            .await
            .map_err(|_| FsError::GeneralFailure)?
        })
    }
    fn flush(&mut self) -> FsFuture<'_, ()> {
        let s = self.scope.clone();
        Box::pin(async move {
            cloudsync_base::transfer::dispatch::indexed(move || {
                let mut i = s.inner.lock().map_err(|_| FsError::GeneralFailure)?;
                if i.failed || i.flushed {
                    return Err(FsError::GeneralFailure);
                }
                let result = (|| -> Result<()> {
                    let stage = i.stage.as_mut().context("DAV stage absent")?;
                    verify_private_stage(&s.w, stage)?;
                    stage.file.sync_all()?;
                    verify_private_stage(&s.w, stage)?;
                    Ok(())
                })();
                if result.is_err() {
                    i.failed = true;
                    return Err(FsError::GeneralFailure);
                }
                i.flushed = true;
                Ok(())
            })
            .await
            .map_err(|_| FsError::GeneralFailure)?
        })
    }
}

// The locked dav-server supports per-request config overlay. Keep the original
// locksystem, prefix, authentication context and conditional evaluation; only
// redirect this request's exact selected writable regular-file open.
#[derive(Clone)]
struct DavPutFs {
    ordinary: cloudsync_engine::davfs::WorkspaceFs,
    stage: Arc<DavPutScope>,
}

impl dav_server::fs::DavFileSystem for DavPutFs {
    fn open<'a>(&'a self, p: &'a DavPath, o: DavOpenOptions) -> FsFuture<'a, Box<dyn DavFile>> {
        if !o.write {
            return dav_server::fs::DavFileSystem::open(&self.ordinary, p, o);
        }
        Box::pin(async move {
            let relative = std::str::from_utf8(p.as_bytes())
                .map_err(|_| FsError::Forbidden)?
                .trim_matches('/');
            if relative != self.stage.name || !valid_path(relative) {
                return Err(FsError::Forbidden);
            }
            DavPutStage {
                scope: self.stage.clone(),
            }
            .open(o)
            .await
        })
    }
    fn metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        dav_server::fs::DavFileSystem::metadata(&self.ordinary, p)
    }
    fn symlink_metadata<'a>(&'a self, p: &'a DavPath) -> FsFuture<'a, Box<dyn DavMetaData>> {
        dav_server::fs::DavFileSystem::symlink_metadata(&self.ordinary, p)
    }
    fn read_dir<'a>(
        &'a self,
        p: &'a DavPath,
        m: dav_server::fs::ReadDirMeta,
    ) -> FsFuture<'a, dav_server::fs::FsStream<Box<dyn dav_server::fs::DavDirEntry>>> {
        dav_server::fs::DavFileSystem::read_dir(&self.ordinary, p, m)
    }
    // All default filesystem mutation methods remain unimplemented: this
    // request-scoped adapter is never a generic mutable DAV filesystem.
}

impl DavPutStage {
    /// Complete only after the original handler's actual result. On a rejected
    /// request return its exact original response. On success return sealed
    /// bytes and the ORIGINAL status/headers, EXCEPT entity validators are
    /// deliberately absent until actual durable publication + live metadata.
    pub(super) async fn run_original_handler(
        self,
        dav: &DavHandler,
        req: Request<Body>,
    ) -> Result<DavPutHandled> {
        ensure!(
            req.method() == axum::http::Method::PUT,
            "staged DAV PUT handler only accepts PUT"
        );
        let fs = DavPutFs {
            ordinary: cloudsync_engine::davfs::WorkspaceFs::new(self.scope.w.clone()),
            stage: self.scope.clone(),
        };
        let response = dav
            .handle_with(DavHandler::builder().filesystem(Box::new(fs)), req)
            .await
            .map(Body::new);
        if !matches!(response.status(), StatusCode::CREATED | StatusCode::NO_CONTENT) {
            return Ok(DavPutHandled::Rejected(response));
        }
        let status = response.status();
        let stage = cloudsync_base::transfer::dispatch::indexed(move || self.finish_after_handler(status)).await??;
        let mut response = response;
        response.headers_mut().remove(axum::http::header::ETAG);
        response
            .headers_mut()
            .remove(axum::http::header::LAST_MODIFIED);
        Ok(DavPutHandled::Staged {
            stage,
            response: UnpublishedDavPutResponse(response),
        })
    }
}

pub(super) enum DavPutHandled {
    Rejected(Response),
    Staged {
        stage: CompletedDavPutStage,
        response: UnpublishedDavPutResponse,
    },
}

pub(super) struct UnpublishedDavPutResponse(Response);

impl UnpublishedDavPutResponse {
    fn into_published(mut self, etag: Option<String>, last_modified: Option<String>) -> Response {
        if let Some(tag) = etag {
            if let Ok(value) = HeaderValue::from_str(&tag) {
                self.0.headers_mut().insert(axum::http::header::ETAG, value);
            }
        }
        if let Some(lm) = last_modified {
            if let Ok(value) = HeaderValue::from_str(&lm) {
                self.0
                    .headers_mut()
                    .insert(axum::http::header::LAST_MODIFIED, value);
            }
        }
        self.0
    }
}

#[derive(Debug)]
enum DavCommitError {
    InsufficientStorage(String),
    Forbidden(String),
}

impl std::fmt::Display for DavCommitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InsufficientStorage(m) | Self::Forbidden(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for DavCommitError {}

fn commit_error_response(err: anyhow::Error) -> Response {
    if let Some(typed) = err.downcast_ref::<DavCommitError>() {
        return match typed {
            DavCommitError::InsufficientStorage(m) => {
                (StatusCode::INSUFFICIENT_STORAGE, m.clone()).into_response()
            }
            DavCommitError::Forbidden(m) => (StatusCode::FORBIDDEN, m.clone()).into_response(),
        };
    }
    bad(err).into_response()
}

enum DavTargetSecurity {
    #[cfg(windows)]
    Windows { sddl: String },
    #[cfg(unix)]
    Unix { uid: u32, gid: u32, mode: u32 },
    #[cfg(not(any(windows, unix)))]
    Other,
}

struct CommittedDavPut {
    etag: Option<String>,
    last_modified: Option<String>,
}

fn format_http_date(t: SystemTime) -> Option<String> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs();
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let wday = (days + 4).rem_euclid(7) as usize;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let mon = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(mon <= 2);
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mon_name = *MONS.get((mon - 1) as usize)?;
    Some(format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WDAYS[wday], day, mon_name, year, hour, min, sec
    ))
}

fn live_dav_validators(meta: &fs::Metadata) -> (Option<String>, Option<String>) {
    let modified = meta.modified().ok();
    let etag = modified
        .and_then(|m| m.duration_since(UNIX_EPOCH).ok())
        .map(|d| {
            let t = d.as_secs() * 1_000_000 + (d.subsec_nanos() as u64) / 1000;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                format!("\"{:x}-{:x}-{:x}\"", meta.ino(), meta.len(), t)
            }
            #[cfg(windows)]
            {
                format!("\"{:x}-{:x}\"", meta.len(), t)
            }
            #[cfg(not(any(unix, windows)))]
            {
                format!("\"{:x}-{:x}\"", meta.len(), t)
            }
        });
    let last_modified = modified.and_then(format_http_date);
    (etag, last_modified)
}

fn open_live_readonly_nofollow(p: &Path) -> Result<File> {
    let m = fs::symlink_metadata(p)?;
    ensure!(
        m.is_file() && !m.file_type().is_symlink(),
        "live DAV target is not an ordinary file"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ,
        };
        ensure!(m.file_attributes() & 0x400 == 0, "live DAV target reparse point");
        let f = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)?;
        let fm = f.metadata()?;
        ensure!(
            fm.is_file() && fm.file_attributes() & 0x400 == 0,
            "live DAV handle unsafe"
        );
        Ok(f)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(p)?;
        let fm = f.metadata()?;
        ensure!(
            fm.is_file() && !fm.file_type().is_symlink(),
            "live DAV handle unsafe"
        );
        Ok(f)
    }
    #[cfg(not(any(windows, unix)))]
    {
        Ok(OpenOptions::new().read(true).open(p)?)
    }
}

fn file_mtime_nanos(m: &fs::Metadata) -> u64 {
    m.modified()
        .ok()
        .and_then(|x| x.duration_since(UNIX_EPOCH).ok())
        .map(|x| x.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or_default()
}

fn prepare_dav_publish_candidate(
    s: &Server,
    stage: &mut CompletedDavPutStage,
) -> Result<(String, DavTargetSecurity)> {
    let candidate_name = format!("publish-{}", stage.id);
    let candidate_path = s.upload_publish_path(&stage.id)?;
    s.require_no_upload_publish_candidate(&stage.id)?;
    let _reservation = s.staging_gate.lock().unwrap();
    crate::storage::check_stage(&s.w, &s.storage, 0, stage.manifest.size)
        .map_err(|e| anyhow::Error::new(DavCommitError::InsufficientStorage(format!("{e:#}"))))?;
    if fs2::available_space(&s.w.work)? < stage.manifest.size {
        return Err(anyhow::Error::new(DavCommitError::InsufficientStorage(
            "insufficient free space for DAV PUT publication".into(),
        )));
    }
    verify_private_stage(&s.w, &stage.stage)?;
    let target_path = s.w.path(&stage.name)?;
    #[cfg(windows)]
    let (out, expected_security) = {
        use cloudsync_base::managed_local_security as sec;
        if stage.old.exists() {
            let old_file = open_live_readonly_nofollow(&target_path)?;
            let old_meta = old_file.metadata()?;
            ensure!(
                file_key(&target_path, &old_meta) == stage.old.file_key
                    && old_meta.len() == stage.old.size
                    && file_mtime_nanos(&old_meta) == stage.old.modified,
                "DAV PUT predecessor changed before publication candidate"
            );
            let (out, sddl) = sec::create_dav_publish_candidate_for_replace(
                &old_file,
                &candidate_path,
            )
            .map_err(|e| anyhow::Error::new(DavCommitError::Forbidden(format!("{e:#}"))))?;
            (out, DavTargetSecurity::Windows { sddl })
        } else {
            let parent = target_path
                .parent()
                .context("DAV PUT target parent missing")?;
            let (out, sddl) =
                sec::create_dav_publish_candidate_for_create(parent, &candidate_path)
                    .map_err(|e| anyhow::Error::new(DavCommitError::Forbidden(format!("{e:#}"))))?;
            (out, DavTargetSecurity::Windows { sddl })
        }
    };
    #[cfg(unix)]
    let (out, expected_security) = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let (expected_uid, expected_gid, mode) = if stage.old.exists() {
            let old_file = open_live_readonly_nofollow(&target_path)?;
            let m = old_file.metadata()?;
            ensure!(
                file_key(&target_path, &m) == stage.old.file_key
                    && m.len() == stage.old.size
                    && file_mtime_nanos(&m) == stage.old.modified,
                "DAV PUT predecessor changed before publication candidate"
            );
            (m.uid(), m.gid(), m.mode() & 0o777)
        } else {
            (unsafe { libc::geteuid() }, unsafe { libc::getegid() }, 0o600)
        };
        let out = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&candidate_path)
            .map_err(|e| anyhow::Error::new(DavCommitError::Forbidden(format!("{e}"))))?;
        out.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|e| anyhow::Error::new(DavCommitError::Forbidden(format!("{e}"))))?;
        let om = out.metadata()?;
        if om.uid() != expected_uid || om.gid() != expected_gid || (om.mode() & 0o777) != mode {
            let _ = fs::remove_file(&candidate_path);
            return Err(anyhow::Error::new(DavCommitError::Forbidden(
                "DAV PUT target owner or mode cannot be preserved".into(),
            )));
        }
        (
            out,
            DavTargetSecurity::Unix {
                uid: expected_uid,
                gid: expected_gid,
                mode,
            },
        )
    };
    #[cfg(not(any(windows, unix)))]
    let (out, expected_security) = (
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&candidate_path)?,
        DavTargetSecurity::Other,
    );

    // SAFETY: both DAV candidate constructors create a fresh, exclusive
    // FILE_FLAG_OVERLAPPED handle which has never been bound to a port.
    #[cfg(windows)]
    let out = unsafe { cloudsync_transfer_io::file::Exclusive::from_overlapped(out) }?;
    let copied = (|| -> Result<()> {
        let limit = stage
            .manifest
            .size
            .checked_add(1)
            .context("DAV publish candidate size overflow")?;
        #[cfg(windows)]
        let mut writer = out.writer();
        #[cfg(not(windows))]
        let mut writer = cloudsync_transfer_io::file::Writer::new(&out, 0)?;
        let mut source = cloudsync_transfer_io::file::input(&stage.stage.file)?.take(limit);
        let n = std::io::copy(&mut source, &mut writer)?;
        drop(writer);
        ensure!(
            n == stage.manifest.size,
            "DAV publish candidate copy length mismatch"
        );
        out.sync_all()?;
        #[cfg(windows)]
        let reader = out.reader();
        #[cfg(not(windows))]
        let reader = cloudsync_transfer_io::file::Reader::new(&out, 0)?;
        let mut h = blake3::Hasher::new();
        let verified = std::io::copy(&mut std::io::BufReader::with_capacity(128 * 1024, reader).take(limit), &mut h)?;
        ensure!(
            verified == stage.manifest.size
                && h.finalize().to_hex().as_str() == stage.manifest.hash
                && out.metadata()?.len() == stage.manifest.size,
            "DAV publish candidate digest or extent mismatch"
        );
        #[cfg(windows)]
        {
            let DavTargetSecurity::Windows { ref sddl } = expected_security;
            cloudsync_base::managed_local_security::locked_id(&out)?;
            ensure!(
                cloudsync_base::managed_local_security::security_descriptor_sddl_handle(&out)? == *sddl,
                "DAV publish candidate security descriptor drifted"
            );
        }
        Ok(())
    })();
    if let Err(err) = copied {
        #[cfg(windows)]
        let _ = cloudsync_base::managed_local_security::delete_locked(&out);
        #[cfg(not(windows))]
        let _ = fs::remove_file(&candidate_path);
        return Err(err);
    }
    drop(out);
    sync_dir(&s.w.work)?;
    Ok((candidate_name, expected_security))
}

fn commit_dav_put_stage(
    s: &Server,
    mut stage: CompletedDavPutStage,
    epoch: &str,
    old_indexed: &Entry,
) -> Result<CommittedDavPut> {
    let _upload = s.upload_lock(&stage.id)?.write().unwrap();
    let mut db = s.db.lock().unwrap();
    ensure!(
        db.pending()?.is_none(),
        "unresolved pending operation; retain staged DAV PUT"
    );
    ensure!(
        db.epoch()? == epoch,
        "remote history changed during DAV PUT"
    );
    let current_indexed = db.entry(&stage.name)?;
    ensure!(
        current_indexed == *old_indexed,
        "indexed baseline changed during DAV PUT"
    );
    if !current_indexed.exists() {
        ensure!(!db.has_case_collision(&stage.name)?, "case collision in WebDAV destination");
    }
    let now_actual = s.w.inspect(&stage.name, None, true)?;
    ensure!(
        now_actual.same(&stage.old)
            && (stage.old.kind != "file"
                || (!stage.old.file_key.is_empty()
                    && now_actual.file_key == stage.old.file_key
                    && now_actual.modified == stage.old.modified)),
        "DAV PUT predecessor drifted before publication"
    );
    crate::storage::check_live(&db, &s.storage, old_indexed.size, stage.manifest.size)
        .map_err(|e| anyhow::Error::new(DavCommitError::InsufficientStorage(format!("{e:#}"))))?;
    let mutation = Mutation {
        id: stage.id.clone(),
        path: stage.name.clone(),
        epoch: epoch.to_owned(),
        basis: old_indexed.revision,
        entry: stage.manifest.entry(),
    };
    ensure!(
        db.receipt(&mutation)?.is_none(),
        "DAV PUT operation identifier reused"
    );
    let (candidate_name, expected_security) = prepare_dav_publish_candidate(s, &mut stage)?;
    cloudsync_engine::catalog::store(&db.db, std::slice::from_ref(&stage.manifest))?;
    let pending = Pending {
        apply: Apply {
            path: mutation.path.clone(),
            old: old_indexed.clone(),
            new: mutation.entry.clone(),
            stage: candidate_name.clone(),
            backup: format!("retired-{}", new_id()),
        },
        mutation: Some(mutation.clone()),
    };
    db.prepare(&pending)?;
    #[cfg(windows)]
    if pending.apply.old.kind == "file" && pending.apply.new.kind == "file" {
        s.w.apply_fresh_server_upload(&pending.apply, &mutation.id)?;
    } else {
        s.w.apply(&pending.apply)?;
    }
    #[cfg(not(windows))]
    s.w.apply(&pending.apply)?;
    let observed = s.w.inspect_apply_destination(&pending.apply)?;
    let committed = db.finish(&pending, observed, &s.w)?;
    ensure!(
        db.pending()?.is_none(),
        "DAV PUT pending journal remained after finish"
    );
    let receipt = db
        .receipt(&mutation)?
        .context("DAV PUT persistent receipt absent after finish")?;
    ensure!(
        receipt == committed.wire() && db.entry(&mutation.path)?.same(&committed),
        "DAV PUT committed receipt or index entry differs"
    );

    // Release stage handle and reclaim committed candidate + stage files only
    // after the persistent receipt is durably committed.
    let stage_id = stage.id.clone();
    let target_name = stage.name.clone();
    drop(stage);
    let candidate = s.w.work.join(&candidate_name);
    let candidate_cleared = match committed_stage_presence(&s.w, &candidate) {
        Ok(false) => true,
        Ok(true) => fs::remove_file(&candidate).is_ok(),
        Err(_) => false,
    };
    if candidate_cleared {
        let data = s.upload_path(&stage_id)?;
        let _ = committed_upload_cleanup(
            committed_stage_presence(&s.w, &data),
            || fs::remove_file(&data),
            || Ok(()),
        );
    }

    // Derive ETag and Last-Modified strictly from the live published file
    // verified against the committed receipt and expected security descriptor.
    let live_path = s.w.path(&target_name)?;
    let live_file = open_live_readonly_nofollow(&live_path)?;
    let live_meta = live_file.metadata()?;
    ensure!(
        file_key(&live_path, &live_meta) == committed.file_key
            && live_meta.len() == committed.size
            && file_mtime_nanos(&live_meta) == committed.modified,
        "DAV PUT live published file changed before response qualification"
    );
    match expected_security {
        #[cfg(windows)]
        DavTargetSecurity::Windows { sddl } => {
            ensure!(
                cloudsync_base::managed_local_security::security_descriptor_sddl_handle(&live_file)?
                    == sddl,
                "DAV PUT live published ACL differs from expected security descriptor"
            );
        }
        #[cfg(unix)]
        DavTargetSecurity::Unix { uid, gid, mode } => {
            use std::os::unix::fs::MetadataExt;
            ensure!(
                live_meta.uid() == uid
                    && live_meta.gid() == gid
                    && (live_meta.mode() & 0o777) == mode,
                "DAV PUT live published owner or mode differs"
            );
        }
        #[cfg(not(any(windows, unix)))]
        DavTargetSecurity::Other => {}
    }
    let (etag, last_modified) = live_dav_validators(&live_meta);
    drop(live_file);
    s.notice.send_replace(db.seq()?);
    Ok(CommittedDavPut {
        etag,
        last_modified,
    })
}

enum PutPreflight {
    Directory,
    Ready {
        old_actual: Entry,
        old_indexed: Entry,
        epoch: String,
    },
}

pub(super) async fn handle_dav_put(
    s: Server,
    name: String,
    req: Request<Body>,
    guard: tokio::sync::OwnedMutexGuard<()>,
) -> Response {
    if s.storage.workspace_bytes != 0 {
        let len = req
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let has_content_range = req
            .headers()
            .contains_key(axum::http::header::CONTENT_RANGE);
        let v = s.clone();
        let target_name = name.clone();
        let checked = blocking(move || {
            let db = v.db.lock().unwrap();
            if let Some(n) = len {
                crate::storage::check_live(&db, &v.storage, db.entry(&target_name)?.size, n)?;
            } else if !has_content_range {
                anyhow::bail!("Content-Length required when storage quota is enabled");
            }
            Ok(())
        })
        .await;
        if let Err(e) = checked {
            return (StatusCode::INSUFFICIENT_STORAGE, e.1).into_response();
        }
    }

    let v = s.clone();
    let target_name = name.clone();
    let preflight = blocking(move || -> Result<PutPreflight> {
        v.refresh_scan(
            cloudsync_base::observer::Scan::Paths(BTreeMap::from([(target_name.clone(), true)])),
            true,
        )?;
        let db = v.db.lock().unwrap();
        ensure!(
            db.pending()?.is_none(),
            "unresolved pending operation; resolve before DAV PUT"
        );
        let old_actual = v.w.inspect(&target_name, None, true)?;
        if old_actual.kind == "dir" {
            return Ok(PutPreflight::Directory);
        }
        let old_indexed = db.entry(&target_name)?;
        // The targeted refresh above can recover an earlier namespace change.
        if !old_indexed.exists() {
            ensure!(!db.has_case_collision(&target_name)?, "case collision in WebDAV destination");
        }
        let epoch = db.epoch()?;
        ensure!(
            old_actual.same(&old_indexed)
                && (old_actual.kind != "file"
                    || (!old_actual.file_key.is_empty()
                        && (old_indexed.file_key.is_empty()
                            || old_indexed.file_key == old_actual.file_key))),
            "DAV PUT baseline out of sync with workspace"
        );
        Ok(PutPreflight::Ready {
            old_actual,
            old_indexed,
            epoch,
        })
    })
    .await;

    let (old_actual, old_indexed, epoch) = match preflight {
        Ok(PutPreflight::Directory) => {
            let res = s.dav.handle(req).await.map(Body::new);
            drop(guard);
            return res;
        }
        Ok(PutPreflight::Ready {
            old_actual,
            old_indexed,
            epoch,
        }) => (old_actual, old_indexed, epoch),
        Err(e) => {
            drop(guard);
            return e.into_response();
        }
    };

    // Construction rehashes the live predecessor, just like open and finish.
    let owner = s.clone();
    let prepare = cloudsync_base::transfer::dispatch::indexed(move || {
        DavPutStage::new(
            owner.w.clone(),
            owner.storage.clone(),
            owner.staging_gate.clone(),
            &name,
            old_actual,
        )
    });
    let stage = match prepare.await {
        Err(e) => return internal(e).into_response(),
        Ok(result) => result,
    };
    let stage = match stage {
        Ok(stage) => stage,
        Err(e) => {
            drop(guard);
            return bad(e).into_response();
        }
    };

    let handled = match stage.run_original_handler(&s.dav, req).await {
        Ok(h) => h,
        Err(e) => {
            drop(guard);
            return bad(e).into_response();
        }
    };

    let (completed, response) = match handled {
        DavPutHandled::Rejected(res) => {
            drop(guard);
            return res;
        }
        DavPutHandled::Staged { stage, response } => (stage, response),
    };

    let committed = cloudsync_base::transfer::dispatch::indexed(move || {
        let _guard = guard;
        commit_dav_put_stage(&s, completed, &epoch, &old_indexed)
    })
    .await;

    match committed {
        Ok(Ok(done)) => response.into_published(done.etag, done.last_modified),
        Ok(Err(err)) => commit_error_response(err),
        Err(e) => internal(e).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_options(truncate: bool, create_new: bool, size: u64) -> DavOpenOptions {
        DavOpenOptions {
            read: false,
            write: true,
            append: false,
            truncate,
            create: true,
            create_new,
            size: Some(size),
            checksum: None,
        }
    }

    #[test]
    fn http_date_matches_rfc7231_reference_timestamps() {
        assert_eq!(
            format_http_date(UNIX_EPOCH).as_deref(),
            Some("Thu, 01 Jan 1970 00:00:00 GMT")
        );
        assert_eq!(
            format_http_date(UNIX_EPOCH + Duration::from_secs(784_111_777)).as_deref(),
            Some("Sun, 06 Nov 1994 08:49:37 GMT")
        );
    }

    #[test]
    fn dav_put_detached_partial_and_rejected_complete_preserve_live_bytes() -> Result<()> {
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?, dav_put_detached_partial_and_rejected_complete_preserve_live_bytes_run())
    }

    async fn dav_put_detached_partial_and_rejected_complete_preserve_live_bytes_run() -> Result<()> {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &state)?;
        let live = root.join("partial.bin");
        let original = b"abcdefghi";
        fs::write(&live, original)?;
        let old = w.inspect("partial.bin", None, true)?;
        let policy = Arc::new(crate::storage::Policy::default());
        let gate = Arc::new(Mutex::new(()));
        let stage = DavPutStage::new(w.clone(), policy.clone(), gate.clone(), "partial.bin", old.clone())?;
        let mut file = stage
            .open(put_options(false, false, 2))
            .await
            .map_err(|e| anyhow::anyhow!("stage open {e:?}"))?;
        file.seek(SeekFrom::Start(3))
            .await
            .map_err(|e| anyhow::anyhow!("stage seek {e:?}"))?;
        file.write_bytes(Bytes::from_static(b"XY"))
            .await
            .map_err(|e| anyhow::anyhow!("stage write {e:?}"))?;
        file.flush()
            .await
            .map_err(|e| anyhow::anyhow!("stage flush {e:?}"))?;
        drop(file);
        ensure!(
            fs::read(&live)? == original,
            "flush changed named live predecessor"
        );
        let mut ready = stage.finish_after_handler(StatusCode::NO_CONTENT)?;
        ensure!(
            ready.manifest.size == 9 && ready.manifest.hash == digest(b"abcXYfghi"),
            "range copy lost untouched bytes"
        );
        ready.stage.file.seek(SeekFrom::Start(0))?;
        let mut staged = Vec::new();
        ready.stage.file.read_to_end(&mut staged)?;
        ensure!(
            staged == b"abcXYfghi"
                && w.inspect("partial.bin", None, true)?.file_key == old.file_key
                && fs::read(&live)? == original,
            "stage publication occurred unexpectedly"
        );
        let stage = DavPutStage::new(w.clone(), policy.clone(), gate.clone(), "partial.bin", old.clone())?;
        let mut file = stage
            .open(put_options(true, false, 4))
            .await
            .map_err(|e| anyhow::anyhow!("stage open {e:?}"))?;
        file.write_bytes(Bytes::from_static(b"xx"))
            .await
            .map_err(|e| anyhow::anyhow!("stage write {e:?}"))?;
        file.flush()
            .await
            .map_err(|e| anyhow::anyhow!("stage flush {e:?}"))?;
        drop(file);
        // Represents dav-server's final body-length rejection AFTER flush.
        ensure!(
            stage.finish_after_handler(StatusCode::BAD_REQUEST).is_err(),
            "rejected handler became ready"
        );
        ensure!(
            fs::read(&live)? == original
                && w.inspect("partial.bin", None, true)?.file_key == old.file_key,
            "failed handler changed existing bytes or identity"
        );
        Ok(())
    }

    #[test]
    fn dav_put_original_handler_conditions_and_body_completion_stay_unpublished() -> Result<()> {
        cloudsync_transfer_io::wait_on(cloudsync_transfer_io::runtime()?, dav_put_original_handler_conditions_and_body_completion_stay_unpublished_run())
    }

    async fn dav_put_original_handler_conditions_and_body_completion_stay_unpublished_run() -> Result<()> {
        let t = tempfile::tempdir()?;
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &state)?;
        let live = root.join("partial.bin");
        fs::write(&live, b"abcdefghi")?;
        let old = w.inspect("partial.bin", None, true)?;
        let policy = Arc::new(crate::storage::Policy::default());
        let gate = Arc::new(Mutex::new(()));
        let dav = DavHandler::builder()
            .filesystem(Box::new(cloudsync_engine::davfs::WorkspaceFs::new(w.clone())))
            .locksystem(MemLs::new())
            .strip_prefix("/dav")
            .hide_symlinks(true)
            .build_handler();
        let attempt = || {
            DavPutStage::new(
                w.clone(),
                policy.clone(),
                gate.clone(),
                "partial.bin",
                old.clone(),
            )
        };
        let req = Request::builder()
            .method("PUT")
            .uri("/dav/partial.bin")
            .header("if-none-match", "*")
            .header("content-length", "2")
            .body(Body::from("zz"))?;
        match attempt()?.run_original_handler(&dav, req).await? {
            DavPutHandled::Rejected(r) => ensure!(
                r.status() == StatusCode::PRECONDITION_FAILED,
                "original conditional status changed"
            ),
            _ => anyhow::bail!("precondition unexpectedly staged"),
        }
        let req = Request::builder()
            .method("PUT")
            .uri("/dav/partial.bin")
            .header("content-range", "bytes 3-4/9")
            .header("content-length", "2")
            .body(Body::from("XY"))?;
        match attempt()?.run_original_handler(&dav, req).await? {
            DavPutHandled::Staged { stage, response } => {
                ensure!(
                    stage.manifest.size == 9 && stage.manifest.hash == digest(b"abcXYfghi"),
                    "actual handler partial bytes differ"
                );
                ensure!(
                    response.0.status() == StatusCode::NO_CONTENT
                        && !response.0.headers().contains_key(axum::http::header::ETAG)
                        && !response
                            .0
                            .headers()
                            .contains_key(axum::http::header::LAST_MODIFIED),
                    "unpublished response exposes private validator"
                );
            }
            _ => anyhow::bail!("original partial request refused"),
        }
        let req = Request::builder()
            .method("PUT")
            .uri("/dav/partial.bin")
            .header("content-length", "4")
            .body(Body::from("xx"))?;
        match attempt()?.run_original_handler(&dav, req).await? {
            DavPutHandled::Rejected(r) => ensure!(
                r.status() == StatusCode::BAD_REQUEST,
                "original incomplete body result changed"
            ),
            _ => anyhow::bail!("incomplete request staged despite final body check"),
        }
        ensure!(
            fs::read(&live)? == b"abcdefghi"
                && w.inspect("partial.bin", None, true)?.file_key == old.file_key,
            "named live predecessor changed"
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn dav_publish_candidate_preserves_custom_replace_acl_and_parent_inheritance() -> Result<()> {
        use cloudsync_base::managed_local_security as sec;
        let t = tempfile::tempdir()?;
        let root = t.path().canonicalize()?.join("root");
        let state = t.path().canonicalize()?.join("state");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &state)?;

        // Subdirectory with distinct custom inheritable ACL (extra read SID).
        let shared = root.join("shared");
        sec::fixture_inherited_workspace(&shared)?;
        // Published files name this user as owner; an elevated process would
        // otherwise give its plain files to Administrators.
        let ref_file = shared.join("reference.bin");
        sec::fixture_write_owned_file(&ref_file, b"reference")?;
        let ref_sddl = sec::security_descriptor_sddl(&ref_file)?;
        let work_ref = w.work.join("work-ref.bin");
        fs::write(&work_ref, b"work")?;
        let work_sddl = sec::security_descriptor_sddl(&work_ref)?;
        ensure!(
            ref_sddl != work_sddl,
            "fixture requires distinct target parent and work ACLs"
        );

        // 1a. New file candidate in `shared` (D:P parent) must inherit `shared`'s ACL, not `w.work`'s.
        let cand_new = w.work.join(format!("publish-{}", digest(b"dav-new-acl")));
        let (f_new, new_sddl) = sec::create_dav_publish_candidate_for_create(&shared, &cand_new)?;
        ensure!(
            new_sddl == ref_sddl && sec::security_descriptor_sddl_handle(&f_new)? == ref_sddl,
            "new DAV publish candidate did not match target parent inheritance:\n  got:      {new_sddl}\n  expected: {ref_sddl}"
        );
        drop(f_new);
        fs::remove_file(&cand_new)?;

        // 1b. New file candidate in normal auto-inherited directory (`root`, D:AI) must also match bit-for-bit.
        let root_ref = root.join("root-ref.bin");
        sec::fixture_write_owned_file(&root_ref, b"root-ref")?;
        let root_ref_sddl = sec::security_descriptor_sddl(&root_ref)?;
        let cand_root = w.work.join(format!("publish-{}", digest(b"dav-root-acl")));
        let (f_root, cand_root_sddl) = sec::create_dav_publish_candidate_for_create(&root, &cand_root)?;
        ensure!(
            cand_root_sddl == root_ref_sddl
                && sec::security_descriptor_sddl_handle(&f_root)? == root_ref_sddl,
            "new DAV publish candidate in normal root did not match:\n  got:      {cand_root_sddl}\n  expected: {root_ref_sddl}"
        );
        drop(f_root);
        fs::remove_file(&cand_root)?;
        fs::remove_file(&root_ref)?;

        // 2. Private stage must remain private even inside a workspace with custom inherited root ACL.
        let stage_path = w.work.join(format!("upload-{}", digest(b"dav-private-stage")));
        let stage = ScopedUploadStage::open_private(&w, &stage_path)?;
        verify_private_stage(&w, &stage)?;
        drop(stage);
        fs::remove_file(&stage_path)?;

        // 3. Replacing an existing file with a custom protected/inherited ACL must preserve SDDL bit-for-bit.
        let existing = open_live_readonly_nofollow(&ref_file)?;
        let cand_rep = w.work.join(format!("publish-{}", digest(b"dav-rep-acl")));
        let (f_rep, rep_sddl) = sec::create_dav_publish_candidate_for_replace(&existing, &cand_rep)?;
        ensure!(
            rep_sddl == ref_sddl && sec::security_descriptor_sddl_handle(&f_rep)? == ref_sddl,
            "replace DAV publish candidate did not preserve exact predecessor ACL"
        );
        drop(f_rep);
        drop(existing);
        fs::remove_file(&cand_rep)?;
        fs::remove_file(&work_ref)?;
        Ok(())
    }
}
