//! Shared middleware policy for storage providers that reject 0-byte wire uploads.
//!
//! All classification, bounded per-file rejection caching, Explorer permanent-error
//! (`×`) badge publishing, and one-shot `ACTIVITY` logging live here so every storage
//! driver remains thin and delegates without duplicating policy logic.

use std::{
    collections::BTreeMap,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

/// Factual provider capability for 0-byte wire uploads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EmptyFileUploadSupport {
    /// Provider normally supports 0-byte uploads; still falls back to per-file ×
    /// if a specific server rejects a 0-byte wire upload at runtime.
    Supported,
    /// Provider is known not to allow 0-byte wire uploads; skip network attempt
    /// immediately when `wire_size == 0`.
    Unsupported,
}

/// Typed error indicating that a storage provider rejected a 0-byte wire upload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmptyFileUploadRejected;

impl std::fmt::Display for EmptyFileUploadRejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("empty file upload rejected by storage provider")
    }
}

impl std::error::Error for EmptyFileUploadRejected {}

fn contains_code(haystack: &str, code: &str) -> bool {
    let bytes = haystack.as_bytes();
    let needle = code.as_bytes();
    if needle.is_empty() || bytes.len() < needle.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(code) {
        let abs = start + pos;
        let before_ok = abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric();
        let after = abs + needle.len();
        let after_ok = after == bytes.len() || !bytes[after].is_ascii_alphanumeric();
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_hard_excluded_cause(cause: &(dyn std::error::Error + 'static)) -> bool {
    if cause.downcast_ref::<crate::content_key_check::KeyMismatch>().is_some()
        || cause.downcast_ref::<crate::upload_source::UploadSourceError>().is_some()
    {
        return true;
    }
    if let Some(io) = cause.downcast_ref::<std::io::Error>() {
        if matches!(
            io.kind(),
            std::io::ErrorKind::PermissionDenied
                | std::io::ErrorKind::NotFound
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionRefused
        ) || matches!(io.raw_os_error(), Some(32 | 33 | 112 | 225 | 226))
        {
            return true;
        }
    }
    if let Some(req) = cause.downcast_ref::<reqwest::Error>() {
        if req.is_timeout() || req.is_connect() {
            return true;
        }
    }
    if let Some(req) = cause.downcast_ref::<reqwest013::Error>() {
        if req.is_timeout() || req.is_connect() {
            return true;
        }
    }
    if let Some(fault) = cause.downcast_ref::<wps365_sdk::client::UploadFault>() {
        if matches!(fault.http, 401 | 403 | 409 | 412 | 423 | 429 | 500 | 502 | 503 | 504 | 507)
            || matches!(
                fault.reason,
                "sign-in"
                    | "permission-denied"
                    | "rate-limited"
                    | "service-unavailable"
                    | "part-conflict"
                    | "storage-timeout"
                    | "storage-connection-unavailable"
                    | "connection-reset"
                    | "connection-aborted"
                    | "broken-pipe"
            )
        {
            return true;
        }
    }
    if let Some(api) = cause.downcast_ref::<wps365_sdk::client::ApiError>() {
        if matches!(api.status, 401 | 403 | 409 | 412 | 423 | 429 | 500 | 502 | 503 | 504 | 507)
            || matches!(
                api.result.as_str(),
                "TokenInvalid"
                    | "InvalidWpssid"
                    | "PopTokenInvalid"
                    | "userNotLogin"
                    | "SessionIDNotExist"
                    | "InvalidGrant"
                    | "TokenExpired"
                    | "NoPermission"
                    | "PermissionDenied"
                    | "Forbidden"
                    | "AccessDenied"
            )
        {
            return true;
        }
    }

    let lower = cause.to_string().to_ascii_lowercase();

    for code in ["401", "409", "412", "423", "429", "500", "502", "503", "504", "507"] {
        if contains_code(&lower, code) {
            return true;
        }
    }

    const EXCLUDED_MARKERS: &[&str] = &[
        // Auth errors
        "tokeninvalid",
        "invalidwpssid",
        "poptokeninvalid",
        "usernotlogin",
        "sessionidnotexist",
        "invalidgrant",
        "tokenexpired",
        "sign-in",
        "unauthorized",
        "unauthenticated",
        "authentication required",
        // Network / transport / timeout / rate-limit / 5xx
        "rate-limited",
        "service-unavailable",
        "timed out",
        "connection reset",
        "connection refused",
        // Conflicts / unknown commits / holds / scope / permission
        "reconciliationrequired",
        "uploadcommitpending",
        "reconciliation-required",
        "unconfirmed",
        "preserve pending",
        "sftphostidentityerror",
        "folderresolutionerror",
        "scope-unavailable",
        "selection-parent-missing",
        "selection-not-folder",
        "selection-group-mismatch",
        "nosuchbucket",
        "bucket does not exist",
        "quota",
        "webdav_move_unresolved",
        "s3_publication_unresolved",
        "permission-denied",
        "forbidden",
        "access denied",
    ];
    EXCLUDED_MARKERS.iter().any(|m| lower.contains(m))
}

fn is_positive_empty_file_cause(cause: &(dyn std::error::Error + 'static)) -> bool {
    if cause.downcast_ref::<EmptyFileUploadRejected>().is_some() {
        return true;
    }
    if let Some(fault) = cause.downcast_ref::<wps365_sdk::client::UploadFault>() {
        if matches!(
            fault.reason,
            "empty-file"
                | "too-small"
                | "invalid-argument"
                | "invalid-request"
                | "length-required"
                | "control-rejected"
                | "storage-rejected"
                | "operation-unsupported"
        ) || matches!(fault.http, 400 | 411 | 422 | 501)
        {
            return true;
        }
    }
    if let Some(api) = cause.downcast_ref::<wps365_sdk::client::ApiError>() {
        if matches!(api.status, 400 | 411 | 422 | 501)
            || matches!(
                api.result.as_str(),
                "EmptyFile"
                    | "FileIsEmpty"
                    | "FileSizeInvalid"
                    | "ZeroByteFile"
                    | "ZeroByte"
                    | "InvalidFileSize"
                    | "EntityTooSmall"
                    | "InvalidArgument"
                    | "LengthRequired"
            )
        {
            return true;
        }
    }

    let lower = cause.to_string().to_ascii_lowercase();
    const POSITIVE_MARKERS: &[&str] = &[
        "entitytoosmall",
        "empty file",
        "zero-byte",
        "zero byte",
        "0-byte",
        "0 byte",
        "cannot upload empty",
        "file size cannot be 0",
        "size must be greater than 0",
        "length required",
        "http 411",
        "status 411",
        "http 422",
        "status 422",
        "http 400",
        "status 400",
        "http 501",
        "status 501",
        "invalidargument",
    ];
    POSITIVE_MARKERS.iter().any(|m| lower.contains(m))
}

/// Returns `true` only when `wire_size == 0`, no cause in `error.chain()` hits a
/// safety exclusion (auth, transport, 5xx, conflict, hold, quota, local I/O), and
/// at least one cause indicates the provider rejected a 0-byte upload.
pub fn is_empty_file_upload_rejection(wire_size: u64, error: &anyhow::Error) -> bool {
    if wire_size > 0 {
        return false;
    }
    if crate::content_key_check::is_mismatch(error) {
        return false;
    }
    for cause in error.chain() {
        if is_hard_excluded_cause(cause) {
            return false;
        }
    }
    error.chain().any(is_positive_empty_file_cause)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Lightweight bounded per-workspace guard for 0-byte upload rejections.
///
/// Tracks `rel_path -> file_key` (capped at `MAX_ENTRIES`) so repeated sync passes
/// do not hammer the provider or spam `ACTIVITY` events while keeping the file's
/// Explorer permanent-error (`×`) badge intact until the file is edited and
/// successfully uploaded (or removed).
#[derive(Debug, Default)]
pub struct EmptyFileUploadGuard {
    rejected: BTreeMap<String, String>,
}

impl EmptyFileUploadGuard {
    pub const MAX_ENTRIES: usize = 4096;

    pub fn new() -> Self {
        Self::default()
    }

    fn insert_bounded(&mut self, rel_path: &str, file_key: &str) {
        if !self.rejected.contains_key(rel_path) && self.rejected.len() >= Self::MAX_ENTRIES {
            if let Some(first) = self.rejected.keys().next().cloned() {
                self.rejected.remove(&first);
            }
        }
        self.rejected
            .insert(rel_path.to_owned(), file_key.to_owned());
    }

    /// Pre-upload check: returns `true` if this 0-byte wire upload should be skipped
    /// (either because the provider is known not to allow 0-byte uploads or because
    /// the exact `(rel_path, file_key)` was already rejected).
    ///
    /// When `wire_size > 0`, removes any stale rejection entry without clearing the
    /// Explorer badge prematurely before upload actually succeeds.
    pub fn should_skip_zero_byte_upload(
        &mut self,
        rel_path: &str,
        local_path: &Path,
        file_key: &str,
        wire_size: u64,
        support: EmptyFileUploadSupport,
    ) -> bool {
        if wire_size > 0 {
            self.rejected.remove(rel_path);
            return false;
        }
        let already_rejected = self
            .rejected
            .get(rel_path)
            .is_some_and(|k| k == file_key);
        if support == EmptyFileUploadSupport::Unsupported || already_rejected {
            let is_new = self.rejected.get(rel_path).map(String::as_str) != Some(file_key);
            if is_new {
                self.insert_bounded(rel_path, file_key);
                crate::platform::publish_file_feedback(
                    local_path,
                    crate::platform::FileFeedback::PermanentError,
                );
                crate::platform::refresh_file(local_path);
                crate::sync_protocol::emit_activity(
                    rel_path,
                    "upload-error",
                    crate::sync_protocol::ItemKind::File,
                    0,
                    now_unix_secs(),
                );
            }
            return true;
        }
        false
    }

    /// Post-upload error handler: if `error` is a 0-byte upload rejection for
    /// `wire_size == 0`, records `(rel_path, file_key)`, publishes the Explorer
    /// `PermanentError` (`×`) badge, emits one `ACTIVITY` event per distinct
    /// `(rel_path, file_key)`, and returns `true` so the caller does not fail the
    /// sync pass.
    pub fn handle_upload_error(
        &mut self,
        rel_path: &str,
        local_path: &Path,
        file_key: &str,
        wire_size: u64,
        error: &anyhow::Error,
    ) -> bool {
        if !is_empty_file_upload_rejection(wire_size, error) {
            return false;
        }
        let is_new = self.rejected.get(rel_path).map(String::as_str) != Some(file_key);
        self.insert_bounded(rel_path, file_key);
        crate::platform::publish_file_feedback(
            local_path,
            crate::platform::FileFeedback::PermanentError,
        );
        crate::platform::refresh_file(local_path);
        if is_new {
            crate::sync_protocol::emit_activity(
                rel_path,
                "upload-error",
                crate::sync_protocol::ItemKind::File,
                0,
                now_unix_secs(),
            );
        }
        true
    }

    /// Clears a previously rejected path after a subsequent upload succeeds and
    /// publishes `ResolvedError` to clear the Explorer `×` badge.
    pub fn clear_on_success(&mut self, rel_path: &str, local_path: &Path) {
        if self.rejected.remove(rel_path).is_some() {
            crate::platform::publish_file_feedback(
                local_path,
                crate::platform::FileFeedback::ResolvedError,
            );
            crate::platform::refresh_file(local_path);
        }
    }

    /// Prunes entries for paths that are no longer present in the local scan.
    pub fn prune_absent<F: Fn(&str) -> bool>(&mut self, still_present: F) {
        self.rejected.retain(|k, _| still_present(k));
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.rejected.len()
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, rel_path: &str) -> bool {
        self.rejected.contains_key(rel_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use wps365_sdk::client::{ApiError, UploadFault};

    #[test]
    fn non_zero_wire_size_is_never_classified_as_empty_file_rejection() {
        let err = anyhow::Error::new(EmptyFileUploadRejected);
        assert!(!is_empty_file_upload_rejection(1, &err));
        let fault = anyhow::Error::new(UploadFault {
            stage: "upload-commit",
            reason: "empty-file",
            http: 400,
        });
        assert!(!is_empty_file_upload_rejection(64, &fault));
        let msg = anyhow!("EntityTooSmall: cannot upload empty file (HTTP 400)");
        assert!(!is_empty_file_upload_rejection(128, &msg));
    }

    #[test]
    fn positive_empty_file_rejections_match_when_wire_size_is_zero() {
        assert!(is_empty_file_upload_rejection(
            0,
            &anyhow::Error::new(EmptyFileUploadRejected)
        ));
        for reason in [
            "empty-file",
            "too-small",
            "invalid-argument",
            "invalid-request",
            "length-required",
            "control-rejected",
            "storage-rejected",
            "operation-unsupported",
        ] {
            let err = anyhow::Error::new(UploadFault {
                stage: "upload-put",
                reason,
                http: 0,
            });
            assert!(
                is_empty_file_upload_rejection(0, &err),
                "expected UploadFault reason {reason} to match"
            );
        }
        for http in [400u16, 411, 422, 501] {
            let err = anyhow::Error::new(UploadFault {
                stage: "upload-put",
                reason: "unverified",
                http,
            });
            assert!(is_empty_file_upload_rejection(0, &err));
        }
        for result in [
            "EmptyFile",
            "FileIsEmpty",
            "FileSizeInvalid",
            "ZeroByteFile",
            "ZeroByte",
            "InvalidFileSize",
            "EntityTooSmall",
            "InvalidArgument",
            "LengthRequired",
        ] {
            let err = anyhow::Error::new(ApiError {
                status: 200,
                result: result.to_owned(),
                message: String::new(),
            });
            assert!(
                is_empty_file_upload_rejection(0, &err),
                "expected ApiError result {result} to match"
            );
        }
        for status in [400u16, 411, 422, 501] {
            let err = anyhow::Error::new(ApiError {
                status,
                result: "Other".to_owned(),
                message: String::new(),
            });
            assert!(is_empty_file_upload_rejection(0, &err));
        }
        for text in [
            "S3 returned EntityTooSmall",
            "provider rejected empty file upload",
            "zero-byte upload unsupported",
            "0-byte file rejected",
            "Length Required",
            "HTTP 411 from WebDAV",
            "status 422 unprocessable",
            "HTTP 400 Bad Request",
            "HTTP 501 Not Implemented",
            "InvalidArgument: size must be greater than 0",
        ] {
            assert!(
                is_empty_file_upload_rejection(0, &anyhow!("{text}")),
                "expected message {text:?} to match"
            );
        }
    }

    #[test]
    fn hard_safety_exclusions_override_positive_markers() {
        let excluded_cases: Vec<anyhow::Error> = vec![
            anyhow::Error::new(ApiError {
                status: 401,
                result: "TokenInvalid".into(),
                message: "empty file".into(),
            }),
            anyhow::Error::new(UploadFault {
                stage: "upload",
                reason: "sign-in",
                http: 401,
            }),
            anyhow::Error::new(UploadFault {
                stage: "upload",
                reason: "rate-limited",
                http: 429,
            }),
            anyhow::Error::new(UploadFault {
                stage: "upload",
                reason: "service-unavailable",
                http: 503,
            }),
            anyhow!("HTTP 500 Internal Server Error on empty file"),
            anyhow!("HTTP 502 Bad Gateway: empty file"),
            anyhow!("HTTP 504 Gateway Timeout: empty file"),
            anyhow!("HTTP 409 Conflict on empty file"),
            anyhow!("HTTP 412 Precondition Failed on empty file"),
            anyhow!("HTTP 423 Locked on empty file"),
            anyhow!("ReconciliationRequired: unconfirmed empty file"),
            anyhow!("UploadCommitPending: preserve pending empty file"),
            anyhow!("SftpHostIdentityError for empty file"),
            anyhow::Error::new(crate::content_key_check::KeyMismatch::for_test(false))
                .context("HTTP 400 empty file"),
            anyhow!("FolderResolutionError: empty file"),
            anyhow!("NoSuchBucket: bucket does not exist (HTTP 400)"),
            anyhow!("quota exceeded (HTTP 507)"),
            anyhow!("webdav_move_unresolved: HTTP 400"),
            anyhow!("s3_publication_unresolved: HTTP 400"),
            anyhow!("permission-denied: forbidden access denied (HTTP 400)"),
            anyhow!("timed out waiting for empty file upload"),
            anyhow!("connection reset by peer while uploading empty file"),
            anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "empty file",
            )),
            anyhow::Error::new(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "empty file",
            )),
            anyhow::Error::new(std::io::Error::from_raw_os_error(32))
                .context("empty file HTTP 400"),
            anyhow::Error::new(std::io::Error::from_raw_os_error(112))
                .context("empty file HTTP 400"),
            anyhow::Error::new(crate::upload_source::UploadSourceError::Busy)
                .context("empty file"),
        ];
        for err in excluded_cases {
            assert!(
                !is_empty_file_upload_rejection(0, &err),
                "safety exclusion failed for: {err:#}"
            );
        }
    }

    #[test]
    fn guard_caches_clears_prunes_and_respects_unsupported_capability() {
        let mut guard = EmptyFileUploadGuard::new();
        let p = Path::new("nonexistent-empty-guard-test.txt");

        // Supported provider: does not pre-skip before rejection.
        assert!(!guard.should_skip_zero_byte_upload(
            "a.txt",
            p,
            "k1",
            0,
            EmptyFileUploadSupport::Supported
        ));

        // Non-empty-file error is not handled.
        assert!(!guard.handle_upload_error(
            "a.txt",
            p,
            "k1",
            0,
            &anyhow!("HTTP 503 service-unavailable")
        ));
        assert!(!guard.contains("a.txt"));

        // Empty-file rejection is handled and cached for (a.txt, k1).
        assert!(guard.handle_upload_error(
            "a.txt",
            p,
            "k1",
            0,
            &anyhow::Error::new(EmptyFileUploadRejected)
        ));
        assert!(guard.contains("a.txt"));

        // Same file_key is skipped on subsequent pass.
        assert!(guard.should_skip_zero_byte_upload(
            "a.txt",
            p,
            "k1",
            0,
            EmptyFileUploadSupport::Supported
        ));
        // Different file_key (recreated/edited) is not skipped when Supported.
        assert!(!guard.should_skip_zero_byte_upload(
            "a.txt",
            p,
            "k2",
            0,
            EmptyFileUploadSupport::Supported
        ));
        // Non-zero wire_size removes stale entry and does not skip.
        assert!(!guard.should_skip_zero_byte_upload(
            "a.txt",
            p,
            "k1",
            12,
            EmptyFileUploadSupport::Supported
        ));
        assert!(!guard.contains("a.txt"));

        // Unsupported capability skips immediately when wire_size == 0.
        assert!(guard.should_skip_zero_byte_upload(
            "b.txt",
            p,
            "kb",
            0,
            EmptyFileUploadSupport::Unsupported
        ));
        assert!(guard.contains("b.txt"));

        // clear_on_success removes tracked path.
        guard.clear_on_success("b.txt", p);
        assert!(!guard.contains("b.txt"));

        // prune_absent removes deleted paths only.
        assert!(guard.should_skip_zero_byte_upload(
            "c.txt",
            p,
            "kc",
            0,
            EmptyFileUploadSupport::Unsupported
        ));
        assert!(guard.should_skip_zero_byte_upload(
            "d.txt",
            p,
            "kd",
            0,
            EmptyFileUploadSupport::Unsupported
        ));
        guard.prune_absent(|rel| rel == "c.txt");
        assert!(guard.contains("c.txt"));
        assert!(!guard.contains("d.txt"));
        assert_eq!(guard.len(), 1);
    }

    #[test]
    fn guard_is_bounded_to_max_entries() {
        let mut guard = EmptyFileUploadGuard::new();
        let p = Path::new("nonexistent-empty-guard-bound.txt");
        for i in 0..(EmptyFileUploadGuard::MAX_ENTRIES + 16) {
            let rel = format!("file_{i:05}.txt");
            assert!(guard.should_skip_zero_byte_upload(
                &rel,
                p,
                "k",
                0,
                EmptyFileUploadSupport::Unsupported
            ));
        }
        assert_eq!(guard.len(), EmptyFileUploadGuard::MAX_ENTRIES);
    }
}
