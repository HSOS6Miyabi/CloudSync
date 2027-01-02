//! Redacted diagnostic for ordinary upload paths. Never retain a response
//! string, remote identifier, request URL, header, account, or token.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadFault {
    pub stage: &'static str,
    pub reason: &'static str,
    pub http: u16,
}

impl std::fmt::Display for UploadFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "WPS sync detail: stage={} reason={} http={}",
            self.stage, self.reason, self.http
        )
    }
}
impl std::error::Error for UploadFault {}

fn known_reason(code: &str) -> Option<&'static str> {
    Some(match code {
        "400415050" => "file-type-denied",
        "TokenInvalid" | "InvalidWpssid" | "PopTokenInvalid" | "userNotLogin"
        | "SessionIDNotExist" | "InvalidGrant" | "TokenExpired" => "sign-in",
        "NoPermission" | "PermissionDenied" | "Forbidden" | "AccessDenied" => "permission-denied",
        "SignatureDoesNotMatch" => "signature-mismatch",
        "InvalidAccessKeyId" => "storage-key-rejected",
        "RequestTimeTooSkewed" => "clock-skew",
        "RequestExpired" | "ExpiredToken" => "ticket-expired",
        "InvalidDigest" | "BadDigest" | "InvalidContentMD5" => "digest-rejected",
        "InvalidArgument" => "invalid-argument",
        "InvalidPart" => "invalid-part",
        "OperationAborted" | "ConcurrentModification" | "UploadPartConflict" => "part-conflict",
        "FileAlreadyExists" | "ObjectAlreadyExists" => "already-exists",
        "InvalidPartOrder" => "part-order",
        "NoSuchUpload" => "upload-missing",
        "InvalidRequest" => "invalid-request",
        "MalformedXML" => "merge-malformed",
        "EntityTooLarge" => "too-large",
        "EntityTooSmall" => "too-small",
        "EmptyFile" | "FileIsEmpty" | "FileSizeInvalid" | "ZeroByteFile" => "empty-file",
        "MissingContentLength" => "length-required",
        "NotImplemented" => "operation-unsupported",
        "SlowDown" | "apiRateLimitExceede" => "rate-limited",
        _ => return None,
    })
}

// Shared transport-pressure defaults; control and signed storage endpoints
// still have different authority. In particular a storage 401/403 must not
// be promoted to a WPS account sign-in/permission diagnostic solely from HTTP.
fn generic_http_reason(http: u16, rejected: &'static str) -> &'static str {
    match http {
        429 => "rate-limited",
        500..=599 => "service-unavailable",
        _ => rejected,
    }
}

impl UploadFault {
    pub(super) fn control(stage: &'static str, http: u16, value: &Value) -> Self {
        // The first recognized provider code wins; unknown or malformed
        // fields are ignored. Retain only closed-vocabulary labels, never
        // copy the raw response into this diagnostic.
        let reason = ["code", "error_code", "result", "error"]
            .into_iter()
            .find_map(|k| {
                let v = value.get(k)?;
                if v.as_u64() == Some(400415050) {
                    Some("file-type-denied")
                } else {
                    v.as_str().and_then(known_reason)
                }
            });
        let reason = reason.unwrap_or(match http {
            401 => "sign-in",
            403 => "permission-denied",
            _ => generic_http_reason(http, "control-rejected"),
        });
        Self {
            stage,
            http,
            reason,
        }
    }

    pub(super) fn storage(stage: &'static str, response: cloudsync_transfer_io::http::Response) -> Self {
        let http = response.status().as_u16();
        let mut bytes = Vec::new();
        // This is a best-effort bounded error sample, not a success receipt.
        // Even a truncated/unreadable error body gets an HTTP fallback.
        let _ = response.take(32 * 1024).read_to_end(&mut bytes);
        Self::storage_bytes(stage, http, &bytes)
    }

    pub(super) fn storage_bytes(stage: &'static str, http: u16, bytes: &[u8]) -> Self {
        let code = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| known_reason(&xml_tag(s, "Code")));
        let reason = code.unwrap_or(generic_http_reason(http, "storage-rejected"));
        Self {
            stage,
            http,
            reason,
        }
    }

    pub(super) fn upstream(stage: &'static str, e: anyhow::Error) -> anyhow::Error {
        if e.is::<Self>() || e.is::<StorageTicketHeaderFault>() {
            return e;
        }
        let reason = if let Some(c) = e.downcast_ref::<SeedOnlyStorageFault>() {
            c.key()
        } else {
            "unverified"
        };
        e.context(Self {
            stage,
            http: 0,
            reason,
        })
    }
    pub(super) fn transport(stage: &'static str, e: reqwest::Error) -> anyhow::Error {
        Self::transport_at(stage, e, None)
    }

    pub(super) fn transport_at(
        stage: &'static str,
        e: reqwest::Error,
        part: Option<(u64, u64)>,
    ) -> anyhow::Error {
        let http = e.status().map_or(0, |s| s.as_u16());
        // reqwest can carry the signed URL even on a body-pump error.
        // Retain only a closed vocabulary, with no arbitrary source text.
        let mut reason = if e.is_timeout() {
            "storage-timeout"
        } else if e.is_connect() {
            "storage-connection-unavailable"
        } else if e.is_builder() {
            "request-construction"
        } else if e.is_body() {
            "body-stream-failed"
        } else if e.is_request() {
            "request-send-failed"
        } else {
            "storage-request-failed"
        };
        let mut source = std::error::Error::source(&e);
        while let Some(cause) = source {
            if let Some(io) = cause.downcast_ref::<std::io::Error>() {
                use std::io::ErrorKind::*;
                reason = match io.kind() {
                    BrokenPipe => "broken-pipe",
                    ConnectionReset => "connection-reset",
                    ConnectionAborted => "connection-aborted",
                    TimedOut => "storage-timeout",
                    UnexpectedEof => "unexpected-eof",
                    InvalidData => "invalid-wire-data",
                    WriteZero => "short-write",
                    PermissionDenied => "permission-denied",
                    _ => reason,
                };
            }
            let description = cause.to_string().to_ascii_lowercase();
            for (marker, key) in [
                ("channel closed", "channel-closed"),
                ("channel is closed", "channel-closed"),
                ("body write aborted", "body-write-aborted"),
                ("body error", "body-stream-failed"),
                ("connection closed before message completed", "incomplete-response"),
                ("connection reset", "connection-reset"),
                ("stream error", "stream-error"),
                ("http2 error", "http2-error"),
                ("http/2 error", "http2-error"),
                ("protocol error", "protocol-error"),
                ("invalid header", "invalid-header"),
                ("invalid content-length", "invalid-content-length"),
                ("send failed", "send-failed"),
            ] {
                if description.contains(marker) {
                    reason = key;
                    break;
                }
            }
            source = cause.source();
        }
        #[cfg(debug_assertions)]
        if let Some((read, expected)) = part {
            if std::env::var_os("CLOUDSYNC_DEBUG_EXE_PROBE").is_some() {
                println!("EXE-PROBE part-read={read} expected={expected} transport={reason} builder={} request={} body={}",
                    e.is_builder(), e.is_request(), e.is_body());
            }
        }
        let _ = part;
        seed_only_dynamic_transport_error(e).context(Self { stage, reason, http })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_http_fallback_keeps_endpoint_rejection_distinct() {
        for rejected in ["control-rejected", "storage-rejected"] {
            assert_eq!(generic_http_reason(429, rejected), "rate-limited");
            for status in [500, 503, 599] {
                assert_eq!(generic_http_reason(status, rejected), "service-unavailable");
            }
            for status in [0, 401, 403, 428, 430, 499, 600] {
                assert_eq!(generic_http_reason(status, rejected), rejected);
            }
        }
    }

    #[test]
    fn known_reason_maps_empty_file_codes() {
        for code in ["EmptyFile", "FileIsEmpty", "FileSizeInvalid", "ZeroByteFile"] {
            assert_eq!(known_reason(code), Some("empty-file"));
        }
    }
}
