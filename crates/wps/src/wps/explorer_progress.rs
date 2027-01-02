//! WPS-specific error classification and persistence of provider-owned flags.
use cloudsync_engine::cloud;
use cloudsync_base::transfer::explorer::{failure_feedback, FailureFeedbackWitness};
pub(super) use cloudsync_base::transfer::explorer::{
    refresh_confirmed_move, stopped_feedback, terminal_feedback, verified_unchanged_upload_feedback,
};
use std::path::Path;
// Typed reconciliation, policy denials and incompatible signed request
// contracts require intervention. Network failures and authentication renewal
// remain retryable. A malformed ticket is not an indication of network load.
pub(super) fn failure_state(error: &anyhow::Error) -> &'static str {
    if wps365_sdk::client::upload_ticket_fault_diagnostic(error).is_some() {
        return "permanent-error";
    }
    if error
        .downcast_ref::<super::startup::Fault>()
        .is_some_and(|fault| {
            matches!(
                fault.code,
                super::startup::Code::ReconciliationRequired | super::startup::Code::AccessDenied
            )
        })
    {
        return "permanent-error";
    }
    if error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied
            || (cfg!(windows) && matches!(e.raw_os_error(), Some(225 | 226))))
        || error.downcast_ref::<wps365_sdk::client::UploadFault>()
            .is_some_and(|f| matches!(f.reason, "file-type-denied" | "permission-denied"))
    {
        return "permanent-error";
    }
    if let Some(e) = error.downcast_ref::<wps365_sdk::client::ApiError>() {
        if e.status == 403
            && matches!(
                e.result.as_str(),
                "Forbidden" | "PermissionDenied" | "AccessDenied" | "NoPermission"
            )
        {
            return "permanent-error";
        }
    }
    "retry"
}
// Remember only flags first set by this action. A later success must not
// clear a conflict, exclusion or another object's diagnostic. Persisting a
// badge is advisory and cannot fail the synchronization.
fn issue_key(path: &Path, file_key: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(path.as_os_str().as_encoded_bytes());
    h.update(&[0]);
    h.update(file_key.as_bytes());
    format!("explorer_issue_v1_{}", h.finalize().to_hex())
}

pub(super) fn action_failure_feedback(
    db: &rusqlite::Connection,
    path: &Path,
    witness: Option<&FailureFeedbackWitness>,
    file_key: Option<&str>,
    permanent: bool,
) {
    failure_feedback(path, witness, |path| {
        #[cfg(windows)]
        if let (Some(key), Ok(flags)) = (file_key, cloud::shell_read_sync_flags(path)) {
            let flag = if permanent { 0x10 } else { 0x80 };
            if flags.unwrap_or(0) & flag == 0 {
                let _ = db.execute(
                    "INSERT INTO wps_meta(key,value) VALUES(?1,?2)
                        ON CONFLICT(key) DO UPDATE SET value=CAST(value AS INTEGER)|excluded.value",
                    rusqlite::params![issue_key(path, key), flag],
                );
            }
        }
        if permanent {
            cloudsync_base::platform::publish_file_feedback(path, cloudsync_base::platform::FileFeedback::PermanentError);
        } else {
            cloudsync_base::platform::publish_file_feedback(path, cloudsync_base::platform::FileFeedback::RetryWarning);
        }
    });
}

pub(super) fn resolve_action_feedback(
    db: &rusqlite::Connection,
    path: &Path,
    witness: Option<&FailureFeedbackWitness>,
    file_key: Option<&str>,
) {
    let Some(file_key) = file_key else { return };
    let key = issue_key(path, file_key);
    let Ok(bits) = db.query_row(
        "SELECT CAST(value AS INTEGER) FROM wps_meta WHERE key=?1",
        [&key],
        |r| r.get::<_, i32>(0),
    ) else {
        return;
    };
    let state = match bits {
        0x10 => cloudsync_base::platform::FileFeedback::ResolvedError,
        0x80 => cloudsync_base::platform::FileFeedback::ResolvedWarning,
        0x90 => cloudsync_base::platform::FileFeedback::ResolvedBoth,
        _ => return,
    };
    if let Some(w) = witness {
        w.publish(path, ||{
                cloudsync_base::platform::publish_file_feedback(path,state);
                #[cfg(windows)]
                if !matches!(cloud::shell_read_sync_flags(path),Ok(Some(flags)) if flags & bits as u32 == 0) {
                    return;
                }
                let _=db.execute("DELETE FROM wps_meta WHERE key=?1",[&key]);
            });
    }
}

#[cfg(test)]
mod failure_tests {
    use super::failure_state;
    use wps365_sdk::client::ApiError;
    #[test]
    fn reconciliation_requires_a_typed_hold_even_at_first_failure() {
        let hold = crate::wps::startup::reconciliation_required("pending upload");
        assert_eq!(failure_state(&hold), "permanent-error");
        assert_eq!(
            failure_state(&anyhow::anyhow!("reconciliation-required")),
            "retry"
        );
    }
    #[test]
    fn only_explicit_permission_denial_is_permanent() {
        for (status, result, expected) in [
            (403, "Forbidden", "permanent-error"),
            (403, "TokenExpired", "retry"),
            (403, "HTTP 403", "retry"),
            (401, "InvalidGrant", "retry"),
            (429, "TooManyRequests", "retry"),
            (503, "Unavailable", "retry"),
            (500, "PermissionDenied", "retry"),
        ] {
            assert_eq!(
                failure_state(
                    &ApiError {
                        status,
                        result: result.into(),
                        message: String::new()
                    }
                    .into()
                ),
                expected
            );
        }
        assert_eq!(
            failure_state(&std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
            "permanent-error"
        );
        assert_eq!(failure_state(&anyhow::anyhow!("unknown failure")), "retry");
        for (reason, expected) in [
            ("file-type-denied", "permanent-error"),
            ("permission-denied", "permanent-error"),
            ("part-conflict", "retry"),
            ("storage-timeout", "retry"),
        ] {
            let fault = wps365_sdk::client::UploadFault { stage: "part-send", reason, http: 0 };
            assert_eq!(failure_state(&anyhow::Error::new(fault).context("send")), expected);
        }
    }
}
