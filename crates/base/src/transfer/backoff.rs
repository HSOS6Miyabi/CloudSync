//! Pressure feedback affects future admissions, never retry authorization.
use super::Limits;
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

// Sliding quiet window: restart after each pressure report, not its first hit.
const WINDOW: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)] pub enum Axis {
    Files,
    Parts,
    UploadParts,
}

#[derive(Default)]
struct State {
    last: Option<Instant>,
    hits: u8,
    warned: bool,
    files: u8,
    parts: u8,
    uploads: bool,
}

impl State {
    fn expire(&mut self, at: Instant) -> bool {
        if self
            .last
            .is_some_and(|last| at.saturating_duration_since(last) >= WINDOW)
        {
            *self = Self::default();
            true
        } else {
            false
        }
    }

    fn constrain(&self, mut limits: Limits) -> Limits {
        limits.files = (limits.files >> self.files).max(1);
        limits.threads_per_file = (limits.threads_per_file >> self.parts).max(1);
        limits
    }

    fn fail(&mut self, at: Instant, axis: Axis, count: usize) -> bool {
        self.expire(at);
        self.last = Some(at);
        // Batch size contributes to the warning threshold; reduce admission by
        // one step per report, not one step per failed request.
        self.hits = self.hits.saturating_add(count.min(255) as u8);
        match axis {
            Axis::Files => self.files = (self.files + 1).min(3),
            Axis::Parts => self.parts = (self.parts + 1).min(4),
            // Presentation hint only; the adapter owns serial admission for
            // the affected session.
            Axis::UploadParts => self.uploads = true,
        }
        let warn = !self.warned && self.hits >= 2;
        self.warned |= warn;
        warn
    }
}

// One configured sync worker per desktop workspace. Unconfigured library
// sessions do not affect each other or standalone query processes.
static STATE: Mutex<State> = Mutex::new(State {
    last: None,
    hits: 0,
    warned: false,
    files: 0,
    parts: 0,
    uploads: false,
});

fn notify(limits: Limits, active: bool, advise: bool, uploads: bool) {
    if crate::sync_protocol::is_event_pipe_connected() {
        crate::sync_protocol::emit_provider_notice(
            "cloudsync",
            "transfer-backoff-v1",
            &serde_json::json!({"active":active,"advise":advise,"files":limits.files,
                "parts":limits.threads_per_file,"serial_upload":uploads,
                "seconds":WINDOW.as_secs()}),
        );
    } else if advise {
        eprintln!("Parallel transfers repeatedly failed. Consider lowering simultaneous files or threads per file.");
    }
}

#[doc(hidden)] pub fn current(config: Limits) -> Limits {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let expired = state.expire(Instant::now());
    let limits = state.constrain(config);
    drop(state);
    if expired {
        notify(limits, false, false, false);
    }
    limits
}

#[doc(hidden)] pub fn pressure(axis: Axis, count: usize) {
    let Some(config) = super::limits::requested() else {
        return;
    };
    if count == 0
        || match axis {
            Axis::Files => config.files < 2,
            Axis::Parts | Axis::UploadParts => config.threads_per_file < 2,
        }
    {
        return;
    }
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    state.expire(now);
    let old = state.constrain(config);
    let before_uploads = state.uploads;
    let first = state.last.is_none();
    let advise = state.fail(now, axis, count);
    let limits = state.constrain(config);
    let uploads = state.uploads;
    // Release scheduling state before sending an IPC presentation event.
    drop(state);
    if first || old != limits || before_uploads != uploads || advise {
        notify(limits, true, advise, uploads);
    }
}

#[derive(Debug)]
#[doc(hidden)] pub struct NetworkPressure;
impl std::fmt::Display for NetworkPressure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("transient parallel transfer failure")
    }
}
impl std::error::Error for NetworkPressure {}

// Both HTTP client versions report these status codes as admission pressure.
// This is not authorization to retry a mutation.
fn is_pressure_status(code: u16) -> bool {
    matches!(code, 408 | 429 | 502 | 503 | 504)
}

pub(crate) fn transient(error: &anyhow::Error) -> bool {
    use std::io::ErrorKind::*;
    error.chain().any(|cause| {
        cause.is::<NetworkPressure>()
            || cause.downcast_ref::<std::io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    TimedOut | ConnectionAborted | ConnectionReset | BrokenPipe
                )
            })
            || cause.downcast_ref::<reqwest::Error>().is_some_and(|e| {
                e.is_timeout()
                    || e.status()
                        .is_some_and(|s| is_pressure_status(s.as_u16()))
            })
            || cause.downcast_ref::<reqwest013::Error>().is_some_and(|e| {
                e.is_timeout()
                    || e.status()
                        .is_some_and(|s| is_pressure_status(s.as_u16()))
            })
            || cause
                .downcast_ref::<opendal::Error>()
                .is_some_and(|e| e.is_temporary())
    })
}

#[doc(hidden)] pub fn observe(error: &anyhow::Error, axis: Axis) {
    if transient(error) {
        pressure(axis, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_pressure_advises_once_and_expires() {
        let mut s = State::default();
        let at = Instant::now();
        let config = Limits::default();
        assert!(!s.fail(at, Axis::Files, 1));
        assert_eq!(s.constrain(config).files, 2);
        assert!(s.fail(at, Axis::Parts, 1));
        assert_eq!(s.constrain(config).threads_per_file, 4);
        for _ in 0..200 {
            assert!(!s.fail(at, Axis::Files, 1));
        }
        assert_eq!(s.constrain(config).files, 1);
        assert!(!s.expire(at + WINDOW - Duration::from_secs(1)));
        assert!(s.expire(at + WINDOW));
        assert_eq!(s.constrain(config), config);
        assert!(s.fail(at + WINDOW, Axis::UploadParts, 2));
        assert_eq!(s.constrain(config), config);
        assert!(s.uploads);
    }
    #[test]
    fn http_pressure_status_policy_remains_exact() {
        for code in [408, 429, 502, 503, 504] {
            assert!(is_pressure_status(code), "expected pressure status {code}");
        }
        for code in [200, 401, 403, 409, 500, 507] {
            assert!(!is_pressure_status(code), "unexpected pressure status {code}");
        }
    }

    #[test]
    fn local_rejection_and_auth_are_not_network_pressure() {
        assert!(!transient(
            &std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()
        ));
        assert!(!transient(&anyhow::anyhow!("429 invalid local rule")));
        assert!(transient(
            &std::io::Error::from(std::io::ErrorKind::TimedOut).into()
        ));
    }
}
