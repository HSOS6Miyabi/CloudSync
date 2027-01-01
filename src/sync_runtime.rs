//! Composable local-watch loop, control-file consumption, retry backoff,
//! three-way deletion classification, and HTTP Retry-After / jittered backoff helpers.
//!
//! Designed so every sync provider (Native, Direct, OneDrive, Google Drive, WPS,
//! Ordinary Local) can share identical control-file safety, watcher debouncing,
//! deletion safeguards, and rate-limit backoff without losing provider-specific hooks.

use crate::observer::{debounce_wakeup, Observer, Scan, LOCAL_DEBOUNCE, LOCAL_DEBOUNCE_MAX};
use anyhow::{ensure, Context, Result};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Standard daemon control request files inside a workspace state directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ControlFiles {
    stop: PathBuf,
    sync: PathBuf,
    pause: PathBuf,
    detach: PathBuf,
}

impl ControlFiles {
    /// Construct the standard control file paths under `state_dir`.
    pub fn new(state_dir: &Path) -> Self {
        Self {
            stop: state_dir.join("stop.request"),
            sync: state_dir.join("sync.request"),
            pause: state_dir.join("pause.request"),
            detach: state_dir.join("detach.request"),
        }
    }

    pub fn stop_path(&self) -> &Path {
        &self.stop
    }

    pub fn sync_path(&self) -> &Path {
        &self.sync
    }

    pub fn pause_path(&self) -> &Path {
        &self.pause
    }

    pub fn detach_path(&self) -> &Path {
        &self.detach
    }

    /// Consume a request file safely with Windows sharing-violation retry.
    ///
    /// A desktop writer can briefly hold the newly created marker open without
    /// `FILE_SHARE_DELETE` (`ERROR_SHARING_VIOLATION` = 32); retries up to 10
    /// times (25 ms each) before returning the error.
    pub fn consume_request(path: &Path) -> Result<bool> {
        let mut attempts = 0u32;
        loop {
            match fs::remove_file(path) {
                Ok(()) => return Ok(true),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(err) if cfg!(windows) && err.raw_os_error() == Some(32) && attempts < 10 => {
                    attempts += 1;
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(err) => return Err(err.into()),
            }
        }
    }

    /// Consume `stop.request` if present as a regular file.
    pub fn take_stop(&self) -> Result<bool> {
        ensure_regular_if_present(&self.stop, "expected a regular stop request")?;
        Self::consume_request(&self.stop).context("cannot consume stop request")
    }

    /// Consume `sync.request` only when not paused.
    ///
    /// A manual refresh request survives pause until an active pass is admitted.
    /// Consuming the marker acknowledges admission, not successful synchronization.
    /// Providers that postpone admission keep the request pending and consume
    /// only the observed request generation once their own gates permit it.
    pub fn take_sync(&self, paused: bool) -> Result<bool> {
        if paused {
            return Ok(false);
        }
        ensure_regular_if_present(&self.sync, "expected a regular sync request")?;
        Self::consume_request(&self.sync).context("cannot consume sync request")
    }

    /// Consume `detach.request` if present as a regular file.
    /// Consumption is not a detach outcome; the cloud-root owner reports
    /// success or rejection separately.
    pub fn take_detach(&self) -> Result<bool> {
        ensure_regular_if_present(&self.detach, "expected a regular detach request")?;
        Self::consume_request(&self.detach).context("cannot consume detach request")
    }

    /// Read-only observation of `pause.request`.
    ///
    /// Missing file => `false`. Empty, invalid timestamp text, `"0"`, or
    /// future Unix timestamp => `true`. Non-UTF-8/read errors are returned;
    /// mid-pass callers use `pause_requires_interrupt` to remain fail-closed.
    /// Expired timestamp (`0 < until <= now`) => `false` without removing
    /// the marker (explicit Resume owns removal).
    pub fn pause_active(&self) -> Result<bool> {
        let value = match fs::read_to_string(&self.pause) {
            Ok(v) => v,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(err) => return Err(err.into()),
        };
        Ok(pause_value_active_at(&value, unix_seconds()))
    }

    /// Update `current_paused` from `pause.request` and return `true` if the
    /// paused state transitioned.
    pub fn observe_pause(&self, current_paused: &mut bool) -> Result<bool> {
        let active = self.pause_active()?;
        if active != *current_paused {
            *current_paused = active;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Non-consuming check for a pending `stop.request`.
    pub fn stop_pending(&self) -> Result<bool> {
        Ok(self.stop.try_exists()?)
    }

    /// Non-consuming check for a pending `sync.request`.
    pub fn sync_pending(&self) -> Result<bool> {
        Ok(self.sync.try_exists()?)
    }

    /// Non-consuming check for a pending `detach.request`.
    pub fn detach_pending(&self) -> Result<bool> {
        Ok(self.detach.try_exists()?)
    }

    /// Return `true` if `pause.request` is active OR unreadable (fail-closed
    /// mid-pass interrupt check).
    pub fn pause_requires_interrupt(&self) -> bool {
        !matches!(self.pause_active(), Ok(false))
    }
}

fn ensure_regular_if_present(path: &Path, message: &'static str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            ensure!(meta.is_file(), "{message}");
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn pause_value_active_at(value: &str, now: u64) -> bool {
    let until = value.trim().parse::<u64>().unwrap_or(0);
    until == 0 || until > now
}

/// Capped exponential retry backoff tracker for sync loops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryBackoff {
    consecutive_errors: u32,
    max_backoff: Duration,
}

impl Default for RetryBackoff {
    fn default() -> Self {
        Self::new(Duration::from_secs(300))
    }
}

impl RetryBackoff {
    /// Create a retry backoff tracker capped at `max_backoff`.
    pub fn new(max_backoff: Duration) -> Self {
        Self {
            consecutive_errors: 0,
            max_backoff,
        }
    }

    /// Record a successful pass and reset the error counter.
    pub fn record_ok(&mut self) {
        self.consecutive_errors = 0;
    }

    /// Record a failed pass and return the updated consecutive error count.
    pub fn record_err(&mut self) -> u32 {
        self.consecutive_errors = self.consecutive_errors.saturating_add(1);
        self.consecutive_errors
    }

    /// Return the current count of consecutive errors.
    pub fn consecutive_errors(&self) -> u32 {
        self.consecutive_errors
    }

    /// Compute the next wait duration given a `base` interval.
    ///
    /// - When `consecutive_errors == 0`, returns `base`.
    /// - When `consecutive_errors >= 1`, returns
    ///   `(base * 2^(consecutive_errors - 1)).min(max_backoff)`.
    pub fn next_wait(&self, base: Duration) -> Duration {
        if self.consecutive_errors == 0 {
            return base;
        }
        let shift = (self.consecutive_errors - 1).min(20);
        let factor = 1u32 << shift;
        base.saturating_mul(factor).min(self.max_backoff)
    }
}

/// Reason why [`wait_until_next_pass`] woke up.
#[derive(Debug)]
pub enum WakeReason {
    Timer,
    ManualSync,
    LocalChange(Scan),
    PauseChanged,
    Stop,
    Detach,
    RemoteHint,
}

/// Timing configuration for [`wait_until_next_pass`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaitConfig {
    pub interval: Duration,
    pub debounce: Duration,
    pub remote_poll_interval: Option<Duration>,
    pub idle_tick_interval: Option<Duration>,
    pub tick_step: Duration,
}

impl Default for WaitConfig {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(30),
            debounce: LOCAL_DEBOUNCE,
            remote_poll_interval: None,
            idle_tick_interval: None,
            tick_step: Duration::from_millis(250),
        }
    }
}

/// Provider-extensible callbacks invoked while waiting between sync passes.
///
/// All methods default to no-ops so providers opt in only to what they need.
pub trait WaitHooks {
    /// Return `true` when an external shutdown signal requires immediate stop.
    fn external_stop(&mut self) -> bool {
        false
    }

    /// Poll a lightweight remote change-hint endpoint (e.g. Google Drive
    /// `changes.list`). Returning `Ok(true)` wakes with [`WakeReason::RemoteHint`].
    fn poll_remote_hint(&mut self) -> Result<bool> {
        Ok(false)
    }

    /// Periodic maintenance tick while waiting (e.g. Windows CFAPI pin-state
    /// reconciliation).
    fn on_idle_tick(&mut self) -> Result<()> {
        Ok(())
    }

    /// Inspect a debounced local filesystem [`Scan`] and return `true` if it
    /// should trigger a sync pass.
    fn confirm_local_change(&mut self, scan: &Scan) -> Result<bool> {
        Ok(!matches!(scan, Scan::Unchanged))
    }
}

/// Default no-op implementation of [`WaitHooks`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopWaitHooks;

impl WaitHooks for NoopWaitHooks {}

/// Evaluate lifecycle requests in a single precedence order, both before
/// sleeping and after a debounced local wake. Observation never consumes
/// these marker files: the caller owns the eventual transition, including
/// keeping a manual refresh pending while paused. A newly observed stop or
/// detach must take precedence over any ordinary file change or timer.
fn control_wake_reason(
    controls: &ControlFiles,
    paused: bool,
    hooks: &mut impl WaitHooks,
) -> Result<Option<WakeReason>> {
    if hooks.external_stop() || controls.stop_pending()? {
        return Ok(Some(WakeReason::Stop));
    }
    if controls.detach_pending()? {
        return Ok(Some(WakeReason::Detach));
    }
    if controls.pause_active()? != paused {
        return Ok(Some(WakeReason::PauseChanged));
    }
    if !paused && controls.sync_pending()? {
        return Ok(Some(WakeReason::ManualSync));
    }
    Ok(None)
}

/// Wait until the next sync pass should begin, monitoring control files,
/// local filesystem watcher wakeups (with debouncing), optional remote change
/// hints, and optional idle maintenance ticks.
///
/// This reference wait implementation is not yet used by existing provider
/// loops. A wake is a hint, not admission to a sync pass: callers must
/// re-observe lifecycle state and satisfy provider-specific admission gates.
pub fn wait_until_next_pass(
    controls: &ControlFiles,
    paused: bool,
    observer: Option<&Observer>,
    wake_rx: &Receiver<()>,
    config: &WaitConfig,
    hooks: &mut impl WaitHooks,
) -> Result<WakeReason> {
    let start = Instant::now();
    ensure!(cloudsync_transfer_io::in_task() || tokio::runtime::Handle::try_current().is_err(),
            "synchronous watch requires an outer caller or a dispatch visitor");
    let deadline = start + config.interval;
    let step = if config.tick_step.is_zero() {
        Duration::from_millis(50)
    } else {
        config.tick_step
    };
    let mut next_remote_poll = config.remote_poll_interval.map(|d| start + d);
    let mut next_idle_tick = config.idle_tick_interval.map(|d| start + d);

    loop {
        if let Some(reason) = control_wake_reason(controls, paused, hooks)? {
            return Ok(reason);
        }

        let now = Instant::now();
        if now >= deadline {
            return Ok(WakeReason::Timer);
        }

        if !paused {
            if let Some(at) = next_remote_poll {
                if now >= at {
                    if let Some(interval) = config.remote_poll_interval {
                        next_remote_poll = Some(Instant::now() + interval);
                    }
                    if hooks.poll_remote_hint()? {
                        return Ok(WakeReason::RemoteHint);
                    }
                }
            }
        }

        // Idle maintenance can still service local bookkeeping while paused.
        // A provider hook must not interpret it as permission to sync, and
        // remote change polling above remains explicitly suppressed.
        if let Some(at) = next_idle_tick {
            if now >= at {
                if let Some(interval) = config.idle_tick_interval {
                    next_idle_tick = Some(Instant::now() + interval);
                }
                hooks.on_idle_tick()?;
            }
        }

        let now = Instant::now();
        let mut wait_slice = deadline.saturating_duration_since(now).min(step);
        if !paused {
            if let Some(at) = next_remote_poll {
                wait_slice = wait_slice.min(at.saturating_duration_since(now));
            }
        }
        if let Some(at) = next_idle_tick {
            wait_slice = wait_slice.min(at.saturating_duration_since(now));
        }

        match crate::observer::legacy_wait(wake_rx, wait_slice) {
            Ok(()) => {
                // Debounce checks the stop and hard deadlines after each wake.
                if paused {
                    continue;
                }
                if !config.debounce.is_zero() {
                    let max_wait = config.debounce.saturating_mul(4).max(LOCAL_DEBOUNCE_MAX);
                    debounce_wakeup(wake_rx, config.debounce, max_wait, || {
                        hooks.external_stop()
                            || controls.stop_pending().unwrap_or(true)
                            || controls.detach_pending().unwrap_or(true)
                            || controls.pause_active().unwrap_or(true) != paused
                            || controls.sync_pending().unwrap_or(false)
                    });
                }
                // Debouncing may have crossed a lifecycle transition. Use
                // the same precedence as the outer loop before consuming
                // the watcher scan; otherwise a detached or paused root
                // could accidentally begin a new ordinary pass.
                if let Some(reason) = control_wake_reason(controls, paused, hooks)? {
                    return Ok(reason);
                }
                let scan = match observer {
                    Some(obs) => obs.take(false),
                    None => Scan::Full(false),
                };
                if hooks.confirm_local_change(&scan)? {
                    return Ok(WakeReason::LocalChange(scan));
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => {
                if !wait_slice.is_zero() {
                    cloudsync_transfer_io::sleep(wait_slice);
                }
            }
        }
    }
}

/// Policy flags governing how three-way sync handles missing sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreeWayDeletePolicy {
    pub delete_remote: bool,
    pub delete_local: bool,
    pub delete_empty_dirs: bool,
}

/// Action to take when a baseline-tracked item is missing on one or both sides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingSideAction {
    /// Propagate the deletion to the surviving side.
    PropagateDelete,
    /// Deletion propagation is disallowed by policy (or directory is non-empty);
    /// retain the baseline entry so the deleted item is not resurrected.
    RetainBaselineNoResurrect,
    /// Item was deleted on both sides; clear the stale baseline record.
    ClearBothMissingBaseline,
}

/// Pure three-way deletion classifier.
///
/// Handles both:
/// - **No zombie resurrection**: when an item had a baseline and was deleted on
///   one side while propagation is disabled (or a directory is non-empty),
///   returns [`MissingSideAction::RetainBaselineNoResurrect`] instead of
///   re-creating the deleted item on the deleting side.
/// - **Both-deleted cleanup**: when an item had a baseline and is now absent
///   from both local and remote, returns [`MissingSideAction::ClearBothMissingBaseline`]
///   so stale folder/file baselines never brick subsequent sync passes.
///
/// Returns `None` when the item is present on both sides or is a newly created
/// one-sided item without a prior baseline.
pub fn classify_missing_side(
    had_baseline: bool,
    has_local: bool,
    has_remote: bool,
    is_dir: bool,
    is_empty_dir: bool,
    policy: ThreeWayDeletePolicy,
) -> Option<MissingSideAction> {
    if !had_baseline {
        return None;
    }
    match (has_local, has_remote) {
        (true, true) => None,
        (false, false) => Some(MissingSideAction::ClearBothMissingBaseline),
        (false, true) => {
            let allowed = policy.delete_remote && (!is_dir || (policy.delete_empty_dirs && is_empty_dir));
            if allowed {
                Some(MissingSideAction::PropagateDelete)
            } else {
                Some(MissingSideAction::RetainBaselineNoResurrect)
            }
        }
        (true, false) => {
            let allowed = policy.delete_local && (!is_dir || (policy.delete_empty_dirs && is_empty_dir));
            if allowed {
                Some(MissingSideAction::PropagateDelete)
            } else {
                Some(MissingSideAction::RetainBaselineNoResurrect)
            }
        }
    }
}

/// Parse an HTTP `Retry-After` header value (delay-seconds or RFC 9110
/// IMF-fixdate) relative to `now`, capped at `cap`.
pub fn parse_retry_after_at(
    header_value: &str,
    now: SystemTime,
    cap: Duration,
) -> Option<Duration> {
    let trimmed = header_value.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(seconds) = trimmed.parse::<u64>() {
        return Some(Duration::from_secs(seconds).min(cap));
    }
    let target = parse_http_date(trimmed)?;
    let now_secs = i64::try_from(now.duration_since(UNIX_EPOCH).ok()?.as_secs()).ok()?;
    let delta = u64::try_from(target.saturating_sub(now_secs).max(0)).ok()?;
    Some(Duration::from_secs(delta).min(cap))
}

/// Parse an HTTP `Retry-After` header value (delay-seconds or RFC 9110
/// IMF-fixdate), capped at `cap`.
pub fn parse_retry_after(header_value: &str, cap: Duration) -> Option<Duration> {
    parse_retry_after_at(header_value, SystemTime::now(), cap)
}

// Parse RFC 9110 IMF-fixdate (e.g. "Wed, 21 Oct 2026 07:28:00 GMT") to Unix seconds.
fn parse_http_date(value: &str) -> Option<i64> {
    let parts: Vec<&str> = value.split_ascii_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" || !parts[0].ends_with(',') {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let mut hms = parts[4].split(':');
    let hour: i64 = hms.next()?.parse().ok()?;
    let min: i64 = hms.next()?.parse().ok()?;
    let sec: i64 = hms.next()?.parse().ok()?;
    if hms.next().is_some()
        || !(1970..=9999).contains(&year)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=59).contains(&sec)
    {
        return None;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let max_day = match month {
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 31,
    };
    if day > max_day {
        return None;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hour * 3600 + min * 60 + sec)
}

fn jitter_entropy() -> u64 {
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let count = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // SplitMix64 finalizer mixes clock nanos and monotonic counter cheaply.
    let mut x = nanos ^ count.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Compute an HTTP retry delay honoring `Retry-After` when present, or capped
/// exponential backoff with up to 25% additive jitter, never exceeding `cap`.
pub fn jittered_backoff(
    base: Duration,
    attempt: u32,
    retry_after: Option<Duration>,
    cap: Duration,
) -> Duration {
    if let Some(delay) = retry_after {
        return delay.min(cap);
    }
    if base.is_zero() || cap.is_zero() {
        return Duration::ZERO;
    }
    let shift = attempt.min(20);
    let exp = base.saturating_mul(1u32 << shift).min(cap);
    if exp >= cap {
        return cap;
    }
    let max_jitter_ms = (exp.as_millis() as u64 / 4).max(1);
    let jitter_ms = jitter_entropy() % (max_jitter_ms + 1);
    exp.saturating_add(Duration::from_millis(jitter_ms)).min(cap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn control_files_sync_pause_detach_stop_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let controls = ControlFiles::new(dir.path());

        assert!(!controls.pause_active().unwrap());
        assert!(!controls.take_sync(false).unwrap());
        assert!(!controls.take_detach().unwrap());
        assert!(!controls.take_stop().unwrap());

        // Queued sync request survives pause until unpaused.
        fs::write(controls.sync_path(), b"1").unwrap();
        assert!(!controls.take_sync(true).unwrap());
        assert!(controls.sync_path().exists());
        assert!(controls.take_sync(false).unwrap());
        assert!(!controls.sync_path().exists());

        // Pause transitions and read-only expiry observation.
        let mut paused = false;
        fs::write(controls.pause_path(), "0\n").unwrap();
        assert!(controls.observe_pause(&mut paused).unwrap());
        assert!(paused);
        assert!(!controls.observe_pause(&mut paused).unwrap());

        // Expired timestamp reads as not paused without deleting the marker.
        fs::write(controls.pause_path(), "1\n").unwrap();
        assert!(controls.observe_pause(&mut paused).unwrap());
        assert!(!paused);
        assert!(controls.pause_path().exists());

        // Corrupt UTF-8 pause file fails closed on interrupt check.
        fs::write(controls.pause_path(), [0xff, 0x00]).unwrap();
        let err=controls.pause_active().unwrap_err();
        assert_eq!(err.downcast_ref::<std::io::Error>().unwrap().kind(),std::io::ErrorKind::InvalidData);
        assert!(controls.pause_requires_interrupt());
        assert_eq!(fs::read(controls.pause_path()).unwrap(),[0xff,0x00]);
        fs::remove_file(controls.pause_path()).unwrap();

        // Detach and stop reject directories and consume regular files.
        fs::create_dir(controls.detach_path()).unwrap();
        assert!(controls.take_detach().is_err());
        fs::remove_dir(controls.detach_path()).unwrap();
        fs::write(controls.detach_path(), b"1").unwrap();
        assert!(controls.take_detach().unwrap());
        assert!(!controls.take_detach().unwrap());

        fs::write(controls.stop_path(), b"1").unwrap();
        assert!(controls.take_stop().unwrap());
        assert!(!controls.take_stop().unwrap());
    }

    #[cfg(windows)]
    #[test]
    fn consume_request_retries_windows_sharing_violation() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.request");
        let writer = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(3) // FILE_SHARE_READ | FILE_SHARE_WRITE (no DELETE)
            .open(&path)
            .unwrap();
        let closer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(writer);
        });
        assert!(ControlFiles::consume_request(&path).unwrap());
        closer.join().unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn retry_backoff_scales_and_caps_cleanly() {
        let mut backoff = RetryBackoff::new(Duration::from_secs(60));
        let base = Duration::from_secs(5);
        assert_eq!(backoff.consecutive_errors(), 0);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(5));

        assert_eq!(backoff.record_err(), 1);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(5));

        assert_eq!(backoff.record_err(), 2);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(10));

        assert_eq!(backoff.record_err(), 3);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(20));

        assert_eq!(backoff.record_err(), 4);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(40));

        assert_eq!(backoff.record_err(), 5);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(60));

        backoff.record_ok();
        assert_eq!(backoff.consecutive_errors(), 0);
        assert_eq!(backoff.next_wait(base), Duration::from_secs(5));
    }

    #[test]
    fn control_wake_precedence_is_shared_and_non_consuming() {
        let dir = tempfile::tempdir().unwrap();
        let controls = ControlFiles::new(dir.path());
        let mut hooks = NoopWaitHooks;
        fs::write(controls.stop_path(), b"1").unwrap();
        fs::write(controls.detach_path(), b"1").unwrap();
        fs::write(controls.pause_path(), b"0").unwrap();
        fs::write(controls.sync_path(), b"1").unwrap();

        assert!(matches!(
            control_wake_reason(&controls, false, &mut hooks).unwrap(),
            Some(WakeReason::Stop)
        ));
        assert!(controls.stop_pending().unwrap());
        fs::remove_file(controls.stop_path()).unwrap();
        assert!(matches!(
            control_wake_reason(&controls, false, &mut hooks).unwrap(),
            Some(WakeReason::Detach)
        ));
        assert!(controls.detach_pending().unwrap());
        fs::remove_file(controls.detach_path()).unwrap();
        assert!(matches!(
            control_wake_reason(&controls, false, &mut hooks).unwrap(),
            Some(WakeReason::PauseChanged)
        ));
        // A manual request survives a pause rather than being consumed.
        assert!(control_wake_reason(&controls, true, &mut hooks)
            .unwrap()
            .is_none());
        assert!(controls.sync_pending().unwrap());
        fs::remove_file(controls.pause_path()).unwrap();
        assert!(matches!(
            control_wake_reason(&controls, false, &mut hooks).unwrap(),
            Some(WakeReason::ManualSync)
        ));
        assert!(controls.sync_pending().unwrap());
    }

    #[test]
    fn wait_until_next_pass_handles_timer_controls_hooks_and_local_wake() {
        let dir = tempfile::tempdir().unwrap();
        let controls = ControlFiles::new(dir.path());
        let (_tx, rx) = mpsc::sync_channel(4);

        // 1. Timer expiry with idle tick.
        struct CountingHooks {
            idle_ticks: u32,
            remote_after: Option<u32>,
            remote_polls: u32,
            stop_now: bool,
        }
        impl WaitHooks for CountingHooks {
            fn external_stop(&mut self) -> bool {
                self.stop_now
            }
            fn poll_remote_hint(&mut self) -> Result<bool> {
                self.remote_polls += 1;
                Ok(self.remote_after == Some(self.remote_polls))
            }
            fn on_idle_tick(&mut self) -> Result<()> {
                self.idle_ticks += 1;
                Ok(())
            }
        }

        let cfg = WaitConfig {
            // Long enough for an idle tick on a busy machine.
            interval: Duration::from_millis(600),
            debounce: Duration::from_millis(10),
            remote_poll_interval: None,
            idle_tick_interval: Some(Duration::from_millis(20)),
            tick_step: Duration::from_millis(15),
        };
        let mut hooks = CountingHooks {
            idle_ticks: 0,
            remote_after: None,
            remote_polls: 0,
            stop_now: false,
        };
        let reason = wait_until_next_pass(&controls, false, None, &rx, &cfg, &mut hooks).unwrap();
        assert!(matches!(reason, WakeReason::Timer));
        assert!(hooks.idle_ticks >= 1);

        // 2. Remote hint wake.
        let cfg_remote = WaitConfig {
            interval: Duration::from_secs(5),
            debounce: Duration::from_millis(10),
            remote_poll_interval: Some(Duration::from_millis(15)),
            idle_tick_interval: None,
            tick_step: Duration::from_millis(10),
        };
        let mut hooks = CountingHooks {
            idle_ticks: 0,
            remote_after: Some(2),
            remote_polls: 0,
            stop_now: false,
        };
        let reason =
            wait_until_next_pass(&controls, false, None, &rx, &cfg_remote, &mut hooks).unwrap();
        assert!(matches!(reason, WakeReason::RemoteHint));
        assert_eq!(hooks.remote_polls, 2);

        // 3. External stop hook.
        hooks.stop_now = true;
        let reason =
            wait_until_next_pass(&controls, false, None, &rx, &cfg_remote, &mut hooks).unwrap();
        assert!(matches!(reason, WakeReason::Stop));

        // 4. Manual sync wakes when unpaused, ignored while paused.
        fs::write(controls.sync_path(), b"1").unwrap();
        let reason =
            wait_until_next_pass(&controls, false, None, &rx, &cfg_remote, &mut NoopWaitHooks)
                .unwrap();
        assert!(matches!(reason, WakeReason::ManualSync));
        fs::remove_file(controls.sync_path()).unwrap();

        // 5. Detach request wakes even while paused.
        fs::write(controls.pause_path(), "0\n").unwrap();
        fs::write(controls.detach_path(), b"1").unwrap();
        let reason =
            wait_until_next_pass(&controls, true, None, &rx, &cfg_remote, &mut NoopWaitHooks)
                .unwrap();
        assert!(matches!(reason, WakeReason::Detach));
        fs::remove_file(controls.detach_path()).unwrap();

        // 6. Pause transition wakes.
        fs::remove_file(controls.pause_path()).unwrap();
        let reason =
            wait_until_next_pass(&controls, true, None, &rx, &cfg_remote, &mut NoopWaitHooks)
                .unwrap();
        assert!(matches!(reason, WakeReason::PauseChanged));

        // 7. Local change signal wakes after debounce.
        let (tx2, rx2) = mpsc::sync_channel(4);
        tx2.send(()).unwrap();
        let cfg_local = WaitConfig {
            interval: Duration::from_secs(5),
            debounce: Duration::from_millis(15),
            remote_poll_interval: None,
            idle_tick_interval: None,
            tick_step: Duration::from_millis(10),
        };
        let reason =
            wait_until_next_pass(&controls, false, None, &rx2, &cfg_local, &mut NoopWaitHooks)
                .unwrap();
        assert!(matches!(reason, WakeReason::LocalChange(Scan::Full(false))));
    }

    #[test]
    fn three_way_delete_classifier_prevents_zombies_and_clears_both_missing() {
        let allow_all = ThreeWayDeletePolicy {
            delete_remote: true,
            delete_local: true,
            delete_empty_dirs: true,
        };
        let no_delete = ThreeWayDeletePolicy {
            delete_remote: false,
            delete_local: false,
            delete_empty_dirs: false,
        };

        // No baseline => creations or already-absent items return None.
        assert_eq!(classify_missing_side(false, true, false, false, false, allow_all), None);
        assert_eq!(classify_missing_side(false, false, true, false, false, allow_all), None);
        assert_eq!(classify_missing_side(false, false, false, true, true, allow_all), None);

        // Both present => not missing.
        assert_eq!(classify_missing_side(true, true, true, false, false, allow_all), None);

        // Both deleted (Google Drive both-deleted-folder-brick fix): always clear baseline.
        assert_eq!(
            classify_missing_side(true, false, false, true, false, no_delete),
            Some(MissingSideAction::ClearBothMissingBaseline)
        );
        assert_eq!(
            classify_missing_side(true, false, false, false, false, no_delete),
            Some(MissingSideAction::ClearBothMissingBaseline)
        );

        // Locally deleted file, remote still present:
        // - delete_remote = true  => PropagateDelete
        // - delete_remote = false => RetainBaselineNoResurrect (OneDrive zombie fix!)
        assert_eq!(
            classify_missing_side(true, false, true, false, false, allow_all),
            Some(MissingSideAction::PropagateDelete)
        );
        assert_eq!(
            classify_missing_side(true, false, true, false, false, no_delete),
            Some(MissingSideAction::RetainBaselineNoResurrect)
        );

        // Remotely deleted file, local still present:
        assert_eq!(
            classify_missing_side(true, true, false, false, false, allow_all),
            Some(MissingSideAction::PropagateDelete)
        );
        assert_eq!(
            classify_missing_side(true, true, false, false, false, no_delete),
            Some(MissingSideAction::RetainBaselineNoResurrect)
        );

        // Directory deletion requires delete_empty_dirs AND is_empty_dir.
        assert_eq!(
            classify_missing_side(true, false, true, true, true, allow_all),
            Some(MissingSideAction::PropagateDelete)
        );
        assert_eq!(
            classify_missing_side(true, false, true, true, false, allow_all),
            Some(MissingSideAction::RetainBaselineNoResurrect)
        );
        let no_empty_dir_delete = ThreeWayDeletePolicy {
            delete_remote: true,
            delete_local: true,
            delete_empty_dirs: false,
        };
        assert_eq!(
            classify_missing_side(true, false, true, true, true, no_empty_dir_delete),
            Some(MissingSideAction::RetainBaselineNoResurrect)
        );
        assert_eq!(
            classify_missing_side(true, true, false, true, true, no_empty_dir_delete),
            Some(MissingSideAction::RetainBaselineNoResurrect)
        );
    }

    #[test]
    fn retry_after_parsing_and_jittered_backoff_bounds() {
        let cap = Duration::from_secs(60);
        let base_unix = parse_http_date("Wed, 21 Oct 2026 07:28:00 GMT").unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(base_unix as u64);

        // Numeric seconds and capping.
        assert_eq!(parse_retry_after_at("0", now, cap), Some(Duration::ZERO));
        assert_eq!(
            parse_retry_after_at("  12 ", now, cap),
            Some(Duration::from_secs(12))
        );
        assert_eq!(
            parse_retry_after_at("300", now, cap),
            Some(Duration::from_secs(60))
        );

        // HTTP-date: future, past, and capped future.
        assert_eq!(
            parse_retry_after_at("Wed, 21 Oct 2026 07:28:15 GMT", now, cap),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            parse_retry_after_at("Wed, 21 Oct 2026 07:27:50 GMT", now, cap),
            Some(Duration::ZERO)
        );
        assert_eq!(
            parse_retry_after_at("Wed, 21 Oct 2026 07:35:00 GMT", now, cap),
            Some(Duration::from_secs(60))
        );

        // Invalid headers return None.
        assert_eq!(parse_retry_after_at("", now, cap), None);
        assert_eq!(parse_retry_after_at("-5", now, cap), None);
        assert_eq!(
            parse_retry_after_at("Wed, 30 Feb 2026 07:28:00 GMT", now, cap),
            None
        );
        assert_eq!(parse_retry_after_at("not-a-date", now, cap), None);

        // Jittered backoff honors Retry-After and respects [exp, min(exp*1.25, cap)].
        assert_eq!(
            jittered_backoff(
                Duration::from_secs(1),
                3,
                Some(Duration::from_secs(9)),
                cap
            ),
            Duration::from_secs(9)
        );
        assert_eq!(
            jittered_backoff(
                Duration::from_secs(1),
                3,
                Some(Duration::from_secs(120)),
                cap
            ),
            cap
        );
        for attempt in 0..8 {
            let d = jittered_backoff(Duration::from_secs(1), attempt, None, cap);
            let exp = Duration::from_secs(1)
                .saturating_mul(1u32 << attempt)
                .min(cap);
            assert!(d >= exp, "attempt {attempt}: {d:?} < {exp:?}");
            assert!(d <= cap, "attempt {attempt}: {d:?} > {cap:?}");
        }
        assert_eq!(
            jittered_backoff(Duration::ZERO, 2, None, cap),
            Duration::ZERO
        );
    }
}
