//! File and directory Explorer progress is presentation only; the transfer
//! planner and commit checks remain the authoritative synchronization state.
use crate::cloud_native as cloud;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
pub(crate) type TransferProgress = Arc<dyn Fn(u64, u64) + Send + Sync>;

#[derive(Clone, Copy, Default)]
struct Folder {
    done: u64,
    total: u64,
    remaining: usize,
}

impl Folder {
    fn finish(&mut self, size: u64, success: bool) {
        self.remaining = self.remaining.saturating_sub(1);
        if success {
            self.done = self.done.saturating_add(size).min(self.total);
        }
    }
}

#[cfg(windows)]
struct DirectoryRead {
    token: usize,
    stamp: i64,
}

#[cfg(windows)]
impl DirectoryRead {
    fn begin(path: &Path, scope: &NativeWitness, target: &NativeWitness) -> Option<Self> {
        use std::os::windows::ffi::OsStrExt;
        unsafe extern "C" {
            fn cs_begin_directory_transfer(
                path: *const u16, stamp: *mut i64, volume: u64, file_id: u64, root_id: u64,
            ) -> *mut std::ffi::c_void;
        }
        let (root_volume, root_id) = scope.physical_id()?;
        let (volume, file_id) = target.physical_id()?;
        if volume != root_volume || file_id == root_id {
            return None;
        }
        let wide: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut stamp = 0;
        // The native side checks both the opened object and its CF sync root.
        let token = unsafe {
            cs_begin_directory_transfer(wide.as_ptr(), &mut stamp, volume, file_id, root_id)
        };
        (!token.is_null()).then(|| Self { token: token.expose_provenance(), stamp })
    }
}

#[cfg(windows)]
impl Drop for DirectoryRead {
    fn drop(&mut self) {
        unsafe extern "C" {
            fn cs_end_directory_read(token: *mut std::ffi::c_void, stamp: i64);
        }
        // Only the plan owns this token, never an SDK-retained callback.
        unsafe { cs_end_directory_read(std::ptr::with_exposed_provenance_mut(self.token), self.stamp) }
    }
}

// The same render fence protects all siblings. Keep committed bytes separate
// from in-flight bytes so an out-of-order callback cannot roll a parent back.
#[derive(Default)]
struct FolderProgress {
    sampled: Option<std::time::Instant>,
    settled: u64,
    active_bytes: u64,
    active: BTreeMap<PathBuf, u64>,
}
impl FolderProgress {
    fn sample(&mut self, path: &Path, done: u64, now: std::time::Instant) -> bool {
        if done == 0 {
            return false;
        }
        let previous = self.active.get(path).copied().unwrap_or_default();
        if done <= previous {
            return false;
        }
        if let Some(value) = self.active.get_mut(path) {
            *value = done;
        } else {
            self.active.insert(path.to_owned(), done);
        }
        // The plan accepts only known, non-overflowing totals. Account for
        // every sibling even when its repaint is coalesced.
        self.active_bytes = self.active_bytes.saturating_add(done - previous);
        if self.sampled.is_some_and(|at| now.saturating_duration_since(at).as_millis() < 300) {
            return false;
        }
        self.sampled = Some(now);
        true
    }
    fn rendered(&self, total: u64) -> u64 {
        self.settled.saturating_add(self.active_bytes).min(total)
    }
    fn finish(&mut self, path: &Path, settled: u64) {
        if let Some(done) = self.active.remove(path) {
            self.active_bytes = self.active_bytes.saturating_sub(done);
        }
        self.settled = settled;
    }
}
struct TransferObservation {
    done: u64,
    total: Option<u64>,
    closed: bool,
}
type Current = Arc<Mutex<TransferObservation>>;
// Serialize each attempt's progress events with its terminal snapshot. The
// callback can outlive finish (SDK retains an Arc); it must not resurrect a
// transfer after close. The short state/event lock never covers Shell calls.
fn record_progress(current: &Current, done: u64, total: u64, emit: impl FnOnce()) -> bool {
    let Ok(mut c) = current.lock() else {
        return false;
    };
    if c.closed || (c.total == Some(total) && done <= c.done) {
        return false;
    }
    c.done = done;
    c.total = Some(total);
    emit();
    true
}
fn close_progress(current: &Current) -> (u64, Option<u64>) {
    current
        .lock()
        .map(|mut c| {
            c.closed = true;
            (c.done, c.total)
        })
        .unwrap_or((0, None))
}
// Byte consumption is not success; the caller's verified result alone
// selects the terminal event and closes all future display callbacks.
fn finish_progress(current: &Current, success: bool) -> (&'static str, u64, Option<u64>) {
    let (done, total) = close_progress(current);
    (if success { "complete" } else { "error" }, done, total)
}
fn progress_open(current: &Current) -> bool {
    current.lock().map(|c| !c.closed).unwrap_or(false)
}
#[derive(Clone, Copy)]
#[doc(hidden)] pub enum Direction {
    Upload,
    Download,
}
impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }
}

#[doc(hidden)] pub struct ExplorerPlan {
    root: PathBuf,
    shell: bool,
    files: BTreeMap<PathBuf, (Option<u64>, Direction)>,
    folders: BTreeMap<PathBuf, Folder>,
    started: BTreeMap<PathBuf, Current>,
    #[cfg(windows)]
    activities: BTreeMap<PathBuf, cloud::DirectoryActivity>,
    #[cfg(windows)]
    directory_reads: BTreeMap<PathBuf, Option<DirectoryRead>>,
    #[cfg(windows)]
    owned_root: Option<bool>,
    // Never hold the event mutex across Shell calls. Fence a previously
    // admitted progress write before issuing the terminal property clear.
    rendering: Arc<Mutex<BTreeMap<PathBuf, FolderProgress>>>,
    touched: BTreeMap<PathBuf, NativeWitness>,
    root_witness: Option<NativeWitness>,
}
// Native property publication is advisory and path-based. Never knowingly
// send a previous attempt's state to a replacement item. A successful
// observed identity check is NOT atomic with the subsequent Shell call.
#[derive(Clone, Debug, PartialEq, Eq)]
enum NativeIdentity {
    Known(String),
    Missing,
    Unknown,
    Invalidated,
}
#[derive(Clone)]
struct NativeWitness(Arc<Mutex<NativeIdentity>>);
impl NativeWitness {
    #[cfg(windows)]
    fn physical_id(&self) -> Option<(u64, u64)> {
        let current = self.0.lock().ok()?;
        let NativeIdentity::Known(key) = &*current else { return None };
        let (v, id) = key.split_once(':')?;
        Some((u64::from_str_radix(v, 16).ok()?, u64::from_str_radix(id, 16).ok()?))
    }
    fn new(identity: NativeIdentity) -> Self {
        Self(Arc::new(Mutex::new(identity)))
    }
    fn planned_file(
        planned_id: Option<&str>,
        planned_absent: bool,
        current: NativeIdentity,
    ) -> Self {
        let identity = if planned_absent {
            if current == NativeIdentity::Missing {
                current
            } else {
                NativeIdentity::Invalidated
            }
        } else if let Some(expected) = planned_id.filter(|id| !id.is_empty()) {
            if current == NativeIdentity::Known(expected.to_owned()) {
                current
            } else {
                NativeIdentity::Invalidated
            }
        } else {
            NativeIdentity::Unknown
        };
        Self::new(identity)
    }
    fn bound(&self) -> bool {
        self.0
            .lock()
            .map(|identity| matches!(&*identity, NativeIdentity::Known(_)))
            .unwrap_or(false)
    }
    fn admit(&self, current: NativeIdentity) -> bool {
        let Ok(mut expected) = self.0.lock() else {
            return false;
        };
        match (&*expected, &current) {
            (NativeIdentity::Known(id), NativeIdentity::Known(actual)) if id == actual => true,
            (NativeIdentity::Known(_), _) => {
                *expected = NativeIdentity::Invalidated;
                false
            }
            _ => false,
        }
    }
    // Only an actual successful new-file publication may supply its saved
    // verified baseline ID. Never rebound a previous existing/unknown target.
    fn bind_verified_creation(&self, verified_id: &str, current: NativeIdentity) -> bool {
        let Ok(mut expected) = self.0.lock() else {
            return false;
        };
        if *expected != NativeIdentity::Missing {
            return false;
        }
        if !verified_id.is_empty() && current == NativeIdentity::Known(verified_id.to_owned()) {
            *expected = current;
            true
        } else {
            *expected = NativeIdentity::Invalidated;
            false
        }
    }
}
#[cfg(windows)]
fn observe_native_identity(path: &Path) -> NativeIdentity {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.file_type().is_symlink() => match cloud::file_id(path) {
            Ok(id) if !id.is_empty() => NativeIdentity::Known(id),
            _ => NativeIdentity::Unknown,
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => NativeIdentity::Missing,
        _ => NativeIdentity::Unknown,
    }
}
#[cfg(not(windows))]
fn observe_native_identity(_: &Path) -> NativeIdentity {
    NativeIdentity::Unknown
}
fn observed_display_with(
    scope: &NativeWitness,
    scope_current: impl FnOnce() -> NativeIdentity,
    target: &NativeWitness,
    target_current: impl FnOnce() -> NativeIdentity,
    publish: impl FnOnce(),
) -> bool {
    // Suppressed targets need no further metadata work, and never inspect a
    // descendant after the observed root has changed.
    if !scope.bound()
        || !target.bound()
        || !scope.admit(scope_current())
        || !target.admit(target_current())
    {
        return false;
    }
    publish();
    true
}
fn observed_display(
    root: &Path,
    scope: &NativeWitness,
    path: &Path,
    target: &NativeWitness,
    done: u64,
    total: u64,
    phase: DisplayPhase,
) {
    observed_display_with(
        scope,
        || observe_native_identity(root),
        target,
        || observe_native_identity(path),
        || {
            display(path, done, total, phase);
            // Directory totals can be abandoned on error or interrupted
            // before reaching 100%. Invalidate the actual item in either case.
            if phase == DisplayPhase::Clear && path.is_dir() {
                crate::platform::refresh_file(path);
            }
        },
    );
}
fn parents(path: &Path, root: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let mut parent = path.parent();
    while let Some(dir) = parent {
        if !dir.starts_with(root) {
            break;
        }
        result.push(dir.to_path_buf());
        if dir == root {
            break;
        }
        parent = dir.parent();
    }
    result
}
/// Every backend uses the same disposition for live Shell properties.
/// Only a file upload may add the secondary upload indicator. Directories
/// may aggregate both directions, and hydration owns its own CFAPI keys.
#[derive(Clone, Copy, PartialEq, Eq)]
#[doc(hidden)] pub enum DisplayPhase {
    Clear,
    Transfer,
    Upload,
}
impl DisplayPhase {
    #[doc(hidden)] pub fn for_file(upload: bool) -> Self {
        if upload {
            Self::Upload
        } else {
            Self::Transfer
        }
    }
}
#[doc(hidden)] pub fn display(path: &Path, done: u64, total: u64, phase: DisplayPhase) {
    let active = phase != DisplayPhase::Clear;
    #[cfg(windows)]
    let result =
        cloud::shell_display_transfer(path, done, total, active, phase == DisplayPhase::Upload);
    #[cfg(not(windows))]
    let result = cloud::shell_transfer_progress(path, done, total, active);
    // Shell failures are advisory and never authorize or fail a commit.
    if let Err(err) = result {
        if std::env::var_os("CLOUDSYNC_CFAPI_TEST").is_some() {
            eprintln!("shell transfer update failed: {err:#}");
        }
    }
}
fn event(path: &str, phase: &str, direction: Direction, completed: u64, total: Option<u64>) {
    // Stable, single-line agent protocol. Only a successful verified action
    // emits complete, even if the transport already consumed all bytes.
    crate::sync_protocol::emit_transfer(
        path,
        phase,
        Some(direction.as_str()),
        completed,
        total,
        None,
    );
}
/// Keep typed diagnostic publication and view invalidation independent.
/// A failed advisory property write must not prevent the item/parent refresh
/// request; neither action is evidence of a successful synchronization.
fn terminal_feedback_with(
    path: &Path,
    state: crate::platform::FileFeedback,
    publish: impl FnOnce(&Path, crate::platform::FileFeedback),
    refresh: impl FnOnce(&Path),
) {
    use crate::platform::FileFeedback::*;
    if !matches!(state, Conflict | PermanentError) {
        return;
    }
    publish(path, state);
    refresh(path);
}
#[doc(hidden)] pub fn terminal_feedback(path: &Path, state: crate::platform::FileFeedback) {
    terminal_feedback_with(
        path,
        state,
        crate::platform::publish_file_feedback,
        crate::platform::refresh_file,
    );
}
// Snapshot the planned target before execution. For active data transfers
// share the exact sticky native witness with progress and terminal clear.
// For other actions do not invent identity for absent or unknown targets.
// This is an observation immediately before an advisory Shell call,
// not a lease or an atomic Shell/property transaction.
#[doc(hidden)] pub struct FailureFeedbackWitness {
    root: PathBuf,
    path: PathBuf,
    scope: NativeWitness,
    target: NativeWitness,
}
fn failure_feedback_with(
    path: &Path,
    witness: Option<&FailureFeedbackWitness>,
    scope_current: impl FnOnce() -> NativeIdentity,
    target_current: impl FnOnce() -> NativeIdentity,
    publish: impl FnOnce(&Path),
    refresh: impl FnOnce(&Path),
) {
    if let Some(w) = witness.filter(|w| w.path.as_path() == path) {
        observed_display_with(&w.scope, scope_current, &w.target, target_current, || {
            publish(path)
        });
    }
    // Unknown/replaced targets may refresh their view without writing the
    // previous object's permanent error to a newly observed name.
    refresh(path);
}
// Reset the transfer tuple only for the original object. Folder operations
// can complete without ever starting a byte callback.
#[doc(hidden)] pub fn stopped_feedback(path: &Path, witness: Option<&FailureFeedbackWitness>) {
    if let Some(w) = witness.filter(|w| w.path.as_path() == path) {
        observed_display_with(
            &w.scope,
            || observe_native_identity(&w.root),
            &w.target,
            || observe_native_identity(path),
            || display(path, 0, 0, DisplayPhase::Clear),
        );
    }
    crate::platform::refresh_file(path);
}
impl FailureFeedbackWitness {
    /// Apply a status only to the file and root that started this attempt.
    #[doc(hidden)] pub fn publish(&self, path: &Path, update: impl FnOnce()) {
        if self.path == path {
            observed_display_with(
                &self.scope,
                || observe_native_identity(&self.root),
                &self.target,
                || observe_native_identity(path),
                update,
            );
        }
    }
}
#[doc(hidden)] pub fn failure_feedback(
    path: &Path,
    witness: Option<&FailureFeedbackWitness>,
    publish: impl FnOnce(&Path),
) {
    failure_feedback_with(
        path,
        witness,
        || {
            witness.map_or(NativeIdentity::Unknown, |w| {
                observe_native_identity(&w.root)
            })
        },
        || observe_native_identity(path),
        publish,
        crate::platform::refresh_file,
    );
}
// A verified upload keeps its original local identity; no fresh path adoption
// is needed or permitted for advisory success. The caller has already
// checked the committed baseline against the original planned file key.
fn verified_unchanged_upload_feedback_with(
    path: &Path,
    witness: Option<&FailureFeedbackWitness>,
    feedback: Option<crate::platform::FileFeedback>,
    scope_current: impl FnOnce() -> NativeIdentity,
    target_current: impl FnOnce() -> NativeIdentity,
    publish: impl FnOnce(&Path, crate::platform::FileFeedback),
    refresh: impl FnOnce(&Path),
) {
    let Some(state) = feedback else { return };
    if let Some(w) = witness.filter(|w| w.path.as_path() == path) {
        observed_display_with(&w.scope, scope_current, &w.target, target_current, || {
            publish(path, state)
        });
    }
    refresh(path);
}
#[doc(hidden)] pub fn verified_unchanged_upload_feedback(
    path: &Path,
    witness: Option<&FailureFeedbackWitness>,
    feedback: Option<crate::platform::FileFeedback>,
) {
    verified_unchanged_upload_feedback_with(
        path,
        witness,
        feedback,
        || {
            witness.map_or(NativeIdentity::Unknown, |w| {
                observe_native_identity(&w.root)
            })
        },
        || observe_native_identity(path),
        crate::platform::publish_file_feedback,
        crate::platform::refresh_file,
    );
}
#[cfg(test)]
mod failure_tests {
    use super::terminal_feedback_with;
    #[test]
    fn verified_unchanged_upload_feedback_requires_current_plan_identity() {
        use super::{
            verified_unchanged_upload_feedback_with, FailureFeedbackWitness, NativeIdentity,
            NativeWitness,
        };
        use crate::platform::FileFeedback as Feedback;
        use std::{
            cell::RefCell,
            path::{Path, PathBuf},
        };
        let root = PathBuf::from("synthetic-root");
        let path = root.join("item");
        let id = |s: &str| NativeIdentity::Known(s.into());
        let make = || FailureFeedbackWitness {
            root: root.clone(),
            path: path.clone(),
            scope: NativeWitness::new(id("root")),
            target: NativeWitness::planned_file(Some("local"), false, id("local")),
        };
        let calls = RefCell::new(Vec::new());
        let publish = |p: &Path, s| {
            assert_eq!(p, path.as_path());
            calls.borrow_mut().push(Some(s));
        };
        let refresh = |p: &Path| {
            assert_eq!(p, path.as_path());
            calls.borrow_mut().push(None);
        };
        for feedback in [
            Feedback::ClearTransfer,
            Feedback::RepresentationPending,
        ] {
            let w = make();
            verified_unchanged_upload_feedback_with(
                &path,
                Some(&w),
                Some(feedback),
                || id("root"),
                || id("local"),
                publish,
                refresh,
            );
            assert_eq!(*calls.borrow(), vec![Some(feedback), None]);
            calls.borrow_mut().clear();
            verified_unchanged_upload_feedback_with(
                &path,
                Some(&w),
                Some(feedback),
                || id("root"),
                || id("replacement"),
                publish,
                refresh,
            );
            verified_unchanged_upload_feedback_with(
                &path,
                Some(&w),
                Some(feedback),
                || panic!("invalidated upload scope queried"),
                || panic!("invalidated upload target queried"),
                publish,
                refresh,
            );
            let changed_root = make();
            verified_unchanged_upload_feedback_with(
                &path,
                Some(&changed_root),
                Some(feedback),
                || id("other-root"),
                || panic!("descendant queried after root change"),
                publish,
                refresh,
            );
            verified_unchanged_upload_feedback_with(
                &path,
                None,
                Some(feedback),
                || panic!("unbound root queried"),
                || panic!("unbound target queried"),
                publish,
                refresh,
            );
            assert_eq!(*calls.borrow(), vec![None; 4]);
            calls.borrow_mut().clear();
            verified_unchanged_upload_feedback_with(
                &path,
                Some(&make()),
                None,
                || panic!("no success root queried"),
                || panic!("no success target queried"),
                publish,
                refresh,
            );
            assert!(calls.borrow().is_empty());
        }
    }
    #[test]
    fn permanent_failure_feedback_requires_current_plan_identity_but_always_refreshes() {
        use super::{failure_feedback_with, FailureFeedbackWitness, NativeIdentity, NativeWitness};
        use std::{
            cell::RefCell,
            path::{Path, PathBuf},
        };
        let root = PathBuf::from("synthetic-root");
        let path = root.join("item");
        let id = |s: &str| NativeIdentity::Known(s.into());
        let w = FailureFeedbackWitness {
            root: root.clone(),
            path: path.clone(),
            scope: NativeWitness::new(id("root")),
            target: NativeWitness::planned_file(Some("old"), false, id("old")),
        };
        let calls = RefCell::new(Vec::new());
        let publish = |p: &Path| {
            assert_eq!(p, path.as_path());
            calls.borrow_mut().push("status");
        };
        let refresh = |p: &Path| {
            assert_eq!(p, path.as_path());
            calls.borrow_mut().push("refresh");
        };
        failure_feedback_with(
            &path,
            Some(&w),
            || id("root"),
            || id("old"),
            publish,
            refresh,
        );
        assert_eq!(*calls.borrow(), vec!["status", "refresh"]);
        calls.borrow_mut().clear();
        failure_feedback_with(
            &path,
            Some(&w),
            || id("root"),
            || id("replacement"),
            publish,
            refresh,
        );
        failure_feedback_with(
            &path,
            Some(&w),
            || panic!("invalidated scope query"),
            || panic!("invalidated target query"),
            publish,
            refresh,
        );
        let changed_root = FailureFeedbackWitness {
            root: root.clone(),
            path: path.clone(),
            scope: NativeWitness::new(id("root")),
            target: NativeWitness::new(id("old")),
        };
        failure_feedback_with(
            &path,
            Some(&changed_root),
            || id("other-root"),
            || panic!("descendant query after root change"),
            publish,
            refresh,
        );
        let unknown = FailureFeedbackWitness {
            root: root.clone(),
            path: path.clone(),
            scope: NativeWitness::new(id("root")),
            target: NativeWitness::planned_file(None, true, NativeIdentity::Missing),
        };
        failure_feedback_with(
            &path,
            Some(&unknown),
            || panic!("missing scope query"),
            || panic!("missing target query"),
            publish,
            refresh,
        );
        failure_feedback_with(
            &path,
            None,
            || panic!("unbound scope query"),
            || panic!("unbound target query"),
            publish,
            refresh,
        );
        assert_eq!(*calls.borrow(), vec!["refresh"; 5]);
    }
    #[test]
    fn block_transport_all_bytes_then_failure_is_error_not_complete() {
        let current = std::sync::Arc::new(std::sync::Mutex::new(super::TransferObservation {
            done: 0,
            total: Some(14),
            closed: false,
        }));
        assert!(super::record_progress(&current, 12, 14, || {}));
        assert!(super::record_progress(&current, 14, 14, || {}));
        assert_eq!(
            super::finish_progress(&current, false),
            ("error", 14, Some(14))
        );
        assert!(!super::progress_open(&current));
        assert!(!super::record_progress(&current, 14, 14, || panic!(
            "late body callback must not reopen an error"
        )));
        let verified = std::sync::Arc::new(std::sync::Mutex::new(super::TransferObservation {
            done: 14,
            total: Some(14),
            closed: false,
        }));
        assert_eq!(
            super::finish_progress(&verified, true),
            ("complete", 14, Some(14))
        );
    }
    #[test]
    fn terminal_diagnostic_and_refresh_remain_independent() {
        use crate::platform::FileFeedback::*;
        use std::{cell::RefCell, path::Path};
        let path = Path::new("synthetic-row");
        for state in [PermanentError, Conflict, ClearTransfer, Excluded] {
            let calls = RefCell::new(Vec::new());
            // The real advisory status wrapper has no success return value:
            // even an unconfirmed property publication must still refresh.
            terminal_feedback_with(
                path,
                state,
                |p, s| {
                    assert_eq!(p, path);
                    assert_eq!(s, state);
                    calls.borrow_mut().push("status");
                },
                |p| {
                    assert_eq!(p, path);
                    calls.borrow_mut().push("refresh");
                },
            );
            if matches!(state, PermanentError | Conflict) {
                assert_eq!(*calls.borrow(), vec!["status", "refresh"]);
            } else {
                assert!(calls.borrow().is_empty());
            }
        }
    }
}
fn move_refresh_targets<'a>(root: &Path, old: &'a Path, new: &'a Path) -> Vec<&'a Path> {
    use std::path::Component;
    let scoped = |path: &Path| {
        root.is_absolute()
            && path.strip_prefix(root).is_ok_and(|relative| {
                !relative.as_os_str().is_empty()
                    && relative
                        .components()
                        .all(|c| matches!(c, Component::Normal(_)))
            })
    };
    if !scoped(old) || !scoped(new) {
        return Vec::new();
    }
    if old.parent() != new.parent() {
        vec![old, new]
    } else {
        vec![new]
    }
}
/// Advisory only, after the actual move and baseline have been verified.
/// Existing native refresh invalidates the parent even when the old item
/// disappeared; it does not set/clear sync flags or infer object identity.
#[doc(hidden)] pub fn refresh_confirmed_move(root: &Path, old: &Path, new: &Path) {
    for path in move_refresh_targets(root, old, new) {
        crate::platform::refresh_file(path);
    }
}
fn relative(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}
impl ExplorerPlan {
    /// One independent file has no authority to publish a total for a
    /// whole directory. Multi-file plans supply the complete sibling set.
    pub(crate) fn single(
        root: &Path,
        file: &Path,
        size: u64,
        direction: Direction,
        shell: bool,
    ) -> Self {
        let mut plan = Self::new(root, [(file.to_owned(), (Some(size), direction))], false);
        plan.shell = shell;
        plan
    }

    #[doc(hidden)] pub fn new(
        root: &Path,
        files: impl IntoIterator<Item = (PathBuf, (Option<u64>, Direction))>,
        shell: bool,
    ) -> Self {
        let files: BTreeMap<_, _> = files
            .into_iter()
            .filter(|(p, _)| p != root && p.starts_with(root))
            .collect();
        let mut folders: BTreeMap<PathBuf, Folder> = BTreeMap::new();
        if shell {
            // A directory ratio is only meaningful when every planned data
            // transfer below it has a known, representable byte total.
            // Unknown transformed sizes or overflow must not turn a partial
            // denominator into apparent completion. Independent known
            // subtrees and the individual file rows remain available.
            let mut unknown = BTreeSet::new();
            for (path, (size, _)) in &files {
                for folder in parents(path, root) {
                    if unknown.contains(&folder) {
                        continue;
                    }
                    let Some(size) = *size else {
                        folders.remove(&folder);
                        unknown.insert(folder);
                        continue;
                    };
                    if size == 0 {
                        continue;
                    }
                    let state = folders.entry(folder.clone()).or_default();
                    if let Some(total) = state.total.checked_add(size) {
                        state.total = total;
                        state.remaining += 1;
                    } else {
                        folders.remove(&folder);
                        unknown.insert(folder);
                    }
                }
            }
        }
        Self {
            root: root.to_path_buf(),
            shell,
            files,
            folders,
            started: BTreeMap::new(),
            #[cfg(windows)]
            activities: BTreeMap::new(),
            #[cfg(windows)]
            directory_reads: BTreeMap::new(),
            #[cfg(windows)]
            owned_root: None,
            rendering: Arc::new(Mutex::new(BTreeMap::new())),
            touched: BTreeMap::new(),
            root_witness: None,
        }
    }
    #[doc(hidden)] pub fn begin(
        &mut self,
        path: &Path,
        planned_id: Option<&str>,
        planned_absent: bool,
    ) -> Option<TransferProgress> {
        let &(expected, direction) = self.files.get(path)?;
        if self.started.contains_key(path) {
            return None;
        }
        let current = Arc::new(Mutex::new(TransferObservation {
            done: 0,
            total: expected,
            closed: false,
        }));
        self.started.insert(path.to_path_buf(), current.clone());
        let name = relative(path, &self.root);
        #[cfg(windows)]
        if self.shell {
            self.activities.insert(path.to_owned(), cloud::DirectoryActivity::begin(&name));
        }
        event(&name, "start", direction, 0, expected);
        let file = path.to_path_buf();
        let shell = self.shell && expected != Some(0);
        let (scope, target, folders) = if shell {
            let root = &self.root;
            let scope = self
                .root_witness
                .get_or_insert_with(|| NativeWitness::new(observe_native_identity(root)))
                .clone();
            let scope_current = scope.admit(observe_native_identity(root));
            let target = NativeWitness::planned_file(
                planned_id,
                planned_absent,
                if scope_current {
                    observe_native_identity(path)
                } else {
                    NativeIdentity::Unknown
                },
            );
            self.touched.insert(path.to_path_buf(), target.clone());
            let folders = parents(path, &self.root)
                .into_iter()
                .filter_map(|p| {
                    let state = *self.folders.get(&p)?;
                    // Keep the same folder witness for this plan; never rebind
                    // an old denominator to a newly observed unrelated folder.
                    let witness = self
                        .touched
                        .entry(p.clone())
                        .or_insert_with(|| {
                            if p == self.root {
                                scope.clone()
                            } else {
                                NativeWitness::new(if scope_current {
                                    observe_native_identity(&p)
                                } else {
                                    NativeIdentity::Unknown
                                })
                            }
                        })
                        .clone();
                    Some((p, state, witness))
                })
                .collect::<Vec<_>>();
            (Some(scope), Some(target), folders)
        } else {
            (None, None, Vec::new())
        };
        let root = self.root.clone();
        if let (Some(scope), Some(target), Some(size)) = (&scope, &target, expected) {
            #[cfg(windows)]
            if !folders.is_empty() && scope.bound()
                && (target.bound() || (planned_absent && target.0.lock()
                    .is_ok_and(|value| *value == NativeIdentity::Missing)))
                && *self.owned_root.get_or_insert_with(|| cloud::owned_root(&root).unwrap_or(false))
            {
                for (parent, _, witness) in &folders {
                    if parent != &root && witness.bound() {
                        self.directory_reads.entry(parent.clone())
                            .or_insert_with(|| DirectoryRead::begin(parent, scope, witness));
                    }
                }
            }
            observed_display(
                &root,
                scope,
                &file,
                target,
                0,
                size,
                DisplayPhase::for_file(matches!(direction, Direction::Upload)),
            );
            let mut render = self.rendering.lock().unwrap_or_else(|e| e.into_inner());
            for (parent, state, witness) in &folders {
                let live = render.entry(parent.clone()).or_default();
                live.settled = state.done;
                observed_display(
                    &root,
                    scope,
                    parent,
                    witness,
                    live.rendered(state.total),
                    state.total,
                    DisplayPhase::Transfer,
                );
            }
        }
        let rendering = self.rendering.clone();
        let last_shell_sample = Mutex::new(None::<std::time::Instant>);
        let cb: TransferProgress = Arc::new(move |completed, total| {
            let done = completed.min(total);
            if !record_progress(&current, done, total, || {
                event(&name, "progress", direction, done, Some(total))
            }) {
                return;
            }
            // Only compatible totals contribute to the original planned
            // directory bytes. Do not invent transformed/plaintext figures.
            // Recheck after acquiring the render fence. A late callback
            // waiting behind finish must not restore a blue transfer icon.
            if scope.is_none() || total == 0 || done == 0 {
                return;
            }
            let mut render = rendering.lock().unwrap_or_else(|e| e.into_inner());
            if expected.is_none_or(|size| size == total) && progress_open(&current) {
                let mut last = last_shell_sample.lock().unwrap_or_else(|e| e.into_inner());
                if done < total && last.is_some_and(|at| at.elapsed().as_millis() < 150) {
                    return;
                }
                *last = Some(std::time::Instant::now());
                if let (Some(scope), Some(target)) = (&scope, &target) {
                    observed_display(
                        &root,
                        scope,
                        &file,
                        target,
                        done,
                        total,
                        DisplayPhase::for_file(matches!(direction, Direction::Upload)),
                    );
                    for (parent, state, witness) in &folders {
                        if !progress_open(&current) {
                            break;
                        }
                        let live = render.entry(parent.clone()).or_default();
                        if !live.sample(&file, done, std::time::Instant::now()) {
                            continue;
                        }
                        observed_display(
                            &root,
                            scope,
                            parent,
                            witness,
                            live.rendered(state.total),
                            state.total,
                            DisplayPhase::Transfer,
                        );
                    }
                }
            }
        });
        Some(cb)
    }
    #[doc(hidden)] pub fn failure_witness(
        &self,
        path: &Path,
        planned_id: Option<&str>,
    ) -> Option<FailureFeedbackWitness> {
        if !self.shell || path == self.root.as_path() || !path.starts_with(&self.root) {
            return None;
        }
        let expected = planned_id.filter(|id| !id.is_empty())?;
        let scope = self
            .root_witness
            .clone()
            .unwrap_or_else(|| NativeWitness::new(observe_native_identity(&self.root)));
        let target = if self.started.contains_key(path) {
            self.touched.get(path).cloned()
        } else {
            None
        };
        let target = target.unwrap_or_else(|| {
            NativeWitness::planned_file(
                Some(expected),
                false,
                if scope.bound() && scope.admit(observe_native_identity(&self.root)) {
                    observe_native_identity(path)
                } else {
                    NativeIdentity::Unknown
                },
            )
        });
        Some(FailureFeedbackWitness {
            root: self.root.clone(),
            path: path.to_owned(),
            scope,
            target,
        })
    }
    #[doc(hidden)] pub fn finish(
        &mut self,
        path: &Path,
        success: bool,
        verified_new_file_id: Option<&str>,
    ) {
        #[cfg(windows)]
        let _active = self.activities.remove(path);
        let Some(current) = self.started.remove(path) else {
            return;
        };
        let (terminal, done, total) = finish_progress(&current, success);
        let mut render = self.rendering.lock().unwrap_or_else(|e| e.into_inner());
        let Some(&(_, direction)) = self.files.get(path) else {
            return;
        };
        event(
            &relative(path, &self.root),
            terminal,
            direction,
            done,
            total,
        );
        if !self.shell {
            return;
        }
        let Some(scope) = self.root_witness.as_ref() else {
            return;
        };
        if let Some(target) = self.touched.remove(path) {
            if success {
                if let Some(id) = verified_new_file_id {
                    if scope.admit(observe_native_identity(&self.root)) {
                        target.bind_verified_creation(id, observe_native_identity(path));
                    }
                }
            }
            observed_display(&self.root, scope, path, &target, 0, 0, DisplayPhase::Clear);
        }
        let size = self
            .files
            .get(path)
            .and_then(|(size, _)| *size)
            .unwrap_or_default();
        if size == 0 {
            return;
        }
        // Only the verified operation can settle folder bytes. Source read
        // callbacks alone do not imply that the remote commit succeeded.
        for folder in parents(path, &self.root) {
            let Some(state) = self.folders.get_mut(&folder) else {
                continue;
            };
            state.finish(size, success);
            let live = render.entry(folder.clone()).or_default();
            live.finish(path, state.done);
            if state.remaining == 0 {
                #[cfg(windows)]
                self.directory_reads.remove(&folder);
                if let Some(target) = self.touched.remove(&folder) {
                    observed_display(
                        &self.root,
                        scope,
                        &folder,
                        &target,
                        0,
                        0,
                        DisplayPhase::Clear,
                    );
                }
            } else if let Some(target) = self.touched.get(&folder) {
                observed_display(
                    &self.root,
                    scope,
                    &folder,
                    target,
                    live.rendered(state.total),
                    state.total,
                    DisplayPhase::Transfer,
                );
            }
        }
    }
}
impl Drop for ExplorerPlan {
    fn drop(&mut self) {
        for (path, current) in &self.started {
            let (done, total) = close_progress(current);
            if let Some(&(_, direction)) = self.files.get(path) {
                event(&relative(path, &self.root), "error", direction, done, total);
            }
        }
        let _render = self.rendering.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(windows)]
        self.directory_reads.clear();
        if let Some(scope) = &self.root_witness {
            for (path, target) in &self.touched {
                observed_display(&self.root, scope, path, target, 0, 0, DisplayPhase::Clear);
            }
        }
    }
}

#[cfg(test)]
mod folder_total_tests {
    use super::*;
    #[test]
    fn first_positive_folder_sample_survives_zero_and_sibling_coalescing() {
        let mut live = FolderProgress::default();
        let a = Path::new("a");
        let b = Path::new("b");
        let now = std::time::Instant::now();
        assert!(!live.sample(a, 0, now));
        assert!(live.sample(a, 4, now));
        assert!(!live.sample(b, 3, now));
        assert!(!live.sample(a, 2, now));
        assert_eq!(live.rendered(20), 7);
        assert!(live.sample(b, 7, now + std::time::Duration::from_millis(300)));
        assert_eq!(live.rendered(20), 11);
        live.finish(a, 10);
        assert_eq!(live.rendered(20), 17);
        live.finish(b, 10);
        assert_eq!(live.rendered(20), 10);
        assert_eq!(live.active_bytes, 0);
    }

    #[test]
    fn failed_sibling_finishes_without_adding_to_verified_folder_bytes() {
        let root = PathBuf::from("fixture");
        let entries = [
            (root.join("team/a"), (Some(20), Direction::Upload)),
            (root.join("team/b"), (Some(30), Direction::Download)),
            (root.join("team/empty"), (Some(0), Direction::Upload)),
        ];
        let plan = ExplorerPlan::new(&root, entries, true);
        let mut folder = plan.folders[&root.join("team")];
        assert_eq!((folder.total, folder.remaining), (50, 2));
        folder.finish(20, false);
        assert_eq!((folder.done, folder.remaining), (0, 1));
        folder.finish(30, true);
        assert_eq!((folder.done, folder.remaining), (30, 0));
    }
    #[test]
    fn observed_identity_fences_old_attempt_and_requires_explicit_new_binding() {
        use std::cell::Cell;
        let id = |s: &str| NativeIdentity::Known(s.to_owned());
        let root = NativeWitness::new(id("root"));
        let a = NativeWitness::planned_file(Some("A"), false, id("A"));
        let already_replaced = NativeWitness::planned_file(Some("A"), false, id("B"));
        assert!(!already_replaced.admit(id("B")));
        let late_arrival = NativeWitness::planned_file(None, true, id("B"));
        assert!(!late_arrival.admit(id("B")));
        assert!(!late_arrival.bind_verified_creation("B", id("B")));
        let published = Cell::new(0);
        let publish = || published.set(published.get() + 1);
        assert!(observed_display_with(
            &root,
            || id("root"),
            &a,
            || id("A"),
            publish
        ));
        // A currently reused name, and even A later returning to it, cannot
        // receive the old retained callback or terminal clear.
        assert!(!observed_display_with(
            &root,
            || id("root"),
            &a,
            || id("B"),
            publish
        ));
        assert!(!observed_display_with(
            &root,
            || id("root"),
            &a,
            || id("A"),
            publish
        ));
        assert!(!a.bind_verified_creation("B", id("B")));
        let b = NativeWitness::new(id("B"));
        assert!(observed_display_with(
            &root,
            || id("root"),
            &b,
            || id("B"),
            publish
        ));
        let missing = NativeWitness::planned_file(None, true, NativeIdentity::Missing);
        assert!(!observed_display_with(
            &root,
            || id("root"),
            &missing,
            || id("created"),
            publish
        ));
        assert!(missing.bind_verified_creation("created", id("created")));
        assert!(observed_display_with(
            &root,
            || id("root"),
            &missing,
            || id("created"),
            publish
        ));
        let ambiguous = NativeWitness::new(NativeIdentity::Missing);
        assert!(!ambiguous.bind_verified_creation("expected", id("replacement")));
        assert!(!ambiguous.bind_verified_creation("expected", id("expected")));
        let unknown = NativeWitness::new(NativeIdentity::Unknown);
        assert!(!unknown.bind_verified_creation("expected", id("expected")));
        assert!(!observed_display_with(
            &root,
            || panic!("no root query for unknown target"),
            &unknown,
            || panic!("no unknown target query"),
            publish
        ));
        let folder = NativeWitness::new(id("folder"));
        assert!(!observed_display_with(
            &root,
            || id("root"),
            &folder,
            || NativeIdentity::Unknown,
            publish
        ));
        assert!(!observed_display_with(
            &root,
            || id("root"),
            &folder,
            || id("folder"),
            publish
        ));
        let another = NativeWitness::new(id("another"));
        assert!(!observed_display_with(
            &root,
            || id("other-root"),
            &another,
            || panic!("no descendant query after root change"),
            publish
        ));
        assert!(!observed_display_with(
            &root,
            || id("root"),
            &another,
            || id("another"),
            publish
        ));
        assert_eq!(published.get(), 3);
    }
    #[test]
    fn closed_attempt_rejects_retained_callback_without_affecting_successor() {
        use std::cell::RefCell;
        let current = Arc::new(Mutex::new(TransferObservation {
            done: 0,
            total: Some(10),
            closed: false,
        }));
        let late = current.clone();
        let events = RefCell::new(Vec::new());
        assert!(record_progress(&current, 3, 10, || {
            assert!(current.try_lock().is_err());
            events.borrow_mut().push("progress");
        }));
        assert!(progress_open(&current));
        assert_eq!(close_progress(&current), (3, Some(10)));
        events.borrow_mut().push("terminal");
        drop(current);
        assert!(!record_progress(&late, 10, 10, || events
            .borrow_mut()
            .push("late")));
        assert!(!progress_open(&late));
        assert_eq!(close_progress(&late), (3, Some(10)));
        assert_eq!(*events.borrow(), vec!["progress", "terminal"]);
        let next = Arc::new(Mutex::new(TransferObservation {
            done: 0,
            total: None,
            closed: false,
        }));
        assert!(record_progress(&next, 1, 20, || events
            .borrow_mut()
            .push("next")));
        assert!(!progress_open(&late) && progress_open(&next));
        assert_eq!(close_progress(&next), (1, Some(20)));
    }
    #[test]
    fn confirmed_move_refresh_is_scoped_and_covers_both_parents() {
        let root = if cfg!(windows) {
            PathBuf::from(r"C:\synthetic-root")
        } else {
            PathBuf::from("/synthetic-root")
        };
        let old = root.join("a").join("old.bin");
        let moved = root.join("b").join("new.bin");
        let renamed = root.join("a").join("renamed.bin");
        assert_eq!(
            move_refresh_targets(&root, &old, &moved),
            vec![old.as_path(), moved.as_path()]
        );
        assert_eq!(
            move_refresh_targets(&root, &old, &renamed),
            vec![renamed.as_path()]
        );
        assert!(move_refresh_targets(&root, &old, &root).is_empty());
        assert!(move_refresh_targets(&root, &root.join("..").join("outside"), &moved).is_empty());
        assert!(move_refresh_targets(
            &root,
            &old,
            &root.with_file_name("other-root").join("new.bin")
        )
        .is_empty());
    }
    #[test]
    fn mixed_unknown_and_overflow_never_publish_partial_folder_totals() {
        let root = PathBuf::from("fixture");
        let entries = [
            ("mixed/known", Some(10)),
            ("mixed/unknown", None),
            ("overflow/a", Some(u64::MAX)),
            ("overflow/b", Some(1)),
            ("known/a", Some(12)),
            ("known/empty", Some(0)),
            ("known/b", Some(8)),
            ("empty/a", Some(0)),
        ]
        .into_iter()
        .map(|(path, size)| (root.join(path), (size, Direction::Upload)));
        // Only inspect the pure plan. No file access, callbacks or Shell calls.
        let plan = ExplorerPlan::new(&root, entries, true);
        assert!(!plan.folders.contains_key(&root));
        assert!(!plan.folders.contains_key(&root.join("mixed")));
        assert!(!plan.folders.contains_key(&root.join("overflow")));
        assert!(!plan.folders.contains_key(&root.join("empty")));
        assert_eq!(plan.folders.get(&root.join("known")).unwrap().total, 20);
        assert_eq!(
            plan.files.get(&root.join("mixed/known")).unwrap().0,
            Some(10)
        );
        assert_eq!(plan.files.get(&root.join("mixed/unknown")).unwrap().0, None);
    }
}
