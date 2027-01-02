//! Linux mini monitor mount lifecycle, event-group separation, and fail-closed
//! placeholder hydration state machine (`OUT-23`).
//!
//! # Architecture & Platform Static Dispatch
//! - This module contains the **pure-Rust shared state machine, protocol types,
//!   `/proc/self/mountinfo` parser, UAPI capability model, and synthetic harness**.
//!   It compiles and runs tests on both Windows and Linux with **zero Windows
//!   hot-path overhead** (never invoked on Windows sync/transfer paths; no
//!   `dyn` vtable dispatch).
//! - The thin Linux OS adapter lives in `linux_mount_monitor_linux.rs` behind
//!   `#[cfg(target_os = "linux")]`. It only performs runtime `fanotify_init` /
//!   `fanotify_mark` UAPI probes, `/proc/self/mounts` `POLLPRI|POLLERR` polling,
//!   `/proc/self/mountinfo` reading, and bounded `fanotify_response` + FD closing.
//! - Real Linux kernel runtime execution is tracked separately and remains `HOLD`
//!   until verified on an authorized Linux host/namespace.
//!
//! # Key Invariants
//! 1. **Persistent workspace registration != active mount binding**:
//!    Unmounting clears only the active mount binding and pauses the workspace
//!    WITHOUT propagating deletes and WITHOUT deleting persistent registration.
//! 2. **Strict 3-group event separation**:
//!    - Group A (`MountTopology`): mount attach/detach (`FAN_REPORT_MNT` +
//!      `FAN_MARK_MNTNS`, or `/proc/self/mounts` poll + `/proc/self/mountinfo`).
//!    - Group B (`OrdinaryFidChanges`): non-blocking FID/dirent change observation
//!      (`FAN_CLASS_NOTIF | FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME`).
//!    - Group C (`PlaceholderHydrationPerm`): on-demand hydration permission events
//!      (`FAN_CLASS_PRE_CONTENT` + `FAN_PRE_ACCESS`) only for verified managed
//!      placeholder sets when kernel + FS capability is proven at runtime.
//!    Invalid flag/event combinations (`FAN_MARK_MOUNT` + FID create/move/attrib;
//!    `FAN_REPORT_MNT` + content/pre-content/target-FID) are rejected deterministically.
//! 3. **Runtime UAPI probing, NEVER `uname` version guessing**:
//!    Upstream Linux v6.14 has `FAN_PRE_ACCESS` in `uapi/linux/fanotify.h` but
//!    does NOT have `FAN_REPORT_MNT`/`FAN_MARK_MNTNS` (those landed in v6.15
//!    UAPI headers, though distros may backport). Capabilities are always probed
//!    via actual init/mark syscalls with graceful fallback to `/proc/self/mounts`
//!    + `/proc/self/mountinfo` for mount topology.
//! 4. **Remount identity verification**:
//!    Remounting at the same path must match `mntns_ino`, `fsid`, `fs_type`,
//!    `root_ino`, and `root_subpath` (with a fresh `mount_id`). Wrong-identity
//!    swapped volumes are refused (`HeldIdentityMismatch`).
//! 5. **Fail-closed on unhydrated placeholders, non-interference on hydrated files**:
//!    Queue overflow, worker disconnect, timeout, or monitor shutdown denies
//!    pending/incoming unhydrated placeholder permission requests (preventing
//!    empty/zero-byte reads), while NEVER blocking ordinary hydrated files.
//! 6. **Zero persistent mountpoint dir FD & bounded FD/response draining**:
//!    The monitor never holds a persistent directory FD on the mountpoint and
//!    drains/closes event FDs promptly so ordinary `umount` succeeds without
//!    `EBUSY` (never relying on force/lazy unmount).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[cfg(target_os = "linux")]
#[path = "linux_mount_monitor_linux.rs"]
pub mod linux_os;

/// Linux fanotify UAPI constants (verified against Linux v6.14 / v6.15
/// `include/uapi/linux/fanotify.h`). Defined in pure Rust so validation and
/// probing compile identically across targets and older libc headers.
pub mod uapi {
    // fanotify_init() class & flags
    pub const FAN_CLASS_NOTIF: u32 = 0x0000_0000;
    pub const FAN_CLASS_CONTENT: u32 = 0x0000_0004;
    pub const FAN_CLASS_PRE_CONTENT: u32 = 0x0000_0008;
    pub const FAN_CLOEXEC: u32 = 0x0000_0001;
    pub const FAN_NONBLOCK: u32 = 0x0000_0002;
    pub const FAN_UNLIMITED_QUEUE: u32 = 0x0000_0010;
    pub const FAN_UNLIMITED_MARKS: u32 = 0x0000_0020;
    pub const FAN_REPORT_PIDFD: u32 = 0x0000_0080;
    pub const FAN_REPORT_FID: u32 = 0x0000_0200;
    pub const FAN_REPORT_DIR_FID: u32 = 0x0000_0400;
    pub const FAN_REPORT_NAME: u32 = 0x0000_0800;
    pub const FAN_REPORT_TARGET_FID: u32 = 0x0000_1000;
    /// Available in upstream Linux v6.15 UAPI headers (NOT v6.14).
    pub const FAN_REPORT_MNT: u32 = 0x0000_2000;

    pub const FAN_REPORT_DFID_NAME: u32 = FAN_REPORT_DIR_FID | FAN_REPORT_NAME;
    pub const FAN_REPORT_DFID_NAME_TARGET: u32 =
        FAN_REPORT_DFID_NAME | FAN_REPORT_FID | FAN_REPORT_TARGET_FID;

    // fanotify_mark() flags
    pub const FAN_MARK_ADD: u32 = 0x0000_0001;
    pub const FAN_MARK_REMOVE: u32 = 0x0000_0002;
    pub const FAN_MARK_DONT_FOLLOW: u32 = 0x0000_0004;
    pub const FAN_MARK_ONLYDIR: u32 = 0x0000_0008;
    pub const FAN_MARK_MOUNT: u32 = 0x0000_0010;
    pub const FAN_MARK_FILESYSTEM: u32 = 0x0000_0100;
    /// Available in upstream Linux v6.15 UAPI headers (NOT v6.14).
    pub const FAN_MARK_MNTNS: u32 = 0x0000_0110;

    // Event masks
    pub const FAN_ACCESS: u64 = 0x0000_0001;
    pub const FAN_MODIFY: u64 = 0x0000_0002;
    pub const FAN_ATTRIB: u64 = 0x0000_0004;
    pub const FAN_CLOSE_WRITE: u64 = 0x0000_0008;
    pub const FAN_CLOSE_NOWRITE: u64 = 0x0000_0010;
    pub const FAN_OPEN: u64 = 0x0000_0020;
    pub const FAN_MOVED_FROM: u64 = 0x0000_0040;
    pub const FAN_MOVED_TO: u64 = 0x0000_0080;
    pub const FAN_CREATE: u64 = 0x0000_0100;
    pub const FAN_DELETE: u64 = 0x0000_0200;
    pub const FAN_DELETE_SELF: u64 = 0x0000_0400;
    pub const FAN_MOVE_SELF: u64 = 0x0000_0800;
    pub const FAN_Q_OVERFLOW: u64 = 0x0000_4000;
    pub const FAN_OPEN_PERM: u64 = 0x0001_0000;
    pub const FAN_ACCESS_PERM: u64 = 0x0002_0000;
    /// Available in upstream Linux v6.14 UAPI headers.
    pub const FAN_PRE_ACCESS: u64 = 0x0010_0000;
    /// Available in upstream Linux v6.15 UAPI headers.
    pub const FAN_MNT_ATTACH: u64 = 0x0100_0000;
    /// Available in upstream Linux v6.15 UAPI headers.
    pub const FAN_MNT_DETACH: u64 = 0x0200_0000;

    /// Events that require FID reporting and CANNOT be used with `FAN_MARK_MOUNT`.
    pub const FID_ONLY_DIRENT_EVENTS: u64 = FAN_CREATE
        | FAN_DELETE
        | FAN_DELETE_SELF
        | FAN_MOVED_FROM
        | FAN_MOVED_TO
        | FAN_MOVE_SELF
        | FAN_ATTRIB;

    /// Permission / pre-content events that block access until responded to.
    pub const PERMISSION_EVENTS: u64 = FAN_OPEN_PERM | FAN_ACCESS_PERM | FAN_PRE_ACCESS;

    /// Mount namespace topology events.
    pub const MOUNT_TOPOLOGY_EVENTS: u64 = FAN_MNT_ATTACH | FAN_MNT_DETACH;

    // fanotify_response values
    pub const FAN_ALLOW: u32 = 0x01;
    pub const FAN_DENY: u32 = 0x02;
}

// ============================================================================
// 1. Strict 3-Group Event Separation & Validation
// ============================================================================

/// The three strictly separated fanotify / monitor event groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventGroupKind {
    /// Group A: mount namespace topology (attach/detach).
    MountTopology,
    /// Group B: ordinary non-blocking FID / dirent change observation.
    OrdinaryFidChanges,
    /// Group C: on-demand placeholder hydration pre-content permission events.
    PlaceholderHydrationPerm,
}

/// Configuration specification for one fanotify group prior to OS initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventGroupSpec {
    pub kind: EventGroupKind,
    pub init_flags: u32,
    pub mark_flags: u32,
    pub event_mask: u64,
}

impl EventGroupSpec {
    /// Canonical Group A specification (requires v6.15+ or backported `FAN_REPORT_MNT`).
    #[inline]
    pub const fn canonical_mount_topology() -> Self {
        Self {
            kind: EventGroupKind::MountTopology,
            init_flags: uapi::FAN_CLASS_NOTIF
                | uapi::FAN_REPORT_MNT
                | uapi::FAN_CLOEXEC
                | uapi::FAN_NONBLOCK,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_MNTNS,
            event_mask: uapi::FAN_MNT_ATTACH | uapi::FAN_MNT_DETACH,
        }
    }

    /// Canonical Group B specification (non-blocking FID/dirent observation).
    #[inline]
    pub const fn canonical_ordinary_fid_changes() -> Self {
        Self {
            kind: EventGroupKind::OrdinaryFidChanges,
            init_flags: uapi::FAN_CLASS_NOTIF
                | uapi::FAN_REPORT_FID
                | uapi::FAN_REPORT_DIR_FID
                | uapi::FAN_REPORT_NAME
                | uapi::FAN_CLOEXEC
                | uapi::FAN_NONBLOCK,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_FILESYSTEM,
            event_mask: uapi::FAN_CREATE
                | uapi::FAN_DELETE
                | uapi::FAN_MOVED_FROM
                | uapi::FAN_MOVED_TO
                | uapi::FAN_ATTRIB
                | uapi::FAN_CLOSE_WRITE
                | uapi::FAN_MODIFY,
        }
    }

    /// Canonical Group C specification (pre-content on-demand placeholder hydration).
    #[inline]
    pub const fn canonical_placeholder_hydration() -> Self {
        Self {
            kind: EventGroupKind::PlaceholderHydrationPerm,
            init_flags: uapi::FAN_CLASS_PRE_CONTENT
                | uapi::FAN_REPORT_FID
                | uapi::FAN_CLOEXEC
                | uapi::FAN_NONBLOCK,
            mark_flags: uapi::FAN_MARK_ADD,
            event_mask: uapi::FAN_PRE_ACCESS,
        }
    }
}

/// Deterministic rejection reasons for invalid fanotify group configurations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventGroupValidationError {
    /// `FAN_MARK_MOUNT` cannot subscribe to FID-only create/move/delete/attrib events.
    MarkMountWithFidDirentEvents,
    /// `FAN_REPORT_MNT` cannot be combined with `FAN_CLASS_CONTENT` or `FAN_CLASS_PRE_CONTENT`.
    ReportMntWithContentOrPreContentClass,
    /// `FAN_REPORT_MNT` cannot be combined with FID / target-FID reporting flags.
    ReportMntWithFidOrTargetFid,
    /// `FAN_REPORT_MNT` cannot subscribe to permission or pre-content events.
    ReportMntWithPermissionEvents,
    /// `MountTopology` group must use `FAN_REPORT_MNT` + `FAN_MARK_MNTNS` + mount events only.
    InvalidMountTopologySpec,
    /// `OrdinaryFidChanges` group must be non-blocking (`FAN_CLASS_NOTIF`) and contain no permission or mount-topology events.
    OrdinaryGroupMustNotBlockOrMixMount,
    /// `PlaceholderHydrationPerm` group must use `FAN_CLASS_PRE_CONTENT` + `FAN_PRE_ACCESS` and must not mix mount topology.
    InvalidHydrationGroupSpec,
}

/// Validate that an `EventGroupSpec` obeys Linux fanotify UAPI incompatibilities
/// and CloudSync's strict 3-group separation contract.
pub const fn validate_event_group(spec: &EventGroupSpec) -> Result<(), EventGroupValidationError> {
    let has_mark_mount = (spec.mark_flags & uapi::FAN_MARK_MOUNT) != 0
        && (spec.mark_flags & uapi::FAN_MARK_MNTNS) != uapi::FAN_MARK_MNTNS;
    let has_report_mnt = (spec.init_flags & uapi::FAN_REPORT_MNT) != 0;
    let has_content_class =
        (spec.init_flags & (uapi::FAN_CLASS_CONTENT | uapi::FAN_CLASS_PRE_CONTENT)) != 0;
    let has_fid_flags = (spec.init_flags
        & (uapi::FAN_REPORT_FID
            | uapi::FAN_REPORT_DIR_FID
            | uapi::FAN_REPORT_NAME
            | uapi::FAN_REPORT_TARGET_FID))
        != 0;
    let has_perm_events = (spec.event_mask & uapi::PERMISSION_EVENTS) != 0;
    let has_fid_dirent_events = (spec.event_mask & uapi::FID_ONLY_DIRENT_EVENTS) != 0;
    let has_mnt_events = (spec.event_mask & uapi::MOUNT_TOPOLOGY_EVENTS) != 0;

    // Kernel UAPI hard incompatibilities (checked regardless of declared group kind).
    if has_mark_mount && has_fid_dirent_events {
        return Err(EventGroupValidationError::MarkMountWithFidDirentEvents);
    }
    if has_report_mnt && has_content_class {
        return Err(EventGroupValidationError::ReportMntWithContentOrPreContentClass);
    }
    if has_report_mnt && has_fid_flags {
        return Err(EventGroupValidationError::ReportMntWithFidOrTargetFid);
    }
    if has_report_mnt && has_perm_events {
        return Err(EventGroupValidationError::ReportMntWithPermissionEvents);
    }

    // Strict 3-group architectural separation.
    match spec.kind {
        EventGroupKind::MountTopology => {
            if !has_report_mnt
                || (spec.mark_flags & uapi::FAN_MARK_MNTNS) != uapi::FAN_MARK_MNTNS
                || !has_mnt_events
                || (spec.event_mask & !uapi::MOUNT_TOPOLOGY_EVENTS) != 0
            {
                return Err(EventGroupValidationError::InvalidMountTopologySpec);
            }
        }
        EventGroupKind::OrdinaryFidChanges => {
            if has_content_class || has_perm_events || has_report_mnt || has_mnt_events {
                return Err(EventGroupValidationError::OrdinaryGroupMustNotBlockOrMixMount);
            }
        }
        EventGroupKind::PlaceholderHydrationPerm => {
            let is_pre_content = (spec.init_flags & uapi::FAN_CLASS_PRE_CONTENT) != 0;
            let has_pre_access = (spec.event_mask & uapi::FAN_PRE_ACCESS) != 0;
            if !is_pre_content || !has_pre_access || has_report_mnt || has_mnt_events {
                return Err(EventGroupValidationError::InvalidHydrationGroupSpec);
            }
        }
    }
    Ok(())
}

// ============================================================================
// 2. Runtime UAPI Capability Probing (NEVER guess by uname)
// ============================================================================

/// Outcome of a concrete runtime kernel/FS syscall probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    Supported,
    /// Raw errno returned by kernel (e.g. `EINVAL=22`, `ENOSYS=38`, `EPERM=1`, `EOPNOTSUPP=95`).
    Unsupported(i32),
    NotProbed,
}

impl ProbeOutcome {
    #[inline]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Supported)
    }
}

/// Runtime-observed Linux kernel + target filesystem capabilities.
/// Populated strictly via runtime syscall probes — NEVER inferred from `uname`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeFanotifyCapabilities {
    /// `FAN_REPORT_MNT` + `FAN_MARK_MNTNS` (v6.15 UAPI or distro backport).
    pub mount_events: ProbeOutcome,
    /// `FAN_CLASS_NOTIF | FAN_REPORT_FID | FAN_REPORT_DIR_FID | FAN_REPORT_NAME`.
    pub fid_change_events: ProbeOutcome,
    /// `FAN_CLASS_PRE_CONTENT` + `FAN_PRE_ACCESS` (v6.14+ UAPI).
    pub pre_access_hydration: ProbeOutcome,
    /// `/proc/self/mounts` pollable + `/proc/self/mountinfo` readable fallback.
    pub proc_mounts_poll_fallback: bool,
    /// Target filesystem actually accepted FID mark probe.
    pub fs_supports_fid: bool,
    /// Target filesystem actually accepted pre-content mark probe.
    pub fs_supports_pre_content: bool,
}

impl Default for RuntimeFanotifyCapabilities {
    fn default() -> Self {
        Self {
            mount_events: ProbeOutcome::NotProbed,
            fid_change_events: ProbeOutcome::NotProbed,
            pre_access_hydration: ProbeOutcome::NotProbed,
            proc_mounts_poll_fallback: false,
            fs_supports_fid: false,
            fs_supports_pre_content: false,
        }
    }
}

/// Selected mount topology observation mechanism based on runtime probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountTopologyMechanism {
    /// Kernel accepted `FAN_REPORT_MNT` + `FAN_MARK_MNTNS`.
    FanotifyMntns,
    /// Kernel rejected `FAN_REPORT_MNT` (e.g. v6.14 without backport); fall back
    /// to polling `/proc/self/mounts` (`POLLPRI|POLLERR`) + re-reading `/proc/self/mountinfo`.
    ProcMountsPollAndMountinfo,
    /// Neither mechanism available — fail closed / HOLD.
    Unavailable,
}

// Ordinary file observation is a wake hint only; it does not intercept file
// reads and must not be used as placeholder hydration or deletion authority.
/// Selected ordinary non-blocking observation for the mini monitor/worker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrdinaryObservationMechanism {
    /// A qualified and actually started ordinary FID notification group.
    FanotifyFid,
    /// Existing ordinary worker's successfully started Linux inotify watcher.
    Inotify,
    /// Existing ordinary worker's configured periodic scan scheduler.
    PeriodicScan,
    /// No ordinary observation mechanism is currently available.
    Unavailable,
}

/// Selected on-demand placeholder hydration mechanism based on runtime probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HydrationMechanism {
    /// Kernel + target FS both proved `FAN_CLASS_PRE_CONTENT` + `FAN_PRE_ACCESS`.
    FanotifyPreAccess,
    /// Unavailable — unhydrated placeholders must fail closed / HOLD.
    Unavailable,
}

impl RuntimeFanotifyCapabilities {
    #[inline]
    pub const fn mount_topology_mechanism(&self) -> MountTopologyMechanism {
        if self.mount_events.is_supported() {
            MountTopologyMechanism::FanotifyMntns
        } else if self.proc_mounts_poll_fallback {
            MountTopologyMechanism::ProcMountsPollAndMountinfo
        } else {
            MountTopologyMechanism::Unavailable
        }
    }

    #[inline]
    pub const fn hydration_mechanism(&self) -> HydrationMechanism {
        if self.pre_access_hydration.is_supported() && self.fs_supports_pre_content {
            HydrationMechanism::FanotifyPreAccess
        } else {
            HydrationMechanism::Unavailable
        }
    }

    #[inline]
    pub const fn ordinary_fid_supported(&self) -> bool {
        self.fid_change_events.is_supported() && self.fs_supports_fid
    }
    /// Describe the actually available ordinary observation mechanism.
    ///
    /// A successful capability probe alone does not prove an active event
    /// group. If the group could not be started (including older kernels),
    /// reuse the ordinary worker's existing inotify watcher, then its
    /// periodic scan scheduler. These readiness arguments describe already
    /// started worker mechanisms; this function never starts a watcher.
    /// This selection is independent of mount topology and hydration.
    #[inline]
    pub const fn ordinary_observation_mechanism(
        &self,
        fanotify_group_active: bool,
        inotify_watcher_active: bool,
        periodic_scan_available: bool,
    ) -> OrdinaryObservationMechanism {
        if self.ordinary_fid_supported() && fanotify_group_active {
            OrdinaryObservationMechanism::FanotifyFid
        } else if inotify_watcher_active {
            OrdinaryObservationMechanism::Inotify
        } else if periodic_scan_available {
            OrdinaryObservationMechanism::PeriodicScan
        } else {
            OrdinaryObservationMechanism::Unavailable
        }
    }
}

/// Static-dispatch capability prober trait (no `dyn`, generic parameter only).
pub trait CapabilityProber {
    fn probe_init_group(&self, spec: &EventGroupSpec) -> ProbeOutcome;
    fn probe_proc_mounts_fallback(&self) -> bool;
    fn probe_fs_fid(&self, mount_point: &str) -> bool;
    fn probe_fs_pre_content(&self, mount_point: &str) -> bool;
}

/// Run all runtime probes through a static `CapabilityProber` implementation.
pub fn probe_runtime_capabilities<P: CapabilityProber>(
    prober: &P,
    mount_point: Option<&str>,
) -> RuntimeFanotifyCapabilities {
    let mount_spec = EventGroupSpec::canonical_mount_topology();
    let fid_spec = EventGroupSpec::canonical_ordinary_fid_changes();
    let pre_spec = EventGroupSpec::canonical_placeholder_hydration();

    let mount_events = prober.probe_init_group(&mount_spec);
    let fid_change_events = prober.probe_init_group(&fid_spec);
    let pre_access_hydration = prober.probe_init_group(&pre_spec);
    let proc_mounts_poll_fallback = prober.probe_proc_mounts_fallback();

    let (fs_supports_fid, fs_supports_pre_content) = match mount_point {
        Some(mp) => (
            fid_change_events.is_supported() && prober.probe_fs_fid(mp),
            pre_access_hydration.is_supported() && prober.probe_fs_pre_content(mp),
        ),
        None => (false, false),
    };

    RuntimeFanotifyCapabilities {
        mount_events,
        fid_change_events,
        pre_access_hydration,
        proc_mounts_poll_fallback,
        fs_supports_fid,
        fs_supports_pre_content,
    }
}

// ============================================================================
// 3. Real `/proc/self/mountinfo` Parser
// ============================================================================

/// One parsed line from Linux `/proc/self/mountinfo`.
///
/// Format per `proc(5)` / `fs/proc_namespace.c::show_mountinfo`:
/// `mount_id parent_id major:minor root mount_point mount_options [optional_fields...] - fs_type mount_source super_options`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MountInfoEntry {
    pub mount_id: u64,
    pub parent_id: u64,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub root: String,
    pub mount_point: String,
    pub mount_options: String,
    pub optional_fields: Vec<String>,
    pub fs_type: String,
    pub mount_source: String,
    pub super_options: String,
    /// 0-based order in `/proc/self/mountinfo` (later entry shadows earlier overlaid mount).
    pub table_order: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MountinfoParseError {
    TooFewFields { line_no: usize },
    InvalidNumber { line_no: usize, field: &'static str },
    InvalidMajorMinor { line_no: usize },
    MissingSeparator { line_no: usize },
    MissingPostSeparatorFields { line_no: usize },
    InvalidOctalEscape { line_no: usize, field: &'static str },
}

/// Unescape kernel `mangle_path` octal escapes (e.g. `\040` -> `' '`, `\011` -> `'\t'`,
/// `\012` -> `'\n'`, `\134` -> `'\\'`).
pub fn unescape_mountinfo_field(
    raw: &str,
    line_no: usize,
    field: &'static str,
) -> Result<String, MountinfoParseError> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 3 >= bytes.len() {
                return Err(MountinfoParseError::InvalidOctalEscape { line_no, field });
            }
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if !(b'0'..=b'3').contains(&d0)
                || !(b'0'..=b'7').contains(&d1)
                || !(b'0'..=b'7').contains(&d2)
            {
                return Err(MountinfoParseError::InvalidOctalEscape { line_no, field });
            }
            let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| MountinfoParseError::InvalidOctalEscape { line_no, field })
}

/// Parsed snapshot of `/proc/self/mountinfo`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MountTable {
    pub entries: Vec<MountInfoEntry>,
}

impl MountTable {
    /// Parse full `/proc/self/mountinfo` text. Fails closed on malformed lines.
    pub fn parse(content: &str) -> Result<Self, MountinfoParseError> {
        let mut entries = Vec::new();
        for (idx, line) in content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let fields: Vec<&str> = trimmed.split(' ').filter(|s| !s.is_empty()).collect();
            if fields.len() < 10 {
                return Err(MountinfoParseError::TooFewFields { line_no });
            }
            let mount_id =
                fields[0]
                    .parse::<u64>()
                    .map_err(|_| MountinfoParseError::InvalidNumber {
                        line_no,
                        field: "mount_id",
                    })?;
            let parent_id =
                fields[1]
                    .parse::<u64>()
                    .map_err(|_| MountinfoParseError::InvalidNumber {
                        line_no,
                        field: "parent_id",
                    })?;
            let (maj_str, min_str) = fields[2]
                .split_once(':')
                .ok_or(MountinfoParseError::InvalidMajorMinor { line_no })?;
            let dev_major = maj_str
                .parse::<u32>()
                .map_err(|_| MountinfoParseError::InvalidMajorMinor { line_no })?;
            let dev_minor = min_str
                .parse::<u32>()
                .map_err(|_| MountinfoParseError::InvalidMajorMinor { line_no })?;

            let root = unescape_mountinfo_field(fields[3], line_no, "root")?;
            let mount_point = unescape_mountinfo_field(fields[4], line_no, "mount_point")?;
            let mount_options = fields[5].to_string();

            let sep_pos = fields[6..]
                .iter()
                .position(|&f| f == "-")
                .map(|p| p + 6)
                .ok_or(MountinfoParseError::MissingSeparator { line_no })?;

            if sep_pos + 3 >= fields.len() {
                return Err(MountinfoParseError::MissingPostSeparatorFields { line_no });
            }

            let optional_fields = fields[6..sep_pos]
                .iter()
                .map(|s| (*s).to_string())
                .collect();
            let fs_type = unescape_mountinfo_field(fields[sep_pos + 1], line_no, "fs_type")?;
            let mount_source =
                unescape_mountinfo_field(fields[sep_pos + 2], line_no, "mount_source")?;
            let super_options = fields[sep_pos + 3..].join(" ");

            entries.push(MountInfoEntry {
                mount_id,
                parent_id,
                dev_major,
                dev_minor,
                root,
                mount_point,
                mount_options,
                optional_fields,
                fs_type,
                mount_source,
                super_options,
                table_order: entries.len(),
            });
        }
        Ok(Self { entries })
    }

    /// Return the active (top-most) mount entry whose `mount_point` exactly matches `path`.
    /// When multiple mounts are overlaid on the same mountpoint, the LAST entry in
    /// `/proc/self/mountinfo` is the active visible mount.
    pub fn active_mount_at_exact_point(&self, path: &str) -> Option<&MountInfoEntry> {
        let normalized = normalize_posix_path(path);
        self.entries
            .iter()
            .rev()
            .find(|e| normalize_posix_path(&e.mount_point) == normalized)
    }

    /// Return the active (top-most, longest path-component prefix) mount covering `path`.
    pub fn active_mount_for_path(&self, path: &str) -> Option<&MountInfoEntry> {
        let target = normalize_posix_path(path);
        let mut best: Option<(&MountInfoEntry, usize)> = None;
        for entry in &self.entries {
            let mp = normalize_posix_path(&entry.mount_point);
            if path_is_under_mount(&target, &mp) {
                let len = mp.len();
                match best {
                    None => best = Some((entry, len)),
                    Some((prev, prev_len)) => {
                        // Longer mountpoint wins; for overlaid identical mountpoints,
                        // later table_order wins.
                        if len > prev_len
                            || (len == prev_len && entry.table_order >= prev.table_order)
                        {
                            best = Some((entry, len));
                        }
                    }
                }
            }
        }
        best.map(|(e, _)| e)
    }
}

fn normalize_posix_path(path: &str) -> String {
    if path == "/" {
        return "/".to_string();
    }
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn path_is_under_mount(path: &str, mount_point: &str) -> bool {
    if mount_point == "/" {
        return path.starts_with('/');
    }
    if path == mount_point {
        return true;
    }
    path.strip_prefix(mount_point)
        .is_some_and(|rest| rest.starts_with('/'))
}

// ============================================================================
// 4. Persistent Workspace Registration vs Active Mount Binding Lifecycle
// ============================================================================

/// Stable identity of a managed unhydrated placeholder object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PlaceholderKey {
    pub ino: u64,
    pub generation: u64,
}

/// Expected persistent identity of a registered workspace's backing volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceVolumeIdentity {
    pub mntns_ino: u64,
    pub fsid: [u32; 2],
    pub fs_type: String,
    pub root_ino: u64,
    pub root_subpath: String,
}

/// Observed identity of a currently mounted volume at a path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedMountIdentity {
    pub mount_id: u64,
    pub mntns_ino: u64,
    pub fsid: [u32; 2],
    pub fs_type: String,
    pub root_ino: u64,
    pub root_subpath: String,
    pub mount_point: String,
}

/// Persistent workspace registration (survives unmounts, worker restarts, monitor restarts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceRegistration {
    pub workspace_id: String,
    pub mount_point: String,
    pub expected_identity: WorkspaceVolumeIdentity,
    /// Verified managed unhydrated placeholder set (only these are subject to fail-closed pre-access).
    pub unhydrated_placeholders: BTreeSet<PlaceholderKey>,
}

/// Ephemeral active binding to a live mount instance (cleared on unmount).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveMountBinding {
    pub mount_id: u64,
    pub mntns_ino: u64,
    pub fsid: [u32; 2],
    pub root_ino: u64,
    pub mount_point: String,
    pub binding_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PauseReason {
    Unmounted,
    MountTopologyUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityMismatchReason {
    MountNamespaceMismatch {
        expected: u64,
        observed: u64,
    },
    FsidMismatch {
        expected: [u32; 2],
        observed: [u32; 2],
    },
    FsTypeMismatch {
        expected: String,
        observed: String,
    },
    RootInodeMismatch {
        expected: u64,
        observed: u64,
    },
    RootSubpathMismatch {
        expected: String,
        observed: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RescanReason {
    VerifiedRemount,
    QueueOverflow,
    WorkerReconnected,
    MonitorRestarted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkspaceLifecycleState {
    Active {
        binding: ActiveMountBinding,
    },
    PausedUnmounted {
        reason: PauseReason,
    },
    HeldIdentityMismatch {
        observed: ObservedMountIdentity,
        mismatch: IdentityMismatchReason,
    },
    RescanRequired {
        binding: ActiveMountBinding,
        reason: RescanReason,
    },
}

impl WorkspaceLifecycleState {
    #[inline]
    pub fn active_binding(&self) -> Option<&ActiveMountBinding> {
        match self {
            Self::Active { binding } | Self::RescanRequired { binding, .. } => Some(binding),
            Self::PausedUnmounted { .. } | Self::HeldIdentityMismatch { .. } => None,
        }
    }
}

/// Verify an observed mount against a persistent workspace's expected identity.
pub fn verify_mount_identity(
    expected: &WorkspaceVolumeIdentity,
    observed: &ObservedMountIdentity,
) -> Result<(), IdentityMismatchReason> {
    if observed.mntns_ino != expected.mntns_ino {
        return Err(IdentityMismatchReason::MountNamespaceMismatch {
            expected: expected.mntns_ino,
            observed: observed.mntns_ino,
        });
    }
    if observed.fsid != expected.fsid {
        return Err(IdentityMismatchReason::FsidMismatch {
            expected: expected.fsid,
            observed: observed.fsid,
        });
    }
    if observed.fs_type != expected.fs_type {
        return Err(IdentityMismatchReason::FsTypeMismatch {
            expected: expected.fs_type.clone(),
            observed: observed.fs_type.clone(),
        });
    }
    if observed.root_ino != expected.root_ino {
        return Err(IdentityMismatchReason::RootInodeMismatch {
            expected: expected.root_ino,
            observed: observed.root_ino,
        });
    }
    if observed.root_subpath != expected.root_subpath {
        return Err(IdentityMismatchReason::RootSubpathMismatch {
            expected: expected.root_subpath.clone(),
            observed: observed.root_subpath.clone(),
        });
    }
    Ok(())
}

// ============================================================================
// 5. Fail-Closed Placeholder Hydration & Bounded FD/Response Draining
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerAvailability {
    Connected,
    Disconnected,
    ShuttingDown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonitorRunState {
    Running,
    ShuttingDown,
    Stopped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileHydrationClass {
    /// Ordinary hydrated file or already-hydrated placeholder: NEVER blocked.
    OrdinaryHydratedFile,
    /// Verified managed unhydrated placeholder: fail-closed when hydration cannot complete.
    UnhydratedPlaceholder(PlaceholderKey),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PermissionDecision {
    Allow,
    DenyFailClosed(FailClosedReason),
}

impl PermissionDecision {
    #[inline]
    pub const fn to_fanotify_response(self) -> u32 {
        match self {
            Self::Allow => uapi::FAN_ALLOW,
            Self::DenyFailClosed(_) => uapi::FAN_DENY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailClosedReason {
    MonitorShuttingDown,
    WorkerUnavailable,
    WorkspaceNotBound,
    HydrationCapabilityUnavailable,
    QueueOverflowed,
    PermissionQueueFull,
    RequestTimedOut,
    HydrationFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PermissionRequest {
    pub event_id: u64,
    pub workspace_id: String,
    pub file_class: FileHydrationClass,
    pub fd_token: u64,
    pub received_at_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPermission {
    pub event_id: u64,
    pub workspace_id: String,
    pub placeholder: PlaceholderKey,
    pub fd_token: u64,
    pub received_at_ms: u64,
}

/// Deterministic actions emitted by the mini monitor state machine for the thin OS
/// adapter and shared sync coordinator to execute.
///
/// Notice: there is intentionally NO `PropagateDelete` variant — mount lifecycle
/// transitions NEVER synthesize file deletions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MonitorAction {
    AttachMarks {
        workspace_id: String,
        mount_id: u64,
        binding_epoch: u64,
    },
    DetachMarksAndDrain {
        workspace_id: String,
        reason: PauseReason,
    },
    TriggerRescan {
        workspace_id: String,
        binding_epoch: u64,
        reason: RescanReason,
    },
    DispatchHydrationToWorker {
        event_id: u64,
        workspace_id: String,
        placeholder: PlaceholderKey,
    },
    RespondPermission {
        event_id: u64,
        fd_token: u64,
        decision: PermissionDecision,
        close_fd: bool,
    },
    EmitNotice(MonitorNotice),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MonitorNotice {
    WorkspacePausedUnmounted {
        workspace_id: String,
    },
    SwappedVolumeRefused {
        workspace_id: String,
        mismatch: IdentityMismatchReason,
    },
    QueueOverflowRescan {
        workspace_id: String,
        group: EventGroupKind,
    },
    PlaceholderDeniedFailClosed {
        workspace_id: String,
        placeholder: PlaceholderKey,
        reason: FailClosedReason,
    },
}

/// Bounded resource policy for the mini monitor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MiniMonitorConfig {
    pub max_pending_permissions: usize,
    pub permission_timeout_ms: u64,
}

impl Default for MiniMonitorConfig {
    fn default() -> Self {
        Self {
            max_pending_permissions: 64,
            permission_timeout_ms: 15_000,
        }
    }
}

/// Pure-Rust Linux mini monitor state machine.
pub struct LinuxMiniMonitorState {
    config: MiniMonitorConfig,
    capabilities: RuntimeFanotifyCapabilities,
    run_state: MonitorRunState,
    worker: WorkerAvailability,
    next_binding_epoch: u64,
    registrations: BTreeMap<String, WorkspaceRegistration>,
    lifecycle: BTreeMap<String, WorkspaceLifecycleState>,
    pending_permissions: VecDeque<PendingPermission>,
    /// Tracks every event FD token currently held open by pending permission requests.
    /// Invariant: persistent mountpoint directory FDs == 0 at all times.
    open_event_fds: BTreeSet<u64>,
}

impl LinuxMiniMonitorState {
    pub fn new(config: MiniMonitorConfig, capabilities: RuntimeFanotifyCapabilities) -> Self {
        Self {
            config,
            capabilities,
            run_state: MonitorRunState::Running,
            worker: WorkerAvailability::Disconnected,
            next_binding_epoch: 1,
            registrations: BTreeMap::new(),
            lifecycle: BTreeMap::new(),
            pending_permissions: VecDeque::new(),
            open_event_fds: BTreeSet::new(),
        }
    }

    #[inline]
    pub const fn capabilities(&self) -> &RuntimeFanotifyCapabilities {
        &self.capabilities
    }

    #[inline]
    pub const fn run_state(&self) -> MonitorRunState {
        self.run_state
    }

    #[inline]
    pub const fn worker_availability(&self) -> WorkerAvailability {
        self.worker
    }

    /// Number of persistent mountpoint directory FDs held by the monitor.
    /// Structurally ALWAYS 0 to prevent `umount` `EBUSY`.
    #[inline]
    pub const fn persistent_mountpoint_dir_fd_count(&self) -> usize {
        0
    }

    /// Number of currently open transient event FDs awaiting permission responses.
    #[inline]
    pub fn open_event_fd_count(&self) -> usize {
        self.open_event_fds.len()
    }

    #[inline]
    pub fn registration(&self, workspace_id: &str) -> Option<&WorkspaceRegistration> {
        self.registrations.get(workspace_id)
    }

    #[inline]
    pub fn lifecycle_state(&self, workspace_id: &str) -> Option<&WorkspaceLifecycleState> {
        self.lifecycle.get(workspace_id)
    }

    /// Register a workspace persistently. Does NOT bind it until a mount is observed
    /// and verified.
    pub fn register_workspace(&mut self, reg: WorkspaceRegistration) {
        let id = reg.workspace_id.clone();
        self.registrations.insert(id.clone(), reg);
        self.lifecycle
            .entry(id)
            .or_insert(WorkspaceLifecycleState::PausedUnmounted {
                reason: PauseReason::Unmounted,
            });
    }

    /// Record that a placeholder has been hydrated (moves it to ordinary hydrated status).
    pub fn mark_placeholder_hydrated(&mut self, workspace_id: &str, key: PlaceholderKey) {
        if let Some(reg) = self.registrations.get_mut(workspace_id) {
            reg.unhydrated_placeholders.remove(&key);
        }
    }

    /// Observe a mount appearing (initial boot or remount) at a workspace's mount point.
    pub fn on_mount_observed(
        &mut self,
        workspace_id: &str,
        observed: ObservedMountIdentity,
        is_remount: bool,
    ) -> Vec<MonitorAction> {
        let mut actions = Vec::new();
        let Some(reg) = self.registrations.get(workspace_id) else {
            return actions;
        };

        if let Err(mismatch) = verify_mount_identity(&reg.expected_identity, &observed) {
            // Wrong-identity swapped volume MUST be refused; clear any stale active binding.
            self.lifecycle.insert(
                workspace_id.to_string(),
                WorkspaceLifecycleState::HeldIdentityMismatch {
                    observed,
                    mismatch: mismatch.clone(),
                },
            );
            actions.extend(
                self.drain_workspace_permissions(workspace_id, FailClosedReason::WorkspaceNotBound),
            );
            actions.push(MonitorAction::EmitNotice(
                MonitorNotice::SwappedVolumeRefused {
                    workspace_id: workspace_id.to_string(),
                    mismatch,
                },
            ));
            return actions;
        }

        let epoch = self.next_binding_epoch;
        self.next_binding_epoch = self.next_binding_epoch.saturating_add(1);

        let binding = ActiveMountBinding {
            mount_id: observed.mount_id,
            mntns_ino: observed.mntns_ino,
            fsid: observed.fsid,
            root_ino: observed.root_ino,
            mount_point: observed.mount_point,
            binding_epoch: epoch,
        };

        actions.push(MonitorAction::AttachMarks {
            workspace_id: workspace_id.to_string(),
            mount_id: binding.mount_id,
            binding_epoch: epoch,
        });

        if is_remount {
            self.lifecycle.insert(
                workspace_id.to_string(),
                WorkspaceLifecycleState::RescanRequired {
                    binding: binding.clone(),
                    reason: RescanReason::VerifiedRemount,
                },
            );
            actions.push(MonitorAction::TriggerRescan {
                workspace_id: workspace_id.to_string(),
                binding_epoch: epoch,
                reason: RescanReason::VerifiedRemount,
            });
        } else {
            self.lifecycle.insert(
                workspace_id.to_string(),
                WorkspaceLifecycleState::Active { binding },
            );
        }

        actions
    }

    /// Handle an unmount event for a workspace.
    /// Clears ONLY the active mount binding and pauses the workspace; NEVER deletes
    /// the persistent registration and NEVER emits file delete propagation.
    pub fn on_unmount_observed(&mut self, workspace_id: &str) -> Vec<MonitorAction> {
        let mut actions = Vec::new();
        if !self.registrations.contains_key(workspace_id) {
            return actions;
        }

        self.lifecycle.insert(
            workspace_id.to_string(),
            WorkspaceLifecycleState::PausedUnmounted {
                reason: PauseReason::Unmounted,
            },
        );
        // Drain any in-flight permission requests immediately so their event FDs are
        // closed and cannot cause EBUSY.
        actions.extend(
            self.drain_workspace_permissions(workspace_id, FailClosedReason::WorkspaceNotBound),
        );
        actions.push(MonitorAction::DetachMarksAndDrain {
            workspace_id: workspace_id.to_string(),
            reason: PauseReason::Unmounted,
        });
        actions.push(MonitorAction::EmitNotice(
            MonitorNotice::WorkspacePausedUnmounted {
                workspace_id: workspace_id.to_string(),
            },
        ));
        actions
    }

    /// Mark rescan completed for a workspace that was in `RescanRequired`.
    pub fn on_rescan_completed(&mut self, workspace_id: &str, binding_epoch: u64) -> bool {
        if let Some(WorkspaceLifecycleState::RescanRequired { binding, .. }) =
            self.lifecycle.get(workspace_id)
        {
            if binding.binding_epoch == binding_epoch {
                let b = binding.clone();
                self.lifecycle.insert(
                    workspace_id.to_string(),
                    WorkspaceLifecycleState::Active { binding: b },
                );
                return true;
            }
        }
        false
    }

    /// Handle `FAN_Q_OVERFLOW` on any event group for a bound workspace.
    /// Triggers rescan and fails closed any pending placeholder permission requests.
    pub fn on_queue_overflow(
        &mut self,
        workspace_id: &str,
        group: EventGroupKind,
    ) -> Vec<MonitorAction> {
        let mut actions = Vec::new();
        actions.extend(
            self.drain_workspace_permissions(workspace_id, FailClosedReason::QueueOverflowed),
        );
        if let Some(binding) = self
            .lifecycle
            .get(workspace_id)
            .and_then(WorkspaceLifecycleState::active_binding)
            .cloned()
        {
            let epoch = binding.binding_epoch;
            self.lifecycle.insert(
                workspace_id.to_string(),
                WorkspaceLifecycleState::RescanRequired {
                    binding,
                    reason: RescanReason::QueueOverflow,
                },
            );
            actions.push(MonitorAction::TriggerRescan {
                workspace_id: workspace_id.to_string(),
                binding_epoch: epoch,
                reason: RescanReason::QueueOverflow,
            });
        }
        actions.push(MonitorAction::EmitNotice(
            MonitorNotice::QueueOverflowRescan {
                workspace_id: workspace_id.to_string(),
                group,
            },
        ));
        actions
    }

    /// Sync worker connected (or reconnected after restart).
    pub fn on_worker_connected(&mut self, trigger_rescan: bool) -> Vec<MonitorAction> {
        self.worker = WorkerAvailability::Connected;
        let mut actions = Vec::new();
        if trigger_rescan {
            let bound_ids: Vec<(String, ActiveMountBinding)> = self
                .lifecycle
                .iter()
                .filter_map(|(id, st)| st.active_binding().map(|b| (id.clone(), b.clone())))
                .collect();
            for (id, binding) in bound_ids {
                let epoch = binding.binding_epoch;
                self.lifecycle.insert(
                    id.clone(),
                    WorkspaceLifecycleState::RescanRequired {
                        binding,
                        reason: RescanReason::WorkerReconnected,
                    },
                );
                actions.push(MonitorAction::TriggerRescan {
                    workspace_id: id,
                    binding_epoch: epoch,
                    reason: RescanReason::WorkerReconnected,
                });
            }
        }
        actions
    }

    /// Sync worker disconnected or exited: monitor stays alive, immediately fails
    /// closed all pending unhydrated placeholder requests so no caller hangs or
    /// reads empty placeholder bytes.
    pub fn on_worker_disconnected(&mut self) -> Vec<MonitorAction> {
        self.worker = WorkerAvailability::Disconnected;
        self.drain_all_permissions(FailClosedReason::WorkerUnavailable)
    }

    /// Mini monitor shutting down: immediately fail-closed & drain all pending
    /// placeholder permissions and close every open event FD.
    pub fn on_monitor_shutdown(&mut self) -> Vec<MonitorAction> {
        self.run_state = MonitorRunState::ShuttingDown;
        let actions = self.drain_all_permissions(FailClosedReason::MonitorShuttingDown);
        self.run_state = MonitorRunState::Stopped;
        actions
    }

    /// Handle an incoming permission event.
    ///
    /// - Ordinary hydrated files are ALWAYS allowed immediately and their FD closed.
    /// - Unhydrated placeholders are fail-closed whenever the monitor, worker,
    ///   mount binding, capability, or bounded queue cannot safely hydrate them.
    pub fn on_permission_request(&mut self, req: PermissionRequest) -> Vec<MonitorAction> {
        let mut actions = Vec::new();

        // Ordinary hydrated files MUST NEVER be blocked or held by the placeholder gate.
        let placeholder_key = match req.file_class {
            FileHydrationClass::OrdinaryHydratedFile => {
                actions.push(MonitorAction::RespondPermission {
                    event_id: req.event_id,
                    fd_token: req.fd_token,
                    decision: PermissionDecision::Allow,
                    close_fd: true,
                });
                return actions;
            }
            FileHydrationClass::UnhydratedPlaceholder(key) => {
                // If already hydrated in the registration set, treat as ordinary hydrated file.
                let still_unhydrated = self
                    .registrations
                    .get(&req.workspace_id)
                    .is_some_and(|r| r.unhydrated_placeholders.contains(&key));
                if !still_unhydrated {
                    actions.push(MonitorAction::RespondPermission {
                        event_id: req.event_id,
                        fd_token: req.fd_token,
                        decision: PermissionDecision::Allow,
                        close_fd: true,
                    });
                    return actions;
                }
                key
            }
        };

        // Check fail-closed preconditions for unhydrated placeholder.
        let deny_reason = if self.run_state != MonitorRunState::Running {
            Some(FailClosedReason::MonitorShuttingDown)
        } else if self.capabilities.hydration_mechanism() != HydrationMechanism::FanotifyPreAccess {
            Some(FailClosedReason::HydrationCapabilityUnavailable)
        } else if self.worker != WorkerAvailability::Connected {
            Some(FailClosedReason::WorkerUnavailable)
        } else if self
            .lifecycle
            .get(&req.workspace_id)
            .and_then(WorkspaceLifecycleState::active_binding)
            .is_none()
        {
            Some(FailClosedReason::WorkspaceNotBound)
        } else if self.pending_permissions.len() >= self.config.max_pending_permissions {
            Some(FailClosedReason::PermissionQueueFull)
        } else {
            None
        };

        if let Some(reason) = deny_reason {
            actions.push(MonitorAction::RespondPermission {
                event_id: req.event_id,
                fd_token: req.fd_token,
                decision: PermissionDecision::DenyFailClosed(reason),
                close_fd: true,
            });
            actions.push(MonitorAction::EmitNotice(
                MonitorNotice::PlaceholderDeniedFailClosed {
                    workspace_id: req.workspace_id,
                    placeholder: placeholder_key,
                    reason,
                },
            ));
            return actions;
        }

        self.open_event_fds.insert(req.fd_token);
        self.pending_permissions.push_back(PendingPermission {
            event_id: req.event_id,
            workspace_id: req.workspace_id.clone(),
            placeholder: placeholder_key,
            fd_token: req.fd_token,
            received_at_ms: req.received_at_ms,
        });
        actions.push(MonitorAction::DispatchHydrationToWorker {
            event_id: req.event_id,
            workspace_id: req.workspace_id,
            placeholder: placeholder_key,
        });
        actions
    }

    /// Complete a pending hydration request from the worker.
    pub fn on_hydration_result(&mut self, event_id: u64, succeeded: bool) -> Vec<MonitorAction> {
        let mut actions = Vec::new();
        let Some(pos) = self
            .pending_permissions
            .iter()
            .position(|p| p.event_id == event_id)
        else {
            return actions;
        };
        let pending = self.pending_permissions.remove(pos).expect("valid index");
        self.open_event_fds.remove(&pending.fd_token);

        if succeeded {
            self.mark_placeholder_hydrated(&pending.workspace_id, pending.placeholder);
            actions.push(MonitorAction::RespondPermission {
                event_id: pending.event_id,
                fd_token: pending.fd_token,
                decision: PermissionDecision::Allow,
                close_fd: true,
            });
        } else {
            let reason = FailClosedReason::HydrationFailed;
            actions.push(MonitorAction::RespondPermission {
                event_id: pending.event_id,
                fd_token: pending.fd_token,
                decision: PermissionDecision::DenyFailClosed(reason),
                close_fd: true,
            });
            actions.push(MonitorAction::EmitNotice(
                MonitorNotice::PlaceholderDeniedFailClosed {
                    workspace_id: pending.workspace_id,
                    placeholder: pending.placeholder,
                    reason,
                },
            ));
        }
        actions
    }

    /// Sweep timed-out pending placeholder permission requests (fail-closed + close FD).
    pub fn tick_timeouts(&mut self, now_ms: u64) -> Vec<MonitorAction> {
        let mut actions = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_permissions.len());
        while let Some(pending) = self.pending_permissions.pop_front() {
            if now_ms.saturating_sub(pending.received_at_ms) >= self.config.permission_timeout_ms {
                self.open_event_fds.remove(&pending.fd_token);
                let reason = FailClosedReason::RequestTimedOut;
                actions.push(MonitorAction::RespondPermission {
                    event_id: pending.event_id,
                    fd_token: pending.fd_token,
                    decision: PermissionDecision::DenyFailClosed(reason),
                    close_fd: true,
                });
                actions.push(MonitorAction::EmitNotice(
                    MonitorNotice::PlaceholderDeniedFailClosed {
                        workspace_id: pending.workspace_id,
                        placeholder: pending.placeholder,
                        reason,
                    },
                ));
            } else {
                remaining.push_back(pending);
            }
        }
        self.pending_permissions = remaining;
        actions
    }

    fn drain_workspace_permissions(
        &mut self,
        workspace_id: &str,
        reason: FailClosedReason,
    ) -> Vec<MonitorAction> {
        let mut actions = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_permissions.len());
        while let Some(pending) = self.pending_permissions.pop_front() {
            if pending.workspace_id == workspace_id {
                self.open_event_fds.remove(&pending.fd_token);
                actions.push(MonitorAction::RespondPermission {
                    event_id: pending.event_id,
                    fd_token: pending.fd_token,
                    decision: PermissionDecision::DenyFailClosed(reason),
                    close_fd: true,
                });
                actions.push(MonitorAction::EmitNotice(
                    MonitorNotice::PlaceholderDeniedFailClosed {
                        workspace_id: pending.workspace_id,
                        placeholder: pending.placeholder,
                        reason,
                    },
                ));
            } else {
                remaining.push_back(pending);
            }
        }
        self.pending_permissions = remaining;
        actions
    }

    fn drain_all_permissions(&mut self, reason: FailClosedReason) -> Vec<MonitorAction> {
        let mut actions = Vec::with_capacity(self.pending_permissions.len() * 2);
        while let Some(pending) = self.pending_permissions.pop_front() {
            self.open_event_fds.remove(&pending.fd_token);
            actions.push(MonitorAction::RespondPermission {
                event_id: pending.event_id,
                fd_token: pending.fd_token,
                decision: PermissionDecision::DenyFailClosed(reason),
                close_fd: true,
            });
            actions.push(MonitorAction::EmitNotice(
                MonitorNotice::PlaceholderDeniedFailClosed {
                    workspace_id: pending.workspace_id,
                    placeholder: pending.placeholder,
                    reason,
                },
            ));
        }
        actions
    }
}

// ============================================================================
// 6. Comprehensive Synthetic Harness Tests (runs on Windows AND Linux)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic capability prober simulating different Linux kernel UAPI matrices
    /// (e.g. v6.14 with `FAN_PRE_ACCESS` but no `FAN_REPORT_MNT`, vs v6.15+ with both).
    struct SyntheticProber {
        has_report_mnt: bool,
        has_fid: bool,
        has_pre_access: bool,
        has_proc_mounts: bool,
        fs_fid: bool,
        fs_pre_content: bool,
    }

    impl CapabilityProber for SyntheticProber {
        fn probe_init_group(&self, spec: &EventGroupSpec) -> ProbeOutcome {
            if validate_event_group(spec).is_err() {
                return ProbeOutcome::Unsupported(22); // EINVAL
            }
            match spec.kind {
                EventGroupKind::MountTopology => {
                    if self.has_report_mnt {
                        ProbeOutcome::Supported
                    } else {
                        ProbeOutcome::Unsupported(22) // EINVAL on v6.14 without backport
                    }
                }
                EventGroupKind::OrdinaryFidChanges => {
                    if self.has_fid {
                        ProbeOutcome::Supported
                    } else {
                        ProbeOutcome::Unsupported(22)
                    }
                }
                EventGroupKind::PlaceholderHydrationPerm => {
                    if self.has_pre_access {
                        ProbeOutcome::Supported
                    } else {
                        ProbeOutcome::Unsupported(22)
                    }
                }
            }
        }

        fn probe_proc_mounts_fallback(&self) -> bool {
            self.has_proc_mounts
        }

        fn probe_fs_fid(&self, _mount_point: &str) -> bool {
            self.fs_fid
        }

        fn probe_fs_pre_content(&self, _mount_point: &str) -> bool {
            self.fs_pre_content
        }
    }

    /// Synthetic kernel mount-FD table to contrast clean unmount (0 held FDs)
    /// against intentional held-FD `EBUSY`.
    struct SyntheticMountKernel {
        mounted: BTreeMap<String, ObservedMountIdentity>,
        held_fds_by_mount: BTreeMap<String, BTreeSet<u64>>,
        next_fd: u64,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum UmountResult {
        Ok,
        Ebusy,
        NotMounted,
    }

    impl SyntheticMountKernel {
        fn new() -> Self {
            Self {
                mounted: BTreeMap::new(),
                held_fds_by_mount: BTreeMap::new(),
                next_fd: 100,
            }
        }

        fn mount(&mut self, obs: ObservedMountIdentity) {
            self.mounted.insert(obs.mount_point.clone(), obs);
        }

        fn open_fd(&mut self, mount_point: &str) -> u64 {
            let fd = self.next_fd;
            self.next_fd += 1;
            self.held_fds_by_mount
                .entry(mount_point.to_string())
                .or_default()
                .insert(fd);
            fd
        }

        fn close_fd(&mut self, mount_point: &str, fd: u64) {
            if let Some(set) = self.held_fds_by_mount.get_mut(mount_point) {
                set.remove(&fd);
            }
        }

        fn umount(&mut self, mount_point: &str) -> UmountResult {
            if !self.mounted.contains_key(mount_point) {
                return UmountResult::NotMounted;
            }
            let open_count = self
                .held_fds_by_mount
                .get(mount_point)
                .map_or(0, BTreeSet::len);
            if open_count > 0 {
                return UmountResult::Ebusy;
            }
            self.mounted.remove(mount_point);
            UmountResult::Ok
        }
    }

    fn sample_identity() -> WorkspaceVolumeIdentity {
        WorkspaceVolumeIdentity {
            mntns_ino: 4026531840,
            fsid: [0x1122_3344, 0x5566_7788],
            fs_type: "ext4".to_string(),
            root_ino: 2,
            root_subpath: "/".to_string(),
        }
    }

    fn sample_observed(mount_id: u64) -> ObservedMountIdentity {
        ObservedMountIdentity {
            mount_id,
            mntns_ino: 4026531840,
            fsid: [0x1122_3344, 0x5566_7788],
            fs_type: "ext4".to_string(),
            root_ino: 2,
            root_subpath: "/".to_string(),
            mount_point: "/mnt/cloudsync/ws1".to_string(),
        }
    }

    fn sample_registration() -> WorkspaceRegistration {
        let mut placeholders = BTreeSet::new();
        placeholders.insert(PlaceholderKey {
            ino: 5001,
            generation: 1,
        });
        placeholders.insert(PlaceholderKey {
            ino: 5002,
            generation: 7,
        });
        WorkspaceRegistration {
            workspace_id: "ws1".to_string(),
            mount_point: "/mnt/cloudsync/ws1".to_string(),
            expected_identity: sample_identity(),
            unhydrated_placeholders: placeholders,
        }
    }

    fn full_caps() -> RuntimeFanotifyCapabilities {
        let prober = SyntheticProber {
            has_report_mnt: true,
            has_fid: true,
            has_pre_access: true,
            has_proc_mounts: true,
            fs_fid: true,
            fs_pre_content: true,
        };
        probe_runtime_capabilities(&prober, Some("/mnt/cloudsync/ws1"))
    }

    #[test]
    fn event_group_validation_enforces_strict_separation_and_uapi_rules() {
        assert_eq!(
            validate_event_group(&EventGroupSpec::canonical_mount_topology()),
            Ok(())
        );
        assert_eq!(
            validate_event_group(&EventGroupSpec::canonical_ordinary_fid_changes()),
            Ok(())
        );
        assert_eq!(
            validate_event_group(&EventGroupSpec::canonical_placeholder_hydration()),
            Ok(())
        );

        // Refuse FAN_MARK_MOUNT + FID create/move/attrib
        let bad_mark_mount = EventGroupSpec {
            kind: EventGroupKind::OrdinaryFidChanges,
            init_flags: uapi::FAN_CLASS_NOTIF | uapi::FAN_REPORT_DFID_NAME,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_MOUNT,
            event_mask: uapi::FAN_CREATE | uapi::FAN_MOVED_TO | uapi::FAN_ATTRIB,
        };
        assert_eq!(
            validate_event_group(&bad_mark_mount),
            Err(EventGroupValidationError::MarkMountWithFidDirentEvents)
        );

        // Refuse FAN_REPORT_MNT + FAN_CLASS_PRE_CONTENT
        let bad_mnt_pre = EventGroupSpec {
            kind: EventGroupKind::MountTopology,
            init_flags: uapi::FAN_CLASS_PRE_CONTENT | uapi::FAN_REPORT_MNT,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_MNTNS,
            event_mask: uapi::FAN_MNT_ATTACH,
        };
        assert_eq!(
            validate_event_group(&bad_mnt_pre),
            Err(EventGroupValidationError::ReportMntWithContentOrPreContentClass)
        );

        // Refuse FAN_REPORT_MNT + FAN_REPORT_TARGET_FID
        let bad_mnt_target_fid = EventGroupSpec {
            kind: EventGroupKind::MountTopology,
            init_flags: uapi::FAN_CLASS_NOTIF | uapi::FAN_REPORT_MNT | uapi::FAN_REPORT_TARGET_FID,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_MNTNS,
            event_mask: uapi::FAN_MNT_ATTACH,
        };
        assert_eq!(
            validate_event_group(&bad_mnt_target_fid),
            Err(EventGroupValidationError::ReportMntWithFidOrTargetFid)
        );

        // Refuse FAN_REPORT_MNT + permission events
        let bad_mnt_perm = EventGroupSpec {
            kind: EventGroupKind::MountTopology,
            init_flags: uapi::FAN_CLASS_NOTIF | uapi::FAN_REPORT_MNT,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_MNTNS,
            event_mask: uapi::FAN_MNT_ATTACH | uapi::FAN_PRE_ACCESS,
        };
        assert_eq!(
            validate_event_group(&bad_mnt_perm),
            Err(EventGroupValidationError::ReportMntWithPermissionEvents)
        );

        // Refuse ordinary FID group sneaking in FAN_OPEN_PERM
        let bad_ordinary_perm = EventGroupSpec {
            kind: EventGroupKind::OrdinaryFidChanges,
            init_flags: uapi::FAN_CLASS_NOTIF | uapi::FAN_REPORT_DFID_NAME,
            mark_flags: uapi::FAN_MARK_ADD | uapi::FAN_MARK_FILESYSTEM,
            event_mask: uapi::FAN_OPEN_PERM,
        };
        assert_eq!(
            validate_event_group(&bad_ordinary_perm),
            Err(EventGroupValidationError::OrdinaryGroupMustNotBlockOrMixMount)
        );
    }

    #[test]
    fn ordinary_observation_legacy_kernel_uses_existing_worker_fallbacks() {
        let caps = RuntimeFanotifyCapabilities {
            fid_change_events: ProbeOutcome::Unsupported(38),
            ..RuntimeFanotifyCapabilities::default()
        };
        assert_eq!(
            caps.ordinary_observation_mechanism(false, true, true),
            OrdinaryObservationMechanism::Inotify,
        );
        assert_eq!(
            caps.ordinary_observation_mechanism(false, false, true),
            OrdinaryObservationMechanism::PeriodicScan,
        );
        assert_eq!(
            caps.ordinary_observation_mechanism(false, false, false),
            OrdinaryObservationMechanism::Unavailable,
        );
    }

    #[test]
    fn ordinary_observation_requires_active_group_and_accepted_filesystem() {
        let caps = RuntimeFanotifyCapabilities {
            fid_change_events: ProbeOutcome::Supported,
            fs_supports_fid: true,
            ..RuntimeFanotifyCapabilities::default()
        };
        assert_eq!(
            caps.ordinary_observation_mechanism(true, true, true),
            OrdinaryObservationMechanism::FanotifyFid,
        );
        assert_eq!(
            caps.ordinary_observation_mechanism(false, true, true),
            OrdinaryObservationMechanism::Inotify,
        );
        let rejected_fs = RuntimeFanotifyCapabilities {
            fs_supports_fid: false,
            ..caps
        };
        assert_eq!(
            rejected_fs.ordinary_observation_mechanism(true, true, true),
            OrdinaryObservationMechanism::Inotify,
        );
    }

    #[test]
    fn runtime_capability_probe_distinguishes_v614_from_v615_without_uname() {
        // Simulated Linux v6.14 upstream: FAN_PRE_ACCESS works, FAN_REPORT_MNT returns EINVAL.
        let v614 = SyntheticProber {
            has_report_mnt: false,
            has_fid: true,
            has_pre_access: true,
            has_proc_mounts: true,
            fs_fid: true,
            fs_pre_content: true,
        };
        let caps614 = probe_runtime_capabilities(&v614, Some("/mnt/cloudsync/ws1"));
        assert_eq!(caps614.mount_events, ProbeOutcome::Unsupported(22));
        assert_eq!(
            caps614.mount_topology_mechanism(),
            MountTopologyMechanism::ProcMountsPollAndMountinfo
        );
        assert_eq!(
            caps614.hydration_mechanism(),
            HydrationMechanism::FanotifyPreAccess
        );

        // Simulated Linux v6.15+ (or backported distro): both FAN_REPORT_MNT and FAN_PRE_ACCESS work.
        let v615 = SyntheticProber {
            has_report_mnt: true,
            has_fid: true,
            has_pre_access: true,
            has_proc_mounts: true,
            fs_fid: true,
            fs_pre_content: true,
        };
        let caps615 = probe_runtime_capabilities(&v615, Some("/mnt/cloudsync/ws1"));
        assert_eq!(
            caps615.mount_topology_mechanism(),
            MountTopologyMechanism::FanotifyMntns
        );
        assert_eq!(
            caps615.hydration_mechanism(),
            HydrationMechanism::FanotifyPreAccess
        );

        // FS without pre-content support -> hydration MUST be Unavailable even if kernel supports it.
        let no_fs_pre = SyntheticProber {
            has_report_mnt: true,
            has_fid: true,
            has_pre_access: true,
            has_proc_mounts: true,
            fs_fid: true,
            fs_pre_content: false,
        };
        let caps_no_fs = probe_runtime_capabilities(&no_fs_pre, Some("/mnt/cloudsync/ws1"));
        assert_eq!(
            caps_no_fs.hydration_mechanism(),
            HydrationMechanism::Unavailable
        );
    }

    #[test]
    fn normal_mount_and_unmount_while_monitor_active_with_held_fd_ebusy_contrast() {
        let mut kernel = SyntheticMountKernel::new();
        let mut monitor = LinuxMiniMonitorState::new(MiniMonitorConfig::default(), full_caps());
        monitor.register_workspace(sample_registration());

        // Mount and bind
        let obs1 = sample_observed(41);
        kernel.mount(obs1.clone());
        let bind_actions = monitor.on_mount_observed("ws1", obs1, false);
        assert!(bind_actions
            .iter()
            .any(|a| matches!(a, MonitorAction::AttachMarks { workspace_id, mount_id: 41, .. } if workspace_id == "ws1")));
        assert_eq!(monitor.persistent_mountpoint_dir_fd_count(), 0);
        assert_eq!(monitor.open_event_fd_count(), 0);

        // Normal unmount while monitor is active MUST succeed (no EBUSY!)
        assert_eq!(kernel.umount("/mnt/cloudsync/ws1"), UmountResult::Ok);
        let umount_actions = monitor.on_unmount_observed("ws1");
        assert!(umount_actions.iter().any(|a| matches!(
            a,
            MonitorAction::DetachMarksAndDrain {
                workspace_id,
                reason: PauseReason::Unmounted
            } if workspace_id == "ws1"
        )));
        // Persistent registration is preserved; active binding is cleared; NO deletes propagated.
        assert!(monitor.registration("ws1").is_some());
        assert_eq!(
            monitor.lifecycle_state("ws1"),
            Some(&WorkspaceLifecycleState::PausedUnmounted {
                reason: PauseReason::Unmounted
            })
        );
        assert!(monitor
            .lifecycle_state("ws1")
            .unwrap()
            .active_binding()
            .is_none());

        // Remount with fresh mount_id -> verified rebind + rescan
        let obs2 = sample_observed(42);
        kernel.mount(obs2.clone());
        let remount_actions = monitor.on_mount_observed("ws1", obs2, true);
        assert!(remount_actions.iter().any(|a| matches!(
            a,
            MonitorAction::TriggerRescan {
                workspace_id,
                reason: RescanReason::VerifiedRemount,
                ..
            } if workspace_id == "ws1"
        )));

        // Intentional held-FD EBUSY contrast: external caller holds an open FD on the mount.
        let held_fd = kernel.open_fd("/mnt/cloudsync/ws1");
        assert_eq!(kernel.umount("/mnt/cloudsync/ws1"), UmountResult::Ebusy);
        // Once the held FD is closed, normal unmount succeeds cleanly without force/lazy unmount.
        kernel.close_fd("/mnt/cloudsync/ws1", held_fd);
        assert_eq!(kernel.umount("/mnt/cloudsync/ws1"), UmountResult::Ok);
    }

    #[test]
    fn swapped_volume_remount_wrong_identity_is_refused() {
        let mut monitor = LinuxMiniMonitorState::new(MiniMonitorConfig::default(), full_caps());
        monitor.register_workspace(sample_registration());
        monitor.on_mount_observed("ws1", sample_observed(10), false);
        monitor.on_unmount_observed("ws1");

        // Swapped volume: same mount_point, different fsid!
        let mut swapped = sample_observed(11);
        swapped.fsid = [0xdead_beef, 0x0bad_f00d];
        let actions = monitor.on_mount_observed("ws1", swapped, true);

        assert!(!actions
            .iter()
            .any(|a| matches!(a, MonitorAction::AttachMarks { .. })));
        assert!(!actions
            .iter()
            .any(|a| matches!(a, MonitorAction::TriggerRescan { .. })));
        assert!(actions.iter().any(|a| matches!(
            a,
            MonitorAction::EmitNotice(MonitorNotice::SwappedVolumeRefused {
                workspace_id,
                mismatch: IdentityMismatchReason::FsidMismatch { .. }
            }) if workspace_id == "ws1"
        )));
        assert!(matches!(
            monitor.lifecycle_state("ws1"),
            Some(WorkspaceLifecycleState::HeldIdentityMismatch {
                mismatch: IdentityMismatchReason::FsidMismatch { .. },
                ..
            })
        ));

        // Swapped volume with wrong root_ino also refused.
        let mut wrong_root = sample_observed(12);
        wrong_root.root_ino = 999_999;
        let actions2 = monitor.on_mount_observed("ws1", wrong_root, true);
        assert!(actions2.iter().any(|a| matches!(
            a,
            MonitorAction::EmitNotice(MonitorNotice::SwappedVolumeRefused {
                mismatch: IdentityMismatchReason::RootInodeMismatch { .. },
                ..
            })
        )));
    }

    #[test]
    fn worker_and_monitor_restart_recovery_and_fail_closed_placeholder() {
        let mut monitor = LinuxMiniMonitorState::new(MiniMonitorConfig::default(), full_caps());
        monitor.register_workspace(sample_registration());
        monitor.on_mount_observed("ws1", sample_observed(50), false);

        let ph = PlaceholderKey {
            ino: 5001,
            generation: 1,
        };

        // Worker NOT connected yet -> unhydrated placeholder MUST fail closed immediately.
        let deny_actions = monitor.on_permission_request(PermissionRequest {
            event_id: 1,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph),
            fd_token: 7001,
            received_at_ms: 1_000,
        });
        assert_eq!(monitor.open_event_fd_count(), 0);
        assert!(deny_actions.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 1,
                fd_token: 7001,
                decision: PermissionDecision::DenyFailClosed(FailClosedReason::WorkerUnavailable),
                close_fd: true,
            }
        )));

        // Worker connects -> hydration request dispatched and tracked.
        let _ = monitor.on_worker_connected(false);
        let dispatch = monitor.on_permission_request(PermissionRequest {
            event_id: 2,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph),
            fd_token: 7002,
            received_at_ms: 2_000,
        });
        assert_eq!(monitor.open_event_fd_count(), 1);
        assert!(dispatch.iter().any(|a| matches!(
            a,
            MonitorAction::DispatchHydrationToWorker {
                event_id: 2,
                placeholder,
                ..
            } if *placeholder == ph
        )));

        // Worker crashes/disconnects mid-hydration -> pending placeholder fails closed + FD closed.
        let crash_actions = monitor.on_worker_disconnected();
        assert_eq!(monitor.open_event_fd_count(), 0);
        assert!(crash_actions.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 2,
                fd_token: 7002,
                decision: PermissionDecision::DenyFailClosed(FailClosedReason::WorkerUnavailable),
                close_fd: true,
            }
        )));

        // Worker reconnects -> triggers rescan to reconcile missed state.
        let reconnect_actions = monitor.on_worker_connected(true);
        assert!(reconnect_actions.iter().any(|a| matches!(
            a,
            MonitorAction::TriggerRescan {
                workspace_id,
                reason: RescanReason::WorkerReconnected,
                ..
            } if workspace_id == "ws1"
        )));

        // Monitor shutdown drains any pending placeholder fail-closed + closes FDs.
        let _ = monitor.on_permission_request(PermissionRequest {
            event_id: 3,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph),
            fd_token: 7003,
            received_at_ms: 3_000,
        });
        assert_eq!(monitor.open_event_fd_count(), 1);
        let shutdown_actions = monitor.on_monitor_shutdown();
        assert_eq!(monitor.run_state(), MonitorRunState::Stopped);
        assert_eq!(monitor.open_event_fd_count(), 0);
        assert!(shutdown_actions.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 3,
                fd_token: 7003,
                decision: PermissionDecision::DenyFailClosed(FailClosedReason::MonitorShuttingDown),
                close_fd: true,
            }
        )));
    }

    #[test]
    fn permission_request_timeout_fails_closed_and_hydration_success_promotes_to_hydrated() {
        let cfg = MiniMonitorConfig {
            max_pending_permissions: 4,
            permission_timeout_ms: 5_000,
        };
        let mut monitor = LinuxMiniMonitorState::new(cfg, full_caps());
        monitor.register_workspace(sample_registration());
        monitor.on_mount_observed("ws1", sample_observed(60), false);
        monitor.on_worker_connected(false);

        let ph1 = PlaceholderKey {
            ino: 5001,
            generation: 1,
        };
        let ph2 = PlaceholderKey {
            ino: 5002,
            generation: 7,
        };

        // Request 1 times out at t=6000
        let _ = monitor.on_permission_request(PermissionRequest {
            event_id: 10,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph1),
            fd_token: 8010,
            received_at_ms: 1_000,
        });
        // Request 2 arrives at t=4000 (not timed out at t=6000)
        let _ = monitor.on_permission_request(PermissionRequest {
            event_id: 11,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph2),
            fd_token: 8011,
            received_at_ms: 4_000,
        });
        assert_eq!(monitor.open_event_fd_count(), 2);

        let timeout_actions = monitor.tick_timeouts(6_000);
        assert_eq!(monitor.open_event_fd_count(), 1);
        assert!(timeout_actions.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 10,
                fd_token: 8010,
                decision: PermissionDecision::DenyFailClosed(FailClosedReason::RequestTimedOut),
                close_fd: true,
            }
        )));

        // Request 2 succeeds -> Allowed + promoted to hydrated!
        let ok_actions = monitor.on_hydration_result(11, true);
        assert_eq!(monitor.open_event_fd_count(), 0);
        assert!(ok_actions.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 11,
                fd_token: 8011,
                decision: PermissionDecision::Allow,
                close_fd: true,
            }
        )));
        assert!(!monitor
            .registration("ws1")
            .unwrap()
            .unhydrated_placeholders
            .contains(&ph2));
    }

    #[test]
    fn queue_overflow_triggers_rescan_and_fails_closed_pending_placeholders() {
        let mut monitor = LinuxMiniMonitorState::new(MiniMonitorConfig::default(), full_caps());
        monitor.register_workspace(sample_registration());
        monitor.on_mount_observed("ws1", sample_observed(70), false);
        monitor.on_worker_connected(false);

        let ph = PlaceholderKey {
            ino: 5001,
            generation: 1,
        };
        let _ = monitor.on_permission_request(PermissionRequest {
            event_id: 20,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph),
            fd_token: 9020,
            received_at_ms: 100,
        });
        assert_eq!(monitor.open_event_fd_count(), 1);

        let overflow_actions = monitor.on_queue_overflow("ws1", EventGroupKind::OrdinaryFidChanges);
        assert_eq!(monitor.open_event_fd_count(), 0);
        assert!(overflow_actions.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 20,
                decision: PermissionDecision::DenyFailClosed(FailClosedReason::QueueOverflowed),
                close_fd: true,
                ..
            }
        )));
        assert!(overflow_actions.iter().any(|a| matches!(
            a,
            MonitorAction::TriggerRescan {
                workspace_id,
                reason: RescanReason::QueueOverflow,
                ..
            } if workspace_id == "ws1"
        )));
        assert!(matches!(
            monitor.lifecycle_state("ws1"),
            Some(WorkspaceLifecycleState::RescanRequired {
                reason: RescanReason::QueueOverflow,
                ..
            })
        ));
    }

    #[test]
    fn ordinary_hydrated_files_are_never_blocked_even_on_disconnect_or_shutdown() {
        let mut monitor = LinuxMiniMonitorState::new(MiniMonitorConfig::default(), full_caps());
        monitor.register_workspace(sample_registration());
        monitor.on_mount_observed("ws1", sample_observed(80), false);
        // Worker disconnected AND monitor shutting down
        monitor.on_worker_disconnected();
        monitor.on_monitor_shutdown();

        let actions = monitor.on_permission_request(PermissionRequest {
            event_id: 99,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::OrdinaryHydratedFile,
            fd_token: 9999,
            received_at_ms: 500,
        });
        assert_eq!(monitor.open_event_fd_count(), 0);
        assert_eq!(
            actions,
            vec![MonitorAction::RespondPermission {
                event_id: 99,
                fd_token: 9999,
                decision: PermissionDecision::Allow,
                close_fd: true,
            }]
        );
    }

    #[test]
    fn parse_real_proc_self_mountinfo_escaped_spaces_bind_and_overlaid_mounts() {
        let sample = "\
22 1 259:2 / / rw,relatime shared:1 - ext4 /dev/nvme0n1p2 rw,errors=remount-ro
105 22 8:17 / /mnt/My\\040Cloud\\040Drive rw,relatime shared:42 master:7 - ext4 /dev/sdb1 rw
106 22 8:17 /sub/dir\\040with\\011tab /mnt/bind\\040ws rw,relatime shared:42 - ext4 /dev/sdb1 rw
210 22 0:55 / /mnt/overlaid rw,relatime - tmpfs tmpfs rw,size=64m
211 210 8:33 / /mnt/overlaid rw,relatime shared:99 - btrfs /dev/sdc1 rw,compress=zstd:3
";
        let table = MountTable::parse(sample).expect("valid mountinfo");
        assert_eq!(table.entries.len(), 5);

        // Escaped spaces in mountpoint
        let spaced = table
            .active_mount_at_exact_point("/mnt/My Cloud Drive")
            .expect("escaped space mount");
        assert_eq!(spaced.mount_id, 105);
        assert_eq!(spaced.dev_major, 8);
        assert_eq!(spaced.dev_minor, 17);
        assert_eq!(spaced.optional_fields, vec!["shared:42", "master:7"]);
        assert_eq!(spaced.fs_type, "ext4");
        assert_eq!(spaced.mount_source, "/dev/sdb1");

        // Bind mount with escaped space and tab in root subpath
        let bind = table
            .active_mount_at_exact_point("/mnt/bind ws")
            .expect("bind mount");
        assert_eq!(bind.mount_id, 106);
        assert_eq!(bind.root, "/sub/dir with\ttab");

        // Overlaid mount: later entry (mount_id 211, btrfs) shadows earlier (mount_id 210, tmpfs)
        let overlaid = table
            .active_mount_at_exact_point("/mnt/overlaid")
            .expect("overlaid mount");
        assert_eq!(overlaid.mount_id, 211);
        assert_eq!(overlaid.fs_type, "btrfs");

        // Longest-prefix resolution under overlaid mount
        let nested = table
            .active_mount_for_path("/mnt/overlaid/docs/file.bin")
            .expect("nested path");
        assert_eq!(nested.mount_id, 211);

        // Malformed line fails closed
        let bad = "22 1 259:2 / / rw no_separator ext4 /dev/sda1 rw\n";
        assert_eq!(
            MountTable::parse(bad),
            Err(MountinfoParseError::MissingSeparator { line_no: 1 })
        );
    }

    #[test]
    fn bounded_permission_queue_overflow_denies_new_placeholder_and_closes_fd() {
        let cfg = MiniMonitorConfig {
            max_pending_permissions: 1,
            permission_timeout_ms: 10_000,
        };
        let mut monitor = LinuxMiniMonitorState::new(cfg, full_caps());
        monitor.register_workspace(sample_registration());
        monitor.on_mount_observed("ws1", sample_observed(90), false);
        monitor.on_worker_connected(false);

        let ph1 = PlaceholderKey {
            ino: 5001,
            generation: 1,
        };
        let ph2 = PlaceholderKey {
            ino: 5002,
            generation: 7,
        };

        let a1 = monitor.on_permission_request(PermissionRequest {
            event_id: 100,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph1),
            fd_token: 10_001,
            received_at_ms: 1_000,
        });
        assert!(a1.iter().any(|a| matches!(
            a,
            MonitorAction::DispatchHydrationToWorker { event_id: 100, .. }
        )));
        assert_eq!(monitor.open_event_fd_count(), 1);

        // Second concurrent request exceeds max_pending_permissions=1 -> fail-closed immediately + close FD
        let a2 = monitor.on_permission_request(PermissionRequest {
            event_id: 101,
            workspace_id: "ws1".to_string(),
            file_class: FileHydrationClass::UnhydratedPlaceholder(ph2),
            fd_token: 10_002,
            received_at_ms: 1_001,
        });
        assert_eq!(monitor.open_event_fd_count(), 1);
        assert!(a2.iter().any(|a| matches!(
            a,
            MonitorAction::RespondPermission {
                event_id: 101,
                fd_token: 10_002,
                decision: PermissionDecision::DenyFailClosed(FailClosedReason::PermissionQueueFull),
                close_fd: true,
            }
        )));
    }
}
