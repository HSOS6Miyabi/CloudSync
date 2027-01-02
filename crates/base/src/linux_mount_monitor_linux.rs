//! Thin Linux OS adapter for the mini monitor (`OUT-23`).
//!
//! Compiled ONLY on `#[cfg(target_os = "linux")]`. Contains zero policy
//! duplication: all lifecycle transitions, event-group validation, mountinfo
//! parsing, and fail-closed placeholder decisions live in `linux_mount_monitor.rs`.
//!
//! Constraints:
//! - No kernel module, no systemd mutation, no global kernel sysctl changes.
//! - Never uses force/lazy unmount (`MNT_FORCE` / `MNT_DETACH`).
//! - Never holds a persistent directory FD on any mountpoint.
//! - Always closes event FDs immediately after writing `fanotify_response`.

use std::ffi::CString;
use std::io;
use std::os::unix::io::RawFd;

use super::{
    uapi, validate_event_group, CapabilityProber, EventGroupSpec, MountTable, PermissionDecision,
    ProbeOutcome,
};

#[repr(C)]
struct FanotifyResponse {
    fd: i32,
    response: u32,
}

/// Thin runtime UAPI capability prober backed by real Linux `fanotify_init` /
/// `fanotify_mark` syscalls and `/proc/self/mounts` checks.
#[derive(Clone, Copy, Debug, Default)]
pub struct LinuxRuntimeProber;

impl LinuxRuntimeProber {
    #[inline]
    fn last_errno() -> i32 {
        io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EINVAL)
    }

    fn probe_mark_on_path(spec: &EventGroupSpec, mount_point: &str) -> bool {
        if validate_event_group(spec).is_err() {
            return false;
        }
        let Ok(c_path) = CString::new(mount_point) else {
            return false;
        };
        // SAFETY: standard Linux fanotify_init / fanotify_mark FFI; fd is closed before returning.
        unsafe {
            let fan_fd = libc::fanotify_init(
                spec.init_flags,
                (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as libc::c_uint,
            );
            if fan_fd < 0 {
                return false;
            }
            let rc = libc::fanotify_mark(
                fan_fd,
                spec.mark_flags,
                spec.event_mask,
                libc::AT_FDCWD,
                c_path.as_ptr(),
            );
            if rc == 0 {
                // Immediately remove probe mark so no state or reference remains.
                let remove_flags = (spec.mark_flags & !uapi::FAN_MARK_ADD) | uapi::FAN_MARK_REMOVE;
                let _ = libc::fanotify_mark(
                    fan_fd,
                    remove_flags,
                    spec.event_mask,
                    libc::AT_FDCWD,
                    c_path.as_ptr(),
                );
            }
            let _ = libc::close(fan_fd);
            rc == 0
        }
    }
}

impl CapabilityProber for LinuxRuntimeProber {
    fn probe_init_group(&self, spec: &EventGroupSpec) -> ProbeOutcome {
        if validate_event_group(spec).is_err() {
            return ProbeOutcome::Unsupported(libc::EINVAL);
        }
        // SAFETY: fanotify_init returns a new fd or -1 with errno; closed immediately on success.
        unsafe {
            let fd = libc::fanotify_init(
                spec.init_flags,
                (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as libc::c_uint,
            );
            if fd >= 0 {
                let _ = libc::close(fd);
                ProbeOutcome::Supported
            } else {
                ProbeOutcome::Unsupported(Self::last_errno())
            }
        }
    }

    fn probe_proc_mounts_fallback(&self) -> bool {
        std::fs::File::open("/proc/self/mounts").is_ok()
            && std::fs::File::open("/proc/self/mountinfo").is_ok()
    }

    fn probe_fs_fid(&self, mount_point: &str) -> bool {
        Self::probe_mark_on_path(
            &EventGroupSpec::canonical_ordinary_fid_changes(),
            mount_point,
        )
    }

    fn probe_fs_pre_content(&self, mount_point: &str) -> bool {
        Self::probe_mark_on_path(
            &EventGroupSpec::canonical_placeholder_hydration(),
            mount_point,
        )
    }
}

/// Read and parse `/proc/self/mountinfo` using the shared pure-Rust parser.
pub fn read_proc_mountinfo() -> io::Result<MountTable> {
    let raw = std::fs::read_to_string("/proc/self/mountinfo")?;
    MountTable::parse(&raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("mountinfo parse error: {e:?}"),
        )
    })
}

/// Poll an open `/proc/self/mounts` FD for mount table changes (`POLLPRI | POLLERR`).
/// Returns `Ok(true)` if the kernel signaled a mount table topology change.
pub fn poll_proc_mounts_changed(mounts_fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd: mounts_fd,
        events: libc::POLLPRI | libc::POLLERR,
        revents: 0,
    };
    // SAFETY: valid single-element pollfd pointer.
    let rc = unsafe { libc::poll(&mut pfd as *mut libc::pollfd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(err);
    }
    Ok(rc > 0 && (pfd.revents & (libc::POLLPRI | libc::POLLERR)) != 0)
}

/// Write a `fanotify_response` (`FAN_ALLOW` or `FAN_DENY`) for a permission event
/// and ALWAYS close `event_fd` afterwards so no mount reference can leak into `EBUSY`.
pub fn write_fanotify_response_and_close(
    fan_fd: RawFd,
    event_fd: RawFd,
    decision: PermissionDecision,
) -> io::Result<()> {
    let resp = FanotifyResponse {
        fd: event_fd,
        response: decision.to_fanotify_response(),
    };
    // SAFETY: writing a POD FanotifyResponse struct to fanotify fd, then closing event_fd.
    let write_res = unsafe {
        let n = libc::write(
            fan_fd,
            (&resp as *const FanotifyResponse).cast::<libc::c_void>(),
            std::mem::size_of::<FanotifyResponse>(),
        );
        if n == std::mem::size_of::<FanotifyResponse>() as isize {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    if event_fd >= 0 {
        // Always release the event FD even if fan_fd write failed (e.g. during shutdown).
        unsafe {
            let _ = libc::close(event_fd);
        }
    }
    write_res
}
