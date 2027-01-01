//! Shared per-worker limits. File slots are for physical objects. Each
//! independently addressable object can use up to threads_per_file concurrent requests.
use anyhow::{ensure, Result};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub files: usize,
    pub threads_per_file: usize,
    pub threshold_mib: u32,
    pub growth: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            files: super::DEFAULT_FILE_PARALLELISM,
            threads_per_file: 8,
            threshold_mib: 32,
            growth: 4,
        }
    }
}

static LIMITS: OnceLock<Limits> = OnceLock::new();

pub(super) fn requested() -> Option<Limits> {
    LIMITS.get().copied()
}

#[doc(hidden)] pub fn configured_limits() -> Option<Limits> {
    requested().map(super::backoff::current)
}

pub fn limits() -> Limits {
    configured_limits().unwrap_or_default()
}

impl Limits {
    pub fn validate(self) -> Result<()> {
        super::check_file_parallelism(self.files)?;
        ensure!(
            (1..=16).contains(&self.threads_per_file),
            "file thread count out of range"
        );
        ensure!(
            (1..=4096).contains(&self.threshold_mib) && (2..=16).contains(&self.growth),
            "invalid parallel transfer curve"
        );
        Ok(())
    }
    /// Integer steps make the thresholds deterministic, including exact powers
    /// and very large objects. Count physical bytes after any preprocessing.
    pub fn threads_for(self, size: u64) -> usize {
        let mut ratio = size / (u64::from(self.threshold_mib.max(1)) << 20);
        let mut threads = 1;
        while ratio != 0 && threads < self.threads_per_file {
            threads += 1;
            ratio /= u64::from(self.growth.max(2));
        }
        threads
    }
}

pub fn threads_for(size: u64) -> usize {
    limits().threads_for(size)
}

pub fn configure(
    files: usize,
    threads_per_file: usize,
    threshold_mib: u32,
    growth: u32,
) -> Result<()> {
    let requested = Limits {
        files,
        threads_per_file,
        threshold_mib,
        growth,
    };
    requested.validate()?;
    ensure!(
        LIMITS.set(requested).is_ok() || LIMITS.get() == Some(&requested),
        "worker transfer limits already set"
    );
    Ok(())
}

/// Advertise the actual transport constraints instead of teaching the UI
/// about storage brands. Each direction is independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    Chunks,
    Multipart,
    NewParts,
    PartContention,
    VerifiedRanges,
    OrderedSession,
    Stream,
    Archive,
    WholeObject,
    ExclusiveSession,
    ReadOnly,
    ConditionalRanges,
    ObjectCopy,
}

#[derive(Clone, Copy, Debug, serde::Serialize)]
pub struct Capabilities {
    pub files: bool,
    pub upload: Method,
    pub download: Method,
}

impl Capabilities {
    pub fn publish(self) {
        if crate::sync_protocol::is_event_pipe_connected() {
            crate::sync_protocol::emit_provider_notice(
                "cloudsync",
                "transfer-capabilities-v1",
                &serde_json::json!({"files":self.files,"upload":self.upload,"download":self.download}),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn thread_curve_obeys_byte_threshold_and_cap() {
        let default = Limits::default();
        assert_eq!(
            [1, 100, 1000, 10000].map(|mib| default.threads_for(mib << 20)),
            [1, 2, 4, 6]
        );
        let custom = Limits {
            threshold_mib: 8,
            growth: 2,
            threads_per_file: 3,
            ..default
        };
        assert_eq!(custom.threads_for((8 << 20) - 1), 1);
        assert_eq!(custom.threads_for(8 << 20), 2);
        assert_eq!(custom.threads_for(16 << 20), 3);
        assert_eq!(custom.threads_for(u64::MAX), 3);
        assert_eq!(
            Limits {
                threads_per_file: 1,
                ..custom
            }
            .threads_for(u64::MAX),
            1
        );
    }
}
