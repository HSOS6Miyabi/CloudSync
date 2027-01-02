//! Case-preserving local watcher adapter with bounded queue overflow
//! recovery and mount-loss / inaccessible-root protection.
//!
//! Linux paths are case-sensitive: never fold paths to lowercase as file
//! identity. Queue overflows trigger a full rescan instead of silent drops.
//! Unmount, mount-identity change, or EACCES/NotFound on the workspace root
//! MUST NEVER propagate mass deletes.

use super::workspace::{check_root_health, validate_rel_path, RootCheck, RootIdentity};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WatchEvent {
    Created { path: String },
    Modified { path: String },
    Removed { path: String },
    Renamed { from: String, to: String },
    RescanRequired { reason: String },
    MountLost { reason: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MissingClassification {
    /// Root is verified intact and mounted; caller may apply delete policy.
    VerifiedMissing(Vec<String>),
    /// Root is unmounted, inaccessible, or changed device/inode identity.
    /// Mass deletes are strictly forbidden.
    RefusedMountLoss { reason: String },
}

#[derive(Debug)]
pub struct WatcherAdapter {
    max_queue_len: usize,
    pending: Vec<WatchEvent>,
    overflowed: bool,
    overflow_reason: Option<String>,
    expected_root: Option<RootIdentity>,
    mount_lost_reason: Option<String>,
}

impl WatcherAdapter {
    pub fn new(max_queue_len: usize, expected_root: Option<RootIdentity>) -> Self {
        Self {
            max_queue_len: max_queue_len.max(1),
            pending: Vec::new(),
            overflowed: false,
            overflow_reason: None,
            expected_root,
            mount_lost_reason: None,
        }
    }

    pub fn expected_root(&self) -> Option<&RootIdentity> {
        self.expected_root.as_ref()
    }

    pub fn set_expected_root(&mut self, id: RootIdentity) {
        self.expected_root = Some(id);
        self.mount_lost_reason = None;
    }

    pub fn mount_lost_reason(&self) -> Option<&str> {
        self.mount_lost_reason.as_deref()
    }

    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Push a case-preserving watcher event. If the bounded queue overflows,
    /// transitions cleanly to full-rescan mode without dropping signals.
    pub fn push(&mut self, event: WatchEvent) {
        if let WatchEvent::MountLost { ref reason } = event {
            self.mount_lost_reason = Some(reason.clone());
            self.pending.clear();
            self.overflowed = false;
            self.overflow_reason = None;
            self.pending.push(event);
            return;
        }
        if let WatchEvent::RescanRequired { ref reason } = event {
            self.overflowed = true;
            self.overflow_reason = Some(reason.clone());
            self.pending.clear();
            return;
        }
        if self.overflowed {
            return;
        }
        if self.pending.len() >= self.max_queue_len {
            self.overflowed = true;
            self.overflow_reason = Some("queue_overflow".into());
            self.pending.clear();
            return;
        }
        self.pending.push(event);
    }

    pub fn record_created(&mut self, rel: &str) -> anyhow::Result<()> {
        let path = validate_rel_path(rel)?;
        self.push(WatchEvent::Created { path });
        Ok(())
    }

    pub fn record_modified(&mut self, rel: &str) -> anyhow::Result<()> {
        let path = validate_rel_path(rel)?;
        self.push(WatchEvent::Modified { path });
        Ok(())
    }

    pub fn record_removed(&mut self, rel: &str) -> anyhow::Result<()> {
        let path = validate_rel_path(rel)?;
        self.push(WatchEvent::Removed { path });
        Ok(())
    }

    pub fn record_rename(&mut self, from: &str, to: &str) -> anyhow::Result<()> {
        let from_clean = validate_rel_path(from)?;
        let to_clean = validate_rel_path(to)?;
        self.push(WatchEvent::Renamed {
            from: from_clean,
            to: to_clean,
        });
        Ok(())
    }

    /// Coalesce queued events while preserving exact case and rename links.
    /// Returns a single `RescanRequired` if the queue overflowed.
    pub fn drain_coalesced(&mut self) -> Vec<WatchEvent> {
        if let Some(reason) = self.mount_lost_reason.clone() {
            self.pending.clear();
            return vec![WatchEvent::MountLost { reason }];
        }
        if self.overflowed {
            let reason = self
                .overflow_reason
                .take()
                .unwrap_or_else(|| "queue_overflow".into());
            self.overflowed = false;
            self.pending.clear();
            return vec![WatchEvent::RescanRequired { reason }];
        }
        let raw = std::mem::take(&mut self.pending);
        let mut renames: Vec<(String, String)> = Vec::new();
        let mut states: BTreeMap<String, WatchEvent> = BTreeMap::new();
        let mut removed_set: BTreeSet<String> = BTreeSet::new();

        for ev in raw {
            match ev {
                WatchEvent::Created { path } => {
                    removed_set.remove(&path);
                    states.insert(path.clone(), WatchEvent::Created { path });
                }
                WatchEvent::Modified { path } => {
                    if !matches!(states.get(&path), Some(WatchEvent::Created { .. })) {
                        states.insert(path.clone(), WatchEvent::Modified { path });
                    }
                }
                WatchEvent::Removed { path } => {
                    states.remove(&path);
                    removed_set.insert(path);
                }
                WatchEvent::Renamed { from, to } => {
                    states.remove(&from);
                    removed_set.remove(&from);
                    removed_set.remove(&to);
                    renames.push((from, to));
                }
                WatchEvent::RescanRequired { reason } => {
                    return vec![WatchEvent::RescanRequired { reason }];
                }
                WatchEvent::MountLost { reason } => {
                    return vec![WatchEvent::MountLost { reason }];
                }
            }
        }

        let mut out = Vec::with_capacity(renames.len() + states.len() + removed_set.len());
        for (from, to) in renames {
            out.push(WatchEvent::Renamed { from, to });
        }
        for (_, ev) in states {
            out.push(ev);
        }
        for path in removed_set {
            out.push(WatchEvent::Removed { path });
        }
        out
    }

    /// Guard missing-item classification against unmount, EACCES, or
    /// mount-identity changes. Refuses to produce any deletion candidates if
    /// the workspace root cannot be proven intact.
    pub fn classify_missing(
        &mut self,
        root: &Path,
        observed_missing: Vec<String>,
    ) -> MissingClassification {
        match check_root_health(self.expected_root.as_ref(), root) {
            RootCheck::Accessible(id) => {
                if self.expected_root.is_none() {
                    self.expected_root = Some(id);
                }
                self.mount_lost_reason = None;
                MissingClassification::VerifiedMissing(observed_missing)
            }
            RootCheck::MountChanged { .. } => {
                let reason = "workspace root mount identity changed; refusing delete propagation"
                    .to_owned();
                self.mount_lost_reason = Some(reason.clone());
                self.push(WatchEvent::MountLost {
                    reason: reason.clone(),
                });
                MissingClassification::RefusedMountLoss { reason }
            }
            RootCheck::Inaccessible { reason } => {
                let msg = format!(
                    "workspace root inaccessible ({reason}); refusing delete propagation"
                );
                self.mount_lost_reason = Some(msg.clone());
                self.push(WatchEvent::MountLost {
                    reason: msg.clone(),
                });
                MissingClassification::RefusedMountLoss { reason: msg }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_case_and_coalesces_overflow_to_rescan() {
        let mut w = WatcherAdapter::new(4, None);
        w.record_created("Report.pdf").unwrap();
        w.record_created("report.pdf").unwrap();
        let events = w.drain_coalesced();
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            WatchEvent::Created {
                path: "Report.pdf".into()
            }
        );
        assert_eq!(
            events[1],
            WatchEvent::Created {
                path: "report.pdf".into()
            }
        );

        for i in 0..6 {
            w.record_modified(&format!("f{i}.txt")).unwrap();
        }
        assert!(w.is_overflowed());
        let events = w.drain_coalesced();
        assert_eq!(
            events,
            vec![WatchEvent::RescanRequired {
                reason: "queue_overflow".into()
            }]
        );
    }

    #[test]
    fn rename_correlates_source_and_target() {
        let mut w = WatcherAdapter::new(8, None);
        w.record_removed("old.txt").unwrap();
        w.record_rename("old.txt", "new.txt").unwrap();
        let events = w.drain_coalesced();
        assert_eq!(
            events,
            vec![WatchEvent::Renamed {
                from: "old.txt".into(),
                to: "new.txt".into()
            }]
        );
    }
}
