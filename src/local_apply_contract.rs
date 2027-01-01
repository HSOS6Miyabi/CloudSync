//! LocalApply pure durable contract + conservative recovery decisions.
//! Reserved transaction-name validation is shared by production callers.
//! The scoped-move decision entry is not wired into the LocalApply executor.
use serde::{Serialize, Deserialize};
use crate::ordinary_file::Identity;
use crate::model::valid_path;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalBytes {
    pub size: u64,
    pub digest: String,
}
impl From<Identity> for LocalBytes {
    fn from(i: Identity) -> Self {
        Self {
            size: i.size,
            digest: i.digest,
        }
    }
}
impl LocalBytes {
    pub fn identity(&self) -> Identity {
        Identity {
            size: self.size,
            digest: self.digest.clone(),
        }
    }
    fn valid(&self) -> bool {
        hex(&self.digest)
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalExact {
    pub file_id: String,
    pub acl: String,
    pub content: LocalBytes,
}
impl LocalExact {
    fn valid(&self) -> bool {
        file_id(&self.file_id) && hex(&self.acl) && self.content.valid()
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Expected {
    Missing,
    File(LocalExact),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum Desired {
    File(LocalBytes),
    Remove,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalIntent {
    pub id: String,
    pub binding: String,
    pub relative: String,
    pub revision: u64,
    pub parent_id: String,
    pub expected: Expected,
    pub desired: Desired,
    pub remove_approved: bool,
}
impl LocalIntent {
    pub fn valid(&self) -> bool {
        hex(&self.id)
            && hex(&self.binding)
            && self.revision > 0
            && file_id(&self.parent_id)
            && valid_path(&self.relative)
            && !reserved(&self.relative)
            && (match &self.expected {
                Expected::Missing => {
                    matches!(&self.desired,Desired::File(v) if v.valid()) && !self.remove_approved
                }
                Expected::File(old) => {
                    old.valid()
                        && match &self.desired {
                            Desired::File(v) => v.valid() && !self.remove_approved,
                            Desired::Remove => self.remove_approved,
                        }
                }
            })
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ApplyRecord {
    pub intent: LocalIntent,
    pub epoch: u64,
    pub stage_file_id: Option<String>,
    pub stage_acl: Option<String>,
    pub archive_file_id: Option<String>,
    pub stage: Option<LocalExact>,
    pub archive: Option<LocalExact>,
    pub committed: bool,
}
impl ApplyRecord {
    pub fn valid(&self) -> bool {
        self.intent.valid()&&self.epoch>0&&(match (&self.intent.expected,&self.intent.desired){(Expected::Missing,Desired::File(_))=>self.archive_file_id.is_none()&&self.archive.is_none(),(Expected::File(old),Desired::Remove)=>self.stage_file_id.is_none()&&self.stage_acl.is_none()&&self.stage.is_none()&&self.archive_file_id.as_ref().is_none_or(|id|id!=&old.file_id),(Expected::File(old),Desired::File(_))=>self.stage_file_id.as_ref().is_none_or(|id|id!=&old.file_id)&&self.archive_file_id.as_ref().is_none_or(|id|id!=&old.file_id),_=>false})&&(!self.committed||match (&self.intent.expected,&self.intent.desired){(Expected::Missing,Desired::File(_))=>self.stage.is_some(),(Expected::File(_),Desired::File(_))=>self.stage.is_some()&&self.archive.is_some(),(Expected::File(_),Desired::Remove)=>self.archive.is_some(),_=>false})&&self.stage_file_id.as_deref().is_none_or(file_id)&&self.archive_file_id.as_deref().is_none_or(file_id)&&self.stage_acl.as_deref().is_none_or(hex)&&(self.stage_file_id.is_some()==self.stage_acl.is_some())&&self.stage_file_id.as_ref().is_none_or(|x|self.archive_file_id.as_ref()!=Some(x))&&self.stage.as_ref().is_none_or(|x|x.valid()&&self.stage_file_id.as_deref()==Some(x.file_id.as_str())&&self.stage_acl.as_deref()==Some(x.acl.as_str())&&matches!(&self.intent.desired,Desired::File(v) if v==&x.content)&&match &self.intent.expected{Expected::File(old)=>x.file_id!=old.file_id&&x.acl==old.acl,Expected::Missing=>true})&&self.archive.as_ref().is_none_or(|x|x.valid()&&self.archive_file_id.as_deref()==Some(x.file_id.as_str())&&matches!(&self.intent.expected,Expected::File(old) if x.file_id!=old.file_id&&x.content==old.content)&&self.stage.as_ref().is_none_or(|s|s.file_id!=x.file_id))
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalObservation {
    Missing,
    Exact(LocalExact),
    Blocked,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HistoryObservation {
    Missing,
    VerifiedPrivate(LocalExact),
    Blocked,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalFacts {
    pub active: LocalObservation,
    pub staged: LocalObservation,
    pub held: LocalObservation,
    pub history: HistoryObservation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RunKind {
    Normal,
    Recovery,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    CreateStage,
    RecordPrivateHistory,
    CopyPrivateHistory,
    RecordStage,
    QuarantineOriginal,
    PublishStage,
    RestoreOriginal,
    CommitNew,
    CommitRemoval,
    RemoveVerifiedQuarantine,
    RetainUnchangedForReplan,
    MoveSameParentNoReplace,
    CommitMove,
    Complete,
    Deferred,
    Conflict,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ApplyReceipt {
    Committed(Option<LocalExact>),
    Deferred,
    Conflict,
    Pending,
}
/// Each successful advance must be durable and compare the previous epoch.
/// `commit_actual` atomically records the single-side exact local mutation receipt
/// and leaves cleanup intent available until the precise quarantine is gone. It
/// does NOT settle the caller Pair two-sided baseline; caller independently
/// reobserves both sides and commits that baseline. FileIDs are durably recorded
/// immediately after exclusive create_new and BEFORE writing verified bytes.
pub(crate) trait LocalApplyJournal {
    fn load(&self, id: &str) -> anyhow::Result<Option<ApplyRecord>>;
    fn begin(&mut self, intent: &LocalIntent) -> anyhow::Result<ApplyRecord>;
    fn compare_advance(
        &mut self,
        id: &str,
        expected_epoch: u64,
        next: &ApplyRecord,
    ) -> anyhow::Result<()>;
    fn commit_actual(
        &mut self,
        id: &str,
        expected_epoch: u64,
        actual: Option<&LocalExact>,
    ) -> anyhow::Result<()>;
    fn finish_cleanup(&mut self, id: &str, expected_epoch: u64) -> anyhow::Result<()>;
}
pub(crate) fn hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
pub(crate) fn file_id(s: &str) -> bool {
    s.split_once(':').is_some_and(|(a, b)| {
        a.len() == 8
            && b.len() == 16
            && a.bytes()
                .chain(b.bytes())
                .all(|x| x.is_ascii_digit() || matches!(x, b'a'..=b'f'))
    })
}
pub(crate) fn reserved(s: &str) -> bool {
    s.split('/').any(|p| {
        let n = p.to_ascii_lowercase();
        n == ".cloudsync-localapply-history-v2"
            || [
                ".cloudsync-localapply-stage-",
                ".cloudsync-localapply-quarantine-",
            ]
            .into_iter()
            .any(|prefix| {
                n.strip_prefix(prefix)
                    .and_then(|x| x.strip_suffix(".tmp"))
                    .is_some_and(hex)
            })
    })
}
fn exact(o: &LocalObservation, e: &LocalExact) -> bool {
    matches!(o,LocalObservation::Exact(x) if x==e)
}
fn missing(o: &LocalObservation) -> bool {
    matches!(o, LocalObservation::Missing)
}
/// Pure decision only. Caller must recheck authority, root/parent/history identity,
/// full exact file facts and journal epoch under normal locked filesystem handles
/// immediately before *each* side effect; this result alone grants no authority.
pub(crate) fn decide(
    r: &ApplyRecord,
    f: &LocalFacts,
    revision: u64,
    allowed: bool,
    kind: RunKind,
) -> Step {
    use Step::*;
    if !allowed || revision != r.intent.revision {
        return Deferred;
    }
    if !r.valid()
        || [&f.active, &f.staged, &f.held]
            .into_iter()
            .any(|x| matches!(x, LocalObservation::Blocked))
        || matches!(&f.history, HistoryObservation::Blocked)
    {
        return Conflict;
    }
    let before = match &r.intent.expected {
        Expected::Missing => None,
        Expected::File(x) => Some(x),
    };
    let desired = match &r.intent.desired {
        Desired::File(x) => Some(x),
        Desired::Remove => None,
    };
    let active_before = before.map_or(missing(&f.active), |x| exact(&f.active, x));
    let active_after = desired.map_or(missing(&f.active), |_| {
        r.stage.as_ref().is_some_and(|x| exact(&f.active, x))
    });
    let held_before = before.is_some_and(|x| exact(&f.held, x));
    if !missing(&f.held) && !held_before {
        return Conflict;
    }
    let stage_ready = if let Some(x) = &r.stage {
        exact(&f.staged, x)
    } else {
        false
    };
    if !missing(&f.staged) && !stage_ready {
        // Occupied sibling without previously persisted ID is never ours by
        // pathname or matching bytes. A known ID/ACL can be recorded verified only
        // if the original remains unchanged, no quarantine exists, and bytes match.
        if r.stage.is_none() && active_before && missing(&f.held) && !r.committed {
            if let (Some(want), LocalObservation::Exact(x)) = (desired, &f.staged) {
                if x.valid()
                    && &x.content == want
                    && r.stage_file_id.as_deref() == Some(x.file_id.as_str())
                    && r.stage_acl.as_deref() == Some(x.acl.as_str())
                    && before.is_none_or(|o| x.file_id != o.file_id && x.acl == o.acl)
                {
                    return RecordStage;
                }
            }
        }
        return Conflict;
    }
    let history_ok = match (&f.history, before) {
        (HistoryObservation::Missing, None) => true,
        (HistoryObservation::VerifiedPrivate(actual), Some(old)) => {
            if !actual.valid()
                || actual.content != old.content
                || actual.file_id == old.file_id
                || r.stage
                    .as_ref()
                    .is_some_and(|s| s.file_id == actual.file_id)
            {
                return Conflict;
            }
            match &r.archive {
                Some(a) if a == actual => true,
                Some(_) => return Conflict,
                None if r.archive_file_id.as_deref() == Some(actual.file_id.as_str())
                    && active_before
                    && missing(&f.held)
                    && !r.committed =>
                {
                    return RecordPrivateHistory
                }
                None => return Conflict,
            }
        }
        (HistoryObservation::Missing, Some(_)) => false,
        _ => return Conflict,
    };
    if r.committed {
        if !active_after || !history_ok || !missing(&f.staged) {
            return Conflict;
        }
        return if held_before {
            RemoveVerifiedQuarantine
        } else {
            Complete
        };
    }
    if active_after && !active_before {
        if !history_ok || !missing(&f.staged) {
            return Conflict;
        }
        if desired.is_none() {
            return if held_before {
                if kind == RunKind::Recovery {
                    RestoreOriginal
                } else {
                    CommitRemoval
                }
            } else {
                Conflict
            };
        }
        return CommitNew;
    }
    if before.is_none() {
        if !missing(&f.active) || !missing(&f.held) || !history_ok {
            return Conflict;
        }
        return if stage_ready {
            PublishStage
        } else if r.stage.is_none() && r.stage_file_id.is_none() {
            CreateStage
        } else {
            Conflict
        };
    }
    if held_before && missing(&f.active) {
        if kind == RunKind::Recovery {
            return RestoreOriginal;
        }
        if !history_ok {
            return Conflict;
        }
        return if desired.is_none() {
            CommitRemoval
        } else if stage_ready {
            PublishStage
        } else {
            Conflict
        };
    }
    if !active_before || !missing(&f.held) {
        return Conflict;
    }
    if kind == RunKind::Recovery {
        return if stage_ready || missing(&f.staged) {
            RetainUnchangedForReplan
        } else {
            Conflict
        };
    }
    if !history_ok {
        return if r.archive.is_none() && r.archive_file_id.is_none() {
            CopyPrivateHistory
        } else {
            Conflict
        };
    }
    if desired.is_some() && !stage_ready {
        return if r.stage.is_none() && r.stage_file_id.is_none() {
            CreateStage
        } else {
            Conflict
        };
    }
    QuarantineOriginal
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalMoveIntent {
    pub id: String,
    pub binding: String,
    pub source: String,
    pub target: String,
    pub revision: u64,
    pub source_parent: String,
    pub target_parent: String,
    pub expected: LocalExact,
}

impl LocalMoveIntent {
    fn valid(&self) -> bool {
        hex(&self.id)
            && hex(&self.binding)
            && self.revision > 0
            && valid_path(&self.source)
            && valid_path(&self.target)
            && !reserved(&self.source)
            && !reserved(&self.target)
            && self.source.to_lowercase() != self.target.to_lowercase()
            && file_id(&self.source_parent)
            && file_id(&self.target_parent)
            && self.expected.valid()
    }
}

pub(crate) fn decide_scoped_move(
    intent: &LocalMoveIntent,
    source: &LocalObservation,
    target: &LocalObservation,
    revision: u64,
    authority: &impl Fn(&str, u64) -> bool,
) -> Step {
    if !intent.valid() {
        return Step::Conflict;
    }
    if intent.revision != revision
        || !authority(&intent.source, revision)
        || !authority(&intent.target, revision)
    {
        return Step::Deferred;
    }
    decide_move(
        source,
        target,
        &intent.expected,
        &intent.source_parent,
        &intent.target_parent,
        true,
    )
}

/// A move is a separate primitive; cross-parent changes to inherited ACLs were
/// observed on real NTFS, so no automatic cross-parent relocation is admitted.
pub(crate) fn decide_move(
    source: &LocalObservation,
    target: &LocalObservation,
    expected: &LocalExact,
    source_parent: &str,
    target_parent: &str,
    authorized: bool,
) -> Step {
    if !authorized || source_parent != target_parent {
        return Step::Deferred;
    }
    if !expected.valid() || !file_id(source_parent) {
        return Step::Conflict;
    }
    if exact(source, expected) && missing(target) {
        return Step::MoveSameParentNoReplace;
    }
    if missing(source) && exact(target, expected) {
        return Step::CommitMove;
    }
    Step::Conflict
}
#[cfg(test)]
mod tests {
    use super::*;
    fn e(id: u64, hash: char) -> LocalExact {
        LocalExact {
            file_id: format!("00000001:{id:016x}"),
            acl: "a".repeat(64),
            content: LocalBytes {
                size: 3,
                digest: hash.to_string().repeat(64),
            },
        }
    }
    fn fixture() -> (ApplyRecord, LocalExact, LocalExact, LocalExact) {
        let old = e(1, 'b');
        let new = e(2, 'c');
        let history = e(3, 'b');
        let intent = LocalIntent {
            id: "1".repeat(64),
            binding: "2".repeat(64),
            relative: "file.txt".into(),
            revision: 9,
            parent_id: "00000001:0000000000000009".into(),
            expected: Expected::File(old.clone()),
            desired: Desired::File(new.content.clone()),
            remove_approved: false,
        };
        (
            ApplyRecord {
                intent,
                epoch: 1,
                stage_file_id: Some(new.file_id.clone()),
                stage_acl: Some(new.acl.clone()),
                archive_file_id: Some(history.file_id.clone()),
                stage: Some(new.clone()),
                archive: Some(history.clone()),
                committed: false,
            },
            old,
            new,
            history,
        )
    }
    #[test]
    fn exact_replace_recovery_preserves_old_and_conflict() {
        let (r, old, new, h) = fixture();
        let f = LocalFacts {
            active: LocalObservation::Missing,
            staged: LocalObservation::Exact(new.clone()),
            held: LocalObservation::Exact(old.clone()),
            history: HistoryObservation::VerifiedPrivate(h.clone()),
        };
        assert_eq!(
            decide(&r, &f, 9, true, RunKind::Recovery),
            Step::RestoreOriginal
        );
        assert_eq!(decide(&r, &f, 9, true, RunKind::Normal), Step::PublishStage);
        assert_eq!(decide(&r, &f, 10, true, RunKind::Recovery), Step::Deferred);
        let mut bad = f.clone();
        bad.active = LocalObservation::Exact(e(4, 'd'));
        assert_eq!(decide(&r, &bad, 9, true, RunKind::Recovery), Step::Conflict);
        bad = f.clone();
        bad.history = HistoryObservation::VerifiedPrivate(old);
        assert_eq!(decide(&r, &bad, 9, true, RunKind::Normal), Step::Conflict);
        let mut ready = f;
        ready.active = LocalObservation::Exact(new);
        ready.staged = LocalObservation::Missing;
        assert_eq!(
            decide(&r, &ready, 9, true, RunKind::Recovery),
            Step::CommitNew
        );
        let mut committed = r;
        committed.committed = true;
        assert_eq!(
            decide(&committed, &ready, 9, true, RunKind::Recovery),
            Step::RemoveVerifiedQuarantine
        );
        ready.held = LocalObservation::Missing;
        assert_eq!(
            decide(&committed, &ready, 9, true, RunKind::Recovery),
            Step::Complete
        );
    }
}
#[cfg(test)]
mod provenance_tests {
    use super::*;
    fn e(id: u64, d: char) -> LocalExact {
        LocalExact {
            file_id: format!("00000001:{id:016x}"),
            acl: "a".repeat(64),
            content: LocalBytes {
                size: 3,
                digest: d.to_string().repeat(64),
            },
        }
    }
    fn base(remove: bool) -> (ApplyRecord, LocalExact, LocalExact, LocalExact) {
        let old = e(1, 'b');
        let new = e(2, 'c');
        let history = e(3, 'b');
        let intent = LocalIntent {
            id: "1".repeat(64),
            binding: "2".repeat(64),
            relative: "file.txt".into(),
            revision: 9,
            parent_id: "00000001:0000000000000009".into(),
            expected: Expected::File(old.clone()),
            desired: if remove {
                Desired::Remove
            } else {
                Desired::File(new.content.clone())
            },
            remove_approved: remove,
        };
        (
            ApplyRecord {
                intent,
                epoch: 1,
                stage_file_id: None,
                stage_acl: None,
                archive_file_id: None,
                stage: None,
                archive: None,
                committed: false,
            },
            old,
            new,
            history,
        )
    }
    #[test]
    fn unrecorded_exact_siblings_are_not_adopted() {
        let (mut r, old, new, h) = base(false);
        let f = LocalFacts {
            active: LocalObservation::Exact(old.clone()),
            staged: LocalObservation::Exact(new.clone()),
            held: LocalObservation::Missing,
            history: HistoryObservation::Missing,
        };
        assert_eq!(decide(&r, &f, 9, true, RunKind::Recovery), Step::Conflict);
        r.stage_file_id = Some(new.file_id.clone());
        r.stage_acl = Some(new.acl.clone());
        assert_eq!(
            decide(&r, &f, 9, true, RunKind::Recovery),
            Step::RecordStage
        );
        r.stage = Some(new.clone());
        let mut f = f;
        f.history = HistoryObservation::VerifiedPrivate(h.clone());
        assert_eq!(decide(&r, &f, 9, true, RunKind::Recovery), Step::Conflict);
        r.archive_file_id = Some(h.file_id.clone());
        assert_eq!(
            decide(&r, &f, 9, true, RunKind::Recovery),
            Step::RecordPrivateHistory
        );
    }
    #[test]
    fn uncommitted_removal_requires_approved_policy_and_retains_old() {
        let (mut r, old, _, h) = base(true);
        r.archive_file_id = Some(h.file_id.clone());
        r.archive = Some(h.clone());
        let mut f = LocalFacts {
            active: LocalObservation::Missing,
            staged: LocalObservation::Missing,
            held: LocalObservation::Exact(old.clone()),
            history: HistoryObservation::VerifiedPrivate(h),
        };
        assert_eq!(
            decide(&r, &f, 9, true, RunKind::Recovery),
            Step::RestoreOriginal
        );
        assert_eq!(
            decide(&r, &f, 9, true, RunKind::Normal),
            Step::CommitRemoval
        );
        assert_eq!(decide(&r, &f, 8, true, RunKind::Recovery), Step::Deferred);
        f.held = LocalObservation::Missing;
        assert_eq!(decide(&r, &f, 9, true, RunKind::Normal), Step::Conflict);
        assert_eq!(
            decide_move(
                &LocalObservation::Exact(old.clone()),
                &LocalObservation::Missing,
                &old,
                &r.intent.parent_id,
                &r.intent.parent_id,
                true
            ),
            Step::MoveSameParentNoReplace
        );
        assert_eq!(
            decide_move(
                &LocalObservation::Exact(old.clone()),
                &LocalObservation::Missing,
                &old,
                &r.intent.parent_id,
                "00000001:0000000000000008",
                true
            ),
            Step::Deferred
        );
    }
}
