//! Explicit opt-in, TWO-STEP NON-ATOMIC Direct download publication.
//! Independent detached contract; no native/product caller. Never describe this
//! as atomic replacement or target-ID CAS. Old bytes stay in owned recovery.
//! Between the two no-replace moves, the user-visible path may be absent.
//! A third party can create the original pathname; we never replace or delete it.
use cloudsync_store::direct_reverse_plan::{
    ContentVersion, ItemScope, LocalIdentity, RemoteVersion, RemoteVersionProof,
};
use crate::direct_reverse_pull::Intent as PullIntent;
use anyhow::{ensure, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GapPolicy {
    LegacyUnchanged,
    ExplicitAcceptNonAtomicGap,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ObjectId {
    pub volume: u64,
    pub file: [u8; 16],
}
impl ObjectId {
    fn valid(self) -> bool {
        self.volume != 0 && self.file != [0; 16]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Object {
    pub id: ObjectId,
    pub content: ContentVersion,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Location {
    pub parent_chain: [u8; 32],
    pub name_id: [u8; 32],
}
impl Location {
    fn valid(self) -> bool {
        self.parent_chain != [0; 32] && self.name_id != [0; 32]
    }
}
/// Private owner creates these facts from the same Direct item, original/stage
/// handles and a product-owned private recovery parent (same volume, excluded
/// from enumeration). No raw generic pathname or external caller credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GapIntent {
    pub operation: [u8; 32],
    pub scope: ItemScope,
    pub remote: RemoteVersion,
    pub pull: PullIntent,
    pub original: Object,
    pub staged: Object,
    pub target: Location,
    pub stage: Location,
    pub recovery: Location,
}
impl GapIntent {
    pub(crate) fn valid(self) -> bool {
        self.operation!=[0;32]&&self.scope.owner!=[0;32]&&self.scope.epoch>0&&self.scope.item!=[0;32]&&self.remote.scope==self.scope&&
  (match self.remote.proof{RemoteVersionProof::StrongConditional{token}=>token!=[0;32],RemoteVersionProof::AuthenticatedImmutable{generation,object}=>generation>0&&object!=[0;32]})&&
  matches!(cloudsync_store::direct_reverse_plan::plan(cloudsync_store::direct_reverse_plan::PullPolicy::ExplicitEnabled,Some(self.pull.baseline),
   cloudsync_store::direct_reverse_plan::Observation::Present(self.pull.local),cloudsync_store::direct_reverse_plan::Observation::Present(self.pull.remote)),
   cloudsync_store::direct_reverse_plan::Plan::DownloadCandidate{baseline,local,remote} if baseline==self.pull.baseline&&local==self.pull.local&&remote==self.pull.remote)&&
  self.stage.parent_chain==self.target.parent_chain&&
  self.pull.baseline.scope==self.scope&&self.pull.local.scope==self.scope&&self.pull.remote==self.remote&&
  self.pull.baseline.local==self.pull.local.identity&&self.pull.baseline.content==self.pull.local.content&&self.original.content==self.pull.local.content&&
  self.original.id.volume==self.pull.local.identity.volume&&self.original.id.file==self.pull.local.identity.file_id&&
  self.target.parent_chain==self.pull.local.identity.parent_chain&&self.staged.id.volume==self.pull.stage.volume&&self.staged.id.file==self.pull.stage.file_id&&
  self.stage.parent_chain==self.pull.stage.parent_chain&&
  self.original.id.valid()&&self.staged.id.valid()&&self.original.id!=self.staged.id&&self.original.id.volume==self.staged.id.volume&&
  self.staged.content==self.remote.content&&self.original.content!=self.staged.content&&
  self.target.valid()&&self.stage.valid()&&self.recovery.valid()&&
  self.target!=self.stage&&self.target!=self.recovery&&self.stage!=self.recovery&&
  // R3 binds staging to the exact target parent. Recovery must be a separate,
  // private excluded product directory.
  self.recovery.parent_chain!=self.target.parent_chain
    }
}
/// Every owned-object observation is exact qualified parent/leaf, no-follow ordinary,
/// same-handle full volume/FILE_ID_INFO and content; Absent requires supported
/// definitive missing status (not access denied or an unqualified path).
/// OccupiedUnknown is enough to HOLD a foreign/new occupant; never open or
/// hash its content to classify it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Unknown,
    OccupiedUnknown,
    Absent,
    Present(Object),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub scope: ItemScope,
    pub target: Slot,
    pub stage: Slot,
    pub recovery: Slot,
    pub target_parent: [u8; 32],
    pub stage_parent: [u8; 32],
    pub recovery_parent: [u8; 32],
}
impl Snapshot {
    fn same_parents(self, i: GapIntent) -> bool {
        self.scope == i.scope
            && self.target_parent == i.target.parent_chain
            && self.stage_parent == i.stage.parent_chain
            && self.recovery_parent == i.recovery.parent_chain
    }
}
/// Durable monotonically advancing subphase of the existing pending pull.
/// Store exact immutable intent and compare phase CAS to advance. Terminal
/// receipt is retained with baseline commit; never erase while recovery exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Prepared,
    ArchiveMayHaveMoved,
    Archived,
    PublishMayHaveMoved,
    Published,
    Committed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum View {
    Prepared,
    ArchivedGap,
    PublishedAndRetained,
    ForeignOrAmbiguous,
    UnknownOrScopeChanged,
}
fn classify(i: GapIntent, s: Snapshot) -> View {
    use Slot::*;
    if !i.valid() || !s.same_parents(i) || [s.target, s.stage, s.recovery].contains(&Unknown) {
        return View::UnknownOrScopeChanged;
    }
    if (s.target, s.stage, s.recovery) == (Present(i.original), Present(i.staged), Absent) {
        return View::Prepared;
    }
    if (s.target, s.stage, s.recovery) == (Absent, Present(i.staged), Present(i.original)) {
        return View::ArchivedGap;
    }
    if (s.target, s.stage, s.recovery) == (Present(i.staged), Absent, Present(i.original)) {
        return View::PublishedAndRetained;
    }
    View::ForeignOrAmbiguous
}
/// Read-only on restart. Even exact physical evidence cannot create fresh
/// write authority. No auto-retry, rollback, reattach, delete, or baseline
/// adoption. Committed receipt also needs a restart reconciliation gate:
/// Windows namespace persistence after sudden power loss is NOT inferred.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Restart {
    Hold { phase: Phase, view: View },
    CommittedReceiptReview,
}
pub(crate) fn restart(i: GapIntent, phase: Phase, s: Snapshot) -> Restart {
    let view = classify(i, s);
    if phase == Phase::Committed && view == View::PublishedAndRetained {
        Restart::CommittedReceiptReview
    } else {
        Restart::Hold { phase, view }
    }
}
/// This capability is constructed by live explicit owner only, after acquiring
/// original+stage+all target/recovery ancestor leases and journal reservation.
/// Reject alternate users, reparse/hardlink/CF/unknown/dirty source, ambiguous
/// parent, cross-volume, unsupported ACL/deadline, stale remote/selection.
/// Require original private owner ACL (not merely private recovery parent);
/// Windows traversal bypass may expose a broadly readable moved leaf.
/// Recovery directory's ordinary private ACL must be proven; old source ACL
/// retained and must not be broadened. No content cleanup API exists here.
pub(crate) trait GapBackend {
    type Held;
    type Published;
    fn hold_live(&mut self, intent: GapIntent) -> Result<Option<Self::Held>>;
    fn observe_held(&mut self, held: &Self::Held, intent: GapIntent) -> Result<Snapshot>;
    fn authority_current(&mut self, held: &Self::Held, intent: GapIntent) -> Result<bool>;
    // Native rename original SAME open object to absent owned recovery leaf,
    // with ReplaceIfExists=0. Marshal exact destination under retained parent,
    // never reopen original path or fall back to fs::rename/MoveFileEx/ReplaceFile.
    fn archive_no_replace(&mut self, held: &mut Self::Held, intent: GapIntent) -> Result<()>;
    // Native rename SAME staged object to original target using ReplaceIfExists=0.
    // Race with a recreated name MUST fail; old original remains in recovery.
    fn publish_no_replace(
        &mut self,
        held: &mut Self::Held,
        intent: GapIntent,
    ) -> Result<Self::Published>;
    // Require new held object ID + retained old archive identity and current
    // authority. On Windows existing sync_dir is a NO-OP; do not claim power-loss
    // durability until supported namespace flush/reconciliation is qualified.
    fn post_publish(
        &mut self,
        held: &Self::Held,
        published: &Self::Published,
        intent: GapIntent,
    ) -> Result<LocalIdentity>;
}
/// Caller stores these subphases in the existing R3 pull journal; one writer.
/// Persist before returning. If storage fails, move is not attempted.
/// Final baseline CAS and terminal receipt must be SAME SQLite transaction,
/// all original/stage/published/parent handles kept through it.
/// No separate journal commit, no automatic journal clear on Drop.
pub(crate) trait GapJournal {
    fn create_prepared(&mut self, i: GapIntent) -> Result<()>;
    fn cas(&mut self, i: GapIntent, old: Phase, new: Phase) -> Result<()>;
}
#[derive(Debug)]
pub(crate) enum GapResult<P> {
    Legacy,
    Unsupported,
    Published {
        intent: GapIntent,
        published: P,
        identity: LocalIdentity,
    },
}
/// This function starts a new live operation only. No resume argument; a
/// pending operation causes create_prepared to fail. Returned Published is
/// NOT a committed baseline; caller retains live complete lease and commits
/// exact terminal journal receipt atomically with baseline update.
pub(crate) fn run_live<B: GapBackend, J: GapJournal>(
    policy: GapPolicy,
    i: GapIntent,
    backend: &mut B,
    journal: &mut J,
) -> Result<GapResult<(B::Held, B::Published)>> {
    if policy == GapPolicy::LegacyUnchanged {
        return Ok(GapResult::Legacy);
    }
    ensure!(i.valid(), "invalid gap intent");
    let Some(mut held) = backend.hold_live(i)? else {
        return Ok(GapResult::Unsupported);
    };
    ensure!(
        backend.authority_current(&held, i)?
            && classify(i, backend.observe_held(&held, i)?) == View::Prepared,
        "gap preflight changed"
    );
    journal.create_prepared(i)?;
    // Recheck AFTER durable journal transition, before same-handle move.
    journal.cas(i, Phase::Prepared, Phase::ArchiveMayHaveMoved)?;
    ensure!(
        backend.authority_current(&held, i)?
            && classify(i, backend.observe_held(&held, i)?) == View::Prepared,
        "gap archive authority changed"
    );
    backend.archive_no_replace(&mut held, i)?;
    ensure!(
        classify(i, backend.observe_held(&held, i)?) == View::ArchivedGap,
        "archive result uncertain or target recreated"
    );
    journal.cas(i, Phase::ArchiveMayHaveMoved, Phase::Archived)?;
    // User-visible pathname gap starts at archive. No attempt to restore it
    // automatically even if this check fails; preserve recovery and stage.
    journal.cas(i, Phase::Archived, Phase::PublishMayHaveMoved)?;
    ensure!(
        backend.authority_current(&held, i)?
            && classify(i, backend.observe_held(&held, i)?) == View::ArchivedGap,
        "gap publication authority changed"
    );
    // Exact no-replace must still reject a target created after last check.
    let published = backend.publish_no_replace(&mut held, i)?;
    ensure!(
        classify(i, backend.observe_held(&held, i)?) == View::PublishedAndRetained,
        "publish result uncertain"
    );
    let identity = backend.post_publish(&held, &published, i)?;
    ensure!(
        identity.volume == i.staged.id.volume
            && identity.file_id == i.staged.id.file
            && identity.parent_chain == i.target.parent_chain
            && backend.authority_current(&held, i)?,
        "published current identity unconfirmed"
    );
    journal.cas(i, Phase::PublishMayHaveMoved, Phase::Published)?;
    // The caller receives both live leases, not a path or standalone token.
    Ok(GapResult::Published {
        intent: i,
        published: (held, published),
        identity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_store::direct_reverse_plan::{CommonBaseline, LocalVersion};
    fn cv(n: u8) -> ContentVersion {
        ContentVersion {
            bytes: 3,
            digest: [n; 32],
        }
    }
    fn facts() -> GapIntent {
        let scope = ItemScope {
            owner: [1; 32],
            epoch: 2,
            item: [3; 32],
        };
        let remote = RemoteVersion {
            scope,
            proof: RemoteVersionProof::StrongConditional { token: [5; 32] },
            content: cv(2),
        };
        let identity = LocalIdentity {
            volume: 1,
            file_id: [6; 16],
            parent_chain: [8; 32],
        };
        let local = LocalVersion {
            scope,
            identity,
            content: cv(1),
        };
        let pull = PullIntent {
            baseline: CommonBaseline {
                scope,
                local: identity,
                remote: RemoteVersionProof::StrongConditional { token: [13; 32] },
                content: cv(1),
            },
            local,
            remote,
            stage: LocalIdentity {
                file_id: [7; 16],
                ..identity
            },
        };
        GapIntent {
            operation: [4; 32],
            scope,
            remote,
            pull,
            original: Object {
                id: ObjectId {
                    volume: 1,
                    file: [6; 16],
                },
                content: cv(1),
            },
            staged: Object {
                id: ObjectId {
                    volume: 1,
                    file: [7; 16],
                },
                content: cv(2),
            },
            target: Location {
                parent_chain: [8; 32],
                name_id: [9; 32],
            },
            stage: Location {
                parent_chain: [8; 32],
                name_id: [10; 32],
            },
            recovery: Location {
                parent_chain: [11; 32],
                name_id: [12; 32],
            },
        }
    }
    fn snap(i: GapIntent, v: View) -> Snapshot {
        use Slot::*;
        let (target, stage, recovery) = match v {
            View::Prepared => (Present(i.original), Present(i.staged), Absent),
            View::ArchivedGap => (Absent, Present(i.staged), Present(i.original)),
            View::PublishedAndRetained => (Present(i.staged), Absent, Present(i.original)),
            View::ForeignOrAmbiguous => (OccupiedUnknown, Present(i.staged), Present(i.original)),
            View::UnknownOrScopeChanged => (Unknown, Present(i.staged), Present(i.original)),
        };
        Snapshot {
            scope: i.scope,
            target,
            stage,
            recovery,
            target_parent: i.target.parent_chain,
            stage_parent: i.stage.parent_chain,
            recovery_parent: i.recovery.parent_chain,
        }
    }
    #[derive(Default)]
    struct Journal {
        rec: Option<(GapIntent, Phase)>,
        fail: Option<Phase>,
    }
    impl GapJournal for Journal {
        fn create_prepared(&mut self, i: GapIntent) -> Result<()> {
            ensure!(self.rec.is_none(), "pending");
            ensure!(self.fail != Some(Phase::Prepared), "crash");
            self.rec = Some((i, Phase::Prepared));
            Ok(())
        }
        fn cas(&mut self, i: GapIntent, a: Phase, b: Phase) -> Result<()> {
            ensure!(self.rec == Some((i, a)), "CAS");
            ensure!(self.fail != Some(b), "crash");
            self.rec = Some((i, b));
            Ok(())
        }
    }
    struct Backend {
        view: View,
        cap: bool,
        current: bool,
        archive_error: bool,
        publish_error: bool,
        race_archive: bool,
        race_publish: bool,
        calls: Vec<&'static str>,
    }
    impl Backend {
        fn new() -> Self {
            Self {
                view: View::Prepared,
                cap: true,
                current: true,
                archive_error: false,
                publish_error: false,
                race_archive: false,
                race_publish: false,
                calls: vec![],
            }
        }
    }
    impl GapBackend for Backend {
        type Held = ();
        type Published = ();
        fn hold_live(&mut self, _: GapIntent) -> Result<Option<()>> {
            self.calls.push("hold");
            Ok(self.cap.then_some(()))
        }
        fn observe_held(&mut self, _: &(), i: GapIntent) -> Result<Snapshot> {
            Ok(snap(i, self.view))
        }
        fn authority_current(&mut self, _: &(), _: GapIntent) -> Result<bool> {
            Ok(self.current)
        }
        fn archive_no_replace(&mut self, _: &mut (), _: GapIntent) -> Result<()> {
            self.calls.push("archive");
            ensure!(self.view == View::Prepared, "no-clobber archive");
            self.view = if self.race_archive {
                View::ForeignOrAmbiguous
            } else {
                View::ArchivedGap
            };
            ensure!(!self.archive_error, "archive return uncertain");
            Ok(())
        }
        fn publish_no_replace(&mut self, _: &mut (), _: GapIntent) -> Result<()> {
            self.calls.push("publish");
            if self.race_publish {
                self.view = View::ForeignOrAmbiguous;
            }
            ensure!(self.view == View::ArchivedGap, "target occupied");
            self.view = View::PublishedAndRetained;
            ensure!(!self.publish_error, "publish return uncertain");
            Ok(())
        }
        fn post_publish(&mut self, _: &(), _: &(), i: GapIntent) -> Result<LocalIdentity> {
            Ok(LocalIdentity {
                volume: i.staged.id.volume,
                file_id: i.staged.id.file,
                parent_chain: i.target.parent_chain,
            })
        }
    }
    #[test]
    fn legacy_and_unsupported_do_not_touch_journal_or_move() {
        let i = facts();
        let mut b = Backend::new();
        let mut j = Journal::default();
        assert!(matches!(
            run_live(GapPolicy::LegacyUnchanged, i, &mut b, &mut j).unwrap(),
            GapResult::Legacy
        ));
        assert!(b.calls.is_empty() && j.rec.is_none());
        b.cap = false;
        assert!(matches!(
            run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).unwrap(),
            GapResult::Unsupported
        ));
        assert_eq!(b.calls, ["hold"]);
        assert!(j.rec.is_none());
    }
    #[test]
    fn complete_live_retains_old_and_returns_leases_not_commit() {
        let i = facts();
        let mut b = Backend::new();
        let mut j = Journal::default();
        assert!(matches!(
            run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).unwrap(),
            GapResult::Published { .. }
        ));
        assert_eq!(j.rec, Some((i, Phase::Published)));
        assert_eq!(b.calls, ["hold", "archive", "publish"]);
        assert_eq!(classify(i, snap(i, b.view)), View::PublishedAndRetained);
    }
    #[test]
    fn every_durable_phase_crash_never_replays_automatically() {
        let i = facts();
        for phase in [
            Phase::Prepared,
            Phase::ArchiveMayHaveMoved,
            Phase::Archived,
            Phase::PublishMayHaveMoved,
            Phase::Published,
            Phase::Committed,
        ] {
            for view in [
                View::Prepared,
                View::ArchivedGap,
                View::PublishedAndRetained,
                View::ForeignOrAmbiguous,
                View::UnknownOrScopeChanged,
            ] {
                let result = restart(i, phase, snap(i, view));
                if phase == Phase::Committed && view == View::PublishedAndRetained {
                    assert_eq!(result, Restart::CommittedReceiptReview);
                } else {
                    assert_eq!(result, Restart::Hold { phase, view });
                }
            }
        }
    }
    #[test]
    fn journal_failure_before_each_move_or_receipt_preserves_expected_slots() {
        let i = facts();
        for (fail, view, calls) in [
            (Phase::Prepared, View::Prepared, vec!["hold"]),
            (Phase::ArchiveMayHaveMoved, View::Prepared, vec!["hold"]),
            (Phase::Archived, View::ArchivedGap, vec!["hold", "archive"]),
            (
                Phase::PublishMayHaveMoved,
                View::ArchivedGap,
                vec!["hold", "archive"],
            ),
            (
                Phase::Published,
                View::PublishedAndRetained,
                vec!["hold", "archive", "publish"],
            ),
        ] {
            let mut b = Backend::new();
            let mut j = Journal {
                rec: None,
                fail: Some(fail),
            };
            assert!(run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).is_err());
            assert_eq!(b.view, view);
            assert_eq!(b.calls, calls);
        }
    }
    #[test]
    fn archive_return_uncertain_retains_old_before_any_publish() {
        let i = facts();
        let mut b = Backend::new();
        b.archive_error = true;
        let mut j = Journal::default();
        assert!(run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).is_err());
        assert_eq!(j.rec, Some((i, Phase::ArchiveMayHaveMoved)));
        assert_eq!(b.view, View::ArchivedGap);
        assert_eq!(b.calls, ["hold", "archive"]);
    }
    #[test]
    fn recreated_target_before_or_during_publish_never_overwritten() {
        let i = facts();
        for before in [true, false] {
            let mut b = Backend::new();
            b.race_archive = before;
            b.race_publish = !before;
            let mut j = Journal::default();
            assert!(run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).is_err());
            assert_eq!(b.view, View::ForeignOrAmbiguous);
            assert_eq!(
                j.rec.unwrap().1,
                if before {
                    Phase::ArchiveMayHaveMoved
                } else {
                    Phase::PublishMayHaveMoved
                }
            );
            let n = b.calls.len();
            assert!(matches!(
                restart(i, j.rec.unwrap().1, snap(i, b.view)),
                Restart::Hold { .. }
            ));
            assert_eq!(b.calls.len(), n);
        }
    }
    #[test]
    fn uncertain_publish_and_stale_authority_hold() {
        let i = facts();
        let mut b = Backend::new();
        b.publish_error = true;
        let mut j = Journal::default();
        assert!(run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).is_err());
        assert_eq!(j.rec, Some((i, Phase::PublishMayHaveMoved)));
        assert_eq!(b.view, View::PublishedAndRetained);
        let mut b = Backend::new();
        b.current = false;
        let mut j = Journal::default();
        assert!(run_live(GapPolicy::ExplicitAcceptNonAtomicGap, i, &mut b, &mut j).is_err());
        assert!(j.rec.is_none());
        assert_eq!(b.calls, ["hold"]);
    }
    #[test]
    fn wrong_parent_scope_cross_volume_or_replaced_original_holds() {
        let i = facts();
        let mut s = snap(i, View::Prepared);
        s.target_parent = [99; 32];
        assert_eq!(classify(i, s), View::UnknownOrScopeChanged);
        let mut s = snap(i, View::Prepared);
        s.scope.epoch += 1;
        assert_eq!(classify(i, s), View::UnknownOrScopeChanged);
        let mut s = snap(i, View::Prepared);
        s.target = Slot::Present(Object {
            id: ObjectId {
                volume: 1,
                file: [55; 16],
            },
            content: i.original.content,
        });
        assert_eq!(classify(i, s), View::ForeignOrAmbiguous);
        let mut bad = i;
        bad.staged.id.volume = 2;
        assert!(!bad.valid());
        let mut bad = i;
        bad.remote.proof = RemoteVersionProof::StrongConditional { token: [0; 32] };
        assert!(!bad.valid());
        let mut bad = i;
        bad.pull.local.content = cv(9);
        assert!(!bad.valid());
        let mut bad = i;
        bad.pull.baseline.remote = bad.remote.proof;
        assert!(!bad.valid());
        let mut bad = i;
        bad.pull.baseline.remote = RemoteVersionProof::AuthenticatedImmutable {
            generation: 2,
            object: [13; 32],
        };
        assert!(!bad.valid());
        let mut bad = i;
        bad.stage.parent_chain = [42; 32];
        bad.pull.stage.parent_chain = [42; 32];
        assert!(!bad.valid());
    }
}
