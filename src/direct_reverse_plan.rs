//! Detached pure Direct reverse-sync planning candidate. No provider, file I/O,
//! journal, config, or production caller. Existing Direct behavior is unchanged.
//! A candidate is evidence for a later guarded transaction, never permission to
//! overwrite, delete, adopt, or advance a baseline by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PullPolicy {
    LegacyDisabled,
    ExplicitEnabled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContentVersion {
    pub bytes: u64,
    pub digest: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ItemScope {
    pub owner: [u8; 32],
    pub epoch: u64,
    pub item: [u8; 32],
}
impl ItemScope {
    fn valid(self) -> bool {
        self.epoch > 0 && self.owner != [0; 32] && self.item != [0; 32]
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalIdentity {
    pub volume: u64,
    pub file_id: [u8; 16],
    pub parent_chain: [u8; 32],
}
impl LocalIdentity {
    fn valid(self) -> bool {
        self.volume != 0 && self.file_id != [0; 16] && self.parent_chain != [0; 32]
    }
}
// Verified by the eventual provider adapter, not parsed from request input.
// A weak ETag, size or mtime alone can never produce one of these proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RemoteVersionProof {
    StrongConditional { token: [u8; 32] },
    AuthenticatedImmutable { generation: u64, object: [u8; 32] },
}
impl RemoteVersionProof {
    fn valid(self) -> bool {
        match self {
            Self::StrongConditional { token } => token != [0; 32],
            Self::AuthenticatedImmutable { generation, object } => {
                generation > 0 && object != [0; 32]
            }
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LocalVersion {
    pub scope: ItemScope,
    pub identity: LocalIdentity,
    pub content: ContentVersion,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RemoteVersion {
    pub scope: ItemScope,
    pub proof: RemoteVersionProof,
    pub content: ContentVersion,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Observation<T> {
    Unknown,
    Absent(ItemScope),
    Present(T),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CommonBaseline {
    pub scope: ItemScope,
    pub local: LocalIdentity,
    pub remote: RemoteVersionProof,
    pub content: ContentVersion,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HoldReason {
    NoCommonBaseline,
    UnknownObservation,
    ScopeMismatch,
    InvalidEvidence,
    LocalIdentityChanged,
    RemoteProofInconsistent,
    RemoteProofKindChanged,
    StaleRemoteGeneration,
    AbsenceNoDelete,
    RemoteTokenChurn,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    // Explicit: caller keeps original one-way implementation; this pure planner
    // is never a new gate on the current default behavior.
    LegacyUnchanged,
    Hold(HoldReason),
    NoChange,
    // Content now equal or metadata moved; re-observe both before any journaled
    // common-baseline adoption. No physical publication is planned.
    ReobserveEqual {
        baseline: CommonBaseline,
        local: LocalVersion,
        remote: RemoteVersion,
    },
    // Later upload/download must bind these exact observations and retain local
    // object+parent authority; no writes or deletes follow automatically.
    UploadCandidate {
        baseline: CommonBaseline,
        local: LocalVersion,
        remote: RemoteVersion,
    },
    DownloadCandidate {
        baseline: CommonBaseline,
        local: LocalVersion,
        remote: RemoteVersion,
    },
    ConflictPreserveBoth {
        baseline: CommonBaseline,
        local: LocalVersion,
        remote: RemoteVersion,
    },
}
pub(crate) fn plan(
    policy: PullPolicy,
    baseline: Option<CommonBaseline>,
    local: Observation<LocalVersion>,
    remote: Observation<RemoteVersion>,
) -> Plan {
    use HoldReason::*;
    use Observation::*;
    use Plan::*;
    if policy == PullPolicy::LegacyDisabled {
        return LegacyUnchanged;
    }
    let Some(b) = baseline else {
        return Hold(NoCommonBaseline);
    };
    if !b.scope.valid() || !b.local.valid() || !b.remote.valid() {
        return Hold(InvalidEvidence);
    }
    let local_scope = match local {
        Unknown => return Hold(UnknownObservation),
        Absent(s) => s,
        Present(v) => v.scope,
    };
    let remote_scope = match remote {
        Unknown => return Hold(UnknownObservation),
        Absent(s) => s,
        Present(v) => v.scope,
    };
    if local_scope != b.scope || remote_scope != b.scope {
        return Hold(ScopeMismatch);
    }
    let (Present(l), Present(r)) = (local, remote) else {
        return Hold(AbsenceNoDelete);
    };
    if !l.identity.valid() || !r.proof.valid() {
        return Hold(InvalidEvidence);
    }
    // Same bytes under a replaced local object or moved ancestor is not permission
    // to overwrite it. A new local baseline needs explicit owner reconciliation.
    if l.identity != b.local {
        return Hold(LocalIdentityChanged);
    }
    // A changed proof protocol is not automatic adoption; authenticated immutable
    // generations cannot roll back or fork within the same owner namespace.
    match (b.remote, r.proof) {
        (
            RemoteVersionProof::StrongConditional { .. },
            RemoteVersionProof::StrongConditional { .. },
        ) => {}
        (
            RemoteVersionProof::AuthenticatedImmutable {
                generation: old,
                object: prior,
            },
            RemoteVersionProof::AuthenticatedImmutable {
                generation: new,
                object: current,
            },
        ) => {
            if new < old {
                return Hold(StaleRemoteGeneration);
            }
            if new == old && current != prior {
                return Hold(RemoteProofInconsistent);
            }
        }
        _ => return Hold(RemoteProofKindChanged),
    }
    let local_changed = l.content != b.content;
    let remote_changed = r.content != b.content;
    // Reused supposedly immutable/conditional token for changed bytes: refuse.
    if remote_changed && r.proof == b.remote {
        return Hold(RemoteProofInconsistent);
    }
    // A new remote token with unchanged bytes is not an ordinary local-only
    // edit if local content has also changed. Require current owner reconciliation.
    if !remote_changed && r.proof != b.remote && local_changed {
        return Hold(RemoteTokenChurn);
    }
    match (local_changed, remote_changed) {
        (false, false) => {
            if r.proof == b.remote {
                NoChange
            } else {
                ReobserveEqual {
                    baseline: b,
                    local: l,
                    remote: r,
                }
            }
        }
        (true, false) => UploadCandidate {
            baseline: b,
            local: l,
            remote: r,
        },
        (false, true) => DownloadCandidate {
            baseline: b,
            local: l,
            remote: r,
        },
        (true, true) => {
            if l.content == r.content {
                ReobserveEqual {
                    baseline: b,
                    local: l,
                    remote: r,
                }
            } else {
                ConflictPreserveBoth {
                    baseline: b,
                    local: l,
                    remote: r,
                }
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn c(n: u8) -> ContentVersion {
        ContentVersion {
            bytes: 17,
            digest: [n; 32],
        }
    }
    fn scope() -> ItemScope {
        ItemScope {
            owner: [1; 32],
            epoch: 1,
            item: [2; 32],
        }
    }
    fn id() -> LocalIdentity {
        LocalIdentity {
            volume: 7,
            file_id: [3; 16],
            parent_chain: [4; 32],
        }
    }
    fn token(n: u8) -> RemoteVersionProof {
        RemoteVersionProof::StrongConditional { token: [n; 32] }
    }
    fn base() -> CommonBaseline {
        CommonBaseline {
            scope: scope(),
            local: id(),
            remote: token(1),
            content: c(1),
        }
    }
    fn local(n: u8) -> LocalVersion {
        LocalVersion {
            scope: scope(),
            identity: id(),
            content: c(n),
        }
    }
    fn remote(n: u8, t: u8) -> RemoteVersion {
        RemoteVersion {
            scope: scope(),
            proof: token(t),
            content: c(n),
        }
    }
    fn decide(l: Observation<LocalVersion>, r: Observation<RemoteVersion>) -> Plan {
        plan(PullPolicy::ExplicitEnabled, Some(base()), l, r)
    }
    #[test]
    fn legacy_default_never_changes_existing_one_way_path() {
        assert_eq!(
            plan(
                PullPolicy::LegacyDisabled,
                None,
                Observation::Unknown,
                Observation::Unknown
            ),
            Plan::LegacyUnchanged
        )
    }
    #[test]
    fn remote_only_candidate_exact_and_same_length_changed_digest() {
        let l = local(1);
        let r = remote(2, 2);
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(r)),
            Plan::DownloadCandidate {
                baseline: base(),
                local: l,
                remote: r
            }
        )
    }
    #[test]
    fn local_only_upload_and_noop() {
        let l = local(2);
        let r = remote(1, 1);
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(r)),
            Plan::UploadCandidate {
                baseline: base(),
                local: l,
                remote: r
            }
        );
        assert_eq!(
            decide(Observation::Present(local(1)), Observation::Present(r)),
            Plan::NoChange
        )
    }
    #[test]
    fn both_diverged_preserve_exact_both_and_equal_requires_reobservation() {
        let l = local(2);
        let r = remote(3, 2);
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(r)),
            Plan::ConflictPreserveBoth {
                baseline: base(),
                local: l,
                remote: r
            }
        );
        let r = remote(2, 2);
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(r)),
            Plan::ReobserveEqual {
                baseline: base(),
                local: l,
                remote: r
            }
        )
    }
    #[test]
    fn absence_never_deletes_or_adopts_and_unknown_fails_closed() {
        for (l, r) in [
            (
                Observation::Absent(scope()),
                Observation::Present(remote(2, 2)),
            ),
            (Observation::Present(local(2)), Observation::Absent(scope())),
            (Observation::Absent(scope()), Observation::Absent(scope())),
        ] {
            assert_eq!(decide(l, r), Plan::Hold(HoldReason::AbsenceNoDelete));
        }
        assert_eq!(
            decide(Observation::Present(local(1)), Observation::Unknown),
            Plan::Hold(HoldReason::UnknownObservation)
        );
        assert_eq!(
            plan(
                PullPolicy::ExplicitEnabled,
                None,
                Observation::Present(local(1)),
                Observation::Present(remote(1, 1))
            ),
            Plan::Hold(HoldReason::NoCommonBaseline)
        )
    }
    #[test]
    fn epoch_scope_local_object_and_parent_changes_are_not_overwrite_authority() {
        let mut l = local(1);
        l.scope.epoch = 2;
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(remote(2, 2))),
            Plan::Hold(HoldReason::ScopeMismatch)
        );
        let mut l = local(1);
        l.identity.file_id = [7; 16];
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(remote(2, 2))),
            Plan::Hold(HoldReason::LocalIdentityChanged)
        );
        let mut l = local(1);
        l.identity.parent_chain = [9; 32];
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(remote(2, 2))),
            Plan::Hold(HoldReason::LocalIdentityChanged)
        )
    }
    #[test]
    fn remote_proof_reuse_and_churn_are_not_authority() {
        assert_eq!(
            decide(
                Observation::Present(local(1)),
                Observation::Present(remote(2, 1))
            ),
            Plan::Hold(HoldReason::RemoteProofInconsistent)
        );
        assert_eq!(
            decide(
                Observation::Present(local(2)),
                Observation::Present(remote(1, 2))
            ),
            Plan::Hold(HoldReason::RemoteTokenChurn)
        );
        let l = local(1);
        let r = remote(1, 2);
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(r)),
            Plan::ReobserveEqual {
                baseline: base(),
                local: l,
                remote: r
            }
        );
        assert_eq!(
            decide(Observation::Present(l), Observation::Present(remote(2, 0))),
            Plan::Hold(HoldReason::InvalidEvidence)
        )
    }
    #[test]
    fn immutable_generation_must_not_rollback_fork_or_change_proof_kind() {
        let mut b = base();
        b.remote = RemoteVersionProof::AuthenticatedImmutable {
            generation: 2,
            object: [5; 32],
        };
        let l = Observation::Present(local(1));
        let mut r = remote(2, 2);
        assert_eq!(
            plan(
                PullPolicy::ExplicitEnabled,
                Some(b),
                l,
                Observation::Present(r)
            ),
            Plan::Hold(HoldReason::RemoteProofKindChanged)
        );
        r.proof = RemoteVersionProof::AuthenticatedImmutable {
            generation: 3,
            object: [6; 32],
        };
        assert!(matches!(
            plan(
                PullPolicy::ExplicitEnabled,
                Some(b),
                l,
                Observation::Present(r)
            ),
            Plan::DownloadCandidate { .. }
        ));
        r.proof = RemoteVersionProof::AuthenticatedImmutable {
            generation: 1,
            object: [5; 32],
        };
        assert_eq!(
            plan(
                PullPolicy::ExplicitEnabled,
                Some(b),
                l,
                Observation::Present(r)
            ),
            Plan::Hold(HoldReason::StaleRemoteGeneration)
        );
        r.proof = RemoteVersionProof::AuthenticatedImmutable {
            generation: 2,
            object: [6; 32],
        };
        assert_eq!(
            plan(
                PullPolicy::ExplicitEnabled,
                Some(b),
                l,
                Observation::Present(r)
            ),
            Plan::Hold(HoldReason::RemoteProofInconsistent)
        );
        r.proof = RemoteVersionProof::AuthenticatedImmutable {
            generation: 0,
            object: [5; 32],
        };
        assert_eq!(
            plan(
                PullPolicy::ExplicitEnabled,
                Some(b),
                l,
                Observation::Present(r)
            ),
            Plan::Hold(HoldReason::InvalidEvidence)
        );
    }
}
