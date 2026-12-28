//! Test-only prospective V3 structural model. No production entry point:
//! no root registration, database/queue schema, COM, policy or publisher change.
//! Synthetic witnesses below do not attest ownership or a real committed layout.
//! A future caller must obtain them from the authenticated current repository
//! and retained live root/item lease, not a UI checkbox, Plan or projection receipt.
//! Existing V2 admission/acknowledgement remains independent and mandatory.
use crate::explorer_joint_policy_owner::FullVector;
use crate::large_file_chunk::Extent;

type Digest = [u8; 32];
type Generation = [u8; 16];
type Resource = (u8, u16);
type Definition = (u8, &'static str);

const V2_DEFINITIONS: [Definition; 6] = [
    (1, "CloudSync selection scope / 同步范围"),
    (2, "CloudSync sync status / 同步状态"),
    (3, "CloudSync encryption policy / 加密策略"),
    (4, "CloudSync compression policy / 压缩策略"),
    (5, "CloudSync packing policy / 打包策略"),
    (6, "CloudSync preview policy / 预览策略"),
];
const V3_DEFINITIONS: [Definition; 7] = [
    V2_DEFINITIONS[0],
    V2_DEFINITIONS[1],
    V2_DEFINITIONS[2],
    V2_DEFINITIONS[3],
    V2_DEFINITIONS[4],
    V2_DEFINITIONS[5],
    (7, "CloudSync large-file splitting / 大文件分片"),
];
const SPLIT_RESOURCE: Resource = (7, 245);
const SPLIT_VALUE: &str = "Large-file splitting active / 已采用大文件分片";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SchemaVersion {
    V2,
    V3,
}
#[derive(Clone, Copy)]
struct Registration<'a> {
    version: SchemaVersion,
    generation: Generation,
    root: Digest,
    definitions: &'a [Definition],
}
impl Registration<'_> {
    fn matches(self, vector: FullVector) -> bool {
        let exact = match self.version {
            SchemaVersion::V2 => self.definitions == V2_DEFINITIONS.as_slice(),
            SchemaVersion::V3 => self.definitions == V3_DEFINITIONS.as_slice(),
        };
        exact
            && self.generation != [0; 16]
            && self.root != [0; 32]
            && self.root == vector.item.key.root
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ItemKind {
    File,
    Directory,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Format {
    Plain,
    RcloneMetadata,
    OpenList,
    Managed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommitState {
    Committed,
    Staged,
}

/// The exact observed current item+policy/catalog tuple. In production this
/// would require a new authenticated committed-layout reader. A directory
/// never receives a file-layout badge simply because a policy or child is split.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LayoutObservation {
    registration: Generation,
    vector: FullVector,
    kind: ItemKind,
    state: CommitState,
    format: Format,
    extent: Extent,
    wire_bytes: u64,
    wire_digest: Digest,
    data_parts: u32,
    metadata_members: u32,
    layout_digest: Digest,
    complete_census_digest: Digest,
    commit_receipt: Digest,
}
impl LayoutObservation {
    fn valid(self) -> bool {
        if self.registration == [0; 16]
            || self.vector.resources().is_none()
            || self.kind != ItemKind::File
            || self.state != CommitState::Committed
            || self.wire_bytes > i64::MAX as u64
            || self.data_parts == 0
            || self.data_parts > 65_536
            || self.metadata_members > 3
            || [
                self.wire_digest,
                self.layout_digest,
                self.complete_census_digest,
                self.commit_receipt,
            ]
            .into_iter()
            .any(|d| d == [0; 32])
        {
            return false;
        }
        match self.format {
            Format::Plain => {
                self.extent == Extent::Plain && self.data_parts == 1 && self.metadata_members == 0
            }
            Format::RcloneMetadata => {
                self.extent == Extent::DeclaredMetadata
                    && self.metadata_members == 1
                    && self.valid_data_parts()
            }
            Format::OpenList | Format::Managed => {
                self.extent == Extent::TrustedExpectedSize && self.valid_data_parts()
            }
        }
    }
    fn valid_data_parts(self) -> bool {
        // A one-part verified wrapper may be empty or small; it is not split.
        // For actual splitting every data part must be nonempty; markers do not count.
        self.data_parts == 1
            || (self.data_parts >= 2 && u64::from(self.data_parts) <= self.wire_bytes)
    }
    fn split(self) -> bool {
        self.format != Format::Plain && self.data_parts >= 2
    }
    fn same_item(self, other: Self) -> bool {
        let a = self.vector.item;
        let b = other.vector.item;
        self.registration == other.registration
            && a.key == b.key
            && a.owner_scope == b.owner_scope
            && a.owner_epoch == b.owner_epoch
            && a.logical_item == b.logical_item
            && a.binding_digest == b.binding_digest
            && a.path_digest == b.path_digest
    }
    fn same_layout(self, other: Self) -> bool {
        let a = self.vector.policy;
        let b = other.vector.policy;
        self.format == other.format
            && self.extent == other.extent
            && self.wire_bytes == other.wire_bytes
            && self.wire_digest == other.wire_digest
            && self.data_parts == other.data_parts
            && self.metadata_members == other.metadata_members
            && self.layout_digest == other.layout_digest
            && self.complete_census_digest == other.complete_census_digest
            && self.commit_receipt == other.commit_receipt
            && a.catalog_digest == b.catalog_digest
            && a.manifest_digest == b.manifest_digest
            && a.source_digest == b.source_digest
    }
}

#[derive(Clone, Copy)]
enum Prior {
    Unknown,
    // Model of an independently established existing durable genesis witness.
    Fresh(Digest),
    Acked {
        layout: LayoutObservation,
        ack: Digest,
    },
}
#[derive(Debug, PartialEq, Eq)]
enum SplitTransition {
    Include,
    OmitKnownNonSplit,
    ClearAfterCommittedNonSplit,
}
#[derive(Debug, PartialEq, Eq)]
enum Projection {
    Hold,
    V2(Vec<Resource>),
    V3 {
        resources: Vec<Resource>,
        split: SplitTransition,
    },
}

/// Only an ordered resource projection proposal, not a publish/clear grant.
/// Current live read and verified committed receipt must agree exactly. Prior
/// uncertain attempt is Hold; existing V2 vector validation is reused rather
/// than duplicating/reinterpreting old ID1..6. Actual prior ACK, source
/// readback and owner/queue lifecycle remain independently mandatory.
fn project(
    registration: Registration<'_>,
    vector: FullVector,
    current: Option<LayoutObservation>,
    receipt: Option<LayoutObservation>,
    prior: Prior,
) -> Projection {
    if !registration.matches(vector) {
        return Projection::Hold;
    }
    let Some(mut resources) = vector.resources() else {
        return Projection::Hold;
    };
    if registration.version == SchemaVersion::V2 {
        // Even positive V3 evidence cannot add ID7 to the old contract.
        return Projection::V2(resources);
    }
    let Some(layout) = current else {
        return Projection::Hold;
    };
    if receipt != Some(layout)
        || layout.registration != registration.generation
        || layout.vector != vector
        || !layout.valid()
    {
        return Projection::Hold;
    }
    let transition = match prior {
        Prior::Unknown => return Projection::Hold,
        Prior::Fresh(genesis) => {
            if genesis == [0; 32] || vector.item.fresh_never_attempted != Some(genesis) {
                return Projection::Hold;
            }
            if layout.split() {
                SplitTransition::Include
            } else {
                SplitTransition::OmitKnownNonSplit
            }
        }
        Prior::Acked { layout: old, ack } => {
            let old_policy = old.vector.policy;
            let new_policy = vector.policy;
            if ack == [0; 32]
                || !old.valid()
                || !layout.same_item(old)
                || new_policy.catalog_generation < old_policy.catalog_generation
                || vector.item.scope_epoch < old.vector.item.scope_epoch
                || new_policy.control_generation < old_policy.control_generation
                || new_policy.policy_revision < old_policy.policy_revision
                || (new_policy.catalog_generation == old_policy.catalog_generation
                    && !layout.same_layout(old))
            {
                return Projection::Hold;
            }
            if layout.split() {
                SplitTransition::Include
            } else if old.split() {
                // A different committed successor, never simple omission or a
                // disabled configuration option, is required to remove ID7.
                if new_policy.catalog_generation <= old_policy.catalog_generation
                    || layout.commit_receipt == old.commit_receipt
                    || layout.layout_digest == old.layout_digest
                    || new_policy.manifest_digest == old_policy.manifest_digest
                {
                    return Projection::Hold;
                }
                SplitTransition::ClearAfterCommittedNonSplit
            } else {
                SplitTransition::OmitKnownNonSplit
            }
        }
    };
    if layout.split() {
        resources.push(SPLIT_RESOURCE);
    }
    Projection::V3 {
        resources,
        split: transition,
    }
}

// V3 schema is root-wide, but property 7 is file-layout-only. A qualified
// directory must not lose ordinary V2 prefix updates merely because no file
// layout exists. This is a separate synthetic structural projection, not a
// directory creation, real owner grant, or permission to clear ID7.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DirectoryObservation {
    registration: Generation,
    vector: FullVector,
    kind: ItemKind,
    state: CommitState,
    directory_entry_digest: Digest,
    commit_receipt: Digest,
}
impl DirectoryObservation {
    fn valid(self) -> bool {
        self.kind == ItemKind::Directory
            && self.state == CommitState::Committed
            && self.registration != [0; 16]
            && self.directory_entry_digest != [0; 32]
            && self.commit_receipt != [0; 32]
            && self.vector.resources().is_some()
    }
    fn same_item(self, other: Self) -> bool {
        let a = self.vector.item;
        let b = other.vector.item;
        self.registration == other.registration
            && a.key == b.key
            && a.owner_scope == b.owner_scope
            && a.owner_epoch == b.owner_epoch
            && a.logical_item == b.logical_item
            && a.binding_digest == b.binding_digest
            && a.path_digest == b.path_digest
    }
}
enum DirectoryPrior<'a> {
    Unknown,
    Fresh(Digest),
    Acked {
        directory: DirectoryObservation,
        ack: Digest,
        resources: &'a [Resource],
    },
}
#[derive(Debug, PartialEq, Eq)]
enum DirectoryPrefix {
    Hold,
    V3(Vec<Resource>),
}

/// The actual V2 queue, owner/registration and native ACK remain mandatory.
/// A prior file receipt or an old ACK containing ID7 cannot establish that
/// this directory is a known no-file-layout item. Never clear an unknown
/// prior ID7 just because the current observation looks like a directory.
fn project_directory_prefix(
    registration: Registration<'_>,
    vector: FullVector,
    current: Option<DirectoryObservation>,
    receipt: Option<DirectoryObservation>,
    prior: DirectoryPrior<'_>,
) -> DirectoryPrefix {
    if registration.version != SchemaVersion::V3 || !registration.matches(vector) {
        return DirectoryPrefix::Hold;
    }
    let Some(resources) = vector.resources() else {
        return DirectoryPrefix::Hold;
    };
    let Some(directory) = current else {
        return DirectoryPrefix::Hold;
    };
    if !directory.valid()
        || receipt != Some(directory)
        || directory.registration != registration.generation
        || directory.vector != vector
    {
        return DirectoryPrefix::Hold;
    }
    match prior {
        DirectoryPrior::Unknown => return DirectoryPrefix::Hold,
        DirectoryPrior::Fresh(genesis) => {
            if genesis == [0; 32] || vector.item.fresh_never_attempted != Some(genesis) {
                return DirectoryPrefix::Hold;
            }
        }
        DirectoryPrior::Acked { directory: old, ack, resources: old_resources } => {
            let previous = old.vector.policy;
            let next = vector.policy;
            if ack == [0; 32]
                || !old.valid()
                || !directory.same_item(old)
                || old.vector.resources().as_deref() != Some(old_resources)
                || next.catalog_generation < previous.catalog_generation
                || next.control_generation < previous.control_generation
                || next.policy_revision < previous.policy_revision
                || vector.item.scope_epoch < old.vector.item.scope_epoch
                || (next.catalog_generation == previous.catalog_generation
                    && (directory.directory_entry_digest != old.directory_entry_digest
                        || directory.commit_receipt != old.commit_receipt
                        || next.catalog_digest != previous.catalog_digest
                        || next.manifest_digest != previous.manifest_digest
                        || next.source_digest != previous.source_digest))
            {
                return DirectoryPrefix::Hold;
            }
        }
    }
    DirectoryPrefix::V3(resources)
}

mod tests {
    use super::*;
    use crate::explorer_joint_policy_owner::{ItemKey, JointItem, PositiveBadge};
    use crate::explorer_processor_policy_vector::VerifiedPolicyGlyphState;

    fn base() -> FullVector {
        let item = JointItem {
            key: ItemKey {
                root: [1; 32],
                item: [2; 32],
                physical: [3; 32],
            },
            owner_scope: [4; 32],
            owner_epoch: [5; 32],
            logical_item: [6; 32],
            binding_digest: [7; 32],
            path_digest: [8; 32],
            scope_epoch: 1,
            excluded: false,
            badge: PositiveBadge::KnownAbsent { proof: [9; 32] },
            fresh_never_attempted: Some([10; 32]),
        };
        let policy = VerifiedPolicyGlyphState {
            owner_scope: item.owner_scope,
            owner_epoch: item.owner_epoch,
            logical_item: item.logical_item,
            binding_digest: item.binding_digest,
            path_digest: item.path_digest,
            catalog_generation: 1,
            catalog_digest: [11; 32],
            manifest_digest: [12; 32],
            source_digest: [13; 32],
            control_generation: 1,
            policy_revision: 1,
            policy_digest: [14; 32],
            mask: 15,
        };
        FullVector { item, policy, presentation_revision: 1 }
    }
    fn reg(version: SchemaVersion, definitions: &'static [Definition]) -> Registration<'static> {
        Registration {
            version,
            generation: [15; 16],
            root: [1; 32],
            definitions,
        }
    }
    fn split(vector: FullVector) -> LayoutObservation {
        LayoutObservation {
            registration: [15; 16],
            vector,
            kind: ItemKind::File,
            state: CommitState::Committed,
            format: Format::RcloneMetadata,
            extent: Extent::DeclaredMetadata,
            wire_bytes: 200,
            wire_digest: [16; 32],
            data_parts: 2,
            metadata_members: 1,
            layout_digest: [17; 32],
            complete_census_digest: [18; 32],
            commit_receipt: [19; 32],
        }
    }
    fn plain(vector: FullVector) -> LayoutObservation {
        LayoutObservation {
            format: Format::Plain,
            extent: Extent::Plain,
            data_parts: 1,
            metadata_members: 0,
            layout_digest: [20; 32],
            complete_census_digest: [21; 32],
            commit_receipt: [22; 32],
            ..split(vector)
        }
    }
    fn newer(mut vector: FullVector) -> FullVector {
        vector.policy.catalog_generation += 1;
        vector.policy.catalog_digest = [23; 32];
        vector.policy.manifest_digest = [24; 32];
        vector.policy.source_digest = [25; 32];
        vector.item.fresh_never_attempted = None;
        vector
    }
    const OLD: [Resource; 5] = [(1, 202), (3, 241), (4, 242), (5, 243), (6, 244)];
    fn fresh() -> Prior {
        Prior::Fresh([10; 32])
    }
    fn ack(old: LayoutObservation) -> Prior {
        Prior::Acked {
            layout: old,
            ack: [26; 32],
        }
    }
    #[test]
    fn v2_contract_stays_six_definitions_and_old_resources() {
        let v = base();
        let s = split(v);
        assert_eq!(&V3_DEFINITIONS[..6], V2_DEFINITIONS.as_slice());
        assert_eq!(v.resources(), Some(OLD.to_vec()));
        assert_eq!(
            project(
                reg(SchemaVersion::V2, &V2_DEFINITIONS),
                v,
                Some(s),
                Some(s),
                fresh()
            ),
            Projection::V2(OLD.to_vec())
        );
        assert_eq!(
            project(
                reg(SchemaVersion::V2, &V3_DEFINITIONS),
                v,
                Some(s),
                Some(s),
                fresh()
            ),
            Projection::Hold
        );
        assert_eq!(
            project(
                reg(SchemaVersion::V3, &V2_DEFINITIONS),
                v,
                Some(s),
                Some(s),
                fresh()
            ),
            Projection::Hold
        );
        let mut conflict = v;
        conflict.item.excluded = true;
        conflict.item.badge = PositiveBadge::Conflict { cause: [27; 32] };
        assert_eq!(
            project(
                reg(SchemaVersion::V2, &V2_DEFINITIONS),
                conflict,
                None,
                None,
                Prior::Unknown
            ),
            Projection::V2(vec![
                (1, 231),
                (2, 233),
                (3, 241),
                (4, 242),
                (5, 243),
                (6, 244)
            ])
        );
        assert_eq!(
            SPLIT_VALUE,
            "Large-file splitting active / 已采用大文件分片"
        );
    }
    #[test]
    fn v3_directory_prefix_requires_typed_current_identity_and_prior_without_id7() {
        let v = base();
        let r = reg(SchemaVersion::V3, &V3_DEFINITIONS);
        let dir = DirectoryObservation {
            registration: r.generation,
            vector: v,
            kind: ItemKind::Directory,
            state: CommitState::Committed,
            directory_entry_digest: [31; 32],
            commit_receipt: [32; 32],
        };
        let actual = |observation, prior| {
            project_directory_prefix(r, v, Some(observation), Some(observation), prior)
        };
        assert_eq!(actual(dir, DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::V3(OLD.to_vec()));
        assert_eq!(actual(dir, DirectoryPrior::Unknown), DirectoryPrefix::Hold);
        assert_eq!(actual(dir, DirectoryPrior::Fresh([0; 32])), DirectoryPrefix::Hold);
        assert_eq!(project_directory_prefix(r, v, Some(dir), None, DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::Hold);
        assert_eq!(project_directory_prefix(r, v, Some(dir), Some(DirectoryObservation { commit_receipt: [37; 32], ..dir }),
            DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::Hold);
        assert_eq!(actual(DirectoryObservation { kind: ItemKind::File, ..dir }, DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::Hold);
        assert_eq!(actual(DirectoryObservation { state: CommitState::Staged, ..dir }, DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::Hold);
        assert_eq!(actual(DirectoryObservation { registration: [90; 16], ..dir }, DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::Hold);
        assert_eq!(project_directory_prefix(reg(SchemaVersion::V2, &V2_DEFINITIONS), v,
            Some(dir), Some(dir), DirectoryPrior::Fresh([10; 32])), DirectoryPrefix::Hold);

        let mut next = newer(v);
        next.item.excluded = true;
        next.item.scope_epoch += 1;
        let successor = DirectoryObservation { vector: next, directory_entry_digest: [33; 32],
            commit_receipt: [34; 32], ..dir };
        fn acked(old: DirectoryObservation, resources: &[Resource]) -> DirectoryPrior<'_> {
            DirectoryPrior::Acked { directory: old, ack: [35; 32], resources }
        }
        let expected = next.resources().unwrap();
        assert!(!expected.contains(&SPLIT_RESOURCE));
        assert_eq!(project_directory_prefix(r, next, Some(successor), Some(successor), acked(dir, &OLD)),
            DirectoryPrefix::V3(expected));
        let mut old_with_split = OLD.to_vec();
        old_with_split.push(SPLIT_RESOURCE);
        assert_eq!(project_directory_prefix(r, next, Some(successor), Some(successor),
            DirectoryPrior::Acked { directory: dir, ack: [0; 32], resources: &OLD }), DirectoryPrefix::Hold);
        assert_eq!(project_directory_prefix(r, next, Some(successor), Some(successor), acked(dir, &old_with_split)),
            DirectoryPrefix::Hold);
        assert_eq!(project_directory_prefix(r, next, Some(successor), Some(successor),
            acked(DirectoryObservation { kind: ItemKind::File, ..dir }, &OLD)), DirectoryPrefix::Hold);
        let mut replaced = next;
        replaced.item.key.physical = [36; 32];
        let replacement = DirectoryObservation { vector: replaced, ..successor };
        assert_eq!(project_directory_prefix(r, replaced, Some(replacement), Some(replacement), acked(dir, &OLD)),
            DirectoryPrefix::Hold);
        assert_eq!(project_directory_prefix(r, v, Some(dir), Some(dir), acked(successor, &next.resources().unwrap())),
            DirectoryPrefix::Hold);
        // Existing file-only projection is unchanged: directory cannot imply
        // a committed split or non-split file layout.
        let not_file = LayoutObservation { kind: ItemKind::Directory, ..split(v) };
        assert_eq!(project(r, v, Some(not_file), Some(not_file), fresh()), Projection::Hold);
    }
    #[test]
    fn v3_requires_exact_positive_current_committed_multi_part_receipt() {
        let v = base();
        let s = split(v);
        let r = reg(SchemaVersion::V3, &V3_DEFINITIONS);
        let mut wrong_labels = V3_DEFINITIONS;
        wrong_labels[6] = (7, "wrong");
        assert_eq!(
            project(
                Registration {
                    definitions: &wrong_labels,
                    ..r
                },
                v,
                Some(s),
                Some(s),
                fresh()
            ),
            Projection::Hold
        );
        assert_eq!(
            project(
                Registration {
                    generation: [0; 16],
                    ..r
                },
                v,
                Some(s),
                Some(s),
                fresh()
            ),
            Projection::Hold
        );
        let mut illegal_v2_mask = v;
        illegal_v2_mask.policy.mask = 31;
        assert_eq!(
            project(
                reg(SchemaVersion::V2, &V2_DEFINITIONS),
                illegal_v2_mask,
                None,
                None,
                Prior::Unknown
            ),
            Projection::Hold
        );
        let mut expected = OLD.to_vec();
        expected.push((7, 245));
        assert_eq!(
            project(r, v, Some(s), Some(s), fresh()),
            Projection::V3 {
                resources: expected,
                split: SplitTransition::Include
            }
        );
        for bad in [
            LayoutObservation {
                kind: ItemKind::Directory,
                ..s
            },
            LayoutObservation {
                state: CommitState::Staged,
                ..s
            },
            LayoutObservation {
                extent: Extent::InferredOnly,
                ..s
            },
            LayoutObservation {
                data_parts: 1,
                metadata_members: 3,
                ..s
            },
            LayoutObservation {
                wire_digest: [0; 32],
                ..s
            },
            LayoutObservation {
                complete_census_digest: [0; 32],
                ..s
            },
            LayoutObservation {
                commit_receipt: [0; 32],
                ..s
            },
            LayoutObservation {
                registration: [99; 16],
                ..s
            },
        ] {
            assert_eq!(
                project(r, v, Some(bad), Some(bad), fresh()),
                Projection::Hold
            );
        }
        assert_eq!(project(r, v, None, Some(s), fresh()), Projection::Hold);
        assert_eq!(project(r, v, Some(s), None, fresh()), Projection::Hold);
        assert_eq!(
            project(
                r,
                v,
                Some(s),
                Some(LayoutObservation {
                    wire_digest: [99; 32],
                    ..s
                }),
                fresh()
            ),
            Projection::Hold
        );
        let mut foreign = v;
        foreign.item.key.physical = [99; 32];
        assert_eq!(
            project(r, v, Some(split(foreign)), Some(split(foreign)), fresh()),
            Projection::Hold
        );
        let mut stale = v;
        stale.policy.manifest_digest = [99; 32];
        assert_eq!(
            project(r, v, Some(split(stale)), Some(split(stale)), fresh()),
            Projection::Hold
        );
        assert_eq!(
            project(r, v, Some(s), Some(s), Prior::Unknown),
            Projection::Hold
        );
    }
    #[test]
    fn v3_clear_requires_new_same_item_committed_non_split_and_prior_ack() {
        let v = base();
        let s = split(v);
        let r = reg(SchemaVersion::V3, &V3_DEFINITIONS);
        let p = plain(v);
        assert_eq!(
            project(r, v, Some(p), Some(p), fresh()),
            Projection::V3 {
                resources: OLD.to_vec(),
                split: SplitTransition::OmitKnownNonSplit
            }
        );
        assert_eq!(project(r, v, Some(p), Some(p), ack(s)), Projection::Hold);
        let n = newer(v);
        let q = plain(n);
        assert_eq!(
            project(r, n, Some(q), Some(q), ack(s)),
            Projection::V3 {
                resources: OLD.to_vec(),
                split: SplitTransition::ClearAfterCommittedNonSplit
            }
        );
        assert_eq!(
            project(
                r,
                n,
                Some(q),
                Some(q),
                Prior::Acked {
                    layout: s,
                    ack: [0; 32]
                }
            ),
            Projection::Hold
        );
        let reused = LayoutObservation {
            commit_receipt: s.commit_receipt,
            ..q
        };
        assert_eq!(
            project(r, n, Some(reused), Some(reused), ack(s)),
            Projection::Hold
        );
        // A standards-compliant metadata wrapper can have one physical data
        // part. It is a committed NON-SPLIT successor, not an inferred state.
        for wrapped in [
            LayoutObservation {
                format: Format::RcloneMetadata,
                extent: Extent::DeclaredMetadata,
                metadata_members: 1,
                ..q
            },
            LayoutObservation {
                format: Format::OpenList,
                extent: Extent::TrustedExpectedSize,
                wire_bytes: 0,
                ..q
            },
            LayoutObservation {
                format: Format::Managed,
                extent: Extent::TrustedExpectedSize,
                ..q
            },
        ] {
            assert!(wrapped.valid());
            assert!(!wrapped.split());
            assert_eq!(
                project(r, n, Some(wrapped), Some(wrapped), ack(s)),
                Projection::V3 {
                    resources: OLD.to_vec(),
                    split: SplitTransition::ClearAfterCommittedNonSplit
                }
            );
        }
        let current_wrapper = LayoutObservation {
            format: Format::RcloneMetadata,
            extent: Extent::DeclaredMetadata,
            metadata_members: 1,
            ..p
        };
        assert_eq!(
            project(r, v, Some(current_wrapper), Some(current_wrapper), fresh()),
            Projection::V3 {
                resources: OLD.to_vec(),
                split: SplitTransition::OmitKnownNonSplit
            }
        );
        let reused_layout = LayoutObservation {
            layout_digest: s.layout_digest,
            ..q
        };
        assert_eq!(
            project(r, n, Some(reused_layout), Some(reused_layout), ack(s)),
            Projection::Hold
        );
        let mut stale_manifest = n;
        stale_manifest.policy.manifest_digest = v.policy.manifest_digest;
        let stale_plain = plain(stale_manifest);
        assert_eq!(
            project(
                r,
                stale_manifest,
                Some(stale_plain),
                Some(stale_plain),
                ack(s)
            ),
            Projection::Hold
        );
        let mut replacement = n;
        replacement.item.key.physical = [77; 32];
        let replacement_plain = plain(replacement);
        assert_eq!(
            project(
                r,
                replacement,
                Some(replacement_plain),
                Some(replacement_plain),
                ack(s)
            ),
            Projection::Hold
        );
        assert_eq!(project(r, n, None, None, ack(s)), Projection::Hold);
        assert_eq!(project(r, n, Some(q), Some(q), fresh()), Projection::Hold);
    }
}
