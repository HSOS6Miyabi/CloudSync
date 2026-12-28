//! Internal prospective external Local fresh-root shape qualification. The
//! observer is deliberately separate from StreamingObjectStore::permits.
//! No production observer, mutation authority, provider write, marker move,
//! resume, cleanup, catalog attachment, or activated route.
use crate::{
    large_file_chunk_local::RootLease,
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2, WireRecipeV2, WireRoleV2,
    },
    managed_local_security as security,
};
use anyhow::{ensure, Context, Result};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    path::{Path, PathBuf},
};

#[path="large_file_chunk_external_writer_v2.rs"]
pub(crate) mod writer;

#[path="large_file_chunk_fresh_descriptor_v2.rs"]
pub(crate) mod fresh_descriptor;

const EXACT_TESTED_PART_BYTES: u64 = 64 * 1024;
const NORMAL_4MIB_PART_BYTES: u64 = 4 * 1024 * 1024;
const MAX_MEMBERS: usize = 128;

/// Fixed profiles only. The total member cap includes the metadata marker.
/// The larger typed constructor is still private and has no shipping caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FreshLocalPartProfileV2 {
    Legacy64KiB,
    Standard4MiB,
}
impl FreshLocalPartProfileV2 {
    pub(crate) fn part_bytes(self) -> u64 {
        match self {
            Self::Legacy64KiB => EXACT_TESTED_PART_BYTES,
            Self::Standard4MiB => NORMAL_4MIB_PART_BYTES,
        }
    }
    pub(crate) fn from_part_bytes(bytes: u64) -> Result<Self> {
        match bytes {
            EXACT_TESTED_PART_BYTES => Ok(Self::Legacy64KiB),
            NORMAL_4MIB_PART_BYTES => Ok(Self::Standard4MiB),
            _ => anyhow::bail!("external part profile not admitted"),
        }
    }
    pub(crate) fn max_data_extent(self) -> u64 {
        self.part_bytes() * (MAX_MEMBERS as u64 - 1)
    }
    pub(crate) fn qualify_extent(self, wire_bytes: u64, data_parts: usize) -> Result<()> {
        ensure!(
            wire_bytes > self.part_bytes() && wire_bytes <= self.max_data_extent()
                && (2..MAX_MEMBERS).contains(&data_parts)
                && 1 + (wire_bytes - 1) / self.part_bytes() == data_parts as u64,
            "external part profile extent/member bound"
        );
        Ok(())
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExternalFreshBoundaryV2 {
    BeforePart,
    BeforeMarker,
    AfterMarker,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ExternalRootRequestV2 {
    context: ManifestContextV2,
    profile_token: [u8; 32],
    root: PathBuf,
    root_id: String,
    standard_wire_leaf: String,
    txn: String,
    part_bytes: u64,
    pattern: String,
    start_from: u8,
    expected_parts: Vec<PartShape>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct PartShape {
    name: String,
    bytes: u64,
    digest: String,
}
fn physical_id(id: &str) -> bool {
    id.split_once(':').is_some_and(|(a, b)| {
        a.len() == 8
            && b.len() == 16
            && a.bytes()
                .chain(b.bytes())
                .all(|x| x.is_ascii_digit() || matches!(x, b'a'..=b'f'))
    })
}
fn portable_leaf(name: &str) -> bool {
    crate::model::valid_path(name)
        && !name.contains('/')
        && name.len() <= 255
        && name.encode_utf16().count() <= 255
}
impl ExternalRootRequestV2 {
    // Admit only the exact first tested standard format shape and complete
    // sealed manifest. This does not claim an external route has run.
    pub(crate) fn from_sealed(
        codec: &ChunkManifestCodecV2,
        sealed: &[u8],
        context: &ManifestContextV2,
        limits: ManifestLimitsV2,
        profile_token: [u8; 32],
        root: &Path,
        root_id: &str,
    ) -> Result<Self> {
        Self::from_sealed_part_profile(codec,sealed,context,limits,profile_token,root,root_id,FreshLocalPartProfileV2::Legacy64KiB)
    }
    fn from_sealed_part_profile(codec:&ChunkManifestCodecV2,sealed:&[u8],context:&ManifestContextV2,limits:ManifestLimitsV2,profile_token:[u8;32],root:&Path,root_id:&str,part_profile:FreshLocalPartProfileV2)->Result<Self>{
        ensure!(
            profile_token != [0; 32] && root.is_absolute() && physical_id(root_id),
            "external root request identity"
        );
        let m = codec.open(sealed, context, limits)?;
        ensure!(
            m.groups.len() == 1
                && m.groups[0].role == WireRoleV2::Data
                && m.base.sidecar.is_none()
                && matches!(
                    m.base.layout,
                    crate::logical_object::Layout::CompatibleSingle
                ),
            "external fresh route requires single original data wire"
        );
        let g = &m.groups[0];
        let WireRecipeV2::RcloneSimpleJson {
            part_bytes,
            pattern,
            start_from,
            txn: Some(txn),
            small_wrapper: false,
            hashes,
        } = &g.recipe
        else {
            anyhow::bail!("external fresh route format is not qualified");
        };
        part_profile.qualify_extent(g.original.size, g.parts.len())?;
        ensure!(
            *part_bytes == part_profile.part_bytes()
                && pattern == "*.rclone_chunk.###"
                && *start_from == 1
                && hashes.md5.is_some()
                && hashes.sha1.is_none()
                && hashes.sha256.is_none()
                && g.parts.len() >= 2
                && g.parts.len() < MAX_MEMBERS
                && g.parts.iter().all(|p| p.bytes > 0)
                && g.markers.len() == 1
                && g.markers[0].path == g.original.wire_name
                && portable_leaf(&g.original.wire_name),
            "external fresh route exact format/member shape"
        );
        let mut seen = BTreeSet::new();
        seen.insert(g.original.wire_name.to_lowercase());
        let mut expected_parts = Vec::with_capacity(g.parts.len());
        for p in &g.parts {
            ensure!(
                portable_leaf(&p.path) && seen.insert(p.path.to_lowercase()),
                "external fresh route member alias"
            );
            expected_parts.push(PartShape {
                name: p.path.clone(),
                bytes: p.bytes,
                digest: p.id.clone(),
            });
        }
        Ok(Self {
            context: context.clone(),
            profile_token,
            root: root.to_owned(),
            root_id: root_id.into(),
            standard_wire_leaf: g.original.wire_name.clone(),
            txn: txn.clone(),
            part_bytes: *part_bytes,
            pattern: pattern.clone(),
            start_from: *start_from,
            expected_parts,
        })
    }
    pub(crate) fn expected_catalog_generation(&self) -> u64 {
        self.context.expected_catalog_generation
    }
}

/// Must come from a separate current profile/root route observer, not the
/// generic immutable store grant. Shape fields are observations, not authority
/// to mutate or a claim of current complete data-byte readback.
#[derive(Clone, Debug)]
pub(crate) struct ExternalRootObservationV2 {
    pub(crate) request: ExternalRootRequestV2,
    pub(crate) current_profile_token: [u8; 32],
    pub(crate) current_catalog_generation: u64,
    pub(crate) explicit_opt_in: bool,
    pub(crate) external_fresh_create_authorized: bool,
    pub(crate) dedicated_local: bool,
    pub(crate) replacement: bool,
    pub(crate) actual_standard_logical_absence: bool,
}
pub(crate) trait ExternalRootObserverV2 {
    fn observe(
        &self,
        request: &ExternalRootRequestV2,
        boundary: ExternalFreshBoundaryV2,
    ) -> Option<ExternalRootObservationV2>;
}
/// Exact handles of only the owned transaction prefix already created. Actual
/// full immutable-byte/digest readback must be verified by the writer
/// separately; this type only checks physical root/member shape and census.
pub(crate) struct HeldExternalMemberShapeV2<'a> {
    pub(crate) name: &'a str,
    pub(crate) physical_id: &'a str,
    pub(crate) file: &'a File,
    pub(crate) verified_digest: &'a str,
}
pub(crate) struct QualifiedExternalRootShapeV2 {
    request: ExternalRootRequestV2,
    lease: RootLease,
}
impl QualifiedExternalRootShapeV2 {
    pub(crate) fn open_fresh(
        request: ExternalRootRequestV2,
        observer: &impl ExternalRootObserverV2,
    ) -> Result<Self> {
        let lease = RootLease::open(&request.root)?;
        let shape = Self { request, lease };
        shape.recheck(observer, ExternalFreshBoundaryV2::BeforePart, &[])?;
        Ok(shape)
    }
    /// Read-only requalification before each candidate part/marker attempt.
    /// Any unknown or stale configured profile/root identity/format/generation
    /// or actual census is HOLD; no mutation is authorized by this module.
    pub(crate) fn recheck(
        &self,
        observer: &impl ExternalRootObserverV2,
        boundary: ExternalFreshBoundaryV2,
        held: &[HeldExternalMemberShapeV2<'_>],
    ) -> Result<()> {
        self.lease.verify()?;
        ensure!(
            security::identity(&self.request.root, true)? == self.request.root_id,
            "external actual root generation changed"
        );
        let observation = observer
            .observe(&self.request, boundary)
            .context("unknown external current route")?;
        ensure!(
            observation.request == self.request
                && observation.current_profile_token == self.request.profile_token
                && observation.current_catalog_generation
                    == self.request.expected_catalog_generation()
                && observation.explicit_opt_in
                && observation.external_fresh_create_authorized
                && observation.dedicated_local
                && !observation.replacement
                && observation.actual_standard_logical_absence,
            "external current root/profile/route/generation not qualified"
        );
        let expected = &self.request.expected_parts;
        let count = held.len();
        ensure!(
            match boundary {
                ExternalFreshBoundaryV2::BeforePart => count < expected.len(),
                ExternalFreshBoundaryV2::BeforeMarker => count == expected.len(),
                ExternalFreshBoundaryV2::AfterMarker => false,
            },
            "external transaction prefix completeness"
        );
        let mut expected_names = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for (actual, want) in held.iter().zip(expected) {
            ensure!(
                actual.name == want.name
                    && actual.verified_digest == want.digest
                    && physical_id(actual.physical_id)
                    && ids.insert(actual.physical_id)
                    && expected_names.insert(actual.name.to_owned()),
                "external held component differs"
            );
            let p = self.request.root.join(actual.name);
            security::private_file_locked(actual.file)?;
            ensure!(
                security::locked_id(actual.file)? == actual.physical_id
                    && actual.file.metadata()?.len() == want.bytes,
                "external held component physical identity"
            );
            security::locked_path_matches(actual.file, &p)?;
        }
        // Actual dedicated root census. Empty before first part; thereafter
        // exactly the held prefix of transaction parts. Unknown foreign files,
        // marker occupancy, aliases, directories, or missing members HOLD.
        let mut names = BTreeSet::new();
        for entry in fs::read_dir(&self.request.root)? {
            let e = entry?;
            ensure!(names.len() < MAX_MEMBERS, "external root census bound");
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("external nonportable member"))?;
            ensure!(names.insert(name), "external repeated member");
        }
        ensure!(
            names == expected_names,
            "external actual root contains unqualified members"
        );
        self.lease.verify()?;
        ensure!(
            security::identity(&self.request.root, true)? == self.request.root_id,
            "external actual root changed"
        );
        // Current profile/route observation after the actual census as well.
        // This is not atomic against transient change or other same-user
        // clients inserting a child; actual no-replace commit stays mandatory.
        let after = observer
            .observe(&self.request, boundary)
            .context("unknown external route after census")?;
        ensure!(
            after.request == observation.request
                && after.current_profile_token == observation.current_profile_token
                && after.current_catalog_generation == observation.current_catalog_generation
                && after.explicit_opt_in
                && after.external_fresh_create_authorized
                && after.dedicated_local
                && !after.replacement
                && after.actual_standard_logical_absence,
            "external current root/profile/route changed during census"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        allow_roots::Binding,
        large_file_chunk::WireHashes,
        large_file_chunk_manifest_v2::{ChunkManifestV2, DataPartV2, MarkerRefV2, WireGroupV2},
        logical_object::{Layout, ObjectRef, PlainNaming, Record},
        repository_key_codec::PublicParameters,
    };
    use std::{cell::RefCell, io::Write};
    #[test]
    fn fresh_local_normal_typed_4mib_profile_extent_bounds_without_allocation() -> Result<()> {
        use super::writer::FreshLocalPublicationV2 as C;
        let legacy = C::Explicit {
            profile_token: [1;32], root: PathBuf::from("fixture-root"),
            root_id: "fixture-root".into(), journal: PathBuf::from("fixture-journal"),
            journal_id: "fixture-journal".into(), max_bytes: 1, reserve_bytes: 0,
        };
        let normal = C::Explicit4MiB {
            profile_token: [1;32], root: PathBuf::from("fixture-root"),
            root_id: "fixture-root".into(), journal: PathBuf::from("fixture-journal"),
            journal_id: "fixture-journal".into(), max_bytes: 1, reserve_bytes: 0,
        };
        assert_eq!(C::default().part_profile(), None);
        assert_eq!(legacy.part_profile(), Some(FreshLocalPartProfileV2::Legacy64KiB));
        assert_eq!(normal.part_profile(), Some(FreshLocalPartProfileV2::Standard4MiB));
        let a = legacy.part_profile().unwrap();
        let b = normal.part_profile().unwrap();
        assert_eq!(a.part_bytes(), 65536);
        assert_eq!(a.max_data_extent(), 8_323_072);
        assert_eq!(b.part_bytes(), 4*1024*1024);
        assert_eq!(serde_json::json!({"part_profile": a.part_bytes()}), serde_json::json!({"part_profile": 65536u64}));
        assert_eq!(serde_json::json!({"part_profile": a.part_bytes()})["part_profile"].as_u64(), Some(65536));
        assert_eq!(serde_json::json!({"part_profile": b.part_bytes()}), serde_json::json!({"part_profile": 4194304u64}));
        assert_eq!(serde_json::json!({"part_profile": b.part_bytes()})["part_profile"].as_u64(), Some(4194304));
        assert_eq!(b.max_data_extent(), 532_676_608);
        b.qualify_extent(128*1024*1024 + 17, 33)?;
        b.qualify_extent(b.max_data_extent(), 127)?;
        assert!(b.qualify_extent(b.max_data_extent()+1, 128).is_err());
        assert!(b.qualify_extent(b.max_data_extent()+1, 127).is_err());
        assert!(b.qualify_extent(b.part_bytes(), 1).is_err());
        assert!(b.qualify_extent(b.part_bytes()+1, 3).is_err());
        assert!(a.qualify_extent(128*1024*1024 + 17, 33).is_err());
        assert!(FreshLocalPartProfileV2::from_part_bytes(8*1024*1024).is_err());
        Ok(())
    }

    struct Observer(RefCell<Option<ExternalRootObservationV2>>);
    impl ExternalRootObserverV2 for Observer {
        fn observe(
            &self,
            _: &ExternalRootRequestV2,
            _: ExternalFreshBoundaryV2,
        ) -> Option<ExternalRootObservationV2> {
            self.0.borrow().clone()
        }
    }
    fn hash(b: &[u8]) -> String {
        blake3::hash(b).to_hex().to_string()
    }
    fn intent(root: &Path) -> Result<ExternalRootRequestV2> {
        let c = ManifestContextV2 {
            binding: Binding::new("managed-local", "synthetic-external", "synthetic-root").unwrap(),
            repo_id: "1".repeat(64),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "item.bin".into(),
            expected_catalog_generation: 4,
            object_generation: 1,
        };
        let bytes = vec![7u8; 131089];
        let r = ObjectRef {
            wire_name: "item.bin".into(),
            id: hash(&bytes),
            size: bytes.len() as u64,
        };
        let base = Record {
            version: 1,
            binding: c.binding.clone(),
            logical_path: c.logical_path.clone(),
            logical_name: "item.bin".into(),
            policy_revision: 1,
            logical_size: r.size,
            logical_digest: r.id.clone(),
            layout: Layout::CompatibleSingle,
            naming: PlainNaming::RcloneNoSuffix,
            content_crypt: false,
            key_version: None,
            data: r.clone(),
            sidecar: None,
        };
        let mut g = WireGroupV2 {
            role: WireRoleV2::Data,
            original: r,
            recipe: WireRecipeV2::RcloneSimpleJson {
                part_bytes: EXACT_TESTED_PART_BYTES,
                pattern: "*.rclone_chunk.###".into(),
                start_from: 1,
                txn: Some("abcd1234".into()),
                small_wrapper: false,
                hashes: WireHashes {
                    md5: Some(format!("{:x}", <md5::Md5 as md5::Digest>::digest(&bytes))),
                    sha1: None,
                    sha256: None,
                },
            },
            parts: vec![],
            markers: vec![],
        };
        let l = ManifestLimitsV2::current();
        let p = g.plan(l)?;
        for part in p.parts() {
            let from = part.offset as usize;
            let to = from + part.size as usize;
            g.parts.push(DataPartV2 {
                path: part.path.clone(),
                offset: part.offset,
                bytes: part.size,
                id: hash(&bytes[from..to]),
            });
        }
        for marker in p.markers() {
            g.markers.push(MarkerRefV2 {
                path: marker.path.clone(),
                bytes: marker.bytes.len() as u64,
                id: hash(&marker.bytes),
            });
        }
        let m = ChunkManifestV2 {
            version: 2,
            seal_key_version: 1,
            context: c.clone(),
            base,
            groups: vec![g],
        };
        let mk = ChunkManifestCodecV2::new(
            "synthetic-root-proof-master",
            &PublicParameters {
                scheme: 1,
                salt: [7; 32],
                key_version: 1,
            },
            &c.binding,
            &c.repo_id,
        )?;
        let sealed = mk.seal(&m, &c, l)?;
        ExternalRootRequestV2::from_sealed(
            &mk,
            &sealed,
            &c,
            l,
            [5; 32],
            root,
            &security::identity(root, true)?,
        )
    }
    fn observed(r: &ExternalRootRequestV2) -> ExternalRootObservationV2 {
        ExternalRootObservationV2 {
            request: r.clone(),
            current_profile_token: r.profile_token,
            current_catalog_generation: r.expected_catalog_generation(),
            explicit_opt_in: true,
            external_fresh_create_authorized: true,
            dedicated_local: true,
            replacement: false,
            actual_standard_logical_absence: true,
        }
    }
    #[test]
    fn external_fresh_root_shape_requires_current_separate_profile_and_exact_census() -> Result<()>
    {
        let own = tempfile::tempdir()?;
        let root = own.path().join("private-root");
        security::create_private(&root)?;
        let root = root.canonicalize()?;
        let req = intent(&root)?;
        let good = observed(&req);
        let observer = Observer(RefCell::new(Some(good.clone())));
        let qualified = QualifiedExternalRootShapeV2::open_fresh(req.clone(), &observer)?;
        for bad in [
            ExternalRootObservationV2 {
                explicit_opt_in: false,
                ..good.clone()
            },
            ExternalRootObservationV2 {
                external_fresh_create_authorized: false,
                ..good.clone()
            },
            ExternalRootObservationV2 {
                replacement: true,
                ..good.clone()
            },
            ExternalRootObservationV2 {
                current_profile_token: [9; 32],
                ..good.clone()
            },
            ExternalRootObservationV2 {
                current_catalog_generation: 5,
                ..good.clone()
            },
            ExternalRootObservationV2 {
                dedicated_local: false,
                ..good.clone()
            },
            ExternalRootObservationV2 {
                actual_standard_logical_absence: false,
                ..good.clone()
            },
        ] {
            *observer.0.borrow_mut() = Some(bad);
            assert!(qualified
                .recheck(&observer, ExternalFreshBoundaryV2::BeforePart, &[])
                .is_err());
        }
        *observer.0.borrow_mut() = None;
        assert!(qualified
            .recheck(&observer, ExternalFreshBoundaryV2::BeforePart, &[])
            .is_err());
        *observer.0.borrow_mut() = Some(good.clone());
        assert!(qualified
            .recheck(&observer, ExternalFreshBoundaryV2::BeforeMarker, &[])
            .is_err());
        let foreign = root.join("foreign");
        let mut f = security::open_move_locked(&foreign, true)?;
        f.write_all(b"owned synthetic extra")?;
        assert!(qualified
            .recheck(&observer, ExternalFreshBoundaryV2::BeforePart, &[])
            .is_err());
        drop(f);
        drop(qualified);
        Ok(())
    }
    #[test]
    fn external_fresh_root_shape_holds_exact_owned_prefix_and_marker_boundary() -> Result<()> {
        let own = tempfile::tempdir()?;
        let root = own.path().join("private-root");
        security::create_private(&root)?;
        let root = root.canonicalize()?;
        let req = intent(&root)?;
        let good = observed(&req);
        let observer = Observer(RefCell::new(Some(good.clone())));
        let qualified = QualifiedExternalRootShapeV2::open_fresh(req.clone(), &observer)?;
        let mut files = Vec::new();
        let mut ids = Vec::new();
        for part in &req.expected_parts {
            let mut file = security::open_move_locked(&root.join(&part.name), true)?;
            let b = vec![7u8; usize::try_from(part.bytes)?];
            file.write_all(&b)?;
            file.sync_all()?;
            ids.push(security::locked_id(&file)?);
            files.push(file);
            let prefix: Vec<_> = req
                .expected_parts
                .iter()
                .zip(&files)
                .zip(&ids)
                .map(|((p, f), id)| HeldExternalMemberShapeV2 {
                    name: &p.name,
                    physical_id: id,
                    file: f,
                    verified_digest: &p.digest,
                })
                .collect();
            if prefix.len() < req.expected_parts.len() {
                qualified.recheck(&observer, ExternalFreshBoundaryV2::BeforePart, &prefix)?;
            } else {
                qualified.recheck(&observer, ExternalFreshBoundaryV2::BeforeMarker, &prefix)?;
            }
        }
        let all: Vec<_> = req
            .expected_parts
            .iter()
            .zip(&files)
            .zip(&ids)
            .map(|((p, f), id)| HeldExternalMemberShapeV2 {
                name: &p.name,
                physical_id: id,
                file: f,
                verified_digest: &p.digest,
            })
            .collect();
        let mut drift = good.clone();
        drift.request.root_id = "00000000:0000000000000000".into();
        *observer.0.borrow_mut() = Some(drift);
        assert!(qualified
            .recheck(&observer, ExternalFreshBoundaryV2::BeforeMarker, &all)
            .is_err());
        *observer.0.borrow_mut() = Some(good);
        qualified.recheck(&observer, ExternalFreshBoundaryV2::BeforeMarker, &all)?;
        // Actual occupied marker name is independently detected by root census.
        let marker = security::open_move_locked(&root.join(&req.standard_wire_leaf), true)?;
        assert!(qualified
            .recheck(&observer, ExternalFreshBoundaryV2::BeforeMarker, &all)
            .is_err());
        drop(marker);
        drop(all);
        drop(files);
        drop(qualified);
        Ok(())
    }
}
