//! Prospective typed internal split catalog contract. This is intentionally not
//! an active catalog generation, storage-pointer publication, or migration.
//! A detached standard Rclone group cannot supply an opaque LocalCandidateV2.
use super::local_chunk_admission_v2::LocalCandidateV2;
use super::*;
use cloudsync_formats::{
    large_file_chunk_decode_v2::{read_verified_v3_transformed_logical, read_verified_v3_raw_logical, v3_direct_raw_eligible, VerifiedV3LogicalRead},
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2, SEALED_V2_MAX,
    },
};
#[path = "managed_split_catalog_v3_attachment.rs"]
pub(super) mod attachment;
const V3_DOMAIN: &str = "catalog-v3-split";
const V3_ROWS_MAX: usize = 8192;

/// Internal snapshot of actual verified data. Not a catalog/selection/CF grant.
/// The prospective reader discards this; only the selected committed reader
/// can return it after its independent intent, attempt and source fences.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct VerifiedDataLayoutV3 {
    pub(super) context: ManifestContextV2,
    pub(super) catalog_generation: u64,
    pub(super) catalog_seal_digest: String,
    pub(super) sealed_reference: ObjectRef,
    pub(super) logical_size: u64,
    pub(super) logical_digest: String,
    pub(super) data_wire: ObjectRef,
    pub(super) data_parts: usize,
    pub(super) physical_members: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum SplitCatalogOptInV3 {
    #[default]
    Off,
    FreshInternalRepository,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "layout", rename_all = "snake_case", deny_unknown_fields)]
enum AnchorV3 {
    LegacyV1 {
        anchor: Anchor,
    },
    SplitV2 {
        context: ManifestContextV2,
        storage_id: String,
        sealed_reference: ObjectRef,
        logical_size: u64,
        logical_digest: String,
        physical_members: usize,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct LiveV3 {
    path: String,
    anchor: AnchorV3,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct CatalogV3 {
    version: u32,
    binding: Binding,
    repo_id: String,
    generation: u64,
    // First increment supports fresh files only. Directories, tombstones,
    // rename and replacement have no proposed transitions in this module.
    files: BTreeMap<String, LiveV3>,
}
impl CatalogV3 {
    pub(super) fn fresh(opt: SplitCatalogOptInV3, key: &CatalogKey) -> Result<Self> {
        ensure!(
            opt == SplitCatalogOptInV3::FreshInternalRepository,
            "internal V3 split opt-in required"
        );
        Ok(Self {
            version: 3,
            binding: key.binding.clone(),
            repo_id: key.repo_id.clone(),
            generation: 0,
            files: BTreeMap::new(),
        })
    }
    fn validate(&self, key: &CatalogKey) -> Result<()> {
        ensure!(
            self.version == 3
                && self.binding == key.binding
                && self.repo_id == key.repo_id
                && opaque(&self.repo_id)
                && self.files.len() <= V3_ROWS_MAX
                && (self.generation != 0 || self.files.is_empty()),
            "V3 catalog identity/bounds"
        );
        let mut names = BTreeSet::new();
        for (id, live) in &self.files {
            ensure!(
                opaque(id)
                    && valid_path(&live.path)
                    && live.path.len() <= 4096
                    && names.insert(live.path.to_lowercase()),
                "V3 catalog file identity/alias"
            );
            match &live.anchor {
                AnchorV3::LegacyV1 { anchor } => {
                    ensure!(
                        live_valid(
                            id,
                            &Live {
                                path: live.path.clone(),
                                anchor: anchor.clone()
                            }
                        ),
                        "V3 explicit legacy anchor invalid"
                    );
                }
                AnchorV3::SplitV2 {
                    context,
                    storage_id,
                    sealed_reference,
                    logical_size,
                    logical_digest,
                    physical_members,
                } => {
                    ensure!(
                        context.binding == self.binding
                            && context.repo_id == self.repo_id
                            && context.logical_id == *id
                            && opaque(&context.proposal_id)
                            && context.logical_path == live.path
                            && context.object_generation == 1
                            && context
                                .expected_catalog_generation
                                .checked_add(1)
                                .is_some_and(|g| g <= self.generation)
                            && *storage_id == store_id(id, &context.proposal_id)
                            && opaque(&sealed_reference.id)
                            && sealed_reference.wire_name == sealed_reference.id
                            && (1..=SEALED_V2_MAX as u64).contains(&sealed_reference.size)
                            && *logical_size > 0
                            && *logical_size <= ManifestLimitsV2::current().max_logical
                            && opaque(logical_digest)
                            && (2..=128).contains(physical_members),
                        "V3 explicit split anchor invalid"
                    );
                }
            }
        }
        for path in &names {
            for (i, _) in path.match_indices('/') {
                ensure!(!names.contains(&path[..i]), "V3 file/ancestor collision");
            }
        }
        Ok(())
    }
    pub(super) fn seal(&self, key: &CatalogKey) -> Result<Vec<u8>> {
        self.validate(key)?;
        key.seal(V3_DOMAIN, &self.generation.to_string(), self)
    }
    pub(super) fn open(key: &CatalogKey, generation: u64, bytes: &[u8]) -> Result<Self> {
        let out: Self = key.open(V3_DOMAIN, &generation.to_string(), bytes)?;
        ensure!(
            out.generation == generation,
            "V3 catalog generation mismatch"
        );
        out.validate(key)?;
        Ok(out)
    }
    fn candidate_shape(&self, key: &CatalogKey, c: &LocalCandidateV2) -> Result<Self> {
        self.validate(key)?;
        ensure!(
            c.context.expected_catalog_generation == self.generation
                && !self.files.contains_key(&c.context.logical_id),
            "V3 fresh candidate stale or occupied ID"
        );
        let mut next = self.clone();
        next.generation = self
            .generation
            .checked_add(1)
            .context("V3 catalog generation overflow")?;
        next.files.insert(
            c.context.logical_id.clone(),
            LiveV3 {
                path: c.context.logical_path.clone(),
                anchor: AnchorV3::SplitV2 {
                    context: c.context.clone(),
                    storage_id: c.storage_id.clone(),
                    sealed_reference: c.sealed_reference.clone(),
                    logical_size: c.logical_size,
                    logical_digest: c.logical_digest.clone(),
                    physical_members: c.component_count,
                },
            },
        );
        next.validate(key)?;
        Ok(next)
    }
    fn split_row(&self, id: &str) -> Result<&LiveV3> {
        let live = self.files.get(id).context("V3 item absent")?;
        ensure!(
            matches!(&live.anchor, AnchorV3::SplitV2 { .. }),
            "V3 explicit legacy reader required; no split fallback"
        );
        Ok(live)
    }
}
/// Catalog authority is distinct from the object's read grant. Do not expose
/// even one new read after an observed catalog drift/revocation. Both checks
/// bracket each private scratch read; failure permanently retires the reader.
struct CandidateV3Reader<'a, F> {
    inner: &'a mut dyn Read,
    guard: F,
    failed: bool,
}
impl<F: Fn() -> Result<()>> Read for CandidateV3Reader<'_, F> {
    fn read(&mut self, dest: &mut [u8]) -> std::io::Result<usize> {
        if self.failed {
            return Err(std::io::Error::other("V3 candidate reader retired"));
        }
        let result = (|| -> Result<usize> {
            (self.guard)()?;
            let mut scratch = [0u8; 64 * 1024];
            let len = dest.len().min(scratch.len());
            let n = self.inner.read(&mut scratch[..len])?;
            ensure!(n <= len, "V3 candidate invalid read extent");
            (self.guard)()?;
            dest[..n].copy_from_slice(&scratch[..n]);
            Ok(n)
        })();
        result.map_err(|e| {
            self.failed = true;
            std::io::Error::other(e.to_string())
        })
    }
}
impl<A: Authority> LocalManagedRepository<'_, A> {
    /// Requalify an actual opaque candidate through the explicit V2 reader.
    /// The returned candidate snapshot is NOT an active generation/commit/receipt.
    /// A future activation needs a distinct V3 repository marker/current CAS.
    pub(super) fn propose_fresh_split_catalog_v3(
        &self,
        opt: SplitCatalogOptInV3,
        previous_sealed: &[u8],
        previous_generation: u64,
        candidate: &LocalCandidateV2,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        private_stage: &Path,
        quota: u64,
    ) -> Result<CatalogV3> {
        self.catalog_guard(key)?;
        ensure!(
            opt == SplitCatalogOptInV3::FreshInternalRepository
                && previous_generation == 0
                && self.catalog_latest(key)? == 0,
            "V3 proposal requires explicit fresh empty legacy repository"
        );
        let previous = CatalogV3::open(key, previous_generation, previous_sealed)?;
        let next = previous.candidate_shape(key, candidate)?;
        let next_sealed = next.seal(key)?;
        self.with_verified_split_catalog_candidate_v3(
            opt,
            &next_sealed,
            next.generation,
            &candidate.context.logical_id,
            key,
            codec,
            content_key,
            limits,
            private_stage,
            quota,
            |reader| {
                // Decoder already independently verifies the full logical bytes.
                // Read through its held, grant-bound capability to EOF as well.
                let n = std::io::copy(reader, &mut std::io::sink())?;
                ensure!(
                    n == candidate.logical_size,
                    "V3 candidate logical read extent"
                );
                Ok(())
            },
        )?;
        self.catalog_guard(key)?;
        Ok(next)
    }
    /// Reader contract for a prospective authenticated V3 snapshot only. It
    /// performs no legacy lookup or external leaf alias. Caller cannot obtain
    /// an owned path or a stream outliving the held Local object/access grant.
    pub(super) fn with_verified_split_catalog_candidate_v3<T>(
        &self,
        opt: SplitCatalogOptInV3,
        snapshot_sealed: &[u8],
        expected_generation: u64,
        id: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        private_stage: &Path,
        quota: u64,
        consume: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<T> {
        self.catalog_guard(key)?;
        ensure!(
            opt == SplitCatalogOptInV3::FreshInternalRepository
                && expected_generation == 1
                && self.catalog_latest(key)? == 0,
            "V3 reader requires explicit fresh unattached scope"
        );
        let current = || -> Result<()> {
            self.catalog_guard(key)?;
            ensure!(
                self.catalog_latest(key)? == 0,
                "V3 unattached repository changed during read"
            );
            Ok(())
        };
        self.read_verified_v3_snapshot(
            snapshot_sealed,
            expected_generation,
            id,
            key,
            codec,
            content_key,
            limits,
            private_stage,
            quota,
            current,
            consume,
        )
        .map(|(value, _)| value)
    }
    // Caller establishes exact prospective or active generation authority;
    // same actual decoder and sticky authority fence for both.
    fn read_verified_v3_snapshot<T>(
        &self,
        snapshot_sealed: &[u8],
        expected_generation: u64,
        id: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        private_stage: &Path,
        quota: u64,
        current: impl Fn() -> Result<()>,
        consume: impl FnOnce(&mut dyn Read) -> Result<T>,
    ) -> Result<(T, VerifiedDataLayoutV3)> {
        self.read_verified_v3_snapshot_gate(
            snapshot_sealed,
            expected_generation,
            id,
            key,
            codec,
            content_key,
            limits,
            private_stage,
            quota,
            current,
            |reader, _| consume(reader),
        )
    }
    fn read_verified_v3_snapshot_gate<T>(
        &self,
        snapshot_sealed: &[u8],
        expected_generation: u64,
        id: &str,
        key: &CatalogKey,
        codec: &ChunkManifestCodecV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        limits: ManifestLimitsV2,
        private_stage: &Path,
        quota: u64,
        current: impl Fn() -> Result<()>,
        consume: impl FnOnce(&mut dyn Read, &dyn Fn() -> Result<()>) -> Result<T>,
    ) -> Result<(T, VerifiedDataLayoutV3)> {
        current()?;
        let snapshot = CatalogV3::open(key, expected_generation, snapshot_sealed)?;
        let live = snapshot.split_row(id)?;
        let AnchorV3::SplitV2 {
            context,
            storage_id,
            sealed_reference,
            logical_size,
            logical_digest,
            physical_members,
        } = &live.anchor
        else {
            unreachable!()
        };
        let object = self.logical_access(
            id,
            storage_id,
            &context.logical_path,
            &live.path,
            false,
            limits.max_wire_object.max(SEALED_V2_MAX as u64),
            false,
        )?;
        let mut wire = Vec::with_capacity(sealed_reference.size as usize);
        let n = object.read_immutable(sealed_reference, &mut wire)?;
        ensure!(
            n == sealed_reference.size
                && wire.len() as u64 == n
                && blake3::hash(&wire).to_hex().as_str() == sealed_reference.id,
            "V3 sealed immutable reference differs"
        );
        let manifest = codec.open(&wire, context, limits)?;
        let layout = manifest.validate(context, limits)?;
        ensure!(
            layout.data_nonempty_parts >= 2
                && layout.physical_members == *physical_members
                && manifest.base.logical_size == *logical_size
                && manifest.base.logical_digest == *logical_digest,
            "V3 exact primary split/logical proof differs"
        );
        // Raw-only direct adapter: exact authenticated single Data identity
        // already proves logical == wire, so avoid a redundant SDK decode and
        // second retained logical file. Never fall back on a failed raw proof.
        let mut reader = if content_key.is_none() && v3_direct_raw_eligible(&manifest) {
            VerifiedV3LogicalRead::Raw(read_verified_v3_raw_logical(
                &object,codec,&wire,context,limits,private_stage,quota,&current,
            )?)
        } else {
            read_verified_v3_transformed_logical(&object,codec,&wire,context,content_key,limits,private_stage,quota,&current)?
        };
        ensure!(
            reader.len() == *logical_size
                && blake3::Hash::from_bytes(reader.digest()).to_hex().as_str() == logical_digest,
            "V3 logical readback differs"
        );
        self.catalog_guard(key)?;
        let catalog_read_guard = || -> Result<()> {object.check()?;current() };
        let mut fenced = CandidateV3Reader {
            inner: &mut reader,
            guard: catalog_read_guard,
            failed: false,
        };
        let final_gate = || -> Result<()> {
            object.check()?;
            self.catalog_guard(key)?;
            current()
        };
        let value = consume(&mut fenced, &final_gate)?;
        ensure!(!fenced.failed, "V3 candidate reader failed during consume");
        object.check()?;
        self.catalog_guard(key)?;
        current()?;
        // Canonical validated manifest groups are Data followed by optional
        // Sidecar. The Data count, never the physical member count, is the
        // actual split witness. The complete sealed digest binds all members.
        let data = manifest
            .groups
            .first()
            .context("V3 verified Data group absent")?;
        ensure!(
            data.role == cloudsync_formats::large_file_chunk_manifest_v2::WireRoleV2::Data
                && data.parts.len() == layout.data_nonempty_parts,
            "V3 verified Data group differs"
        );
        Ok((
            value,
            VerifiedDataLayoutV3 {
                context: context.clone(),
                catalog_generation: expected_generation,
                catalog_seal_digest: blake3::hash(snapshot_sealed).to_hex().to_string(),
                sealed_reference: sealed_reference.clone(),
                logical_size: *logical_size,
                logical_digest: logical_digest.clone(),
                data_wire: data.original.clone(),
                data_parts: layout.data_nonempty_parts,
                physical_members: layout.physical_members,
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn key() -> Result<CatalogKey> {
        let repo = "a".repeat(64);
        let binding =
            Binding::new("managed-local", &repo, &repo).map_err(|_| anyhow::anyhow!("binding"))?;
        let params = PublicParameters::generate(1)?;
        CatalogKey::new("synthetic-v3-catalog-key", &params, &binding, &repo)
    }
    fn candidate(key: &CatalogKey) -> LocalCandidateV2 {
        let logical_id = "b".repeat(64);
        let proposal_id = "c".repeat(64);
        LocalCandidateV2 {
            context: ManifestContextV2 {
                binding: key.binding.clone(),
                repo_id: key.repo_id.clone(),
                logical_id: logical_id.clone(),
                proposal_id: proposal_id.clone(),
                logical_path: "Fresh.bin".into(),
                expected_catalog_generation: 0,
                object_generation: 1,
            },
            storage_id: store_id(&logical_id, &proposal_id),
            sealed_reference: ObjectRef {
                id: "d".repeat(64),
                wire_name: "d".repeat(64),
                size: 200,
            },
            component_count: 3,
            unique_immutable_count: 3,
            logical_size: 17,
            logical_digest: "e".repeat(64),
        }
    }
    #[test]
    fn v3_catalog_discriminator_seal_and_legacy_domain_do_not_alias() -> Result<()> {
        let key = key()?;
        assert!(CatalogV3::fresh(SplitCatalogOptInV3::default(), &key).is_err());
        let old = CatalogV3::fresh(SplitCatalogOptInV3::FreshInternalRepository, &key)?;
        let next = old.candidate_shape(&key, &candidate(&key))?;
        let sealed = next.seal(&key)?;
        assert_eq!(CatalogV3::open(&key, 1, &sealed)?, next);
        assert!(CatalogV3::open(&key, 0, &sealed).is_err());
        assert!(key.open::<Catalog>("catalog", "1", &sealed).is_err());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(CatalogV3::open(&key, 1, &bad).is_err());
        let mut value = serde_json::to_value(&next)?;
        value["files"]["b".repeat(64)]["anchor"]["layout"] = serde_json::json!("unknown_future");
        assert!(serde_json::from_value::<CatalogV3>(value).is_err());
        // Legacy layout is explicit, not an alias to the V2 reader.
        let mut legacy = next.clone();
        let c = candidate(&key);
        legacy.files.get_mut(&c.context.logical_id).unwrap().anchor = AnchorV3::LegacyV1 {
            anchor: Anchor {
                logical_id: c.context.logical_id.clone(),
                proposal_id: c.context.proposal_id.clone(),
                storage_id: c.storage_id.clone(),
                origin_path: c.context.logical_path.clone(),
                logical_size: c.logical_size,
                logical_digest: c.logical_digest.clone(),
                manifest_digest: "f".repeat(64),
            },
        };
        let legacy = CatalogV3::open(&key, 1, &legacy.seal(&key)?)?;
        assert!(legacy.split_row(&c.context.logical_id).is_err());
        // A guard revoked by the inner read may not expose scratch bytes.
        struct Revoke<'a>(&'a std::cell::Cell<bool>);
        impl Read for Revoke<'_> {
            fn read(&mut self, dst: &mut [u8]) -> std::io::Result<usize> {
                dst[0] = 7;
                self.0.set(false);
                Ok(1)
            }
        }
        let live = std::cell::Cell::new(true);
        let mut inner = Revoke(&live);
        let mut reader = CandidateV3Reader {
            inner: &mut inner,
            guard: || {
                ensure!(live.get(), "revoked");
                Ok(())
            },
            failed: false,
        };
        let mut byte = [0x99u8];
        assert!(reader.read(&mut byte).is_err());
        assert_eq!(byte, [0x99]);
        live.set(true);
        assert!(reader.read(&mut byte).is_err());
        assert_eq!(byte, [0x99]);
        assert!(old.files.is_empty());
        Ok(())
    }
    #[test]
    fn v3_candidate_shape_rejects_stale_identity_alias_and_external_wire_leaf() -> Result<()> {
        let key = key()?;
        let initial = CatalogV3::fresh(SplitCatalogOptInV3::FreshInternalRepository, &key)?;
        let c = candidate(&key);
        let next = initial.candidate_shape(&key, &c)?;
        assert!(next.candidate_shape(&key, &c).is_err());
        let mut wrong = c.clone();
        wrong.storage_id = "Fresh.bin".into();
        assert!(initial.candidate_shape(&key, &wrong).is_err());
        wrong = c.clone();
        wrong.sealed_reference.wire_name = "Fresh.bin".into();
        assert!(initial.candidate_shape(&key, &wrong).is_err());
        wrong = c.clone();
        wrong.component_count = 1;
        assert!(initial.candidate_shape(&key, &wrong).is_err());
        wrong = c.clone();
        wrong.context.logical_id = "f".repeat(64);
        wrong.context.proposal_id = "1".repeat(64);
        wrong.context.expected_catalog_generation = 1;
        wrong.context.logical_path = "fRESH.BIN".into();
        wrong.storage_id = store_id(&wrong.context.logical_id, &wrong.context.proposal_id);
        assert!(next.candidate_shape(&key, &wrong).is_err());
        assert!(initial.files.is_empty());
        Ok(())
    }
}
