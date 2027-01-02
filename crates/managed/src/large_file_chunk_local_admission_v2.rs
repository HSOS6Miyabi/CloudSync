//! Internal Windows Local candidate admission for V2 wire members. No active
//! caller, public StreamingObjectStore changes, generation/receipt publication,
//! Catalog attachment, remote backend, existing file overwrite or cleanup.
use super::*;
use cloudsync_formats::{large_file_chunk_decode_v2::verify_direct_v2_logical_to,large_file_chunk_local::RootLease,large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2, SEALED_V2_MAX,
    },large_file_chunk_prepare_v2::{PreparedChunkV2, PreparedMemberKeyV2, PreparedMemberKindV2}};
use cloudsync_base::managed_local_security as security;
use std::{
    collections::BTreeMap,
    io::{self, Cursor},
};
use wps365_sdk::transform::RcloneCrypt;

const BUF: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalCandidateV2 {
    pub(crate) context: ManifestContextV2,
    pub(crate) storage_id: String,
    pub(crate) sealed_reference: ObjectRef,
    pub(crate) component_count: usize,
    pub(crate) unique_immutable_count: usize,
    pub(crate) logical_size: u64,
    pub(crate) logical_digest: String,
}
struct HeldImmutable {
    path: PathBuf,
    id: String,
    reference: ObjectRef,
    file: File,
}
impl HeldImmutable {
    fn check(&self, root: &RootLease) -> Result<()> {
        root.verify()?;
        security::private_file_locked(&self.file)?;
        ensure!(
            security::locked_id(&self.file)? == self.id
                && self.file.metadata()?.len() == self.reference.size,
            "V2 Local held immutable identity"
        );
        security::locked_path_matches(&self.file, &self.path)
    }
    fn readback(&mut self, root: &RootLease, guard: &impl Fn() -> Result<()>) -> Result<()> {
        self.check(root)?;
        guard()?;
        self.file.seek(SeekFrom::Start(0))?;
        digest_stream(&mut self.file, &mut io::sink(), &self.reference, guard)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.check(root)?;
        guard()
    }
}
fn absent(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => anyhow::bail!("V2 Local existing candidate destination; no overwrite"),
    }
}
fn nonce() -> Result<String> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("V2 Local stage randomness: {e}"))?;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}
fn digest_stream(
    input: &mut impl Read,
    out: &mut impl Write,
    r: &ObjectRef,
    guard: &impl Fn() -> Result<()>,
) -> Result<()> {
    ensure!(
        opaque(&r.id) && r.wire_name == r.id,
        "V2 Local immutable ref not opaque"
    );
    let mut hash = blake3::Hasher::new();
    let mut count = 0u64;
    let mut buf = [0u8; BUF];
    loop {
        guard()?;
        let n = input.read(&mut buf)?;
        guard()?;
        if n == 0 {
            break;
        }
        count = count
            .checked_add(n as u64)
            .context("V2 Local immutable extent overflow")?;
        ensure!(
            count <= r.size,
            "V2 Local immutable input exceeds admitted extent"
        );
        out.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
    }
    ensure!(
        count == r.size && hash.finalize().to_hex().as_str() == r.id,
        "V2 Local immutable input integrity"
    );
    guard()
}
fn write_member<A: Authority>(
    object: &LocalLogical<'_, '_, A>,
    root: &RootLease,
    r: &ObjectRef,
    mut input: impl Read,
    held: &mut BTreeMap<String, HeldImmutable>,
    catalog_guard: &impl Fn() -> Result<()>,
) -> Result<()> {
    ensure!(
        r.wire_name == r.id,
        "V2 Local expected opaque immutable ref"
    );
    let dst = object.ref_path(r)?;
    let guard = || -> Result<()> {
        object.check()?;
        root.verify()
    };
    catalog_guard()?;
    guard()?;
    if let Some(existing) = held.get_mut(&r.id) {
        // Exact same content ID/size already written in this own fresh
        // proposal. Still consume and verify the entire new member source;
        // no reuse based on an unobserved prior path.
        ensure!(
            existing.reference == *r && existing.path == dst,
            "V2 Local duplicate ref mismatch"
        );
        digest_stream(&mut input, &mut io::sink(), r, &guard)?;
        existing.readback(root, &guard)?;
        catalog_guard()?;
        return Ok(());
    }
    absent(&dst)?;
    let staging = dst
        .parent()
        .context("V2 Local candidate parent")?
        .join(format!(".cloudsync-v2-immutable-{}", nonce()?));
    let mut file = security::open_move_locked(&staging, true)?;
    security::private_file_locked(&file)?;
    let id = security::locked_id(&file)?;
    security::locked_path_matches(&file, &staging)?;
    digest_stream(&mut input, &mut file, r, &guard)?;
    file.sync_all()?;
    let mut candidate = HeldImmutable {
        path: staging.clone(),
        id,
        reference: r.clone(),
        file,
    };
    candidate.readback(root, &guard)?;
    catalog_guard()?;
    guard()?;
    absent(&dst)?;
    // Same held freshly created file, no-replace rename. On uncertainty
    // stage or destination remains unclaimed; never delete/retry/overwrite.
    security::rename_locked(&candidate.file, &dst)?;
    absent(&staging)?;
    candidate.path = dst;
    candidate.readback(root, &guard)?;
    catalog_guard()?;
    ensure!(
        held.insert(r.id.clone(), candidate).is_none(),
        "V2 Local duplicate member state"
    );
    Ok(())
}

impl<A: Authority> LocalManagedRepository<'_, A> {
    fn check_v2_fresh_catalog(&self, ctx: &ManifestContextV2, key: &CatalogKey) -> Result<()> {
        self.catalog_guard(key)?;
        ensure!(
            ctx.binding == self.marker.binding
                && ctx.repo_id == self.marker.repo_id
                && ctx.object_generation == 1
                && opaque(&ctx.logical_id)
                && opaque(&ctx.proposal_id)
                && valid_path(&ctx.logical_path)
                && self.path_granted(&ctx.logical_id, &ctx.logical_path),
            "V2 Local candidate scope"
        );
        ensure!(
            self.catalog_latest(key)? == ctx.expected_catalog_generation,
            "V2 Local candidate current catalog generation"
        );
        let c = self.read_catalog(ctx.expected_catalog_generation, key)?;
        let wanted = ctx.logical_path.to_lowercase();
        let lower_child = |parent: &str, child: &str| {
            child
                .strip_prefix(parent)
                .is_some_and(|rest| rest.starts_with('/'))
        };
        let file_conflict = c.files().iter().any(|f| {
            let path = f.path.to_lowercase();
            path == wanted || lower_child(&path, &wanted) || lower_child(&wanted, &path)
        });
        let dir_conflict = c.directories().iter().any(|d| {
            let path = d.path.to_lowercase();
            path == wanted || lower_child(&wanted, &path)
        });
        // First narrow candidate route: fresh logical identity and path only.
        // Later replacement/history/catalog commit requires separate design.
        ensure!(
            !c.files.contains_key(&ctx.logical_id)
                && !c.tombstones.contains_key(&ctx.logical_id)
                && !c.dirs.contains_key(&ctx.logical_id)
                && !c.deleted_dirs.contains_key(&ctx.logical_id)
                && !file_conflict
                && !dir_conflict,
            "V2 Local candidate logical identity/path already used"
        );
        ensure!(
            self.catalog_latest(key)? == ctx.expected_catalog_generation,
            "V2 Local candidate catalog changed"
        );
        Ok(())
    }
    /// Actual private immutable candidate only. Caller supplies exact verified
    /// prepared manifest and current Local authority, not a filesystem source
    /// path. Explicit fresh proposal storage, no catalog generation/pointer.
    pub(crate) fn admit_prepared_local_v2(
        &self,
        expected: &ManifestContextV2,
        prepared: &mut PreparedChunkV2<'_>,
        codec: &ChunkManifestCodecV2,
        key: &CatalogKey,
        limits: ManifestLimitsV2,
        content_key: Option<(u32, &RcloneCrypt)>,
        private_decode_root: &Path,
        max_candidate_bytes: u64,
        max_decode_stage_bytes: u64,
    ) -> Result<LocalCandidateV2> {
        self.check_v2_fresh_catalog(expected, key)?;
        let (manifest, sealed) = prepared.manifest_snapshot()?;
        ensure!(
            codec.open(&sealed, expected, limits)? == manifest,
            "V2 Local exact sealed prepared manifest"
        );
        let total = manifest
            .groups
            .iter()
            .try_fold(sealed.len() as u64, |sum, g| {
                g.parts
                    .iter()
                    .map(|p| p.bytes)
                    .chain(g.markers.iter().map(|m| m.bytes))
                    .try_fold(sum, |n, b| {
                        n.checked_add(b)
                            .context("V2 Local candidate physical extent overflow")
                    })
            })?;
        ensure!(
            max_candidate_bytes > 0 && total <= max_candidate_bytes,
            "V2 Local private candidate quota"
        );
        let repository = RootLease::open(&self.root)?;
        let decode_root = RootLease::open(private_decode_root)?;
        ensure!(
            !private_decode_root.starts_with(&self.root)
                && !self.root.starts_with(private_decode_root),
            "V2 Local private decode root must be separate"
        );
        // A fresh compatible candidate is verified from exact immutable
        // held role readers. No full reconstructed wire/plain/decode stage.
        ensure!(matches!(manifest.base.layout,cloudsync_base::logical_object::Layout::CompatibleSingle|cloudsync_base::logical_object::Layout::CompatiblePair{..}),
            "V2 Local legacy layout has no direct candidate proof; retain");
        let decode_need=(128*1024u64).checked_add(sealed.len() as u64).context("V2 Local direct readback quota")?;
        ensure!(
            max_decode_stage_bytes > 0
                && max_decode_stage_bytes <= 8 * 1024 * 1024 * 1024
                && decode_need <= max_decode_stage_bytes,
            "V2 Local decode quota unavailable"
        );
        // Conservative shared-volume bound; not a reservation. Actual
        // independent decoder rechecks space again before its stage.
        ensure!(
            fs2::available_space(&self.root)?
                >= total
                    .checked_add(decode_need)
                    .context("V2 Local total free space overflow")?
                && fs2::available_space(private_decode_root)? >= decode_need,
            "V2 Local candidate/decode free space"
        );
        let catalog_guard = || -> Result<()> {
            repository.verify()?;
            self.check_v2_fresh_catalog(expected, key)
        };
        catalog_guard()?;
        let storage = store_id(&expected.logical_id, &expected.proposal_id);
        let logical_parent = self.root.join("logical");
        let parent_id = security::identity(&logical_parent, true)?;
        let parent_lease = cloudsync_base::model::ordinary_directory_lease(&logical_parent)?;
        let check_parent = || -> Result<()> {
            catalog_guard()?;
            ensure!(
                cloudsync_base::model::ordinary_handle_identity(&parent_lease, true)? == parent_id
                    && security::identity(&logical_parent, true)? == parent_id,
                "V2 Local candidate parent identity"
            );
            Ok(())
        };
        check_parent()?;
        let storage_root = logical_parent.join(&storage);
        // Creation only: old proposal roots (including failed prior attempts)
        // are never reused or cleaned here. Explicit private own children.
        security::create_private(&storage_root)?;
        let storage_lease = RootLease::open(&storage_root)?;
        check_parent()?;
        storage_lease.verify()?;
        let objects = storage_root.join("objects");
        security::create_private(&objects)?;
        let objects_lease = RootLease::open(&objects)?;
        check_parent()?;
        storage_lease.verify()?;
        let generations = storage_root.join("generations");
        security::create_private(&generations)?;
        let generations_lease = RootLease::open(&generations)?;
        check_parent()?;
        let object = self.logical_access(
            &expected.logical_id,
            &storage,
            &expected.logical_path,
            &expected.logical_path,
            false,
            limits.max_wire_object.max(SEALED_V2_MAX as u64),
            false,
        )?;
        let mut held = BTreeMap::new();
        let mut count = 0usize;
        for g in &manifest.groups {
            for (index, part) in g.parts.iter().enumerate() {
                let mut reader = prepared.open_member(PreparedMemberKeyV2 {
                    role: g.role,
                    kind: PreparedMemberKindV2::DataPart,
                    index,
                })?;
                let r = reader.reference()?;
                ensure!(
                    r.id == part.id && r.size == part.bytes,
                    "V2 Local prepared data ref differs"
                );
                write_member(
                    &object,
                    &objects_lease,
                    &r,
                    &mut reader,
                    &mut held,
                    &catalog_guard,
                )?;
                count = count.checked_add(1).context("V2 Local member count")?;
            }
            for (index, marker) in g.markers.iter().enumerate() {
                let mut reader = prepared.open_member(PreparedMemberKeyV2 {
                    role: g.role,
                    kind: PreparedMemberKindV2::Marker,
                    index,
                })?;
                let r = reader.reference()?;
                ensure!(
                    r.id == marker.id && r.size == marker.bytes,
                    "V2 Local prepared marker ref differs"
                );
                write_member(
                    &object,
                    &objects_lease,
                    &r,
                    &mut reader,
                    &mut held,
                    &catalog_guard,
                )?;
                count = count.checked_add(1).context("V2 Local member count")?;
            }
        }
        prepared.verify_consumed()?;
        let (again, again_sealed) = prepared.manifest_snapshot()?;
        ensure!(
            again == manifest && again_sealed == sealed,
            "V2 Local prepared scope changed"
        );
        let seal_id = blake3::hash(&sealed).to_hex().to_string();
        let seal_ref = ObjectRef {
            wire_name: seal_id.clone(),
            id: seal_id,
            size: sealed.len() as u64,
        };
        // Store the sealed V2 envelope as an opaque immutable object, never
        // as active V1 generation. Future typed anchor/CAS is separate.
        write_member(
            &object,
            &objects_lease,
            &seal_ref,
            Cursor::new(&sealed),
            &mut held,
            &catalog_guard,
        )?;
        let unique = held.len();
        catalog_guard()?;
        for value in held.values_mut() {
            value.readback(&objects_lease, &|| object.check())?;
        }
        // Exact own object census. No foreign staging entries or hidden
        // collisions may be interpreted as a completed candidate.
        let expected_names = held
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let mut actual_names = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&objects)? {
            let entry = entry?;
            ensure!(
                actual_names.len() < limits.max_members + 1,
                "V2 Local object census bound"
            );
            actual_names.insert(
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("V2 Local object name"))?,
            );
        }
        ensure!(
            actual_names == expected_names,
            "V2 Local candidate object census mismatch"
        );
        let exact_members: Vec<_> = held
            .values()
            .map(|v| (v.reference.clone(), v.id.clone()))
            .collect();
        drop(held); // Actual ordinary Local store read path independently reopens each member.
        catalog_guard()?;
        let mut read_seal = Vec::new();
        ensure!(
            object.read_immutable(&seal_ref, &mut read_seal)? == seal_ref.size
                && read_seal == sealed,
            "V2 Local candidate sealed immutable readback"
        );
        decode_root.verify()?;
        // Same shared direct V2 logical verification as V3 consumer;
        // no reassembled wire or decoded logical temporary file.
        let(logical_size,digest)=verify_direct_v2_logical_to(&object,codec,&read_seal,expected,content_key,limits,
            private_decode_root,max_decode_stage_bytes,&catalog_guard,&mut io::sink())?;
        let logical_digest=blake3::Hash::from_bytes(digest).to_hex().to_string();        catalog_guard()?;
        // Reopen final opaque immutable files only after the actual Local
        // readback decoder; require the same original physical identities.
        let mut final_held = Vec::new();
        for (reference, id) in exact_members {
            catalog_guard()?;
            let path = object.ref_path(&reference)?;
            let file = security::private_archive_locked(&path)?;
            ensure!(
                security::locked_id(&file)? == id,
                "V2 Local immutable physical identity changed during readback"
            );
            let mut verified = HeldImmutable {
                path,
                id,
                reference,
                file,
            };
            verified.readback(&objects_lease, &|| object.check())?;
            final_held.push(verified);
        }
        let mut names = std::collections::BTreeSet::new();
        for entry in fs::read_dir(&objects)? {
            let entry = entry?;
            ensure!(
                names.len() < limits.max_members + 1,
                "V2 Local final census bound"
            );
            names.insert(
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("V2 Local final object name"))?,
            );
        }
        ensure!(
            names == expected_names,
            "V2 Local final object census differs"
        );
        catalog_guard()?;
        generation_untouched(&generations, &generations_lease)?;
        check_parent()?;
        storage_lease.verify()?;
        objects_lease.verify()?;
        decode_root.verify()?;
        // The independent Local decoder may outlive the original source grant.
        // Never issue a candidate receipt after source retirement.
        prepared.verify_consumed()?;
        let (final_manifest, final_sealed) = prepared.manifest_snapshot()?;
        ensure!(
            final_manifest == manifest && final_sealed == sealed,
            "V2 Local final prepared scope changed"
        );
        Ok(LocalCandidateV2 {
            context: expected.clone(),
            storage_id: storage,
            sealed_reference: seal_ref,
            component_count: count,
            unique_immutable_count: unique,
            logical_size,
            logical_digest,
        })
    }
}
fn generation_untouched(path: &Path, lease: &RootLease) -> Result<()> {
    lease.verify()?;
    ensure!(
        fs::read_dir(path)?.next().is_none(),
        "V2 Local candidate generation unexpectedly populated"
    );
    lease.verify()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::{large_file_chunk::WireHashes,logical_object::{PlainNaming, StreamMode}};
    use cloudsync_formats::{large_file_chunk_manifest_v2::WireRecipeV2,large_file_chunk_prepare_v2::prepare_verified_chunks,repository_key_codec::PublicParameters,streaming_object};
    use std::cell::Cell;
    use wps365_sdk::transform::ExpectedLogical;
    const CANDIDATE_QUOTA: u64 = 1024 * 1024;
    const DECODE_QUOTA: u64 = 4 * 1024 * 1024;
    struct Own {
        binding: Binding,
        repo_id: String,
        root: PathBuf,
        enabled: Cell<bool>,
    }
    impl Authority for Own {
        fn root(&self, b: &Binding, id: &str, p: &Path) -> bool {
            self.enabled.get()
                && b == &self.binding
                && id == self.repo_id
                && p == self.root
                && if p.exists() {
                    security::private_dir(p).is_ok()
                } else {
                    security::local_ntfs(p).is_ok()
                }
        }
        fn local_atomic(&self, p: &Path) -> bool {
            self.enabled.get() && p == self.root && security::local_ntfs(p).is_ok()
        }
        fn create_repository_root(&self, p: &Path) -> Result<()> {
            ensure!(
                p == self.root && self.enabled.get(),
                "synthetic repository root denied"
            );
            security::create_private(p)
        }
        fn object(&self, b: &Binding, id: &str, p: &str) -> bool {
            self.enabled.get() && b == &self.binding && opaque(id) && p == "fresh.bin"
        }
        fn catalog(&self, b: &Binding) -> bool {
            self.enabled.get() && b == &self.binding
        }
    }
    struct Grant<'a>(&'a Own);
    impl StreamingObjectStore for Grant<'_> {
        fn permits(&self, b: &Binding, p: &str) -> bool {
            self.0.object(b, &"2".repeat(64), p)
        }
        fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
            anyhow::bail!("synthetic prepared source cannot write provider")
        }
        fn read_immutable(&self, _: &ObjectRef, _: &mut dyn Write) -> Result<u64> {
            anyhow::bail!("synthetic prepared source cannot read provider")
        }
        fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
            anyhow::bail!("synthetic prepared source cannot read generation")
        }
        fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
            anyhow::bail!("synthetic prepared source cannot publish")
        }
    }
    fn private(p: &Path) -> Result<PathBuf> {
        security::create_private(p)?;
        Ok(p.canonicalize()?)
    }
    fn owned_paths(root: &Path) -> Result<(PathBuf, PathBuf, PathBuf)> {
        let source = private(&root.join("stage"))?;
        let source = private(&source.join("operation-local-v2-fixture"))?;
        let source = private(&source.join("private"))?;
        Ok((
            source,
            private(&root.join("prepared-private"))?,
            private(&root.join("decoded-private"))?,
        ))
    }
    fn context(own: &Own) -> ManifestContextV2 {
        ManifestContextV2 {
            binding: own.binding.clone(),
            repo_id: own.repo_id.clone(),
            logical_id: "2".repeat(64),
            proposal_id: "3".repeat(64),
            logical_path: "fresh.bin".into(),
            expected_catalog_generation: 0,
            object_generation: 1,
        }
    }
    fn limits() -> ManifestLimitsV2 {
        ManifestLimitsV2 {
            max_logical: 128 * 1024,
            max_wire_object: 256 * 1024,
            max_part: 4096,
            max_members: 128,
            max_physical_bytes: 512 * 1024,
            max_name_bytes: 255,
        }
    }
    fn input() -> Vec<u8> {
        vec![7u8; 8192]
    }
    fn prepare<'a>(
        grant: &'a Grant<'_>,
        ctx: &ManifestContextV2,
        codec: &ChunkManifestCodecV2,
        source: &Path,
        stage: &Path,
    ) -> Result<PreparedChunkV2<'a>> {
        let bytes = input();
        let p = streaming_object::prepare_stream(
            ctx.binding.clone(),
            &ctx.logical_path,
            Cursor::new(&bytes),
            ExpectedLogical {
                len: bytes.len() as u64,
                blake3: *blake3::hash(&bytes).as_bytes(),
            },
            StreamMode::Raw,
            PlainNaming::RcloneNoSuffix,
            false,
            None,
            None,
            1,
            streaming_object::Limits {
                max_logical: limits().max_logical,
                max_stored: limits().max_wire_object,
                max_metadata: 256 * 1024,
            },
            source,
        )?;
        prepare_verified_chunks(
            grant,
            &p,
            codec,
            ctx,
            1,
            WireRecipeV2::RcloneSimpleJson {
                part_bytes: 1024,
                pattern: "*.rclone_chunk.###".into(),
                start_from: 1,
                txn: Some("abcd1234".into()),
                small_wrapper: false,
                hashes: WireHashes::default(),
            },
            None,
            limits(),
            source,
            stage,
            CANDIDATE_QUOTA,
        )
    }
    fn pair_bytes() -> Vec<u8> {
        let mut x = 0x12345678u32;
        let block: Vec<_> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect();
        block.repeat(16)
    }
    fn prepare_pair<'a>(
        grant: &'a Grant<'_>,
        ctx: &ManifestContextV2,
        codec: &ChunkManifestCodecV2,
        source: &Path,
        stage: &Path,
        key: &RcloneCrypt,
    ) -> Result<PreparedChunkV2<'a>> {
        let bytes = pair_bytes();
        let prepared = streaming_object::prepare_stream(
            ctx.binding.clone(),
            &ctx.logical_path,
            Cursor::new(&bytes),
            ExpectedLogical {
                len: bytes.len() as u64,
                blake3: *blake3::hash(&bytes).as_bytes(),
            },
            StreamMode::Gzip,
            PlainNaming::RcloneBinSuffix,
            true,
            Some(key),
            Some(1),
            1,
            streaming_object::Limits {
                max_logical: limits().max_logical,
                max_stored: limits().max_wire_object,
                max_metadata: 256 * 1024,
            },
            source,
        )?;
        ensure!(
            prepared.record().layout
                == cloudsync_base::logical_object::Layout::CompatiblePair {
                    actual_mode: wps365_sdk::transform::RCLONE_COMPRESS_MODE_GZIP
                },
            "V2 Local fixture actual Gzip mode"
        );
        prepare_verified_chunks(
            grant,
            &prepared,
            codec,
            ctx,
            1,
            WireRecipeV2::OpenListFolder {
                part_bytes: 1024,
                prefix: "[openlist_chunk]".into(),
                suffix: ".jpg".into(),
                large_only: false,
                hashes: WireHashes::default(),
            },
            Some(WireRecipeV2::Plain),
            limits(),
            source,
            stage,
            CANDIDATE_QUOTA,
        )
    }
    fn fixture(root: &Path) -> Result<(Own, PublicParameters)> {
        let binding =
            Binding::new("managed-local", "synthetic-local-admit", "synthetic-root").unwrap();
        Ok((
            Own {
                binding,
                repo_id: "1".repeat(64),
                root: root.canonicalize()?.join("repo"),
                enabled: Cell::new(true),
            },
            PublicParameters {
                scheme: 1,
                salt: [7; 32],
                key_version: 1,
            },
        ))
    }
    fn census(p: &Path) -> Result<BTreeMap<String, (String, String, u64)>> {
        let mut out = BTreeMap::new();
        for e in fs::read_dir(p)? {
            let e = e?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("synthetic name"))?;
            let id = security::identity(&e.path(), false)?;
            let (hash, n) = digest_copy(&e.path(), 1024 * 1024, &mut io::sink())?;
            out.insert(name, (id, hash, n));
        }
        Ok(out)
    }
    #[test]
    fn local_v2_admission_actual_private_immutable_readback_without_catalog() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (authority, params) = fixture(temp.path())?;
        let repo = LocalManagedRepository::initialize(
            &authority.root,
            authority.binding.clone(),
            &authority.repo_id,
            &authority,
        )?;
        let catalog = CatalogKey::new(
            "synthetic-local-catalog",
            &params,
            &authority.binding,
            &authority.repo_id,
        )?;
        let ctx = context(&authority);
        let mk = ChunkManifestCodecV2::new(
            "synthetic-local-manifest",
            &params,
            &ctx.binding,
            &ctx.repo_id,
        )?;
        let (source, stage, decode) = owned_paths(temp.path())?;
        let grant = Grant(&authority);
        let mut prepared = prepare(&grant, &ctx, &mk, &source, &stage)?;
        let (manifest, sealed) = prepared.manifest_snapshot()?;
        let receipt = repo.admit_prepared_local_v2(
            &ctx,
            &mut prepared,
            &mk,
            &catalog,
            limits(),
            None,
            &decode,
            CANDIDATE_QUOTA,
            DECODE_QUOTA,
        )?;
        assert_eq!(receipt.context, ctx);
        assert_eq!(
            receipt.storage_id,
            store_id(&ctx.logical_id, &ctx.proposal_id)
        );
        assert_eq!(receipt.component_count, 9); // 8 data parts + marker.
        assert_eq!(receipt.unique_immutable_count, 3); // identical data, marker, sealed envelope.
        assert_eq!(receipt.logical_size, input().len() as u64);
        assert_eq!(
            receipt.logical_digest,
            blake3::hash(&input()).to_hex().to_string()
        );
        assert_eq!(repo.catalog_latest(&catalog)?, 0);
        assert!(repo.read_catalog(0, &catalog)?.files().is_empty());
        let storage = repo.root.join("logical").join(&receipt.storage_id);
        assert!(fs::read_dir(storage.join("generations"))?.next().is_none());
        assert!(fs::read_dir(repo.root.join("proposals"))?.next().is_none());
        let object = repo.logical_access(
            &ctx.logical_id,
            &receipt.storage_id,
            &ctx.logical_path,
            &ctx.logical_path,
            false,
            limits().max_wire_object,
            false,
        )?;
        let mut actual = Vec::new();
        object.read_immutable(&receipt.sealed_reference, &mut actual)?;
        assert_eq!(actual, sealed);
        assert_eq!(mk.open(&actual, &ctx, limits())?, manifest);
        let before = census(&storage.join("objects"))?;
        // Reusing the same proposal is an occupied root, not a retry or
        // dedup of an unknown older stage. Every original file is retained.
        assert!(repo
            .admit_prepared_local_v2(
                &ctx,
                &mut prepared,
                &mk,
                &catalog,
                limits(),
                None,
                &decode,
                CANDIDATE_QUOTA,
                DECODE_QUOTA
            )
            .is_err());
        assert_eq!(census(&storage.join("objects"))?, before);
        assert_eq!(repo.catalog_latest(&catalog)?, 0);
        // Separate actual SDK encrypted Gzip Data+Sidecar candidate. The
        // first Raw candidate remains unmodified and both are still unattached.
        let pair_ctx = ManifestContextV2 {
            proposal_id: "4".repeat(64),
            ..ctx.clone()
        };
        let content = RcloneCrypt::new("synthetic-local-content", None)?;
        let mut pair = prepare_pair(&grant, &pair_ctx, &mk, &source, &stage, &content)?;
        let (pair_manifest, _) = pair.manifest_snapshot()?;
        assert_eq!(pair_manifest.groups.len(), 2);
        assert!(pair_manifest.groups[0].parts.len() >= 2);
        let pair_receipt = repo.admit_prepared_local_v2(
            &pair_ctx,
            &mut pair,
            &mk,
            &catalog,
            limits(),
            Some((1, &content)),
            &decode,
            CANDIDATE_QUOTA,
            DECODE_QUOTA,
        )?;
        assert_ne!(receipt.storage_id, pair_receipt.storage_id);
        assert_eq!(
            pair_receipt.logical_digest,
            blake3::hash(&pair_bytes()).to_hex().to_string()
        );
        assert_eq!(pair_receipt.logical_size, pair_bytes().len() as u64);
        assert_eq!(
            pair_receipt.component_count,
            pair_manifest
                .groups
                .iter()
                .map(|g| g.parts.len() + g.markers.len())
                .sum::<usize>()
        );
        assert_eq!(census(&storage.join("objects"))?, before);
        assert_eq!(repo.catalog_latest(&catalog)?, 0);
        assert!(repo.read_catalog(0, &catalog)?.files().is_empty());
        assert!(fs::read_dir(repo.root.join("proposals"))?.next().is_none());
        Ok(())
    }
    #[test]
    fn local_v2_transformed_admission_and_v3_consumer_keep_decode_root_empty()->Result<()>{
        use super::super::split_catalog_v3::{CatalogV3,SplitCatalogOptInV3};
        let temp=tempfile::tempdir()?;let(authority,params)=fixture(temp.path())?;
        let repo=LocalManagedRepository::initialize(&authority.root,authority.binding.clone(),&authority.repo_id,&authority)?;
        let key=CatalogKey::new("synthetic-v3-no-spool-catalog",&params,&authority.binding,&authority.repo_id)?;
        let ctx=context(&authority);let codec=ChunkManifestCodecV2::new("synthetic-v3-no-spool-manifest",&params,&ctx.binding,&ctx.repo_id)?;
        let(source,stage,decode)=owned_paths(temp.path())?;
        let grant=Grant(&authority);let content=RcloneCrypt::new("synthetic-v3-no-spool-content",None)?;
        let mut prepared=prepare_pair(&grant,&ctx,&codec,&source,&stage,&content)?;
        let receipt=repo.admit_prepared_local_v2(&ctx,&mut prepared,&codec,&key,limits(),Some((1,&content)),&decode,CANDIDATE_QUOTA,DECODE_QUOTA)?;
        assert_eq!(receipt.logical_digest,blake3::hash(&pair_bytes()).to_hex().to_string());
        assert_eq!(fs::read_dir(&decode)?.count(),0,"candidate verification must not create a decode operation");
        let old=CatalogV3::fresh(SplitCatalogOptInV3::FreshInternalRepository,&key)?;let old_wire=old.seal(&key)?;
        let next=repo.propose_fresh_split_catalog_v3(SplitCatalogOptInV3::FreshInternalRepository,&old_wire,0,&receipt,&key,&codec,Some((1,&content)),limits(),&decode,DECODE_QUOTA)?;
        assert_eq!(fs::read_dir(&decode)?.count(),0,"prospective digest proof must not create a spool");
        let wire=next.seal(&key)?;
        let got=repo.with_verified_split_catalog_candidate_v3(SplitCatalogOptInV3::FreshInternalRepository,&wire,1,&ctx.logical_id,&key,&codec,Some((1,&content)),limits(),&decode,DECODE_QUOTA,|reader|{
            let mut bytes=Vec::new();reader.read_to_end(&mut bytes)?;Ok(bytes)
        })?;
        assert_eq!(got,pair_bytes());assert_eq!(fs::read_dir(&decode)?.count(),0,"logical consumer must not create a spool");
        assert_eq!(repo.catalog_latest(&key)?,0);
        println!("V2_V3_DIRECT_TRANSFORMED_READBACK_REAL logical={} decode_files=0",got.len());
        Ok(())
    }
    #[test]
    fn v3_prospective_catalog_reopens_opaque_split_and_retains_old_generation() -> Result<()> {
        use super::super::split_catalog_v3::{CatalogV3, SplitCatalogOptInV3};
        let temp = tempfile::tempdir()?;
        let (authority, params) = fixture(temp.path())?;
        let repo = LocalManagedRepository::initialize(&authority.root, authority.binding.clone(), &authority.repo_id, &authority)?;
        let key = CatalogKey::new("synthetic-v3-local-catalog", &params, &authority.binding, &authority.repo_id)?;
        let ctx = context(&authority);
        let codec = ChunkManifestCodecV2::new("synthetic-v3-local-manifest", &params, &ctx.binding, &ctx.repo_id)?;
        let (source, stage, decode) = owned_paths(temp.path())?;
        let grant = Grant(&authority);
        let mut prepared = prepare(&grant, &ctx, &codec, &source, &stage)?;
        let receipt = repo.admit_prepared_local_v2(&ctx, &mut prepared, &codec, &key, limits(), None, &decode, CANDIDATE_QUOTA, DECODE_QUOTA)?;
        let old = CatalogV3::fresh(SplitCatalogOptInV3::FreshInternalRepository, &key)?;
        let old_sealed = old.seal(&key)?;
        assert!(repo.propose_fresh_split_catalog_v3(SplitCatalogOptInV3::Off, &old_sealed, 0, &receipt, &key, &codec, None, limits(), &decode, DECODE_QUOTA).is_err());
        let next = repo.propose_fresh_split_catalog_v3(SplitCatalogOptInV3::FreshInternalRepository, &old_sealed, 0, &receipt, &key, &codec, None, limits(), &decode, DECODE_QUOTA)?;
        let sealed = next.seal(&key)?;
        let reopened = CatalogV3::open(&key, 1, &sealed)?;
        assert_eq!(reopened, next);
        let got = repo.with_verified_split_catalog_candidate_v3(SplitCatalogOptInV3::FreshInternalRepository, &sealed, 1, &ctx.logical_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA, |reader| {
            let mut bytes = Vec::new();
            reader.take(input().len() as u64 + 1).read_to_end(&mut bytes)?;
            Ok(bytes)
        })?;
        assert_eq!(got, input());
        let mut wrong = receipt.clone(); wrong.logical_digest = "f".repeat(64);
        assert!(repo.propose_fresh_split_catalog_v3(SplitCatalogOptInV3::FreshInternalRepository, &old_sealed, 0, &wrong, &key, &codec, None, limits(), &decode, DECODE_QUOTA).is_err());
        assert!(repo.propose_fresh_split_catalog_v3(SplitCatalogOptInV3::FreshInternalRepository, &sealed, 1, &receipt, &key, &codec, None, limits(), &decode, DECODE_QUOTA).is_err());
        authority.enabled.set(false);
        assert!(repo.with_verified_split_catalog_candidate_v3(SplitCatalogOptInV3::FreshInternalRepository, &sealed, 1, &ctx.logical_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA, |_| Ok(())).is_err());
        authority.enabled.set(true);
        assert_eq!(repo.catalog_latest(&key)?, 0);
        assert!(repo.read_catalog(0, &key)?.files().is_empty());
        assert!(fs::read_dir(repo.root.join("proposals"))?.next().is_none());
        assert!(fs::read_dir(repo.root.join("logical").join(&receipt.storage_id).join("generations"))?.next().is_none());
        Ok(())
    }
    fn v3_first_attachment_fixture(fault: u8) -> Result<()> {
        use super::super::split_catalog_v3::{attachment::{FirstAttachV3, FirstLocalV3}, SplitCatalogOptInV3};
        let temp = tempfile::tempdir()?;
        let (authority, params) = fixture(temp.path())?;
        let opt = SplitCatalogOptInV3::FreshInternalRepository;
        assert!(FirstLocalV3::initialize(&authority.root, authority.binding.clone(), &authority.repo_id, &authority, SplitCatalogOptInV3::Off).is_err());
        assert!(!authority.root.exists());
        let v3 = FirstLocalV3::initialize(&authority.root, authority.binding.clone(), &authority.repo_id, &authority, opt)?;
        assert!(LocalManagedRepository::open(&authority.root, authority.binding.clone(), &authority.repo_id, &authority).is_err());
        assert!(FirstLocalV3::initialize(&authority.root, authority.binding.clone(), &authority.repo_id, &authority, opt).is_err());
        let ctx = context(&authority);
        let key = CatalogKey::new("synthetic-v3-attachment-catalog", &params, &ctx.binding, &ctx.repo_id)?;
        let codec = ChunkManifestCodecV2::new("synthetic-v3-attachment-manifest", &params, &ctx.binding, &ctx.repo_id)?;
        let (source, stage, decode) = owned_paths(temp.path())?;
        let grant = Grant(&authority);
        let mut prep = prepare(&grant, &ctx, &codec, &source, &stage)?;
        let candidate = v3.admit_first(&ctx, &mut prep, &codec, &key, limits(), None, &decode, CANDIDATE_QUOTA, DECODE_QUOTA)?;
        assert_eq!(v3.reconcile_first(&ctx.proposal_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA)?, FirstAttachV3::NoConfirmedAttempt);
        let outcome = match fault { 1 => v3.fixture_lost_response_first(&candidate, &key, &codec, limits(), &decode, DECODE_QUOTA)?, 2 => v3.fixture_stopped_attempt_first(&candidate, &key, &codec, limits(), &decode, DECODE_QUOTA)?, _ => v3.attach_first(&candidate, &key, &codec, None, limits(), &decode, DECODE_QUOTA)? };
        let committed = FirstAttachV3::Committed { proposal: ctx.proposal_id.clone(), generation: 1 };
        assert_eq!(outcome, if fault != 0 { FirstAttachV3::UncertainAfterAttempt } else { committed.clone() });
        drop(v3);
        let reopened = FirstLocalV3::open(&authority.root, authority.binding.clone(), &authority.repo_id, &authority, opt)?;
        let head = authority.root.join("catalog-generations").join("generation-00000000000000000001");
        if fault == 2 {
            assert!(!head.exists());
            let stage = authority.root.join("catalog-generations").join(format!(".staging-v3-{}", ctx.proposal_id));
            let stage_before = (security::identity(&stage, false)?, fs::read(&stage)?);
            assert_eq!(reopened.reconcile_first(&ctx.proposal_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA)?, FirstAttachV3::UncertainAfterAttempt);
            assert!(reopened.attach_first(&candidate, &key, &codec, None, limits(), &decode, DECODE_QUOTA).is_err());
            assert!(!head.exists()); assert_eq!(stage_before, (security::identity(&stage, false)?, fs::read(&stage)?));
            assert_eq!(fs::read_dir(authority.root.join("proposals"))?.count(), 2);
            return Ok(());
        }
        let head_id = security::identity(&head, false)?;
        let head_bytes = fs::read(&head)?;
        assert_eq!(reopened.reconcile_first(&ctx.proposal_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA)?, committed);
        let got = reopened.with_committed_first(&ctx.proposal_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA, |reader| {
            let mut bytes = Vec::new(); reader.take(input().len() as u64 + 1).read_to_end(&mut bytes)?; Ok(bytes)
        })?;
        assert_eq!(got, input());
        assert!(reopened.attach_first(&candidate, &key, &codec, None, limits(), &decode, DECODE_QUOTA).is_err());
        authority.enabled.set(false);
        assert_eq!(reopened.reconcile_first(&ctx.proposal_id, &key, &codec, None, limits(), &decode, DECODE_QUOTA)?, FirstAttachV3::UncertainAfterAttempt);
        authority.enabled.set(true);
        assert_eq!(security::identity(&head, false)?, head_id);
        assert_eq!(fs::read(&head)?, head_bytes);
        assert_eq!(fs::read_dir(authority.root.join("proposals"))?.count(), 2);
        assert_eq!(fs::read_dir(authority.root.join("catalog-generations"))?.count(), 1);
        assert!(LocalManagedRepository::open(&authority.root, authority.binding.clone(), &authority.repo_id, &authority).is_err());
        Ok(())
    }
    #[test]
    fn v3_first_attachment_real_marker_no_replace_and_cold_read() -> Result<()> {
        v3_first_attachment_fixture(0)
    }
    #[test]
    fn v3_first_attachment_lost_response_read_only_reconcile_and_no_replay() -> Result<()> {
        v3_first_attachment_fixture(1)?;
        v3_first_attachment_fixture(2)
    }
    fn v3_selected_source_fixture(drift: bool) -> Result<()> {
        use super::super::split_catalog_v3::{attachment::{FirstAttachV3, FirstLocalV3, selection::{SelectionObservationV3, SelectedSourceV3}}, SplitCatalogOptInV3};
        let temp = tempfile::tempdir()?;
        let (authority, params) = fixture(temp.path())?;
        let opt = SplitCatalogOptInV3::FreshInternalRepository;
        let repo = FirstLocalV3::initialize(&authority.root, authority.binding.clone(), &authority.repo_id, &authority, opt)?;
        let ctx = context(&authority);
        let key = CatalogKey::new("synthetic-v3-selected-catalog", &params, &ctx.binding, &ctx.repo_id)?;
        let codec = ChunkManifestCodecV2::new("synthetic-v3-selected-manifest", &params, &ctx.binding, &ctx.repo_id)?;
        let workspace = private(&temp.path().join("workspace"))?;
        let state = private(&temp.path().join("v3-state"))?;
        let data: Vec<u8> = (0..4 * 1024 * 1024 + 17).map(|i| (i % 251) as u8).collect();
        let file = workspace.join("fresh.bin"); security::fixture_write_owned_file(&file, &data)?;
        let excluded = workspace.join("excluded.bin"); security::fixture_write_owned_file(&excluded,b"owned excluded sibling")?;
        let before = (security::identity(&excluded,false)?,fs::read(&excluded)?);
        let revision = Cell::new(1u64);
        let observe = || Ok(SelectionObservationV3 { binding: ctx.binding.clone(), repo_id: ctx.repo_id.clone(), profile_scope: "a".repeat(64), selection_revision: revision.get(), selection: cloudsync_base::allow_roots::Selection::Only(vec!["fresh.bin".into()]), policy_revision: 1, excluded: false });
        assert!(SelectedSourceV3::begin(&workspace, &state, &ctx, &key, || { let mut v = observe()?; v.excluded = true; Ok(v) }).is_err());
        assert!(fs::read_dir(&state)?.next().is_none());
        let mut selected = SelectedSourceV3::begin(&workspace, &state, &ctx, &key, observe)?;
        let (source, chunks, decode) = owned_paths(temp.path())?;
        let limits = ManifestLimitsV2::current();
        let mut prepared = selected.prepare(&codec, &source, &chunks, limits, 64 * 1024 * 1024)?;
        let candidate = repo.admit_first(&ctx, &mut prepared, &codec, &key, limits, None, &decode, 64 * 1024 * 1024, 128 * 1024 * 1024)?;
        drop(prepared);
        if drift { revision.set(2); assert!(repo.attach_selected_first(&mut selected, &candidate, &key, &codec, limits, &decode, 128 * 1024 * 1024).is_err()); revision.set(1); assert!(repo.attach_selected_first(&mut selected, &candidate, &key, &codec, limits, &decode, 128 * 1024 * 1024).is_err()); assert!(fs::read_dir(authority.root.join("catalog-generations"))?.next().is_none()); assert!(fs::read_dir(authority.root.join("proposals"))?.next().is_none()); }
        else {
            assert_eq!(repo.attach_selected_first(&mut selected, &candidate, &key, &codec, limits, &decode, 128 * 1024 * 1024)?, FirstAttachV3::Committed { proposal: ctx.proposal_id.clone(), generation: 1 });
            let got = repo.with_committed_first(&ctx.proposal_id, &key, &codec, None, limits, &decode, 128 * 1024 * 1024, |reader| { let mut v = Vec::new(); reader.take(data.len() as u64 + 1).read_to_end(&mut v)?; Ok(v) })?;
            assert_eq!(got,data);
            assert_eq!(repo.reconcile_selected_first(&mut selected, &key, &codec, limits, &decode, 128 * 1024 * 1024)?, FirstAttachV3::Committed { proposal: ctx.proposal_id.clone(), generation: 1 });
            assert_eq!(repo.reconcile_first_bound(&ctx.proposal_id, &key, &codec, None, limits, &decode, 128 * 1024 * 1024, Some((&ctx.logical_id, &"f".repeat(64))))?, FirstAttachV3::UncertainAfterAttempt);
            revision.set(2);
            assert_eq!(repo.reconcile_selected_first(&mut selected, &key, &codec, limits, &decode, 128 * 1024 * 1024)?, FirstAttachV3::UncertainAfterAttempt);
        }
        drop(selected);
        assert_eq!(fs::read(&file)?, data);
        assert_eq!((security::identity(&excluded,false)?,fs::read(&excluded)?),before);
        assert_eq!(fs::read_dir(&state)?.count(),2); // lock + retained pending; no baseline.
        Ok(())
    }
    #[test]
    fn v3_selected_committed_layout_observation_is_actual_data_not_candidate() -> Result<()> {
        use super::super::split_catalog_v3::{attachment::{FirstAttachV3, FirstLocalV3, selection::{SelectionObservationV3, SelectedSourceV3}}, SplitCatalogOptInV3};
        let temp=tempfile::tempdir()?;
        let (authority,params)=fixture(temp.path())?;
        let repo=FirstLocalV3::initialize(&authority.root,authority.binding.clone(),&authority.repo_id,&authority,SplitCatalogOptInV3::FreshInternalRepository)?;
        let ctx=context(&authority);
        let key=CatalogKey::new("synthetic-v3-layout-catalog",&params,&ctx.binding,&ctx.repo_id)?;
        let codec=ChunkManifestCodecV2::new("synthetic-v3-layout-manifest",&params,&ctx.binding,&ctx.repo_id)?;
        let workspace=private(&temp.path().join("workspace"))?;
        let state=private(&temp.path().join("v3-state"))?;
        let file=workspace.join("fresh.bin");
        let data=vec![31u8;4*1024*1024+17];
        security::fixture_write_owned_file(&file,&data)?;
        let identity=security::identity(&file,false)?;
        let revision=Cell::new(1u64);
        let mut selected=SelectedSourceV3::begin(&workspace,&state,&ctx,&key,||
            Ok(SelectionObservationV3 {binding:ctx.binding.clone(),repo_id:ctx.repo_id.clone(),profile_scope:"a".repeat(64),selection_revision:revision.get(),
                selection:cloudsync_base::allow_roots::Selection::Only(vec!["fresh.bin".into()]),policy_revision:1,excluded:false}))?;
        let (source,chunks,decode)=owned_paths(temp.path())?;
        let limits=ManifestLimitsV2::current();
        let mut prepared=selected.prepare(&codec,&source,&chunks,limits,64*1024*1024)?;
        let candidate=repo.admit_first(&ctx,&mut prepared,&codec,&key,limits,None,&decode,64*1024*1024,128*1024*1024)?;
        drop(prepared);
        assert!(repo.observe_selected_committed_data_layout(&mut selected,&key,&codec,limits,&decode,128*1024*1024).is_err());
        assert_eq!(repo.attach_selected_first(&mut selected,&candidate,&key,&codec,limits,&decode,128*1024*1024)?,
            FirstAttachV3::Committed{proposal:ctx.proposal_id.clone(),generation:1});
        let head=authority.root.join("catalog-generations").join("generation-00000000000000000001");
        let before=(security::identity(&head,false)?,fs::read(&head)?);
        let observed=repo.observe_selected_committed_data_layout(&mut selected,&key,&codec,limits,&decode,128*1024*1024)?;
        assert_eq!(observed.layout.context,ctx);
        assert_eq!(observed.layout.catalog_generation,1);
        assert_eq!(observed.layout.catalog_seal_digest,blake3::hash(&before.1).to_hex().to_string());
        assert_eq!(observed.layout.sealed_reference,candidate.sealed_reference);
        assert_eq!(observed.layout.data_parts,2);
        assert_eq!(observed.layout.physical_members,candidate.component_count);
        assert!(observed.layout.physical_members>observed.layout.data_parts);
        assert_eq!(observed.layout.logical_digest,blake3::hash(&data).to_hex().to_string());
        assert_eq!(observed.layout.data_wire.id,observed.layout.logical_digest);
        assert_eq!(observed.layout.data_wire.size,data.len() as u64);
        assert_eq!(observed.source_id,identity);
        assert_eq!(observed.workspace_id,security::identity(&workspace,true)?);
        assert_eq!(observed.observation.selection_revision,1);
        assert!(opaque(&observed.pending_digest));
        revision.set(2);
        assert!(repo.observe_selected_committed_data_layout(&mut selected,&key,&codec,limits,&decode,128*1024*1024).is_err());
        revision.set(1);
        assert!(repo.observe_selected_committed_data_layout(&mut selected,&key,&codec,limits,&decode,128*1024*1024).is_err());
        drop(selected);
        assert_eq!((security::identity(&head,false)?,fs::read(&head)?),before);
        assert_eq!(fs::read(&file)?,data);
        Ok(())
    }

    #[test]
    fn v3_selected_source_actual_fixed4mib_commit_and_revision_hold() -> Result<()> {
        v3_selected_source_fixture(false)?;
        v3_selected_source_fixture(true)
    }
    #[test]
    fn v3_explicit_profile_authenticated_selection_and_first_baseline() -> Result<()> {
        use super::super::split_catalog_v3::{attachment::selection::session::{FirstSessionOutcomeV3, FirstV3Session}, SplitCatalogOptInV3};
        let temp=tempfile::tempdir()?; let (authority,_)=fixture(temp.path())?;
        let workspace=private(&temp.path().join("w"))?;let state=private(&temp.path().join("s"))?;
        let data:Vec<u8>=(0..4*1024*1024+17).map(|i|(i%251) as u8).collect();
        let file=workspace.join("fresh.bin");security::fixture_write_owned_file(&file,&data)?;
        let excluded=workspace.join("excluded.bin");security::fixture_write_owned_file(&excluded,b"selected profile exclusion fixture")?;
        let source_before=security::identity(&file,false)?;let excluded_before=(security::identity(&excluded,false)?,fs::read(&excluded)?);
        let selection=cloudsync_base::allow_roots::Selection::Only(vec!["fresh.bin".into()]);
        let opt=SplitCatalogOptInV3::FreshInternalRepository;let master="synthetic-v3-real-profile-master";
        assert!(FirstV3Session::initialize(&workspace,&state,&authority.root,authority.binding.clone(),&authority.repo_id,master,selection.clone(),&authority,SplitCatalogOptInV3::Off,true).is_err());
        assert!(!authority.root.exists());assert!(fs::read_dir(&state)?.next().is_none());
        let reserved=cloudsync_base::allow_roots::Selection::Only(vec![format!(".cloudsync-managed-stage-{}.tmp","a".repeat(64))]);
        assert!(FirstV3Session::initialize(&workspace,&state,&authority.root,authority.binding.clone(),&authority.repo_id,master,reserved,&authority,opt,true).is_err());
        for unsupported in ["nested/fresh.bin","中文.bin"] { let invalid=cloudsync_base::allow_roots::Selection::Only(vec![unsupported.into()]); assert!(FirstV3Session::initialize(&workspace,&state,&authority.root,authority.binding.clone(),&authority.repo_id,master,invalid,&authority,opt,true).is_err()); }
        assert!(!authority.root.exists());assert!(fs::read_dir(&state)?.next().is_none());
        let initialized=FirstV3Session::initialize(&workspace,&state,&authority.root,authority.binding.clone(),&authority.repo_id,master,selection,&authority,opt,true)?;
        drop(initialized);
        assert!(FirstV3Session::open(&state,"wrong-synthetic-master",&authority,opt).is_err());
        assert!(LocalManagedRepository::open(&authority.root,authority.binding.clone(),&authority.repo_id,&authority).is_err());
        let session=FirstV3Session::open(&state,master,&authority,opt)?;
        assert!(session.sync_first("fresh.bin",false).is_err());assert!(session.sync_first("excluded.bin",true).is_err());
        assert!(fs::read_dir(state.join("v3-sync-state"))?.next().is_none());assert!(fs::read_dir(state.join("stage"))?.next().is_none());
        let outcome=session.sync_first("fresh.bin",true)?;
        let FirstSessionOutcomeV3::CommittedBaselineObserved{logical_id,proposal,generation,baseline_digest,verified_layout}=outcome else{anyhow::bail!("exact V3 first profile baseline not observed")};
        assert_eq!(generation,1);assert!(opaque(&logical_id)&&opaque(&proposal));
        assert_eq!((verified_layout.data_parts,verified_layout.part_bytes,verified_layout.wire_bytes,verified_layout.logical_bytes),
            (2,4*1024*1024,data.len() as u64,data.len() as u64));
        assert!(verified_layout.physical_members>verified_layout.data_parts);
        assert!(opaque(&verified_layout.catalog_seal_digest)&&opaque(&verified_layout.sealed_manifest_digest));drop(session);
        let baseline=state.join("v3-baselines").join(format!("{logical_id}.baseline-v3"));
        let baseline_before=(security::identity(&baseline,false)?,fs::read(&baseline)?);
        assert_eq!(blake3::hash(&baseline_before.1).to_hex().as_str(),baseline_digest);
        assert_eq!(fs::read_dir(state.join("v3-baselines"))?.count(),1);
        assert_eq!(fs::read_dir(state.join("v3-sync-state"))?.count(),2);
        assert_eq!(fs::read_dir(authority.root.join("catalog-generations"))?.count(),1);
        let reopened=FirstV3Session::open(&state,master,&authority,opt)?;
        // Second-generation sync is explicitly unsupported, not a duplicate.
        assert!(reopened.sync_first("fresh.bin",true).is_err());
        use super::super::split_catalog_v3::attachment::selection::session::cold::ColdReadV3;
        let head=authority.root.join("catalog-generations").join("generation-00000000000000000001");
        let head_before=(security::identity(&head,false)?,fs::read(&head)?);
        let out_root=private(&temp.path().join("cold-output"))?;let output=out_root.join("fresh-copy.bin");
        assert!(reopened.read_first("fresh.bin",&output,false).is_err());assert!(reopened.read_first("excluded.bin",&output,true).is_err());assert!(!output.exists());
        // Own fixture only: retain rather than delete original source. The cold
        // read authorizes current catalog bytes even when selected local leaf is absent.
        let retained=workspace.join("retained-original.bin");assert!(!retained.exists());fs::rename(&file,&retained)?;assert!(!file.exists());
        let cold=reopened.read_first("fresh.bin",&output,true)?;
        let ColdReadV3::Verified{path:actual,bytes,digest,file_id,generation}=cold else{anyhow::bail!("V3 cold read not verified")};
        assert_eq!(actual,output);assert_eq!(bytes,data.len() as u64);assert_eq!(digest,blake3::hash(&data).to_hex().to_string());assert_eq!(generation,1);
        assert_eq!(security::identity(&output,false)?,file_id);assert_eq!(fs::read(&output)?,data);assert!(!file.exists());
        assert!(reopened.read_first("fresh.bin",&output,true).is_err());assert_eq!(security::identity(&output,false)?,file_id);assert_eq!(fs::read(&output)?,data);
        assert_eq!((security::identity(&head,false)?,fs::read(&head)?),head_before);
        assert_eq!(fs::read_dir(authority.root.join("catalog-generations"))?.count(),1);assert_eq!(fs::read_dir(state.join("v3-sync-state"))?.count(),2);
        fs::rename(&retained,&file)?;drop(reopened);
        assert_eq!((security::identity(&baseline,false)?,fs::read(&baseline)?),baseline_before);
        assert_eq!(security::identity(&file,false)?,source_before);assert_eq!(fs::read(&file)?,data);
        assert_eq!((security::identity(&excluded,false)?,fs::read(&excluded)?),excluded_before);
        Ok(())
    }
    #[test]
    fn v3_explicit_8mib_profile_streams_first_source_and_cold_read() -> Result<()> {
        use super::super::split_catalog_v3::{
            attachment::selection::session::{cold::ColdReadV3, FirstSessionOutcomeV3, FirstV3Session},
            SplitCatalogOptInV3,
        };
        let temp=tempfile::tempdir()?;
        let (authority,_)=fixture(temp.path())?;
        let workspace=private(&temp.path().join("w"))?;
        let state=private(&temp.path().join("s"))?;
        let output_root=private(&temp.path().join("o"))?;
        let source=workspace.join("fresh.bin");
        let size=8*1024*1024+17u64;
        let mut file=security::open_move_locked(&source,true)?;
        let mut remaining=size; let mut offset=0u64; let mut block=[0u8;64*1024];
        let mut expected=blake3::Hasher::new();
        while remaining>0 {
            let n=remaining.min(block.len() as u64) as usize;
            for (i,b) in block[..n].iter_mut().enumerate() {*b=((offset+i as u64)%251) as u8;}
            file.write_all(&block[..n])?;expected.update(&block[..n]);offset+=n as u64;remaining-=n as u64;
        }
        file.sync_all()?;drop(file);
        let expected=expected.finalize().to_hex().to_string();
        let selection=cloudsync_base::allow_roots::Selection::Only(vec!["fresh.bin".into()]);
        let master="synthetic-v3-explicit-8mib-master";let opt=SplitCatalogOptInV3::FreshInternalRepository;
        assert!(FirstV3Session::initialize_with_part(&workspace,&state,&authority.root,authority.binding.clone(),&authority.repo_id,master,selection.clone(),&authority,opt,true,16*1024*1024).is_err());
        assert!(!authority.root.exists());assert!(fs::read_dir(&state)?.next().is_none());
        let session=FirstV3Session::initialize_with_part(&workspace,&state,&authority.root,authority.binding.clone(),&authority.repo_id,master,selection,&authority,opt,true,8*1024*1024)?;
        drop(session);
        let session=FirstV3Session::open(&state,master,&authority,opt)?;
        let FirstSessionOutcomeV3::CommittedBaselineObserved{generation:1,verified_layout,..}=session.sync_first("fresh.bin",true)?
            else{anyhow::bail!("8MiB profile verified layout not observed")};
        assert_eq!((verified_layout.data_parts,verified_layout.part_bytes,verified_layout.wire_bytes,verified_layout.logical_bytes),(2,8*1024*1024,size,size));
        assert!(verified_layout.physical_members>verified_layout.data_parts);
        drop(session);
        let session=FirstV3Session::open(&state,master,&authority,opt)?;
        let output=output_root.join("cold.bin");
        let ColdReadV3::Verified{bytes,digest,generation,..}=session.read_first("fresh.bin",&output,true)? else {anyhow::bail!("8MiB profile cold read not verified")};
        assert_eq!((bytes,digest,generation),(size,expected.clone(),1));
        let mut read=File::open(&output)?;let mut count=0u64;let mut actual=blake3::Hasher::new();
        loop {let n=read.read(&mut block)?;if n==0{break;}count+=n as u64;actual.update(&block[..n]);}
        assert_eq!(count,size);assert_eq!(actual.finalize().to_hex().as_str(),expected);
        assert!(session.sync_first("fresh.bin",true).is_err());assert_eq!(fs::read_dir(authority.root.join("catalog-generations"))?.count(),1);
        Ok(())
    }

    #[test]
    fn local_v2_admission_stale_authority_quota_and_occupied_member_hold() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let (authority, params) = fixture(temp.path())?;
        let repo = LocalManagedRepository::initialize(
            &authority.root,
            authority.binding.clone(),
            &authority.repo_id,
            &authority,
        )?;
        let catalog = CatalogKey::new(
            "synthetic-local-catalog",
            &params,
            &authority.binding,
            &authority.repo_id,
        )?;
        let ctx = context(&authority);
        let mk = ChunkManifestCodecV2::new(
            "synthetic-local-manifest",
            &params,
            &ctx.binding,
            &ctx.repo_id,
        )?;
        let (source, stage, decode) = owned_paths(temp.path())?;
        let grant = Grant(&authority);
        let mut prepared = prepare(&grant, &ctx, &mk, &source, &stage)?;
        let logical_parent = repo.root.join("logical");
        assert!(repo
            .admit_prepared_local_v2(
                &ctx,
                &mut prepared,
                &mk,
                &catalog,
                limits(),
                None,
                &decode,
                1,
                DECODE_QUOTA
            )
            .is_err());
        assert!(repo
            .admit_prepared_local_v2(
                &ctx,
                &mut prepared,
                &mk,
                &catalog,
                limits(),
                None,
                &decode,
                CANDIDATE_QUOTA,
                1
            )
            .is_err());
        let stale = ManifestContextV2 {
            expected_catalog_generation: 1,
            ..ctx.clone()
        };
        assert!(repo
            .admit_prepared_local_v2(
                &stale,
                &mut prepared,
                &mk,
                &catalog,
                limits(),
                None,
                &decode,
                CANDIDATE_QUOTA,
                DECODE_QUOTA
            )
            .is_err());
        authority.enabled.set(false);
        assert!(repo
            .admit_prepared_local_v2(
                &ctx,
                &mut prepared,
                &mk,
                &catalog,
                limits(),
                None,
                &decode,
                CANDIDATE_QUOTA,
                DECODE_QUOTA
            )
            .is_err());
        authority.enabled.set(true);
        assert_eq!(fs::read_dir(&logical_parent)?.count(), 0);
        assert_eq!(repo.catalog_latest(&catalog)?, 0);
        // Independent collision oracle within a fresh owned synthetic object
        // namespace only. Existing same opaque name with wrong content must
        // not be replaced or mistaken for our new immutable member.
        let storage = logical_parent.join("a".repeat(64));
        security::create_private(&storage)?;
        let objects = storage.join("objects");
        security::create_private(&objects)?;
        security::create_private(&storage.join("generations"))?;
        let lease = RootLease::open(&objects)?;
        let object = repo.logical_access(
            &ctx.logical_id,
            &"a".repeat(64),
            &ctx.logical_path,
            &ctx.logical_path,
            false,
            limits().max_wire_object,
            false,
        )?;
        let expected = b"new candidate";
        let digest = blake3::hash(expected).to_hex().to_string();
        let r = ObjectRef {
            wire_name: digest.clone(),
            id: digest,
            size: expected.len() as u64,
        };
        let dst = objects.join(&r.id);
        let mut foreign = security::open_move_locked(&dst, true)?;
        foreign.write_all(b"old synthetic sentinel")?;
        foreign.sync_all()?;
        let id = security::locked_id(&foreign)?;
        drop(foreign);
        let before = census(&objects)?;
        let mut held = BTreeMap::new();
        assert!(write_member(
            &object,
            &lease,
            &r,
            Cursor::new(expected),
            &mut held,
            &|| repo.check_v2_fresh_catalog(&ctx, &catalog)
        )
        .is_err());
        assert!(held.is_empty());
        assert_eq!(security::identity(&dst, false)?, id);
        assert_eq!(census(&objects)?, before);
        assert_eq!(repo.catalog_latest(&catalog)?, 0);
        Ok(())
    }
}
