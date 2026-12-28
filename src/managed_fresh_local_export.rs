//! Explicit one-shot fresh raw Local export, internal qualification only.
//! No public command, profile schema, automatic sync, catalog mutation,
//! replacement, recovery, cleanup, or general provider publication.
use super::*;
use crate::{
    large_file_chunk::WireHashes,
    large_file_chunk_external_root_v2::{
        fresh_descriptor::{
            split_policy_digest, FreshLocalSplitChoiceV2, FreshLocalSplitDescriptorV2,
            FreshLocalSplitFactsV2,
        },
        writer::{publish_fresh_raw_v2, FreshLocalOutcomeV2, FreshLocalPublicationV2},
        ExternalFreshBoundaryV2, ExternalRootObservationV2, ExternalRootObserverV2,
        ExternalRootRequestV2, FreshLocalPartProfileV2,
    },
    large_file_chunk_local::RootLease,
    large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2, WireRecipeV2,
    },
    large_file_chunk_policy::{LargeFileSplitPolicyV2, SplitFormatV2, SplitSettingV2},
    large_file_chunk_prepare_v2::prepare_verified_chunks,
    logical_object::ObjectRef,
    processor_policy::{Effective, ManagedWriteRecipe, Policy},
    streaming_object::StreamingObjectStore,
};
use md5::{Digest, Md5};
use std::{
    cell::{Cell, RefCell},
    io::{Seek, SeekFrom},
    os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
};
use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ};

const INDEX: &str = ".cloudsync-managed-state";
const RESERVE: u64 = 128 * 1024 * 1024;
fn absent(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(_) => anyhow::bail!("fresh export path is occupied"),
    }
}
fn profile_token(profile: &Profile) -> Result<[u8; 32]> {
    let bytes = serde_json::to_vec(&("CloudSync/fresh-raw-local-export-v2", profile))?;
    ensure!(bytes.len() <= CONFIG_LIMIT, "fresh export profile extent");
    Ok(*blake3::hash(&bytes).as_bytes())
}
fn unused_historical_id(catalog: &crate::local_managed_repository::Catalog, id: &str) -> bool {
    !catalog.deleted(id) && !catalog.directory_deleted(id)
}
// Conservative admission only for this new experimental manual route.
// Windows's other production paths/contracts are untouched.
const EXPERIMENTAL_PATH_UNITS: usize = 240;
fn operation_path(stage: &Path, proposal_id: &str) -> Result<PathBuf> {
    ensure!(opaque(proposal_id), "fresh export proposal ID");
    // 128-bit random prefix from the full proposal ID, used only to name a
    // new private directory. The full authenticated ID remains in ctx/seal,
    // intent and attempt; any prefix collision is a hard CREATE_NEW refusal.
    Ok(stage.join(format!("operation-{}", &proposal_id[..32])))
}
fn projected_path_units(
    stage: &Path,
    root: &Path,
    journal: &Path,
    leaf: &str,
    proposal_id: &str,
    source: &Path,
) -> Result<usize> {
    let operation = operation_path(stage, proposal_id)?;
    let group = operation
        .join("components")
        .join(format!(".cloudsync-v2-group-{}", "a".repeat(32)));
    let member = group.join(format!(".cloudsync-v2-member-{}", "a".repeat(32)));
    let original = operation
        .join("private")
        .join(format!(".tmp{}", "a".repeat(16)));
    // Fixed admitted rclone pattern, last possible part (127), exact 8-hex
    // transaction suffix. Journal and marker paths are independent roots.
    let last_part = root.join(format!("{leaf}.rclone_chunk.127_{}", &proposal_id[..8]));
    let marker = root.join(leaf);
    let journal_record = journal.join("candidate-observation-v2.json");
    Ok([
        member.as_path(),
        original.as_path(),
        last_part.as_path(),
        marker.as_path(),
        journal_record.as_path(),
        source,
    ]
    .into_iter()
    .map(|p| p.as_os_str().encode_wide().count())
    .max()
    .unwrap_or(0))
}
// Detached external standard logical leaf only. It is never the internal
// managed catalog's opaque storage_id, nor an alias or attachment authority.
#[derive(Debug)]
struct DetachedExternalLeaf(String);
impl DetachedExternalLeaf {
    fn new(path: &str) -> Result<Self> {
        ensure!(
            valid_path(path) && !path.contains('/') && path.is_ascii() && !reserved_index(path),
            "fresh detached external logical leaf"
        );
        Ok(Self(path.to_owned()))
    }
    fn as_str(&self) -> &str {
        &self.0
    }
    fn verify_manifest(
        &self,
        ctx: &ManifestContextV2,
        manifest: &crate::large_file_chunk_manifest_v2::ChunkManifestV2,
    ) -> Result<()> {
        ensure!(
            ctx.logical_path == self.0
                && manifest.context == *ctx
                && manifest.base.logical_path == self.0
                && manifest.base.logical_name == self.0
                && manifest.base.naming == PlainNaming::RcloneNoSuffix
                && manifest.base.data.wire_name == self.0
                && manifest.groups.len() == 1
                && manifest.groups[0].original.wire_name == self.0,
            "fresh detached external logical leaf differs from authenticated wire"
        );
        Ok(())
    }
}
struct HeldSource {
    path: PathBuf,
    file: fs::File,
    id: String,
    bytes: u64,
}
impl HeldSource {
    fn open(path: PathBuf, cap: u64) -> Result<Self> {
        security::ordinary(&path, false)?;
        security::local_ntfs(&path)?;
        ensure!(
            path.canonicalize()? == path,
            "fresh export requires exact canonical source"
        );
        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)?;
        let id = security::locked_id(&file)?;
        let bytes = file.metadata()?.len();
        ensure!(
            bytes <= cap,
            "fresh export source exceeds fixed part profile"
        );
        let value = Self {
            path,
            file,
            id,
            bytes,
        };
        value.live()?;
        Ok(value)
    }
    fn live(&self) -> Result<()> {
        security::locked_path_matches(&self.file, &self.path)?;
        ensure!(
            security::locked_id(&self.file)? == self.id
                && security::identity(&self.path, false)? == self.id
                && self.file.metadata()?.len() == self.bytes,
            "fresh export held source changed"
        );
        Ok(())
    }
    fn digests(&self) -> Result<(ExpectedLogical, String)> {
        self.live()?;
        let mut file = self.file.try_clone()?;
        file.seek(SeekFrom::Start(0))?;
        let mut strong = blake3::Hasher::new();
        let mut md5 = Md5::new();
        let mut bytes = 0u64;
        let mut b = [0u8; 65536];
        loop {
            let n = file.read(&mut b)?;
            if n == 0 {
                break;
            }
            bytes = bytes
                .checked_add(n as u64)
                .context("fresh source length overflow")?;
            ensure!(bytes <= self.bytes, "fresh source extent");
            strong.update(&b[..n]);
            md5.update(&b[..n]);
        }
        ensure!(bytes == self.bytes, "fresh source incomplete");
        self.live()?;
        Ok((
            ExpectedLogical {
                len: bytes,
                blake3: *strong.finalize().as_bytes(),
            },
            format!("{:x}", md5.finalize()),
        ))
    }
}

struct FreshAuthority<'a> {
    session: &'a ManagedSession,
    ctx: ManifestContextV2,
    token: [u8; 32],
    leaf: DetachedExternalLeaf,
    source: HeldSource,
    root: PathBuf,
    root_id: String,
    root_lease: RootLease,
    journal: PathBuf,
    journal_id: String,
    journal_lease: RootLease,
    part_profile: FreshLocalPartProfileV2,
    v1: Policy,
    v1_digest: String,
    split: LargeFileSplitPolicyV2,
    split_digest: String,
    max_bytes: u64,
    request: RefCell<Option<ExternalRootRequestV2>>,
    revoked: Cell<bool>,
}
impl<'a> FreshAuthority<'a> {
    fn open(
        session: &'a ManagedSession,
        path: &str,
        expected: u64,
        root: &Path,
        journal: &Path,
        part_profile: FreshLocalPartProfileV2,
        max_bytes: u64,
    ) -> Result<Self> {
        // Initial qualification is deliberately narrower than ordinary V1:
        // fresh ASCII root leaf, Raw only, and never an existing sync index.
        ensure!(
            valid_path(path)
                && !path.contains('/')
                && path.is_ascii()
                && !reserved_index(path)
                && expected > 0
                && session.profile.public.compression == Compression::Raw
                && !session.profile.public.content_crypt,
            "fresh raw export scope"
        );
        let leaf = DetachedExternalLeaf::new(path)?;
        absent(&session.profile.workspace.join(INDEX))?;
        let actual_root = security::existing_dir(root)?;
        let actual_journal = security::existing_dir(journal)?;
        ensure!(
            actual_root == root && actual_journal == journal,
            "fresh export requires exact canonical destinations"
        );
        let root = actual_root;
        let journal = actual_journal;
        ensure!(
            root != journal && root.parent() == journal.parent(),
            "fresh export dedicated siblings"
        );
        for dest in [&root, &journal] {
            for managed in [
                &session.profile.workspace,
                &session.profile.repository,
                &session.state,
            ] {
                ensure!(
                    disjoint(dest, managed),
                    "fresh export overlaps managed storage"
                );
            }
        }
        let root_lease = RootLease::open(&root)?;
        let journal_lease = RootLease::open(&journal)?;
        let root_id = security::identity(&root, true)?;
        let journal_id = security::identity(&journal, true)?;
        ensure!(
            root_id != journal_id && volume(&root_id) == volume(&journal_id),
            "fresh export separate same-volume journal"
        );
        for (dest, id) in [(&root, &root_id), (&journal, &journal_id)] {
            for (managed, managed_id) in [
                (&session.profile.workspace, &session.profile.workspace_id),
                (&session.profile.repository, &session.profile.repository_id),
                (&session.state, &session.profile.state_id),
            ] {
                for ancestor in dest.ancestors() {
                    ensure!(
                        &security::identity(ancestor, true)? != managed_id,
                        "fresh export physical managed ancestor"
                    );
                }
                for ancestor in managed.ancestors() {
                    ensure!(
                        &security::identity(ancestor, true)? != id,
                        "fresh export physical destination ancestor"
                    );
                }
            }
        }
        empty(&root)?;
        empty(&journal)?;
        let source = HeldSource::open(
            workspace_target(&session.authority, path, false)?,
            part_profile.max_data_extent(),
        )?;
        let parts = 1 + source.bytes.saturating_sub(1) / part_profile.part_bytes();
        part_profile.qualify_extent(source.bytes, usize::try_from(parts)?)?;
        // Conservative simultaneous original, split and destination extents;
        // both volumes must have this snapshot of free space (same volume safe).
        let total = source
            .bytes
            .checked_mul(3)
            .and_then(|n| n.checked_add(1024 * 1024))
            .context("fresh export operation quota overflow")?;
        ensure!(
            max_bytes >= total && max_bytes <= part_profile.max_data_extent() * 3 + 1024 * 1024,
            "fresh export operation quota"
        );
        let needed = total
            .checked_add(RESERVE)
            .context("fresh export reserve overflow")?;
        ensure!(
            fs2::available_space(&session.state)? >= needed
                && fs2::available_space(&root)? >= needed,
            "fresh export free space snapshot"
        );
        let p = &session.profile.public;
        let logical_id = random_id()?;
        let ctx = ManifestContextV2 {
            binding: p.binding.clone(),
            repo_id: p.repo_id.clone(),
            logical_id,
            proposal_id: random_id()?,
            logical_path: path.to_owned(),
            expected_catalog_generation: expected,
            object_generation: 1,
        };
        let v1 = Policy::new(p.binding.clone(), Effective::default(), vec![])?;
        let v1_digest = ManagedWriteRecipe::policy_digest(&v1)?;
        let split = LargeFileSplitPolicyV2::new(
            p.binding.clone(),
            1,
            SplitSettingV2::Configured {
                format: SplitFormatV2::RcloneSimpleJson,
                part_bytes: part_profile.part_bytes(),
                threshold_bytes: part_profile.part_bytes(),
            },
            vec![],
        )?;
        let split_digest = split_policy_digest(&split)?;
        let value = Self {
            session,
            ctx,
            token: profile_token(&session.profile)?,
            leaf,
            source,
            root,
            root_id,
            root_lease,
            journal,
            journal_id,
            journal_lease,
            part_profile,
            v1,
            v1_digest,
            split,
            split_digest,
            max_bytes,
            request: RefCell::new(None),
            revoked: Cell::new(false),
        };
        value.check()?;
        value.check_path_budget()?;
        Ok(value)
    }
    fn live(&self) -> Result<()> {
        let (state, profile) = existing_profile(&self.session.state)?;
        ensure!(
            state == self.session.state
                && profile == self.session.profile
                && profile_token(&profile)? == self.token,
            "fresh export profile changed"
        );
        self.session.authority.work_ok()?;
        ensure!(
            self.ctx.logical_path == self.leaf.as_str(),
            "fresh detached logical scope changed"
        );
        ensure!(
            self.session.authority.scope(
                &self.ctx.binding,
                &self.ctx.logical_id,
                &self.ctx.logical_path
            ),
            "fresh export scope changed"
        );
        absent(&profile.workspace.join(INDEX))?;
        self.source.live()?;
        self.root_lease.verify()?;
        self.journal_lease.verify()?;
        ensure!(
            security::identity(&self.root, true)? == self.root_id
                && security::identity(&self.journal, true)? == self.journal_id,
            "fresh export root changed"
        );
        let p = &profile.public;
        let repo = LocalManagedRepository::open(
            &profile.repository,
            p.binding.clone(),
            &p.repo_id,
            &self.session.authority,
        )?;
        let g = repo.catalog_latest(&self.session.keys.catalog)?;
        ensure!(
            g == self.ctx.expected_catalog_generation,
            "fresh export catalog generation changed"
        );
        let catalog = repo.read_catalog(g, &self.session.keys.catalog)?;
        let key = self.ctx.logical_path.to_ascii_lowercase();
        // ASCII-only new name, conservative HOLD on non-ASCII existing names,
        // avoid claiming Windows equivalence from Unicode folding.
        let collides = |name: &str| {
            !name.is_ascii() || {
                let n = name.to_ascii_lowercase();
                n == key || n.strip_prefix(&key).is_some_and(|r| r.starts_with('/'))
            }
        };
        ensure!(
            catalog
                .files()
                .iter()
                .all(|f| f.id != self.ctx.logical_id && !collides(&f.path))
                && catalog
                    .directories()
                    .iter()
                    .all(|d| d.id != self.ctx.logical_id && !collides(&d.path))
                // Never reuse even a tombstoned logical ID; current absent
                // name is sufficient for a detached export, not a resurrection.
                && unused_historical_id(&catalog, &self.ctx.logical_id)
                && repo.catalog_latest(&self.session.keys.catalog)? == g,
            "fresh export catalog name/id occupied or changed"
        );
        Ok(())
    }
    fn check_path_budget(&self) -> Result<()> {
        ensure!(
            projected_path_units(
                &self.session.state.join("stage"),
                &self.root,
                &self.journal,
                &self.ctx.logical_path,
                &self.ctx.proposal_id,
                &self.source.path
            )? <= EXPERIMENTAL_PATH_UNITS,
            "experimental fresh Local export path budget"
        );
        Ok(())
    }
    fn check(&self) -> Result<()> {
        ensure!(!self.revoked.get(), "fresh export authority retired");
        let result = self.live();
        if result.is_err() {
            self.revoked.set(true);
        }
        result
    }
    fn facts(&self) -> Result<FreshLocalSplitFactsV2<'_>> {
        self.check()?;
        Ok(FreshLocalSplitFactsV2 {
            choice: FreshLocalSplitChoiceV2::FreshRawRclone,
            binding: &self.ctx.binding,
            repo_id: &self.ctx.repo_id,
            configured_profile_token: self.token,
            observed_profile_token: self.token,
            observed_catalog_generation: self.ctx.expected_catalog_generation,
            fresh_item_intent: true,
            dedicated_local: true,
            root: &self.root,
            root_id: &self.root_id,
            journal: &self.journal,
            journal_id: &self.journal_id,
            max_bytes: self.max_bytes,
            reserve_bytes: RESERVE,
            v1_policy: &self.v1,
            trusted_v1_revision: 0,
            trusted_v1_digest: &self.v1_digest,
            split_policy: &self.split,
            trusted_split_revision: 1,
            trusted_split_digest: &self.split_digest,
            preview_key_ready: true,
        })
    }
    fn config(&self) -> FreshLocalPublicationV2 {
        match self.part_profile {
            FreshLocalPartProfileV2::Legacy64KiB => FreshLocalPublicationV2::Explicit {
                profile_token: self.token,
                root: self.root.clone(),
                root_id: self.root_id.clone(),
                journal: self.journal.clone(),
                journal_id: self.journal_id.clone(),
                max_bytes: self.max_bytes,
                reserve_bytes: RESERVE,
            },
            FreshLocalPartProfileV2::Standard4MiB => FreshLocalPublicationV2::Explicit4MiB {
                profile_token: self.token,
                root: self.root.clone(),
                root_id: self.root_id.clone(),
                journal: self.journal.clone(),
                journal_id: self.journal_id.clone(),
                max_bytes: self.max_bytes,
                reserve_bytes: RESERVE,
            },
        }
    }
}
impl StreamingObjectStore for FreshAuthority<'_> {
    fn permits(&self, binding: &Binding, path: &str) -> bool {
        binding == &self.ctx.binding && path == self.ctx.logical_path && self.check().is_ok()
    }
    fn create_immutable_file(&self, _: &ObjectRef, _: &Path) -> Result<()> {
        anyhow::bail!("fresh export has no immutable-store mutation authority")
    }
    fn read_immutable(&self, _: &ObjectRef, _: &mut dyn Write) -> Result<u64> {
        anyhow::bail!("fresh export has no immutable-store read authority")
    }
    fn read_generation(&self, _: u64, _: usize) -> Result<Vec<u8>> {
        anyhow::bail!("fresh export has no generation adapter")
    }
    fn publish_generation(&self, _: u64, _: &[u8]) -> Result<()> {
        anyhow::bail!("fresh export has no catalog attachment authority")
    }
}
impl ExternalRootObserverV2 for FreshAuthority<'_> {
    fn observe(
        &self,
        request: &ExternalRootRequestV2,
        boundary: ExternalFreshBoundaryV2,
    ) -> Option<ExternalRootObservationV2> {
        let current = || -> Result<_> {
            self.check()?;
            ensure!(
                self.request.borrow().as_ref() == Some(request),
                "fresh export request changed"
            );
            // The writer independently checks all exact held members and
            // census. The observer separately witnesses marker presence.
            let mut found = false;
            let mut count = 0usize;
            for entry in fs::read_dir(&self.root)? {
                let entry = entry?;
                count += 1;
                ensure!(count <= 128, "fresh export directory census bound");
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("fresh export name"))?;
                if name.eq_ignore_ascii_case(self.leaf.as_str()) {
                    ensure!(
                        name == self.leaf.as_str() && entry.file_type()?.is_file(),
                        "fresh export marker alias or type"
                    );
                    found = true;
                }
            }
            ensure!(
                found == (boundary == ExternalFreshBoundaryV2::AfterMarker),
                "fresh export marker presence changed"
            );
            self.check()?;
            Ok(ExternalRootObservationV2 {
                request: request.clone(),
                current_profile_token: self.token,
                current_catalog_generation: self.ctx.expected_catalog_generation,
                explicit_opt_in: true,
                external_fresh_create_authorized: true,
                dedicated_local: true,
                replacement: false,
                actual_standard_logical_absence: !found,
            })
        };
        match current() {
            Ok(value) => Some(value),
            Err(_) => {
                self.revoked.set(true);
                None
            }
        }
    }
}

/// Separate internal entry, deliberately not wired to CLI or Action.
/// Derive the V2 key only for the explicitly selected operation and derive
/// the session from the same owned master. Old session open remains unchanged.
pub(super) fn run_owned(
    state: &Path,
    master: Zeroizing<String>,
    path: &str,
    expected: u64,
    root: &Path,
    journal: &Path,
    part_profile: FreshLocalPartProfileV2,
    max_bytes: u64,
) -> Result<FreshLocalOutcomeV2> {
    let (canonical, profile) = existing_profile(state)?;
    let p = &profile.public;
    let codec = ChunkManifestCodecV2::new(&master, &p.parameters, &p.binding, &p.repo_id)?;
    let session = ManagedSession::open_owned_master(&canonical, master)?;
    ensure!(
        session.profile == profile && session.state == canonical,
        "fresh export profile changed during key derivation"
    );
    export_after_open(
        &session,
        &codec,
        path,
        expected,
        root,
        journal,
        part_profile,
        max_bytes,
    )
}
/// Internal actual one-shot path only. Existing public CLI/Action deliberately
/// unchanged. The caller must already own the authenticated ManagedSession and
/// matching derived V2 codec; the future explicit entry derives both from the
/// existing master once, without storing the master or changing V1 keys.
fn export_after_open(
    session: &ManagedSession,
    codec: &ChunkManifestCodecV2,
    path: &str,
    expected: u64,
    root: &Path,
    journal: &Path,
    part_profile: FreshLocalPartProfileV2,
    max_bytes: u64,
) -> Result<FreshLocalOutcomeV2> {
    let authority = FreshAuthority::open(
        session,
        path,
        expected,
        root,
        journal,
        part_profile,
        max_bytes,
    )?;
    let (logical, md5) = authority.source.digests()?;
    authority.check()?;
    let original_digest = logical.blake3;
    let original_len = logical.len;
    // Separate retained private operation, no general cleanup/retry path.
    let stage_base = session.state.join("stage");
    let stage_lease = RootLease::open(&stage_base)?;
    authority.check_path_budget()?;
    let operation = operation_path(&stage_base, &authority.ctx.proposal_id)?;
    security::create_private(&operation)?;
    let operation_lease = RootLease::open(&operation)?;
    let source_stage = operation.join("private");
    let chunk_stage = operation.join("components");
    security::create_private(&source_stage)?;
    security::create_private(&chunk_stage)?;
    let source_stage_lease = RootLease::open(&source_stage)?;
    let chunk_stage_lease = RootLease::open(&chunk_stage)?;
    let mut reader = authority.source.file.try_clone()?;
    reader.seek(SeekFrom::Start(0))?;
    let prepared = streaming_object::prepare_stream(
        authority.ctx.binding.clone(),
        path,
        reader,
        logical,
        StreamMode::Raw,
        PlainNaming::RcloneNoSuffix,
        false,
        None,
        None,
        1,
        limits(),
        &source_stage,
    )?;
    let lim = ManifestLimitsV2::current();
    let recipe = WireRecipeV2::RcloneSimpleJson {
        part_bytes: part_profile.part_bytes(),
        pattern: "*.rclone_chunk.###".into(),
        start_from: 1,
        txn: Some(authority.ctx.proposal_id[..8].to_owned()),
        small_wrapper: false,
        hashes: WireHashes {
            md5: Some(md5),
            sha1: None,
            sha256: None,
        },
    };
    let mut chunks = prepare_verified_chunks(
        &authority,
        &prepared,
        codec,
        &authority.ctx,
        session.profile.public.parameters.key_version,
        recipe,
        None,
        lim,
        &source_stage,
        &chunk_stage,
        max_bytes,
    )?;
    let (manifest, sealed) = chunks.manifest_snapshot()?;
    authority.leaf.verify_manifest(&authority.ctx, &manifest)?;
    ensure!(
        manifest.base.logical_size == original_len
            && manifest.base.logical_digest
                == blake3::Hash::from_bytes(original_digest).to_hex().as_str(),
        "fresh export exact prepared logical identity"
    );
    let descriptor = FreshLocalSplitDescriptorV2::qualify(
        authority.facts()?,
        codec,
        &sealed,
        &authority.ctx,
        lim,
    )?;
    *authority.request.borrow_mut() = Some(descriptor.request().clone());
    descriptor.requalify_before_first_write(
        authority.facts()?,
        codec,
        &sealed,
        &authority.ctx,
        lim,
    )?;
    stage_lease.verify()?;
    operation_lease.verify()?;
    source_stage_lease.verify()?;
    chunk_stage_lease.verify()?;
    let result = publish_fresh_raw_v2(
        &authority.config(),
        &mut chunks,
        codec,
        &authority.ctx,
        lim,
        &authority,
    )?;
    // After actual attempt, never turn a late authority failure into safe
    // pre-attempt error. Preserve journal/candidates for inspection, no retry.
    if authority.check().is_err()
        || stage_lease.verify().is_err()
        || operation_lease.verify().is_err()
        || source_stage_lease.verify().is_err()
        || chunk_stage_lease.verify().is_err()
    {
        return Ok(FreshLocalOutcomeV2::UncertainAfterAttempt);
    }
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture {
        _owner: tempfile::TempDir,
        session: ManagedSession,
        generation: u64,
        root: PathBuf,
        journal: PathBuf,
        bytes: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Result<Self> {
            let owner = tempfile::tempdir()?;
            let base = owner.path().canonicalize()?.join("private");
            security::create_private(&base)?;
            let workspace = security::new_path(&base.join("work"))?;
            security::create_private(&workspace)?;
            let repository = security::new_path(&base.join("repo"))?;
            let state = security::new_path(&base.join("state"))?;
            let root = security::new_path(&base.join("wire"))?;
            let journal = security::new_path(&base.join("journal"))?;
            security::create_private(&root)?;
            security::create_private(&journal)?;
            let id = random_id()?;
            let public = PublicProfile {
                schema: 1,
                mode: "managed_local_v1".into(),
                binding: Binding::new("managed-local", &id, &id)
                    .map_err(|_| anyhow::anyhow!("fixture binding"))?,
                repo_id: id,
                parameters: PublicParameters::generate(1)?,
                compression: Compression::Raw,
                content_crypt: false,
            };
            let master = "owned synthetic fresh Local export qualification";
            let keys = keys(&public, master)?;
            let authority =
                profile_authority(workspace.clone(), repository.clone(), &public, None, true)?;
            let repo = LocalManagedRepository::initialize(
                &repository,
                public.binding.clone(),
                &public.repo_id,
                &authority,
            )?;
            let generation = repo.initialize_catalog(&keys.catalog)?.generation();
            write_new(&public_path(&repository), &public)?;
            new_profile_state(&state, workspace.clone(), repository, public)?;
            drop(repo);
            drop(keys);
            let session = ManagedSession::open_owned_master(&state, Zeroizing::new(master.into()))?;
            let bytes = (0..131089usize)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>();
            security::fixture_write_owned_file(&workspace.join("fresh.bin"), &bytes)?;
            Ok(Self {
                _owner: owner,
                session,
                generation,
                root,
                journal,
                bytes,
            })
        }
        fn run(&self, expected: u64) -> Result<FreshLocalOutcomeV2> {
            run_owned(
                &self.session.state,
                Zeroizing::new("owned synthetic fresh Local export qualification".into()),
                "fresh.bin",
                expected,
                &self.root,
                &self.journal,
                FreshLocalPartProfileV2::Legacy64KiB,
                2 * 1024 * 1024,
            )
        }
    }
    #[test]
    fn fresh_managed_export_real_session_authority_raw_local_no_catalog_attachment() -> Result<()> {
        let f = Fixture::new()?;
        let before = f.session.execute(Action::List)?;
        let outcome = f.run(f.generation)?;
        let FreshLocalOutcomeV2::CommittedRaw {
            marker_id,
            wire_digest,
            wire_bytes,
        } = outcome
        else {
            anyhow::bail!("owned actual export did not commit")
        };
        let marker = f.root.join("fresh.bin");
        ensure!(
            marker_id == security::identity(&marker, false)?
                && wire_digest == blake3::hash(&f.bytes).to_hex().as_str()
                && wire_bytes == f.bytes.len() as u64,
            "actual export receipt"
        );
        let mut census = Vec::new();
        for entry in fs::read_dir(&f.root)? {
            let e = entry?;
            census.push(crate::large_file_chunk::Member {
                path: e
                    .file_name()
                    .into_string()
                    .map_err(|_| anyhow::anyhow!("fixture filename"))?,
                size: e.metadata()?.len(),
                is_file: e.file_type()?.is_file(),
            });
        }
        assert_eq!(census.len(), 4);
        let plan = crate::large_file_chunk::read_rclone(
            "fresh.bin",
            65536,
            &crate::large_file_chunk::RcloneFormat::default(),
            &fs::read(&marker)?,
            &census,
            crate::large_file_chunk::Limits {
                max_object_bytes: 1024 * 1024,
                max_part_bytes: 65536,
                max_parts: 128,
                max_name_bytes: 255,
            },
        )?;
        let mut actual = Vec::new();
        plan.reassemble(
            |name| Ok(fs::File::open(f.root.join(name))?),
            &mut actual,
            Some(*blake3::hash(&f.bytes).as_bytes()),
        )?;
        assert_eq!(actual, f.bytes);
        assert_eq!(f.session.execute(Action::List)?, before);
        assert_eq!(
            fs::read(f.session.profile.workspace.join("fresh.bin"))?,
            f.bytes
        );
        assert!(f.journal.join("attempt-v2.json").is_file());
        assert!(f.run(f.generation).is_err());
        assert_eq!(security::identity(&marker, false)?, marker_id);
        assert_eq!(f.session.execute(Action::List)?, before);
        Ok(())
    }
    #[test]
    fn fresh_managed_export_stale_catalog_and_occupied_root_hold_before_write() -> Result<()> {
        let f = Fixture::new()?;
        // Pure history admission only: no fabricated catalog is accepted by
        // the live authority, which still reads the authenticated repository.
        let file_id = "a".repeat(64);
        let dir_id = "b".repeat(64);
        let proposal = "c".repeat(64);
        let storage = blake3::hash(format!("CS/local-catalog-v1/{file_id}/{proposal}").as_bytes())
            .to_hex()
            .to_string();
        let mut synthetic = serde_json::json!({
            "version":2, "binding":f.session.profile.public.binding, "repo_id":f.session.profile.public.repo_id,
            "generation":2, "files":{}, "tombstones":{}, "dirs":{}, "deleted_dirs":{}
        });
        synthetic["tombstones"][file_id.as_str()] = serde_json::json!({
            "last":{"path":"old.bin","anchor":{"logical_id":file_id,"proposal_id":proposal,"storage_id":storage,
            "origin_path":"old.bin","logical_size":3,"logical_digest":blake3::hash(b"old").to_hex().to_string(),
            "manifest_digest":"d".repeat(64)}},"generation":2
        });
        synthetic["deleted_dirs"][dir_id.as_str()] =
            serde_json::json!({"last":{"path":"old-dir"},"generation":2});
        let historical: crate::local_managed_repository::Catalog =
            serde_json::from_value(synthetic)?;
        assert!(!unused_historical_id(&historical, &file_id));
        assert!(!unused_historical_id(&historical, &dir_id));
        assert!(unused_historical_id(&historical, &"e".repeat(64)));
        // Same 128-bit prefix is intentionally not a durable unique identity.
        // Create-new must refuse the second path and preserve the first scope.
        let stage = f.session.state.join("stage");
        let a = format!("{}{}", "1".repeat(32), "2".repeat(32));
        let b = format!("{}{}", "1".repeat(32), "3".repeat(32));
        assert_ne!(a, b);
        let first = operation_path(&stage, &a)?;
        assert_eq!(
            first.file_name().and_then(|n| n.to_str()),
            Some(format!("operation-{}", &a[..32]).as_str())
        );
        assert_eq!(first.join("private").parent(), Some(first.as_path()));
        let collision = operation_path(&stage, &b)?;
        assert_eq!(first, collision);
        assert!(
            projected_path_units(
                &stage,
                &f.root,
                &f.journal,
                "fresh.bin",
                &a,
                &f.session.profile.workspace.join("fresh.bin")
            )? <= EXPERIMENTAL_PATH_UNITS
        );
        security::create_private(&first)?;
        let id = security::identity(&first, true)?;
        let marker = first.join("owned-sentinel");
        security::fixture_write_owned_file(&marker, b"prefix collision sentinel")?;
        assert!(security::create_private(&collision).is_err());
        assert_eq!(security::identity(&first, true)?, id);
        assert_eq!(fs::read(&marker)?, b"prefix collision sentinel");
        let before = f.session.execute(Action::List)?;
        assert!(f.run(f.generation + 1).is_err());
        assert!(fs::read_dir(&f.root)?.next().is_none());
        assert!(fs::read_dir(&f.journal)?.next().is_none());
        let sentinel = f.root.join("occupied.txt");
        security::fixture_write_owned_file(&sentinel, b"owned sentinel")?;
        let sentinel_id = security::identity(&sentinel, false)?;
        assert!(f.run(f.generation).is_err());
        assert_eq!(fs::read(&sentinel)?, b"owned sentinel");
        assert_eq!(security::identity(&sentinel, false)?, sentinel_id);
        assert!(fs::read_dir(&f.journal)?.next().is_none());
        assert_eq!(f.session.execute(Action::List)?, before);
        Ok(())
    }
    #[test]
    fn fresh_managed_export_actual_catalog_drift_retires_live_scope() -> Result<()> {
        let f = Fixture::new()?;
        let authority = FreshAuthority::open(
            &f.session,
            "fresh.bin",
            f.generation,
            &f.root,
            &f.journal,
            FreshLocalPartProfileV2::Legacy64KiB,
            2 * 1024 * 1024,
        )?;
        assert!(authority.permits(&authority.ctx.binding, "fresh.bin"));
        assert!(!authority.permits(&authority.ctx.binding, "unrelated.bin"));
        f.session.execute(Action::MakeDirectory {
            path: "unrelated".into(),
            expected: f.generation,
        })?;
        assert!(!authority.permits(&authority.ctx.binding, "fresh.bin"));
        assert!(authority.revoked.get());
        assert!(fs::read_dir(&f.root)?.next().is_none());
        assert!(fs::read_dir(&f.journal)?.next().is_none());
        assert!(authority.facts().is_err());
        Ok(())
    }
}
