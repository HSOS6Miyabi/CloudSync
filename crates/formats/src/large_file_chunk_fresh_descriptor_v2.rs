//! Prospective fresh-only Local standard-split descriptor. No persisted
//! configuration, public API, mutation, current grant, catalog attachment,
//! recovery authority or product caller. All caller-supplied current facts must
//! later be obtained from an authenticated owner and independently requalified
//! by the live writer at every boundary.
use super::{ExternalRootRequestV2, FreshLocalPartProfileV2};
#[cfg(test)]
use super::EXACT_TESTED_PART_BYTES;
#[cfg(test)]
use cloudsync_base::large_file_chunk::WireHashes;
use cloudsync_base::{allow_roots::Binding,large_file_chunk::Limits,logical_object::{Layout, PlainNaming, StreamMode},managed_local_security as security,processor_policy::{ManagedWriteRecipe, Policy, Preview}};
use crate::{large_file_chunk_local::RootLease,large_file_chunk_manifest_v2::{
        ChunkManifestCodecV2, ManifestContextV2, ManifestLimitsV2,
        WireRecipeV2, WireRoleV2,
    },large_file_chunk_policy::{LargeFileSplitPolicyV2, SplitDecisionV2, SplitFormatV2, SplitSettingV2}};
use anyhow::{ensure, Context, Result};
use std::{fs, io::{self, Write}, path::{Path, PathBuf}};

const SPLIT_POLICY_DIGEST_BYTES_MAX: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FreshLocalSplitChoiceV2 {
    #[default]
    Off,
    FreshRawRclone,
}

/// Proposed current facts supplied by a *future* independently authenticated
/// local owner. A true field is not a current access grant, nor evidence of
/// an actual catalog absence. There is deliberately no production supplier.
#[derive(Clone, Copy)]
pub struct FreshLocalSplitFactsV2<'a> {
    #[doc(hidden)] pub choice: FreshLocalSplitChoiceV2,
    #[doc(hidden)] pub binding: &'a Binding,
    #[doc(hidden)] pub repo_id: &'a str,
    #[doc(hidden)] pub configured_profile_token: [u8; 32],
    #[doc(hidden)] pub observed_profile_token: [u8; 32],
    #[doc(hidden)] pub observed_catalog_generation: u64,
    #[doc(hidden)] pub fresh_item_intent: bool,
    #[doc(hidden)] pub dedicated_local: bool,
    #[doc(hidden)] pub root: &'a Path,
    #[doc(hidden)] pub root_id: &'a str,
    #[doc(hidden)] pub journal: &'a Path,
    #[doc(hidden)] pub journal_id: &'a str,
    #[doc(hidden)] pub max_bytes: u64,
    #[doc(hidden)] pub reserve_bytes: u64,
    #[doc(hidden)] pub v1_policy: &'a Policy,
    #[doc(hidden)] pub trusted_v1_revision: u64,
    #[doc(hidden)] pub trusted_v1_digest: &'a str,
    #[doc(hidden)] pub split_policy: &'a LargeFileSplitPolicyV2,
    #[doc(hidden)] pub trusted_split_revision: u64,
    #[doc(hidden)] pub trusted_split_digest: &'a str,
    #[doc(hidden)] pub preview_key_ready: bool,
}

/// Configuration digest over already validated, canonical typed policy.
/// Hash streaming is bounded; no arbitrary JSON path or unbounded buffer.
pub fn split_policy_digest(policy: &LargeFileSplitPolicyV2) -> Result<String> {
    struct Sink { hash: blake3::Hasher, bytes: usize }
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> io::Result<usize> {
            self.bytes = self.bytes.checked_add(b.len())
                .filter(|n| *n <= SPLIT_POLICY_DIGEST_BYTES_MAX)
                .ok_or_else(|| io::Error::other("split policy digest bound"))?;
            self.hash.update(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> io::Result<()> { Ok(()) }
    }
    let mut sink = Sink { hash: blake3::Hasher::new(), bytes: 0 };
    serde_json::to_writer(&mut sink, policy)?;
    Ok(sink.hash.finalize().to_hex().to_string())
}

/// An exact pre-attempt descriptor, never a grant. The only method that
/// qualifies it again is for the first write, before any member exists.
/// Once an operation has begun, ordinary empty-root qualification is not
/// replay/recovery authority. The writer must use its separate live observer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreshLocalSplitDescriptorV2 {
    request: ExternalRootRequestV2,
    journal: PathBuf,
    journal_id: String,
    max_bytes: u64,
    reserve_bytes: u64,
    v1_revision: u64,
    v1_digest: String,
    frozen_v1_recipe: ManagedWriteRecipe,
    split_revision: u64,
    split_digest: String,
    split_setting: SplitSettingV2,
    part_profile: FreshLocalPartProfileV2,
    preview: Preview,
    sealed_digest: String,
    logical_size: u64,
    logical_digest: String,
    data_parts: u32,
}
impl FreshLocalSplitDescriptorV2 {
    #[doc(hidden)] pub fn qualify(
        facts: FreshLocalSplitFactsV2<'_>,
        codec: &ChunkManifestCodecV2,
        sealed: &[u8],
        ctx: &ManifestContextV2,
        limits: ManifestLimitsV2,
    ) -> Result<Self> {
        let l = limits.checked()?;
        ensure!(
            facts.choice == FreshLocalSplitChoiceV2::FreshRawRclone
                && facts.fresh_item_intent && facts.dedicated_local
                && facts.configured_profile_token != [0; 32]
                && facts.observed_profile_token == facts.configured_profile_token
                && facts.binding == &ctx.binding && facts.repo_id == ctx.repo_id
                && facts.observed_catalog_generation == ctx.expected_catalog_generation
                && ctx.object_generation == 1,
            "fresh split descriptor profile/context/opt-in mismatch"
        );
        ensure!(
            facts.v1_policy.revision() == facts.trusted_v1_revision
                && ManagedWriteRecipe::policy_digest(facts.v1_policy)? == facts.trusted_v1_digest
                && facts.trusted_split_revision > 0
                && facts.split_policy.revision() == facts.trusted_split_revision
                && split_policy_digest(facts.split_policy)? == facts.trusted_split_digest,
            "fresh split descriptor policy version/digest mismatch"
        );
        // This freezes a configuration recipe only. The proposed scope above
        // is not authorization to call the actual writer or publish a catalog.
        let recipe = ManagedWriteRecipe::freeze(
            facts.v1_policy, facts.binding, &ctx.logical_path, facts.fresh_item_intent,
            facts.preview_key_ready, 1, facts.trusted_v1_revision, facts.trusted_v1_digest,
        )?;
        let manifest = codec.open(sealed, ctx, l)?;
        let layout = manifest.validate(ctx, l)?;
        ensure!(
            recipe.requested == StreamMode::Raw
                && recipe.naming == PlainNaming::RcloneNoSuffix
                && !recipe.content_crypt && recipe.key_version.is_none()
                && recipe.matches_record(&manifest.base)
                && matches!(manifest.base.layout, Layout::CompatibleSingle)
                && manifest.base.sidecar.is_none()
                && manifest.groups.len() == 1
                && layout.data_split_candidate(),
            "fresh split descriptor raw transform/record mismatch"
        );
        let group = &manifest.groups[0];
        ensure!(
            group.role == WireRoleV2::Data
                && group.original == manifest.base.data
                && group.original.size == manifest.base.logical_size
                && group.original.id == manifest.base.logical_digest,
            "fresh split descriptor exact original identity"
        );
        let setting = facts.split_policy.resolve(facts.binding, &ctx.logical_path)?;
        let SplitSettingV2::Configured { format: SplitFormatV2::RcloneSimpleJson, part_bytes, .. } = setting
        else { anyhow::bail!("fresh split descriptor setting off or unsupported format") };
        let part_profile = FreshLocalPartProfileV2::from_part_bytes(part_bytes)?;
        let decision = setting.decide(group.original.size, None, Limits {
            max_object_bytes: l.max_wire_object, max_part_bytes: l.max_part,
            max_parts: u32::try_from(l.max_members)?,
            max_name_bytes: l.max_name_bytes,
        })?;
        let SplitDecisionV2::ProposedSplit {
            format: SplitFormatV2::RcloneSimpleJson, wire_bytes, part_bytes: decided_part, data_parts
        } = decision else { anyhow::bail!("fresh split descriptor not a multi-part decision") };
        ensure!(
            wire_bytes == group.original.size && decided_part == part_bytes
                && data_parts as usize == group.parts.len()
                && matches!(group.recipe, WireRecipeV2::RcloneSimpleJson { part_bytes: p, .. } if p == part_bytes),
            "fresh split descriptor policy/layout mismatch"
        );
        let request = ExternalRootRequestV2::from_sealed_part_profile(
            codec, sealed, ctx, l, facts.configured_profile_token, facts.root, facts.root_id, part_profile,
        )?;
        // Exact writer shape: new dedicated root and distinct sibling journal.
        // This is an observed empty pre-attempt boundary, not a continuous CAS.
        ensure!(
            facts.root != facts.journal && facts.root.parent() == facts.journal.parent()
                && facts.root_id != facts.journal_id
                && facts.root_id.split_once(':').map(|x| x.0) == facts.journal_id.split_once(':').map(|x| x.0),
            "fresh split descriptor journal scope"
        );
        let root_lease = RootLease::open(facts.root)?;
        let journal_lease = RootLease::open(facts.journal)?;
        let observe_empty = || -> Result<()> {
            root_lease.verify()?;
            journal_lease.verify()?;
            ensure!(
                security::identity(facts.root, true)? == facts.root_id
                    && security::identity(facts.journal, true)? == facts.journal_id
                    && fs::read_dir(facts.root)?.next().is_none()
                    && fs::read_dir(facts.journal)?.next().is_none(),
                "fresh split descriptor root/journal not exact empty"
            );
            Ok(())
        };
        observe_empty()?;
        let quota = group.original.size.checked_add(group.markers[0].bytes)
            .and_then(|n| n.checked_add(3 * 65536)).context("fresh split descriptor quota overflow")?;
        ensure!(
            quota <= facts.max_bytes && fs2::available_space(facts.root)?
                >= quota.checked_add(facts.reserve_bytes).context("fresh split descriptor reserve overflow")?,
            "fresh split descriptor quota/free snapshot insufficient"
        );
        let v1_effective = facts.v1_policy.resolve(facts.binding, &ctx.logical_path, facts.fresh_item_intent, facts.preview_key_ready)?;
        let preview = setting.preview_route(v1_effective, facts.preview_key_ready)?;
        observe_empty()?;
        Ok(Self {
            request, journal: facts.journal.to_owned(), journal_id: facts.journal_id.to_owned(),
            max_bytes: facts.max_bytes, reserve_bytes: facts.reserve_bytes,
            v1_revision: facts.trusted_v1_revision, v1_digest: facts.trusted_v1_digest.to_owned(),
            frozen_v1_recipe: recipe, split_revision: facts.trusted_split_revision,
            split_digest: facts.trusted_split_digest.to_owned(), split_setting: setting, part_profile, preview,
            sealed_digest: blake3::hash(sealed).to_hex().to_string(),
            logical_size: manifest.base.logical_size, logical_digest: manifest.base.logical_digest,
            data_parts,
        })
    }

    #[doc(hidden)] pub fn request(&self) -> &ExternalRootRequestV2 { &self.request }
    #[doc(hidden)] pub fn requalify_before_first_write(
        &self, facts: FreshLocalSplitFactsV2<'_>, codec: &ChunkManifestCodecV2,
        sealed: &[u8], ctx: &ManifestContextV2, limits: ManifestLimitsV2,
    ) -> Result<()> {
        ensure!(Self::qualify(facts, codec, sealed, ctx, limits)? == *self,
            "fresh split descriptor changed before first write");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{large_file_chunk_manifest_v2::{ChunkManifestV2, DataPartV2, MarkerRefV2, WireGroupV2},repository_key_codec::PublicParameters};
    use cloudsync_base::{logical_object::{ObjectRef, Record},processor_policy::Effective};
    struct Fixture {
        owner: tempfile::TempDir,
        root: PathBuf,
        journal: PathBuf,
        root_id: String,
        journal_id: String,
        ctx: ManifestContextV2,
        v1: Policy,
        v1_digest: String,
        split: LargeFileSplitPolicyV2,
        split_digest: String,
        codec: ChunkManifestCodecV2,
        sealed: Vec<u8>,
    }
    fn digest(b: &[u8]) -> String { blake3::hash(b).to_hex().to_string() }
    impl Fixture {
        fn new() -> Result<Self> { Self::with_profile(FreshLocalPartProfileV2::Legacy64KiB, 131089) }
        fn with_profile(profile: FreshLocalPartProfileV2, extent: usize) -> Result<Self> {
            let part_bytes = profile.part_bytes();
            let owner = tempfile::tempdir()?;
            let root = owner.path().join("wire");
            let journal = owner.path().join("journal");
            security::create_private(&root)?;
            security::create_private(&journal)?;
            let root = root.canonicalize()?;
            let journal = journal.canonicalize()?;
            let root_id = security::identity(&root, true)?;
            let journal_id = security::identity(&journal, true)?;
            let ctx = ManifestContextV2 {
                binding: Binding::new("managed-local", "synthetic-descriptor", "fixture-root").unwrap(),
                repo_id: "1".repeat(64), logical_id: "2".repeat(64), proposal_id: "3".repeat(64),
                logical_path: "item.bin".into(), expected_catalog_generation: 4, object_generation: 1,
            };
            let v1 = Policy::new(ctx.binding.clone(), Effective::default(), vec![])?;
            let v1_digest = ManagedWriteRecipe::policy_digest(&v1)?;
            let split = LargeFileSplitPolicyV2::new(ctx.binding.clone(), 7,
                SplitSettingV2::Configured { format: SplitFormatV2::RcloneSimpleJson,
                    threshold_bytes: part_bytes, part_bytes }, vec![])?;
            let split_digest = split_policy_digest(&split)?;
            let content = vec![7u8; extent];
            let data = ObjectRef { wire_name: "item.bin".into(), id: digest(&content), size: content.len() as u64 };
            let base = Record {
                version: 1, binding: ctx.binding.clone(), logical_path: ctx.logical_path.clone(),
                logical_name: "item.bin".into(), policy_revision: 1,
                logical_size: data.size, logical_digest: data.id.clone(),
                layout: Layout::CompatibleSingle, naming: PlainNaming::RcloneNoSuffix,
                content_crypt: false, key_version: None, data: data.clone(), sidecar: None,
            };
            let mut group = WireGroupV2 { role: WireRoleV2::Data, original: data,
                recipe: WireRecipeV2::RcloneSimpleJson {
                    part_bytes, pattern: "*.rclone_chunk.###".into(),
                    start_from: 1, txn: Some("abcd1234".into()), small_wrapper: false,
                    hashes: WireHashes { md5: Some(::hex::encode(<protocol_digest::Md5 as protocol_digest::Digest>::digest(&content))),
                        sha1: None, sha256: None },
                }, parts: vec![], markers: vec![] };
            let l = ManifestLimitsV2::current();
            let plan = group.plan(l)?;
            for p in plan.parts() {
                let start = p.offset as usize;
                group.parts.push(DataPartV2 { path: p.path.clone(), offset: p.offset,
                    bytes: p.size, id: digest(&content[start..start + p.size as usize]) });
            }
            for m in plan.markers() {
                group.markers.push(MarkerRefV2 { path: m.path.clone(),
                    bytes: m.bytes.len() as u64, id: digest(&m.bytes) });
            }
            let manifest = ChunkManifestV2 { version: 2, seal_key_version: 1,
                context: ctx.clone(), base, groups: vec![group] };
            let codec = ChunkManifestCodecV2::new("synthetic descriptor master",
                &PublicParameters { scheme: 1, salt: [7;32], key_version: 1 }, &ctx.binding, &ctx.repo_id)?;
            let sealed = codec.seal(&manifest, &ctx, l)?;
            Ok(Self { owner, root, journal, root_id, journal_id, ctx, v1, v1_digest,
                split, split_digest, codec, sealed })
        }
        fn facts(&self) -> FreshLocalSplitFactsV2<'_> {
            FreshLocalSplitFactsV2 { choice: FreshLocalSplitChoiceV2::FreshRawRclone,
                binding: &self.ctx.binding, repo_id: &self.ctx.repo_id,
                configured_profile_token: [5;32], observed_profile_token: [5;32],
                observed_catalog_generation: self.ctx.expected_catalog_generation,
                fresh_item_intent: true, dedicated_local: true,
                root: &self.root, root_id: &self.root_id,
                journal: &self.journal, journal_id: &self.journal_id,
                max_bytes: 8*1024*1024, reserve_bytes: 0,
                v1_policy: &self.v1, trusted_v1_revision: 0, trusted_v1_digest: &self.v1_digest,
                split_policy: &self.split, trusted_split_revision: 7, trusted_split_digest: &self.split_digest,
                preview_key_ready: true }
        }
        fn qualify(&self, facts: FreshLocalSplitFactsV2<'_>) -> Result<FreshLocalSplitDescriptorV2> {
            FreshLocalSplitDescriptorV2::qualify(facts, &self.codec, &self.sealed, &self.ctx, ManifestLimitsV2::current())
        }
    }

    #[test]
    fn fresh_local_split_descriptor_matches_exact_policy_record_and_empty_roots() -> Result<()> {
        let f = Fixture::new()?;
        let _ = f.owner.path();
        let d = f.qualify(f.facts())?;
        assert_eq!(d.v1_revision, 0);
        assert_eq!(d.frozen_v1_recipe.policy_revision, 1);
        assert_eq!(d.split_revision, 7);
        assert_eq!(d.data_parts, 3);
        assert_eq!(d.logical_size, 131089);
        assert_eq!(d.preview, Preview::EncryptedSelfHosted);
        d.requalify_before_first_write(f.facts(), &f.codec, &f.sealed, &f.ctx, ManifestLimitsV2::current())?;
        let mut missing = f.facts(); missing.preview_key_ready = false;
        assert_eq!(f.qualify(missing)?.preview, Preview::UnavailableMissingKey);
        assert!(d.requalify_before_first_write(missing, &f.codec, &f.sealed, &f.ctx, ManifestLimitsV2::current()).is_err());
        assert!(fs::read_dir(&f.root)?.next().is_none() && fs::read_dir(&f.journal)?.next().is_none());
        Ok(())
    }

    #[test]
    fn fresh_local_split_descriptor_normal_4mib_exact_shape_and_legacy_rejection() -> Result<()> {
        let f = Fixture::with_profile(FreshLocalPartProfileV2::Standard4MiB, 4*1024*1024+17)?;
        let d = f.qualify(f.facts())?;
        assert_eq!(d.part_profile, FreshLocalPartProfileV2::Standard4MiB);
        assert_eq!(d.data_parts, 2);
        assert_eq!(d.logical_size, 4*1024*1024+17);
        assert!(ExternalRootRequestV2::from_sealed(&f.codec, &f.sealed, &f.ctx,
            ManifestLimitsV2::current(), [5;32], &f.root, &f.root_id).is_err());
        d.requalify_before_first_write(f.facts(), &f.codec, &f.sealed,
            &f.ctx, ManifestLimitsV2::current())?;
        assert!(fs::read_dir(&f.root)?.next().is_none() && fs::read_dir(&f.journal)?.next().is_none());
        Ok(())
    }

    #[test]
    fn fresh_local_split_descriptor_holds_drift_off_unsupported_and_occupied() -> Result<()> {
        let f = Fixture::new()?;
        let good = f.facts();
        let d = f.qualify(good)?;
        let mut fact = good; fact.choice = FreshLocalSplitChoiceV2::default();
        assert!(f.qualify(fact).is_err());
        fact = good; fact.observed_profile_token = [6;32]; assert!(f.qualify(fact).is_err());
        fact = good; fact.observed_catalog_generation += 1; assert!(f.qualify(fact).is_err());
        fact = good; fact.fresh_item_intent = false; assert!(f.qualify(fact).is_err());
        fact = good; fact.trusted_v1_revision += 1; assert!(f.qualify(fact).is_err());
        fact = good; fact.trusted_split_digest = &f.v1_digest; assert!(f.qualify(fact).is_err());
        fact = good; fact.max_bytes = 1; assert!(f.qualify(fact).is_err());
        fact = good; fact.root_id = &f.journal_id; assert!(f.qualify(fact).is_err());
        let off = LargeFileSplitPolicyV2::off(f.ctx.binding.clone());
        let off_digest = split_policy_digest(&off)?;
        fact = good; fact.split_policy = &off; fact.trusted_split_revision = 0; fact.trusted_split_digest = &off_digest;
        assert!(f.qualify(fact).is_err());
        let same_setting = LargeFileSplitPolicyV2::new(f.ctx.binding.clone(), 8,
            SplitSettingV2::Configured { format: SplitFormatV2::RcloneSimpleJson, threshold_bytes: EXACT_TESTED_PART_BYTES,
                part_bytes: EXACT_TESTED_PART_BYTES }, vec![])?;
        let same_digest = split_policy_digest(&same_setting)?;
        fact = good; fact.split_policy = &same_setting; fact.trusted_split_revision = 8; fact.trusted_split_digest = &same_digest;
        assert!(f.qualify(fact).is_ok());
        assert!(d.requalify_before_first_write(fact, &f.codec, &f.sealed, &f.ctx, ManifestLimitsV2::current()).is_err());
        fact = good; fact.configured_profile_token = [6;32]; fact.observed_profile_token = [6;32];
        assert!(f.qualify(fact).is_ok());
        assert!(d.requalify_before_first_write(fact, &f.codec, &f.sealed, &f.ctx, ManifestLimitsV2::current()).is_err());
        let higher = LargeFileSplitPolicyV2::new(f.ctx.binding.clone(), 8,
            SplitSettingV2::Configured { format: SplitFormatV2::RcloneSimpleJson, threshold_bytes: 262144,
                part_bytes: EXACT_TESTED_PART_BYTES }, vec![])?;
        let higher_digest = split_policy_digest(&higher)?;
        fact = good; fact.split_policy = &higher; fact.trusted_split_revision = 8; fact.trusted_split_digest = &higher_digest;
        assert!(f.qualify(fact).is_err());
        let openlist = LargeFileSplitPolicyV2::new(f.ctx.binding.clone(), 8,
            SplitSettingV2::Configured { format: SplitFormatV2::OpenListFolder, threshold_bytes: EXACT_TESTED_PART_BYTES,
                part_bytes: EXACT_TESTED_PART_BYTES }, vec![])?;
        let openlist_digest = split_policy_digest(&openlist)?;
        fact = good; fact.split_policy = &openlist; fact.trusted_split_revision = 8; fact.trusted_split_digest = &openlist_digest;
        assert!(f.qualify(fact).is_err());
        let mut tampered = f.sealed.clone(); *tampered.last_mut().context("sealed fixture")? ^= 1;
        assert!(d.requalify_before_first_write(good, &f.codec, &tampered, &f.ctx, ManifestLimitsV2::current()).is_err());
        let mut wrong = f.ctx.clone(); wrong.object_generation = 2;
        assert!(d.requalify_before_first_write(good, &f.codec, &f.sealed, &wrong, ManifestLimitsV2::current()).is_err());
        let sentinel = f.root.join("item.bin");
        fs::write(&sentinel, b"owned existing fixture")?;
        let id = security::identity(&sentinel, false)?;
        assert!(d.requalify_before_first_write(good, &f.codec, &f.sealed, &f.ctx, ManifestLimitsV2::current()).is_err());
        assert_eq!(fs::read(&sentinel)?, b"owned existing fixture");
        assert_eq!(security::identity(&sentinel, false)?, id);
        assert!(fs::read_dir(&f.journal)?.next().is_none());
        Ok(())
    }
}
