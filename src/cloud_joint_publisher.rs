use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs::{self, File},
    path::{Path, PathBuf},
};
use crate::{
    allow_roots::Binding,
    explorer_joint_policy_owner::{
        self as joint, Decision, ItemKey, Job, JointItem, JointOwner, JointPublicationProof,
        JointQueue, PositiveBadge,
    },
    explorer_processor_policy_vector::VerifiedPolicyGlyphState,
    processor_policy::{self, Compression, Effective, ManagedWriteRecipe, NameMode, Policy, Preview, Rule},
};

pub const EXPLORER_PROCESSOR_POLICY_FILE: &str = "explorer-processor-policy.json";
const EXPLORER_JOINT_QUEUE_DB: &str = "explorer-joint-queue.db";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExplorerProcessorPolicyConfig {
    pub policy: Policy,
    pub policy_digest: String,
    pub control_generation: u64,
    pub key_ready: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JointBadgeEvidence {
    KnownAbsent,
    Conflict(String),
    Failure(String),
}

pub fn write_verified_explorer_processor_policy(
    state_dir: &Path,
    binding: Binding,
    policy_revision: u64,
    default: Effective,
    rules: Vec<Rule>,
    control_generation: u64,
    key_ready: bool,
) -> Result<PathBuf> {
    ensure!(policy_revision > 0 && control_generation > 0, "policy_revision and control_generation must be >= 1");
    let wire = serde_json::json!({
        "binding": binding,
        "revision": policy_revision,
        "default": default,
        "rules": rules,
    });
    let policy: Policy = serde_json::from_value(wire).context("invalid processor policy")?;
    let policy_digest = ManagedWriteRecipe::policy_digest(&policy)
        .map_err(|e| anyhow::anyhow!("compute processor policy digest: {e}"))?;
    let cfg = ExplorerProcessorPolicyConfig {
        policy,
        policy_digest,
        control_generation,
        key_ready,
    };
    fs::create_dir_all(state_dir)?;
    let dest = state_dir.join(EXPLORER_PROCESSOR_POLICY_FILE);
    fs::write(&dest, serde_json::to_vec_pretty(&cfg)?)?;
    Ok(dest)
}

pub fn load_verified_explorer_processor_policy(
    state_dir: &Path,
) -> Result<Option<ExplorerProcessorPolicyConfig>> {
    let path = state_dir.join(EXPLORER_PROCESSOR_POLICY_FILE);
    let raw = match fs::read(&path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let cfg: ExplorerProcessorPolicyConfig =
        serde_json::from_slice(&raw).context("parse explorer-processor-policy.json")?;
    if cfg.control_generation == 0 || cfg.policy.revision() == 0 {
        return Ok(None);
    }
    let actual_digest = ManagedWriteRecipe::policy_digest(&cfg.policy)
        .map_err(|e| anyhow::anyhow!("verify processor policy digest: {e}"))?;
    if actual_digest != cfg.policy_digest {
        return Ok(None);
    }
    Ok(Some(cfg))
}

fn nonzero_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(tag.as_bytes());
    h.update(&[0]);
    for p in parts {
        h.update(&(p.len() as u64).to_le_bytes());
        h.update(p);
    }
    let mut out = *h.finalize().as_bytes();
    if out == [0; 32] {
        out[0] = 1;
    }
    out
}

fn effective_mask(e: Effective, key_ready: bool) -> Option<u8> {
    let preview = match processor_policy::preview(e, key_ready) {
        Preview::Provider => false,
        Preview::EncryptedSelfHosted => true,
        Preview::UnavailableMissingKey => return None,
    };
    let bits = (if e.content_crypt || e.name != NameMode::Plain { 1 } else { 0 })
        | (if e.compress != Compression::Off { 2 } else { 0 })
        | (if e.pack { 4 } else { 0 })
        | (if preview { 8 } else { 0 });
    Some(bits)
}

fn split_hex_identity(id: &str) -> Option<(u64, u64)> {
    let (v, f) = id.split_once(':')?;
    Some((u64::from_str_radix(v, 16).ok()?, u64::from_str_radix(f, 16).ok()?))
}

struct ScopedJointOwner {
    lease: [u8; 32],
    db_path: PathBuf,
    item: Option<JointItem>,
    policy: Option<VerifiedPolicyGlyphState>,
}

impl JointOwner for ScopedJointOwner {
    fn lease_id(&self) -> Option<[u8; 32]> {
        Some(self.lease)
    }
    fn may_create_database(&self, path: &Path) -> bool {
        path == self.db_path
    }
    fn owns_database(&self, path: &Path, held: &File) -> bool {
        path == self.db_path && held.metadata().is_ok_and(|m| m.is_file())
    }
    fn current(&self) -> Option<JointItem> {
        self.item
    }
    fn current_policy(&self) -> Option<VerifiedPolicyGlyphState> {
        self.policy
    }
}

struct NativeReadbackProof {
    expected_lease: [u8; 32],
    expected_receipt: [u8; 32],
    verified_ok: bool,
}

impl JointPublicationProof for NativeReadbackProof {
    fn verified(&self, owner_lease: [u8; 32], _job: Job, receipt: [u8; 32]) -> bool {
        self.verified_ok
            && owner_lease == self.expected_lease
            && receipt == self.expected_receipt
            && receipt != [0; 32]
    }
}

#[derive(Clone)]
struct TrackedItemMeta {
    scope_epoch: u64,
    last_excluded: bool,
    catalog_generation: u64,
    last_source_digest: [u8; 32],
}

pub struct JointWorkspacePublisher {
    queue: JointQueue,
    db_path: PathBuf,
    lease: [u8; 32],
    owner_scope: [u8; 32],
    tracked: HashMap<(u64, u64, String), TrackedItemMeta>,
}

impl JointWorkspacePublisher {
    pub fn open_fresh_if_configured(root: &Path, state_dir: &Path) -> Result<Option<Self>> {
        if load_verified_explorer_processor_policy(state_dir)?.is_none() {
            return Ok(None);
        }
        if !super::shell_joint_schema_qualified(root).unwrap_or(false) {
            return Ok(None);
        }
        let db_path = state_dir.canonicalize().unwrap_or_else(|_| state_dir.to_path_buf()).join(EXPLORER_JOINT_QUEUE_DB);
        if db_path.exists() {
            return Ok(None);
        }
        let root_id = super::file_id(root)?;
        let pid = std::process::id().to_le_bytes();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
            .to_le_bytes();
        let lease = nonzero_hash("joint-lease", &[root_id.as_bytes(), &pid, &now]);
        let owner_scope = nonzero_hash("joint-owner-scope", &[root_id.as_bytes()]);
        let bootstrap = ScopedJointOwner {
            lease,
            db_path: db_path.clone(),
            item: None,
            policy: None,
        };
        let queue = JointQueue::initialize_fresh(&db_path, &bootstrap)?;
        Ok(Some(Self {
            queue,
            db_path,
            lease,
            owner_scope,
            tracked: HashMap::new(),
        }))
    }

    pub fn publish_item(
        &mut self,
        root: &Path,
        state_dir: &Path,
        owner_epoch_label: &str,
        rel_path: &str,
        source_identity_tag: &str,
        excluded: bool,
        badge_evidence: &JointBadgeEvidence,
    ) -> Result<bool> {
        let Some(cfg) = load_verified_explorer_processor_policy(state_dir)? else {
            return Ok(false);
        };
        let target = root.join(rel_path);
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) if !m.file_type().is_symlink() => m,
            _ => return Ok(false),
        };
        let is_dir = meta.is_dir();
        let Some((root_vol, root_fid)) = super::file_id(root).ok().and_then(|s| split_hex_identity(&s)) else {
            return Ok(false);
        };
        let Some((item_vol, item_fid)) = super::file_id(&target).ok().and_then(|s| split_hex_identity(&s)) else {
            return Ok(false);
        };

        let binding_bytes = serde_json::to_vec(cfg.policy.binding())?;
        let binding_digest = nonzero_hash("binding", &[&binding_bytes]);
        let path_digest = nonzero_hash("path", &[rel_path.as_bytes()]);
        let owner_epoch = nonzero_hash("owner-epoch", &[owner_epoch_label.as_bytes()]);
        let root_digest = nonzero_hash("root-key", &[&root_vol.to_le_bytes(), &root_fid.to_le_bytes()]);
        let item_digest = nonzero_hash("item-key", &[&item_vol.to_le_bytes(), &item_fid.to_le_bytes(), rel_path.as_bytes()]);
        let phys_digest = nonzero_hash("phys-key", &[&item_vol.to_le_bytes(), &item_fid.to_le_bytes()]);
        let logical_item = nonzero_hash("logical-item", &[&item_vol.to_le_bytes(), &item_fid.to_le_bytes(), rel_path.as_bytes()]);
        let source_digest = nonzero_hash("source-tag", &[source_identity_tag.as_bytes()]);

        let track_key = (item_vol, item_fid, rel_path.to_string());
        let is_first = !self.tracked.contains_key(&track_key);
        let entry = self.tracked.entry(track_key).or_insert(TrackedItemMeta {
            scope_epoch: 1,
            last_excluded: excluded,
            catalog_generation: 1,
            last_source_digest: source_digest,
        });
        if !is_first && entry.last_excluded != excluded {
            entry.scope_epoch = entry.scope_epoch.saturating_add(1);
            entry.last_excluded = excluded;
        }
        if !is_first && entry.last_source_digest != source_digest {
            entry.catalog_generation = entry.catalog_generation.saturating_add(1);
            entry.last_source_digest = source_digest;
        }
        let scope_epoch = entry.scope_epoch;
        let catalog_generation = entry.catalog_generation;

        let badge = match badge_evidence {
            JointBadgeEvidence::Failure(cause) => {
                PositiveBadge::Failure { cause: nonzero_hash("failure-cause", &[rel_path.as_bytes(), cause.as_bytes()]) }
            }
            JointBadgeEvidence::Conflict(cause) => {
                PositiveBadge::Conflict { cause: nonzero_hash("conflict-cause", &[rel_path.as_bytes(), cause.as_bytes()]) }
            }
            // This compatibility entry point has no affirmative owner receipt
            // proving that both diagnostics are absent. A bare enum and a
            // digest of an existing file do not establish that fact.
            JointBadgeEvidence::KnownAbsent => return Ok(false),
        };
        // Observation of an existing file is never genesis. Only the native
        // non-clobber create receipt may later authorize a new journal row.
        // Existing genuinely acknowledged rows retain their normal updates;
        // observe() rejects an unknown row without a fresh witness.
        let fresh_witness = None;
        let joint_item = JointItem {
            key: ItemKey {
                root: root_digest,
                item: item_digest,
                physical: phys_digest,
            },
            owner_scope: self.owner_scope,
            owner_epoch,
            logical_item,
            binding_digest,
            path_digest,
            scope_epoch,
            excluded,
            badge,
            fresh_never_attempted: fresh_witness,
        };

        let policy_state = cfg
            .policy
            .resolve(cfg.policy.binding(), rel_path, true, cfg.key_ready)
            .ok()
            .and_then(|eff| effective_mask(eff, cfg.key_ready))
            .and_then(|mask| {
                let mut pd = *blake3::Hash::from_hex(&cfg.policy_digest).ok()?.as_bytes();
                if pd == [0; 32] {
                    pd[0] = 1;
                }
                let catalog_digest = nonzero_hash("catalog", &[&catalog_generation.to_le_bytes(), &source_digest]);
                let manifest_digest = nonzero_hash("manifest", &[&source_digest, rel_path.as_bytes()]);
                let state = VerifiedPolicyGlyphState {
                    owner_scope: self.owner_scope,
                    owner_epoch,
                    logical_item,
                    binding_digest,
                    path_digest,
                    catalog_generation,
                    catalog_digest,
                    manifest_digest,
                    source_digest,
                    control_generation: cfg.control_generation,
                    policy_revision: cfg.policy.revision(),
                    policy_digest: pd,
                    mask,
                };
                state.valid().then_some(state)
            });

        let owner = ScopedJointOwner {
            lease: self.lease,
            db_path: self.db_path.clone(),
            item: Some(joint_item),
            policy: policy_state,
        };

        let decision = joint::observe(&mut self.queue, &owner, policy_state)?;
        let Decision::Ready(job) = decision else {
            return Ok(false);
        };
        if !joint::begin_attempt(&mut self.queue, &owner, policy_state, job)? {
            return Ok(false);
        }
        let Some(resources) = job.vector.resources() else {
            return Ok(false);
        };
        super::shell_publish_joint_vector(
            root,
            &target,
            root_vol,
            root_fid,
            item_vol,
            item_fid,
            is_dir,
            &resources,
        )?;
        let post_id = super::file_id(&target).ok().and_then(|s| split_hex_identity(&s));
        let props = super::shell_read_item_properties(&target)?;
        let matches_readback = post_id == Some((item_vol, item_fid))
            && props.custom_states.len() == resources.len()
            && props
                .custom_states
                .iter()
                .zip(resources.iter())
                .all(|(st, (pid, iid))| {
                    st.id == i32::from(*pid) && st.icon_reference.ends_with(&format!(",-{iid}"))
                });
        let states_bytes = serde_json::to_vec(&props.custom_states)?;
        let receipt = nonzero_hash(
            "joint-ack-receipt",
            &[
                &self.lease,
                &item_vol.to_le_bytes(),
                &item_fid.to_le_bytes(),
                &job.generation.to_le_bytes(),
                &states_bytes,
            ],
        );
        let proof = NativeReadbackProof {
            expected_lease: self.lease,
            expected_receipt: receipt,
            verified_ok: matches_readback,
        };
        let acked = joint::acknowledge(&mut self.queue, &owner, policy_state, job, receipt, &proof)?;
        Ok(acked)
    }
}