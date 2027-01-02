//! Ordinary WPS Data Packing (`Domain::Data`, `append_only_heads::Namespace::Data`)
//! wired into the shared [`crate::immutable_pack::PackStore`] and
//! [`crate::immutable_pack::read_bound_data_record`] path.
//!
//! Strict Domain & Capability Boundaries:
//! - Strictly isolated to `immutable_pack::Domain::Data` (`data:<id>`) and
//!   `append_only_heads::Namespace::Data` under `<selected_folder>/cs-data-pack-v1/{heads,objects}`.
//! - Unconditionally rejects `Domain::Preview` and `Namespace::Preview`, and
//!   never delegates to `remote_preview_pack`.
//! - Bound to the authenticated WPS account (`userid`, `companyid`,
//!   `is_company_account`), selected folder `(group_id, selected_folder_id)`,
//!   exact folder chain (`cs-data-pack-v1` -> `heads` & `objects`) and leaf
//!   versions (`fver`).
//! - Single-member reads strictly enforce HTTP `206 Partial Content`, exact
//!   `Content-Range` / `Content-Length`, BLAKE3 verification, and bounded
//!   single-member range `<= 4 MiB` (configurable cap, never > 4 MiB), with
//!   ZERO full-pack downloads and ZERO whole-source secondary copies.
//! - Reuses shared preprocessor/encoding layers (`crate::storage_transforms`,
//!   `crate::repository_key_codec::DataPackKeySuite`, `wps365_sdk::transform`)
//!   with no WPS-specific private preprocessor.
//! - Honest provider CAS boundary: ordinary WPS OpenAPI v5 lacks a proven
//!   server-side atomic conditional create/move/CAS. Append-only two-round
//!   head observation (`append_only_heads`) qualifies read-only/hydrate access
//!   and detects concurrency drift / dual tips (`HOLD`), NEVER atomic write
//!   authority. Uncertified ordinary Data Pack writer and physical GC remain
//!   explicitly disabled / HOLD.

use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wps365_sdk::client::{
    ApprovedRawStorageV2, ExpectedRawObjectV2, FreshCodecReadOnlyOwnerV2, LoginInfo,
    StrictRawRangeGrantV2, StrictRawRangeReceiptV2,
};
use wps365_sdk::transform::CompressModeV2;
use wps365_sdk::WpsFile;

use super::append_only_heads::{self, HeadBody, HeadScope, KnownAnchor, Namespace, ObjectRef};
use crate::allow_roots::Binding;
use crate::immutable_pack::{
    self, Domain, Entry, Format, Manifest, PackClass, PackInfo, PackStore, RecordCodec,
};
#[cfg(windows)]
use crate::local_managed_repository::packed_catalog_successor::{
    self as managed_packed_catalog_successor, PackedCatalogReadOwner,
};
use crate::repository_key_codec::{self, PublicParameters};
use crate::storage_transforms::WorkspaceTransforms;

pub const DATA_PACK_ROOT_DIR_NAME: &str = "cs-data-pack-v1";
pub const DATA_PACK_HEADS_DIR_NAME: &str = "heads";
pub const DATA_PACK_OBJECTS_DIR_NAME: &str = "objects";
pub const DEFAULT_MAX_MEMBER_RANGE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_ALLOWED_MEMBER_RANGE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_HEAD_WIRE_BYTES: usize = 64 * 1024;
const MAX_HEAD_COUNT: usize = 4096;
const MAX_MANIFEST_RANGE_BYTES: u64 = 4 * 1024 * 1024;

pub const WPS_ORDINARY_DATA_PACK_WRITER_HOLD: &str =
    "WPS ordinary Data Pack writer/GC HOLD: WPS OpenAPI v5 lacks proven server-side atomic conditional create/move/CAS; append-only head observation is read-only qualification, never atomic CAS";
pub const WPS_ORDINARY_DATA_PACK_GC_HOLD: &str =
    "WPS ordinary Data Pack physical GC HOLD: requires qualified atomic CAS writer, complete authenticated reference closure, and permanent deletion primitive";

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

/// Truthful capability descriptor for ordinary WPS Data Packing.
/// Read/hydrate through shared `PackStore` + `read_bound_data_record` is
/// qualified; uncertified writer and physical GC stay explicitly HOLD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsOrdinaryDataPackCapabilities {
    pub experimental: bool,
    pub domain_data_only: bool,
    pub strict_206_range_read: bool,
    pub max_member_range_bytes: u64,
    pub zero_full_pack_download: bool,
    pub zero_whole_source_copy: bool,
    pub authenticated_folder_chain_binding: bool,
    pub append_only_two_round_head_observation: bool,
    pub read_qualified: bool,
    pub hydrate_qualified: bool,
    pub writer_qualified: bool,
    pub atomic_provider_cas: bool,
    pub physical_gc_qualified: bool,
}

pub const fn ordinary_data_pack_capabilities() -> WpsOrdinaryDataPackCapabilities {
    WpsOrdinaryDataPackCapabilities {
        experimental: true,
        domain_data_only: true,
        strict_206_range_read: true,
        max_member_range_bytes: DEFAULT_MAX_MEMBER_RANGE_BYTES,
        zero_full_pack_download: true,
        zero_whole_source_copy: true,
        authenticated_folder_chain_binding: true,
        append_only_two_round_head_observation: true,
        read_qualified: true,
        hydrate_qualified: true,
        writer_qualified: false,
        atomic_provider_cas: false,
        physical_gc_qualified: false,
    }
}

/// Explicit writer qualification gate: ordinary WPS currently has no proven
/// server-side atomic conditional move/CAS, so live ordinary Data Pack
/// publishing MUST fail closed with an explicit HOLD.
#[inline]
pub fn require_ordinary_writer_qualified() -> Result<()> {
    bail!(WPS_ORDINARY_DATA_PACK_WRITER_HOLD)
}

/// Explicit physical GC qualification gate: delegates to the shared
/// `QualifiedPackGc` fence with `None` and reports the WPS HOLD reason.
#[inline]
pub fn require_ordinary_gc_qualified() -> Result<()> {
    immutable_pack::require_pack_gc_authority(None).context(WPS_ORDINARY_DATA_PACK_GC_HOLD)
}

/// Map the shared cross-driver [`WorkspaceTransforms`] policy for `relative_path`
/// into shared [`immutable_pack::Format`], encryption flag, and compression level.
/// Uses the exact same high-entropy extension skip and level rules as all other
/// storage drivers — NO WPS-specific private preprocessor.
pub fn pack_recipe_from_shared_transforms(
    transforms: &WorkspaceTransforms,
    relative_path: &str,
) -> Result<(Format, bool, u32)> {
    let mut eff = transforms.policy().resolve(relative_path)?;
    if wps365_sdk::transform::is_high_entropy_extension(relative_path) {
        eff.compress = CompressModeV2::Off;
    }
    let format = match eff.compress {
        CompressModeV2::Off => Format::Raw,
        CompressModeV2::Gzip => Format::Gzip,
        CompressModeV2::Zstd => Format::Zstd,
    };
    let level = match format {
        Format::Raw => 6,
        Format::Gzip | Format::Zstd => transforms
            .policy()
            .transform_for_path(relative_path)?
            .map(|tx| tx.config().gzip_level)
            .unwrap_or(if format == Format::Zstd { 3 } else { 6 }),
    };
    Ok((format, eff.encrypt, level))
}

/// Codec tag matching the shared `storage_transforms` / `WpsSync` baseline tags.
pub fn codec_tag_for_data_identity(identity: &immutable_pack::Identity) -> Result<&'static str> {
    ensure!(
        identity.domain == Domain::Data,
        "ordinary WPS data pack codec tag requires Domain::Data"
    );
    Ok(match (identity.format, identity.encrypted) {
        (Format::Raw, false) => "plain",
        (Format::Raw, true) => "crypt",
        (Format::Gzip, false) => "gzip",
        (Format::Gzip, true) => "gzip+crypt",
        (Format::Zstd, false) => "zstd",
        (Format::Zstd, true) => "zstd+crypt",
    })
}

/// Derive a 32-byte keyed BLAKE3 MAC key for `Namespace::Data` append-only
/// heads from the shared repository key parameters and binding.
pub fn derive_data_head_mac_key(
    master: &str,
    params: &PublicParameters,
    binding: &Binding,
) -> Result<[u8; 32]> {
    ensure!(
        !master.is_empty() && master.len() <= 1024 && params.scheme == 1 && params.key_version > 0 && params.salt != [0; 32],
        "invalid shared Data Pack head MAC key parameters"
    );
    let pack_binding = repository_key_codec::pack_binding(binding)?;
    let salt_hex = blake3::Hash::from_bytes(params.salt).to_hex();
    let material = zeroize::Zeroizing::new(format!(
        "CloudSync/WPS/ordinary-data-pack-head-mac/v1|scheme={}|kv={}|salt={salt_hex}|binding={pack_binding}|master={master}",
        params.scheme, params.key_version
    ));
    Ok(blake3::derive_key(
        "CloudSync/WPS/ordinary-data-pack-head-mac/v1",
        material.as_bytes(),
    ))
}

/// Authenticated owner + selected folder binding for ordinary WPS Data Packs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WpsSelectedFolderBinding {
    pub expected_userid: i64,
    pub expected_companyid: i64,
    pub expected_is_company_account: bool,
    pub group_id: i64,
    pub selected_folder_id: i64,
    pub binding_id: String,
}

impl WpsSelectedFolderBinding {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.expected_userid > 0
                && (if self.expected_is_company_account {
                    self.expected_companyid > 0
                } else {
                    self.expected_companyid >= 0
                })
                && self.group_id > 0
                && self.selected_folder_id > 0
                && lower_hex(&self.binding_id, 64),
            "WPS ordinary data pack owner/folder binding invalid"
        );
        Ok(())
    }

    fn verify_login(&self, login: &LoginInfo) -> Result<()> {
        ensure!(
            login.userid == self.expected_userid
                && login.companyid == self.expected_companyid
                && login.is_company_account == self.expected_is_company_account,
            "WPS ordinary data pack authenticated owner changed or foreign account"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedFolderNode {
    pub id: i64,
    pub parent_id: i64,
    pub version: i64,
    pub name: String,
}

/// Exact verified folder chain from the selected WPS folder down to
/// `cs-data-pack-v1/{heads,objects}` including every observed folder `fver`.
#[derive(Clone, Debug)]
pub struct VerifiedDataPackFolderChain {
    pub login: LoginInfo,
    pub group_id: i64,
    pub selected_folder_id: i64,
    pub selected_folder_version: i64,
    pub pack_root: VerifiedFolderNode,
    pub head_folder: VerifiedFolderNode,
    pub object_folder: VerifiedFolderNode,
    pub(crate) scope: HeadScope,
}

fn verify_folder_meta_header(
    meta: &Value,
    group_id: i64,
    folder_id: i64,
    expected_parent: Option<&VerifiedFolderNode>,
) -> Result<i64> {
    let number = |key: &str| meta.get(key).and_then(Value::as_i64);
    let fver = number("fver").context("WPS observed folder missing fver")?;
    ensure!(
        number("id") == Some(folder_id)
            && number("groupid") == Some(group_id)
            && meta.get("ftype").and_then(Value::as_str) == Some("folder")
            && meta.get("deleted").and_then(Value::as_bool) == Some(false)
            && fver >= 0,
        "WPS observed folder metadata differs"
    );
    if let Some(expected) = expected_parent {
        ensure!(
            number("parentid") == Some(expected.parent_id)
                && fver == expected.version
                && meta.get("fname").and_then(Value::as_str) == Some(expected.name.as_str()),
            "WPS ancestor folder changed after its observed parent listing"
        );
    }
    Ok(fver)
}

fn find_exact_unique_subfolder(
    rows: &[WpsFile],
    group_id: i64,
    parent_id: i64,
    exact_name: &str,
    seen: &mut BTreeSet<i64>,
) -> Result<VerifiedFolderNode> {
    let folded = exact_name.to_lowercase();
    let mut matched = rows
        .iter()
        .filter(|row| !row.deleted && row.fname.to_lowercase() == folded);
    let row = matched
        .next()
        .with_context(|| format!("WPS ordinary data pack folder missing: {exact_name}"))?;
    ensure!(
        matched.next().is_none()
            && row.fname == exact_name
            && row.groupid == group_id
            && row.parentid == parent_id
            && row.id > 0
            && !row.deleted
            && row.ftype == "folder"
            && row.fver >= 0
            && seen.insert(row.id)
            && rows.iter().filter(|other| other.id == row.id).count() == 1,
        "WPS ordinary data pack folder alias, duplicate, foreign or cyclic identity"
    );
    Ok(VerifiedFolderNode {
        id: row.id,
        parent_id,
        version: row.fver,
        name: row.fname.clone(),
    })
}

/// Verify the exact authenticated WPS selected-folder chain down to
/// `cs-data-pack-v1/{heads,objects}` and every intermediate folder `fver`,
/// mirroring `management_metadata::observe_existing`.
pub fn verify_exact_data_pack_folder_chain(
    owner: &FreshCodecReadOnlyOwnerV2,
    binding: &WpsSelectedFolderBinding,
) -> Result<VerifiedDataPackFolderChain> {
    binding.validate()?;
    let login = owner.authenticate_readonly_v2()?;
    binding.verify_login(&login)?;

    let mut seen = BTreeSet::from([binding.selected_folder_id]);
    let (l1, root_meta, root_children) =
        owner.observe_directory_children_v2(binding.group_id, binding.selected_folder_id)?;
    binding.verify_login(&l1)?;
    let selected_folder_version =
        verify_folder_meta_header(&root_meta, binding.group_id, binding.selected_folder_id, None)?;
    let pack_root = find_exact_unique_subfolder(
        &root_children,
        binding.group_id,
        binding.selected_folder_id,
        DATA_PACK_ROOT_DIR_NAME,
        &mut seen,
    )?;

    let (l2, pack_root_meta, pack_root_children) =
        owner.observe_directory_children_v2(binding.group_id, pack_root.id)?;
    binding.verify_login(&l2)?;
    verify_folder_meta_header(
        &pack_root_meta,
        binding.group_id,
        pack_root.id,
        Some(&pack_root),
    )?;
    let head_folder = find_exact_unique_subfolder(
        &pack_root_children,
        binding.group_id,
        pack_root.id,
        DATA_PACK_HEADS_DIR_NAME,
        &mut seen,
    )?;
    let object_folder = find_exact_unique_subfolder(
        &pack_root_children,
        binding.group_id,
        pack_root.id,
        DATA_PACK_OBJECTS_DIR_NAME,
        &mut seen,
    )?;

    // Corroborate head_folder and object_folder headers against parent listings.
    let (l3, head_meta, _) =
        owner.observe_directory_children_v2(binding.group_id, head_folder.id)?;
    binding.verify_login(&l3)?;
    verify_folder_meta_header(
        &head_meta,
        binding.group_id,
        head_folder.id,
        Some(&head_folder),
    )?;

    let (l4, obj_meta, _) =
        owner.observe_directory_children_v2(binding.group_id, object_folder.id)?;
    binding.verify_login(&l4)?;
    verify_folder_meta_header(
        &obj_meta,
        binding.group_id,
        object_folder.id,
        Some(&object_folder),
    )?;

    let end_login = owner.authenticate_readonly_v2()?;
    binding.verify_login(&end_login)?;

    let scope = HeadScope {
        binding: binding.binding_id.clone(),
        namespace: Namespace::Data,
        group: binding.group_id,
        root: pack_root.id,
        head_folder: head_folder.id,
        object_folder: object_folder.id,
    };

    Ok(VerifiedDataPackFolderChain {
        login,
        group_id: binding.group_id,
        selected_folder_id: binding.selected_folder_id,
        selected_folder_version,
        pack_root,
        head_folder,
        object_folder,
        scope,
    })
}

/// Non-secret HTTP 206 and copy-elimination telemetry for auditing
/// ordinary WPS Data Pack reads.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsDataPackTelemetry {
    pub head_206_requests: u64,
    pub manifest_206_requests: u64,
    pub member_206_requests: u64,
    pub max_member_range_bytes_requested: u64,
    pub total_member_bytes_read: u64,
    pub full_pack_downloads: u64,
    pub whole_source_secondary_copies: u64,
    pub receipts: Vec<StrictRawRangeReceiptV2>,
}

#[derive(Clone, Debug)]
pub struct ObservedDataTip {
    pub generation: u64,
    pub head_digest: String,
    #[allow(dead_code)]
    pub(crate) head_ref: ObjectRef,
    /// All immutable Data packs named across the tip and every earlier
    /// generation in its authenticated ancestry chain, keyed by pack BLAKE3 ID.
    pub(crate) packs: BTreeMap<String, ObjectRef>,
    /// Tip generation's sealed manifest `ObjectRef`.
    pub(crate) manifest_ref: ObjectRef,
    pub head_receipts: Vec<StrictRawRangeReceiptV2>,
}

#[derive(Clone, Debug)]
pub enum DataHeadCensus {
    Empty,
    SingleTip(ObservedDataTip),
    ConcurrentTipsHold {
        tips: Vec<String>,
        head_receipts: Vec<StrictRawRangeReceiptV2>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSealedHeadEnvelope {
    body: HeadBody,
    tag: String,
}

fn verify_sealed_data_head_mac(
    key: &[u8; 32],
    scope: &HeadScope,
    name: &str,
    bytes: &[u8],
) -> Result<(String, HeadBody)> {
    ensure!(
        scope.namespace == Namespace::Data,
        "WPS ordinary data pack head verification rejects non-Data namespace"
    );
    ensure!(
        bytes.len() <= MAX_HEAD_WIRE_BYTES,
        "WPS ordinary data pack head wire payload exceeds bound"
    );
    let env: RawSealedHeadEnvelope =
        serde_json::from_slice(bytes).context("parse WPS data pack head JSON")?;
    ensure!(
        env.body.scope().namespace == Namespace::Data
            && env.body.scope() == scope
            && name == env.body.proposed_name()
            && lower_hex(&env.tag, 64),
        "WPS ordinary data pack head scope, namespace, name, or tag invalid"
    );
    let canonical = append_only_heads::seal_proposal(key, env.body.clone())?;
    ensure!(
        canonical == bytes,
        "WPS ordinary data pack head keyed BLAKE3 MAC or canonical envelope mismatch"
    );
    Ok((blake3_hex(bytes), env.body))
}

#[derive(Clone)]
enum StorageApprovalMode {
    Production {
        ttl: Duration,
    },
    #[cfg(feature = "owned-wps-loopback-fixture")]
    OwnedLoopbackFixture {
        listener: Arc<std::net::TcpListener>,
        ttl: Duration,
    },
}

impl StorageApprovalMode {
    fn resolve(
        &self,
        owner: &FreshCodecReadOnlyOwnerV2,
        group_id: i64,
        file_id: i64,
    ) -> Result<ApprovedRawStorageV2> {
        match self {
            Self::Production { ttl } => owner.resolve_approved_storage_v2(group_id, file_id, *ttl),
            #[cfg(feature = "owned-wps-loopback-fixture")]
            Self::OwnedLoopbackFixture { listener, ttl } => {
                ApprovedRawStorageV2::from_owned_loopback_fixture(listener, *ttl)
            }
        }
    }
}

fn fetch_data_head_strict_206(
    owner: &FreshCodecReadOnlyOwnerV2,
    approval_mode: &StorageApprovalMode,
    binding: &WpsSelectedFolderBinding,
    group_id: i64,
    head_folder_id: i64,
    file: &WpsFile,
) -> Result<(Vec<u8>, StrictRawRangeReceiptV2)> {
    let len = usize::try_from(file.fsize).context("WPS head size negative")?;
    ensure!(
        len > 0
            && len <= MAX_HEAD_WIRE_BYTES
            && file.fname.starts_with("head-")
            && file.fname.ends_with(".json"),
        "invalid WPS data pack head envelope size or name"
    );
    let login = owner.authenticate_readonly_v2()?;
    binding.verify_login(&login)?;
    let approval = approval_mode.resolve(owner, group_id, file.id)?;
    ensure!(approval.is_live(), "WPS head storage approval expired");
    owner.read_strict_head_envelope_v2(
        &ExpectedRawObjectV2 {
            userid: login.userid,
            companyid: login.companyid,
            is_company_account: login.is_company_account,
            group: group_id,
            parent: head_folder_id,
            file: file.id,
            version: file.fver,
            name: file.fname.clone(),
            stored_bytes: file.fsize as u64,
            stored_sha1: file.fsha.to_ascii_lowercase(),
        },
        &approval,
    )
}

/// Zero-full-pack-download two-round authenticated head census for
/// `Namespace::Data`. Reads ONLY `head-<32hex>.json` envelopes via strict HTTP
/// 206, verifies keyed BLAKE3 MAC, exact folder-chain & leaf `fver`
/// corroboration in `object_folder`, two-round stability (`round 1 == round 2`),
/// retained `KnownAnchor` no-rollback ancestry, and explicit `ConcurrentTipsHold`
/// when two competing tips exist. Touches ZERO bytes of any pack object.
fn observe_data_heads_two_rounds(
    owner: &FreshCodecReadOnlyOwnerV2,
    approval_mode: &StorageApprovalMode,
    binding: &WpsSelectedFolderBinding,
    chain: &VerifiedDataPackFolderChain,
    head_mac_key: &[u8; 32],
    prior_anchor: Option<&KnownAnchor>,
) -> Result<DataHeadCensus> {
    ensure!(
        chain.scope.namespace == Namespace::Data,
        "WPS ordinary data pack census requires Namespace::Data"
    );
    let mut all_head_receipts = Vec::new();
    let mut rounds: Vec<BTreeMap<String, (ObjectRef, HeadBody)>> = Vec::with_capacity(2);

    for _round in 0..2 {
        let (l_head, head_meta, head_files) =
            owner.observe_directory_children_v2(chain.group_id, chain.head_folder.id)?;
        binding.verify_login(&l_head)?;
        verify_folder_meta_header(
            &head_meta,
            chain.group_id,
            chain.head_folder.id,
            Some(&chain.head_folder),
        )?;

        let (l_obj, obj_meta, obj_files) =
            owner.observe_directory_children_v2(chain.group_id, chain.object_folder.id)?;
        binding.verify_login(&l_obj)?;
        verify_folder_meta_header(
            &obj_meta,
            chain.group_id,
            chain.object_folder.id,
            Some(&chain.object_folder),
        )?;

        let mut obj_by_id: BTreeMap<i64, &WpsFile> = BTreeMap::new();
        let mut obj_names: BTreeSet<String> = BTreeSet::new();
        for f in obj_files.iter().filter(|f| !f.deleted) {
            ensure!(
                f.ftype == "file"
                    && f.groupid == chain.group_id
                    && f.parentid == chain.object_folder.id
                    && f.id > 0
                    && f.fver > 0
                    && f.fsize > 0
                    && obj_names.insert(f.fname.to_lowercase())
                    && obj_by_id.insert(f.id, f).is_none(),
                "WPS ordinary data pack object_folder contains foreign, duplicate, or invalid entry"
            );
        }

        let live_heads: Vec<&WpsFile> = head_files.iter().filter(|f| !f.deleted).collect();
        ensure!(
            live_heads.len() <= MAX_HEAD_COUNT,
            "WPS ordinary data pack head count exceeds bound"
        );

        let mut map = BTreeMap::new();
        let mut seen_head_ids = BTreeSet::new();
        let mut seen_ops = BTreeSet::new();
        let mut seen_head_names = BTreeSet::new();
        let mut verified_payloads: BTreeMap<i64, ObjectRef> = BTreeMap::new();
        let mut payload_names: BTreeMap<String, i64> = BTreeMap::new();
        let mut corroborated_leaf_ids = BTreeSet::new();

        for hf in live_heads {
            ensure!(
                hf.ftype == "file"
                    && hf.groupid == chain.group_id
                    && hf.parentid == chain.head_folder.id
                    && hf.id > 0
                    && hf.fver > 0
                    && hf.fname.starts_with("head-")
                    && hf.fname.ends_with(".json")
                    && seen_head_ids.insert(hf.id)
                    && seen_head_names.insert(hf.fname.to_lowercase()),
                "unknown foreign or aliased entry in dedicated WPS data pack head folder; HOLD"
            );
            let (bytes, receipt) = fetch_data_head_strict_206(
                owner,
                approval_mode,
                binding,
                chain.group_id,
                chain.head_folder.id,
                hf,
            )?;
            all_head_receipts.push(receipt);
            let (digest, body) =
                verify_sealed_data_head_mac(head_mac_key, &chain.scope, &hf.fname, &bytes)?;
            ensure!(
                seen_ops.insert(body.operation().to_owned()),
                "WPS ordinary data pack duplicate head operation nonce"
            );

            for obj_ref in body.objects() {
                let live_obj = obj_by_id
                    .get(&obj_ref.id)
                    .copied()
                    .context("WPS data pack head references absent object in object_folder")?;
                ensure!(
                    live_obj.groupid == chain.group_id
                        && live_obj.parentid == chain.object_folder.id
                        && live_obj.fver == obj_ref.version
                        && live_obj.fname == obj_ref.name
                        && u64::try_from(live_obj.fsize).ok() == Some(obj_ref.bytes)
                        && live_obj.fsha.len() == 40
                        && live_obj.fsha.eq_ignore_ascii_case(&obj_ref.sha1),
                    "WPS data pack object live listing differs from authenticated head reference"
                );
                // Corroborate leaf version via GET-only metadata endpoint once per referenced object.
                if corroborated_leaf_ids.insert(live_obj.id) {
                    let meta = owner.corroborate_existing_file_metadata_v2(live_obj)?;
                    ensure!(
                        meta.group_id == chain.group_id
                            && meta.file_id == live_obj.id
                            && meta.version == obj_ref.version,
                        "WPS data pack object leaf version drifted during census"
                    );
                }
                if let Some(prior) = verified_payloads.get(&obj_ref.id) {
                    ensure!(
                        prior == obj_ref,
                        "WPS data pack immutable payload revision changed across heads"
                    );
                } else {
                    verified_payloads.insert(obj_ref.id, obj_ref.clone());
                }
                if let Some(prior_id) =
                    payload_names.insert(obj_ref.name.to_lowercase(), obj_ref.id)
                {
                    ensure!(
                        prior_id == obj_ref.id,
                        "WPS data pack immutable payload name alias"
                    );
                }
            }

            let head_ref = ObjectRef {
                group: chain.group_id,
                parent: chain.head_folder.id,
                id: hf.id,
                version: hf.fver,
                name: hf.fname.clone(),
                bytes: bytes.len() as u64,
                blake3: digest.clone(),
                sha1: hf.fsha.to_ascii_lowercase(),
            };
            ensure!(
                map.insert(digest, (head_ref, body)).is_none(),
                "WPS ordinary data pack duplicate authenticated head digest"
            );
        }

        ensure!(
            seen_head_ids
                .iter()
                .all(|id| !verified_payloads.contains_key(id)),
            "WPS data pack head and payload ID alias"
        );
        rounds.push(map);
    }

    ensure!(
        rounds[0] == rounds[1],
        "WPS ordinary data pack head census drifted between round 1 and round 2; HOLD"
    );
    let heads = &rounds[0];

    if let Some(anchor) = prior_anchor {
        ensure!(
            heads
                .get(&anchor.digest)
                .is_some_and(|(href, _)| href == &anchor.reference),
            "WPS retained data pack head anchor missing or replaced (rollback/tamper); HOLD"
        );
    }

    if heads.is_empty() {
        return Ok(DataHeadCensus::Empty);
    }

    let mut non_tips = BTreeSet::new();
    for (_, body) in heads.values() {
        if let Some(parent) = body.parent_head() {
            let (_, p_body) = heads
                .get(parent)
                .context("WPS data pack head chain missing parent head; HOLD")?;
            ensure!(
                p_body.generation().checked_add(1) == Some(body.generation()),
                "WPS data pack head generation drift; HOLD"
            );
            non_tips.insert(parent.to_owned());
        } else {
            ensure!(
                body.generation() == 1,
                "WPS data pack genesis head must have generation 1"
            );
        }
    }

    let tips: Vec<String> = heads
        .keys()
        .filter(|d| !non_tips.contains(*d))
        .cloned()
        .collect();
    ensure!(!tips.is_empty(), "WPS data pack append graph cyclic/invalid");
    if tips.len() > 1 {
        return Ok(DataHeadCensus::ConcurrentTipsHold {
            tips,
            head_receipts: all_head_receipts,
        });
    }

    let tip_digest = tips[0].clone();
    let mut cursor = tip_digest.as_str();
    let mut reached_anchor = prior_anchor.is_none();
    let mut visited = BTreeSet::new();
    let mut packs = BTreeMap::new();
    while visited.insert(cursor.to_owned()) {
        if prior_anchor.is_some_and(|a| a.digest == cursor) {
            reached_anchor = true;
        }
        let (_, body) = heads
            .get(cursor)
            .context("WPS data pack tip ancestry chain incomplete")?;
        for obj in body.objects() {
            if obj.name == format!("pack-{}.pack", obj.blake3) {
                if let Some(existing) = packs.get(&obj.blake3) {
                    ensure!(existing == obj, "WPS data pack immutable pack descriptor conflict");
                } else {
                    packs.insert(obj.blake3.clone(), obj.clone());
                }
            }
        }
        match body.parent_head() {
            Some(parent) => cursor = parent,
            None => break,
        }
    }
    ensure!(
        reached_anchor,
        "WPS retained data pack anchor not in observed tip ancestry; HOLD"
    );

    let (tip_head_ref, tip_body) = &heads[&tip_digest];
    let manifest_prefix = format!("manifest-g{}-", tip_body.generation());
    let mut manifests = tip_body.objects().iter().filter(|o| {
        o.name.starts_with(&manifest_prefix) && o.name.ends_with(".manifest")
    });
    let manifest_ref = manifests
        .next()
        .cloned()
        .context("WPS data pack tip missing sealed manifest reference")?;
    ensure!(
        manifests.next().is_none(),
        "WPS data pack tip contains ambiguous manifest references"
    );
    ensure!(
        manifest_ref.bytes > 0 && manifest_ref.bytes <= MAX_MANIFEST_RANGE_BYTES,
        "WPS data pack sealed manifest exceeds bounded strict 206 read cap"
    );

    Ok(DataHeadCensus::SingleTip(ObservedDataTip {
        generation: tip_body.generation(),
        head_digest: tip_digest,
        head_ref: tip_head_ref.clone(),
        packs,
        manifest_ref,
        head_receipts: all_head_receipts,
    }))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct RangeKey {
    pack_id: String,
    offset: u64,
    len: u64,
}

/// Shared `immutable_pack::PackStore` implementation for ordinary WPS Data Packs
/// (`Domain::Data` ONLY).
///
/// - Enforces strict HTTP `206 Partial Content`, exact `Content-Range`,
///   `Content-Length`, BLAKE3 digest verification, and bounded single-member
///   range `<= max_range_bytes` (default and hard max `4 MiB`).
/// - Rejects `Domain::Preview`, full-pack downloads, and all write/CAS methods
///   (`verified_range_and_conditional_commit() == false`).
pub struct WpsOrdinaryDataPackStore {
    owner: FreshCodecReadOnlyOwnerV2,
    approval_mode: StorageApprovalMode,
    binding: WpsSelectedFolderBinding,
    chain: VerifiedDataPackFolderChain,
    tip: ObservedDataTip,
    max_range_bytes: u64,
    authorized_ranges: Mutex<BTreeMap<RangeKey, String>>,
    telemetry: Mutex<WpsDataPackTelemetry>,
}

/// Scoped guard that binds a single authenticated Data member range for the
/// duration of a `read_bound_data_record` / `read_selected_packed_data` call
/// and removes it on drop.
struct AuthorizedRangeGuard<'a> {
    store: &'a WpsOrdinaryDataPackStore,
    key: RangeKey,
}

impl Drop for AuthorizedRangeGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.store.authorized_ranges.lock() {
            guard.remove(&self.key);
        }
    }
}

/// Decoded single member hydrated directly into an owned temporary file via
/// `cloudsync_transfer_io::file::Writer` with zero whole-source secondary copies
/// and zero redundant re-hashing (reuses the BLAKE3 digest verified inside
/// `immutable_pack::read_bound_data_record`).
pub struct HydratedPackedDataFile {
    pub file: tempfile::NamedTempFile,
    pub size: u64,
    pub blake3_hash: String,
    pub stored_size: u64,
    pub codec_tag: &'static str,
}

impl WpsOrdinaryDataPackStore {
    /// Open a read-only ordinary WPS Data Pack store against production WPS
    /// signed storage, verifying account identity, exact folder chain + folder
    /// versions, and two-round append-only head census.
    pub(crate) fn open(
        owner: FreshCodecReadOnlyOwnerV2,
        binding: WpsSelectedFolderBinding,
        head_mac_key: &[u8; 32],
        prior_anchor: Option<&KnownAnchor>,
        max_range_bytes: u64,
        approval_ttl: Duration,
    ) -> Result<Self> {
        Self::open_with_mode(
            owner,
            StorageApprovalMode::Production { ttl: approval_ttl },
            binding,
            head_mac_key,
            prior_anchor,
            max_range_bytes,
        )
    }

    /// Open a read-only ordinary WPS Data Pack store against an owned IPv4
    /// `127.0.0.1` loopback fixture listener (feature `owned-wps-loopback-fixture`).
    #[cfg(feature = "owned-wps-loopback-fixture")]
    pub(crate) fn open_owned_loopback_fixture(
        owner: FreshCodecReadOnlyOwnerV2,
        listener: Arc<std::net::TcpListener>,
        binding: WpsSelectedFolderBinding,
        head_mac_key: &[u8; 32],
        prior_anchor: Option<&KnownAnchor>,
        max_range_bytes: u64,
        approval_ttl: Duration,
    ) -> Result<Self> {
        Self::open_with_mode(
            owner,
            StorageApprovalMode::OwnedLoopbackFixture {
                listener,
                ttl: approval_ttl,
            },
            binding,
            head_mac_key,
            prior_anchor,
            max_range_bytes,
        )
    }

    /// Observe two-round append-only heads without requiring a single tip
    /// (useful to inspect `Empty` vs `ConcurrentTipsHold` vs `SingleTip`).
    #[cfg(feature = "owned-wps-loopback-fixture")]
    pub(crate) fn observe_census_owned_loopback_fixture(
        owner: &FreshCodecReadOnlyOwnerV2,
        listener: Arc<std::net::TcpListener>,
        binding: &WpsSelectedFolderBinding,
        head_mac_key: &[u8; 32],
        prior_anchor: Option<&KnownAnchor>,
        approval_ttl: Duration,
    ) -> Result<(VerifiedDataPackFolderChain, DataHeadCensus)> {
        let chain = verify_exact_data_pack_folder_chain(owner, binding)?;
        let census = observe_data_heads_two_rounds(
            owner,
            &StorageApprovalMode::OwnedLoopbackFixture {
                listener,
                ttl: approval_ttl,
            },
            binding,
            &chain,
            head_mac_key,
            prior_anchor,
        )?;
        Ok((chain, census))
    }

    fn open_with_mode(
        owner: FreshCodecReadOnlyOwnerV2,
        approval_mode: StorageApprovalMode,
        binding: WpsSelectedFolderBinding,
        head_mac_key: &[u8; 32],
        prior_anchor: Option<&KnownAnchor>,
        max_range_bytes: u64,
    ) -> Result<Self> {
        ensure!(
            max_range_bytes > 0 && max_range_bytes <= MAX_ALLOWED_MEMBER_RANGE_BYTES,
            "WPS ordinary data pack member range cap must be in 1..={} bytes",
            MAX_ALLOWED_MEMBER_RANGE_BYTES
        );
        let chain = verify_exact_data_pack_folder_chain(&owner, &binding)?;
        let census = observe_data_heads_two_rounds(
            &owner,
            &approval_mode,
            &binding,
            &chain,
            head_mac_key,
            prior_anchor,
        )?;
        let tip = match census {
            DataHeadCensus::SingleTip(tip) => tip,
            DataHeadCensus::Empty => {
                bail!("WPS ordinary data pack head namespace is empty; no committed Data tip")
            }
            DataHeadCensus::ConcurrentTipsHold { tips, .. } => {
                bail!(
                    "WPS ordinary data pack HOLD: {} competing concurrent tips observed ({}); refusing heuristic winner election",
                    tips.len(),
                    tips.join(", ")
                )
            }
        };
        let mut telemetry = WpsDataPackTelemetry::default();
        telemetry.head_206_requests = tip.head_receipts.len() as u64;
        telemetry.receipts.extend(tip.head_receipts.iter().cloned());
        Ok(Self {
            owner,
            approval_mode,
            binding,
            chain,
            tip,
            max_range_bytes,
            authorized_ranges: Mutex::new(BTreeMap::new()),
            telemetry: Mutex::new(telemetry),
        })
    }

    pub fn binding(&self) -> &WpsSelectedFolderBinding {
        &self.binding
    }

    pub fn folder_chain(&self) -> &VerifiedDataPackFolderChain {
        &self.chain
    }

    pub fn tip_generation(&self) -> u64 {
        self.tip.generation
    }

    pub fn tip_head_digest(&self) -> &str {
        &self.tip.head_digest
    }

    pub fn tip_sealed_manifest_digest(&self) -> &str {
        &self.tip.manifest_ref.blake3
    }

    #[allow(dead_code)]
    pub(crate) fn tip_known_anchor(&self) -> KnownAnchor {
        KnownAnchor {
            digest: self.tip.head_digest.clone(),
            reference: self.tip.head_ref.clone(),
        }
    }

    pub fn max_range_bytes(&self) -> u64 {
        self.max_range_bytes
    }

    pub fn telemetry(&self) -> WpsDataPackTelemetry {
        self.telemetry
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Re-verify live authenticated owner account identity before/during/after
    /// a bound Data record read.
    pub fn verify_owner_live(&self) -> Result<()> {
        let login = self.owner.authenticate_readonly_v2()?;
        self.binding.verify_login(&login)?;
        Ok(())
    }

    /// Load and authenticate the tip generation's `Domain::Data` manifest via
    /// the shared [`immutable_pack::load_manifest`] helper.
    pub fn load_tip_manifest(&self, codec: &impl RecordCodec) -> Result<Manifest> {
        self.verify_owner_live()?;
        let manifest = immutable_pack::load_manifest(
            self,
            &self.binding.binding_id,
            self.tip.generation,
            codec,
        )?;
        ensure!(
            manifest.packs.values().all(|p| p.domain == Domain::Data)
                && manifest
                    .entries
                    .iter()
                    .all(|(k, e)| k.starts_with("data:") && e.identity.domain == Domain::Data),
            "WPS ordinary data pack manifest contains non-Data domain items"
        );
        Ok(manifest)
    }

    fn authorize_single_data_member(
        &self,
        entry: &Entry,
        pack: &PackInfo,
    ) -> Result<AuthorizedRangeGuard<'_>> {
        ensure!(
            entry.identity.domain == Domain::Data
                && pack.domain == Domain::Data
                && pack.class.domain == Domain::Data,
            "WPS ordinary data pack rejects Domain::Preview or non-Data member"
        );
        ensure!(
            entry.identity.binding_id == self.binding.binding_id
                && pack.class.binding_id == self.binding.binding_id
                && entry.pack_id == pack.id,
            "WPS ordinary data pack member/binding mismatch"
        );
        ensure!(
            entry.stored_len > 0
                && entry.stored_len <= self.max_range_bytes
                && entry.stored_len <= MAX_ALLOWED_MEMBER_RANGE_BYTES,
            "WPS ordinary data pack single-member range {} exceeds cap {}",
            entry.stored_len,
            self.max_range_bytes
        );
        ensure!(
            entry
                .offset
                .checked_add(entry.stored_len)
                .is_some_and(|end| end <= pack.payload_len && pack.payload_len < pack.len)
                && !(entry.offset == 0 && entry.stored_len == pack.len),
            "WPS ordinary data pack member range invalid or would read full pack"
        );
        ensure!(
            lower_hex(&entry.stored_digest, 64),
            "WPS ordinary data pack member stored_digest invalid"
        );
        let obj = self
            .tip
            .packs
            .get(&pack.id)
            .context("WPS ordinary data pack not present in authenticated tip ancestry")?;
        ensure!(
            obj.group == self.chain.group_id
                && obj.parent == self.chain.object_folder.id
                && obj.bytes == pack.len,
            "WPS ordinary data pack object descriptor mismatch"
        );
        let key = RangeKey {
            pack_id: pack.id.clone(),
            offset: entry.offset,
            len: entry.stored_len,
        };
        let mut guard = self
            .authorized_ranges
            .lock()
            .map_err(|_| anyhow!("WPS ordinary data pack range lock poisoned"))?;
        guard.insert(key.clone(), entry.stored_digest.clone());
        Ok(AuthorizedRangeGuard { store: self, key })
    }

    /// Read and authenticate one exact `Domain::Data` member using the shared
    /// [`immutable_pack::read_bound_data_record`] function. Never reads other
    /// pack members or the full pack, never calls `remote_preview_pack`.
    pub fn read_bound_data_member(
        &self,
        codec: &impl RecordCodec,
        entry: &Entry,
        pack: &PackInfo,
        sealed_manifest_digest: &str,
        fence: impl Fn() -> Result<()>,
    ) -> Result<Vec<u8>> {
        let _range_guard = self.authorize_single_data_member(entry, pack)?;
        immutable_pack::read_bound_data_record(
            self,
            &self.binding.binding_id,
            self.tip.generation,
            sealed_manifest_digest,
            entry,
            pack,
            codec,
            || {
                self.verify_owner_live()?;
                fence()
            },
        )
    }

    /// Read one exact catalog-selected `Domain::Data` member via the shared
    /// [`managed_packed_catalog_successor::read_selected_packed_data`] path.
    /// The managed catalog exists only on Windows.
    #[cfg(windows)]
    #[allow(dead_code)]
    pub(crate) fn read_selected_packed_member(
        &self,
        catalog_owner: &impl PackedCatalogReadOwner,
        codec: &impl RecordCodec,
        expected_repo: &str,
        expected_catalog_generation: u64,
        expected_path: &str,
        expected_logical_id: &str,
    ) -> Result<Vec<u8>> {
        self.verify_owner_live()?;
        let observed = catalog_owner
            .current_selected()?
            .context("no authenticated packed catalog owner for WPS ordinary data pack")?;
        // Extract entry & pack from the authenticated observation to authorize
        // ONLY this single member range before invoking read_selected_packed_data.
        let wire = serde_json::to_value(&observed.anchor)?;
        let entry: Entry = serde_json::from_value(wire["entry"].clone())?;
        let pack: PackInfo = serde_json::from_value(wire["pack"].clone())?;
        let _range_guard = self.authorize_single_data_member(&entry, &pack)?;
        let bytes = managed_packed_catalog_successor::read_selected_packed_data(
            catalog_owner,
            self,
            codec,
            expected_repo,
            &self.binding.binding_id,
            expected_catalog_generation,
            expected_path,
            expected_logical_id,
        )?;
        self.verify_owner_live()?;
        Ok(bytes)
    }

    /// Hydrate one exact `Domain::Data` member directly into a single owned
    /// temporary file in `work` via `cloudsync_transfer_io::file::Writer`
    /// (zero full-pack downloads, zero whole-source secondary copies, and zero
    /// redundant BLAKE3 hashing because `read_bound_data_record` already proved
    /// `plain_digest`).
    pub fn hydrate_bound_data_member_to_file(
        &self,
        codec: &impl RecordCodec,
        entry: &Entry,
        pack: &PackInfo,
        sealed_manifest_digest: &str,
        work: &Path,
        fence: impl Fn() -> Result<()>,
    ) -> Result<HydratedPackedDataFile> {
        let codec_tag = codec_tag_for_data_identity(&entry.identity)?;
        let plain =
            self.read_bound_data_member(codec, entry, pack, sealed_manifest_digest, fence)?;
        ensure!(
            plain.len() as u64 == entry.identity.plain_len,
            "WPS hydrated data member length differs from authenticated identity"
        );
        let mut file = tempfile::NamedTempFile::new_in(work)?;
        {
            let mut writer = cloudsync_transfer_io::file::Writer::new(file.as_file(), 0)?;
            writer.write_all(&plain)?;
            writer.flush()?;
        }
        file.as_file().sync_all()?;
        use std::io::Seek;
        file.rewind()?;
        Ok(HydratedPackedDataFile {
            file,
            size: entry.identity.plain_len,
            blake3_hash: entry.identity.plain_digest.clone(),
            stored_size: entry.stored_len,
            codec_tag,
        })
    }

    fn strict_read_object_range(
        &self,
        obj: &ObjectRef,
        offset: u64,
        len: u64,
        expected_blake3: &str,
        is_manifest: bool,
    ) -> Result<Vec<u8>> {
        let len_usize = usize::try_from(len).context("WPS range length overflows usize")?;
        let cap = if is_manifest {
            MAX_MANIFEST_RANGE_BYTES
        } else {
            self.max_range_bytes
        };
        ensure!(
            len > 0 && len <= cap && len <= MAX_ALLOWED_MEMBER_RANGE_BYTES,
            "WPS strict 206 range length {} exceeds cap {}",
            len,
            cap
        );
        if !is_manifest {
            ensure!(
                !(offset == 0 && len == obj.bytes),
                "WPS ordinary data pack refuses full-pack download"
            );
        }
        let expected = ExpectedRawObjectV2 {
            userid: self.chain.login.userid,
            companyid: self.chain.login.companyid,
            is_company_account: self.chain.login.is_company_account,
            group: obj.group,
            parent: obj.parent,
            file: obj.id,
            version: obj.version,
            name: obj.name.clone(),
            stored_bytes: obj.bytes,
            stored_sha1: obj.sha1.to_ascii_lowercase(),
        };
        let grant = StrictRawRangeGrantV2::new(expected, offset, len_usize, expected_blake3)?;
        let approval = self
            .approval_mode
            .resolve(&self.owner, obj.group, obj.id)?;
        let (bytes, receipt) = self
            .owner
            .read_strict_raw_range_observed_v2(&grant, &approval)?;
        ensure!(
            receipt.status == 206
                && receipt.offset == offset
                && receipt.len == len_usize
                && bytes.len() == len_usize,
            "WPS strict 206 receipt mismatch"
        );
        if let Ok(mut tel) = self.telemetry.lock() {
            if is_manifest {
                tel.manifest_206_requests += 1;
            } else {
                tel.member_206_requests += 1;
                tel.max_member_range_bytes_requested =
                    tel.max_member_range_bytes_requested.max(len);
                tel.total_member_bytes_read += len;
            }
            tel.receipts.push(receipt);
        }
        Ok(bytes)
    }
}

impl PackStore for WpsOrdinaryDataPackStore {
    /// Honest CAS boundary: ordinary WPS lacks proven server-side atomic CAS.
    fn verified_range_and_conditional_commit(&self) -> bool {
        false
    }

    fn permits(&self, binding_id: &str, directory_id: &str) -> bool {
        binding_id == self.binding.binding_id && lower_hex(directory_id, 64)
    }

    fn permits_selected_record_v1(&self, entry: &Entry, pack: &PackInfo) -> bool {
        entry.identity.domain == Domain::Data
            && pack.domain == Domain::Data
            && pack.class.domain == Domain::Data
            && entry.identity.binding_id == self.binding.binding_id
            && pack.class.binding_id == self.binding.binding_id
            && entry.pack_id == pack.id
            && entry.stored_len > 0
            && entry.stored_len <= self.max_range_bytes
            && entry
                .offset
                .checked_add(entry.stored_len)
                .is_some_and(|end| end <= pack.payload_len && pack.payload_len < pack.len)
            && !(entry.offset == 0 && entry.stored_len == pack.len)
            && self.tip.packs.get(&pack.id).is_some_and(|obj| {
                obj.group == self.chain.group_id
                    && obj.parent == self.chain.object_folder.id
                    && obj.bytes == pack.len
            })
            && self.authorized_ranges.lock().is_ok_and(|g| {
                g.get(&RangeKey {
                    pack_id: pack.id.clone(),
                    offset: entry.offset,
                    len: entry.stored_len,
                })
                .is_some_and(|digest| digest == &entry.stored_digest)
            })
    }

    fn permits_binding(&self, binding_id: &str) -> bool {
        binding_id == self.binding.binding_id
    }

    /// Single-member Data reads use authenticated manifests and bounded ranges,
    /// never pack-wide index rebuilds.
    fn may_rebuild_index(&self, _class: &PackClass) -> bool {
        false
    }

    fn create_immutable(&self, _p: &PackInfo, _source: &Path) -> Result<()> {
        require_ordinary_writer_qualified()
    }

    fn create_immutable_stage(&self, _stage: &immutable_pack::Stage) -> Result<()> {
        require_ordinary_writer_qualified()
    }

    fn read_range(&self, p: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
        ensure!(
            p.domain == Domain::Data && p.class.domain == Domain::Data,
            "WPS ordinary data pack strictly rejects Domain::Preview"
        );
        ensure!(
            p.class.binding_id == self.binding.binding_id,
            "WPS ordinary data pack binding mismatch"
        );
        ensure!(
            len > 0 && len <= self.max_range_bytes && len <= MAX_ALLOWED_MEMBER_RANGE_BYTES,
            "WPS ordinary data pack range {} exceeds bounded member cap {}",
            len,
            self.max_range_bytes
        );
        ensure!(
            offset
                .checked_add(len)
                .is_some_and(|end| end <= p.payload_len && p.payload_len < p.len)
                && !(offset == 0 && len == p.len),
            "WPS ordinary data pack refuses full-pack or out-of-payload range"
        );
        let obj = self
            .tip
            .packs
            .get(&p.id)
            .context("WPS ordinary data pack object absent from authenticated tip")?;
        ensure!(
            obj.group == self.chain.group_id
                && obj.parent == self.chain.object_folder.id
                && obj.bytes == p.len,
            "WPS ordinary data pack object metadata mismatch"
        );
        let expected_digest = {
            let guard = self
                .authorized_ranges
                .lock()
                .map_err(|_| anyhow!("WPS ordinary data pack range lock poisoned"))?;
            guard
                .get(&RangeKey {
                    pack_id: p.id.clone(),
                    offset,
                    len,
                })
                .cloned()
                .context("WPS ordinary data pack range not authorized by authenticated Data member")?
        };
        self.strict_read_object_range(obj, offset, len, &expected_digest, false)
    }

    fn publish_manifest(&self, _expected: u64, _sealed: &[u8]) -> Result<()> {
        require_ordinary_writer_qualified()
    }

    fn read_manifest(&self, generation: u64) -> Result<Vec<u8>> {
        ensure!(
            generation > 0 && generation == self.tip.generation,
            "WPS ordinary data pack unknown or mismatched manifest generation {} (tip is {})",
            generation,
            self.tip.generation
        );
        let mref = &self.tip.manifest_ref;
        self.strict_read_object_range(mref, 0, mref.bytes, &mref.blake3, true)
    }
}

#[cfg(all(test, feature = "owned-wps-loopback-fixture"))]
mod tests {
    use super::*;
    use crate::immutable_pack::{GroupMode, PackBuilder, Placement};
    #[cfg(windows)]
    use crate::local_managed_repository::packed_catalog_successor::{
        PackedDataAnchorSuccessor, SelectedPackedCatalogObservation,
    };
    use crate::repository_key_codec::DataPackKeySuite;
    use protocol_digest::{Digest, Sha1};
    #[cfg(windows)]
    use std::cell::{Cell, RefCell};
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    const MIB: usize = 1024 * 1024;
    const FIXTURE_COOKIE: &str = "wps_sid=synthetic-owned-data-pack-loopback";

    fn sha1_hex(bytes: &[u8]) -> String {
        ::hex::encode(Sha1::digest(bytes))
    }

    #[derive(Clone)]
    struct FixtureFolder {
        id: i64,
        group_id: i64,
        parent_id: i64,
        version: i64,
        name: String,
        deleted: bool,
    }

    #[derive(Clone)]
    struct FixtureFile {
        id: i64,
        group_id: i64,
        parent_id: i64,
        version: i64,
        name: String,
        deleted: bool,
        bytes: Arc<Vec<u8>>,
        sha1: String,
        blake3: String,
    }

    #[derive(Clone, Debug)]
    struct StorageAccessRecord {
        file_id: i64,
        range_header: Option<String>,
        had_cookie: bool,
        served_status: u16,
        served_bytes: usize,
        object_total_bytes: usize,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum StorageFault {
        None,
        Return200FullObject,
        TruncatedShortRange,
        WrongContentRange,
        CorruptLastByte,
    }

    struct LoopbackState {
        userid: i64,
        companyid: i64,
        is_company_account: bool,
        folders: BTreeMap<i64, FixtureFolder>,
        files: BTreeMap<i64, FixtureFile>,
        storage_fault: StorageFault,
        /// Optional hook: inject an extra head on the Nth listing of head_folder.
        head_list_calls: usize,
        inject_head_on_list_call: Option<(usize, FixtureFile)>,
        /// Optional leaf version override on `/api/v5/files/{id}/metadata`.
        metadata_version_override: BTreeMap<i64, i64>,
        storage_log: Vec<StorageAccessRecord>,
    }

    struct OwnedWpsDataPackFixtureServer {
        listener: Arc<TcpListener>,
        state: Arc<Mutex<LoopbackState>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl OwnedWpsDataPackFixtureServer {
        fn start(
            userid: i64,
            companyid: i64,
            group_id: i64,
            selected_folder_id: i64,
            pack_root_id: i64,
            head_folder_id: i64,
            object_folder_id: i64,
        ) -> Result<Self> {
            let listener = Arc::new(TcpListener::bind("127.0.0.1:0")?);
            let addr = listener.local_addr()?;
            let origin = format!("http://{addr}");
            listener.set_nonblocking(true)?;

            let mut folders = BTreeMap::new();
            folders.insert(
                selected_folder_id,
                FixtureFolder {
                    id: selected_folder_id,
                    group_id,
                    parent_id: 0,
                    version: 1,
                    name: "SelectedRoot".into(),
                    deleted: false,
                },
            );
            folders.insert(
                pack_root_id,
                FixtureFolder {
                    id: pack_root_id,
                    group_id,
                    parent_id: selected_folder_id,
                    version: 2,
                    name: DATA_PACK_ROOT_DIR_NAME.into(),
                    deleted: false,
                },
            );
            folders.insert(
                head_folder_id,
                FixtureFolder {
                    id: head_folder_id,
                    group_id,
                    parent_id: pack_root_id,
                    version: 3,
                    name: DATA_PACK_HEADS_DIR_NAME.into(),
                    deleted: false,
                },
            );
            folders.insert(
                object_folder_id,
                FixtureFolder {
                    id: object_folder_id,
                    group_id,
                    parent_id: pack_root_id,
                    version: 4,
                    name: DATA_PACK_OBJECTS_DIR_NAME.into(),
                    deleted: false,
                },
            );

            let state = Arc::new(Mutex::new(LoopbackState {
                userid,
                companyid,
                is_company_account: companyid > 0,
                folders,
                files: BTreeMap::new(),
                storage_fault: StorageFault::None,
                head_list_calls: 0,
                inject_head_on_list_call: None,
                metadata_version_override: BTreeMap::new(),
                storage_log: Vec::new(),
            }));
            let stop = Arc::new(AtomicBool::new(false));

            let srv_listener = listener.clone();
            let srv_state = state.clone();
            let srv_stop = stop.clone();
            let srv_origin = origin.clone();
            let handle = std::thread::spawn(move || {
                while !srv_stop.load(Ordering::Relaxed) {
                    match srv_listener.accept() {
                        Ok((mut sock, _)) => {
                            let _ = handle_http_connection(
                                &mut sock,
                                &srv_state,
                                &srv_origin,
                                head_folder_id,
                            );
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(_) => break,
                    }
                }
            });

            Ok(Self {
                listener,
                state,
                stop,
                handle: Some(handle),
            })
        }

        fn put_file(
            &self,
            id: i64,
            group_id: i64,
            parent_id: i64,
            version: i64,
            name: String,
            bytes: Vec<u8>,
        ) -> ObjectRef {
            let sha1 = sha1_hex(&bytes);
            let blake3 = blake3_hex(&bytes);
            let len = bytes.len() as u64;
            let file = FixtureFile {
                id,
                group_id,
                parent_id,
                version,
                name: name.clone(),
                deleted: false,
                bytes: Arc::new(bytes),
                sha1: sha1.clone(),
                blake3: blake3.clone(),
            };
            self.state.lock().unwrap().files.insert(id, file);
            ObjectRef {
                group: group_id,
                parent: parent_id,
                id,
                version,
                name,
                bytes: len,
                blake3,
                sha1,
            }
        }

        fn new_client_owner(&self) -> Result<FreshCodecReadOnlyOwnerV2> {
            FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(&self.listener, FIXTURE_COOKIE)
        }

        fn storage_log(&self) -> Vec<StorageAccessRecord> {
            self.state.lock().unwrap().storage_log.clone()
        }

        fn clear_storage_log(&self) {
            self.state.lock().unwrap().storage_log.clear();
        }
    }

    impl Drop for OwnedWpsDataPackFixtureServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            let _ = std::net::TcpStream::connect(self.listener.local_addr().unwrap());
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn write_http_response(
        sock: &mut std::net::TcpStream,
        status_line: &str,
        extra_headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<()> {
        write!(sock, "HTTP/1.1 {status_line}\r\n")?;
        for (k, v) in extra_headers {
            write!(sock, "{k}: {v}\r\n")?;
        }
        write!(
            sock,
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )?;
        sock.write_all(body)?;
        sock.flush()?;
        Ok(())
    }

    fn handle_http_connection(
        sock: &mut std::net::TcpStream,
        state: &Arc<Mutex<LoopbackState>>,
        origin: &str,
        head_folder_id: i64,
    ) -> Result<()> {
        // On Windows the accepted connection inherits the mode of the listener.
        sock.set_nonblocking(false)?;
        sock.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut reader = BufReader::new(sock.try_clone()?);
        let mut req_line = String::new();
        if reader.read_line(&mut req_line)? == 0 {
            return Ok(());
        }
        let mut parts = req_line.split_ascii_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");
        let mut cookie_ok = false;
        let mut had_cookie = false;
        let mut range_header: Option<String> = None;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line)?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if kl == "cookie" {
                    had_cookie = true;
                    cookie_ok = val.contains(FIXTURE_COOKIE);
                } else if kl == "range" {
                    range_header = Some(val.to_owned());
                }
            }
        }
        if method != "GET" {
            let body = b"{\"result\":\"error\"}";
            return write_http_response(
                sock,
                "405 Method Not Allowed",
                &[("Content-Type", "application/json".into())],
                body,
            );
        }

        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        if let Some(id_str) = path.strip_prefix("/storage/") {
            let file_id: i64 = id_str.parse().unwrap_or(0);
            let mut st = state.lock().unwrap();
            let fault = st.storage_fault;
            let Some(file) = st.files.get(&file_id).cloned() else {
                let body = b"not found";
                return write_http_response(sock, "404 Not Found", &[], body);
            };
            let total = file.bytes.len();
            if fault == StorageFault::Return200FullObject {
                st.storage_log.push(StorageAccessRecord {
                    file_id,
                    range_header: range_header.clone(),
                    had_cookie,
                    served_status: 200,
                    served_bytes: total,
                    object_total_bytes: total,
                });
                return write_http_response(
                    sock,
                    "200 OK",
                    &[("Content-Type", "application/octet-stream".into())],
                    &file.bytes,
                );
            }
            let Some(rng) = range_header.as_deref().and_then(|r| r.strip_prefix("bytes=")) else {
                let body = b"range required";
                return write_http_response(sock, "400 Bad Request", &[], body);
            };
            let Some((s, e)) = rng.split_once('-') else {
                let body = b"bad range";
                return write_http_response(sock, "400 Bad Request", &[], body);
            };
            let start: usize = s.parse().unwrap_or(usize::MAX);
            let end: usize = e.parse().unwrap_or(usize::MAX);
            if start > end || end >= total {
                let body = b"range not satisfiable";
                return write_http_response(sock, "416 Range Not Satisfiable", &[], body);
            }
            let mut slice = file.bytes[start..=end].to_vec();
            let content_range = match fault {
                StorageFault::WrongContentRange => {
                    format!("bytes {}-{}/{}", start, end, total + 1)
                }
                _ => format!("bytes {start}-{end}/{total}"),
            };
            if fault == StorageFault::TruncatedShortRange && slice.len() > 1 {
                slice.pop();
            }
            if fault == StorageFault::CorruptLastByte && !slice.is_empty() {
                let last = slice.len() - 1;
                slice[last] ^= 0xFF;
            }
            st.storage_log.push(StorageAccessRecord {
                file_id,
                range_header,
                had_cookie,
                served_status: 206,
                served_bytes: slice.len(),
                object_total_bytes: total,
            });
            return write_http_response(
                sock,
                "206 Partial Content",
                &[
                    ("Content-Type", "application/octet-stream".into()),
                    ("Content-Range", content_range),
                ],
                &slice,
            );
        }

        if !cookie_ok {
            let body = b"{\"result\":\"unauthorized\"}";
            return write_http_response(
                sock,
                "401 Unauthorized",
                &[("Content-Type", "application/json".into())],
                body,
            );
        }

        let mut st = state.lock().unwrap();
        if path == "/api/v3/islogin" {
            let body = serde_json::json!({
                "result": "ok",
                "userid": st.userid,
                "companyid": st.companyid,
                "is_company_account": st.is_company_account,
            })
            .to_string();
            return write_http_response(
                sock,
                "200 OK",
                &[("Content-Type", "application/json".into())],
                body.as_bytes(),
            );
        }

        if let Some(rest) = path.strip_prefix("/api/v5/files/") {
            if let Some(id_str) = rest.strip_suffix("/metadata") {
                let id: i64 = id_str.parse().unwrap_or(0);
                if let Some(folder) = st.folders.get(&id) {
                    let body = serde_json::json!({
                        "result": "ok",
                        "fileinfo": {
                            "id": folder.id,
                            "groupid": folder.group_id,
                            "parentid": folder.parent_id,
                            "fver": folder.version,
                            "fname": folder.name,
                            "ftype": "folder",
                            "deleted": folder.deleted,
                        }
                    })
                    .to_string();
                    return write_http_response(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        body.as_bytes(),
                    );
                }
                if let Some(file) = st.files.get(&id) {
                    let fver = st
                        .metadata_version_override
                        .get(&id)
                        .copied()
                        .unwrap_or(file.version);
                    let body = serde_json::json!({
                        "result": "ok",
                        "fileinfo": {
                            "id": file.id,
                            "groupid": file.group_id,
                            "parentid": file.parent_id,
                            "fver": fver,
                            "fname": file.name,
                            "ftype": "file",
                            "deleted": file.deleted,
                            "fsize": file.bytes.len() as u64,
                            "fsha": file.sha1,
                            "mtime": 1_766_900_000i64,
                        }
                    })
                    .to_string();
                    return write_http_response(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        body.as_bytes(),
                    );
                }
            }
        }

        if let Some(rest) = path.strip_prefix("/api/v5/groups/") {
            if let Some((group_str, tail)) = rest.split_once('/') {
                let group_id: i64 = group_str.parse().unwrap_or(0);
                if tail == "files" {
                    let mut parent_id = 0i64;
                    let mut offset = 0usize;
                    let mut count = 200usize;
                    for kv in query.split('&') {
                        if let Some((k, v)) = kv.split_once('=') {
                            match k {
                                "parentid" => parent_id = v.parse().unwrap_or(0),
                                "offset" => offset = v.parse().unwrap_or(0),
                                "count" => count = v.parse().unwrap_or(200),
                                _ => {}
                            }
                        }
                    }
                    if parent_id == head_folder_id && offset == 0 {
                        st.head_list_calls += 1;
                        let call = st.head_list_calls;
                        if let Some((trigger, injected)) = st.inject_head_on_list_call.clone() {
                            if call == trigger {
                                st.files.insert(injected.id, injected);
                            }
                        }
                    }
                    let mut items: Vec<Value> = Vec::new();
                    for f in st.folders.values() {
                        if f.parent_id == parent_id {
                            items.push(serde_json::json!({
                                "id": f.id,
                                "groupid": f.group_id,
                                "parentid": f.parent_id,
                                "fver": f.version,
                                "fname": f.name,
                                "ftype": "folder",
                                "fsize": 0,
                                "fsha": "",
                                "mtime": 1_766_900_000i64,
                                "deleted": f.deleted,
                            }));
                        }
                    }
                    for f in st.files.values() {
                        if f.parent_id == parent_id {
                            items.push(serde_json::json!({
                                "id": f.id,
                                "groupid": f.group_id,
                                "parentid": f.parent_id,
                                "fver": f.version,
                                "fname": f.name,
                                "ftype": "file",
                                "fsize": f.bytes.len() as u64,
                                "fsha": f.sha1,
                                "mtime": 1_766_900_000i64,
                                "deleted": f.deleted,
                            }));
                        }
                    }
                    let end = (offset + count).min(items.len());
                    let page = if offset < items.len() {
                        &items[offset..end]
                    } else {
                        &[]
                    };
                    let next_offset: i64 = if end < items.len() { end as i64 } else { -1 };
                    let _ = group_id;
                    let body = serde_json::json!({
                        "result": "ok",
                        "next_offset": next_offset,
                        "files": page,
                    })
                    .to_string();
                    return write_http_response(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        body.as_bytes(),
                    );
                }
                if let Some(rest_f) = tail.strip_prefix("files/") {
                    if let Some(id_str) = rest_f.strip_suffix("/download") {
                        let file_id: i64 = id_str.parse().unwrap_or(0);
                        if let Some(file) = st.files.get(&file_id) {
                            let body = serde_json::json!({
                                "result": "ok",
                                "url": format!("{origin}/storage/{file_id}"),
                                "groupid": file.group_id,
                                "id": file.id,
                                "parentid": file.parent_id,
                                "fver": file.version,
                                "fsize": file.bytes.len() as u64,
                                "fsha": file.sha1,
                                "fname": file.name,
                                "ftype": "file",
                                "deleted": file.deleted,
                            })
                            .to_string();
                            return write_http_response(
                                sock,
                                "200 OK",
                                &[("Content-Type", "application/json".into())],
                                body.as_bytes(),
                            );
                        }
                    }
                }
            }
        }

        let body = b"{\"result\":\"not_found\"}";
        write_http_response(
            sock,
            "404 Not Found",
            &[("Content-Type", "application/json".into())],
            body,
        )
    }

    #[cfg(windows)]
    struct FixtureCatalogOwner {
        observed: RefCell<Option<SelectedPackedCatalogObservation>>,
        calls: Cell<usize>,
        retire_after: Cell<Option<usize>>,
    }

    #[cfg(windows)]
    impl PackedCatalogReadOwner for FixtureCatalogOwner {
        fn current_selected(&self) -> Result<Option<SelectedPackedCatalogObservation>> {
            let n = self.calls.get() + 1;
            self.calls.set(n);
            if self.retire_after.get().is_some_and(|limit| n >= limit) {
                return Ok(None);
            }
            Ok(self.observed.borrow().clone())
        }
    }

    fn make_synthetic_file_bytes(idx: usize, len: usize, compressible: bool) -> Vec<u8> {
        let mut out = vec![0u8; len];
        if compressible {
            // Deterministic per-file patterned payload (unique per idx, compresses quickly).
            let tag = format!("CS-WPS-DATA-PACK-MEMBER-{idx:06}-");
            let tag_bytes = tag.as_bytes();
            let mut pos = 0;
            while pos < len {
                let take = tag_bytes.len().min(len - pos);
                out[pos..pos + take].copy_from_slice(&tag_bytes[..take]);
                pos += take;
            }
        } else {
            // Deterministic high-entropy payload using BLAKE3 XOF (incompressible).
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"CS-WPS-DATA-PACK-ENTROPY-");
            hasher.update(&(idx as u64).to_le_bytes());
            hasher.finalize_xof().fill(&mut out);
        }
        out
    }

    fn flatten_memory_pack(pack: &immutable_pack::MemoryPack) -> Vec<u8> {
        let mut wire = Vec::with_capacity(pack.info().len as usize);
        for part in pack.parts() {
            wire.extend_from_slice(part);
        }
        wire
    }

    #[test]
    fn wps_ordinary_data_pack_512mib_corpus_two_clients_shared_preprocessors_and_strict_206_telemetry(
    ) -> Result<()> {
        let group_id = 701;
        let selected_folder_id = 1001;
        let pack_root_id = 1002;
        let head_folder_id = 1003;
        let object_folder_id = 1004;
        let server = OwnedWpsDataPackFixtureServer::start(
            9001,
            0,
            group_id,
            selected_folder_id,
            pack_root_id,
            head_folder_id,
            object_folder_id,
        )?;

        let repo_binding = Binding::new("wps-ordinary", "owner-9001", "folder-701-1001")
            .map_err(|_| anyhow!("binding"))?;
        let binding_id = repository_key_codec::pack_binding(&repo_binding)?;
        let params = PublicParameters {
            scheme: 1,
            salt: [0x5A; 32],
            key_version: 1,
        };
        let master = "synthetic-wps-ordinary-data-pack-master-key-v1";
        let codec = DataPackKeySuite::new(master, &params, &repo_binding, true)?;
        let head_mac_key = derive_data_head_mac_key(master, &params, &repo_binding)?;
        let folder_binding = WpsSelectedFolderBinding {
            expected_userid: 9001,
            expected_companyid: 0,
            expected_is_company_account: false,
            group_id,
            selected_folder_id,
            binding_id: binding_id.clone(),
        };

        // Shared WorkspaceTransforms policy exercising ALL preprocessor combinations:
        // - Raw/Plaintext (root default: Off, encrypt=false)
        // - Zstd + Clear (dir "ZstdClear")
        // - Gzip + Encrypted (dir "GzipCrypt")
        // - Zstd + Encrypted (dir "ZstdCrypt")
        // - Raw + Encrypted (dir "RawCrypt", plus incompressible payload)
        let rules_json = serde_json::to_string(&vec![
            wps365_sdk::transform::TransformPathRuleV2 {
                kind: wps365_sdk::transform::TransformRuleKindV2::Directory,
                path: "ZstdClear".into(),
                patch: wps365_sdk::transform::TransformRulePatchV2 {
                    encrypt: Some(false),
                    compress: Some(CompressModeV2::Zstd),
                },
            },
            wps365_sdk::transform::TransformPathRuleV2 {
                kind: wps365_sdk::transform::TransformRuleKindV2::Directory,
                path: "GzipCrypt".into(),
                patch: wps365_sdk::transform::TransformRulePatchV2 {
                    encrypt: Some(true),
                    compress: Some(CompressModeV2::Gzip),
                },
            },
            wps365_sdk::transform::TransformPathRuleV2 {
                kind: wps365_sdk::transform::TransformRuleKindV2::Directory,
                path: "ZstdCrypt".into(),
                patch: wps365_sdk::transform::TransformRulePatchV2 {
                    encrypt: Some(true),
                    compress: Some(CompressModeV2::Zstd),
                },
            },
            wps365_sdk::transform::TransformPathRuleV2 {
                kind: wps365_sdk::transform::TransformRuleKindV2::Directory,
                path: "RawCrypt".into(),
                patch: wps365_sdk::transform::TransformRulePatchV2 {
                    encrypt: Some(true),
                    compress: Some(CompressModeV2::Off),
                },
            },
        ])?;
        let mut opts = BTreeMap::new();
        opts.insert("transform_encrypt".into(), "false".into());
        opts.insert("transform_compress".into(), "off".into());
        opts.insert("transform_compress_level".into(), "1".into());
        opts.insert("transform_rules".into(), rules_json);
        opts.insert(
            "transform_crypt_password".into(),
            "synthetic-shared-transform-pw".into(),
        );
        let transforms = WorkspaceTransforms::from_config(&opts, &BTreeMap::new())?
            .context("shared WorkspaceTransforms must activate")?;

        let scope = HeadScope {
            binding: binding_id.clone(),
            namespace: Namespace::Data,
            group: group_id,
            root: pack_root_id,
            head_folder: head_folder_id,
            object_folder: object_folder_id,
        };

        // Build >= 512 MiB (544 MiB exact) logical small-file corpus across 2 generations
        // WITHOUT holding 512 MiB in RAM at once: each 1 MiB logical buffer is encoded
        // immediately via shared preprocessors and dropped before the next file.
        // Generation 1: 16 MiB Plaintext Raw + 260 MiB Zstd Clear = 276 MiB logical.
        // Generation 2: 132 MiB Gzip Encrypted + 132 MiB Zstd Encrypted + 4 MiB Raw Encrypted = 268 MiB logical.
        // Total logical corpus = 544 MiB (570,425,344 bytes >= 512 MiB).
        let mut next_obj_id = 5000i64;
        let mut alloc_id = || {
            let id = next_obj_id;
            next_obj_id += 1;
            id
        };

        let mut logical_total_bytes = 0u64;
        let mut sampled_members: Vec<(String, String, usize, bool, Format, bool)> = Vec::new();
        let mut all_entries: BTreeMap<String, Entry> = BTreeMap::new();
        let mut all_packs: BTreeMap<String, PackInfo> = BTreeMap::new();

        let parent_hint = blake3_hex(b"selected-root-parent");
        let build_group = |dir_name: &str,
                           count: usize,
                           base_idx: usize,
                           compressible: bool,
                           logical_total: &mut u64|
         -> Result<(Vec<immutable_pack::MemoryPack>, Vec<Entry>)> {
            let dir_id = blake3_hex(format!("dir:{dir_name}").as_bytes());
            let mut records = Vec::with_capacity(count);
            for i in 0..count {
                let idx = base_idx + i;
                let rel = if dir_name.is_empty() {
                    format!("raw-{idx:04}.bin")
                } else {
                    format!("{dir_name}/file-{idx:04}.bin")
                };
                let (format, encrypted, level) =
                    pack_recipe_from_shared_transforms(&transforms, &rel)?;
                let key_version = if encrypted { Some(1) } else { None };
                let plain = make_synthetic_file_bytes(idx, MIB, compressible);
                *logical_total += plain.len() as u64;
                let logical_id = blake3_hex(rel.as_bytes());
                let rec = immutable_pack::prepare_scoped_at_level(
                    logical_id,
                    None,
                    1,
                    1,
                    binding_id.clone(),
                    dir_id.clone(),
                    Placement {
                        parent_id: parent_hint.clone(),
                        temperature: 1,
                    },
                    Domain::Data,
                    format,
                    encrypted,
                    key_version,
                    &plain,
                    &codec,
                    if format == Format::Raw { 6 } else { level.min(1).max(1) },
                )?;
                records.push(rec);
            }
            immutable_pack::PackBuilder::build_owned_data_parts(
                immutable_pack::DEFAULT_DATA_TARGET,
                records,
                GroupMode::Directory,
                &codec,
            )
        };

        // --- Generation 1: Plaintext Raw (16 MiB) + Zstd Clear (260 MiB) ---
        let mut gen1_objects = Vec::new();
        for (dir_name, count, base_idx, compressible, expected_fmt, expected_enc) in [
            ("", 16usize, 0usize, false, Format::Raw, false),
            ("ZstdClear", 260, 100, true, Format::Zstd, false),
        ] {
            let (packs, entries) = build_group(
                dir_name,
                count,
                base_idx,
                compressible,
                &mut logical_total_bytes,
            )?;
            for p in packs {
                let wire = flatten_memory_pack(&p);
                let name = format!("pack-{}.pack", p.info().id);
                let oref = server.put_file(alloc_id(), group_id, object_folder_id, 1, name, wire);
                gen1_objects.push(oref);
                all_packs.insert(p.info().id.clone(), p.info().clone());
            }
            for e in entries {
                all_entries.insert(format!("data:{}", e.identity.logical_id), e);
            }
            let sample_rel = if dir_name.is_empty() {
                format!("raw-{base_idx:04}.bin")
            } else {
                format!("{dir_name}/file-{base_idx:04}.bin")
            };
            sampled_members.push((
                sample_rel.clone(),
                blake3_hex(sample_rel.as_bytes()),
                base_idx,
                compressible,
                expected_fmt,
                expected_enc,
            ));
        }

        let manifest_g1 = Manifest {
            generation: 1,
            binding_id: binding_id.clone(),
            entries: all_entries.clone(),
            packs: all_packs.clone(),
            tombstones: BTreeMap::new(),
        };
        let sealed_g1 = codec.seal_manifest(&manifest_g1)?;
        let g1_mref = server.put_file(
            alloc_id(),
            group_id,
            object_folder_id,
            1,
            format!("manifest-g1-{}.manifest", &blake3_hex(&sealed_g1)[..24]),
            sealed_g1,
        );
        gen1_objects.push(g1_mref);
        let head1_body =
            HeadBody::proposal(scope.clone(), &"11".repeat(16), 1, None, gen1_objects)?;
        let head1_name = head1_body.proposed_name();
        let head1_wire = append_only_heads::seal_proposal(&head_mac_key, head1_body)?;
        let head1_ref = server.put_file(
            alloc_id(),
            group_id,
            head_folder_id,
            1,
            head1_name,
            head1_wire,
        );

        // --- Generation 2: Gzip+Crypt (132 MiB) + Zstd+Crypt (132 MiB) + Raw+Crypt (4 MiB) ---
        let mut gen2_objects = Vec::new();
        for (dir_name, count, base_idx, compressible, expected_fmt, expected_enc) in [
            ("GzipCrypt", 132usize, 1000usize, true, Format::Gzip, true),
            ("ZstdCrypt", 132, 2000, true, Format::Zstd, true),
            ("RawCrypt", 4, 3000, false, Format::Raw, true),
        ] {
            let (packs, entries) = build_group(
                dir_name,
                count,
                base_idx,
                compressible,
                &mut logical_total_bytes,
            )?;
            for p in packs {
                let wire = flatten_memory_pack(&p);
                let name = format!("pack-{}.pack", p.info().id);
                let oref = server.put_file(alloc_id(), group_id, object_folder_id, 1, name, wire);
                gen2_objects.push(oref);
                all_packs.insert(p.info().id.clone(), p.info().clone());
            }
            for e in entries {
                all_entries.insert(format!("data:{}", e.identity.logical_id), e);
            }
            let sample_rel = format!("{dir_name}/file-{base_idx:04}.bin");
            sampled_members.push((
                sample_rel.clone(),
                blake3_hex(sample_rel.as_bytes()),
                base_idx,
                compressible,
                expected_fmt,
                expected_enc,
            ));
        }

        assert!(
            logical_total_bytes >= 512 * MIB as u64,
            "corpus logical bytes {} must be >= 512 MiB",
            logical_total_bytes
        );
        assert_eq!(logical_total_bytes, 544 * MIB as u64);

        let manifest_g2 = Manifest {
            generation: 2,
            binding_id: binding_id.clone(),
            entries: all_entries,
            packs: all_packs,
            tombstones: BTreeMap::new(),
        };
        let sealed_g2 = codec.seal_manifest(&manifest_g2)?;
        let sealed_g2_digest = blake3_hex(&sealed_g2);
        let g2_mref = server.put_file(
            alloc_id(),
            group_id,
            object_folder_id,
            1,
            format!("manifest-g2-{}.manifest", &sealed_g2_digest[..24]),
            sealed_g2,
        );
        gen2_objects.push(g2_mref);
        let head2_body = HeadBody::proposal(
            scope,
            &"22".repeat(16),
            2,
            Some(head1_ref.blake3.clone()),
            gen2_objects,
        )?;
        let head2_name = head2_body.proposed_name();
        let head2_wire = append_only_heads::seal_proposal(&head_mac_key, head2_body)?;
        let _head2_ref = server.put_file(
            alloc_id(),
            group_id,
            head_folder_id,
            1,
            head2_name,
            head2_wire,
        );

        // --- Two independent clients sharing the same owner ---
        let client_a = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            server.new_client_owner()?,
            server.listener.clone(),
            folder_binding.clone(),
            &head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;
        let client_b = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            server.new_client_owner()?,
            server.listener.clone(),
            folder_binding,
            &head_mac_key,
            Some(&client_a.tip_known_anchor()),
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;

        assert_eq!(client_a.tip_generation(), 2);
        assert_eq!(client_b.tip_generation(), 2);
        assert_eq!(client_a.tip_sealed_manifest_digest(), sealed_g2_digest);
        assert_eq!(client_b.tip_sealed_manifest_digest(), sealed_g2_digest);
        assert!(!client_a.verified_range_and_conditional_commit());

        let loaded_a = client_a.load_tip_manifest(&codec)?;
        let loaded_b = client_b.load_tip_manifest(&codec)?;
        assert_eq!(loaded_a, loaded_b);
        assert_eq!(
            loaded_a
                .entries
                .values()
                .map(|e| e.identity.plain_len)
                .sum::<u64>(),
            544 * MIB as u64
        );

        // Clear storage log before member reads so we inspect exact single-member HTTP 206 behavior.
        server.clear_storage_log();
        let work = tempfile::tempdir()?;
        let repo_id = blake3_hex(b"ordinary-wps-repo-id");

        for (rel, logical_id, idx, compressible, expected_fmt, expected_enc) in &sampled_members {
            let entry = loaded_a
                .entries
                .get(&format!("data:{logical_id}"))
                .context("sampled entry missing")?;
            let pack = loaded_a
                .packs
                .get(&entry.pack_id)
                .context("sampled pack missing")?;
            assert_eq!(entry.identity.format, *expected_fmt);
            assert_eq!(entry.identity.encrypted, *expected_enc);
            let expected_plain = make_synthetic_file_bytes(*idx, MIB, *compressible);

            // Client A reads via shared `immutable_pack::read_bound_data_record`
            let got_a = client_a.read_bound_data_member(
                &codec,
                entry,
                pack,
                &sealed_g2_digest,
                || Ok(()),
            )?;
            assert_eq!(got_a, expected_plain);

            // Client A also reads via shared `managed_packed_catalog_successor::read_selected_packed_data`
            #[cfg(windows)]
            {
                let anchor = PackedDataAnchorSuccessor::candidate(
                    repo_id.clone(),
                    blake3_hex(b"proposal"),
                    rel.clone(),
                    1,
                    2,
                    sealed_g2_digest.clone(),
                    entry.clone(),
                    pack.clone(),
                )?;
                let cat_owner = FixtureCatalogOwner {
                    observed: RefCell::new(Some(SelectedPackedCatalogObservation {
                        catalog_generation: 1,
                        catalog_seal_digest: blake3_hex(b"cat-seal"),
                        baseline_seal_digest: blake3_hex(b"base-seal"),
                        owner_incarnation: blake3_hex(b"owner-inc"),
                        live_path: rel.clone(),
                        anchor,
                    })),
                    calls: Cell::new(0),
                    retire_after: Cell::new(None),
                };
                let got_selected = client_a.read_selected_packed_member(
                    &cat_owner,
                    &codec,
                    &repo_id,
                    1,
                    rel,
                    logical_id,
                )?;
                assert_eq!(got_selected, expected_plain);
            }

            // Client B independently hydrates to an owned file (zero whole-source copy, zero full-pack download)
            let hydrated = client_b.hydrate_bound_data_member_to_file(
                &codec,
                entry,
                pack,
                &sealed_g2_digest,
                work.path(),
                || Ok(()),
            )?;
            assert_eq!(hydrated.size, MIB as u64);
            assert_eq!(hydrated.blake3_hash, entry.identity.plain_digest);
            assert_eq!(
                hydrated.codec_tag,
                codec_tag_for_data_identity(&entry.identity)?
            );
            let hydrated_bytes = std::fs::read(hydrated.file.path())?;
            assert_eq!(hydrated_bytes, expected_plain);
        }

        // Verify strict telemetry on BOTH clients and server HTTP log:
        let tel_a = client_a.telemetry();
        let tel_b = client_b.telemetry();
        let reads_a = if cfg!(windows) { 2 } else { 1 };
        assert_eq!(tel_a.member_206_requests, (sampled_members.len() * reads_a) as u64);
        assert_eq!(tel_b.member_206_requests, sampled_members.len() as u64);
        assert!(tel_a.max_member_range_bytes_requested > 0);
        assert!(tel_a.max_member_range_bytes_requested <= DEFAULT_MAX_MEMBER_RANGE_BYTES);
        assert!(tel_b.max_member_range_bytes_requested > 0);
        assert!(tel_b.max_member_range_bytes_requested <= DEFAULT_MAX_MEMBER_RANGE_BYTES);
        assert_eq!(tel_a.full_pack_downloads, 0);
        assert_eq!(tel_b.full_pack_downloads, 0);
        assert_eq!(tel_a.whole_source_secondary_copies, 0);
        assert_eq!(tel_b.whole_source_secondary_copies, 0);

        let pack_file_ids: BTreeSet<i64> = client_a.tip.packs.values().map(|o| o.id).collect();
        let server_log = server.storage_log();
        assert!(!server_log.is_empty());
        for rec in &server_log {
            assert_eq!(rec.served_status, 206, "every storage request must be HTTP 206");
            assert!(!rec.had_cookie, "storage requests must never carry WPS cookies");
            assert!(rec.range_header.is_some(), "every storage request must send Range");
            if pack_file_ids.contains(&rec.file_id) {
                assert!(
                    rec.served_bytes as u64 <= DEFAULT_MAX_MEMBER_RANGE_BYTES,
                    "single-member read exceeded 4 MiB cap"
                );
                assert!(
                    rec.served_bytes < rec.object_total_bytes,
                    "full-pack download detected on pack file {}",
                    rec.file_id
                );
            }
        }
        Ok(())
    }

    struct MiniFixture {
        server: OwnedWpsDataPackFixtureServer,
        binding: WpsSelectedFolderBinding,
        scope: HeadScope,
        codec: DataPackKeySuite,
        head_mac_key: [u8; 32],
        manifest: Manifest,
        sealed_manifest_digest: String,
        entry: Entry,
        pack: PackInfo,
        head_ref: ObjectRef,
        pack_ref: ObjectRef,
        manifest_ref: ObjectRef,
        plain: Vec<u8>,
    }

    fn setup_mini_fixture() -> Result<MiniFixture> {
        let group_id = 702;
        let selected_folder_id = 2001;
        let pack_root_id = 2002;
        let head_folder_id = 2003;
        let object_folder_id = 2004;
        let server = OwnedWpsDataPackFixtureServer::start(
            9002,
            0,
            group_id,
            selected_folder_id,
            pack_root_id,
            head_folder_id,
            object_folder_id,
        )?;
        let repo_binding = Binding::new("wps-ordinary", "owner-9002", "folder-702-2001")
            .map_err(|_| anyhow!("binding"))?;
        let binding_id = repository_key_codec::pack_binding(&repo_binding)?;
        let params = PublicParameters {
            scheme: 1,
            salt: [0x33; 32],
            key_version: 1,
        };
        let master = "synthetic-mini-wps-data-pack-master";
        let codec = DataPackKeySuite::new(master, &params, &repo_binding, true)?;
        let head_mac_key = derive_data_head_mac_key(master, &params, &repo_binding)?;
        let binding = WpsSelectedFolderBinding {
            expected_userid: 9002,
            expected_companyid: 0,
            expected_is_company_account: false,
            group_id,
            selected_folder_id,
            binding_id: binding_id.clone(),
        };
        let scope = HeadScope {
            binding: binding_id.clone(),
            namespace: Namespace::Data,
            group: group_id,
            root: pack_root_id,
            head_folder: head_folder_id,
            object_folder: object_folder_id,
        };
        let plain = make_synthetic_file_bytes(1, 128 * 1024, false);
        let sibling = make_synthetic_file_bytes(2, 64 * 1024, false);
        let dir_id = blake3_hex(b"dir-mini");
        let parent_id = blake3_hex(b"parent-mini");
        let logical_id = blake3_hex(b"Docs/item.bin");
        let rec1 = immutable_pack::prepare_scoped(
            logical_id.clone(),
            blake3_hex(&plain),
            1,
            1,
            binding_id.clone(),
            dir_id.clone(),
            Placement {
                parent_id: parent_id.clone(),
                temperature: 1,
            },
            Domain::Data,
            Format::Raw,
            true,
            Some(1),
            &plain,
            &codec,
        )?;
        let rec2 = immutable_pack::prepare_scoped(
            blake3_hex(b"Docs/sibling.bin"),
            blake3_hex(&sibling),
            1,
            1,
            binding_id.clone(),
            dir_id,
            Placement {
                parent_id,
                temperature: 1,
            },
            Domain::Data,
            Format::Raw,
            false,
            None,
            &sibling,
            &codec,
        )?;
        let (packs, entries) = PackBuilder::build_owned_data_parts(
            immutable_pack::DEFAULT_DATA_TARGET,
            vec![rec1],
            GroupMode::Directory,
            &codec,
        )?;
        let (packs2, entries2) = PackBuilder::build_owned_data_parts(
            immutable_pack::DEFAULT_DATA_TARGET,
            vec![rec2],
            GroupMode::Directory,
            &codec,
        )?;
        let p1 = &packs[0];
        let p2 = &packs2[0];
        let pack_ref = server.put_file(
            6001,
            group_id,
            object_folder_id,
            1,
            format!("pack-{}.pack", p1.info().id),
            flatten_memory_pack(p1),
        );
        let pack_ref2 = server.put_file(
            6002,
            group_id,
            object_folder_id,
            1,
            format!("pack-{}.pack", p2.info().id),
            flatten_memory_pack(p2),
        );
        let entry = entries[0].clone();
        let manifest = Manifest {
            generation: 1,
            binding_id,
            entries: BTreeMap::from([
                (format!("data:{logical_id}"), entry.clone()),
                (
                    format!("data:{}", entries2[0].identity.logical_id),
                    entries2[0].clone(),
                ),
            ]),
            packs: BTreeMap::from([
                (p1.info().id.clone(), p1.info().clone()),
                (p2.info().id.clone(), p2.info().clone()),
            ]),
            tombstones: BTreeMap::new(),
        };
        let sealed = codec.seal_manifest(&manifest)?;
        let sealed_manifest_digest = blake3_hex(&sealed);
        let manifest_ref = server.put_file(
            6003,
            group_id,
            object_folder_id,
            1,
            format!("manifest-g1-{}.manifest", &sealed_manifest_digest[..24]),
            sealed,
        );
        let head_body = HeadBody::proposal(
            scope.clone(),
            &"aa".repeat(16),
            1,
            None,
            vec![pack_ref.clone(), pack_ref2, manifest_ref.clone()],
        )?;
        let head_name = head_body.proposed_name();
        let head_wire = append_only_heads::seal_proposal(&head_mac_key, head_body)?;
        let head_ref = server.put_file(6004, group_id, head_folder_id, 1, head_name, head_wire);

        Ok(MiniFixture {
            server,
            binding,
            scope,
            codec,
            head_mac_key,
            manifest,
            sealed_manifest_digest,
            entry,
            pack: p1.info().clone(),
            head_ref,
            pack_ref,
            manifest_ref,
            plain,
        })
    }

    #[test]
    fn wps_data_pack_rejects_domain_preview_and_holds_writer_and_gc() -> Result<()> {
        let fx = setup_mini_fixture()?;
        let store = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;

        // Writer / CAS / GC gates MUST all fail closed with explicit HOLD.
        assert!(!store.verified_range_and_conditional_commit());
        let caps = ordinary_data_pack_capabilities();
        assert!(caps.experimental && caps.domain_data_only && caps.read_qualified && caps.hydrate_qualified);
        assert!(!caps.writer_qualified && !caps.atomic_provider_cas && !caps.physical_gc_qualified);
        assert!(require_ordinary_writer_qualified().is_err());
        assert!(require_ordinary_gc_qualified().is_err());
        assert!(store.create_immutable(&fx.pack, Path::new("unused")).is_err());
        assert!(store.publish_manifest(1, b"sealed").is_err());
        assert!(!store.may_rebuild_index(&fx.pack.class));

        // Domain::Preview MUST be strictly rejected on every entry point.
        let mut preview_entry = fx.entry.clone();
        preview_entry.identity.domain = Domain::Preview;
        let mut preview_pack = fx.pack.clone();
        preview_pack.domain = Domain::Preview;
        preview_pack.class.domain = Domain::Preview;
        assert!(!store.permits_selected_record_v1(&preview_entry, &preview_pack));
        assert!(store.read_range(&preview_pack, preview_entry.offset, preview_entry.stored_len).is_err());
        assert!(store
            .read_bound_data_member(
                &fx.codec,
                &preview_entry,
                &preview_pack,
                &fx.sealed_manifest_digest,
                || Ok(())
            )
            .is_err());
        let work = tempfile::tempdir()?;
        assert!(store
            .hydrate_bound_data_member_to_file(
                &fx.codec,
                &preview_entry,
                &preview_pack,
                &fx.sealed_manifest_digest,
                work.path(),
                || Ok(())
            )
            .is_err());

        // A Namespace::Preview head placed in heads/ MUST also be strictly rejected!
        let preview_scope = HeadScope {
            namespace: Namespace::Preview,
            ..fx.scope.clone()
        };
        let p_head = HeadBody::proposal(
            preview_scope,
            &"bb".repeat(16),
            2,
            Some(fx.head_ref.blake3.clone()),
            vec![fx.manifest_ref.clone()],
        )?;
        let p_name = p_head.proposed_name();
        let p_wire = append_only_heads::seal_proposal(&fx.head_mac_key, p_head)?;
        fx.server
            .put_file(6999, fx.binding.group_id, fx.scope.head_folder, 1, p_name, p_wire);
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding,
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn wps_data_pack_rejects_http_200_short_range_corrupt_and_oversized_range() -> Result<()> {
        let fx = setup_mini_fixture()?;

        // Reject invalid cap > 4 MiB or 0.
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            MAX_ALLOWED_MEMBER_RANGE_BYTES + 1,
            Duration::from_secs(60),
        )
        .is_err());

        // Cap below member stored_len (64 KiB cap vs ~128 KiB member) rejects BEFORE HTTP GET!
        let capped = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            64 * 1024,
            Duration::from_secs(60),
        )?;
        fx.server.clear_storage_log();
        assert!(capped
            .read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &fx.sealed_manifest_digest,
                || Ok(())
            )
            .is_err());
        assert!(
            fx.server.storage_log().is_empty(),
            "oversized member range must be rejected before issuing HTTP storage GET"
        );

        let store = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding,
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;

        // Baseline read succeeds cleanly.
        assert_eq!(
            store.read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &fx.sealed_manifest_digest,
                || Ok(())
            )?,
            fx.plain
        );

        // Faults: HTTP 200 instead of 206, short range, wrong Content-Range, corrupt byte.
        for fault in [
            StorageFault::Return200FullObject,
            StorageFault::TruncatedShortRange,
            StorageFault::WrongContentRange,
            StorageFault::CorruptLastByte,
        ] {
            fx.server.state.lock().unwrap().storage_fault = fault;
            let res = store.read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &fx.sealed_manifest_digest,
                || Ok(()),
            );
            assert!(res.is_err(), "fault {fault:?} MUST be strictly rejected");
        }
        fx.server.state.lock().unwrap().storage_fault = StorageFault::None;

        // Direct full-pack range call on PackStore::read_range MUST be rejected.
        assert!(store.read_range(&fx.pack, 0, fx.pack.len).is_err());
        Ok(())
    }

    #[test]
    fn wps_data_pack_holds_dual_tip_drift_rollback_and_restart_mid_publish() -> Result<()> {
        let fx = setup_mini_fixture()?;

        // 1. Restart mid-publish: orphan uncommitted pack uploaded in objects/ without head.
        //    Existing tip stays readable cleanly and orphan is NOT treated as committed.
        fx.server.put_file(
            6100,
            fx.binding.group_id,
            fx.scope.object_folder,
            1,
            format!("pack-{}.pack", blake3_hex(b"orphan-uncommitted")),
            b"orphan partial publish bytes".to_vec(),
        );
        let store_after_orphan = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;
        assert_eq!(store_after_orphan.tip_generation(), 1);
        assert_eq!(
            store_after_orphan.read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &fx.sealed_manifest_digest,
                || Ok(())
            )?,
            fx.plain
        );

        // 2. Restart mid-publish where a head was published pointing to a missing manifest object -> HOLD/Err!
        let missing_ref = ObjectRef {
            group: fx.binding.group_id,
            parent: fx.scope.object_folder,
            id: 6998,
            version: 1,
            name: format!("manifest-g2-{}.manifest", &"cc".repeat(12)),
            bytes: 64,
            blake3: blake3_hex(b"missing"),
            sha1: sha1_hex(b"missing"),
        };
        let broken_head = HeadBody::proposal(
            fx.scope.clone(),
            &"cc".repeat(16),
            2,
            Some(fx.head_ref.blake3.clone()),
            vec![missing_ref],
        )?;
        let broken_name = broken_head.proposed_name();
        let broken_wire = append_only_heads::seal_proposal(&fx.head_mac_key, broken_head)?;
        fx.server.put_file(
            6101,
            fx.binding.group_id,
            fx.scope.head_folder,
            1,
            broken_name,
            broken_wire,
        );
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        fx.server.state.lock().unwrap().files.remove(&6101);

        // 3. Concurrency drift between round 1 and round 2 -> strictly rejected!
        let mut m2 = fx.manifest.clone();
        m2.generation = 2;
        let sealed_m2 = fx.codec.seal_manifest(&m2)?;
        let m2_ref = fx.server.put_file(
            6200,
            fx.binding.group_id,
            fx.scope.object_folder,
            1,
            format!("manifest-g2-{}.manifest", &blake3_hex(&sealed_m2)[..24]),
            sealed_m2,
        );
        let head2a = HeadBody::proposal(
            fx.scope.clone(),
            &"2a".repeat(16),
            2,
            Some(fx.head_ref.blake3.clone()),
            vec![m2_ref.clone()],
        )?;
        let head2a_name = head2a.proposed_name();
        let head2a_wire = append_only_heads::seal_proposal(&fx.head_mac_key, head2a)?;
        {
            let mut st = fx.server.state.lock().unwrap();
            st.head_list_calls = 0;
            // Call 1 = folder chain corroboration of head_folder, call 2 = census round 1, call 3 = census round 2.
            st.inject_head_on_list_call = Some((
                3,
                FixtureFile {
                    id: 6201,
                    group_id: fx.binding.group_id,
                    parent_id: fx.scope.head_folder,
                    version: 1,
                    name: head2a_name.clone(),
                    deleted: false,
                    sha1: sha1_hex(&head2a_wire),
                    blake3: blake3_hex(&head2a_wire),
                    bytes: Arc::new(head2a_wire.clone()),
                },
            ));
        }
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        fx.server.state.lock().unwrap().inject_head_on_list_call = None;

        // Now head2a is stable; retain its KnownAnchor, then simulate rollback (delete head2a) -> rejected!
        let store_g2 = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;
        let g2_anchor = store_g2.tip_known_anchor();
        fx.server.state.lock().unwrap().files.remove(&6201);
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            Some(&g2_anchor),
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());

        // 4. Dual concurrent tips (head2a + head2b both extending head1) -> explicit ConcurrentTipsHold!
        fx.server.put_file(
            6201,
            fx.binding.group_id,
            fx.scope.head_folder,
            1,
            head2a_name,
            head2a_wire,
        );
        let head2b = HeadBody::proposal(
            fx.scope.clone(),
            &"2b".repeat(16),
            2,
            Some(fx.head_ref.blake3.clone()),
            vec![m2_ref],
        )?;
        let head2b_name = head2b.proposed_name();
        let head2b_wire = append_only_heads::seal_proposal(&fx.head_mac_key, head2b)?;
        fx.server.put_file(
            6202,
            fx.binding.group_id,
            fx.scope.head_folder,
            1,
            head2b_name,
            head2b_wire,
        );
        let (_, census) = WpsOrdinaryDataPackStore::observe_census_owned_loopback_fixture(
            &fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            &fx.binding,
            &fx.head_mac_key,
            None,
            Duration::from_secs(60),
        )?;
        assert!(matches!(
            census,
            DataHeadCensus::ConcurrentTipsHold { tips, .. } if tips.len() == 2
        ));
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding,
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        Ok(())
    }

    #[test]
    fn wps_data_pack_rejects_foreign_owner_foreign_object_and_unknown_tip_or_version() -> Result<()>
    {
        let fx = setup_mini_fixture()?;

        // 1. Foreign owner account -> rejected!
        let mut wrong_owner_binding = fx.binding.clone();
        wrong_owner_binding.expected_userid = 99999;
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            wrong_owner_binding,
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());

        // 2. Foreign entry in heads/ folder -> rejected!
        fx.server.put_file(
            6500,
            fx.binding.group_id,
            fx.scope.head_folder,
            1,
            "stray-foreign.txt".into(),
            b"foreign".to_vec(),
        );
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        fx.server.state.lock().unwrap().files.remove(&6500);

        // 3. Leaf version drift on pack object -> rejected during census!
        fx.server
            .state
            .lock()
            .unwrap()
            .metadata_version_override
            .insert(fx.pack_ref.id, fx.pack_ref.version + 1);
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        fx.server
            .state
            .lock()
            .unwrap()
            .metadata_version_override
            .clear();

        // 4. Case-insensitive duplicate subfolder alias in selected root -> rejected!
        fx.server.state.lock().unwrap().folders.insert(
            2999,
            FixtureFolder {
                id: 2999,
                group_id: fx.binding.group_id,
                parent_id: fx.binding.selected_folder_id,
                version: 1,
                name: DATA_PACK_ROOT_DIR_NAME.to_uppercase(),
                deleted: false,
            },
        );
        assert!(WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding.clone(),
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )
        .is_err());
        fx.server.state.lock().unwrap().folders.remove(&2999);

        // 5. Unknown manifest generation / tampered sealed_manifest_digest / mid-read retired owner -> rejected!
        let store = WpsOrdinaryDataPackStore::open_owned_loopback_fixture(
            fx.server.new_client_owner()?,
            fx.server.listener.clone(),
            fx.binding,
            &fx.head_mac_key,
            None,
            DEFAULT_MAX_MEMBER_RANGE_BYTES,
            Duration::from_secs(60),
        )?;
        assert!(store.read_manifest(99).is_err());
        assert!(store
            .read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &blake3_hex(b"wrong-sealed-manifest-digest"),
                || Ok(())
            )
            .is_err());
        assert!(store
            .read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &fx.sealed_manifest_digest,
                || bail!("owner retired mid-read")
            )
            .is_err());

        // Mid-read account switch on server -> rejected by final live-owner fence!
        fx.server.state.lock().unwrap().userid = 77777;
        assert!(store
            .read_bound_data_member(
                &fx.codec,
                &fx.entry,
                &fx.pack,
                &fx.sealed_manifest_digest,
                || Ok(())
            )
            .is_err());
        Ok(())
    }
}
