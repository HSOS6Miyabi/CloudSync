//! Three-layer hybrid cross-device policy sync & sticky auto-detection contracts.
//!
//! Layer 1: zero-cloud-file auto-detection of self-describing formats
//!          (`RCLONE\0\0`, `CSCOMP\0\x01`, chunk layouts, default `.clsy`).
//! Layer 2: per-directory minimal policy file (`_cloudsync-policy_.txt`,
//!          no leading dot and `.txt` extension for broad backend compatibility).
//! Layer 3: optional workspace-level remote meta file at a user-chosen writable
//!          relative path (e.g. `personal/_cloudsync-workspace_.txt`).
//!
//! This module is pure protocol/policy logic with no network, SQLite, or UI I/O.
use std::collections::BTreeMap;

use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};

use crate::processor_policy::{Compression, Effective, NameMode, Patch};

pub const DIR_POLICY_FILENAME: &str = "_cloudsync-policy_.txt";
pub const WORKSPACE_META_DEFAULT_FILENAME: &str = "_cloudsync-workspace_.txt";
pub const HYBRID_POLICY_SCHEMA_VERSION: u32 = 1;
pub const HYBRID_POLICY_MIN_READER_VERSION: u32 = 1;
pub const DIR_LIMIT_SAFETY_MARGIN_BYTES: u64 = 4096;

const RCLONE_CRYPT_MAGIC: &[u8; 8] = b"RCLONE\0\0";
const CS_COMP_MAGIC: &[u8; 8] = b"CSCOMP\0\x01";
const CS_COMP_CODEC_GZIP: u8 = 1;
const CS_COMP_CODEC_ZSTD: u8 = 2;

/// Maximum serialized policy file size accepted from remote storage.
pub const MAX_POLICY_FILE_BYTES: usize = 512 * 1024;

/// Returns true if `leaf` names a per-directory CloudSync policy file.
#[inline]
pub fn is_dir_policy_filename(leaf: &str) -> bool {
    leaf.eq_ignore_ascii_case(DIR_POLICY_FILENAME)
}

/// Validates and normalizes a user-configured relative remote meta file path.
///
/// Rejects empty paths, leading/trailing slashes, `.` / `..` segments, drive
/// letters, control characters, and segments longer than 255 UTF-8 bytes.
pub fn validate_remote_meta_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "remote policy meta path cannot be empty");
    ensure!(
        !trimmed.chars().any(|c| c.is_control()),
        "remote policy meta path contains control characters"
    );
    let normalized = trimmed.replace('\\', "/");
    ensure!(
        !normalized.starts_with('/') && !normalized.ends_with('/'),
        "remote policy meta path must be a relative file path without leading or trailing slash"
    );
    ensure!(
        !normalized.contains(':'),
        "remote policy meta path must not contain drive letters or colons"
    );
    let mut segments = Vec::new();
    for seg in normalized.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != "..",
            "remote policy meta path contains an invalid segment"
        );
        ensure!(
            seg.len() <= 255 && seg.encode_utf16().count() <= 255,
            "remote policy meta path segment exceeds 255 characters"
        );
        segments.push(seg);
    }
    ensure!(!segments.is_empty(), "remote policy meta path cannot be empty");
    let joined = segments.join("/");
    ensure!(joined.len() <= 1024, "remote policy meta path too long");
    Ok(joined)
}

/// Normalizes a logical directory path (`""` for workspace root, no leading/trailing `/`).
pub fn normalize_dir_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let trimmed = trimmed.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    for seg in trimmed.split('/') {
        ensure!(
            !seg.is_empty() && seg != "." && seg != ".." && !seg.contains(':'),
            "invalid directory path segment"
        );
    }
    Ok(trimmed.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DetectedChunkKind {
    Rclone,
    OpenList,
}

impl DetectedChunkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rclone => "rclone",
            Self::OpenList => "openlist",
        }
    }

    pub fn from_db_str(s: &str) -> Option<Self> {
        match s {
            "rclone" => Some(Self::Rclone),
            "openlist" => Some(Self::OpenList),
            _ => None,
        }
    }
}

/// Sticky per-file preprocessing attributes learned automatically from wire
/// headers or directory listings and cached in the local index database.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectedFilePreprocessors {
    pub crypt: bool,
    pub compress: Option<Compression>,
    pub chunk_kind: Option<DetectedChunkKind>,
    pub chunk_size: Option<u64>,
    pub clsy_suffix: bool,
}

/// Detects `RCLONE\0\0` and `CSCOMP\0\x01` from already-read stream prefixes.
///
/// For encrypted files, pass the outer wire prefix in `outer_prefix` and the
/// decrypted stream prefix (at least 12 bytes when available) in
/// `inner_after_decrypt`. Zero extra I/O is performed.
pub fn detect_wire_prefix_preprocessors(
    outer_prefix: &[u8],
    inner_after_decrypt: Option<&[u8]>,
) -> (bool, Option<Compression>) {
    let is_crypt = outer_prefix.len() >= 8 && &outer_prefix[..8] == RCLONE_CRYPT_MAGIC;
    let compress_src = if is_crypt {
        inner_after_decrypt
    } else {
        Some(outer_prefix)
    };
    let compress = compress_src.and_then(parse_cscomp_codec);
    (is_crypt, compress)
}

fn parse_cscomp_codec(prefix: &[u8]) -> Option<Compression> {
    if prefix.len() < 12 || &prefix[..8] != CS_COMP_MAGIC {
        return None;
    }
    if prefix[9] != 0 || prefix[10] != 0 || prefix[11] != 0 {
        return None;
    }
    match prefix[8] {
        CS_COMP_CODEC_GZIP => Some(Compression::Gzip),
        CS_COMP_CODEC_ZSTD => Some(Compression::Zstd),
        _ => None,
    }
}

/// Computes the effective chunk size for a file re-upload:
/// `min(directory_upload_limit - 4 KiB, workspace_chunk_size ?? detected_chunk_size)`.
///
/// Returns `None` when neither a chunk preference nor a directory upload limit applies.
pub fn resolve_effective_chunk_size(
    workspace_chunk_size: Option<u64>,
    detected_chunk_size: Option<u64>,
    directory_upload_limit: Option<u64>,
) -> Option<u64> {
    let limit_cap = directory_upload_limit
        .filter(|&lim| lim < i64::MAX as u64)
        .map(|lim| lim.saturating_sub(DIR_LIMIT_SAFETY_MARGIN_BYTES).max(1));
    let preferred = workspace_chunk_size
        .filter(|&v| v > 0)
        .or_else(|| detected_chunk_size.filter(|&v| v > 0));
    match (preferred, limit_cap) {
        (Some(pref), Some(cap)) => Some(pref.min(cap)),
        (Some(pref), None) => Some(pref),
        (None, Some(cap)) => Some(cap),
        (None, None) => None,
    }
}

/// Simplified LWW comparison for low-concurrency cross-device policy files.
pub fn should_adopt_remote(local_rev: u64, local_ts: u64, remote_rev: u64, remote_ts: u64) -> bool {
    if remote_rev != local_rev {
        return remote_rev > local_rev;
    }
    remote_ts > local_ts
}

fn check_schema_gate(
    policy_schema_version: u32,
    min_reader_version: u32,
    required_features: &[String],
    supported_features: &[&str],
) -> Result<()> {
    ensure!(
        policy_schema_version == HYBRID_POLICY_SCHEMA_VERSION,
        "unsupported policy schema version v{policy_schema_version} (supported v{HYBRID_POLICY_SCHEMA_VERSION}); upgrade CloudSync"
    );
    ensure!(
        min_reader_version <= HYBRID_POLICY_MIN_READER_VERSION,
        "policy requires reader version v{min_reader_version} (current v{HYBRID_POLICY_MIN_READER_VERSION}); upgrade CloudSync"
    );
    for feat in required_features {
        ensure!(
            supported_features.contains(&feat.as_str()),
            "policy requires unsupported feature '{feat}'; upgrade CloudSync"
        );
    }
    Ok(())
}

/// Known feature identifiers supported by reader version 1.
pub const SUPPORTED_FEATURES_V1: &[&str] = &[
    "crypt",
    "compress-gzip",
    "compress-zstd",
    "chunk-rclone",
    "chunk-openlist",
    "extension-rules-v1",
    "packing-exp",
    "self-preview",
];

fn patch_is_empty(p: &Patch) -> bool {
    p.content_crypt.is_none()
        && p.name.is_none()
        && p.compress.is_none()
        && p.pack.is_none()
        && p.self_preview.is_none()
}

fn apply_patch(base: &mut Effective, p: Patch) {
    if let Some(v) = p.content_crypt {
        base.content_crypt = v;
    }
    if let Some(v) = p.name {
        base.name = v;
    }
    if let Some(v) = p.compress {
        base.compress = v;
    }
    if let Some(v) = p.pack {
        base.pack = v;
    }
    if let Some(v) = p.self_preview {
        base.self_preview = v;
    }
}

/// Per-directory minimal policy file (`_cloudsync-policy_.txt`).
///
/// `policy_schema_version` is strictly required with NO `serde(default)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirPolicyFileV1 {
    pub policy_schema_version: u32,
    pub min_reader_version: u32,
    pub required_features: Vec<String>,
    pub revision: u64,
    pub updated_at_ms: u64,
    pub writer_device_id: String,
    pub directory_patch: Option<Patch>,
    pub file_overrides: BTreeMap<String, Patch>,
}

impl DirPolicyFileV1 {
    pub fn new(
        revision: u64,
        updated_at_ms: u64,
        writer_device_id: String,
        directory_patch: Option<Patch>,
        file_overrides: BTreeMap<String, Patch>,
    ) -> Self {
        let directory_patch = directory_patch.filter(|p| !patch_is_empty(p));
        let file_overrides = file_overrides
            .into_iter()
            .filter(|(k, v)| !k.trim().is_empty() && !patch_is_empty(v))
            .collect();
        Self {
            policy_schema_version: HYBRID_POLICY_SCHEMA_VERSION,
            min_reader_version: HYBRID_POLICY_MIN_READER_VERSION,
            required_features: Vec::new(),
            revision: revision.max(1),
            updated_at_ms,
            writer_device_id,
            directory_patch,
            file_overrides,
        }
    }

    /// True when this policy file carries no active directory patch or file overrides
    /// and should therefore be removed rather than left as garbage.
    pub fn is_empty(&self) -> bool {
        self.directory_patch.as_ref().is_none_or(patch_is_empty)
            && self.file_overrides.values().all(patch_is_empty)
    }

    pub fn validate(&self) -> Result<()> {
        check_schema_gate(
            self.policy_schema_version,
            self.min_reader_version,
            &self.required_features,
            SUPPORTED_FEATURES_V1,
        )?;
        ensure!(self.revision >= 1, "policy revision must be >= 1");
        ensure!(
            !self.writer_device_id.trim().is_empty() && self.writer_device_id.len() <= 128,
            "invalid writer_device_id"
        );
        for (leaf, patch) in &self.file_overrides {
            ensure!(
                !leaf.is_empty()
                    && !leaf.contains('/')
                    && !leaf.contains('\\')
                    && leaf != "."
                    && leaf != "..",
                "file_overrides key must be a direct child file name"
            );
            ensure!(
                patch.name.is_none(),
                "filename encryption applies recursively to directories only; single-file name override is forbidden"
            );
        }
        Ok(())
    }

    pub fn encode_txt(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = serde_json::to_vec_pretty(self).context("encode _cloudsync-policy_.txt")?;
        out.push(b'\n');
        ensure!(
            out.len() <= MAX_POLICY_FILE_BYTES,
            "serialized directory policy exceeds max size"
        );
        Ok(out)
    }

    pub fn decode_txt(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_POLICY_FILE_BYTES,
            "directory policy file exceeds max size"
        );
        let parsed: Self =
            serde_json::from_slice(raw).context("parse _cloudsync-policy_.txt")?;
        parsed.validate()?;
        Ok(parsed)
    }
}

/// Optional workspace-level configuration file stored at a user-chosen writable
/// remote path (e.g. `personal/_cloudsync-workspace_.txt`).
///
/// Secrets, credentials, local paths, pins, selective sync selections, and
/// connection security options are strictly excluded.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceMetaSyncFileV1 {
    pub policy_schema_version: u32,
    pub min_reader_version: u32,
    pub required_features: Vec<String>,
    pub revision: u64,
    pub updated_at_ms: u64,
    pub writer_device_id: String,
    pub default_effective: Effective,
    pub name_mode: NameMode,
    pub requires_key: bool,
    pub extension_rules_raw: String,
    pub split_enabled: bool,
    pub split_threshold_bytes: Option<u64>,
    pub split_chunk_bytes: Option<u64>,
    pub split_compat_mode: Option<String>,
    pub history_enabled: bool,
    pub history_max_versions: Option<u32>,
    pub history_recent_delete_seconds: u32,
    pub recycle_enabled: Option<bool>,
    pub recycle_delete_delay_seconds: u32,
    pub compression_levels_json: Option<String>,
}

impl WorkspaceMetaSyncFileV1 {
    pub fn validate(&self) -> Result<()> {
        check_schema_gate(
            self.policy_schema_version,
            self.min_reader_version,
            &self.required_features,
            SUPPORTED_FEATURES_V1,
        )?;
        ensure!(self.revision >= 1, "workspace meta revision must be >= 1");
        ensure!(
            !self.writer_device_id.trim().is_empty() && self.writer_device_id.len() <= 128,
            "invalid writer_device_id"
        );
        ensure!(
            self.extension_rules_raw.len() <= 4096,
            "extension_rules_raw exceeds 4096 bytes"
        );
        Ok(())
    }

    pub fn encode_txt(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = serde_json::to_vec_pretty(self).context("encode workspace meta file")?;
        out.push(b'\n');
        ensure!(
            out.len() <= MAX_POLICY_FILE_BYTES,
            "serialized workspace meta file exceeds max size"
        );
        Ok(out)
    }

    pub fn decode_txt(raw: &[u8]) -> Result<Self> {
        ensure!(
            raw.len() <= MAX_POLICY_FILE_BYTES,
            "workspace meta file exceeds max size"
        );
        let parsed: Self = serde_json::from_slice(raw).context("parse workspace meta file")?;
        parsed.validate()?;
        Ok(parsed)
    }
}

/// User-selected resolution when enabling filename encryption on a parent
/// directory conflicts with one or more descendant directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DescendantNameConflictChoice {
    /// Remove conflicting children's own `name` override so they inherit the parent.
    AlignChildrenToParent,
    /// Switch the parent's requested mode to match the existing child mode.
    AdoptChildMode(NameMode),
    /// Abort without writing any policy change.
    Cancel,
}

/// Structured conflict details presented to the user before modifying policies.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DescendantNameConflict {
    pub parent_dir: String,
    pub requested_mode: NameMode,
    pub conflicting_children: Vec<(String, NameMode)>,
}

impl DescendantNameConflict {
    /// Returns the common mode if every conflicting child uses the same mode.
    pub fn uniform_child_mode(&self) -> Option<NameMode> {
        let first = self.conflicting_children.first()?.1;
        self.conflicting_children
            .iter()
            .all(|(_, m)| *m == first)
            .then_some(first)
    }
}

/// User-selected resolution when a pending local policy edit conflicts with a
/// newer or same-revision remote policy payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConcurrentPolicyConflictChoice {
    KeepLocal,
    KeepRemote,
    Defer,
}

/// Outcome of attempting to apply a fetched remote policy file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemotePolicyApplyOutcome {
    Unchanged,
    Adopted,
    KeptLocalNewer,
    ConflictPending {
        local_revision: u64,
        remote_revision: u64,
        local_updated_at_ms: u64,
        remote_updated_at_ms: u64,
    },
}

/// Exact Explorer context-menu state for folder-level filename encryption,
/// covering the "child enabled first, then parent enabled later" case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilenameEncryptionMenuState {
    /// Neither this directory nor any ancestor enables filename encryption.
    CanEnable,
    /// Enabled on this directory (no encrypted ancestor). Disabling keeps any
    /// `encrypted_descendant_count` independently configured child directories encrypted.
    CanDisable { encrypted_descendant_count: usize },
    /// Inherited only from an ancestor directory; cannot be disabled here.
    InheritedLocked { mode: NameMode },
    /// Both an ancestor and this directory explicitly configure filename encryption
    /// (typically child configured first, then parent). Only removing this folder's
    /// own override to inherit the parent is allowed.
    CanDropOverrideToInherit { mode: NameMode },
}

/// Resolves the exact context-menu state for folder filename encryption.
/// `Some(NameMode::Plain)` is normalized to `None` (no encryption configured).
pub fn resolve_filename_encryption_menu_state(
    ancestor_mode: Option<NameMode>,
    self_mode: Option<NameMode>,
    encrypted_descendant_count: usize,
) -> FilenameEncryptionMenuState {
    let anc = ancestor_mode.filter(|&m| m != NameMode::Plain);
    let own = self_mode.filter(|&m| m != NameMode::Plain);
    match (anc, own) {
        (Some(mode), None) => FilenameEncryptionMenuState::InheritedLocked { mode },
        (Some(mode), Some(_)) => FilenameEncryptionMenuState::CanDropOverrideToInherit { mode },
        (None, Some(_)) => FilenameEncryptionMenuState::CanDisable {
            encrypted_descendant_count,
        },
        (None, None) => FilenameEncryptionMenuState::CanEnable,
    }
}

/// Validates that a descendant directory patch does not disable or change
/// filename encryption once enabled by an ancestor directory.
pub fn validate_ancestor_name_mode(ancestor_name: NameMode, child_patch: &Patch) -> Result<()> {
    if ancestor_name != NameMode::Plain {
        if let Some(child_name) = child_patch.name {
            ensure!(
                child_name == ancestor_name,
                "filename encryption is already enabled on an ancestor directory ({ancestor_name:?}); child directory cannot disable or change it"
            );
        }
    }
    Ok(())
}

/// Applies the 4-tier hybrid precedence for uploading a single file:
/// 1. `explicit_file_override` (user just explicitly changed this file)
/// 2. `detected` sticky attributes learned from the existing remote object
/// 3. `ancestor_dir_patches` (root -> leaf directory patches + direct file override)
/// 4. `workspace_default`
pub fn resolve_upload_effective(
    workspace_default: Effective,
    ancestor_dir_patches: &[Patch],
    dir_file_override: Option<Patch>,
    detected: Option<&DetectedFilePreprocessors>,
    explicit_file_override: Option<Patch>,
) -> Effective {
    let mut eff = workspace_default;
    let mut locked_name = (eff.name != NameMode::Plain).then_some(eff.name);
    for patch in ancestor_dir_patches {
        let mut p = *patch;
        // Monotonic filename encryption: once enabled at an ancestor,
        // descendants cannot disable or switch it.
        if let Some(locked) = locked_name {
            p.name = Some(locked);
        } else if let Some(next_name) = p.name.filter(|&m| m != NameMode::Plain) {
            locked_name = Some(next_name);
        }
        apply_patch(&mut eff, p);
    }
    if let Some(mut patch) = dir_file_override {
        // Filename encryption applies recursively to directories only; never per-file.
        patch.name = None;
        apply_patch(&mut eff, patch);
    }
    if let Some(det) = detected {
        if det.crypt {
            eff.content_crypt = true;
        }
        if let Some(comp) = det.compress {
            eff.compress = comp;
        }
    }
    if let Some(mut explicit) = explicit_file_override {
        explicit.name = None;
        apply_patch(&mut eff, explicit);
    }
    eff
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_policy_filename_is_txt_and_no_leading_dot() {
        assert!(!DIR_POLICY_FILENAME.starts_with('.'));
        assert!(DIR_POLICY_FILENAME.ends_with(".txt"));
        assert!(is_dir_policy_filename("_cloudsync-policy_.txt"));
        assert!(is_dir_policy_filename("_CLOUDSYNC-POLICY_.TXT"));
        assert!(!is_dir_policy_filename(".cloudsync-policy.json"));
    }

    #[test]
    fn validates_remote_meta_paths() {
        assert_eq!(
            validate_remote_meta_path("personal\\_cloudsync-workspace_.txt").unwrap(),
            "personal/_cloudsync-workspace_.txt"
        );
        assert!(validate_remote_meta_path("").is_err());
        assert!(validate_remote_meta_path("/abs.txt").is_err());
        assert!(validate_remote_meta_path("dir/").is_err());
        assert!(validate_remote_meta_path("a/../b.txt").is_err());
        assert!(validate_remote_meta_path("C:/meta.txt").is_err());
    }

    #[test]
    fn detects_rclone_and_cscomp_prefixes() {
        assert_eq!(detect_wire_prefix_preprocessors(b"plain text data", None), (false, None));
        let mut gzip_hdr = [0u8; 24];
        gzip_hdr[..8].copy_from_slice(CS_COMP_MAGIC);
        gzip_hdr[8] = CS_COMP_CODEC_GZIP;
        assert_eq!(
            detect_wire_prefix_preprocessors(&gzip_hdr, None),
            (false, Some(Compression::Gzip))
        );
        let mut zstd_hdr = [0u8; 24];
        zstd_hdr[..8].copy_from_slice(CS_COMP_MAGIC);
        zstd_hdr[8] = CS_COMP_CODEC_ZSTD;
        assert_eq!(
            detect_wire_prefix_preprocessors(b"RCLONE\0\0xxxxxxxx", Some(&zstd_hdr)),
            (true, Some(Compression::Zstd))
        );
        assert_eq!(
            detect_wire_prefix_preprocessors(b"RCLONE\0\0xxxxxxxx", None),
            (true, None)
        );
        // Unknown codec byte must not guess compression
        let mut bad = gzip_hdr;
        bad[8] = 99;
        assert_eq!(detect_wire_prefix_preprocessors(&bad, None), (false, None));
    }

    #[test]
    fn chunk_size_follows_workspace_then_detected_capped_by_dir_limit() {
        let mib = 1024 * 1024;
        assert_eq!(resolve_effective_chunk_size(Some(8 * mib), Some(4 * mib), None), Some(8 * mib));
        assert_eq!(resolve_effective_chunk_size(None, Some(4 * mib), None), Some(4 * mib));
        assert_eq!(
            resolve_effective_chunk_size(Some(10 * mib), None, Some(6 * mib)),
            Some(6 * mib - DIR_LIMIT_SAFETY_MARGIN_BYTES)
        );
        assert_eq!(
            resolve_effective_chunk_size(None, None, Some(i64::MAX as u64)),
            None
        );
        assert_eq!(
            resolve_effective_chunk_size(None, None, Some(5 * mib)),
            Some(5 * mib - DIR_LIMIT_SAFETY_MARGIN_BYTES)
        );
    }

    #[test]
    fn schema_gate_rejects_missing_version_future_reader_and_unknown_feature() {
        let missing = br#"{"min_reader_version":1,"required_features":[],"revision":1,"updated_at_ms":1,"writer_device_id":"d1","directory_patch":null,"file_overrides":{}}"#;
        assert!(DirPolicyFileV1::decode_txt(missing).is_err());

        let mut f = DirPolicyFileV1::new(
            1,
            100,
            "dev-a".into(),
            Some(Patch { compress: Some(Compression::Zstd), ..Default::default() }),
            BTreeMap::new(),
        );
        let bytes = f.encode_txt().unwrap();
        assert_eq!(DirPolicyFileV1::decode_txt(&bytes).unwrap(), f);

        f.min_reader_version = 99;
        assert!(f.encode_txt().is_err());
        f.min_reader_version = HYBRID_POLICY_MIN_READER_VERSION;
        f.required_features = vec!["future-codec".into()];
        assert!(f.encode_txt().is_err());
    }

    #[test]
    fn empty_dir_policy_is_flagged_and_lww_orders_correctly() {
        let empty = DirPolicyFileV1::new(
            1,
            1,
            "dev-a".into(),
            Some(Patch::default()),
            BTreeMap::from([("a.txt".into(), Patch::default())]),
        );
        assert!(empty.is_empty());
        assert!(should_adopt_remote(1, 500, 2, 100));
        assert!(!should_adopt_remote(2, 100, 1, 999));
        assert!(should_adopt_remote(2, 100, 2, 101));
        assert!(!should_adopt_remote(2, 101, 2, 100));
    }

    #[test]
    fn upload_precedence_honors_explicit_then_sticky_then_dir_then_default() {
        let ws = Effective::default();
        let dir = [Patch { compress: Some(Compression::Gzip), ..Default::default() }];
        let det = DetectedFilePreprocessors {
            crypt: true,
            compress: Some(Compression::Zstd),
            ..Default::default()
        };
        let eff = resolve_upload_effective(ws, &dir, None, Some(&det), None);
        assert!(eff.content_crypt);
        assert_eq!(eff.compress, Compression::Zstd);

        // Explicit single-file disable overrides sticky crypt (no tamper hold)
        let explicit = Patch {
            content_crypt: Some(false),
            compress: Some(Compression::Off),
            ..Default::default()
        };
        let eff2 = resolve_upload_effective(ws, &dir, None, Some(&det), Some(explicit));
        assert!(!eff2.content_crypt);
        assert_eq!(eff2.compress, Compression::Off);
    }

    #[test]
    fn filename_encryption_is_directory_recursive_only_and_rejects_file_override() {
        let f = DirPolicyFileV1::new(
            1,
            100,
            "dev-a".into(),
            Some(Patch {
                name: Some(NameMode::StandardBase32),
                ..Default::default()
            }),
            BTreeMap::from([(
                "secret.txt".into(),
                Patch {
                    name: Some(NameMode::Plain),
                    ..Default::default()
                },
            )]),
        );
        assert!(f.validate().is_err());

        // Single-file override never alters directory-recursive name mode
        let dir = [Patch {
            name: Some(NameMode::StandardBase32),
            ..Default::default()
        }];
        let eff = resolve_upload_effective(
            Effective::default(),
            &dir,
            Some(Patch {
                name: Some(NameMode::Plain),
                ..Default::default()
            }),
            None,
            Some(Patch {
                name: Some(NameMode::Plain),
                ..Default::default()
            }),
        );
        assert_eq!(eff.name, NameMode::StandardBase32);
    }

    #[test]
    fn filename_encryption_cannot_be_disabled_in_descendant_directory() {
        assert!(validate_ancestor_name_mode(
            NameMode::StandardBase32,
            &Patch { name: Some(NameMode::Plain), ..Default::default() }
        ).is_err());
        assert!(validate_ancestor_name_mode(
            NameMode::StandardBase32,
            &Patch { name: Some(NameMode::StandardBase64), ..Default::default() }
        ).is_err());
        assert!(validate_ancestor_name_mode(
            NameMode::StandardBase32,
            &Patch { name: Some(NameMode::StandardBase32), ..Default::default() }
        ).is_ok());
        assert!(validate_ancestor_name_mode(
            NameMode::StandardBase32,
            &Patch { compress: Some(Compression::Zstd), ..Default::default() }
        ).is_ok());

        let ancestors = [
            Patch { name: Some(NameMode::StandardBase32), ..Default::default() },
            Patch { name: Some(NameMode::Plain), compress: Some(Compression::Zstd), ..Default::default() },
        ];
        let eff = resolve_upload_effective(Effective::default(), &ancestors, None, None, None);
        assert_eq!(eff.name, NameMode::StandardBase32);
        assert_eq!(eff.compress, Compression::Zstd);
    }

    #[test]
    fn resolves_filename_encryption_menu_states_for_child_then_parent() {
        assert_eq!(
            resolve_filename_encryption_menu_state(None, None, 0),
            FilenameEncryptionMenuState::CanEnable
        );
        assert_eq!(
            resolve_filename_encryption_menu_state(None, Some(NameMode::StandardBase32), 1),
            FilenameEncryptionMenuState::CanDisable {
                encrypted_descendant_count: 1
            }
        );
        assert_eq!(
            resolve_filename_encryption_menu_state(Some(NameMode::StandardBase32), None, 0),
            FilenameEncryptionMenuState::InheritedLocked {
                mode: NameMode::StandardBase32
            }
        );
        assert_eq!(
            resolve_filename_encryption_menu_state(
                Some(NameMode::StandardBase32),
                Some(NameMode::StandardBase32),
                0
            ),
            FilenameEncryptionMenuState::CanDropOverrideToInherit {
                mode: NameMode::StandardBase32
            }
        );
    }

    #[test]
    fn descendant_conflict_reports_uniform_child_mode() {
        let uniform = DescendantNameConflict {
            parent_dir: "p".into(),
            requested_mode: NameMode::StandardBase64,
            conflicting_children: vec![
                ("p/a".into(), NameMode::StandardBase32),
                ("p/b".into(), NameMode::StandardBase32),
            ],
        };
        assert_eq!(uniform.uniform_child_mode(), Some(NameMode::StandardBase32));

        let mixed = DescendantNameConflict {
            parent_dir: "p".into(),
            requested_mode: NameMode::StandardBase64,
            conflicting_children: vec![
                ("p/a".into(), NameMode::StandardBase32),
                ("p/b".into(), NameMode::StandardBase64),
            ],
        };
        assert_eq!(mixed.uniform_child_mode(), None);
    }
}
