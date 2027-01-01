//! Transparent preprocessor pipeline for `cloudsync serve`.
//!
//! Reuses existing repository codecs (zero re-invention):
//! - Per-path policy: `wps365_sdk::transform::TransformPolicyV2`
//! - Compression (rclone two-object pairs & single streams):
//!   `wps365_sdk::transform::{compress_rclone_parts, compress_rclone_zstd_parts,
//!   decompress_rclone_parts_bounded, parse_rclone_compress_data_name,
//!   rclone_compress_original_size, RcloneObjectMetadata, TransformV2, CompressModeV2}`
//! - Content & filename encryption:
//!   `wps365_sdk::transform::{RcloneCrypt, RcloneNameCipher, NameEncryptionMode, NameEncoding}`
//! - Split chunks: `crate::large_file_chunk::RcloneMetadata`,
//!   `crate::large_file_streaming_chunk::{LargeChunkManifestCodecV4, LargeScaleLimits}`
//! - Read-only pack/split catalog inspection: `crate::direct_s3_host_catalog_sqlite`
//!
//! Fast path: when `!self.active()`, every operation delegates directly to raw
//! `backend` / `Store` operations with zero overhead.

use super::backend::{children as raw_children, stat as raw_stat, transfer as raw_transfer};
#[cfg(windows)]
use crate::cloud::{load_verified_explorer_processor_policy, EXPLORER_PROCESSOR_POLICY_FILE};
#[cfg(not(windows))]
const EXPLORER_PROCESSOR_POLICY_FILE: &str = "explorer-processor-policy.json";
use crate::direct_s3_host_catalog_contract::Catalog;
use crate::direct_s3_host_catalog_sqlite;
use crate::direct_s3_processor_route::{DirectS3RouteConfig, DIRECT_S3_ROUTE_CONFIG_FILE};
use crate::large_file_chunk::{RcloneMetadata, WireHashers, WireHashes};
use crate::processor_policy::{self, Compression as PolicyCompression, NameMode as PolicyNameMode};
use crate::remote_store::{Config, Stat, Store};
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use cloudsync_transfer_io::file::{input, Reader, Writer};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wps365_sdk::transform::{
    self, compress_rclone_parts, compress_rclone_zstd_parts, decompress_rclone_parts_bounded,
    parse_rclone_compress_data_name, rclone_compress_original_size, CompressModeV2,
    NameEncryptionMode, NameEncoding, RcloneCrypt, RcloneNameCipher, RcloneObjectMetadata,
    TransformConfigV2, TransformPathRuleV2, TransformPolicyV2, TransformRuleKindV2,
    TransformRulePatchV2, CRYPT_BLOCK_DATA_SIZE, CRYPT_BLOCK_OVERHEAD,
    CRYPT_BLOCK_SIZE, CRYPT_HEADER_SIZE, RCLONE_COMPRESS_MODE_GZIP,
    RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_ZSTD,
};
use zeroize::Zeroizing;

#[cfg(windows)]
use crate::large_file_streaming_chunk::{
    LargeChunkManifestCodecV4, LargeChunkManifestV4, LargeScaleLimits,
};

const MAX_SIDECAR_BYTES: usize = 8 * 1024 * 1024;
const MAX_PAIR_PLAIN_BYTES: usize = 256 * 1024 * 1024;
const MAX_CACHE_ENTRIES: usize = 16;
const MAX_CACHE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const DEFAULT_SPLIT_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_SPLIT_PART_BYTES: u64 = 8 * 1024 * 1024;
const OPENLIST_PREFIX: &str = "[openlist_chunk]";
const V4_MANIFEST_SUFFIXES: &[&str] = &[".csmanifest.v4", ".v4manifest"];
const RCLONE_CHUNK_INFIX: &str = ".rclone_chunk.";

// One verifier per response, never shared across independent requests. A
// whole-object digest can authenticate a sequential read only at EOF. Do not
// fetch unrelated parts to service a random range or claim it was verified.
#[derive(Clone, Default)]
pub(super) struct SplitVerifier(Arc<Mutex<Option<Box<SplitProgress>>>>);

struct SplitProgress {
    expected: RcloneMetadata,
    next: u64,
    hash: SplitHash,
}

enum SplitHash {
    Blake3(blake3::Hasher),
    Legacy(WireHashers),
}

impl SplitVerifier {
    fn update(&self, pos: u64, bytes: &[u8], expected: Option<&RcloneMetadata>) -> Result<()> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if pos == 0 {
            *state = expected.map(|meta| Box::new(SplitProgress {
                expected: meta.clone(),
                next: 0,
                hash: if meta.blake3.is_some() {
                    SplitHash::Blake3(blake3::Hasher::new())
                } else {
                    SplitHash::Legacy(WireHashers::select(meta.md5.is_some(), meta.sha1.is_some(), false))
                },
            }));
        }
        let Some(progress) = state.as_mut() else { return Ok(()) };
        ensure!(
            expected == Some(&progress.expected) && pos == progress.next,
            "split metadata changed during read"
        );
        progress.next = pos.checked_add(bytes.len() as u64).context("split read overflow")?;
        let meta = &progress.expected;
        ensure!(progress.next <= meta.size, "split read exceeds metadata size");
        let complete = progress.next == meta.size;
        match &mut progress.hash {
            SplitHash::Blake3(h) => {
                h.update(bytes);
                if complete {
                    ensure!(meta.blake3.as_ref().is_some_and(|s| h.finalize().to_hex().as_str().eq_ignore_ascii_case(s)),
                        "split BLAKE3 mismatch");
                }
            }
            SplitHash::Legacy(h) => {
                h.update(bytes);
                if complete {
                    let advertised = WireHashes { md5: meta.md5.clone(), sha1: meta.sha1.clone(), sha256: None };
                    ensure!(advertised.matches(&std::mem::take(h).finish()), "legacy split checksum mismatch");
                }
            }
        }
        if complete {
            *state = None;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct PreprocessOptions {
    pub policy_path: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub crypt_password: Option<Zeroizing<String>>,
    pub crypt_salt: Option<Zeroizing<String>>,
    pub compression: Option<String>, // "off"|"gzip"|"zstd"
    pub split_mode: Option<String>,  // "off"|"rclone"|"openlist"|"v4"
    pub pack: Option<bool>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum SplitMode {
    #[default]
    Off,
    Rclone,
    OpenList,
    V4,
}

impl SplitMode {
    fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("off") | Some("none") | Some("false") | Some("0") => {
                Ok(Self::Off)
            }
            Some("rclone") | Some("rclone_chunker") | Some("chunker") => Ok(Self::Rclone),
            Some("openlist") | Some("openlist_folder") => Ok(Self::OpenList),
            Some("v4") | Some("streaming_v4") => Ok(Self::V4),
            Some(other) => bail!("unsupported transform_split_mode: {other:?}"),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Rclone => "rclone",
            Self::OpenList => "openlist",
            Self::V4 => "v4",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    phys_path: String,
    size: u64,
    modified: Option<String>,
}

struct CachedPlaintext {
    file: Arc<tempfile::NamedTempFile>,
    len: u64,
    last_used: u64,
}

#[derive(Default)]
struct DecodeCache {
    entries: HashMap<CacheKey, CachedPlaintext>,
    total_bytes: u64,
    clock: u64,
}

impl DecodeCache {
    fn lookup(&mut self, key: &CacheKey) -> Option<(Arc<tempfile::NamedTempFile>, u64)> {
        self.clock = self.clock.wrapping_add(1);
        let entry = self.entries.get_mut(key)?;
        entry.last_used = self.clock;
        Some((entry.file.clone(), entry.len))
    }

    fn insert(&mut self, key: CacheKey, file: tempfile::NamedTempFile, len: u64) {
        if len > MAX_CACHE_TOTAL_BYTES {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.len);
        }
        while (self.entries.len() >= MAX_CACHE_ENTRIES
            || self.total_bytes.saturating_add(len) > MAX_CACHE_TOTAL_BYTES)
            && !self.entries.is_empty()
        {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest {
                if let Some(evicted) = self.entries.remove(&k) {
                    self.total_bytes = self.total_bytes.saturating_sub(evicted.len);
                }
            } else {
                break;
            }
        }
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        self.total_bytes = self.total_bytes.saturating_add(len);
        self.entries.insert(
            key,
            CachedPlaintext {
                file: Arc::new(file),
                len,
                last_used: tick,
            },
        );
    }
}

/// Read-only view of a packed/split entry discovered in a `direct-s3-catalog` SQLite DB.
#[derive(Clone, Debug)]
struct CatalogEntryMeta {
    logical_path: String, // lowercase canonical relative path
    size: u64,
    is_pack: bool,
    source_label: String,
}

struct Inner {
    active: bool,
    prefix: String,
    policy: Option<TransformPolicyV2>,
    default_encrypt: bool,
    default_compress: CompressModeV2,
    compress_level: u32,
    name_mode: NameEncryptionMode,
    name_encoding: NameEncoding,
    ext_rules: crate::extension_rules::SuffixRules,
    split_mode: SplitMode,
    split_threshold_bytes: u64,
    split_part_bytes: u64,
    pack_enabled: bool,
    policy_source: Option<String>,
    has_key: bool,
    crypt: Option<RcloneCrypt>,
    name_cipher: Option<RcloneNameCipher>,
    #[cfg(windows)]
    v4_manifest_codec: Option<LargeChunkManifestCodecV4>,
    #[cfg(windows)]
    v4_limits: LargeScaleLimits,
    catalog_entries: BTreeMap<String, CatalogEntryMeta>,
    catalog_db_present: bool,
    cache: Mutex<DecodeCache>,
}

impl fmt::Debug for Inner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Preprocessor")
            .field("active", &self.active)
            .field("has_key", &self.has_key)
            .field("default_encrypt", &self.default_encrypt)
            .field("default_compress", &self.default_compress)
            .field("name_mode", &self.name_mode)
            .field("split_mode", &self.split_mode)
            .field("pack_enabled", &self.pack_enabled)
            .field("catalog_db_present", &self.catalog_db_present)
            .field("catalog_entries", &self.catalog_entries.len())
            .finish()
    }
}

#[derive(Clone)]
pub(super) struct Preprocessor(Arc<Inner>);

impl fmt::Debug for Preprocessor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

enum PhysicalMatch {
    /// Ordinary single file (possibly `TransformV2` single-object compressed/encrypted, or raw).
    Single {
        phys_path: String,
        stat: Stat,
        is_rclone_crypt_bin: bool,
    },
    /// rclone two-object compress pair (`<name>.<size>.gz`/`.zst` or `<name>.bin` + `<name>.json`).
    CompressPair {
        data_path: String,
        data_name: String,
        data_stat: Stat,
        meta_path: String,
        plain_size: u64,
    },
    /// rclone chunker or numeric split part sequence.
    SplitParts {
        part_paths: Vec<(String, Stat)>,
        meta_path: Option<String>,
        marker: Option<RcloneMetadata>,
        total_size: u64,
        latest_modified: Option<String>,
    },
    /// OpenList `[openlist_chunk]<name>` folder.
    OpenListFolder {
        folder_path: String,
        part_paths: Vec<(String, Stat)>,
        total_size: u64,
        latest_modified: Option<String>,
    },
    /// V4 sealed manifest (`*.v4manifest` / `*.csmanifest.v4`).
    #[cfg(windows)]
    V4Manifest {
        manifest_path: String,
        manifest_stat: Stat,
        manifest: LargeChunkManifestV4,
    },
    /// Read-only entry from a `direct-s3-catalog` SQLite DB.
    CatalogReadOnly(CatalogEntryMeta),
}

impl Preprocessor {
    pub fn disabled() -> Self {
        Self(Arc::new(Inner {
            active: false,
            prefix: String::new(),
            policy: None,
            default_encrypt: false,
            default_compress: CompressModeV2::Off,
            compress_level: 6,
            name_mode: NameEncryptionMode::Off,
            name_encoding: NameEncoding::Base32,
            ext_rules: crate::extension_rules::SuffixRules::default(),
            split_mode: SplitMode::Off,
            split_threshold_bytes: DEFAULT_SPLIT_THRESHOLD_BYTES,
            split_part_bytes: DEFAULT_SPLIT_PART_BYTES,
            pack_enabled: false,
            policy_source: None,
            has_key: false,
            crypt: None,
            name_cipher: None,
            #[cfg(windows)]
            v4_manifest_codec: None,
            #[cfg(windows)]
            v4_limits: LargeScaleLimits::standard_large(),
            catalog_entries: BTreeMap::new(),
            catalog_db_present: false,
            cache: Mutex::new(DecodeCache::default()),
        }))
    }

    pub fn load(
        cfg: &Config,
        opts: &PreprocessOptions,
        _store: &Store,
        prefix: &str,
    ) -> Result<Self> {
        let prefix = prefix.trim_matches('/').to_owned();
        let opt = |k: &str| cfg.options.get(k).cloned();
        let cred_env = |k: &str| -> Result<Option<Zeroizing<String>>> {
            if let Some(env_name) = cfg
                .credentials
                .get(k)
                .map(|v| v.trim())
                .filter(|v| !v.is_empty())
            {
                let v = std::env::var(env_name)
                    .with_context(|| format!("missing credential environment variable {env_name} ({k})"))?;
                ensure!(!v.is_empty(), "credential environment variable {env_name} ({k}) is empty");
                return Ok(Some(Zeroizing::new(v)));
            }
            Ok(opt(k).filter(|v| !v.is_empty()).map(Zeroizing::new))
        };

        let mut default_encrypt = match opt("transform_encrypt")
            .or_else(|| opt("transform_encryption"))
            .map(|v| v.trim().to_ascii_lowercase())
        {
            None => false,
            Some(v) if matches!(v.as_str(), "true" | "1" | "yes" | "on" | "rclone" | "crypt") => {
                true
            }
            Some(v) if matches!(v.as_str(), "false" | "0" | "no" | "off" | "none" | "") => false,
            Some(other) => bail!("unsupported transform_encryption value: {other:?}"),
        };

        let mut default_compress = parse_compress_mode(
            opt("transform_compression")
                .or_else(|| opt("transform_compress"))
                .as_deref(),
        )?;

        let legacy_level = opt("transform_compression_level")
            .or_else(|| opt("transform_compress_level"))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty() && v != "-1")
            .map(|v| v.parse::<u32>())
            .transpose()
            .context("transform_compression_level must be a positive integer or -1")?;
        let mut write_levels = opt("transform_write_levels")
            .as_deref().map(transform::WriteLevels::from_json).transpose()?;

        let (mut name_mode, mut name_encoding) = match opt("transform_filename_encryption")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            Some(spec) => NameEncryptionMode::parse_mode_and_encoding(&spec)?,
            None => (NameEncryptionMode::Off, NameEncoding::Base32),
        };

        let mut split_mode = SplitMode::parse(opt("transform_split_mode").as_deref())?;
        let mut split_threshold_bytes = match opt("transform_split_threshold_bytes")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            Some(v) => v
                .parse::<u64>()
                .context("transform_split_threshold_bytes must be u64")?,
            None => DEFAULT_SPLIT_THRESHOLD_BYTES,
        };
        let mut split_part_bytes = match opt("transform_split_part_bytes")
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
        {
            Some(v) => v
                .parse::<u64>()
                .context("transform_split_part_bytes must be u64")?,
            None => DEFAULT_SPLIT_PART_BYTES,
        };

        let mut pack_enabled = match opt("transform_pack").map(|v| v.trim().to_ascii_lowercase()) {
            None => false,
            Some(v) if matches!(v.as_str(), "true" | "1" | "yes" | "on") => true,
            Some(v) if matches!(v.as_str(), "false" | "0" | "no" | "off" | "") => false,
            Some(other) => bail!("unsupported transform_pack value: {other:?}"),
        };

        let mut rules: Vec<TransformPathRuleV2> =
            TransformPolicyV2::parse_rules_json(opt("transform_rules").as_deref())?;
        let mut policy_source: Option<String> = if !rules.is_empty()
            || default_encrypt
            || default_compress != CompressModeV2::Off
            || name_mode != NameEncryptionMode::Off
            || split_mode != SplitMode::Off
            || pack_enabled
        {
            Some("storage_options".into())
        } else {
            None
        };

        let mut password = opts
            .crypt_password
            .clone()
            .filter(|s| !s.is_empty());
        if password.is_none() {
            password = cred_env("transform_crypt_password")?;
        }
        let mut salt = opts.crypt_salt.clone().filter(|s| !s.is_empty());
        if salt.is_none() {
            salt = cred_env("transform_crypt_salt")?;
        }
        if salt.is_none() {
            salt = cred_env("transform_crypt_password2")?;
        }

        // Load external policy JSON (explicit opts.policy_path or discovered in state_dir).
        #[cfg(windows)]
        let mut v4_params: Option<(
            crate::repository_key_codec::PublicParameters,
            crate::allow_roots::Binding,
            String,
        )> = None;
        #[cfg(windows)]
        let mut v4_limits = LargeScaleLimits::standard_large();

        let mut loaded_route_cfg: Option<DirectS3RouteConfig> = None;
        if let Some(ref p) = opts.policy_path {
            if p.is_file() {
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if name == DIRECT_S3_ROUTE_CONFIG_FILE {
                    let raw = std::fs::read(p).context("read route policy file")?;
                    let rc: DirectS3RouteConfig =
                        serde_json::from_slice(&raw).context("parse direct-s3-processor-route.json")?;
                    rc.validate()?;
                    loaded_route_cfg = Some(rc);
                } else {
                    apply_processor_policy_file(
                        p,
                        &mut default_encrypt,
                        &mut default_compress,
                        &mut write_levels,
                        &mut name_mode,
                        &mut name_encoding,
                        &mut pack_enabled,
                        &mut rules,
                    )?;
                }
                policy_source = Some(p.display().to_string());
            }
        } else if let Some(ref sd) = opts.state_dir {
            #[cfg(windows)]
            if let Some(explorer_cfg) = load_verified_explorer_processor_policy(sd)? {
                apply_processor_policy(
                    &explorer_cfg.policy,
                    &mut default_encrypt,
                    &mut default_compress,
                    &mut write_levels,
                    &mut name_mode,
                    &mut name_encoding,
                    &mut pack_enabled,
                    &mut rules,
                );
                policy_source = Some(sd.join(EXPLORER_PROCESSOR_POLICY_FILE).display().to_string());
            }
            #[cfg(not(windows))]
            {
                let p = sd.join(EXPLORER_PROCESSOR_POLICY_FILE);
                if p.is_file() {
                    apply_processor_policy_file(
                        &p,
                        &mut default_encrypt,
                        &mut default_compress,
                        &mut write_levels,
                        &mut name_mode,
                        &mut name_encoding,
                        &mut pack_enabled,
                        &mut rules,
                    )?;
                    policy_source = Some(p.display().to_string());
                }
            }
            if let Some(rc) = DirectS3RouteConfig::load_if_present(sd)? {
                loaded_route_cfg = Some(rc);
                if policy_source.is_none() {
                    policy_source = Some(sd.join(DIRECT_S3_ROUTE_CONFIG_FILE).display().to_string());
                }
            }
        }

        if let Some(rc) = loaded_route_cfg {
            if rc.enabled {
                apply_processor_policy(
                    &rc.policy,
                    &mut default_encrypt,
                    &mut default_compress,
                    &mut write_levels,
                    &mut name_mode,
                    &mut name_encoding,
                    &mut pack_enabled,
                    &mut rules,
                );
                if password.is_none() {
                    if let Some(ref env_name) = rc.master_key_env {
                        if let Ok(val) = std::env::var(env_name) {
                            if !val.is_empty() {
                                password = Some(Zeroizing::new(val));
                            }
                        }
                    }
                }
                // Check split policy default/limits.
                let def_split = rc.split.default_setting();
                match def_split {
                    crate::large_file_chunk_policy::SplitSettingV2::Off => {}
                    crate::large_file_chunk_policy::SplitSettingV2::Configured {
                        format,
                        threshold_bytes,
                        part_bytes,
                    } => {
                        split_mode = match format {
                            crate::large_file_chunk_policy::SplitFormatV2::RcloneSimpleJson => {
                                SplitMode::Rclone
                            }
                            crate::large_file_chunk_policy::SplitFormatV2::OpenListFolder => {
                                SplitMode::OpenList
                            }
                        };
                        split_threshold_bytes = threshold_bytes;
                        split_part_bytes = part_bytes;
                    }
                }
                #[cfg(windows)]
                {
                    if let Some(params) = rc.key_params {
                        v4_params = Some((params, rc.binding, rc.repo_id));
                    }
                    if let Ok(lim) = rc.limits.to_large_scale_limits() {
                        v4_limits = lim;
                    }
                }
            }
        }

        // Apply explicit CLI overrides in `opts`.
        if let Some(ref comp) = opts.compression {
            default_compress = parse_compress_mode(Some(comp))?;
        }
        let base_level = legacy_level.unwrap_or_else(|| transform::WriteLevels::encoder(0, default_compress));
        ensure!(transform::valid_compression_level(default_compress, base_level),
            "invalid compression level for {default_compress:?}");
        let compress_level = write_levels.as_ref().map_or(base_level, |levels|
            transform::WriteLevels::encoder(levels.default, default_compress));
        if let Some(ref sm) = opts.split_mode {
            split_mode = SplitMode::parse(Some(sm))?;
            policy_source.get_or_insert_with(|| "cli".into());
        }
        if let Some(pk) = opts.pack {
            pack_enabled = pk;
            policy_source.get_or_insert_with(|| "cli".into());
        }

        // Inspect optional read-only Direct S3 catalog SQLite DB in state_dir.
        let (catalog_entries, catalog_db_present) = opts
            .state_dir
            .as_deref()
            .map(load_readonly_catalog_entries)
            .transpose()?
            .unwrap_or_default();

        // Determine if any rule enables encryption or compression.
        let any_rule_encrypt = rules.iter().any(|r| r.patch.encrypt == Some(true));
        let any_rule_compress = rules.iter().any(|r| {
            matches!(
                r.patch.compress,
                Some(CompressModeV2::Gzip | CompressModeV2::Zstd)
            )
        });
        let needs_crypt =
            default_encrypt || any_rule_encrypt || name_mode != NameEncryptionMode::Off;

        // Fail closed if encryption is required by policy/config and NO key material is available.
        let has_key = password.is_some();
        if needs_crypt && !has_key {
            bail!(
                "encrypted content or filename policy is active, but no crypt password/key is configured"
            );
        }

        let (crypt, name_cipher) = if let Some(ref pw) = password {
            let salt_ref = salt.as_deref().map(|s| s.as_str());
            let c = RcloneCrypt::new(pw, salt_ref)?;
            let nc = if name_mode != NameEncryptionMode::Off {
                Some(RcloneNameCipher::new(pw, salt_ref)?)
            } else {
                None
            };
            (Some(c), nc)
        } else {
            (None, None)
        };

        #[cfg(windows)]
        let v4_manifest_codec = match (v4_params, password.as_ref()) {
            (Some((params, binding, repo_id)), Some(pw)) => {
                Some(LargeChunkManifestCodecV4::new(pw, &params, &binding, &repo_id)?)
            }
            _ => None,
        };

        let ext_rules = match opt("extension_rules").as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => crate::extension_rules::SuffixRules::parse(raw)?,
            None => crate::extension_rules::worker().clone(),
        };
        #[cfg(windows)]
        let v4_active = v4_manifest_codec.is_some();
        #[cfg(not(windows))]
        let v4_active = false;
        let active = default_encrypt
            || default_compress != CompressModeV2::Off
            || any_rule_encrypt
            || any_rule_compress
            || name_mode != NameEncryptionMode::Off
            || name_mode == NameEncryptionMode::Off
            || split_mode != SplitMode::Off
            || pack_enabled
            || catalog_db_present
            || v4_active;

        let policy = if default_encrypt
            || default_compress != CompressModeV2::Off
            || !rules.is_empty()
            || write_levels.is_some()
        {
            let base = TransformConfigV2 {
                encrypt: default_encrypt,
                compress: default_compress,
                crypt_password: if needs_crypt {
                    password
                        .as_ref()
                        .map(|s| s.as_str().to_owned())
                        .unwrap_or_default()
                } else {
                    String::new()
                },
                crypt_password2: if needs_crypt {
                    salt.as_ref().map(|s| s.as_str().to_owned())
                } else {
                    None
                },
                gzip_level: base_level,
            };
            Some(TransformPolicyV2::with_levels(base, rules, write_levels)?)
        } else {
            None
        };

        if split_part_bytes < 1024 {
            split_part_bytes = 1024;
        }
        if split_threshold_bytes < split_part_bytes {
            split_threshold_bytes = split_part_bytes;
        }

        Ok(Self(Arc::new(Inner {
            active,
            prefix,
            policy,
            default_encrypt,
            default_compress,
            compress_level,
            name_mode,
            name_encoding,
            ext_rules,
            split_mode,
            split_threshold_bytes,
            split_part_bytes,
            pack_enabled,
            policy_source,
            has_key,
            crypt,
            name_cipher,
            #[cfg(windows)]
            v4_manifest_codec,
            #[cfg(windows)]
            v4_limits,
            catalog_entries,
            catalog_db_present,
            cache: Mutex::new(DecodeCache::default()),
        })))
    }

    pub fn active(&self) -> bool {
        self.0.active
    }

    pub fn has_key(&self) -> bool {
        self.0.has_key
    }

    pub fn is_transformed_path(&self, logical_path: &str) -> bool {
        if !self.0.active {
            return false;
        }
        if self.0.name_mode != NameEncryptionMode::Off
            || self.0.split_mode != SplitMode::Off
            || self.0.pack_enabled
            || self.0.catalog_db_present
        {
            return true;
        }
        let rel = self.rel_path(logical_path);
        if rel.is_empty() {
            return self.0.default_encrypt || self.0.default_compress != CompressModeV2::Off;
        }
        self.effective_for_rel(rel).active()
    }

    /// Never emits passwords, salts, keys, or derived key material.
    pub fn summary_json(&self) -> serde_json::Value {
        let name_mode_str = match self.0.name_mode {
            NameEncryptionMode::Off => "off",
            NameEncryptionMode::Standard => match self.0.name_encoding {
                NameEncoding::Base32 => "standard_base32",
                NameEncoding::Base64 => "standard_base64",
                NameEncoding::Base32768 => "standard_base32768",
            },
            NameEncryptionMode::Obfuscate => "obfuscate",
            NameEncryptionMode::Auto => "auto",
        };
        let comp_str = match self.0.default_compress {
            CompressModeV2::Off => "off",
            CompressModeV2::Gzip => "gzip",
            CompressModeV2::Zstd => "zstd",
        };
        json!({
            "active": self.0.active,
            "has_key": self.0.has_key,
            "encrypt": self.0.default_encrypt,
            "compression": comp_str,
            "compression_level": self.0.compress_level,
            "filename_encryption": name_mode_str,
            "split_mode": self.0.split_mode.as_str(),
            "split_threshold_bytes": self.0.split_threshold_bytes,
            "split_part_bytes": self.0.split_part_bytes,
            "pack": self.0.pack_enabled,
            "rule_count": self.0.policy.as_ref().map_or(0, |p| p.rules().len()),
            "catalog_db_present": self.0.catalog_db_present,
            "catalog_entries": self.0.catalog_entries.len(),
            "policy_source": self.0.policy_source,
        })
    }

    fn rel_path<'a>(&self, full_path: &'a str) -> &'a str {
        let p = full_path.trim_matches('/');
        if self.0.prefix.is_empty() {
            return p;
        }
        if p == self.0.prefix {
            return "";
        }
        p.strip_prefix(&self.0.prefix)
            .and_then(|r| r.strip_prefix('/'))
            .unwrap_or(p)
    }

    fn join_full(&self, rel: &str) -> String {
        let r = rel.trim_matches('/');
        if self.0.prefix.is_empty() {
            r.to_owned()
        } else if r.is_empty() {
            self.0.prefix.clone()
        } else {
            format!("{}/{r}", self.0.prefix)
        }
    }

    fn effective_for_rel(&self, rel: &str) -> wps365_sdk::transform::TransformEffectiveV2 {
        if rel.is_empty() {
            return wps365_sdk::transform::TransformEffectiveV2 {
                encrypt: self.0.default_encrypt,
                compress: self.0.default_compress,
            };
        }
        if let Some(ref policy) = self.0.policy {
            if let Ok(eff) = policy.resolve(rel) {
                return eff;
            }
        }
        wps365_sdk::transform::TransformEffectiveV2 {
            encrypt: self.0.default_encrypt,
            compress: self.0.default_compress,
        }
    }

    fn require_crypt(&self) -> Result<&RcloneCrypt> {
        self.0.crypt.as_ref().context(
            "encrypted content requires crypt password/key material (fail-closed)",
        )
    }

    fn require_name_cipher(&self) -> Result<&RcloneNameCipher> {
        self.0.name_cipher.as_ref().context(
            "filename encryption requires crypt password/key material (fail-closed)",
        )
    }

    fn write_name_mode(&self) -> NameEncryptionMode {
        match self.0.name_mode {
            NameEncryptionMode::Auto => NameEncryptionMode::Standard,
            other => other,
        }
    }

    fn encrypt_leaf(&self, leaf: &str) -> Result<String> {
        if self.0.name_mode == NameEncryptionMode::Off {
            return Ok(leaf.to_owned());
        }
        let nc = self.require_name_cipher()?;
        nc.encrypt_segment(leaf, self.write_name_mode(), self.0.name_encoding)
    }

    fn decrypt_leaf(&self, raw_leaf: &str) -> String {
        if self.0.name_mode == NameEncryptionMode::Off {
            return raw_leaf.to_owned();
        }
        let Some(nc) = self.0.name_cipher.as_ref() else {
            return raw_leaf.to_owned();
        };
        match self.0.name_mode {
            NameEncryptionMode::Auto => {
                nc.decrypt_segment_lossy(raw_leaf, NameEncryptionMode::Auto, self.0.name_encoding)
            }
            mode => nc
                .decrypt_segment(raw_leaf, mode, self.0.name_encoding)
                .unwrap_or_else(|_| raw_leaf.to_owned()),
        }
    }

    /// Translate a logical full path's directory segments into physical path segments.
    /// For `Auto` name encryption, matches existing encrypted siblings when present.
    fn resolve_phys_dir(&self, store: &Store, full_dir: &str) -> Result<String> {
        if self.0.name_mode == NameEncryptionMode::Off {
            return Ok(full_dir.to_owned());
        }
        let rel = self.rel_path(full_dir);
        if rel.is_empty() {
            return Ok(self.0.prefix.clone());
        }
        let mut phys = self.0.prefix.clone();
        for seg in rel.split('/') {
            if seg.is_empty() {
                continue;
            }
            let next_enc = if self.0.name_mode == NameEncryptionMode::Auto {
                // Prefer an existing encrypted directory whose decrypted name matches `seg`.
                let found = raw_children(store, &phys)
                    .ok()
                    .and_then(|list| {
                        list.into_iter().find(|(child, st)| {
                            !st.file && {
                                let leaf = child.rsplit('/').next().unwrap_or(child);
                                self.decrypt_leaf(leaf) == seg
                            }
                        })
                    })
                    .and_then(|(child, _)| child.rsplit('/').next().map(str::to_owned));
                match found {
                    Some(existing) => existing,
                    None => self.encrypt_leaf(seg)?,
                }
            } else {
                self.encrypt_leaf(seg)?
            };
            phys = if phys.is_empty() {
                next_enc
            } else {
                format!("{phys}/{next_enc}")
            };
        }
        Ok(phys)
    }

    fn resolve_phys_parent_and_leaf(
        &self,
        store: &Store,
        full_path: &str,
    ) -> Result<(String, String, String)> {
        let rel = self.rel_path(full_path);
        let (rel_parent, logical_leaf) = rel.rsplit_once('/').unwrap_or(("", rel));
        let full_parent = self.join_full(rel_parent);
        let phys_parent = self.resolve_phys_dir(store, &full_parent)?;
        Ok((phys_parent, logical_leaf.to_owned(), rel.to_owned()))
    }

    /// Resolve an in-root `.strm` file target (including OpenList `http(s)://<host>/d/...`
    /// URLs auto-stripped & percent-decoded). Confines strictly inside `self.0.prefix`.
    fn resolve_strm_full(&self, store: &Store, full_path: &str) -> String {
        let rel = self.rel_path(full_path);
        if !crate::links::is_strm_name(rel) {
            return full_path.to_owned();
        }
        let prefix = self.0.prefix.trim_end_matches('/');
        let resolved = crate::links::resolve_strm_chain(rel, |cur| {
            let full = if prefix.is_empty() {
                cur.to_owned()
            } else {
                format!("{prefix}/{cur}")
            };
            let st = raw_stat(store, &full).ok()??;
            if !st.file || st.size == 0 || st.size > crate::links::MAX_STRM_BYTES {
                return None;
            }
            let bytes = store.read(&full, 0, st.size).ok()?;
            String::from_utf8(bytes).ok()
        });
        match resolved {
            Some(target_rel) => {
                if prefix.is_empty() {
                    target_rel
                } else {
                    format!("{prefix}/{target_rel}")
                }
            }
            None => full_path.to_owned(),
        }
    }

    pub fn list_logical(&self, store: &Store, full_dir: &str) -> Result<Vec<(String, Stat)>> {
        let full_dir_owned = self.resolve_strm_full(store, full_dir);
        let full_dir = full_dir_owned.as_str();
        if !self.0.active {
            let mut entries = raw_children(store, full_dir)?;
            for (child_full, st) in &mut entries {
                if st.file && crate::links::is_strm_name(child_full) {
                    let target = self.resolve_strm_full(store, child_full);
                    if target != *child_full {
                        if let Ok(Some(tst)) = raw_stat(store, &target) {
                            *st = tst;
                        }
                    }
                }
                if st.file {
                    let orig_full = child_full.clone();
                    if let Some((parent, leaf)) = child_full.rsplit_once('/') {
                        if let Ok(mapped) = self.0.ext_rules.logical(leaf, crate::processor_policy::NameMode::Plain, None) {
                            if mapped != leaf {
                                *child_full = format!("{parent}/{mapped}");
                            }
                        }
                    } else if let Ok(mapped) = self.0.ext_rules.logical(child_full, crate::processor_policy::NameMode::Plain, None) {
                        if mapped != *child_full {
                            *child_full = mapped.to_owned();
                        }
                    }
                    if st.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64 {
                        if let Ok(head) = store.read(&orig_full, 0, wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64) {
                            if let Some(hdr) = wps365_sdk::transform::CsCompHeader::parse(&head) {
                                st.size = hdr.original_len;
                            }
                        }
                    }
                }
            }
            return Ok(entries);
        }
        let rel_dir = self.rel_path(full_dir).to_owned();
        let phys_dir = self.resolve_phys_dir(store, full_dir)?;
        let raw_entries = raw_children(store, &phys_dir)?;

        let mut logical_map: BTreeMap<String, Stat> = BTreeMap::new();
        let mut consumed: BTreeSet<String> = BTreeSet::new();

        // Build lookup by raw leaf name.
        let mut by_leaf: BTreeMap<String, (String, Stat)> = BTreeMap::new();
        for (child_full, st) in &raw_entries {
            let leaf = child_full.rsplit('/').next().unwrap_or(child_full).to_owned();
            by_leaf.insert(leaf, (child_full.clone(), st.clone()));
        }

        // Pass 1: Collapse V4 manifests if codec is present (Windows).
        #[cfg(windows)]
        if let Some(ref codec) = self.0.v4_manifest_codec {
            for (leaf, (full_p, st)) in &by_leaf {
                if !st.file || consumed.contains(leaf) {
                    continue;
                }
                if !V4_MANIFEST_SUFFIXES.iter().any(|suf| leaf.ends_with(suf)) {
                    continue;
                }
                let Ok(bytes) = store.read_all(full_p) else {
                    continue;
                };
                let Ok(manifest) = codec.open(&bytes, self.0.v4_limits) else {
                    continue;
                };
                consumed.insert(leaf.clone());
                for m in &manifest.data_group.members {
                    let m_leaf = m.relative_path.rsplit('/').next().unwrap_or(&m.relative_path);
                    consumed.insert(m_leaf.to_owned());
                }
                if let Some(ref sg) = manifest.sidecar_group {
                    for m in &sg.members {
                        let m_leaf = m.relative_path.rsplit('/').next().unwrap_or(&m.relative_path);
                        consumed.insert(m_leaf.to_owned());
                    }
                }
                let logical_rel = if rel_dir.is_empty() {
                    manifest.logical_name.clone()
                } else {
                    format!("{rel_dir}/{}", manifest.logical_name)
                };
                logical_map.insert(
                    self.join_full(&logical_rel),
                    Stat {
                        file: true,
                        size: manifest.logical_bytes,
                        modified: st.modified.clone(),
                    },
                );
            }
        }

        // Pass 2: Collapse OpenList chunk folders (`[openlist_chunk]<name>`).
        for (leaf, (full_p, st)) in &by_leaf {
            if st.file || consumed.contains(leaf) {
                continue;
            }
            let Some(logical_name) = leaf.strip_prefix(OPENLIST_PREFIX).filter(|s| !s.is_empty())
            else {
                continue;
            };
            if let Ok(parts) = collect_openlist_parts(store, full_p) {
                if !parts.is_empty() {
                    let total_size: u64 = parts.iter().map(|(_, s)| s.size).sum();
                    let latest = parts
                        .iter()
                        .filter_map(|(_, s)| s.modified.clone())
                        .max()
                        .or_else(|| st.modified.clone());
                    consumed.insert(leaf.clone());
                    let logical_rel = if rel_dir.is_empty() {
                        logical_name.to_owned()
                    } else {
                        format!("{rel_dir}/{logical_name}")
                    };
                    logical_map.insert(
                        self.join_full(&logical_rel),
                        Stat {
                            file: true,
                            size: total_size,
                            modified: latest,
                        },
                    );
                }
            }
        }

        // Pass 3: Collapse rclone compress pairs (`<name>.<b64size>.gz`/`.zst` or `<name>.bin` + `<name>.json`).
        for (leaf, (full_p, st)) in &by_leaf {
            if !st.file || consumed.contains(leaf) {
                continue;
            }
            let Some((logical_leaf, mode)) = parse_rclone_compress_data_name(leaf) else {
                continue;
            };
            let meta_leaf = format!("{logical_leaf}.json");
            let Some((meta_full, meta_st)) = by_leaf.get(&meta_leaf) else {
                continue;
            };
            if !meta_st.file || consumed.contains(&meta_leaf) {
                continue;
            }
            let plain_size = read_rclone_compress_plain_size(store, meta_full, leaf, mode);
            let Some(plain_size) = plain_size else {
                continue;
            };
            consumed.insert(leaf.clone());
            consumed.insert(meta_leaf);
            let logical_rel = if rel_dir.is_empty() {
                logical_leaf.clone()
            } else {
                format!("{rel_dir}/{logical_leaf}")
            };
            logical_map.insert(
                self.join_full(&logical_rel),
                Stat {
                    file: true,
                    size: plain_size,
                    modified: st.modified.clone(),
                },
            );
            let _ = full_p;
        }

        // Pass 4: Collapse rclone chunker sets (`<base>.rclone_chunk.###[_txn]` + optional `<base>` metadata).
        let mut rclone_groups: BTreeMap<String, Vec<(u64, String, String, Stat)>> = BTreeMap::new();
        for (leaf, (full_p, st)) in &by_leaf {
            if !st.file || consumed.contains(leaf) {
                continue;
            }
            if let Some((base, idx)) = parse_rclone_chunker_part_name(leaf) {
                rclone_groups
                    .entry(base)
                    .or_default()
                    .push((idx, leaf.clone(), full_p.clone(), st.clone()));
            }
        }
        for (base, mut parts) in rclone_groups {
            parts.sort_by_key(|(idx, _, _, _)| *idx);
            let meta_size = by_leaf
                .get(&base)
                .filter(|(_, s)| s.file && s.size > 0 && s.size <= 1023)
                .and_then(|(mp, _)| {
                    read_rclone_chunker_meta(store, mp).ok().map(|m| m.size)
                });
            let total_size = meta_size.unwrap_or_else(|| parts.iter().map(|(_, _, _, s)| s.size).sum());
            let latest = parts.iter().filter_map(|(_, _, _, s)| s.modified.clone()).max();
            for (_, leaf, _, _) in &parts {
                consumed.insert(leaf.clone());
            }
            if meta_size.is_some() {
                consumed.insert(base.clone());
            }
            let logical_rel = if rel_dir.is_empty() {
                base.clone()
            } else {
                format!("{rel_dir}/{base}")
            };
            logical_map.insert(
                self.join_full(&logical_rel),
                Stat {
                    file: true,
                    size: total_size,
                    modified: latest,
                },
            );
        }

        // Pass 5: Collapse numeric split parts (`<base>.001`, `<base>.002`, ... with >=2 parts starting at 1).
        let mut num_groups: BTreeMap<String, Vec<(u64, String, Stat)>> = BTreeMap::new();
        for (leaf, (_, st)) in &by_leaf {
            if !st.file || consumed.contains(leaf) {
                continue;
            }
            if let Some((base, idx)) = parse_numeric_split_part(leaf) {
                num_groups
                    .entry(base)
                    .or_default()
                    .push((idx, leaf.clone(), st.clone()));
            }
        }
        for (base, mut parts) in num_groups {
            parts.sort_by_key(|(idx, _, _)| *idx);
            let contiguous = parts.len() >= 2
                && parts
                    .iter()
                    .enumerate()
                    .all(|(i, (idx, _, _))| *idx == (i as u64) + 1);
            if !contiguous {
                continue;
            }
            let total_size: u64 = parts.iter().map(|(_, _, s)| s.size).sum();
            let latest = parts.iter().filter_map(|(_, _, s)| s.modified.clone()).max();
            for (_, leaf, _) in &parts {
                consumed.insert(leaf.clone());
            }
            let logical_rel = if rel_dir.is_empty() {
                base.clone()
            } else {
                format!("{rel_dir}/{base}")
            };
            logical_map.insert(
                self.join_full(&logical_rel),
                Stat {
                    file: true,
                    size: total_size,
                    modified: latest,
                },
            );
        }

        // Pass 6: Remaining entries (decrypt filenames & adjust encrypted `.bin` sizes).
        for (leaf, (full_p, mut st)) in by_leaf {
            if consumed.contains(&leaf) {
                continue;
            }
            let mut logical_leaf = if self.0.name_mode != NameEncryptionMode::Off {
                self.decrypt_leaf(&leaf)
            } else {
                leaf.clone()
            };
            if st.file && self.0.name_mode == NameEncryptionMode::Off {
                let candidate_base = logical_leaf.strip_suffix(".bin").map(str::to_owned);
                let eff_base = candidate_base.as_deref().map(|b| {
                    let r = if rel_dir.is_empty() {
                        b.to_owned()
                    } else {
                        format!("{rel_dir}/{b}")
                    };
                    self.effective_for_rel(&r)
                });
                if let (Some(base), Some(eff)) = (candidate_base, eff_base) {
                    if eff.encrypt && eff.compress == CompressModeV2::Off {
                        if let Some(plain_sz) = rclone_crypt_plaintext_size(st.size) {
                            logical_leaf = base;
                            st.size = plain_sz;
                        }
                    } else if eff.encrypt && eff.compress != CompressModeV2::Off {
                        logical_leaf = base;
                        if let Ok(plain_sz) = self.decoded_size_cached(store, &full_p, &st, eff) {
                            st.size = plain_sz;
                        }
                    }
                } else if self.0.default_encrypt || self.0.default_compress != CompressModeV2::Off {
                    let r = if rel_dir.is_empty() {
                        logical_leaf.clone()
                    } else {
                        format!("{rel_dir}/{logical_leaf}")
                    };
                    let eff = self.effective_for_rel(&r);
                    if eff.encrypt && eff.compress == CompressModeV2::Off {
                        if let Some(plain_sz) = rclone_crypt_plaintext_size(st.size) {
                            st.size = plain_sz;
                        }
                    } else if eff.active() {
                        if let Ok(plain_sz) = self.decoded_size_cached(store, &full_p, &st, eff) {
                            st.size = plain_sz;
                        }
                    }
                }
            } else if st.file && self.0.name_mode != NameEncryptionMode::Off {
                let r = if rel_dir.is_empty() {
                    logical_leaf.clone()
                } else {
                    format!("{rel_dir}/{logical_leaf}")
                };
                let eff = self.effective_for_rel(&r);
                if eff.encrypt && eff.compress == CompressModeV2::Off {
                    if let Some(plain_sz) = rclone_crypt_plaintext_size(st.size) {
                        st.size = plain_sz;
                    }
                } else if eff.active() {
                    if let Ok(plain_sz) = self.decoded_size_cached(store, &full_p, &st, eff) {
                        st.size = plain_sz;
                    }
                }
            }
            if st.file && self.0.name_mode == NameEncryptionMode::Off {
                if let Ok(mapped) = self.0.ext_rules.logical(&logical_leaf, crate::processor_policy::NameMode::Plain, None) {
                    logical_leaf = mapped.to_owned();
                }
            }
            let logical_rel = if rel_dir.is_empty() {
                logical_leaf
            } else {
                format!("{rel_dir}/{logical_leaf}")
            };
            logical_map
                .entry(self.join_full(&logical_rel))
                .or_insert(st);
        }

        // Pass 7: Expose read-only catalog entries under this directory.
        if !self.0.catalog_entries.is_empty() {
            let dir_lc = rel_dir.to_lowercase();
            let mut subdirs: BTreeSet<String> = BTreeSet::new();
            for entry in self.0.catalog_entries.values() {
                let (parent, _leaf) = entry.logical_path.rsplit_once('/').unwrap_or(("", &entry.logical_path));
                if parent == dir_lc {
                    logical_map
                        .entry(self.join_full(&entry.logical_path))
                        .or_insert(Stat {
                            file: true,
                            size: entry.size,
                            modified: None,
                        });
                } else if dir_lc.is_empty() {
                    let first = entry.logical_path.split('/').next().unwrap_or("");
                    if !first.is_empty() && entry.logical_path.contains('/') {
                        subdirs.insert(first.to_owned());
                    }
                } else if let Some(rest) = entry
                    .logical_path
                    .strip_prefix(&dir_lc)
                    .and_then(|r| r.strip_prefix('/'))
                {
                    if let Some((sub, _)) = rest.split_once('/') {
                        subdirs.insert(format!("{dir_lc}/{sub}"));
                    }
                }
            }
            for sub in subdirs {
                logical_map.entry(self.join_full(&sub)).or_insert(Stat {
                    file: false,
                    size: 0,
                    modified: None,
                });
            }
        }

        Ok(logical_map.into_iter().collect())
    }

    fn resolve_physical_entry(
        &self,
        store: &Store,
        full_path: &str,
    ) -> Result<Option<PhysicalMatch>> {
        let rel = self.rel_path(full_path);
        if rel.is_empty() {
            return Ok(None);
        }
        // Check read-only catalog first for virtual packed entries.
        let rel_lc = rel.to_lowercase();
        let (phys_parent, logical_leaf, _) = self.resolve_phys_parent_and_leaf(store, full_path)?;

        // Check if a V4 manifest matches in the physical parent.
        #[cfg(windows)]
        if let Some(ref codec) = self.0.v4_manifest_codec {
            for suf in V4_MANIFEST_SUFFIXES {
                let candidate_leaf = format!("{logical_leaf}{suf}");
                let candidate = join_child(&phys_parent, &candidate_leaf);
                if let Ok(Some(st)) = raw_stat(store, &candidate) {
                    if st.file {
                        if let Ok(raw) = store.read_all(&candidate) {
                            if let Ok(manifest) = codec.open(&raw, self.0.v4_limits) {
                                return Ok(Some(PhysicalMatch::V4Manifest {
                                    manifest_path: candidate,
                                    manifest_stat: st,
                                    manifest,
                                }));
                            }
                        }
                    }
                }
            }
        }

        // Check OpenList chunk folder.
        let ol_folder = join_child(&phys_parent, &format!("{OPENLIST_PREFIX}{logical_leaf}"));
        if let Ok(Some(st)) = raw_stat(store, &ol_folder) {
            if !st.file {
                let parts = collect_openlist_parts(store, &ol_folder)?;
                if !parts.is_empty() {
                    let total_size = parts.iter().map(|(_, s)| s.size).sum();
                    let latest = parts
                        .iter()
                        .filter_map(|(_, s)| s.modified.clone())
                        .max()
                        .or(st.modified);
                    return Ok(Some(PhysicalMatch::OpenListFolder {
                        folder_path: ol_folder,
                        part_paths: parts,
                        total_size,
                        latest_modified: latest,
                    }));
                }
            }
        }

        // Check rclone compress pair (`<leaf>.json` + `<leaf>.<b64size>.gz`/`.zst` or `<leaf>.bin`).
        let meta_leaf = format!("{logical_leaf}.json");
        let meta_full = join_child(&phys_parent, &meta_leaf);
        let raw_list = raw_children(store, &phys_parent).unwrap_or_default();
        if raw_list
            .iter()
            .any(|(p, s)| s.file && p.rsplit('/').next() == Some(meta_leaf.as_str()))
        {
            for (child_full, child_st) in &raw_list {
                if !child_st.file {
                    continue;
                }
                let child_leaf = child_full.rsplit('/').next().unwrap_or(child_full);
                let Some((base, mode)) = parse_rclone_compress_data_name(child_leaf) else {
                    continue;
                };
                if base == logical_leaf {
                    if let Some(plain_size) =
                        read_rclone_compress_plain_size(store, &meta_full, child_leaf, mode)
                    {
                        return Ok(Some(PhysicalMatch::CompressPair {
                            data_path: child_full.clone(),
                            data_name: child_leaf.to_owned(),
                            data_stat: child_st.clone(),
                            meta_path: meta_full,
                            plain_size,
                        }));
                    }
                }
            }
        }

        // Check rclone chunker parts.
        let mut rclone_parts: Vec<(u64, String, Stat)> = Vec::new();
        for (child_full, child_st) in &raw_list {
            if !child_st.file {
                continue;
            }
            let child_leaf = child_full.rsplit('/').next().unwrap_or(child_full);
            if let Some((base, idx)) = parse_rclone_chunker_part_name(child_leaf) {
                if base == logical_leaf {
                    rclone_parts.push((idx, child_full.clone(), child_st.clone()));
                }
            }
        }
        if !rclone_parts.is_empty() {
            rclone_parts.sort_by_key(|(idx, _, _)| *idx);
            let meta_candidate = join_child(&phys_parent, &logical_leaf);
            let (meta_path, meta_size, marker) = match raw_stat(store, &meta_candidate)? {
                Some(ms) if ms.file && ms.size > 0 && ms.size <= 1023 => {
                    // A corrupt marker must not silently become a metadata-free split.
                    let m = read_rclone_chunker_meta(store, &meta_candidate)?;
                    let checked = m.blake3.is_some() || m.md5.is_some() || m.sha1.is_some();
                    if checked {
                        ensure!(m.nchunks as usize == rclone_parts.len()
                            && rclone_parts.iter().enumerate().all(|(i, (n, _, _))| *n == i as u64 + 1)
                            && rclone_parts.iter().try_fold(0u64, |size, (_, _, st)| size.checked_add(st.size)) == Some(m.size),
                            "split parts differ from metadata");
                    }
                    (Some(meta_candidate), Some(m.size), checked.then_some(m))
                }
                Some(_) => bail!("invalid split marker or conflicting base object"),
                None => (None, None, None),
            };
            let total_size = meta_size
                .unwrap_or_else(|| rclone_parts.iter().map(|(_, _, s)| s.size).sum());
            let latest = rclone_parts
                .iter()
                .filter_map(|(_, _, s)| s.modified.clone())
                .max();
            return Ok(Some(PhysicalMatch::SplitParts {
                part_paths: rclone_parts.into_iter().map(|(_, p, s)| (p, s)).collect(),
                meta_path,
                marker,
                total_size,
                latest_modified: latest,
            }));
        }

        // Check numeric split parts (`<leaf>.001`, `.002`, ...).
        let mut num_parts: Vec<(u64, String, Stat)> = Vec::new();
        for (child_full, child_st) in &raw_list {
            if !child_st.file {
                continue;
            }
            let child_leaf = child_full.rsplit('/').next().unwrap_or(child_full);
            if let Some((base, idx)) = parse_numeric_split_part(child_leaf) {
                if base == logical_leaf {
                    num_parts.push((idx, child_full.clone(), child_st.clone()));
                }
            }
        }
        if num_parts.len() >= 2 {
            num_parts.sort_by_key(|(idx, _, _)| *idx);
            if num_parts
                .iter()
                .enumerate()
                .all(|(i, (idx, _, _))| *idx == (i as u64) + 1)
            {
                let total_size = num_parts.iter().map(|(_, _, s)| s.size).sum();
                let latest = num_parts
                    .iter()
                    .filter_map(|(_, _, s)| s.modified.clone())
                    .max();
                return Ok(Some(PhysicalMatch::SplitParts {
                    part_paths: num_parts.into_iter().map(|(_, p, s)| (p, s)).collect(),
                    meta_path: None,
                    marker: None,
                    total_size,
                    latest_modified: latest,
                }));
            }
        }

        // Check encrypted filename match (when name_mode != Off).
        if self.0.name_mode != NameEncryptionMode::Off {
            if self.0.name_mode == NameEncryptionMode::Auto {
                if let Some((child_full, st)) = raw_list.iter().find(|(p, _)| {
                    let leaf = p.rsplit('/').next().unwrap_or(p);
                    self.decrypt_leaf(leaf) == logical_leaf
                }) {
                    return Ok(Some(PhysicalMatch::Single {
                        phys_path: child_full.clone(),
                        stat: st.clone(),
                        is_rclone_crypt_bin: false,
                    }));
                }
            }
            let enc_leaf = self.encrypt_leaf(&logical_leaf)?;
            let enc_full = join_child(&phys_parent, &enc_leaf);
            if let Some(st) = raw_stat(store, &enc_full)? {
                return Ok(Some(PhysicalMatch::Single {
                    phys_path: enc_full,
                    stat: st,
                    is_rclone_crypt_bin: false,
                }));
            }
        } else {
            // Check `<leaf>.bin` (rclone crypt suffix-on-name-off convention) when encryption is active.
            let eff = self.effective_for_rel(rel);
            if eff.encrypt {
                let bin_full = join_child(&phys_parent, &format!("{logical_leaf}.bin"));
                if let Some(st) = raw_stat(store, &bin_full)? {
                    if st.file {
                        return Ok(Some(PhysicalMatch::Single {
                            phys_path: bin_full,
                            stat: st,
                            is_rclone_crypt_bin: true,
                        }));
                    }
                }
            }
            // Check extension-mapped / dotfile-compat stored filename
            // (e.g. `app.exe` -> `app.exe.clsy`, `.config` -> `_csdot_.config`)
            // before falling back to the literal path so pre-rule files remain readable.
            if let Ok(mapped) = self.0.ext_rules.stored(&logical_leaf, crate::processor_policy::NameMode::Plain) {
                if mapped.as_ref() != logical_leaf.as_str() {
                    let mapped_full = join_child(&phys_parent, mapped.as_ref());
                    if let Some(st) = raw_stat(store, &mapped_full)? {
                        if st.file {
                            return Ok(Some(PhysicalMatch::Single {
                                phys_path: mapped_full,
                                stat: st,
                                is_rclone_crypt_bin: false,
                            }));
                        }
                    }
                }
            }
            // Direct single-object path.
            let direct_full = join_child(&phys_parent, &logical_leaf);
            if let Some(st) = raw_stat(store, &direct_full)? {
                return Ok(Some(PhysicalMatch::Single {
                    phys_path: direct_full,
                    stat: st,
                    is_rclone_crypt_bin: false,
                }));
            }
            // Unconditional `.clsy` / `_csdot_` fallback even when local `extension_rules` is empty.
            let base_leaf = if crate::extension_rules::needs_dotfile_compat(&logical_leaf) {
                format!("{}{logical_leaf}", crate::extension_rules::DOTFILE_COMPAT_PREFIX)
            } else {
                logical_leaf.clone()
            };
            for cand in [
                format!("{base_leaf}.{}", crate::extension_rules::DEFAULT_SUFFIX),
                base_leaf,
            ] {
                if cand == logical_leaf {
                    continue;
                }
                let cand_full = join_child(&phys_parent, &cand);
                if let Some(st) = raw_stat(store, &cand_full)? {
                    if st.file {
                        return Ok(Some(PhysicalMatch::Single {
                            phys_path: cand_full,
                            stat: st,
                            is_rclone_crypt_bin: false,
                        }));
                    }
                }
            }
        }

        // Fall back to read-only catalog entry if present.
        if let Some(cat) = self.0.catalog_entries.get(&rel_lc) {
            return Ok(Some(PhysicalMatch::CatalogReadOnly(cat.clone())));
        }

        Ok(None)
    }

    pub fn stat_logical(&self, store: &Store, full_path: &str) -> Result<Option<Stat>> {
        let full_path_owned = self.resolve_strm_full(store, full_path);
        let full_path = full_path_owned.as_str();
        if !self.0.active {
            let mut resolved_path = full_path.to_owned();
            let mut st_opt = raw_stat(store, full_path)?;
            if st_opt.is_none() {
                let (parent, leaf) = match full_path.rsplit_once('/') {
                    Some((p, l)) => (p, l),
                    None => ("", full_path),
                };
                let base_leaf = if crate::extension_rules::needs_dotfile_compat(leaf) {
                    format!("{}{leaf}", crate::extension_rules::DOTFILE_COMPAT_PREFIX)
                } else {
                    leaf.to_owned()
                };
                for cand in [
                    format!("{base_leaf}.{}", crate::extension_rules::DEFAULT_SUFFIX),
                    base_leaf,
                ] {
                    if cand == leaf {
                        continue;
                    }
                    let cand_full = join_child(parent, &cand);
                    if let Some(found) = raw_stat(store, &cand_full)? {
                        resolved_path = cand_full;
                        st_opt = Some(found);
                        break;
                    }
                }
            }
            if let Some(ref mut st) = st_opt {
                if st.file && st.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64 {
                    if let Ok(head) = store.read(&resolved_path, 0, wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64) {
                        if let Some(hdr) = wps365_sdk::transform::CsCompHeader::parse(&head) {
                            st.size = hdr.original_len;
                        }
                    }
                }
            }
            return Ok(st_opt);
        }
        if full_path.is_empty() || full_path == self.0.prefix {
            return raw_stat(store, full_path);
        }
        let rel = self.rel_path(full_path);
        let eff = self.effective_for_rel(rel);
        match self.resolve_physical_entry(store, full_path)? {
            None => {
                // Check if this is a virtual directory implied by catalog entries.
                let dir_prefix = format!("{}/", rel.to_lowercase());
                if self
                    .0
                    .catalog_entries
                    .keys()
                    .any(|k| k.starts_with(&dir_prefix))
                {
                    return Ok(Some(Stat {
                        file: false,
                        size: 0,
                        modified: None,
                    }));
                }
                Ok(None)
            }
            Some(PhysicalMatch::CompressPair {
                data_stat,
                plain_size,
                ..
            }) => Ok(Some(Stat {
                file: true,
                size: plain_size,
                modified: data_stat.modified,
            })),
            Some(PhysicalMatch::SplitParts {
                total_size,
                latest_modified,
                ..
            })
            | Some(PhysicalMatch::OpenListFolder {
                total_size,
                latest_modified,
                ..
            }) => Ok(Some(Stat {
                file: true,
                size: total_size,
                modified: latest_modified,
            })),
            #[cfg(windows)]
            Some(PhysicalMatch::V4Manifest {
                manifest_stat,
                manifest,
                ..
            }) => Ok(Some(Stat {
                file: true,
                size: manifest.logical_bytes,
                modified: manifest_stat.modified,
            })),
            Some(PhysicalMatch::CatalogReadOnly(cat)) => Ok(Some(Stat {
                file: true,
                size: cat.size,
                modified: None,
            })),
            Some(PhysicalMatch::Single {
                phys_path,
                mut stat,
                is_rclone_crypt_bin,
            }) => {
                if stat.file && (is_rclone_crypt_bin || eff.active()) {
                    if eff.encrypt && eff.compress == CompressModeV2::Off {
                        if let Some(plain_sz) = rclone_crypt_plaintext_size(stat.size) {
                            stat.size = plain_sz;
                        }
                    } else if eff.active() {
                        if let Ok(plain_sz) = self.decoded_size_cached(store, &phys_path, &stat, eff)
                        {
                            stat.size = plain_sz;
                        }
                    }
                } else if stat.file && stat.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64 {
                    if let Ok(head) = store.read(&phys_path, 0, wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64) {
                        if let Some(hdr) = wps365_sdk::transform::CsCompHeader::parse(&head) {
                            stat.size = hdr.original_len;
                        }
                    }
                }
                Ok(Some(stat))
            }
        }
    }

    fn cached_slice(&self, key: &CacheKey, pos: u64, len: u64) -> Result<Option<Bytes>> {
        // Keep the file alive through eviction, but never suspend with the cache locked.
        let hit = self.0.cache.lock().unwrap_or_else(|e| e.into_inner()).lookup(key);
        let Some((file, size)) = hit else { return Ok(None) };
        ensure!(pos.checked_add(len).is_some_and(|end| end <= size), "range beyond decoded plaintext length");
        let mut buf = vec![0u8; usize::try_from(len)?];
        Reader::new(file.as_file(), pos)?.read_exact(&mut buf)?;
        Ok(Some(Bytes::from(buf)))
    }

    fn decoded_size_cached(
        &self,
        store: &Store,
        phys_path: &str,
        st: &Stat,
        eff: wps365_sdk::transform::TransformEffectiveV2,
    ) -> Result<u64> {
        let key = CacheKey {
            phys_path: phys_path.to_owned(),
            size: st.size,
            modified: st.modified.clone(),
        };
        if let Some(entry) = self
            .0
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entries
            .get(&key)
        {
            return Ok(entry.len);
        }
        let (file, len) = self.decode_single_to_temp(store, phys_path, st, eff)?;
        self.0
            .cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key, file, len);
        Ok(len)
    }

    fn decode_single_to_temp(
        &self,
        store: &Store,
        phys_path: &str,
        st: &Stat,
        eff: wps365_sdk::transform::TransformEffectiveV2,
    ) -> Result<(tempfile::NamedTempFile, u64)> {
        let raw_file = tempfile::NamedTempFile::new()?;
        let mut output = Writer::new(raw_file.as_file(), 0)?;
        let mut pos = 0u64;
        while pos < st.size {
            let n = (st.size - pos).min(4 << 20);
            let chunk = store.read(phys_path, pos, n)?;
            ensure!(chunk.len() as u64 == n, "short storage read");
            output.write_all(&chunk)?;
            pos += n;
        }
        drop(output);

        let out_file = tempfile::NamedTempFile::new()?;
        let expected_legacy = eff.active().then_some(eff);
        let (decoded_len, _detected) = transform::decode_self_describing_file(
            raw_file.path(),
            out_file.path(),
            self.0.crypt.as_ref(),
            expected_legacy,
        )?;
        Ok((out_file, decoded_len))
    }

    pub fn read_logical_range(
        &self,
        store: &Store,
        full_path: &str,
        pos: u64,
        len: u64,
    ) -> Result<Bytes> {
        self.read_stream_range(store, full_path, pos, len, &SplitVerifier::default())
    }

    pub(super) fn read_stream_range(
        &self,
        store: &Store,
        full_path: &str,
        pos: u64,
        len: u64,
        verifier: &SplitVerifier,
    ) -> Result<Bytes> {
        let full_path_owned = self.resolve_strm_full(store, full_path);
        let full_path = full_path_owned.as_str();
        if !self.0.active {
            store.check_serve_path(full_path)?;
            let mut target_path = full_path.to_owned();
            if raw_stat(store, &target_path)?.is_none() {
                let (parent, leaf) = match full_path.rsplit_once('/') {
                    Some((p, l)) => (p, l),
                    None => ("", full_path),
                };
                let base_leaf = if crate::extension_rules::needs_dotfile_compat(leaf) {
                    format!("{}{leaf}", crate::extension_rules::DOTFILE_COMPAT_PREFIX)
                } else {
                    leaf.to_owned()
                };
                for cand in [
                    format!("{base_leaf}.{}", crate::extension_rules::DEFAULT_SUFFIX),
                    base_leaf,
                ] {
                    if cand == leaf {
                        continue;
                    }
                    let cand_full = join_child(parent, &cand);
                    if raw_stat(store, &cand_full)?.is_some() {
                        target_path = cand_full;
                        break;
                    }
                }
            }
            if let Ok(Some(st)) = raw_stat(store, &target_path) {
                if st.file && st.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64 {
                    if let Ok(head) = store.read(&target_path, 0, wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64) {
                        if wps365_sdk::transform::CsCompHeader::parse(&head).is_some() {
                            let eff = wps365_sdk::transform::TransformEffectiveV2::default();
                            let (tmp, decoded_len) = self.decode_single_to_temp(store, &target_path, &st, eff)?;
                            let end = pos.checked_add(len).context("range overflow")?;
                            ensure!(end <= decoded_len, "range beyond decoded plaintext");
                            let mut buf = vec![0u8; usize::try_from(len)?];
                            Reader::new(tmp.as_file(), pos)?.read_exact(&mut buf)?;
                            return Ok(Bytes::from(buf));
                        }
                    }
                }
            }
            return Ok(store.read(&target_path, pos, len)?.into());
        }
        if len == 0 {
            return Ok(Bytes::new());
        }
        let rel = self.rel_path(full_path);
        let eff = self.effective_for_rel(rel);
        let matched = self
            .resolve_physical_entry(store, full_path)?
            .with_context(|| format!("missing logical file: {full_path}"))?;

        if !matches!(&matched, PhysicalMatch::SplitParts { .. }) {
            ensure!(verifier.0.lock().unwrap_or_else(|e| e.into_inner()).is_none(),
                "split layout changed during read");
        }
        match matched {
            PhysicalMatch::CatalogReadOnly(cat) => {
                bail!(
                    "read-only catalog entry '{}' ({}) requires pack key/reader not mounted for serve",
                    cat.logical_path,
                    cat.source_label
                );
            }
            PhysicalMatch::CompressPair {
                data_path,
                data_name,
                data_stat,
                meta_path,
                plain_size,
            } => {
                let key = CacheKey {
                    phys_path: data_path.clone(),
                    size: data_stat.size,
                    modified: data_stat.modified.clone(),
                };
                if let Some(slice) = self.cached_slice(&key, pos, len)? {
                    return Ok(slice);
                }
                let meta_bytes = store.read_all(&meta_path)?;
                let data_bytes = store.read_all(&data_path)?;
                let plain = decompress_rclone_parts_bounded(
                    &data_name,
                    &data_bytes,
                    &meta_bytes,
                    MAX_PAIR_PLAIN_BYTES,
                    MAX_SIDECAR_BYTES,
                )?;
                ensure!(
                    plain.len() as u64 == plain_size,
                    "rclone compress pair decoded length mismatch"
                );
                let tmp = tempfile::NamedTempFile::new()?;
                Writer::new(tmp.as_file(), 0)?.write_all(&plain)?;
                let end = pos
                    .checked_add(len)
                    .context("range overflow")?;
                ensure!(end <= plain.len() as u64, "range beyond decoded plaintext");
                let slice = Bytes::copy_from_slice(&plain[pos as usize..end as usize]);
                self.0
                    .cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, tmp, plain.len() as u64);
                Ok(slice)
            }
            PhysicalMatch::SplitParts { part_paths, marker, .. } => {
                let data = read_range_from_parts(store, &part_paths, pos, len)?;
                verifier.update(pos, &data, marker.as_ref())?;
                Ok(data)
            }
            PhysicalMatch::OpenListFolder { part_paths, .. } => {
                read_range_from_parts(store, &part_paths, pos, len)
            }
            #[cfg(windows)]
            PhysicalMatch::V4Manifest {
                manifest_path,
                manifest_stat,
                manifest,
            } => {
                let key = CacheKey {
                    phys_path: manifest_path.clone(),
                    size: manifest_stat.size,
                    modified: manifest_stat.modified.clone(),
                };
                if let Some(slice) = self.cached_slice(&key, pos, len)? {
                    return Ok(slice);
                }
                let parent = manifest_path
                    .rsplit_once('/')
                    .map_or("", |(p, _)| p);
                // Reassemble data wire stream into a temporary file, then decrypt/decompress.
                let data_wire = tempfile::NamedTempFile::new()?;
                let mut output = Writer::new(data_wire.as_file(), 0)?;
                for member in &manifest.data_group.members {
                    if !matches!(
                        member.role,
                        crate::large_file_streaming_chunk::PhysicalMemberRole::DataChunk
                            | crate::large_file_streaming_chunk::PhysicalMemberRole::DataPlain
                    ) {
                        continue;
                    }
                    let m_leaf = member
                        .relative_path
                        .rsplit('/')
                        .next()
                        .unwrap_or(&member.relative_path);
                    let mp = join_child(parent, m_leaf);
                    let ms = raw_stat(store, &mp)?.context("missing V4 data part")?;
                    let mut mpos = 0u64;
                    while mpos < ms.size {
                        let n = (ms.size - mpos).min(4 << 20);
                        let b = store.read(&mp, mpos, n)?;
                        ensure!(b.len() as u64 == n, "short V4 data read");
                        output.write_all(&b)?;
                        mpos += n;
                    }
                }
                drop(output);

                let out_tmp = tempfile::NamedTempFile::new()?;
                let decoded_len = if manifest.transform.encrypt {
                    let crypt = self.require_crypt()?;
                    if manifest.transform.compress != CompressModeV2::Off {
                        let dec = tempfile::NamedTempFile::new()?;
                        crypt.decrypt(input(data_wire.as_file())?, &mut Writer::new(dec.as_file(), 0)?)?;
                        match manifest.transform.compress {
                            CompressModeV2::Gzip => {
                                transform::gzip_decompress(input(dec.as_file())?, &mut Writer::new(out_tmp.as_file(), 0)?)?
                            }
                            CompressModeV2::Zstd => {
                                transform::zstd_decompress(input(dec.as_file())?, &mut Writer::new(out_tmp.as_file(), 0)?)?
                            }
                            CompressModeV2::Off => unreachable!(),
                        }
                    } else {
                        crypt.decrypt(input(data_wire.as_file())?, &mut Writer::new(out_tmp.as_file(), 0)?)?
                    }
                } else {
                    match manifest.transform.compress {
                        CompressModeV2::Gzip => {
                            transform::gzip_decompress(input(data_wire.as_file())?, &mut Writer::new(out_tmp.as_file(), 0)?)?
                        }
                        CompressModeV2::Zstd => {
                            transform::zstd_decompress(input(data_wire.as_file())?, &mut Writer::new(out_tmp.as_file(), 0)?)?
                        }
                        CompressModeV2::Off => {
                            std::io::copy(&mut input(data_wire.as_file())?, &mut Writer::new(out_tmp.as_file(), 0)?)?
                        }
                    }
                };
                ensure!(
                    decoded_len == manifest.logical_bytes,
                    "V4 decoded length mismatch"
                );
                let end = pos.checked_add(len).context("range overflow")?;
                ensure!(end <= decoded_len, "range beyond V4 plaintext");
                let mut buf = vec![0u8; usize::try_from(len)?];
                Reader::new(out_tmp.as_file(), pos)?.read_exact(&mut buf)?;
                self.0
                    .cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, out_tmp, decoded_len);
                Ok(Bytes::from(buf))
            }
            PhysicalMatch::Single {
                phys_path,
                stat,
                is_rclone_crypt_bin,
            } => {
                if !is_rclone_crypt_bin && !eff.active() {
                    let is_self_describing = stat.size >= wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64
                        && store
                            .read(&phys_path, 0, (CRYPT_HEADER_SIZE as u64).min(stat.size))
                            .ok()
                            .is_some_and(|head| {
                                !matches!(
                                    wps365_sdk::transform::probe_self_describing_header(&head),
                                    wps365_sdk::transform::SelfDescribingKind::Plain
                                )
                            });
                    if !is_self_describing {
                        store.check_serve_path(&phys_path)?;
                        return Ok(store.read(&phys_path, pos, len)?.into());
                    }
                }
                let key = CacheKey {
                    phys_path: phys_path.clone(),
                    size: stat.size,
                    modified: stat.modified.clone(),
                };
                if let Some(slice) = self.cached_slice(&key, pos, len)? {
                    return Ok(slice);
                }
                let (tmp, decoded_len) =
                    self.decode_single_to_temp(store, &phys_path, &stat, eff)?;
                let end = pos.checked_add(len).context("range overflow")?;
                ensure!(end <= decoded_len, "range beyond decoded plaintext");
                let mut buf = vec![0u8; usize::try_from(len)?];
                Reader::new(tmp.as_file(), pos)?.read_exact(&mut buf)?;
                self.0
                    .cache
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(key, tmp, decoded_len);
                Ok(Bytes::from(buf))
            }
        }
    }

    pub fn write_logical_file(&self, store: &Store, full_path: &str, src: &Path) -> Result<()> {
        if !self.0.active {
            return store.publish(full_path, src);
        }
        let rel = self.rel_path(full_path);
        let rel_lc = rel.to_lowercase();
        if self.0.catalog_entries.contains_key(&rel_lc) {
            bail!("packed catalog entry is read-only via serve; refusing overwrite");
        }
        let eff = self.effective_for_rel(rel);
        let encoder = self.0.policy.as_ref()
            .map(|policy| policy.transform_for_path(rel)).transpose()?.flatten();
        let level = encoder.map_or(self.0.compress_level, |t| t.config().gzip_level);
        let (phys_parent, logical_leaf, _) = self.resolve_phys_parent_and_leaf(store, full_path)?;
        if !phys_parent.is_empty() {
            store.mkdir(&phys_parent)?;
        }

        let plain_len = std::fs::metadata(src)?.len();
        let compress_allowed = eff.compress != CompressModeV2::Off && {
            let src_handle = std::fs::File::open(src)?;
            transform::should_attempt_compression_for_file(Some(&logical_leaf), &src_handle, plain_len)?
        };

        // Route 1: Split mode active and source exceeds split threshold.
        if self.0.split_mode != SplitMode::Off && plain_len > self.0.split_threshold_bytes {
            return self.write_split_file(store, &phys_parent, &logical_leaf, src, plain_len);
        }

        // Route 2: rclone two-object compress pair (`compress != Off && !encrypt && name_mode == Off`).
        if compress_allowed
            && !eff.encrypt
            && self.0.name_mode == NameEncryptionMode::Off
            && plain_len <= MAX_PAIR_PLAIN_BYTES as u64
        {
            let mut plain = Vec::with_capacity(usize::try_from(plain_len)?);
            input(&std::fs::File::open(src)?)?.take(plain_len + 1).read_to_end(&mut plain)?;
            ensure!(plain.len() as u64 == plain_len, "staged file size changed");
            let parts = match eff.compress {
                CompressModeV2::Gzip => {
                    compress_rclone_parts(&logical_leaf, &plain, level)?
                }
                CompressModeV2::Zstd => {
                    compress_rclone_zstd_parts(&logical_leaf, &plain, level)?
                }
                CompressModeV2::Off => unreachable!(),
            };
            // Remove any prior pair data sibling with a different size suffix.
            if let Ok(existing) = raw_children(store, &phys_parent) {
                for (child_full, st) in existing {
                    if !st.file {
                        continue;
                    }
                    let leaf = child_full.rsplit('/').next().unwrap_or(&child_full);
                    if let Some((base, _)) = parse_rclone_compress_data_name(leaf) {
                        if base == logical_leaf && leaf != parts.data_name {
                            let _ = store.delete_file(&child_full);
                        }
                    }
                }
            }
            let data_path = join_child(&phys_parent, &parts.data_name);
            let meta_path = join_child(&phys_parent, &parts.metadata_name);
            store.put_bytes(&data_path, &parts.data)?;
            store.put_bytes(&meta_path, &parts.metadata)?;
            self.invalidate_prefix(&data_path);
            return Ok(());
        }

        // Route 3: Single object (TransformV2 compress+encrypt, or RcloneCrypt, or extension-mapped, or raw).
        let target_leaf = if self.0.name_mode != NameEncryptionMode::Off {
            self.encrypt_leaf(&logical_leaf)?
        } else if eff.encrypt {
            format!("{logical_leaf}.bin")
        } else {
            self.0.ext_rules.stored(&logical_leaf, crate::processor_policy::NameMode::Plain)?.into_owned()
        };
        let target_full = join_child(&phys_parent, &target_leaf);

        if eff.encrypt || compress_allowed {
            let tmp = tempfile::NamedTempFile::new()?;
            if compress_allowed {
                let comp_spool = tempfile::NamedTempFile::new()?;
                Writer::new(comp_spool.as_file(), 0)?
                    .write_all(&[0u8; transform::CS_COMP_HEADER_SIZE])?;
                let src_file = input(&std::fs::File::open(src)?)?;
                let orig_len = match eff.compress {
                    CompressModeV2::Gzip => {
                        transform::gzip_compress(
                            src_file,
                            &mut Writer::new(comp_spool.as_file(), transform::CS_COMP_HEADER_SIZE as u64)?,
                            level,
                        )?.0
                    }
                    CompressModeV2::Zstd => {
                        transform::zstd_compress(
                            src_file,
                            &mut Writer::new(comp_spool.as_file(), transform::CS_COMP_HEADER_SIZE as u64)?,
                            level,
                        )?
                    }
                    CompressModeV2::Off => unreachable!(),
                };
                let header = transform::CsCompHeader {
                    codec: eff.compress,
                    original_len: orig_len,
                }
                .encode();
                Writer::new(comp_spool.as_file(), 0)?.write_all(&header)?;
                let comp_len = comp_spool.as_file().metadata()?.len();
                let saves_enough = comp_len < plain_len
                    && (comp_len as f64) <= (plain_len as f64) * transform::COMPRESS_MAX_RATIO;
                if saves_enough {
                    if eff.encrypt {
                        let crypt = self.require_crypt()?;
                        crypt.encrypt(input(comp_spool.as_file())?, &mut Writer::new(tmp.as_file(), 0)?)?;
                        store.publish(&target_full, tmp.path())?;
                    } else {
                        store.publish(&target_full, comp_spool.path())?;
                    }
                    self.invalidate_prefix(&target_full);
                    return Ok(());
                }
            }
            if eff.encrypt {
                let crypt = self.require_crypt()?;
                let src_file = input(&std::fs::File::open(src)?)?;
                crypt.encrypt(src_file, &mut Writer::new(tmp.as_file(), 0)?)?;
                store.publish(&target_full, tmp.path())?;
                self.invalidate_prefix(&target_full);
                return Ok(());
            }
        }

        store.publish(&target_full, src)?;
        self.invalidate_prefix(&target_full);
        Ok(())
    }

    fn write_split_file(
        &self,
        store: &Store,
        phys_parent: &str,
        logical_leaf: &str,
        src: &Path,
        plain_len: u64,
    ) -> Result<()> {
        let part_size = self.0.split_part_bytes;
        match self.0.split_mode {
            SplitMode::Off => unreachable!(),
            SplitMode::Rclone => {
                let mut f = input(&std::fs::File::open(src)?)?;
                let mut digest = blake3::Hasher::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut idx: u32 = 0;
                let mut remaining_in_file = plain_len;
                while remaining_in_file > 0 {
                    idx += 1;
                    let part_tmp = tempfile::NamedTempFile::new()?;
                    let mut output = Writer::new(part_tmp.as_file(), 0)?;
                    let mut part_left = part_size.min(remaining_in_file);
                    while part_left > 0 {
                        let to_read = (buf.len() as u64).min(part_left) as usize;
                        let n = f.read(&mut buf[..to_read])?;
                        ensure!(n > 0, "unexpected EOF splitting file");
                        digest.update(&buf[..n]);
                        output.write_all(&buf[..n])?;
                        part_left -= n as u64;
                        remaining_in_file -= n as u64;
                    }
                    drop(output);
                    let part_name = format!("{logical_leaf}{RCLONE_CHUNK_INFIX}{idx:03}");
                    let part_full = join_child(phys_parent, &part_name);
                    store.publish(&part_full, part_tmp.path())?;
                }
                let meta = RcloneMetadata {
                    ver: 1,
                    size: plain_len,
                    nchunks: idx,
                    blake3: Some(digest.finalize().to_hex().to_string()),
                    md5: None,
                    sha1: None,
                    txn: None,
                };
                let meta_bytes = meta.encode()?;
                let meta_full = join_child(phys_parent, logical_leaf);
                store.put_bytes(&meta_full, &meta_bytes)?;
                Ok(())
            }
            SplitMode::OpenList => {
                let folder = join_child(phys_parent, &format!("{OPENLIST_PREFIX}{logical_leaf}"));
                store.mkdir(&folder)?;
                let mut f = input(&std::fs::File::open(src)?)?;
                let mut buf = vec![0u8; 256 * 1024];
                let mut idx: u32 = 0;
                let mut remaining_in_file = plain_len;
                while remaining_in_file > 0 {
                    let part_tmp = tempfile::NamedTempFile::new()?;
                    let mut output = Writer::new(part_tmp.as_file(), 0)?;
                    let mut part_left = part_size.min(remaining_in_file);
                    while part_left > 0 {
                        let to_read = (buf.len() as u64).min(part_left) as usize;
                        let n = f.read(&mut buf[..to_read])?;
                        ensure!(n > 0, "unexpected EOF splitting file");
                        output.write_all(&buf[..n])?;
                        part_left -= n as u64;
                        remaining_in_file -= n as u64;
                    }
                    drop(output);
                    let part_full = join_child(&folder, &idx.to_string());
                    store.publish(&part_full, part_tmp.path())?;
                    idx += 1;
                }
                Ok(())
            }
            SplitMode::V4 => {
                bail!(
                    "V4 split writes require full Direct S3 route key_params/catalog orchestration; use direct-s3-route or rclone/openlist split mode"
                );
            }
        }
    }

    pub fn delete_logical(&self, store: &Store, full_path: &str) -> Result<()> {
        if !self.0.active {
            return store.delete_file(full_path);
        }
        let rel = self.rel_path(full_path).to_lowercase();
        if self.0.catalog_entries.contains_key(&rel) {
            bail!("packed catalog entry is read-only via serve; refusing delete");
        }
        let Some(matched) = self.resolve_physical_entry(store, full_path)? else {
            return Ok(());
        };
        match matched {
            PhysicalMatch::CatalogReadOnly(_) => {
                bail!("packed catalog entry is read-only via serve; refusing delete");
            }
            PhysicalMatch::CompressPair {
                data_path,
                meta_path,
                ..
            } => {
                store.delete_file(&data_path)?;
                store.delete_file(&meta_path)?;
                self.invalidate_prefix(&data_path);
                Ok(())
            }
            PhysicalMatch::SplitParts {
                part_paths,
                meta_path,
                ..
            } => {
                for (p, _) in part_paths {
                    store.delete_file(&p)?;
                }
                if let Some(mp) = meta_path {
                    store.delete_file(&mp)?;
                }
                Ok(())
            }
            PhysicalMatch::OpenListFolder { folder_path, .. } => store.delete_dir(&folder_path),
            #[cfg(windows)]
            PhysicalMatch::V4Manifest {
                manifest_path,
                manifest,
                ..
            } => {
                let parent = manifest_path.rsplit_once('/').map_or("", |(p, _)| p);
                for m in &manifest.data_group.members {
                    let m_leaf = m.relative_path.rsplit('/').next().unwrap_or(&m.relative_path);
                    let _ = store.delete_file(&join_child(parent, m_leaf));
                }
                if let Some(ref sg) = manifest.sidecar_group {
                    for m in &sg.members {
                        let m_leaf = m.relative_path.rsplit('/').next().unwrap_or(&m.relative_path);
                        let _ = store.delete_file(&join_child(parent, m_leaf));
                    }
                }
                store.delete_file(&manifest_path)?;
                self.invalidate_prefix(&manifest_path);
                Ok(())
            }
            PhysicalMatch::Single { phys_path, .. } => {
                store.delete_file(&phys_path)?;
                self.invalidate_prefix(&phys_path);
                Ok(())
            }
        }
    }

    pub fn rename_or_move_logical(
        &self,
        store: &Store,
        from_full: &str,
        to_full: &str,
        moving: bool,
    ) -> Result<()> {
        if !self.0.active {
            return raw_transfer(store, from_full, to_full, moving);
        }
        let from_rel = self.rel_path(from_full).to_lowercase();
        let to_rel = self.rel_path(to_full).to_lowercase();
        if self.0.catalog_entries.contains_key(&from_rel)
            || self.0.catalog_entries.contains_key(&to_rel)
        {
            bail!("packed catalog entry is read-only via serve; refusing rename/move");
        }
        let matched = self
            .resolve_physical_entry(store, from_full)?
            .context("missing source")?;
        let (to_parent, to_leaf, _) = self.resolve_phys_parent_and_leaf(store, to_full)?;
        if !to_parent.is_empty() {
            store.mkdir(&to_parent)?;
        }

        match matched {
            PhysicalMatch::CatalogReadOnly(_) => {
                bail!("packed catalog entry is read-only via serve; refusing rename/move");
            }
            PhysicalMatch::CompressPair {
                data_path,
                data_name,
                meta_path,
                ..
            } => {
                let (old_base, _) = parse_rclone_compress_data_name(&data_name)
                    .context("invalid compress pair data name")?;
                let suffix = data_name
                    .strip_prefix(&old_base)
                    .context("invalid compress pair suffix")?;
                let new_data = join_child(&to_parent, &format!("{to_leaf}{suffix}"));
                let new_meta = join_child(&to_parent, &format!("{to_leaf}.json"));
                raw_transfer(store, &data_path, &new_data, moving)?;
                raw_transfer(store, &meta_path, &new_meta, moving)?;
                self.invalidate_prefix(&data_path);
                Ok(())
            }
            PhysicalMatch::SplitParts {
                part_paths,
                meta_path,
                ..
            } => {
                for (p, _) in part_paths {
                    let old_leaf = p.rsplit('/').next().unwrap_or(&p);
                    let dest_leaf = if let Some((_, idx_part)) = old_leaf.split_once(RCLONE_CHUNK_INFIX) {
                        format!("{to_leaf}{RCLONE_CHUNK_INFIX}{idx_part}")
                    } else if let Some((_, ext)) = old_leaf.rsplit_once('.') {
                        format!("{to_leaf}.{ext}")
                    } else {
                        bail!("cannot rewrite split part leaf: {old_leaf}");
                    };
                    raw_transfer(store, &p, &join_child(&to_parent, &dest_leaf), moving)?;
                }
                if let Some(mp) = meta_path {
                    raw_transfer(store, &mp, &join_child(&to_parent, &to_leaf), moving)?;
                }
                Ok(())
            }
            PhysicalMatch::OpenListFolder { folder_path, .. } => {
                let new_folder = join_child(&to_parent, &format!("{OPENLIST_PREFIX}{to_leaf}"));
                raw_transfer(store, &folder_path, &new_folder, moving)
            }
            #[cfg(windows)]
            PhysicalMatch::V4Manifest { .. } => {
                bail!("V4 sealed manifest binds logical_name cryptographically; rename/move is unsupported via serve");
            }
            PhysicalMatch::Single {
                phys_path,
                is_rclone_crypt_bin,
                ..
            } => {
                let dest_leaf = if self.0.name_mode != NameEncryptionMode::Off {
                    self.encrypt_leaf(&to_leaf)?
                } else if is_rclone_crypt_bin {
                    format!("{to_leaf}.bin")
                } else {
                    to_leaf
                };
                let dest_full = join_child(&to_parent, &dest_leaf);
                raw_transfer(store, &phys_path, &dest_full, moving)?;
                self.invalidate_prefix(&phys_path);
                Ok(())
            }
        }
    }

    pub fn mkdir_logical(&self, store: &Store, full_path: &str) -> Result<()> {
        if !self.0.active || self.0.name_mode == NameEncryptionMode::Off {
            store.check_serve_path(full_path)?;
            return store.mkdir(full_path);
        }
        let phys = self.resolve_phys_dir(store, full_path)?;
        store.mkdir(&phys)
    }

    pub fn remove_dir_logical(&self, store: &Store, full_path: &str) -> Result<()> {
        if !self.0.active || self.0.name_mode == NameEncryptionMode::Off {
            return store.direct_remove_empty_dir(full_path);
        }
        let phys = self.resolve_phys_dir(store, full_path)?;
        store.direct_remove_empty_dir(&phys)
    }

    fn invalidate_prefix(&self, phys_path: &str) {
        let mut cache = self.0.cache.lock().unwrap_or_else(|e| e.into_inner());
        let removed: Vec<CacheKey> = cache
            .entries
            .keys()
            .filter(|k| k.phys_path == phys_path)
            .cloned()
            .collect();
        for k in removed {
            if let Some(v) = cache.entries.remove(&k) {
                cache.total_bytes = cache.total_bytes.saturating_sub(v.len);
            }
        }
    }
}

fn join_child(parent: &str, leaf: &str) -> String {
    if parent.is_empty() {
        leaf.to_owned()
    } else {
        format!("{parent}/{leaf}")
    }
}

fn parse_compress_mode(raw: Option<&str>) -> Result<CompressModeV2> {
    match raw.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        None | Some("") | Some("off") | Some("none") | Some("false") | Some("0") => {
            Ok(CompressModeV2::Off)
        }
        Some("gzip") | Some("gz") => Ok(CompressModeV2::Gzip),
        Some("zstd") | Some("zst") => Ok(CompressModeV2::Zstd),
        Some(other) => bail!("unsupported transform_compression mode: {other:?}"),
    }
}

fn rclone_crypt_plaintext_size(cipher_len: u64) -> Option<u64> {
    if cipher_len < CRYPT_HEADER_SIZE as u64 {
        return None;
    }
    if cipher_len == CRYPT_HEADER_SIZE as u64 {
        return Some(0);
    }
    let body = cipher_len - CRYPT_HEADER_SIZE as u64;
    let block_sz = CRYPT_BLOCK_SIZE as u64;
    let data_sz = CRYPT_BLOCK_DATA_SIZE as u64;
    let overhead = CRYPT_BLOCK_OVERHEAD as u64;
    let full = body / block_sz;
    let rem = body % block_sz;
    if rem == 0 {
        Some(full * data_sz)
    } else if rem > overhead {
        Some(full * data_sz + (rem - overhead))
    } else {
        None
    }
}

fn read_rclone_compress_plain_size(
    store: &Store,
    meta_full: &str,
    data_name: &str,
    mode: u8,
) -> Option<u64> {
    if let Ok(bytes) = store.read_all(meta_full) {
        if bytes.len() <= MAX_SIDECAR_BYTES {
            if let Ok(meta) = serde_json::from_slice::<RcloneObjectMetadata>(&bytes) {
                if meta.size >= 0
                    && matches!(
                        meta.mode,
                        RCLONE_COMPRESS_MODE_UNCOMPRESSED
                            | RCLONE_COMPRESS_MODE_GZIP
                            | RCLONE_COMPRESS_MODE_ZSTD
                    )
                {
                    return Some(meta.size as u64);
                }
            }
        }
    }
    if mode != RCLONE_COMPRESS_MODE_UNCOMPRESSED {
        return rclone_compress_original_size(data_name);
    }
    None
}

fn parse_rclone_chunker_part_name(leaf: &str) -> Option<(String, u64)> {
    let (base, tail) = leaf.rsplit_once(RCLONE_CHUNK_INFIX)?;
    if base.is_empty() {
        return None;
    }
    let idx_str = tail.split('_').next().unwrap_or(tail);
    if idx_str.is_empty() || !idx_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = idx_str.parse::<u64>().ok()?;
    Some((base.to_owned(), idx))
}

fn parse_numeric_split_part(leaf: &str) -> Option<(String, u64)> {
    let (base, ext) = leaf.rsplit_once('.')?;
    if base.is_empty() || ext.len() != 3 || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx = ext.parse::<u64>().ok()?;
    if idx == 0 {
        return None;
    }
    Some((base.to_owned(), idx))
}

fn read_rclone_chunker_meta(store: &Store, meta_full: &str) -> Result<RcloneMetadata> {
    let data = store.read_all(meta_full)?;
    let marker = RcloneMetadata::parse(&data)?;
    ensure!(marker.blake3.is_none() || (marker.md5.is_none() && marker.sha1.is_none()),
        "mixed BLAKE3 and legacy split digests");
    Ok(marker)
}

fn collect_openlist_parts(store: &Store, folder_path: &str) -> Result<Vec<(String, Stat)>> {
    let list = raw_children(store, folder_path)?;
    let mut numbered: Vec<(u64, String, Stat)> = Vec::new();
    for (child, st) in list {
        if !st.file {
            continue;
        }
        let leaf = child.rsplit('/').next().unwrap_or(&child);
        if leaf.ends_with(".json") || leaf.starts_with('.') {
            continue;
        }
        let idx = if leaf.bytes().all(|b| b.is_ascii_digit()) {
            leaf.parse::<u64>().ok()
        } else {
            leaf.rsplit_once('.').and_then(|(_, e)| {
                if e.bytes().all(|b| b.is_ascii_digit()) {
                    e.parse::<u64>().ok()
                } else {
                    None
                }
            })
        };
        if let Some(i) = idx {
            numbered.push((i, child, st));
        }
    }
    numbered.sort_by_key(|(i, _, _)| *i);
    Ok(numbered.into_iter().map(|(_, p, s)| (p, s)).collect())
}

fn read_range_from_parts(
    store: &Store,
    parts: &[(String, Stat)],
    pos: u64,
    len: u64,
) -> Result<Bytes> {
    let end = pos.checked_add(len).context("split range overflow")?;
    let mut out = Vec::with_capacity(usize::try_from(len)?);
    let mut cursor = 0u64;
    for (part_path, st) in parts {
        let part_end = cursor
            .checked_add(st.size)
            .context("split part size overflow")?;
        if part_end <= pos {
            cursor = part_end;
            continue;
        }
        if cursor >= end {
            break;
        }
        let read_start = pos.saturating_sub(cursor);
        let read_end = (end - cursor).min(st.size);
        let read_len = read_end - read_start;
        if read_len > 0 {
            let chunk = store.read(part_path, read_start, read_len)?;
            ensure!(chunk.len() as u64 == read_len, "short split part read");
            out.extend_from_slice(&chunk);
        }
        cursor = part_end;
    }
    ensure!(out.len() as u64 == len, "range beyond split parts total size");
    Ok(Bytes::from(out))
}

fn map_policy_compression(c: PolicyCompression) -> CompressModeV2 {
    match c {
        PolicyCompression::Off => CompressModeV2::Off,
        PolicyCompression::Gzip => CompressModeV2::Gzip,
        PolicyCompression::Zstd => CompressModeV2::Zstd,
    }
}

fn map_policy_name_mode(n: PolicyNameMode) -> (NameEncryptionMode, NameEncoding) {
    match n {
        PolicyNameMode::Plain => (NameEncryptionMode::Off, NameEncoding::Base32),
        PolicyNameMode::StandardBase32 => (NameEncryptionMode::Standard, NameEncoding::Base32),
        PolicyNameMode::StandardBase64 => (NameEncryptionMode::Standard, NameEncoding::Base64),
    }
}

fn apply_processor_policy(
    policy: &processor_policy::Policy,
    default_encrypt: &mut bool,
    default_compress: &mut CompressModeV2,
    write_levels: &mut Option<transform::WriteLevels>,
    name_mode: &mut NameEncryptionMode,
    name_encoding: &mut NameEncoding,
    pack_enabled: &mut bool,
    rules: &mut Vec<TransformPathRuleV2>,
) {
    let def = policy.default_effective();
    *default_encrypt = def.content_crypt;
    *default_compress = map_policy_compression(def.compress);
    if !policy.levels.is_empty() {
        *write_levels = Some(policy.levels.clone());
    }
    let (nm, ne) = map_policy_name_mode(def.name);
    *name_mode = nm;
    *name_encoding = ne;
    *pack_enabled = def.pack;
    for r in policy.rules() {
        let patch = TransformRulePatchV2 {
            encrypt: r.patch.content_crypt,
            compress: r.patch.compress.map(map_policy_compression),
        };
        if !patch.is_empty() {
            rules.push(TransformPathRuleV2 {
                kind: match r.kind {
                    processor_policy::Kind::Directory => TransformRuleKindV2::Directory,
                    processor_policy::Kind::File => TransformRuleKindV2::File,
                },
                path: r.path.clone(),
                patch,
            });
        }
    }
}

fn apply_processor_policy_file(
    path: &Path,
    default_encrypt: &mut bool,
    default_compress: &mut CompressModeV2,
    write_levels: &mut Option<transform::WriteLevels>,
    name_mode: &mut NameEncryptionMode,
    name_encoding: &mut NameEncoding,
    pack_enabled: &mut bool,
    rules: &mut Vec<TransformPathRuleV2>,
) -> Result<()> {
    let raw = std::fs::read(path).with_context(|| format!("read policy file {}", path.display()))?;
    let val: serde_json::Value = serde_json::from_slice(&raw)
        .with_context(|| format!("parse policy JSON {}", path.display()))?;
    if let Some(pol_val) = val.get("policy") {
        let pol: processor_policy::Policy =
            serde_json::from_value(pol_val.clone()).context("parse explorer processor policy")?;
        apply_processor_policy(
            &pol,
            default_encrypt,
            default_compress,
            write_levels,
            name_mode,
            name_encoding,
            pack_enabled,
            rules,
        );
        return Ok(());
    }
    if val.get("binding").is_some() && val.get("default").is_some() {
        let pol: processor_policy::Policy =
            serde_json::from_value(val).context("parse processor policy")?;
        apply_processor_policy(
            &pol,
            default_encrypt,
            default_compress,
            write_levels,
            name_mode,
            name_encoding,
            pack_enabled,
            rules,
        );
        return Ok(());
    }
    // Support TransformPolicyV2-style JSON `{ "encrypt": ..., "compress": ..., "rules": [...] }`.
    if let Some(b) = val.get("encrypt").and_then(|v| v.as_bool()) {
        *default_encrypt = b;
    }
    if let Some(s) = val.get("compress").and_then(|v| v.as_str()) {
        *default_compress = parse_compress_mode(Some(s))?;
    }
    if let Some(s) = val.get("filename_encryption").and_then(|v| v.as_str()) {
        let (nm, ne) = NameEncryptionMode::parse_mode_and_encoding(s)?;
        *name_mode = nm;
        *name_encoding = ne;
    }
    if let Some(b) = val.get("pack").and_then(|v| v.as_bool()) {
        *pack_enabled = b;
    }
    if let Some(arr) = val.get("rules") {
        let parsed: Vec<TransformPathRuleV2> =
            serde_json::from_value(arr.clone()).context("parse transform rules")?;
        rules.extend(parsed);
    }
    Ok(())
}

/// Strictly read-only inspection of any Direct S3 host catalog SQLite database in `state_dir`.
/// Never creates, modifies, checkpoints, or falls back on foreign/WPS databases.
fn load_readonly_catalog_entries(state_dir: &Path) -> Result<(BTreeMap<String, CatalogEntryMeta>, bool)> {
    let mut entries = BTreeMap::new();
    let mut found_db = false;
    let candidates = [
        state_dir.join("direct-s3-catalog.db"),
        state_dir.join("direct-s3-route-state").join("catalog.db"),
    ];
    for db_path in candidates {
        if !db_path.is_file() {
            continue;
        }
        let Ok(conn) = direct_s3_host_catalog_sqlite::open_readonly(&db_path) else {
            continue;
        };
        let has_table: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='cs_s3_catalog_v1'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if has_table == 0 {
            continue;
        }
        found_db = true;
        let raw_opt: Option<Vec<u8>> = conn
            .query_row(
                "SELECT catalog_raw FROM cs_s3_catalog_v1 WHERE slot=1",
                [],
                |r| r.get(0),
            )
            .ok();
        if let Some(raw) = raw_opt {
            if let Ok(catalog) = serde_json::from_slice::<Catalog>(&raw) {
                for (path, row) in catalog.rows() {
                    entries.insert(
                        path.clone(),
                        CatalogEntryMeta {
                            logical_path: path.clone(),
                            size: row.logical_bytes,
                            is_pack: false,
                            source_label: db_path.display().to_string(),
                        },
                    );
                }
            } else if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                // Support packed entry maps if present in catalog JSON.
                if let Some(obj) = val.get("entries").and_then(|v| v.as_object()) {
                    for (path, item) in obj {
                        let size = item
                            .get("plain_len")
                            .or_else(|| item.get("logical_bytes"))
                            .and_then(|v| v.as_u64())
                            .unwrap_or(0);
                        entries.insert(
                            path.to_lowercase(),
                            CatalogEntryMeta {
                                logical_path: path.to_lowercase(),
                                size,
                                is_pack: true,
                                source_label: db_path.display().to_string(),
                            },
                        );
                    }
                }
            }
        }
    }
    Ok((entries, found_db))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_s3_host_catalog_contract::HostSnapshot;
    use wps365_sdk::transform::NameEncryptionMode;

    fn local_cfg(root: &Path) -> Config {
        Config {
            backend: "local".into(),
            options: [(
                "root".into(),
                root.to_str().unwrap().to_owned(),
            )]
            .into(),
            credentials: Default::default(),
        }
    }

    #[test]
    fn serve_compression_levels_resolve_per_path() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut cfg = local_cfg(tmp.path());
        let store = cfg.open()?;
        let opts = PreprocessOptions::default();
        cfg.options.insert("transform_compress".into(), "zstd".into());
        cfg.options.insert("transform_compress_level".into(), "21".into());
        cfg.options.insert("transform_write_levels".into(), r#"{"default":21,"files":{"a.bin":22}}"#.into());
        let pp = Preprocessor::load(&cfg, &opts, &store, "")?;
        let policy = pp.0.policy.as_ref().unwrap();
        assert_eq!(policy.transform_for_path("a.bin")?.unwrap().config().gzip_level, 22);
        assert_eq!(policy.transform_for_path("b.bin")?.unwrap().config().gzip_level, 21);
        cfg.options.insert("transform_compress".into(), "gzip".into());
        assert!(Preprocessor::load(&cfg, &opts, &store, "").is_err());
        Ok(())
    }

    #[test]
    fn disabled_preprocessor_is_noop() {
        let pp = Preprocessor::disabled();
        assert!(!pp.active());
        assert!(!pp.has_key());
        assert!(!pp.is_transformed_path("anything/file.txt"));
        assert_eq!(pp.summary_json()["active"], false);
    }

    #[test]
    fn gzip_rclone_pair_roundtrip_list_stat_range_delete() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cfg = local_cfg(tmp.path());
        let store = cfg.open()?;
        let opts = PreprocessOptions {
            compression: Some("gzip".into()),
            ..Default::default()
        };
        let pp = Preprocessor::load(&cfg, &opts, &store, "")?;
        assert!(pp.active());
        assert!(pp.is_transformed_path("report.txt"));

        let payload = "CloudSync gzip transparent roundtrip payload line!\n".repeat(400);
        let src = tempfile::NamedTempFile::new()?;
        std::fs::write(src.path(), payload.as_bytes())?;

        pp.write_logical_file(&store, "report.txt", src.path())?;
        let sidecar: serde_json::Value = serde_json::from_slice(&store.read_all("report.txt.json")?)?;
        assert_eq!(sidecar["blake3"], blake3::hash(payload.as_bytes()).to_hex().as_str());
        assert!(sidecar.get("MD5").is_none());

        // Underlying disk holds a `.gz` data object + `.json` sidecar, NOT raw `report.txt`.
        let raw = raw_children(&store, "")?;
        assert_eq!(raw.len(), 2, "expected data + json pair, got {raw:?}");
        assert!(raw.iter().any(|(p, _)| p.ends_with(".gz")));
        assert!(raw.iter().any(|(p, _)| p == "report.txt.json"));

        // Logical list collapses the pair to `report.txt` with plaintext size.
        let list = pp.list_logical(&store, "")?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "report.txt");
        assert!(list[0].1.file);
        assert_eq!(list[0].1.size, payload.len() as u64);

        let st = pp.stat_logical(&store, "report.txt")?.unwrap();
        assert_eq!(st.size, payload.len() as u64);

        let full = pp.read_logical_range(&store, "report.txt", 0, payload.len() as u64)?;
        assert_eq!(full.as_ref(), payload.as_bytes());

        let slice = pp.read_logical_range(&store, "report.txt", 123, 555)?;
        assert_eq!(slice.as_ref(), &payload.as_bytes()[123..123 + 555]);

        // Delete removes BOTH pair members.
        pp.delete_logical(&store, "report.txt")?;
        assert!(raw_children(&store, "")?.is_empty());
        assert!(pp.stat_logical(&store, "report.txt")?.is_none());
        Ok(())
    }

    #[test]
    fn zstd_rclone_pair_roundtrip_list_stat_range_delete() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let cfg = local_cfg(tmp.path());
        let store = cfg.open()?;
        let opts = PreprocessOptions {
            compression: Some("zstd".into()),
            ..Default::default()
        };
        let pp = Preprocessor::load(&cfg, &opts, &store, "")?;

        let payload = "Zstd seekable rclone compress pair test data! ".repeat(500);
        let src = tempfile::NamedTempFile::new()?;
        std::fs::write(src.path(), payload.as_bytes())?;

        pp.write_logical_file(&store, "notes.log", src.path())?;
        let sidecar: serde_json::Value = serde_json::from_slice(&store.read_all("notes.log.json")?)?;
        assert_eq!(sidecar["blake3"], blake3::hash(payload.as_bytes()).to_hex().as_str());
        assert!(sidecar.get("MD5").is_none());

        let raw = raw_children(&store, "")?;
        assert_eq!(raw.len(), 2);
        assert!(raw.iter().any(|(p, _)| p.ends_with(".zst")));
        assert!(raw.iter().any(|(p, _)| p == "notes.log.json"));

        let list = pp.list_logical(&store, "")?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "notes.log");
        assert_eq!(list[0].1.size, payload.len() as u64);

        let st = pp.stat_logical(&store, "notes.log")?.unwrap();
        assert_eq!(st.size, payload.len() as u64);

        let full = pp.read_logical_range(&store, "notes.log", 0, payload.len() as u64)?;
        assert_eq!(full.as_ref(), payload.as_bytes());

        let slice = pp.read_logical_range(&store, "notes.log", 200, 400)?;
        assert_eq!(slice.as_ref(), &payload.as_bytes()[200..600]);

        pp.delete_logical(&store, "notes.log")?;
        assert!(raw_children(&store, "")?.is_empty());
        Ok(())
    }

    #[test]
    fn rclone_crypt_content_and_filename_roundtrip_and_missing_key_fail_closed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut cfg = local_cfg(tmp.path());
        cfg.options.insert("transform_encryption".into(), "rclone".into());
        cfg.options
            .insert("transform_filename_encryption".into(), "standard_base32".into());
        let store = cfg.open()?;

        // Missing key MUST fail closed!
        let missing = Preprocessor::load(&cfg, &PreprocessOptions::default(), &store, "");
        assert!(missing.is_err(), "encryption without key must fail closed");

        let secret_pw = "ultra-secret-password-9f8e7d";
        let secret_salt = "ultra-secret-salt-1a2b3c";
        let opts = PreprocessOptions {
            crypt_password: Some(Zeroizing::new(secret_pw.into())),
            crypt_salt: Some(Zeroizing::new(secret_salt.into())),
            ..Default::default()
        };
        let pp = Preprocessor::load(&cfg, &opts, &store, "")?;
        assert!(pp.active());
        assert!(pp.has_key());
        assert!(pp.is_transformed_path("secret.txt"));

        let payload = b"Top-secret encrypted payload bytes 0123456789!".repeat(20);
        let src = tempfile::NamedTempFile::new()?;
        std::fs::write(src.path(), &payload)?;

        pp.write_logical_file(&store, "secret.txt", src.path())?;

        // Underlying disk MUST NOT contain plaintext filename or content!
        let raw = raw_children(&store, "")?;
        assert_eq!(raw.len(), 1);
        assert_ne!(raw[0].0, "secret.txt");
        let raw_bytes = store.read_all(&raw[0].0)?;
        assert_eq!(&raw_bytes[..8], wps365_sdk::transform::CRYPT_MAGIC);

        // Logical listing decrypts filename and reports exact plaintext size.
        let list = pp.list_logical(&store, "")?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "secret.txt");
        assert_eq!(list[0].1.size, payload.len() as u64);

        let st = pp.stat_logical(&store, "secret.txt")?.unwrap();
        assert_eq!(st.size, payload.len() as u64);

        let full = pp.read_logical_range(&store, "secret.txt", 0, payload.len() as u64)?;
        assert_eq!(full.as_ref(), payload.as_slice());

        let slice = pp.read_logical_range(&store, "secret.txt", 10, 50)?;
        assert_eq!(slice.as_ref(), &payload[10..60]);

        // Rename/move preserves encryption.
        pp.rename_or_move_logical(&store, "secret.txt", "renamed.txt", true)?;
        assert!(pp.stat_logical(&store, "secret.txt")?.is_none());
        let moved = pp.read_logical_range(&store, "renamed.txt", 0, payload.len() as u64)?;
        assert_eq!(moved.as_ref(), payload.as_slice());

        // Wrong key MUST fail closed on read!
        let wrong_opts = PreprocessOptions {
            crypt_password: Some(Zeroizing::new("wrong-password".into())),
            crypt_salt: Some(Zeroizing::new(secret_salt.into())),
            ..Default::default()
        };
        let wrong_pp = Preprocessor::load(&cfg, &wrong_opts, &store, "")?;
        assert!(wrong_pp.stat_logical(&store, "renamed.txt")?.is_none());

        // Summary JSON MUST NEVER contain secret values.
        let summary = serde_json::to_string(&pp.summary_json())?;
        assert!(!summary.contains(secret_pw));
        assert!(!summary.contains(secret_salt));
        let dbg = format!("{pp:?}");
        assert!(!dbg.contains(secret_pw));
        assert!(!dbg.contains(secret_salt));

        pp.delete_logical(&store, "renamed.txt")?;
        assert!(raw_children(&store, "")?.is_empty());
        Ok(())
    }

    #[test]
    fn split_rclone_and_numeric_and_openlist_collapse_and_range_read() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let mut cfg = local_cfg(tmp.path());
        cfg.options.insert("transform_split_mode".into(), "rclone".into());
        cfg.options.insert("transform_split_threshold_bytes".into(), "1024".into());
        cfg.options.insert("transform_split_part_bytes".into(), "1024".into());
        let store = cfg.open()?;
        let pp = Preprocessor::load(&cfg, &PreprocessOptions::default(), &store, "")?;

        // 1. Write & read back rclone chunker split file (> threshold).
        let payload: Vec<u8> = (0u32..3500).map(|i| (i % 251) as u8).collect();
        let src = tempfile::NamedTempFile::new()?;
        std::fs::write(src.path(), &payload)?;
        pp.write_logical_file(&store, "big.bin", src.path())?;
        let meta = read_rclone_chunker_meta(&store, "big.bin")?;
        assert_eq!(meta.blake3.as_deref(), Some(blake3::hash(&payload).to_hex().as_str()));
        assert!(meta.md5.is_none() && meta.sha1.is_none());

        let raw = raw_children(&store, "")?;
        assert!(raw.len() >= 4, "expected metadata + >=4 parts, got {raw:?}");

        let list = pp.list_logical(&store, "")?;
        let big = list.iter().find(|(k, _)| k == "big.bin").unwrap();
        assert_eq!(big.1.size, payload.len() as u64);

        // Cross-chunk Range read spanning parts 1, 2, 3.
        let range = pp.read_logical_range(&store, "big.bin", 900, 1500)?;
        assert_eq!(range.as_ref(), &payload[900..2400]);

        let verifier = SplitVerifier::default();
        let first = pp.read_stream_range(&store, "big.bin", 0, 2000, &verifier)?;
        assert_eq!(first.as_ref(), &payload[..2000]);
        let last = pp.read_stream_range(&store, "big.bin", 2000, 1500, &verifier)?;
        assert_eq!(last.as_ref(), &payload[2000..]);
        pp.read_stream_range(&store, "big.bin", 0, 2000, &verifier)?;
        store.put_bytes("big.bin.rclone_chunk.004", &[0; 428])?;
        assert!(pp.read_stream_range(&store, "big.bin", 2000, 1500, &verifier).is_err());
        assert!(pp.read_logical_range(&store, "big.bin", 0, 3500).is_err());
        store.put_bytes("big.bin.rclone_chunk.004", &payload[3072..])?;
        store.put_bytes("big.bin", br#"{"ver":1,"size":3500,"nchunks":4,"blake3":"bad"}"#)?;
        assert!(pp.read_logical_range(&store, "big.bin", 0, 3500).is_err());
        // Independent historical fixtures for the 3500-byte i % 251 payload.
        let md5 = "5f85f62ceced22786cd3769539193647";
        let sha1 = "f87bfed49a888902f9a0cab7aef2f3666bf49e5f";
        for legacy in [
            json!({"ver":1,"size":3500,"nchunks":4,"md5":md5}),
            json!({"ver":1,"size":3500,"nchunks":4,"sha1":sha1}),
            json!({"ver":1,"size":3500,"nchunks":4,"md5":md5,"sha1":sha1}),
        ] {
            store.put_bytes("big.bin", &serde_json::to_vec(&legacy)?)?;
            assert_eq!(pp.read_logical_range(&store, "big.bin", 0, 3500)?.as_ref(), &payload[..]);
            let proof = SplitVerifier::default();
            pp.read_stream_range(&store, "big.bin", 0, 2000, &proof)?;
            store.put_bytes("big.bin.rclone_chunk.004", &[0; 428])?;
            assert!(pp.read_stream_range(&store, "big.bin", 2000, 1500, &proof).is_err());
            assert!(pp.read_logical_range(&store, "big.bin", 0, 3500).is_err());
            store.put_bytes("big.bin.rclone_chunk.004", &payload[3072..])?;
            let mut mixed = legacy;
            mixed["blake3"] = json!(meta.blake3);
            store.put_bytes("big.bin", &serde_json::to_vec(&mixed)?)?;
            assert!(pp.read_logical_range(&store, "big.bin", 0, 3500).is_err());
        }
        store.put_bytes("big.bin", &meta.encode()?)?;

        // 2. Numeric `.001`, `.002`, `.003` collapse + Range read.
        store.put_bytes("movie.mp4.001", b"AAAA")?;
        store.put_bytes("movie.mp4.002", b"BBBB")?;
        store.put_bytes("movie.mp4.003", b"CC")?;
        let list2 = pp.list_logical(&store, "")?;
        let movie = list2.iter().find(|(k, _)| k == "movie.mp4").unwrap();
        assert_eq!(movie.1.size, 10);
        let mr = pp.read_logical_range(&store, "movie.mp4", 2, 7)?;
        assert_eq!(mr.as_ref(), b"AABBBBC");

        // 3. OpenList `[openlist_chunk]<name>` folder collapse + Range read.
        store.mkdir("[openlist_chunk]archive.tar")?;
        store.put_bytes("[openlist_chunk]archive.tar/0", b"11111")?;
        store.put_bytes("[openlist_chunk]archive.tar/1", b"22222")?;
        let list3 = pp.list_logical(&store, "")?;
        let arch = list3.iter().find(|(k, _)| k == "archive.tar").unwrap();
        assert_eq!(arch.1.size, 10);
        let ar = pp.read_logical_range(&store, "archive.tar", 3, 5)?;
        assert_eq!(ar.as_ref(), b"11222");

        // Delete cleans up all split parts + metadata.
        pp.delete_logical(&store, "big.bin")?;
        assert!(pp.stat_logical(&store, "big.bin")?.is_none());
        let raw_after = raw_children(&store, "")?;
        assert!(!raw_after.iter().any(|(p, _)| p.starts_with("big.bin")));
        Ok(())
    }

    #[test]
    fn readonly_catalog_db_loads_without_mutation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(&state_dir)?;

        let db_path = state_dir.join("direct-s3-catalog.db");
        let h = |tag: &[u8]| blake3::hash(tag).to_hex().to_string();
        let host = HostSnapshot {
            binding_digest: h(b"b"),
            destination_digest: h(b"d"),
            root_identity_digest: h(b"r"),
            state_identity_digest: h(b"s"),
            owner_record_digest: h(b"o"),
            index_epoch_digest: h(b"e"),
            repo_id: h(b"repo"),
            qualification_digest: h(b"q"),
            operator_root: "/cs-test/".into(),
            selection_revision: 1,
            policy_revision: 1,
            split_revision: 1,
        };
        let mut conn = direct_s3_host_catalog_sqlite::open_writer(
            &db_path,
            direct_s3_host_catalog_sqlite::StoreConfig::default(),
        )?;
        direct_s3_host_catalog_sqlite::initialize(&mut conn, &host)?;
        drop(conn);

        let before = std::fs::read(&db_path)?;
        let cfg = local_cfg(&data_dir);
        let store = cfg.open()?;
        let opts = PreprocessOptions {
            state_dir: Some(state_dir),
            ..Default::default()
        };
        let pp = Preprocessor::load(&cfg, &opts, &store, "")?;
        assert!(pp.active());
        assert_eq!(pp.summary_json()["catalog_db_present"], true);
        let after = std::fs::read(&db_path)?;
        assert_eq!(before, after, "read-only catalog inspection must not mutate DB");
        assert_eq!(
            NameEncryptionMode::Off,
            NameEncryptionMode::parse_mode_and_encoding("off")?.0
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn v4_manifest_collapse_decrypt_and_range_read() -> Result<()> {
        use crate::allow_roots::Binding;
        use crate::large_file_streaming_chunk::{
            CombinedTransformSpec, LargeSplitMode, PhysicalMemberRecord, PhysicalMemberRole,
            WireGroupDescriptorV4, WireSplitOutcome,
        };
        use crate::repository_key_codec::PublicParameters;

        let tmp = tempfile::tempdir()?;
        let data_dir = tmp.path().join("data");
        let state_dir = tmp.path().join("state");
        std::fs::create_dir_all(&data_dir)?;
        std::fs::create_dir_all(&state_dir)?;

        let binding = Binding::new("local", "v4-test", "root-v4")
            .map_err(|e| anyhow::anyhow!("binding error: {e:?}"))?;
        let repo_id = blake3::hash(b"v4-repo").to_hex().to_string();
        let params = PublicParameters {
            scheme: 1,
            key_version: 1,
            salt: [7u8; 32],
        };
        let master = "v4-manifest-test-secret-key";

        // Build a compressed+encrypted V4 payload split into 2 physical parts.
        let plaintext = b"V4 streaming chunk manifest collapse and range decode test! ".repeat(200);
        let mut comp = Vec::new();
        transform::zstd_compress(&plaintext[..], &mut comp, 3)?;
        let crypt = RcloneCrypt::new(master, None)?;
        let mut wire = Vec::new();
        crypt.encrypt(&comp[..], &mut wire)?;
        let mid = wire.len() / 2;
        let part1 = &wire[..mid];
        let part2 = &wire[mid..];

        let cfg = local_cfg(&data_dir);
        let store = cfg.open()?;
        store.put_bytes("large.dat.part1", part1)?;
        store.put_bytes("large.dat.part2", part2)?;

        let h = |b: &[u8]| blake3::hash(b).to_hex().to_string();
        let manifest = LargeChunkManifestV4 {
            version: 4,
            seal_key_version: params.key_version,
            binding: binding.clone(),
            repo_id: repo_id.clone(),
            proposal_id: "prop-1".into(),
            logical_name: "large.dat".into(),
            logical_bytes: plaintext.len() as u64,
            logical_blake3: h(&plaintext),
            transform: CombinedTransformSpec::combined(CompressModeV2::Zstd, 3, true, Some(1)),
            actual_compress_mode: None,
            split_mode: LargeSplitMode::Off,
            data_group: WireGroupDescriptorV4 {
                wire_name: "large.dat".into(),
                wire_bytes: wire.len() as u64,
                wire_blake3: h(&wire),
                wire_md5: String::new(),
                wire_sha1: String::new(),
                outcome: WireSplitOutcome::Split { data_parts: 2 },
                members: vec![
                    PhysicalMemberRecord {
                        relative_path: "large.dat.part1".into(),
                        role: PhysicalMemberRole::DataChunk,
                        index: Some(0),
                        offset_in_wire: 0,
                        bytes: part1.len() as u64,
                        blake3: h(part1),
                        win32_file_id: "0".into(),
                    },
                    PhysicalMemberRecord {
                        relative_path: "large.dat.part2".into(),
                        role: PhysicalMemberRole::DataChunk,
                        index: Some(1),
                        offset_in_wire: part1.len() as u64,
                        bytes: part2.len() as u64,
                        blake3: h(part2),
                        win32_file_id: "0".into(),
                    },
                ],
            },
            sidecar_group: None,
        };
        let limits = LargeScaleLimits::standard_large();
        let codec = LargeChunkManifestCodecV4::new(master, &params, &binding, &repo_id)?;
        let sealed = codec.seal(&manifest, limits)?;
        store.put_bytes("large.dat.v4manifest", &sealed)?;

        // Write a minimal direct-s3-processor-route.json so Preprocessor derives the V4 codec.
        let policy = processor_policy::Policy::new(
            binding.clone(),
            processor_policy::Effective::default(),
            vec![],
        )?;
        let split_pol = crate::large_file_chunk_policy::LargeFileSplitPolicyV2::off(binding.clone());
        let route_cfg = DirectS3RouteConfig {
            schema: 1,
            enabled: true,
            binding,
            destination_digest: h(b"dest"),
            repo_id,
            owner_incarnation: h(b"owner"),
            remote_epoch: h(b"epoch"),
            expected_selection_revision: 0,
            expected_policy_revision: 0,
            expected_split_revision: 0,
            pack_target_bytes: crate::immutable_pack::DEFAULT_DATA_TARGET,
            limits: crate::direct_s3_processor_route::RouteLimitsConfig::standard_large(),
            policy,
            split: split_pol,
            key_params: Some(params),
            master_key_env: None,
        };
        route_cfg.save_atomic(&state_dir)?;

        let opts = PreprocessOptions {
            state_dir: Some(state_dir),
            crypt_password: Some(Zeroizing::new(master.into())),
            ..Default::default()
        };
        let pp = Preprocessor::load(&cfg, &opts, &store, "")?;

        // Listing collapses manifest + both parts into single logical `large.dat`.
        let list = pp.list_logical(&store, "")?;
        assert_eq!(list.len(), 1, "expected collapsed V4 entry, got {list:?}");
        assert_eq!(list[0].0, "large.dat");
        assert_eq!(list[0].1.size, plaintext.len() as u64);

        // Stat and partial Range read return exact decrypted+decompressed plaintext.
        let st = pp.stat_logical(&store, "large.dat")?.unwrap();
        assert_eq!(st.size, plaintext.len() as u64);
        let slice = pp.read_logical_range(&store, "large.dat", 300, 777)?;
        assert_eq!(slice.as_ref(), &plaintext[300..1077]);

        // Delete removes manifest and both parts.
        pp.delete_logical(&store, "large.dat")?;
        assert!(raw_children(&store, "")?.is_empty());
        Ok(())
    }

    #[test]
    fn strm_resolves_relative_root_and_openlist_url_in_serve() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        std::fs::create_dir_all(root.join("kuake_open/Video"))?;
        std::fs::create_dir_all(root.join("Links"))?;
        std::fs::write(root.join("kuake_open/Video/电影 01.mkv"), b"hello-strm-video-bytes")?;
        std::fs::write(root.join("Links/abs_root.strm"), b"/kuake_open/Video\n")?;
        std::fs::write(
            root.join("Links/openlist_url.strm"),
            b"https://pan.example.com:8443/d/kuake_open/Video/%E7%94%B5%E5%BD%B1%2001.mkv?sign=1\n",
        )?;
        std::fs::write(root.join("Links/external.strm"), b"F:/KenvixPrivateData\n")?;
        std::fs::write(root.join("Links/loop1.strm"), b"loop2.strm\n")?;
        std::fs::write(root.join("Links/loop2.strm"), b"loop1.strm\n")?;

        let cfg = Config {
            backend: "local".into(),
            options: BTreeMap::from([("root".into(), root.to_string_lossy().into_owned())]),
            credentials: BTreeMap::new(),
        };
        let store = cfg.open()?;
        let pp = Preprocessor::disabled();

        // Directory .strm resolves cleanly
        let list = pp.list_logical(&store, "Links/abs_root.strm")?;
        assert_eq!(list.len(), 1);
        assert!(list[0].0.ends_with("电影 01.mkv"));

        // OpenList HTTPS URL .strm strips origin + /d/ and percent-decodes
        let st = pp.stat_logical(&store, "Links/openlist_url.strm")?.unwrap();
        assert!(st.file);
        assert_eq!(st.size, 22);
        let bytes = pp.read_logical_range(&store, "Links/openlist_url.strm", 6, 4)?;
        assert_eq!(bytes.as_ref(), b"strm");

        // External absolute path & cycles NEVER escape root (served as raw .strm metadata)
        let ext = pp.stat_logical(&store, "Links/external.strm")?.unwrap();
        assert!(ext.file && ext.size == 21);
        let cyc = pp.stat_logical(&store, "Links/loop1.strm")?.unwrap();
        assert!(cyc.file && cyc.size == 11);
        Ok(())
    }

    #[test]
    fn extension_rules_clsy_roundtrip_in_serve() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("share");
        std::fs::create_dir_all(&root)?;
        let cfg = Config {
            backend: "local".into(),
            options: BTreeMap::from([
                ("root".into(), root.to_string_lossy().into_owned()),
                ("extension_rules".into(), "exe".into()),
            ]),
            credentials: BTreeMap::new(),
        };
        let store = cfg.open()?;
        let pp = Preprocessor::load(&cfg, &PreprocessOptions::default(), &store, "")?;
        assert!(pp.active());

        let src = dir.path().join("sample.exe");
        std::fs::write(&src, b"MZ-serve-ext-rule")?;
        pp.write_logical_file(&store, "sample.exe", &src)?;

        // Stored physically with default `.clsy` suffix
        assert!(root.join("sample.exe.clsy").is_file());
        assert!(!root.join("sample.exe").exists());

        // Listed, stat'd, and read back under logical name `sample.exe`
        let listed = pp.list_logical(&store, "")?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, "sample.exe");
        assert_eq!(pp.stat_logical(&store, "sample.exe")?.unwrap().size, 17);
        let read = pp.read_logical_range(&store, "sample.exe", 0, 17)?;
        assert_eq!(read.as_ref(), b"MZ-serve-ext-rule");
        Ok(())
    }
}
