//! Transparent preprocessor pipeline for `cloudsync serve`.
//!
//! Reuses existing repository codecs (zero re-invention):
//! - Per-path policy: `wps365_sdk::transform::TransformPolicyV2`
//! - Compression (rclone two-object pairs & single streams):
//!   `wps365_sdk::transform::{compress_rclone_parts, compress_rclone_zstd_parts,
//!   decode_rclone_pair_streaming_observed, parse_rclone_compress_data_name,
//!   rclone_compress_original_size, RcloneObjectMetadata, TransformV2, CompressModeV2}`
//! - Content & filename encryption:
//!   `wps365_sdk::transform::{RcloneCrypt, RcloneNameCipher, NameEncryptionMode, NameEncoding}`
//! - Split chunks: `cloudsync_base::large_file_chunk::RcloneMetadata`,
//!   `cloudsync_formats::large_file_streaming_chunk::{LargeChunkManifestCodecV4, LargeScaleLimits}`
//! - Read-only pack/split catalog inspection: `crate::direct_s3_host_catalog_sqlite`
//!
//! Fast path: when `!self.active()`, every operation delegates directly to raw
//! `backend` / `Store` operations with zero overhead.

use super::backend::{children as raw_children, stat as raw_stat, transfer as raw_transfer};
use cloudsync_engine::workspace_policy_state::load_verified_explorer_processor_policy;
use crate::direct_s3_host_catalog_contract::Catalog;
use crate::direct_s3_host_catalog_sqlite;
use cloudsync_engine::direct_s3_route_config::{DirectS3RouteConfig, DIRECT_S3_ROUTE_CONFIG_FILE};
use cloudsync_base::large_file_chunk::{RcloneMetadata, WireHashers, WireHashes};
use cloudsync_base::processor_policy::{self, Compression as PolicyCompression, NameMode as PolicyNameMode};
use cloudsync_store::remote_store::{Config, Stat, Store};
use anyhow::{bail, ensure, Context, Result};
use bytes::Bytes;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use cloudsync_transfer_io::file::{input, Writer};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use wps365_sdk::transform::{
    self, compress_rclone_parts, compress_rclone_zstd_parts,
    parse_rclone_compress_data_name, rclone_compress_original_size, CompressModeV2,
    NameEncryptionMode, NameEncoding, RcloneCrypt, RcloneNameCipher, RcloneObjectMetadata,
    TransformConfigV2, TransformPathRuleV2, TransformPolicyV2, TransformRuleKindV2,
    TransformRulePatchV2, CRYPT_BLOCK_DATA_SIZE, CRYPT_BLOCK_OVERHEAD,
    CRYPT_BLOCK_SIZE, CRYPT_HEADER_SIZE, RCLONE_COMPRESS_MODE_GZIP,
    RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_ZSTD,
};
use zeroize::Zeroizing;

#[cfg(windows)]
use cloudsync_formats::large_file_streaming_chunk::{
    LargeChunkManifestCodecV4, LargeChunkManifestV4, LargeScaleLimits,
};

const MAX_SIDECAR_BYTES: usize = 8 * 1024 * 1024;
const MAX_PAIR_PLAIN_BYTES: usize = 256 * 1024 * 1024;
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

/// One-shot ingress policy. A bounded prefix is the no-copy default.
/// Exact adaptive compression needs an independently replayable source and
/// must not be implemented by saving an entire incoming HTTP body to disk.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,clap::ValueEnum)]
pub(super) enum OneShotCompression {
    ExactAdaptive,
    #[default]
    BoundedPrefix,
    Always,
}
impl OneShotCompression {
    fn parse(raw:&str)->Result<Self>{
        match raw.trim().to_ascii_lowercase().as_str(){
            "exact-adaptive"=>Ok(Self::ExactAdaptive),"bounded-prefix"=>Ok(Self::BoundedPrefix),"always"=>Ok(Self::Always),
            _=>bail!("invalid transform_one_shot_compression: require exact-adaptive, bounded-prefix or always"),
        }
    }
    fn as_str(self)->&'static str{match self{Self::ExactAdaptive=>"exact-adaptive",Self::BoundedPrefix=>"bounded-prefix",Self::Always=>"always"}}
    pub(super) fn supports_one_shot(self)->bool{self!=Self::ExactAdaptive}
}

#[derive(Clone, Debug)]
pub(super) struct S3SinglePassPlan {
    pub target: String,
    pub leaf: String,
    pub recipe_digest: String,
    pub encrypt: bool,
    pub compress: CompressModeV2,
    pub compress_level: u32,
}
#[derive(Clone, Debug, Default)]
pub(super) struct PreprocessOptions {
    pub policy_path: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
    pub crypt_password: Option<Zeroizing<String>>,
    pub crypt_salt: Option<Zeroizing<String>>,
    pub compression: Option<String>, // "off"|"gzip"|"zstd"
    pub one_shot_compression: Option<OneShotCompression>,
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
    one_shot_compression: OneShotCompression,
    name_mode: NameEncryptionMode,
    name_encoding: NameEncoding,
    ext_rules: cloudsync_base::extension_rules::SuffixRules,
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
        /// Compressed data of earlier contents. `meta_path` does not describe it.
        stale_data: Vec<String>,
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
        manifest_sealed_hash: blake3::Hash,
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
            one_shot_compression: OneShotCompression::default(),
            name_mode: NameEncryptionMode::Off,
            name_encoding: NameEncoding::Base32,
            ext_rules: cloudsync_base::extension_rules::SuffixRules::default(),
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
        let one_shot_compression=match opts.one_shot_compression{Some(mode)=>mode,None=>opt("transform_one_shot_compression").as_deref().map(OneShotCompression::parse).transpose()?.unwrap_or_default()};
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
            cloudsync_formats::repository_key_codec::PublicParameters,
            cloudsync_base::allow_roots::Binding,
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
                policy_source = Some(sd.join(cloudsync_workspace_state::DATABASE_FILE).display().to_string());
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
                    cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Off => {}
                    cloudsync_formats::large_file_chunk_policy::SplitSettingV2::Configured {
                        format,
                        threshold_bytes,
                        part_bytes,
                    } => {
                        split_mode = match format {
                            cloudsync_formats::large_file_chunk_policy::SplitFormatV2::RcloneSimpleJson => {
                                SplitMode::Rclone
                            }
                            cloudsync_formats::large_file_chunk_policy::SplitFormatV2::OpenListFolder => {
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
            Some(raw) => cloudsync_base::extension_rules::SuffixRules::parse(raw)?,
            None => cloudsync_base::extension_rules::worker().clone(),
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
            one_shot_compression,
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
        })))
    }

    pub fn active(&self) -> bool {
        self.0.active
    }

    pub(super) fn one_shot_compression(&self)->OneShotCompression{self.0.one_shot_compression}
    pub fn has_key(&self) -> bool {
        self.0.has_key
    }

    pub fn is_transformed_path(&self, logical_path: &str) -> bool {
        // DAV/S3 direct file reads and redirects bypass logical resolution.
        // A projected name may have no corresponding physical file at all.
        if cloudsync_base::links::strm_logical_name(logical_path).is_some() {
            return true;
        }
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

    /// Whether the store has the file under exactly this name and unchanged.
    /// Only then may it be opened by name, or a client be sent to it. `.env` is
    /// usually stored as `_csdot_.env`, for example.
    pub(super) fn stored_as_is(&self, store: &Store, full_path: &str) -> Result<bool> {
        if super::backend::temporary(full_path) {
            store.check_serve_path(full_path)?;
            return Ok(raw_stat(store, full_path)?.is_some_and(|st| st.file));
        }
        if self.is_transformed_path(full_path) {
            return Ok(false);
        }
        if !self.0.active {
            return Ok(raw_stat(store, full_path)?.is_some_and(|st| st.file));
        }
        Ok(matches!(self.resolve_physical_entry(store, full_path)?,
            Some(PhysicalMatch::Single { phys_path, stat, is_rclone_crypt_bin: false })
                if phys_path == full_path && stat.file))
    }

    /// A globally active naming/read preprocessor does not imply that every
    /// write needs a replayable ingress file. Native body streaming is safe
    /// only when this particular logical path has no transformed/aliased
    /// physical target and the final physical spelling is exactly unchanged.
    pub(super) fn raw_upload_route(&self,store:&Store,full_path:&str)->Result<bool>{
        let scratch=super::backend::temporary(full_path);
        let admitted=self.exact_raw_upload_route(store,full_path,scratch)?;
        // A reserved wire scratch name must NEVER fall back to a logical
        // transform route: that would publish an invisible mapped/encoded
        // alias, or furnish an unqualified source for a subsequent MOVE.
        ensure!(!scratch||admitted,"reserved temporary upload requires an exact qualified raw path; held");
        Ok(admitted)
    }
    fn exact_raw_upload_route(&self,store:&Store,full_path:&str,scratch:bool)->Result<bool>{
        if !self.active(){return Ok(true)}
        if cloudsync_base::links::strm_logical_name(full_path).is_some()||
            self.0.name_mode!=NameEncryptionMode::Off||self.0.split_mode!=SplitMode::Off||
            self.0.pack_enabled||self.0.catalog_db_present{return Ok(false)}
        let rel=self.rel_path(full_path);
        if rel.is_empty()||self.effective_for_rel(rel).active(){return Ok(false)}
        let (parent,leaf,_)=self.resolve_phys_parent_and_leaf(store,full_path)?;
        if Self::directory_has_finite_upload_limit(store, &parent) {
            return Ok(false);
        }
        // Protocol scratch is literal and opaque (including any magic
        // prefix). It still needs the SAME processor/namespace qualification
        // as an ordinary raw object, not a blanket name-based exception.
        let mapped=if scratch{std::borrow::Cow::Borrowed(leaf.as_str())}
            else{self.0.ext_rules.stored(&leaf,cloudsync_base::processor_policy::NameMode::Plain)?};
        if join_child(&parent,&mapped)!=full_path{return Ok(false)}
        match self.resolve_physical_entry(store,full_path)?{
            None=>Ok(true),
            Some(PhysicalMatch::Single{phys_path,stat,is_rclone_crypt_bin})=>{
                if phys_path!=full_path||!stat.file||is_rclone_crypt_bin{return Ok(false)}
                if !scratch&&stat.size>=wps365_sdk::transform::CS_COMP_HEADER_SIZE as u64{
                    let head=store.read(&phys_path,0,stat.size.min(CRYPT_HEADER_SIZE as u64))?;
                    if !matches!(transform::probe_self_describing_header(&head),transform::SelfDescribingKind::Plain){return Ok(false)}
                }
                Ok(true)
            }
            _=>Ok(false),
        }
    }

    /// Only an unambiguous fresh local single-object crypt recipe can consume
    /// a one-shot HTTP body without replay. Adaptive compression, split and
    /// catalog writes have distinct contracts; never quietly change them.
    #[cfg(windows)]
    pub(super) fn local_fresh_crypt_ingress_target(&self,store:&Store,full_path:&str)->Result<Option<String>>{
        self.local_fresh_crypt_target(store,full_path,false)
    }

    /// An unambiguous compression+crypt recipe has the same single-object
    /// spelling; its ingress uses only a fixed one-shot compression strategy.
    #[cfg(windows)]
    pub(super) fn local_fresh_compressed_crypt_ingress_target(&self,store:&Store,full_path:&str)->Result<Option<String>>{
        self.local_fresh_crypt_target(store,full_path,true)
    }

    /// Only ordinary, actually absent Local files whose public filename mapping
    /// is reversible can use the native raw ingress at a different wire leaf.
    /// The existing transformed/packed/split/reserved routes remain held.
    #[cfg(windows)]
    pub(super) fn local_fresh_name_mapped_ingress_target(&self,store:&Store,full_path:&str)->Result<Option<String>>{
        if !matches!(store,Store::Local(_))||!self.active()||super::backend::temporary(full_path)||
            cloudsync_base::links::strm_logical_name(full_path).is_some()||
            self.0.name_mode!=NameEncryptionMode::Off||self.0.split_mode!=SplitMode::Off||
            self.0.pack_enabled||self.0.catalog_db_present{return Ok(None)}
        let rel=self.rel_path(full_path);
        if rel.is_empty()||self.effective_for_rel(rel).active(){return Ok(None)}
        let (parent,leaf,_)=self.resolve_phys_parent_and_leaf(store,full_path)?;
        if Self::directory_has_finite_upload_limit(store,&parent){return Ok(None)}
        let mapped=self.wire_leaf(&leaf)?;
        if mapped==leaf||self.0.ext_rules.logical(&mapped,PolicyNameMode::Plain,None)?!=leaf{return Ok(None)}
        ensure!(self.stored_destination(store,full_path,true)?.is_empty(),
            "fresh name-mapped ingress destination occupied; existing objects preserved");
        self.reject_fresh_pair_aliases(store,&parent,&leaf,None)?;
        let target=join_child(&parent,&mapped);
        ensure!(raw_stat(store,&target)?.is_none(),"fresh name-mapped physical target occupied; existing object preserved");
        Ok(Some(target))
    }

    /// Compression-only objects larger than the legacy pair limit already
    /// use a single self-describing or plain object in the existing format.
    /// Small rclone data/metadata pairs require a separate multi-object
    /// transaction. Never silently replace the pair layout with CSCOMP.
    #[cfg(windows)]
    pub(super) fn local_fresh_large_compression_ingress_target(&self,store:&Store,full_path:&str,plain_len:Option<u64>)->Result<Option<String>>{
        if !plain_len.is_some_and(|n|n>MAX_PAIR_PLAIN_BYTES as u64)||
            !matches!(store,Store::Local(_))||!self.active()||
            cloudsync_base::links::strm_logical_name(full_path).is_some()||
            self.0.name_mode!=NameEncryptionMode::Off||self.0.split_mode!=SplitMode::Off||
            self.0.pack_enabled||self.0.catalog_db_present{return Ok(None)}
        let rel=self.rel_path(full_path);let eff=self.effective_for_rel(rel);
        if rel.is_empty()||eff.encrypt||eff.compress==CompressModeV2::Off{return Ok(None)}
        ensure!(self.stored_destination(store,full_path,true)?.is_empty(),
            "fresh compression ingress destination occupied; existing objects preserved");
        let (parent,leaf,_)=self.resolve_phys_parent_and_leaf(store,full_path)?;
        if Self::directory_has_finite_upload_limit(store, &parent) {
            return Ok(None);
        }
        let mapped=self.0.ext_rules.stored(&leaf,cloudsync_base::processor_policy::NameMode::Plain)?;
        if join_child(&parent,&mapped)!=full_path{return Ok(None)}
        self.reject_fresh_pair_aliases(store,&parent,&leaf,None)?;
        Ok(Some(full_path.to_owned()))
    }

    #[cfg(windows)]
    fn local_fresh_crypt_target(&self,store:&Store,full_path:&str,compressed:bool)->Result<Option<String>>{
        if !matches!(store,Store::Local(_))||!self.active()||
            cloudsync_base::links::strm_logical_name(full_path).is_some()||
            self.0.name_mode!=NameEncryptionMode::Off||self.0.split_mode!=SplitMode::Off||
            self.0.pack_enabled||self.0.catalog_db_present{return Ok(None)}
        let rel=self.rel_path(full_path);
        let eff=self.effective_for_rel(rel);
        if rel.is_empty()||!eff.encrypt||(eff.compress!=CompressModeV2::Off)!=compressed{return Ok(None)}
        self.require_crypt()?;
        // No previous physical aliases (including unreadable/incomplete
        // representations) may be silently replaced on a fresh create.
        ensure!(self.stored_destination(store,full_path,true)?.is_empty(),
            "fresh crypt ingress destination occupied; existing objects preserved");
        let (parent,leaf,_)=self.resolve_phys_parent_and_leaf(store,full_path)?;
        self.reject_fresh_pair_aliases(store,&parent,&leaf,None)?;
        Ok(Some(join_child(&parent,&self.wire_leaf(&format!("{leaf}.bin"))?)))
    }

    /// Only an unambiguous fresh WebDAV single-object crypt recipe with known
    /// logical length can stream directly into a single WebDAV stage PUT
    /// (`Content-Length: encrypted_size(len)`, `If-None-Match: *`) + readback +
    /// durable intent + `MOVE Overwrite: F` without any local temp file.
    pub(super) fn webdav_fresh_crypt_ingress_target(&self,store:&Store,full_path:&str)->Result<Option<String>>{
        if !store.direct_webdav_supported()||!self.active()||
            cloudsync_base::links::strm_logical_name(full_path).is_some()||
            self.0.name_mode!=NameEncryptionMode::Off||self.0.split_mode!=SplitMode::Off||
            self.0.pack_enabled||self.0.catalog_db_present{return Ok(None)}
        let rel=self.rel_path(full_path);
        let eff=self.effective_for_rel(rel);
        if rel.is_empty()||!eff.encrypt||eff.compress!=CompressModeV2::Off{return Ok(None)}
        self.require_crypt()?;
        ensure!(self.stored_destination(store,full_path,true)?.is_empty(),
            "fresh WebDAV crypt ingress destination occupied; existing objects preserved");
        let (parent,leaf,_)=self.resolve_phys_parent_and_leaf(store,full_path)?;
        self.reject_fresh_pair_aliases(store,&parent,&leaf,None)?;
        Ok(Some(join_child(&parent,&self.wire_leaf(&format!("{leaf}.bin"))?)))
    }

    /// An orphan rclone metadata or compression object may not currently
    /// resolve as a logical file. Publishing `.bin` next to it could make
    /// that foreign representation resolve as our new file. Preserve it and
    /// refuse the fresh admission, even if the orphan is incomplete.
    fn reject_fresh_pair_aliases(&self,store:&Store,parent:&str,leaf:&str,allowed:Option<&str>)->Result<()>{
        let meta=join_child(parent,&format!("{leaf}.json"));
        ensure!(raw_stat(store,&meta)?.is_none(),"fresh encoded ingress conflicts with existing pair metadata");
        let children=match raw_children(store,parent){
            Ok(v)=>v,
            Err(e) if raw_stat(store,parent)?.is_some()=>return Err(e),
            Err(_)=>Vec::new(),
        };
        for (path,_) in children{
            if allowed.is_some_and(|target|path==target){continue}
            let name=path.rsplit('/').next().unwrap_or(&path);
            if let Some((base,_))=parse_rclone_compress_data_name(name){
                let typed=join_child(parent,&format!("{leaf}{}",&name[base.len()..]));
                ensure!(base!=leaf&&!(names_may_match(&base,leaf)&&same_object(store,&path,&typed)?),
                    "fresh encoded ingress conflicts with existing pair data");
            }
        }
        Ok(())
    }

    /// Confirm the actual logical mapping after the native receipt. External
    /// namespace changes after the final check cannot be excluded by Serve's
    /// own publication mutex. An ambiguous result is an error, not authority
    /// to undo/overwrite a positively published native generation.
    pub(super) fn verify_fresh_encoded_mapping(&self,store:&Store,full_path:&str,target:&str,wire_len:u64,encrypted:bool)->Result<Stat> {
        let (parent,leaf,_)=self.resolve_phys_parent_and_leaf(store,full_path)?;
        self.reject_fresh_pair_aliases(store,&parent,&leaf,Some(target))?;
        let resolved=self.resolve_physical_entry(store,full_path)?;
        match resolved{
            Some(PhysicalMatch::Single{phys_path,stat,is_rclone_crypt_bin}) if phys_path==target&&stat.file&&stat.size==wire_len&&is_rclone_crypt_bin==encrypted=>Ok(stat),
            _=>bail!("published encoded object no longer resolves as the exact single physical target; preserve generation"),
        }
    }
    pub(super) fn verify_fresh_crypt_mapping(&self,store:&Store,full_path:&str,target:&str,wire_len:u64)->Result<()> {
        self.verify_fresh_encoded_mapping(store,full_path,target,wire_len,true).map(|_|())
    }
    pub(super) fn encode_fresh_crypt_ingress<R:Read,W:Write>(&self,mut input:R,output:W)->Result<u64>{
        // The Serve decoder unconditionally recognizes CSCOMP after crypt.
        // With compression disabled, don't publish a raw reserved envelope as
        // though it were ordinary plaintext; no compatible escape exists yet.
        let mut head=[0u8;8];let mut got=0;
        while got<head.len(){
            match input.read(&mut head[got..]){
                Ok(0)=>break,Ok(n)=>got+=n,
                Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                Err(e)=>return Err(e.into()),
            }
        }
        ensure!(&head[..got]!=transform::CS_COMP_MAGIC,"crypt-only plaintext collides with reserved CSCOMP header; upload held");
        self.require_crypt()?.encrypt(std::io::Cursor::new(&head[..got]).chain(input),output)
    }

    #[cfg(windows)]
    pub(super) fn encode_one_shot_compressed<R:Read,W:Write>(&self,full_path:&str,input:R,plain_len:u64,output:W,strategy:OneShotCompression,encrypted:bool)->Result<(u64,bool)>{
        use wps365_sdk::transform::OneShotCompressionStrategy;
        let strategy=match strategy{
            OneShotCompression::BoundedPrefix=>OneShotCompressionStrategy::BoundedPrefix,
            OneShotCompression::Always=>OneShotCompressionStrategy::Always,
            OneShotCompression::ExactAdaptive=>bail!("exact-adaptive requires replayable input"),
        };
        let rel=self.rel_path(full_path);let leaf=rel.rsplit('/').next().unwrap_or(rel);
        let encoder=self.0.policy.as_ref().context("one-shot compression policy unavailable")?.transform_for_path(rel)?.context("one-shot compression encoder unavailable")?;
        ensure!(encoder.config().encrypt==encrypted&&encoder.config().compress!=CompressModeV2::Off,"one-shot compression recipe differs");
        encoder.encode_reader_one_shot(Some(leaf),input,plain_len,output,strategy)
    }

    /// Plan a single-pass bounded multipart upload for a fresh object on a
    /// qualified Native S3 backend. Never full-spools logical/compressed/wire
    /// bodies. Explicitly refuses unknown-length compressed streams rather
    /// than faking `CsCompHeader` original_len or spooling the whole body.
    pub(super) fn s3_fresh_single_pass_plan(
        &self,
        store: &Store,
        full_path: &str,
        known_len: Option<u64>,
    ) -> Result<Option<S3SinglePassPlan>> {
        if !store.is_s3()
            || !self.active()
            || cloudsync_base::links::strm_logical_name(full_path).is_some()
            || self.0.name_mode != NameEncryptionMode::Off
            || self.0.split_mode != SplitMode::Off
            || self.0.pack_enabled
            || self.0.catalog_db_present
        {
            return Ok(None);
        }
        let rel = self.rel_path(full_path);
        if rel.is_empty() {
            return Ok(None);
        }
        let eff = self.effective_for_rel(rel);
        if !eff.active() {
            return Ok(None);
        }
        if eff.compress != CompressModeV2::Off && known_len.is_none() {
            bail!(
                "unknown-length compressed upload refused on single-pass S3 route: \
                 supply Content-Length or disable compression rather than faking header or full-spooling"
            );
        }
        if eff.encrypt {
            self.require_crypt()?;
        }
        ensure!(
            self.stored_destination(store, full_path, true)?.is_empty(),
            "fresh S3 single-pass destination occupied; existing objects preserved"
        );
        let (parent, leaf, _) = self.resolve_phys_parent_and_leaf(store, full_path)?;
        self.reject_fresh_pair_aliases(store, &parent, &leaf, None)?;
        let target_leaf = if eff.encrypt {
            self.wire_leaf(&format!("{leaf}.bin"))?
        } else {
            self.wire_leaf(&leaf)?
        };
        let target = join_child(&parent, &target_leaf);
        let encoder = self
            .0
            .policy
            .as_ref()
            .map(|policy| policy.transform_for_path(rel))
            .transpose()?
            .flatten();
        let compress_level = encoder.map_or(self.0.compress_level, |t| t.config().gzip_level);
        let compress_label = match eff.compress {
            CompressModeV2::Off => "off",
            CompressModeV2::Gzip => "gzip",
            CompressModeV2::Zstd => "zstd",
        };
        let recipe_digest = blake3::hash(
            format!(
                "serve-s3-single-pass-v1|{}|{}|{}|{}",
                target, eff.encrypt, compress_label, compress_level
            )
            .as_bytes(),
        )
        .to_hex()
        .to_string();
        Ok(Some(S3SinglePassPlan {
            target,
            leaf,
            recipe_digest,
            encrypt: eff.encrypt,
            compress: eff.compress,
            compress_level,
        }))
    }

    pub(super) fn verify_s3_single_pass_mapping(
        &self,
        store: &Store,
        full_path: &str,
        target: &str,
        wire_len: u64,
        encrypt: bool,
    ) -> Result<()> {
        let (parent, leaf, _) = self.resolve_phys_parent_and_leaf(store, full_path)?;
        self.reject_fresh_pair_aliases(store, &parent, &leaf, Some(target))?;
        let resolved = self.resolve_physical_entry(store, full_path)?;
        ensure!(
            matches!(
                resolved,
                Some(PhysicalMatch::Single {
                    phys_path,
                    stat,
                    is_rclone_crypt_bin,
                }) if phys_path == target
                    && stat.file
                    && stat.size == wire_len
                    && is_rclone_crypt_bin == encrypt
            ),
            "published S3 single-pass object no longer resolves as exact single physical target; preserve generation"
        );
        Ok(())
    }

    pub(super) fn require_crypt_clone(&self) -> Result<RcloneCrypt> {
        self.require_crypt().cloned()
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
            "one_shot_compression": self.0.one_shot_compression.as_str(),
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

    /// Apply extension rewriting to a final wire file leaf when filename
    /// encryption is Off. Never call on directory names.
    fn wire_leaf(&self, logical_wire_leaf: &str) -> Result<String> {
        if self.0.name_mode != NameEncryptionMode::Off {
            return Ok(logical_wire_leaf.to_owned());
        }
        Ok(self
            .0
            .ext_rules
            .stored(logical_wire_leaf, PolicyNameMode::Plain)?
            .into_owned())
    }

    /// Strip extension rewriting from a physical file leaf when filename
    /// encryption is Off. Never call on directory names.
    fn unwrap_wire_leaf<'a>(&self, physical_leaf: &'a str) -> &'a str {
        if self.0.name_mode != NameEncryptionMode::Off {
            return physical_leaf;
        }
        self.0
            .ext_rules
            .logical(physical_leaf, PolicyNameMode::Plain, None)
            .unwrap_or(physical_leaf)
    }

    fn collect_openlist_parts(&self, store: &Store, folder_path: &str) -> Result<Vec<(String, Stat)>> {
        collect_openlist_parts_with(store, folder_path, |leaf| self.unwrap_wire_leaf(leaf))
    }

    fn folder_is_complete(&self, parts: &[(String, Stat)]) -> bool {
        folder_is_complete_with(parts, |leaf| self.unwrap_wire_leaf(leaf))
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
        if !cloudsync_base::links::is_strm_name(rel) {
            return full_path.to_owned();
        }
        let prefix = self.0.prefix.trim_end_matches('/');
        let resolved = cloudsync_base::links::resolve_strm_chain(rel, |cur| {
            let full = if prefix.is_empty() {
                cur.to_owned()
            } else {
                format!("{prefix}/{cur}")
            };
            let st = raw_stat(store, &full).ok()??;
            if !st.file || st.size == 0 || st.size > cloudsync_base::links::MAX_STRM_BYTES {
                return None;
            }
            let bytes = match super::backend::link_text(store, &full).ok()? {
                Some(bytes) => bytes,
                None => store.read(&full, 0, st.size).ok()?,
            };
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
                if st.file && cloudsync_base::links::is_strm_name(child_full) {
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
                        if let Ok(mapped) = self.0.ext_rules.logical(leaf, cloudsync_base::processor_policy::NameMode::Plain, None) {
                            if mapped != leaf {
                                *child_full = format!("{parent}/{mapped}");
                            }
                        }
                    } else if let Ok(mapped) = self.0.ext_rules.logical(child_full, cloudsync_base::processor_policy::NameMode::Plain, None) {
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
            // Dotfile decoding can reveal a temporary upload name after raw filtering.
            entries.retain(|(name, _)| !super::backend::temporary(name));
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
                // The manifest is bounded authenticated metadata, not an
                // unbounded whole-object read. Preserve unrelated basename
                // matches when a member lives in a nested directory.
                if st.size == 0 || st.size > RcloneCrypt::encrypted_size(self.0.v4_limits.max_manifest_bytes as u64) {
                    continue;
                }
                let Ok(bytes) = store.read(full_p, 0, st.size) else { continue };
                if bytes.len() as u64 != st.size || raw_stat(store, full_p)?.as_ref() != Some(st) {
                    continue;
                }
                let Ok(manifest) = codec.open(&bytes, self.0.v4_limits) else {
                    continue;
                };
                consumed.insert(leaf.clone());
                let parent=full_p.rsplit_once('/').map_or("", |(p, _)| p);
                let members=manifest.data_group.members.iter().chain(manifest.sidecar_group.iter().flat_map(|g| &g.members));
                for m in members {
                    if !m.relative_path.contains(['/', '\\']) {
                        if let Some((member_path,_))=by_leaf.get(&m.relative_path) {
                            if *member_path==join_child(parent,&m.relative_path) {
                                consumed.insert(m.relative_path.clone());
                            }
                        }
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
            if let Ok(parts) = self.collect_openlist_parts(store, full_p) {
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
            let plain_size = compressed_plain_size(read_rclone_compress_meta(store, meta_full), leaf, mode);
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
            let unwrapped = self.unwrap_wire_leaf(leaf);
            if let Some((base, idx)) = parse_rclone_chunker_part_name(unwrapped) {
                rclone_groups
                    .entry(base)
                    .or_default()
                    .push((idx, leaf.clone(), full_p.clone(), st.clone()));
            }
        }
        for (base, mut parts) in rclone_groups {
            parts.sort_by_key(|(idx, _, _, _)| *idx);
            let mapped_meta_key = self.wire_leaf(&base).ok();
            let meta_entry = mapped_meta_key
                .as_deref()
                .and_then(|k| by_leaf.get_key_value(k))
                .or_else(|| by_leaf.get_key_value(&base));
            let mut consumed_meta_key = None;
            let meta_size = meta_entry
                .filter(|(_, (_, s))| s.file && s.size > 0 && s.size <= 1023)
                .and_then(|(k, (mp, _))| {
                    read_rclone_chunker_meta(store, mp).ok().map(|m| {
                        consumed_meta_key = Some(k.clone());
                        m.size
                    })
                });
            let total_size = meta_size.unwrap_or_else(|| parts.iter().map(|(_, _, _, s)| s.size).sum());
            let latest = parts.iter().filter_map(|(_, _, _, s)| s.modified.clone()).max();
            for (_, leaf, _, _) in &parts {
                consumed.insert(leaf.clone());
            }
            if let Some(mk) = consumed_meta_key {
                consumed.insert(mk);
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
            let unwrapped = self.unwrap_wire_leaf(leaf);
            if let Some((base, idx)) = parse_numeric_split_part(unwrapped) {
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

        // Pass 6: Remaining entries (strip extension rewrite FIRST on plain file leaves,
        // then match encrypted `.bin` and adjust sizes).
        let mut single = BTreeSet::new();
        for (leaf, (full_p, mut st)) in by_leaf {
            if consumed.contains(&leaf) {
                continue;
            }
            let mut logical_leaf = if self.0.name_mode != NameEncryptionMode::Off {
                self.decrypt_leaf(&leaf)
            } else if st.file {
                self.unwrap_wire_leaf(&leaf).to_owned()
            } else {
                leaf.clone()
            };
            let mut matched_crypt_bin = false;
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
                            matched_crypt_bin = true;
                            st.size = plain_sz;
                        }
                    } else if eff.encrypt && eff.compress != CompressModeV2::Off {
                        logical_leaf = base;
                        matched_crypt_bin = true;
                        if let Ok(plain_sz) = self.decoded_size_verified(store, &full_p, &st, eff) {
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
                        if let Ok(plain_sz) = self.decoded_size_verified(store, &full_p, &st, eff) {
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
                    if let Ok(plain_sz) = self.decoded_size_verified(store, &full_p, &st, eff) {
                        st.size = plain_sz;
                    }
                }
            }
            // `.env` and `_csdot_.env` are the same file to a client. Show the one
            // that is read, which is the one with the name this service stores.
            let expected_wire = if matched_crypt_bin {
                self.wire_leaf(&format!("{logical_leaf}.bin"))
            } else {
                self.wire_leaf(&logical_leaf)
            };
            let read_first = expected_wire.is_ok_and(|stored| stored == leaf);
            let logical_rel = if rel_dir.is_empty() {
                logical_leaf
            } else {
                format!("{rel_dir}/{logical_leaf}")
            };
            let full = self.join_full(&logical_rel);
            if read_first && single.contains(&full) || !logical_map.contains_key(&full) {
                logical_map.insert(full.clone(), st);
                single.insert(full);
            }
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

        Ok(logical_map.into_iter().filter(|(name, _)| !super::backend::temporary(name)).collect())
    }

    fn resolve_physical_entry(
        &self,
        store: &Store,
        full_path: &str,
    ) -> Result<Option<PhysicalMatch>> {
        let mut found = self.stored_copies(store, full_path, false)?;
        // An overwrite that stopped before it removed the old objects leaves
        // two copies. Nothing tells which one is current, so read neither.
        ensure!(
            found.len() <= 1,
            "two stored copies of this file exist, an overwrite did not finish; write the file again or delete it"
        );
        Ok(found.pop())
    }

    /// Everything in the store that stands for `full_path`. With `repair` an
    /// incomplete split file is returned as well instead of being an error, so
    /// that it can be replaced or deleted.
    fn stored_copies(&self, store: &Store, full_path: &str, repair: bool) -> Result<Vec<PhysicalMatch>> {
        let mut found = Vec::new();
        let rel = self.rel_path(full_path);
        if rel.is_empty() {
            return Ok(found);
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
                if let Some(st)=raw_stat(store,&candidate)? {
                    ensure!(st.file&&st.size>0&&st.size<=RcloneCrypt::encrypted_size(self.0.v4_limits.max_manifest_bytes as u64),
                        "V4 manifest candidate extent invalid");
                    let raw=store.read(&candidate,0,st.size)?;
                    ensure!(raw.len() as u64==st.size,"V4 manifest candidate truncated");
                    let manifest=codec.open(&raw,self.0.v4_limits)?;
                    ensure!(raw_stat(store,&candidate)?.as_ref()==Some(&st),"V4 manifest candidate changed");
                    // Keep all representations for upstream's ambiguity check.
                    // Do not break after a match or silently skip a corrupt seal.
                    found.push(PhysicalMatch::V4Manifest{
                        manifest_path:candidate,manifest_stat:st,manifest_sealed_hash:blake3::hash(&raw),manifest,
                    });
                }
            }
        }

        // Check OpenList chunk folder.
        let ol_folder = join_child(&phys_parent, &format!("{OPENLIST_PREFIX}{logical_leaf}"));
        if let Ok(Some(st)) = raw_stat(store, &ol_folder) {
            if !st.file {
                let parts = self.collect_openlist_parts(store, &ol_folder)?;
                if !parts.is_empty() {
                    // A folder has no list of its parts. Writers and deletions
                    // leave a gap until they are done.
                    ensure!(repair || self.folder_is_complete(&parts), "parts of this file are missing");
                    let total_size = parts.iter().map(|(_, s)| s.size).sum();
                    let latest = parts
                        .iter()
                        .filter_map(|(_, s)| s.modified.clone())
                        .max()
                        .or(st.modified);
                    found.push(PhysicalMatch::OpenListFolder {
                        folder_path: ol_folder,
                        part_paths: parts,
                        total_size,
                        latest_modified: latest,
                    });
                }
            }
        }

        let raw_list = match raw_children(store, &phys_parent) {
            Ok(list) => list,
            // Before something is replaced, "cannot list" is not "empty".
            Err(e) if repair && raw_stat(store, &phys_parent)?.is_some() => return Err(e),
            Err(_) => Vec::new(),
        };
        let listed: BTreeSet<&str> = raw_list.iter().map(|(path, _)| path.as_str()).collect();
        // Is `child`, an object of the file `base`, an object of this file?
        let owned = |base: &str, child: &str| -> Result<bool> {
            if base == logical_leaf {
                return Ok(true);
            }
            let suffix = &child.rsplit('/').next().unwrap_or(child)[base.len()..];
            let typed = join_child(&phys_parent, &format!("{logical_leaf}{suffix}"));
            // On Linux `a` and `A` are two files: `typed` does not exist, or is
            // listed itself.
            Ok(names_may_match(base, &logical_leaf) && !listed.contains(typed.as_str()) && same_object(store, child, &typed)?)
        };

        // Check rclone compress pair (`<leaf>.json` + `<leaf>.<b64size>.gz`/`.zst` or `<leaf>.bin`).
        let mut data_objects = Vec::new();
        for (child_full, child_st) in &raw_list {
            let child_leaf = child_full.rsplit('/').next().unwrap_or(child_full);
            if let Some((base, mode)) = parse_rclone_compress_data_name(child_leaf).filter(|_| child_st.file) {
                if owned(&base, child_full)? {
                    data_objects.push((child_full, child_leaf, child_st, mode));
                }
            }
        }
        let meta_full = join_child(&phys_parent, &format!("{logical_leaf}.json"));
        if !data_objects.is_empty() && raw_stat(store, &meta_full)?.is_some_and(|st| st.file) {
            let meta = read_rclone_compress_meta(store, &meta_full);
            let size = |name: &str, mode: u8| compressed_plain_size(meta, name, mode);
            let described = |name: &str, mode: u8| meta.is_some_and(|(size, meta_mode)| {
                mode == meta_mode && (mode == RCLONE_COMPRESS_MODE_UNCOMPRESSED || rclone_compress_original_size(name) == Some(size))
            });
            data_objects.retain(|(_, name, _, mode)| size(name, *mode).is_some());
            let current = data_objects.iter().position(|(_, name, _, mode)| described(name, *mode)).unwrap_or(0);
            if !data_objects.is_empty() {
                let (data_path, data_name, data_stat, mode) = data_objects.swap_remove(current);
                found.push(PhysicalMatch::CompressPair {
                    data_path: data_path.clone(),
                    data_name: data_name.to_owned(),
                    data_stat: data_stat.clone(),
                    meta_path: meta_full,
                    plain_size: size(data_name, mode).unwrap_or_default(),
                    // `<leaf>.bin` can also be a file of its own.
                    stale_data: data_objects
                        .into_iter()
                        .filter(|(_, _, _, mode)| *mode != RCLONE_COMPRESS_MODE_UNCOMPRESSED)
                        .map(|(path, ..)| path.clone())
                        .collect(),
                });
            }
        }

        // Check rclone chunker parts.
        let mut rclone_parts: Vec<(u64, String, Stat)> = Vec::new();
        for (child_full, child_st) in &raw_list {
            if !child_st.file {
                continue;
            }
            let child_leaf = child_full.rsplit('/').next().unwrap_or(child_full);
            let unwrapped = self.unwrap_wire_leaf(child_leaf);
            if let Some((base, idx)) = parse_rclone_chunker_part_name(unwrapped) {
                let matches_owner = if base == logical_leaf {
                    true
                } else {
                    let suffix = &unwrapped[base.len()..];
                    let typed_wire = self.wire_leaf(&format!("{logical_leaf}{suffix}")).unwrap_or_else(|_| format!("{logical_leaf}{suffix}"));
                    let typed = join_child(&phys_parent, &typed_wire);
                    names_may_match(&base, &logical_leaf) && !listed.contains(typed.as_str()) && same_object(store, child_full, &typed)?
                };
                if matches_owner {
                    rclone_parts.push((idx, child_full.clone(), child_st.clone()));
                }
            }
        }
        if !rclone_parts.is_empty() {
            rclone_parts.sort_by_key(|(idx, _, _)| *idx);
            let mapped_meta_leaf = self.wire_leaf(&logical_leaf)?;
            let mapped_meta = join_child(&phys_parent, &mapped_meta_leaf);
            let literal_meta = join_child(&phys_parent, &logical_leaf);
            let (meta_candidate, meta_stat_opt) = match raw_stat(store, &mapped_meta)? {
                Some(ms) => (mapped_meta, Some(ms)),
                None if mapped_meta != literal_meta => (literal_meta.clone(), raw_stat(store, &literal_meta)?),
                None => (mapped_meta, None),
            };
            let (meta_path, meta_size, marker) = match meta_stat_opt {
                Some(ms) if repair => (ms.file.then_some(meta_candidate), None, None),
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
                None => {
                    ensure!(repair || rclone_parts[0].0 <= 1 && rclone_parts.windows(2).all(|w| w[0].0 + 1 == w[1].0),
                        "parts of this file are missing");
                    (None, None, None)
                }
            };
            let total_size = meta_size
                .unwrap_or_else(|| rclone_parts.iter().map(|(_, _, s)| s.size).sum());
            let latest = rclone_parts
                .iter()
                .filter_map(|(_, _, s)| s.modified.clone())
                .max();
            found.push(PhysicalMatch::SplitParts {
                part_paths: rclone_parts.into_iter().map(|(_, p, s)| (p, s)).collect(),
                meta_path,
                marker,
                total_size,
                latest_modified: latest,
            });
        }

        // Check numeric split parts (`<leaf>.001`, `.002`, ...).
        let mut num_parts: Vec<(u64, String, Stat)> = Vec::new();
        for (child_full, child_st) in &raw_list {
            if !child_st.file {
                continue;
            }
            let child_leaf = child_full.rsplit('/').next().unwrap_or(child_full);
            let unwrapped = self.unwrap_wire_leaf(child_leaf);
            if let Some((base, idx)) = parse_numeric_split_part(unwrapped) {
                let matches_owner = if base == logical_leaf {
                    true
                } else {
                    let suffix = &unwrapped[base.len()..];
                    let typed_wire = self.wire_leaf(&format!("{logical_leaf}{suffix}")).unwrap_or_else(|_| format!("{logical_leaf}{suffix}"));
                    let typed = join_child(&phys_parent, &typed_wire);
                    names_may_match(&base, &logical_leaf) && !listed.contains(typed.as_str()) && same_object(store, child_full, &typed)?
                };
                if matches_owner {
                    num_parts.push((idx, child_full.clone(), child_st.clone()));
                }
            }
        }
        let mut numbered = false;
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
                numbered = true;
                found.push(PhysicalMatch::SplitParts {
                    part_paths: num_parts.into_iter().map(|(_, p, s)| (p, s)).collect(),
                    meta_path: None,
                    marker: None,
                    total_size,
                    latest_modified: latest,
                });
            }
        }

        let whole = self.whole_objects(store, &phys_parent, &logical_leaf, rel, &raw_list, &found)?;
        // Archive volumes may sit next to the complete archive. They look the
        // same as an unfinished overwrite, so neither is removed.
        ensure!(
            !(repair && numbered && !whole.is_empty()),
            "this file exists both whole and as numbered parts (.001, .002, ...); remove or rename one of them in the storage first"
        );
        if !repair && (self.0.split_mode == SplitMode::Rclone || Self::directory_has_finite_upload_limit(store, &phys_parent)) {
            if let [PhysicalMatch::Single { phys_path, stat, .. }] = &whole[..] {
                ensure!(!found.is_empty() || !is_chunk_marker(store, phys_path, stat)?, "parts of this file are missing");
            }
        }
        found.extend(whole);

        // Fall back to read-only catalog entry if present.
        if let Some(cat) = self.0.catalog_entries.get(&rel_lc).filter(|_| found.is_empty()) {
            found.push(PhysicalMatch::CatalogReadOnly(cat.clone()));
        }
        Ok(found)
    }

    /// Single objects (or a directory) that store `leaf`. With plain names only
    /// the first match counts: writers use the first name that applies, so an
    /// older spelling behind it is never read.
    fn whole_objects(
        &self,
        store: &Store,
        phys_parent: &str,
        leaf: &str,
        rel: &str,
        raw_list: &[(String, Stat)],
        found: &[PhysicalMatch],
    ) -> Result<Vec<PhysicalMatch>> {
        let single = |phys_path: String, stat: Stat, is_rclone_crypt_bin: bool| PhysicalMatch::Single { phys_path, stat, is_rclone_crypt_bin };
        if self.0.name_mode != NameEncryptionMode::Off {
            let mut out = Vec::new();
            if self.0.name_mode == NameEncryptionMode::Auto {
                for (path, st) in raw_list {
                    let part_of_other = found.iter().any(|m| matches!(m, PhysicalMatch::SplitParts { meta_path: Some(marker), .. } if marker == path));
                    if !part_of_other && self.decrypt_leaf(path.rsplit('/').next().unwrap_or(path)) == leaf {
                        out.push(single(path.clone(), st.clone(), false));
                    }
                }
            }
            if out.is_empty() {
                let path = join_child(phys_parent, &self.encrypt_leaf(leaf)?);
                out.extend(raw_stat(store, &path)?.map(|st| single(path, st, false)));
            }
            return Ok(out);
        }
        // `<leaf>.bin` is the rclone crypt name while encryption is active;
        // extension rewrite runs AFTER crypt so `<leaf>.bin.<suffix>` is checked first.
        let mut names = Vec::new();
        if self.effective_for_rel(rel).encrypt {
            let bin_leaf = format!("{leaf}.bin");
            if let Ok(mapped_bin) = self.wire_leaf(&bin_leaf) {
                if mapped_bin != bin_leaf {
                    names.push((mapped_bin, true, true));
                }
            }
            names.push((bin_leaf.clone(), true, true));
            if found.is_empty() {
                let base_bin = if cloudsync_base::extension_rules::needs_dotfile_compat(&bin_leaf) {
                    format!("{}{bin_leaf}", cloudsync_base::extension_rules::DOTFILE_COMPAT_PREFIX)
                } else {
                    bin_leaf
                };
                names.push((format!("{base_bin}.{}", cloudsync_base::extension_rules::DEFAULT_SUFFIX), true, true));
            }
        }
        // Extension-mapped / dotfile-compat stored name (e.g. `app.exe` -> `app.exe.clsy`,
        // `.config` -> `_csdot_.config`) before the literal path so pre-rule files remain readable.
        if let Ok(mapped) = self.0.ext_rules.stored(leaf, cloudsync_base::processor_policy::NameMode::Plain) {
            if mapped.as_ref() != leaf {
                names.push((mapped.into_owned(), true, false));
            }
        }
        names.push((leaf.to_owned(), false, false));
        if found.is_empty() {
            // Unconditional `.clsy` / `_csdot_` fallback even when local `extension_rules` is empty.
            let base_leaf = if cloudsync_base::extension_rules::needs_dotfile_compat(leaf) {
                format!("{}{leaf}", cloudsync_base::extension_rules::DOTFILE_COMPAT_PREFIX)
            } else {
                leaf.to_owned()
            };
            names.push((format!("{base_leaf}.{}", cloudsync_base::extension_rules::DEFAULT_SUFFIX), true, false));
            if base_leaf != leaf {
                names.push((base_leaf, true, false));
            }
        }
        for (name, file_only, crypt_bin) in names {
            let path = join_child(phys_parent, &name);
            let Some(st) = raw_stat(store, &path)?.filter(|st| st.file || !file_only) else { continue };
            // A split marker and uncompressed pair data use such names too.
            let mut part_of_other = false;
            for other in found {
                part_of_other |= match other {
                    PhysicalMatch::SplitParts { meta_path: Some(marker), .. } => same_object(store, marker, &path)?,
                    PhysicalMatch::CompressPair { data_path, .. } => same_object(store, data_path, &path)?,
                    _ => false,
                };
            }
            if !part_of_other {
                return Ok(vec![single(path, st, crypt_bin)]);
            }
        }
        Ok(Vec::new())
    }


    pub fn stat_logical(&self, store: &Store, full_path: &str) -> Result<Option<Stat>> {
        // Reserved scratch objects are addressable as literal opaque wire
        // bytes only. Do not select a transformed alias or decode their size.
        if super::backend::temporary(full_path) {
            store.check_serve_path(full_path)?;
            return raw_stat(store, full_path);
        }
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
                let base_leaf = if cloudsync_base::extension_rules::needs_dotfile_compat(leaf) {
                    format!("{}{leaf}", cloudsync_base::extension_rules::DOTFILE_COMPAT_PREFIX)
                } else {
                    leaf.to_owned()
                };
                for cand in [
                    format!("{base_leaf}.{}", cloudsync_base::extension_rules::DEFAULT_SUFFIX),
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
                        if let Ok(plain_sz) = self.decoded_size_verified(store, &phys_path, &stat, eff)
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

    fn decoded_size_verified(
        &self,
        store: &Store,
        phys_path: &str,
        st: &Stat,
        eff: wps365_sdk::transform::TransformEffectiveV2,
    ) -> Result<u64> {
        // Single-object sizes no longer depend on full decoded disk cache.
        // Verify the actual first-pass wire proof before accepting its size.
        let plan=self.plan_single_decode(store,phys_path,st,eff,0,0,&mut std::io::sink())?;
        plan.verify_wire(|p,n|store.read(phys_path,p,n),||raw_stat(store,phys_path))?;
        Ok(plan.logical_len())
    }

    fn plan_single_decode<W:Write>(
        &self,store:&Store,phys_path:&str,st:&Stat,
        eff:wps365_sdk::transform::TransformEffectiveV2,
        pos:u64,len:u64,out:&mut W,
    )->Result<cloudsync_base::store_stream_decode::StoreDecodePlan>{
        store.check_serve_path(phys_path)?;
        let expected_legacy=eff.active().then_some(eff);
        let budget=cloudsync_base::store_stream_decode::stream_decode_budget(st.size);
        cloudsync_base::store_stream_decode::plan_decode(
            st,|p,n|store.read(phys_path,p,n),||raw_stat(store,phys_path),pos,len,out,
            |reader,output|transform::decode_self_describing_reader_bounded(reader,st.size,output,self.0.crypt.as_ref(),expected_legacy,budget))
    }

    fn decode_single_range(
        &self,store:&Store,phys_path:&str,st:&Stat,
        eff:wps365_sdk::transform::TransformEffectiveV2,pos:u64,len:u64,
    )->Result<Bytes>{
        ensure!(len<=cloudsync_base::store_stream_decode::MAX_PRIVATE_RANGE,"transformed logical range exceeds bounded memory limit");
        let end=pos.checked_add(len).context("range overflow")?;
        let mut data=Vec::new();
        let plan=self.plan_single_decode(store,phys_path,st,eff,pos,len,&mut data)?;
        ensure!(end<=plan.logical_len()&&data.len() as u64==len,"range beyond decoded plaintext");
        plan.verify_wire(|p,n|store.read(phys_path,p,n),||raw_stat(store,phys_path))?;
        Ok(Bytes::from(data))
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
        if super::backend::temporary(full_path) {
            store.check_serve_path(full_path)?;
            return Ok(store.read(full_path,pos,len)?.into());
        }
        let full_path_owned = self.resolve_strm_full(store, full_path);
        let full_path = full_path_owned.as_str();
        if let Some(bytes) = super::backend::link_text(store, full_path)? {
            let end = pos.checked_add(len).context("invalid link range")?;
            ensure!(end <= bytes.len() as u64, "short link read");
            return Ok(Bytes::from(bytes).slice(pos as usize..end as usize));
        }
        if !self.0.active {
            store.check_serve_path(full_path)?;
            let mut target_path = full_path.to_owned();
            if raw_stat(store, &target_path)?.is_none() {
                let (parent, leaf) = match full_path.rsplit_once('/') {
                    Some((p, l)) => (p, l),
                    None => ("", full_path),
                };
                let base_leaf = if cloudsync_base::extension_rules::needs_dotfile_compat(leaf) {
                    format!("{}{leaf}", cloudsync_base::extension_rules::DOTFILE_COMPAT_PREFIX)
                } else {
                    leaf.to_owned()
                };
                for cand in [
                    format!("{base_leaf}.{}", cloudsync_base::extension_rules::DEFAULT_SUFFIX),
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
                            return self.decode_single_range(store,&target_path,&st,eff,pos,len);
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
                ..
            } => {
                ensure!(len<=cloudsync_base::store_stream_decode::MAX_PRIVATE_RANGE,"rclone pair range exceeds bounded memory limit");
                let end=pos.checked_add(len).context("range overflow")?;
                ensure!(end<=plain_size,"range beyond rclone plaintext");
                store.check_serve_path(&data_path)?;store.check_serve_path(&meta_path)?;
                let meta_stat=raw_stat(store,&meta_path)?.context("missing rclone sidecar")?;
                ensure!(meta_stat.file&&meta_stat.size<=MAX_SIDECAR_BYTES as u64,"rclone sidecar extent exceeds limit");
                let meta_bytes=store.read(&meta_path,0,meta_stat.size)?;
                let limits=transform::DecodeStageLimits{max_plain:plain_size,max_stored:data_stat.size,max_metadata:MAX_SIDECAR_BYTES};
                let mut slice=Vec::new();
                let plan=cloudsync_base::store_stream_decode::plan_decode(
                    &data_stat,|p,n|store.read(&data_path,p,n),||raw_stat(store,&data_path),pos,len,&mut slice,
                    |reader,output|{
                        let (n,_observed)=transform::decode_rclone_pair_streaming_observed(
                            &data_name,reader,data_stat.size,&meta_bytes,plain_size,limits,output)?;
                        Ok((n,"rclone-pair"))
                    })?;
                ensure!(plan.logical_len()==plain_size&&slice.len() as u64==len,"rclone decoded extent mismatch");
                plan.verify_wire(|p,n|store.read(&data_path,p,n),||raw_stat(store,&data_path))?;
                ensure!(raw_stat(store,&meta_path)?.as_ref()==Some(&meta_stat)
                    &&store.read(&meta_path,0,meta_stat.size)?==meta_bytes,"rclone sidecar changed");
                Ok(Bytes::from(slice))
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
            PhysicalMatch::V4Manifest {manifest_path,manifest_stat,manifest_sealed_hash,manifest}=>{
                let codec=self.0.v4_manifest_codec.as_ref().context("V4 manifest codec missing")?;
                let result=super::v4_stream_decode::decode_v4_range(
                    store,&manifest_path,&manifest_stat,manifest_sealed_hash,&manifest,codec,self.0.v4_limits,self.0.crypt.as_ref(),pos,len)?;
                Ok(Bytes::from(result))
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
                self.decode_single_range(store,&phys_path,&stat,eff,pos,len)
            }
        }
    }

    fn directory_has_finite_upload_limit(store: &Store, phys_parent: &str) -> bool {
        use cloudsync_base::storage_capability::{
            DirectoryUploadLimit, UNLIMITED_SINGLE_FILE_UPLOAD_BYTES,
        };
        store.max_single_file_upload_bytes(phys_parent) < UNLIMITED_SINGLE_FILE_UPLOAD_BYTES
    }

    /// Resolve whether uploading `plain_len` bytes into `phys_parent` should
    /// execute the split preprocessor — either because user split is enabled
    /// or because the driver reports a finite per-directory single-file limit
    /// `<= plain_len` (mandatory per-directory forced chunking).
    #[allow(dead_code)]
    fn resolve_upload_split(
        &self,
        store: &Store,
        phys_parent: &str,
        plain_len: u64,
    ) -> Result<Option<(SplitMode, u64)>> {
        use cloudsync_base::storage_capability::{resolve_forced_chunk_plan, DirectoryUploadLimit};
        let driver_max = store.max_single_file_upload_bytes(phys_parent);
        let (user_part, user_threshold) = if self.0.split_mode != SplitMode::Off {
            (
                Some(self.0.split_part_bytes),
                Some(self.0.split_threshold_bytes),
            )
        } else {
            (None, None)
        };
        let plan = resolve_forced_chunk_plan(plain_len, driver_max, user_part, user_threshold)?;
        if plan.forced {
            let mode = match self.0.split_mode {
                SplitMode::Off => SplitMode::Rclone,
                other => other,
            };
            let part = plan
                .part_bytes
                .context("forced chunk plan missing part_bytes")?;
            return Ok(Some((mode, part)));
        }
        if self.0.split_mode != SplitMode::Off {
            if let (Some(part), Some(threshold)) = (plan.part_bytes, plan.threshold_bytes) {
                if plain_len > threshold {
                    return Ok(Some((self.0.split_mode, part)));
                }
            }
        }
        Ok(None)
    }

    // Legacy fixture writer for decoder/projection scenarios only. Never a production ingress fallback.
    #[cfg(test)]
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
        let previous = self.stored_destination(store, full_path, true)?;
        let (phys_parent, logical_leaf, _) = self.resolve_phys_parent_and_leaf(store, full_path)?;
        if !phys_parent.is_empty() {
            store.mkdir(&phys_parent)?;
        }

        let plain_len = std::fs::metadata(src)?.len();
        let compress_allowed = eff.compress != CompressModeV2::Off && {
            let src_handle = std::fs::File::open(src)?;
            transform::should_attempt_compression_for_file(Some(&logical_leaf), &src_handle, plain_len)?
        };

        // Route 1: Split mode active (explicit user split or mandatory per-directory forced chunking).
        if let Some((effective_split_mode, effective_part_bytes)) =
            self.resolve_upload_split(store, &phys_parent, plain_len)?
        {
            let published = self.write_split_file_with(
                store,
                &phys_parent,
                &logical_leaf,
                src,
                plain_len,
                effective_split_mode,
                effective_part_bytes,
            )?;
            return self.remove_stored(store, &previous, &published);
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
            let data_path = join_child(&phys_parent, &parts.data_name);
            let meta_path = join_child(&phys_parent, &parts.metadata_name);
            // The name holds the size in base64. A store that ignores case may
            // keep the old spelling, and with it the old size.
            for old in &previous {
                if let PhysicalMatch::CompressPair { data_path: current, stale_data, .. } = old {
                    for old_data in stale_data.iter().chain([current]) {
                        if *old_data != data_path && same_object(store, old_data, &data_path)? {
                            store.delete_file(old_data)?;
                        }
                    }
                }
            }
            store.put_bytes(&data_path, &parts.data)?;
            store.put_bytes(&meta_path, &parts.metadata)?;
            return self.remove_stored(store, &previous, &[data_path, meta_path]);
        }

        // Route 3: Single object (TransformV2 compress+encrypt, or RcloneCrypt, or extension-mapped, or raw).
        let target_leaf = if self.0.name_mode != NameEncryptionMode::Off {
            self.encrypt_leaf(&logical_leaf)?
        } else if eff.encrypt {
            self.wire_leaf(&format!("{logical_leaf}.bin"))?
        } else {
            self.wire_leaf(&logical_leaf)?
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
                    return self.remove_stored(store, &previous, &[target_full]);
                }
            }
            if eff.encrypt {
                let crypt = self.require_crypt()?;
                let src_file = input(&std::fs::File::open(src)?)?;
                crypt.encrypt(src_file, &mut Writer::new(tmp.as_file(), 0)?)?;
                store.publish(&target_full, tmp.path())?;
                return self.remove_stored(store, &previous, &[target_full]);
            }
        }

        if (self.0.split_mode == SplitMode::Rclone
            || Self::directory_has_finite_upload_limit(store, &phys_parent))
            && plain_len <= 1023
            && cloudsync_base::large_file_chunk::rclone_small_needs_wrapper(&std::fs::read(src)?)
        {
            // Stored as it is, this file would be taken for a split marker.
            let published = self.write_split_file_with(
                store,
                &phys_parent,
                &logical_leaf,
                src,
                plain_len,
                SplitMode::Rclone,
                self.0.split_part_bytes,
            )?;
            return self.remove_stored(store, &previous, &published);
        }
        store.publish(&target_full, src)?;
        self.remove_stored(store, &previous, &[target_full])
    }

    /// Publish the parts so that no interrupted state can be read: the first
    /// part goes last, and an old first part is removed before anything else.
    /// Bounded parts (`<= 16 MiB`) publish directly via `Store::publish_parts`
    /// from the reusable source without creating per-part `NamedTempFile` copies
    /// on disk; part 1 is re-read from offset 0 at the end (OUT-22).
    #[cfg(test)]
    fn write_split_file_with(
        &self,
        store: &Store,
        phys_parent: &str,
        logical_leaf: &str,
        src: &Path,
        plain_len: u64,
        split_mode: SplitMode,
        part_size: u64,
    ) -> Result<Vec<String>> {
        const BOUNDED_MEM_PART_MAX: u64 = 16 * 1024 * 1024;
        let use_bounded_mem = part_size <= BOUNDED_MEM_PART_MAX;
        let mut published = Vec::new();
        let mut first_deferred: Option<(String, u64, Option<tempfile::NamedTempFile>)> = None;
        match split_mode {
            SplitMode::Off => unreachable!(),
            SplitMode::Rclone => {
                let first_name = self.wire_leaf(&format!("{logical_leaf}{RCLONE_CHUNK_INFIX}001"))?;
                let old_first = join_child(phys_parent, &first_name);
                if raw_stat(store, &old_first)?.is_some() {
                    store.delete_file(&old_first)?;
                }
                let mut f = input(&std::fs::File::open(src)?)?;
                let mut digest = blake3::Hasher::new();
                let mut buf = vec![0u8; 256 * 1024];
                let mut idx: u32 = 0;
                let mut remaining_in_file = plain_len;
                while remaining_in_file > 0 {
                    idx += 1;
                    let this_part_len = part_size.min(remaining_in_file);
                    let part_name = self.wire_leaf(&format!("{logical_leaf}{RCLONE_CHUNK_INFIX}{idx:03}"))?;
                    let part_full = join_child(phys_parent, &part_name);
                    published.push(part_full.clone());
                    if use_bounded_mem {
                        let mut part_bytes = if idx == 1 {
                            Vec::new()
                        } else {
                            Vec::with_capacity(usize::try_from(this_part_len)?)
                        };
                        let mut part_left = this_part_len;
                        while part_left > 0 {
                            let to_read = (buf.len() as u64).min(part_left) as usize;
                            let n = f.read(&mut buf[..to_read])?;
                            ensure!(n > 0, "unexpected EOF splitting file");
                            digest.update(&buf[..n]);
                            if idx > 1 {
                                part_bytes.extend_from_slice(&buf[..n]);
                            }
                            part_left -= n as u64;
                            remaining_in_file -= n as u64;
                        }
                        if idx == 1 {
                            first_deferred = Some((part_full, this_part_len, None));
                        } else {
                            store.publish_parts(&part_full, &[Bytes::from(part_bytes)])?;
                        }
                    } else {
                        let part_tmp = tempfile::NamedTempFile::new()?;
                        let mut output = Writer::new(part_tmp.as_file(), 0)?;
                        let mut part_left = this_part_len;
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
                        if idx == 1 {
                            first_deferred = Some((part_full, this_part_len, Some(part_tmp)));
                        } else {
                            store.publish(&part_full, part_tmp.path())?;
                        }
                    }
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
                let meta_name = self.wire_leaf(logical_leaf)?;
                let meta_full = join_child(phys_parent, &meta_name);
                store.put_bytes(&meta_full, &meta_bytes)?;
                published.push(meta_full);
            }
            SplitMode::OpenList => {
                let folder = join_child(phys_parent, &format!("{OPENLIST_PREFIX}{logical_leaf}"));
                store.mkdir(&folder)?;
                for (old, _) in self.collect_openlist_parts(store, &folder)? {
                    store.delete_file(&old)?;
                }
                let mut f = input(&std::fs::File::open(src)?)?;
                let mut buf = vec![0u8; 256 * 1024];
                let mut idx: u32 = 0;
                let mut remaining_in_file = plain_len;
                while remaining_in_file > 0 {
                    let this_part_len = part_size.min(remaining_in_file);
                    let part_name = self.wire_leaf(&format!("{idx}.part"))?;
                    let part_full = join_child(&folder, &part_name);
                    published.push(part_full.clone());
                    if use_bounded_mem {
                        let mut part_bytes = if idx == 0 {
                            Vec::new()
                        } else {
                            Vec::with_capacity(usize::try_from(this_part_len)?)
                        };
                        let mut part_left = this_part_len;
                        while part_left > 0 {
                            let to_read = (buf.len() as u64).min(part_left) as usize;
                            let n = f.read(&mut buf[..to_read])?;
                            ensure!(n > 0, "unexpected EOF splitting file");
                            if idx > 0 {
                                part_bytes.extend_from_slice(&buf[..n]);
                            }
                            part_left -= n as u64;
                            remaining_in_file -= n as u64;
                        }
                        if idx == 0 {
                            first_deferred = Some((part_full, this_part_len, None));
                        } else {
                            store.publish_parts(&part_full, &[Bytes::from(part_bytes)])?;
                        }
                    } else {
                        let part_tmp = tempfile::NamedTempFile::new()?;
                        let mut output = Writer::new(part_tmp.as_file(), 0)?;
                        let mut part_left = this_part_len;
                        while part_left > 0 {
                            let to_read = (buf.len() as u64).min(part_left) as usize;
                            let n = f.read(&mut buf[..to_read])?;
                            ensure!(n > 0, "unexpected EOF splitting file");
                            output.write_all(&buf[..n])?;
                            part_left -= n as u64;
                            remaining_in_file -= n as u64;
                        }
                        drop(output);
                        if idx == 0 {
                            first_deferred = Some((part_full, this_part_len, Some(part_tmp)));
                        } else {
                            store.publish(&part_full, part_tmp.path())?;
                        }
                    }
                    idx += 1;
                }
            }
            SplitMode::V4 => {
                bail!(
                    "V4 split writes require full Direct S3 route key_params/catalog orchestration; use direct-s3-route or rclone/openlist split mode"
                );
            }
        }
        if let Some((path, len, part_tmp)) = first_deferred {
            if let Some(part) = part_tmp {
                store.publish(&path, part.path())?;
            } else {
                let mut f = input(&std::fs::File::open(src)?)?;
                let mut part_bytes = vec![0u8; usize::try_from(len)?];
                f.read_exact(&mut part_bytes)?;
                store.publish_parts(&path, &[Bytes::from(part_bytes)])?;
            }
        }
        Ok(published)
    }

    pub fn delete_logical(&self, store: &Store, full_path: &str) -> Result<()> {
        if super::backend::temporary(full_path) {
            // Delete only the exact reserved scratch object, never a
            // guessed codec/dotfile/catalog representation of its name.
            store.check_serve_path(full_path)?;
            return store.delete_file(full_path);
        }
        if !self.0.active {
            return store.delete_file(full_path);
        }
        let rel = self.rel_path(full_path).to_lowercase();
        if self.0.catalog_entries.contains_key(&rel) {
            bail!("packed catalog entry is read-only via serve; refusing delete");
        }
        let stored = self.stored_copies(store, full_path, true)?;
        self.remove_stored(store, &stored, &[])
    }

    /// What stores `full_path` before it is replaced. The new content may use
    /// fewer objects or other names, so these have to be removed.
    fn stored_destination(&self, store: &Store, full_path: &str, source_is_file: bool) -> Result<Vec<PhysicalMatch>> {
        let stored = self.stored_copies(store, full_path, true)?;
        #[cfg(windows)]
        ensure!(!stored.iter().any(|m| matches!(m, PhysicalMatch::V4Manifest { .. })),
            "V4 overwrite held: exact member identity and qualified native publication required; original manifest and members preserved");
        let directory = stored.iter().any(|m| matches!(m, PhysicalMatch::Single { stat, .. } if !stat.file));
        ensure!(stored.is_empty() || source_is_file && !directory, "directory exists");
        ensure!(
            !stored.iter().any(|m| matches!(m, PhysicalMatch::CatalogReadOnly(_))),
            "packed catalog entry is read-only via serve; refusing overwrite"
        );
        Ok(stored)
    }

    /// Delete stored copies, except objects that are or may be one of `keep`.
    /// The order leaves every interrupted state unreadable.
    fn remove_stored(&self, store: &Store, stored: &[PhysicalMatch], keep: &[String]) -> Result<()> {
        // Preflight the entire set, not just a V4 arm after other copies were deleted.
        #[cfg(windows)]
        ensure!(!stored.iter().any(|m| matches!(m, PhysicalMatch::V4Manifest { .. })),
            "V4 deletion held: exact member identity and qualified native deletion required; original manifest and members preserved");
        for old in stored {
            let objects = match old {
                PhysicalMatch::CatalogReadOnly(_) => {
                    bail!("packed catalog entry is read-only via serve; refusing delete");
                }
                PhysicalMatch::OpenListFolder { folder_path, part_paths, .. } => {
                    let mut kept = false;
                    for path in keep {
                        kept |= same_object(store, folder_path, path)?
                            || path.rsplit_once('/').is_some_and(|(dir, _)| dir == folder_path);
                    }
                    // A writer empties the folder itself before it fills it.
                    if !kept {
                        part_paths.iter().try_for_each(|(part, _)| store.delete_file(part))?;
                        store.delete_dir(folder_path)?;
                    }
                    continue;
                }
                PhysicalMatch::CompressPair { data_path, meta_path, stale_data, .. } => {
                    let mut all = vec![data_path.clone()];
                    all.extend(stale_data.iter().cloned());
                    all.push(meta_path.clone());
                    all
                }
                PhysicalMatch::SplitParts { part_paths, meta_path, .. } => {
                    // Without the marker the last part alone is incomplete.
                    let mut all: Vec<String> = part_paths.iter().map(|(part, _)| part.clone()).collect();
                    let at = if all.len() > 1 { all.len() - 1 } else { all.len() };
                    all.splice(at..at, meta_path.clone());
                    all
                }
                #[cfg(windows)]
                PhysicalMatch::V4Manifest { .. } => bail!(
                    "V4 deletion held: original manifest and members preserved"
                ),
                PhysicalMatch::Single { phys_path, .. } => vec![phys_path.clone()],
            };
            for path in without_kept(store, objects, keep)? {
                store.delete_file(&path)?;
            }
        }
        Ok(())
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
        if super::backend::temporary(from_full)||super::backend::temporary(to_full) {
            // A raw protocol scratch is not a logical transform receipt.
            // A native rename/copy preserves bytes, so it cannot establish
            // a destination's encryption/compression/name/catalog policy.
            // Do not dispatch or stage a fallback unless BOTH endpoint
            // names have the common exact raw path qualification.
            ensure!(self.raw_upload_route(store,from_full)?&&self.raw_upload_route(store,to_full)?,
                "reserved temporary transfer requires two qualified raw paths; original retained");
            return raw_transfer(store,from_full,to_full,moving);
        }
        if moving {
            cloudsync_base::storage_capability::preflight_native_move(store.native_move_availability())?;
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
        #[cfg(windows)]
        ensure!(!matches!(&matched, PhysicalMatch::V4Manifest { .. }),
            "V4 sealed manifest binds logical_name; native rename unsupported");
        let source_is_file = !matches!(&matched, PhysicalMatch::Single { stat, .. } if !stat.file);
        let previous = self.stored_destination(store, to_full, source_is_file)?;
        let (to_parent, to_leaf, _) = self.resolve_phys_parent_and_leaf(store, to_full)?;
        let whole = matches!(matched, PhysicalMatch::Single { .. });
        let mut objects = Vec::new();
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
                objects.push((data_path, join_child(&to_parent, &format!("{to_leaf}{suffix}"))));
                objects.push((meta_path, join_child(&to_parent, &format!("{to_leaf}.json"))));
            }
            PhysicalMatch::SplitParts {
                part_paths,
                meta_path,
                ..
            } => {
                for (p, _) in part_paths {
                    let old_leaf = p.rsplit('/').next().unwrap_or(&p);
                    let unwrapped = self.unwrap_wire_leaf(old_leaf);
                    let logical_dest = if let Some((_, idx_part)) = unwrapped.split_once(RCLONE_CHUNK_INFIX) {
                        format!("{to_leaf}{RCLONE_CHUNK_INFIX}{idx_part}")
                    } else if let Some((_, ext)) = unwrapped.rsplit_once('.') {
                        format!("{to_leaf}.{ext}")
                    } else {
                        bail!("cannot rewrite split part leaf: {old_leaf}");
                    };
                    let dest_leaf = self.wire_leaf(&logical_dest)?;
                    objects.push((p, join_child(&to_parent, &dest_leaf)));
                }
                // With the marker first, neither side is complete until the
                // last part. Without one, the first part decides that.
                match meta_path {
                    Some(marker) => {
                        let dest_meta = self.wire_leaf(&to_leaf)?;
                        objects.insert(0, (marker, join_child(&to_parent, &dest_meta)));
                    }
                    None => objects.rotate_left(1),
                }
            }
            PhysicalMatch::OpenListFolder { folder_path, part_paths, .. } => {
                let new_folder = join_child(&to_parent, &format!("{OPENLIST_PREFIX}{to_leaf}"));
                if moving {
                    objects.push((folder_path, new_folder));
                } else {
                    for (child, st) in raw_children(store, &folder_path)? {
                        ensure!(st.file, "unexpected directory among the parts of a file");
                        let target = join_child(&new_folder, child.rsplit('/').next().unwrap_or(&child));
                        objects.push((child, target));
                    }
                    objects.sort_by_key(|(from, _)| *from == part_paths[0].0);
                }
            }
            #[cfg(windows)]
            PhysicalMatch::V4Manifest { .. } => {
                bail!("V4 sealed manifest binds logical_name cryptographically; rename/move is unsupported via serve");
            }
            PhysicalMatch::Single {
                phys_path,
                stat,
                is_rclone_crypt_bin,
            } => {
                let dest_leaf = if self.0.name_mode != NameEncryptionMode::Off {
                    self.encrypt_leaf(&to_leaf)?
                } else if is_rclone_crypt_bin {
                    self.wire_leaf(&format!("{to_leaf}.bin"))?
                } else if stat.file {
                    self.wire_leaf(&to_leaf)?
                } else {
                    to_leaf
                };
                objects.push((phys_path, join_child(&to_parent, &dest_leaf)));
            }
        }
        // Without a durable catalog transaction, do not partially mutate
        // a logical group or destroy an old incompatible representation.
        // A single native directory move is one object, not multiple.
        let prior_exact_single_or_absent=if previous.is_empty(){true}else if whole&&objects.len()==1{
            match &previous[..]{
                [PhysicalMatch::Single{phys_path,..}] => phys_path==&objects[0].1||same_object(store,phys_path,&objects[0].1)?,
                _=>false,
            }
        }else{false};
        cloudsync_base::storage_capability::preflight_namespace_group(objects.len(),prior_exact_single_or_absent)?;
        if !to_parent.is_empty(){store.mkdir(&to_parent)?;}
        // Preflight allows only one native physical object and no separate
        // predecessor representation to clear. Never delete old layout or
        // attempt weak rollback before/after an uncertain native operation.
        raw_transfer(store,&objects[0].0,&objects[0].1,moving)?;
        Ok(())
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

/// `(size, mode)` from valid metadata of a compressed object.
fn read_rclone_compress_meta(store: &Store, meta_full: &str) -> Option<(u64, u8)> {
    let bytes = store.read_all(meta_full).ok().filter(|b| b.len() <= MAX_SIDECAR_BYTES)?;
    let meta = serde_json::from_slice::<RcloneObjectMetadata>(&bytes).ok()?;
    let known = matches!(
        meta.mode,
        RCLONE_COMPRESS_MODE_UNCOMPRESSED | RCLONE_COMPRESS_MODE_GZIP | RCLONE_COMPRESS_MODE_ZSTD
    );
    Some((u64::try_from(meta.size).ok()?, meta.mode)).filter(|_| known)
}

/// The plain size, from the data name if the metadata is unusable.
fn compressed_plain_size(meta: Option<(u64, u8)>, data_name: &str, mode: u8) -> Option<u64> {
    match meta {
        Some((size, _)) => Some(size),
        None if mode != RCLONE_COMPRESS_MODE_UNCOMPRESSED => rclone_compress_original_size(data_name),
        None => None,
    }
}

/// A split marker without its parts is not the content of the file.
fn is_chunk_marker(store: &Store, path: &str, stat: &Stat) -> Result<bool> {
    Ok(stat.file && (1..=1023).contains(&stat.size) && RcloneMetadata::parse(&store.read_all(path)?).is_ok())
}

/// Parse an OpenList chunk part leaf (`0`, `0.part`, or `name.1`) after
/// extension rewriting has been stripped. Returns `(index, one_based)`.
fn parse_openlist_part_index(logical_leaf: &str) -> Option<(u64, bool)> {
    if logical_leaf.bytes().all(|b| b.is_ascii_digit()) && !logical_leaf.is_empty() {
        return logical_leaf.parse::<u64>().ok().map(|n| (n, false));
    }
    if let Some(stem) = logical_leaf.strip_suffix(".part") {
        if !stem.is_empty() && stem.bytes().all(|b| b.is_ascii_digit()) {
            return stem.parse::<u64>().ok().map(|n| (n, false));
        }
    }
    let (name, digits) = logical_leaf.rsplit_once('.')?;
    if !name.is_empty() && !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
        return digits.parse::<u64>().ok().map(|n| (n, true));
    }
    None
}

/// Parts are numbered from 0, or from 1 when they have a name before the number.
fn folder_is_complete_with<'a>(
    parts: &'a [(String, Stat)],
    unwrap_leaf: impl Fn(&'a str) -> &'a str,
) -> bool {
    let numbers: Option<Vec<_>> = parts
        .iter()
        .map(|(path, _)| {
            let leaf = path.rsplit('/').next().unwrap_or(path);
            parse_openlist_part_index(unwrap_leaf(leaf))
        })
        .collect();
    numbers.is_some_and(|n| {
        n.first().is_some_and(|&(first, named)| first <= u64::from(named)) && n.windows(2).all(|w| w[0].0 + 1 == w[1].0)
    })
}

/// Cheap filter before asking the store: names that no common file system
/// treats as equal. Composed and decomposed Unicode may be equal.
fn names_may_match(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase() || !a.is_ascii() && !b.is_ascii()
}

/// Identity of a local object, `None` if nothing is there.
fn local_identity(root: &Path, object: &str) -> Result<Option<String>> {
    let path = cloudsync_store::remote_store::local_path(root, object)?;
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let id = cloudsync_base::model::file_key(&path, &metadata);
    ensure!(!id.is_empty(), "cannot verify the identity of a stored object; nothing was removed");
    Ok(Some(id))
}

/// Do a listed name and a name that the listing does not contain mean one
/// existing object?
fn same_object(store: &Store, listed: &str, typed: &str) -> Result<bool> {
    if listed == typed {
        return Ok(true);
    }
    if let Store::Local(root) = store {
        let id = local_identity(root, typed)?;
        return Ok(id.is_some() && id == local_identity(root, listed)?);
    }
    Ok(listed.to_lowercase() == typed.to_lowercase() && raw_stat(store, typed)?.is_some())
}

/// Which of the `old` objects are certainly not one of `keep`? A store may
/// ignore case or Unicode form, so names alone do not prove it.
fn without_kept(store: &Store, old: Vec<String>, keep: &[String]) -> Result<Vec<String>> {
    let old: Vec<String> = old.into_iter().filter(|path| !keep.contains(path)).collect();
    if old.is_empty() || keep.is_empty() {
        return Ok(old);
    }
    if let Store::Local(root) = store {
        let kept = keep.iter().map(|k| local_identity(root, k)).collect::<Result<BTreeSet<_>>>()?;
        let mut out = Vec::new();
        for path in old {
            let id = local_identity(root, &path)?;
            if id.is_some() && !kept.contains(&id) {
                out.push(path);
            }
        }
        return Ok(out);
    }
    let parents: BTreeSet<&str> = old.iter().chain(keep).map(|p| p.rsplit_once('/').map_or("", |(dir, _)| dir)).collect();
    let mut listed = BTreeSet::new();
    for parent in parents {
        listed.extend(store.list(parent)?);
    }
    // A name can be usable without being listed, or be gone by now.
    let existing = |paths: &[String]| -> Result<Vec<String>> {
        let mut out = Vec::new();
        for path in paths {
            if listed.contains(path) || raw_stat(store, path)?.is_some() {
                out.push(path.clone());
            }
        }
        Ok(out)
    };
    certainly_other(&existing(&old)?, &listed, &existing(keep)?)
}

/// The listed names of `old` objects that are not one of `keep`. All of them
/// exist. One that is not listed itself has to match exactly one listed name.
fn certainly_other(old: &[String], listed: &BTreeSet<String>, keep: &[String]) -> Result<Vec<String>> {
    let listed_name = |path: &String| -> Result<String> {
        if listed.contains(path) {
            return Ok(path.clone());
        }
        let folded = path.to_lowercase();
        let mut same = listed.iter().filter(|name| name.to_lowercase() == folded);
        match (same.next(), same.next()) {
            (Some(name), None) => Ok(name.clone()),
            _ => bail!("the store does not list {path} under that name; old objects were kept because one of them may be the new one"),
        }
    };
    let keep = keep.iter().map(&listed_name).collect::<Result<BTreeSet<_>>>()?;
    let mut out = Vec::new();
    for path in old {
        let name = listed_name(path)?;
        if !keep.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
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

fn collect_openlist_parts_with(
    store: &Store,
    folder_path: &str,
    unwrap_leaf: impl Fn(&str) -> &str,
) -> Result<Vec<(String, Stat)>> {
    let list = raw_children(store, folder_path)?;
    let mut numbered: Vec<(u64, String, Stat)> = Vec::new();
    for (child, st) in list {
        if !st.file {
            continue;
        }
        let leaf = child.rsplit('/').next().unwrap_or(&child);
        let unwrapped = unwrap_leaf(leaf);
        if unwrapped.ends_with(".json") || unwrapped.starts_with('.') {
            continue;
        }
        if let Some((i, _)) = parse_openlist_part_index(unwrapped) {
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
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    use crate::direct_s3_host_catalog_contract::HostSnapshot;
    use wps365_sdk::transform::NameEncryptionMode;

    fn local_cfg(root: &Path) -> Config {
        Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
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
    fn global_default_preprocessor_ordinary_native_ingress_routes_only_exact_paths()->Result<()>{
        let tmp=tempfile::tempdir()?;let mut cfg=local_cfg(tmp.path());let store=cfg.open()?;
        let pp=Preprocessor::load(&cfg,&PreprocessOptions::default(),&store,"")?;
        assert!(pp.active());assert!(pp.raw_upload_route(&store,"regular.dat")?);
        store.put_bytes("regular.dat",b"plain")?;assert!(pp.raw_upload_route(&store,"regular.dat")?);
        assert!(!pp.raw_upload_route(&store,".gitignore")?);
        assert!(!pp.raw_upload_route(&store,"literal.clsy")?);
        store.put_bytes("alias.exe.clsy",b"old mapped")?;
        assert!(!pp.raw_upload_route(&store,"alias.exe")?);
        cfg.options.insert("extension_rules".into(),"exe".into());
        let mapped=Preprocessor::load(&cfg,&PreprocessOptions::default(),&store,"")?;
        assert!(!mapped.raw_upload_route(&store,"new.exe")?);
        assert!(mapped.raw_upload_route(&store,"fresh.txt")?);
        Ok(())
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
        use cloudsync_base::allow_roots::Binding;
        use cloudsync_formats::large_file_streaming_chunk::{
            CombinedTransformSpec, LargeSplitMode, PhysicalMemberRecord, PhysicalMemberRole,
            WireGroupDescriptorV4, WireSplitOutcome,
        };
        use cloudsync_formats::repository_key_codec::PublicParameters;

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
        let split_pol = cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2::off(binding.clone());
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
            pack_target_bytes: cloudsync_formats::immutable_pack::DEFAULT_DATA_TARGET,
            limits: cloudsync_engine::direct_s3_route_config::RouteLimitsConfig::standard_large(),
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

        // No qualified conditional multi-member deletion: preserve every object.
        assert!(pp.delete_logical(&store, "large.dat").is_err());
        assert_eq!(store.read("large.dat.part1", 0, part1.len() as u64)?, part1);
        assert_eq!(store.read("large.dat.part2", 0, part2.len() as u64)?, part2);
        assert_eq!(store.read("large.dat.v4manifest", 0, sealed.len() as u64)?, sealed);
        let mut corrupt = part2.to_vec(); corrupt[0] ^= 1;
        store.put_bytes("large.dat.part2", &corrupt)?;
        assert!(pp.read_logical_range(&store, "large.dat", 300, 777).is_err());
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
        std::fs::write(root.join("Links/external.strma"), b"/mnt/100%20literal\n")?;
        std::fs::write(root.join("Links/loop1.strm"), b"loop2.strm\n")?;
        std::fs::write(root.join("Links/loop2.strm"), b"loop1.strm\n")?;

        let cfg = Config {
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "local".into(),
            options: BTreeMap::from([("root".into(), root.to_string_lossy().into_owned())]),
            credentials: BTreeMap::new(),
        };
        let store = cfg.open()?;
        let pp = Preprocessor::disabled();

        assert!(pp.is_transformed_path("Links/abs_root.strm"));
        assert!(pp.is_transformed_path("Links/external.strma"));
        // A projected link is readable as text, never as the external file.
        let outside = dir.path().join("100%20 outside");
        std::fs::write(&outside, b"not served")?;
        let link = root.join("Links/physical");
        #[cfg(windows)]
        let created = std::os::windows::fs::symlink_file(&outside, &link);
        #[cfg(unix)]
        let created = std::os::unix::fs::symlink(&outside, &link);
        created.context("creating a symbolic link needs Windows developer mode or an administrator")?;
        let name = "Links/physical.strma";
        let expected = format!("{}\n", outside.display());
        assert!(pp.list_logical(&store, "Links")?.iter().any(|(p, _)| p == name));
        assert_eq!(pp.stat_logical(&store, name)?.unwrap().size, expected.len() as u64);
        assert_eq!(pp.read_logical_range(&store, name, 0, expected.len() as u64)?.as_ref(), expected.as_bytes());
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
        let ext = pp.stat_logical(&store, "Links/external.strma")?.unwrap();
        assert!(ext.file && ext.size == 19);
        assert_eq!(pp.read_logical_range(&store, "Links/external.strma", 5, 6)?.as_ref(), b"100%20");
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
            processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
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

    // ---- overwriting a file that is stored as several objects ----

    const LAYOUTS: [(&str, &[(&str, &str)], usize); 4] = [
        ("whole", &[("transform_split_mode", "rclone")], 700),
        ("pair", &[("transform_compress", "zstd")], 16_384),
        ("parts", &[("transform_split_mode", "rclone"), ("transform_split_threshold_bytes", "1024"), ("transform_split_part_bytes", "1024")], 2500),
        ("folder", &[("transform_split_mode", "openlist"), ("transform_split_threshold_bytes", "1024"), ("transform_split_part_bytes", "1024")], 2500),
    ];
    type Tree = std::collections::BTreeMap<String, Vec<u8>>;

    struct Fixture {
        dir: tempfile::TempDir,
        store: Store,
        /// Does it ignore case?
        server: Option<(bool, tokio::runtime::Runtime)>,
    }
    /// Key (folded if the server ignores case) -> stored name, content or directory.
    type DavFiles = BTreeMap<String, (String, Option<Vec<u8>>)>;

    /// A WebDAV server that, like most on Windows and macOS, can ignore case and
    /// keeps the first spelling of a name when the file is replaced.
    fn dav(files: &mut DavFiles, ignores_case: bool, head: &axum::http::request::Parts, body: &[u8]) -> axum::response::Response {
        let reply = |status: u16, body: Vec<u8>| axum::response::Response::builder().status(status).body(axum::body::Body::from(body)).unwrap();
        let name = |raw: &str| percent_encoding::percent_decode_str(raw).decode_utf8().unwrap().trim_matches('/').to_owned();
        let key = |name: &str| if ignores_case { name.to_lowercase() } else { name.to_owned() };
        let header = |name: &str| head.headers.get(name).and_then(|v| v.to_str().ok());
        let path = name(head.uri.path());
        let inside = |dir: &str, k: &str| dir.is_empty() && !k.is_empty() || k.strip_prefix(dir).is_some_and(|r| r.starts_with('/'));
        let found = files.get(&key(&path)).cloned();
        match head.method.as_str() {
            "PUT" => {
                let stored = found.map_or(path.clone(), |(name, _)| name);
                files.insert(key(&path), (stored, Some(body.to_vec())));
                reply(201, vec![])
            }
            "MKCOL" if found.is_some() => reply(405, vec![]),
            "MKCOL" => {
                files.insert(key(&path), (path, None));
                reply(201, vec![])
            }
            _ if found.is_none() => reply(404, vec![]),
            "GET" => {
                let data = found.unwrap().1.unwrap_or_default();
                let Some((from, to)) = header("range").and_then(|r| r.strip_prefix("bytes=")?.split_once('-')) else { return reply(200, data) };
                let from: usize = from.parse().unwrap();
                let to = to.parse::<usize>().map_or(data.len(), |to| (to + 1).min(data.len()));
                let mut response = reply(206, data[from..to].to_vec());
                response.headers_mut().insert("content-range", format!("bytes {from}-{}/{}", to - 1, data.len()).parse().unwrap());
                response
            }
            "DELETE" => {
                files.retain(|k, _| *k != key(&path) && !inside(&key(&path), k));
                reply(204, vec![])
            }
            method @ ("MOVE" | "COPY") => {
                let uri: axum::http::Uri = header("destination").unwrap().parse().unwrap();
                let target = name(uri.path());
                let taken: Vec<_> = files.iter().filter(|(k, _)| **k == key(&path) || inside(&key(&path), k)).map(|(k, v)| (k.clone(), v.clone())).collect();
                for (k, (stored, data)) in taken {
                    if method == "MOVE" {
                        files.remove(&k);
                    }
                    let to = format!("{target}{}", &stored[path.len()..]);
                    let stored = files.get(&key(&to)).map_or(to.clone(), |(name, _)| name.clone());
                    files.insert(key(&to), (stored, data));
                }
                reply(201, vec![])
            }
            "PROPFIND" => {
                let dir = key(&path);
                let mut xml = String::from("<D:multistatus xmlns:D=\"DAV:\">");
                for (k, (stored, data)) in files.iter() {
                    let child = inside(&dir, k) && !k[dir.len()..].trim_start_matches('/').contains('/');
                    if *k != dir && !(child && header("depth") != Some("0")) {
                        continue;
                    }
                    // Children are reported below the directory as requested.
                    let shown = if *k == dir { path.clone() } else { join_child(&path, stored.rsplit('/').next().unwrap()) };
                    let href = percent_encoding::utf8_percent_encode(&shown, percent_encoding::NON_ALPHANUMERIC).to_string().replace("%2F", "/");
                    let (slash, kind) = match data {
                        None => ("/", "<D:resourcetype><D:collection/></D:resourcetype>".to_owned()),
                        Some(data) => ("", format!("<D:resourcetype/><D:getcontentlength>{}</D:getcontentlength>", data.len())),
                    };
                    let slash = if shown.is_empty() { "" } else { slash };
                    xml += &format!("<D:response><D:href>/{href}{slash}</D:href><D:propstat><D:prop>{kind}<D:getlastmodified>Thu, 01 Jan 2026 00:00:00 GMT</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>");
                }
                reply(207, (xml + "</D:multistatus>").into_bytes())
            }
            _ => reply(405, vec![]),
        }
    }
    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = local_cfg(dir.path()).open().unwrap();
            Self { dir, store, server: None }
        }
        fn webdav(ignores_case: bool) -> Self {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
            let endpoint = format!("http://{}", listener.local_addr().unwrap());
            let files = Arc::new(Mutex::new(DavFiles::from([(String::new(), (String::new(), None))])));
            let router = axum::Router::new().fallback(move |req: axum::extract::Request| {
                let files = files.clone();
                async move {
                    let (head, body) = req.into_parts();
                    let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
                    dav(&mut files.lock().unwrap(), ignores_case, &head, &body)
                }
            });
            runtime.spawn(async move { axum::serve(listener, router).await.unwrap() });
            let store = Config {
                processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,
                restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
                backend: "webdav".into(),
                options: [("endpoint".to_owned(), endpoint)].into(),
                credentials: Default::default(),
            }
            .open()
            .unwrap();
            Self { dir: tempfile::tempdir().unwrap(), store, server: Some((ignores_case, runtime)) }
        }
        fn pp(&self, options: &[(&str, &str)]) -> Preprocessor {
            let mut cfg = local_cfg(self.dir.path());
            cfg.options.extend(options.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())));
            Preprocessor::load(&cfg, &PreprocessOptions::default(), &self.store, "").unwrap()
        }
        fn put(&self, pp: &Preprocessor, path: &str, data: &[u8]) -> Result<()> {
            let src = tempfile::NamedTempFile::new()?;
            std::fs::write(src.path(), data)?;
            pp.write_logical_file(&self.store, path, src.path())
        }
        /// `Ok(None)`: missing.
        fn get(&self, pp: &Preprocessor, path: &str) -> Result<Option<Vec<u8>>> {
            let Some(st) = pp.stat_logical(&self.store, path)? else { return Ok(None) };
            Ok(Some(pp.read_logical_range(&self.store, path, 0, st.size)?.to_vec()))
        }
        /// Two names, one file?
        fn ignores_case(&self) -> bool {
            if let Some((ignores_case, _)) = self.server {
                return ignores_case;
            }
            std::fs::write(self.dir.path().join("probe"), b"").unwrap();
            let same = self.dir.path().join("PROBE").exists();
            std::fs::remove_file(self.dir.path().join("probe")).unwrap();
            same
        }
        fn tree(&self) -> Tree {
            let mut out = Tree::new();
            for entry in std::fs::read_dir(self.dir.path()).unwrap() {
                let entry = entry.unwrap();
                let name = entry.file_name().into_string().unwrap();
                if entry.path().is_dir() {
                    for child in std::fs::read_dir(entry.path()).unwrap() {
                        let child = child.unwrap();
                        out.insert(format!("{name}/{}", child.file_name().to_str().unwrap()), std::fs::read(child.path()).unwrap());
                    }
                } else {
                    out.insert(name, std::fs::read(entry.path()).unwrap());
                }
            }
            out
        }
        fn restore(&self, tree: &Tree) {
            for entry in std::fs::read_dir(self.dir.path()).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() { std::fs::remove_dir_all(path).unwrap() } else { std::fs::remove_file(path).unwrap() }
            }
            for (name, data) in tree {
                let path = self.dir.path().join(name);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, data).unwrap();
            }
        }
    }
    fn content(len: usize, seed: u8) -> Vec<u8> {
        // Repetitive enough to compress, different for every seed.
        (0..len).map(|i| seed.wrapping_add((i / 64 % 7) as u8)).collect()
    }
    /// Put `data` at `to`, either directly or from a source file.
    fn replace(f: &Fixture, pp: &Preprocessor, operation: &str, to: &str, data: &[u8]) -> Result<()> {
        if operation == "put" {
            return f.put(pp, to, data);
        }
        f.put(pp, "source.dat", data)?;
        pp.rename_or_move_logical(&f.store, "source.dat", to, operation == "move")
    }

    #[test]
    fn overwriting_under_another_case_never_deletes_the_new_content() {
        overwrite_under_another_case(Fixture::new, |_, _, _| true);
    }

    #[test]
    fn overwriting_under_another_case_on_a_server_never_deletes_the_new_content() {
        // Behind a system proxy every request can take a port of its own, so
        // leave out what the local run covers.
        overwrite_under_another_case(|| Fixture::webdav(true), |old, new, operation| old == new || operation == "put");
        overwrite_under_another_case(|| Fixture::webdav(false), |old, new, _| old == new);
    }

    fn overwrite_under_another_case(open: fn() -> Fixture, wanted: fn(&str, &str, &str) -> bool) {
        let mut wrong = Vec::new();
        for (old_layout, old_options, old_len) in LAYOUTS {
            for (new_layout, new_options, new_len) in LAYOUTS {
                for operation in ["put", "copy", "move"] {
                    if !wanted(old_layout, new_layout, operation) {
                        continue;
                    }
                    let f = open();
                    let one_file = f.ignores_case();
                    let (old, new) = (content(old_len, 1), content(new_len + 40, 100));
                    f.put(&f.pp(old_options), "a.txt", &old).unwrap();
                    let pp = f.pp(new_options);
                    let done = replace(&f, &pp, operation, "A.TXT", &new);
                    let check = |name: &str, expected: &Vec<u8>| match f.get(&pp, name) {
                        Ok(Some(data)) if data == *expected => "right".to_owned(),
                        Ok(data) => format!("wrong: {:?} bytes", data.map(|d| d.len())),
                        Err(e) => format!("error: {e:#}"),
                    };
                    if done.as_ref().err().and_then(|e|e.downcast_ref::<cloudsync_base::storage_capability::NamespaceMutationHold>()).is_some(){
                        let held=operation!="put"&&check("source.dat",&new)=="right"&&check("a.txt",&old)=="right";
                        if !held{wrong.push(format!("{new_layout} over {old_layout}, {operation}: typed hold lost existing bytes"));}
                        continue;
                    }
                    let reads = [check("A.TXT", &new), check("a.txt", if one_file { &new } else { &old })];
                    if done.is_err() || reads != ["right", "right"] {
                        wrong.push(format!("{new_layout} over {old_layout}, {operation}: {done:?}, {reads:?}"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    // The size in a compressed object's name is base64. These two sizes differ
    // only in the case of one letter, so on Windows they are the same object.
    #[test]
    fn size_tags_that_differ_only_by_case_never_delete_the_new_content() {
        let (old, new) = (content(16_384, 1), content(16_488, 100));
        let names = [&old, &new].map(|d| transform::rclone_compress_data_name("a.txt", d.len() as u64, 4).unwrap());
        assert!(names[0] != names[1] && names[0].eq_ignore_ascii_case(&names[1]), "{names:?}");
        for operation in ["put", "copy", "move"] {
            let f = Fixture::new();
            let pp = f.pp(&[("transform_compress", "zstd")]);
            f.put(&pp, "a.txt", &old).unwrap();
            let result=replace(&f,&pp,operation,"a.txt",&new);
            if result.as_ref().err().and_then(|e|e.downcast_ref::<cloudsync_base::storage_capability::NamespaceMutationHold>()).is_some(){
                assert_eq!(f.get(&pp,"a.txt").unwrap().as_ref(),Some(&old));assert_eq!(f.get(&pp,"source.dat").unwrap().as_ref(),Some(&new));
            }else{result.unwrap();assert!(f.get(&pp, "a.txt").ok().flatten().as_ref() == Some(&new), "{operation}");}
            for ignores_case in [true, false] {
                let f = Fixture::webdav(ignores_case);
                f.put(&pp, "a.txt", &old).unwrap();
                let result=replace(&f,&pp,operation,"a.txt",&new);
                if result.as_ref().err().and_then(|e|e.downcast_ref::<cloudsync_base::storage_capability::NamespaceMutationHold>()).is_some(){
                    assert_eq!(f.get(&pp,"a.txt").unwrap().as_ref(),Some(&old));assert_eq!(f.get(&pp,"source.dat").unwrap().as_ref(),Some(&new));continue;
                }
                result.unwrap();
                let read = f.get(&pp, "a.txt").with_context(|| format!("{operation} ignores_case={ignores_case}"));
                assert!(read.unwrap().as_ref() == Some(&new), "{operation} ignores_case={ignores_case}");
            }
        }
    }

    #[test]
    fn names_differing_only_by_case_are_not_copied_or_moved_onto_each_other() {
        for (layout, options, len) in LAYOUTS {
            for moving in [false, true] {
                let f = Fixture::new();
                let pp = f.pp(options);
                f.put(&pp, "a.txt", &content(len, 1)).unwrap();
                if !f.ignores_case() {
                    f.put(&pp, "A.txt", &content(len, 100)).unwrap();
                }
                let before = f.tree();
                assert!(super::super::backend::transfer_logical(&f.store, &pp, "a.txt", "A.txt", moving).is_err());
                assert_eq!(f.tree(), before, "{layout} moving={moving}");
            }
        }
    }

    /// Every state in which some old objects are still there, because deleting
    /// them failed or the process ended first.
    #[test]
    fn leftovers_of_the_old_content_are_never_read_as_the_file() {
        let mut wrong = Vec::new();
        for (old_layout, old_options, old_len) in LAYOUTS {
            for (new_layout, new_options, new_len) in LAYOUTS {
                // A folder is emptied before it is filled again, see below.
                if old_layout == "folder" && new_layout == "folder" {
                    continue;
                }
                let f = Fixture::new();
                let (old, new) = (content(old_len + 1500, 1), content(new_len, 100));
                f.put(&f.pp(old_options), "a.txt", &old).unwrap();
                let before = f.tree();
                let pp = f.pp(new_options);
                f.put(&pp, "a.txt", &new).unwrap();
                let after = f.tree();
                let removed: Vec<_> = before.iter().filter(|(name, _)| !after.contains_key(*name)).collect();
                for subset in 0..1u32 << removed.len() {
                    let mut state = after.clone();
                    state.extend(removed.iter().enumerate().filter(|(i, _)| subset >> i & 1 == 1).map(|(_, (n, d))| ((*n).clone(), (*d).clone())));
                    f.restore(&state);
                    let case = format!("{new_layout} over {old_layout}, leftovers {subset:b}");
                    match f.get(&pp, "a.txt") {
                        Ok(Some(read)) if read != new => wrong.push(format!("{case}: read {} bytes of something else", read.len())),
                        Ok(None) => wrong.push(format!("{case}: new content missing")),
                        _ => {}
                    }
                    // Writing the file again repairs it.
                    if f.put(&pp, "a.txt", &new).is_err() || f.get(&pp, "a.txt").ok().flatten().as_ref() != Some(&new) {
                        wrong.push(format!("{case}: not repaired"));
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn unfinished_split_files_are_not_read() {
        for (layout, options, len) in &LAYOUTS[2..] {
            let f = Fixture::new();
            let pp = f.pp(options);
            f.put(&pp, "a.txt", &content(*len, 1)).unwrap();
            let whole = f.tree();
            let first = whole
                .keys()
                .find(|n| n.ends_with("/0") || n.ends_with("/0.part") || n.ends_with(".001"))
                .unwrap()
                .clone();
            let mut without_first = whole.clone();
            without_first.remove(&first);
            let mut states = vec![without_first];
            if *layout == "parts" {
                // Only the marker, and only a tail without the marker.
                states.push(whole.iter().filter(|(n, _)| *n == "a.txt").map(|(n, d)| (n.clone(), d.clone())).collect());
                states.push(whole.iter().filter(|(n, _)| n.ends_with(".003")).map(|(n, d)| (n.clone(), d.clone())).collect());
            }
            for state in states {
                f.restore(&state);
                assert!(f.get(&pp, "a.txt").is_err(), "{layout}: {:?}", state.keys());
                f.put(&pp, "a.txt", b"repaired").unwrap();
                assert_eq!(f.get(&pp, "a.txt").unwrap().as_deref(), Some(&b"repaired"[..]), "{layout}");
                pp.delete_logical(&f.store, "a.txt").unwrap();
                assert!(f.tree().is_empty(), "{layout}: {:?}", f.tree().keys());
            }
        }
    }

    #[test]
    fn content_that_looks_like_a_split_marker_is_read_back() {
        let f = Fixture::new();
        let pp = f.pp(LAYOUTS[0].1);
        let data = br#"{"ver":1,"size":5,"nchunks":1}"#;
        f.put(&pp, "a.json", data).unwrap();
        assert_eq!(f.get(&pp, "a.json").unwrap().as_deref(), Some(&data[..]));
    }

    #[test]
    fn archive_volumes_next_to_the_whole_archive_are_kept() {
        let f = Fixture::new();
        let pp = f.pp(LAYOUTS[0].1);
        for (name, data) in [("a.zip", "whole"), ("a.zip.001", "one"), ("a.zip.002", "two")] {
            std::fs::write(f.dir.path().join(name), data).unwrap();
        }
        let before = f.tree();
        assert!(f.get(&pp, "a.zip").is_err());
        assert!(f.put(&pp, "a.zip", b"new").is_err());
        assert!(pp.delete_logical(&f.store, "a.zip").is_err());
        assert_eq!(f.tree(), before);
        // Every one of them is still reachable by its own name.
        pp.delete_logical(&f.store, "a.zip.001").unwrap();
        pp.delete_logical(&f.store, "a.zip.002").unwrap();
        assert_eq!(f.get(&pp, "a.zip").unwrap().as_deref(), Some(&b"whole"[..]));
    }

    #[test]
    fn remote_names_that_may_be_the_new_object_are_never_deleted() {
        let owned = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<String>>();
        let check = |old: &str, listed: &[&str], keep: &[&str]| {
            certainly_other(&owned(&[old]), &owned(listed).into_iter().collect(), &owned(keep))
        };
        // Both names are listed: two objects.
        assert_eq!(check("d/a", &["d/a", "d/A"], &["d/A"]).unwrap(), ["d/a"]);
        // Only one spelling is listed: one object, whichever it is.
        assert!(check("d/a", &["d/a"], &["d/A"]).unwrap().is_empty());
        assert!(check("d/a", &["d/A"], &["d/A"]).unwrap().is_empty());
        // Every other object is then a different one.
        assert_eq!(check("d/a.001", &["d/a", "d/a.001"], &["d/A"]).unwrap(), ["d/a.001"]);
        assert_eq!(check("d/A.001", &["d/a", "d/a.001"], &["d/A"]).unwrap(), ["d/a.001"]);
        // Two candidates, or a rule other than case.
        assert!(check("d/\u{e5}", &["d/\u{212b}", "d/\u{c5}", "d/b"], &["d/b"]).is_err());
        assert!(check("e\u{301}", &["e\u{301}"], &["\u{e9}"]).is_err());
    }

    // Another program has one object open, for every object and operation.
    #[cfg(windows)]
    #[test]
    fn any_object_that_cannot_be_replaced_never_leads_to_wrong_content() {
        use std::os::windows::fs::OpenOptionsExt;
        let mut wrong = Vec::new();
        for (old_layout, old_options, old_len) in LAYOUTS {
            for (new_layout, new_options, new_len) in LAYOUTS {
                for operation in ["put", "copy", "move"] {
                    let (old, new) = (content(old_len + 1500, 1), content(new_len, 100));
                    for held in 0.. {
                        let f = Fixture::new();
                        f.put(&f.pp(old_options), "a.txt", &old).unwrap();
                        let pp = f.pp(new_options);
                        if operation != "put" {
                            f.put(&pp, "source.dat", &new).unwrap();
                        }
                        let before = f.tree();
                        let Some(name) = before.keys().nth(held) else { break };
                        let handle = std::fs::OpenOptions::new().read(true).share_mode(1).open(f.dir.path().join(name)).unwrap();
                        let done = match operation {
                            "put" => f.put(&pp, "a.txt", &new),
                            _ => pp.rename_or_move_logical(&f.store, "source.dat", "a.txt", operation == "move"),
                        };
                        let case = format!("{new_layout} over {old_layout}, {operation}, held {name}");
                        let read = f.get(&pp, "a.txt");
                        let fine = match (&done, &read) {
                            (Ok(()), Ok(Some(data))) => *data == new,
                            (Ok(()), _) => false,
                            // Failed before anything was replaced.
                            (Err(_), Ok(Some(data))) => *data == new || {
                                let now = f.tree();
                                before.iter().all(|(name, data)| now.get(name) == Some(data))
                            },
                            (Err(_), _) => true,
                        };
                        if !fine {
                            wrong.push(format!("{case}: {done:?}, read {:?}", read.map(|d| d.map(|d| d.len()))));
                        }
                        if operation != "put" && done.is_err() && f.get(&pp, "source.dat").ok().flatten().as_ref() != Some(&new) {
                            wrong.push(format!("{case}: source lost"));
                        }
                        drop(handle);
                        f.put(&pp, "a.txt", &new).unwrap();
                        if f.get(&pp, "a.txt").ok().flatten().as_ref() != Some(&new) {
                            wrong.push(format!("{case}: not repaired"));
                        }
                    }
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    // A real failed deletion: another program has the old object open.
    #[cfg(windows)]
    #[test]
    fn failed_deletion_is_reported_and_keeps_the_new_content() {
        use std::os::windows::fs::OpenOptionsExt;
        let f = Fixture::new();
        let pp = f.pp(&[("transform_compress", "zstd")]);
        let (old, new) = (content(16_384, 1), (0..40).collect::<Vec<u8>>());
        f.put(&pp, "a.txt", &old).unwrap();
        let data = f.tree().into_keys().find(|n| n.ends_with(".zst")).unwrap();
        let held = std::fs::OpenOptions::new().read(true).share_mode(1).open(f.dir.path().join(data)).unwrap();
        assert!(f.put(&pp, "a.txt", &new).is_err());
        assert!(f.get(&pp, "a.txt").is_err(), "two stored copies must not be read");
        // A move must not give up its source either.
        f.put(&pp, "source.dat", &new).unwrap();
        assert!(pp.rename_or_move_logical(&f.store, "source.dat", "a.txt", true).is_err());
        assert_eq!(f.get(&pp, "source.dat").unwrap(), Some(new.clone()));
        assert!(f.get(&pp, "a.txt").is_err());
        drop(held);
        f.put(&pp, "a.txt", &new).unwrap();
        assert_eq!(f.get(&pp, "a.txt").unwrap(), Some(new));
    }

    #[test]
    fn encrypted_single_object_applies_extension_rewrite_after_crypt() -> Result<()> {
        for ext_rule in ["bin=dat", "*=dat"] {
            let tmp = tempfile::tempdir()?;
            let mut cfg = local_cfg(tmp.path());
            cfg.options.insert("transform_encrypt".into(), "true".into());
            cfg.options
                .insert("extension_rules".into(), ext_rule.into());
            let store = cfg.open()?;
            let opts = PreprocessOptions {
                crypt_password: Some("seat-r-secret".to_owned().into()),
                ..Default::default()
            };
            let pp = Preprocessor::load(&cfg, &opts, &store, "")?;
            let payload = b"encrypted payload rewritten after .bin suffix";
            let src = tempfile::NamedTempFile::new()?;
            std::fs::write(src.path(), payload)?;
            pp.write_logical_file(&store, "doc.txt", src.path())?;

            // Physical storage must have `doc.txt.bin.dat` (extension rewrite after `.bin`).
            let raw = raw_children(&store, "")?;
            assert_eq!(raw.len(), 1, "rule={ext_rule}");
            assert_eq!(raw[0].0, "doc.txt.bin.dat", "rule={ext_rule}");
            assert!(raw[0].1.file);

            // Logical list, stat, read, and delete project back to `doc.txt`.
            let list = pp.list_logical(&store, "")?;
            assert_eq!(list.len(), 1, "rule={ext_rule}");
            assert_eq!(list[0].0, "doc.txt");
            assert_eq!(list[0].1.size, payload.len() as u64);

            let st = pp.stat_logical(&store, "doc.txt")?.unwrap();
            assert_eq!(st.size, payload.len() as u64);
            let read = pp.read_logical_range(&store, "doc.txt", 0, st.size)?;
            assert_eq!(read.as_ref(), &payload[..]);

            pp.delete_logical(&store, "doc.txt")?;
            assert!(raw_children(&store, "")?.is_empty());
            assert!(pp.stat_logical(&store, "doc.txt")?.is_none());
        }
        Ok(())
    }

    #[test]
    fn rclone_split_applies_extension_rewrite_after_chunking() -> Result<()> {
        let f = Fixture::new();
        let pp = f.pp(&[
            ("transform_split_mode", "rclone"),
            ("transform_split_threshold_bytes", "1000"),
            ("transform_split_part_bytes", "1024"),
            ("extension_rules", "*=dat"),
        ]);
        let payload = content(3500, 17);
        f.put(&pp, "big.bin", &payload)?;

        // Physical storage must rewrite all chunk leaves and metadata leaf with `.dat`.
        let raw = raw_children(&f.store, "")?;
        let names: Vec<&str> = raw.iter().map(|(p, _)| p.as_str()).collect();
        assert!(names.contains(&"big.bin.dat"), "names={names:?}");
        for idx in 1..=4 {
            let expected = format!("big.bin.rclone_chunk.{idx:03}.dat");
            assert!(names.contains(&expected.as_str()), "missing {expected} in {names:?}");
        }

        let list = pp.list_logical(&f.store, "")?;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].0, "big.bin");
        assert_eq!(list[0].1.size, payload.len() as u64);

        let st = pp.stat_logical(&f.store, "big.bin")?.unwrap();
        assert_eq!(st.size, payload.len() as u64);
        assert_eq!(f.get(&pp, "big.bin")?.as_deref(), Some(&payload[..]));
        let slice = pp.read_logical_range(&f.store, "big.bin", 900, 1500)?;
        assert_eq!(slice.as_ref(), &payload[900..2400]);

        pp.delete_logical(&f.store, "big.bin")?;
        assert!(raw_children(&f.store, "")?.is_empty());
        Ok(())
    }

    #[test]
    fn openlist_split_applies_extension_rewrite_to_part_leaves_only() -> Result<()> {
        for ext_rule in ["part=dat", "*=dat"] {
            let f = Fixture::new();
            let pp = f.pp(&[
                ("transform_split_mode", "openlist"),
                ("transform_split_threshold_bytes", "1000"),
                ("transform_split_part_bytes", "1024"),
                ("extension_rules", ext_rule),
            ]);
            let payload = content(2500, 42);
            f.put(&pp, "big.bin", &payload)?;

            // Chunk folder `[openlist_chunk]big.bin` stays untouched as a directory;
            // only inner part file leaves are rewritten to `0.part.dat`, `1.part.dat`, `2.part.dat`.
            let top = raw_children(&f.store, "")?;
            assert_eq!(top.len(), 1, "rule={ext_rule}");
            assert_eq!(top[0].0, "[openlist_chunk]big.bin", "rule={ext_rule}");
            assert!(!top[0].1.file, "chunk folder must remain a directory");

            // A raw directory listing has no cross-platform ordering contract.
            // Compare the exact sorted members without deduplicating any entries.
            let mut inner = raw_children(&f.store, "[openlist_chunk]big.bin")?;
            inner.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
            let inner_names: Vec<&str> = inner.iter().map(|(p, _)| p.as_str()).collect();
            assert_eq!(
                inner_names,
                vec![
                    "[openlist_chunk]big.bin/0.part.dat",
                    "[openlist_chunk]big.bin/1.part.dat",
                    "[openlist_chunk]big.bin/2.part.dat",
                ],
                "rule={ext_rule}"
            );
            for ((name, stat), expected_size) in inner.iter().zip([1024_u64, 1024, 452]) {
                assert!(stat.file, "rule={ext_rule}, part={name} must be a file");
                assert_eq!(stat.size, expected_size, "rule={ext_rule}, part={name}");
            }

            let list = pp.list_logical(&f.store, "")?;
            assert_eq!(list.len(), 1, "rule={ext_rule}");
            assert_eq!(list[0].0, "big.bin");
            assert_eq!(list[0].1.size, payload.len() as u64);

            let st = pp.stat_logical(&f.store, "big.bin")?.unwrap();
            assert_eq!(st.size, payload.len() as u64);
            assert_eq!(f.get(&pp, "big.bin")?.as_deref(), Some(&payload[..]));
            let slice = pp.read_logical_range(&f.store, "big.bin", 800, 1200)?;
            assert_eq!(slice.as_ref(), &payload[800..2000]);

            pp.delete_logical(&f.store, "big.bin")?;
            assert!(raw_children(&f.store, "")?.is_empty());
        }
        Ok(())
    }

    #[test]
    fn mandatory_per_directory_forced_chunking_serve_roundtrip() -> Result<()> {
        use cloudsync_base::storage_capability::UNLIMITED_SINGLE_FILE_UPLOAD_BYTES;
        use cloudsync_store::remote_store::ScopedLocalDirectoryUploadLimits;

        let f = Fixture::new();
        // User split is OFF; forced chunking must still activate implicitly for `limited/`.
        let pp = f.pp(&[]);
        assert_eq!(pp.0.split_mode, SplitMode::Off);

        let mut limits = BTreeMap::new();
        limits.insert("limited".to_owned(), 32 * 1024);
        limits.insert("unlimited".to_owned(), UNLIMITED_SINGLE_FILE_UPLOAD_BYTES);
        let _guard = ScopedLocalDirectoryUploadLimits::install(f.dir.path(), limits)?;

        let payload_32k = content(32 * 1024, 0x5A);
        let expected_hash = blake3::hash(&payload_32k);

        // 1. Upload 32 KiB into `limited/big.bin` -> implicitly chunked into <= 28 KiB parts (28 KiB + 4 KiB).
        f.put(&pp, "limited/big.bin", &payload_32k)?;
        let tree = f.tree();
        let p1 = tree
            .get("limited/big.bin.rclone_chunk.001")
            .expect("part 1 must exist");
        let p2 = tree
            .get("limited/big.bin.rclone_chunk.002")
            .expect("part 2 must exist");
        assert_eq!(p1.len(), 28 * 1024);
        assert_eq!(p2.len(), 4 * 1024);
        assert!(p1.len() <= 28 * 1024 && p2.len() <= 28 * 1024);
        assert!(tree.contains_key("limited/big.bin"), "rclone metadata marker must exist");
        assert!(
            !tree.contains_key("limited/big.bin.rclone_chunk.003"),
            "no unexpected third part"
        );

        // Logical stat, listing, and readback transparently reassemble with exact BLAKE3 match.
        let st = pp.stat_logical(&f.store, "limited/big.bin")?.expect("logical stat");
        assert!(st.file);
        assert_eq!(st.size, 32 * 1024);
        let listed = pp.list_logical(&f.store, "limited")?;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, "limited/big.bin");
        assert_eq!(listed[0].1.size, 32 * 1024);
        let read_back = f.get(&pp, "limited/big.bin")?.expect("read back limited/big.bin");
        assert_eq!(blake3::hash(&read_back), expected_hash);

        // 2. Upload 32 KiB - 1 into `limited/below.bin` -> below limit, stored as single unsplit object.
        let payload_below = content(32 * 1024 - 1, 0x33);
        f.put(&pp, "limited/below.bin", &payload_below)?;
        let tree_after_below = f.tree();
        assert_eq!(
            tree_after_below.get("limited/below.bin").map(Vec::len),
            Some(32 * 1024 - 1)
        );
        assert!(!tree_after_below.contains_key("limited/below.bin.rclone_chunk.001"));
        assert_eq!(
            blake3::hash(&f.get(&pp, "limited/below.bin")?.unwrap()),
            blake3::hash(&payload_below)
        );

        // 3. Upload 32 KiB into `unlimited/big.bin` -> stored as single unsplit object!
        f.put(&pp, "unlimited/big.bin", &payload_32k)?;
        let tree_final = f.tree();
        assert_eq!(
            tree_final.get("unlimited/big.bin").map(Vec::len),
            Some(32 * 1024)
        );
        assert!(!tree_final.contains_key("unlimited/big.bin.rclone_chunk.001"));
        let read_unlim = f.get(&pp, "unlimited/big.bin")?.expect("read back unlimited/big.bin");
        assert_eq!(blake3::hash(&read_unlim), expected_hash);
        Ok(())
    }
}
