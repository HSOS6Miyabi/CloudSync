//! CLI argument definitions and handlers for Direct S3 explicit Pack/Split opt-in,
//! live backend qualification, runtime status inspection, verified cold readback,
//! and explicit disablement (R2-3).

use crate::remote_store::OpenDirectStore;
use crate::direct::{Direct,RegisteredDirectMode};
use cloudsync_base::processor_family::ProcessorFamily;
use cloudsync_engine::processor_family_gate::RegisteredWorkspaceRoute;
use crate::direct_s3_processor_route::{
    DirectS3RouteConfig,
    DirectS3RouteEnableRequest, DirectS3RouteRuntimeStatus, RouteLimitsConfig,
};
use cloudsync_formats::immutable_pack::{Domain, PackBuilder, DEFAULT_DATA_TARGET};
use cloudsync_formats::large_file_chunk_policy::{
    LargeFileSplitPolicyV2, SplitFormatV2, SplitRuleV2, SplitSettingV2,
};
use cloudsync_base::processor_policy::{
    Compression, Effective, Kind, Patch, Policy as ProcessorPolicy, Rule,
};
use crate::remote_store::direct_s3_pack_split::qualify_direct_pack_split_store;
use crate::remote_store::Config;
use cloudsync_formats::repository_key_codec::PublicParameters;
use anyhow::{bail, ensure, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_POLICY_FILE_BYTES: u64 = 4 * 1024 * 1024;
const MIN_SPLIT_PART_BYTES: u64 = 1024;

fn default_pack_target_bytes() -> usize {
    DEFAULT_DATA_TARGET
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliCompression {
    #[value(name = "off")]
    Off,
    #[value(name = "gzip")]
    Gzip,
    #[value(name = "zstd")]
    Zstd,
}

impl From<CliCompression> for Compression {
    fn from(c: CliCompression) -> Self {
        match c {
            CliCompression::Off => Compression::Off,
            CliCompression::Gzip => Compression::Gzip,
            CliCompression::Zstd => Compression::Zstd,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CliSplitFormat {
    #[value(name = "off")]
    Off,
    #[value(name = "openlist")]
    Openlist,
    #[value(name = "rclone")]
    Rclone,
}

/// Top-level CLI arguments for `cloudsync direct-s3-route`.
#[derive(Clone, Debug, Args)]
pub struct DirectS3RouteArgs {
    /// Exact registered Direct workspace root (all workspace operations).
    #[arg(long, global = true)]
    pub root: Option<PathBuf>,
    /// Local Direct workspace state directory (required for `enable`, `status`, `cold-read`, `disable`).
    #[arg(long, global = true)]
    pub state: Option<PathBuf>,
    /// Exact storage configuration JSON path. Also required for offline owner proof.
    #[arg(long, global = true)]
    pub storage: Option<PathBuf>,
    #[command(subcommand)]
    pub command: DirectS3RouteSubcommand,
}

#[derive(Clone, Debug, Subcommand)]
pub enum DirectS3RouteSubcommand {
    /// Explicitly opt-in a Direct workspace to post-transform S3 Data Pack / Split V4 routing (0 Raw fallback).
    Enable {
        /// Initialize the Direct workspace and remote owner.json before enabling (0 Raw uploads).
        #[arg(long)]
        initialize: bool,
        /// Expected live Direct selective-sync policy revision (fenced against revision drift).
        #[arg(long, default_value_t = 0)]
        expected_selection_revision: u64,
        /// Target Data Pack size in bytes (validated via PackBuilder::supports_target(Domain::Data, ...)).
        #[arg(long, default_value_t = DEFAULT_DATA_TARGET)]
        pack_target_bytes: usize,
        /// Enable Data Pack by default for eligible files.
        #[arg(long)]
        default_pack: bool,
        /// Default transparent compression mode (`off` | `gzip` | `zstd`).
        #[arg(long, value_enum, default_value = "off")]
        default_compress: CliCompression,
        /// Enable content encryption by default.
        #[arg(long)]
        default_crypt: bool,
        /// Repeatable per-directory or per-file processor rule:
        /// `dir:<path>:<compress>:<crypt>:<pack>` or `file:<path>:<compress>:<crypt>:<pack>`
        /// (e.g. `dir:docs:zstd:true:true`, `file:docs/plain.txt:off:false:false`).
        #[arg(long = "pack-rule")]
        pack_rules: Vec<String>,
        /// Repeatable per-directory or per-file split rule:
        /// `dir:<path>:<format>:<threshold_bytes>:<part_bytes>` or `file:<path>:<format>:<threshold_bytes>:<part_bytes>`
        /// where format is `openlist` | `rclone` | `off` (e.g. `dir:docs:openlist:65536:32768`).
        #[arg(long = "split-rule")]
        split_rules: Vec<String>,
        /// Default post-transform split format (`off` | `openlist` | `rclone`).
        #[arg(long, value_enum, default_value = "off")]
        default_split: CliSplitFormat,
        /// Default split wire threshold in bytes (required when `--default-split` is `openlist` or `rclone`).
        #[arg(long)]
        default_split_threshold_bytes: Option<u64>,
        /// Default split part size in bytes (required when `--default-split` is `openlist` or `rclone`).
        #[arg(long)]
        default_split_part_bytes: Option<u64>,
        /// Optional custom bounded minimum split part size in bytes (>= 1024).
        #[arg(long)]
        min_part_bytes: Option<u64>,
        /// Optional custom bounded maximum split part size in bytes.
        #[arg(long)]
        max_part_bytes: Option<u64>,
        /// Optional custom reserve free disk bytes for streaming split staging.
        #[arg(long)]
        reserve_free_disk_bytes: Option<u64>,
        /// Environment variable name for the repository master key.
        /// When provided, generates fresh `PublicParameters::generate(1)` automatically unless `--no-key-params` is set.
        #[arg(long)]
        master_key_env: Option<String>,
        /// Do not generate `PublicParameters` even when `--master-key-env` is provided.
        #[arg(long)]
        no_key_params: bool,
        /// Optional JSON file containing a full `DirectS3RouteEnableSpec` alternative to inline policy flags.
        #[arg(long)]
        policy_file: Option<PathBuf>,
    },
    /// Inspect workspace enrollment, live backend qualification, unresolved holds, and committed records.
    Status {
        /// Read local qualified status only; do not contact the storage destination.
        #[arg(long)]
        offline:bool,
        /// Optional environment variable name supplying the repository master key for live journal inspection.
        #[arg(long)]
        master_key_env: Option<String>,
    },
    /// Run live S3 conditional CAS + HTTP 206 Range qualification on a storage configuration.
    Qualify {
        /// Label recorded on the returned `DirectBackendMatrixRow`.
        #[arg(long, default_value = "cli-direct-s3-qualify")]
        label: String,
        /// Return an error if the backend is not qualified for remote Pack/Split.
        #[arg(long)]
        require_supported: bool,
    },
    /// Perform verified cold readback of a committed Data Pack or Split V4 file to a local output path.
    ColdRead {
        /// Logical relative path of the committed routed file (e.g. `docs/a.txt`).
        #[arg(long)]
        path: String,
        /// Local destination file path for verified plaintext output.
        #[arg(long)]
        output: PathBuf,
        /// Optional environment variable name overriding the master key for cold-read verification.
        #[arg(long)]
        master_key_env: Option<String>,
    },
    /// Show which Data Packs only superseded generations still use. They cannot be removed at present.
    ///
    /// Nothing changes. `lost_files` counts files, mostly deleted ones, that could no longer be restored
    /// without these packs; `lost_versions` counts older versions of files that are still stored.
    /// Only this computer's catalog is consulted: older versions that just another device still refers to
    /// are lost for that device as well.
    Prune {
        /// Keep every generation that was replaced less than this many days ago.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=36500))]
        keep_days: u64,
        /// Permanently remove the packs. Refused at present, because CloudSync cannot yet prove
        /// that no history or recycle bin needs a pack.
        #[arg(long, requires = "exclusive")]
        apply: bool,
        /// Confirm that no other computer or program uses this destination now.
        #[arg(long)]
        exclusive: bool,
        /// Optional environment variable name overriding the master key.
        #[arg(long)]
        master_key_env: Option<String>,
    },
    /// Disable Direct S3 Pack/Split opt-in on a workspace (refuses if an unresolved hold exists).
    Disable {
        /// Optional environment variable name supplying the repository master key for live journal hold checks.
        #[arg(long)]
        master_key_env: Option<String>,
    },
}

/// JSON specification accepted by `--policy-file` as a full alternative to inline `enable` flags.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectS3RouteEnableSpec {
    #[serde(default)]
    pub expected_selection_revision: u64,
    #[serde(default = "default_pack_target_bytes")]
    pub pack_target_bytes: usize,
    #[serde(default)]
    pub default_effective: Effective,
    #[serde(default)]
    pub processor_rules: Vec<Rule>,
    #[serde(default)]
    pub default_split: SplitSettingV2,
    #[serde(default)]
    pub split_rules: Vec<SplitRuleV2>,
    #[serde(default)]
    pub split_revision: u64,
    #[serde(default)]
    pub limits: Option<RouteLimitsConfig>,
    #[serde(default)]
    pub key_params: Option<PublicParameters>,
    #[serde(default)]
    pub generate_key_params: bool,
    #[serde(default)]
    pub master_key_env: Option<String>,
    #[serde(default)]
    pub repo_id: Option<String>,
    #[serde(default)]
    pub owner_incarnation: Option<String>,
    #[serde(default)]
    pub remote_epoch: Option<String>,
}

/// Structured JSON receipt printed by `direct-s3-route enable`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectS3RouteEnableReceipt {
    pub enabled: bool,
    pub config_path: String,
    pub config: DirectS3RouteConfig,
    pub status: DirectS3RouteRuntimeStatus,
}

fn parse_kind_prefix<'a>(spec: &'a str, flag_name: &str) -> Result<(Kind, &'a str)> {
    if let Some(rest) = spec.strip_prefix("dir:") {
        Ok((Kind::Directory, rest))
    } else if let Some(rest) = spec.strip_prefix("file:") {
        Ok((Kind::File, rest))
    } else {
        bail!(
            "invalid {flag_name} '{spec}': must start with 'dir:' or 'file:'"
        );
    }
}

fn parse_compression_token(token: &str, spec: &str) -> Result<Compression> {
    match token.to_ascii_lowercase().as_str() {
        "off" => Ok(Compression::Off),
        "gzip" => Ok(Compression::Gzip),
        "zstd" => Ok(Compression::Zstd),
        _ => bail!(
            "invalid compression '{token}' in --pack-rule '{spec}': expected off|gzip|zstd"
        ),
    }
}

fn parse_bool_token(token: &str, field: &str, spec: &str) -> Result<bool> {
    match token.to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => bail!(
            "invalid {field} '{token}' in --pack-rule '{spec}': expected true|false"
        ),
    }
}

/// Parse one `--pack-rule` specification:
/// `dir:<path>:<compress>:<crypt>:<pack>` or `file:<path>:<compress>:<crypt>:<pack>`.
pub fn parse_pack_rule_spec(spec: &str) -> Result<Rule> {
    let (kind, rest) = parse_kind_prefix(spec, "--pack-rule")?;
    let parts: Vec<&str> = rest.rsplitn(4, ':').collect();
    ensure!(
        parts.len() == 4,
        "invalid --pack-rule '{spec}': expected '<dir|file>:<path>:<off|gzip|zstd>:<crypt:true|false>:<pack:true|false>'"
    );
    let pack = parse_bool_token(parts[0], "pack", spec)?;
    let crypt = parse_bool_token(parts[1], "crypt", spec)?;
    let compress = parse_compression_token(parts[2], spec)?;
    let path = parts[3];
    ensure!(
        !path.is_empty(),
        "invalid --pack-rule '{spec}': path must not be empty"
    );
    Ok(Rule {
        kind,
        path: path.to_owned(),
        patch: Patch {
            content_crypt: Some(crypt),
            name: None,
            compress: Some(compress),
            pack: Some(pack),
            self_preview: None,
        },
    })
}

/// Parse one `--split-rule` specification:
/// `dir:<path>:<format>:<threshold_bytes>:<part_bytes>` or
/// `file:<path>:<format>:<threshold_bytes>:<part_bytes>` (format: `openlist` | `rclone` | `off`),
/// also accepting shorthand `dir:<path>:off` / `file:<path>:off`.
pub fn parse_split_rule_spec(spec: &str) -> Result<SplitRuleV2> {
    let (kind, rest) = parse_kind_prefix(spec, "--split-rule")?;

    // Check full 5-field form: <kind>:<path>:<format>:<threshold_bytes>:<part_bytes>
    let parts: Vec<&str> = rest.rsplitn(4, ':').collect();
    if parts.len() == 4 {
        let fmt_lower = parts[2].to_ascii_lowercase();
        if matches!(
            fmt_lower.as_str(),
            "openlist" | "openlist_folder" | "rclone" | "rclone_simple_json" | "off"
        ) {
            let path = parts[3];
            ensure!(
                !path.is_empty(),
                "invalid --split-rule '{spec}': path must not be empty"
            );
            let threshold_bytes: u64 = parts[1].parse().with_context(|| {
                format!("invalid threshold_bytes '{}' in --split-rule '{spec}'", parts[1])
            })?;
            let part_bytes: u64 = parts[0].parse().with_context(|| {
                format!("invalid part_bytes '{}' in --split-rule '{spec}'", parts[0])
            })?;
            let setting = match fmt_lower.as_str() {
                "off" => SplitSettingV2::Off,
                "openlist" | "openlist_folder" => {
                    ensure!(
                        part_bytes >= MIN_SPLIT_PART_BYTES && threshold_bytes >= part_bytes,
                        "invalid --split-rule '{spec}': require part_bytes >= {MIN_SPLIT_PART_BYTES} and threshold_bytes >= part_bytes"
                    );
                    SplitSettingV2::Configured {
                        format: SplitFormatV2::OpenListFolder,
                        threshold_bytes,
                        part_bytes,
                    }
                }
                "rclone" | "rclone_simple_json" => {
                    ensure!(
                        part_bytes >= MIN_SPLIT_PART_BYTES && threshold_bytes >= part_bytes,
                        "invalid --split-rule '{spec}': require part_bytes >= {MIN_SPLIT_PART_BYTES} and threshold_bytes >= part_bytes"
                    );
                    SplitSettingV2::Configured {
                        format: SplitFormatV2::RcloneSimpleJson,
                        threshold_bytes,
                        part_bytes,
                    }
                }
                _ => unreachable!(),
            };
            return Ok(SplitRuleV2 {
                kind,
                path: path.to_owned(),
                setting,
            });
        }
    }

    // Check shorthand off form: <kind>:<path>:off
    if let Some((path, fmt)) = rest.rsplit_once(':') {
        if fmt.eq_ignore_ascii_case("off") && !path.is_empty() {
            return Ok(SplitRuleV2 {
                kind,
                path: path.to_owned(),
                setting: SplitSettingV2::Off,
            });
        }
    }

    bail!(
        "invalid --split-rule '{spec}': expected '<dir|file>:<path>:<openlist|rclone|off>:<threshold_bytes>:<part_bytes>' (or '<dir|file>:<path>:off')"
    );
}

fn read_policy_file(path: &Path) -> Result<DirectS3RouteEnableSpec> {
    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("stat policy file {}", path.display()))?;
    ensure!(
        meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.len() > 0
            && meta.len() <= MAX_POLICY_FILE_BYTES,
        "policy file must be a regular non-symlink file within 1..={MAX_POLICY_FILE_BYTES} bytes: {}",
        path.display()
    );
    let bytes = fs::read(path).with_context(|| format!("read policy file {}", path.display()))?;
    ensure!(
        bytes.len() as u64 == meta.len(),
        "policy file mutated during read: {}",
        path.display()
    );
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse DirectS3RouteEnableSpec JSON from {}", path.display()))
}

fn read_master_key_env(env_name: &str) -> Result<String> {
    let val = std::env::var(env_name)
        .with_context(|| format!("master key environment variable '{env_name}' is not set"))?;
    ensure!(
        !val.is_empty(),
        "master key environment variable '{env_name}' must not be empty"
    );
    Ok(val)
}

fn min_configured_part_bytes(default_split: SplitSettingV2, rules: &[SplitRuleV2]) -> Option<u64> {
    let mut min_part: Option<u64> = None;
    let mut observe = |setting: SplitSettingV2| {
        if let SplitSettingV2::Configured { part_bytes, .. } = setting {
            min_part = Some(match min_part {
                Some(cur) => cur.min(part_bytes),
                None => part_bytes,
            });
        }
    };
    observe(default_split);
    for rule in rules {
        observe(rule.setting);
    }
    min_part
}

fn resolve_limits(
    base: Option<RouteLimitsConfig>,
    default_split: SplitSettingV2,
    split_rules: &[SplitRuleV2],
    min_part_bytes: Option<u64>,
    max_part_bytes: Option<u64>,
    reserve_free_disk_bytes: Option<u64>,
) -> Result<RouteLimitsConfig> {
    let using_default_base = base.is_none();
    let mut limits = base.unwrap_or_else(RouteLimitsConfig::standard_large);

    if let Some(min_part) = min_part_bytes {
        limits.min_part_bytes = min_part;
    } else if using_default_base {
        if let Some(rule_min) = min_configured_part_bytes(default_split, split_rules) {
            if rule_min >= MIN_SPLIT_PART_BYTES && rule_min < limits.min_part_bytes {
                limits.min_part_bytes = rule_min;
            }
        }
    }
    if let Some(max_part) = max_part_bytes {
        limits.max_part_bytes = max_part;
    }
    if let Some(reserve) = reserve_free_disk_bytes {
        limits.reserve_free_disk_bytes = reserve;
    }
    limits.validate()?;

    let check_setting = |setting: SplitSettingV2, context_label: &str| -> Result<()> {
        if let SplitSettingV2::Configured {
            threshold_bytes,
            part_bytes,
            ..
        } = setting
        {
            ensure!(
                part_bytes >= limits.min_part_bytes && part_bytes <= limits.max_part_bytes,
                "{context_label} part_bytes ({part_bytes}) outside route limits [{}..={}]",
                limits.min_part_bytes,
                limits.max_part_bytes
            );
            ensure!(
                threshold_bytes >= part_bytes && threshold_bytes <= limits.max_wire_bytes,
                "{context_label} threshold_bytes ({threshold_bytes}) outside valid bounds [{}..={}]",
                part_bytes,
                limits.max_wire_bytes
            );
        }
        Ok(())
    };
    check_setting(default_split, "default split")?;
    for r in split_rules {
        check_setting(r.setting, &format!("split rule '{}'", r.path))?;
    }
    Ok(limits)
}

fn build_default_split_setting(
    format: CliSplitFormat,
    threshold_bytes: Option<u64>,
    part_bytes: Option<u64>,
) -> Result<SplitSettingV2> {
    match format {
        CliSplitFormat::Off => {
            ensure!(
                threshold_bytes.is_none() && part_bytes.is_none(),
                "--default-split-threshold-bytes and --default-split-part-bytes require --default-split openlist|rclone"
            );
            Ok(SplitSettingV2::Off)
        }
        CliSplitFormat::Openlist | CliSplitFormat::Rclone => {
            let threshold = threshold_bytes.context(
                "--default-split-threshold-bytes is required when --default-split is enabled",
            )?;
            let part = part_bytes.context(
                "--default-split-part-bytes is required when --default-split is enabled",
            )?;
            ensure!(
                part >= MIN_SPLIT_PART_BYTES && threshold >= part,
                "invalid default split sizes: require part_bytes >= {MIN_SPLIT_PART_BYTES} and threshold_bytes >= part_bytes"
            );
            let fmt = match format {
                CliSplitFormat::Openlist => SplitFormatV2::OpenListFolder,
                CliSplitFormat::Rclone => SplitFormatV2::RcloneSimpleJson,
                CliSplitFormat::Off => unreachable!(),
            };
            Ok(SplitSettingV2::Configured {
                format: fmt,
                threshold_bytes: threshold,
                part_bytes: part,
            })
        }
    }
}

/// Dispatch a `cloudsync direct-s3-route` CLI invocation.
pub fn run_registered(args:DirectS3RouteArgs,profile:Option<&str>,explicit_enroll:bool,explicit_family:Option<&str>)->Result<()> {
    ensure!(!explicit_enroll||explicit_family==Some("cloudsync"),"new Direct route workspace requires explicit CloudSync family");
    let owner=||profile.context("registered Direct workspace profile required");
    let DirectS3RouteArgs {
        root,
        state,
        storage,
        command,
    } = args;

    match command {
        DirectS3RouteSubcommand::Enable {
            initialize,
            expected_selection_revision,
            pack_target_bytes,
            default_pack,
            default_compress,
            default_crypt,
            pack_rules,
            split_rules,
            default_split,
            default_split_threshold_bytes,
            default_split_part_bytes,
            min_part_bytes,
            max_part_bytes,
            reserve_free_disk_bytes,
            master_key_env,
            no_key_params,
            policy_file,
        } => {
            let root = root.context("--root is required for direct-s3-route enable")?;
            let state = state.context("--state is required for direct-s3-route enable")?;
            let storage = storage.context("--storage is required for direct-s3-route enable")?;

            let (
                final_expected_sel_rev,
                final_pack_target_bytes,
                default_effective,
                parsed_processor_rules,
                parsed_default_split,
                parsed_split_rules,
                split_revision,
                base_limits,
                spec_key_params,
                spec_generate_key_params,
                final_master_key_env,
                repo_id,
                owner_incarnation,
                remote_epoch,
            ) = if let Some(policy_path) = policy_file {
                ensure!(
                    !default_pack
                        && default_compress == CliCompression::Off
                        && !default_crypt
                        && pack_rules.is_empty()
                        && split_rules.is_empty()
                        && default_split == CliSplitFormat::Off
                        && default_split_threshold_bytes.is_none()
                        && default_split_part_bytes.is_none(),
                    "--policy-file cannot be combined with inline processor/split policy flags"
                );
                let spec = read_policy_file(&policy_path)?;
                let sel_rev = if expected_selection_revision != 0 {
                    expected_selection_revision
                } else {
                    spec.expected_selection_revision
                };
                let target_bytes = if pack_target_bytes != DEFAULT_DATA_TARGET {
                    pack_target_bytes
                } else {
                    spec.pack_target_bytes
                };
                let key_env = master_key_env.or(spec.master_key_env);
                (
                    sel_rev,
                    target_bytes,
                    spec.default_effective,
                    spec.processor_rules,
                    spec.default_split,
                    spec.split_rules,
                    spec.split_revision,
                    spec.limits,
                    spec.key_params,
                    spec.generate_key_params,
                    key_env,
                    spec.repo_id,
                    spec.owner_incarnation,
                    spec.remote_epoch,
                )
            } else {
                let default_eff = Effective {
                    content_crypt: default_crypt,
                    compress: default_compress.into(),
                    pack: default_pack,
                    ..Effective::default()
                };
                let proc_rules = pack_rules
                    .iter()
                    .map(|s| parse_pack_rule_spec(s))
                    .collect::<Result<Vec<_>>>()?;
                let def_split = build_default_split_setting(
                    default_split,
                    default_split_threshold_bytes,
                    default_split_part_bytes,
                )?;
                let sp_rules = split_rules
                    .iter()
                    .map(|s| parse_split_rule_spec(s))
                    .collect::<Result<Vec<_>>>()?;
                (
                    expected_selection_revision,
                    pack_target_bytes,
                    default_eff,
                    proc_rules,
                    def_split,
                    sp_rules,
                    0u64,
                    None,
                    None,
                    false,
                    master_key_env,
                    None,
                    None,
                    None,
                )
            };

            ensure!(
                PackBuilder::supports_target(Domain::Data, final_pack_target_bytes),
                "unsupported Data --pack-target-bytes {final_pack_target_bytes} (supported targets: 8 MiB, 16 MiB, 32 MiB)"
            );
            let limits = resolve_limits(
                base_limits,
                parsed_default_split,
                &parsed_split_rules,
                min_part_bytes,
                max_part_bytes,
                reserve_free_disk_bytes,
            )?;
            let key_params = if no_key_params {
                None
            } else if let Some(params) = spec_key_params {
                Some(params)
            } else if spec_generate_key_params || final_master_key_env.is_some() {
                Some(PublicParameters::generate(1)?)
            } else {
                None
            };

            let config = Config::read(&storage)?;
            config.require_processor_family(ProcessorFamily::CloudSync)?;
            let (route,preflight)=Direct::preflight_family_route(owner()?,&root,&state,&config,initialize,explicit_enroll)?;
            let mut direct=Direct::open_registered(route,&config,initialize,false,false,preflight,RegisteredDirectMode::OneWay)?;
            direct.load_transforms_from_storage(&storage,&config)?;
            let binding = direct.selection_binding().clone();

            let policy =
                ProcessorPolicy::new(binding.clone(), default_effective, parsed_processor_rules)
                    .map_err(|e| anyhow::anyhow!("invalid processor policy: {e}"))?;
            let split = LargeFileSplitPolicyV2::new(
                binding,
                split_revision,
                parsed_default_split,
                parsed_split_rules,
            )?;

            let request = DirectS3RouteEnableRequest {
                expected_selection_revision: final_expected_sel_rev,
                policy,
                split,
                pack_target_bytes: final_pack_target_bytes,
                limits,
                key_params,
                master_key_env: final_master_key_env,
                master_key_override: None,
                repo_id,
                owner_incarnation,
                remote_epoch,
            };

            let persisted_cfg = direct.enable_s3_processor_route(request)?;
            let status = direct.s3_processor_route_status()?;
            let receipt = DirectS3RouteEnableReceipt {
                enabled: true,
                config_path: DirectS3RouteConfig::config_path(&state)
                    .to_string_lossy()
                    .into_owned(),
                config: persisted_cfg,
                status,
            };
            println!("{}", serde_json::to_string(&receipt)?);
            Ok(())
        }
        DirectS3RouteSubcommand::Status { master_key_env,offline } => {
            ensure!(!explicit_enroll,"route status cannot enroll");
            let root=root.context("--root is required for direct-s3-route status")?;
            let state=state.context("--state is required for direct-s3-route status")?;
            let storage=storage.context("--storage required for exact Direct owner proof")?;
            let config=Config::read(&storage)?;config.require_processor_family(ProcessorFamily::CloudSync)?;
            let route=RegisteredWorkspaceRoute::preflight_shared_existing(owner()?,&root,&state,"direct",ProcessorFamily::CloudSync,&config)?;
            let w=route.open_shared_existing(&config)?;
            let store=if offline{None}else{Some(config.open_direct()?)};
            let key_override = master_key_env
                .as_deref()
                .map(read_master_key_env)
                .transpose()?;
            let status = Direct::inspect_registered_s3_route_status(&w,&config,store.as_ref(),key_override)?;w.verify()?;
            println!("{}", serde_json::to_string(&status)?);
            Ok(())
        }
        DirectS3RouteSubcommand::Qualify {
            label,
            require_supported,
        } => {
            ensure!(!explicit_enroll,"transport qualification cannot enroll");
            let storage = storage.context("--storage is required for direct-s3-route qualify")?;
            let config=Config::read(&storage)?;config.require_processor_family(ProcessorFamily::CloudSync)?;
            let store=config.open_direct()?;
            let row = qualify_direct_pack_split_store(&store, &label);
            println!("{}", serde_json::to_string(&row)?);
            if require_supported && !row.support.remote_pack_split_enabled() {
                bail!(
                    "backend '{}' did not qualify for Direct S3 Pack/Split (0 Raw fallback): {:?}",
                    row.backend_scheme,
                    row.support
                );
            }
            Ok(())
        }
        DirectS3RouteSubcommand::ColdRead {
            path,
            output,
            master_key_env,
        } => {
            let root = root.context("--root is required for direct-s3-route cold-read")?;
            let state = state.context("--state is required for direct-s3-route cold-read")?;
            let storage = storage.context("--storage is required for direct-s3-route cold-read")?;
            let key_override = master_key_env
                .as_deref()
                .map(read_master_key_env)
                .transpose()?;
            let config = Config::read(&storage)?;
            ensure!(!explicit_enroll,"cold read cannot enroll");
            config.require_processor_family(ProcessorFamily::CloudSync)?;
            let (route,preflight)=Direct::preflight_family_route(owner()?,&root,&state,&config,false,false)?;
            let direct=Direct::open_registered(route,&config,false,false,false,preflight,RegisteredDirectMode::OneWay)?;
            let receipt = direct.cold_read_s3_routed_file(&path, &output, key_override.as_deref())?;
            println!("{}", serde_json::to_string(&receipt)?);
            Ok(())
        }
        DirectS3RouteSubcommand::Prune { keep_days, apply, exclusive: _, master_key_env } => {
            let root = root.context("--root is required for direct-s3-route prune")?;
            let state = state.context("--state is required for direct-s3-route prune")?;
            let storage = storage.context("--storage is required for direct-s3-route prune")?;
            let key_override = master_key_env
                .as_deref()
                .map(read_master_key_env)
                .transpose()?;
            let config = Config::read(&storage)?;
            let preflight = Direct::preflight_index(&root, &state, false)?;
            let direct =
                Direct::open_preflight(&root, &state, &config, false, false, false, preflight)?;
            let keep = std::time::Duration::from_secs(keep_days * 24 * 3600);
            let report = direct.prune_s3_packs(keep, apply, key_override)?;
            println!("{}", serde_json::to_string(&report)?);
            // A report alone removes nothing, so its stop is information, not a failure.
            if let Some(reason) = report.stopped.as_ref().filter(|_| apply) {
                bail!("removal stopped after {} packs: {reason}", report.removed_packs);
            }
            if let Some(reason) = &report.lock_not_released {
                bail!("{} packs removed, but the destination lock could not be released: {reason}", report.removed_packs);
            }
            Ok(())
        }
        DirectS3RouteSubcommand::Disable { master_key_env } => {
            ensure!(!explicit_enroll,"route disable cannot enroll");
            let root=root.context("--root required for Direct route disable")?;
            let state=state.context("--state required for Direct route disable")?;
            let storage=storage.context("--storage required for exact Direct owner proof")?;
            let config=Config::read(&storage)?;config.require_processor_family(ProcessorFamily::CloudSync)?;
            let (route,preflight)=Direct::preflight_family_route(owner()?,&root,&state,&config,false,false)?;
            let key_override = master_key_env
                .as_deref()
                .map(read_master_key_env)
                .transpose()?;
            let disabled=Direct::disable_registered_s3_route(route,&config,preflight,key_override)?;
            println!("{}", serde_json::json!({ "disabled": disabled }));
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        cmd: TestCmd,
    }

    #[derive(Subcommand)]
    enum TestCmd {
        DirectS3Route(DirectS3RouteArgs),
    }

    #[test]
    fn parse_pack_and_split_rule_specs_handle_valid_and_invalid() -> Result<()> {
        let r1 = parse_pack_rule_spec("dir:docs:zstd:true:true")?;
        assert_eq!(r1.kind, Kind::Directory);
        assert_eq!(r1.path, "docs");
        assert_eq!(r1.patch.compress, Some(Compression::Zstd));
        assert_eq!(r1.patch.content_crypt, Some(true));
        assert_eq!(r1.patch.pack, Some(true));

        let r2 = parse_pack_rule_spec("file:docs/plain.txt:off:false:false")?;
        assert_eq!(r2.kind, Kind::File);
        assert_eq!(r2.path, "docs/plain.txt");
        assert_eq!(r2.patch.compress, Some(Compression::Off));
        assert_eq!(r2.patch.content_crypt, Some(false));
        assert_eq!(r2.patch.pack, Some(false));

        assert!(parse_pack_rule_spec("other:docs:off:false:false").is_err());
        assert!(parse_pack_rule_spec("dir::off:false:false").is_err());
        assert!(parse_pack_rule_spec("dir:docs:lz4:false:false").is_err());
        assert!(parse_pack_rule_spec("dir:docs:off:maybe:false").is_err());

        let s1 = parse_split_rule_spec("dir:docs:openlist:65536:32768")?;
        assert_eq!(s1.kind, Kind::Directory);
        assert_eq!(s1.path, "docs");
        assert_eq!(
            s1.setting,
            SplitSettingV2::Configured {
                format: SplitFormatV2::OpenListFolder,
                threshold_bytes: 65536,
                part_bytes: 32768,
            }
        );

        let s2 = parse_split_rule_spec("file:big/item.bin:rclone:131072:65536")?;
        assert_eq!(s2.kind, Kind::File);
        assert_eq!(s2.path, "big/item.bin");
        assert_eq!(
            s2.setting,
            SplitSettingV2::Configured {
                format: SplitFormatV2::RcloneSimpleJson,
                threshold_bytes: 131072,
                part_bytes: 65536,
            }
        );

        let s3 = parse_split_rule_spec("dir:docs/nosplit:off:0:0")?;
        assert_eq!(s3.setting, SplitSettingV2::Off);
        let s4 = parse_split_rule_spec("file:docs/nosplit.txt:off")?;
        assert_eq!(s4.setting, SplitSettingV2::Off);

        assert!(parse_split_rule_spec("dir:docs:openlist:1024:2048").is_err());
        assert!(parse_split_rule_spec("dir:docs:openlist:2048:512").is_err());
        assert!(parse_split_rule_spec("dir:docs:unknown:65536:32768").is_err());
        Ok(())
    }

    #[test]
    fn limits_auto_scale_min_part_bytes_for_bounded_small_split_rules() -> Result<()> {
        let rule = parse_split_rule_spec("dir:docs:openlist:65536:32768")?;
        let limits = resolve_limits(None, SplitSettingV2::Off, &[rule.clone()], None, None, None)?;
        assert_eq!(limits.min_part_bytes, 32768);
        assert_eq!(
            limits.max_part_bytes,
            RouteLimitsConfig::standard_large().max_part_bytes
        );

        assert!(resolve_limits(None, SplitSettingV2::Off, &[rule], Some(65536), None, None).is_err());
        Ok(())
    }

    #[test]
    fn prune_is_a_dry_run_unless_both_flags_are_given() {
        let parse = |flags: &[&str]| TestCli::try_parse_from([&["cloudsync", "direct-s3-route", "prune"], flags].concat());
        let prune = |flags: &[&str]| match parse(flags).unwrap().cmd {
            TestCmd::DirectS3Route(DirectS3RouteArgs {
                command: DirectS3RouteSubcommand::Prune { keep_days, apply, .. }, ..
            }) => (keep_days, apply),
            _ => panic!("another command"),
        };
        assert_eq!(prune(&[]), (30, false));
        assert_eq!(prune(&["--exclusive"]), (30, false));
        assert_eq!(prune(&["--apply", "--exclusive", "--keep-days", "90"]), (90, true));
        assert!(parse(&["--apply"]).is_err() && parse(&["--keep-days", "0"]).is_err());
    }

    #[test]
    fn clap_parses_all_direct_s3_route_subcommands_before_and_after_globals() -> Result<()> {
        let parsed = TestCli::try_parse_from([
            "cloudsync",
            "direct-s3-route",
            "enable",
            "--root",
            "r",
            "--state",
            "s",
            "--storage",
            "cfg.json",
            "--initialize",
            "--expected-selection-revision",
            "3",
            "--pack-target-bytes",
            "8388608",
            "--default-pack",
            "--default-compress",
            "zstd",
            "--default-crypt",
            "--pack-rule",
            "dir:docs:zstd:true:true",
            "--pack-rule",
            "file:docs/plain.txt:off:false:false",
            "--split-rule",
            "dir:docs:openlist:65536:32768",
            "--master-key-env",
            "CS_TEST_KEY",
        ])?;
        let TestCmd::DirectS3Route(args) = parsed.cmd;
        assert_eq!(args.root.as_deref(), Some(Path::new("r")));
        assert_eq!(args.state.as_deref(), Some(Path::new("s")));
        assert_eq!(args.storage.as_deref(), Some(Path::new("cfg.json")));
        assert!(matches!(
            args.command,
            DirectS3RouteSubcommand::Enable {
                initialize: true,
                expected_selection_revision: 3,
                pack_target_bytes: 8_388_608,
                default_pack: true,
                default_compress: CliCompression::Zstd,
                default_crypt: true,
                ..
            }
        ));

        let q = TestCli::try_parse_from([
            "cloudsync",
            "direct-s3-route",
            "--storage",
            "cfg.json",
            "qualify",
            "--require-supported",
        ])?;
        let TestCmd::DirectS3Route(qargs) = q.cmd;
        assert_eq!(qargs.storage.as_deref(), Some(Path::new("cfg.json")));
        assert!(matches!(
            qargs.command,
            DirectS3RouteSubcommand::Qualify {
                require_supported: true,
                ..
            }
        ));

        let cr = TestCli::try_parse_from([
            "cloudsync",
            "direct-s3-route",
            "cold-read",
            "--root",
            "r",
            "--state",
            "s",
            "--storage",
            "cfg.json",
            "--path",
            "docs/a.txt",
            "--output",
            "out.bin",
            "--master-key-env",
            "CS_TEST_KEY",
        ])?;
        let TestCmd::DirectS3Route(cr_args) = cr.cmd;
        assert!(matches!(
            cr_args.command,
            DirectS3RouteSubcommand::ColdRead { .. }
        ));
        Ok(())
    }
}
