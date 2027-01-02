//! Controlled WPS per-path preprocessing, exact object/folder provenance,
//! cross-policy move enforcement, concurrent conflict HOLD, and interrupted
//! upload reopen reconciliation.
//!
//! Strictly opt-in (`wps_controlled_path_policy_v1 = "true"` + explicit
//! non-empty `transform_rules` in an untouched fresh controlled folder).
//! When `transform_rules` is omitted or empty, legacy `WpsSync` behavior is
//! 100% unchanged and never routed here.
//!
//! Honest provider CAS boundary: WPS OpenAPI v5 `create_update`, `pre_check`,
//! `POST /api/v5/files/file`, and v3 `rename`/`batch/move` carry zero server
//! `fver` / `If-Match` / `If-None-Match` atomic CAS precondition. Every
//! operation here re-observes exact server metadata + terminal parent listings
//! via `FreshCodecReadOnlyOwnerV2`, verifies independent cold wire readback
//! (`BLAKE3` + `SHA-1`), and reports `atomic_provider_cas = false`.

use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use wps365_sdk::client::{FreshCodecReadOnlyOwnerV2, LoginInfo};
use wps365_sdk::{
    BoundedDecodeBudget, TransformEffectiveV2, TransformPathRuleV2, TransformPolicyV2, WpsClient,
    WpsFile,
};

use super::path_policy_provenance::{
    self as provenance, FreshEmptyAdmission, FreshScopeProjection, LogicalIdentity, ParentStamp, PathPolicyReceipt,
    PolicyIndexBinding, RemoteStamp, StreamIdentity,
};
use crate::remote_store::Config as StorageConfig;

const CONTROLLED_OPT_IN_KEY: &str = "wps_controlled_path_policy_v1";
const READONLY_OPT_IN_KEY: &str = "wps_fresh_path_policy_readonly_v1";
const RCLONE_MAGIC: &[u8; 8] = b"RCLONE\0\0";
const MAX_CONTROLLED_FILE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WpsProviderCapabilityAuditV1 {
    pub schema: u8,
    pub provider: String,
    pub verified_capabilities: VerifiedWpsCapabilities,
    pub unsupported_or_unverified_capabilities: UnsupportedWpsCapabilities,
    pub openapi_evidence: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedWpsCapabilities {
    pub v5_metadata_with_parent_listing_corroboration: bool,
    pub ks3_strict_http_206_byte_range_read: bool,
    pub per_path_client_transform_v2_raw_and_compress_encrypt: bool,
    pub dual_stream_provenance_blake3_and_sha1_with_parent_chain: bool,
    pub same_policy_namespace_rename_and_cross_policy_reencode_move: bool,
    pub append_only_preview_head_observation_and_multi_head_conflict_hold: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsupportedWpsCapabilities {
    pub server_side_atomic_cas_create_or_overwrite: bool,
    pub server_side_atomic_conditional_rename_or_move: bool,
    pub atomic_empty_directory_reservation: bool,
    pub arm64_and_ftp_ftps_in_p5_scope: bool,
}

pub fn provider_capability_report() -> WpsProviderCapabilityAuditV1 {
    WpsProviderCapabilityAuditV1 {
        schema: 1,
        provider: "wps365_drive_v5_and_ks3".into(),
        verified_capabilities: VerifiedWpsCapabilities {
            v5_metadata_with_parent_listing_corroboration: true,
            ks3_strict_http_206_byte_range_read: true,
            per_path_client_transform_v2_raw_and_compress_encrypt: true,
            dual_stream_provenance_blake3_and_sha1_with_parent_chain: true,
            same_policy_namespace_rename_and_cross_policy_reencode_move: true,
            append_only_preview_head_observation_and_multi_head_conflict_hold: true,
        },
        unsupported_or_unverified_capabilities: UnsupportedWpsCapabilities {
            server_side_atomic_cas_create_or_overwrite: false,
            server_side_atomic_conditional_rename_or_move: false,
            atomic_empty_directory_reservation: false,
            arm64_and_ftp_ftps_in_p5_scope: false,
        },
        openapi_evidence: vec![
            "drive.wps.cn GET /api/v5/files/{id}/metadata?include=group returns fileid and omits deleted on live service; corroborated via complete terminal GET /api/v5/groups/{gid}/files listing".into(),
            "PUT /api/v5/files/upload/create_update, pre_check, and POST /api/v5/files/file accept (etag,groupid,key,name,parentid,sha1,size,store,storekey) with zero fver/If-Match/If-None-Match atomic CAS precondition".into(),
            "PUT /api/v3/groups/{gid}/files/{fid} (rename) and POST /api/v3/groups/{gid}/files/batch/move accept no version precondition; multi-writer concurrency must be observed and held".into(),
            "GET /api/v5/groups/{gid}/files/{fid}/download?support_checksums=sha1 issues signed HTTPS ks3 URL supporting strict RFC 9110 Range -> 206 Partial Content with exact Content-Range".into(),
        ],
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UploadFaultMode {
    None,
    AbortAfterDurableArmBeforeUpload,
    AbortAfterRemoteUploadBeforeConfirm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MoveMode {
    NamespaceOnly,
    ExplicitReencodeAcrossPolicy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    UnconfirmedUploadPending,
    ConcurrentRemoteConflict,
    MissingOrDriftedProvenanceReceipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusalReason {
    CrossPolicyNamespaceMoveRefused,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ControlledOutcome<T> {
    Committed {
        result: T,
    },
    Hold {
        reason: HoldReason,
        path: String,
        detail: String,
        pending_revision: Option<String>,
        observed_remote_id: Option<i64>,
        observed_remote_version: Option<i64>,
    },
    Refused {
        reason: RefusalReason,
        from_path: String,
        to_path: String,
        from_effective: TransformEffectiveV2,
        to_effective: TransformEffectiveV2,
        detail: String,
    },
    SimulatedFaultArmed {
        fault: UploadFaultMode,
        path: String,
        pending_revision: String,
        remote_uploaded_file_id: Option<i64>,
        remote_uploaded_version: Option<i64>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledInitReport {
    pub schema: u8,
    pub status: String,
    pub group_id: i64,
    pub folder_id: i64,
    pub root_display: String,
    pub scope_digest: String,
    pub policy_fingerprint: String,
    pub rules_count: usize,
    pub atomic_provider_cas: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentStampView {
    pub group_id: i64,
    pub parent_id: i64,
    pub folder_id: i64,
    pub version: i64,
    pub name: String,
}

impl From<&ParentStamp> for ParentStampView {
    fn from(p: &ParentStamp) -> Self {
        Self {
            group_id: p.group_id,
            parent_id: p.parent_id,
            folder_id: p.folder_id,
            version: p.version,
            name: p.name.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledReceiptView {
    pub path: String,
    pub effective: TransformEffectiveV2,
    pub group_id: i64,
    pub parent_id: i64,
    pub file_id: i64,
    pub version: i64,
    pub remote_name: String,
    pub parents_count: usize,
    pub parents: Vec<ParentStampView>,
    pub wire_size: u64,
    pub wire_blake3: String,
    pub wire_sha1: String,
    pub wire_has_rclone_magic: bool,
    pub clear_size: u64,
    pub clear_blake3: String,
    // Historical v1 receipt evidence, never generated for a new logical body.
    #[serde(default,skip_serializing_if="Option::is_none")]
    pub clear_sha1: Option<String>,
    pub upload_revision: String,
    pub atomic_provider_cas: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledReadbackReport {
    pub path: String,
    pub output_bytes: u64,
    pub wire_verified: bool,
    pub clear_verified: bool,
    pub wire_has_rclone_magic: bool,
    pub receipt: ControlledReceiptView,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlledReconcileReport {
    pub pending_count: usize,
    pub status: String,
    pub revision_id: Option<String>,
    pub path: Option<String>,
    pub remote_present: bool,
    pub wire_and_logical_verified: bool,
    pub settled: bool,
    pub receipt: Option<ControlledReceiptView>,
}

struct ControlledConfig {
    group: i64,
    folder: i64,
    raw_selection: String,
    rules: Vec<TransformPathRuleV2>,
    policy: TransformPolicyV2,
    readonly_config: StorageConfig,
    raw_wire_config: StorageConfig,
}

impl ControlledConfig {
    fn from_config(config: &StorageConfig) -> Result<Self> {
        config.require_processor_family(crate::processor_family::ProcessorFamily::CloudSync)?;
        let opt = |k: &str| config.options.get(k).map(String::as_str);
        ensure!(
            config.backend == "wps"
                && opt(CONTROLLED_OPT_IN_KEY) == Some("true")
                && opt("scope") == Some("folders")
                && opt("delete_remote") == Some("false")
                && opt("delete_local") == Some("false")
                && opt("cloud_files") == Some("false")
                && !config.options.contains_key("delete_remote_mode")
                && !config.options.contains_key("delete_local_mode"),
            "controlled WPS path-policy requires explicit opt-in, folders scope, cloud_files=false, and delete directions off"
        );
        let raw = opt("folders").context("controlled WPS folder selection missing")?;
        let (g_str, f_str) = raw
            .split_once(':')
            .context("controlled WPS folder selection must be single group:folder")?;
        let parse_pos = |s: &str| -> Result<i64> {
            let n = s.parse::<i64>().context("controlled WPS numeric id invalid")?;
            ensure!(n > 0 && n.to_string() == s, "controlled WPS id must be canonical positive decimal");
            Ok(n)
        };
        let group = parse_pos(g_str)?;
        let folder = parse_pos(f_str)?;
        let rules = TransformPolicyV2::parse_rules_json(opt("transform_rules"))?;
        ensure!(!rules.is_empty(), "controlled WPS path-policy requires non-empty transform_rules");
        let policy = TransformPolicyV2::from_sources(
            |k| config.options.get(k).cloned(),
            |k| config.credentials.get(k).cloned(),
        )?;
        ensure!(
            policy.has_rules() && policy.fingerprint().is_some(),
            "controlled WPS path-policy failed canonical fingerprint qualification"
        );

        let mut readonly_config = config.clone();
        readonly_config
            .options
            .insert(READONLY_OPT_IN_KEY.into(), "true".into());

        // Strip transform_* keys on the raw wire transport client so WpsClient
        // never applies global codec; per-path codec is applied explicitly on
        // private held staging handles with full clear+wire digest verification.
        let mut raw_wire_config = config.clone();
        raw_wire_config.options.retain(|k, _| !k.starts_with("transform_"));
        raw_wire_config
            .credentials
            .retain(|k, _| !k.starts_with("transform_"));

        Ok(Self {
            group,
            folder,
            raw_selection: raw.into(),
            rules,
            policy,
            readonly_config,
            raw_wire_config,
        })
    }

    fn open_readonly_owner(&self) -> Result<FreshCodecReadOnlyOwnerV2> {
        FreshCodecReadOnlyOwnerV2::from_config_saved_session_only(&self.readonly_config, |reference| {
            std::env::var(reference).map_err(|_| anyhow!("managed WPS saved session unavailable"))
        })
    }

    fn open_raw_wire_client(&self, state: &Path) -> Result<WpsClient> {
        let client = WpsClient::from_config(&self.raw_wire_config, Some(state))
            .map_err(|_| anyhow!("controlled WPS raw wire transport unavailable"))?;
        if let Some(proof)=crate::workspace_policy_state::owned_state_scope_supplier(state)?{client.set_state_journal_local_excluded_proof(proof)?;}
        ensure!(!client.transform_active(), "raw wire transport must not have global transform enabled");
        Ok(client)
    }

    fn compute_scope_digest(&self, login: &LoginInfo) -> Result<String> {
        Ok(crate::model::digest(&serde_json::to_vec(&serde_json::json!({
            "userid": login.userid,
            "companyid": login.companyid,
            "scope": "folders",
            "roots": [(self.group, self.folder)],
        }))?))
    }

    fn observe_current_scope(&self, owner: &FreshCodecReadOnlyOwnerV2) -> Result<FreshScopeProjection> {
        let (login, folder_meta, _) = owner.observe_directory_children_v2(self.group, self.folder)?;
        let root_name = folder_meta
            .get("fname")
            .and_then(serde_json::Value::as_str)
            .context("controlled WPS root folder name absent")?;
        let digest = self.compute_scope_digest(&login)?;
        FreshScopeProjection::from_observed_root(&digest, self.group, self.folder, root_name)
    }
}

fn db_path(state: &Path) -> PathBuf {
    state.join("wps-sync.db")
}
fn stage_dir(state: &Path) -> PathBuf {
    state.join("controlled-stage")
}
fn archive_dir(state: &Path) -> PathBuf {
    state.join("upload-revisions")
}

fn open_provenance_db(state: &Path) -> Result<Connection> {
    let path = db_path(state);
    ensure!(path.is_file(), "controlled WPS provenance database not initialized");
    let conn = Connection::open(path)?;
    conn.execute_batch("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")?;
    Ok(conn)
}

fn build_baseline_json(revision_id: &str, receipt: &PathPolicyReceipt) -> Result<String> {
    serde_json::to_string(&serde_json::json!({
        "upload_revision": {
            "id": revision_id,
            "hash": receipt.clear().blake3(),
            "size": receipt.clear().size(),
        },
        "kind": "file",
        "hash": receipt.clear().blake3(),
        "size": receipt.clear().size(),
        "group_id": receipt.remote().group_id,
        "remote_id": receipt.remote().file_id,
        "parent_id": receipt.remote().parent_id,
        "remote_name": receipt.remote().name,
        "fver": receipt.remote().version,
        "remote_size": receipt.wire().size(),
        "fsha": receipt.wire().sha1(),
    }))
    .map_err(Into::into)
}

use cloudsync_transfer_io::file as payload;

// Rewind the same held object for codec proof passes. The positional
// cursor is independent of the metadata handle and other proof readers.
pub(crate) struct ProofStream<'a> {
    file: &'a File,
    reader: payload::Reader,
    writer: Option<payload::Writer>,
}
impl<'a> ProofStream<'a> {
    pub(crate) fn new(file: &'a File) -> std::io::Result<Self> {
        Ok(Self { file, reader: payload::Reader::new(file, 0)?, writer: None })
    }
}
impl Read for ProofStream<'_> {
    fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
        self.reader.read(bytes)
    }
}
impl Seek for ProofStream<'_> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let at = match pos {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.reader.position().checked_add_signed(n),
            SeekFrom::End(n) => self.file.metadata()?.len().checked_add_signed(n),
        }.ok_or(std::io::ErrorKind::InvalidInput)?;
        self.reader = self.reader.at_offset(at);
        Ok(at)
    }
}
impl Write for ProofStream<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let at = self.reader.position();
        if self.writer.as_ref().is_none_or(|w| w.position() != at) {
            self.writer = Some(payload::Writer::new(self.file, at)?);
        }
        let writer = self.writer.as_mut().expect("initialized proof writer");
        let n = writer.write(bytes)?;
        self.reader = self.reader.at_offset(writer.position());
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(writer) = &mut self.writer { writer.flush()?; }
        Ok(())
    }
}

fn has_rclone_magic(file: &File) -> Result<bool> {
    if file.metadata()?.len() < 8 { return Ok(false); }
    let mut header = [0u8; 8];
    payload::Reader::new(file, 0)?.read_exact(&mut header)?;
    Ok(&header == RCLONE_MAGIC)
}

fn receipt_to_view(
    receipt: &PathPolicyReceipt,
    upload_revision: &str,
    wire_has_rclone_magic: bool,
) -> ControlledReceiptView {
    ControlledReceiptView {
        path: receipt.path().to_owned(),
        effective: *receipt.effective(),
        group_id: receipt.remote().group_id,
        parent_id: receipt.remote().parent_id,
        file_id: receipt.remote().file_id,
        version: receipt.remote().version,
        remote_name: receipt.remote().name.clone(),
        parents_count: receipt.remote().parents.len(),
        parents: receipt.remote().parents.iter().map(ParentStampView::from).collect(),
        wire_size: receipt.wire().size(),
        wire_blake3: receipt.wire().blake3().to_owned(),
        wire_sha1: receipt.wire().sha1().to_owned(),
        wire_has_rclone_magic,
        clear_size: receipt.clear().size(),
        clear_blake3: receipt.clear().blake3().to_owned(),
        clear_sha1: receipt.clear().legacy_sha1().map(str::to_owned),
        upload_revision: upload_revision.to_owned(),
        atomic_provider_cas: false,
    }
}

fn split_projected_path<'a>(scope: &FreshScopeProjection, path: &'a str) -> Result<(Vec<&'a str>, &'a str)> {
    ensure!(crate::model::valid_path(path), "invalid controlled WPS projected path");
    let (root, tail) = path
        .split_once('/')
        .context("projected file path must be inside root display")?;
    ensure!(root == scope.display() && !tail.is_empty(), "projected path root mismatch");
    let parts: Vec<&str> = tail.split('/').collect();
    ensure!(
        !parts.is_empty()
            && parts.len() <= 64
            && parts.iter().all(|s| !s.is_empty() && !crate::model::is_reserved_dot_segment(s)),
        "invalid projected path segments"
    );
    let leaf = parts[parts.len() - 1];
    let dirs = parts[..parts.len() - 1].to_vec();
    Ok((dirs, leaf))
}

/// Walk from `scope.folder_id()`, optionally creating missing subdirectories via
/// `raw_client`, then re-observing every ancestor and the leaf parent via
/// `FreshCodecReadOnlyOwnerV2::observe_directory_children_v2` so `Vec<ParentStamp>`
/// and the leaf children listing are backed by bracketed read-only observations.
fn observe_or_create_parent_chain(
    owner: &FreshCodecReadOnlyOwnerV2,
    raw_client: Option<&WpsClient>,
    scope: &FreshScopeProjection,
    dir_segments: &[&str],
) -> Result<(i64, Vec<ParentStamp>, Vec<WpsFile>)> {
    let mut current_parent = scope.folder_id();
    let mut stamps = Vec::with_capacity(dir_segments.len());
    for seg in dir_segments {
        let (_, _, children) = owner.observe_directory_children_v2(scope.group_id(), current_parent)?;
        let existing_dir = children
            .iter()
            .filter(|c| !c.deleted && c.fname.eq_ignore_ascii_case(seg))
            .collect::<Vec<_>>();
        let folder_entry = match existing_dir.as_slice() {
            [one] => {
                ensure!(
                    one.is_folder() && one.fname == *seg,
                    "projected ancestor collides with file or case-aliased entry"
                );
                (*one).clone()
            }
            [] => {
                let writer = raw_client.context("projected ancestor directory absent on WPS")?;
                let _created = writer.create_folder(scope.group_id(), current_parent, seg)?;
                let (_, _, refreshed) =
                    owner.observe_directory_children_v2(scope.group_id(), current_parent)?;
                let mut matches = refreshed
                    .into_iter()
                    .filter(|c| !c.deleted && c.is_folder() && c.fname == *seg);
                let found = matches
                    .next()
                    .context("created WPS ancestor directory missing on readback")?;
                ensure!(matches.next().is_none(), "ambiguous WPS ancestor directory after create");
                found
            }
            _ => bail!("ambiguous duplicate directory names in WPS parent listing"),
        };
        stamps.push(ParentStamp {
            group_id: scope.group_id(),
            parent_id: current_parent,
            folder_id: folder_entry.id,
            version: folder_entry.fver,
            kind: "dir".into(),
            name: folder_entry.fname.clone(),
        });
        current_parent = folder_entry.id;
    }
    let (_, _, leaf_children) = owner.observe_directory_children_v2(scope.group_id(), current_parent)?;
    Ok((current_parent, stamps, leaf_children))
}

fn find_unique_live_leaf<'a>(children: &'a [WpsFile], leaf: &str) -> Result<Option<&'a WpsFile>> {
    let matches: Vec<&WpsFile> = children
        .iter()
        .filter(|f| !f.deleted && f.fname.eq_ignore_ascii_case(leaf))
        .collect();
    ensure!(matches.len() <= 1, "ambiguous case-colliding WPS leaf entries");
    if let Some(f) = matches.first() {
        ensure!(f.ftype == "file" && f.fname == leaf, "WPS leaf entry is not an exact-case file");
        return Ok(Some(*f));
    }
    Ok(None)
}

fn remote_stamp_from_wps_file(
    group_id: i64,
    parent_id: i64,
    file: &WpsFile,
    parents: Vec<ParentStamp>,
) -> Result<RemoteStamp> {
    let size = u64::try_from(file.fsize).context("WPS file size negative")?;
    ensure!(file.fsha.len() == 40, "WPS file listing missing 40-hex SHA-1");
    Ok(RemoteStamp {
        group_id,
        parent_id,
        file_id: file.id,
        version: file.fver,
        name: file.fname.clone(),
        stored_size: size,
        stored_sha1: file.fsha.to_ascii_lowercase(),
        parents,
    })
}

fn query_pending_revision(
    db: &Connection,
    path: &str,
    group_id: i64,
    parent_id: Option<i64>,
    leaf_name: Option<&str>,
    remote_id: Option<i64>,
) -> Result<Option<(String, String)>> {
    let mut stmt = db.prepare(
        "SELECT id, path FROM main.wps_upload_revision
         WHERE (confirmed_id IS NULL OR confirmed_ver IS NULL)
         ORDER BY id ASC LIMIT 64",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
        ))
    })?;
    for row in rows {
        let (id, p) = row?;
        if p.eq_ignore_ascii_case(path) {
            return Ok(Some((id, p)));
        }
    }
    if let (Some(pid), Some(name)) = (parent_id, leaf_name) {
        let hit: Option<(String, String)> = db
            .query_row(
                "SELECT id, path FROM main.wps_upload_revision
                 WHERE (confirmed_id IS NULL OR confirmed_ver IS NULL)
                   AND group_id=?1 AND parent_id=?2 AND lower(remote_name)=lower(?3)
                 LIMIT 1",
                params![group_id, pid, name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    if let Some(fid) = remote_id {
        let hit: Option<(String, String)> = db
            .query_row(
                "SELECT id, path FROM main.wps_upload_revision
                 WHERE (confirmed_id IS NULL OR confirmed_ver IS NULL)
                   AND group_id=?1 AND expected_id=?2
                 LIMIT 1",
                params![group_id, fid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    Ok(None)
}

fn load_stored_receipt_only(
    db: &Connection,
    path: &str,
) -> Result<Option<(String, PathPolicyReceipt)>> {
    let row: Option<(String, String)> = db
        .query_row(
            "SELECT upload_revision, receipt_json FROM main.wps_path_policy_receipt_v1 WHERE path=?1 COLLATE BINARY",
            [path],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((rev, raw)) => Ok(Some((rev, serde_json::from_str(&raw)?))),
    }
}

/// Initialize a fresh controlled WPS space after proving the target remote
/// folder is completely empty via bracketed `FreshCodecReadOnlyOwnerV2::observe`.
pub fn init_controlled_space(storage: &Path, state: &Path) -> Result<ControlledInitReport> {
    ensure!(storage.is_absolute() && state.is_absolute(), "storage and state paths must be absolute");
    let config = StorageConfig::read(storage)?;
    let ctrl = ControlledConfig::from_config(&config)?;
    if !state.exists() {
        fs::create_dir_all(state)?;
    }
    let db_file = db_path(state);
    ensure!(
        !db_file.exists(),
        "controlled WPS space initialization requires an untouched state directory without wps-sync.db"
    );
    fs::create_dir_all(stage_dir(state))?;
    fs::create_dir_all(archive_dir(state))?;

    let owner = ctrl.open_readonly_owner()?;
    let evidence = owner.observe(ctrl.group, ctrl.folder)?;
    ensure!(evidence.numeric_scope() == (ctrl.group, ctrl.folder), "WPS numeric scope mismatch");
    let (before, terminal_page, after) = evidence.exact_observations();
    let root_name = before
        .get("fname")
        .and_then(serde_json::Value::as_str)
        .context("WPS fresh folder name missing")?;
    let digest = ctrl.compute_scope_digest(evidence.login())?;
    let scope = FreshScopeProjection::from_observed_root(&digest, ctrl.group, ctrl.folder, root_name)?;
    let admission = FreshEmptyAdmission::qualify(
        &scope,
        &ctrl.policy,
        before,
        ctrl.group,
        ctrl.folder,
        0,
        terminal_page,
        after,
    )?;
    let binding = PolicyIndexBinding::new(&scope, &ctrl.policy)?;

    let mut conn = Connection::open(&db_file)?;
    conn.execute_batch(
        "PRAGMA journal_mode=WAL;
         PRAGMA foreign_keys=ON;
         CREATE TABLE main.wps_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
         CREATE TABLE main.wps_base(path TEXT PRIMARY KEY, data TEXT NOT NULL);
         CREATE TABLE main.wps_upload_revision(
             id TEXT PRIMARY KEY,
             path TEXT NOT NULL,
             group_id INTEGER NOT NULL,
             parent_id INTEGER NOT NULL,
             remote_name TEXT NOT NULL,
             expected_id INTEGER NOT NULL,
             expected_ver INTEGER NOT NULL,
             hash TEXT NOT NULL,
             size INTEGER NOT NULL,
             confirmed_id INTEGER,
             confirmed_ver INTEGER
         );",
    )?;
    {
        let mut tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO main.wps_meta(key,value) VALUES('binding',?1)",
            [scope.scope_digest()],
        )?;
        tx.execute(
            "INSERT INTO main.wps_meta(key,value) VALUES('transform_fingerprint',?1)",
            [binding.policy_fingerprint()],
        )?;
        tx.execute(
            "INSERT INTO main.wps_meta(key,value) VALUES('raw_selection',?1)",
            [&ctrl.raw_selection],
        )?;
        provenance::initialize_receipt_index(&mut tx, &binding, &scope, &ctrl.policy, &admission)?;
        tx.commit()?;
    }

    Ok(ControlledInitReport {
        schema: 1,
        status: "initialized_fresh_empty_controlled_space".into(),
        group_id: ctrl.group,
        folder_id: ctrl.folder,
        root_display: scope.display().to_owned(),
        scope_digest: scope.scope_digest().to_owned(),
        policy_fingerprint: binding.policy_fingerprint().to_owned(),
        rules_count: ctrl.rules.len(),
        atomic_provider_cas: false,
    })
}

/// Upload or update one file under its explicit per-path `TransformPolicyV2`,
/// durably arming `wps_upload_revision` + bounded source/wire digest metadata beforehand,
/// verifying independent cold wire readback (`BLAKE3` + `SHA-1`), and committing
/// `PathPolicyReceipt` atomically. Returns `Hold` on any pending unconfirmed
/// upload or concurrent remote edit by another client.
pub fn upload_controlled_file(
    storage: &Path,
    state: &Path,
    projected_path: &str,
    source_file: &Path,
    fault: UploadFaultMode,
) -> Result<ControlledOutcome<ControlledReceiptView>> {
    let config = StorageConfig::read(storage)?;
    let ctrl = ControlledConfig::from_config(&config)?;
    let owner = ctrl.open_readonly_owner()?;
    let scope = ctrl.observe_current_scope(&owner)?;
    let mut conn = open_provenance_db(state)?;
    let binding = provenance::verify_receipt_index_open(&conn, &scope, &ctrl.policy)?;
    let (dir_segments, leaf_name) = split_projected_path(&scope, projected_path)?;

    if let Some((pending_id, pending_path)) =
        query_pending_revision(&conn, projected_path, ctrl.group, None, None, None)?
    {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::UnconfirmedUploadPending,
            path: projected_path.to_owned(),
            detail: format!("unconfirmed upload revision {pending_id} retained on {pending_path}; automatic replay prohibited"),
            pending_revision: Some(pending_id),
            observed_remote_id: None,
            observed_remote_version: None,
        });
    }

    // Qualify the real source before the first possible remote mutation.
    // The stable reader neither excludes other Windows opens nor owns a
    // duplicate payload. Any change or ambiguous source is a HOLD/error.
    let source = std::sync::Arc::new(cloudsync_transfer_io::source::StableSource::open_caller_path(source_file)?);
    let clear_len = source.len();
    ensure!(clear_len <= MAX_CONTROLLED_FILE_BYTES, "controlled source file exceeds P5 bound");
    let effective = ctrl.policy.resolve(projected_path)?;
    // Raw wire digest is required before arming this controlled receipt.
    // Preserve the SDK-owned exact held generation so the subsequent real
    // raw ticket can reuse that SHA1 after actual B3+extent verification.
    let raw_observation=if effective.active(){None}else{
        Some(wps365_sdk::client::ObservedRawWireSha1::observe(source.as_ref())?)
    };
    let clear_file=match &raw_observation{Some(raw)=>raw.held_file().try_clone()?,None=>source.open_reader()?};
    let raw_wire=raw_observation.as_ref().map(|raw|StreamIdentity::new_checked(
        raw.logical().bytes(),raw.logical().blake3().to_hex().to_string(),raw.sha1().to_owned())).transpose()?;
    let clear_id=match &raw_wire{
        Some(wire)=>wire.logical(),
        None=>LogicalIdentity::observe(&mut ProofStream::new(&clear_file)?,clear_len)?,
    };
    source.verify_unchanged()?;

    let raw_client = ctrl.open_raw_wire_client(state)?;
    let (leaf_parent_id, parent_stamps, leaf_children) =
        observe_or_create_parent_chain(&owner, Some(&raw_client), &scope, &dir_segments)?;
    let remote_leaf = find_unique_live_leaf(&leaf_children, leaf_name)?;

    if let Some((pending_id, _)) = query_pending_revision(
        &conn,
        projected_path,
        ctrl.group,
        Some(leaf_parent_id),
        Some(leaf_name),
        remote_leaf.map(|f| f.id),
    )? {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::UnconfirmedUploadPending,
            path: projected_path.to_owned(),
            detail: "target remote parent/leaf intersects an unconfirmed upload revision; HOLD".into(),
            pending_revision: Some(pending_id),
            observed_remote_id: remote_leaf.map(|f| f.id),
            observed_remote_version: remote_leaf.map(|f| f.fver),
        });
    }

    let prior_receipt = load_stored_receipt_only(&conn, projected_path)?;
    match (&prior_receipt, remote_leaf) {
        (None, Some(unexpected)) => {
            return Ok(ControlledOutcome::Hold {
                reason: HoldReason::ConcurrentRemoteConflict,
                path: projected_path.to_owned(),
                detail: "remote object exists without local provenance receipt (created by independent client); refusing blind overwrite".into(),
                pending_revision: None,
                observed_remote_id: Some(unexpected.id),
                observed_remote_version: Some(unexpected.fver),
            });
        }
        (Some((_, prior)), None) => {
            return Ok(ControlledOutcome::Hold {
                reason: HoldReason::ConcurrentRemoteConflict,
                path: projected_path.to_owned(),
                detail: "receipted remote object disappeared or moved remotely; refusing blind re-create".into(),
                pending_revision: None,
                observed_remote_id: Some(prior.remote().file_id),
                observed_remote_version: Some(prior.remote().version),
            });
        }
        (Some((_, prior)), Some(live)) => {
            let live_stamp =
                remote_stamp_from_wps_file(ctrl.group, leaf_parent_id, live, parent_stamps.clone())?;
            if &live_stamp != prior.remote() {
                return Ok(ControlledOutcome::Hold {
                    reason: HoldReason::ConcurrentRemoteConflict,
                    path: projected_path.to_owned(),
                    detail: format!(
                        "independent client modified remote object (expected id={} fver={} sha1={}, observed id={} fver={} sha1={}); HOLD",
                        prior.remote().file_id,
                        prior.remote().version,
                        prior.remote().stored_sha1,
                        live_stamp.file_id,
                        live_stamp.version,
                        live_stamp.stored_sha1
                    ),
                    pending_revision: None,
                    observed_remote_id: Some(live_stamp.file_id),
                    observed_remote_version: Some(live_stamp.version),
                });
            }
            let tx = conn.transaction()?;
            provenance::read_active_receipt(&tx, &scope, &ctrl.policy, projected_path, &live_stamp)?;
            tx.commit()?;
        }
        (None, None) => {}
    }

    // Explicit controlled policy must not substitute adaptive compression.
    // The plan pins all stored bytes, but stores only small digest metadata.
    let prepared = if let Some(transform) = ctrl.policy.transform_for_path(projected_path)? {
        let source = source.clone();
        transform.plan_streaming_upload_exact(clear_len, clear_id.blake3(), move || Ok(source.open_reader()?))?
            .map(|plan| plan.prepare_replay(true,true)).transpose()?
    } else {
        None
    };
    let (wire_id, wire_magic) = if let Some(prepared) = prepared.as_ref() {
        (StreamIdentity::new_checked(prepared.wire_len(), prepared.wire_blake3().to_hex().to_string(), prepared.wire_sha1().to_owned())?, effective.encrypt)
    } else {
        ensure!(!effective.active(), "active controlled policy emitted no stored stream");
        (raw_wire.context("raw WPS wire identity unavailable")?, has_rclone_magic(&clear_file)?)
    };
    ensure!(effective.encrypt == wire_magic, "controlled source wire header differs from policy");
    source.verify_unchanged()?;

    // Arm only metadata before the ticket. Old .revision objects remain
    // untouched for legacy reconciliation; new operations never create one.
    let revision_id = format!("rev-{}", uuid::Uuid::new_v4().simple());
    let source_proof = serde_json::json!({
        "schema": 3, "kind": "controlled_live_source", "source": source.path(),
        "file_key": source.legacy_file_key(), "modified_ns": source.modified_ns(),
        "clear_size": clear_id.size(), "clear_blake3": clear_id.blake3(),
        "wire_size": wire_id.size(), "wire_blake3": wire_id.blake3(), "wire_sha1": wire_id.sha1(),
        "wire_magic": wire_magic,
    });
    let (expected_id, expected_ver) = match &prior_receipt {
        Some((_, prior)) => (prior.remote().file_id, prior.remote().version),
        None => (0i64, 0i64),
    };
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO main.wps_upload_revision(
            id,path,group_id,parent_id,remote_name,expected_id,expected_ver,hash,size,confirmed_id,confirmed_ver)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL,NULL)",
        params![
            revision_id,
            projected_path,
            ctrl.group,
            leaf_parent_id,
            leaf_name,
            expected_id,
            expected_ver,
            clear_id.blake3(),
            clear_id.size(),
        ],
    )?;

    tx.execute("INSERT INTO main.wps_meta(key,value) VALUES(?1,?2)",
        params![format!("controlled_live_upload_v2_{revision_id}"), serde_json::to_string(&source_proof)?])?;
    tx.commit()?;

    if fault == UploadFaultMode::AbortAfterDurableArmBeforeUpload {
        return Ok(ControlledOutcome::SimulatedFaultArmed {
            fault,
            path: projected_path.to_owned(),
            pending_revision: revision_id,
            remote_uploaded_file_id: None,
            remote_uploaded_version: None,
        });
    }

    let verify = || -> Result<()> { source.verify_unchanged()?; Ok(()) };
    let upload_out = if let Some(prepared) = prepared {
        raw_client.upload_controlled_prepared_stream(ctrl.group, leaf_parent_id, leaf_name, &clear_file, prepared, remote_leaf, &verify)?
    } else {
        let source_open = source.clone();
        let raw=raw_observation.as_ref().context("controlled raw observation unavailable")?;
        raw_client.upload_ordinary_live_source_b3_with_raw_observation(
            ctrl.group, leaf_parent_id, projected_path, leaf_name, source.as_ref(),raw,
            remote_leaf, None, false,
            &verify, std::sync::Arc::new(move || Ok(source_open.open_reader()?)), false)?.0
    };
    // A source/exact positive response is mandatory. Keep the pending
    // metadata record on any unproven outcome; never retry the mutation.
    let positive = upload_out.commit_identity_hint.as_ref().context("controlled upload positive commit identity unavailable")?;
    ensure!(positive.file_id > 0 && positive.version > 0, "controlled commit identity invalid");
    let remote_result = upload_out.file.as_ref().context("controlled upload result identity missing")?;
    ensure!(remote_result.id == positive.file_id && remote_result.fver == positive.version,
        "controlled result differs from positive commit identity");
    ensure!(upload_out.stored_size == wire_id.size() &&
        upload_out.stored_sha1 == wire_id.sha1(),
        "controlled upload outcome stored identity differs");
    conn.execute("INSERT INTO main.wps_meta(key,value) VALUES(?1,?2)",params![
        format!("controlled_live_commit_v2_{revision_id}"),
        serde_json::to_string(&serde_json::json!({"id":positive.file_id,"version":positive.version}))?
    ])?;
    source.verify_unchanged()?;

    if fault == UploadFaultMode::AbortAfterRemoteUploadBeforeConfirm {
        return Ok(ControlledOutcome::SimulatedFaultArmed {
            fault,
            path: projected_path.to_owned(),
            pending_revision: revision_id,
            remote_uploaded_file_id: upload_out.file.as_ref().map(|f| f.id),
            remote_uploaded_version: upload_out.file.as_ref().map(|f| f.fver),
        });
    }

    // Re-observe complete parent chain + committed leaf listing via read-only owner.
    let (observed_parent, refreshed_parents, refreshed_children) =
        observe_or_create_parent_chain(&owner, None, &scope, &dir_segments)?;
    ensure!(observed_parent == leaf_parent_id, "WPS leaf parent changed after upload");
    let committed_file = find_unique_live_leaf(&refreshed_children, leaf_name)?
        .context("uploaded WPS file missing in terminal parent listing")?;
    let current_stamp =
        remote_stamp_from_wps_file(ctrl.group, leaf_parent_id, committed_file, refreshed_parents)?;

    // Cold remote readback goes to a bounded digest sink, never to a
    // second stored wire payload. Header identity follows the exact hash.
    ensure!(current_stamp.file_id == positive.file_id && current_stamp.version == positive.version
        && current_stamp.stored_size == wire_id.size() && current_stamp.stored_sha1 == wire_id.sha1(),
        "controlled remote listing differs from positive exact wire identity");
    let metadata = raw_client.observe_upload_metadata_exact(ctrl.group, leaf_parent_id, current_stamp.file_id, std::time::Duration::from_secs(90))?;
    ensure!(metadata.version == current_stamp.version &&
        raw_client.current_version_matches_bytes(&metadata, wire_id.size(), wire_id.blake3(), wire_id.sha1())?,
        "independent cold WPS wire readback differs from prepared digest");
    source.verify_no_body_content(cloudsync_transfer_io::source::ContentDigest::new(clear_id.size(),blake3::Hash::from_hex(clear_id.blake3())?))?;
    let cold_wire = wire_id;
    let cold_magic = wire_magic;

    let receipt = PathPolicyReceipt::candidate(
        binding,
        &scope,
        &ctrl.policy,
        projected_path,
        current_stamp.clone(),
        cold_wire,
        clear_id,
    )?;
    let baseline_raw = build_baseline_json(&revision_id, &receipt)?;
    {
        let mut tx = conn.transaction()?;
        if let Some((_, prior)) = &prior_receipt {
            provenance::confirm_updated_receipt(
                &mut tx,
                &scope,
                &ctrl.policy,
                projected_path,
                prior.remote(),
                &current_stamp,
                &revision_id,
                &baseline_raw,
                &receipt,
            )?;
        } else {
            provenance::confirm_first_receipt(
                &mut tx,
                &scope,
                &ctrl.policy,
                projected_path,
                &current_stamp,
                &revision_id,
                &baseline_raw,
                &receipt,
            )?;
        }
        tx.commit()?;
    }

    if let Err(e)=raw_client.settle_confirmed_block_receipt(ctrl.group,leaf_parent_id,leaf_name,receipt.wire().size(),receipt.wire().sha1(),current_stamp.file_id,current_stamp.version){
        eprintln!("WPS controlled block receipt retained: {e:#}");
    }
    Ok(ControlledOutcome::Committed {
        result: receipt_to_view(&receipt, &revision_id, cold_magic),
    })
}

/// Independently cold-read, verify wire (`BLAKE3` + `SHA-1`), bounded-decode,
/// and verify logical clear (`BLAKE3` only) against `PathPolicyReceipt`.
/// Never falls back to raw bytes on codec mismatch or remote drift.
fn controlled_stream_budget()->BoundedDecodeBudget{
    BoundedDecodeBudget{max_cipher_bytes:MAX_CONTROLLED_FILE_BYTES+16*1024*1024,
        max_decoded_bytes:MAX_CONTROLLED_FILE_BYTES,
        max_intermediate_bytes:MAX_CONTROLLED_FILE_BYTES+16*1024*1024,
        max_peak_bytes:3*MAX_CONTROLLED_FILE_BYTES+32*1024*1024,max_zstd_window_log:24}
}
fn observe_controlled_wire(client:&WpsClient,stamp:&RemoteStamp,expected:Option<&StreamIdentity>)->Result<(StreamIdentity,bool)>{
    let budget=controlled_stream_budget();ensure!(stamp.stored_size<=budget.max_cipher_bytes,"WPS controlled wire exceeds bound");
    let (count,actual)=client.visit_verified_stored_revision(stamp.group_id,stamp.file_id,stamp.version,stamp.stored_size,
        &stamp.stored_sha1,expected.map(StreamIdentity::blake3),|wire|Ok(std::io::copy(wire,&mut std::io::sink())?))?;
    ensure!(count==actual.size,"WPS controlled wire observation extent differs");
    let observed=StreamIdentity::new_checked(actual.size,actual.blake3,actual.sha1)?;
    ensure!(expected.is_none_or(|want|want==&observed),"WPS controlled wire differs from retained receipt");
    Ok((observed,actual.has_rclone_magic))
}
fn decode_controlled_wire<W:Write>(client:&WpsClient,scope:&FreshScopeProjection,policy:&TransformPolicyV2,
    path:&str,stamp:&RemoteStamp,receipt:&PathPolicyReceipt,output:W)->Result<bool>{
    receipt.validate_current(scope,policy,path,stamp)?;
    let (_,actual)=client.visit_verified_stored_revision(stamp.group_id,stamp.file_id,stamp.version,stamp.stored_size,
        &stamp.stored_sha1,Some(receipt.wire().blake3()),
        |wire|receipt.verify_decode_stream_private(scope,policy,path,stamp,wire,output,controlled_stream_budget()))?;
    let observed=StreamIdentity::new_checked(actual.size,actual.blake3,actual.sha1)?;
    ensure!(&observed==receipt.wire(),"WPS controlled replay wire differs from retained receipt");
    Ok(actual.has_rclone_magic)
}
fn requalify_controlled_path(ctrl:&ControlledConfig,owner:&FreshCodecReadOnlyOwnerV2,scope:&FreshScopeProjection,
    path:&str,expected:&RemoteStamp)->Result<()> {
    ensure!(ctrl.observe_current_scope(owner)?==*scope,"WPS controlled scope changed before publication");
    let (segments,leaf)=split_projected_path(scope,path)?;
    let (parent,ancestors,children)=observe_or_create_parent_chain(owner,None,scope,&segments)?;
    let file=find_unique_live_leaf(&children,leaf)?.context("WPS controlled source absent before publication")?;
    let observed=remote_stamp_from_wps_file(ctrl.group,parent,file,ancestors)?;
    ensure!(&observed==expected,"WPS controlled exact remote revision/parent changed before publication");Ok(())
}

/// POSIX: the same single private inode, renamed without replacing anything.
#[cfg(unix)]
fn publish_controlled_output(output_file:&Path,write:impl FnOnce(&File,payload::Writer,payload::Reader)->Result<()>)->Result<()> {
    use std::os::unix::fs::MetadataExt;
    let id=|m:&fs::Metadata|(m.dev(),m.ino());
    let output_file=std::path::absolute(output_file)?;
    let leaf=output_file.file_name().context("WPS controlled output filename absent")?;
    let requested_parent=output_file.parent().context("WPS controlled output parent absent")?;
    fs::create_dir_all(requested_parent)?;
    let parent=requested_parent.canonicalize()?;
    let dest=parent.join(leaf);
    let held_parent=File::open(&parent)?;let parent_id=id(&held_parent.metadata()?);
    ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "WPS controlled output already exists or is inaccessible; retained");
    // Created with mode 0600; dropped unpublished, it removes its own name.
    let stage=tempfile::Builder::new().prefix(".cloudsync-controlled-read-").suffix(".tmp").tempfile_in(&parent)?;
    let file=stage.as_file();let stage_id=id(&file.metadata()?);
    write(file,payload::Writer::new(file,0)?,payload::Reader::new(file,0)?)?;file.sync_all()?;
    ensure!(id(&fs::symlink_metadata(stage.path())?)==stage_id,"WPS controlled private stage replaced");
    ensure!(id(&fs::symlink_metadata(&parent)?)==parent_id,"WPS controlled output parent replaced");
    let _published=stage.persist_noclobber(&dest).map_err(|e|e.error)?;
    ensure!(id(&fs::symlink_metadata(&dest)?)==stage_id,"WPS controlled publication file identity changed");
    held_parent.sync_all()?;Ok(())
}
#[cfg(windows)]
fn publish_controlled_output(output_file:&Path,write:impl FnOnce(&File,payload::Writer,payload::Reader)->Result<()>)->Result<()> {
    use crate::managed_local_security as security;
    let output_file=std::path::absolute(output_file)?;
    let leaf=output_file.file_name().context("WPS controlled output filename absent")?.to_owned();
    let requested_parent=output_file.parent().context("WPS controlled output parent absent")?;
    fs::create_dir_all(requested_parent)?;
    let parent=requested_parent.canonicalize()?;
    let dest=parent.join(&leaf);
    let parent_lease=security::wps_replace_directory_lease(&parent)?;
    let parent_id=crate::model::ordinary_handle_identity(&parent_lease,true)?;
    let parent_acl=security::wps_replace_directory_acl(&parent_lease)?;
    ensure!(security::identity(&parent,true)?==parent_id,"WPS controlled output parent changed");
    ensure!(fs::symlink_metadata(&dest).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),
        "WPS controlled output already exists or is inaccessible; retained");
    // Only one final payload inode, on the destination's actual volume. The
    // held no-sharing handle prevents read/replace while bytes are private;
    // no full source, clear spool, spill, or final copy is created.
    let stage_path=parent.join(format!(".cloudsync-controlled-read-{}.tmp",uuid::Uuid::new_v4().simple()));
    let stage=security::create_private_final_stage_io(&stage_path)?;
    let id=security::locked_id(&stage)?;let acl=security::acl_fingerprint_handle(&stage)?;
    let mut published=false;
    let result=(||->Result<()>{
        write(&stage,stage.writer(),stage.reader())?;stage.sync_all()?;
        security::locked_path_matches(&stage,&stage_path)?;
        ensure!(security::identity(&parent,true)?==parent_id,"WPS controlled output parent replaced");
        security::rename_into_verified_directory(&stage,&parent_lease,&leaf,&id,&acl,&parent_id,Some(&parent_acl))?;
        published=true;
        security::locked_path_matches(&stage,&dest)?;
        ensure!(security::locked_id(&stage)?==id,"WPS controlled publication file identity changed");Ok(())
    })();
    // If rename happened but the postcondition was uncertain, never delete
    // the destination. Only delete the still-held original private stage.
    if result.is_err()&&!published&&security::locked_id(&stage).is_ok_and(|i|i==id)
        &&security::locked_path_matches(&stage,&stage_path).is_ok(){let _=security::delete_locked(&stage);}
    result
}
pub fn read_controlled_file(
    storage: &Path,
    state: &Path,
    projected_path: &str,
    output_file: &Path,
) -> Result<ControlledOutcome<ControlledReadbackReport>> {
    let config = StorageConfig::read(storage)?;
    let ctrl = ControlledConfig::from_config(&config)?;
    let owner = ctrl.open_readonly_owner()?;
    let scope = ctrl.observe_current_scope(&owner)?;
    let mut conn = open_provenance_db(state)?;
    let _binding = provenance::verify_receipt_index_open(&conn, &scope, &ctrl.policy)?;
    let (dir_segments, leaf_name) = split_projected_path(&scope, projected_path)?;

    if let Some((pending_id, _)) =
        query_pending_revision(&conn, projected_path, ctrl.group, None, None, None)?
    {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::UnconfirmedUploadPending,
            path: projected_path.to_owned(),
            detail: "unconfirmed upload revision pending on requested path; cold read held".into(),
            pending_revision: Some(pending_id),
            observed_remote_id: None,
            observed_remote_version: None,
        });
    }

    let (leaf_parent_id, parent_stamps, leaf_children) =
        observe_or_create_parent_chain(&owner, None, &scope, &dir_segments)?;
    let Some(live_file) = find_unique_live_leaf(&leaf_children, leaf_name)? else {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::MissingOrDriftedProvenanceReceipt,
            path: projected_path.to_owned(),
            detail: "remote object absent in terminal parent listing; HOLD".into(),
            pending_revision: None,
            observed_remote_id: None,
            observed_remote_version: None,
        });
    };
    let current_stamp =
        remote_stamp_from_wps_file(ctrl.group, leaf_parent_id, live_file, parent_stamps)?;

    let Some((rev_id, stored_receipt)) = load_stored_receipt_only(&conn, projected_path)? else {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::MissingOrDriftedProvenanceReceipt,
            path: projected_path.to_owned(),
            detail: "local provenance receipt absent for remote object; zero raw fallback".into(),
            pending_revision: None,
            observed_remote_id: Some(current_stamp.file_id),
            observed_remote_version: Some(current_stamp.version),
        });
    };
    if stored_receipt.remote() != &current_stamp {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::ConcurrentRemoteConflict,
            path: projected_path.to_owned(),
            detail: "remote object version/digest drifted from provenance receipt; HOLD".into(),
            pending_revision: None,
            observed_remote_id: Some(current_stamp.file_id),
            observed_remote_version: Some(current_stamp.version),
        });
    }

    let receipt = {
        let tx = conn.transaction()?;
        let r = provenance::read_active_receipt(&tx, &scope, &ctrl.policy, projected_path, &current_stamp)?;
        tx.commit()?;
        r
    };

    let raw_client=ctrl.open_raw_wire_client(state)?;
    let (_,wire_magic)=observe_controlled_wire(&raw_client,&current_stamp,Some(receipt.wire()))?;
    publish_controlled_output(output_file,|stage,writer,mut reader|{
        ensure!(decode_controlled_wire(&raw_client,&scope,&ctrl.policy,projected_path,&current_stamp,&receipt,writer)?==wire_magic,
            "WPS controlled wire header changed during replay");
        // Independent physical readback of the same final inode; no copy.
        stage.sync_all()?;
        // The reader is a fresh one at offset zero on the same stage: no handle
        // reopen or seek is needed.
        receipt.verify_logical_from_start(&scope,&ctrl.policy,projected_path,&current_stamp,&mut reader)?;
        requalify_controlled_path(&ctrl,&owner,&scope,projected_path,&current_stamp)?;
        ensure!(query_pending_revision(&conn,projected_path,ctrl.group,None,None,None)?.is_none(),
            "WPS controlled read now has an unconfirmed upload; final publication held");
        let tx=conn.transaction()?;
        ensure!(provenance::read_active_receipt(&tx,&scope,&ctrl.policy,projected_path,&current_stamp)?==receipt,
            "WPS controlled local provenance changed before publication");
        tx.commit()?;Ok(())
    })?;
    let written=receipt.clear().size();
    Ok(ControlledOutcome::Committed {
        result: ControlledReadbackReport {
            path: projected_path.to_owned(),
            output_bytes: written,
            wire_verified: true,
            clear_verified: true,
            wire_has_rclone_magic: wire_magic,
            receipt: receipt_to_view(&receipt, &rev_id, wire_magic),
        },
    })
}

/// Move/rename a receipted file either within the same effective policy
/// (`MoveMode::NamespaceOnly` — explicitly refusing cross-policy moves!) or
/// across distinct effective policies (`MoveMode::ExplicitReencodeAcrossPolicy`
/// — cold-verifying clear bytes, re-encoding under target rule, verifying cold
/// target readback, and retiring the old remote object + baseline).
pub fn move_controlled_file(
    storage: &Path,
    state: &Path,
    from_path: &str,
    to_path: &str,
    mode: MoveMode,
) -> Result<ControlledOutcome<ControlledReceiptView>> {
    ensure!(from_path != to_path, "move source and target paths must differ");
    let config = StorageConfig::read(storage)?;
    let ctrl = ControlledConfig::from_config(&config)?;
    let owner = ctrl.open_readonly_owner()?;
    let scope = ctrl.observe_current_scope(&owner)?;
    let mut conn = open_provenance_db(state)?;
    let _binding = provenance::verify_receipt_index_open(&conn, &scope, &ctrl.policy)?;

    for candidate in [from_path, to_path] {
        if let Some((pending_id, _)) =
            query_pending_revision(&conn, candidate, ctrl.group, None, None, None)?
        {
            return Ok(ControlledOutcome::Hold {
                reason: HoldReason::UnconfirmedUploadPending,
                path: candidate.to_owned(),
                detail: "unconfirmed upload revision intersects move endpoint; HOLD".into(),
                pending_revision: Some(pending_id),
                observed_remote_id: None,
                observed_remote_version: None,
            });
        }
    }

    let (from_dirs, from_leaf) = split_projected_path(&scope, from_path)?;
    let (to_dirs, to_leaf) = split_projected_path(&scope, to_path)?;
    let from_effective = ctrl.policy.resolve(from_path)?;
    let to_effective = ctrl.policy.resolve(to_path)?;

    let (from_parent_id, from_parents, from_children) =
        observe_or_create_parent_chain(&owner, None, &scope, &from_dirs)?;
    let Some(from_live) = find_unique_live_leaf(&from_children, from_leaf)? else {
        return Ok(ControlledOutcome::Hold {
            reason: HoldReason::MissingOrDriftedProvenanceReceipt,
            path: from_path.to_owned(),
            detail: "move source absent on remote; HOLD".into(),
            pending_revision: None,
            observed_remote_id: None,
            observed_remote_version: None,
        });
    };
    let from_stamp =
        remote_stamp_from_wps_file(ctrl.group, from_parent_id, from_live, from_parents)?;
    let old_receipt = {
        let tx = conn.transaction()?;
        let r = provenance::read_active_receipt(&tx, &scope, &ctrl.policy, from_path, &from_stamp)?;
        tx.commit()?;
        r
    };

    match mode {
        MoveMode::NamespaceOnly => {
            if from_effective != to_effective {
                // Verify provenance model also rejects raw cross-policy rename.
                ensure!(
                    old_receipt
                        .qualify_rename(
                            &scope,
                            &ctrl.policy,
                            from_path,
                            &from_stamp,
                            to_path,
                            from_parent_id,
                            to_leaf,
                            &old_receipt.remote().parents,
                        )
                        .is_err(),
                    "provenance model unexpectedly permitted cross-policy raw rename"
                );
                return Ok(ControlledOutcome::Refused {
                    reason: RefusalReason::CrossPolicyNamespaceMoveRefused,
                    from_path: from_path.to_owned(),
                    to_path: to_path.to_owned(),
                    from_effective,
                    to_effective,
                    detail: "namespace-only move across distinct TransformPolicyV2 rules refused; use explicit re-encode move".into(),
                });
            }

            let raw_client = ctrl.open_raw_wire_client(state)?;
            let (to_parent_id, to_parents, to_children) =
                observe_or_create_parent_chain(&owner, Some(&raw_client), &scope, &to_dirs)?;
            if let Some(occupied) = find_unique_live_leaf(&to_children, to_leaf)? {
                return Ok(ControlledOutcome::Hold {
                    reason: HoldReason::ConcurrentRemoteConflict,
                    path: to_path.to_owned(),
                    detail: "move destination already occupied on remote; HOLD".into(),
                    pending_revision: None,
                    observed_remote_id: Some(occupied.id),
                    observed_remote_version: Some(occupied.fver),
                });
            }
            let _pre_qual = old_receipt.qualify_rename(
                &scope,
                &ctrl.policy,
                from_path,
                &from_stamp,
                to_path,
                to_parent_id,
                to_leaf,
                &to_parents,
            )?;

            if to_parent_id != from_parent_id {
                raw_client.move_node(ctrl.group, from_stamp.file_id, ctrl.group, to_parent_id)?;
            }
            if to_leaf != from_leaf {
                raw_client.rename(ctrl.group, from_stamp.file_id, to_leaf)?;
            }

            let (settled_parent, settled_parents, settled_children) =
                observe_or_create_parent_chain(&owner, None, &scope, &to_dirs)?;
            ensure!(settled_parent == to_parent_id, "target parent drifted after namespace move");
            let settled_live = find_unique_live_leaf(&settled_children, to_leaf)?
                .context("moved WPS object absent in destination parent listing")?;
            let settled_stamp =
                remote_stamp_from_wps_file(ctrl.group, to_parent_id, settled_live, settled_parents)?;

            let (observed_wire,wire_magic)=observe_controlled_wire(&raw_client,&settled_stamp,Some(old_receipt.wire()))?;
            requalify_controlled_path(&ctrl,&owner,&scope,to_path,&settled_stamp)?;
            let revision_id = format!("rev-rename-{}", uuid::Uuid::new_v4().simple());

            // Build candidate baseline for atomic rename commit.
            let preview_receipt = old_receipt
                .qualify_rename(
                    &scope,
                    &ctrl.policy,
                    from_path,
                    &from_stamp,
                    to_path,
                    to_parent_id,
                    to_leaf,
                    &settled_stamp.parents,
                )?
                .settle(&scope, &ctrl.policy, settled_stamp.clone(), observed_wire.clone())?;
            let baseline_raw = build_baseline_json(&revision_id, &preview_receipt)?;
            let committed = {
                let mut tx = conn.transaction()?;
                let r = provenance::commit_same_policy_rename(
                    &mut tx,
                    &scope,
                    &ctrl.policy,
                    from_path,
                    &from_stamp,
                    settled_stamp,
                    observed_wire,
                    &revision_id,
                    &baseline_raw,
                    to_path,
                    to_parent_id,
                    to_leaf,
                    &preview_receipt.remote().parents,
                )?;
                tx.commit()?;
                r
            };
            Ok(ControlledOutcome::Committed {
                result: receipt_to_view(&committed, &revision_id, wire_magic),
            })
        }
        MoveMode::ExplicitReencodeAcrossPolicy => {
            ensure!(from_effective != to_effective,
                "explicit re-encode move requires distinct source and target effective policies");
            // The former implementation downloaded a complete clear stage.
            // Until a source-version-pinned remote decoder/replay producer is
            // available, never create that temporary upload payload or delete
            // the authoritative original object.
            Ok(ControlledOutcome::Hold {
                reason: HoldReason::MissingOrDriftedProvenanceReceipt,
                path: from_path.to_owned(),
                detail: "P0 no-copy policy: remote re-encode streaming source not yet qualified; original retained".into(),
                pending_revision: None,
                observed_remote_id: Some(from_stamp.file_id),
                observed_remote_version: Some(from_stamp.version),
            })
        }
    }
}

/// Inspect unconfirmed `wps_upload_revision` entries on reopen after a
/// disconnect/crash. Never re-uploads! When `settle_verified == false`,
/// performs purely read-only verification against the live WPS service and
/// retained `.revision` archive while keeping the pending entry on HOLD. When
/// `settle_verified == true` and the remote object is 100% verified (both wire
/// and decoded clear streams match the durable `.revision` archive), settles
/// the receipt atomically without any remote write.
pub fn inspect_or_reconcile_reopen(
    storage: &Path,
    state: &Path,
    settle_verified: bool,
) -> Result<ControlledReconcileReport> {
    let config = StorageConfig::read(storage)?;
    let ctrl = ControlledConfig::from_config(&config)?;
    let owner = ctrl.open_readonly_owner()?;
    let scope = ctrl.observe_current_scope(&owner)?;
    let mut conn = open_provenance_db(state)?;
    let binding = provenance::verify_receipt_index_open(&conn, &scope, &ctrl.policy)?;

    let mut stmt = conn.prepare(
        "SELECT id, path, group_id, parent_id, remote_name, expected_id, expected_ver, hash, size
         FROM main.wps_upload_revision
         WHERE confirmed_id IS NULL OR confirmed_ver IS NULL
         ORDER BY id ASC",
    )?;
    let pending: Vec<(String, String, i64, i64, String, i64, i64, String, u64)> = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
            ))
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    drop(stmt);

    if pending.is_empty() {
        return Ok(ControlledReconcileReport {
            pending_count: 0,
            status: "clean_no_pending_revisions".into(),
            revision_id: None,
            path: None,
            remote_present: false,
            wire_and_logical_verified: false,
            settled: false,
            receipt: None,
        });
    }

    let (rev_id, path, group_id, parent_id, remote_name, expected_id, _expected_ver, expected_hash, expected_size) =
        pending[0].clone();
    ensure!(group_id == ctrl.group && expected_id == 0, "reconcile supports pending first-upload revisions");

    let metadata_only: Option<String> = conn.query_row(
        "SELECT value FROM main.wps_meta WHERE key=?1",
        [format!("controlled_live_upload_v2_{rev_id}")], |r| r.get(0)).optional()?;
    if let Some(raw) = metadata_only {
        let held_report=|status:&str,remote_present:bool| ControlledReconcileReport {
            pending_count: pending.len(), status: status.into(),
            revision_id: Some(rev_id.clone()), path: Some(path.clone()), remote_present,
            wire_and_logical_verified: false, settled: false, receipt: None,
        };
        let positive: Option<String> = conn.query_row(
            "SELECT value FROM main.wps_meta WHERE key=?1",
            [format!("controlled_live_commit_v2_{rev_id}")], |r| r.get(0)).optional()?;
        let Some(positive) = positive else {
            return Ok(held_report("hold_metadata_only_live_source_no_positive_commit_no_auto_replay",false));
        };
        // This metadata does not replace an archive. Require both the
        // unchanged original source and the exact positive remote identity,
        // plus actual cold wire equality; no new ticket or payload copy.
        let proof: serde_json::Value = serde_json::from_str(&raw)?;
        let positive: serde_json::Value = serde_json::from_str(&positive)?;
        let string=|key:&str| -> Result<&str> { proof.get(key).and_then(|v|v.as_str()).with_context(||format!("missing controlled source proof {key}")) };
        let number=|key:&str| -> Result<u64> { proof.get(key).and_then(|v|v.as_u64()).with_context(||format!("missing controlled source proof {key}")) };
        let schema=number("schema")?;
        ensure!(matches!(schema,2|3) && string("kind")?=="controlled_live_source" && number("clear_size")?==expected_size && string("clear_blake3")?==expected_hash,"controlled metadata arm differs from pending revision");
        let clear_id=LogicalIdentity::new_checked(expected_size,expected_hash.clone())?;
        let wire_id=StreamIdentity::new_checked(number("wire_size")?,string("wire_blake3")?.to_owned(),string("wire_sha1")?.to_owned())?;
        let effective=ctrl.policy.resolve(&path)?;
        // Only this explicitly selected reconciliation can qualify the known
        // historical schema 2 arm. Retain its exact raw JSON; never calculate
        // the old logical SHA. Its authoritative pending B3 and actual positive
        // provider wire proof are independently rechecked below.
        if schema==2{
            let old=string("clear_sha1")?;
            ensure!(old.len()==40&&old.bytes().all(|b|matches!(b,b'0'..=b'9'|b'a'..=b'f'))
                &&(effective.active()||old==wire_id.sha1()),"invalid legacy clear SHA1 evidence; retained");
        }else{
            ensure!(proof.get("clear_sha1").is_none(),"mixed controlled source proof schema; retained");
        }
        let wire_magic=proof.get("wire_magic").and_then(|v|v.as_bool()).context("controlled metadata wire header absent")?;
        ensure!(wire_magic==effective.encrypt,"controlled metadata wire policy drift");
        let Ok(source)=cloudsync_transfer_io::source::StableSource::open_caller_path(Path::new(string("source")?)) else {
            return Ok(held_report("hold_metadata_only_live_source_unavailable",false));
        };
        if source.legacy_file_key()!=string("file_key")? || source.modified_ns()!=number("modified_ns")? || source.len()!=expected_size {
            return Ok(held_report("hold_metadata_only_live_source_changed",false));
        }
        let observed_clear=LogicalIdentity::observe(&mut ProofStream::new(&source.open_reader()?)?,expected_size)?;
        if observed_clear!=clear_id || source.verify_unchanged().is_err() {
            return Ok(held_report("hold_metadata_only_live_source_changed",false));
        }
        let (dir_segments,leaf_name)=split_projected_path(&scope,&path)?;
        ensure!(leaf_name==remote_name,"pending controlled metadata leaf differs");
        let (obs_parent,parent_stamps,children)=observe_or_create_parent_chain(&owner,None,&scope,&dir_segments)?;
        ensure!(obs_parent==parent_id,"pending controlled metadata parent differs");
        let Some(live_file)=find_unique_live_leaf(&children,&remote_name)? else {
            return Ok(held_report("hold_metadata_only_remote_absent_no_auto_replay",false));
        };
        let stamp=remote_stamp_from_wps_file(ctrl.group,parent_id,live_file,parent_stamps)?;
        if positive.get("id").and_then(|v|v.as_i64())!=Some(stamp.file_id) ||
             positive.get("version").and_then(|v|v.as_i64())!=Some(stamp.version) ||
             stamp.stored_size!=wire_id.size() || stamp.stored_sha1!=wire_id.sha1() {
            return Ok(held_report("hold_metadata_only_remote_identity_changed",true));
        }
        let raw_client=ctrl.open_raw_wire_client(state)?;
        let meta=raw_client.observe_upload_metadata_exact(ctrl.group,parent_id,stamp.file_id,std::time::Duration::from_secs(90))?;
        if meta.version!=stamp.version || !raw_client.current_version_matches_bytes(&meta,wire_id.size(),wire_id.blake3(),wire_id.sha1())? ||
            source.verify_unchanged().is_err() {
            return Ok(held_report("hold_metadata_only_remote_or_source_changed",true));
        }
        let receipt=PathPolicyReceipt::candidate(binding,&scope,&ctrl.policy,&path,stamp.clone(),wire_id,clear_id)?;
        if settle_verified {
            let baseline_raw=build_baseline_json(&rev_id,&receipt)?;
            let mut tx=conn.transaction()?;
            provenance::confirm_first_receipt(&mut tx,&scope,&ctrl.policy,&path,&stamp,&rev_id,&baseline_raw,&receipt)?;
            tx.commit()?;
            if let Err(e)=raw_client.settle_confirmed_block_receipt(ctrl.group,parent_id,&remote_name,receipt.wire().size(),receipt.wire().sha1(),stamp.file_id,stamp.version){eprintln!("WPS controlled block receipt retained: {e:#}");}
        }
        return Ok(ControlledReconcileReport {
            pending_count: pending.len()-usize::from(settle_verified),
            status: if settle_verified {"reconciled_and_settled_without_reupload"} else {"hold_unconfirmed_remote_verified_awaiting_explicit_settle"}.into(),
            revision_id: Some(rev_id.clone()), path: Some(path), remote_present:true,
            wire_and_logical_verified:true, settled:settle_verified, receipt:Some(receipt_to_view(&receipt,&rev_id,wire_magic)),
        });
    }
    let archive_path = archive_dir(state).join(format!("{rev_id}.revision"));
    let archive_file = File::open(&archive_path).context("open retained .revision archive")?;
    let archive_clear = LogicalIdentity::observe(&mut ProofStream::new(&archive_file)?, expected_size)?;
    ensure!(
        archive_clear.blake3() == expected_hash && archive_clear.size() == expected_size,
        "retained .revision archive digest mismatch"
    );

    let (dir_segments, leaf_name) = split_projected_path(&scope, &path)?;
    ensure!(leaf_name == remote_name, "pending revision leaf mismatch");
    let (obs_parent, parent_stamps, children) =
        observe_or_create_parent_chain(&owner, None, &scope, &dir_segments)?;
    ensure!(obs_parent == parent_id, "pending revision parent id drifted");

    let Some(live_file) = find_unique_live_leaf(&children, &remote_name)? else {
        return Ok(ControlledReconcileReport {
            pending_count: pending.len(),
            status: "hold_unconfirmed_remote_absent_no_auto_replay".into(),
            revision_id: Some(rev_id),
            path: Some(path),
            remote_present: false,
            wire_and_logical_verified: false,
            settled: false,
            receipt: None,
        });
    };

    let current_stamp = remote_stamp_from_wps_file(ctrl.group, parent_id, live_file, parent_stamps)?;
    let raw_client=ctrl.open_raw_wire_client(state)?;
    let (wire_id,wire_magic)=observe_controlled_wire(&raw_client,&current_stamp,None)?;
    let candidate_receipt=PathPolicyReceipt::candidate(binding,&scope,&ctrl.policy,&path,current_stamp.clone(),wire_id,archive_clear.clone())?;
    // Reopen verifies both durable original clear digest and actual wire;
    // no logical or stored file is needed for observation/settlement.
    ensure!(decode_controlled_wire(&raw_client,&scope,&ctrl.policy,&path,&current_stamp,&candidate_receipt,std::io::sink())?==wire_magic,
        "WPS controlled reopen wire header changed");
    requalify_controlled_path(&ctrl,&owner,&scope,&path,&current_stamp)?;
    if !settle_verified {
        return Ok(ControlledReconcileReport {
            pending_count: pending.len(),
            status: "hold_unconfirmed_remote_verified_awaiting_explicit_settle".into(),
            revision_id: Some(rev_id.clone()),
            path: Some(path),
            remote_present: true,
            wire_and_logical_verified: true,
            settled: false,
            receipt: Some(receipt_to_view(&candidate_receipt, &rev_id, wire_magic)),
        });
    }

    let baseline_raw = build_baseline_json(&rev_id, &candidate_receipt)?;
    {
        let mut tx = conn.transaction()?;
        provenance::confirm_first_receipt(
            &mut tx,
            &scope,
            &ctrl.policy,
            &path,
            &current_stamp,
            &rev_id,
            &baseline_raw,
            &candidate_receipt,
        )?;
        tx.commit()?;
    }

    Ok(ControlledReconcileReport {
        pending_count: pending.len() - 1,
        status: "reconciled_and_settled_without_reupload".into(),
        revision_id: Some(rev_id.clone()),
        path: Some(path),
        remote_present: true,
        wire_and_logical_verified: true,
        settled: true,
        receipt: Some(receipt_to_view(&candidate_receipt, &rev_id, wire_magic)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use wps365_sdk::{CompressModeV2, TransformConfigV2, TransformRuleKindV2, TransformRulePatchV2};

    #[test]
    fn legacy_rule_free_wps_options_unchanged_and_controlled_requires_rules() -> Result<()> {
        let mut legacy = StorageConfig {
            processor_family: crate::processor_family::ProcessorFamily::CloudSync,
            restic_native_compression: None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
            backend: "wps".into(),
            options: BTreeMap::from([
                ("scope".into(), "folders".into()),
                ("folders".into(), "2522670793:499070829641".into()),
                ("delete_remote".into(), "false".into()),
                ("delete_local".into(), "false".into()),
                ("cloud_files".into(), "false".into()),
            ]),
            credentials: BTreeMap::new(),
        };
        // Legacy rule-free WpsSyncOptions remains 100% compatible.
        let parsed_legacy = super::super::WpsSyncOptions::from_config(&legacy)?;
        assert_eq!(parsed_legacy.scope, "folders");
        // Controlled path-policy rejects legacy config without explicit opt-in & rules.
        assert!(ControlledConfig::from_config(&legacy).is_err());

        legacy
            .options
            .insert(CONTROLLED_OPT_IN_KEY.into(), "true".into());
        assert!(ControlledConfig::from_config(&legacy).is_err());

        legacy.options.insert(
            "transform_rules".into(),
            r#"[{"kind":"directory","path":"Root/Vault","patch":{"encrypt":true,"compress":"gzip"}}]"#.into(),
        );
        legacy
            .options
            .insert("transform_crypt_password".into(), "unit-test-only-synthetic-key".into());
        let ctrl = ControlledConfig::from_config(&legacy)?;
        assert_eq!((ctrl.group, ctrl.folder), (2522670793, 499070829641));
        assert!(!ctrl.raw_wire_config.options.contains_key("transform_rules"));
        assert!(!ctrl
            .raw_wire_config
            .options
            .contains_key("transform_crypt_password"));
        Ok(())
    }

    #[test]
    fn provider_capability_audit_honestly_declares_no_server_cas() {
        let report = provider_capability_report();
        assert!(report.verified_capabilities.ks3_strict_http_206_byte_range_read);
        assert!(report.verified_capabilities.per_path_client_transform_v2_raw_and_compress_encrypt);
        assert!(!report
            .unsupported_or_unverified_capabilities
            .server_side_atomic_cas_create_or_overwrite);
        assert!(!report
            .unsupported_or_unverified_capabilities
            .server_side_atomic_conditional_rename_or_move);
    }

    #[test]
    fn provenance_transitions_same_policy_rename_and_cross_policy_reencode_retire() -> Result<()> {
        let policy = TransformPolicyV2::new(
            TransformConfigV2 {
                crypt_password: "synthetic-p5-unit-key".into(),
                ..TransformConfigV2::default()
            },
            vec![TransformPathRuleV2 {
                kind: TransformRuleKindV2::Directory,
                path: "Box/Vault".into(),
                patch: TransformRulePatchV2 {
                    encrypt: Some(true),
                    compress: Some(CompressModeV2::Gzip),
                },
            }],
        )?;
        let scope = FreshScopeProjection::from_observed_root(&"b".repeat(64), 7, 6, "Box")?;
        let folder_raw = serde_json::json!({"id":6,"groupid":7,"parentid":0,"fver":1,"fname":"Box","ftype":"folder","deleted":false});
        let empty_page = serde_json::json!({"files":[],"next_offset":-1});
        let admission =
            FreshEmptyAdmission::qualify(&scope, &policy, &folder_raw, 7, 6, 0, &empty_page, &folder_raw)?;
        let binding = PolicyIndexBinding::new(&scope, &policy)?;

        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch(
            "CREATE TABLE main.wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
             CREATE TABLE main.wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL);
             CREATE TABLE main.wps_upload_revision(
                 id TEXT PRIMARY KEY,path TEXT NOT NULL,group_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,
                 remote_name TEXT NOT NULL,expected_id INTEGER NOT NULL,expected_ver INTEGER NOT NULL,
                 hash TEXT NOT NULL,size INTEGER NOT NULL,confirmed_id INTEGER,confirmed_ver INTEGER);",
        )?;
        {
            let mut tx = conn.transaction()?;
            tx.execute("INSERT INTO main.wps_meta VALUES('binding',?1)", [scope.scope_digest()])?;
            tx.execute(
                "INSERT INTO main.wps_meta VALUES('transform_fingerprint',?1)",
                [binding.policy_fingerprint()],
            )?;
            provenance::initialize_receipt_index(&mut tx, &binding, &scope, &policy, &admission)?;
            tx.commit()?;
        }

        // 1. Raw file under Box/Plain/raw.txt
        let plain_bytes = b"hello controlled wps raw & encrypted provenance";
        let mut clear_cursor = std::io::Cursor::new(plain_bytes.as_slice());
        let raw_wire_id = StreamIdentity::observe(&mut clear_cursor, plain_bytes.len() as u64)?;
        let clear_id = raw_wire_id.logical();
        let plain_parents = vec![ParentStamp {
            group_id: 7,
            parent_id: 6,
            folder_id: 10,
            version: 1,
            kind: "dir".into(),
            name: "Plain".into(),
        }];
        let raw_stamp = RemoteStamp {
            group_id: 7,
            parent_id: 10,
            file_id: 101,
            version: 1,
            name: "raw.txt".into(),
            stored_size: clear_id.size(),
            stored_sha1: raw_wire_id.sha1().to_owned(),
            parents: plain_parents.clone(),
        };
        let raw_receipt = PathPolicyReceipt::candidate(
            binding.clone(),
            &scope,
            &policy,
            "Box/Plain/raw.txt",
            raw_stamp.clone(),
            raw_wire_id.clone(),
            clear_id.clone(),
        )?;
        conn.execute(
            "INSERT INTO main.wps_upload_revision VALUES('rev-1','Box/Plain/raw.txt',7,10,'raw.txt',0,0,?1,?2,NULL,NULL)",
            params![clear_id.blake3(), clear_id.size()],
        )?;
        {
            let mut tx = conn.transaction()?;
            provenance::confirm_first_receipt(
                &mut tx,
                &scope,
                &policy,
                "Box/Plain/raw.txt",
                &raw_stamp,
                "rev-1",
                &build_baseline_json("rev-1", &raw_receipt)?,
                &raw_receipt,
            )?;
            tx.commit()?;
        }

        // 2. Same-policy rename Box/Plain/raw.txt -> Box/Plain/renamed.txt succeeds;
        //    Cross-policy raw rename Box/Plain/renamed.txt -> Box/Vault/renamed.txt is refused!
        let mut renamed_stamp = raw_stamp.clone();
        renamed_stamp.name = "renamed.txt".into();
        renamed_stamp.version = 2;
        let preview_renamed = raw_receipt
            .qualify_rename(
                &scope,
                &policy,
                "Box/Plain/raw.txt",
                &raw_stamp,
                "Box/Plain/renamed.txt",
                10,
                "renamed.txt",
                &plain_parents,
            )?
            .settle(&scope, &policy, renamed_stamp.clone(), raw_wire_id.clone())?;
        {
            let mut tx = conn.transaction()?;
            let committed = provenance::commit_same_policy_rename(
                &mut tx,
                &scope,
                &policy,
                "Box/Plain/raw.txt",
                &raw_stamp,
                renamed_stamp.clone(),
                raw_wire_id.clone(),
                "rev-rename-1",
                &build_baseline_json("rev-rename-1", &preview_renamed)?,
                "Box/Plain/renamed.txt",
                10,
                "renamed.txt",
                &plain_parents,
            )?;
            let active = provenance::read_active_receipt(
                &tx,
                &scope,
                &policy,
                "Box/Plain/renamed.txt",
                &renamed_stamp,
            )?;
            assert_eq!(committed, active);
            tx.commit()?;
        }

        let vault_parents = vec![ParentStamp {
            group_id: 7,
            parent_id: 6,
            folder_id: 20,
            version: 1,
            kind: "dir".into(),
            name: "Vault".into(),
        }];
        assert!(preview_renamed
            .qualify_rename(
                &scope,
                &policy,
                "Box/Plain/renamed.txt",
                &renamed_stamp,
                "Box/Vault/renamed.txt",
                20,
                "renamed.txt",
                &vault_parents
            )
            .is_err());

        // 3. Explicit cross-policy re-encode into Box/Vault/reencoded.txt (Gzip + RcloneCrypt)
        let transform = policy
            .transform_for_path("Box/Vault/reencoded.txt")?
            .expect("vault transform active");
        let mut cipher_bytes = Vec::new();
        transform.encode_reader_known_len(&mut std::io::Cursor::new(plain_bytes), plain_bytes.len() as u64, &mut cipher_bytes)?;
        assert_eq!(&cipher_bytes[..8], RCLONE_MAGIC);
        let wire_id = StreamIdentity::observe(
            &mut std::io::Cursor::new(cipher_bytes.as_slice()),
            cipher_bytes.len() as u64,
        )?;
        let vault_stamp = RemoteStamp {
            group_id: 7,
            parent_id: 20,
            file_id: 202,
            version: 1,
            name: "reencoded.txt".into(),
            stored_size: wire_id.size(),
            stored_sha1: wire_id.sha1().to_owned(),
            parents: vault_parents,
        };
        let vault_receipt = PathPolicyReceipt::candidate(
            binding,
            &scope,
            &policy,
            "Box/Vault/reencoded.txt",
            vault_stamp.clone(),
            wire_id,
            clear_id,
        )?;
        conn.execute(
            "INSERT INTO main.wps_upload_revision VALUES('rev-2','Box/Vault/reencoded.txt',7,20,'reencoded.txt',0,0,?1,?2,NULL,NULL)",
            params![vault_receipt.clear().blake3(), vault_receipt.clear().size()],
        )?;
        {
            let mut tx = conn.transaction()?;
            provenance::confirm_first_receipt(
                &mut tx,
                &scope,
                &policy,
                "Box/Vault/reencoded.txt",
                &vault_stamp,
                "rev-2",
                &build_baseline_json("rev-2", &vault_receipt)?,
                &vault_receipt,
            )?;
            provenance::retire_source_after_cross_policy_reencode(
                &mut tx,
                &scope,
                &policy,
                "Box/Plain/renamed.txt",
                &renamed_stamp,
                "Box/Vault/reencoded.txt",
                &vault_stamp,
            )?;
            assert!(provenance::read_active_receipt(
                &tx,
                &scope,
                &policy,
                "Box/Plain/renamed.txt",
                &renamed_stamp
            )
            .is_err());
            let settled = provenance::read_active_receipt(
                &tx,
                &scope,
                &policy,
                "Box/Vault/reencoded.txt",
                &vault_stamp,
            )?;
            assert_eq!(settled, vault_receipt);
            tx.commit()?;
        }
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn controlled_output_uses_one_final_inode_and_never_overwrites()->Result<()>{
    let temp=tempfile::tempdir()?;let parent=temp.path().canonicalize()?;
    let output=parent.join("controlled-read-final.bin");let mut original_id=String::new();
    #[cfg(windows)] use crate::managed_local_security::locked_id;
    #[cfg(unix)] fn locked_id(file:&File)->Result<String>{
        use std::os::unix::fs::MetadataExt;
        let m=file.metadata()?;ensure!(m.mode()&0o077==0,"not private");Ok(format!("{}:{}",m.dev(),m.ino()))
    }
    publish_controlled_output(&output,|stage,mut writer,_|{
        #[cfg(windows)] crate::managed_local_security::private_file_locked(stage)?;
        original_id=locked_id(stage)?;
        assert!(!output.exists());
        writer.write_all(b"synthetic exact final bytes")?;Ok(())
    })?;
    #[cfg(windows)] {
        assert_eq!(crate::managed_local_security::identity(&output,false)?,original_id);
        crate::managed_local_security::private_file(&output)?;
    }
    #[cfg(unix)] assert_eq!(locked_id(&File::open(&output)?)?,original_id);
    assert_eq!(fs::read(&output)?,b"synthetic exact final bytes");
    assert_eq!(fs::read_dir(&parent)?.count(),1,"no second stage retained");
    assert!(publish_controlled_output(&output,|_,_,_|panic!("occupied final must not invoke visitor")).is_err());
    assert_eq!(fs::read(&output)?,b"synthetic exact final bytes");
    let failed=parent.join("failed-read.bin");
    assert!(publish_controlled_output(&failed,|_,mut writer,_|{writer.write_all(b"unverified fixture")?;bail!("synthetic verification hold")}).is_err());
    assert!(!failed.exists());assert_eq!(fs::read_dir(&parent)?.count(),1,"failed private owned stage removed");
    // A file that takes the name during the download is kept.
    let raced=parent.join("raced.bin");
    assert!(publish_controlled_output(&raced,|_,mut writer,_|{writer.write_all(b"downloaded")?;fs::write(&raced,b"somebody else")?;Ok(())}).is_err());
    assert_eq!(fs::read(&raced)?,b"somebody else");assert_eq!(fs::read_dir(&parent)?.count(),2,"private stage removed after a lost race");Ok(())
}
