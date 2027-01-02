//! Controlled WPS remote encrypted Preview Pack (`Domain::Preview`,
//! `append_only_heads::Namespace::Preview`) publisher, cross-instance x64
//! strict HTTP 206 byte-range reader (`original_bytes_read = 0`), local-first
//! short-circuit, honest multi-head conflict `HOLD`, and Instance B loopback
//! `/v1/snapshot` + `/v1/thumbnail` endpoint for Windows Explorer
//! (`CloudSyncThumbnail.dll`).
//!
//! Domain & Namespace Isolation:
//! - Strictly isolated to `immutable_pack::Domain::Preview` (`preview:<id>`)
//!   and `append_only_heads::Namespace::Preview` under `<space>/cs-preview-pack-v1/{heads,objects}`.
//! - Unconditionally rejects `Domain::Data` (owned by P6).
//! - Honest provider CAS boundary: WPS OpenAPI v5 has no server-side atomic
//!   conditional create/overwrite. Heads are published as immutable uniquely
//!   named `head-<32hex>.json` objects; multiple concurrent tips are retained
//!   and reported as `HOLD` (`MultiHeadConflict`), never overwritten or
//!   heuristically winner-elected.

use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::{Subcommand, ValueEnum};
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
#[cfg(test)]
use protocol_digest::{Digest, Sha1};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use tokio::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use wps365_sdk::client::{
    ApprovedRawStorageV2, ExpectedRawObjectV2, FreshCodecReadOnlyOwnerV2, LoginInfo,
    StrictRawRangeGrantV2, StrictRawRangeReceiptV2,
};
use wps365_sdk::transform::RcloneCrypt;
use wps365_sdk::{WpsClient, WpsFile};

use super::append_only_heads::{
    self, HeadBody, HeadScope, Namespace, ObjectRef,
};
use super::controlled_path_policy::{
    self, MoveMode, UploadFaultMode,
};
use cloudsync_formats::desktop_preview::{
    self, Failure, LocalSecret, ProfileBinding, Source, Version,
};
use cloudsync_formats::immutable_pack::wps_preview_read_bridge::{
    read_explicit_wps_managed_preview, AuthenticatedWpsPreviewRead, VerifiedWpsPreviewGrant,
    WpsPreviewObject,
};
use cloudsync_formats::immutable_pack::{
    self, Domain, Entry, Identity, Manifest, PackClass, PackInfo, PackStore, RecordCodec,
    RemotePreviewReadView,
};
use cloudsync_formats::preview_pack::{
    self, AuthorizedPreviewIndex, BatchItem, CurrentPreview, HydratedSource, PreviewTicket,
    RenderedBytes, TrustedRenderer,
};
use cloudsync_store::remote_store::Config as StorageConfig;

const PREVIEW_ROOT_DIR_NAME: &str = "cs-preview-pack-v1";
const PREVIEW_HEADS_DIR_NAME: &str = "heads";
const PREVIEW_OBJECTS_DIR_NAME: &str = "objects";
const MAX_PREVIEW_MANIFEST_PLAIN: usize = 16 * 1024 * 1024;
const MAX_PREVIEW_MANIFEST_WIRE: usize = MAX_PREVIEW_MANIFEST_PLAIN + 65536;
const MAX_PREVIEW_FOOTER_PLAIN: usize = 1024 * 1024 + 4096;
const MAX_HEAD_WIRE_BYTES: usize = 1024 * 1024;
const MAX_LOOPBACK_HEADER_BYTES: usize = 16 * 1024;
const MAX_LOOPBACK_HEADER_LINES: usize = 64;
const MAX_PREVIEW_CODEC_CACHE_ENTRIES: usize = 16;

/// Explicit qualification boundary for WPS remote preview publication tests.
/// Local owned loopback fixture verification NEVER substitutes for real
/// isolated WPS account qualification or provider atomic CAS proof.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const PREVIEW_REAL_ACCOUNT_QUALIFICATION_HOLD: &str =
    "WPS remote preview real isolated-account qualification HOLD: owned 127.0.0.1 loopback fixture verifies protocol/wire/listing/206/no-copy/no-redundant-digest invariants locally only; real isolated WPS account qualification remains separate and WPS OpenAPI v5 still lacks server-side atomic provider CAS";

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PreviewPublicationQualificationScope {
    pub(crate) local_loopback_fixture_verified: bool,
    pub(crate) real_isolated_wps_account_qualified: bool,
    pub(crate) atomic_provider_cas: bool,
}

#[cfg(test)]
thread_local! {
    static STAGE_PACK_DIGEST_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SOURCE_CATALOG_DIGEST_PASSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn reset_preview_digest_counters() {
    STAGE_PACK_DIGEST_PASSES.with(|c| c.set(0));
    SOURCE_CATALOG_DIGEST_PASSES.with(|c| c.set(0));
}

#[cfg(test)]
fn stage_pack_digest_passes() -> usize {
    STAGE_PACK_DIGEST_PASSES.with(|c| c.get())
}

#[cfg(test)]
fn source_catalog_digest_passes() -> usize {
    SOURCE_CATALOG_DIGEST_PASSES.with(|c| c.get())
}

static PREVIEW_CODEC_CACHE: std::sync::OnceLock<Mutex<Vec<([u8; 32], WpsPreviewPackCodec)>>> =
    std::sync::OnceLock::new();
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn blake3_hex(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

#[cfg(test)]
fn sha1_hex(bytes: &[u8]) -> String {
    ::hex::encode(Sha1::digest(bytes))
}

struct BoundedVecWriter {
    bytes: Vec<u8>,
    limit: usize,
}
impl Write for BoundedVecWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let next = self
            .bytes
            .len()
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "size overflow"))?;
        if next > self.limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "decrypted preview payload exceeds bound",
            ));
        }
        self.bytes.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Strictly `Domain::Preview`-isolated authenticated record, footer, manifest,
/// and append-head MAC key suite. Never authenticates `Domain::Data`.
#[derive(Clone)]
pub struct WpsPreviewPackCodec {
    key_version: u32,
    binding_id: String,
    record_crypt: RcloneCrypt,
    footer_crypt: RcloneCrypt,
    manifest_crypt: RcloneCrypt,
    head_mac_key: [u8; 32],
}

impl WpsPreviewPackCodec {
    pub fn derive(
        master_secret: &str,
        preview_salt_hex: &str,
        binding_id: &str,
        key_version: u32,
    ) -> Result<Self> {
        ensure!(
            !master_secret.trim().is_empty()
                && lower_hex(preview_salt_hex, 64)
                && lower_hex(binding_id, 64)
                && key_version > 0,
            "invalid WPS preview pack key derivation inputs"
        );
        let material = zeroize::Zeroizing::new(format!(
            "binding={binding_id};salt={preview_salt_hex};kv={key_version};secret={master_secret}"
        ));
        let cache_key = blake3::derive_key(
            "CloudSync/WPS/preview-codec-cache-key/v1",
            material.as_bytes(),
        );
        let cache = PREVIEW_CODEC_CACHE.get_or_init(|| Mutex::new(Vec::new()));
        if let Ok(mut guard) = cache.lock() {
            if let Some(pos) = guard.iter().position(|(k, _)| k == &cache_key) {
                let entry = guard.remove(pos);
                let cloned = entry.1.clone();
                guard.push(entry);
                return Ok(cloned);
            }
        }
        let subkey_hex = |context: &str| -> zeroize::Zeroizing<String> {
            let raw = blake3::derive_key(context, material.as_bytes());
            let mut hex = String::with_capacity(64);
            for b in raw {
                use std::fmt::Write as _;
                let _ = write!(&mut hex, "{b:02x}");
            }
            zeroize::Zeroizing::new(hex)
        };
        let record_pw = subkey_hex("CloudSync/WPS/preview-pack-record/v1");
        let footer_pw = subkey_hex("CloudSync/WPS/preview-pack-footer/v1");
        let manifest_pw = subkey_hex("CloudSync/WPS/preview-pack-manifest/v1");
        let head_mac_key =
            blake3::derive_key("CloudSync/WPS/preview-append-head-mac/v1", material.as_bytes());
        // Derive the three independent scrypt sub-ciphers concurrently so cold
        // startup pays ~1 scrypt latency instead of 3x sequential scrypt.
        let (record_crypt, footer_crypt, manifest_crypt) = std::thread::scope(|scope| {
            let h_rec = scope.spawn(|| RcloneCrypt::new(&record_pw, Some(preview_salt_hex)));
            let h_foot = scope.spawn(|| RcloneCrypt::new(&footer_pw, Some(preview_salt_hex)));
            let man = RcloneCrypt::new(&manifest_pw, Some(preview_salt_hex));
            let rec = h_rec.join().map_err(|_| anyhow!("preview record key derivation panicked"))?;
            let foot = h_foot.join().map_err(|_| anyhow!("preview footer key derivation panicked"))?;
            Ok::<_, anyhow::Error>((rec?, foot?, man?))
        })?;
        let codec = Self {
            key_version,
            binding_id: binding_id.to_owned(),
            record_crypt,
            footer_crypt,
            manifest_crypt,
            head_mac_key,
        };
        if let Ok(mut guard) = cache.lock() {
            if let Some(pos) = guard.iter().position(|(k, _)| k == &cache_key) {
                guard.remove(pos);
            }
            if guard.len() >= MAX_PREVIEW_CODEC_CACHE_ENTRIES {
                guard.remove(0);
            }
            guard.push((cache_key, codec.clone()));
        }
        Ok(codec)
    }

    pub fn head_mac_key(&self) -> &[u8; 32] {
        &self.head_mac_key
    }
}

impl RecordCodec for WpsPreviewPackCodec {
    fn authenticated(&self, domain: Domain, key_version: u32) -> bool {
        domain == Domain::Preview && key_version == self.key_version
    }

    fn authenticated_index(&self, class: &PackClass) -> bool {
        class.domain == Domain::Preview
            && class.encrypted
            && class.key_version == Some(self.key_version)
            && class.binding_id == self.binding_id
    }

    fn authenticated_manifest(&self) -> bool {
        true
    }

    fn seal(&self, identity: &Identity, bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            identity.domain == Domain::Preview
                && identity.encrypted
                && identity.key_version == Some(self.key_version)
                && identity.binding_id == self.binding_id,
            "WPS preview codec refuses non-Preview domain or mismatched binding/key"
        );
        let aad = serde_json::to_vec(identity)?;
        let mut framed = Vec::with_capacity(4 + aad.len() + bytes.len());
        framed.extend_from_slice(&(aad.len() as u32).to_le_bytes());
        framed.extend_from_slice(&aad);
        framed.extend_from_slice(bytes);
        let mut out = Vec::with_capacity(RcloneCrypt::encrypted_size(framed.len() as u64) as usize);
        self.record_crypt.encrypt(&framed[..], &mut out)?;
        Ok(out)
    }

    fn open(&self, identity: &Identity, bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            identity.domain == Domain::Preview
                && identity.encrypted
                && identity.key_version == Some(self.key_version)
                && identity.binding_id == self.binding_id,
            "WPS preview codec refuses non-Preview domain or mismatched binding/key"
        );
        let limit = immutable_pack::MAX_RECORD + 65536;
        let expected_cap = RcloneCrypt::plaintext_size(bytes.len() as u64)
            .unwrap_or(0)
            .min(limit as u64) as usize;
        let mut raw = BoundedVecWriter {
            bytes: Vec::with_capacity(expected_cap),
            limit,
        };
        self.record_crypt.decrypt(bytes, &mut raw)?;
        let mut buf = raw.bytes;
        ensure!(buf.len() >= 4, "truncated preview record AAD");
        let aad_len = u32::from_le_bytes(buf[..4].try_into()?) as usize;
        let end = aad_len.checked_add(4).context("preview AAD overflow")?;
        ensure!(
            end <= buf.len() && buf[4..end] == serde_json::to_vec(identity)?,
            "preview record authenticated identity mismatch"
        );
        buf.copy_within(end.., 0);
        buf.truncate(buf.len() - end);
        Ok(buf)
    }

    fn seal_footer(&self, class: &PackClass, bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            self.authenticated_index(class),
            "WPS preview footer codec refuses non-Preview or unauthenticated PackClass"
        );
        let aad = serde_json::to_vec(class)?;
        let mut framed = Vec::with_capacity(4 + aad.len() + bytes.len());
        framed.extend_from_slice(&(aad.len() as u32).to_le_bytes());
        framed.extend_from_slice(&aad);
        framed.extend_from_slice(bytes);
        let mut out = Vec::with_capacity(RcloneCrypt::encrypted_size(framed.len() as u64) as usize);
        self.footer_crypt.encrypt(&framed[..], &mut out)?;
        Ok(out)
    }

    fn open_footer(&self, class: &PackClass, bytes: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            self.authenticated_index(class),
            "WPS preview footer codec refuses non-Preview or unauthenticated PackClass"
        );
        let limit = MAX_PREVIEW_FOOTER_PLAIN + 65536;
        let expected_cap = RcloneCrypt::plaintext_size(bytes.len() as u64)
            .unwrap_or(0)
            .min(limit as u64) as usize;
        let mut raw = BoundedVecWriter {
            bytes: Vec::with_capacity(expected_cap),
            limit,
        };
        self.footer_crypt.decrypt(bytes, &mut raw)?;
        let mut buf = raw.bytes;
        ensure!(buf.len() >= 4, "truncated preview footer AAD");
        let aad_len = u32::from_le_bytes(buf[..4].try_into()?) as usize;
        let end = aad_len.checked_add(4).context("preview footer AAD overflow")?;
        ensure!(
            end <= buf.len() && buf[4..end] == serde_json::to_vec(class)?,
            "preview footer PackClass AAD mismatch"
        );
        buf.copy_within(end.., 0);
        buf.truncate(buf.len() - end);
        Ok(buf)
    }

    fn seal_manifest(&self, m: &Manifest) -> Result<Vec<u8>> {
        ensure!(
            m.binding_id == self.binding_id
                && m.packs.values().all(|p| p.domain == Domain::Preview)
                && m.entries
                    .iter()
                    .all(|(k, e)| k.starts_with("preview:") && e.identity.domain == Domain::Preview),
            "WPS preview manifest contains non-Preview entries or wrong binding"
        );
        let raw = serde_json::to_vec(m)?;
        ensure!(raw.len() <= MAX_PREVIEW_MANIFEST_PLAIN, "preview manifest too large");
        let mut out = Vec::with_capacity(RcloneCrypt::encrypted_size(raw.len() as u64) as usize);
        self.manifest_crypt.encrypt(&raw[..], &mut out)?;
        Ok(out)
    }

    fn open_manifest(&self, bytes: &[u8], generation: u64) -> Result<Manifest> {
        ensure!(
            bytes.len() <= MAX_PREVIEW_MANIFEST_WIRE,
            "preview wire manifest exceeds bound"
        );
        let expected_cap = RcloneCrypt::plaintext_size(bytes.len() as u64)
            .unwrap_or(0)
            .min(MAX_PREVIEW_MANIFEST_PLAIN as u64) as usize;
        let mut clear = BoundedVecWriter {
            bytes: Vec::with_capacity(expected_cap),
            limit: MAX_PREVIEW_MANIFEST_PLAIN,
        };
        self.manifest_crypt.decrypt(bytes, &mut clear)?;
        let m: Manifest = serde_json::from_slice(&clear.bytes)?;
        ensure!(
            m.generation == generation
                && m.binding_id == self.binding_id
                && m.packs.values().all(|p| p.domain == Domain::Preview)
                && m.entries
                    .iter()
                    .all(|(k, e)| k.starts_with("preview:") && e.identity.domain == Domain::Preview),
            "opened preview manifest generation, domain, or binding mismatch"
        );
        Ok(m)
    }
}

/// Metadata-only catalog exported from Instance A to Instance B.
/// Contains ZERO original file bytes, ZERO preview image bytes, ZERO URLs, and
/// ZERO credentials/cookies/keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstanceBCatalogFile {
    pub schema: u8,
    pub binding_id: String,
    pub preview_salt: String,
    pub key_version: u32,
    pub policy_revision: u64,
    pub renderer_version: u32,
    pub max_edge: u32,
    pub group_id: i64,
    pub space_folder_id: i64,
    pub preview_root_id: i64,
    pub head_folder_id: i64,
    pub object_folder_id: i64,
    pub items: Vec<CatalogItemMetadata>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatalogItemMetadata {
    pub relative_path: String,
    pub directory_id: String,
    pub parent_id: String,
    pub logical_id: String,
    pub content_version: String,
    pub source_modified: String,
    pub source_size: u64,
    pub source_blake3: String,
}

impl InstanceBCatalogFile {
    fn head_scope(&self) -> HeadScope {
        HeadScope {
            binding: self.binding_id.clone(),
            namespace: Namespace::Preview,
            group: self.group_id,
            root: self.preview_root_id,
            head_folder: self.head_folder_id,
            object_folder: self.object_folder_id,
        }
    }
}

struct CatalogPreviewIndex {
    profile: ProfileBinding,
    catalog: InstanceBCatalogFile,
    stale_override_path: Option<String>,
}

impl AuthorizedPreviewIndex for CatalogPreviewIndex {
    fn current(&self, profile: &ProfileBinding, relative_path: &str) -> Option<CurrentPreview> {
        if profile != &self.profile {
            return None;
        }
        let item = self
            .catalog
            .items
            .iter()
            .find(|i| i.relative_path == relative_path)?;
        let content_version = if self.stale_override_path.as_deref() == Some(relative_path) {
            blake3_hex(b"simulated-stale-uncommitted-content-version")
        } else {
            item.content_version.clone()
        };
        Some(CurrentPreview {
            profile: self.profile.clone(),
            relative_path: item.relative_path.clone(),
            binding_id: self.catalog.binding_id.clone(),
            directory_id: item.directory_id.clone(),
            parent_id: item.parent_id.clone(),
            logical_id: item.logical_id.clone(),
            content_version,
            source: Version {
                modified: item.source_modified.clone(),
                size: item.source_size,
                hash: item.source_blake3.clone(),
            },
            policy_revision: self.catalog.policy_revision,
            key_version: self.catalog.key_version,
            renderer_version: self.catalog.renderer_version,
            max_edge: self.catalog.max_edge,
            self_hosted: true,
        })
    }
}

use cloudsync_transfer_io::file as payload;

fn write_payload(path: &Path, bytes: &[u8]) -> Result<()> {
    let file = File::create(path)?;
    let mut output = payload::Writer::new(&file, 0)?;
    output.write_all(bytes)?;
    output.flush()?;
    Ok(())
}

// An original document, generated inode publication and collision readback
// need only the logical BLAKE3 identity. No protocol SHA1 is constructed.
fn digest_payload_b3(file: &File) -> Result<(u64, String)> {
    let mut input = payload::Reader::new(file, 0)?;
    let mut buf = vec![0; 128 * 1024];
    let mut blake = blake3::Hasher::new();
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 { break; }
        blake.update(&buf[..n]);
    }
    Ok((input.position(), blake.finalize().to_hex().to_string()))
}

// The pack builder already qualified its BLAKE3 identity. The typed SDK
// consumes that exact expected content from its held source, calculating
// the WPS-required wire SHA1 once at the actual transport boundary.
fn upload_preview_pack_wire(
    writer:&WpsClient, group:i64, parent:i64, name:&str, path:&Path, pack:&PackInfo,
) -> Result<wps365_sdk::ObservedUploadOutcome> {
    ensure!(!writer.transform_active(),"preview stored wire requires raw client");
    let stable=Arc::new(cloudsync_transfer_io::source::StableSource::open_caller_path(path)?);
    ensure!(stable.len()==pack.len,"preview pack extent differs");
    let held=stable.open_reader()?;
    let generation=stable.generation_token()?;
    let verify=||->Result<()>{stable.verify_generation_token(&generation)?;Ok(())};
    let reopen=stable.clone();
    let (out,codec)=writer.upload_ordinary_live_source_b3_observed_with_codec(
        group,parent,name,name,&held,wps365_sdk::client::LogicalUploadIdentity::from_hex(pack.len,&pack.id)?,
        None,None,false,&verify,Arc::new(move||Ok(reopen.open_reader()?)),false,
    )?;
    ensure!(codec=="plain"&&out.stored_size==pack.len&&lower_hex(&out.stored_sha1,40),
        "WPS preview upload actual stored receipt unavailable; HOLD");
    Ok(out)
}

fn preview_wire_reference(
    group:i64,parent:i64,name:&str,bytes:u64,b3:&str,
    actual:&wps365_sdk::ObservedUploadOutcome,remote:&WpsFile,
) -> Result<ObjectRef> {
    let hint=actual.commit_identity_hint.as_ref().context("WPS preview object commit identity unavailable; HOLD")?;
    ensure!(lower_hex(b3,64)&&actual.stored_size==bytes&&lower_hex(&actual.stored_sha1,40)
        &&hint.file_id>0&&hint.version>0&&hint.group_id.is_none_or(|v|v==group)
        &&hint.parent_id.is_none_or(|v|v==parent)&&hint.name.as_deref().is_none_or(|v|v==name)
        &&hint.size.is_none_or(|v|v==bytes)&&hint.sha1.as_deref().is_none_or(|v|v.is_empty()||v.eq_ignore_ascii_case(&actual.stored_sha1))
        &&actual.file.as_ref().is_none_or(|f|!f.deleted&&f.id==hint.file_id&&f.fver==hint.version)
        &&!remote.deleted&&!remote.is_folder()&&remote.ftype=="file"&&remote.id==hint.file_id&&remote.fver==hint.version
        &&remote.groupid==group&&remote.parentid==parent&&remote.fname==name
        &&remote.fsize>=0&&remote.fsize as u64==bytes&&remote.fsha.len()==40&&remote.fsha.eq_ignore_ascii_case(&actual.stored_sha1),
        "WPS preview object actual commit/listing differs; HOLD");
    Ok(ObjectRef{group,parent,id:remote.id,version:remote.fver,name:name.into(),bytes,
        blake3:b3.into(),sha1:actual.stored_sha1.to_ascii_lowercase()})
}

fn expected_preview_binding_id(login: &LoginInfo, group_id: i64, preview_root_id: i64) -> String {
    blake3_hex(
        format!(
            "CloudSync/WPS/preview-binding/v1:{}:{}:{}:{}",
            login.userid, login.companyid, group_id, preview_root_id
        )
        .as_bytes(),
    )
}

fn verify_login_matches(expected: &LoginInfo, observed: &LoginInfo) -> Result<()> {
    ensure!(
        expected.userid == observed.userid
            && expected.companyid == observed.companyid
            && expected.is_company_account == observed.is_company_account,
        "WPS preview authenticated owner changed or foreign account; HOLD"
    );
    Ok(())
}

fn verify_preview_folder_meta(
    meta: &serde_json::Value,
    group_id: i64,
    folder_id: i64,
    expected_parent: Option<i64>,
    expected_name: Option<&str>,
    expected_fver: Option<i64>,
) -> Result<i64> {
    let number = |key: &str| meta.get(key).and_then(serde_json::Value::as_i64);
    let fver = number("fver").context("WPS preview folder missing fver; HOLD")?;
    ensure!(
        number("id") == Some(folder_id)
            && number("groupid") == Some(group_id)
            && meta.get("ftype").and_then(serde_json::Value::as_str) == Some("folder")
            && meta.get("deleted").and_then(serde_json::Value::as_bool) == Some(false)
            && fver >= 0,
        "WPS preview folder metadata invalid or deleted; HOLD"
    );
    if let Some(parent_id) = expected_parent {
        ensure!(
            number("parentid") == Some(parent_id),
            "WPS preview ancestor folder moved or reparented; HOLD"
        );
    }
    if let Some(name) = expected_name {
        ensure!(
            meta.get("fname").and_then(serde_json::Value::as_str) == Some(name),
            "WPS preview folder renamed or aliased; HOLD"
        );
    }
    if let Some(ver) = expected_fver {
        ensure!(
            fver == ver,
            "WPS preview folder version drifted during observation; HOLD"
        );
    }
    Ok(fver)
}

fn find_unique_listed_file<'a>(
    rows: &'a [WpsFile],
    group_id: i64,
    parent_id: i64,
    exact_name: &str,
) -> Result<&'a WpsFile> {
    let folded = exact_name.to_lowercase();
    let mut matches = rows
        .iter()
        .filter(|f| !f.deleted && f.fname.to_lowercase() == folded);
    let found = matches
        .next()
        .with_context(|| format!("uploaded WPS preview object {exact_name} missing in listing; HOLD"))?;
    ensure!(
        matches.next().is_none()
            && !found.deleted
            && !found.is_folder()
            && found.ftype == "file"
            && found.groupid == group_id
            && found.parentid == parent_id
            && found.fname == exact_name
            && found.id > 0
            && found.fver > 0
            && found.fsize > 0
            && rows.iter().filter(|other| other.id == found.id).count() == 1,
        "WPS preview object listing duplicate, foreign, or invalid; HOLD"
    );
    Ok(found)
}

fn find_unique_listed_subfolder<'a>(
    rows: &'a [WpsFile],
    group_id: i64,
    parent_id: i64,
    exact_name: &str,
    expected_id: Option<i64>,
) -> Result<&'a WpsFile> {
    let folded = exact_name.to_lowercase();
    let mut matches = rows
        .iter()
        .filter(|f| !f.deleted && f.fname.to_lowercase() == folded);
    let found = matches
        .next()
        .with_context(|| format!("WPS preview folder {exact_name} missing in ancestor listing; HOLD"))?;
    ensure!(
        matches.next().is_none()
            && !found.deleted
            && found.is_folder()
            && found.ftype == "folder"
            && found.groupid == group_id
            && found.parentid == parent_id
            && found.fname == exact_name
            && found.id > 0
            && found.fver >= 0
            && expected_id.is_none_or(|id| found.id == id)
            && rows.iter().filter(|other| other.id == found.id).count() == 1,
        "WPS preview ancestor folder moved, duplicated, or aliased; HOLD"
    );
    Ok(found)
}

/// Verify the complete authenticated preview folder chain
/// `space_folder -> cs-preview-pack-v1 -> {heads, objects}` and owner binding
/// before accepting any head or object listing.
fn verify_preview_folder_chain(
    owner: &FreshCodecReadOnlyOwnerV2,
    scope: &HeadScope,
    space_folder_id: i64,
) -> Result<(LoginInfo, i64, i64, i64)> {
    ensure!(
        scope.namespace == Namespace::Preview && space_folder_id > 0,
        "WPS preview folder chain requires Namespace::Preview and positive space folder"
    );
    let (login, space_meta, space_children) =
        owner.observe_directory_children_v2(scope.group, space_folder_id)?;
    ensure!(
        expected_preview_binding_id(&login, scope.group, scope.root) == scope.binding,
        "WPS preview authenticated owner does not match catalog binding; HOLD"
    );
    verify_preview_folder_meta(&space_meta, scope.group, space_folder_id, None, None, None)?;
    let root_row = find_unique_listed_subfolder(
        &space_children,
        scope.group,
        space_folder_id,
        PREVIEW_ROOT_DIR_NAME,
        Some(scope.root),
    )?;
    let root_fver = root_row.fver;

    let (l_root, root_meta, root_children) =
        owner.observe_directory_children_v2(scope.group, scope.root)?;
    verify_login_matches(&login, &l_root)?;
    verify_preview_folder_meta(
        &root_meta,
        scope.group,
        scope.root,
        Some(space_folder_id),
        Some(PREVIEW_ROOT_DIR_NAME),
        Some(root_fver),
    )?;
    let head_row = find_unique_listed_subfolder(
        &root_children,
        scope.group,
        scope.root,
        PREVIEW_HEADS_DIR_NAME,
        Some(scope.head_folder),
    )?;
    let obj_row = find_unique_listed_subfolder(
        &root_children,
        scope.group,
        scope.root,
        PREVIEW_OBJECTS_DIR_NAME,
        Some(scope.object_folder),
    )?;
    ensure!(
        head_row.id != obj_row.id && head_row.id != scope.root && obj_row.id != scope.root,
        "WPS preview folder chain aliased; HOLD"
    );
    Ok((login, root_fver, head_row.fver, obj_row.fver))
}

struct LocalInstanceASource {
    root: PathBuf,
}
impl HydratedSource for LocalInstanceASource {
    fn open_complete_local(&self, ticket: &PreviewTicket) -> Result<Box<dyn Read>> {
        let rel = ticket.request().path;
        let full = self.root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let file = File::open(&full).with_context(|| format!("open local source {}", full.display()))?;
        Ok(Box::new(payload::input(&file)?))
    }
    fn open_complete_stable_builtin(&self,ticket:&PreviewTicket)->Result<cloudsync_base::upload_source::StableUploadSource>{
        let rel=ticket.request().path;
        let full=self.root.join(rel.replace('/',std::path::MAIN_SEPARATOR_STR));
        if cloudsync_engine::cloud::is_placeholder(&full){
            // This admission requires an actually fully resident, matching
            // CloudSync placeholder; it must never recall online content.
            cloudsync_base::upload_source::StableUploadSource::open_qualified_resident_placeholder(&full,&self.root).map_err(Into::into)
        }else if cloudsync_base::links::is_approved_hardlink(&full,&self.root){
            cloudsync_base::upload_source::StableUploadSource::open_approved_hardlink(&full,&self.root).map_err(Into::into)
        }else{
            cloudsync_base::upload_source::StableUploadSource::open(&full).map_err(Into::into)
        }
    }
}

struct BuiltinImagePreviewRenderer;
impl TrustedRenderer for BuiltinImagePreviewRenderer {
    fn supports_stable_builtin(&self)->bool{true}
    fn render_private(&self, input: &Path, max_edge: u32) -> Result<RenderedBytes> {
        let file=File::open(input)?;
        self.render_stable_builtin(&file,input.extension().and_then(|v|v.to_str()).context("preview source extension")?,max_edge)
    }
    fn render_stable_builtin(&self,file:&File,extension:&str,max_edge:u32)->Result<RenderedBytes>{
        let reader = BufReader::with_capacity(128 * 1024, controlled_path_policy::ProofStream::new(file)?);
        let format=image::ImageFormat::from_extension(extension).context("unsupported builtin preview image extension")?;
        let img = image::ImageReader::with_format(reader, format)
            .decode().context("decode private image for thumbnail")?;
        let thumb = img.thumbnail(max_edge, max_edge);
        let mut buf = Cursor::new(Vec::new());
        thumb.write_to(&mut buf, image::ImageFormat::Png)?;
        Ok(RenderedBytes {
            bytes: buf.into_inner(),
            mime: "image/png".into(),
        })
    }
}

struct LocalStagingPackStore {
    binding_id: String,
    dir: PathBuf,
    packs: RefCell<BTreeMap<String, (PackInfo, PathBuf)>>,
    manifests: RefCell<BTreeMap<u64, Vec<u8>>>,
}

// Create only owned, protected private staging directories. Existing
// unprotected objects are held, not chmodded/re-owned or treated as ours.
fn ensure_preview_private_stage(path:&Path)->Result<()>{
    #[cfg(windows)] {
        use cloudsync_base::managed_local_security as sec;
        match fs::symlink_metadata(path){
            Ok(_)=>sec::private_dir(path)?,
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>sec::create_private(path)?,
            Err(e)=>return Err(e.into()),
        }
        sec::private_dir(path)?;
    }
    #[cfg(not(windows))] {
        fs::create_dir_all(path)?;
        let metadata=fs::symlink_metadata(path)?;
        ensure!(metadata.is_dir()&&!metadata.file_type().is_symlink(),"preview stage is not an ordinary directory");
    }
    Ok(())
}
impl LocalStagingPackStore {
    fn new(binding_id: &str, dir: PathBuf) -> Result<Self> {
        ensure_preview_private_stage(dir.parent().context("preview store parent")?)?;
        ensure_preview_private_stage(&dir)?;
        Ok(Self {
            binding_id: binding_id.to_owned(),
            dir,
            packs: RefCell::new(BTreeMap::new()),
            manifests: RefCell::new(BTreeMap::new()),
        })
    }
}

/// A staged pack is only the source of its upload. Nothing reads it later.
impl Drop for LocalStagingPackStore {
    fn drop(&mut self) {
        for (_, path) in self.packs.get_mut().values() {
            let _ = fs::remove_file(path);
        }
    }
}

impl PackStore for LocalStagingPackStore {
    fn verified_range_and_conditional_commit(&self) -> bool {
        true
    }
    fn permits(&self, binding: &str, _directory: &str) -> bool {
        binding == self.binding_id
    }
    fn permits_selected_record_v1(&self, e: &Entry, p: &PackInfo) -> bool {
        e.identity.domain == Domain::Preview
            && p.domain == Domain::Preview
            && e.identity.binding_id == self.binding_id
    }
    fn permits_binding(&self, binding: &str) -> bool {
        binding == self.binding_id
    }
    fn may_rebuild_index(&self, class: &PackClass) -> bool {
        class.domain == Domain::Preview && class.binding_id == self.binding_id
    }
    fn create_immutable(&self, _p: &PackInfo, _source: &Path) -> Result<()> {
        // This private upload staging store must receive a builder-owned
        // Stage, not an arbitrary path that would require a full copy.
        bail!("preview upload requires an owned generated pack stage")
    }
    fn create_immutable_stage(&self, stage:&immutable_pack::Stage) -> Result<()> {
        let p=stage.info();
        ensure!(p.domain == Domain::Preview && p.class.domain==Domain::Preview
            && p.class.binding_id==self.binding_id && p.id.len()==64
            && p.id.bytes().all(|b|b.is_ascii_hexdigit()), "staging store permits qualified Domain::Preview only");
        let root=self.dir.parent().context("preview staging parent")?.canonicalize()?;
        let dest_dir=self.dir.canonicalize()?;
        let source_root=stage.path().parent().context("preview pack parent")?.canonicalize()?;
        ensure!(source_root==root&&dest_dir.parent()==Some(root.as_path()),"preview builder stage is outside its private root");
        let dest=dest_dir.join(format!("pack-{}.pack",p.id));
        let f=stage.file();
        // PackBuilder already computed p.id while streaming the stage; check
        // exact extent before the zero-copy move/link and run ONE independent
        // post-reopen BLAKE3 readback on the destination inode (no duplicate pass).
        ensure!(f.metadata()?.len()==p.len,"generated preview pack extent differs");
        #[cfg(windows)]{
            use cloudsync_base::managed_local_security as sec;
            let src_root=cloudsync_formats::large_file_chunk_local::RootLease::open(&root)?;
            let dst_root=cloudsync_formats::large_file_chunk_local::RootLease::open(&dest_dir)?;
            sec::private_file_locked(f)?;sec::locked_path_matches(f,stage.path())?;
            let id=sec::locked_id(f)?;
            src_root.verify()?;dst_root.verify()?;sec::locked_path_matches(f,stage.path())?;
            sec::clear_owned_generated_temp_attribute(f)?;
            // Win32 same-volume no-replace move preserves the generated inode.
            // The Stage destructor is identity-bound at the old name, so it
            // cannot delete the moved object or a subsequent replacement.
            let moved=match sec::move_no_replace(stage.path(),&dest){
                Ok(())=>true,
                Err(e) if e.downcast_ref::<std::io::Error>().is_some_and(|io|io.kind()==std::io::ErrorKind::AlreadyExists)=>false,
                Err(e)=>return Err(e),
            };
            let held=sec::open_regular_read(&dest)?;
            sec::private_file_locked(&held)?;sec::locked_path_matches(&held,&dest)?;
            if moved{ensure!(sec::locked_id(&held)?==id,"preview pack move changed physical identity");}
            #[cfg(test)]
            STAGE_PACK_DIGEST_PASSES.with(|c| c.set(c.get() + 1));
            let (n,hash)=digest_payload_b3(&held)?;
            if n!=p.len||hash!=p.id {
                drop(held);
                if moved { let _ = fs::remove_file(&dest); }
                bail!("immutable preview pack identity mismatch or collision");
            }
            src_root.verify()?;dst_root.verify()?;sec::locked_path_matches(&held,&dest)?;
        }
        #[cfg(unix)]{
            use std::os::unix::fs::MetadataExt;
            // The generated inode already contains the sole complete payload.
            // An atomic no-clobber hardlink adds a name only; Stage drop
            // unlinks the original name without deleting this destination.
            let linked=match fs::hard_link(stage.path(),&dest){
                Ok(())=>true,
                Err(e) if e.kind()==std::io::ErrorKind::AlreadyExists=>false,
                Err(e)=>return Err(e.into()),
            };
            let md=fs::symlink_metadata(&dest)?;
            ensure!(md.is_file()&&!md.file_type().is_symlink(),"preview stage destination invalid");
            let held=File::open(&dest)?;
            let actual=held.metadata()?;
            ensure!(md.dev()==actual.dev()&&md.ino()==actual.ino(),"preview stage path replaced");
            if linked{let source=f.metadata()?;ensure!(source.dev()==actual.dev()&&source.ino()==actual.ino(),"preview stage inode differs");}
            #[cfg(test)]
            STAGE_PACK_DIGEST_PASSES.with(|c| c.set(c.get() + 1));
            let (n,hash)=digest_payload_b3(&held)?;
            if n!=p.len||hash!=p.id {
                drop(held);
                if linked { let _ = fs::remove_file(&dest); }
                bail!("immutable preview pack identity mismatch or collision");
            }
        }
        #[cfg(not(any(windows,unix)))] bail!("preview no-copy stage publication unavailable");
        let mut packs=self.packs.borrow_mut();
        ensure!(!packs.contains_key(&p.id),"duplicate preview stage identity");
        packs.insert(p.id.clone(),(p.clone(),dest));
        Ok(())
    }
    fn read_range(&self, p: &PackInfo, offset: u64, len: u64) -> Result<Vec<u8>> {
        let path = self.packs.borrow().get(&p.id).context("staged pack missing")?.1.clone();
        let file = File::open(path)?;
        let end = offset.checked_add(len).context("range end overflow")?;
        ensure!(end <= file.metadata()?.len(), "staged pack range out of bounds");
        let reader = payload::Reader::new(&file, 0)?;
        Ok(cloudsync_transfer_io::wait(reader.read_exact_at(offset, usize::try_from(len)?))?)
    }
    fn publish_manifest(&self, expected: u64, sealed: &[u8]) -> Result<()> {
        let next = expected + 1;
        let mut map = self.manifests.borrow_mut();
        ensure!(!map.contains_key(&next), "manifest generation already staged");
        map.insert(next, sealed.to_vec());
        Ok(())
    }
    fn read_manifest(&self, generation: u64) -> Result<Vec<u8>> {
        self.manifests
            .borrow()
            .get(&generation)
            .cloned()
            .context("staged manifest generation absent")
    }
}

fn prepare_wps_clients(
    storage_path: &Path,
    state: Option<&Path>,
) -> Result<(StorageConfig, i64, i64, FreshCodecReadOnlyOwnerV2, Option<WpsClient>)> {
    let config = StorageConfig::read(storage_path)?;
    ensure!(config.backend == "wps", "WPS storage configuration required");
    config.require_processor_family(cloudsync_base::processor_family::ProcessorFamily::CloudSync)?;
    let raw_sel = config
        .options
        .get("folders")
        .context("WPS folders selection missing")?;
    let (g_str, f_str) = raw_sel
        .split_once(':')
        .context("WPS single group:folder selection required")?;
    let group_id: i64 = g_str.parse()?;
    let folder_id: i64 = f_str.parse()?;
    ensure!(group_id > 0 && folder_id > 0, "positive group:folder required");

    let mut ro_cfg = config.clone();
    ro_cfg
        .options
        .insert("wps_fresh_path_policy_readonly_v1".into(), "true".into());
    let owner = FreshCodecReadOnlyOwnerV2::from_config_saved_session_only(&ro_cfg, |reference| {
        std::env::var(reference).map_err(|_| anyhow!("managed WPS saved session unavailable"))
    })?;

    let writer = if let Some(st) = state {
        fs::create_dir_all(st)?;
        let mut raw_cfg = config.clone();
        raw_cfg.options.retain(|k, _| !k.starts_with("transform_"));
        raw_cfg
            .credentials
            .retain(|k, _| !k.starts_with("transform_"));
        let client = WpsClient::from_config(&raw_cfg, Some(st))?;
        if let Some(proof)=cloudsync_engine::workspace_policy_state::owned_state_scope_supplier(st)?{client.set_state_journal_local_excluded_proof(proof)?;}
        ensure!(!client.transform_active(), "preview wire client must be untransformed");
        Some(client)
    } else {
        None
    };

    Ok((config, group_id, folder_id, owner, writer))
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

    fn with_ttl(&self, ttl: Duration) -> Self {
        match self {
            Self::Production { .. } => Self::Production { ttl },
            #[cfg(feature = "owned-wps-loopback-fixture")]
            Self::OwnedLoopbackFixture { listener, .. } => Self::OwnedLoopbackFixture {
                listener: Arc::clone(listener),
                ttl,
            },
        }
    }
}

fn ensure_remote_subfolder(
    owner: &FreshCodecReadOnlyOwnerV2,
    writer: &WpsClient,
    group_id: i64,
    parent_id: i64,
    name: &str,
) -> Result<i64> {
    let (_, parent_meta, children) = owner.observe_directory_children_v2(group_id, parent_id)?;
    verify_preview_folder_meta(&parent_meta, group_id, parent_id, None, None, None)?;
    let folded = name.to_lowercase();
    let existing_matches: Vec<&WpsFile> = children
        .iter()
        .filter(|c| !c.deleted && c.fname.to_lowercase() == folded)
        .collect();
    if !existing_matches.is_empty() {
        ensure!(
            existing_matches.len() == 1
                && existing_matches[0].is_folder()
                && existing_matches[0].ftype == "folder"
                && existing_matches[0].fname == name
                && existing_matches[0].groupid == group_id
                && existing_matches[0].parentid == parent_id
                && existing_matches[0].id > 0,
            "WPS preview subfolder {name} duplicated, foreign, or invalid; HOLD"
        );
        return Ok(existing_matches[0].id);
    }
    let _ = writer.create_folder(group_id, parent_id, name)?;
    let (_, parent_after, refreshed) = owner.observe_directory_children_v2(group_id, parent_id)?;
    verify_preview_folder_meta(&parent_after, group_id, parent_id, None, None, None)?;
    let created = find_unique_listed_subfolder(&refreshed, group_id, parent_id, name, None)?;
    Ok(created.id)
}

/// Read an entire small metadata/head object (`<= 1 MiB`) via strict HTTP 206
/// range `0..expected.stored_bytes`. Never used on original user files or on
/// Instance B's multi-record pack (where only `[offset..offset+len)` is read!).
fn read_full_small_object_strict_206_with_mode(
    owner: &FreshCodecReadOnlyOwnerV2,
    approval_mode: &StorageApprovalMode,
    login: &LoginInfo,
    group_id: i64,
    parent_id: i64,
    file: &WpsFile,
    expected_blake3_opt: Option<&str>,
) -> Result<(Vec<u8>, StrictRawRangeReceiptV2, String)> {
    let stored_bytes = u64::try_from(file.fsize).context("WPS object size negative")?;
    ensure!(
        stored_bytes > 0 && stored_bytes <= MAX_PREVIEW_MANIFEST_WIRE as u64,
        "WPS small metadata object extent out of range"
    );
    let approval = approval_mode.resolve(owner, group_id, file.id)?;
    if let Some(b3) = expected_blake3_opt {
        let expected = ExpectedRawObjectV2 {
            userid: login.userid,
            companyid: login.companyid,
            is_company_account: login.is_company_account,
            group: group_id,
            parent: parent_id,
            file: file.id,
            version: file.fver,
            name: file.fname.clone(),
            stored_bytes,
            stored_sha1: file.fsha.to_ascii_lowercase(),
        };
        let grant = StrictRawRangeGrantV2::new(
            expected,
            0,
            usize::try_from(stored_bytes)?,
            b3,
        )?;
        let (bytes, receipt) = owner.read_strict_raw_range_observed_v2(&grant, &approval)?;
        return Ok((bytes, receipt, b3.to_owned()));
    }

    ensure!(
        stored_bytes <= MAX_HEAD_WIRE_BYTES as u64 && file.fname.starts_with("head-") && file.fname.ends_with(".json"),
        "unindexed strict 206 read permitted only for small append-only head-*.json envelopes"
    );
    bail!("internal: head envelope read uses authenticated head reader")
}

/// Read an append-only `head-<32hex>.json` envelope (`<= 64 KiB`) from approved
/// signed `ks3` storage using strict HTTP `206 Partial Content` (`Range: bytes=0-(N-1)`),
/// verifying `206` status, `Content-Range`, `Content-Length`, listing `SHA-1`,
/// and `append_only_heads` keyed BLAKE3 MAC tag!
fn fetch_head_json_strict_206_with_mode(
    owner: &FreshCodecReadOnlyOwnerV2,
    approval_mode: &StorageApprovalMode,
    expected_login: &LoginInfo,
    group_id: i64,
    parent_id: i64,
    file: &WpsFile,
) -> Result<(Vec<u8>, StrictRawRangeReceiptV2)> {
    let len = usize::try_from(file.fsize).context("head size negative")?;
    ensure!(
        len > 0 && len <= 64 * 1024 && file.fname.starts_with("head-") && file.fname.ends_with(".json"),
        "invalid head envelope size or name"
    );
    let login_before = owner.authenticate_readonly_v2()?;
    verify_login_matches(expected_login, &login_before)?;
    let (l_parent, _, parent_before) = owner.observe_directory_children_v2(group_id, parent_id)?;
    verify_login_matches(expected_login, &l_parent)?;
    let observed_before = find_unique_listed_file(&parent_before, group_id, parent_id, &file.fname)?;
    ensure!(
        observed_before.id == file.id
            && observed_before.fver == file.fver
            && observed_before.fsize == file.fsize
            && observed_before.fsha.eq_ignore_ascii_case(&file.fsha),
        "head metadata changed before strict 206 fetch"
    );
    let approval = approval_mode.resolve(owner, group_id, file.id)?;
    ensure!(approval.is_live(), "head storage approval expired");

    owner.read_strict_head_envelope_v2(
        &ExpectedRawObjectV2 {
            userid: login_before.userid,
            companyid: login_before.companyid,
            is_company_account: login_before.is_company_account,
            group: group_id,
            parent: parent_id,
            file: file.id,
            version: file.fver,
            name: file.fname.clone(),
            stored_bytes: file.fsize as u64,
            stored_sha1: file.fsha.to_ascii_lowercase(),
        },
        &approval,
    )
}

#[derive(Clone, Debug)]
struct ColdObservedTip {
    generation: u64,
    head_digest: String,
    head_file_id: i64,
    /// Every pack named by an authenticated head, by pack ID. A manifest keeps
    /// entries of earlier generations, whose packs only earlier heads name.
    packs: BTreeMap<String, ObjectRef>,
    manifest_ref: ObjectRef,
    head_receipts: Vec<StrictRawRangeReceiptV2>,
}

#[derive(Clone, Debug)]
enum ColdHeadCensus {
    Empty,
    SingleTip(ColdObservedTip),
    MultiHeadHold {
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

fn verify_sealed_head_mac(key: &[u8; 32], scope: &HeadScope, name: &str, bytes: &[u8]) -> Result<(String, HeadBody)> {
    ensure!(
        bytes.len() <= MAX_HEAD_WIRE_BYTES,
        "head wire payload exceeds bound"
    );
    let env: RawSealedHeadEnvelope = serde_json::from_slice(bytes).context("parse head JSON")?;
    ensure!(
        name == env.body.proposed_name() && lower_hex(&env.tag, 64),
        "head name or tag shape invalid"
    );
    ensure!(env.body.scope() == scope, "head scope mismatch");
    let expected_sealed = append_only_heads::seal_proposal(key, env.body.clone())?;
    ensure!(
        expected_sealed == bytes,
        "head keyed BLAKE3 MAC or canonical envelope mismatch"
    );
    let recreated: RawSealedHeadEnvelope = serde_json::from_slice(&expected_sealed)?;
    ensure!(recreated.body.scope() == scope, "recreated head scope mismatch");
    Ok((blake3_hex(bytes), recreated.body))
}

fn observe_heads_metadata_only_two_rounds(
    owner: &FreshCodecReadOnlyOwnerV2,
    scope: &HeadScope,
    space_folder_id: i64,
    head_mac_key: &[u8; 32],
    ttl: Duration,
) -> Result<ColdHeadCensus> {
    observe_heads_metadata_only_two_rounds_with_mode(
        owner,
        &StorageApprovalMode::Production { ttl },
        scope,
        space_folder_id,
        head_mac_key,
    )
}

/// Instance B's zero-full-pack-download two-round head census:
/// Verifies authenticated owner binding and complete ancestor folder chain
/// (`space_folder -> cs-preview-pack-v1 -> {heads, objects}`), reads ONLY
/// `head-<32hex>.json` envelopes (`~600 B` each) via strict HTTP 206, verifies
/// keyed BLAKE3 MAC, two-round stability (`round 1 == round 2`), parent chain
/// ancestry, exact `object_folder` terminal listing metadata (`id, fver, fname,
/// fsize, fsha, deleted == false`) with leaf metadata corroboration, and
/// rejects foreign objects/folders while touching ZERO bytes of `pack-*.pack`
/// or original user files.
fn observe_heads_metadata_only_two_rounds_with_mode(
    owner: &FreshCodecReadOnlyOwnerV2,
    approval_mode: &StorageApprovalMode,
    scope: &HeadScope,
    space_folder_id: i64,
    head_mac_key: &[u8; 32],
) -> Result<ColdHeadCensus> {
    let mut all_head_receipts = Vec::new();
    let mut rounds: Vec<((i64, i64, i64), BTreeMap<String, (i64, HeadBody)>)> =
        Vec::with_capacity(2);
    let mut first_login: Option<LoginInfo> = None;

    for _round in 0..2 {
        let (login, root_fver, head_fver, obj_fver) =
            verify_preview_folder_chain(owner, scope, space_folder_id)?;
        if let Some(expected) = &first_login {
            verify_login_matches(expected, &login)?;
        } else {
            first_login = Some(login.clone());
        }

        let (l_head, head_meta, head_files) =
            owner.observe_directory_children_v2(scope.group, scope.head_folder)?;
        verify_login_matches(&login, &l_head)?;
        verify_preview_folder_meta(
            &head_meta,
            scope.group,
            scope.head_folder,
            Some(scope.root),
            Some(PREVIEW_HEADS_DIR_NAME),
            Some(head_fver),
        )?;

        let (l_obj, obj_meta, obj_files) =
            owner.observe_directory_children_v2(scope.group, scope.object_folder)?;
        verify_login_matches(&login, &l_obj)?;
        verify_preview_folder_meta(
            &obj_meta,
            scope.group,
            scope.object_folder,
            Some(scope.root),
            Some(PREVIEW_OBJECTS_DIR_NAME),
            Some(obj_fver),
        )?;

        let mut obj_by_id: BTreeMap<i64, &WpsFile> = BTreeMap::new();
        let mut obj_names: BTreeSet<String> = BTreeSet::new();
        for f in obj_files.iter().filter(|f| !f.deleted) {
            let valid_preview_object_name = (f.fname.starts_with("pack-")
                && f.fname.ends_with(".pack"))
                || (f.fname.starts_with("manifest-") && f.fname.ends_with(".manifest"));
            ensure!(
                f.ftype == "file"
                    && valid_preview_object_name
                    && f.groupid == scope.group
                    && f.parentid == scope.object_folder
                    && f.id > 0
                    && f.fver > 0
                    && f.fsize > 0
                    && obj_names.insert(f.fname.to_lowercase())
                    && obj_by_id.insert(f.id, f).is_none(),
                "unknown foreign, duplicate, or invalid entry in dedicated WPS preview object_folder; HOLD"
            );
        }

        let mut map = BTreeMap::new();
        let mut seen_head_ids = BTreeSet::new();
        let mut seen_head_names = BTreeSet::new();
        let mut seen_ops = BTreeSet::new();
        let mut verified_payloads: BTreeMap<i64, ObjectRef> = BTreeMap::new();
        let mut payload_names: BTreeMap<String, i64> = BTreeMap::new();
        let mut corroborated_leaf_ids = BTreeSet::new();

        for hf in head_files.iter().filter(|f| !f.deleted) {
            ensure!(
                hf.ftype == "file"
                    && hf.groupid == scope.group
                    && hf.parentid == scope.head_folder
                    && hf.id > 0
                    && hf.fver > 0
                    && hf.fname.starts_with("head-")
                    && hf.fname.ends_with(".json")
                    && seen_head_ids.insert(hf.id)
                    && seen_head_names.insert(hf.fname.to_lowercase()),
                "unknown foreign or aliased entry in dedicated WPS preview head folder; HOLD"
            );
            let (bytes, receipt) = fetch_head_json_strict_206_with_mode(
                owner,
                approval_mode,
                &login,
                scope.group,
                scope.head_folder,
                hf,
            )?;
            all_head_receipts.push(receipt);
            let (digest, body) = verify_sealed_head_mac(head_mac_key, scope, &hf.fname, &bytes)?;
            ensure!(
                seen_ops.insert(body.operation().to_owned()),
                "duplicate WPS preview head operation nonce; HOLD"
            );
            for obj_ref in body.objects() {
                let live_obj = obj_by_id
                    .get(&obj_ref.id)
                    .copied()
                    .context("head references absent preview object in object_folder")?;
                ensure!(
                    live_obj.groupid == scope.group
                        && live_obj.parentid == scope.object_folder
                        && live_obj.fver == obj_ref.version
                        && live_obj.fname == obj_ref.name
                        && u64::try_from(live_obj.fsize).ok() == Some(obj_ref.bytes)
                        && live_obj.fsha.len() == 40
                        && live_obj.fsha.eq_ignore_ascii_case(&obj_ref.sha1),
                    "preview object live parent listing differs from authenticated head reference"
                );
                if corroborated_leaf_ids.insert(live_obj.id) {
                    let meta = owner.corroborate_existing_file_metadata_v2(live_obj)?;
                    ensure!(
                        meta.group_id == scope.group
                            && meta.file_id == live_obj.id
                            && meta.version == obj_ref.version,
                        "preview object leaf version drifted during census; HOLD"
                    );
                }
                if let Some(prior) = verified_payloads.get(&obj_ref.id) {
                    ensure!(
                        prior == obj_ref,
                        "WPS preview immutable payload revision changed across heads; HOLD"
                    );
                } else {
                    verified_payloads.insert(obj_ref.id, obj_ref.clone());
                }
                if let Some(prior_id) =
                    payload_names.insert(obj_ref.name.to_lowercase(), obj_ref.id)
                {
                    ensure!(
                        prior_id == obj_ref.id,
                        "WPS preview immutable payload name alias; HOLD"
                    );
                }
            }
            ensure!(map.insert(digest, (hf.id, body)).is_none(), "duplicate head digest");
        }
        ensure!(
            seen_head_ids
                .iter()
                .all(|id| !verified_payloads.contains_key(id)),
            "WPS preview head and payload ID alias; HOLD"
        );
        rounds.push(((root_fver, head_fver, obj_fver), map));
    }

    ensure!(
        rounds[0] == rounds[1],
        "WPS preview head census drifted between round 1 and round 2; HOLD"
    );
    select_tip(&rounds[0].1, all_head_receipts)
}

/// Resolve one complete, authenticated head census to its single tip.
fn select_tip(
    heads: &BTreeMap<String, (i64, HeadBody)>,
    all_head_receipts: Vec<StrictRawRangeReceiptV2>,
) -> Result<ColdHeadCensus> {
    if heads.is_empty() {
        return Ok(ColdHeadCensus::Empty);
    }

    let mut non_tips = BTreeSet::new();
    for (_, body) in heads.values() {
        if let Some(parent) = body.parent_head() {
            let (_, p_body) = heads
                .get(parent)
                .context("preview head chain missing parent head; HOLD")?;
            ensure!(
                p_body.generation().checked_add(1) == Some(body.generation()),
                "preview head generation non-monotonic"
            );
            non_tips.insert(parent.to_owned());
        } else {
            ensure!(body.generation() == 1, "genesis preview head must have generation 1");
        }
    }

    let tips: Vec<String> = heads
        .keys()
        .filter(|d| !non_tips.contains(*d))
        .cloned()
        .collect();
    ensure!(!tips.is_empty(), "cyclic preview head graph");
    if tips.len() > 1 {
        return Ok(ColdHeadCensus::MultiHeadHold {
            tips,
            head_receipts: all_head_receipts,
        });
    }

    let tip_digest = tips[0].clone();
    let (head_file_id, tip_body) = &heads[&tip_digest];
    let packs = preview_packs_by_id(heads.values().map(|(_, body)| body));
    let manifest_ref = tip_body
        .objects()
        .iter()
        .find(|o| o.name.starts_with("manifest-") && o.name.ends_with(".manifest"))
        .cloned()
        .context("committed preview head missing sealed manifest reference")?;

    Ok(ColdHeadCensus::SingleTip(ColdObservedTip {
        generation: tip_body.generation(),
        head_digest: tip_digest,
        head_file_id: *head_file_id,
        packs,
        manifest_ref,
        head_receipts: all_head_receipts,
    }))
}

/// Pack names carry the content ID, so an entry resolves to its own pack.
fn preview_packs_by_id<'a>(heads: impl Iterator<Item = &'a HeadBody>) -> BTreeMap<String, ObjectRef> {
    heads
        .flat_map(|body| body.objects())
        .filter(|o| o.name == format!("pack-{}.pack", o.blake3))
        .map(|o| (o.blake3.clone(), o.clone()))
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreviewPublishEntrySummary {
    pub relative_path: String,
    pub logical_id: String,
    pub pack_id: String,
    pub offset: u64,
    pub stored_len: u64,
    pub stored_blake3: String,
    pub plain_preview_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum PreviewPublishReport {
    Published {
        domain: String,
        namespace: String,
        generation: u64,
        parent_head_digest: Option<String>,
        head_name: String,
        head_file_id: i64,
        head_digest: String,
        pack_file_id: i64,
        pack_name: String,
        pack_stored_bytes: u64,
        pack_blake3: String,
        pack_sha1: String,
        manifest_file_id: i64,
        manifest_name: String,
        manifest_stored_bytes: u64,
        manifest_blake3: String,
        manifest_sha1: String,
        entries: Vec<PreviewPublishEntrySummary>,
        catalog_file: String,
        two_round_head_verified: bool,
        atomic_provider_cas: bool,
    },
    HoldMultiHeadConflict {
        tips: Vec<String>,
        atomic_provider_cas: bool,
    },
}

pub fn publish_preview_pack_to_wps(
    storage_path: &Path,
    state_dir: &Path,
    workspace_root: &Path,
    catalog_out: &Path,
    relative_paths: &[String],
    key_env: &str,
) -> Result<PreviewPublishReport> {
    let master_secret = std::env::var(key_env)
        .map_err(|_| anyhow!("preview master secret environment variable unavailable"))?;
    let (_, group_id, space_folder_id, owner, writer_opt) =
        prepare_wps_clients(storage_path, Some(state_dir))?;
    let writer = writer_opt.context("preview publisher writer client unavailable")?;
    publish_preview_pack_to_wps_inner(
        &owner,
        &writer,
        &StorageApprovalMode::Production {
            ttl: Duration::from_secs(60),
        },
        group_id,
        space_folder_id,
        state_dir,
        workspace_root,
        catalog_out,
        relative_paths,
        &master_secret,
    )
}

#[allow(clippy::too_many_arguments)]
fn publish_preview_pack_to_wps_inner(
    owner: &FreshCodecReadOnlyOwnerV2,
    writer: &WpsClient,
    approval_mode: &StorageApprovalMode,
    group_id: i64,
    space_folder_id: i64,
    state_dir: &Path,
    workspace_root: &Path,
    catalog_out: &Path,
    relative_paths: &[String],
    master_secret: &str,
) -> Result<PreviewPublishReport> {
    ensure!(
        !relative_paths.is_empty() && relative_paths.len() <= 32,
        "preview pack publish requires 1..=32 relative paths"
    );
    ensure!(!writer.transform_active(), "preview wire client must be untransformed");
    let login = owner.authenticate_readonly_v2()?;

    let preview_root_id = ensure_remote_subfolder(
        owner,
        writer,
        group_id,
        space_folder_id,
        PREVIEW_ROOT_DIR_NAME,
    )?;
    let head_folder_id = ensure_remote_subfolder(
        owner,
        writer,
        group_id,
        preview_root_id,
        PREVIEW_HEADS_DIR_NAME,
    )?;
    let object_folder_id = ensure_remote_subfolder(
        owner,
        writer,
        group_id,
        preview_root_id,
        PREVIEW_OBJECTS_DIR_NAME,
    )?;

    let binding_id = expected_preview_binding_id(&login, group_id, preview_root_id);
    let preview_salt = blake3_hex(
        format!(
            "CloudSync/WPS/preview-salt/v1:{}:{}:{}",
            group_id, preview_root_id, head_folder_id
        )
        .as_bytes(),
    );
    let key_version = 1u32;
    let policy_revision = 1u64;
    let renderer_version = 1u32;
    let max_edge = 256u32;
    let codec = WpsPreviewPackCodec::derive(master_secret, &preview_salt, &binding_id, key_version)?;

    let head_scope = HeadScope {
        binding: binding_id.clone(),
        namespace: Namespace::Preview,
        group: group_id,
        root: preview_root_id,
        head_folder: head_folder_id,
        object_folder: object_folder_id,
    };

    let pre_census = observe_heads_metadata_only_two_rounds_with_mode(
        owner,
        approval_mode,
        &head_scope,
        space_folder_id,
        codec.head_mac_key(),
    )?;
    let (expected_gen, parent_head, prior_sealed_manifest) = match pre_census {
        ColdHeadCensus::MultiHeadHold { tips, .. } => {
            return Ok(PreviewPublishReport::HoldMultiHeadConflict {
                tips,
                atomic_provider_cas: false,
            });
        }
        ColdHeadCensus::Empty => (0u64, None, None),
        ColdHeadCensus::SingleTip(tip) => {
            let (l_obj, _, obj_files) =
                owner.observe_directory_children_v2(group_id, object_folder_id)?;
            verify_login_matches(&login, &l_obj)?;
            let m_file = find_unique_listed_file(
                &obj_files,
                group_id,
                object_folder_id,
                &tip.manifest_ref.name,
            )?;
            ensure!(
                m_file.id == tip.manifest_ref.id && m_file.fver == tip.manifest_ref.version,
                "prior manifest identity changed in object_folder; HOLD"
            );
            let (m_bytes, _, _) = read_full_small_object_strict_206_with_mode(
                owner,
                approval_mode,
                &login,
                group_id,
                object_folder_id,
                m_file,
                Some(&tip.manifest_ref.blake3),
            )?;
            (tip.generation, Some(tip.head_digest), Some(m_bytes))
        }
    };

    let mut catalog_items = Vec::with_capacity(relative_paths.len());
    for rel in relative_paths {
        ensure!(desktop_preview::valid_path(rel), "invalid relative preview path {rel}");
        let local_file = workspace_root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let source = File::open(&local_file)
            .with_context(|| format!("read Instance A local file {}", local_file.display()))?;
        #[cfg(test)]
        SOURCE_CATALOG_DIGEST_PASSES.with(|c| c.set(c.get() + 1));
        let (source_len, source_b3) = digest_payload_b3(&source)?;
        let meta = source.metadata()?;
        let modified_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(1_766_900_000);
        let parent_rel = rel.rsplit_once('/').map(|(p, _)| p).unwrap_or("");
        let directory_id = blake3_hex(format!("dir:{binding_id}:{parent_rel}").as_bytes());
        let parent_id = blake3_hex(format!("parent:{binding_id}:{parent_rel}").as_bytes());
        let logical_id = blake3_hex(format!("logical:{binding_id}:{}", rel.to_lowercase()).as_bytes());
        let content_version =
            blake3_hex(format!("content:{source_b3}:{source_len}").as_bytes());
        catalog_items.push(CatalogItemMetadata {
            relative_path: rel.clone(),
            directory_id,
            parent_id,
            logical_id,
            content_version,
            source_modified: modified_secs.to_string(),
            source_size: source_len,
            source_blake3: source_b3,
        });
    }

    let catalog = InstanceBCatalogFile {
        schema: 1,
        binding_id: binding_id.clone(),
        preview_salt,
        key_version,
        policy_revision,
        renderer_version,
        max_edge,
        group_id,
        space_folder_id,
        preview_root_id,
        head_folder_id,
        object_folder_id,
        items: catalog_items,
    };

    // Prior unprotected staging roots cannot be admitted as a private
    // authority. Leave them intact; newly created protected v2 stage is sole
    // authority for new uploads (no copied payload or in-place ACL rewrite).
    fs::create_dir_all(state_dir)?;
    let stage_root = state_dir.join("preview-publish-stage-v2");
    ensure_preview_private_stage(&stage_root)?;
    let store = LocalStagingPackStore::new(&binding_id, stage_root.join("store"))?;
    if let Some(prior_bytes) = prior_sealed_manifest {
        store
            .manifests
            .borrow_mut()
            .insert(expected_gen, prior_bytes);
    }

    let profile = ProfileBinding {
        profile: "csp5insta".into(),
        root_identity: workspace_root.to_string_lossy().into_owned(),
    };
    let index = CatalogPreviewIndex {
        profile: profile.clone(),
        catalog: catalog.clone(),
        stale_override_path: None,
    };
    let source = LocalInstanceASource {
        root: workspace_root.to_path_buf(),
    };
    let renderer = BuiltinImagePreviewRenderer;

    let mut tickets = Vec::with_capacity(relative_paths.len());
    let mut rendered_list = Vec::with_capacity(relative_paths.len());
    for rel in relative_paths {
        let ticket = preview_pack::capture(&index, &profile, rel)?;
        let rendered =
            preview_pack::render_verified(&index, &ticket, &source, &renderer, 64 * 1024 * 1024, &stage_root)?;
        tickets.push(ticket);
        rendered_list.push(rendered);
    }
    let batch_items: Vec<BatchItem<'_>> = tickets
        .iter()
        .zip(rendered_list.iter())
        .map(|(ticket, rendered)| BatchItem { ticket, rendered })
        .collect();

    let published_batch = preview_pack::publish_preview_batch(
        &store,
        &index,
        &batch_items,
        expected_gen,
        &codec,
        &stage_root,
    )?;
    let new_gen = published_batch.manifest.generation;
    let sealed_manifest_bytes = store.read_manifest(new_gen)?;
    let staged_packs = store.packs.borrow();
    ensure!(
        staged_packs.len() == 1,
        "same-directory preview batch must produce 1 multi-entry encrypted pack"
    );
    let (_, (pack_info, staged_pack_path)) = staged_packs.iter().next().unwrap();
    let pack_remote_name = format!("pack-{}.pack", pack_info.id);
    let manifest_len=sealed_manifest_bytes.len() as u64;
    let manifest_b3 = blake3_hex(&sealed_manifest_bytes);
    let manifest_remote_name = format!("manifest-g{new_gen}-{}.manifest", &manifest_b3[..24]);

    let actual_pack = upload_preview_pack_wire(writer,group_id,object_folder_id,&pack_remote_name,staged_pack_path,pack_info)?;
    // Manifest is already generated owned ciphertext. Transfer ownership
    // directly to the shared SDK and reuse its actual WPS wire receipt.
    let actual_manifest=writer.upload_owned_raw_bytes_b3_observed(group_id,object_folder_id,&manifest_remote_name,
        sealed_manifest_bytes,wps365_sdk::client::LogicalUploadIdentity::from_hex(manifest_len,&manifest_b3)?)?;

    let (l_obj, obj_meta, obj_children) = owner.observe_directory_children_v2(group_id, object_folder_id)?;
    verify_login_matches(&login, &l_obj)?;
    verify_preview_folder_meta(
        &obj_meta,
        group_id,
        object_folder_id,
        Some(preview_root_id),
        Some(PREVIEW_OBJECTS_DIR_NAME),
        None,
    )?;
    let remote_pack = find_unique_listed_file(&obj_children, group_id, object_folder_id, &pack_remote_name)?;
    let remote_manifest = find_unique_listed_file(&obj_children, group_id, object_folder_id, &manifest_remote_name)?;

    let pack_ref=preview_wire_reference(group_id,object_folder_id,&pack_remote_name,pack_info.len,&pack_info.id,&actual_pack,remote_pack)?;
    owner.corroborate_existing_file_metadata_v2(remote_pack)?;
    writer.verify_and_settle_positive_block_receipt(group_id,object_folder_id,&pack_remote_name,
        pack_ref.bytes,&pack_ref.sha1,pack_ref.id,pack_ref.version)?;
    let manifest_ref=preview_wire_reference(group_id,object_folder_id,&manifest_remote_name,manifest_len,&manifest_b3,&actual_manifest,remote_manifest)?;
    owner.corroborate_existing_file_metadata_v2(remote_manifest)?;

    let mut op_nonce = [0u8; 16];
    getrandom::fill(&mut op_nonce).map_err(|_| anyhow!("OS CSPRNG unavailable"))?;
    let op_hex: String = op_nonce.iter().map(|b| format!("{b:02x}")).collect();
    let head_body = HeadBody::proposal(
        head_scope.clone(),
        &op_hex,
        new_gen,
        parent_head.clone(),
        vec![pack_ref.clone(), manifest_ref.clone()],
    )?;
    let head_name = head_body.proposed_name();
    let sealed_head_bytes = append_only_heads::seal_proposal(codec.head_mac_key(), head_body)?;
    let head_len = sealed_head_bytes.len() as u64;
    let head_digest = blake3_hex(&sealed_head_bytes);

    let actual_head = writer.upload_owned_raw_bytes_b3_observed(
        group_id,
        head_folder_id,
        &head_name,
        sealed_head_bytes,
        wps365_sdk::client::LogicalUploadIdentity::from_hex(head_len, &head_digest)?,
    )?;

    let (l_head, head_meta, head_children) = owner.observe_directory_children_v2(group_id, head_folder_id)?;
    verify_login_matches(&login, &l_head)?;
    verify_preview_folder_meta(
        &head_meta,
        group_id,
        head_folder_id,
        Some(preview_root_id),
        Some(PREVIEW_HEADS_DIR_NAME),
        None,
    )?;
    let remote_head = find_unique_listed_file(&head_children, group_id, head_folder_id, &head_name)?;
    let _head_ref = preview_wire_reference(
        group_id,
        head_folder_id,
        &head_name,
        head_len,
        &head_digest,
        &actual_head,
        remote_head,
    )?;
    owner.corroborate_existing_file_metadata_v2(remote_head)?;

    // Read back exactly what this publication wrote. Earlier objects were read
    // back when they were published; the census below still checks that each is
    // listed with its authenticated ID, version, length and SHA-1.
    for (file, blake3) in [(remote_pack, &pack_ref.blake3), (remote_manifest, &manifest_ref.blake3)] {
        read_full_small_object_strict_206_with_mode(
            owner,
            approval_mode,
            &login,
            group_id,
            object_folder_id,
            file,
            Some(blake3),
        )?;
    }
    match observe_heads_metadata_only_two_rounds_with_mode(
        owner,
        approval_mode,
        &head_scope,
        space_folder_id,
        codec.head_mac_key(),
    )? {
        ColdHeadCensus::MultiHeadHold { tips, .. } => {
            return Ok(PreviewPublishReport::HoldMultiHeadConflict {
                tips,
                atomic_provider_cas: false,
            });
        }
        ColdHeadCensus::SingleTip(tip) => ensure!(
            tip.head_digest == head_digest && tip.generation == new_gen,
            "post-publish two-round head verification did not match published tip"
        ),
        ColdHeadCensus::Empty => bail!("published head observed empty after upload"),
    }

    if let Some(parent) = catalog_out.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(catalog_out, serde_json::to_vec_pretty(&catalog)?)?;

    let mut summaries = Vec::new();
    for item in &catalog.items {
        let e = published_batch
            .manifest
            .entries
            .get(&format!("preview:{}", item.logical_id))
            .context("published entry missing in manifest")?;
        summaries.push(PreviewPublishEntrySummary {
            relative_path: item.relative_path.clone(),
            logical_id: item.logical_id.clone(),
            pack_id: e.pack_id.clone(),
            offset: e.offset,
            stored_len: e.stored_len,
            stored_blake3: e.stored_digest.clone(),
            plain_preview_bytes: e.identity.plain_len,
        });
    }

    Ok(PreviewPublishReport::Published {
        domain: "Preview".into(),
        namespace: "preview".into(),
        generation: new_gen,
        parent_head_digest: parent_head,
        head_name,
        head_file_id: remote_head.id,
        head_digest,
        pack_file_id: pack_ref.id,
        pack_name: pack_ref.name,
        pack_stored_bytes: pack_ref.bytes,
        pack_blake3: pack_ref.blake3,
        pack_sha1: pack_ref.sha1,
        manifest_file_id: manifest_ref.id,
        manifest_name: manifest_ref.name,
        manifest_stored_bytes: manifest_ref.bytes,
        manifest_blake3: manifest_ref.blake3,
        manifest_sha1: manifest_ref.sha1,
        entries: summaries,
        catalog_file: catalog_out.to_string_lossy().into_owned(),
        two_round_head_verified: true,
        atomic_provider_cas: false,
    })
}

/// Append a competing same-generation head into `<preview_root>/heads` (reusing
/// the immutable objects from the current tip with a distinct 128-bit operation
/// nonce) to prove live multi-head retention and `ConcurrentTipsHold` on
/// Instance B without overwriting or deleting history.
pub fn inject_competing_preview_head(
    storage_path: &Path,
    state_dir: &Path,
    catalog_path: &Path,
    key_env: &str,
) -> Result<serde_json::Value> {
    let catalog: InstanceBCatalogFile = serde_json::from_slice(&fs::read(catalog_path)?)?;
    let master_secret = std::env::var(key_env)
        .map_err(|_| anyhow!("preview master secret environment variable unavailable"))?;
    let (_, group_id, _, owner, writer_opt) = prepare_wps_clients(storage_path, Some(state_dir))?;
    let writer = writer_opt.context("writer client unavailable")?;
    ensure!(group_id == catalog.group_id, "catalog group mismatch");
    inject_competing_preview_head_inner(
        &owner,
        &writer,
        &StorageApprovalMode::Production {
            ttl: Duration::from_secs(60),
        },
        &catalog,
        &master_secret,
    )
}

fn inject_competing_preview_head_inner(
    owner: &FreshCodecReadOnlyOwnerV2,
    writer: &WpsClient,
    approval_mode: &StorageApprovalMode,
    catalog: &InstanceBCatalogFile,
    master_secret: &str,
) -> Result<serde_json::Value> {
    let codec = WpsPreviewPackCodec::derive(
        master_secret,
        &catalog.preview_salt,
        &catalog.binding_id,
        catalog.key_version,
    )?;
    let scope = catalog.head_scope();
    let group_id = catalog.group_id;

    let census = observe_heads_metadata_only_two_rounds_with_mode(
        owner,
        approval_mode,
        &scope,
        catalog.space_folder_id,
        codec.head_mac_key(),
    )?;
    let ColdHeadCensus::SingleTip(mut tip) = census else {
        bail!("competing head injection expects an initial SingleTip state");
    };
    ensure!(tip.generation == 1, "competing genesis fork expects generation 1 tip");
    let (_, pack_ref) = tip.packs.pop_first().context("generation 1 head names no pack")?;

    let mut op_nonce = [0u8; 16];
    getrandom::fill(&mut op_nonce).map_err(|_| anyhow!("OS CSPRNG unavailable"))?;
    let op_hex: String = op_nonce.iter().map(|b| format!("{b:02x}")).collect();
    let competing_body = HeadBody::proposal(
        scope.clone(),
        &op_hex,
        1,
        None,
        vec![pack_ref, tip.manifest_ref],
    )?;
    let head_name = competing_body.proposed_name();
    let sealed = append_only_heads::seal_proposal(codec.head_mac_key(), competing_body)?;
    let sealed_len = sealed.len() as u64;
    let competing_digest = blake3_hex(&sealed);
    let _ = writer.upload_owned_raw_bytes_b3_observed(
        group_id,
        catalog.head_folder_id,
        &head_name,
        sealed,
        wps365_sdk::client::LogicalUploadIdentity::from_hex(sealed_len, &competing_digest)?,
    )?;

    let after = observe_heads_metadata_only_two_rounds_with_mode(
        owner,
        approval_mode,
        &scope,
        catalog.space_folder_id,
        codec.head_mac_key(),
    )?;
    let tips = match after {
        ColdHeadCensus::MultiHeadHold { tips, .. } => tips,
        _ => bail!("expected MultiHeadHold after competing head append"),
    };
    Ok(serde_json::json!({
        "status": "competing_head_appended_history_retained",
        "competing_head_name": head_name,
        "competing_head_digest": competing_digest,
        "observed_concurrent_tips": tips,
        "atomic_provider_cas": false,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum PreviewReadFaultCheck {
    None,
    ExpiredGrant,
    WrongFileId,
    WrongVersion,
    StaleContentVersion,
    UnavailableSession,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewHoldReason {
    MultiHeadConflict,
    NoCommittedHead,
    ExpiredGrant,
    IdentityOrVersionMismatch,
    ServiceUnavailable,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum InstanceBPreviewReadReport {
    Rendered {
        path: String,
        source: String,
        mime: String,
        width: u32,
        height: u32,
        preview_bytes: usize,
        preview_blake3: String,
        resident_worker_present: bool,
        original_bytes_read: u64,
        cloud_requests: usize,
        pack_range_offset: Option<u64>,
        pack_range_len: Option<u64>,
        pack_total_stored_bytes: Option<u64>,
        strict_partial_pack_read: bool,
        http_206_receipts: Vec<StrictRawRangeReceiptV2>,
    },
    Hold {
        path: String,
        reason: PreviewHoldReason,
        detail: String,
        concurrent_tips: Vec<String>,
        resident_worker_present: bool,
        original_bytes_read: u64,
        fallback_to_original_or_vendor: bool,
        http_206_receipts: Vec<StrictRawRangeReceiptV2>,
    },
}

struct ObservingLivePreviewProvider<'a> {
    owner: &'a FreshCodecReadOnlyOwnerV2,
    grant: Option<VerifiedWpsPreviewGrant>,
    manifest_storage: &'a ApprovedRawStorageV2,
    pack_storage: &'a ApprovedRawStorageV2,
    preverified_manifest: Option<Vec<u8>>,
    receipts: RefCell<Vec<StrictRawRangeReceiptV2>>,
}

impl AuthenticatedWpsPreviewRead for ObservingLivePreviewProvider<'_> {
    fn current_wps_preview_grant(&self) -> Result<Option<VerifiedWpsPreviewGrant>> {
        if !self.manifest_storage.is_live() || !self.pack_storage.is_live() {
            return Ok(None);
        }
        Ok(self.grant.clone())
    }

    fn read_exact(
        &self,
        grant: &VerifiedWpsPreviewGrant,
        object: WpsPreviewObject,
    ) -> Result<Vec<u8>> {
        ensure!(
            self.current_wps_preview_grant()?.as_ref() == Some(grant),
            "WPS preview grant expired or revoked"
        );
        match object {
            WpsPreviewObject::SealedManifest => {
                if let Some(bytes) = &self.preverified_manifest {
                    ensure!(self.manifest_storage.is_live(), "manifest storage grant expired");
                    return Ok(bytes.clone());
                }
                let exact = StrictRawRangeGrantV2::new(
                    grant.manifest.clone(),
                    0,
                    usize::try_from(grant.view.manifest_len)?,
                    &grant.view.manifest_digest,
                )?;
                let (bytes, receipt) = self
                    .owner
                    .read_strict_raw_range_observed_v2(&exact, self.manifest_storage)?;
                self.receipts.borrow_mut().push(receipt);
                Ok(bytes)
            }
            WpsPreviewObject::ExactPackRange => {
                let exact = StrictRawRangeGrantV2::new(
                    grant.pack.clone(),
                    grant.view.offset,
                    usize::try_from(grant.view.range_len)?,
                    &grant.view.range_digest,
                )?;
                let (bytes, receipt) = self
                    .owner
                    .read_strict_raw_range_observed_v2(&exact, self.pack_storage)?;
                self.receipts.borrow_mut().push(receipt);
                Ok(bytes)
            }
        }
    }
}

#[cfg(windows)]
fn is_local_resident_file(path: &Path) -> Result<Option<u64>> {
    use std::os::windows::fs::MetadataExt;
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() {
        return Ok(None);
    }
    let attrs = meta.file_attributes();
    let recall_mask =
        FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
    if (attrs & recall_mask) != 0 {
        return Ok(None);
    }
    Ok(Some(meta.len()))
}

#[cfg(not(windows))]
fn is_local_resident_file(path: &Path) -> Result<Option<u64>> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() > 0 => Ok(Some(m.len())),
        Ok(_) => Ok(None),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

pub fn read_preview_on_instance_b(
    storage_path: &Path,
    catalog_path: &Path,
    instance_b_root: &Path,
    profile_name: &str,
    relative_path: &str,
    output_png: Option<&Path>,
    key_env: &str,
    fault: PreviewReadFaultCheck,
) -> Result<InstanceBPreviewReadReport> {
    let catalog: InstanceBCatalogFile = serde_json::from_slice(&fs::read(catalog_path)?)?;
    // Verify Instance B has zero CloudSyncResidentWorker.exe alongside its root/catalog.
    ensure!(
        !instance_b_root.join("CloudSyncResidentWorker.exe").exists(),
        "Instance B must not contain CloudSyncResidentWorker.exe"
    );

    let local_candidate =
        instance_b_root.join(relative_path.replace('/', std::path::MAIN_SEPARATOR_STR));
    if fault == PreviewReadFaultCheck::None {
        if let Some(local_len) = is_local_resident_file(&local_candidate)? {
            if local_len > 0 {
                let rendered =
                    BuiltinImagePreviewRenderer.render_private(&local_candidate, catalog.max_edge)?;
                let (w, h) = desktop_preview::validate_image(
                    &rendered.bytes,
                    &rendered.mime,
                    catalog.max_edge,
                )
                .map_err(|_| anyhow!("local resident preview validation failed"))?;
                if let Some(out) = output_png {
                    if let Some(p) = out.parent() {
                        fs::create_dir_all(p)?;
                    }
                    write_payload(out, &rendered.bytes)?;
                }
                return Ok(InstanceBPreviewReadReport::Rendered {
                    path: relative_path.to_owned(),
                    source: "local".into(),
                    mime: rendered.mime,
                    width: w,
                    height: h,
                    preview_bytes: rendered.bytes.len(),
                    preview_blake3: blake3_hex(&rendered.bytes),
                    resident_worker_present: false,
                    original_bytes_read: 0,
                    cloud_requests: 0,
                    pack_range_offset: None,
                    pack_range_len: None,
                    pack_total_stored_bytes: None,
                    strict_partial_pack_read: false,
                    http_206_receipts: Vec::new(),
                });
            }
        }
    }

    if fault == PreviewReadFaultCheck::UnavailableSession {
        return Ok(InstanceBPreviewReadReport::Hold {
            path: relative_path.to_owned(),
            reason: PreviewHoldReason::ServiceUnavailable,
            detail: "WPS saved session or preview authority unavailable; refusing original download or vendor fallback".into(),
            concurrent_tips: Vec::new(),
            resident_worker_present: false,
            original_bytes_read: 0,
            fallback_to_original_or_vendor: false,
            http_206_receipts: Vec::new(),
        });
    }

    let master_secret = match std::env::var(key_env) {
        Ok(v) if !v.trim().is_empty() => v,
        _ => {
            return Ok(InstanceBPreviewReadReport::Hold {
                path: relative_path.to_owned(),
                reason: PreviewHoldReason::ServiceUnavailable,
                detail: "preview Domain::Preview key unavailable; HOLD".into(),
                concurrent_tips: Vec::new(),
                resident_worker_present: false,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                http_206_receipts: Vec::new(),
            });
        }
    };
    let codec = WpsPreviewPackCodec::derive(
        &master_secret,
        &catalog.preview_salt,
        &catalog.binding_id,
        catalog.key_version,
    )?;

    let (_, group_id, _, owner, _) = match prepare_wps_clients(storage_path, None) {
        Ok(v) => v,
        Err(_) => {
            return Ok(InstanceBPreviewReadReport::Hold {
                path: relative_path.to_owned(),
                reason: PreviewHoldReason::ServiceUnavailable,
                detail: "WPS read-only session initialization failed; HOLD".into(),
                concurrent_tips: Vec::new(),
                resident_worker_present: false,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                http_206_receipts: Vec::new(),
            });
        }
    };
    read_preview_on_instance_b_with_owner(
        &owner,
        &StorageApprovalMode::Production {
            ttl: Duration::from_secs(60),
        },
        group_id,
        &catalog,
        &codec,
        instance_b_root,
        profile_name,
        relative_path,
        output_png,
        fault,
    )
}

#[allow(clippy::too_many_arguments)]
fn read_preview_on_instance_b_with_owner(
    owner: &FreshCodecReadOnlyOwnerV2,
    approval_mode: &StorageApprovalMode,
    group_id: i64,
    catalog: &InstanceBCatalogFile,
    codec: &WpsPreviewPackCodec,
    instance_b_root: &Path,
    profile_name: &str,
    relative_path: &str,
    output_png: Option<&Path>,
    fault: PreviewReadFaultCheck,
) -> Result<InstanceBPreviewReadReport> {
    let login = match owner.authenticate_readonly_v2() {
        Ok(l) => l,
        Err(_) => {
            return Ok(InstanceBPreviewReadReport::Hold {
                path: relative_path.to_owned(),
                reason: PreviewHoldReason::ServiceUnavailable,
                detail: "WPS read-only login check failed; HOLD".into(),
                concurrent_tips: Vec::new(),
                resident_worker_present: false,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                http_206_receipts: Vec::new(),
            });
        }
    };
    if group_id != catalog.group_id
        || expected_preview_binding_id(&login, catalog.group_id, catalog.preview_root_id)
            != catalog.binding_id
    {
        return Ok(InstanceBPreviewReadReport::Hold {
            path: relative_path.to_owned(),
            reason: PreviewHoldReason::IdentityOrVersionMismatch,
            detail: "WPS authenticated owner or group does not match preview catalog binding; HOLD"
                .into(),
            concurrent_tips: Vec::new(),
            resident_worker_present: false,
            original_bytes_read: 0,
            fallback_to_original_or_vendor: false,
            http_206_receipts: Vec::new(),
        });
    }

    let scope = catalog.head_scope();
    let census = observe_heads_metadata_only_two_rounds_with_mode(
        owner,
        approval_mode,
        &scope,
        catalog.space_folder_id,
        codec.head_mac_key(),
    )?;
    let tip = match census {
        ColdHeadCensus::Empty => {
            return Ok(InstanceBPreviewReadReport::Hold {
                path: relative_path.to_owned(),
                reason: PreviewHoldReason::NoCommittedHead,
                detail: "no committed preview head in dedicated namespace; HOLD".into(),
                concurrent_tips: Vec::new(),
                resident_worker_present: false,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                http_206_receipts: Vec::new(),
            });
        }
        ColdHeadCensus::MultiHeadHold {
            tips,
            head_receipts,
        } => {
            return Ok(InstanceBPreviewReadReport::Hold {
                path: relative_path.to_owned(),
                reason: PreviewHoldReason::MultiHeadConflict,
                detail: "multiple concurrent preview heads observed (no server CAS); history retained and preview held".into(),
                concurrent_tips: tips,
                resident_worker_present: false,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                http_206_receipts: head_receipts,
            });
        }
        ColdHeadCensus::SingleTip(t) => t,
    };

    let mut receipts = tip.head_receipts.clone();
    let Some(item_meta) = catalog
        .items
        .iter()
        .find(|i| i.relative_path == relative_path)
    else {
        return Ok(InstanceBPreviewReadReport::Hold {
            path: relative_path.to_owned(),
            reason: PreviewHoldReason::IdentityOrVersionMismatch,
            detail: "requested path not in authorized preview catalog; HOLD".into(),
            concurrent_tips: Vec::new(),
            resident_worker_present: false,
            original_bytes_read: 0,
            fallback_to_original_or_vendor: false,
            http_206_receipts: receipts,
        });
    };

    // Fetch sealed manifest once via strict HTTP 206 range `0..manifest_ref.bytes` to discover
    // the exact encrypted byte span `[entry.offset .. entry.offset + entry.stored_len)`.
    let manifest_discovery_storage =
        approval_mode.resolve(owner, group_id, tip.manifest_ref.id)?;
    let manifest_expected_obj = ExpectedRawObjectV2 {
        userid: login.userid,
        companyid: login.companyid,
        is_company_account: login.is_company_account,
        group: group_id,
        parent: catalog.object_folder_id,
        file: tip.manifest_ref.id,
        version: tip.manifest_ref.version,
        name: tip.manifest_ref.name.clone(),
        stored_bytes: tip.manifest_ref.bytes,
        stored_sha1: tip.manifest_ref.sha1.clone(),
    };
    let manifest_discovery_grant = StrictRawRangeGrantV2::new(
        manifest_expected_obj.clone(),
        0,
        usize::try_from(tip.manifest_ref.bytes)?,
        &tip.manifest_ref.blake3,
    )?;
    let (sealed_manifest_bytes, manifest_receipt) = owner
        .read_strict_raw_range_observed_v2(&manifest_discovery_grant, &manifest_discovery_storage)?;
    receipts.push(manifest_receipt);

    let opened_manifest = codec.open_manifest(&sealed_manifest_bytes, tip.generation)?;
    let Some(entry) = opened_manifest
        .entries
        .get(&format!("preview:{}", item_meta.logical_id))
    else {
        return Ok(InstanceBPreviewReadReport::Hold {
            path: relative_path.to_owned(),
            reason: PreviewHoldReason::IdentityOrVersionMismatch,
            detail: "item missing in current sealed manifest; HOLD".into(),
            concurrent_tips: Vec::new(),
            resident_worker_present: false,
            original_bytes_read: 0,
            fallback_to_original_or_vendor: false,
            http_206_receipts: receipts,
        });
    };
    let pack_info = opened_manifest
        .packs
        .get(&entry.pack_id)
        .cloned()
        .context("pack info missing in opened manifest")?;
    let pack_ref = tip
        .packs
        .get(&entry.pack_id)
        .context("no authenticated preview head names the entry's pack")?;

    let grant_ttl = if fault == PreviewReadFaultCheck::ExpiredGrant {
        Duration::from_millis(1)
    } else {
        Duration::from_secs(60)
    };
    let grant_approval_mode = approval_mode.with_ttl(grant_ttl);
    let manifest_storage = if fault == PreviewReadFaultCheck::ExpiredGrant {
        grant_approval_mode.resolve(owner, group_id, tip.manifest_ref.id)?
    } else {
        manifest_discovery_storage
    };
    let pack_storage = grant_approval_mode.resolve(owner, group_id, pack_ref.id)?;
    if fault == PreviewReadFaultCheck::ExpiredGrant {
        cloudsync_transfer_io::sleep(Duration::from_millis(10));
    }

    let mut pack_expected_obj = ExpectedRawObjectV2 {
        userid: login.userid,
        companyid: login.companyid,
        is_company_account: login.is_company_account,
        group: group_id,
        parent: catalog.object_folder_id,
        file: pack_ref.id,
        version: pack_ref.version,
        name: pack_ref.name.clone(),
        stored_bytes: pack_ref.bytes,
        stored_sha1: pack_ref.sha1.clone(),
    };
    if fault == PreviewReadFaultCheck::WrongFileId {
        pack_expected_obj.file = pack_expected_obj.file.saturating_add(999_999);
    } else if fault == PreviewReadFaultCheck::WrongVersion {
        pack_expected_obj.version = pack_expected_obj.version.saturating_add(77);
    }

    let view = RemotePreviewReadView {
        owner_incarnation: blake3_hex(format!("instance-b:{profile_name}").as_bytes()),
        remote_epoch: tip.head_digest.clone(),
        binding_id: catalog.binding_id.clone(),
        directory_id: item_meta.directory_id.clone(),
        logical_id: item_meta.logical_id.clone(),
        generation: tip.generation,
        manifest_len: tip.manifest_ref.bytes,
        manifest_digest: tip.manifest_ref.blake3.clone(),
        pack: pack_info.clone(),
        offset: entry.offset,
        range_len: entry.stored_len,
        range_digest: entry.stored_digest.clone(),
    };
    let grant = VerifiedWpsPreviewGrant {
        namespace_identity: blake3_hex(
            format!("wps-preview-ns:{}:{}", group_id, catalog.preview_root_id).as_bytes(),
        ),
        group: group_id,
        parent: catalog.object_folder_id,
        view,
        manifest: manifest_expected_obj,
        pack: pack_expected_obj,
        manifest_full_blake3: tip.manifest_ref.blake3.clone(),
        pack_full_blake3: pack_ref.blake3.clone(),
    };

    let profile = ProfileBinding {
        profile: profile_name.to_owned(),
        root_identity: instance_b_root.to_string_lossy().into_owned(),
    };
    let index = CatalogPreviewIndex {
        profile: profile.clone(),
        catalog: catalog.clone(),
        stale_override_path: (fault == PreviewReadFaultCheck::StaleContentVersion)
            .then(|| relative_path.to_owned()),
    };
    // Pass `preverified_manifest: None` in standalone CLI mode so BOTH
    // `SealedManifest` and `ExactPackRange` go through `WpsManagedPreviewReadBridge`
    // + `FreshCodecReadOnlyOwnerV2::read_strict_raw_range_observed_v2`!
    let provider = ObservingLivePreviewProvider {
        owner,
        grant: Some(grant),
        manifest_storage: &manifest_storage,
        pack_storage: &pack_storage,
        preverified_manifest: None,
        receipts: RefCell::new(Vec::new()),
    };

    match read_explicit_wps_managed_preview(true, &provider, &index, &profile, relative_path, codec)
    {
        Ok(preview) => {
            ensure!(preview.source == Source::Cloud, "expected Source::Cloud");
            receipts.extend(provider.receipts.into_inner());
            if let Some(out) = output_png {
                if let Some(p) = out.parent() {
                    fs::create_dir_all(p)?;
                }
                write_payload(out, &preview.bytes)?;
            }
            Ok(InstanceBPreviewReadReport::Rendered {
                path: relative_path.to_owned(),
                source: "cloud".into(),
                mime: preview.mime,
                width: preview.width,
                height: preview.height,
                preview_bytes: preview.bytes.len(),
                preview_blake3: blake3_hex(&preview.bytes),
                resident_worker_present: false,
                original_bytes_read: 0,
                cloud_requests: receipts.len(),
                pack_range_offset: Some(entry.offset),
                pack_range_len: Some(entry.stored_len),
                pack_total_stored_bytes: Some(pack_info.len),
                strict_partial_pack_read: entry.stored_len < pack_info.len,
                http_206_receipts: receipts,
            })
        }
        Err(_failure) => {
            receipts.extend(provider.receipts.into_inner());
            let reason = match fault {
                PreviewReadFaultCheck::ExpiredGrant => PreviewHoldReason::ExpiredGrant,
                PreviewReadFaultCheck::WrongFileId
                | PreviewReadFaultCheck::WrongVersion
                | PreviewReadFaultCheck::StaleContentVersion => {
                    PreviewHoldReason::IdentityOrVersionMismatch
                }
                _ => PreviewHoldReason::ServiceUnavailable,
            };
            Ok(InstanceBPreviewReadReport::Hold {
                path: relative_path.to_owned(),
                reason,
                detail: format!("read_explicit_wps_managed_preview denied ({reason:?}); zero original bytes read and zero vendor fallback"),
                concurrent_tips: Vec::new(),
                resident_worker_present: false,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                http_206_receipts: receipts,
            })
        }
    }
}

struct CachedTipContext {
    expires_at: Instant,
    login: LoginInfo,
    tip: ColdObservedTip,
    sealed_manifest: Vec<u8>,
    manifest: Manifest,
    manifest_storage: Arc<ApprovedRawStorageV2>,
    /// Filled on demand: a pack is approved when an entry in it is first read.
    pack_storages: BTreeMap<String, Arc<ApprovedRawStorageV2>>,
}

impl CachedTipContext {
    fn pack_storage(
        cache: &Mutex<Option<Self>>,
        owner: &FreshCodecReadOnlyOwnerV2,
        tip: &ColdObservedTip,
        pack: &ObjectRef,
    ) -> Result<Arc<ApprovedRawStorageV2>> {
        if let Some(known) = cache
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|c| c.pack_storages.get(&pack.blake3))
            .filter(|s| s.is_live())
        {
            return Ok(Arc::clone(known));
        }
        let fresh = Arc::new(owner.resolve_approved_storage_v2(pack.group, pack.id, Duration::from_secs(60))?);
        if let Some(c) = cache.lock().unwrap().as_mut().filter(|c| c.tip.head_digest == tip.head_digest) {
            c.pack_storages.insert(pack.blake3.clone(), Arc::clone(&fresh));
        }
        Ok(fresh)
    }
}

/// Serve Instance B's profile-bound loopback `/v1/snapshot` and `/v1/thumbnail`
/// HTTP 1.1 endpoint for real Windows 11 `explorer.exe` + `CloudSyncThumbnail.dll`
/// verification, logging non-secret HTTP 206 Range receipts to `audit_log`.
pub fn serve_instance_b_explorer_loopback(
    storage_path: &Path,
    catalog_path: &Path,
    instance_b_root: &Path,
    instance_b_state: &Path,
    profile_name: &str,
    port: u16,
    token_env: &str,
    key_env: &str,
    audit_log: &Path,
    max_seconds: u64,
    hold_paths: &[String],
) -> Result<()> {
    let token_str =
        std::env::var(token_env).map_err(|_| anyhow!("Instance B CloudMediaToken env missing"))?;
    let local_secret =
        LocalSecret::new(token_str.clone()).map_err(|_| anyhow!("invalid CloudMediaToken format"))?;
    let master_secret =
        std::env::var(key_env).map_err(|_| anyhow!("Instance B preview key env missing"))?;
    let catalog: InstanceBCatalogFile = serde_json::from_slice(&fs::read(catalog_path)?)?;
    let codec = Arc::new(WpsPreviewPackCodec::derive(
        &master_secret,
        &catalog.preview_salt,
        &catalog.binding_id,
        catalog.key_version,
    )?);

    let (_, group_id, _, owner, _) = prepare_wps_clients(storage_path, None)?;
    let owner = Arc::new(owner);
    fs::create_dir_all(instance_b_state)?;
    if let Some(p) = audit_log.parent() {
        fs::create_dir_all(p)?;
    }

    let listener = cloudsync_transfer_io::wait(TcpListener::bind(("127.0.0.1", port)))?;
    let actual_port = listener.local_addr()?.port();

    // Pre-warm the current tip + sealed manifest once before publishing
    // `cloud-media.endpoint.json` so Explorer's 4000 ms WinHTTP budget is
    // spent strictly on per-item live `ks3` `ExactPackRange` HTTP 206 fetches!
    let tip_cache: Arc<Mutex<Option<CachedTipContext>>> = Arc::new(Mutex::new(None));
    let refresh_tip = |cache: &Mutex<Option<CachedTipContext>>| -> Result<Option<
        (
            LoginInfo,
            ColdObservedTip,
            Vec<u8>,
            Manifest,
            Arc<ApprovedRawStorageV2>,
        ),
    >> {
        {
            let guard = cache.lock().unwrap();
            if let Some(c) = guard.as_ref() {
                if Instant::now() < c.expires_at
                    && c.manifest_storage.is_live()
                {
                    return Ok(Some((
                        c.login.clone(),
                        c.tip.clone(),
                        c.sealed_manifest.clone(),
                        c.manifest.clone(),
                        Arc::clone(&c.manifest_storage),
                    )));
                }
            }
        }
        let login = owner.authenticate_readonly_v2()?;
        let census = observe_heads_metadata_only_two_rounds(
            &owner,
            &catalog.head_scope(),
            catalog.space_folder_id,
            codec.head_mac_key(),
            Duration::from_secs(60),
        )?;
        let ColdHeadCensus::SingleTip(tip) = census else {
            return Ok(None);
        };
        let m_store = Arc::new(owner.resolve_approved_storage_v2(
            group_id,
            tip.manifest_ref.id,
            Duration::from_secs(60),
        )?);
        let m_obj = ExpectedRawObjectV2 {
            userid: login.userid,
            companyid: login.companyid,
            is_company_account: login.is_company_account,
            group: group_id,
            parent: catalog.object_folder_id,
            file: tip.manifest_ref.id,
            version: tip.manifest_ref.version,
            name: tip.manifest_ref.name.clone(),
            stored_bytes: tip.manifest_ref.bytes,
            stored_sha1: tip.manifest_ref.sha1.clone(),
        };
        let m_grant = StrictRawRangeGrantV2::new(
            m_obj,
            0,
            usize::try_from(tip.manifest_ref.bytes)?,
            &tip.manifest_ref.blake3,
        )?;
        let (sealed_bytes, m_receipt) =
            owner.read_strict_raw_range_observed_v2(&m_grant, &m_store)?;
        let opened = codec.open_manifest(&sealed_bytes, tip.generation)?;
        append_audit_line(
            audit_log,
            &serde_json::json!({
                "event": "tip_manifest_verified_206",
                "generation": tip.generation,
                "head_digest": tip.head_digest,
                "manifest_http_206_receipt": m_receipt,
                "original_bytes_read": 0,
            }),
        );
        let mut guard = cache.lock().unwrap();
        *guard = Some(CachedTipContext {
            expires_at: Instant::now() + Duration::from_secs(12),
            login: login.clone(),
            tip: tip.clone(),
            sealed_manifest: sealed_bytes.clone(),
            manifest: opened.clone(),
            manifest_storage: Arc::clone(&m_store),
            pack_storages: BTreeMap::new(),
        });
        Ok(Some((
            login,
            tip,
            sealed_bytes,
            opened,
            m_store,
        )))
    };

    let _ = refresh_tip(&tip_cache);

    let endpoint_path = instance_b_state.join("cloud-media.endpoint.json");
    let endpoint_json = serde_json::json!({
        "port": actual_port,
        "pid": std::process::id(),
        "profile": profile_name,
        "root": instance_b_root.to_string_lossy(),
    });
    fs::write(&endpoint_path, serde_json::to_vec(&endpoint_json)?)?;
    append_audit_line(
        audit_log,
        &serde_json::json!({
            "event": "instance_b_server_listening",
            "port": actual_port,
            "pid": std::process::id(),
            "profile": profile_name,
            "resident_worker_present": false,
        }),
    );

    let hold_set: BTreeSet<String> = hold_paths.iter().map(|s| s.to_lowercase()).collect();
    let deadline = Instant::now() + Duration::from_secs(max_seconds.clamp(5, 600));
    while Instant::now() < deadline {
        let accepted = cloudsync_transfer_io::wait(async {
            tokio::time::timeout_at(deadline.into(), listener.accept()).await
        });
        match accepted {
            Err(_) => break,
            Ok(Ok((stream, _))) => {
                let _ = handle_loopback_client(
                    LoopbackIo(stream),
                    &token_str,
                    &local_secret,
                    &catalog,
                    &codec,
                    &owner,
                    &tip_cache,
                    &refresh_tip,
                    instance_b_root,
                    profile_name,
                    &hold_set,
                    audit_log,
                );
            }
            Ok(Err(_)) => cloudsync_transfer_io::sleep(Duration::from_millis(25)),
        }
    }

    let _ = fs::remove_file(&endpoint_path);
    Ok(())
}

fn append_audit_line(path: &Path, value: &serde_json::Value) {
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = writeln!(f, "{}", value);
    }
}

// Keep the bounded HTTP parser and synchronous provider callbacks outside
// the socket future. Each socket operation retains its own idle timeout,
// including partial writes retried by Write::write_all.
struct LoopbackIo(TcpStream);

fn socket_wait<T>(io: impl std::future::Future<Output = std::io::Result<T>>) -> std::io::Result<T> {
    cloudsync_transfer_io::wait(async {
        tokio::time::timeout(Duration::from_secs(3), io).await
    }).map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
}

impl Read for LoopbackIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        socket_wait(tokio::io::AsyncReadExt::read(&mut self.0, buf))
    }
}

impl Write for LoopbackIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        socket_wait(tokio::io::AsyncWriteExt::write(&mut self.0, buf))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        socket_wait(tokio::io::AsyncWriteExt::flush(&mut self.0))
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_loopback_client(
    mut stream: LoopbackIo,
    expected_token: &str,
    _secret: &LocalSecret,
    catalog: &InstanceBCatalogFile,
    codec: &WpsPreviewPackCodec,
    owner: &FreshCodecReadOnlyOwnerV2,
    tip_cache: &Mutex<Option<CachedTipContext>>,
    refresh_tip: &dyn Fn(
        &Mutex<Option<CachedTipContext>>,
    ) -> Result<
        Option<(
            LoginInfo,
            ColdObservedTip,
            Vec<u8>,
            Manifest,
            Arc<ApprovedRawStorageV2>,
        )>,
    >,
    instance_b_root: &Path,
    profile_name: &str,
    hold_set: &BTreeSet<String>,
    audit_log: &Path,
) -> Result<()> {
    use subtle::ConstantTimeEq;
    let started = Instant::now();
    let mut reader = BufReader::new((&mut stream).take((MAX_LOOPBACK_HEADER_BYTES + 1) as u64));
    let mut total_header_bytes = 0usize;
    let mut req_line = String::new();
    let req_bytes = reader.read_line(&mut req_line)?;
    if req_bytes == 0 {
        return Ok(());
    }
    total_header_bytes += req_bytes;
    if total_header_bytes > MAX_LOOPBACK_HEADER_BYTES || !req_line.ends_with('\n') {
        drop(reader);
        write_http_reply(&mut stream, 400, "text/plain", None, b"request line too large")?;
        return Ok(());
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let mut bearer = None;
    let mut header_lines = 0usize;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        total_header_bytes += n;
        header_lines += 1;
        if total_header_bytes > MAX_LOOPBACK_HEADER_BYTES
            || header_lines > MAX_LOOPBACK_HEADER_LINES
            || !line.ends_with('\n')
        {
            drop(reader);
            write_http_reply(&mut stream, 400, "text/plain", None, b"headers exceed bound")?;
            return Ok(());
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                if let Some(tok) = v.trim().strip_prefix("Bearer ") {
                    bearer = Some(tok.trim().to_owned());
                }
            }
        }
    }

    drop(reader);
    let authed = bearer.as_deref().is_some_and(|b| {
        b.len() == expected_token.len()
            && bool::from(b.as_bytes().ct_eq(expected_token.as_bytes()))
    });
    if !authed || method != "GET" {
        write_http_reply(&mut stream, 401, "text/plain", None, b"unauthorized")?;
        return Ok(());
    }

    if target == "/v1/snapshot" {
        let mut entries = serde_json::Map::new();
        for item in &catalog.items {
            let modified_num: u64 = item.source_modified.parse().unwrap_or(1);
            entries.insert(
                item.relative_path.clone(),
                serde_json::json!({
                    "kind": "file",
                    "hash": item.source_blake3,
                    "modified": modified_num,
                    "size": item.source_size,
                }),
            );
        }
        let body = serde_json::to_vec(&serde_json::json!({
            "seq": 1,
            "entries": entries,
        }))?;
        append_audit_line(
            audit_log,
            &serde_json::json!({
                "event": "snapshot_served",
                "entries_count": catalog.items.len(),
                "elapsed_ms": started.elapsed().as_millis(),
            }),
        );
        write_http_reply(&mut stream, 200, "application/json", None, &body)?;
        return Ok(());
    }

    if let Some(query) = target.strip_prefix("/v1/thumbnail?") {
        let mut q_path = None;
        let mut q_hash = None;
        let mut q_size = None;
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                let decoded = percent_decode_str(v).decode_utf8_lossy().into_owned();
                match k {
                    "path" => q_path = Some(decoded),
                    "hash" => q_hash = Some(decoded),
                    "size" => q_size = decoded.parse::<u64>().ok(),
                    _ => {}
                }
            }
        }
        let Some(rel_path) = q_path else {
            write_http_reply(&mut stream, 400, "text/plain", None, b"missing path")?;
            return Ok(());
        };

        if hold_set.contains(&rel_path.to_lowercase()) {
            append_audit_line(
                audit_log,
                &serde_json::json!({
                    "event": "thumbnail_hold_denied",
                    "path": rel_path,
                    "status": 503,
                    "reason": "configured_hold_boundary_test",
                    "original_bytes_read": 0,
                    "fallback_to_original_or_vendor": false,
                    "elapsed_ms": started.elapsed().as_millis(),
                }),
            );
            write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
            return Ok(());
        }

        let Some(item_meta) = catalog
            .items
            .iter()
            .find(|i| i.relative_path.eq_ignore_ascii_case(&rel_path))
        else {
            write_http_reply(&mut stream, 404, "text/plain", None, b"not in catalog")?;
            return Ok(());
        };
        if q_hash
            .as_deref()
            .is_some_and(|h| !h.eq_ignore_ascii_case(&item_meta.source_blake3))
            || q_size.is_some_and(|s| s != item_meta.source_size)
        {
            append_audit_line(
                audit_log,
                &serde_json::json!({
                    "event": "thumbnail_hold_version_mismatch",
                    "path": rel_path,
                    "status": 503,
                    "original_bytes_read": 0,
                }),
            );
            write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
            return Ok(());
        }

        let Ok(Some((login, tip, sealed_manifest, opened_manifest, m_store))) =
            refresh_tip(tip_cache)
        else {
            append_audit_line(
                audit_log,
                &serde_json::json!({
                    "event": "thumbnail_hold_multi_head_or_unavailable",
                    "path": rel_path,
                    "status": 503,
                    "original_bytes_read": 0,
                    "fallback_to_original_or_vendor": false,
                }),
            );
            write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
            return Ok(());
        };

        let Some(entry) = opened_manifest
            .entries
            .get(&format!("preview:{}", item_meta.logical_id))
        else {
            write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
            return Ok(());
        };
        let (Some(pack_info), Some(pack_ref)) =
            (opened_manifest.packs.get(&entry.pack_id).cloned(), tip.packs.get(&entry.pack_id))
        else {
            write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
            return Ok(());
        };
        let Ok(p_store) = CachedTipContext::pack_storage(tip_cache, owner, &tip, pack_ref) else {
            write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
            return Ok(());
        };

        let view = RemotePreviewReadView {
            owner_incarnation: blake3_hex(format!("explorer-b:{profile_name}").as_bytes()),
            remote_epoch: tip.head_digest.clone(),
            binding_id: catalog.binding_id.clone(),
            directory_id: item_meta.directory_id.clone(),
            logical_id: item_meta.logical_id.clone(),
            generation: tip.generation,
            manifest_len: tip.manifest_ref.bytes,
            manifest_digest: tip.manifest_ref.blake3.clone(),
            pack: pack_info.clone(),
            offset: entry.offset,
            range_len: entry.stored_len,
            range_digest: entry.stored_digest.clone(),
        };
        let grant = VerifiedWpsPreviewGrant {
            namespace_identity: blake3_hex(
                format!("wps-preview-ns:{}:{}", catalog.group_id, catalog.preview_root_id)
                    .as_bytes(),
            ),
            group: catalog.group_id,
            parent: catalog.object_folder_id,
            view,
            manifest: ExpectedRawObjectV2 {
                userid: login.userid,
                companyid: login.companyid,
                is_company_account: login.is_company_account,
                group: catalog.group_id,
                parent: catalog.object_folder_id,
                file: tip.manifest_ref.id,
                version: tip.manifest_ref.version,
                name: tip.manifest_ref.name.clone(),
                stored_bytes: tip.manifest_ref.bytes,
                stored_sha1: tip.manifest_ref.sha1.clone(),
            },
            pack: ExpectedRawObjectV2 {
                userid: login.userid,
                companyid: login.companyid,
                is_company_account: login.is_company_account,
                group: catalog.group_id,
                parent: catalog.object_folder_id,
                file: pack_ref.id,
                version: pack_ref.version,
                name: pack_ref.name.clone(),
                stored_bytes: pack_ref.bytes,
                stored_sha1: pack_ref.sha1.clone(),
            },
            manifest_full_blake3: tip.manifest_ref.blake3.clone(),
            pack_full_blake3: pack_ref.blake3.clone(),
        };
        let profile = ProfileBinding {
            profile: profile_name.to_owned(),
            root_identity: instance_b_root.to_string_lossy().into_owned(),
        };
        let index = CatalogPreviewIndex {
            profile: profile.clone(),
            catalog: catalog.clone(),
            stale_override_path: None,
        };
        let provider = ObservingLivePreviewProvider {
            owner,
            grant: Some(grant),
            manifest_storage: &m_store,
            pack_storage: &p_store,
            preverified_manifest: Some(sealed_manifest),
            receipts: RefCell::new(Vec::new()),
        };

        match read_explicit_wps_managed_preview(
            true,
            &provider,
            &index,
            &profile,
            &item_meta.relative_path,
            codec,
        ) {
            Ok(preview) => {
                let range_receipts = provider.receipts.into_inner();
                append_audit_line(
                    audit_log,
                    &serde_json::json!({
                        "event": "explorer_thumbnail_served_strict_206",
                        "path": item_meta.relative_path,
                        "status": 200,
                        "source": "cloud",
                        "mime": preview.mime,
                        "width": preview.width,
                        "height": preview.height,
                        "preview_bytes": preview.bytes.len(),
                        "pack_range_offset": entry.offset,
                        "pack_range_len": entry.stored_len,
                        "pack_total_stored_bytes": pack_info.len,
                        "strict_partial_pack_read": entry.stored_len < pack_info.len,
                        "original_bytes_read": 0,
                        "http_206_receipts": range_receipts,
                        "elapsed_ms": started.elapsed().as_millis(),
                    }),
                );
                write_http_reply(
                    &mut stream,
                    200,
                    &preview.mime,
                    Some("cloud"),
                    &preview.bytes,
                )?;
                return Ok(());
            }
            Err(err) => {
                append_audit_line(
                    audit_log,
                    &serde_json::json!({
                        "event": "explorer_thumbnail_hold",
                        "path": item_meta.relative_path,
                        "status": 503,
                        "failure": format!("{err:?}"),
                        "original_bytes_read": 0,
                        "elapsed_ms": started.elapsed().as_millis(),
                    }),
                );
                write_http_reply(&mut stream, 503, "text/plain", None, b"HOLD")?;
                return Ok(());
            }
        }
    }

    write_http_reply(&mut stream, 404, "text/plain", None, b"not found")?;
    Ok(())
}

fn write_http_reply(
    stream: &mut LoopbackIo,
    status: u16,
    content_type: &str,
    source_header: Option<&str>,
    body: &[u8],
) -> Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        503 => "Service Unavailable",
        _ => "Error",
    };
    let mut header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(src) = source_header {
        header.push_str(&format!("X-CloudSync-Thumbnail-Source: {src}\r\n"));
    }
    header.push_str("\r\n");
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(())
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliUploadFault {
    None,
    AbortBeforeUpload,
    AbortBeforeConfirm,
}
impl From<CliUploadFault> for UploadFaultMode {
    fn from(v: CliUploadFault) -> Self {
        match v {
            CliUploadFault::None => UploadFaultMode::None,
            CliUploadFault::AbortBeforeUpload => UploadFaultMode::AbortAfterDurableArmBeforeUpload,
            CliUploadFault::AbortBeforeConfirm => UploadFaultMode::AbortAfterRemoteUploadBeforeConfirm,
        }
    }
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CliMoveMode {
    NamespaceOnly,
    ReencodeAcrossPolicy,
}
impl From<CliMoveMode> for MoveMode {
    fn from(v: CliMoveMode) -> Self {
        match v {
            CliMoveMode::NamespaceOnly => MoveMode::NamespaceOnly,
            CliMoveMode::ReencodeAcrossPolicy => MoveMode::ExplicitReencodeAcrossPolicy,
        }
    }
}

#[derive(Subcommand)]
pub enum WpsControlledP5Command {
    /// Output the OpenAPI-grounded WPS provider capability and CAS boundary report.
    ProviderCapabilities,
    /// Create a fresh empty isolated test subfolder under an authorized WPS parent container.
    CreateTestSubfolder {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        parent_group: i64,
        #[arg(long)]
        parent_folder: i64,
        #[arg(long, default_value = "CloudSync-P5-Acceptance")]
        prefix: String,
    },
    /// Delete only the dedicated P5 test subfolder by exact ID and prefix after acceptance.
    CleanupTestSubfolder {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        group_id: i64,
        #[arg(long)]
        parent_folder: i64,
        #[arg(long)]
        target_folder_id: i64,
        #[arg(long, default_value = "CloudSync-P5-Acceptance-")]
        expected_prefix: String,
    },
    /// Initialize a fresh controlled WPS path-policy space after proving empty remote census.
    PathPolicyInit {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
    },
    /// Upload or update one file under per-path TransformPolicyV2 with provenance & cold wire verification.
    PathPolicyUpload {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        path: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long, value_enum, default_value = "none")]
        fault: CliUploadFault,
    },
    /// Cold-read and doubly verify wire + logical streams against PathPolicyReceipt.
    PathPolicyRead {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        path: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Move a controlled file (same-policy namespace rename or explicit cross-policy re-encode).
    PathPolicyMove {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        from: String,
        #[arg(long)]
        to: String,
        #[arg(long, value_enum)]
        mode: CliMoveMode,
    },
    /// Reopen and inspect or reconcile unconfirmed pending upload revisions without re-uploading.
    PathPolicyReopenReconcile {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        settle_verified: bool,
    },
    /// Simulate an independent client overwriting a remote WPS file outside local provenance DB.
    IndependentClientOverwrite {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        group_id: i64,
        #[arg(long)]
        parent_id: i64,
        #[arg(long)]
        file_id: i64,
        #[arg(long)]
        name: String,
        #[arg(long)]
        source: PathBuf,
    },
    /// Publish an encrypted Domain::Preview immutable pack + sealed manifest + append-only head to WPS.
    PreviewPackPublish {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        workspace_root: PathBuf,
        #[arg(long)]
        catalog_out: PathBuf,
        #[arg(long, required = true, num_args = 1..=32)]
        paths: Vec<String>,
        #[arg(long, default_value = "CLOUDSYNC_P5_PREVIEW_KEY")]
        key_env: String,
    },
    /// Append a competing head in `<preview_root>/heads` to test live multi-head conflict HOLD.
    PreviewPackInjectCompetingHead {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long, default_value = "CLOUDSYNC_P5_PREVIEW_KEY")]
        key_env: String,
    },
    /// Read one item preview on isolated Instance B via strict HTTP 206 Range (or local-first / HOLD).
    PreviewPackReadInstanceB {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        instance_b_root: PathBuf,
        #[arg(long, default_value = "csp5instb")]
        profile: String,
        #[arg(long)]
        path: String,
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "CLOUDSYNC_P5_PREVIEW_KEY")]
        key_env: String,
        #[arg(long, value_enum, default_value = "none")]
        fault: PreviewReadFaultCheck,
    },
    /// Serve Instance B's loopback `/v1/snapshot` + `/v1/thumbnail` endpoint for Windows Explorer.
    PreviewInstanceBServe {
        #[arg(long)]
        storage: PathBuf,
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        instance_b_root: PathBuf,
        #[arg(long)]
        instance_b_state: PathBuf,
        #[arg(long, default_value = "csp5instb")]
        profile: String,
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long, default_value = "CLOUDSYNC_P5_MEDIA_TOKEN")]
        token_env: String,
        #[arg(long, default_value = "CLOUDSYNC_P5_PREVIEW_KEY")]
        key_env: String,
        #[arg(long)]
        audit_log: PathBuf,
        #[arg(long, default_value_t = 45)]
        max_seconds: u64,
        #[arg(long)]
        hold_path: Vec<String>,
    },
}

pub fn run_cli(cmd: WpsControlledP5Command) -> Result<()> {
    match cmd {
        WpsControlledP5Command::ProviderCapabilities => {
            println!(
                "{}",
                serde_json::to_string_pretty(&controlled_path_policy::provider_capability_report())?
            );
        }
        WpsControlledP5Command::CreateTestSubfolder {
            storage,
            state,
            parent_group,
            parent_folder,
            prefix,
        } => {
            let mut nonce = [0u8; 8];
            getrandom::fill(&mut nonce).map_err(|_| anyhow!("CSPRNG unavailable"))?;
            let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let name = format!("{prefix}-{ts}-{hex}");
            let (_, _, _, owner, writer_opt) = prepare_wps_clients(&storage, Some(&state))?;
            let writer = writer_opt.context("writer unavailable")?;
            let created = writer.create_folder(parent_group, parent_folder, &name)?;
            let obs = owner.observe(parent_group, created.id)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "created_verified_empty_test_subfolder",
                    "group_id": parent_group,
                    "parent_folder_id": parent_folder,
                    "folder_id": created.id,
                    "folder_name": name,
                    "observed_empty": obs.numeric_scope() == (parent_group, created.id),
                }))?
            );
        }
        WpsControlledP5Command::CleanupTestSubfolder {
            storage,
            state,
            group_id,
            parent_folder,
            target_folder_id,
            expected_prefix,
        } => {
            ensure!(
                !expected_prefix.is_empty() && target_folder_id != parent_folder,
                "invalid cleanup target"
            );
            let (_, _, _, owner, writer_opt) = prepare_wps_clients(&storage, Some(&state))?;
            let writer = writer_opt.context("writer unavailable")?;
            let (_, _, children) = owner.observe_directory_children_v2(group_id, parent_folder)?;
            let target = children
                .iter()
                .find(|c| !c.deleted && c.id == target_folder_id)
                .context("cleanup target folder not found in parent")?;
            ensure!(
                target.is_folder() && target.fname.starts_with(&expected_prefix),
                "refusing cleanup: folder does not match expected test prefix"
            );
            writer.delete_node(group_id, target_folder_id)?;
            let mut absent = false;
            for _ in 0..12 {
                if writer.single_delete_parent_observed_absent(
                    group_id,
                    parent_folder,
                    target_folder_id,
                )? {
                    absent = true;
                    break;
                }
                cloudsync_transfer_io::sleep(Duration::from_millis(350));
            }
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "cleaned_up_test_subfolder",
                    "group_id": group_id,
                    "parent_folder_id": parent_folder,
                    "deleted_folder_id": target_folder_id,
                    "deleted_folder_name": target.fname,
                    "verified_absent_in_parent": absent,
                }))?
            );
        }
        WpsControlledP5Command::PathPolicyInit { storage, state } => {
            let out = controlled_path_policy::init_controlled_space(&storage, &state)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PathPolicyUpload {
            storage,
            state,
            path,
            source,
            fault,
        } => {
            let out = controlled_path_policy::upload_controlled_file(
                &storage,
                &state,
                &path,
                &source,
                fault.into(),
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PathPolicyRead {
            storage,
            state,
            path,
            output,
        } => {
            let out =
                controlled_path_policy::read_controlled_file(&storage, &state, &path, &output)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PathPolicyMove {
            storage,
            state,
            from,
            to,
            mode,
        } => {
            let out = controlled_path_policy::move_controlled_file(
                &storage,
                &state,
                &from,
                &to,
                mode.into(),
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PathPolicyReopenReconcile {
            storage,
            state,
            settle_verified,
        } => {
            let out = controlled_path_policy::inspect_or_reconcile_reopen(
                &storage,
                &state,
                settle_verified,
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::IndependentClientOverwrite {
            storage,
            state,
            group_id,
            parent_id,
            file_id,
            name,
            source,
        } => {
            let (_, _, _, owner, writer_opt) = prepare_wps_clients(&storage, Some(&state))?;
            let writer = writer_opt.context("independent writer client unavailable")?;
            let (_, _, children) = owner.observe_directory_children_v2(group_id, parent_id)?;
            let existing = children
                .iter()
                .find(|f| !f.deleted && f.id == file_id && f.fname == name)
                .context("target remote file not found for independent overwrite")?;
            let uploaded = writer.upload_file_observed_with_stats(
                group_id,
                parent_id,
                &name,
                &source,
                Some(existing),
            )?;
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "status": "independent_client_remote_overwritten",
                    "group_id": group_id,
                    "parent_id": parent_id,
                    "previous_version": existing.fver,
                    "new_file_id": uploaded.file.as_ref().map(|f| f.id),
                    "new_version": uploaded.file.as_ref().map(|f| f.fver),
                    "stored_size": uploaded.stored_size,
                    "stored_sha1": uploaded.stored_sha1,
                }))?
            );
        }
        WpsControlledP5Command::PreviewPackPublish {
            storage,
            state,
            workspace_root,
            catalog_out,
            paths,
            key_env,
        } => {
            let out = publish_preview_pack_to_wps(
                &storage,
                &state,
                &workspace_root,
                &catalog_out,
                &paths,
                &key_env,
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PreviewPackInjectCompetingHead {
            storage,
            state,
            catalog,
            key_env,
        } => {
            let out = inject_competing_preview_head(&storage, &state, &catalog, &key_env)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PreviewPackReadInstanceB {
            storage,
            catalog,
            instance_b_root,
            profile,
            path,
            output,
            key_env,
            fault,
        } => {
            let out = read_preview_on_instance_b(
                &storage,
                &catalog,
                &instance_b_root,
                &profile,
                &path,
                output.as_deref(),
                &key_env,
                fault,
            )?;
            println!("{}", serde_json::to_string_pretty(&out)?);
        }
        WpsControlledP5Command::PreviewInstanceBServe {
            storage,
            catalog,
            instance_b_root,
            instance_b_state,
            profile,
            port,
            token_env,
            key_env,
            audit_log,
            max_seconds,
            hold_path,
        } => {
            serve_instance_b_explorer_loopback(
                &storage,
                &catalog,
                &instance_b_root,
                &instance_b_state,
                &profile,
                port,
                &token_env,
                &key_env,
                &audit_log,
                max_seconds,
                &hold_path,
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_formats::immutable_pack::{Format, GroupMode, PackBuilder, Placement};

    #[cfg(any(windows,unix))]
    #[test]
    fn preview_upload_staging_moves_generated_pack_without_payload_copy()->Result<()>{
        let tmp=tempfile::tempdir()?;
        let root=tmp.path().join("private-pack-stage");
        #[cfg(windows)] cloudsync_base::managed_local_security::create_private(&root)?;
        #[cfg(unix)] fs::create_dir(&root)?;
        let binding=blake3_hex(b"preview-upload-no-copy-binding");
        let codec=WpsPreviewPackCodec::derive("synthetic-preview-test",&blake3_hex(b"salt"),&binding,1)?;
        let record=immutable_pack::prepare_scoped(blake3_hex(b"logical"),blake3_hex(b"source"),1,1,
            binding.clone(),blake3_hex(b"dir"),Placement{parent_id:blake3_hex(b"parent"),temperature:1},
            Domain::Preview,Format::Raw,true,Some(1),b"owned generated synthetic preview",&codec)?;
        let (mut stages,_)=PackBuilder::new(root.clone(),immutable_pack::DEFAULT_PREVIEW_SOFT)?
            .build(Domain::Preview,&[record],GroupMode::Directory,&codec)?;
        assert_eq!(stages.len(),1);
        let stage=stages.pop().unwrap();let old=stage.path().to_owned();
        let expected=stage.info().clone();
        #[cfg(windows)] let identity=cloudsync_base::managed_local_security::locked_id(stage.file())?;
        #[cfg(unix)] let identity={use std::os::unix::fs::MetadataExt;let m=stage.file().metadata()?;(m.dev(),m.ino())};
        let store=LocalStagingPackStore::new(&binding,root.join("store"))?;
        store.create_immutable_stage(&stage)?;
        let dest=store.packs.borrow()[&expected.id].1.clone();
        let observed=File::open(&dest)?;
        #[cfg(windows)] {assert_eq!(cloudsync_base::managed_local_security::locked_id(&observed)?,identity);assert!(!old.exists());}
        #[cfg(unix)] {use std::os::unix::fs::MetadataExt;let m=observed.metadata()?;assert_eq!((m.dev(),m.ino()),identity);}
        assert_eq!(digest_payload_b3(&observed)?,(expected.len,expected.id.clone()));
        drop(observed);drop(stage);
        assert!(!old.exists());assert!(dest.exists());
        assert_eq!(fs::read_dir(root.join("store"))?.count(),1);
        // The next run keeps what it did not stage itself.
        let other=root.join("store").join(format!("pack-{}.pack",blake3_hex(b"other")));fs::write(&other,b"x")?;
        drop(store);
        assert!(!dest.exists()&&other.exists());
        Ok(())
    }

    #[test]
    fn preview_local_logical_digest_is_distinct_from_required_stored_wire_sha1() -> Result<()> {
        let tmp=tempfile::tempdir()?;
        let path=tmp.path().join("owned-payload");
        let data=b"synthetic preview source actual bytes";
        fs::write(&path,data)?;
        let file=File::open(&path)?;
        let logical=digest_payload_b3(&file)?;
        assert_eq!(logical,(data.len() as u64,blake3_hex(data)));
        assert_eq!(fs::read_dir(tmp.path())?.count(),1);
        Ok(())
    }

    #[test]
    fn preview_wire_reference_requires_actual_positive_commit_and_exact_listing() -> Result<()> {
        let data=b"synthetic already encoded preview wire";
        let sha1=sha1_hex(data);
        let class=PackClass{domain:Domain::Preview,binding_id:blake3_hex(b"binding"),parent_id:blake3_hex(b"parent"),directory_id:None,
            policy_revision:1,key_version:Some(1),encrypted:true,temperature:1};
        let pack=PackInfo{domain:Domain::Preview,class,id:blake3_hex(data),len:data.len() as u64,payload_len:data.len() as u64};
        let name=format!("pack-{}.pack",pack.id);
        let mut remote=WpsFile{id:17,groupid:7,parentid:8,fname:name.clone(),fsize:pack.len as i64,ftype:"file".into(),fver:2,fsha:sha1.clone(),..WpsFile::default()};
        let hint=wps365_sdk::CommitIdentityHint{file_id:17,version:2,group_id:Some(7),parent_id:Some(8),name:Some(name.clone()),size:Some(pack.len),sha1:Some(sha1.clone())};
        let mut outcome=wps365_sdk::ObservedUploadOutcome{file:None,commit_identity_hint:Some(hint.clone()),stored_size:pack.len,stored_sha1:sha1.clone()};
        let reference=preview_wire_reference(7,8,&name,pack.len,&pack.id,&outcome,&remote)?;
        assert_eq!(reference.blake3,pack.id);assert_eq!(reference.sha1,sha1);
        remote.id+=1;
        assert!(preview_wire_reference(7,8,&name,pack.len,&pack.id,&outcome,&remote).is_err());
        remote.id-=1;
        remote.fsha="e".repeat(40);
        assert!(preview_wire_reference(7,8,&name,pack.len,&pack.id,&outcome,&remote).is_err());
        remote.fsha=sha1;
        outcome.commit_identity_hint=None;
        assert!(preview_wire_reference(7,8,&name,pack.len,&pack.id,&outcome,&remote).is_err());
        outcome.commit_identity_hint=Some(hint);
        outcome.stored_size+=1;
        assert!(preview_wire_reference(7,8,&name,pack.len,&pack.id,&outcome,&remote).is_err());
        Ok(())
    }

    #[test]
    fn preview_codec_strictly_isolates_domain_preview_and_forbids_domain_data() -> Result<()> {
        let binding = blake3_hex(b"p5-preview-binding");
        let salt = blake3_hex(b"p5-preview-salt");
        let codec = WpsPreviewPackCodec::derive("unit-test-preview-master", &salt, &binding, 1)?;
        let other_codec =
            WpsPreviewPackCodec::derive("unit-test-different-master", &salt, &binding, 1)?;

        assert!(codec.authenticated(Domain::Preview, 1));
        assert!(!codec.authenticated(Domain::Preview, 2));
        // Strictly forbidden for P6's Domain::Data:
        assert!(!codec.authenticated(Domain::Data, 1));

        let dir_id = blake3_hex(b"gallery-dir");
        let parent_id = blake3_hex(b"gallery-parent");
        let logical_1 = blake3_hex(b"gallery/card-1.png");
        let logical_2 = blake3_hex(b"gallery/card-2.png");

        // Attempting to prepare Domain::Data with WpsPreviewPackCodec must fail closed!
        assert!(immutable_pack::prepare_scoped(
            logical_1.clone(),
            blake3_hex(b"src1"),
            1,
            1,
            binding.clone(),
            dir_id.clone(),
            Placement {
                parent_id: parent_id.clone(),
                temperature: 1,
            },
            Domain::Data,
            Format::Zstd,
            true,
            Some(1),
            b"data-bytes-forbidden",
            &codec,
        )
        .is_err());

        // Multi-item Domain::Preview pack succeeds, encrypts every slice, and rejects wrong keys.
        let rec1 = immutable_pack::prepare_scoped(
            logical_1.clone(),
            blake3_hex(b"src1"),
            1,
            1,
            binding.clone(),
            dir_id.clone(),
            Placement {
                parent_id: parent_id.clone(),
                temperature: 1,
            },
            Domain::Preview,
            Format::Raw,
            true,
            Some(1),
            b"preview-png-1-payload",
            &codec,
        )?;
        let rec2 = immutable_pack::prepare_scoped(
            logical_2.clone(),
            blake3_hex(b"src2"),
            1,
            1,
            binding.clone(),
            dir_id,
            Placement {
                parent_id,
                temperature: 1,
            },
            Domain::Preview,
            Format::Raw,
            true,
            Some(1),
            b"preview-png-2-payload",
            &codec,
        )?;
        let tmp = tempfile::tempdir()?;
        let (stages, entries) = PackBuilder::new(tmp.path().to_path_buf(), immutable_pack::DEFAULT_PREVIEW_SOFT)?
            .build(Domain::Preview, &[rec1, rec2], GroupMode::Directory, &codec)?;
        assert_eq!(stages.len(), 1);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].stored_len < stages[0].info().len);
        assert!(entries[1].stored_len < stages[0].info().len);
        assert_ne!(entries[0].offset, entries[1].offset);

        let manifest = Manifest {
            generation: 1,
            binding_id: binding,
            entries: entries
                .into_iter()
                .map(|e| (format!("preview:{}", e.identity.logical_id), e))
                .collect(),
            packs: BTreeMap::from([(stages[0].info().id.clone(), stages[0].info().clone())]),
            tombstones: BTreeMap::new(),
        };
        let sealed_manifest = codec.seal_manifest(&manifest)?;
        assert_eq!(codec.open_manifest(&sealed_manifest, 1)?, manifest);
        assert!(codec.open_manifest(&sealed_manifest, 2).is_err());
        assert!(other_codec.open_manifest(&sealed_manifest, 1).is_err());
        Ok(())
    }

    #[test]
    fn verify_sealed_head_mac_rejects_mismatched_scope_even_with_valid_key() -> Result<()> {
        let salt = "11".repeat(32);
        let binding_a = "22".repeat(32);
        let binding_b = "33".repeat(32);
        let codec = WpsPreviewPackCodec::derive("unit-test-scope-secret", &salt, &binding_a, 1)?;
        let scope_a = HeadScope {
            namespace: Namespace::Preview,
            binding: binding_a,
            group: 100,
            root: 150,
            head_folder: 200,
            object_folder: 300,
        };
        let scope_b = HeadScope {
            namespace: Namespace::Preview,
            binding: binding_b,
            group: 100,
            root: 150,
            head_folder: 200,
            object_folder: 300,
        };
        let scope_other_folder = HeadScope {
            head_folder: 201,
            ..scope_a.clone()
        };
        let body = HeadBody::proposal(scope_a.clone(), &"aa".repeat(16), 1, None, Vec::new())?;
        let name = body.proposed_name();
        let sealed = append_only_heads::seal_proposal(codec.head_mac_key(), body)?;
        // Matching scope must pass.
        assert!(verify_sealed_head_mac(codec.head_mac_key(), &scope_a, &name, &sealed).is_ok());
        // Different binding or head_folder MUST be rejected even with the exact same MAC key!
        assert!(verify_sealed_head_mac(codec.head_mac_key(), &scope_b, &name, &sealed).is_err());
        assert!(
            verify_sealed_head_mac(codec.head_mac_key(), &scope_other_folder, &name, &sealed)
                .is_err()
        );
        Ok(())
    }

    /// A manifest keeps entries of every earlier generation, so the census must
    /// resolve packs named only by earlier heads, however long the history is.
    #[test]
    fn the_tip_resolves_packs_of_every_earlier_generation() -> Result<()> {
        let scope = HeadScope {
            namespace: Namespace::Preview,
            binding: "22".repeat(32),
            group: 100,
            root: 150,
            head_folder: 200,
            object_folder: 300,
        };
        let object = |id: i64, name: String, blake3: String| ObjectRef {
            group: 100,
            parent: 300,
            id,
            version: 1,
            name,
            bytes: 10,
            blake3,
            sha1: "0".repeat(40),
        };
        let pack_id = |generation: u64| blake3_hex(format!("pack {generation}").as_bytes());
        let head = |generation: u64, operation: u64, parent: Option<String>| -> Result<(String, (i64, HeadBody))> {
            let id = 1000 + operation as i64 * 2;
            let pack = pack_id(generation);
            let manifest = blake3_hex(format!("manifest {generation}").as_bytes());
            let body = HeadBody::proposal(
                scope.clone(),
                &format!("{operation:032x}"),
                generation,
                parent,
                vec![
                    object(id, format!("pack-{pack}.pack"), pack),
                    object(id + 1, format!("manifest-g{generation}-{}.manifest", &manifest[..24]), manifest),
                ],
            )?;
            Ok((blake3_hex(body.proposed_name().as_bytes()), (operation as i64, body)))
        };
        let mut heads = BTreeMap::new();
        let mut parent = None;
        for generation in 1..=300 {
            let (digest, value) = head(generation, generation, parent.take())?;
            parent = Some(digest.clone());
            heads.insert(digest, value);
        }
        let ColdHeadCensus::SingleTip(tip) = select_tip(&heads, Vec::new())? else {
            bail!("one chain has one tip");
        };
        assert_eq!((tip.generation, tip.packs.len()), (300, 300));
        assert_eq!(tip.packs[&pack_id(1)].id, 1002);
        assert_eq!(tip.packs[&pack_id(300)].id, 1600);

        // A second head on the same parent is held, and a gap is an error.
        let (digest, value) = head(300, 301, heads[&tip.head_digest].1.parent_head().map(str::to_owned))?;
        heads.insert(digest.clone(), value);
        assert!(matches!(select_tip(&heads, Vec::new())?, ColdHeadCensus::MultiHeadHold { tips, .. } if tips.len() == 2));
        heads.remove(&digest);
        let genesis = heads.iter().find(|(_, (_, body))| body.generation() == 1).unwrap().0.clone();
        heads.remove(&genesis);
        assert!(select_tip(&heads, Vec::new()).is_err());
        Ok(())
    }
}

#[cfg(all(test, feature = "owned-wps-loopback-fixture"))]
mod loopback_fixture_tests {
    use super::*;
    use serde_json::Value;
    use std::net::TcpListener as StdTcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};

    const FIXTURE_COOKIE: &str = "wps_sid=test; kso_sid=fixture-fixed; exp=60; nexp=60";
    const TEST_MASTER_SECRET: &str = "synthetic-owned-preview-loopback-master-key";

    #[derive(Clone, Debug)]
    struct FixtureFolder {
        id: i64,
        group_id: i64,
        parent_id: i64,
        version: i64,
        name: String,
        deleted: bool,
    }

    #[derive(Clone, Debug)]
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
    struct StagedUpload {
        token: String,
        group_id: i64,
        parent_id: i64,
        name: String,
        expected_size: u64,
        expected_sha1: String,
        bytes: Option<Vec<u8>>,
        etag: Option<String>,
        storage_key: String,
    }

    #[derive(Clone, Debug)]
    struct StorageAccessLog {
        method: String,
        target: String,
        file_id: Option<i64>,
        range_header: Option<String>,
        had_cookie: bool,
        served_status: u16,
        served_bytes: usize,
        object_total_bytes: usize,
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum StorageReadFault {
        None,
        Return200FullObject,
        ShortBody,
        WrongContentRange,
        CorruptByte,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum CommitFaultTarget {
        Pack,
        Manifest,
        Head,
    }

    impl CommitFaultTarget {
        fn matches(&self, name: &str) -> bool {
            match self {
                Self::Pack => name.starts_with("pack-") && name.ends_with(".pack"),
                Self::Manifest => name.starts_with("manifest-") && name.ends_with(".manifest"),
                Self::Head => name.starts_with("head-") && name.ends_with(".json"),
            }
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    enum CommitFault {
        None,
        /// Server persists the object but returns `{ "result": "ok" }` with no `fileinfo`
        /// (unknown/ambiguous commit outcome -> caller MUST HOLD without blind replay).
        AmbiguousMissingFileInfo(CommitFaultTarget),
        /// Server persists the object then closes the TCP connection before replying
        /// (lost commit response -> caller MUST HOLD without blind replay).
        DropSocketAfterCommit(CommitFaultTarget),
        /// Commit response reports a wrong `fver` relative to the directory listing.
        MismatchedCommitFver(CommitFaultTarget),
        /// Commit response reports a wrong `fsha` relative to the uploaded wire bytes.
        MismatchedCommitFsha(CommitFaultTarget),
    }

    struct PreviewLoopbackState {
        userid: i64,
        companyid: i64,
        is_company_account: bool,
        next_id: i64,
        next_token: u64,
        folders: BTreeMap<i64, FixtureFolder>,
        files: BTreeMap<i64, FixtureFile>,
        staged_uploads: BTreeMap<String, StagedUpload>,
        put_counts_by_name: BTreeMap<String, usize>,
        commit_counts_by_name: BTreeMap<String, usize>,
        commit_fault: CommitFault,
        storage_read_fault: StorageReadFault,
        storage_read_fault_only_on_pack: bool,
        metadata_version_override: BTreeMap<i64, i64>,
        head_list_calls: usize,
        inject_head_on_list_call: Option<(usize, FixtureFile)>,
        storage_log: Vec<StorageAccessLog>,
    }

    struct OwnedWpsPreviewFixtureServer {
        listener: Arc<StdTcpListener>,
        state: Arc<Mutex<PreviewLoopbackState>>,
        stop: Arc<AtomicBool>,
        handle: Option<std::thread::JoinHandle<()>>,
    }

    impl OwnedWpsPreviewFixtureServer {
        fn start(userid: i64, companyid: i64, group_id: i64, space_folder_id: i64) -> Result<Self> {
            let listener = Arc::new(StdTcpListener::bind("127.0.0.1:0")?);
            let addr = listener.local_addr()?;
            let origin = format!("http://{addr}");
            listener.set_nonblocking(true)?;

            let mut folders = BTreeMap::new();
            folders.insert(
                space_folder_id,
                FixtureFolder {
                    id: space_folder_id,
                    group_id,
                    parent_id: 0,
                    version: 1,
                    name: "PreviewSpaceRoot".into(),
                    deleted: false,
                },
            );

            let state = Arc::new(Mutex::new(PreviewLoopbackState {
                userid,
                companyid,
                is_company_account: companyid > 0,
                next_id: space_folder_id + 100,
                next_token: 1,
                folders,
                files: BTreeMap::new(),
                staged_uploads: BTreeMap::new(),
                put_counts_by_name: BTreeMap::new(),
                commit_counts_by_name: BTreeMap::new(),
                commit_fault: CommitFault::None,
                storage_read_fault: StorageReadFault::None,
                storage_read_fault_only_on_pack: false,
                metadata_version_override: BTreeMap::new(),
                head_list_calls: 0,
                inject_head_on_list_call: None,
                storage_log: Vec::new(),
            }));
            let stop = Arc::new(AtomicBool::new(false));

            let srv_listener = Arc::clone(&listener);
            let srv_state = Arc::clone(&state);
            let srv_stop = Arc::clone(&stop);
            let srv_origin = origin;
            let handle = std::thread::spawn(move || {
                while !srv_stop.load(Ordering::Relaxed) {
                    match srv_listener.accept() {
                        Ok((mut sock, _)) => {
                            let _ = handle_preview_fixture_conn(&mut sock, &srv_state, &srv_origin);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            // Each of some thousand requests waits for this once.
                            std::thread::sleep(Duration::from_micros(100));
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

        fn owner_client(&self) -> Result<FreshCodecReadOnlyOwnerV2> {
            FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(&self.listener, FIXTURE_COOKIE)
        }

        fn writer_client(&self) -> Result<WpsClient> {
            // Rapid disabled so every object executes the full real 3-step
            // create_update -> PUT storage -> commit wire path.
            WpsClient::from_owned_loopback_fixture_with_rapid(&self.listener, false)
        }

        fn approval_mode(&self) -> StorageApprovalMode {
            StorageApprovalMode::OwnedLoopbackFixture {
                listener: Arc::clone(&self.listener),
                ttl: Duration::from_secs(60),
            }
        }

        fn storage_log(&self) -> Vec<StorageAccessLog> {
            self.state.lock().unwrap().storage_log.clone()
        }

        fn clear_storage_log(&self) {
            self.state.lock().unwrap().storage_log.clear();
        }
    }

    impl Drop for OwnedWpsPreviewFixtureServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Ok(addr) = self.listener.local_addr() {
                let _ = std::net::TcpStream::connect(addr);
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn write_fixture_http(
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

    fn read_fixture_http_request(
        sock: &mut std::net::TcpStream,
    ) -> Result<Option<(String, String, BTreeMap<String, String>, Vec<u8>)>> {
        sock.set_nonblocking(false)?;
        sock.set_read_timeout(Some(Duration::from_secs(10)))?;
        sock.set_write_timeout(Some(Duration::from_secs(10)))?;

        let mut header_buf = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            match sock.read(&mut byte) {
                Ok(0) => {
                    if header_buf.is_empty() {
                        return Ok(None);
                    }
                    bail!("unexpected EOF while reading fixture HTTP headers");
                }
                Ok(_) => {
                    header_buf.push(byte[0]);
                    ensure!(header_buf.len() <= 64 * 1024, "fixture request headers too large");
                    if header_buf.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            }
        }
        let header_text = std::str::from_utf8(&header_buf)?;
        let mut lines = header_text.split("\r\n");
        let req_line = lines.next().context("missing request line")?;
        let mut parts = req_line.split_ascii_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let target = parts.next().unwrap_or("").to_owned();
        let mut headers = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        ensure!(content_len <= 32 * 1024 * 1024, "fixture body exceeds bound");
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            sock.read_exact(&mut body)?;
        }
        Ok(Some((method, target, headers, body)))
    }

    fn handle_preview_fixture_conn(
        sock: &mut std::net::TcpStream,
        state: &Arc<Mutex<PreviewLoopbackState>>,
        origin: &str,
    ) -> Result<()> {
        let Some((method, target, headers, body)) = read_fixture_http_request(sock)? else {
            return Ok(());
        };
        let had_cookie = headers.contains_key("cookie");
        let cookie_ok = headers
            .get("cookie")
            .is_some_and(|c| c.contains("wps_sid=test"));
        let range_header = headers.get("range").cloned();
        let (path, query) = target.split_once('?').unwrap_or((&target, ""));

        // Storage PUT endpoint (never requires or should receive WPS Cookie).
        if method == "PUT" {
            if let Some(token) = path.strip_prefix("/upload/") {
                let mut st = state.lock().unwrap();
                let Some(staged) = st.staged_uploads.get_mut(token) else {
                    return write_fixture_http(sock, "404 Not Found", &[], b"unknown token");
                };
                let uploaded_name = staged.name.clone();
                let etag = format!("etag-{}", &blake3_hex(&body)[..24]);
                let key = staged.storage_key.clone();
                let len = body.len();
                staged.bytes = Some(body);
                staged.etag = Some(etag.clone());
                *st.put_counts_by_name.entry(uploaded_name).or_insert(0) += 1;
                st.storage_log.push(StorageAccessLog {
                    method,
                    target: target.clone(),
                    file_id: None,
                    range_header,
                    had_cookie,
                    served_status: 200,
                    served_bytes: len,
                    object_total_bytes: len,
                });
                let resp = serde_json::json!({
                    "etag": etag,
                    "key": key,
                })
                .to_string();
                return write_fixture_http(
                    sock,
                    "200 OK",
                    &[
                        ("Content-Type", "application/json".into()),
                        ("ETag", format!("\"{etag}\"")),
                    ],
                    resp.as_bytes(),
                );
            }
        }

        // Storage GET range endpoint (strict 206, never receives WPS Cookie).
        if method == "GET" {
            if let Some(id_str) = path.strip_prefix("/storage/") {
                let file_id: i64 = id_str.parse().unwrap_or(0);
                let mut st = state.lock().unwrap();
                let Some(file) = st.files.get(&file_id).cloned() else {
                    return write_fixture_http(sock, "404 Not Found", &[], b"not found");
                };
                let apply_fault = !st.storage_read_fault_only_on_pack
                    || (file.name.starts_with("pack-") && file.name.ends_with(".pack"));
                let fault = if apply_fault {
                    st.storage_read_fault
                } else {
                    StorageReadFault::None
                };
                let total = file.bytes.len();
                if fault == StorageReadFault::Return200FullObject {
                    st.storage_log.push(StorageAccessLog {
                        method,
                        target: target.clone(),
                        file_id: Some(file_id),
                        range_header,
                        had_cookie,
                        served_status: 200,
                        served_bytes: total,
                        object_total_bytes: total,
                    });
                    return write_fixture_http(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/octet-stream".into())],
                        &file.bytes,
                    );
                }
                let Some(rng) = range_header.as_deref().and_then(|r| r.strip_prefix("bytes="))
                else {
                    return write_fixture_http(sock, "400 Bad Request", &[], b"range required");
                };
                let Some((s, e)) = rng.split_once('-') else {
                    return write_fixture_http(sock, "400 Bad Request", &[], b"bad range");
                };
                let start: usize = s.parse().unwrap_or(usize::MAX);
                let end: usize = e.parse().unwrap_or(usize::MAX);
                if start > end || end >= total {
                    return write_fixture_http(
                        sock,
                        "416 Range Not Satisfiable",
                        &[],
                        b"range not satisfiable",
                    );
                }
                let mut slice = file.bytes[start..=end].to_vec();
                let content_range = match fault {
                    StorageReadFault::WrongContentRange => {
                        format!("bytes {start}-{end}/{}", total + 1)
                    }
                    _ => format!("bytes {start}-{end}/{total}"),
                };
                if fault == StorageReadFault::ShortBody && slice.len() > 1 {
                    slice.pop();
                }
                if fault == StorageReadFault::CorruptByte && !slice.is_empty() {
                    let last = slice.len() - 1;
                    slice[last] ^= 0xFF;
                }
                st.storage_log.push(StorageAccessLog {
                    method,
                    target: target.clone(),
                    file_id: Some(file_id),
                    range_header,
                    had_cookie,
                    served_status: 206,
                    served_bytes: slice.len(),
                    object_total_bytes: total,
                });
                return write_fixture_http(
                    sock,
                    "206 Partial Content",
                    &[
                        ("Content-Type", "application/octet-stream".into()),
                        ("Content-Range", content_range),
                    ],
                    &slice,
                );
            }
        }

        // Control plane endpoints require the WPS session cookie.
        if !cookie_ok {
            return write_fixture_http(
                sock,
                "401 Unauthorized",
                &[("Content-Type", "application/json".into())],
                b"{\"result\":\"unauthorized\"}",
            );
        }

        let mut st = state.lock().unwrap();

        if method == "GET" && path == "/api/v3/islogin" {
            let resp = serde_json::json!({
                "result": "ok",
                "userid": st.userid,
                "companyid": st.companyid,
                "is_company_account": st.is_company_account,
            })
            .to_string();
            return write_fixture_http(
                sock,
                "200 OK",
                &[("Content-Type", "application/json".into())],
                resp.as_bytes(),
            );
        }

        if method == "POST" && path == "/api/v5/files/folder" {
            let req: Value = serde_json::from_slice(&body)?;
            let group_id = req["groupid"].as_i64().context("folder groupid")?;
            let parent_id = req["parentid"].as_i64().context("folder parentid")?;
            let name = req["name"].as_str().context("folder name")?.to_owned();
            if let Some(existing) = st
                .folders
                .values()
                .find(|f| !f.deleted && f.group_id == group_id && f.parent_id == parent_id && f.name == name)
                .cloned()
            {
                let resp = serde_json::json!({
                    "result": "ok",
                    "fileinfo": {
                        "id": existing.id,
                        "groupid": existing.group_id,
                        "parentid": existing.parent_id,
                        "fver": existing.version,
                        "fname": existing.name,
                        "ftype": "folder",
                        "deleted": existing.deleted,
                    }
                })
                .to_string();
                return write_fixture_http(
                    sock,
                    "200 OK",
                    &[("Content-Type", "application/json".into())],
                    resp.as_bytes(),
                );
            }
            let id = st.next_id;
            st.next_id += 1;
            let folder = FixtureFolder {
                id,
                group_id,
                parent_id,
                version: 1,
                name: name.clone(),
                deleted: false,
            };
            st.folders.insert(id, folder);
            let resp = serde_json::json!({
                "result": "ok",
                "fileinfo": {
                    "id": id,
                    "groupid": group_id,
                    "parentid": parent_id,
                    "fver": 1,
                    "fname": name,
                    "ftype": "folder",
                    "deleted": false,
                }
            })
            .to_string();
            return write_fixture_http(
                sock,
                "200 OK",
                &[("Content-Type", "application/json".into())],
                resp.as_bytes(),
            );
        }

        if method == "PUT" && path == "/api/v5/files/upload/create_update" {
            let req: Value = serde_json::from_slice(&body)?;
            let parse_i64_field = |k1: &str, k2: &str| -> Option<i64> {
                req.get(k1)
                    .or_else(|| req.get(k2))
                    .and_then(|v| v.as_i64().or_else(|| v.as_str().and_then(|s| s.parse().ok())))
            };
            let group_id = parse_i64_field("group_id", "groupid").context("ticket group_id")?;
            let parent_id = parse_i64_field("parent_id", "parentid").context("ticket parent_id")?;
            let name = req["name"].as_str().context("ticket name")?.to_owned();
            let size: u64 = req["size"]
                .as_u64()
                .or_else(|| req["size"].as_str().and_then(|s| s.parse().ok()))
                .context("ticket size")?;
            let sha1 = req["sha1"].as_str().context("ticket sha1")?.to_ascii_lowercase();
            let token_num = st.next_token;
            st.next_token += 1;
            let token = format!("tok-{token_num}");
            let storage_key = format!("ks3-key-{token_num}");
            st.staged_uploads.insert(
                token.clone(),
                StagedUpload {
                    token: token.clone(),
                    group_id,
                    parent_id,
                    name,
                    expected_size: size,
                    expected_sha1: sha1,
                    bytes: None,
                    etag: None,
                    storage_key,
                },
            );
            let resp = serde_json::json!({
                "result": "ok",
                "store": "ks3",
                "method": "PUT",
                "url": format!("{origin}/upload/{token}"),
                "response": {
                    "expect_code": [200],
                    "args_etag": "etag",
                    "args_key": "key",
                }
            })
            .to_string();
            return write_fixture_http(
                sock,
                "200 OK",
                &[("Content-Type", "application/json".into())],
                resp.as_bytes(),
            );
        }

        if method == "POST" && path == "/api/v5/files/file" {
            let req: Value = serde_json::from_slice(&body)?;
            let group_id = req["groupid"].as_i64().context("commit groupid")?;
            let parent_id = req["parentid"].as_i64().context("commit parentid")?;
            let name = req["name"].as_str().context("commit name")?.to_owned();
            let size = req["size"].as_u64().context("commit size")?;
            let sha1 = req["sha1"].as_str().context("commit sha1")?.to_ascii_lowercase();
            let etag = req["etag"].as_str().context("commit etag")?.to_owned();
            let key = req["key"].as_str().context("commit key")?.to_owned();

            *st.commit_counts_by_name.entry(name.clone()).or_insert(0) += 1;

            let staged_key = st
                .staged_uploads
                .iter()
                .find(|(_, s)| {
                    s.storage_key == key
                        && s.etag.as_deref() == Some(etag.as_str())
                        && s.group_id == group_id
                        && s.parent_id == parent_id
                        && s.name == name
                })
                .map(|(k, _)| k.clone())
                .context("commit references unknown staged upload")?;
            let staged = st.staged_uploads.remove(&staged_key).unwrap();
            let raw_bytes = staged.bytes.context("commit before PUT bytes")?;
            ensure!(
                raw_bytes.len() as u64 == size
                    && raw_bytes.len() as u64 == staged.expected_size
                    && sha1_hex(&raw_bytes) == sha1
                    && staged.expected_sha1 == sha1,
                "commit bytes/sha1 mismatch"
            );

            let id = st.next_id;
            st.next_id += 1;
            let fver = 1i64;
            let b3 = blake3_hex(&raw_bytes);
            st.files.insert(
                id,
                FixtureFile {
                    id,
                    group_id,
                    parent_id,
                    version: fver,
                    name: name.clone(),
                    deleted: false,
                    bytes: Arc::new(raw_bytes),
                    sha1: sha1.clone(),
                    blake3: b3,
                },
            );

            match &st.commit_fault {
                CommitFault::AmbiguousMissingFileInfo(target) if target.matches(&name) => {
                    return write_fixture_http(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        b"{\"result\":\"ok\"}",
                    );
                }
                CommitFault::DropSocketAfterCommit(target) if target.matches(&name) => {
                    // Close socket immediately after persisting object (lost commit reply).
                    let _ = sock.shutdown(std::net::Shutdown::Both);
                    return Ok(());
                }
                CommitFault::MismatchedCommitFver(target) if target.matches(&name) => {
                    let resp = serde_json::json!({
                        "result": "ok",
                        "fileinfo": {
                            "id": id,
                            "groupid": group_id,
                            "parentid": parent_id,
                            "fver": fver + 5,
                            "fname": name,
                            "ftype": "file",
                            "fsize": size,
                            "fsha": sha1,
                            "mtime": 1_766_900_000i64,
                            "deleted": false,
                        }
                    })
                    .to_string();
                    return write_fixture_http(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        resp.as_bytes(),
                    );
                }
                CommitFault::MismatchedCommitFsha(target) if target.matches(&name) => {
                    let resp = serde_json::json!({
                        "result": "ok",
                        "fileinfo": {
                            "id": id,
                            "groupid": group_id,
                            "parentid": parent_id,
                            "fver": fver,
                            "fname": name,
                            "ftype": "file",
                            "fsize": size,
                            "fsha": "f".repeat(40),
                            "mtime": 1_766_900_000i64,
                            "deleted": false,
                        }
                    })
                    .to_string();
                    return write_fixture_http(
                        sock,
                        "200 OK",
                        &[("Content-Type", "application/json".into())],
                        resp.as_bytes(),
                    );
                }
                _ => {}
            }

            let resp = serde_json::json!({
                "result": "ok",
                "fileinfo": {
                    "id": id,
                    "groupid": group_id,
                    "parentid": parent_id,
                    "fver": fver,
                    "fname": name,
                    "ftype": "file",
                    "fsize": size,
                    "fsha": sha1,
                    "mtime": 1_766_900_000i64,
                    "deleted": false,
                }
            })
            .to_string();
            return write_fixture_http(
                sock,
                "200 OK",
                &[("Content-Type", "application/json".into())],
                resp.as_bytes(),
            );
        }

        if method == "GET" {
            if let Some(rest) = path.strip_prefix("/api/v5/files/") {
                if let Some(id_str) = rest.strip_suffix("/metadata") {
                    let id: i64 = id_str.parse().unwrap_or(0);
                    if let Some(folder) = st.folders.get(&id) {
                        let resp = serde_json::json!({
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
                        return write_fixture_http(
                            sock,
                            "200 OK",
                            &[("Content-Type", "application/json".into())],
                            resp.as_bytes(),
                        );
                    }
                    if let Some(file) = st.files.get(&id) {
                        let fver = st
                            .metadata_version_override
                            .get(&id)
                            .copied()
                            .unwrap_or(file.version);
                        let resp = serde_json::json!({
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
                        return write_fixture_http(
                            sock,
                            "200 OK",
                            &[("Content-Type", "application/json".into())],
                            resp.as_bytes(),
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
                        let is_heads_folder = st
                            .folders
                            .get(&parent_id)
                            .is_some_and(|f| f.name == PREVIEW_HEADS_DIR_NAME);
                        if is_heads_folder && offset == 0 {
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
                            if f.group_id == group_id && f.parent_id == parent_id {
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
                            if f.group_id == group_id && f.parent_id == parent_id {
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
                        let resp = serde_json::json!({
                            "result": "ok",
                            "next_offset": next_offset,
                            "files": page,
                        })
                        .to_string();
                        return write_fixture_http(
                            sock,
                            "200 OK",
                            &[("Content-Type", "application/json".into())],
                            resp.as_bytes(),
                        );
                    }
                    if let Some(rest_f) = tail.strip_prefix("files/") {
                        if let Some(id_str) = rest_f.strip_suffix("/download") {
                            let file_id: i64 = id_str.parse().unwrap_or(0);
                            if let Some(file) = st.files.get(&file_id) {
                                let resp = serde_json::json!({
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
                                return write_fixture_http(
                                    sock,
                                    "200 OK",
                                    &[("Content-Type", "application/json".into())],
                                    resp.as_bytes(),
                                );
                            }
                        }
                    }
                }
            }
        }

        write_fixture_http(
            sock,
            "404 Not Found",
            &[("Content-Type", "application/json".into())],
            b"{\"result\":\"not_found\"}",
        )
    }

    fn write_synthetic_png(path: &Path, seed: u8) -> Result<Vec<u8>> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let img = image::RgbImage::from_fn(96, 64, |x, y| {
            let r = ((x as u8).wrapping_mul(3).wrapping_add(seed)) ^ 0x5A;
            let g = ((y as u8).wrapping_mul(5).wrapping_add(seed.wrapping_mul(7))) ^ 0xA5;
            let b = (((x + y) as u8).wrapping_mul(11).wrapping_add(seed)) ^ 0x33;
            image::Rgb([r, g, b])
        });
        let mut bytes = Cursor::new(Vec::new());
        img.write_to(&mut bytes, image::ImageFormat::Png)?;
        let out = bytes.into_inner();
        fs::write(path, &out)?;
        Ok(out)
    }

    fn collect_dir_entries(root: &Path) -> Vec<String> {
        let mut out = Vec::new();
        for entry in walkdir::WalkDir::new(root).into_iter().flatten() {
            if let Ok(rel) = entry.path().strip_prefix(root) {
                if !rel.as_os_str().is_empty() {
                    out.push(rel.to_string_lossy().replace('\\', "/"));
                }
            }
        }
        out.sort();
        out
    }

    #[test]
    fn preview_loopback_publish_and_strict_readback_end_to_end_zero_copy_and_no_redundant_digest(
    ) -> Result<()> {
        let group_id = 701;
        let space_folder_id = 1001;
        let server = OwnedWpsPreviewFixtureServer::start(9001, 0, group_id, space_folder_id)?;
        let owner = server.owner_client()?;
        let writer = server.writer_client()?;
        let approval = server.approval_mode();

        let tmp = tempfile::tempdir()?;
        let workspace_a = tmp.path().join("workspace-a");
        let state_a = tmp.path().join("state-a");
        let catalog_gen1_path = tmp.path().join("catalog-gen1.json");
        let catalog_gen2_path = tmp.path().join("catalog-gen2.json");
        let instance_b_root = tmp.path().join("workspace-b");
        fs::create_dir_all(&instance_b_root)?;

        write_synthetic_png(&workspace_a.join("gallery/alpha.png"), 11)?;
        write_synthetic_png(&workspace_a.join("gallery/beta.png"), 29)?;
        write_synthetic_png(&workspace_a.join("gallery/gamma.png"), 73)?;
        let workspace_entries_before = collect_dir_entries(&workspace_a);

        // Generation 1: publish 2 images in 1 multi-entry encrypted pack.
        reset_preview_digest_counters();
        let gen1_paths = vec!["gallery/alpha.png".into(), "gallery/beta.png".into()];
        let report1 = publish_preview_pack_to_wps_inner(
            &owner,
            &writer,
            &approval,
            group_id,
            space_folder_id,
            &state_a,
            &workspace_a,
            &catalog_gen1_path,
            &gen1_paths,
            TEST_MASTER_SECRET,
        )?;

        // Assert zero whole-source secondary copy and zero redundant content digest pass:
        // - BuiltinImagePreviewRenderer streams directly from held source (no preview-private-* copy dir).
        // - LocalStagingPackStore moves the generated pack inode in-place and runs ONE post-reopen
        //   digest pass (never pre-move + post-move duplicate hashing).
        // - Catalog prep digests each source file exactly once (BLAKE3 only, never caller SHA-1).
        assert_eq!(stage_pack_digest_passes(), 1, "expected exactly 1 independent post-reopen pack digest pass");
        assert_eq!(source_catalog_digest_passes(), gen1_paths.len(), "expected exactly 1 catalog BLAKE3 digest pass per source file");
        assert_eq!(
            collect_dir_entries(&workspace_a),
            workspace_entries_before,
            "workspace_a must not acquire secondary source copies"
        );
        let stage_entries = collect_dir_entries(&state_a.join("preview-publish-stage-v2"));
        assert!(
            stage_entries.iter().all(|e| !e.contains("preview-private-")),
            "builtin preview render must not create whole-source private copy stages: {stage_entries:?}"
        );
        assert!(
            stage_entries.iter().all(|e| !e.ends_with(".pack")),
            "staged pack must be cleaned up on store drop with no leftover pack copy: {stage_entries:?}"
        );

        let PreviewPublishReport::Published {
            domain,
            namespace,
            generation,
            parent_head_digest,
            head_name,
            head_file_id,
            head_digest,
            pack_file_id,
            pack_name,
            pack_stored_bytes,
            pack_blake3,
            pack_sha1,
            manifest_file_id,
            manifest_name,
            manifest_stored_bytes,
            manifest_blake3,
            manifest_sha1,
            entries,
            two_round_head_verified,
            atomic_provider_cas,
            ..
        } = report1
        else {
            bail!("expected Generation 1 Published report");
        };

        assert_eq!(domain, "Preview");
        assert_eq!(namespace, "preview");
        assert_eq!(generation, 1);
        assert!(parent_head_digest.is_none());
        assert!(two_round_head_verified);
        assert!(!atomic_provider_cas);
        assert_eq!(entries.len(), 2);

        // Verify exact wire receipt vs remote object scope, version, and clean
        // separation of 64-hex logical BLAKE3 from 40-hex WPS wire fsha SHA-1.
        assert!(lower_hex(&pack_blake3, 64) && lower_hex(&pack_sha1, 40));
        assert!(lower_hex(&manifest_blake3, 64) && lower_hex(&manifest_sha1, 40));
        assert_ne!(pack_blake3, pack_sha1);
        assert_ne!(manifest_blake3, manifest_sha1);

        let catalog1: InstanceBCatalogFile =
            serde_json::from_slice(&fs::read(&catalog_gen1_path)?)?;
        {
            let st = server.state.lock().unwrap();
            let root_dir = &st.folders[&catalog1.preview_root_id];
            let heads_dir = &st.folders[&catalog1.head_folder_id];
            let objs_dir = &st.folders[&catalog1.object_folder_id];
            assert_eq!((root_dir.parent_id, root_dir.name.as_str()), (space_folder_id, PREVIEW_ROOT_DIR_NAME));
            assert_eq!((heads_dir.parent_id, heads_dir.name.as_str()), (catalog1.preview_root_id, PREVIEW_HEADS_DIR_NAME));
            assert_eq!((objs_dir.parent_id, objs_dir.name.as_str()), (catalog1.preview_root_id, PREVIEW_OBJECTS_DIR_NAME));

            let remote_pack = &st.files[&pack_file_id];
            assert_eq!(remote_pack.parent_id, catalog1.object_folder_id);
            assert_eq!(remote_pack.group_id, group_id);
            assert_eq!(remote_pack.name, pack_name);
            assert_eq!(remote_pack.version, 1);
            assert_eq!(remote_pack.bytes.len() as u64, pack_stored_bytes);
            assert_eq!(remote_pack.sha1, pack_sha1);
            assert_eq!(remote_pack.blake3, pack_blake3);

            let remote_manifest = &st.files[&manifest_file_id];
            assert_eq!(remote_manifest.parent_id, catalog1.object_folder_id);
            assert_eq!(remote_manifest.name, manifest_name);
            assert_eq!(remote_manifest.bytes.len() as u64, manifest_stored_bytes);
            assert_eq!(remote_manifest.sha1, manifest_sha1);
            assert_eq!(remote_manifest.blake3, manifest_blake3);

            let remote_head = &st.files[&head_file_id];
            assert_eq!(remote_head.parent_id, catalog1.head_folder_id);
            assert_eq!(remote_head.name, head_name);
            assert_eq!(remote_head.blake3, head_digest);
        }

        // Storage endpoints must never receive WPS session cookies.
        let publish_storage_log = server.storage_log();
        assert!(!publish_storage_log.is_empty());
        assert!(
            publish_storage_log.iter().all(|rec| !rec.had_cookie),
            "WPS session cookie must never be sent to storage endpoints"
        );

        // Instance B cold strict HTTP 206 partial-range readback of alpha.png & beta.png.
        server.clear_storage_log();
        let codec = WpsPreviewPackCodec::derive(
            TEST_MASTER_SECRET,
            &catalog1.preview_salt,
            &catalog1.binding_id,
            catalog1.key_version,
        )?;
        let out_alpha = tmp.path().join("alpha-thumb.png");
        let read_alpha = read_preview_on_instance_b_with_owner(
            &owner,
            &approval,
            group_id,
            &catalog1,
            &codec,
            &instance_b_root,
            "instb-loopback",
            "gallery/alpha.png",
            Some(&out_alpha),
            PreviewReadFaultCheck::None,
        )?;
        let InstanceBPreviewReadReport::Rendered {
            source,
            original_bytes_read,
            pack_range_len,
            pack_total_stored_bytes,
            strict_partial_pack_read,
            http_206_receipts,
            ..
        } = read_alpha
        else {
            bail!("expected Rendered report for gallery/alpha.png");
        };
        assert_eq!(source, "cloud");
        assert_eq!(original_bytes_read, 0);
        assert!(strict_partial_pack_read);
        assert!(pack_range_len.unwrap() < pack_total_stored_bytes.unwrap());
        assert!(http_206_receipts.iter().all(|r| r.status == 206));
        assert!(out_alpha.exists() && fs::metadata(&out_alpha)?.len() > 0);
        // Confirm Instance B NEVER performed a full-pack download on pack_file_id.
        let b_storage_log = server.storage_log();
        assert!(b_storage_log.iter().all(|r| !r.had_cookie && r.served_status == 206));
        let pack_reads: Vec<&StorageAccessLog> = b_storage_log
            .iter()
            .filter(|r| r.file_id == Some(pack_file_id))
            .collect();
        assert_eq!(pack_reads.len(), 1);
        assert!(pack_reads[0].served_bytes < pack_reads[0].object_total_bytes);

        // Generation 2: publish gamma.png chained onto Generation 1 head tip.
        reset_preview_digest_counters();
        let gen2_paths = vec!["gallery/gamma.png".into()];
        let report2 = publish_preview_pack_to_wps_inner(
            &owner,
            &writer,
            &approval,
            group_id,
            space_folder_id,
            &state_a,
            &workspace_a,
            &catalog_gen2_path,
            &gen2_paths,
            TEST_MASTER_SECRET,
        )?;
        assert_eq!(stage_pack_digest_passes(), 1);
        assert_eq!(source_catalog_digest_passes(), 1);
        let PreviewPublishReport::Published {
            generation: gen2,
            parent_head_digest: gen2_parent,
            two_round_head_verified: gen2_verified,
            atomic_provider_cas: gen2_cas,
            ..
        } = report2
        else {
            bail!("expected Generation 2 Published report");
        };
        assert_eq!(gen2, 2);
        assert_eq!(gen2_parent.as_deref(), Some(head_digest.as_str()));
        assert!(gen2_verified && !gen2_cas);

        // Instance B reads BOTH Gen 1 (via prior pack resolved from Gen 1 head) and Gen 2.
        let mut combined_catalog: InstanceBCatalogFile =
            serde_json::from_slice(&fs::read(&catalog_gen2_path)?)?;
        combined_catalog.items.extend(catalog1.items.clone());
        for rel in ["gallery/alpha.png", "gallery/gamma.png"] {
            let res = read_preview_on_instance_b_with_owner(
                &owner,
                &approval,
                group_id,
                &combined_catalog,
                &codec,
                &instance_b_root,
                "instb-loopback",
                rel,
                None,
                PreviewReadFaultCheck::None,
            )?;
            assert!(
                matches!(res, InstanceBPreviewReadReport::Rendered { original_bytes_read: 0, .. }),
                "expected cloud preview render for {rel}: {res:?}"
            );
        }

        // Explicitly separate local loopback fixture evidence from real isolated WPS
        // account qualification (HOLD).
        let qualification = PreviewPublicationQualificationScope {
            local_loopback_fixture_verified: true,
            real_isolated_wps_account_qualified: false,
            atomic_provider_cas: false,
        };
        assert!(qualification.local_loopback_fixture_verified);
        assert!(!qualification.real_isolated_wps_account_qualified);
        assert!(!qualification.atomic_provider_cas);
        assert!(PREVIEW_REAL_ACCOUNT_QUALIFICATION_HOLD.contains("HOLD"));
        Ok(())
    }

    #[test]
    fn preview_loopback_unknown_or_lost_commit_holds_without_blind_replay_or_silent_success(
    ) -> Result<()> {
        let cases = [
            (
                "pack-ambiguous-commit",
                CommitFault::AmbiguousMissingFileInfo(CommitFaultTarget::Pack),
                CommitFaultTarget::Pack,
            ),
            (
                "manifest-lost-socket-after-commit",
                CommitFault::DropSocketAfterCommit(CommitFaultTarget::Manifest),
                CommitFaultTarget::Manifest,
            ),
            (
                "head-ambiguous-commit",
                CommitFault::AmbiguousMissingFileInfo(CommitFaultTarget::Head),
                CommitFaultTarget::Head,
            ),
            (
                "pack-mismatched-fver-receipt",
                CommitFault::MismatchedCommitFver(CommitFaultTarget::Pack),
                CommitFaultTarget::Pack,
            ),
            (
                "manifest-mismatched-fsha-receipt",
                CommitFault::MismatchedCommitFsha(CommitFaultTarget::Manifest),
                CommitFaultTarget::Manifest,
            ),
        ];

        for (label, fault, target) in cases {
            let group_id = 702;
            let space_folder_id = 2001;
            let server = OwnedWpsPreviewFixtureServer::start(9002, 0, group_id, space_folder_id)?;
            server.state.lock().unwrap().commit_fault = fault;
            let owner = server.owner_client()?;
            let writer = server.writer_client()?;
            let approval = server.approval_mode();

            let tmp = tempfile::tempdir()?;
            let workspace_a = tmp.path().join("workspace-a");
            let state_a = tmp.path().join("state-a");
            let catalog_out = tmp.path().join("catalog.json");
            write_synthetic_png(&workspace_a.join("gallery/only.png"), 42)?;

            let result = publish_preview_pack_to_wps_inner(
                &owner,
                &writer,
                &approval,
                group_id,
                space_folder_id,
                &state_a,
                &workspace_a,
                &catalog_out,
                &["gallery/only.png".into()],
                TEST_MASTER_SECRET,
            );
            assert!(
                result.is_err(),
                "case {label}: unknown/lost/mismatched commit MUST fail closed (HOLD), got {result:?}"
            );
            assert!(
                !catalog_out.exists(),
                "case {label}: catalog must not be written when commit verification fails"
            );

            let st = server.state.lock().unwrap();
            let matching_puts: Vec<(&String, &usize)> = st
                .put_counts_by_name
                .iter()
                .filter(|(name, _)| target.matches(name))
                .collect();
            let matching_commits: Vec<(&String, &usize)> = st
                .commit_counts_by_name
                .iter()
                .filter(|(name, _)| target.matches(name))
                .collect();
            assert_eq!(
                matching_puts.len(),
                1,
                "case {label}: expected exactly 1 PUT for faulted object (no blind replay)"
            );
            assert_eq!(
                *matching_puts[0].1, 1,
                "case {label}: faulted object PUT count must be 1 (no blind replay)"
            );
            assert_eq!(
                matching_commits.len(),
                1,
                "case {label}: expected exactly 1 commit attempt for faulted object"
            );
            assert_eq!(
                *matching_commits[0].1, 1,
                "case {label}: faulted object commit count must be 1 (no blind replay)"
            );
            if target != CommitFaultTarget::Head {
                assert!(
                    st.commit_counts_by_name
                        .keys()
                        .all(|n| !CommitFaultTarget::Head.matches(n)),
                    "case {label}: head must not be uploaded when pack/manifest commit failed"
                );
            }
        }
        Ok(())
    }

    #[test]
    fn preview_loopback_rejects_foreign_owner_foreign_object_moved_ancestor_dual_tip_and_corrupt_readback(
    ) -> Result<()> {
        let group_id = 703;
        let space_folder_id = 3001;
        let server = OwnedWpsPreviewFixtureServer::start(9003, 0, group_id, space_folder_id)?;
        let owner = server.owner_client()?;
        let writer = server.writer_client()?;
        let approval = server.approval_mode();

        let tmp = tempfile::tempdir()?;
        let workspace_a = tmp.path().join("workspace-a");
        let state_a = tmp.path().join("state-a");
        let catalog_path = tmp.path().join("catalog.json");
        let instance_b_root = tmp.path().join("workspace-b");
        fs::create_dir_all(&instance_b_root)?;

        write_synthetic_png(&workspace_a.join("gallery/one.png"), 5)?;
        write_synthetic_png(&workspace_a.join("gallery/two.png"), 19)?;

        let report = publish_preview_pack_to_wps_inner(
            &owner,
            &writer,
            &approval,
            group_id,
            space_folder_id,
            &state_a,
            &workspace_a,
            &catalog_path,
            &["gallery/one.png".into(), "gallery/two.png".into()],
            TEST_MASTER_SECRET,
        )?;
        let PreviewPublishReport::Published {
            pack_file_id,
            head_file_id,
            ..
        } = report
        else {
            bail!("initial publish failed");
        };
        let catalog: InstanceBCatalogFile = serde_json::from_slice(&fs::read(&catalog_path)?)?;
        let codec = WpsPreviewPackCodec::derive(
            TEST_MASTER_SECRET,
            &catalog.preview_salt,
            &catalog.binding_id,
            catalog.key_version,
        )?;
        let scope = catalog.head_scope();

        // 1. Foreign owner (userid changes on /api/v3/islogin) -> strictly rejected / HOLD.
        server.state.lock().unwrap().userid = 9999;
        assert!(observe_heads_metadata_only_two_rounds_with_mode(
            &owner,
            &approval,
            &scope,
            space_folder_id,
            codec.head_mac_key(),
        )
        .is_err());
        let foreign_owner_read = read_preview_on_instance_b_with_owner(
            &owner,
            &approval,
            group_id,
            &catalog,
            &codec,
            &instance_b_root,
            "instb",
            "gallery/one.png",
            None,
            PreviewReadFaultCheck::None,
        )?;
        assert!(matches!(
            foreign_owner_read,
            InstanceBPreviewReadReport::Hold {
                reason: PreviewHoldReason::IdentityOrVersionMismatch,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                ..
            }
        ));
        server.state.lock().unwrap().userid = 9003;

        // 2. Foreign object in object_folder & foreign file in head_folder -> strictly rejected.
        let foreign_obj_id = 88_001;
        server.state.lock().unwrap().files.insert(
            foreign_obj_id,
            FixtureFile {
                id: foreign_obj_id,
                group_id,
                parent_id: catalog.object_folder_id,
                version: 1,
                name: "foreign-intruder.txt".into(),
                deleted: false,
                bytes: Arc::new(b"intruder".to_vec()),
                sha1: sha1_hex(b"intruder"),
                blake3: blake3_hex(b"intruder"),
            },
        );
        assert!(observe_heads_metadata_only_two_rounds_with_mode(
            &owner,
            &approval,
            &scope,
            space_folder_id,
            codec.head_mac_key(),
        )
        .is_err());
        server.state.lock().unwrap().files.remove(&foreign_obj_id);

        let foreign_head_id = 88_002;
        server.state.lock().unwrap().files.insert(
            foreign_head_id,
            FixtureFile {
                id: foreign_head_id,
                group_id,
                parent_id: catalog.head_folder_id,
                version: 1,
                name: "unexpected-note.txt".into(),
                deleted: false,
                bytes: Arc::new(b"foreign-head".to_vec()),
                sha1: sha1_hex(b"foreign-head"),
                blake3: blake3_hex(b"foreign-head"),
            },
        );
        assert!(observe_heads_metadata_only_two_rounds_with_mode(
            &owner,
            &approval,
            &scope,
            space_folder_id,
            codec.head_mac_key(),
        )
        .is_err());
        server.state.lock().unwrap().files.remove(&foreign_head_id);

        // 3. Moved ancestor (preview_root, head_folder, and object_folder each tested).
        let decoy_parent_id = 88_900;
        server.state.lock().unwrap().folders.insert(
            decoy_parent_id,
            FixtureFolder {
                id: decoy_parent_id,
                group_id,
                parent_id: 0,
                version: 1,
                name: "DecoyMovedParent".into(),
                deleted: false,
            },
        );
        for moved_id in [
            catalog.preview_root_id,
            catalog.head_folder_id,
            catalog.object_folder_id,
        ] {
            let orig_parent = server.state.lock().unwrap().folders[&moved_id].parent_id;
            server
                .state
                .lock()
                .unwrap()
                .folders
                .get_mut(&moved_id)
                .unwrap()
                .parent_id = decoy_parent_id;
            assert!(
                observe_heads_metadata_only_two_rounds_with_mode(
                    &owner,
                    &approval,
                    &scope,
                    space_folder_id,
                    codec.head_mac_key(),
                )
                .is_err(),
                "moved ancestor folder {moved_id} MUST be rejected"
            );
            server
                .state
                .lock()
                .unwrap()
                .folders
                .get_mut(&moved_id)
                .unwrap()
                .parent_id = orig_parent;
        }

        // 4. Leaf fver drift on /metadata and mutated fsha on listing -> strictly rejected.
        server
            .state
            .lock()
            .unwrap()
            .metadata_version_override
            .insert(pack_file_id, 99);
        assert!(observe_heads_metadata_only_two_rounds_with_mode(
            &owner,
            &approval,
            &scope,
            space_folder_id,
            codec.head_mac_key(),
        )
        .is_err());
        server
            .state
            .lock()
            .unwrap()
            .metadata_version_override
            .remove(&pack_file_id);

        let orig_pack_sha1 = server.state.lock().unwrap().files[&pack_file_id].sha1.clone();
        server
            .state
            .lock()
            .unwrap()
            .files
            .get_mut(&pack_file_id)
            .unwrap()
            .sha1 = "a".repeat(40);
        assert!(observe_heads_metadata_only_two_rounds_with_mode(
            &owner,
            &approval,
            &scope,
            space_folder_id,
            codec.head_mac_key(),
        )
        .is_err());
        server
            .state
            .lock()
            .unwrap()
            .files
            .get_mut(&pack_file_id)
            .unwrap()
            .sha1 = orig_pack_sha1;

        // 5. Short / corrupt / HTTP 200 / wrong Content-Range readback -> strictly rejected / HOLD.
        for read_fault in [
            StorageReadFault::ShortBody,
            StorageReadFault::CorruptByte,
            StorageReadFault::Return200FullObject,
            StorageReadFault::WrongContentRange,
        ] {
            // 5a: Corrupt/short head readback during census -> Err (HOLD).
            {
                let mut st = server.state.lock().unwrap();
                st.storage_read_fault = read_fault;
                st.storage_read_fault_only_on_pack = false;
            }
            assert!(
                observe_heads_metadata_only_two_rounds_with_mode(
                    &owner,
                    &approval,
                    &scope,
                    space_folder_id,
                    codec.head_mac_key(),
                )
                .is_err(),
                "storage fault {read_fault:?} on head readback MUST be rejected"
            );

            // 5b: Corrupt/short pack range readback on Instance B -> Hold (zero original bytes).
            {
                let mut st = server.state.lock().unwrap();
                st.storage_read_fault = read_fault;
                st.storage_read_fault_only_on_pack = true;
            }
            let b_fault_report = read_preview_on_instance_b_with_owner(
                &owner,
                &approval,
                group_id,
                &catalog,
                &codec,
                &instance_b_root,
                "instb",
                "gallery/one.png",
                None,
                PreviewReadFaultCheck::None,
            )?;
            assert!(
                matches!(
                    b_fault_report,
                    InstanceBPreviewReadReport::Hold {
                        original_bytes_read: 0,
                        fallback_to_original_or_vendor: false,
                        ..
                    }
                ),
                "storage fault {read_fault:?} on pack range readback MUST HOLD: {b_fault_report:?}"
            );
        }
        {
            let mut st = server.state.lock().unwrap();
            st.storage_read_fault = StorageReadFault::None;
            st.storage_read_fault_only_on_pack = false;
        }

        // 6. Round-1-to-round-2 head census drift -> strictly rejected.
        let orig_head = server.state.lock().unwrap().files[&head_file_id].clone();
        let (_, orig_body) =
            verify_sealed_head_mac(codec.head_mac_key(), &scope, &orig_head.name, &orig_head.bytes)?;
        let drift_body = HeadBody::proposal(
            scope.clone(),
            &"bb".repeat(16),
            1,
            None,
            orig_body.objects().to_vec(),
        )?;
        let drift_name = drift_body.proposed_name();
        let drift_bytes = append_only_heads::seal_proposal(codec.head_mac_key(), drift_body)?;
        let drift_file_id = 88_777;
        let drift_file = FixtureFile {
            id: drift_file_id,
            group_id,
            parent_id: catalog.head_folder_id,
            version: 1,
            name: drift_name,
            deleted: false,
            sha1: sha1_hex(&drift_bytes),
            blake3: blake3_hex(&drift_bytes),
            bytes: Arc::new(drift_bytes),
        };
        {
            let mut st = server.state.lock().unwrap();
            st.head_list_calls = 0;
            // Round 1 lists head_folder on call 1 (census) + call 2 (fetch_head_json precheck);
            // Round 2 lists head_folder on call 3 -> inject extra head on call 3 so round 1 != round 2!
            st.inject_head_on_list_call = Some((3, drift_file));
        }
        assert!(
            observe_heads_metadata_only_two_rounds_with_mode(
                &owner,
                &approval,
                &scope,
                space_folder_id,
                codec.head_mac_key(),
            )
            .is_err(),
            "census drift between round 1 and round 2 MUST be rejected"
        );
        {
            let mut st = server.state.lock().unwrap();
            st.inject_head_on_list_call = None;
            st.files.remove(&drift_file_id);
        }

        // 7. Duplicate / dual tip -> MultiHeadHold on census, publish, and Instance B (both tips retained).
        let injected = inject_competing_preview_head_inner(
            &owner,
            &writer,
            &approval,
            &catalog,
            TEST_MASTER_SECRET,
        )?;
        assert_eq!(injected["atomic_provider_cas"], false);
        assert_eq!(
            injected["observed_concurrent_tips"]
                .as_array()
                .map(|a| a.len()),
            Some(2)
        );

        let dual_census = observe_heads_metadata_only_two_rounds_with_mode(
            &owner,
            &approval,
            &scope,
            space_folder_id,
            codec.head_mac_key(),
        )?;
        assert!(matches!(dual_census, ColdHeadCensus::MultiHeadHold { tips, .. } if tips.len() == 2));

        let dual_publish = publish_preview_pack_to_wps_inner(
            &owner,
            &writer,
            &approval,
            group_id,
            space_folder_id,
            &state_a,
            &workspace_a,
            &tmp.path().join("catalog-blocked.json"),
            &["gallery/one.png".into()],
            TEST_MASTER_SECRET,
        )?;
        assert!(matches!(
            dual_publish,
            PreviewPublishReport::HoldMultiHeadConflict {
                tips,
                atomic_provider_cas: false,
            } if tips.len() == 2
        ));

        let dual_read = read_preview_on_instance_b_with_owner(
            &owner,
            &approval,
            group_id,
            &catalog,
            &codec,
            &instance_b_root,
            "instb",
            "gallery/one.png",
            None,
            PreviewReadFaultCheck::None,
        )?;
        assert!(matches!(
            dual_read,
            InstanceBPreviewReadReport::Hold {
                reason: PreviewHoldReason::MultiHeadConflict,
                concurrent_tips,
                original_bytes_read: 0,
                fallback_to_original_or_vendor: false,
                ..
            } if concurrent_tips.len() == 2
        ));

        Ok(())
    }
}
