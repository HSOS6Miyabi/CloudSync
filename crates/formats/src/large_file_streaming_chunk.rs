//! Additive >1GiB streaming large-file transparent chunking, recoverable staging
//! directory semantics, combined `compress -> encrypt -> chunk` pipeline, and
//! CloudSync BLAKE3 metadata with legacy rclone/OpenList read compatibility.
//!
//! Design invariants:
//! - Default `Off`: unconfigured profiles and existing V1 (`logical_object` /
//!   `processor_policy`) and V2/V3 (`large_file_chunk_manifest_v2` /
//!   `managed_split_catalog_v3`) limits and schemas remain completely untouched.
//! - Does NOT claim transparent Cloud Filter directory registration or automatic
//!   background sync (`AUTO_SYNC_DIRECTORY_REGISTERED == false`).
//! - O(1) bounded memory (~64 KiB I/O frames, 64 KiB crypt blocks, 1 MiB
//!   compression blocks) and bounded staging disk space (0 intermediate whole-file
//!   copies for Raw/Crypt; 1 bounded compressed stage for Compress+Crypt writes;
//!   0 intermediate disk spill on streaming `Reassemble -> Decrypt -> Decompress`).
//! - Transform order is strictly `Compress -> Encrypt -> Split` on write and
//!   `Reassemble -> Decrypt -> Decompress` on read, preserving logical filenames
//!   (`filename_encryption = off`, `.bin` wire suffix when encrypted).

use cloudsync_base::{allow_roots::Binding,large_file_chunk::{self as chunk, Limits as ChunkLimits, WireHashes},managed_local_security as security,model::valid_path};
use crate::repository_key_codec::{pack_binding, PublicParameters};
use anyhow::{bail, ensure, Context, Result};
use protocol_digest::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    os::windows::fs::{MetadataExt,OpenOptionsExt},
    path::{Path, PathBuf},
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ},
    System::Threading::GetCurrentProcess,
};
use wps365_sdk::transform::{
    self, CompressModeV2, DecodeStageLimits, ExpectedLogical, RcloneCrypt, RcloneObjectMetadata,
    RCLONE_COMPRESS_MODE_GZIP, RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_ZSTD,
};

/// Explicit boundary marker: transparent Cloud Filter sync-root directory
/// registration is NOT enabled by this module.
pub const AUTO_SYNC_DIRECTORY_REGISTERED: bool = false;

const IO_BUF_BYTES: usize = 64 * 1024;
const MIN_ALLOWED_PART_BYTES: u64 = 1024;
const MAX_ALLOWED_DATA_PARTS: u32 = 16_384;
const MANIFEST_V4_VERSION: u32 = 4;

#[repr(C)]
#[derive(Default)]
struct ProcessMemoryCountersEx {
    cb: u32,
    page_fault_count: u32,
    peak_working_set_size: usize,
    working_set_size: usize,
    quota_peak_paged_pool_usage: usize,
    quota_paged_pool_usage: usize,
    quota_peak_non_paged_pool_usage: usize,
    quota_non_paged_pool_usage: usize,
    pagefile_usage: usize,
    peak_pagefile_usage: usize,
    private_usage: usize,
}

#[link(name = "kernel32")]
extern "system" {
    fn K32GetProcessMemoryInfo(
        process: HANDLE,
        ppsmemcounters: *mut ProcessMemoryCountersEx,
        cb: u32,
    ) -> i32;
}

/// Real OS-level process memory snapshot from Win32 `K32GetProcessMemoryInfo`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessMemorySnapshot {
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub private_usage_bytes: u64,
    pub peak_pagefile_bytes: u64,
}

impl ProcessMemorySnapshot {
    pub fn capture() -> Self {
        let mut pmc = ProcessMemoryCountersEx {
            cb: std::mem::size_of::<ProcessMemoryCountersEx>() as u32,
            ..Default::default()
        };
        let ok = unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut pmc, pmc.cb) };
        if ok == 0 {
            return Self::default();
        }
        Self {
            working_set_bytes: pmc.working_set_size as u64,
            peak_working_set_bytes: pmc.peak_working_set_size as u64,
            private_usage_bytes: pmc.private_usage as u64,
            peak_pagefile_bytes: pmc.peak_pagefile_usage as u64,
        }
    }
}

/// Bounded memory & timing telemetry recorded across a streaming operation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationTelemetry {
    pub before: ProcessMemorySnapshot,
    pub after: ProcessMemorySnapshot,
    pub peak_working_set_bytes: u64,
    pub working_set_delta_bytes: i64,
    pub elapsed_ms: u64,
    pub peak_extra_stage_disk_bytes: u64,
}

/// Hash selection for rclone `chunker` `simplejson` metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcloneHashMode {
    Md5,
    Sha1,
    #[default]
    None,
}

/// One OpenList compatibility marker. Old persisted store_hashes without
/// this field denotes the historical all-three layout (read evidence).
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum OpenListChecksumMarker{Sha256}

/// External physical wire format for chunked objects.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExternalChunkFormat {
    RcloneChunker {
        pattern: String,
        start_from: u8,
        txn: Option<String>,
        hash_mode: RcloneHashMode,
    },
    OpenListFolder {
        prefix: String,
        suffix: String,
        store_hashes: bool,
        #[serde(default,skip_serializing_if="Option::is_none")]
        checksum_marker:Option<OpenListChecksumMarker>,
    },
}

impl ExternalChunkFormat {
    /// CloudSync's own integrity is BLAKE3. External checksum markers are
    /// an explicit compatibility feature, not implied by external layout.
    pub fn cloudsync_default(format:crate::large_file_chunk_policy::SplitFormatV2)->Self{
        Self::for_cloudsync(format,crate::large_file_chunk_policy::ExternalHashCompatibility::Off)
    }
    pub fn for_cloudsync(format:crate::large_file_chunk_policy::SplitFormatV2,compat:crate::large_file_chunk_policy::ExternalHashCompatibility)->Self{
        use crate::large_file_chunk_policy::{SplitFormatV2,ExternalHashCompatibility as C};
        match format{
            SplitFormatV2::RcloneSimpleJson=>Self::RcloneChunker{
                pattern:"*.rclone_chunk.###".into(),start_from:1,txn:None,
                hash_mode:match compat{C::Off=>RcloneHashMode::None,C::RcloneMd5OpenListSha256=>RcloneHashMode::Md5,C::RcloneSha1OpenListSha256=>RcloneHashMode::Sha1},
            },
            SplitFormatV2::OpenListFolder=>Self::openlist_default(".part",compat!=C::Off),
        }
    }
    pub fn rclone_default(txn: Option<String>) -> Self {
        Self::RcloneChunker {
            pattern: "*.rclone_chunk.###".into(),
            start_from: 1,
            txn,
            hash_mode: RcloneHashMode::None,
        }
    }

    pub fn openlist_default(suffix: &str, store_hashes: bool) -> Self {
        Self::OpenListFolder {
            prefix: "[openlist_chunk]".into(),
            suffix: suffix.into(),
            store_hashes,
            checksum_marker:store_hashes.then_some(OpenListChecksumMarker::Sha256),
        }
    }
    /// Historical all-three evidence is parseable, never a new write choice.
    fn require_new_checksum_layout(&self)->Result<()>{
        if let Self::OpenListFolder{store_hashes,checksum_marker,..}=self{
            ensure!(*store_hashes==checksum_marker.is_some(),"legacy OpenList all-hash layout is read-only; explicit migration required");
        }
        Ok(())
    }
}

/// Explicit large-scale capacity limits (separate from legacy V1 8MiB / V2 1GiB).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeScaleLimits {
    pub max_logical_bytes: u64,
    pub max_wire_bytes: u64,
    pub min_part_bytes: u64,
    pub max_part_bytes: u64,
    pub max_data_parts: u32,
    pub max_sidecar_bytes: usize,
    pub max_manifest_bytes: usize,
    pub max_name_bytes: usize,
    pub reserve_free_disk_bytes: u64,
}

impl LargeScaleLimits {
    /// Production-oriented large-scale profile supporting up to 64 GiB logical
    /// files and 4,096 data parts (e.g. 64 GiB at 16 MiB parts, 16 GiB at 4 MiB).
    pub fn standard_large() -> Self {
        const MIB: u64 = 1024 * 1024;
        const GIB: u64 = 1024 * MIB;
        Self {
            max_logical_bytes: 64 * GIB,
            max_wire_bytes: 65 * GIB,
            min_part_bytes: 4 * MIB,
            max_part_bytes: 256 * MIB,
            max_data_parts: 4_096,
            max_sidecar_bytes: 8 * 1024 * 1024,
            max_manifest_bytes: 512 * 1024,
            max_name_bytes: 255,
            reserve_free_disk_bytes: 512 * MIB,
        }
    }

    /// Explicit bounded profile for fine-grained boundary / max-part tests.
    pub fn custom_bounded(
        max_logical_bytes: u64,
        max_wire_bytes: u64,
        min_part_bytes: u64,
        max_part_bytes: u64,
        max_data_parts: u32,
        reserve_free_disk_bytes: u64,
    ) -> Result<Self> {
        let s = Self {
            max_logical_bytes,
            max_wire_bytes,
            min_part_bytes,
            max_part_bytes,
            max_data_parts,
            max_sidecar_bytes: 8 * 1024 * 1024,
            max_manifest_bytes: 512 * 1024,
            max_name_bytes: 255,
            reserve_free_disk_bytes,
        };
        s.validate()?;
        Ok(s)
    }

    pub fn validate(self) -> Result<()> {
        ensure!(
            self.max_logical_bytes > 0
                && self.max_logical_bytes <= i64::MAX as u64
                && self.max_wire_bytes >= self.max_logical_bytes
                && self.max_wire_bytes <= i64::MAX as u64
                && self.min_part_bytes >= MIN_ALLOWED_PART_BYTES
                && self.max_part_bytes >= self.min_part_bytes
                && self.max_data_parts >= 2
                && self.max_data_parts <= MAX_ALLOWED_DATA_PARTS
                && self.max_sidecar_bytes >= 64 * 1024
                && self.max_sidecar_bytes <= 16 * 1024 * 1024
                && self.max_manifest_bytes >= 48 * 1024
                && self.max_manifest_bytes <= 2 * 1024 * 1024
                && (64..=255).contains(&self.max_name_bytes),
            "invalid LargeScaleLimits bounds"
        );
        Ok(())
    }

    fn chunk_limits(self) -> ChunkLimits {
        ChunkLimits {
            max_object_bytes: self.max_wire_bytes,
            max_part_bytes: self.max_part_bytes,
            max_parts: self.max_data_parts,
            max_name_bytes: self.max_name_bytes,
        }
    }
}

/// Explicit opt-in split configuration. Default is `Off`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LargeSplitConfig {
    pub format: ExternalChunkFormat,
    /// Threshold evaluated on post-compression, post-encryption wire bytes.
    pub threshold_bytes: u64,
    pub part_bytes: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum LargeSplitMode {
    #[default]
    Off,
    Explicit(LargeSplitConfig),
}

impl LargeSplitConfig {
    pub fn validate(&self, limits: LargeScaleLimits) -> Result<()> {
        limits.validate()?;
        ensure!(
            self.part_bytes >= limits.min_part_bytes
                && self.part_bytes <= limits.max_part_bytes
                && self.threshold_bytes >= self.part_bytes
                && self.threshold_bytes <= limits.max_wire_bytes,
            "invalid split threshold/part_bytes for LargeScaleLimits"
        );
        match &self.format {
            ExternalChunkFormat::RcloneChunker {
                pattern,
                start_from,
                txn,
                ..
            } => {
                let fmt = chunk::RcloneFormat {
                    pattern: pattern.clone(),
                    start_from: *start_from,
                };
                let _ = chunk::plan_rclone(
                    "probe.bin",
                    self.part_bytes + 1,
                    self.part_bytes,
                    &fmt,
                    true,
                    false,
                    txn.as_deref(),
                    WireHashes {
                        md5: Some("0".repeat(32)),
                        ..Default::default()
                    },
                    limits.chunk_limits(),
                )?;
            }
            ExternalChunkFormat::OpenListFolder { prefix, suffix, store_hashes,checksum_marker } => {
                ensure!(*store_hashes||checksum_marker.is_none(),"disabled OpenList marker route invalid");
                let fmt = chunk::OpenListFormat {
                    prefix: prefix.clone(),
                    suffix: suffix.clone(),
                    large_only: true,
                };
                let _ = chunk::plan_openlist(
                    "probe.bin",
                    self.part_bytes + 1,
                    self.part_bytes,
                    &fmt,
                    WireHashes::default(),
                    limits.chunk_limits(),
                )?;
            }
        }
        Ok(())
    }
}

/// Combined transform specification: `Compress -> Encrypt -> Split` on write,
/// `Reassemble -> Decrypt -> Decompress` on read, keeping logical filename.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CombinedTransformSpec {
    pub compress: CompressModeV2,
    pub compression_level: u32,
    pub encrypt: bool,
    pub key_version: Option<u32>,
}

impl Default for CombinedTransformSpec {
    fn default() -> Self {
        Self {
            compress: CompressModeV2::Off,
            compression_level: 6,
            encrypt: false,
            key_version: None,
        }
    }
}

impl CombinedTransformSpec {
    pub fn raw() -> Self {
        Self::default()
    }

    pub fn crypt_only(key_version: u32) -> Self {
        Self {
            compress: CompressModeV2::Off,
            compression_level: 6,
            encrypt: true,
            key_version: Some(key_version),
        }
    }

    pub fn combined(compress: CompressModeV2, level: u32, encrypt: bool, key_version: Option<u32>) -> Self {
        Self {
            compress,
            compression_level: level,
            encrypt,
            key_version,
        }
    }

    pub fn validate(self) -> Result<()> {
        ensure!(
            wps365_sdk::transform::valid_compression_level(self.compress, self.compression_level),
            "compression level for {:?} must be 1..={}", self.compress,
            wps365_sdk::transform::max_compression_level(self.compress)
        );
        if self.encrypt {
            ensure!(
                self.key_version.is_some_and(|v| v > 0),
                "encrypted transform requires non-zero key_version"
            );
        } else {
            ensure!(
                self.key_version.is_none(),
                "unencrypted transform must not carry key_version"
            );
        }
        Ok(())
    }

    fn fingerprint(self, crypt_fingerprint: Option<&str>) -> String {
        let mut h = blake3::Hasher::new();
        h.update(b"CloudSync/p5-combined-transform-v4\0");
        h.update(&[match self.compress {
            CompressModeV2::Off => 0,
            CompressModeV2::Gzip => 2,
            CompressModeV2::Zstd => 4,
        }]);
        h.update(&self.compression_level.to_le_bytes());
        h.update(&[u8::from(self.encrypt)]);
        h.update(&self.key_version.unwrap_or(0).to_le_bytes());
        if let Some(cf) = crypt_fingerprint {
            h.update(cf.as_bytes());
        }
        h.finalize().to_hex().to_string()
    }
}

/// Cryptographic material for content encryption (kept separate from serializable specs).
pub struct ContentKeyMaterial<'a> {
    key_version:u32,
    crypt:&'a RcloneCrypt,
    key_tag:String,
}

impl<'a> ContentKeyMaterial<'a> {
    pub fn new(key_version:u32,crypt:&'a RcloneCrypt)->Result<Self>{
        ensure!(key_version>0,"content key version required");
        let id=crypt.internal_key_identity(transform::CryptIdentityDomain::VersionedContentKeyTag,&key_version.to_le_bytes()).context("internal keyed content identity unavailable")?;
        Ok(Self{key_version,crypt,key_tag:format!("keyed_b3_v1:{}",id.to_hex())})
    }
    #[doc(hidden)] pub fn is_native_tag(tag:&str)->bool{
        tag.strip_prefix("keyed_b3_v1:").is_some_and(|id|cloudsync_base::model::valid_hash(id)&&id.bytes().any(|b|b!=b'0'))
    }
    #[doc(hidden)] pub fn key_tag(&self)->&str{&self.key_tag}
    /// The key mark that builds up to 2 January 2027 stored, to read their
    /// encrypted content. New content always gets the keyed mark of `new`.
    #[doc(hidden)] pub fn with_old_mark(key_version:u32,crypt:&'a RcloneCrypt,password:&str,salt:Option<&str>)->Self{
        let mut h=blake3::Hasher::new();
        h.update(b"CloudSync/p5-key-tag-v4\0");
        h.update(&key_version.to_le_bytes());
        h.update(blake3::hash(password.as_bytes()).as_bytes());
        h.update(blake3::hash(salt.unwrap_or("").as_bytes()).as_bytes());
        Self{key_version,crypt,key_tag:h.finalize().to_hex().to_string()}
    }
    #[doc(hidden)] pub fn is_old_mark(tag:&str)->bool{
        cloudsync_base::model::valid_hash(tag)&&tag.bytes().any(|b|b!=b'0')
    }
    #[doc(hidden)] pub fn is_stored_tag(tag:&str)->bool{Self::is_native_tag(tag)||Self::is_old_mark(tag)}
}

#[cfg(test)]
#[test]
fn content_key_tag_requires_derived_native_key_and_versioned_domain()->Result<()>{
    let legacy=RcloneCrypt::new("fixture password",Some("fixture salt"))?;
    assert!(ContentKeyMaterial::new(1,&legacy).is_err());
    let crypt=RcloneCrypt::new_with_internal_digest_key("fixture password",Some("fixture salt"))?;
    let same=RcloneCrypt::new_with_internal_digest_key("fixture password",Some("fixture salt"))?;
    let wrong=RcloneCrypt::new_with_internal_digest_key("wrong password",Some("fixture salt"))?;
    let a=ContentKeyMaterial::new(1,&crypt)?;
    assert!(ContentKeyMaterial::is_native_tag(a.key_tag()));
    assert_eq!(a.key_tag(),ContentKeyMaterial::new(1,&same)?.key_tag());
    assert_ne!(a.key_tag(),ContentKeyMaterial::new(2,&crypt)?.key_tag());
    assert_ne!(a.key_tag(),ContentKeyMaterial::new(1,&wrong)?.key_tag());
    assert!(!ContentKeyMaterial::is_native_tag(&"a".repeat(64)));
    assert!(!ContentKeyMaterial::is_native_tag(&format!("keyed_b3_v1:{}","0".repeat(64))));
    assert!(ContentKeyMaterial::new(0,&crypt).is_err());
    let spec=CombinedTransformSpec::crypt_only(1);
    assert_ne!(spec.fingerprint(Some(a.key_tag())),spec.fingerprint(Some(&"a".repeat(64))));
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PhysicalMemberRole {
    DataChunk,
    DataPlain,
    CommitMarker,
    SidecarPlain,
    SidecarChunk,
    SidecarCommitMarker,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhysicalMemberRecord {
    pub relative_path: String,
    pub role: PhysicalMemberRole,
    pub index: Option<u32>,
    pub offset_in_wire: u64,
    pub bytes: u64,
    pub blake3: String,
    pub win32_file_id: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum WireSplitOutcome {
    PassThrough,
    OnePartWrapper,
    Split { data_parts: u32 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGroupDescriptorV4 {
    pub wire_name: String,
    pub wire_bytes: u64,
    pub wire_blake3: String,
    pub wire_md5: String,
    pub wire_sha1: String,
    pub outcome: WireSplitOutcome,
    pub members: Vec<PhysicalMemberRecord>,
}

/// Additive V4 sealed manifest supporting >1GiB and up to 4,096+ parts without
/// touching V1 `Record` or V2 `ChunkManifestV2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LargeChunkManifestV4 {
    pub version: u32,
    pub seal_key_version: u32,
    pub binding: Binding,
    pub repo_id: String,
    pub proposal_id: String,
    pub logical_name: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub transform: CombinedTransformSpec,
    pub actual_compress_mode: Option<u8>,
    pub split_mode: LargeSplitMode,
    pub data_group: WireGroupDescriptorV4,
    pub sidecar_group: Option<WireGroupDescriptorV4>,
}

/// Domain-separated manifest codec for `LargeChunkManifestV4`.
pub struct LargeChunkManifestCodecV4 {
    binding: Binding,
    repo_id: String,
    key_version: u32,
    cipher: RcloneCrypt,
}

impl LargeChunkManifestCodecV4 {
    pub fn new(
        master: &str,
        params: &PublicParameters,
        binding: &Binding,
        repo_id: &str,
    ) -> Result<Self> {
        ensure!(
            !master.is_empty()
                && master.len() <= 1024
                && params.scheme == 1
                && params.salt != [0; 32]
                && params.key_version > 0
                && repo_id.len() == 64
                && repo_id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "invalid V4 manifest codec parameters"
        );
        let salt = blake3::Hash::from_bytes(params.salt).to_hex();
        let bind = pack_binding(binding)?;
        let domain = format!(
            "CloudSync/internal-kdf/v1/salt/{salt}/repository/{bind}/local-repository/{repo_id}/key/{}/purpose/manifest/large-streaming-split-v4",
            params.key_version
        );
        Ok(Self {
            binding: binding.clone(),
            repo_id: repo_id.to_owned(),
            key_version: params.key_version,
            cipher: RcloneCrypt::new(master, Some(&domain))?,
        })
    }

    pub fn seal(&self, manifest: &LargeChunkManifestV4, limits: LargeScaleLimits) -> Result<Vec<u8>> {
        limits.validate()?;
        ensure!(
            manifest.version == MANIFEST_V4_VERSION
                && manifest.seal_key_version == self.key_version
                && manifest.binding == self.binding
                && manifest.repo_id == self.repo_id,
            "V4 manifest domain/key version mismatch"
        );
        let plain = serde_json::to_vec(manifest)?;
        ensure!(
            plain.len() <= limits.max_manifest_bytes,
            "V4 manifest exceeds max_manifest_bytes"
        );
        let mut out = Vec::with_capacity(plain.len() + 64);
        self.cipher.encrypt(&plain[..], &mut out)?;
        Ok(out)
    }

    pub fn open(&self, sealed: &[u8], limits: LargeScaleLimits) -> Result<LargeChunkManifestV4> {
        limits.validate()?;
        let max_cipher = RcloneCrypt::encrypted_size(limits.max_manifest_bytes as u64) as usize;
        ensure!(
            !sealed.is_empty() && sealed.len() <= max_cipher,
            "sealed V4 manifest out of bounds"
        );
        let mut plain = Vec::new();
        self.cipher.decrypt(sealed, &mut plain)?;
        ensure!(
            plain.len() <= limits.max_manifest_bytes,
            "unsealed V4 manifest exceeds bound"
        );
        let m: LargeChunkManifestV4 = serde_json::from_slice(&plain)?;
        ensure!(
            m.version == MANIFEST_V4_VERSION
                && m.seal_key_version == self.key_version
                && m.binding == self.binding
                && m.repo_id == self.repo_id,
            "opened V4 manifest domain/version mismatch"
        );
        Ok(m)
    }
}

/// Fault injection hooks for recoverable staging / crash-resume verification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FaultInjection {
    #[default]
    None,
    /// Halt publication after `count` data chunks have been written & synced,
    /// before publishing remaining data chunks or commit markers.
    InterruptAfterDataParts(usize),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportReceipt {
    pub proposal_id: String,
    pub logical_name: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub actual_compress_mode: Option<u8>,
    pub data_group: WireGroupDescriptorV4,
    pub sidecar_group: Option<WireGroupDescriptorV4>,
    pub physical_members_total: usize,
    pub physical_bytes_total: u64,
    pub reused_data_parts: usize,
    pub reused_data_bytes: u64,
    pub retransmitted_data_parts: usize,
    pub retransmitted_data_bytes: u64,
    pub sealed_manifest_v4: Option<Vec<u8>>,
    pub auto_sync_registered: bool,
    pub telemetry: OperationTelemetry,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportOutcome {
    Committed(ExportReceipt),
    InterruptedPending {
        proposal_id: String,
        journal_op_dir: PathBuf,
        published_data_parts: usize,
        total_data_parts: usize,
        telemetry: OperationTelemetry,
    },
    TargetOccupiedCollisionHold {
        conflicting_relative_path: String,
    },
    SourceDriftedHold {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportReceipt {
    pub output_path: PathBuf,
    pub output_win32_file_id: String,
    pub logical_name: String,
    pub logical_bytes: u64,
    pub logical_blake3: String,
    pub actual_compress_mode: Option<u8>,
    pub data_wire_name: String,
    pub data_wire_bytes: u64,
    pub data_wire_blake3: String,
    pub data_parts_count: usize,
    pub marker_count: usize,
    pub sidecar_members_count: usize,
    pub physical_members_total: usize,
    pub physical_members: Vec<PhysicalMemberRecord>,
    pub telemetry: OperationTelemetry,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagedPartJournalEntry {
    index: u32,
    relative_path: String,
    stage_filename: String,
    offset_in_wire: u64,
    bytes: u64,
    blake3: String,
    #[serde(default)]
    stage_file_id: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagedMarkerJournalEntry {
    relative_path: String,
    raw_bytes: Vec<u8>,
    blake3: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct StagedRoleJournal {
    wire_name: String,
    wire_bytes: u64,
    wire_blake3: String,
    wire_md5: String,
    wire_sha1: String,
    outcome: WireSplitOutcome,
    openlist_folder: Option<String>,
    parts: Vec<StagedPartJournalEntry>,
    markers: Vec<StagedMarkerJournalEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct RecoverableIntentJournal {
    proposal_id: String,
    logical_name: String,
    source_file_id: String,
    source_bytes: u64,
    source_blake3: String,
    transform: CombinedTransformSpec,
    transform_fingerprint: String,
    #[serde(default,skip_serializing_if="Option::is_none")]
    key_identity_scheme:Option<String>,
    actual_compress_mode: Option<u8>,
    split_mode: LargeSplitMode,
    #[serde(default)]
    data_nonce: Option<[u8;24]>,
    // Durable original PRE-encryption representation, not ciphertext and
    // not a payload snapshot. Old compressed journals lack this authority.
    #[serde(default,skip_serializing_if="Option::is_none")]
    original_precrypt: Option<transform::PrecryptIdentity>,
    data_role: StagedRoleJournal,
    sidecar_role: Option<StagedRoleJournal>,
}

fn random_proposal_id() -> Result<String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("proposal random failed: {e}"))?;
    Ok(b.iter().map(|v| format!("{v:02x}")).collect())
}

fn ensure_ordinary_dir(p: &Path) -> Result<PathBuf> {
    security::ordinary(p, true)?;
    security::local_ntfs(p)?;
    let c = p.canonicalize()?;
    ensure!(c == p, "directory path must be canonical: {}", p.display());
    Ok(c)
}

// Fresh selected V4 explicitly forbids placeholder/recall source reads.
// Existing external P5 public export/resume source behavior stays unchanged.
pub(crate) fn v4_resident_attributes(attributes:u32)->bool{
    const REPARSE:u32=0x00000400;const OFFLINE:u32=0x00001000;const RECALL_ON_OPEN:u32=0x00040000;const RECALL_ON_DATA_ACCESS:u32=0x00400000;
    attributes&(REPARSE|OFFLINE|RECALL_ON_OPEN|RECALL_ON_DATA_ACCESS)==0
}
#[doc(hidden)] pub fn v4_resident_metadata(meta:&fs::Metadata)->Result<()>{
    ensure!(v4_resident_attributes(meta.file_attributes()),"V4 selected source is reparse, offline or recall-required");Ok(())
}
fn open_held_source(path: &Path, max_bytes: u64) -> Result<(cloudsync_base::upload_source::StableUploadSource,File, String, u64)> {
    open_held_source_checked(path,max_bytes,false)
}
fn open_held_source_checked(path:&Path,max_bytes:u64,require_resident:bool)->Result<(cloudsync_base::upload_source::StableUploadSource,File,String,u64)>{
    let named=security::ordinary(path, false)?;
    if require_resident{v4_resident_metadata(&named)?;}
    security::local_ntfs(path)?;
    ensure!(
        path.canonicalize()? == path,
        "source path must be canonical: {}",
        path.display()
    );
    let source_guard = cloudsync_base::upload_source::StableUploadSource::open(path)?;
    let f = source_guard.open_reader()?;
    let id = security::locked_id(&f)?;
    let held=f.metadata()?;if require_resident{v4_resident_metadata(&held)?;security::locked_path_matches(&f,path)?;}
    let len = held.len();
    ensure!(
        len <= max_bytes,
        "source size {len} exceeds max_logical_bytes {max_bytes}"
    );
    source_guard.verify_unchanged()?;
    Ok((source_guard, f, id, len))
}

struct LogicalDigestReader<'a>{source:&'a mut File,hash:blake3::Hasher,total:u64,cap:u64}
impl Read for LogicalDigestReader<'_>{
    fn read(&mut self,out:&mut [u8])->io::Result<usize>{
        let n=self.source.read(out)?;
        self.total=self.total.checked_add(n as u64).ok_or_else(||io::Error::other("logical read size overflow"))?;
        if self.total>self.cap{return Err(io::Error::other("logical source grew"))}
        self.hash.update(&out[..n]);Ok(n)
    }
}

fn hash_file_streaming(file: &mut File, expected_len: u64) -> Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut b3 = blake3::Hasher::new();
    let mut buf = vec![0u8; IO_BUF_BYTES];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total
            .checked_add(n as u64)
            .context("source hash byte count overflow")?;
        ensure!(total <= expected_len, "source grew during streaming hash");
        b3.update(&buf[..n]);
    }
    ensure!(total == expected_len, "source truncated during streaming hash");
    file.seek(SeekFrom::Start(0))?;
    Ok(b3.finalize().to_hex().to_string())
}

fn verify_existing_file_digests(path: &Path, expected_bytes: u64, want_b3: &str, buf: &mut [u8]) -> Result<Option<String>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() != expected_bytes {
        return Ok(None);
    }
    if security::ordinary(path, false).is_err() {
        return Ok(None);
    }
    let mut f = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
    {
        Ok(f) => f,
        Err(_) => return Ok(None),
    };
    let id = security::locked_id(&f)?;
    let mut b3 = blake3::Hasher::new();
    let mut n_tot = 0u64;
    loop {
        let n = f.read(buf)?;
        if n == 0 {
            break;
        }
        n_tot += n as u64;
        if n_tot > expected_bytes {
            return Ok(None);
        }
        b3.update(&buf[..n]);
    }
    if n_tot != expected_bytes {
        return Ok(None);
    }
    if security::locked_id(&f)? != id {
        return Ok(None);
    }
    let got_b3 = b3.finalize().to_hex().to_string();
    if got_b3 == want_b3 {
        Ok(Some(id))
    } else {
        Ok(None)
    }
}

struct StreamingPartSlicer<'a> {
    staged_dir: Option<&'a Path>,
    role_tag: &'a str,
    wire_name: String,
    expected_wire_bytes: u64,
    split_mode: &'a LargeSplitMode,
    limits: LargeScaleLimits,
    small_wire_probe: Vec<u8>,
    decided: Option<(WireSplitOutcome, Option<String>)>,
    /// Precomputed part relative paths for rclone chunker plans (avoids O(N^2)
    /// repeated `plan_rclone` construction across all N parts).
    rclone_part_paths: Option<Vec<String>>,
    current_part_idx: u32,
    current_part_offset: u64,
    current_part_written: u64,
    current_file: Option<(Option<File>, String, String)>,
    current_b3: blake3::Hasher,
    parts: Vec<StagedPartJournalEntry>,
    whole_written: u64,
    whole_b3: blake3::Hasher,
    marker_hashes: chunk::WireHashers,
    standalone: bool,
    peak_rss: u64,
}

impl<'a> StreamingPartSlicer<'a> {
    fn new(
        staged_dir: &'a Path,
        role_tag: &'a str,
        wire_name: String,
        expected_wire_bytes: u64,
        split_mode: &'a LargeSplitMode,
        limits: LargeScaleLimits,
    ) -> Result<Self> {
        Self::new_inner(Some(staged_dir),role_tag,wire_name,expected_wire_bytes,split_mode,limits)
    }

    fn new_remote_measure(role_tag:&'a str,wire_name:String,expected_wire_bytes:u64,
        split_mode:&'a LargeSplitMode,limits:LargeScaleLimits)->Result<Self>{
        Self::new_inner(None,role_tag,wire_name,expected_wire_bytes,split_mode,limits)
    }

    fn new_inner(staged_dir:Option<&'a Path>,role_tag:&'a str,wire_name:String,expected_wire_bytes:u64,
        split_mode:&'a LargeSplitMode,limits:LargeScaleLimits)->Result<Self>{
        ensure!(
            expected_wire_bytes <= limits.max_wire_bytes,
            "wire bytes {expected_wire_bytes} exceed max_wire_bytes {}",
            limits.max_wire_bytes
        );
        limits.chunk_limits().leaf(&wire_name)?;
        if let LargeSplitMode::Explicit(config)=split_mode{config.format.require_new_checksum_layout()?;}
        Ok(Self {
            staged_dir,
            role_tag,
            wire_name,
            expected_wire_bytes,
            split_mode,
            limits,
            small_wire_probe: Vec::new(),
            decided: None,
            rclone_part_paths: None,
            current_part_idx: 0,
            current_part_offset: 0,
            current_part_written: 0,
            current_file: None,
            current_b3: blake3::Hasher::new(),
            parts: Vec::new(),
            whole_written: 0,
            whole_b3: blake3::Hasher::new(),
            marker_hashes: chunk::WireHashers::default(),
            standalone: false,
            peak_rss: ProcessMemorySnapshot::capture().peak_working_set_bytes,
        })
    }

    fn decide_if_ready(&mut self, small_complete: Option<&[u8]>) -> Result<()> {
        if self.decided.is_some() {
            return Ok(());
        }
        let cl = self.limits.chunk_limits();
        let (outcome, folder) = match self.split_mode {
            LargeSplitMode::Off => (WireSplitOutcome::PassThrough, None),
            LargeSplitMode::Explicit(cfg) => {
                cfg.validate(self.limits)?;
                if self.expected_wire_bytes <= cfg.threshold_bytes {
                    let needs_wrapper = match &cfg.format {
                        ExternalChunkFormat::RcloneChunker { .. }
                            if self.expected_wire_bytes <= chunk::RCLONE_META_READ_MAX as u64 =>
                        {
                            let probe = small_complete.context("small rclone probe required")?;
                            chunk::rclone_small_needs_wrapper(probe)
                        }
                        _ => false,
                    };
                    if needs_wrapper {
                        (WireSplitOutcome::OnePartWrapper, None)
                    } else {
                        (WireSplitOutcome::PassThrough, None)
                    }
                } else {
                    let n = 1 + (self.expected_wire_bytes - 1) / cfg.part_bytes;
                    ensure!(
                        n >= 2 && n <= u64::from(self.limits.max_data_parts),
                        "split data part count {n} exceeds max_data_parts {}",
                        self.limits.max_data_parts
                    );
                    let folder = match &cfg.format {
                        ExternalChunkFormat::OpenListFolder { prefix, .. } => {
                            let f = format!("{prefix}{}", self.wire_name);
                            cl.leaf(&f)?;
                            Some(f)
                        }
                        ExternalChunkFormat::RcloneChunker { .. } => None,
                    };
                    (
                        WireSplitOutcome::Split {
                            data_parts: n as u32,
                        },
                        folder,
                    )
                }
            }
        };
        if matches!(outcome, WireSplitOutcome::OnePartWrapper | WireSplitOutcome::Split { .. }) {
            if let LargeSplitMode::Explicit(cfg) = self.split_mode {
                if let ExternalChunkFormat::RcloneChunker {
                    pattern,
                    start_from,
                    txn,
                    ..
                } = &cfg.format
                {
                    let fmt = chunk::RcloneFormat {
                        pattern: pattern.clone(),
                        start_from: *start_from,
                    };
                    let force_small = outcome == WireSplitOutcome::OnePartWrapper;
                    let plan = chunk::plan_rclone(
                        &self.wire_name,
                        self.expected_wire_bytes,
                        cfg.part_bytes,
                        &fmt,
                        true,
                        force_small,
                        txn.as_deref(),
                        WireHashes::default(),
                        cl,
                    )?;
                    self.rclone_part_paths =
                        Some(plan.parts().iter().map(|p| p.path.clone()).collect());
                }
            }
        }
        // Only marker formats that actually publish a checksum consume one.
        if outcome != WireSplitOutcome::PassThrough {
            if let LargeSplitMode::Explicit(cfg) = self.split_mode {
                self.marker_hashes = match &cfg.format {
                    ExternalChunkFormat::RcloneChunker { hash_mode, .. } =>
                        chunk::WireHashers::select(*hash_mode == RcloneHashMode::Md5,
                                                   *hash_mode == RcloneHashMode::Sha1, false),
                    ExternalChunkFormat::OpenListFolder { store_hashes:true,checksum_marker:Some(OpenListChecksumMarker::Sha256),.. } =>
                        chunk::WireHashers::select(false, false, true),
                    _ => chunk::WireHashers::default(),
                };
            }
        }
        self.decided = Some((outcome, folder));
        Ok(())
    }

    fn part_relative_path(&self, index: u32, outcome: WireSplitOutcome) -> Result<String> {
        let cl = self.limits.chunk_limits();
        match (outcome, self.split_mode) {
            (WireSplitOutcome::PassThrough, _) => Ok(self.wire_name.clone()),
            (_, LargeSplitMode::Off) => bail!("unexpected split outcome when mode is Off"),
            (_, LargeSplitMode::Explicit(cfg)) => match &cfg.format {
                ExternalChunkFormat::RcloneChunker { .. } => Ok(self
                    .rclone_part_paths
                    .as_ref()
                    .context("missing cached rclone part plan")?
                    .get(index as usize)
                    .context("part index out of plan bounds")?
                    .clone()),
                ExternalChunkFormat::OpenListFolder { prefix, suffix, .. } => {
                    let folder = format!("{prefix}{}", self.wire_name);
                    let leaf = format!("{index}{suffix}");
                    cl.leaf(&folder)?;
                    cl.leaf(&leaf)?;
                    Ok(format!("{folder}/{leaf}"))
                }
            },
        }
    }

    fn max_current_part_cap(&self, outcome: WireSplitOutcome) -> u64 {
        match (outcome, self.split_mode) {
            (WireSplitOutcome::PassThrough, _) => self.expected_wire_bytes.max(1),
            (_, LargeSplitMode::Explicit(cfg)) => cfg.part_bytes,
            (_, LargeSplitMode::Off) => self.expected_wire_bytes.max(1),
        }
    }

    fn open_next_part(&mut self, outcome: WireSplitOutcome) -> Result<()> {
        let idx = self.current_part_idx;
        let rel = self.part_relative_path(idx, outcome)?;
        let stage_name = format!("{}-part-{idx:05}.part", self.role_tag);
        let f=self.staged_dir.map(|dir|security::open_move_locked(&dir.join(&stage_name),true)).transpose()?;
        self.current_file = Some((f, stage_name, rel));
        self.current_part_offset = self.whole_written - self.current_part_written;
        self.current_b3 = blake3::Hasher::new();
        Ok(())
    }

    fn close_current_part(&mut self) -> Result<()> {
        let Some((f, stage_filename, relative_path)) = self.current_file.take() else {
            return Ok(());
        };
        let stage_file_id=if let Some(mut f)=f{
            f.flush()?;f.sync_all()?;
            Some(security::locked_id(&f)?)
        }else{None};
        let blake3 = if self.current_part_written == self.expected_wire_bytes {
            self.whole_b3.finalize()
        } else {
            self.current_b3.finalize()
        }.to_hex().to_string();
        let entry = StagedPartJournalEntry {
            index: self.current_part_idx,
            relative_path: relative_path.clone(),
            stage_filename,
            offset_in_wire: self.current_part_offset,
            bytes: self.current_part_written,
            blake3,
            stage_file_id,
        };
        if let Some(dir)=self.staged_dir{
            let receipt_path=dir.join(format!("{}-part-{:05}.receipt.json",self.role_tag,self.current_part_idx));
            let mut rf=OpenOptions::new().write(true).create_new(true).open(&receipt_path)?;
            rf.write_all(&serde_json::to_vec(&entry)?)?;rf.sync_all()?;
        }
        self.parts.push(entry);
        self.current_part_idx += 1;
        self.current_part_written = 0;
        self.peak_rss = self
            .peak_rss
            .max(ProcessMemorySnapshot::capture().peak_working_set_bytes);
        Ok(())
    }

    fn append_decided(&mut self, mut bytes: &[u8]) -> Result<()> {
        let (outcome, _) = self.decided.as_ref().expect("decision ready").clone();
        let cap = self.max_current_part_cap(outcome);
        if self.expected_wire_bytes == 0 && self.parts.is_empty() && self.current_file.is_none() {
            self.open_next_part(outcome)?;
            self.close_current_part()?;
            return Ok(());
        }
        while !bytes.is_empty() {
            if self.current_file.is_none() {
                self.current_part_offset = self.whole_written;
                let rel = self.part_relative_path(self.current_part_idx, outcome)?;
                let stage_name = format!("{}-part-{:05}.part", self.role_tag, self.current_part_idx);
                let f=if let Some(dir)=self.staged_dir{
                    Some(OpenOptions::new().write(true).create_new(true)
                        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(dir.join(&stage_name))?)
                }else{None};
                self.current_file = Some((f, stage_name, rel));
                self.current_part_written = 0;
                self.current_b3 = blake3::Hasher::new();
            }
            let room = (cap - self.current_part_written) as usize;
            let take = bytes.len().min(room);
            let slice = &bytes[..take];
            self.whole_written = self
                .whole_written
                .checked_add(take as u64)
                .context("wire write overflow")?;
            ensure!(
                self.whole_written <= self.expected_wire_bytes,
                "wire stream exceeded expected wire extent"
            );
            self.whole_b3.update(slice);
            self.marker_hashes.update(slice);
            if cap < self.expected_wire_bytes {
                self.current_b3.update(slice);
            }
            if let Some((Some(f), _, _)) = &mut self.current_file {
                f.write_all(slice)?;
            }
            self.current_part_written += take as u64;
            bytes = &bytes[take..];
            if self.current_part_written == cap {
                self.close_current_part()?;
            }
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(StagedRoleJournal, u64)> {
        if self.decided.is_none() {
            let buffered = std::mem::take(&mut self.small_wire_probe);
            ensure!(
                buffered.len() as u64 == self.expected_wire_bytes,
                "buffered small wire mismatch"
            );
            self.decide_if_ready(Some(&buffered))?;
            self.append_decided(&buffered)?;
        }
        if self.current_file.is_some() {
            self.close_current_part()?;
        } else if self.expected_wire_bytes == 0 && self.parts.is_empty() {
            let (outcome, _) = self.decided.as_ref().unwrap().clone();
            self.append_decided(&[])?;
            let _ = outcome;
        }
        ensure!(
            self.whole_written == self.expected_wire_bytes,
            "wire stream short: wrote {} expected {}",
            self.whole_written,
            self.expected_wire_bytes
        );
        let (outcome, openlist_folder) = self.decided.take().context("missing split decision")?;
        let wire_b3 = match self.parts.as_slice() {
            [only] => only.blake3.clone(),
            _ => self.whole_b3.finalize().to_hex().to_string(),
        };
        let checksums = self.marker_hashes.finish();
        let wire_md5 = checksums.md5.unwrap_or_default();
        let wire_sha1 = checksums.sha1.unwrap_or_default();
        let mut markers = Vec::new();
        if matches!(outcome, WireSplitOutcome::OnePartWrapper | WireSplitOutcome::Split { .. }) {
            if let LargeSplitMode::Explicit(cfg) = self.split_mode {
                match &cfg.format {
                    ExternalChunkFormat::RcloneChunker {
                        txn, hash_mode, ..
                    } => {
                        let meta = chunk::RcloneMetadata {
                            ver: if txn.is_some() { 2 } else { 1 },
                            size: self.expected_wire_bytes,
                            nchunks: self.parts.len() as u32,
                            blake3: self.standalone.then(|| wire_b3.clone()),
                            md5: (*hash_mode == RcloneHashMode::Md5).then(|| wire_md5.clone()),
                            sha1: (*hash_mode == RcloneHashMode::Sha1).then(|| wire_sha1.clone()),
                            txn: txn.clone(),
                        };
                        let raw = meta.encode()?;
                        markers.push(StagedMarkerJournalEntry {
                            relative_path: self.wire_name.clone(),
                            blake3: blake3::hash(&raw).to_hex().to_string(),
                            raw_bytes: raw,
                        });
                    }
                    ExternalChunkFormat::OpenListFolder {
                        prefix,
                        suffix,
                        store_hashes,checksum_marker,
                    } => {
                        if *store_hashes {
                            ensure!(*checksum_marker==Some(OpenListChecksumMarker::Sha256),"legacy OpenList checksum publication refused");
                            let digest=checksums.sha256.as_ref().context("missing OpenList SHA256")?;
                            let folder = format!("{prefix}{}", self.wire_name);
                            let rel=format!("{folder}/hash_sha256_{digest}{suffix}");
                            let raw=vec![0u8];
                            markers.push(StagedMarkerJournalEntry{relative_path:rel,blake3:blake3::hash(&raw).to_hex().to_string(),raw_bytes:raw});
                        }
                    }
                }
            }
        }
        let peak = self
            .peak_rss
            .max(ProcessMemorySnapshot::capture().peak_working_set_bytes);
        Ok((
            StagedRoleJournal {
                wire_name: self.wire_name,
                wire_bytes: self.expected_wire_bytes,
                wire_blake3: wire_b3,

                wire_md5,
                wire_sha1,
                outcome,
                openlist_folder,
                parts: self.parts,
                markers,
            },
            peak,
        ))
    }
}

impl Write for StreamingPartSlicer<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let defer_small = self.decided.is_none()
            && matches!(
                self.split_mode,
                LargeSplitMode::Explicit(LargeSplitConfig {
                    format: ExternalChunkFormat::RcloneChunker { .. },
                    threshold_bytes,
                    ..
                }) if self.expected_wire_bytes <= *threshold_bytes
                    && self.expected_wire_bytes <= chunk::RCLONE_META_READ_MAX as u64
            );
        if defer_small {
            let next_len = self.small_wire_probe.len() + buf.len();
            if next_len as u64 > self.expected_wire_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "small wire probe exceeded expected size",
                ));
            }
            self.small_wire_probe.extend_from_slice(buf);
            if self.small_wire_probe.len() as u64 == self.expected_wire_bytes {
                let buffered = std::mem::take(&mut self.small_wire_probe);
                self.decide_if_ready(Some(&buffered))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                self.append_decided(&buffered)
                    .map_err(|e| io::Error::other(e.to_string()))?;
            }
            return Ok(buf.len());
        }
        if self.decided.is_none() {
            self.decide_if_ready(None)
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
        self.append_decided(buf)
            .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some((Some(f), _, _)) = &mut self.current_file {
            f.flush()?;
        }
        Ok(())
    }
}

fn check_destination_collisions(
    dest_root: &Path,
    data_role: &StagedRoleJournal,
    sidecar_role: Option<&StagedRoleJournal>,
) -> Result<Option<String>> {
    for role in [Some(data_role), sidecar_role].into_iter().flatten() {
        if fs::symlink_metadata(dest_root.join(&role.wire_name)).is_ok() {
            return Ok(Some(role.wire_name.clone()));
        }
        if let Some(folder) = &role.openlist_folder {
            if fs::symlink_metadata(dest_root.join(folder)).is_ok() {
                return Ok(Some(folder.clone()));
            }
        }
        for p in &role.parts {
            if fs::symlink_metadata(dest_root.join(&p.relative_path)).is_ok() {
                return Ok(Some(p.relative_path.clone()));
            }
        }
        for m in &role.markers {
            if fs::symlink_metadata(dest_root.join(&m.relative_path)).is_ok() {
                return Ok(Some(m.relative_path.clone()));
            }
        }
        let chunk_prefix = format!("{}.rclone_chunk.", role.wire_name);
        for entry in fs::read_dir(dest_root)? {
            let entry = entry?;
            if let Ok(name) = entry.file_name().into_string() {
                if name.eq_ignore_ascii_case(&role.wire_name)
                    || name
                        .to_ascii_lowercase()
                        .starts_with(&chunk_prefix.to_ascii_lowercase())
                {
                    return Ok(Some(name));
                }
            }
        }
    }
    Ok(None)
}

fn promote_staged_file_create_new(src: &Path, dst: &Path, expected_bytes: u64, expected_b3: &str, buf: &mut [u8]) -> Result<String> {
    if fs::symlink_metadata(dst).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists,"streaming destination exists").into());
    }
    // This is our already generated stage, not the user's source. Retain
    // exact owned file identity across a same-volume no-replace rename.
    let mut reader=security::open_move_locked(src,false)?;
    security::locked_path_matches(&reader,src)?;
    let id=security::locked_id(&reader)?;
    let mut b3=blake3::Hasher::new();
    let mut total=0u64;
    loop {
        let n=reader.read(buf)?;
        if n==0 { break; }
        total=total.checked_add(n as u64).context("stage extent overflow")?;
        ensure!(total<=expected_bytes,"staged part exceeded size");
        b3.update(&buf[..n]);
    }
    ensure!(total==expected_bytes && b3.finalize().to_hex().as_str()==expected_b3,
        "staged part integrity mismatch");
    // Stage was synced at generation; reopened move handle has read+delete only.
    security::rename_locked(&reader,dst)?;
    ensure!(security::locked_id(&reader)?==id,"promoted stage identity changed");
    drop(reader);
    // Reopen the actual destination independently; no duplicate byte write.
    ensure!(verify_existing_file_digests(dst,expected_bytes,expected_b3,buf)?.as_deref()==Some(id.as_str()),
        "promoted final immutable readback differs");
    Ok(id)
}

/// Delete only exact operation-owned part/receipt leaves; an unknown entry or
/// changed FileID is retained for review. No recursive directory sweep.
fn clean_owned_stream_stage(staged:&Path,data:&StagedRoleJournal,side:Option<&StagedRoleJournal>)->Result<()>{
    match fs::symlink_metadata(staged){Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(()),Err(e)=>return Err(e.into()),Ok(_)=>{}}
    let dir_id=security::identity(staged,true)?;
    let lease=cloudsync_base::model::ordinary_directory_lease(staged)?;
    let check=||->Result<()>{ensure!(security::identity(staged,true)?==dir_id,"stage cleanup directory identity changed");Ok(())};
    for (tag,role) in std::iter::once(("data",data)).chain(side.map(|r|("sidecar",r))){
        for part in &role.parts{
            check()?;
            ensure!(Path::new(&part.stage_filename).file_name().and_then(|v|v.to_str())==Some(part.stage_filename.as_str()),"stage cleanup path");
            let child=staged.join(&part.stage_filename);
            if fs::symlink_metadata(&child).is_ok(){
                if let Some(id)=&part.stage_file_id{
                    let held=security::open_move_locked(&child,false)?;
                    ensure!(security::locked_id(&held)?==*id,"stage cleanup physical identity");
                    security::locked_path_matches(&held,&child)?;
                    security::delete_locked(&held)?;
                }else{bail!("legacy stage physical identity not pinned")}
            }
            let receipt=staged.join(format!("{tag}-part-{:05}.receipt.json",part.index));
            if fs::symlink_metadata(&receipt).is_ok(){
                let mut held=security::open_move_locked(&receipt,false)?;
                let expected=serde_json::to_vec(part)?;
                let mut bytes=Vec::new();(&mut held).take(expected.len() as u64+1).read_to_end(&mut bytes)?;
                ensure!(bytes==expected,"stage cleanup receipt differs");
                security::locked_path_matches(&held,&receipt)?;security::delete_locked(&held)?;
            }
        }
    }
    check()?;drop(lease);check()?;fs::remove_dir(staged)?;
    Ok(())
}

fn publish_role_from_journal(
    dest_root: &Path,
    staged_dir: &Path,
    role: &StagedRoleJournal,
    is_sidecar: bool,
    allow_reuse_existing_parts: bool,
    fault: FaultInjection,
) -> Result<std::result::Result<(WireGroupDescriptorV4, usize, u64, usize, u64), (usize, Option<String>)>> {
    if let Some(folder) = &role.openlist_folder {
        let dir_path = dest_root.join(folder);
        if allow_reuse_existing_parts {
            if !dir_path.exists() {
                security::create_private(&dir_path)?;
            } else {
                security::ordinary(&dir_path, true)?;
            }
        } else if fs::symlink_metadata(&dir_path).is_ok() {
            return Ok(Err((0, Some(folder.clone()))));
        } else {
            security::create_private(&dir_path)?;
        }
    }

    let mut members = Vec::with_capacity(role.parts.len() + role.markers.len());
    let mut reused_parts = 0usize;
    let mut reused_bytes = 0u64;
    let mut sent_parts = 0usize;
    let mut sent_bytes = 0u64;

    let part_role = match (is_sidecar, role.outcome) {
        (false, WireSplitOutcome::PassThrough) => PhysicalMemberRole::DataPlain,
        (false, _) => PhysicalMemberRole::DataChunk,
        (true, WireSplitOutcome::PassThrough) => PhysicalMemberRole::SidecarPlain,
        (true, _) => PhysicalMemberRole::SidecarChunk,
    };

    let mut io_buf = vec![0u8; IO_BUF_BYTES];

    for (idx, part) in role.parts.iter().enumerate() {
        let dst = dest_root.join(&part.relative_path);
        let src = staged_dir.join(&part.stage_filename);
        let file_id = if allow_reuse_existing_parts {
            if let Some(existing_id) =
                verify_existing_file_digests(&dst, part.bytes, &part.blake3, &mut io_buf)?
            {
                reused_parts += 1;
                reused_bytes += part.bytes;
                existing_id
            } else {
                if fs::symlink_metadata(&dst).is_ok() {
                    // Do not erase an occupied/torn result after its only stage was promoted.
                    return Ok(Err((idx,Some(part.relative_path.clone()))));
                }
                let id = promote_staged_file_create_new(&src, &dst, part.bytes, &part.blake3, &mut io_buf)?;
                sent_parts += 1;
                sent_bytes += part.bytes;
                id
            }
        } else {
            match promote_staged_file_create_new(&src, &dst, part.bytes, &part.blake3, &mut io_buf) {
                Ok(id) => {
                    sent_parts += 1;
                    sent_bytes += part.bytes;
                    id
                }
                Err(e)
                    if e.downcast_ref::<io::Error>()
                        .is_some_and(|ioe| ioe.kind() == io::ErrorKind::AlreadyExists) =>
                {
                    return Ok(Err((idx, Some(part.relative_path.clone()))));
                }
                Err(e) => return Err(e),
            }
        };
        members.push(PhysicalMemberRecord {
            relative_path: part.relative_path.clone(),
            role: part_role,
            index: Some(part.index),
            offset_in_wire: part.offset_in_wire,
            bytes: part.bytes,
            blake3: part.blake3.clone(),
            win32_file_id: file_id,
        });
        if !is_sidecar {
            if let FaultInjection::InterruptAfterDataParts(stop_at) = fault {
                if idx + 1 == stop_at && stop_at < role.parts.len() {
                    return Ok(Err((idx + 1, None)));
                }
            }
        }
    }

    let marker_role = if is_sidecar {
        PhysicalMemberRole::SidecarCommitMarker
    } else {
        PhysicalMemberRole::CommitMarker
    };
    for marker in &role.markers {
        let dst = dest_root.join(&marker.relative_path);
        let mut f = match security::open_move_locked(&dst, true) {
            Ok(f) => f,
            Err(e)
                if e.downcast_ref::<io::Error>()
                    .is_some_and(|ioe| ioe.kind() == io::ErrorKind::AlreadyExists) =>
            {
                if allow_reuse_existing_parts {
                    if let Some(id) = verify_existing_file_digests(
                        &dst,
                        marker.raw_bytes.len() as u64,
                        &marker.blake3,

                        &mut io_buf,
                    )? {
                        members.push(PhysicalMemberRecord {
                            relative_path: marker.relative_path.clone(),
                            role: marker_role,
                            index: None,
                            offset_in_wire: role.wire_bytes,
                            bytes: marker.raw_bytes.len() as u64,
                            blake3: marker.blake3.clone(),
                            win32_file_id: id,
                        });
                        continue;
                    }
                }
                return Ok(Err((role.parts.len(), Some(marker.relative_path.clone()))));
            }
            Err(e) => return Err(e.into()),
        };
        f.write_all(&marker.raw_bytes)?;
        f.flush()?;
        f.sync_all()?;
        let id = security::locked_id(&f)?;
        drop(f);
        members.push(PhysicalMemberRecord {
            relative_path: marker.relative_path.clone(),
            role: marker_role,
            index: None,
            offset_in_wire: role.wire_bytes,
            bytes: marker.raw_bytes.len() as u64,
            blake3: marker.blake3.clone(),
            win32_file_id: id,
        });
    }

    // Post-commit physical verification of every member on disk
    for m in &members {
        let p = dest_root.join(&m.relative_path);
        security::ordinary(&p, false)?;
        ensure!(
            fs::metadata(&p)?.len() == m.bytes && security::identity(&p, false)? == m.win32_file_id,
            "post-commit member identity or length changed: {}",
            m.relative_path
        );
    }

    Ok(Ok((
        WireGroupDescriptorV4 {
            wire_name: role.wire_name.clone(),
            wire_bytes: role.wire_bytes,
            wire_blake3: role.wire_blake3.clone(),
            wire_md5: role.wire_md5.clone(),
            wire_sha1: role.wire_sha1.clone(),
            outcome: role.outcome,
            members,
        },
        reused_parts,
        reused_bytes,
        sent_parts,
        sent_bytes,
    )))
}


/// Exact remote-only V4 metadata + shared replay capability. No local part
/// inode exists, and therefore remote manifest member file IDs stay empty.
/// The actual S3 member ETag/readback binds publication separately.
#[doc(hidden)] pub struct PreparedRemoteSplitV4{
    manifest:LargeChunkManifestV4,
    sealed:Vec<u8>,
    data:StagedRoleJournal,
    sidecar:Option<StagedRoleJournal>,
    sidecar_bytes:Vec<u8>,
    pair:Option<transform::PreparedRclonePairReplay>,
}
impl PreparedRemoteSplitV4{
    #[doc(hidden)] pub fn manifest(&self)->&LargeChunkManifestV4{&self.manifest}
    #[doc(hidden)] pub fn sealed(&self)->&[u8]{&self.sealed}
    #[doc(hidden)] pub fn start(&self)->Result<RemoteSplitReplay<'_>>{
        let data=self.pair.as_ref().context("remote Split replay requires prepared pair or explicit data reader")?.start()?;
        self.start_with_data_reader(data)
    }
    /// Replay bounded member parts directly from an externally held, verified
    /// data stream (such as a sealed compressed LEAF) without creating any
    /// intermediate local member part files.
    #[doc(hidden)] pub fn start_with_data_reader(&self,data:Box<dyn Read+Send>)->Result<RemoteSplitReplay<'_>>{
        Ok(RemoteSplitReplay{manifest:&self.manifest,data_role:&self.data,sidecar_role:self.sidecar.as_ref(),
            data,sidecar:std::io::Cursor::new(&self.sidecar_bytes),next:0,data_pos:0,sidecar_pos:0})
    }
}
fn remote_measure_role(name:String,len:u64,digest:blake3::Hash,role:&str,
    mut reader:impl Read,split_mode:&LargeSplitMode,limits:LargeScaleLimits)->Result<StagedRoleJournal>{
    let mut sink=StreamingPartSlicer::new_remote_measure(role,name,len,split_mode,limits)?;
    // Read all the way through exact SDK EOF/source-proof receipt.
    ensure!(io::copy(&mut reader,&mut sink)?==len,"remote wire measurement extent changed");
    let (role,_)=sink.finish()?;
    ensure!(role.wire_blake3==digest.to_hex().as_str()&&role.parts.iter().all(|p|p.stage_file_id.is_none()),
        "remote wire measurement differs or ambiguously has local stage IDs");
    Ok(role)
}
fn remote_group(role:&StagedRoleJournal,is_sidecar:bool)->WireGroupDescriptorV4{
    let kind=match (is_sidecar,role.outcome){
        (false,WireSplitOutcome::PassThrough)=>PhysicalMemberRole::DataPlain,
        (false,_)=>PhysicalMemberRole::DataChunk,
        (true,WireSplitOutcome::PassThrough)=>PhysicalMemberRole::SidecarPlain,
        (true,_)=>PhysicalMemberRole::SidecarChunk,
    };
    let marker_kind=if is_sidecar{PhysicalMemberRole::SidecarCommitMarker}else{PhysicalMemberRole::CommitMarker};
    let mut members=role.parts.iter().map(|p|PhysicalMemberRecord{relative_path:p.relative_path.clone(),
        role:kind,index:Some(p.index),offset_in_wire:p.offset_in_wire,bytes:p.bytes,blake3:p.blake3.clone(),
        win32_file_id:String::new()}).collect::<Vec<_>>();
    members.extend(role.markers.iter().map(|m|PhysicalMemberRecord{relative_path:m.relative_path.clone(),
        role:marker_kind,index:None,offset_in_wire:role.wire_bytes,bytes:m.raw_bytes.len() as u64,
        blake3:m.blake3.clone(),win32_file_id:String::new()}));
    WireGroupDescriptorV4{wire_name:role.wire_name.clone(),wire_bytes:role.wire_bytes,
        wire_blake3:role.wire_blake3.clone(),wire_md5:role.wire_md5.clone(),wire_sha1:role.wire_sha1.clone(),
        outcome:role.outcome,members}
}
#[allow(clippy::too_many_arguments)]
#[doc(hidden)] pub fn prepare_remote_split_v4(logical_name:&str,expected:ExpectedLogical,
    transform:CombinedTransformSpec,content_key:Option<&ContentKeyMaterial<'_>>,
    split_mode:&LargeSplitMode,limits:LargeScaleLimits,
    binding:&Binding,repo_id:&str,codec:&LargeChunkManifestCodecV4,
    open:impl Fn()->Result<File>+Send+Sync+'static,
    fence:impl Fn()->Result<()>+Send+Sync+'static)->Result<PreparedRemoteSplitV4>{
    limits.validate()?;transform.validate()?;
    ensure!(valid_path(logical_name)&&!logical_name.contains('/'),"invalid remote Split logical name");
    limits.chunk_limits().leaf(logical_name)?;
    if let LargeSplitMode::Explicit(cfg)=split_mode{cfg.validate(limits)?;}
    ensure!(content_key.map(|k|k.key_version)==transform.key_version,"remote Split content key mismatch");
    let sdk_limits=DecodeStageLimits{max_plain:limits.max_logical_bytes,max_stored:limits.max_wire_bytes,
        max_metadata:limits.max_sidecar_bytes};
    let pair=transform::prepare_rclone_pair_replay_with_dialect(logical_name,expected,
        transform.compress,transform.compression_level,sdk_limits,content_key.map(|k|k.crypt.clone()),
        transform::RclonePairReplayDialect::LargeOfficial,open,fence)?;
    let compressed=transform.compress!=CompressModeV2::Off;
    let data_base=if compressed{pair.data_name()}else{logical_name};
    let data_name=if transform.encrypt{format!("{data_base}.bin")}else{data_base.to_owned()};
    let data=remote_measure_role(data_name,pair.data_len(),pair.data_blake3(),"data",pair.start()?,split_mode,limits)?;
    let sidecar=if compressed{
        let base=pair.metadata_name();let name=if transform.encrypt{format!("{base}.bin")}else{base.to_owned()};
        Some(remote_measure_role(name,pair.metadata().len() as u64,pair.metadata_blake3(),"sidecar",
            pair.metadata(),split_mode,limits)?)
    }else{None};
    let proposal_id=PreparedStreamingProposal::reserve()?.0;
    let manifest=LargeChunkManifestV4{version:MANIFEST_V4_VERSION,seal_key_version:codec.key_version,
        binding:binding.clone(),repo_id:repo_id.to_owned(),proposal_id,logical_name:logical_name.to_owned(),
        logical_bytes:pair.logical_len(),logical_blake3:pair.logical_blake3().to_hex().to_string(),
        transform,actual_compress_mode:compressed.then(||pair.metadata_struct().mode),split_mode:split_mode.clone(),
        data_group:remote_group(&data,false),sidecar_group:sidecar.as_ref().map(|r|remote_group(r,true))};
    let sealed=codec.seal(&manifest,limits)?;
    let reopened=codec.open(&sealed,limits)?;
    ensure!(reopened==manifest,"remote Split sealed manifest readback differs");
    let sidecar_bytes=pair.metadata().to_vec();
    Ok(PreparedRemoteSplitV4{manifest,sealed,data,sidecar,sidecar_bytes,pair:Some(pair)})
}

/// Measure and seal a remote-only V4 Split plan directly from an already-sealed
/// `StagedZstdPair` LEAF without creating `cs-p6-split-stage-*` or writing any
/// downstream local member part files (OUT-22).
#[allow(clippy::too_many_arguments)]
#[doc(hidden)] pub fn prepare_remote_split_v4_from_zstd_stage(
    source_path:&Path,logical_name:&str,split_mode:&LargeSplitMode,limits:LargeScaleLimits,
    manifest_seal:(&Binding,&str,&LargeChunkManifestCodecV4),stage:&dyn StagedZstdPair,
)->Result<PreparedRemoteSplitV4>{
    let (binding,repo_id,codec)=manifest_seal;
    limits.validate()?;
    ensure!(valid_path(logical_name)&&!logical_name.contains('/'),"invalid remote Split logical name");
    limits.chunk_limits().leaf(logical_name)?;
    let LargeSplitMode::Explicit(cfg)=split_mode else{bail!("v2 Zstd explicit Split required")};
    cfg.validate(limits)?;
    stage.verify()?;
    let (_source_guard,mut source_file,source_id,source_bytes)=open_held_source_checked(source_path,limits.max_logical_bytes,true)?;
    let source_b3=hash_file_streaming(&mut source_file,source_bytes)?;
    v4_resident_metadata(&source_file.metadata()?)?;
    security::locked_path_matches(&source_file,source_path)?;
    ensure!(security::locked_id(&source_file)?==source_id&&source_file.metadata()?.len()==source_bytes,
        "source mutated during v2 Zstd remote Split measurement");
    stage.verify_source(source_path,&source_id,source_bytes,&source_b3)?;
    let (primary,sidecar_wire)=(stage.primary(),stage.sidecar());
    ensure!(primary.bytes>cfg.threshold_bytes&&primary.bytes>cfg.part_bytes,
        "v2 Zstd staged primary does not exceed Split threshold/part size");
    let primary_hash=blake3::Hash::from_hex(primary.blake3)?;
    let sidecar_hash=blake3::Hash::from_hex(sidecar_wire.blake3)?;
    let data=remote_measure_role(primary.name.to_owned(),primary.bytes,primary_hash,"data",
        stage.reader()?,split_mode,limits)?;
    ensure!(matches!(data.outcome,WireSplitOutcome::Split{data_parts} if data_parts==stage.primary_parts()),
        "v2 Zstd remote Split data part count differs from staged recipe");
    let sidecar_role=remote_measure_role(sidecar_wire.name.to_owned(),sidecar_wire.bytes,sidecar_hash,"sidecar",
        stage.metadata(),split_mode,limits)?;
    ensure!(matches!(sidecar_role.outcome,WireSplitOutcome::PassThrough),
        "v2 Zstd remote Split sidecar must remain pass-through");
    stage.verify()?;
    let proposal_id=PreparedStreamingProposal::reserve()?.0;
    let transform=CombinedTransformSpec::combined(CompressModeV2::Zstd,6,false,None);
    let manifest=LargeChunkManifestV4{version:MANIFEST_V4_VERSION,seal_key_version:codec.key_version,
        binding:binding.clone(),repo_id:repo_id.to_owned(),proposal_id,logical_name:logical_name.to_owned(),
        logical_bytes:source_bytes,logical_blake3:source_b3,
        transform,actual_compress_mode:Some(RCLONE_COMPRESS_MODE_ZSTD),split_mode:split_mode.clone(),
        data_group:remote_group(&data,false),sidecar_group:Some(remote_group(&sidecar_role,true))};
    let sealed=codec.seal(&manifest,limits)?;
    let reopened=codec.open(&sealed,limits)?;
    ensure!(reopened==manifest,"v2 Zstd remote Split sealed manifest readback differs");
    Ok(PreparedRemoteSplitV4{manifest,sealed,data,sidecar:Some(sidecar_role),sidecar_bytes:stage.metadata().to_vec(),pair:None})
}
/// Remote-only receipt for an already encoded, held Zstd primary. No second
/// compressed representation, no local role/part files, no codec replay.
#[doc(hidden)] pub struct PreparedRemoteStagedZstdSplitV4{
    manifest:LargeChunkManifestV4,sealed:Vec<u8>,data:StagedRoleJournal,sidecar:StagedRoleJournal,
}
impl PreparedRemoteStagedZstdSplitV4{
    #[doc(hidden)] pub fn manifest(&self)->&LargeChunkManifestV4{&self.manifest}
    #[doc(hidden)] pub fn sealed(&self)->&[u8]{&self.sealed}
    #[doc(hidden)] pub fn start<'a>(&'a self,stage:&'a dyn StagedZstdPair)->Result<RemoteSplitReplay<'a>>{
        stage.verify_generation()?;
        let primary=stage.primary();let side=stage.sidecar();
        ensure!(primary.name==self.data.wire_name&&primary.bytes==self.data.wire_bytes&&primary.blake3==self.data.wire_blake3
            &&side.name==self.sidecar.wire_name&&side.bytes==self.sidecar.wire_bytes&&side.blake3==self.sidecar.wire_blake3
            &&stage.metadata().len() as u64==side.bytes&&blake3::hash(stage.metadata()).to_hex().as_str()==side.blake3,
            "staged remote Zstd exact measured roles changed");
        Ok(RemoteSplitReplay{manifest:&self.manifest,data_role:&self.data,sidecar_role:Some(&self.sidecar),
            data:Box::new(stage.reader_for_remote()?),sidecar:std::io::Cursor::new(stage.metadata()),next:0,data_pos:0,sidecar_pos:0})
    }
}
/// Measure the same existing native primary in place and authenticate remote
/// member ranges/geometry. The actual provider still owns conditional PUT,
/// independent readback and visibility CAS; no local file IDs are invented.
#[allow(clippy::too_many_arguments)]
#[doc(hidden)] pub fn prepare_remote_staged_zstd_split_v4(source_path:&Path,source_id:&str,logical_name:&str,expected:ExpectedLogical,
    split_mode:&LargeSplitMode,limits:LargeScaleLimits,binding:&Binding,repo_id:&str,codec:&LargeChunkManifestCodecV4,
    stage:&dyn StagedZstdPair)->Result<PreparedRemoteStagedZstdSplitV4>{
    limits.validate()?;ensure!(valid_path(logical_name)&&!logical_name.contains('/')&&expected.len>0&&expected.len<=limits.max_logical_bytes,
        "invalid staged remote Zstd logical source");
    let LargeSplitMode::Explicit(cfg)=split_mode else{bail!("staged remote Zstd explicit Split required")};cfg.validate(limits)?;
    ensure!(matches!(&cfg.format,ExternalChunkFormat::RcloneChunker{..}),"staged remote Zstd requires native rclone geometry");
    let logical_b3=blake3::Hash::from_bytes(expected.blake3).to_hex().to_string();
    stage.verify_source(source_path,source_id,expected.len,&logical_b3)?;
    let (primary,side)=(stage.primary(),stage.sidecar());
    ensure!(primary.name==transform::rclone_compress_data_name(logical_name,expected.len,RCLONE_COMPRESS_MODE_ZSTD)?
        &&side.name==format!("{logical_name}.json")&&primary.bytes>cfg.threshold_bytes&&primary.bytes>cfg.part_bytes
        &&(expected.len as f64)/(primary.bytes as f64)>transform::RCLONE_COMPRESS_MIN_RATIO
        &&side.bytes>0&&side.bytes<=cfg.part_bytes&&side.bytes<=cfg.threshold_bytes&&side.bytes<=limits.max_sidecar_bytes as u64
        &&side.bytes==stage.metadata().len() as u64,"staged remote Zstd exact names or geometry differ");
    let meta:RcloneObjectMetadata=serde_json::from_slice(stage.metadata())?;
    ensure!(meta.mode==RCLONE_COMPRESS_MODE_ZSTD&&u64::try_from(meta.size)?==expected.len&&meta.blake3.as_deref()==Some(logical_b3.as_str())
        &&meta.md5.is_none()&&serde_json::to_vec(&meta)?==stage.metadata(),"staged remote Zstd canonical sidecar differs");
    let data=remote_measure_role(primary.name.to_owned(),primary.bytes,blake3::Hash::from_hex(primary.blake3)?,"data",
        stage.reader_for_remote()?,split_mode,limits)?;
    let sidecar=remote_measure_role(side.name.to_owned(),side.bytes,blake3::Hash::from_hex(side.blake3)?,"sidecar",
        stage.metadata(),split_mode,limits)?;
    ensure!(matches!(data.outcome,WireSplitOutcome::Split{data_parts} if data_parts==stage.primary_parts())
        &&data.parts.len()==stage.primary_parts() as usize&&data.markers.len()==1
        &&sidecar.outcome==WireSplitOutcome::PassThrough&&sidecar.parts.len()==1&&sidecar.markers.is_empty(),
        "staged remote Zstd measured role/marker outcome differs");
    stage.verify_generation()?;
    let manifest=LargeChunkManifestV4{version:MANIFEST_V4_VERSION,seal_key_version:codec.key_version,
        binding:binding.clone(),repo_id:repo_id.to_owned(),proposal_id:PreparedStreamingProposal::reserve()?.0,
        logical_name:logical_name.to_owned(),logical_bytes:expected.len,logical_blake3:logical_b3,
        transform:CombinedTransformSpec::combined(CompressModeV2::Zstd,6,false,None),actual_compress_mode:Some(RCLONE_COMPRESS_MODE_ZSTD),
        split_mode:split_mode.clone(),data_group:remote_group(&data,false),sidecar_group:Some(remote_group(&sidecar,true))};
    let sealed=codec.seal(&manifest,limits)?;
    ensure!(codec.open(&sealed,limits)?==manifest,"staged remote Zstd sealed manifest readback differs");
    Ok(PreparedRemoteStagedZstdSplitV4{manifest,sealed,data,sidecar})
}
#[doc(hidden)] pub struct RemoteSplitReplay<'a>{
    manifest:&'a LargeChunkManifestV4,data_role:&'a StagedRoleJournal,sidecar_role:Option<&'a StagedRoleJournal>,data:Box<dyn Read+Send>,
    sidecar:std::io::Cursor<&'a [u8]>,next:usize,data_pos:u64,sidecar_pos:u64,
}
impl RemoteSplitReplay<'_>{
    /// At most one bounded final remote member in memory, no whole role
    /// spool. The final payload member must observe exact EOF *before* its
    /// remote conditional PUT (the producer withholds its final bytes).
    #[doc(hidden)] pub fn read_member(&mut self,expected:&PhysicalMemberRecord,max_member:u64)->Result<opendal::Buffer>{
        let groups=self.manifest;
        let data_n=groups.data_group.members.len();
        let (member,role,reader,pos,side)=if self.next<data_n{
            (groups.data_group.members.get(self.next).context("data member missing")?,
                self.data_role,&mut *self.data as &mut dyn Read,&mut self.data_pos,false)
        }else{
            (groups.sidecar_group.as_ref().context("unexpected sidecar member")?.members
                .get(self.next-data_n).context("sidecar member absent")?,
                self.sidecar_role.context("sidecar role absent")?,
                &mut self.sidecar as &mut dyn Read,&mut self.sidecar_pos,true)
        };
        ensure!(member==expected&&member.bytes>0&&member.bytes<=max_member,"remote Split member plan changed/bound");
        let body=if matches!(member.role,PhysicalMemberRole::CommitMarker|PhysicalMemberRole::SidecarCommitMarker){
            ensure!(*pos==role.wire_bytes&&member.offset_in_wire==*pos,"marker precedes complete payload");
            role.markers.iter().find(|m|m.relative_path==member.relative_path)
                .context("remote marker absent")?.raw_bytes.clone()
        }else{
            ensure!(member.offset_in_wire==*pos,"remote member not sequential");
            let mut body=vec![0u8;member.bytes.try_into()?];reader.read_exact(&mut body)?;
            *pos=pos.checked_add(member.bytes).context("remote wire extent overflow")?;
            ensure!(*pos<=role.wire_bytes,"remote wire exceeded extent");
            if *pos==role.wire_bytes{let mut b=[0];ensure!(reader.read(&mut b)?==0,"remote wire excess or lost EOF proof");}
            body
        };
        let _=side;
        ensure!(body.len() as u64==member.bytes&&blake3::hash(&body).to_hex().as_str()==member.blake3,
            "actual remote member extent/BLAKE3 differs");
        self.next+=1;Ok(opendal::Buffer::from(body))
    }
    #[doc(hidden)] pub fn finish(&mut self)->Result<()>{
        let manifest=self.manifest;
        let side=manifest.sidecar_group.as_ref();
        ensure!(self.next==manifest.data_group.members.len()+side.map_or(0,|g|g.members.len())
            &&self.data_pos==manifest.data_group.wire_bytes
            &&self.sidecar_pos==side.map_or(0,|g|g.wire_bytes),"remote Split replay incomplete");
        Ok(())
    }
}

/// Stream a logical file (`>1 GiB` capable) through `Compress -> Encrypt -> Split`
/// with recoverable journal staging, bounded RAM, and bounded disk usage.
#[allow(clippy::too_many_arguments)]
pub fn export_large_streaming_recoverable(
    source_path: &Path,
    logical_name: &str,
    destination_root: &Path,
    journal_root: &Path,
    transform: CombinedTransformSpec,
    content_key: Option<&ContentKeyMaterial<'_>>,
    split_mode: &LargeSplitMode,
    limits: LargeScaleLimits,
    manifest_seal: Option<(&Binding, &str, &LargeChunkManifestCodecV4)>,
    fault: FaultInjection,
) -> Result<ExportOutcome> {
    export_large_streaming_impl(source_path,logical_name,destination_root,journal_root,transform,content_key,split_mode,limits,manifest_seal,fault,None,None)
}

// Crate-private single-use reservation for a fresh authenticated catalog
// route. No public caller can supply or replay a prior proposal ID. Existing
// public exports still generate their ID at the original point.
#[doc(hidden)] pub struct PreparedStreamingProposal(String);
impl PreparedStreamingProposal {
    #[doc(hidden)] pub fn reserve() -> Result<Self> {
        let value=random_proposal_id()?;
        ensure!(value.bytes().any(|b|b!=b'0'),"empty streaming proposal");
        Ok(Self(value))
    }
    #[doc(hidden)] pub fn id(&self)->&str{&self.0}
}

#[doc(hidden)] pub fn export_large_streaming_prepared(
    source_path: &Path,
    logical_name: &str,
    destination_root: &Path,
    journal_root: &Path,
    transform: CombinedTransformSpec,
    content_key: Option<&ContentKeyMaterial<'_>>,
    split_mode: &LargeSplitMode,
    limits: LargeScaleLimits,
    manifest_seal: Option<(&Binding, &str, &LargeChunkManifestCodecV4)>,
    fault: FaultInjection,
    proposal: PreparedStreamingProposal,
) -> Result<ExportOutcome> {
    export_large_streaming_impl(source_path,logical_name,destination_root,journal_root,transform,content_key,split_mode,limits,manifest_seal,fault,Some(proposal),None)
}

/// A compressed primary and its metadata that the caller has staged and keeps locked.
pub trait StagedZstdPair{
    fn verify(&self)->Result<()>;
    fn verify_source(&self,path:&Path,id:&str,bytes:u64,hash:&str)->Result<()>;
    fn reader(&self)->Result<File>;
    // Existing implementations safely retain their full verification; actual
    // owned strong native leases can avoid rehashing before the independent
    // measurement and member readbacks by revalidating their generation.
    fn verify_generation(&self)->Result<()>{self.verify()}
    fn reader_for_remote(&self)->Result<File>{self.reader()}
    fn metadata(&self)->&[u8];
    fn primary(&self)->StagedWire<'_>;
    fn sidecar(&self)->StagedWire<'_>;
    fn primary_parts(&self)->u32;
}
/// Measured name, length and digest of one staged object.
pub struct StagedWire<'a>{pub name:&'a str,pub bytes:u64,pub blake3:&'a str}

// Private explicit Direct physical-v2 Zstd entry: consume the measured
// held SDK pair instead of invoking the adaptive encoder a second time.
#[doc(hidden)] pub fn export_large_streaming_zstd_staged(
    source_path:&Path,logical_name:&str,destination_root:&Path,journal_root:&Path,
    split_mode:&LargeSplitMode,limits:LargeScaleLimits,
    manifest_seal:(&Binding,&str,&LargeChunkManifestCodecV4),
    stage:&dyn StagedZstdPair,
)->Result<ExportOutcome>{
    ensure!(matches!(split_mode,LargeSplitMode::Explicit(_)),"v2 Zstd explicit Split required");
    stage.verify()?;
    let transform=CombinedTransformSpec::combined(CompressModeV2::Zstd,6,false,None);
    export_large_streaming_impl(source_path,logical_name,destination_root,journal_root,transform,None,split_mode,
        limits,Some(manifest_seal),FaultInjection::None,None,Some(stage))
}

fn export_large_streaming_impl(
    source_path: &Path,
    logical_name: &str,
    destination_root: &Path,
    journal_root: &Path,
    transform: CombinedTransformSpec,
    content_key: Option<&ContentKeyMaterial<'_>>,
    split_mode: &LargeSplitMode,
    limits: LargeScaleLimits,
    manifest_seal: Option<(&Binding, &str, &LargeChunkManifestCodecV4)>,
    fault: FaultInjection,
    proposal: Option<PreparedStreamingProposal>,
    zstd_stage:Option<&dyn StagedZstdPair>,
) -> Result<ExportOutcome> {
    let started = Instant::now();
    let mem_before = ProcessMemorySnapshot::capture();
    let mut peak_rss = mem_before.peak_working_set_bytes;

    limits.validate()?;
    transform.validate()?;
    ensure!(
        valid_path(logical_name) && !logical_name.contains('/'),
        "logical_name must be a single valid logical leaf"
    );
    limits.chunk_limits().leaf(logical_name)?;
    if let LargeSplitMode::Explicit(cfg) = split_mode {
        cfg.validate(limits)?;
    }
    if transform.encrypt {
        let ck = content_key.context("missing ContentKeyMaterial for encrypted export")?;
        ensure!(
            Some(ck.key_version) == transform.key_version,
            "ContentKeyMaterial key_version differs from CombinedTransformSpec"
        );
    } else {
        ensure!(content_key.is_none(), "unexpected ContentKeyMaterial when encrypt=false");
    }

    let dest_root = ensure_ordinary_dir(destination_root)?;
    let journal_dir = ensure_ordinary_dir(journal_root)?;
    ensure!(
        dest_root != journal_dir
            && !dest_root.starts_with(&journal_dir)
            && !journal_dir.starts_with(&dest_root),
        "destination_root and journal_root must be disjoint"
    );

    let (source_guard,mut source_file, source_id, source_bytes) =
        open_held_source_checked(source_path,limits.max_logical_bytes,proposal.is_some()||zstd_stage.is_some())?;

    // Atomic promotion cannot cross volumes. Do not generate a duplicate
    // journal-stage payload and silently fall back to a copy.
    let dest_identity = security::identity(&dest_root,true)?;
    let journal_identity = security::identity(&journal_dir,true)?;
    ensure!(dest_identity.split(':').next()==journal_identity.split(':').next(),
        "streaming export requires same-volume journal staging");
    // Generated parts are promoted (not copied); reserve one final extent.
    let approx_wire = if transform.encrypt {
        RcloneCrypt::encrypted_size(source_bytes)
    } else {
        source_bytes
    };
    let required_free = approx_wire
        .checked_add(limits.reserve_free_disk_bytes)
        .context("disk space requirement overflow")?;
    ensure!(
        fs2::available_space(&dest_root)? >= required_free
            && fs2::available_space(&journal_dir)? >= required_free,
        "insufficient free disk space for recoverable streaming export"
    );

    let require_resident=proposal.is_some()||zstd_stage.is_some();
    let proposal_id = match proposal {Some(p)=>p.0,None=>random_proposal_id()?};
    let op_dir = journal_dir.join(format!("op-{}", &proposal_id[..32]));
    let staged_dir = op_dir.join("staged");
    fs::create_dir(&op_dir)?;
    fs::create_dir(&staged_dir)?;

    // With no transform the locked source bytes go directly to the slicer.
    // Its exact-length receipt is also the logical receipt. Reopening on
    // resume still requires a fresh hash against the persisted intent.
    let mut source_digests = if zstd_stage.is_none() {
        None
    } else {
        let digests = hash_file_streaming(&mut source_file, source_bytes)?;
        if require_resident {
            v4_resident_metadata(&source_file.metadata()?)?;
            security::locked_path_matches(&source_file, source_path)?;
        }
        ensure!(
            security::locked_id(&source_file)? == source_id
                && source_file.metadata()?.len() == source_bytes,
            "source mutated during initial streaming digest"
        );
        Some(digests)
    };

    let mut peak_extra_stage_disk = 0u64;
    let mut original_precrypt=None;
    let (actual_compress_mode, data_role, sidecar_role) = if let Some(stage)=zstd_stage{
        ensure!(transform.compress==CompressModeV2::Zstd&&transform.compression_level==6
            &&!transform.encrypt&&content_key.is_none()&&manifest_seal.is_some(),"v2 Zstd staged transform scope");
        let source_b3 = source_digests.as_deref().context("missing staged source digest")?;
        stage.verify_source(source_path,&source_id,source_bytes,source_b3)?;
        let (primary,sidecar)=(stage.primary(),stage.sidecar());
        let LargeSplitMode::Explicit(cfg)=split_mode else{bail!("v2 Zstd explicit Split required")};
        ensure!(primary.bytes>cfg.threshold_bytes&&primary.bytes>cfg.part_bytes
            &&sidecar.bytes<=cfg.threshold_bytes&&sidecar.bytes<=cfg.part_bytes,
            "v2 Zstd measured primary/sidecar split geometry changed");
        let mut data_slicer=StreamingPartSlicer::new(&staged_dir,"data",primary.name.to_owned(),
            primary.bytes,split_mode,limits)?;
        let mut data_reader=stage.reader()?;
        let mut bounded=Read::by_ref(&mut data_reader).take(primary.bytes);
        ensure!(io::copy(&mut bounded,&mut data_slicer)?==primary.bytes,"v2 Zstd staged data short");
        let mut eof=[0u8;1];ensure!(data_reader.read(&mut eof)?==0,"v2 Zstd staged data exceeds extent");
        let(d_role,p_rss1)=data_slicer.finish()?;peak_rss=peak_rss.max(p_rss1);
        ensure!(d_role.wire_name==primary.name&&d_role.wire_bytes==primary.bytes
            &&d_role.wire_blake3==primary.blake3&&matches!(d_role.outcome,WireSplitOutcome::Split{data_parts}
                if data_parts==stage.primary_parts())&&d_role.parts.len()==stage.primary_parts() as usize
            &&d_role.markers.len()==1,"v2 Zstd staged primary seal/geometry mismatch");
        let mut side_slicer=StreamingPartSlicer::new(&staged_dir,"sidecar",sidecar.name.to_owned(),
            sidecar.bytes,split_mode,limits)?;
        side_slicer.write_all(stage.metadata())?;
        let(s_role,p_rss2)=side_slicer.finish()?;peak_rss=peak_rss.max(p_rss2);
        ensure!(s_role.wire_name==sidecar.name&&s_role.wire_bytes==sidecar.bytes
            &&s_role.wire_blake3==sidecar.blake3&&matches!(s_role.outcome,WireSplitOutcome::PassThrough)
            &&s_role.parts.len()==1&&s_role.markers.is_empty(),"v2 Zstd staged sidecar must be one plain member");
        stage.verify_source(source_path,&source_id,source_bytes,source_b3)?;
        (Some(RCLONE_COMPRESS_MODE_ZSTD),d_role,Some(s_role))
    }else if transform.compress == CompressModeV2::Off
    {
        let wire_name = if transform.encrypt {
            format!("{logical_name}.bin")
        } else {
            logical_name.to_owned()
        };
        let wire_len = if transform.encrypt {
            RcloneCrypt::encrypted_size(source_bytes)
        } else {
            source_bytes
        };
        let mut slicer = StreamingPartSlicer::new(
            &staged_dir,
            "data",
            wire_name,
            wire_len,
            split_mode,
            limits,
        )?;
        slicer.standalone = manifest_seal.is_none();
        source_file.seek(SeekFrom::Start(0))?;
        if transform.encrypt {
            let ck = content_key.unwrap();
            let mut logical=LogicalDigestReader{source:&mut source_file,hash:blake3::Hasher::new(),total:0,cap:source_bytes};
            let written = ck.crypt.encrypt(&mut logical, &mut slicer)?;
            ensure!(logical.total==source_bytes,"encrypted source extent changed");
            source_digests=Some(logical.hash.finalize().to_hex().to_string());
            ensure!(written == wire_len, "encrypted wire length mismatch");
        } else {
            let mut buf = vec![0u8; IO_BUF_BYTES];
            let mut copied = 0u64;
            loop {
                let n = source_file.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                slicer.write_all(&buf[..n])?;
                copied += n as u64;
            }
            ensure!(copied == wire_len, "raw wire length mismatch");
        }
        let (role, p_rss) = slicer.finish()?;
        peak_rss = peak_rss.max(p_rss);
        (None, role, None)
    } else {
        // Measure adaptive compression into a bounded sink; no plaintext
        // compressed object ever exists in a staging directory.
        let sdk_limits = DecodeStageLimits {
            max_plain: limits.max_logical_bytes,
            max_stored: limits.max_wire_bytes,
            max_metadata: limits.max_sidecar_bytes,
        };
        source_file.seek(SeekFrom::Start(0))?;
        // First measure the stable source and exact selected wire recipe.
        // The actual replay checks both logical and compressed digests.
        let pair = transform::plan_new_large_rclone_pair(
            logical_name,
            &mut source_file,
            source_bytes,
            transform.compress,
            transform.compression_level,
            sdk_limits,
        )?;
        source_digests = Some(pair.metadata_struct.blake3.clone().context("missing logical BLAKE3")?);
        let stored_digest = pair.data_blake3;
        if transform.encrypt{
            original_precrypt=Some(transform::PrecryptIdentity{bytes:pair.data_len,blake3:stored_digest});
        }
        // pair.write_data below must verify this measured inner hash before
        // the intent/first publication. Never bind a different representation.
        peak_extra_stage_disk = 0;
        peak_rss = peak_rss.max(ProcessMemorySnapshot::capture().peak_working_set_bytes);

        let actual_mode = pair.metadata_struct.mode;
        let data_wire_name = if transform.encrypt {
            format!("{}.bin", pair.data_name)
        } else {
            pair.data_name.clone()
        };
        let data_wire_len = if transform.encrypt {
            RcloneCrypt::encrypted_size(pair.data_len)
        } else {
            pair.data_len
        };
        let mut data_slicer = StreamingPartSlicer::new(
            &staged_dir,
            "data",
            data_wire_name,
            data_wire_len,
            split_mode,
            limits,
        )?;
        data_slicer.standalone = manifest_seal.is_none();
        source_guard.verify_unchanged()?;
        let wrote=pair.write_data(&mut source_file,&mut data_slicer,content_key.map(|ck|ck.crypt))?;
        ensure!(wrote==data_wire_len,"large pair replay wire length differs");
        source_guard.verify_unchanged()?;
        let sidecar_plain=pair.metadata;
        let sidecar_base=pair.metadata_name;
        let (d_role, p_rss1) = data_slicer.finish()?;
        if !transform.encrypt {
            ensure!(d_role.wire_blake3 == blake3::Hash::from(stored_digest).to_hex().as_str(),
                    "compressed stage changed during readback");
        }
        peak_rss = peak_rss.max(p_rss1);

        let side_wire_name = if transform.encrypt {
            format!("{sidecar_base}.bin")
        } else {
            sidecar_base
        };
        let side_wire_len = if transform.encrypt {
            RcloneCrypt::encrypted_size(sidecar_plain.len() as u64)
        } else {
            sidecar_plain.len() as u64
        };
        let mut side_slicer = StreamingPartSlicer::new(
            &staged_dir,
            "sidecar",
            side_wire_name,
            side_wire_len,
            split_mode,
            limits,
        )?;
        side_slicer.standalone = manifest_seal.is_none();
        if transform.encrypt {
            let ck = content_key.unwrap();
            ck.crypt.encrypt(&sidecar_plain[..], &mut side_slicer)?;
        } else {
            side_slicer.write_all(&sidecar_plain)?;
        }
        let (s_role, p_rss2) = side_slicer.finish()?;
        peak_rss = peak_rss.max(p_rss2);
        (Some(actual_mode), d_role, Some(s_role))
    };

    if require_resident{v4_resident_metadata(&source_file.metadata()?)?;security::locked_path_matches(&source_file,source_path)?;}
    ensure!(
        security::locked_id(&source_file)? == source_id
            && source_file.metadata()?.len() == source_bytes,
        "source mutated during streaming chunk preparation"
    );

    source_guard.verify_unchanged()?;
    let source_b3 = source_digests.unwrap_or_else(|| data_role.wire_blake3.clone());
    if transform.encrypt&&transform.compress==CompressModeV2::Off{
        original_precrypt=Some(transform::PrecryptIdentity{bytes:source_bytes,blake3:*blake3::Hash::from_hex(&source_b3)?.as_bytes()});
    }
    let data_nonce=if transform.encrypt{
        let first=data_role.parts.first().context("encrypted data stage missing")?;
        let mut f=File::open(staged_dir.join(&first.stage_filename))?;
        let mut header=[0u8;32];f.read_exact(&mut header)?;
        ensure!(&header[..8]==b"RCLONE\0\0","encrypted stage header differs");
        Some(header[8..].try_into().expect("24-byte public nonce"))
    }else{None};
    let intent = RecoverableIntentJournal {
        proposal_id: proposal_id.clone(),
        logical_name: logical_name.to_owned(),
        source_file_id: source_id,
        source_bytes,
        source_blake3: source_b3.clone(),
        transform,
        transform_fingerprint: transform.fingerprint(content_key.map(|k| k.key_tag.as_str())),
        key_identity_scheme:transform.encrypt.then(||"keyed_b3_v1".into()),
        actual_compress_mode,
        split_mode: split_mode.clone(),
        data_nonce,
        original_precrypt,
        data_role: data_role.clone(),
        sidecar_role: sidecar_role.clone(),
    };
    let intent_path = op_dir.join("intent.json");
    {
        let mut inf = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&intent_path)?;
        inf.write_all(&serde_json::to_vec_pretty(&intent)?)?;
        inf.sync_all()?;
    }

    if let Some(conflict) =
        check_destination_collisions(&dest_root, &data_role, sidecar_role.as_ref())?
    {
        if clean_owned_stream_stage(&staged_dir,&data_role,sidecar_role.as_ref()).is_ok(){
            // This operation never published data; remove the exact matching
            // intent and at most its now-empty private operation directory.
            if let Ok(mut f)=security::open_move_locked(&intent_path,false){
                if let Ok(expected)=serde_json::to_vec_pretty(&intent){
                    let mut actual=Vec::new();
                    if (&mut f).take(expected.len() as u64+1).read_to_end(&mut actual).is_ok()&&actual==expected
                        &&security::locked_path_matches(&f,&intent_path).is_ok(){let _=security::delete_locked(&f);}
                }
            }
            let _=fs::remove_dir(&op_dir);
        }
        return Ok(ExportOutcome::TargetOccupiedCollisionHold {
            conflicting_relative_path: conflict,
        });
    }

    let total_data_parts = data_role.parts.len();
    source_guard.verify_unchanged()?;
    let (data_desc, reused_p, reused_b, sent_p, sent_b) =
        match publish_role_from_journal(&dest_root, &staged_dir, &data_role, false, false, fault)? {
            Ok(ok) => ok,
            Err((published_count, Some(conflict))) => {
                let _ = published_count;
                return Ok(ExportOutcome::TargetOccupiedCollisionHold {
                    conflicting_relative_path: conflict,
                });
            }
            Err((published_count, None)) => {
                let mem_after = ProcessMemorySnapshot::capture();
                peak_rss = peak_rss.max(mem_after.peak_working_set_bytes);
                let telemetry = OperationTelemetry {
                    before: mem_before,
                    after: mem_after,
                    peak_working_set_bytes: peak_rss,
                    working_set_delta_bytes: mem_after.working_set_bytes as i64
                        - mem_before.working_set_bytes as i64,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    peak_extra_stage_disk_bytes: peak_extra_stage_disk,
                };
                return Ok(ExportOutcome::InterruptedPending {
                    proposal_id,
                    journal_op_dir: op_dir,
                    published_data_parts: published_count,
                    total_data_parts,
                    telemetry,
                });
            }
        };

    let sidecar_desc = if let Some(s_role) = &sidecar_role {
        match publish_role_from_journal(
            &dest_root,
            &staged_dir,
            s_role,
            true,
            false,
            FaultInjection::None,
        )? {
            Ok((desc, _, _, _, _)) => Some(desc),
            Err((_, Some(conflict))) => {
                return Ok(ExportOutcome::TargetOccupiedCollisionHold {
                    conflicting_relative_path: conflict,
                });
            }
            Err((_, None)) => unreachable!(),
        }
    } else {
        None
    };

    source_guard.verify_unchanged()?;
    let sealed_manifest_v4 = if let Some((binding, repo_id, codec)) = manifest_seal {
        let m4 = LargeChunkManifestV4 {
            version: MANIFEST_V4_VERSION,
            seal_key_version: codec.key_version,
            binding: binding.clone(),
            repo_id: repo_id.to_owned(),
            proposal_id: proposal_id.clone(),
            logical_name: logical_name.to_owned(),
            logical_bytes: source_bytes,
            logical_blake3: source_b3.clone(),
            transform,
            actual_compress_mode,
            split_mode: split_mode.clone(),
            data_group: data_desc.clone(),
            sidecar_group: sidecar_desc.clone(),
        };
        Some(codec.seal(&m4, limits)?)
    } else {
        None
    };

    // Clean up journal stage after confirmed commit and save compact commit receipt
    let _=clean_owned_stream_stage(&staged_dir,&data_role,sidecar_role.as_ref());
    let mem_after = ProcessMemorySnapshot::capture();
    peak_rss = peak_rss.max(mem_after.peak_working_set_bytes);
    let telemetry = OperationTelemetry {
        before: mem_before,
        after: mem_after,
        peak_working_set_bytes: peak_rss,
        working_set_delta_bytes: mem_after.working_set_bytes as i64
            - mem_before.working_set_bytes as i64,
        elapsed_ms: started.elapsed().as_millis() as u64,
        peak_extra_stage_disk_bytes: peak_extra_stage_disk,
    };

    let physical_members_total = data_desc.members.len()
        + sidecar_desc.as_ref().map_or(0, |s| s.members.len());
    let physical_bytes_total = data_desc
        .members
        .iter()
        .chain(sidecar_desc.iter().flat_map(|s| s.members.iter()))
        .map(|m| m.bytes)
        .sum();

    let receipt = ExportReceipt {
        proposal_id,
        logical_name: logical_name.to_owned(),
        logical_bytes: source_bytes,
        logical_blake3: source_b3,
        actual_compress_mode,
        data_group: data_desc,
        sidecar_group: sidecar_desc,
        physical_members_total,
        physical_bytes_total,
        reused_data_parts: reused_p,
        reused_data_bytes: reused_b,
        retransmitted_data_parts: sent_p,
        retransmitted_data_bytes: sent_b,
        sealed_manifest_v4,
        auto_sync_registered: AUTO_SYNC_DIRECTORY_REGISTERED,
        telemetry,
    };
    let commit_path = op_dir.join("commit.json");
    let mut cf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&commit_path)?;
    cf.write_all(&serde_json::to_vec_pretty(&receipt)?)?;
    cf.sync_all()?;

    Ok(ExportOutcome::Committed(receipt))
}

/// A recovery replay captures only the missing/torn member's range. The rest
/// of the wire is hashed and discarded, never reconstructed on disk.
struct RecoveryRangeWriter<'a> {
    out:&'a mut File, start:u64, end:u64, total:u64, whole:blake3::Hasher,
    part:blake3::Hasher, captured:u64, cap:u64,
}
impl Write for RecoveryRangeWriter<'_>{
    fn write(&mut self,b:&[u8])->io::Result<usize>{
        let next=self.total.checked_add(b.len() as u64).ok_or_else(||io::Error::other("recovery wire extent overflow"))?;
        if next>self.cap{return Err(io::Error::other("recovery wire exceeded original extent"))}
        self.whole.update(b);
        let lo=self.start.max(self.total);let hi=self.end.min(next);
        if lo<hi{let bytes=&b[(lo-self.total) as usize..(hi-self.total) as usize];
            self.out.write_all(bytes)?;self.part.update(bytes);self.captured+=bytes.len() as u64;}
        self.total=next;Ok(b.len())
    }
    fn flush(&mut self)->io::Result<()>{self.out.flush()}
}
#[derive(Debug)]
struct OriginalPrecryptProofHold(String);
impl std::fmt::Display for OriginalPrecryptProofHold{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"encrypted member regeneration HOLD: {}",self.0)}
}
impl std::error::Error for OriginalPrecryptProofHold{}
fn regenerate_recovery_data_member(
    dest_root:&Path,staged_dir:&Path,intent:&RecoverableIntentJournal,source:&mut File,
    source_guard:&cloudsync_base::upload_source::StableUploadSource,content_key:Option<&ContentKeyMaterial<'_>>,
    limits:LargeScaleLimits,
)->Result<Option<String>>{
    let role=&intent.data_role;let mut buf=vec![0u8;IO_BUF_BYTES];
    let mut preproof:Option<transform::VerifiedPrecryptReplay>=None;
    for part in &role.parts{
        ensure!(Path::new(&part.stage_filename).file_name().and_then(|v|v.to_str())==Some(part.stage_filename.as_str())
            && valid_path(&part.relative_path),"recovery journal part path");
        let stage=staged_dir.join(&part.stage_filename);let final_path=dest_root.join(&part.relative_path);
        if verify_existing_file_digests(&final_path,part.bytes,&part.blake3,&mut buf)?.is_some(){continue}
        let stage_valid=verify_existing_file_digests(&stage,part.bytes,&part.blake3,&mut buf)?.is_some();
        let stage_exists=fs::symlink_metadata(&stage).is_ok();let final_exists=fs::symlink_metadata(&final_path).is_ok();
        // Existing stage from older journals can still be reused when final is
        // absent. A torn occupied destination needs a real pinned stage ID;
        // do not delete or overwrite an unrelated file just because of its name.
        if stage_valid&&!final_exists{continue}
        if stage_exists&&final_exists{return Ok(Some(part.relative_path.clone()))}
        source_guard.verify_unchanged()?;
        // No rename, truncate, or CREATE_NEW before the complete original
        // inner proof. Old compressed intents without it may reuse intact
        // members, but cannot regenerate an encrypted member with old nonce.
        if intent.transform.encrypt&&preproof.is_none(){
            let prepared=(||->Result<transform::VerifiedPrecryptReplay>{
                ensure!(content_key.is_some()&&intent.data_nonce.is_some(),"original encryption key/nonce unavailable");
                let logical=ExpectedLogical{len:intent.source_bytes,blake3:*blake3::Hash::from_hex(&intent.source_blake3)?.as_bytes()};
                let sdk_limits=DecodeStageLimits{max_plain:limits.max_logical_bytes,max_stored:limits.max_wire_bytes,max_metadata:limits.max_sidecar_bytes};
                let proof=transform::prepare_verified_precrypt_replay(&intent.logical_name,&mut *source,logical,
                    intent.transform.compress,intent.transform.compression_level,sdk_limits,intent.original_precrypt,intent.actual_compress_mode)?;
                ensure!(RcloneCrypt::encrypted_size(proof.inner_identity().bytes)==role.wire_bytes,"original ciphertext extent differs");
                source_guard.verify_unchanged()?;Ok(proof)
            })().map_err(|e|OriginalPrecryptProofHold(format!("{e:#}")))?;
            preproof=Some(prepared);
        }
        let mut file=if final_exists||stage_exists{
            let Some(want)=part.stage_file_id.as_ref() else{return Ok(Some(part.relative_path.clone()))};
            let path=if final_exists{&final_path}else{&stage};
            use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_READ,FILE_GENERIC_WRITE,DELETE};
            security::ordinary(path,false)?;
            let held=OpenOptions::new().read(true).write(true).access_mode(FILE_GENERIC_READ|FILE_GENERIC_WRITE|DELETE)
                .share_mode(0).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?;
            if security::locked_id(&held)?!=*want{return Ok(Some(part.relative_path.clone()))}
            security::locked_path_matches(&held,path)?;
            if final_exists{security::rename_locked(&held,&stage)?;}
            held
        }else{security::open_move_locked(&stage,true)?};
        // Only the journal-owned, exactly identified failed member (not the
        // user's logical source) is repaired in place. Interruption retains
        // the same member identity for another qualified retry.
        file.set_len(0)?;file.seek(SeekFrom::Start(0))?;
        let end=part.offset_in_wire.checked_add(part.bytes).context("recovery range overflow")?;
        ensure!(end<=role.wire_bytes,"recovery range outside wire");
        let mut writer=RecoveryRangeWriter{out:&mut file,start:part.offset_in_wire,end,total:0,
            whole:blake3::Hasher::new(),part:blake3::Hasher::new(),captured:0,cap:role.wire_bytes};
        source.seek(SeekFrom::Start(0))?;
        if intent.transform.encrypt{
            let key=content_key.context("original encryption key unavailable")?;
            let nonce=intent.data_nonce.context("original encryption nonce unavailable")?;
            preproof.as_ref().context("original pre-encryption proof unavailable")?.write_verified(&mut *source,&mut writer,key.crypt,nonce)?;
        }else if intent.transform.compress==CompressModeV2::Off{
            io::copy(&mut *source,&mut writer)?;
        }else{
            let sdk_limits=DecodeStageLimits{max_plain:limits.max_logical_bytes,max_stored:limits.max_wire_bytes,max_metadata:limits.max_sidecar_bytes};
            let plan=transform::plan_new_large_rclone_pair(&intent.logical_name,&mut *source,intent.source_bytes,
                intent.transform.compress,intent.transform.compression_level,sdk_limits)?;
            ensure!(Some(plan.metadata_struct.mode)==intent.actual_compress_mode&&plan.metadata_struct.blake3.as_deref()==Some(intent.source_blake3.as_str()),
                "recovery replay recipe differs");
            plan.write_data_replay(&mut *source,&mut writer,None,None)?;
        }
        writer.flush()?;
        ensure!(writer.total==role.wire_bytes&&writer.captured==part.bytes
            &&writer.whole.finalize().to_hex().as_str()==role.wire_blake3
            &&writer.part.finalize().to_hex().as_str()==part.blake3,"recovery member replay differs");
        drop(writer);file.sync_all()?;security::locked_path_matches(&file,&stage)?;
        source_guard.verify_unchanged()?;drop(file);
        ensure!(verify_existing_file_digests(&stage,part.bytes,&part.blake3,&mut buf)?.is_some(),
            "regenerated member actual readback differs");
    }
    Ok(None)
}

/// Resume an interrupted recoverable export after crash / network / process stop.
/// Re-verifies source identity (`Win32 file_id` + `BLAKE3`) and reuses all intact
/// destination parts verified by full `BLAKE3`, retransmitting only
/// missing or torn/corrupted parts.
pub fn resume_large_streaming_recoverable(
    source_path: &Path,
    destination_root: &Path,
    journal_op_dir: &Path,
    content_key: Option<&ContentKeyMaterial<'_>>,
    limits: LargeScaleLimits,
    manifest_seal: Option<(&Binding, &str, &LargeChunkManifestCodecV4)>,
) -> Result<ExportOutcome> {
    let started = Instant::now();
    let mem_before = ProcessMemorySnapshot::capture();
    limits.validate()?;
    let dest_root = ensure_ordinary_dir(destination_root)?;
    let op_dir = ensure_ordinary_dir(journal_op_dir)?;
    let staged_dir = op_dir.join("staged");
    ensure!(
        !op_dir.join("commit.json").exists(),
        "recoverable operation is already committed"
    );
    let intent_bytes = fs::read(op_dir.join("intent.json"))?;
    let intent: RecoverableIntentJournal = serde_json::from_slice(&intent_bytes)?;

    ensure!(if intent.transform.encrypt{intent.key_identity_scheme.as_deref()==Some("keyed_b3_v1")}else{intent.key_identity_scheme.is_none()},
        "legacy encrypted intent requires explicit migration; retained");
    let expected_fp = intent
        .transform
        .fingerprint(content_key.map(|k| k.key_tag.as_str()));
    ensure!(
        expected_fp == intent.transform_fingerprint,
        "resume key or transform configuration does not match journaled intent"
    );

    let (source_guard,mut source_file, cur_id, cur_len) = match open_held_source(source_path, limits.max_logical_bytes)
    {
        Ok(v) => v,
        Err(e) => {
            return Ok(ExportOutcome::SourceDriftedHold {
                reason: format!("source unavailable on resume: {e}"),
            });
        }
    };
    if cur_id != intent.source_file_id || cur_len != intent.source_bytes {
        return Ok(ExportOutcome::SourceDriftedHold {
            reason: "source Win32 file_id or byte size changed before resume".into(),
        });
    }
    let cur_b3 = hash_file_streaming(&mut source_file, cur_len)?;
    if cur_b3 != intent.source_blake3 {
        return Ok(ExportOutcome::SourceDriftedHold {
            reason: "source content digest changed before resume".into(),
        });
    }

    match regenerate_recovery_data_member(&dest_root,&staged_dir,&intent,&mut source_file,&source_guard,content_key,limits){
        Ok(Some(conflict))=>return Ok(ExportOutcome::TargetOccupiedCollisionHold{conflicting_relative_path:conflict}),
        Ok(None)=>{},
        Err(e) if e.downcast_ref::<OriginalPrecryptProofHold>().is_some()=>{
            // This is lack of a qualified source/representation proof, not
            // an assertion of actual source drift. Preserve original state.
            return Ok(ExportOutcome::SourceDriftedHold{reason:format!("{e:#}")});
        }
        Err(e)=>return Err(e),
    }
    source_guard.verify_unchanged()?;
    let (data_desc, reused_p, reused_b, sent_p, sent_b) = match publish_role_from_journal(
        &dest_root,
        &staged_dir,
        &intent.data_role,
        false,
        true,
        FaultInjection::None,
    )? {
        Ok(v) => v,
        Err((_, Some(conflict))) => {
            return Ok(ExportOutcome::TargetOccupiedCollisionHold {
                conflicting_relative_path: conflict,
            });
        }
        Err((_, None)) => bail!("unexpected interruption during resume"),
    };

    let sidecar_desc = if let Some(s_role) = &intent.sidecar_role {
        match publish_role_from_journal(
            &dest_root,
            &staged_dir,
            s_role,
            true,
            true,
            FaultInjection::None,
        )? {
            Ok((desc, _, _, _, _)) => Some(desc),
            Err((_, Some(conflict))) => {
                return Ok(ExportOutcome::TargetOccupiedCollisionHold {
                    conflicting_relative_path: conflict,
                });
            }
            Err((_, None)) => unreachable!(),
        }
    } else {
        None
    };

    source_guard.verify_unchanged()?;
    let sealed_manifest_v4 = if let Some((binding, repo_id, codec)) = manifest_seal {
        let m4 = LargeChunkManifestV4 {
            version: MANIFEST_V4_VERSION,
            seal_key_version: codec.key_version,
            binding: binding.clone(),
            repo_id: repo_id.to_owned(),
            proposal_id: intent.proposal_id.clone(),
            logical_name: intent.logical_name.clone(),
            logical_bytes: cur_len,
            logical_blake3: cur_b3.clone(),
            transform: intent.transform,
            actual_compress_mode: intent.actual_compress_mode,
            split_mode: intent.split_mode.clone(),
            data_group: data_desc.clone(),
            sidecar_group: sidecar_desc.clone(),
        };
        Some(codec.seal(&m4, limits)?)
    } else {
        None
    };

    let _=clean_owned_stream_stage(&staged_dir,&intent.data_role,intent.sidecar_role.as_ref());
    let mem_after = ProcessMemorySnapshot::capture();
    let peak_rss = mem_before
        .peak_working_set_bytes
        .max(mem_after.peak_working_set_bytes);
    let telemetry = OperationTelemetry {
        before: mem_before,
        after: mem_after,
        peak_working_set_bytes: peak_rss,
        working_set_delta_bytes: mem_after.working_set_bytes as i64
            - mem_before.working_set_bytes as i64,
        elapsed_ms: started.elapsed().as_millis() as u64,
        peak_extra_stage_disk_bytes: 0,
    };

    let physical_members_total =
        data_desc.members.len() + sidecar_desc.as_ref().map_or(0, |s| s.members.len());
    let physical_bytes_total = data_desc
        .members
        .iter()
        .chain(sidecar_desc.iter().flat_map(|s| s.members.iter()))
        .map(|m| m.bytes)
        .sum();

    let receipt = ExportReceipt {
        proposal_id: intent.proposal_id,
        logical_name: intent.logical_name,
        logical_bytes: cur_len,
        logical_blake3: cur_b3,
        actual_compress_mode: intent.actual_compress_mode,
        data_group: data_desc,
        sidecar_group: sidecar_desc,
        physical_members_total,
        physical_bytes_total,
        reused_data_parts: reused_p,
        reused_data_bytes: reused_b,
        retransmitted_data_parts: sent_p,
        retransmitted_data_bytes: sent_b,
        sealed_manifest_v4,
        auto_sync_registered: AUTO_SYNC_DIRECTORY_REGISTERED,
        telemetry,
    };
    let mut cf = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(op_dir.join("commit.json"))?;
    cf.write_all(&serde_json::to_vec_pretty(&receipt)?)?;
    cf.sync_all()?;
    Ok(ExportOutcome::Committed(receipt))
}

struct DiscoveredWirePlan {
    plan: chunk::Plan,
    part_file_ids: Vec<(String, String)>,
    marker_records: Vec<PhysicalMemberRecord>,
}

fn discover_wire_plan_in_root(
    physical_root: &Path,
    wire_name: &str,
    split_mode: &LargeSplitMode,
    expected_wire_bytes: Option<u64>,
    is_sidecar: bool,
    limits: LargeScaleLimits,
) -> Result<DiscoveredWirePlan> {
    let cl = limits.chunk_limits();
    cl.leaf(wire_name)?;
    let marker_role = if is_sidecar {
        PhysicalMemberRole::SidecarCommitMarker
    } else {
        PhysicalMemberRole::CommitMarker
    };

    match split_mode {
        LargeSplitMode::Off => {
            let p = physical_root.join(wire_name);
            security::ordinary(&p, false)?;
            let sz = fs::metadata(&p)?.len();
            if let Some(want) = expected_wire_bytes {
                ensure!(sz == want, "plain wire size {sz} differs from expected {want}");
            }
            let id = security::identity(&p, false)?;
            let plan = chunk::read_plain(
                wire_name,
                sz,
                WireHashes::default(),
                &chunk::Member {
                    path: wire_name.to_owned(),
                    size: sz,
                    is_file: true,
                },
                cl,
            )?;
            Ok(DiscoveredWirePlan {
                plan,
                part_file_ids: vec![(wire_name.to_owned(), id)],
                marker_records: vec![],
            })
        }
        LargeSplitMode::Explicit(cfg) => {
            cfg.validate(limits)?;
            match &cfg.format {
                ExternalChunkFormat::RcloneChunker {
                    pattern,
                    start_from,
                    ..
                } => {
                    let fmt = chunk::RcloneFormat {
                        pattern: pattern.clone(),
                        start_from: *start_from,
                    };
                    let start_hash = pattern.find('#').context("rclone pattern #")?;
                    let infix = &pattern[1..start_hash];
                    let chunk_prefix_lower = format!("{wire_name}{infix}").to_ascii_lowercase();
                    let wire_lower = wire_name.to_ascii_lowercase();

                    let mut matching_members = Vec::new();
                    let mut id_map = BTreeMap::new();
                    let mut has_chunk_files = false;
                    let mut base_file_info: Option<(PathBuf, u64, String)> = None;

                    for entry in fs::read_dir(physical_root)? {
                        let entry = entry?;
                        let name = entry
                            .file_name()
                            .into_string()
                            .map_err(|_| anyhow::anyhow!("non-unicode filename in physical_root"))?;
                        let lower = name.to_ascii_lowercase();
                        if lower == wire_lower {
                            security::ordinary(&entry.path(), false)?;
                            let len = entry.metadata()?.len();
                            let id = security::identity(&entry.path(), false)?;
                            ensure!(base_file_info.is_none(), "case-colliding wire marker");
                            base_file_info = Some((entry.path(), len, id.clone()));
                            matching_members.push(chunk::Member {
                                path: name.clone(),
                                size: len,
                                is_file: true,
                            });
                            id_map.insert(name, id);
                        } else if lower.starts_with(&chunk_prefix_lower) {
                            // Ensure it is not a sidecar/other extension sharing prefix (e.g. `foo` vs `foo.json`)
                            security::ordinary(&entry.path(), false)?;
                            let len = entry.metadata()?.len();
                            let id = security::identity(&entry.path(), false)?;
                            has_chunk_files = true;
                            matching_members.push(chunk::Member {
                                path: name.clone(),
                                size: len,
                                is_file: true,
                            });
                            id_map.insert(name, id);
                        }
                    }

                    let (base_path, base_len, base_id) =
                        base_file_info.with_context(|| format!("missing wire object or rclone metadata marker: {wire_name}"))?;

                    let treat_as_chunked = if has_chunk_files {
                        true
                    } else if base_len <= chunk::RCLONE_META_READ_MAX as u64 {
                        let raw = fs::read(&base_path)?;
                        chunk::RcloneMetadata::parse(&raw).is_ok()
                    } else {
                        false
                    };

                    if treat_as_chunked {
                        ensure!(
                            base_len <= chunk::RCLONE_META_READ_MAX as u64,
                            "rclone chunker marker exceeds metadata cap while chunk files exist"
                        );
                        let raw_meta = fs::read(&base_path)?;
                        let plan = chunk::read_rclone(
                            wire_name,
                            cfg.part_bytes,
                            &fmt,
                            &raw_meta,
                            &matching_members,
                            cl,
                        )?;
                        if let Some(want) = expected_wire_bytes {
                            ensure!(
                                plan.total() == want,
                                "rclone declared wire size {} differs from expected {}",
                                plan.total(),
                                want
                            );
                        }
                        let mut part_ids = Vec::with_capacity(plan.parts().len());
                        for p in plan.parts() {
                            let id = id_map
                                .get(&p.path)
                                .context("missing rclone chunk physical ID")?
                                .clone();
                            part_ids.push((p.path.clone(), id));
                        }
                        let marker_rec = PhysicalMemberRecord {
                            relative_path: wire_name.to_owned(),
                            role: marker_role,
                            index: None,
                            offset_in_wire: plan.total(),
                            bytes: raw_meta.len() as u64,
                            blake3: blake3::hash(&raw_meta).to_hex().to_string(),
                            win32_file_id: base_id,
                        };
                        Ok(DiscoveredWirePlan {
                            plan,
                            part_file_ids: part_ids,
                            marker_records: vec![marker_rec],
                        })
                    } else {
                        if let Some(want) = expected_wire_bytes {
                            ensure!(
                                base_len == want,
                                "plain rclone wire size {base_len} differs from expected {want}"
                            );
                        }
                        let plan = chunk::read_plain(
                            wire_name,
                            base_len,
                            WireHashes::default(),
                            &chunk::Member {
                                path: wire_name.to_owned(),
                                size: base_len,
                                is_file: true,
                            },
                            cl,
                        )?;
                        Ok(DiscoveredWirePlan {
                            plan,
                            part_file_ids: vec![(wire_name.to_owned(), base_id)],
                            marker_records: vec![],
                        })
                    }
                }
                ExternalChunkFormat::OpenListFolder { prefix, suffix, .. } => {
                    let folder_name = format!("{prefix}{wire_name}");
                    let folder_path = physical_root.join(&folder_name);
                    let plain_path = physical_root.join(wire_name);
                    let folder_exists = fs::symlink_metadata(&folder_path).is_ok();
                    let plain_exists = fs::symlink_metadata(&plain_path).is_ok();
                    ensure!(
                        !(folder_exists && plain_exists),
                        "ambiguous OpenList physical layout: both plain wire and chunk folder exist for {wire_name}"
                    );
                    if folder_exists {
                        security::ordinary(&folder_path, true)?;
                        let fmt = chunk::OpenListFormat {
                            prefix: prefix.clone(),
                            suffix: suffix.clone(),
                            large_only: true,
                        };
                        let mut members = Vec::new();
                        let mut id_map = BTreeMap::new();
                        for entry in fs::read_dir(&folder_path)? {
                            let entry = entry?;
                            let leaf = entry
                                .file_name()
                                .into_string()
                                .map_err(|_| anyhow::anyhow!("non-unicode OpenList member"))?;
                            security::ordinary(&entry.path(), false)?;
                            let sz = entry.metadata()?.len();
                            let id = security::identity(&entry.path(), false)?;
                            let rel = format!("{folder_name}/{leaf}");
                            members.push(chunk::Member {
                                path: rel.clone(),
                                size: sz,
                                is_file: true,
                            });
                            id_map.insert(rel, id);
                        }
                        let plan = chunk::read_openlist(
                            wire_name,
                            cfg.part_bytes,
                            &fmt,
                            &members,
                            expected_wire_bytes,
                            cl,
                        )?;
                        ensure!(
                            expected_wire_bytes.is_some()
                                || plan.hashes().md5.is_some()
                                || plan.hashes().sha1.is_some()
                                || plan.hashes().sha256.is_some(),
                            "OpenList group requires either expected_wire_bytes or at least one hash marker to prevent undetected missing tail"
                        );
                        let mut part_ids = Vec::with_capacity(plan.parts().len());
                        for p in plan.parts() {
                            let id = id_map
                                .get(&p.path)
                                .context("missing OpenList part ID")?
                                .clone();
                            part_ids.push((p.path.clone(), id));
                        }
                        let mut marker_records = Vec::with_capacity(plan.markers().len());
                        for m in plan.markers() {
                            let p = physical_root.join(&m.path);
                            let raw = fs::read(&p)?;
                            ensure!(raw == m.bytes, "OpenList hash marker byte must be 0x00");
                            marker_records.push(PhysicalMemberRecord {
                                relative_path: m.path.clone(),
                                role: marker_role,
                                index: None,
                                offset_in_wire: plan.total(),
                                bytes: raw.len() as u64,
                                blake3: blake3::hash(&raw).to_hex().to_string(),
                                win32_file_id: id_map.get(&m.path).unwrap().clone(),
                            });
                        }
                        Ok(DiscoveredWirePlan {
                            plan,
                            part_file_ids: part_ids,
                            marker_records,
                        })
                    } else {
                        ensure!(plain_exists, "missing OpenList plain or chunked object for {wire_name}");
                        security::ordinary(&plain_path, false)?;
                        let sz = fs::metadata(&plain_path)?.len();
                        if let Some(want) = expected_wire_bytes {
                            ensure!(sz == want, "plain OpenList wire size mismatch");
                        }
                        let id = security::identity(&plain_path, false)?;
                        let plan = chunk::read_plain(
                            wire_name,
                            sz,
                            WireHashes::default(),
                            &chunk::Member {
                                path: wire_name.to_owned(),
                                size: sz,
                                is_file: true,
                            },
                            cl,
                        )?;
                        Ok(DiscoveredWirePlan {
                            plan,
                            part_file_ids: vec![(wire_name.to_owned(), id)],
                            marker_records: vec![],
                        })
                    }
                }
            }
        }
    }
}

fn verify_native_group_member_projection(group:&WireGroupDescriptorV4,parts:&[PhysicalMemberRecord],markers:&[PhysicalMemberRecord])->Result<()>{
    let actual=parts.iter().chain(markers);
    ensure!(group.members.len()==parts.len()+markers.len()&&group.members.iter().zip(actual).all(|(expected,seen)|
        expected.relative_path==seen.relative_path&&expected.role==seen.role&&expected.index==seen.index&&expected.offset_in_wire==seen.offset_in_wire
        &&expected.bytes==seen.bytes&&expected.blake3==seen.blake3),
        "actual V4 part or marker differs from authenticated manifest");
    Ok(())
}

struct SequentialWireGroupReader<'a> {
    physical_root: &'a Path,
    plan: chunk::Plan,
    part_file_ids: Vec<(String, String)>,
    is_sidecar: bool,
    idx: usize,
    current_file: Option<(File, String, u64)>,
    current_b3: blake3::Hasher,
    current_offset: u64,
    current_expected: u64,
    part_records: Vec<PhysicalMemberRecord>,
    whole_read: u64,
    whole_b3: Option<blake3::Hasher>,
    verified_blake3: Option<blake3::Hash>,
    whole_wire: Option<(chunk::WireHashers,WireHashes)>,
    verified_eof: bool,
    failed: bool,
}

impl<'a> SequentialWireGroupReader<'a> {
    fn new(physical_root: &'a Path, discovered: DiscoveredWirePlan, is_sidecar: bool, manifest_bound: bool,mode:&LargeSplitMode,trusted_foreign_identity:bool) -> Result<Self> {
        let cap = discovered.plan.parts().len();
        let needs_blake3 = manifest_bound || discovered.plan.declared_blake3().is_some();
        // Authenticate native BLAKE3 independently. Legacy external
        // checksum only if the exact durable format selected one (never
        // metadata presence alone or the historical all-three layout).
        let whole_wire={
            let h=discovered.plan.hashes();
            let(md5,sha1,sha256)=(h.md5.is_some(),h.sha1.is_some(),h.sha256.is_some());
            // The three marks of older builds: the BLAKE3 of the signed manifest proves every part.
            let signed_old_marks=manifest_bound&&matches!(mode,LargeSplitMode::Explicit(LargeSplitConfig{
                format:ExternalChunkFormat::OpenListFolder{store_hashes:true,checksum_marker:None,..},..}));
            let actual=if !(md5||sha1||sha256)||signed_old_marks{None}else{
                if manifest_bound{h.require_single_legacy()?;}
                match mode{
                    LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::RcloneChunker{hash_mode:RcloneHashMode::Md5,..},..}) if md5&&!sha1&&!sha256=>Some(h.clone()),
                    LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::RcloneChunker{hash_mode:RcloneHashMode::Sha1,..},..}) if !md5&&sha1&&!sha256=>Some(h.clone()),
                    LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::OpenListFolder{store_hashes:true,checksum_marker:Some(OpenListChecksumMarker::Sha256),..},..})
                        if sha256&&(!md5&&!sha1||!manifest_bound&&trusted_foreign_identity)=>{
                            // A foreign OpenList producer may supply all three
                            // marker names. The selected SHA256 is the only
                            // legacy body digest; the others remain metadata,
                            // never claimed verified or modified.
                            Some(WireHashes{sha256:h.sha256.clone(),..Default::default()})
                        }
                    _=>bail!("external marker digest requires explicit selected compatibility and actual trusted identity"),
                }
            };
            actual.map(|expected|(chunk::WireHashers::declared(&expected),expected))
        };
        Ok(Self {
            physical_root,
            plan: discovered.plan,
            part_file_ids: discovered.part_file_ids,
            is_sidecar,
            idx: 0,
            current_file: None,
            current_b3: blake3::Hasher::new(),
            current_offset: 0,
            current_expected: 0,
            part_records: Vec::with_capacity(cap),
            whole_read: 0,
            verified_blake3: None,
            whole_b3: ((!is_sidecar || needs_blake3) && cap != 1).then(blake3::Hasher::new),
            whole_wire,
            verified_eof: false,
            failed: false,
        })
    }

    fn part_role(&self) -> PhysicalMemberRole {
        match (self.is_sidecar, self.plan.extent()) {
            (false, chunk::Extent::Plain) => PhysicalMemberRole::DataPlain,
            (false, _) => PhysicalMemberRole::DataChunk,
            (true, chunk::Extent::Plain) => PhysicalMemberRole::SidecarPlain,
            (true, _) => PhysicalMemberRole::SidecarChunk,
        }
    }

    fn open_part(&mut self, index: usize) -> io::Result<()> {
        let part = &self.plan.parts()[index];
        let (rel, pinned_id) = &self.part_file_ids[index];
        let full = self.physical_root.join(rel);
        security::ordinary(&full, false).map_err(|e| io::Error::other(e.to_string()))?;
        let f = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&full)?;
        let got_id = security::locked_id(&f).map_err(|e| io::Error::other(e.to_string()))?;
        let len = f.metadata()?.len();
        if &got_id != pinned_id || len != part.size {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("concurrent physical chunk mutation detected on {rel}"),
            ));
        }
        self.current_file = Some((f, pinned_id.clone(), part.size));
        self.current_b3 = blake3::Hasher::new();
        self.current_offset = part.offset;
        self.current_expected = part.size;
        Ok(())
    }

    fn finalize_current_part(&mut self) -> io::Result<()> {
        let Some((mut f, pinned_id, remaining)) = self.current_file.take() else {
            return Ok(());
        };
        if remaining != 0 {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "short chunk read",
            ));
        }
        let mut extra = [0u8; 1];
        if f.read(&mut extra)? != 0 {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk grew past expected size during read",
            ));
        }
        let got_id = security::locked_id(&f).map_err(|e| io::Error::other(e.to_string()))?;
        if got_id != pinned_id {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk handle identity changed during read",
            ));
        }
        let rel = self.part_file_ids[self.idx].0.clone();
        self.part_records.push(PhysicalMemberRecord {
            relative_path: rel,
            role: self.part_role(),
            index: Some(self.idx as u32),
            offset_in_wire: self.current_offset,
            bytes: self.current_expected,
            blake3: self.current_b3.finalize().to_hex().to_string(),
            win32_file_id: pinned_id,
        });
        self.idx += 1;
        Ok(())
    }

    fn group_blake3(&self) -> io::Result<blake3::Hash> {
        match self.part_records.as_slice() {
            [only] => blake3::Hash::from_hex(&only.blake3)
                .map_err(|_| io::Error::other("invalid part BLAKE3")),
            _ => self.whole_b3.as_ref().map(blake3::Hasher::finalize)
                .ok_or_else(|| io::Error::other("missing group BLAKE3")),
        }
    }

    fn verify_whole_eof(&mut self) -> io::Result<()> {
        if self.whole_read != self.plan.total() {
            self.failed = true;
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "reassembled wire total {} differs from planned {}",
                    self.whole_read,
                    self.plan.total()
                ),
            ));
        }
        if let Some((wire,expected))=self.whole_wire.take(){
            if !expected.matches(&wire.finish()){
                self.failed=true;return Err(io::Error::new(io::ErrorKind::InvalidData,"explicit external wire checksum verification failed"));
            }
        }
        // Finalize once. Marker verification and the authenticated manifest consume
        // the same receipt, including when a single part is the whole wire group.
        if self.whole_b3.is_some() || self.part_records.len() == 1 {
            let digest = self.group_blake3()?;
            if self.plan.declared_blake3().is_some_and(|expected| digest.as_bytes() != &expected) {
                self.failed = true;
                return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk BLAKE3 mismatch"));
            }
            self.verified_blake3 = Some(digest);
        }
        self.verified_eof = true;
        Ok(())
    }
}

impl Read for SequentialWireGroupReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.failed {
            return Err(io::Error::other("wire group reader already failed"));
        }
        if out.is_empty() || self.verified_eof {
            return Ok(0);
        }
        loop {
            if self.current_file.is_none() {
                if self.idx >= self.plan.parts().len() {
                    self.verify_whole_eof()?;
                    return Ok(0);
                }
                self.open_part(self.idx)?;
            }
            let (f, _, rem) = self.current_file.as_mut().unwrap();
            if *rem == 0 {
                self.finalize_current_part()?;
                continue;
            }
            let cap = (*rem).min(out.len() as u64) as usize;
            let n = f.read(&mut out[..cap])?;
            if n == 0 {
                self.failed = true;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "unexpected EOF inside physical chunk",
                ));
            }
            *rem -= n as u64;
            self.whole_read += n as u64;
            let slice = &out[..n];
            self.current_b3.update(slice);
            if let Some(b3) = &mut self.whole_b3 {
                b3.update(slice);
            }
            if let Some((wire,_))=self.whole_wire.as_mut(){wire.update(slice);}
            if *rem == 0 {
                self.finalize_current_part()?;
            }
            return Ok(n);
        }
    }
}

// Raw copies use the wire receipt after exact EOF and write-count checks.
// For SDK decoding the decoder itself hashes accepted plaintext. Foreign
// streams and decrypt-only paths still require an independent logical digest.
enum LogicalSource {
    Raw,
    Decoder,
    Independent { legacy_md5: bool },
}

struct LogicalVerifyWriter<W> {
    inner: W,
    b3: Option<blake3::Hasher>,
    md5: Option<Md5>,
    written: u64,
    cap: u64,
}

impl<W: Write> LogicalVerifyWriter<W> {
    fn new(inner: W, cap: u64, source: LogicalSource) -> Self {
        Self {
            inner,
            b3: matches!(source, LogicalSource::Independent { .. }).then(blake3::Hasher::new),
            md5: matches!(source, LogicalSource::Independent { legacy_md5: true })
                .then(Md5::new),
            written: 0,
            cap,
        }
    }

    fn finish(mut self, wire_b3: &str, decoded: Option<(u64, [u8; 32])>,
              legacy_md5: Option<&str>) -> Result<String> {
        ensure!(self.written == self.cap, "decoded logical size {} differs from expected {}",
                self.written, self.cap);
        self.flush()?;
        if let Some(h) = self.md5 {
            let expected = legacy_md5.context("missing legacy MD5")?;
            ensure!(::hex::encode(h.finalize()).eq_ignore_ascii_case(expected),
                    "foreign sidecar MD5 mismatch");
        }
        match (self.b3, decoded) {
            (None, None) => Ok(wire_b3.to_owned()),
            (None, Some((len, digest))) if len == self.written =>
                Ok(blake3::Hash::from_bytes(digest).to_hex().to_string()),
            (Some(b3), None) => Ok(b3.finalize().to_hex().to_string()),
            _ => bail!("logical digest source or decoder receipt mismatch"),
        }
    }
}

impl<W: Write> Write for LogicalVerifyWriter<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.written.checked_add(b.len() as u64).is_none_or(|n| n > self.cap) {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "decoded logical bytes exceeded cap"));
        }
        let n = self.inner.write(b)?;
        if let Some(h) = &mut self.b3 { h.update(&b[..n]); }
        if let Some(h) = &mut self.md5 { h.update(&b[..n]); }
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Zero-spill streaming reader: reassembles physical chunks (`rclone chunker` or
/// `OpenList chunk`), decrypts (`RcloneCrypt`), and decompresses (`Gzip` / `Zstd` / `Raw`)
/// in a single streaming pass into `output_path` (`CREATE_NEW`) with bounded RAM
/// and zero intermediate wire/decrypted temporary files.
#[allow(clippy::too_many_arguments)]
pub fn import_large_streaming_logical(
    physical_root: &Path,
    logical_name: &str,
    output_path: &Path,
    transform: CombinedTransformSpec,
    content_key: Option<&ContentKeyMaterial<'_>>,
    split_mode: &LargeSplitMode,
    expected_logical_bytes: Option<u64>,
    expected_logical_blake3: Option<&str>,
    sealed_manifest_v4: Option<(&[u8], &LargeChunkManifestCodecV4)>,
    limits: LargeScaleLimits,
) -> Result<ImportReceipt> {
    let (facts, output) = import_large_streaming_impl(physical_root,logical_name,Some(output_path),transform,
        content_key,split_mode,expected_logical_bytes,expected_logical_blake3,sealed_manifest_v4,limits)?;
    let (output_path,output_win32_file_id)=output.context("published logical output absent")?;
    Ok(ImportReceipt{output_path,output_win32_file_id,
        logical_name:facts.logical_name,logical_bytes:facts.logical_bytes,logical_blake3:facts.logical_blake3,
        actual_compress_mode:facts.actual_compress_mode,data_wire_name:facts.data_wire_name,
        data_wire_bytes:facts.data_wire_bytes,data_wire_blake3:facts.data_wire_blake3,
        data_parts_count:facts.data_parts_count,marker_count:facts.marker_count,sidecar_members_count:facts.sidecar_members_count,
        physical_members_total:facts.physical_members_total,physical_members:facts.physical_members,telemetry:facts.telemetry})
}

/// Independent actual member/decoded logical observation; no local logical
/// output was created. Kept separate from public ImportReceipt intentionally.
pub(crate) struct LogicalImportObservation {
    pub logical_name:String, pub logical_bytes:u64, pub logical_blake3:String,
    pub actual_compress_mode:Option<u8>, pub data_wire_name:String, pub data_wire_bytes:u64, pub data_wire_blake3:String,
    pub data_parts_count:usize, pub marker_count:usize, pub sidecar_members_count:usize,
    pub physical_members_total:usize, pub physical_members:Vec<PhysicalMemberRecord>,
    pub telemetry:OperationTelemetry,
}
pub(crate) fn verify_large_streaming_logical(
    physical_root:&Path,logical_name:&str,transform:CombinedTransformSpec,content_key:Option<&ContentKeyMaterial<'_>>,
    split_mode:&LargeSplitMode,expected_logical_bytes:u64,expected_logical_blake3:&str,
    sealed_manifest_v4:(&[u8],&LargeChunkManifestCodecV4),limits:LargeScaleLimits,
)->Result<LogicalImportObservation>{
    let (facts,output)=import_large_streaming_impl(physical_root,logical_name,None,transform,content_key,
        split_mode,Some(expected_logical_bytes),Some(expected_logical_blake3),Some(sealed_manifest_v4),limits)?;
    ensure!(output.is_none(),"verification unexpectedly produced output");
    Ok(facts)
}

fn import_large_streaming_impl(
    physical_root: &Path,
    logical_name: &str,
    output_path: Option<&Path>,
    transform: CombinedTransformSpec,
    content_key: Option<&ContentKeyMaterial<'_>>,
    split_mode: &LargeSplitMode,
    expected_logical_bytes: Option<u64>,
    expected_logical_blake3: Option<&str>,
    sealed_manifest_v4: Option<(&[u8], &LargeChunkManifestCodecV4)>,
    limits: LargeScaleLimits,
) -> Result<(LogicalImportObservation,Option<(PathBuf,String)>)> {
    let started = Instant::now();
    let mem_before = ProcessMemorySnapshot::capture();
    let mut peak_rss = mem_before.peak_working_set_bytes;

    limits.validate()?;
    transform.validate()?;
    ensure!(
        valid_path(logical_name) && !logical_name.contains('/'),
        "logical_name must be a single valid leaf"
    );
    limits.chunk_limits().leaf(logical_name)?;
    if transform.encrypt {
        let ck = content_key.context("missing ContentKeyMaterial for encrypted import")?;
        ensure!(
            Some(ck.key_version) == transform.key_version,
            "ContentKeyMaterial key_version differs from CombinedTransformSpec"
        );
    } else {
        ensure!(content_key.is_none(), "unexpected ContentKeyMaterial when encrypt=false");
    }

    let root = ensure_ordinary_dir(physical_root)?;
    let output_paths = if let Some(output_path)=output_path {
    let out_parent = ensure_ordinary_dir(
        output_path
            .parent()
            .context("output_path parent directory required")?,
    )?;
    ensure!(
        out_parent != root && !out_parent.starts_with(&root),
        "output_path parent must be disjoint from physical_root"
    );
    let out_full = out_parent.join(output_path.file_name().context("output_path filename")?);
    ensure!(
        fs::symlink_metadata(&out_full).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
        "output_path already exists: {}",
        out_full.display()
    );

        Some((out_parent,out_full))
    } else {None};
    let opened_manifest = if let Some((raw, codec)) = sealed_manifest_v4 {
        let m = codec.open(raw, limits)?;
        ensure!(
            m.logical_name == logical_name && m.transform == transform && m.split_mode==*split_mode,
            "V4 sealed manifest logical_name/transform mismatch"
        );
        if let Some(wb) = expected_logical_bytes {
            ensure!(m.logical_bytes == wb, "V4 manifest logical_bytes mismatch");
        }
        if let Some(wh) = expected_logical_blake3 {
            ensure!(
                m.logical_blake3.eq_ignore_ascii_case(wh),
                "V4 manifest logical_blake3 mismatch"
            );
        }
        Some(m)
    } else {
        None
    };

    let trusted_foreign_identity=opened_manifest.is_none()&&expected_logical_bytes.is_some()&&expected_logical_blake3.is_some_and(cloudsync_base::model::valid_hash);
    // A foreign rclone compress object may only use its compulsory legacy
    // MD5 field after explicit external compatibility admission. A native
    // owned sealed record always follows the BLAKE3-only decoder.
    let explicit_foreign_compat=opened_manifest.is_none()&&match split_mode{
        LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::RcloneChunker{hash_mode:RcloneHashMode::Md5|RcloneHashMode::Sha1,..},..})=>true,
        LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::OpenListFolder{store_hashes:true,checksum_marker:Some(OpenListChecksumMarker::Sha256),..},..})=>true,
        _=>false,
    };
    // Step 1: If compression is enabled, read & authenticate `<logical_name>.json[.bin]` sidecar first.
    let mut sidecar_members = Vec::new();
    let (actual_compress_mode, sidecar_bytes, data_wire_name, plain_data_name, pinned_logical_size) =
        if transform.compress == CompressModeV2::Off {
            let wire_name = if transform.encrypt {
                format!("{logical_name}.bin")
            } else {
                logical_name.to_owned()
            };
            (None, None, wire_name.clone(), wire_name, expected_logical_bytes)
        } else {
            let side_wire_name = if transform.encrypt {
                format!("{logical_name}.json.bin")
            } else {
                format!("{logical_name}.json")
            };
            let max_side_wire = if transform.encrypt {
                RcloneCrypt::encrypted_size(limits.max_sidecar_bytes as u64)
            } else {
                limits.max_sidecar_bytes as u64
            };
            let side_disc = discover_wire_plan_in_root(
                &root,
                &side_wire_name,
                split_mode,
                opened_manifest
                    .as_ref()
                    .and_then(|m| m.sidecar_group.as_ref().map(|g| g.wire_bytes)),
                true,
                limits,
            )?;
            ensure!(
                side_disc.plan.total() <= max_side_wire,
                "sidecar wire exceeds max_sidecar_bytes"
            );
            let side_markers = side_disc.marker_records.clone();
            let mut side_reader = SequentialWireGroupReader::new(&root, side_disc, true, opened_manifest.is_some(),split_mode,trusted_foreign_identity)?;
            let mut plain_sidecar = Vec::new();
            if transform.encrypt {
                let ck = content_key.unwrap();
                let mut dec = ck.crypt.decrypt_stream(&mut side_reader)?;
                (&mut dec)
                    .take(limits.max_sidecar_bytes as u64 + 1)
                    .read_to_end(&mut plain_sidecar)?;
            } else {
                (&mut side_reader)
                    .take(limits.max_sidecar_bytes as u64 + 1)
                    .read_to_end(&mut plain_sidecar)?;
            }
            let mut drain = [0u8; 1];
            ensure!(
                side_reader.read(&mut drain)? == 0 && side_reader.verified_eof,
                "sidecar wire group did not reach verified EOF"
            );
            ensure!(
                plain_sidecar.len() <= limits.max_sidecar_bytes,
                "decrypted sidecar exceeds max_sidecar_bytes"
            );
            if let Some(m) = &opened_manifest {
                let side = m.sidecar_group.as_ref().context("missing V4 sidecar descriptor")?;
                let digest = side_reader.verified_blake3.context("missing sidecar BLAKE3")?;
                ensure!(digest.to_hex().as_str() == side.wire_blake3, "V4 sidecar wire digest mismatch");
                verify_native_group_member_projection(side,&side_reader.part_records,&side_markers)?;
            }
            sidecar_members.extend(side_reader.part_records);
            sidecar_members.extend(side_markers);

            let parsed: RcloneObjectMetadata =
                serde_json::from_slice(&plain_sidecar).context("parse rclone compress sidecar")?;
            if !explicit_foreign_compat{
                let signed=opened_manifest.as_ref().map(|m|blake3::Hash::from_hex(&m.logical_blake3)).transpose()?;
                parsed.require_native_blake3(signed.as_ref().map(|digest|digest.as_bytes()))?;
            }
            let side_logical_len =
                u64::try_from(parsed.size).context("negative sidecar logical size")?;
            ensure!(
                side_logical_len <= limits.max_logical_bytes,
                "sidecar logical size exceeds max_logical_bytes"
            );
            if let Some(want_len) = expected_logical_bytes {
                ensure!(
                    side_logical_len == want_len,
                    "sidecar logical size {side_logical_len} disagrees with expected {want_len}"
                );
            }
            let expected_modes: &[u8] = match transform.compress {
                CompressModeV2::Gzip => &[RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_GZIP],
                CompressModeV2::Zstd => &[RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_ZSTD],
                CompressModeV2::Off => unreachable!(),
            };
            ensure!(
                expected_modes.contains(&parsed.mode),
                "sidecar compression mode {} incompatible with configured {:?}",
                parsed.mode,
                transform.compress
            );
            let inner_data_name =
                transform::rclone_compress_data_name(logical_name, side_logical_len, parsed.mode)?;
            let wire_data_name = if transform.encrypt {
                format!("{inner_data_name}.bin")
            } else {
                inner_data_name.clone()
            };
            (
                Some(parsed.mode),
                Some((plain_sidecar, parsed)),
                wire_data_name,
                inner_data_name,
                Some(side_logical_len),
            )
        };

    // Step 2: Discover and validate physical data wire group
    let expected_data_wire_bytes = if let Some(m) = &opened_manifest {
        Some(m.data_group.wire_bytes)
    } else if transform.compress == CompressModeV2::Off {
        pinned_logical_size.map(|sz| {
            if transform.encrypt {
                RcloneCrypt::encrypted_size(sz)
            } else {
                sz
            }
        })
    } else {
        None
    };

    let data_disc = discover_wire_plan_in_root(
        &root,
        &data_wire_name,
        split_mode,
        expected_data_wire_bytes,
        false,
        limits,
    )?;
    let data_wire_bytes = data_disc.plan.total();
    let decrypted_data_bytes = if transform.encrypt {
        RcloneCrypt::plaintext_size(data_wire_bytes)?
    } else {
        data_wire_bytes
    };
    let final_expected_logical = if transform.compress == CompressModeV2::Off {
        if let Some(want) = pinned_logical_size {
            ensure!(
                decrypted_data_bytes == want,
                "decrypted wire length {decrypted_data_bytes} differs from expected logical {want}"
            );
        }
        decrypted_data_bytes
    } else {
        pinned_logical_size.expect("sidecar provides logical size")
    };

    if let Some((out_parent,_))=&output_paths {
    ensure!(
        fs2::available_space(&out_parent)?
            >= final_expected_logical
                .checked_add(limits.reserve_free_disk_bytes)
                .context("import free space overflow")?,
        "insufficient free space for logical output + reserve"
    );

    }
    let data_parts_count = data_disc.plan.parts().len();
    let marker_count = data_disc.marker_records.len();
    let data_markers = data_disc.marker_records.clone();
    let mut data_reader = SequentialWireGroupReader::new(&root, data_disc, false, opened_manifest.is_some(),split_mode,trusted_foreign_identity)?;

    // Stage into temporary unclaimed filename in `out_parent`, rename/keep only after 100% verification!
    let tmp_out = if let Some((parent,_))=&output_paths {
        Some(parent.join(format!(".cs-p5-unclaimed-{}-{}",std::process::id(),&random_proposal_id()?[..16])))
    }else{None};
    let stream_res = (|| -> Result<(String, String)> {
        let mut out_file=tmp_out.as_ref().map(|p|security::open_move_locked(p,true)).transpose()?;
        let mut null=io::sink();
        let out: &mut dyn Write=match out_file.as_mut(){Some(file)=>file,None=>&mut null};
        let legacy_md5 = if explicit_foreign_compat{
            sidecar_bytes.as_ref().and_then(|(_,meta)|meta.md5.as_deref()).filter(|s|!s.is_empty())
        }else{None};
        let pinned = expected_logical_blake3
            .or_else(|| opened_manifest.as_ref().map(|m| m.logical_blake3.as_str()))
            .or_else(|| sidecar_bytes.as_ref().and_then(|(_, meta)| meta.blake3.as_deref()));
        let source = if sidecar_bytes.is_some() && pinned.is_some() {
            LogicalSource::Decoder
        } else if sidecar_bytes.is_none() && !transform.encrypt {
            LogicalSource::Raw
        } else {
            LogicalSource::Independent { legacy_md5: legacy_md5.is_some() }
        };
        let mut sink = LogicalVerifyWriter::new(out, final_expected_logical, source);
        let mut decoded = None;
        if let Some((side_meta_bytes, _)) = &sidecar_bytes {
            // Note: For foreign files where BLAKE3 wasn't known prior to reading,
            // we verify sidecar MD5 + length + block/seek tables during streaming,
            // and check optional caller/manifest BLAKE3 right after!
            let sdk_limits = DecodeStageLimits {
                max_plain: limits.max_logical_bytes,
                max_stored: limits.max_wire_bytes,
                max_metadata: limits.max_sidecar_bytes,
            };
            if let Some(want_b3_hex) = pinned {
                let want_b3 = *blake3::Hash::from_hex(want_b3_hex)?.as_bytes();
                let exp = ExpectedLogical {
                    len: final_expected_logical,
                    blake3: want_b3,
                };
                let requires_external_md5=explicit_foreign_compat&&sidecar_bytes.as_ref().is_some_and(|(_,meta)|meta.blake3.is_none()&&meta.md5.is_some());
                if transform.encrypt {
                    let ck = content_key.unwrap();
                    let dec = ck.crypt.decrypt_stream(&mut data_reader)?;
                    decoded=Some(if requires_external_md5{
                        transform::decode_rclone_pair_streaming_with_receipt(&plain_data_name,dec,decrypted_data_bytes,side_meta_bytes,exp,sdk_limits,&mut sink)?
                    }else{
                        transform::decode_native_blake3_pair_streaming(&plain_data_name,dec,decrypted_data_bytes,side_meta_bytes,exp,sdk_limits,&mut sink)?
                    });
                }else{
                    decoded=Some(if requires_external_md5{
                        transform::decode_rclone_pair_streaming_with_receipt(&plain_data_name,&mut data_reader,decrypted_data_bytes,side_meta_bytes,exp,sdk_limits,&mut sink)?
                    }else{
                        transform::decode_native_blake3_pair_streaming(&plain_data_name,&mut data_reader,decrypted_data_bytes,side_meta_bytes,exp,sdk_limits,&mut sink)?
                    });
                }
            } else {
                // Foreign compressed stream without pre-known BLAKE3: decode via the same
                // strict Gzip/Zstd/Raw verifier and verify sidecar MD5 + exact size.
                let meta = &sidecar_bytes.as_ref().context("missing sidecar")?.1;
                ensure!(explicit_foreign_compat && meta.md5.is_some() && (legacy_md5.is_some()
                    || meta.mode != RCLONE_COMPRESS_MODE_ZSTD), "missing legacy digest");
                let mut dec_box: Box<dyn Read> = if transform.encrypt {
                    Box::new(content_key.unwrap().crypt.decrypt_stream(&mut data_reader)?)
                } else {
                    Box::new(&mut data_reader)
                };
                match meta.mode {
                    RCLONE_COMPRESS_MODE_UNCOMPRESSED => {
                        ensure!(
                            plain_data_name.ends_with(".bin")
                                && decrypted_data_bytes == final_expected_logical,
                            "foreign raw pair mismatch"
                        );
                        io::copy(&mut dec_box, &mut sink)?;
                    }
                    RCLONE_COMPRESS_MODE_GZIP => {
                        let gz = meta.gzip.as_ref().context("missing foreign gzip meta")?;
                        let blocks = gz.block_data.as_ref().context("missing foreign gzip blocks")?;
                        let sum: u64 = blocks.iter().map(|&x| u64::from(x)).sum();
                        ensure!(sum + 8 == decrypted_data_bytes, "foreign gzip block sum mismatch");
                        transform::gzip_decompress_streaming(&mut dec_box, &mut sink)?;
                    }
                    RCLONE_COMPRESS_MODE_ZSTD => {
                        // Two-stage free: compute BLAKE3 from stream while decoding single-pass Zstd!
                        let z: transform::RcloneZstdMetadata =
                            serde_json::from_value(meta.zstd.clone().context("missing foreign zstd meta")?)?;
                        decode_foreign_zstd_stream(&mut dec_box, decrypted_data_bytes, &z, &mut sink)?;
                    }
                    other => bail!("unsupported foreign compress mode {other}"),
                }
                let mut extra = [0u8; 1];
                ensure!(dec_box.read(&mut extra)? == 0, "unconsumed decrypted bytes");
                drop(dec_box);
            }
        } else if transform.encrypt {
            let ck = content_key.unwrap();
            let mut dec = ck.crypt.decrypt_stream(&mut data_reader)?;
            io::copy(&mut dec, &mut sink)?;
        } else {
            io::copy(&mut data_reader, &mut sink)?;
        }

        // Trigger and verify whole-wire EOF on `data_reader`!
        let mut eof_probe = [0u8; 1];
        ensure!(
            data_reader.read(&mut eof_probe)? == 0 && data_reader.verified_eof,
            "data wire group did not reach verified whole-hash EOF"
        );
        let wire_b3 = data_reader.verified_blake3.context("missing data BLAKE3")?.to_hex().to_string();
        let log_b3 = sink.finish(&wire_b3, decoded, legacy_md5)?;
        if let Some(want_b3) = expected_logical_blake3 {
            ensure!(
                log_b3.eq_ignore_ascii_case(want_b3),
                "decoded logical BLAKE3 differs from expected"
            );
        }
        if let Some(m) = &opened_manifest {
            ensure!(
                log_b3 == m.logical_blake3
                    && wire_b3 == m.data_group.wire_blake3,
                "decoded digests differ from authenticated V4 manifest"
            );
            verify_native_group_member_projection(&m.data_group,&data_reader.part_records,&data_markers)?;
        }
        if let Some(out_file)=out_file {out_file.sync_all()?;}
        Ok((log_b3, wire_b3))
    })();

    let (log_b3, wire_b3) = match stream_res {
        Ok(ok) => ok,
        Err(err) => {
            if let Some(tmp)=&tmp_out {let _ = fs::remove_file(tmp);}
            return Err(err);
        }
    };

    let output=if let (Some(tmp),Some((_,out_full)))=(&tmp_out,output_paths){
        if let Err(e)=security::move_no_replace(tmp,&out_full){let _=fs::remove_file(tmp);return Err(e);}
        let id=security::identity(&out_full,false)?;Some((out_full,id))
    }else{None};

    let mut all_members = Vec::with_capacity(
        data_reader.part_records.len() + data_markers.len() + sidecar_members.len(),
    );
    let sidecar_members_count = sidecar_members.len();
    all_members.extend(data_reader.part_records);
    all_members.extend(data_markers);
    all_members.extend(sidecar_members);

    let mem_after = ProcessMemorySnapshot::capture();
    peak_rss = peak_rss.max(mem_after.peak_working_set_bytes);
    let telemetry = OperationTelemetry {
        before: mem_before,
        after: mem_after,
        peak_working_set_bytes: peak_rss,
        working_set_delta_bytes: mem_after.working_set_bytes as i64
            - mem_before.working_set_bytes as i64,
        elapsed_ms: started.elapsed().as_millis() as u64,
        peak_extra_stage_disk_bytes: 0,
    };

    Ok((LogicalImportObservation {
        logical_name: logical_name.to_owned(),
        logical_bytes: final_expected_logical,
        logical_blake3: log_b3,
        actual_compress_mode,
        data_wire_name,
        data_wire_bytes,
        data_wire_blake3: wire_b3,
        data_parts_count,
        marker_count,
        sidecar_members_count,
        physical_members_total: all_members.len(),
        physical_members: all_members,
        telemetry,
    },output))
}

/// Zero-spill streaming inverse pipeline (`Reassemble -> Decrypt -> Decompress`)
/// from verified remote V4 wire streams (e.g., S3 `206 Partial Content` range streams)
/// into `output_path` (`CREATE_NEW`) without materializing intermediate part files.
#[allow(clippy::too_many_arguments)]
pub fn decode_verified_v4_stream_to_path(
    sealed_manifest_v4: &[u8],
    manifest_codec: &LargeChunkManifestCodecV4,
    content_key: Option<&ContentKeyMaterial<'_>>,
    sidecar_wire_reader: Option<&mut dyn Read>,
    data_wire_reader: &mut dyn Read,
    verified_members: Vec<PhysicalMemberRecord>,
    output_path: &Path,
    limits: LargeScaleLimits,
) -> Result<ImportReceipt> {
    let started = Instant::now();
    let mem_before = ProcessMemorySnapshot::capture();
    let mut peak_rss = mem_before.peak_working_set_bytes;

    limits.validate()?;
    let m = manifest_codec.open(sealed_manifest_v4, limits)?;
    m.transform.validate()?;
    ensure!(
        valid_path(&m.logical_name) && !m.logical_name.contains('/'),
        "V4 manifest logical_name must be a single valid leaf"
    );
    limits.chunk_limits().leaf(&m.logical_name)?;
    if m.transform.encrypt {
        let ck = content_key.context("missing ContentKeyMaterial for encrypted V4 stream import")?;
        ensure!(
            Some(ck.key_version) == m.transform.key_version,
            "ContentKeyMaterial key_version differs from V4 manifest transform"
        );
    } else {
        ensure!(
            content_key.is_none(),
            "unexpected ContentKeyMaterial when V4 manifest encrypt=false"
        );
    }

    let out_parent = ensure_ordinary_dir(
        output_path
            .parent()
            .context("output_path parent directory required")?,
    )?;
    let out_full = out_parent.join(output_path.file_name().context("output_path filename")?);
    ensure!(
        fs::symlink_metadata(&out_full).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
        "output_path already exists: {}",
        out_full.display()
    );
    ensure!(
        fs2::available_space(&out_parent)?
            >= m.logical_bytes
                .checked_add(limits.reserve_free_disk_bytes)
                .context("import free space overflow")?,
        "insufficient free space for logical output + reserve"
    );

    let (actual_compress_mode, sidecar_bytes, plain_data_name) =
        if m.transform.compress == CompressModeV2::Off {
            ensure!(
                m.sidecar_group.is_none() && sidecar_wire_reader.is_none(),
                "unexpected sidecar stream when V4 compress=Off"
            );
            let wire_name = if m.transform.encrypt {
                format!("{}.bin", m.logical_name)
            } else {
                m.logical_name.clone()
            };
            (None, None, wire_name)
        } else {
            let side_group = m
                .sidecar_group
                .as_ref()
                .context("missing V4 sidecar descriptor for compressed stream")?;
            let sr = sidecar_wire_reader.context("missing sidecar wire stream for compressed V4 import")?;
            let max_side_wire = if m.transform.encrypt {
                RcloneCrypt::encrypted_size(limits.max_sidecar_bytes as u64)
            } else {
                limits.max_sidecar_bytes as u64
            };
            ensure!(
                side_group.wire_bytes > 0 && side_group.wire_bytes <= max_side_wire,
                "V4 sidecar wire size out of bounds"
            );
            let mut raw_side_wire = Vec::new();
            sr.take(max_side_wire + 1).read_to_end(&mut raw_side_wire)?;
            ensure!(
                raw_side_wire.len() as u64 == side_group.wire_bytes,
                "V4 sidecar wire stream length mismatch"
            );
            let side_b3 = blake3::hash(&raw_side_wire).to_hex().to_string();
            ensure!(
                side_b3 == side_group.wire_blake3,
                "V4 sidecar wire digest mismatch"
            );

            let mut plain_sidecar = Vec::new();
            if m.transform.encrypt {
                let ck = content_key.unwrap();
                let mut cursor = io::Cursor::new(&raw_side_wire);
                let mut dec = ck.crypt.decrypt_stream(&mut cursor)?;
                (&mut dec)
                    .take(limits.max_sidecar_bytes as u64 + 1)
                    .read_to_end(&mut plain_sidecar)?;
            } else {
                plain_sidecar = raw_side_wire;
            }
            ensure!(
                plain_sidecar.len() <= limits.max_sidecar_bytes,
                "decrypted V4 sidecar exceeds max_sidecar_bytes"
            );
            let parsed: RcloneObjectMetadata =
                serde_json::from_slice(&plain_sidecar).context("parse V4 rclone compress sidecar")?;
            let side_logical_len =
                u64::try_from(parsed.size).context("negative V4 sidecar logical size")?;
            ensure!(
                side_logical_len == m.logical_bytes,
                "V4 sidecar logical size {side_logical_len} disagrees with manifest {}",
                m.logical_bytes
            );
            let expected_modes: &[u8] = match m.transform.compress {
                CompressModeV2::Gzip => &[RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_GZIP],
                CompressModeV2::Zstd => &[RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_ZSTD],
                CompressModeV2::Off => unreachable!(),
            };
            ensure!(
                expected_modes.contains(&parsed.mode),
                "V4 sidecar compression mode {} incompatible with {:?}",
                parsed.mode,
                m.transform.compress
            );
            let plain_name =
                transform::rclone_compress_data_name(&m.logical_name, side_logical_len, parsed.mode)?;
            (Some(parsed.mode), Some(plain_sidecar), plain_name)
        };

    let data_wire_bytes = m.data_group.wire_bytes;
    let decrypted_data_bytes = if m.transform.encrypt {
        RcloneCrypt::plaintext_size(data_wire_bytes)?
    } else {
        data_wire_bytes
    };
    if m.transform.compress == CompressModeV2::Off {
        ensure!(
            decrypted_data_bytes == m.logical_bytes,
            "decrypted V4 wire length {decrypted_data_bytes} differs from manifest logical {}",
            m.logical_bytes
        );
    }

    struct WireCountingReader<'a> {
        inner: &'a mut dyn Read,
        cap: u64,
        read_bytes: u64,
        b3: blake3::Hasher,
    }
    impl Read for WireCountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.inner.read(buf)?;
            if n == 0 {
                return Ok(0);
            }
            let next = self
                .read_bytes
                .checked_add(n as u64)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "wire byte count overflow"))?;
            if next > self.cap {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "remote V4 data wire stream exceeded declared manifest wire_bytes",
                ));
            }
            self.read_bytes = next;
            self.b3.update(&buf[..n]);
            Ok(n)
        }
    }

    let tmp_out = out_parent.join(format!(
        ".cs-p6-v4-unclaimed-{}-{}",
        std::process::id(),
        &random_proposal_id()?[..16]
    ));

    let stream_res = (|| -> Result<(String, String)> {
        let mut out_file = security::open_move_locked(&tmp_out, true)?;

        let mut wire_reader = WireCountingReader {
            inner: data_wire_reader,
            cap: data_wire_bytes,
            read_bytes: 0,
            b3: blake3::Hasher::new(),
        };
        let source = if sidecar_bytes.is_some() {
            LogicalSource::Decoder
        } else if m.transform.encrypt {
            LogicalSource::Independent { legacy_md5: false }
        } else {
            LogicalSource::Raw
        };
        let mut sink = LogicalVerifyWriter::new(&mut out_file, m.logical_bytes, source);
        let mut decoded = None;
        if let Some(side_meta_bytes) = &sidecar_bytes {
            let sdk_limits = DecodeStageLimits {
                max_plain: limits.max_logical_bytes,
                max_stored: limits.max_wire_bytes,
                max_metadata: limits.max_sidecar_bytes,
            };
            let want_b3 = *blake3::Hash::from_hex(&m.logical_blake3)?.as_bytes();
            let exp = ExpectedLogical {
                len: m.logical_bytes,
                blake3: want_b3,
            };
            if m.transform.encrypt {
                let ck = content_key.unwrap();
                let dec = ck.crypt.decrypt_stream(&mut wire_reader)?;
                decoded = Some(transform::decode_native_blake3_pair_streaming(
                    &plain_data_name,
                    dec,
                    decrypted_data_bytes,
                    side_meta_bytes,
                    exp,
                    sdk_limits,
                    &mut sink,
                )?);
            } else {
                decoded = Some(transform::decode_native_blake3_pair_streaming(
                    &plain_data_name,
                    &mut wire_reader,
                    decrypted_data_bytes,
                    side_meta_bytes,
                    exp,
                    sdk_limits,
                    &mut sink,
                )?);
            }
        } else if m.transform.encrypt {
            let ck = content_key.unwrap();
            let mut dec = ck.crypt.decrypt_stream(&mut wire_reader)?;
            io::copy(&mut dec, &mut sink)?;
        } else {
            io::copy(&mut wire_reader, &mut sink)?;
        }

        let mut eof_probe = [0u8; 1];
        ensure!(
            wire_reader.read(&mut eof_probe)? == 0 && wire_reader.read_bytes == data_wire_bytes,
            "remote V4 data wire stream truncated or unconsumed (read {}, expected {})",
            wire_reader.read_bytes,
            data_wire_bytes
        );
        let wire_b3 = wire_reader.b3.finalize().to_hex().to_string();
        let log_b3 = sink.finish(&wire_b3, decoded, None)?;

        ensure!(
            log_b3 == m.logical_blake3
                && wire_b3 == m.data_group.wire_blake3,
            "decoded V4 logical/wire digests differ from authenticated V4 manifest"
        );
        out_file.sync_all()?;
        Ok((log_b3, wire_b3))
    })();

    let (log_b3, wire_b3) = match stream_res {
        Ok(ok) => ok,
        Err(err) => {
            let _ = fs::remove_file(&tmp_out);
            return Err(err);
        }
    };

    if let Err(e) = security::move_no_replace(&tmp_out, &out_full) {
        let _ = fs::remove_file(&tmp_out);
        return Err(e);
    }
    let out_id = security::identity(&out_full, false)?;

    let data_parts_count = verified_members
        .iter()
        .filter(|r| matches!(r.role, PhysicalMemberRole::DataChunk | PhysicalMemberRole::DataPlain))
        .count();
    let marker_count = verified_members
        .iter()
        .filter(|r| r.role == PhysicalMemberRole::CommitMarker)
        .count();
    let sidecar_members_count = verified_members
        .iter()
        .filter(|r| {
            matches!(
                r.role,
                PhysicalMemberRole::SidecarPlain
                    | PhysicalMemberRole::SidecarChunk
                    | PhysicalMemberRole::SidecarCommitMarker
            )
        })
        .count();

    let mem_after = ProcessMemorySnapshot::capture();
    peak_rss = peak_rss.max(mem_after.peak_working_set_bytes);
    let telemetry = OperationTelemetry {
        before: mem_before,
        after: mem_after,
        peak_working_set_bytes: peak_rss,
        working_set_delta_bytes: mem_after.working_set_bytes as i64
            - mem_before.working_set_bytes as i64,
        elapsed_ms: started.elapsed().as_millis() as u64,
        peak_extra_stage_disk_bytes: 0,
    };

    Ok(ImportReceipt {
        output_path: out_full,
        output_win32_file_id: out_id,
        logical_name: m.logical_name,
        logical_bytes: m.logical_bytes,
        logical_blake3: log_b3,
        actual_compress_mode,
        data_wire_name: m.data_group.wire_name,
        data_wire_bytes,
        data_wire_blake3: wire_b3,
        data_parts_count,
        marker_count,
        sidecar_members_count,
        physical_members_total: verified_members.len(),
        physical_members: verified_members,
        telemetry,
    })
}

fn decode_foreign_zstd_stream<R: Read, W: Write>(
    data: &mut R,
    stored_len: u64,
    z: &transform::RcloneZstdMetadata,
    out: &mut W,
) -> Result<u64> {
    let offsets = z.block_data.as_ref().context("missing foreign zstd BlockData")?;
    ensure!(
        !offsets.is_empty() && offsets[0] == 0,
        "invalid foreign zstd BlockData"
    );
    let expected_frames = offsets.len() - 1;
    let mut dctx = zstd::zstd_safe::DCtx::create();
    dctx.set_parameter(zstd::zstd_safe::DParameter::WindowLogMax(23))
        .map_err(|c| anyhow::anyhow!("zstd window log: {c}"))?;
    let mut in_buf = vec![0u8; IO_BUF_BYTES];
    let mut in_pos = 0usize;
    let mut in_len = 0usize;
    let mut out_buf = vec![0u8; 128 * 1024];
    let mut consumed = 0u64;
    let mut observed = Vec::with_capacity(expected_frames);

    for _ in 0..expected_frames {
        dctx.reset(zstd::zstd_safe::ResetDirective::SessionOnly)
            .map_err(|c| anyhow::anyhow!("zstd reset: {c}"))?;
        let mut fc = 0u64;
        let mut fd = 0u64;
        loop {
            if in_pos == in_len {
                in_len = data.read(&mut in_buf)?;
                in_pos = 0;
                ensure!(in_len > 0, "truncated foreign zstd frame");
            }
            let mut ib = zstd::zstd_safe::InBuffer::around(&in_buf[in_pos..in_len]);
            let mut ob = zstd::zstd_safe::OutBuffer::around(&mut out_buf);
            let hint = dctx
                .decompress_stream(&mut ob, &mut ib)
                .map_err(|c| anyhow::anyhow!("foreign zstd decode: {c}"))?;
            let r = ib.pos();
            let w = ob.pos();
            in_pos += r;
            fc += r as u64;
            consumed += r as u64;
            if w > 0 {
                fd += w as u64;
                ensure!(fd <= transform::ZSTD_BLOCK_SIZE as u64, "zstd frame > 1MiB");
                out.write_all(&ob.as_slice()[..w])?;
            }
            if hint == 0 {
                break;
            }
        }
        observed.push((u32::try_from(fc)?, u32::try_from(fd)?));
    }
    let table_len = stored_len
        .checked_sub(consumed)
        .context("foreign zstd frames exceeded stored_len")?;
    ensure!((17..=64 * 1024 * 1024).contains(&table_len), "bad seek table size");
    let mut table = Vec::with_capacity(table_len as usize);
    if in_pos < in_len {
        table.extend_from_slice(&in_buf[in_pos..in_len]);
    }
    while (table.len() as u64) < table_len {
        let n = data.read(&mut in_buf)?;
        ensure!(n > 0, "truncated foreign zstd seek table");
        table.extend_from_slice(&in_buf[..n]);
    }
    let footer = &table[table.len() - 9..];
    let magic = u32::from_le_bytes(footer[5..9].try_into()?);
    ensure!(magic == 0x8F92EAB1, "missing zstd seekable footer magic");
    let num = u32::from_le_bytes(footer[0..4].try_into()?) as usize;
    let desc = footer[4];
    let entry_size = if desc & 0x80 != 0 { 12usize } else { 8usize };
    ensure!(
        num == expected_frames && table.len() == num * entry_size + 17,
        "foreign zstd seek table dimensions mismatch"
    );
    let mut total_logical = 0u64;
    for (i, &(fc, fd)) in observed.iter().enumerate() {
        let off = 8 + i * entry_size;
        let tc = u32::from_le_bytes(table[off..off + 4].try_into()?);
        let td = u32::from_le_bytes(table[off + 4..off + 8].try_into()?);
        ensure!(fc == tc && fd == td, "foreign zstd seek entry {i} mismatch");
        total_logical += u64::from(td);
    }
    ensure!(
        total_logical == z.size as u64,
        "foreign zstd logical total mismatch"
    );
    Ok(total_logical)
}

/// Stateless O(1)-memory deterministic raw stream `(pos % 251)` matching the
/// Go OpenList fixture (`csLargeReader`).
pub struct DeterministicMod251Stream {
    pos: u64,
    len: u64,
}

impl DeterministicMod251Stream {
    pub fn new(len: u64) -> Self {
        Self { pos: 0, len }
    }
}

impl Read for DeterministicMod251Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b = ((self.pos + i as u64) % 251) as u8;
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Stateless O(1)-memory mixed-compressibility >1GiB stream generator:
/// Within each 1 MiB block, the first `compressible_prefix_bytes` (e.g. 240 KiB)
/// are structured repeating log bytes and the remainder are deterministic
/// SplitMix64 high-entropy bytes, yielding ~18-24% compression savings (`>10%`
/// threshold so Gzip Mode 2 / Zstd Mode 4 stay active while post-compressed
/// wire remains `> 1 GiB`).
pub struct MixedCompressibleLargeStream {
    pos: u64,
    len: u64,
    compressible_prefix_per_mib: u64,
    seed: u64,
}

impl MixedCompressibleLargeStream {
    pub fn new(len: u64, compressible_prefix_per_mib: u64, seed: u64) -> Self {
        Self {
            pos: 0,
            len,
            compressible_prefix_per_mib: compressible_prefix_per_mib.min(1024 * 1024),
            seed,
        }
    }

    #[inline]
    fn byte_at(&self, offset: u64) -> u8 {
        let in_mib = offset & ((1024 * 1024) - 1);
        if in_mib < self.compressible_prefix_per_mib {
            const PATTERN: &[u8; 64] =
                b"CLOUDSYNC-P5-STREAMING-CHUNK-INTEROP-RECORD-BLOCK-HEADER-202612\n";
            PATTERN[(in_mib as usize) & 63]
        } else {
            let word_idx = offset >> 3;
            let mut z = (word_idx ^ self.seed).wrapping_add(0x9E3779B97F4A7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
            z ^= z >> 31;
            ((z >> ((offset & 7) * 8)) & 0xFF) as u8
        }
    }

    /// Write the stream to `path` (`CREATE_NEW`) in 64 KiB chunks while computing
    /// the BLAKE3 digest in O(1) RAM.
    pub fn materialize_to_file(
        &mut self,
        path: &Path,
    ) -> Result<(u64, String)> {
        self.pos = 0;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let mut b3 = blake3::Hasher::new();
        let mut buf = vec![0u8; IO_BUF_BYTES];
        let mut written = 0u64;
        loop {
            let n = self.read(&mut buf)?;
            if n == 0 {
                break;
            }
            f.write_all(&buf[..n])?;
            b3.update(&buf[..n]);
            written += n as u64;
        }
        f.flush()?;
        f.sync_all()?;
        ensure!(written == self.len, "materialized stream size mismatch");
        Ok((written, b3.finalize().to_hex().to_string()))
    }
}

impl Read for MixedCompressibleLargeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let n = (self.len - self.pos).min(buf.len() as u64) as usize;
        let mut idx = 0usize;
        while idx < n {
            let off = self.pos + idx as u64;
            let in_mib = off & ((1024 * 1024) - 1);
            if in_mib >= self.compressible_prefix_per_mib && (off & 7) == 0 && idx + 8 <= n {
                let word_idx = off >> 3;
                let mut z = (word_idx ^ self.seed).wrapping_add(0x9E3779B97F4A7C15);
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
                z ^= z >> 31;
                buf[idx..idx + 8].copy_from_slice(&z.to_le_bytes());
                idx += 8;
            } else {
                buf[idx] = self.byte_at(off);
                idx += 1;
            }
        }
        self.pos += n as u64;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn actual_atomic_promoted_torn_recovery(size:u64)->Result<()>{
        let temp=tempfile::tempdir()?;let root=temp.path().canonicalize()?;
        let dest=root.join("dest");let journal=root.join("journal");
        security::create_private(&dest)?;security::create_private(&journal)?;
        let source=root.join("synthetic.bin");let mut file=security::create_owned_staging_file(&source)?;
        let block=(0..(1024*1024)).map(|n|(n%251) as u8).collect::<Vec<_>>();
        let mut remain=size;let mut h=blake3::Hasher::new();
        while remain>0{let n=remain.min(block.len() as u64) as usize;file.write_all(&block[..n])?;h.update(&block[..n]);remain-=n as u64;}
        file.sync_all()?;drop(file);let expected=h.finalize().to_hex().to_string();
        let key=RcloneCrypt::new_with_internal_digest_key("synthetic fixture key",Some("fixture salt"))?;
        let material=ContentKeyMaterial::new(1,&key)?;
        let spec=CombinedTransformSpec::crypt_only(1);
        let part_bytes=if size>128*1024*1024{16*1024*1024}else{8*1024*1024};
        let split=LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::rclone_default(Some("atomic".into())),
            threshold_bytes:part_bytes,part_bytes});
        let binding=Binding::new("local","synthetic-recovery","private-fixture").map_err(|_|anyhow::anyhow!("fixture binding"))?;
        let repo="a".repeat(64);let params=PublicParameters::generate(1)?;
        let codec=LargeChunkManifestCodecV4::new("synthetic fixture key",&params,&binding,&repo)?;
        let limits=LargeScaleLimits::standard_large();
        let outcome=export_large_streaming_recoverable(&source,"synthetic.bin",&dest,&journal,spec.clone(),
            Some(&material),&split,limits,Some((&binding,&repo,&codec)),FaultInjection::InterruptAfterDataParts(3))?;
        let ExportOutcome::InterruptedPending{journal_op_dir:op,total_data_parts,..}=outcome else{anyhow::bail!("expected interrupted fixture")};
        let intent_path=op.join("intent.json");let literal=fs::read(&intent_path)?;
        let intent:RecoverableIntentJournal=serde_json::from_slice(&literal)?;
        assert_eq!(intent.key_identity_scheme.as_deref(),Some("keyed_b3_v1"));
        assert!(intent.data_nonce.is_some());
        // Real interrupted operation: the old unversioned or unknown recipe
        // never authorizes replay, even with the correct real content key.
        // Keep the fixture's original literal bytes and inode untouched by
        // the rejected resume; only the synthetic fixture edits its journal.
        let promoted=dest.join(&intent.data_role.parts[0].relative_path);
        let original_id=security::identity(&promoted,false)?;let original_len=fs::metadata(&promoted)?.len();
        for unknown in [None,Some("future_unknown_v9")]{
            let mut altered:serde_json::Value=serde_json::from_slice(&literal)?;
            if let Some(unknown)=unknown{altered["key_identity_scheme"]=serde_json::json!(unknown);}
            else{altered.as_object_mut().context("fixture intent object")?.remove("key_identity_scheme");}
            let rejected=serde_json::to_vec(&altered)?;fs::write(&intent_path,&rejected)?;
            let err=resume_large_streaming_recoverable(&source,&dest,&op,Some(&material),limits,Some((&binding,&repo,&codec))).err().context("legacy/unknown encrypted intent unexpectedly resumed")?;
            assert!(format!("{err:#}").contains("legacy encrypted intent requires explicit migration"));
            assert_eq!(fs::read(&intent_path)?,rejected);assert!(!op.join("commit.json").exists());
            assert_eq!(security::identity(&promoted,false)?,original_id);assert_eq!(fs::metadata(&promoted)?.len(),original_len);
        }
        fs::write(&intent_path,&literal)?;
        for part in intent.data_role.parts.iter().take(3){
            assert!(!op.join("staged").join(&part.stage_filename).exists(),"promoted duplicate stage remains");
            assert_eq!(security::identity(&dest.join(&part.relative_path),false)?,*part.stage_file_id.as_ref().unwrap());
        }
        let torn=dest.join(&intent.data_role.parts[1].relative_path);let pinned=security::identity(&torn,false)?;
        fs::write(&torn,b"torn synthetic fixture")?;
        let outcome=resume_large_streaming_recoverable(&source,&dest,&op,Some(&material),limits,Some((&binding,&repo,&codec)))?;
        let ExportOutcome::Committed(receipt)=outcome else{anyhow::bail!("qualified torn part recovery not committed")};
        assert_eq!(receipt.reused_data_parts,2);
        assert_eq!(receipt.retransmitted_data_parts,total_data_parts-2);
        assert_eq!(security::identity(&torn,false)?,pinned,"repair must preserve journal-owned inode");
        assert!(!op.join("staged").exists());
        let verified=verify_large_streaming_logical(&dest,"synthetic.bin",spec,Some(&material),&split,size,&expected,
            (receipt.sealed_manifest_v4.as_deref().context("missing fixture manifest")?,&codec),limits)?;
        assert_eq!(verified.logical_blake3,expected);assert_eq!(verified.logical_bytes,size);
        println!("actual NTFS zero-copy promotion/recovery fixture bytes={size} reused={} regenerated/retransmitted={} no residual stage",receipt.reused_data_parts,receipt.retransmitted_data_parts);
        Ok(())
    }
    #[test]
    fn managed_atomic_promotion_torn_crypt_member_actual()->Result<()>{actual_atomic_promoted_torn_recovery(32*1024*1024+17)}
    #[test]
    #[ignore="explicit production-size synthetic NTFS acceptance"]
    fn managed_atomic_promotion_torn_crypt_member_512m_actual()->Result<()>{actual_atomic_promoted_torn_recovery(512*1024*1024+17)}

    #[test]
    fn standalone_marker_uses_the_stream_digest_and_no_legacy_checksums() -> Result<()> {
        let split = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(None),
            threshold_bytes: 4096,
            part_bytes: 4096,
        });
        let limits = LargeScaleLimits::custom_bounded(
            4 * 1024 * 1024, 5 * 1024 * 1024, 4096, 1024 * 1024, 64, 1024 * 1024,
        )?;
        for size in [0, 1, 4096, 4097, 12345] {
            let temp = tempfile::tempdir()?;
            let data = vec![0x51u8; size];
            let mut slicer = StreamingPartSlicer::new(
                temp.path(), "data", "sample.bin".into(), size as u64, &split, limits,
            )?;
            slicer.standalone = true;
            for bytes in data.chunks(997) {
                slicer.write_all(bytes)?;
            }
            let (group, _) = slicer.finish()?;
            assert_eq!(group.wire_blake3, blake3::hash(&data).to_hex().as_str());
            assert!(group.wire_md5.is_empty() && group.wire_sha1.is_empty());
            for (part, bytes) in group.parts.iter().zip(data.chunks(4096)) {
                assert_eq!(part.blake3, blake3::hash(bytes).to_hex().as_str());
            }
            if size <= 4096 {
                assert_eq!(group.parts.len(), 1);
                assert_eq!(group.parts[0].blake3, group.wire_blake3);
                assert!(group.markers.is_empty());
            } else {
                let meta = chunk::RcloneMetadata::parse(&group.markers[0].raw_bytes)?;
                assert_eq!(meta.blake3, Some(group.wire_blake3));
                assert!(meta.md5.is_none() && meta.sha1.is_none());
            }
        }
        Ok(())
    }

    #[test]
    fn actual_foreign_openlist_multi_markers_select_sha256_only_with_trusted_b3()->Result<()>{
        let t=tempfile::tempdir()?;let parent=t.path().canonicalize()?;
        let root=parent.join("wire");let out=parent.join("out");fs::create_dir(&root)?;fs::create_dir(&out)?;
        let plain=vec![0x51u8;12345];let expected=blake3::hash(&plain).to_hex().to_string();
        let limits=LargeScaleLimits::custom_bounded(4*1024*1024,5*1024*1024,4096,1024*1024,64,1024*1024)?;
        // Independent values of the actual producer fixture bytes (Python
        // hashlib), not a runtime recalculation of unselected old digests.
        let hashes=WireHashes{md5:Some("b527f68150ff7ae0d97971a9137812da".into()),
            sha1:Some("cf6ebce8d0fc9484629291d8910825825a3f2901".into()),
            sha256:Some("e45f2a24df36601e30f2bfbf6df67d39de334c672f8a26e89fa0f156bb9a3475".into())};
        let plan=chunk::plan_openlist("foreign.bin",plain.len()as u64,4096,&chunk::OpenListFormat{prefix:"[openlist_chunk]".into(),suffix:".part".into(),large_only:true},hashes,limits.chunk_limits())?;
        for part in plan.parts(){let p=root.join(&part.path);fs::create_dir_all(p.parent().unwrap())?;fs::write(p,&plain[part.offset as usize..(part.offset+part.size)as usize])?;}
        for marker in plan.markers(){fs::write(root.join(&marker.path),&marker.bytes)?;}
        let mode=LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::openlist_default(".part",true),threshold_bytes:4096,part_bytes:4096});
        let discovered=discover_wire_plan_in_root(&root,"foreign.bin",&mode,Some(plain.len()as u64),false,limits)?;
        let reader=SequentialWireGroupReader::new(&root,discovered,false,false,&mode,true)?;
        let(_,selected)=reader.whole_wire.as_ref().context("selected external checksum absent")?;
        assert!(selected.md5.is_none()&&selected.sha1.is_none()&&selected.sha256.is_some());
        drop(reader);
        let discovered=discover_wire_plan_in_root(&root,"foreign.bin",&mode,Some(plain.len()as u64),false,limits)?;
        assert!(SequentialWireGroupReader::new(&root,discovered,false,true,&mode,true).is_err(),"native authenticated multi-marker contract must HOLD");
        assert!(import_large_streaming_logical(&root,"foreign.bin",&out.join("no-trusted-b3"),CombinedTransformSpec::raw(),None,&mode,Some(plain.len()as u64),None,None,limits).is_err());
        assert!(!out.join("no-trusted-b3").exists());
        let receipt=import_large_streaming_logical(&root,"foreign.bin",&out.join("positive"),CombinedTransformSpec::raw(),None,&mode,Some(plain.len()as u64),Some(&expected),None,limits)?;
        assert_eq!(receipt.logical_blake3,expected);assert_eq!(receipt.marker_count,3);assert_eq!(fs::read(&receipt.output_path)?,plain);
        for marker in plan.markers(){assert_eq!(fs::read(root.join(&marker.path))?,marker.bytes);}
        let sha=plan.markers().iter().find(|m|m.path.contains("hash_sha256_")).context("fixture SHA256 marker absent")?;
        let original=root.join(&sha.path);let changed=root.join(sha.path.replace("e45f2a24df36601e30f2bfbf6df67d39de334c672f8a26e89fa0f156bb9a3475",&"0".repeat(64)));
        fs::rename(&original,&changed)?;
        assert!(import_large_streaming_logical(&root,"foreign.bin",&out.join("wrong-selected"),CombinedTransformSpec::raw(),None,&mode,Some(plain.len()as u64),Some(&expected),None,limits).is_err());
        assert!(!out.join("wrong-selected").exists());assert!(changed.is_file());Ok(())
    }

    #[test]
    fn cloudsync_default_openlist_and_rclone_owned_parts_have_no_legacy_hashes()->Result<()>{
        use crate::large_file_chunk_policy::SplitFormatV2;
        let limits=LargeScaleLimits::custom_bounded(4*1024*1024,5*1024*1024,4096,1024*1024,64,1024*1024)?;
        let data=vec![0x51u8;12345];
        for format in [SplitFormatV2::OpenListFolder,SplitFormatV2::RcloneSimpleJson]{
            let temp=tempfile::tempdir()?;
            let split=LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::cloudsync_default(format),threshold_bytes:4096,part_bytes:4096});
            let mut slicer=StreamingPartSlicer::new(temp.path(),"data","sample.bin".into(),data.len() as u64,&split,limits)?;
            // Direct S3 writes its own authenticated manifest, not standalone
            // Rclone's optional extra wire BLAKE3 field.
            assert!(!slicer.standalone);
            for part in data.chunks(997){slicer.write_all(part)?;}
            let(group,_)=slicer.finish()?;
            assert_eq!(group.wire_blake3,blake3::hash(&data).to_hex().as_str());
            assert!(group.wire_md5.is_empty()&&group.wire_sha1.is_empty());
            assert_eq!(group.parts.len(),4);
            for(part,bytes)in group.parts.iter().zip(data.chunks(4096)){assert_eq!(part.blake3,blake3::hash(bytes).to_hex().as_str());}
            match format{
                SplitFormatV2::OpenListFolder=>assert!(group.markers.is_empty(),"default OpenList must not compute/publish auxiliary hash markers"),
                SplitFormatV2::RcloneSimpleJson=>{
                    assert_eq!(group.markers.len(),1);
                    let meta=chunk::RcloneMetadata::parse(&group.markers[0].raw_bytes)?;
                    assert!(meta.md5.is_none()&&meta.sha1.is_none()&&meta.blake3.is_none());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn explicit_external_checksum_compatibility_emits_only_selected_one_and_holds_legacy_writes()->Result<()>{
        use crate::large_file_chunk_policy::{SplitFormatV2 as F,ExternalHashCompatibility as C};
        let limits=LargeScaleLimits::custom_bounded(4*1024*1024,5*1024*1024,4096,1024*1024,64,1024*1024)?;
        let data=vec![0x51u8;12345];
        // Independent known digest constants for the exact synthetic bytes.
        let md5="b527f68150ff7ae0d97971a9137812da";
        let sha1="cf6ebce8d0fc9484629291d8910825825a3f2901";
        let sha256="e45f2a24df36601e30f2bfbf6df67d39de334c672f8a26e89fa0f156bb9a3475";
        for mode in [C::RcloneMd5OpenListSha256,C::RcloneSha1OpenListSha256]{
            for format in [F::RcloneSimpleJson,F::OpenListFolder]{
                let temp=tempfile::tempdir()?;
                let split=LargeSplitMode::Explicit(LargeSplitConfig{format:ExternalChunkFormat::for_cloudsync(format,mode),threshold_bytes:4096,part_bytes:4096});
                let mut slicer=StreamingPartSlicer::new(temp.path(),"data","sample.bin".into(),data.len() as u64,&split,limits)?;
                for part in data.chunks(997){slicer.write_all(part)?;}
                let(group,_)=slicer.finish()?;
                assert_eq!(group.wire_blake3,blake3::hash(&data).to_hex().as_str());assert_eq!(group.parts.len(),4);
                assert_eq!(group.markers.len(),1);
                match format{
                    F::RcloneSimpleJson=>{
                        let meta=chunk::RcloneMetadata::parse(&group.markers[0].raw_bytes)?;
                        assert!(meta.blake3.is_none());
                        match mode{
                            C::RcloneMd5OpenListSha256=>{assert_eq!(meta.md5.as_deref(),Some(md5));assert!(meta.sha1.is_none());assert_eq!(group.wire_md5,md5);assert!(group.wire_sha1.is_empty());},
                            C::RcloneSha1OpenListSha256=>{assert_eq!(meta.sha1.as_deref(),Some(sha1));assert!(meta.md5.is_none());assert_eq!(group.wire_sha1,sha1);assert!(group.wire_md5.is_empty());},
                            C::Off=>unreachable!(),
                        }
                    }
                    F::OpenListFolder=>{
                        assert!(group.wire_md5.is_empty()&&group.wire_sha1.is_empty());
                        assert_eq!(group.markers[0].relative_path,format!("[openlist_chunk]sample.bin/hash_sha256_{sha256}.part"));
                        assert_eq!(group.markers[0].raw_bytes,&[0]);
                    }
                }
            }
        }
        // Old serialized explicit all-three plan must remain readable as
        // evidence, but may not generate a new triple hash stream.
        let legacy:ExternalChunkFormat=serde_json::from_value(serde_json::json!({"kind":"open_list_folder","prefix":"[openlist_chunk]","suffix":".part","store_hashes":true}))?;
        let temp=tempfile::tempdir()?;
        let split=LargeSplitMode::Explicit(LargeSplitConfig{format:legacy,threshold_bytes:4096,part_bytes:4096});
        assert!(StreamingPartSlicer::new(temp.path(),"data","sample.bin".into(),data.len() as u64,&split,limits).is_err());
        assert_eq!(fs::read_dir(temp.path())?.count(),0);
        Ok(())
    }

    #[test]
    fn split_compression_levels_follow_algorithm_and_identify_resume_state() {
        let spec = |mode, level| CombinedTransformSpec::combined(mode, level, false, None);
        for level in [1, 9, 10, 21, 22] {
            assert!(spec(CompressModeV2::Zstd, level).validate().is_ok());
            assert_eq!(spec(CompressModeV2::Gzip, level).validate().is_ok(), level <= 9);
        }
        for level in [0, 23, u32::MAX] {
            assert!(spec(CompressModeV2::Zstd, level).validate().is_err());
        }
        assert_ne!(spec(CompressModeV2::Zstd, 21).fingerprint(None),
                   spec(CompressModeV2::Zstd, 22).fingerprint(None));
    }

    #[test]
    fn streaming_v4_resident_source_flags_exclude_offline_and_recall() {
        assert!(v4_resident_attributes(0x80));
        assert!(v4_resident_attributes(0x20));
        for flag in [0x400, 0x1000, 0x40000, 0x400000] {
            assert!(!v4_resident_attributes(flag));
            assert!(!v4_resident_attributes(flag | 0x20));
        }
    }

    #[test]
    fn openlist_native_crypt_chunk_without_hash_markers_requires_trusted_ciphertext_length_and_rejects_missing_tail() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("src");
        let dst_dir = dir.path().join("dst");
        let jrn_dir = dir.path().join("jrn");
        let out_dir = dir.path().join("out");
        fs::create_dir_all(&src_dir).unwrap();
        fs::create_dir_all(&dst_dir).unwrap();
        fs::create_dir_all(&jrn_dir).unwrap();
        fs::create_dir_all(&out_dir).unwrap();
        let src_dir = src_dir.canonicalize().unwrap();
        let dst_dir = dst_dir.canonicalize().unwrap();
        let jrn_dir = jrn_dir.canonicalize().unwrap();
        let out_dir = out_dir.canonicalize().unwrap();

        // Choose logical size 65_536 + 12_345 = 77_881 B so RcloneCrypt ciphertext is:
        //   32 B header + (16 + 65_536) B block 0 + (16 + 12_345) B block 1 = 77_945 B.
        // Choose part_bytes = 16_396 B so parts 0..=3 sum to EXACTLY 65_584 B = 32 + 65_552 B
        // (a complete 1-block Poly1305-valid RcloneCrypt stream!) and tail part 4.jpg is 12_361 B.
        let logical_bytes: u64 = 65_536 + 12_345;
        let expected_ciphertext_bytes = RcloneCrypt::encrypted_size(logical_bytes);
        assert_eq!(expected_ciphertext_bytes, 77_945);
        assert_eq!(
            RcloneCrypt::plaintext_size(expected_ciphertext_bytes).unwrap(),
            logical_bytes
        );

        let part_bytes: u64 = 16_396;
        assert_eq!(part_bytes * 4, 32 + (16 + 65_536));

        let src_path = src_dir.join("native-openlist-sample.dat");
        let mut plain = vec![0u8; logical_bytes as usize];
        DeterministicMod251Stream::new(logical_bytes)
            .read_exact(&mut plain)
            .unwrap();
        fs::write(&src_path, &plain).unwrap();
        let expected_b3 = blake3::hash(&plain).to_hex().to_string();

        let pw = "p5-openlist-missing-tail-pw";
        let salt = "p5-openlist-missing-tail-salt";
        let crypt = RcloneCrypt::new_with_internal_digest_key(pw, Some(salt)).unwrap();
        let km = ContentKeyMaterial::new(1,&crypt).unwrap();
        let spec = CombinedTransformSpec::crypt_only(1);
        let split_ol = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::openlist_default(".jpg", true),
            threshold_bytes: part_bytes,
            part_bytes,
        });
        let limits = LargeScaleLimits::custom_bounded(
            4 * 1024 * 1024,
            5 * 1024 * 1024,
            part_bytes,
            1024 * 1024,
            64,
            1024 * 1024,
        )
        .unwrap();
        let binding = Binding::new("managed-local", "p5-ol-tail", "p5-ol-root").unwrap();
        let repo_id = "b".repeat(64);
        let codec = LargeChunkManifestCodecV4::new(
            "p5-ol-tail-manifest-secret",
            &PublicParameters {
                scheme: 1,
                key_version: 1,
                salt: [0x24; 32],
            },
            &binding,
            &repo_id,
        )
        .unwrap();

        let exported = match export_large_streaming_recoverable(
            &src_path,
            "native-openlist-sample.dat",
            &dst_dir,
            &jrn_dir,
            spec,
            Some(&km),
            &split_ol,
            limits,
            Some((&binding, &repo_id, &codec)),
            FaultInjection::None,
        )
        .unwrap()
        {
            ExportOutcome::Committed(r) => r,
            other => panic!("expected committed export, got {other:?}"),
        };
        assert_eq!(exported.data_group.wire_bytes, expected_ciphertext_bytes);
        assert_eq!(
            exported.data_group.outcome,
            WireSplitOutcome::Split { data_parts: 5 }
        );
        let sealed_v4 = exported
            .sealed_manifest_v4
            .as_ref()
            .expect("sealed V4 manifest");

        // Strip all `hash_*` marker files to replicate real OpenList `Crypt.Put -> Chunk.Put`
        // (N ciphertext parts, 0 hash markers).
        let folder = dst_dir.join("[openlist_chunk]native-openlist-sample.dat.bin");
        let mut removed_markers = 0usize;
        for entry in fs::read_dir(&folder).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if name.starts_with("hash_") {
                fs::remove_file(entry.path()).unwrap();
                removed_markers += 1;
            }
        }
        assert!(removed_markers > 0, "export should have emitted hash markers before stripping");
        let remaining_entries: Vec<String> = fs::read_dir(&folder)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(remaining_entries.len(), 5);
        assert!(remaining_entries.iter().all(|n| !n.starts_with("hash_")));

        // Prove that dropping tail part `4.jpg` leaves a 65_584-byte ciphertext stream (`0.jpg..3.jpg`)
        // that decrypts cleanly under Poly1305 with ZERO cryptographic error!
        let mut truncated_cipher = Vec::with_capacity((part_bytes * 4) as usize);
        for i in 0..4 {
            truncated_cipher.extend_from_slice(&fs::read(folder.join(format!("{i}.jpg"))).unwrap());
        }
        assert_eq!(truncated_cipher.len() as u64, 65_584);
        let mut dec_truncated = Vec::new();
        crypt
            .decrypt_stream(io::Cursor::new(&truncated_cipher))
            .unwrap()
            .read_to_end(&mut dec_truncated)
            .unwrap();
        assert_eq!(
            dec_truncated.len(),
            65_536,
            "without an independent trusted ciphertext length, RcloneCrypt Poly1305 alone accepts the truncated 4-part stream"
        );
        assert_eq!(&dec_truncated[..], &plain[..65_536]);

        let assert_out_clean = |out_name: &str| {
            assert!(!out_dir.join(out_name).exists());
            let leftovers: Vec<_> = fs::read_dir(&out_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .filter(|n| n.starts_with(".cs-p5-unclaimed-"))
                .collect();
            assert!(
                leftovers.is_empty(),
                "failed import left unclaimed temp files: {leftovers:?}"
            );
        };

        // 1. Complete 5-part 0-hash-marker OpenList group WITHOUT independent trusted ciphertext length
        //    must FAIL CLOSED (never infer total ciphertext length from visible parts).
        let err_inferred = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("inferred-complete.dat"),
            spec,
            Some(&km),
            &split_ol,
            None,
            None,
            None,
            limits,
        )
        .unwrap_err();
        assert!(
            err_inferred
                .to_string()
                .contains("requires either expected_wire_bytes or at least one hash marker"),
            "unexpected error for inferred-only OpenList import: {err_inferred:#}"
        );
        assert_out_clean("inferred-complete.dat");

        // Verify lower-level chunk parser explicitly marks 0-marker layout without expected_size as InferredOnly.
        let ol_fmt = chunk::OpenListFormat {
            prefix: "[openlist_chunk]".into(),
            suffix: ".jpg".into(),
            large_only: true,
        };
        let all_members: Vec<chunk::Member> = (0..5)
            .map(|i| {
                let rel = format!("[openlist_chunk]native-openlist-sample.dat.bin/{i}.jpg");
                let sz = fs::metadata(dst_dir.join(&rel)).unwrap().len();
                chunk::Member {
                    path: rel,
                    size: sz,
                    is_file: true,
                }
            })
            .collect();
        let inferred_plan = chunk::read_openlist(
            "native-openlist-sample.dat.bin",
            part_bytes,
            &ol_fmt,
            &all_members,
            None,
            limits.chunk_limits(),
        )
        .unwrap();
        assert_eq!(inferred_plan.extent(), chunk::Extent::InferredOnly);
        assert_eq!(inferred_plan.hashes(), &WireHashes::default());

        // 2. Control positive case: all 5 parts present + independent trusted ciphertext length
        //    (derived via RcloneCrypt::plaintext_size(expected_ciphertext_bytes) AND via V4 manifest).
        let trusted_logical_from_ciphertext =
            RcloneCrypt::plaintext_size(expected_ciphertext_bytes).unwrap();
        let ok_via_len = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("ok-via-trusted-len.dat"),
            spec,
            Some(&km),
            &split_ol,
            Some(trusted_logical_from_ciphertext),
            Some(&expected_b3),
            None,
            limits,
        )
        .unwrap();
        assert_eq!(ok_via_len.data_parts_count, 5);
        assert_eq!(ok_via_len.marker_count, 0);
        assert_eq!(ok_via_len.data_wire_bytes, expected_ciphertext_bytes);
        assert_eq!(ok_via_len.logical_blake3, expected_b3);
        fs::remove_file(&ok_via_len.output_path).unwrap();

        // A foreign marker-free representation can be read with its own
        // independent trusted length (above). It is NOT the original signed
        // native member inventory that explicitly included a marker.
        let stripped_signed = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("stripped-signed-v4.dat"),
            spec,
            Some(&km),
            &split_ol,
            None,
            None,
            Some((sealed_v4, &codec)),
            limits,
        ).unwrap_err();
        assert!(stripped_signed.to_string().contains("actual V4 part or marker differs from authenticated manifest"));
        assert_out_clean("stripped-signed-v4.dat");

        // Separately export a genuine default-native marker-free object with
        // its own authentic exact V4 manifest. Do not re-sign the mutated
        // original object or claim its old markerful manifest describes it.
        let native_dst=dir.path().join("native-owned");let native_journal=dir.path().join("native-journal");
        fs::create_dir(&native_dst).unwrap();fs::create_dir(&native_journal).unwrap();
        let native_dst=native_dst.canonicalize().unwrap();let native_journal=native_journal.canonicalize().unwrap();
        let split_native=LargeSplitMode::Explicit(LargeSplitConfig{
            format:ExternalChunkFormat::openlist_default(".jpg",false),
            threshold_bytes:part_bytes,part_bytes});
        let native=match export_large_streaming_recoverable(
            &src_path,"native-openlist-sample.dat",&native_dst,&native_journal,
            spec,Some(&km),&split_native,limits,Some((&binding,&repo_id,&codec)),FaultInjection::None
        ).unwrap(){ExportOutcome::Committed(r)=>r,other=>panic!("expected native marker-free committed V4, got {other:?}")};
        assert_eq!(native.data_group.members.iter().filter(|m|m.role==PhysicalMemberRole::CommitMarker).count(),0);
        let native_sealed=native.sealed_manifest_v4.as_deref().expect("native marker-free sealed V4");
        let ok_via_v4=import_large_streaming_logical(
            &native_dst,"native-openlist-sample.dat",&out_dir.join("ok-via-v4.dat"),
            spec,Some(&km),&split_native,None,None,Some((native_sealed,&codec)),limits
        ).unwrap();
        assert_eq!(ok_via_v4.data_parts_count,5);assert_eq!(ok_via_v4.marker_count,0);
        assert_eq!(ok_via_v4.data_wire_bytes,expected_ciphertext_bytes);assert_eq!(ok_via_v4.logical_blake3,expected_b3);
        fs::remove_file(&ok_via_v4.output_path).unwrap();

        // 3. Missing tail part (`4.jpg` removed): remaining `0.jpg..3.jpg` form a valid 65_584 B
        //    RcloneCrypt stream with 0 hash markers.
        let tail_part = folder.join("4.jpg");
        let tail_backup = dir.path().join("4.jpg.bak");
        fs::rename(&tail_part, &tail_backup).unwrap();

        // 3a. Missing tail WITHOUT trusted ciphertext length -> fail-closed refusal.
        let err_tail_no_len = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("missing-tail-no-len.dat"),
            spec,
            Some(&km),
            &split_ol,
            None,
            None,
            None,
            limits,
        )
        .unwrap_err();
        assert!(
            err_tail_no_len
                .to_string()
                .contains("requires either expected_wire_bytes or at least one hash marker"),
            "unexpected error for missing tail without length: {err_tail_no_len:#}"
        );
        assert_out_clean("missing-tail-no-len.dat");

        // 3b. Missing tail WITH independent trusted ciphertext length -> fail-closed refusal.
        let err_tail_with_len = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("missing-tail-with-len.dat"),
            spec,
            Some(&km),
            &split_ol,
            Some(trusted_logical_from_ciphertext),
            None,
            None,
            limits,
        )
        .unwrap_err();
        assert!(
            err_tail_with_len
                .to_string()
                .contains("OpenList extent differs"),
            "unexpected error for missing tail with trusted length: {err_tail_with_len:#}"
        );
        assert_out_clean("missing-tail-with-len.dat");

        // 3c. Missing tail WITH V4 manifest (independent trusted wire_bytes) -> fail-closed refusal.
        let err_tail_with_v4 = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("missing-tail-with-v4.dat"),
            spec,
            Some(&km),
            &split_ol,
            None,
            None,
            Some((sealed_v4, &codec)),
            limits,
        )
        .unwrap_err();
        assert!(
            err_tail_with_v4
                .to_string()
                .contains("OpenList extent differs"),
            "unexpected error for missing tail with V4 manifest: {err_tail_with_v4:#}"
        );
        assert_out_clean("missing-tail-with-v4.dat");

        // Restore tail part `4.jpg` for mismatch & partial-tail truncation checks.
        fs::rename(&tail_backup, &tail_part).unwrap();

        // 4. Visible part sum disagrees with independent trusted ciphertext length (both higher & lower).
        for mismatched_ciphertext in [expected_ciphertext_bytes + 64, expected_ciphertext_bytes - 64]
        {
            let mismatched_logical = RcloneCrypt::plaintext_size(mismatched_ciphertext).unwrap();
            let err_mismatch = import_large_streaming_logical(
                &dst_dir,
                "native-openlist-sample.dat",
                &out_dir.join("mismatched-len.dat"),
                spec,
                Some(&km),
                &split_ol,
                Some(mismatched_logical),
                None,
                None,
                limits,
            )
            .unwrap_err();
            assert!(
                err_mismatch.to_string().contains("OpenList extent differs"),
                "unexpected error for mismatched ciphertext length {mismatched_ciphertext}: {err_mismatch:#}"
            );
            assert_out_clean("mismatched-len.dat");
        }

        // 5. Tail part truncated by 1 byte -> fail-closed refusal against trusted ciphertext length.
        let mut tail_bytes = fs::read(&tail_part).unwrap();
        tail_bytes.pop();
        fs::write(&tail_part, &tail_bytes).unwrap();
        let err_short_tail = import_large_streaming_logical(
            &dst_dir,
            "native-openlist-sample.dat",
            &out_dir.join("short-tail.dat"),
            spec,
            Some(&km),
            &split_ol,
            Some(trusted_logical_from_ciphertext),
            None,
            None,
            limits,
        )
        .unwrap_err();
        assert!(
            err_short_tail
                .to_string()
                .contains("OpenList extent differs"),
            "unexpected error for 1-byte truncated tail: {err_short_tail:#}"
        );
        assert_out_clean("short-tail.dat");
    }

    struct FixtureStagedZstdPair {
        source_path: PathBuf,
        source_id: String,
        source_bytes: u64,
        source_b3: String,
        leaf_path: PathBuf,
        primary_name: String,
        primary_bytes: u64,
        primary_b3: String,
        primary_parts: u32,
        sidecar_name: String,
        sidecar_bytes: u64,
        sidecar_b3: String,
        metadata: Vec<u8>,
    }
    impl StagedZstdPair for FixtureStagedZstdPair {
        fn verify(&self) -> Result<()> {
            ensure!(self.leaf_path.is_file() && fs::metadata(&self.leaf_path)?.len() == self.primary_bytes);
            Ok(())
        }
        fn verify_source(&self, path: &Path, id: &str, bytes: u64, hash: &str) -> Result<()> {
            ensure!(
                path == self.source_path
                    && id == self.source_id
                    && bytes == self.source_bytes
                    && hash == self.source_b3
            );
            Ok(())
        }
        fn reader(&self) -> Result<File> {
            Ok(File::open(&self.leaf_path)?)
        }
        fn metadata(&self) -> &[u8] {
            &self.metadata
        }
        fn primary(&self) -> StagedWire<'_> {
            StagedWire {
                name: &self.primary_name,
                bytes: self.primary_bytes,
                blake3: &self.primary_b3,
            }
        }
        fn sidecar(&self) -> StagedWire<'_> {
            StagedWire {
                name: &self.sidecar_name,
                bytes: self.sidecar_bytes,
                blake3: &self.sidecar_b3,
            }
        }
        fn primary_parts(&self) -> u32 {
            self.primary_parts
        }
    }

    fn run_remote_split_v4_from_zstd_stage_fixture(logical_mib: u64, part_mib: u64) -> Result<()> {
        let work = tempfile::tempdir()?;
        let base = work.path().canonicalize()?;
        let src_dir = base.join("src");
        let leaf_dir = base.join("leaf");
        fs::create_dir(&src_dir)?;
        fs::create_dir(&leaf_dir)?;
        let logical_name = "payload-zstd.bin";
        let source_path = src_dir.join(logical_name);
        let logical_bytes = logical_mib * 1024 * 1024;
        // Hybrid compressible + pseudorandom input so Zstd compresses well yet
        // stays large enough to produce multiple bounded split parts.
        let mut out = File::create(&source_path)?;
        let mut hasher = blake3::Hasher::new();
        let mut xof = blake3::Hasher::new()
            .update(b"out22-zstd-split-hybrid")
            .finalize_xof();
        let mut block = vec![0u8; 1024 * 1024];
        for i in 0..logical_mib {
            let half = block.len() / 2;
            block[..half].fill((i as u8).wrapping_mul(31));
            xof.fill(&mut block[half..]);
            out.write_all(&block)?;
            hasher.update(&block);
        }
        out.sync_all()?;
        drop(out);
        let source_b3 = hasher.finalize().to_hex().to_string();
        let source_id = security::identity(&source_path, false)?;
        let expected = ExpectedLogical {
            len: logical_bytes,
            blake3: *blake3::Hash::from_hex(&source_b3)?.as_bytes(),
        };
        let bounds = DecodeStageLimits {
            max_plain: 2 * 1024 * 1024 * 1024,
            max_stored: 2 * 1024 * 1024 * 1024,
            max_metadata: 8 * 1024 * 1024,
        };
        let mut src_reader = File::open(&source_path)?;
        let pair = transform::encode_rclone_pair_large_to_private_stage(
            logical_name,
            &mut src_reader,
            expected,
            CompressModeV2::Zstd,
            6,
            bounds,
            &leaf_dir,
        )?;
        assert_eq!(pair.metadata_struct.mode, RCLONE_COMPRESS_MODE_ZSTD);
        let part_bytes = part_mib * 1024 * 1024;
        assert!(pair.data_len > part_bytes, "compressed wire must span >= 2 parts");
        let primary_parts: u32 = (1 + (pair.data_len - 1) / part_bytes).try_into()?;
        assert!(primary_parts >= 2);
        let stage = FixtureStagedZstdPair {
            source_path: source_path.clone(),
            source_id: source_id.clone(),
            source_bytes: logical_bytes,
            source_b3: source_b3.clone(),
            leaf_path: pair.data_path().to_path_buf(),
            primary_name: pair.data_name.clone(),
            primary_bytes: pair.data_len,
            primary_b3: blake3::Hash::from_bytes(pair.data_blake3).to_hex().to_string(),
            primary_parts,
            sidecar_name: pair.metadata_name.clone(),
            sidecar_bytes: pair.metadata.len() as u64,
            sidecar_b3: blake3::hash(&pair.metadata).to_hex().to_string(),
            metadata: pair.metadata.clone(),
        };
        let split_mode = LargeSplitMode::Explicit(LargeSplitConfig {
            format: ExternalChunkFormat::rclone_default(None),
            threshold_bytes: part_bytes,
            part_bytes,
        });
        let binding = Binding::new("s3", "out22-zstd-remote-split", "private-fixture")
            .map_err(|_| anyhow::anyhow!("fixture binding"))?;
        let repo = "b".repeat(64);
        let params = PublicParameters::generate(1)?;
        let codec = LargeChunkManifestCodecV4::new("out22-zstd-split-key", &params, &binding, &repo)?;
        let limits = LargeScaleLimits::standard_large();

        let prepared = prepare_remote_split_v4_from_zstd_stage(
            &source_path,
            logical_name,
            &split_mode,
            limits,
            (&binding, &repo, &codec),
            &stage,
        )?;
        let manifest = prepared.manifest();
        assert_eq!(manifest.logical_bytes, logical_bytes);
        assert_eq!(manifest.logical_blake3, source_b3);
        assert_eq!(manifest.actual_compress_mode, Some(RCLONE_COMPRESS_MODE_ZSTD));
        assert!(manifest.data_group.members.iter().all(|m| m.win32_file_id.is_empty()));
        assert!(manifest.sidecar_group.as_ref().unwrap().members.iter().all(|m| m.win32_file_id.is_empty()));

        // Replay bounded members directly from the sealed LEAF with ZERO downstream
        // part files written to disk, and independently verify reassembled wire BLAKE3.
        let mut replay = prepared.start_with_data_reader(Box::new(stage.reader()?))?;
        let mut wire_hasher = blake3::Hasher::new();
        let mut wire_replayed = 0u64;
        let mut saw_marker = false;
        let mut saw_sidecar = false;
        let mut all_members: Vec<&PhysicalMemberRecord> = manifest.data_group.members.iter().collect();
        if let Some(sc) = &manifest.sidecar_group {
            all_members.extend(sc.members.iter());
        }
        for member in all_members {
            let body = replay.read_member(member, part_bytes.max(1024 * 1024))?;
            assert_eq!(body.len() as u64, member.bytes);
            let bytes = body.to_bytes();
            match member.role {
                PhysicalMemberRole::DataChunk => {
                    wire_hasher.update(&bytes);
                    wire_replayed += bytes.len() as u64;
                }
                PhysicalMemberRole::CommitMarker => {
                    saw_marker = true;
                }
                PhysicalMemberRole::SidecarPlain => {
                    assert_eq!(bytes.as_ref(), stage.metadata.as_slice());
                    saw_sidecar = true;
                }
                other => bail!("unexpected member role: {other:?}"),
            }
        }
        replay.finish()?;
        assert!(saw_marker && saw_sidecar);
        assert_eq!(wire_replayed, stage.primary_bytes);
        assert_eq!(wire_hasher.finalize().to_hex().as_str(), stage.primary_b3);

        // Stage census: ONLY 1 source file and 1 sealed LEAF exist; 0 downstream part files!
        assert_eq!(fs::read_dir(&src_dir)?.count(), 1);
        assert_eq!(fs::read_dir(&leaf_dir)?.count(), 1);
        assert_eq!(fs::read_dir(&base)?.count(), 2);
        eprintln!(
            "zstd remote split no-spool logical={logical_bytes} wire={} parts={primary_parts} b3={source_b3} extra_part_files=0",
            stage.primary_bytes
        );
        Ok(())
    }

    #[test]
    fn remote_split_v4_from_zstd_stage_streams_bounded_members_without_part_files() -> Result<()> {
        run_remote_split_v4_from_zstd_stage_fixture(24, 4)
    }

    #[test]
    #[ignore = "explicit owned 512 MiB remote Split V4 Zstd no-spool profile"]
    fn remote_split_v4_from_zstd_stage_512_mib_no_downstream_part_spool() -> Result<()> {
        run_remote_split_v4_from_zstd_stage_fixture(512, 16)
    }
}
