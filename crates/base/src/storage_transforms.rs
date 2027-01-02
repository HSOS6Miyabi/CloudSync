//! Shared dynamic transparent preprocessor helper across all storage drivers
//! (WPS 365, OneDrive, Google Drive, Direct WebDAV/S3/FTP/FTPS/SFTP, Serve).
//!
//! Uses `cloudsync_transfer_io::file` (IOCP overlapped I/O on Windows) and never
//! locks an existing workspace against switching compression/encryption rules.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wps365_sdk::transform::{CompressModeV2, TransformEffectiveV2, TransformPolicyV2};

pub(crate) const POLICY_RELOAD_FILE: &str = "policy.reload";
pub(crate) const RECONCILE_QUEUE_FILE: &str = "preprocessor-reconcile.json";
pub const FILE_REUPLOAD_DEBOUNCE_SECS: u64 = 30;
const KEY_PURPOSE_PREFIX: &str = "CloudSync.ContentKey.v1|";
const TAGGED_KEY_PREFIX: &str = "CLOUDSYNC_UI_STORAGE_C5A1D0A1";

/// Resolve a storage credential referenced by env-var name. Checks the process
/// environment first, then on Windows reads the DPAPI-protected entry written
/// by CloudSyncDesktop into `HKCU\Software\CloudSync\Desktop` (or the active
/// profile subkey) so running daemons can hot-reload newly saved encryption keys
/// without restarting or mutating process-wide environment variables.
pub fn resolve_storage_secret(
    storage_path: Option<&Path>,
    backend: &str,
    credentials: &BTreeMap<String, String>,
    cred_key: &str,
    env_name: &str,
) -> Result<Option<String>> {
    if let Ok(value) = std::env::var(env_name) {
        if !value.is_empty() {
            return Ok(Some(value));
        }
    }
    crate::platform::managed_desktop_secret(env_name,|profile,label|
        desktop_secret_label_matches(storage_path,backend,credentials,cred_key,env_name,profile,label))
}

/// Existing desktop protection-purpose binding is a shared authorization
/// rule, not part of the Windows credential retrieval effect.
fn desktop_secret_label_matches(storage_path:Option<&Path>,backend:&str,
    credentials:&BTreeMap<String,String>,cred_key:&str,env_name:&str,profile:&str,label:Option<&str>)->bool {
    fn lexically_normal_win(p: &Path) -> String {
        let mut s = p.to_string_lossy().replace('/', "\\");
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        s
    }
    let scoped=backend=="wps"&&matches!(cred_key,"transform_crypt_password"|"transform_crypt_password2")&&
        env_name.starts_with(TAGGED_KEY_PREFIX);
    if scoped {
        let Some(storage)=storage_path else{return false};
        let Some(primary_ref)=credentials.get("transform_crypt_password") else{return false};
        let secondary_ref=credentials.get("transform_crypt_password2").map(String::as_str).unwrap_or("");
        let expected=format!("{KEY_PURPOSE_PREFIX}{profile}|{}|{primary_ref}|{secondary_ref}|{cred_key}",
            lexically_normal_win(storage));
        label.is_some_and(|l|l.eq_ignore_ascii_case(&expected))
    }else{
        !label.is_some_and(|l|l.starts_with(KEY_PURPOSE_PREFIX))
    }
}


mod decode_writer;
pub use decode_writer::{DecodeWriter,LogicalDownloadWriter};

#[derive(Clone)]
pub struct WorkspaceTransforms {
    policy: TransformPolicyV2,
}

impl WorkspaceTransforms {
    /// Load a workspace transform policy from storage `options` and `credentials`.
    /// Returns `Ok(None)` when no transform option and no crypt key are configured.
    pub fn from_config(
        options: &BTreeMap<String, String>,
        credentials: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        Self::from_config_with_context(None, "", options, credentials)
    }

    pub fn from_config_with_context(
        storage_path: Option<&Path>,
        backend: &str,
        options: &BTreeMap<String, String>,
        credentials: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        let has_any_setting = options.keys().any(|k| {
            matches!(
                k.as_str(),
                "transform_encrypt"
                    | "transform_compress"
                    | "transform_compress_level"
                    | "transform_rules"
                    | "transform_write_levels"
                    | "transform_crypt_password"
                    | "transform_crypt_password2"
            )
        }) || credentials.keys().any(|k| {
            matches!(k.as_str(), "transform_crypt_password" | "transform_crypt_password2")
        });
        if !has_any_setting {
            return Ok(None);
        }
        let policy = TransformPolicyV2::from_sources_with_resolver_internal(
            |k| options.get(k).cloned(),
            |k| credentials.get(k).cloned(),
            |cred_key, env_name| resolve_storage_secret(storage_path, backend, credentials, cred_key, env_name),
        )
        .context("load workspace transform policy")?;
        if !policy.any_active() && !policy.has_crypt_key() {
            return Ok(None);
        }
        Ok(Some(Self { policy }))
    }

    pub fn policy(&self) -> &TransformPolicyV2 {
        &self.policy
    }

    pub(crate) fn any_active(&self) -> bool {
        self.policy.any_active()
    }

    pub fn crypt_key_fingerprint(&self) -> Option<String> {
        self.policy.crypt_key_fingerprint()
    }

    /// Keyed identity of the derived content key, for durable records. Unlike
    /// `crypt_key_fingerprint`, testing a guessed password against it costs the
    /// full key derivation, as it does against a stored file.
    pub fn crypt_key_identity(&self) -> Result<Option<blake3::Hash>> {
        self.policy.crypt_key_identity_v2()
    }

    /// Whether the key authenticates the first cipher block in `wire`, which
    /// holds the header and that whole block. `None` when the bytes fit every
    /// key: not encrypted, or an empty file.
    pub fn opens_crypt_prefix(&self, wire: &[u8]) -> Result<Option<bool>> {
        if !is_rclone_crypt_magic(wire) || wire.len() == wps365_sdk::transform::CRYPT_HEADER_SIZE {
            return Ok(None);
        }
        let codec = TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Off }.codec_tag();
        let crypt = self.policy.transform_for_codec(codec)?.context("encryption decoder missing")?;
        Ok(Some(crypt.decode_reader(wire, std::io::sink()).is_ok()))
    }

    /// Application-only reload comparison. This compares actual derived keys,
    /// not fast password digests or a new persisted fingerprint schema. No key
    /// digest is needed for unencrypted baselines. The prior missing-key
    /// recovery case retains its existing behavior.
    pub fn permits_existing_encrypted_reload(prior:Option<&Self>,next:Option<&Self>)->Result<bool>{
        let previous=prior.map(|t| t.policy.crypt_key_identity_v2()).transpose()?.flatten();
        let Some(previous)=previous else{return Ok(true)};
        let proposed=next.map(|t| t.policy.crypt_key_identity_v2()).transpose()?.flatten();
        Ok(proposed==Some(previous))
    }

    pub fn codec_tag_for_path(&self, relative_path: &str) -> Result<&'static str> {
        let mut eff = self.policy.resolve(relative_path)?;
        if wps365_sdk::transform::is_high_entropy_extension(relative_path) {
            eff.compress = CompressModeV2::Off;
        }
        Ok(eff.codec_tag())
    }

    pub fn active_for_path(&self, relative_path: &str) -> Result<bool> {
        let mut eff = self.policy.resolve(relative_path)?;
        if wps365_sdk::transform::is_high_entropy_extension(relative_path) {
            eff.compress = CompressModeV2::Off;
        }
        Ok(eff.active())
    }

    /// Metadata-only stable write recipe for retained acknowledged sources.
    /// Never serializes a password or transforms payload data. A selected
    /// encryption key uses the existing canonical key fingerprint, and the
    /// actual per-path encoder contributes its resolved compression level.
    #[doc(hidden)]
    pub fn held_source_recipe_stamp(&self,relative_path:&str)->Result<String>{
        self.held_source_recipe_stamp_legacy_v1(relative_path)
    }
    /// Explicit compatibility reader for an existing known v1 durable mount
    /// recipe. Never use for new mounted writes.
    #[doc(hidden)]
    pub fn held_source_recipe_stamp_legacy_v1(&self,relative_path:&str)->Result<String>{
        let codec=self.codec_tag_for_path(relative_path)?;
        let encoder=self.policy.transform_for_path(relative_path)?;
        let level=if codec.contains("zstd")||codec.contains("gzip"){
            encoder.context("active compression encoder absent")?.config().gzip_level
        }else{0};
        let key=if codec.contains("crypt"){Some(self.crypt_key_fingerprint().context("active encryption key fingerprint absent")?)}else{None};
        Ok(blake3::hash(&serde_json::to_vec(&("cloudsync-held-source-recipe-v1",codec,level,key))?).to_hex().to_string())
    }

    /// One metadata digest for a new owned mounted-source recipe. Crypt uses
    /// a separate already-derived keyed domain, not a password fingerprint
    /// nested inside an unkeyed digest. No payload hash, extra KDF or staging.
    #[doc(hidden)]
    pub fn mounted_source_recipe_v2(policy:Option<&Self>,logical:&str,stored:&str)->Result<String>{
        let (codec,level)=match policy{
            Some(t)=>{
                let codec=t.codec_tag_for_path(logical)?;
                let level=if codec.contains("zstd")||codec.contains("gzip"){
                    t.policy.transform_for_path(logical)?.context("active compression encoder absent")?.config().gzip_level
                }else{0};
                (codec,level)
            },
            None=>("plain",0),
        };
        let canonical=serde_json::to_vec(&("owned-vfs-session-v2",logical,stored,codec,level,policy.is_some()))?;
        let identity=if codec.contains("crypt"){
            policy.context("mounted crypt recipe policy absent")?.policy.held_mounted_source_recipe_identity(&canonical)?
        }else{blake3::hash(&canonical)};
        Ok(identity.to_hex().to_string())
    }

    /// Encode `src` into a temporary file inside `work` according to the current
    /// policy for `relative_path`. Skips compression for blacklisted extensions,
    /// high-entropy content, and incompressible streams (<5% savings) while
    /// preserving encryption. Returns `Ok(None)` when plaintext stays raw.
    pub fn encode_for_path(
        &self,
        relative_path: &str,
        src: &Path,
        work: &Path,
    ) -> Result<Option<(tempfile::NamedTempFile, u64, &'static str)>> {
        let Some(tx) = self.policy.transform_for_path(relative_path)? else {
            return Ok(None);
        };
        tx.encode_to_temp_adaptive(Some(relative_path), src, work)
    }

    /// Plan and consume the exact held ordinary-file bytes without materializing
    /// a plaintext or encoded file. Producer completion verifies the scanned
    /// plaintext digest; the transport retains at most one retry window.
    pub fn stream_upload_for_path(
        &self, relative_path: &str,
        source: std::sync::Arc<crate::upload_source::StableUploadSource>, expected_digest: &str,
    ) -> Result<Option<(UploadWire, u64, &'static str)>> {
        Ok(self.prepare_upload_for_path(relative_path, source, expected_digest)?
            .map(|(wire, size, codec, _)| (wire, size, codec)))
    }

    /// For backends whose durable intent must pin a wire hash before dispatch.
    /// The SDK's prepared replay validates each bounded plaintext proof before
    /// reusing the pre-pass nonce; only the one replay is actually transmitted.
    pub fn prepare_upload_for_path(
        &self, relative_path: &str,
        source: std::sync::Arc<crate::upload_source::StableUploadSource>, expected_digest: &str,
    ) -> Result<Option<(UploadWire, u64, &'static str, String)>> {
        let result = (|| -> Result<Option<(UploadWire, u64, &'static str, String)>> {
            let Some(tx) = self.policy.transform_for_path(relative_path)? else { return Ok(None); };
            let len = source.len();
            let opener = source.clone();
            let Some(plan) = tx.plan_streaming_upload(Some(relative_path), len, expected_digest,
                move || Ok(opener.open_reader()?))? else { return Ok(None); };
            let prepared = plan.prepare_replay_blake3_only()?;
            let size = prepared.wire_len();
            let codec = prepared.codec();
            let digest = prepared.wire_blake3();
            Ok(Some((UploadWire::new(prepared.start()?, size).with_expected_blake3(digest), size, codec, digest.to_hex().to_string())))
        })();
        result.map_err(|error| match crate::upload_source::scan_deferred(source.path(), error.as_ref()) {
            Some(deferred) => deferred.into(), None => error,
        })
    }

    /// Existing adaptive plan for an actually held, already sealed
    /// ingress source whose native name cannot be reopened. The owner
    /// supplies independent positional readers and validates its identity.
    /// The consuming final sink performs actual stored B3 and EOF proof
    /// without a complete encoded temporary file.
    #[doc(hidden)]
    pub fn plan_held_ingress_for_path(&self,relative_path:&str,len:u64,logical_b3:&str,
        open_at:impl Fn(u64)->Result<Box<dyn std::io::Read+Send>>+Send+Sync+'static)
        ->Result<Option<wps365_sdk::transform::StreamingUploadPlan>>{
        let Some(tx)=self.policy.transform_for_path(relative_path)? else{return Ok(None)};
        tx.plan_streaming_upload_held(Some(relative_path),len,logical_b3,open_at)
    }
    pub fn encode_generated_for_path(&self, relative_path: &str, bytes: &[u8]) -> Result<Option<(Vec<u8>, &'static str)>> {
        ensure!(bytes.len() <= 64 * 1024, "generated projection exceeds 64 KiB");
        let Some(tx) = self.policy.transform_for_path(relative_path)? else { return Ok(None); };
        tx.encode_adaptive_generated_bytes(Some(relative_path), bytes)
    }

    /// Decode `src` into `dst` using self-describing headers (`RCLONE\0\0`,
    /// `CSCOMP\0\x01`) unconditionally, falling back to `recorded_codec` or
    /// path policy only for legacy unframed objects.
    pub fn decode_to_file(
        &self,
        relative_path: &str,
        recorded_codec: Option<&str>,
        src: &Path,
        dst: &Path,
    ) -> Result<(u64, &'static str)> {
        self.policy
            .decode_auto_file(Some(relative_path), recorded_codec, src, dst)
    }
}

/// Cross-driver decode helper that works even when NO local transform policy or
/// key is configured (`CSCOMP\0\x01` decompresses unconditionally; `RCLONE\0\0`
/// fails closed with a clear missing-key error; real user `.gz`/`.zst` stay raw).
pub fn decode_any_file(
    transforms: Option<&WorkspaceTransforms>,
    relative_path: &str,
    recorded_codec: Option<&str>,
    src: &Path,
    dst: &Path,
) -> Result<(u64, &'static str)> {
    if let Some(tx) = transforms {
        return tx.decode_to_file(relative_path, recorded_codec, src, dst);
    }
    let expected_legacy = recorded_codec
        .filter(|t| !t.is_empty() && *t != "auto" && *t != "plain")
        .and_then(TransformEffectiveV2::from_codec_tag);
    wps365_sdk::transform::decode_self_describing_file(src, dst, None, expected_legacy)
}

/// `decode_any_file` for stored bytes that arrive as a stream. `output` stays
/// private until the caller verified the stored bytes as well.
fn decode_any_reader<R: std::io::Read, W: std::io::Write>(
    transforms: Option<&WorkspaceTransforms>,
    relative_path: &str,
    recorded_codec: Option<&str>,
    reader: R,
    stored_len: u64,
    output: W,
) -> Result<(u64, &'static str)> {
    if let Some(tx) = transforms {
        return tx.policy.decode_auto_reader(Some(relative_path), recorded_codec, reader, stored_len, output);
    }
    let expected_legacy = recorded_codec
        .filter(|t| !t.is_empty() && *t != "auto" && *t != "plain")
        .and_then(TransformEffectiveV2::from_codec_tag);
    wps365_sdk::transform::decode_self_describing_reader(reader, stored_len, output, None, expected_legacy)
}

// Shared Store streaming decode path. The caller's private range or pinned
// replay handles integrity and publication; no temporary file is created.
pub fn decode_any_reader_bounded<R:std::io::Read,W:std::io::Write>(
    transforms: Option<&WorkspaceTransforms>, relative_path: &str,
    recorded_codec: Option<&str>, reader:R,stored_len:u64,output:W,
) -> Result<(u64,&'static str)>{
    decode_any_reader_with_logical_limit(transforms,relative_path,recorded_codec,reader,stored_len,output,None)
}
/// Shared decode budget can be tightened by a caller's existing qualified
/// logical-file size policy; apply it during actual streaming, not after an
/// unbounded expansion into a sink or destination. Unrestricted callers keep
/// their existing shared semantics.
pub fn decode_any_reader_with_logical_limit<R:std::io::Read,W:std::io::Write>(
    transforms:Option<&WorkspaceTransforms>,relative_path:&str,recorded_codec:Option<&str>,
    reader:R,stored_len:u64,output:W,logical_limit:Option<u64>,
)->Result<(u64,&'static str)>{
    let mut budget=crate::store_stream_decode::stream_decode_budget(stored_len);
    if let Some(limit)=logical_limit{budget.max_decoded_bytes=budget.max_decoded_bytes.min(limit);}
    if let Some(tx)=transforms{
        return tx.policy.decode_auto_reader_bounded(Some(relative_path),recorded_codec,reader,stored_len,output,budget);
    }
    let expected_legacy=recorded_codec.filter(|t|!t.is_empty()&&*t!="auto"&&*t!="plain").and_then(TransformEffectiveV2::from_codec_tag);
    wps365_sdk::transform::decode_self_describing_reader_bounded(reader,stored_len,output,None,expected_legacy,budget)
}

#[cfg(test)]
#[test]
fn shared_decode_logical_limit_rejects_expansion_before_excess_output()->Result<()>{
    use wps365_sdk::transform::CsCompHeader;
    let plain=vec![b'Q';128*1024];
    let mut wire=CsCompHeader{codec:CompressModeV2::Zstd,original_len:plain.len() as u64}.encode().to_vec();
    wire.extend(zstd::stream::encode_all(&plain[..],3)?);
    let mut bounded=Vec::new();
    let limit=64*1024;
    assert!(decode_any_reader_with_logical_limit(None,"owned.bin",None,&wire[..],wire.len() as u64,&mut bounded,Some(limit)).is_err());
    assert!(bounded.len() as u64<=limit);
    let mut exact=Vec::new();
    let (len,_)=decode_any_reader_with_logical_limit(None,"owned.bin",None,&wire[..],wire.len() as u64,&mut exact,Some(plain.len() as u64))?;
    assert_eq!(len,plain.len() as u64);assert_eq!(exact,plain);
    let mut old=Vec::new();decode_any_reader_bounded(None,"owned.bin",None,&wire[..],wire.len() as u64,&mut old)?;
    assert_eq!(old,plain);Ok(())
}

/// Small persistent hint map recording remote paths discovered (via on-demand
/// hydration header probe) to carry `CSCOMP\0\x01` or `RCLONE\0\0` headers so
/// the next sync pass downloads & decodes them cleanly as materialized files.
pub(crate) const DISCOVERED_CODECS_FILE: &str = "discovered-codecs.json";

/// Single-run wire stream with one bounded retry window. A backend may retry
/// the last request or resume from an acknowledged prefix inside that window,
/// but may not regenerate an earlier encrypted range from a mutable source.
/// The final range is never released until the producer's authenticated EOF.
pub struct UploadWire {
    reader: Box<dyn std::io::Read + Send>,
    len: u64,
    position: u64,
    last_start: u64,
    last: Vec<u8>,
    retain_retry_window: bool,
    finished: bool,
    drive_hashes: Option<DriveWireHashes>,
    expected_blake3: Option<blake3::Hash>,
    actual_blake3: blake3::Hasher,
}
/// Sequential adapter for providers that own their protocol buffer/retry
/// (S3 multipart, FTP/SFTP/WebDAV and Serve). Never emit a successful final
/// read until exact byte count, producer EOF and predeclared BLAKE3 are
/// verified. A reader failure poisons this consuming producer.
#[doc(hidden)]
pub struct SequentialUploadWire {
    wire: UploadWire,
    offset: u64,
    failed: bool,
}
impl SequentialUploadWire {
    #[inline]
    pub fn len(&self)->u64 {self.wire.len()}
    pub fn verify_complete(&self)->Result<blake3::Hash>{
        ensure!(!self.failed&&self.offset==self.wire.len(),"wire stream not completed");
        self.wire.verified_blake3()
    }
}
impl std::io::Read for SequentialUploadWire {
    fn read(&mut self,out:&mut [u8])->std::io::Result<usize>{
        if self.failed{return Err(std::io::Error::other("wire stream failed"))}
        if out.is_empty()&&self.offset!=self.wire.len(){return Ok(0)}
        let count=(self.wire.len()-self.offset).min(out.len() as u64).min(1024*1024) as usize;
        let result=self.wire.read_at(self.offset,&mut out[..count])
            .and_then(|()|if self.offset+count as u64==self.wire.len(){
                self.wire.verify_complete()
            }else{Ok(())});
        if let Err(e)=result{self.failed=true;return Err(std::io::Error::other(e))}
        self.offset+=count as u64;
        Ok(count)
    }
}
enum DriveWireHashes{
    #[cfg(test)]
    LegacyBoth(protocol_digest::Sha256,protocol_digest::Md5),
    Md5(protocol_digest::Md5),
}impl UploadWire {
    /// Adopt an already planned consuming wire producer. Caller retains
    /// source verification / prepared proof authorization; this adapter
    /// independently verifies actual sent bytes, never guesses their digest.
    pub(crate) fn from_predeclared_reader(reader:Box<dyn std::io::Read+Send>,len:u64,planned:blake3::Hash)->Self{
        Self::new(reader,len).with_expected_blake3(planned)
    }
    #[doc(hidden)]
    pub fn into_sequential_reader(mut self)->SequentialUploadWire{
        let failed=self.position!=0||self.finished;
        self.retain_retry_window=false;
        self.last.clear();
        self.last_start=self.position;
        SequentialUploadWire{offset:self.position,wire:self,failed}
    }
    pub fn from_parts(parts: &[bytes::Bytes]) -> Result<Self> {
        struct Parts { chunks: Vec<bytes::Bytes>, index: usize, offset: usize }
        impl std::io::Read for Parts {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let mut done = 0;
                while done < out.len() && self.index < self.chunks.len() {
                    let chunk = &self.chunks[self.index];
                    let count = (chunk.len() - self.offset).min(out.len() - done);
                    out[done..done + count].copy_from_slice(&chunk[self.offset..self.offset + count]);
                    done += count;
                    self.offset += count;
                    if self.offset == chunk.len() { self.index += 1; self.offset = 0; }
                }
                Ok(done)
            }
        }
        let len = parts.iter().try_fold(0u64, |n, part| n.checked_add(part.len() as u64)).context("wire parts size overflow")?;
        let mut planned = blake3::Hasher::new();
        for part in parts { planned.update(part); }
        Ok(Self::new(Box::new(Parts { chunks: parts.to_vec(), index: 0, offset: 0 }), len).with_expected_blake3(planned.finalize()))
    }
    fn new(reader: Box<dyn std::io::Read + Send>, len: u64) -> Self {
        Self { reader, len, position: 0, last_start: 0, last: Vec::new(), retain_retry_window:true, finished: false,
            drive_hashes: None, expected_blake3: None, actual_blake3: blake3::Hasher::new() }
    }
    fn with_expected_blake3(mut self, expected: blake3::Hash) -> Self {
        self.expected_blake3 = Some(expected);
        self
    }
    #[cfg(test)]
    pub fn with_drive_hashes(mut self) -> Self {
        use protocol_digest::Digest;
        self.drive_hashes = Some(DriveWireHashes::LegacyBoth(protocol_digest::Sha256::new(), protocol_digest::Md5::new()));
        self
    }
    /// Google Drive binary upload has a selected MD5 receipt contract.
    /// Explicit legacy dual-hash APIs remain independent; no fallback.
    #[inline]
    pub fn with_drive_md5(mut self)->Self{
        use protocol_digest::Digest;
        self.drive_hashes=Some(DriveWireHashes::Md5(protocol_digest::Md5::new()));
        self
    }    pub fn len(&self) -> u64 { self.len }
    pub fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<()> {
        use protocol_digest::Digest;
        use std::io::Read;
        ensure!(out.len() <= 64 * 1024 * 1024, "wire retry window exceeds 64 MiB");
        if out.is_empty() && self.len != 0 { return Ok(()); }
        let end = offset.checked_add(out.len() as u64).context("wire range overflow")?;
        ensure!(end >= self.position && end <= self.len && offset >= self.last_start && offset <= self.position,
            "wire retry outside bounded replay window");
        let existing = (self.position - offset).min(out.len() as u64) as usize;
        let start = (offset - self.last_start) as usize;
        ensure!(start.checked_add(existing).is_some_and(|n| n <= self.last.len()), "wire replay window invalid");
        out[..existing].copy_from_slice(&self.last[start..start + existing]);
        if existing < out.len() {
            self.reader.read_exact(&mut out[existing..])?;
            if self.expected_blake3.is_some() { self.actual_blake3.update(&out[existing..]); }
            match &mut self.drive_hashes{
                #[cfg(test)]
                Some(DriveWireHashes::LegacyBoth(sha256,md5))=>{sha256.update(&out[existing..]);md5.update(&out[existing..]);}
                Some(DriveWireHashes::Md5(md5))=>md5.update(&out[existing..]),
                None=>{}
            }
            self.position = end;
        }
        if end == self.len && !self.finished {
            let mut eof = [0u8; 1];
            ensure!(self.reader.read(&mut eof)? == 0, "wire producer exceeds planned length");
            ensure!(self.expected_blake3.is_none_or(|expected| expected == self.actual_blake3.finalize()),
                "wire producer bytes differ from planned BLAKE3");
            self.finished = true;
        }
        // Keep only the most recent request, including exact bytes reused on
        // a partial acknowledgement. No disk spool or unbounded replay log.
        self.last.clear();
        if self.retain_retry_window {
            self.last.extend_from_slice(out);
            self.last_start=offset;
        } else {
            // Sequential protocol adapters own a retry buffer themselves.
            // Keep no duplicate memory copy of the just-consumed payload.
            self.last_start=end;
        }
        Ok(())
    }
    pub fn verify_complete(&self) -> Result<()> {
        ensure!(self.finished && self.position == self.len, "wire producer not verified complete");
        ensure!(self.expected_blake3.is_none_or(|expected| expected == self.actual_blake3.finalize()),
            "wire producer bytes differ from planned BLAKE3");
        Ok(())
    }
    pub fn verified_blake3(&self) -> Result<blake3::Hash> {
        self.verify_complete()?;
        ensure!(self.expected_blake3.is_some(), "wire stream has no planned BLAKE3");
        Ok(self.actual_blake3.finalize())
    }
    #[inline]
    pub fn verify_drive_md5(&self,md5:Option<&str>)->Result<()>{
        use protocol_digest::Digest;
        self.verify_complete()?;
        let expected=md5.context("Google Drive selected MD5 missing")?;
        let Some(DriveWireHashes::Md5(sent))=&self.drive_hashes else{anyhow::bail!("Google Drive selected MD5 wire receipt was not enabled")};
        ensure!(hex::encode(sent.clone().finalize()).eq_ignore_ascii_case(expected),"Google Drive wire MD5 mismatch");
        Ok(())
    }    #[cfg(test)]
    pub fn verify_drive_hashes(&self, sha256: Option<&str>, md5: Option<&str>) -> Result<()> {
        use protocol_digest::Digest;
        self.verify_complete()?;
        ensure!(sha256.is_some() || md5.is_some(), "Google Drive upload returned no content checksum");
        let Some(DriveWireHashes::LegacyBoth(sent_sha,sent_md5))=&self.drive_hashes else{anyhow::bail!("explicit legacy dual Google Drive wire hashes were not enabled")};
        if let Some(expected) = sha256 { ensure!(hex::encode(sent_sha.clone().finalize()).eq_ignore_ascii_case(expected), "Google Drive wire SHA256 mismatch"); }
        if let Some(expected) = md5 { ensure!(hex::encode(sent_md5.clone().finalize()).eq_ignore_ascii_case(expected), "Google Drive wire MD5 mismatch"); }
        Ok(())
    }
}

#[cfg(test)]
mod upload_wire_tests {
    use super::*;
    #[test]
    fn predeclared_sequential_wire_final_eof_digest_and_poison()->Result<()> {
        use std::io::Read;
        let data=vec![7u8;2*1024*1024+3];let hash=blake3::hash(&data);
        let mut wire=UploadWire::from_predeclared_reader(Box::new(std::io::Cursor::new(data.clone())),
            data.len() as u64,hash).into_sequential_reader();
        assert_eq!(wire.len(),data.len() as u64);
        let mut output=vec![0;3*1024*1024];let n=wire.read(&mut output)?;
        assert_eq!(n,1024*1024);assert!(wire.verify_complete().is_err());
        assert!(wire.wire.last.is_empty());
        let mut rest=Vec::new();wire.read_to_end(&mut rest)?;
        assert_eq!(wire.verify_complete()?,hash);assert!(wire.wire.last.is_empty());
        assert_eq!([output[..n].to_vec(),rest].concat(),data);
        for (source,len,expected) in [(b"abcx".as_slice(),3,blake3::hash(b"abc")),
            (b"ab".as_slice(),3,blake3::hash(b"abc")),
            (b"axc".as_slice(),3,blake3::hash(b"abc"))]{
            let mut r=UploadWire::from_predeclared_reader(Box::new(std::io::Cursor::new(source)),
                len,expected).into_sequential_reader();
            let mut all=[0u8;4];assert!(r.read(&mut all).is_err());
            assert!(r.read(&mut all).is_err());assert!(r.verify_complete().is_err());
        }
        let mut empty=UploadWire::from_predeclared_reader(Box::new(std::io::empty()),0,blake3::hash(b"")).into_sequential_reader();
        assert_eq!(empty.read(&mut [0u8;1])?,0);assert_eq!(empty.verify_complete()?,blake3::hash(b""));
        Ok(())
    }

    #[test]
    fn bounded_wire_parts_replay_partial_ack_and_exact_eof() -> Result<()> {
        let parts = [bytes::Bytes::from_static(b"abc"), bytes::Bytes::new(), bytes::Bytes::from_static(b"defghi")];
        let mut wire = UploadWire::from_parts(&parts)?.with_drive_hashes();
        let mut chunk = [0; 4];
        wire.read_at(0, &mut chunk)?;
        assert_eq!(&chunk, b"abcd");
        wire.read_at(2, &mut chunk)?;
        assert_eq!(&chunk, b"cdef");
        assert!(wire.read_at(0, &mut chunk).is_err());
        wire.read_at(6, &mut chunk[..3])?;
        assert_eq!(&chunk[..3], b"ghi");
        wire.verify_complete()?;
        assert_eq!(wire.verified_blake3()?, blake3::hash(b"abcdefghi"));
        wire.verify_drive_hashes(Some("19cc02f26df43cc571bc9ed7b0c4d29224a3ec229529221725ef76d021c8326f"), None)?;
        Ok(())
    }
    #[test]
    fn selected_drive_md5_uses_only_new_wire_bytes_across_retry_and_rejects_missing()->Result<()>{
        use protocol_digest::Digest;
        let payload=b"abcdefghi";
        let mut wire=UploadWire::from_parts(&[bytes::Bytes::from_static(payload)])?.with_drive_md5();
        let mut chunk=[0;4];
        wire.read_at(0,&mut chunk)?;
        wire.read_at(2,&mut chunk)?;
        wire.read_at(6,&mut chunk[..3])?;
        let md5=hex::encode(protocol_digest::Md5::digest(payload));
        wire.verify_drive_md5(Some(&md5))?;
        assert_eq!(wire.verified_blake3()?,blake3::hash(payload));
        assert!(wire.verify_drive_md5(None).is_err());
        assert!(wire.verify_drive_md5(Some(&"0".repeat(32))).is_err());
        assert!(wire.verify_drive_hashes(None,Some(&md5)).is_err(),"selected wire must not impersonate explicit legacy receipt");
        Ok(())
    }    #[test]
    fn wire_never_releases_final_range_without_exact_eof() -> Result<()> {
        let mut wire = UploadWire::new(Box::new(std::io::Cursor::new(b"extra")), 4);
        assert!(wire.read_at(0, &mut [0; 4]).is_err());
        assert!(wire.verify_complete().is_err());
        let mut wire = UploadWire::new(Box::new(std::io::Cursor::new(b"short")), 6);
        assert!(wire.read_at(0, &mut [0; 6]).is_err());
        let mut wire = UploadWire::new(Box::new(std::io::repeat(0)), 64 * 1024 * 1024 + 1);
        assert!(wire.read_at(0, &mut vec![0; 64 * 1024 * 1024 + 1]).is_err());
        let mut wire = UploadWire::new(Box::new(std::io::Cursor::new(b"wrong")), 5)
            .with_expected_blake3(blake3::hash(b"right"));
        assert!(wire.read_at(0, &mut [0; 5]).is_err());
        assert!(wire.verify_complete().is_err());
        Ok(())
    }
}

pub struct DiscoveredCodecs;

impl DiscoveredCodecs {
    fn path(state_dir: &Path) -> PathBuf {
        state_dir.join(DISCOVERED_CODECS_FILE)
    }

    pub fn load(state_dir: &Path) -> BTreeMap<String, String> {
        let Ok(bytes) = fs::read(Self::path(state_dir)) else {
            return BTreeMap::new();
        };
        serde_json::from_slice::<BTreeMap<String, String>>(&bytes).unwrap_or_default()
    }

    pub fn record(state_dir: &Path, rel_path: &str, codec: &str) {
        let key = rel_path.replace('\\', "/").to_lowercase();
        if key.is_empty() {
            return;
        }
        let mut map = Self::load(state_dir);
        if map.len() >= 1024 && !map.contains_key(&key) {
            return;
        }
        if map.get(&key).map(String::as_str) == Some(codec) {
            return;
        }
        map.insert(key, codec.to_owned());
        if let Ok(data) = serde_json::to_vec(&map) {
            if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(state_dir) {
                let _ = std::io::Write::write_all(tmp.as_file_mut(), &data);
                let _ = tmp.as_file().sync_all();
                let _ = tmp.persist(Self::path(state_dir));
            }
        }
        let _ = fs::write(state_dir.join("sync.request"), b"decode");
    }

    pub fn remove(state_dir: &Path, rel_path: &str) {
        let key = rel_path.replace('\\', "/").to_lowercase();
        let mut map = Self::load(state_dir);
        if map.remove(&key).is_none() {
            return;
        }
        if map.is_empty() {
            let _ = fs::remove_file(Self::path(state_dir));
            return;
        }
        if let Ok(data) = serde_json::to_vec(&map) {
            if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(state_dir) {
                let _ = std::io::Write::write_all(tmp.as_file_mut(), &data);
                let _ = tmp.as_file().sync_all();
                let _ = tmp.persist(Self::path(state_dir));
            }
        }
    }
}

/// Touch `<state_dir>/policy.reload` so any running sync daemon wakes up within
/// ~250ms and reloads preprocessor rules without reconnecting.
pub fn touch_policy_reload(state_dir: &Path) {
    let marker = state_dir.join(POLICY_RELOAD_FILE);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string();
    let _ = fs::write(marker, stamp);
}

pub fn policy_reload_pending(state_dir: &Path) -> bool {
    state_dir.join(POLICY_RELOAD_FILE).try_exists().unwrap_or(false)
}

/// Watches a workspace's storage JSON config and `policy.reload` marker so all
/// storage drivers hot-reload preprocessor rules seamlessly on every pass.
pub struct TransformReloader {
    storage_path: Option<PathBuf>,
    state_dir: PathBuf,
    last_stamp: Option<(Option<SystemTime>, u64, String)>,
}

/// Uncommitted reload candidate returned by [`TransformReloader::prepare_reload`].
/// Neither `last_stamp` nor `policy.reload` is touched until the driver
/// validates and commits the candidate via [`TransformReloader::confirm_reload`].
pub struct PreparedReload {
    pub config: crate::storage_config::Config,
    stamp: (Option<SystemTime>, u64, String),
    marker_bytes: Option<Vec<u8>>,
}

impl TransformReloader {
    pub fn new(state_dir: PathBuf, storage_path: Option<PathBuf>) -> Self {
        // A pathname is not evidence that this config is the one used by
        // the actual provider owner. Only verified setup may pin its stamp.
        Self {storage_path,state_dir,last_stamp:None}
    }

    pub fn storage_path(&self) -> Option<&Path> {
        self.storage_path.as_deref()
    }

    pub fn set_storage_path(&mut self, path: PathBuf) {
        self.last_stamp=None;
        self.storage_path=Some(path);
    }
    /// Pin only the exact configuration actually admitted by the owner.
    /// This checks the complete parsed value and computes its stamp from the
    /// very same bounded read. The caller still verifies durable owner/scope.
    #[doc(hidden)]
    pub fn set_storage_path_verified(&mut self,path:PathBuf,expected:&crate::storage_config::Config)->Result<()>{
        self.set_storage_path(path);
        let (actual,stamp)=Self::read_config_stamp(self.storage_path.as_deref().expect("set path"))?;
        ensure!(actual.backend==expected.backend&&actual.processor_family==expected.processor_family
            &&actual.restic_native_compression==expected.restic_native_compression&&actual.restic_repository_format==expected.restic_repository_format&&actual.cloudsync_checksum_compatibility_seed==expected.cloudsync_checksum_compatibility_seed
            &&actual.options==expected.options&&actual.credentials==expected.credentials,
            "storage configuration changed from admitted owner snapshot");
        self.last_stamp=Some(stamp);Ok(())
    }

    fn read_config_stamp(path:&Path)->Result<(crate::storage_config::Config,(Option<SystemTime>,u64,String))>{
        use std::io::Read as _;
        let file=fs::File::open(path)?;
        let before=file.metadata()?;
        ensure!(before.is_file()&&before.len()<=1024*1024,"invalid or oversized reload configuration");
        let mut bytes=Vec::new();
        (&file).take(1024*1024+1).read_to_end(&mut bytes)?;
        let after=file.metadata()?;
        ensure!(bytes.len() as u64==before.len()&&before.len()==after.len()
            &&before.modified().ok()==after.modified().ok(),"configuration changed during reload read");
        let raw=bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        let config:crate::storage_config::Config=serde_json::from_slice(raw)?;
        config.require_processor_family(crate::processor_family::ProcessorFamily::CloudSync)?;
        let digest=blake3::hash(raw).to_hex().to_string();
        Ok((config,(after.modified().ok(),after.len(),digest)))
    }

    /// Phase 1 (read-only): inspect `policy.reload` and the storage config and
    /// return a candidate without advancing `last_stamp` or removing the marker.
    /// If the file content matches `last_stamp`, consumes the redundant marker.
    pub fn prepare_reload(&self) -> Result<Option<PreparedReload>> {
        let Some(path) = self.storage_path.clone() else {
            return Ok(None);
        };
        let marker = self.state_dir.join(POLICY_RELOAD_FILE);
        let marker_bytes = fs::read(&marker).ok();
        let signaled = marker_bytes.is_some();
        // Read-only strict snapshot: no repair, backup, or LKG fallback may
        // run before the driver's durable owner and destination qualification.
        let (config,next_stamp)=Self::read_config_stamp(&path)
            .with_context(|| format!("reload storage config {}",path.display()))?;
        if !signaled && self.last_stamp.as_ref().is_some_and(|old| old.2 == next_stamp.2) {
            return Ok(None);
        }
        let changed = self.last_stamp.as_ref().is_none_or(|old| old.2 != next_stamp.2);
        if !changed {
            if let Some(ref observed) = marker_bytes {
                if fs::read(&marker).ok().as_ref() == Some(observed) {
                    let _ = fs::remove_file(&marker);
                }
            }
            return Ok(None);
        }
        Ok(Some(PreparedReload {
            config,
            stamp: next_stamp,
            marker_bytes,
        }))
    }

    /// Phase 2 (commit): record the accepted stamp and remove `policy.reload`
    /// only if its contents still match the bytes observed in `prepare_reload`
    /// (preserving any newer concurrent reload signal).
    pub fn confirm_reload(&mut self, prepared: PreparedReload) {
        self.last_stamp = Some(prepared.stamp);
        if let Some(observed) = prepared.marker_bytes {
            let marker = self.state_dir.join(POLICY_RELOAD_FILE);
            if fs::read(&marker).ok().as_ref() == Some(&observed) {
                let _ = fs::remove_file(&marker);
            }
        }
    }

    /// Convenience wrapper for callers that unconditionally accept any valid config.
    #[allow(dead_code)]
    pub(crate) fn reload_if_changed(&mut self) -> Result<Option<crate::storage_config::Config>> {
        let Some(prepared) = self.prepare_reload()? else {
            return Ok(None);
        };
        let cfg = prepared.config.clone();
        self.confirm_reload(prepared);
        Ok(Some(cfg))
    }
}

/// Bitmask for Explorer preprocessor badges (`#241..#246` / custom IDs `9011..=9016`).
pub const BADGE_CRYPT: u32 = 1;
pub const BADGE_COMPRESS: u32 = 2;
pub const BADGE_PACK: u32 = 4;
pub const BADGE_PREVIEW: u32 = 8;
pub const BADGE_SPLIT: u32 = 16;
pub(crate) const BADGE_DECRYPT_ERROR: u32 = 32;
pub(crate) const BADGE_ALL_MASK: u32 = 63;

/// Classification of decryption failures reported uniformly across storage drivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptFailureKind {
    MissingKey,
    WrongKey,
}

impl DecryptFailureKind {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::MissingKey => "missing-key",
            Self::WrongKey => "wrong-key",
        }
    }
}

/// Inspect a full error chain to distinguish missing/wrong decryption keys from
/// unrelated network, permission, or I/O errors.
pub fn classify_decrypt_failure(err: &anyhow::Error) -> Option<DecryptFailureKind> {
    let text = format!("{err:#}").to_ascii_lowercase();
    const MISSING_KEY_PHRASES: &[&str] = &[
        "no crypt key is configured",
        "requires the configured crypt key",
        "without configured preprocessor key",
        "requires transform_crypt_password",
        "missing wps credential environment variable",
        "crypt key missing",
        "requires decryption key",
    ];
    if MISSING_KEY_PHRASES.iter().any(|p| text.contains(p)) {
        return Some(DecryptFailureKind::MissingKey);
    }
    const WRONG_KEY_PHRASES: &[&str] = &[
        "block authentication failed",
        "wrong password",
        "bad magic string",
        "decryption failed",
        "decrypt stored content",
        "decrypt failed",
    ];
    if WRONG_KEY_PHRASES.iter().any(|p| text.contains(p)) {
        return Some(DecryptFailureKind::WrongKey);
    }
    None
}

/// Return true when `bytes` begins with a complete rclone crypt header
/// (`RCLONE\0\0` + 24-byte nonce = 32 bytes).
pub fn is_rclone_crypt_magic(bytes: &[u8]) -> bool {
    bytes.len() >= wps365_sdk::transform::CRYPT_HEADER_SIZE
        && bytes.starts_with(wps365_sdk::transform::CRYPT_MAGIC)
}

/// Probe up to the first 32 bytes of `path` using the shared IOCP/Tokio file
/// reader to detect rclone crypt ciphertext without reading the full payload.
pub fn file_has_rclone_crypt_magic(path: &Path) -> bool {
    use std::io::Read;
    let Ok(file) = fs::File::open(path) else {
        return false;
    };
    let Ok(mut reader) = cloudsync_transfer_io::file::input(&file) else {
        return false;
    };
    let mut buf = [0u8; wps365_sdk::transform::CRYPT_HEADER_SIZE];
    let mut filled = 0usize;
    while filled < buf.len() {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return false,
        }
    }
    is_rclone_crypt_magic(&buf[..filled])
}

/// Report a decrypt error uniformly across all storage drivers:
/// - Sets `PKEY_LastSyncError` (`ERROR_DECRYPTION_FAILED`) and red crossed-out
///   lock badge (`9016` / `#246`) when a local path exists.
/// - Emits a `decrypt-key-required-v1` provider notice to the desktop UI;
///   interactive toast prompts (`accessed: true`) are debounced for 15 seconds
///   per `(rel_path, reason)` so rapid Explorer/app retries do not flood toasts.
pub fn report_decrypt_error(
    local_path: Option<&Path>,
    rel_path: &str,
    kind: DecryptFailureKind,
    accessed_by_user: bool,
) {
    if let Some(p) = local_path {
        if fs::symlink_metadata(p).is_ok() {
            let _ = crate::platform::file_feedback(p,crate::platform::FileFeedback::DecryptFailed);
        }
    }
    let should_toast = if accessed_by_user {
        use std::sync::{Mutex, OnceLock};
        static LAST_TOAST: OnceLock<Mutex<HashMap<String, std::time::Instant>>> = OnceLock::new();
        let cache = LAST_TOAST.get_or_init(|| Mutex::new(HashMap::new()));
        let key = format!("{}|{}", rel_path.to_lowercase(), kind.code());
        let now = std::time::Instant::now();
        let cooldown = Duration::from_secs(15);
        match cache.lock() {
            Ok(mut map) => {
                if map.len() > 256 {
                    map.retain(|_, t| now.saturating_duration_since(*t) < cooldown * 4);
                }
                match map.get(&key).copied() {
                    Some(prev) if now.saturating_duration_since(prev) < cooldown => false,
                    _ => {
                        map.insert(key, now);
                        true
                    }
                }
            }
            Err(_) => true,
        }
    } else {
        false
    };
    crate::sync_protocol::emit_provider_notice(
        "cloudsync",
        "decrypt-key-required-v1",
        &serde_json::json!({
            "path": rel_path,
            "reason": kind.code(),
            "accessed": should_toast,
        }),
    );
}

/// Clear a previously reported decrypt error (red crossed-out lock badge +
/// `PKEY_LastSyncError`) once the file can be read/decrypted again.
pub fn clear_decrypt_error(local_path: Option<&Path>) {
    if let Some(p) = local_path {
        if fs::symlink_metadata(p).is_ok() {
            let _ = crate::platform::file_feedback(p,crate::platform::FileFeedback::DecryptResolved);
        }
    }
}

pub(crate) fn mask_from_codec(codec: Option<&str>, split: bool, pack: bool, preview: bool) -> u32 {
    let mut mask = 0u32;
    if let Some(tag) = codec {
        if tag.contains("crypt") {
            mask |= BADGE_CRYPT;
        }
        if tag.contains("gzip") || tag.contains("zstd") {
            mask |= BADGE_COMPRESS;
        }
    }
    if pack {
        mask |= BADGE_PACK;
    }
    if preview {
        mask |= BADGE_PREVIEW;
    }
    if split {
        mask |= BADGE_SPLIT;
    }
    mask
}

pub fn mask_from_effective(
    eff: TransformEffectiveV2,
    split: bool,
    pack: bool,
    preview: bool,
) -> u32 {
    let mut mask = 0u32;
    if eff.encrypt {
        mask |= BADGE_CRYPT;
    }
    if eff.compress != CompressModeV2::Off {
        mask |= BADGE_COMPRESS;
    }
    if pack {
        mask |= BADGE_PACK;
    }
    if preview {
        mask |= BADGE_PREVIEW;
    }
    if split {
        mask |= BADGE_SPLIT;
    }
    mask
}

/// File-aware codec badge helper that suppresses `BADGE_COMPRESS` for
/// blacklisted high-entropy extensions (matching the runtime encoder & shell menu).
pub fn mask_from_codec_for_path(
    relative_path: &str,
    codec: Option<&str>,
    split: bool,
    pack: bool,
    preview: bool,
) -> u32 {
    let mask = mask_from_codec(codec, split, pack, preview);
    if wps365_sdk::transform::is_high_entropy_extension(relative_path) {
        mask & !BADGE_COMPRESS
    } else {
        mask
    }
}

/// File-aware variant that suppresses `BADGE_COMPRESS` for blacklisted
/// high-entropy extensions (matching the runtime encoder & shell menu).
pub fn mask_from_effective_for_path(
    relative_path: &str,
    mut eff: TransformEffectiveV2,
    split: bool,
    pack: bool,
    preview: bool,
) -> u32 {
    if wps365_sdk::transform::is_high_entropy_extension(relative_path) {
        eff.compress = CompressModeV2::Off;
    }
    mask_from_effective(eff, split, pack, preview)
}

/// Session-local cache of positively published platform preprocessor indicators;
/// unchanged items cause no further native calls. Unimplemented adapters never
/// create a positive cache entry.
#[derive(Default)]
pub struct ProcessorPresentationCache {
    last: HashMap<PathBuf, u32>,
}

/// Host compatibility alias while shared provider call sites migrate.
pub type ExplorerBadgeCache=ProcessorPresentationCache;

impl ProcessorPresentationCache {
    pub(crate) const MAX_ENTRIES: usize = 262_144;

    pub fn update(&mut self, path: &Path, mask: u32) {
        self.update_with(path,mask,|p,m|crate::platform::processor_indicators(p,m).map(|receipt|receipt.confirmed()));
    }

    pub(crate) fn update_with<F>(&mut self, path: &Path, mask: u32, writer: F)
    where
        F: FnOnce(&Path, u32) -> Result<bool>,
    {
        let mask = mask & BADGE_ALL_MASK;
        if self.last.get(path).copied() == Some(mask) {
            return;
        }
        // Only cache a platform-confirmed presentation (Windows S_OK).
        // Declined/unavailable/errors remain uncached, never false success.
        if matches!(writer(path, mask), Ok(true)) {
            self.insert_cached(path.to_path_buf(), mask);
        }
    }

    pub(crate) fn insert_cached(&mut self, path: PathBuf, mask: u32) {
        if self.last.len() >= Self::MAX_ENTRIES {
            // Partial eviction (~10%) avoids catastrophic full-cache thrashing
            // when a workspace has > 262k files.
            let drop_count = Self::MAX_ENTRIES / 10;
            let keys: Vec<PathBuf> = self.last.keys().take(drop_count).cloned().collect();
            for k in keys {
                self.last.remove(&k);
            }
        }
        self.last.insert(path, mask & BADGE_ALL_MASK);
    }

    pub(crate) fn len(&self) -> usize {
        self.last.len()
    }

    pub(crate) fn get_cached(&self, path: &Path) -> Option<u32> {
        self.last.get(path).copied()
    }

    pub fn clear(&mut self) {
        self.last.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ReconcileKind {
    File,
    Directory,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconcileJob {
    pub path: String,
    pub kind: ReconcileKind,
    pub not_before_unix: u64,
    pub requested_at_unix: u64,
}

pub fn codec_mismatch(recorded: Option<&str>, desired: &str) -> bool {
    fn norm(s: &str) -> &str {
        let t = s.trim();
        if t.is_empty() { "plain" } else { t }
    }
    norm(recorded.unwrap_or("plain")) != norm(desired)
}

pub fn job_matches_file(job: &ReconcileJob, rel_file: &str) -> bool {
    let jp = job.path.replace('\\', "/");
    let fp = rel_file.replace('\\', "/");
    match job.kind {
        ReconcileKind::File => jp.eq_ignore_ascii_case(&fp),
        ReconcileKind::Directory => {
            if jp.is_empty() {
                return true;
            }
            let prefix = format!("{}/", jp.trim_end_matches('/').to_lowercase());
            fp.to_lowercase().starts_with(&prefix)
        }
    }
}

pub struct PreprocessorReconcileQueue;

impl PreprocessorReconcileQueue {
    fn queue_path(state_dir: &Path) -> PathBuf {
        state_dir.join(RECONCILE_QUEUE_FILE)
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    fn now_nanos_tag() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
    }

    fn with_lock<T>(state_dir: &Path, f: impl FnOnce() -> Result<T>) -> Result<T> {
        let lock_path = state_dir.join("preprocessor-reconcile.lock");
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)?;
        let _ = fs2::FileExt::lock_exclusive(&lock);
        let res = f();
        let _ = fs2::FileExt::unlock(&lock);
        res
    }

    fn load_all(state_dir: &Path) -> Result<Vec<ReconcileJob>> {
        Self::load_queue(&Self::queue_path(state_dir), state_dir)
    }

    fn load_queue(path: &Path, quarantine_dir: &Path) -> Result<Vec<ReconcileJob>> {
        let bytes = match fs::File::open(path) {
            Ok(f) => {
                use std::io::Read;
                let mut buf = Vec::new();
                f.take(4 * 1024 * 1024 + 1).read_to_end(&mut buf)?;
                buf
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        if bytes.is_empty() {
            return Ok(Vec::new());
        }
        let trimmed = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
        match serde_json::from_slice::<Vec<ReconcileJob>>(trimmed) {
            Ok(jobs) => Ok(jobs),
            Err(_) => {
                crate::db_recovery::quarantine_file(quarantine_dir, path, false)
                    .context("back up the corrupt reconcile queue; original kept")?;
                let _ = fs::remove_file(path);
                crate::sync_protocol::emit_auto_repair(
                    "reconcile-queue",
                    "quarantined-corrupt-queue",
                    true,
                    "preprocessor-reconcile.json",
                );
                Ok(Vec::new())
            }
        }
    }

    fn save_all(state_dir: &Path, jobs: &[ReconcileJob]) -> Result<()> {
        let path = Self::queue_path(state_dir);
        if jobs.is_empty() {
            match fs::remove_file(&path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
        let data = serde_json::to_vec(jobs)?;
        let mut tmp = tempfile::NamedTempFile::new_in(state_dir)?;
        std::io::Write::write_all(tmp.as_file_mut(), &data)?;
        tmp.as_file().sync_all()?;
        tmp.persist(&path).map_err(|e| e.error)?;
        Ok(())
    }

    /// Schedule a single file for delayed re-processing/re-upload (`delay_secs`).
    /// Rapid toggles reset the deadline so the user can adjust or undo safely.
    pub fn enqueue_file_debounced(
        state_dir: &Path,
        rel_path: &str,
        delay_secs: u64,
    ) -> Result<()> {
        let norm = rel_path.replace('\\', "/").trim_matches('/').to_owned();
        if norm.is_empty() {
            return Ok(());
        }
        Self::with_lock(state_dir, || {
            let mut jobs = Self::load_all(state_dir)?;
            jobs.retain(|j| !(j.kind == ReconcileKind::File && j.path.eq_ignore_ascii_case(&norm)));
            let now = Self::now_secs();
            jobs.push(ReconcileJob {
                path: norm,
                kind: ReconcileKind::File,
                not_before_unix: now.saturating_add(delay_secs),
                requested_at_unix: Self::now_nanos_tag(),
            });
            Self::save_all(state_dir, &jobs)?;
            Ok(())
        })?;
        touch_policy_reload(state_dir);
        Ok(())
    }

    /// Schedule immediate reconciliation of a single file (no debounce delay).
    pub fn enqueue_file_now(state_dir: &Path, rel_path: &str) -> Result<()> {
        let norm = rel_path.replace('\\', "/").trim_matches('/').to_owned();
        if norm.is_empty() {
            return Ok(());
        }
        Self::with_lock(state_dir, || {
            let mut jobs = Self::load_all(state_dir)?;
            jobs.retain(|j| !(j.kind == ReconcileKind::File && j.path.eq_ignore_ascii_case(&norm)));
            jobs.push(ReconcileJob {
                path: norm,
                kind: ReconcileKind::File,
                not_before_unix: 0,
                requested_at_unix: Self::now_nanos_tag(),
            });
            Self::save_all(state_dir, &jobs)?;
            Ok(())
        })?;
        touch_policy_reload(state_dir);
        let _ = fs::write(state_dir.join("sync.request"), b"reconcile");
        Ok(())
    }

    /// Immediately request reconciliation of all existing files under a directory
    /// (or `""` for the entire workspace) whose stored codec disagrees with the
    /// current effective policy.
    pub fn enqueue_directory_now(state_dir: &Path, rel_dir: &str) -> Result<()> {
        let norm = rel_dir.replace('\\', "/").trim_matches('/').to_owned();
        Self::with_lock(state_dir, || {
            let mut jobs = Self::load_all(state_dir)?;
            jobs.retain(|j| !(j.kind == ReconcileKind::Directory && j.path.eq_ignore_ascii_case(&norm)));
            jobs.push(ReconcileJob {
                path: norm,
                kind: ReconcileKind::Directory,
                not_before_unix: 0,
                requested_at_unix: Self::now_nanos_tag(),
            });
            Self::save_all(state_dir, &jobs)?;
            Ok(())
        })?;
        touch_policy_reload(state_dir);
        let _ = fs::write(state_dir.join("sync.request"), b"reconcile");
        Ok(())
    }

    pub fn next_due_delay(state_dir: &Path) -> Option<Duration> {
        let jobs = Self::load_all(state_dir).ok()?;
        if jobs.is_empty() {
            return None;
        }
        let now = Self::now_secs();
        let min_due = jobs.iter().map(|j| j.not_before_unix).min()?;
        if min_due <= now {
            Some(Duration::ZERO)
        } else {
            Some(Duration::from_secs(min_due - now))
        }
    }

    pub fn due_jobs(state_dir: &Path) -> Result<Vec<ReconcileJob>> {
        let now = Self::now_secs();
        Self::with_lock(state_dir, || {
            Ok(Self::load_all(state_dir)?
                .into_iter()
                .filter(|j| j.not_before_unix <= now)
                .collect())
        })
    }

    /// Remove only jobs whose `requested_at_unix` matches the completed snapshot
    /// (newer edits survive and stay scheduled!).
    pub fn complete_jobs(state_dir: &Path, completed: &[ReconcileJob]) -> Result<()> {
        if completed.is_empty() {
            return Ok(());
        }
        Self::with_lock(state_dir, || {
            let mut jobs = Self::load_all(state_dir)?;
            jobs.retain(|j| {
                !completed.iter().any(|c| {
                    c.kind == j.kind
                        && c.requested_at_unix == j.requested_at_unix
                        && c.path.eq_ignore_ascii_case(&j.path)
                })
            });
            Self::save_all(state_dir, &jobs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actual_app_keyed_reload_identity_uses_derived_key_not_codec_or_legacy_fingerprint()->Result<()>{
        let make=|pass:&str,compress:&str|->Result<Option<WorkspaceTransforms>>{
            let mut options=BTreeMap::from([("transform_compress".into(),compress.into())]);
            if !pass.is_empty(){options.insert("transform_crypt_password".into(),pass.into());}
            WorkspaceTransforms::from_config(&options,&BTreeMap::new())
        };
        let original=make("owned test passphrase","off")?.context("key-only policy")?;
        let same=make("owned test passphrase","zstd")?.context("same key")?;
        let wrong=make("another owned key","off")?.context("changed key")?;
        let absent=make("","off")?;assert!(absent.is_none());
        let id=original.policy.crypt_key_identity_v2()?.context("actual internal derived identity")?;
        assert_ne!(original.crypt_key_fingerprint().as_deref(),Some(id.to_hex().as_str()));
        assert!(WorkspaceTransforms::permits_existing_encrypted_reload(Some(&original),Some(&same))?);
        assert!(!WorkspaceTransforms::permits_existing_encrypted_reload(Some(&original),Some(&wrong))?);
        assert!(!WorkspaceTransforms::permits_existing_encrypted_reload(Some(&original),None)?);
        assert!(WorkspaceTransforms::permits_existing_encrypted_reload(None,Some(&original))?);
        Ok(())
    }

    #[test]
    fn mounted_source_v2_keyed_recipe_binds_actual_path_codec_and_key()->Result<()>{
        let make=|pass:&str,compress:&str|->Result<WorkspaceTransforms>{
            let opts=BTreeMap::from([("transform_encrypt".into(),"true".into()),("transform_crypt_password".into(),pass.into()),("transform_compress".into(),compress.into())]);
            WorkspaceTransforms::from_config(&opts,&BTreeMap::new())?.context("actual owned recipe")
        };
        let a=make("owned fixture key","zstd")?;let other=make("other fixture key","zstd")?;let no_compress=make("owned fixture key","off")?;
        let recipe=|p:&WorkspaceTransforms,logical:&str,stored:&str|WorkspaceTransforms::mounted_source_recipe_v2(Some(p),logical,stored);
        let id=recipe(&a,"file.txt","files/file.txt")?;
        assert_eq!(id,recipe(&a,"file.txt","files/file.txt")?);
        assert_ne!(id,recipe(&a,"file.txt","files/alias.txt")?);
        assert_ne!(id,recipe(&a,"alias.txt","files/file.txt")?);
        assert_ne!(id,recipe(&other,"file.txt","files/file.txt")?);
        assert_ne!(id,recipe(&no_compress,"file.txt","files/file.txt")?);
        assert_ne!(id,a.held_source_recipe_stamp_legacy_v1("file.txt")?);
        let raw=serde_json::to_vec(&("owned-vfs-session-v2","file.txt","files/file.txt","plain",0u32,false))?;
        assert_eq!(WorkspaceTransforms::mounted_source_recipe_v2(None,"file.txt","files/file.txt")?,blake3::hash(&raw).to_hex().to_string());
        Ok(())
    }

    #[test]
    fn dynamic_mixed_codecs_roundtrip_safely() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain_src = dir.path().join("plain.txt");
        fs::write(&plain_src, b"hello plaintext world across dynamic toggle\n".repeat(32))?;

        let on_opts = BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "true".into()),
            ("transform_crypt_password".into(), "unit-test-passphrase-1234".into()),
        ]);
        let tx_on = WorkspaceTransforms::from_config(&on_opts, &BTreeMap::new())?.unwrap();
        let (enc_stage, enc_size, codec) = tx_on
            .encode_for_path("docs/a.txt", &plain_src, dir.path())?
            .unwrap();
        assert_eq!(codec, "zstd+crypt");
        assert!(enc_size > 0);
        let enc_wire = dir.path().join("a.wire");
        enc_stage.persist(&enc_wire)?;

        let off_opts = BTreeMap::from([
            ("transform_compress".into(), "off".into()),
            ("transform_encrypt".into(), "false".into()),
            ("transform_crypt_password".into(), "unit-test-passphrase-1234".into()),
        ]);
        let tx_off = WorkspaceTransforms::from_config(&off_opts, &BTreeMap::new())?.unwrap();
        assert!(!tx_off.any_active());
        assert!(tx_off.encode_for_path("docs/b.txt", &plain_src, dir.path())?.is_none());

        let dec_a = dir.path().join("a.decoded");
        let (len_a, got_a) = tx_off.decode_to_file("docs/a.txt", Some("zstd+crypt"), &enc_wire, &dec_a)?;
        assert_eq!(got_a, "zstd+crypt");
        assert_eq!(len_a as usize, fs::read(&plain_src)?.len());
        assert_eq!(fs::read(&dec_a)?, fs::read(&plain_src)?);

        let dec_plain = dir.path().join("plain.decoded");
        let (_, got_plain) = tx_on.decode_to_file("docs/legacy.txt", None, &plain_src, &dec_plain)?;
        assert_eq!(got_plain, "plain");
        assert_eq!(fs::read(&dec_plain)?, fs::read(&plain_src)?);
        Ok(())
    }

    #[test]
    fn two_phase_reload_preserves_marker_until_confirmed_and_keeps_newer_signal() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let state = dir.path().join("state");
        fs::create_dir(&state)?;
        let cfg_path = dir.path().join("storage.json");
        fs::write(&cfg_path, r#"{"backend":"local","processor_family":"cloudsync","options":{"root":"a"}}"#)?;

        let mut reloader = TransformReloader::new(state.clone(), Some(cfg_path.clone()));
        let admitted=crate::storage_config::Config::read(&cfg_path)?;
        reloader.set_storage_path_verified(cfg_path.clone(),&admitted)?;
        assert!(reloader.prepare_reload()?.is_none());

        fs::write(&cfg_path, r#"{"backend":"local","processor_family":"cloudsync","options":{"root":"b"}}"#)?;
        let marker = state.join(POLICY_RELOAD_FILE);
        fs::write(&marker, b"sig-1")?;

        // Dropping an unconfirmed candidate must keep `policy.reload` and NOT advance stamp.
        let rejected = reloader.prepare_reload()?.expect("candidate expected");
        assert_eq!(rejected.config.options["root"], "b");
        drop(rejected);
        assert!(marker.is_file());

        // Second prepare sees the same unconfirmed change and marker.
        let accepted = reloader.prepare_reload()?.expect("candidate still pending");
        // Simulate a newer concurrent signal arriving before confirm.
        fs::write(&marker, b"sig-2")?;
        reloader.confirm_reload(accepted);
        assert_eq!(fs::read(&marker)?, b"sig-2", "newer concurrent marker must survive");

        // Confirming with matching marker bytes removes it cleanly.
        fs::write(&cfg_path, r#"{"backend":"local","processor_family":"cloudsync","options":{"root":"c"}}"#)?;
        let accepted2 = reloader.prepare_reload()?.expect("third candidate expected");
        reloader.confirm_reload(accepted2);
        assert!(!marker.exists());
        Ok(())
    }

    #[test]
    fn transform_reload_refuses_restic_family_and_preserves_pending_marker() -> Result<()> {
        let dir=tempfile::tempdir()?;
        let state=dir.path().join("state");fs::create_dir(&state)?;
        let cfg=dir.path().join("storage.json");
        fs::write(&cfg,br#"{"backend":"local","processor_family":"cloudsync","options":{"root":"a"}}"#)?;
        let mut reloader=TransformReloader::new(state.clone(),Some(cfg.clone()));
        let marker=state.join(POLICY_RELOAD_FILE);fs::write(&marker,b"new-family")?;
        let wrong=br#"{"backend":"local","processor_family":"restic","options":{"root":"a"}}"#;
        fs::write(&cfg,wrong)?;
        assert!(reloader.prepare_reload().is_err());
        assert_eq!(fs::read(&cfg)?,wrong);assert_eq!(fs::read(&marker)?,b"new-family");
        fs::write(&cfg,br#"{"backend":"local","processor_family":"cloudsync","options":{"root":"a","transform_encrypt":"false"}}"#)?;
        let prepared=reloader.prepare_reload()?.expect("pending same-family configuration");
        reloader.confirm_reload(prepared);
        assert!(!marker.exists());Ok(())
    }

    #[test]
    fn reload_path_does_not_pin_unadmitted_bytes_or_salvage_invalid_config() -> Result<()> {
        let dir=tempfile::tempdir()?;let state=dir.path().join("state");fs::create_dir(&state)?;
        let path=dir.path().join("storage.json");
        fs::write(&path,br#"{"backend":"local","processor_family":"cloudsync","options":{"root":"a"}}"#)?;
        let admitted=crate::storage_config::Config::read(&path)?;
        let mut reloader=TransformReloader::new(state.clone(),Some(path.clone()));
        assert!(reloader.prepare_reload()?.is_some());
        fs::write(&path,br#"{"backend":"local","processor_family":"cloudsync","options":{"root":"b"}}"#)?;
        assert!(reloader.set_storage_path_verified(path.clone(),&admitted).is_err());
        assert!(reloader.prepare_reload()?.is_some());
        fs::write(&path,br#"{"backend":"local","processor_family":"cloudsync","options":{"check_seconds":1}}"#)?;
        assert!(reloader.prepare_reload().is_err());
        assert_eq!(fs::read_dir(&state)?.count(),0);
        Ok(())
    }

    #[test]
    fn corrupt_reconcile_queue_quarantines_and_badge_cache_evicts_partially() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let qpath = dir.path().join(RECONCILE_QUEUE_FILE);
        fs::write(&qpath, b"{not valid json!!!")?;
        let jobs = PreprocessorReconcileQueue::due_jobs(dir.path())?;
        assert!(jobs.is_empty(), "corrupt reconcile queue should recover to empty");
        assert!(!qpath.exists(), "corrupt reconcile queue file should be cleared");
        let has_quarantine = fs::read_dir(dir.path())?
            .flatten()
            .any(|e| e.file_name().to_string_lossy().starts_with("corrupt-quarantine-"));
        assert!(has_quarantine, "corrupt reconcile queue should be quarantined");

        // Enqueue works cleanly after recovery (under file lock).
        PreprocessorReconcileQueue::enqueue_file_debounced(dir.path(), "docs/ok.txt", 0)?;
        let reloaded = PreprocessorReconcileQueue::due_jobs(dir.path())?;
        assert_eq!(reloaded.len(), 1);
        assert_eq!(reloaded[0].path, "docs/ok.txt");
        PreprocessorReconcileQueue::complete_jobs(dir.path(), &reloaded)?;
        assert!(PreprocessorReconcileQueue::due_jobs(dir.path())?.is_empty());

        // ExplorerBadgeCache must NOT cache Ok(false) (S_FALSE) or errors.
        let probe = Path::new("probe/comp-folder");
        let mut retry_cache = ExplorerBadgeCache::default();
        retry_cache.update_with(probe, BADGE_COMPRESS, |_, _| Ok(false));
        assert_eq!(retry_cache.len(), 0, "S_FALSE must not poison ExplorerBadgeCache");
        retry_cache.update_with(probe, BADGE_COMPRESS, |_, _| Err(anyhow::anyhow!("com err")));
        assert_eq!(retry_cache.len(), 0, "COM error must not poison ExplorerBadgeCache");
        let mut called = 0usize;
        retry_cache.update_with(probe, BADGE_COMPRESS, |_, m| {
            called += 1;
            assert_eq!(m, BADGE_COMPRESS);
            Ok(true)
        });
        assert_eq!(called, 1);
        assert_eq!(retry_cache.len(), 1);
        retry_cache.update_with(probe, BADGE_COMPRESS, |_, _| {
            called += 1;
            Ok(true)
        });
        assert_eq!(called, 1, "cached Ok(true) entry must suppress redundant COM calls");

        // enqueue_file_now must schedule immediately with not_before_unix == 0.
        PreprocessorReconcileQueue::enqueue_file_now(dir.path(), "docs/now.txt")?;
        let now_jobs = PreprocessorReconcileQueue::due_jobs(dir.path())?;
        assert_eq!(now_jobs.len(), 1);
        assert_eq!(now_jobs[0].path, "docs/now.txt");
        assert_eq!(now_jobs[0].not_before_unix, 0);
        PreprocessorReconcileQueue::complete_jobs(dir.path(), &now_jobs)?;

        // ExplorerBadgeCache partial eviction keeps cache bounded without thrashing to 0.
        let mut cache = ExplorerBadgeCache::default();
        for i in 0..(ExplorerBadgeCache::MAX_ENTRIES + 50_000) {
            cache.insert_cached(PathBuf::from(format!("p/{i}")), (i as u32) & 31);
        }
        assert!(cache.len() <= ExplorerBadgeCache::MAX_ENTRIES);
        assert!(
            cache.len() >= ExplorerBadgeCache::MAX_ENTRIES / 2,
            "partial eviction should not wipe cache: len={}",
            cache.len()
        );
        Ok(())
    }

    #[test]
    fn corrupt_reconcile_queue_is_removed_only_after_it_was_quarantined() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let queue = dir.path().join(RECONCILE_QUEUE_FILE);
        fs::write(&queue, b"[{")?;
        let blocked = dir.path().join("not-a-directory");
        fs::write(&blocked, b"")?;
        assert!(PreprocessorReconcileQueue::load_queue(&queue, &blocked).is_err());
        assert_eq!(fs::read(&queue)?, b"[{");

        assert!(PreprocessorReconcileQueue::load_queue(&queue, dir.path())?.is_empty());
        assert!(!queue.exists());
        Ok(())
    }

    // An unreadable queue is not an empty one: writing only the new job would
    // drop the requests that are already in it.
    #[cfg(unix)]
    #[test]
    fn unreadable_reconcile_queue_is_not_replaced_by_a_new_request() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let queue = dir.path().join(RECONCILE_QUEUE_FILE);
        std::os::unix::fs::symlink(dir.path(), &queue)?;
        assert!(PreprocessorReconcileQueue::enqueue_file_debounced(dir.path(), "a.txt", 0).is_err());
        assert!(PreprocessorReconcileQueue::enqueue_file_now(dir.path(), "a.txt").is_err());
        assert!(PreprocessorReconcileQueue::enqueue_directory_now(dir.path(), "a").is_err());
        assert!(fs::symlink_metadata(&queue)?.file_type().is_symlink());
        Ok(())
    }

    #[test]
    fn reconcile_queue_debounce_directory_and_mismatch() -> Result<()> {
        let dir = tempfile::tempdir()?;
        assert!(PreprocessorReconcileQueue::due_jobs(dir.path())?.is_empty());
        assert!(PreprocessorReconcileQueue::next_due_delay(dir.path()).is_none());

        PreprocessorReconcileQueue::enqueue_file_debounced(dir.path(), "Team/a.txt", 30)?;
        let delay = PreprocessorReconcileQueue::next_due_delay(dir.path()).unwrap();
        assert!(delay <= Duration::from_secs(30) && delay >= Duration::from_secs(25));
        assert!(PreprocessorReconcileQueue::due_jobs(dir.path())?.is_empty());

        PreprocessorReconcileQueue::enqueue_directory_now(dir.path(), "Team/Sub")?;
        let due = PreprocessorReconcileQueue::due_jobs(dir.path())?;
        assert_eq!(due.len(), 1);
        assert!(job_matches_file(&due[0], "team/sub/file.bat"));
        assert!(!job_matches_file(&due[0], "team/sub2/file.bat"));
        PreprocessorReconcileQueue::complete_jobs(dir.path(), &due)?;
        assert_eq!(PreprocessorReconcileQueue::load_all(dir.path())?.len(), 1);

        assert!(!codec_mismatch(None, "plain"));
        assert!(!codec_mismatch(Some("plain"), "plain"));
        assert!(codec_mismatch(None, "zstd"));
        assert!(codec_mismatch(Some("gzip"), "zstd"));
        assert!(!codec_mismatch(Some("zstd+crypt"), "zstd+crypt"));

        assert_eq!(mask_from_codec(Some("zstd+crypt"), false, false, false), BADGE_CRYPT | BADGE_COMPRESS);
        assert_eq!(mask_from_codec(None, true, true, true), BADGE_SPLIT | BADGE_PACK | BADGE_PREVIEW);
        Ok(())
    }

    #[test]
    fn decrypt_failure_classification_magic_and_badge_mask() -> Result<()> {
        // Missing key variants take precedence over generic decrypt messages.
        for msg in [
            "encrypted object detected but no crypt key is configured",
            "encrypted file requires the configured crypt key (codec crypt)",
            "cannot download transformed OneDrive file secret.txt (crypt) without configured preprocessor key",
            "transform_encrypt requires transform_crypt_password",
            "missing WPS credential environment variable CLOUDSYNC_KEY (transform_crypt_password)",
            "encrypted WPS file a/b.bin requires decryption key",
        ] {
            assert_eq!(
                classify_decrypt_failure(&anyhow::anyhow!("{msg}")),
                Some(DecryptFailureKind::MissingKey),
                "expected MissingKey for: {msg}"
            );
        }
        // Wrong key / auth failures.
        for msg in [
            "rclone crypt: block authentication failed (wrong password or corrupted data)",
            "rclone crypt: not an encrypted file - bad magic string",
            "decrypt stored content",
            "decryption failed",
        ] {
            assert_eq!(
                classify_decrypt_failure(&anyhow::anyhow!("{msg}")),
                Some(DecryptFailureKind::WrongKey),
                "expected WrongKey for: {msg}"
            );
        }
        // Unrelated failures must not be misclassified as decrypt errors.
        for msg in ["HTTP 503 service unavailable", "connection reset by peer", "disk full"] {
            assert_eq!(classify_decrypt_failure(&anyhow::anyhow!("{msg}")), None);
        }

        // Magic detection requires full 32-byte rclone crypt header.
        assert!(!is_rclone_crypt_magic(b"RCLONE\0\0"));
        assert!(!is_rclone_crypt_magic(&[b'R'; 32]));
        let mut header = vec![0u8; wps365_sdk::transform::CRYPT_HEADER_SIZE];
        header[..8].copy_from_slice(b"RCLONE\0\0");
        assert!(is_rclone_crypt_magic(&header));
        header.extend_from_slice(&[1u8; 20]);
        assert!(is_rclone_crypt_magic(&header));

        let dir = tempfile::tempdir()?;
        let enc_path = dir.path().join("enc.bin");
        let plain_path = dir.path().join("plain.txt");
        let short_path = dir.path().join("short.bin");
        fs::write(&enc_path, &header)?;
        fs::write(&plain_path, b"hello ordinary plaintext file content here!")?;
        fs::write(&short_path, b"RCLONE\0\0")?;
        assert!(file_has_rclone_crypt_magic(&enc_path));
        assert!(!file_has_rclone_crypt_magic(&plain_path));
        assert!(!file_has_rclone_crypt_magic(&short_path));

        // Badge bit 32 (BADGE_DECRYPT_ERROR) must survive ExplorerBadgeCache masking.
        assert_eq!(BADGE_DECRYPT_ERROR, 32);
        assert_eq!(BADGE_ALL_MASK, 63);
        let mut cache = ExplorerBadgeCache::default();
        let probe = Path::new("probe/locked-file");
        cache.update_with(probe, BADGE_CRYPT | BADGE_DECRYPT_ERROR, |_, m| {
            assert_eq!(m, BADGE_CRYPT | BADGE_DECRYPT_ERROR);
            Ok(true)
        });
        assert_eq!(cache.get_cached(probe), Some(BADGE_CRYPT | BADGE_DECRYPT_ERROR));
        Ok(())
    }

    #[test]
    fn high_entropy_extensions_match_cpp_header_and_badges_skip_compressed() -> Result<()> {
        let header_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../windows")
            .join("incompressible_extensions.h");
        let cpp = fs::read_to_string(&header_path)?;
        let start = cpp.find("kHighEntropyExtensions = {{").expect("array start");
        let end = cpp[start..].find("}};").expect("array end") + start;
        let body = &cpp[start..end];
        let mut cpp_list = Vec::new();
        let mut chars = body.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '"' {
                let mut s = String::new();
                for inner in chars.by_ref() {
                    if inner == '"' { break; }
                    s.push(inner);
                }
                cpp_list.push(s);
            }
        }
        let rs_list: Vec<String> = wps365_sdk::transform::HIGH_ENTROPY_EXTENSIONS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(cpp_list, rs_list, "Rust and C++ high-entropy extension lists MUST match 100%");

        let eff = TransformEffectiveV2 { encrypt: true, compress: CompressModeV2::Zstd };
        assert_eq!(
            mask_from_effective_for_path("media/clip.mp4", eff, false, false, false),
            BADGE_CRYPT
        );
        assert_eq!(
            mask_from_effective_for_path("docs/notes.txt", eff, false, false, false),
            BADGE_CRYPT | BADGE_COMPRESS
        );

        let opts = BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "false".into()),
        ]);
        let tx = WorkspaceTransforms::from_config(&opts, &BTreeMap::new())?.unwrap();
        assert_eq!(tx.codec_tag_for_path("photo/a.JPG")?, "plain");
        assert!(!tx.active_for_path("photo/a.JPG")?);
        assert_eq!(tx.codec_tag_for_path("logs/a.log")?, "zstd");
        assert!(tx.active_for_path("logs/a.log")?);
        Ok(())
    }
}


#[cfg(test)]
#[test]
fn desktop_secret_purpose_policy_remains_exact_without_native_secret_reads(){
    let path=Path::new(r"D:\workspace\storage.json");
    let env="CLOUDSYNC_UI_STORAGE_C5A1D0A1_test";
    let credentials=BTreeMap::from([("transform_crypt_password".into(),"ref-a".into()),
        ("transform_crypt_password2".into(),"ref-b".into())]);
    let label=r"CloudSync.ContentKey.v1|profile|D:\workspace\storage.json|ref-a|ref-b|transform_crypt_password";
    assert!(desktop_secret_label_matches(Some(path),"wps",&credentials,"transform_crypt_password",env,"profile",Some(label)));
    assert!(!desktop_secret_label_matches(Some(path),"wps",&credentials,"transform_crypt_password2",env,"profile",Some(label)));
    assert!(!desktop_secret_label_matches(Some(path),"wps",&credentials,"transform_crypt_password",env,"other",Some(label)));
    assert!(!desktop_secret_label_matches(Some(path),"s3",&credentials,"transform_crypt_password",env,"profile",Some(label)));
    assert!(!desktop_secret_label_matches(None,"wps",&credentials,"transform_crypt_password",env,"profile",Some(label)));
    assert!(desktop_secret_label_matches(None,"s3",&credentials,"transform_crypt_password","CLOUDSYNC_UI_STORAGE_regular","profile",None));
}

#[cfg(test)]
mod out07_combo_and_scale_tests {
    use super::*;
    use crate::large_file_chunk::ExternalHashCompatibility;
    use crate::processor_family::ProcessorFamily;
    use crate::storage_config::{Config, ResticRepositoryFormat};
    use crate::upload_source::{StableUploadSource, WorkspaceSourcePolicy};
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::time::Instant;

    struct HashSink {
        hasher: blake3::Hasher,
        bytes: u64,
    }
    impl HashSink {
        fn new() -> Self {
            Self { hasher: blake3::Hasher::new(), bytes: 0 }
        }
        fn finish(self) -> (String, u64) {
            (self.hasher.finalize().to_hex().to_string(), self.bytes)
        }
    }
    impl Write for HashSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.hasher.update(buf);
            self.bytes += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn process_cpu_ms() -> Option<f64> {
        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::FILETIME;
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
            let mut creation = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let mut exit = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let mut kernel = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let mut user = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
            let ok = unsafe { GetProcessTimes(GetCurrentProcess(), &mut creation, &mut exit, &mut kernel, &mut user) };
            if ok != 0 {
                let k = ((kernel.dwHighDateTime as u64) << 32) | (kernel.dwLowDateTime as u64);
                let u = ((user.dwHighDateTime as u64) << 32) | (user.dwLowDateTime as u64);
                return Some(((k + u) as f64) / 10_000.0);
            }
            None
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    #[test]
    fn out07_cloudsync_transform_combo_matrix_and_restic_separation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let work = dir.path().join("work");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&work)?;

        // 1. Plaintext config returns Ok(None) (no transforms active).
        let plain_opts = BTreeMap::from([
            ("transform_encrypt".into(), "false".into()),
            ("transform_compress".into(), "off".into()),
        ]);
        assert!(WorkspaceTransforms::from_config(&plain_opts, &BTreeMap::new())?.is_none());

        // 2. CloudSync family accepts all ExternalHashCompatibility seeds;
        // Restic family strictly rejects both CloudSync transform_* options
        // and cloudsync_checksum_compatibility_seed.
        for compat in [
            ExternalHashCompatibility::Off,
            ExternalHashCompatibility::RcloneMd5OpenListSha256,
            ExternalHashCompatibility::RcloneSha1OpenListSha256,
        ] {
            let cs_cfg = Config {
                backend: "local".into(),
                processor_family: ProcessorFamily::CloudSync,
                restic_native_compression: None,
                restic_repository_format: None,
                cloudsync_checksum_compatibility_seed: Some(compat),
                options: BTreeMap::from([
                    ("transform_compress".into(), "zstd".into()),
                    ("transform_encrypt".into(), "true".into()),
                    ("transform_crypt_password".into(), "secret-pw".into()),
                ]),
                credentials: BTreeMap::new(),
            };
            cs_cfg.validate_processor_family()?;
            cs_cfg.require_processor_family(ProcessorFamily::CloudSync)?;
            assert!(cs_cfg.require_processor_family(ProcessorFamily::Restic).is_err());

            let restic_with_seed = Config {
                backend: "local".into(),
                processor_family: ProcessorFamily::Restic,
                restic_native_compression: Some(3),
                restic_repository_format: Some(ResticRepositoryFormat::NativeBlake3),
                cloudsync_checksum_compatibility_seed: Some(compat),
                options: BTreeMap::new(),
                credentials: BTreeMap::new(),
            };
            assert!(restic_with_seed.validate_processor_family().is_err());
        }
        let restic_with_transform = Config {
            backend: "local".into(),
            processor_family: ProcessorFamily::Restic,
            restic_native_compression: None,
            restic_repository_format: Some(ResticRepositoryFormat::ResticSha256),
            cloudsync_checksum_compatibility_seed: None,
            options: BTreeMap::from([("transform_compress".into(), "zstd".into())]),
            credentials: BTreeMap::new(),
        };
        assert!(restic_with_transform.validate_processor_family().is_err());

        // 3. Cross-feature transform combinations across small-file boundaries
        // (0 B, 1 B, 4096 B, 64 KiB + 1 B) and high-entropy extension skip.
        let combos: &[(&str, BTreeMap<String, String>)] = &[
            ("zstd", BTreeMap::from([
                ("transform_compress".into(), "zstd".into()),
                ("transform_encrypt".into(), "false".into()),
            ])),
            ("gzip", BTreeMap::from([
                ("transform_compress".into(), "gzip".into()),
                ("transform_encrypt".into(), "false".into()),
            ])),
            ("crypt", BTreeMap::from([
                ("transform_compress".into(), "off".into()),
                ("transform_encrypt".into(), "true".into()),
                ("transform_crypt_password".into(), "combo-pass-1".into()),
                ("transform_crypt_password2".into(), "combo-salt-2".into()),
            ])),
            ("zstd+crypt", BTreeMap::from([
                ("transform_compress".into(), "zstd".into()),
                ("transform_encrypt".into(), "true".into()),
                ("transform_crypt_password".into(), "combo-pass-1".into()),
                ("transform_crypt_password2".into(), "combo-salt-2".into()),
            ])),
            ("gzip+crypt", BTreeMap::from([
                ("transform_compress".into(), "gzip".into()),
                ("transform_encrypt".into(), "true".into()),
                ("transform_crypt_password".into(), "combo-pass-1".into()),
                ("transform_crypt_password2".into(), "combo-salt-2".into()),
            ])),
        ];

        let sizes = [0usize, 1, 4096, 64 * 1024 + 1];
        for (label, opts) in combos {
            let tx = WorkspaceTransforms::from_config(opts, &BTreeMap::new())?
                .with_context(|| format!("expected active transforms for {label}"))?;
            for &sz in &sizes {
                let name = format!("{label}_{sz}.txt").replace('+', "_");
                let file_path = root.join(&name);
                let data: Vec<u8> = (0..sz).map(|i| b"CloudSync-OUT07-pattern-0123456789\n"[i % 35]).collect();
                fs::write(&file_path, &data)?;
                let expected_b3 = blake3::hash(&data).to_hex().to_string();

                // Hold an external read-only handle during source admission & streaming.
                let external_ro = fs::File::open(&file_path)?;
                let held = Arc::new(StableUploadSource::open_workspace(
                    &file_path,
                    &root,
                    WorkspaceSourcePolicy { resident_cloud: false, approved_hardlinks: false },
                )?);
                assert!(!held.legacy_file_key().is_empty());
                assert_eq!(held.len(), sz as u64);

                // External readers must still be able to open and read the source file.
                let mut verify_ext = fs::File::open(&file_path)?;
                let mut probe = [0u8; 16];
                let _ = verify_ext.read(&mut probe)?;
                drop(verify_ext);

                if let Some((wire, wire_len, codec, wire_b3)) =
                    tx.prepare_upload_for_path(&name, held.clone(), &expected_b3)?
                {
                    let mut seq = wire.into_sequential_reader();
                    let mut wire_bytes = Vec::new();
                    seq.read_to_end(&mut wire_bytes)?;
                    let verified_wire_b3 = seq.verify_complete()?;
                    assert_eq!(wire_bytes.len() as u64, wire_len);
                    assert_eq!(verified_wire_b3.to_hex().to_string(), wire_b3);
                    if codec.contains("crypt") {
                        assert!(is_rclone_crypt_magic(&wire_bytes), "expected RCLONE magic for {label}/{sz}");
                    } else {
                        assert!(wire_bytes.starts_with(b"CSCOMP\0\x01"), "expected CSCOMP magic for {label}/{sz}");
                    }

                    // Decode via LogicalDownloadWriter directly into HashSink.
                    let mut sink = HashSink::new();
                    let mut dec = LogicalDownloadWriter::new(
                        Some(&tx), Some(codec), None, &name, wire_len, &mut sink,
                    )?;
                    dec.write_all(&wire_bytes)?;
                    let detected = dec.finish()?;
                    let (decoded_b3, decoded_len) = sink.finish();
                    assert_eq!(decoded_len, sz as u64, "decoded len mismatch for {label}/{sz}");
                    assert_eq!(decoded_b3, expected_b3, "decoded BLAKE3 mismatch for {label}/{sz}");
                    assert_eq!(detected, codec, "detected codec mismatch for {label}/{sz}");

                    // Negative checks on crypt & compressed payloads.
                    if codec.contains("crypt") {
                        // Missing key fails closed.
                        let mut no_key_out = Vec::new();
                        let err = decode_any_reader_bounded(None, &name, Some(codec), &wire_bytes[..], wire_len, &mut no_key_out)
                            .expect_err("missing key must fail closed");
                        assert_eq!(classify_decrypt_failure(&err), Some(DecryptFailureKind::MissingKey));

                        // Wrong key fails closed on any non-empty payload (at least one Poly1305 AEAD block;
                        // a 0-byte rclone crypt file contains only the 32-byte magic+nonce header and 0 blocks).
                        if sz > 0 {
                            let wrong_opts = BTreeMap::from([
                                ("transform_encrypt".into(), "true".into()),
                                ("transform_crypt_password".into(), "definitely-wrong-key".into()),
                            ]);
                            let wrong_tx = WorkspaceTransforms::from_config(&wrong_opts, &BTreeMap::new())?.unwrap();
                            let mut wrong_out = Vec::new();
                            let err = decode_any_reader_bounded(Some(&wrong_tx), &name, Some(codec), &wire_bytes[..], wire_len, &mut wrong_out)
                                .expect_err("wrong key must fail closed");
                            assert_eq!(classify_decrypt_failure(&err), Some(DecryptFailureKind::WrongKey));
                        }

                        // Truncated crypt stream fails closed.
                        if wire_bytes.len() > 8 {
                            let truncated = &wire_bytes[..wire_bytes.len() - 4];
                            let mut trunc_out = Vec::new();
                            assert!(decode_any_reader_bounded(
                                Some(&tx), &name, Some(codec), truncated, truncated.len() as u64, &mut trunc_out
                            ).is_err());
                        }
                        // Corrupt magic fails closed when codec is recorded as crypt.
                        let mut bad_magic = wire_bytes.clone();
                        bad_magic[0] ^= 0xFF;
                        let mut bad_out = Vec::new();
                        assert!(decode_any_reader_bounded(
                            Some(&tx), &name, Some(codec), &bad_magic[..], bad_magic.len() as u64, &mut bad_out
                        ).is_err());
                    } else {
                        // Unencrypted CSCOMP decompresses even with transforms = None.
                        let mut plain_out = Vec::new();
                        let (dec_len, _) = decode_any_reader_bounded(
                            None, &name, None, &wire_bytes[..], wire_len, &mut plain_out
                        )?;
                        assert_eq!(dec_len, sz as u64);
                        assert_eq!(plain_out, data);

                        // Truncated CSCOMP fails closed.
                        if wire_bytes.len() > 16 {
                            let truncated = &wire_bytes[..wire_bytes.len() - 2];
                            let mut trunc_out = Vec::new();
                            assert!(decode_any_reader_bounded(
                                None, &name, None, truncated, truncated.len() as u64, &mut trunc_out
                            ).is_err());
                        }
                    }
                } else {
                    // Only compression-only on tiny/incompressible inputs may skip encoding.
                    assert!(!label.contains("crypt"), "encrypted combo {label} must never fall back to plaintext");
                }
                drop(external_ro);
                assert_eq!(fs::read_dir(&work)?.count(), 0, "streaming upload must leave 0 stage files in work dir");
            }

            // High-entropy extension (.mp4) skips compression even in zstd+crypt.
            let mp4 = root.join("clip.mp4");
            let mp4_bytes = vec![0xA5u8; 8192];
            fs::write(&mp4, &mp4_bytes)?;
            let mp4_b3 = blake3::hash(&mp4_bytes).to_hex().to_string();
            let held = Arc::new(StableUploadSource::open_workspace(
                &mp4, &root, WorkspaceSourcePolicy { resident_cloud: false, approved_hardlinks: false },
            )?);
            let planned = tx.prepare_upload_for_path("clip.mp4", held, &mp4_b3)?;
            if label.contains("crypt") {
                let (_, _, codec, _) = planned.expect("encrypted mp4 must still encrypt");
                assert_eq!(codec, "crypt", "mp4 must skip compression and stay crypt-only");
            } else {
                assert!(planned.is_none(), "unencrypted mp4 must skip compression completely");
            }
        }
        Ok(())
    }

    /// Heavy real 512 MiB cold-file (raw & transformed) streaming verification.
    /// Run explicitly with:
    /// `cargo cached-test -p cloudsync-base --target-dir target/seat8-out07 -- out07_cold_512mib_raw_and_transformed_streaming_evidence --ignored --nocapture`
    #[test]
    #[ignore]
    fn out07_cold_512mib_raw_and_transformed_streaming_evidence() -> Result<()> {
        const TOTAL_BYTES: u64 = 512 * 1024 * 1024;
        const BLOCK_LEN: usize = 1024 * 1024;
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("root");
        let work = dir.path().join("work");
        fs::create_dir_all(&root)?;
        fs::create_dir_all(&work)?;

        let file_path = root.join("cold-512mib.log");
        // Write 512 MiB deterministically with compressible structured blocks
        // while computing the reference BLAKE3 once during fixture generation.
        let mut expected_hasher = blake3::Hasher::new();
        {
            let mut f = fs::File::create(&file_path)?;
            let mut block = vec![0u8; BLOCK_LEN];
            for idx in 0..(TOTAL_BYTES / BLOCK_LEN as u64) {
                let tag = format!("CLOUDSYNC-OUT07-512MIB-BLOCK-{idx:04}-PAYLOAD-LINE\n");
                let tag_bytes = tag.as_bytes();
                for chunk in block.chunks_mut(tag_bytes.len()) {
                    let n = chunk.len();
                    chunk.copy_from_slice(&tag_bytes[..n]);
                }
                expected_hasher.update(&block);
                f.write_all(&block)?;
            }
            f.sync_all()?;
        }
        let expected_b3 = expected_hasher.finalize().to_hex().to_string();

        // Open BOTH an external read-only file handle and a parent directory
        // handle BEFORE admission to prove neither blocks source streaming.
        let external_ro = fs::File::open(&file_path)?;
        #[cfg(windows)]
        let _dir_handle = {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            fs::OpenOptions::new()
                .access_mode(0x0080)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&root)?
        };

        // --- Pass 1: Raw 512 MiB streaming read ---
        let raw_cpu_start = process_cpu_ms();
        let raw_wall_start = Instant::now();
        let held_raw = Arc::new(StableUploadSource::open_workspace(
            &file_path,
            &root,
            WorkspaceSourcePolicy { resident_cloud: false, approved_hardlinks: false },
        )?);
        let native_file_id = held_raw.legacy_file_key().to_owned();
        assert!(!native_file_id.is_empty());
        assert_eq!(held_raw.len(), TOTAL_BYTES);

        // Prove no exclusive lock blocks a concurrent external reader.
        let mut concurrent_reader = fs::File::open(&file_path)?;
        let mut head = [0u8; 64];
        concurrent_reader.read_exact(&mut head)?;
        assert!(head.starts_with(b"CLOUDSYNC-OUT07-512MIB-BLOCK-0000"));
        drop(concurrent_reader);

        let mut reader = held_raw.open_reader()?;
        let mut raw_sink = HashSink::new();
        let copied = std::io::copy(&mut reader, &mut raw_sink)?;
        held_raw.verify_unchanged()?;
        let (raw_b3, raw_len) = raw_sink.finish();
        let raw_wall_ms = raw_wall_start.elapsed().as_secs_f64() * 1000.0;
        let raw_cpu_ms = raw_cpu_start.zip(process_cpu_ms()).map(|(a, b)| b - a);
        let raw_stage_files = fs::read_dir(&work)?.count();
        assert_eq!(copied, TOTAL_BYTES);
        assert_eq!(raw_len, TOTAL_BYTES);
        assert_eq!(raw_b3, expected_b3);
        assert_eq!(raw_stage_files, 0);

        // --- Pass 2: Transformed 512 MiB streaming (zstd+crypt) + live streaming decode ---
        let opts = BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "true".into()),
            ("transform_crypt_password".into(), "out07-512mib-key".into()),
            ("transform_crypt_password2".into(), "out07-512mib-salt".into()),
        ]);
        let tx = WorkspaceTransforms::from_config(&opts, &BTreeMap::new())?.unwrap();

        let tx_cpu_start = process_cpu_ms();
        let tx_wall_start = Instant::now();
        let (wire, wire_len, codec, wire_b3) = tx
            .prepare_upload_for_path("cold-512mib.log", held_raw.clone(), &expected_b3)?
            .expect("zstd+crypt must activate for 512 MiB compressible log");
        assert_eq!(codec, "zstd+crypt");
        assert!(wire_len < TOTAL_BYTES, "zstd+crypt wire should compress structured 512 MiB log");

        // Confirm external reader can still read the file while transformed wire streams.
        let mut concurrent_reader2 = fs::File::open(&file_path)?;
        let mut head2 = [0u8; 64];
        concurrent_reader2.read_exact(&mut head2)?;
        assert_eq!(head, head2);
        drop(concurrent_reader2);

        let mut seq = wire.into_sequential_reader();
        let mut decoded_sink = HashSink::new();
        let mut decoder = LogicalDownloadWriter::new(
            Some(&tx),
            Some(codec),
            None,
            "cold-512mib.log",
            wire_len,
            &mut decoded_sink,
        )?;
        let streamed_wire_bytes = std::io::copy(&mut seq, &mut decoder)?;
        let verified_wire_b3 = seq.verify_complete()?;
        let detected = decoder.finish()?;
        let (decoded_b3, decoded_len) = decoded_sink.finish();
        held_raw.verify_unchanged()?;
        let tx_wall_ms = tx_wall_start.elapsed().as_secs_f64() * 1000.0;
        let tx_cpu_ms = tx_cpu_start.zip(process_cpu_ms()).map(|(a, b)| b - a);
        let tx_stage_files = fs::read_dir(&work)?.count();

        assert_eq!(streamed_wire_bytes, wire_len);
        assert_eq!(verified_wire_b3.to_hex().to_string(), wire_b3);
        assert_eq!(detected, "zstd+crypt");
        assert_eq!(decoded_len, TOTAL_BYTES);
        assert_eq!(decoded_b3, expected_b3);
        assert_eq!(tx_stage_files, 0);
        drop(external_ro);

        eprintln!(
            "OUT07_512MIB_EVIDENCE native_file_id={native_file_id} length={TOTAL_BYTES} content_blake3={expected_b3} \
             raw_stage_files={raw_stage_files} raw_wall_ms={raw_wall_ms:.2} raw_cpu_ms={raw_cpu_ms:?} \
             tx_codec={codec} tx_wire_len={wire_len} tx_wire_blake3={wire_b3} tx_stage_files={tx_stage_files} \
             tx_wall_ms={tx_wall_ms:.2} tx_cpu_ms={tx_cpu_ms:?}"
        );
        Ok(())
    }
}
