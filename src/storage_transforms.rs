//! Shared dynamic transparent preprocessor helper across all storage drivers
//! (WPS 365, OneDrive, Google Drive, Direct WebDAV/S3/FTP/FTPS/SFTP, Serve).
//!
//! Uses `cloudsync_transfer_io::file` (IOCP overlapped I/O on Windows) and never
//! locks an existing workspace against switching compression/encryption rules.
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use wps365_sdk::transform::{CompressModeV2, TransformEffectiveV2, TransformPolicyV2};

pub(crate) const POLICY_RELOAD_FILE: &str = "policy.reload";
pub(crate) const RECONCILE_QUEUE_FILE: &str = "preprocessor-reconcile.json";
pub(crate) const FILE_REUPLOAD_DEBOUNCE_SECS: u64 = 30;
const KEY_PURPOSE_PREFIX: &str = "CloudSync.ContentKey.v1|";
const MANAGED_SECRET_PREFIX: &str = "CLOUDSYNC_UI_STORAGE_";
const TAGGED_KEY_PREFIX: &str = "CLOUDSYNC_UI_STORAGE_C5A1D0A1";

/// Resolve a storage credential referenced by env-var name. Checks the process
/// environment first, then on Windows reads the DPAPI-protected entry written
/// by CloudSyncDesktop into `HKCU\Software\CloudSync\Desktop` (or the active
/// profile subkey) so running daemons can hot-reload newly saved encryption keys
/// without restarting or mutating process-wide environment variables.
pub(crate) fn resolve_storage_secret(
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
    #[cfg(windows)]
    {
        if env_name.starts_with(MANAGED_SECRET_PREFIX) {
            if let Some(secret) = read_desktop_dpapi_secret(storage_path, backend, credentials, cred_key, env_name)? {
                return Ok(Some(secret));
            }
        }
    }
    let _ = (storage_path, backend, credentials, cred_key);
    Ok(None)
}

#[cfg(windows)]
fn read_desktop_dpapi_secret(
    storage_path: Option<&Path>,
    backend: &str,
    credentials: &BTreeMap<String, String>,
    cred_key: &str,
    env_name: &str,
) -> Result<Option<String>> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CryptUnprotectData, CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN,
    };
    use windows_sys::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_BINARY};
    use zeroize::Zeroizing;

    fn wide_z(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }
    fn lexically_normal_win(p: &Path) -> String {
        let mut s = p.to_string_lossy().replace('/', "\\");
        while s.len() > 3 && s.ends_with('\\') {
            s.pop();
        }
        s
    }

    let profile = std::env::var("CLOUDSYNC_DESKTOP_PROFILE")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".to_owned());
    let reg_subkey = if profile == "default" {
        "Software\\CloudSync\\Desktop".to_owned()
    } else {
        format!("Software\\CloudSync\\Desktop\\Profiles\\{profile}")
    };
    let subkey_w = wide_z(&reg_subkey);
    let val_w = wide_z(env_name);

    let mut bytes_len: u32 = 0;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            val_w.as_ptr(),
            RRF_RT_REG_BINARY,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut bytes_len,
        )
    };
    if rc == ERROR_FILE_NOT_FOUND || rc == ERROR_PATH_NOT_FOUND {
        return Ok(None);
    }
    if rc != ERROR_SUCCESS || bytes_len == 0 || bytes_len > 131_072 {
        return Ok(None);
    }
    let mut encrypted = vec![0u8; bytes_len as usize];
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            val_w.as_ptr(),
            RRF_RT_REG_BINARY,
            ptr::null_mut(),
            encrypted.as_mut_ptr().cast(),
            &mut bytes_len,
        )
    };
    if rc != ERROR_SUCCESS {
        return Ok(None);
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: bytes_len,
        pbData: encrypted.as_mut_ptr(),
    };
    let mut plain = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    let mut desc_ptr: *mut u16 = ptr::null_mut();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            &mut desc_ptr,
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut plain,
        )
    };
    if ok == 0 || plain.pbData.is_null() {
        return Ok(None);
    }
    let result = (|| -> Option<String> {
        let label = if !desc_ptr.is_null() {
            let mut len = 0usize;
            while len < 4096 && unsafe { *desc_ptr.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(desc_ptr, len) };
            Some(String::from_utf16_lossy(slice))
        } else {
            None
        };
        let scoped = backend == "wps"
            && matches!(cred_key, "transform_crypt_password" | "transform_crypt_password2")
            && env_name.starts_with(TAGGED_KEY_PREFIX);
        if scoped {
            let storage = storage_path?;
            let primary_ref = credentials.get("transform_crypt_password")?;
            let secondary_ref = credentials
                .get("transform_crypt_password2")
                .map(String::as_str)
                .unwrap_or("");
            let expected = format!(
                "{KEY_PURPOSE_PREFIX}{profile}|{}|{primary_ref}|{secondary_ref}|{cred_key}",
                lexically_normal_win(storage)
            );
            if !label.as_deref().is_some_and(|l| l.eq_ignore_ascii_case(&expected)) {
                return None;
            }
        } else if label.as_deref().is_some_and(|l| l.starts_with(KEY_PURPOSE_PREFIX)) {
            return None;
        }
        if plain.cbData % 2 != 0 {
            return None;
        }
        let u16_len = (plain.cbData / 2) as usize;
        let raw_u16 = unsafe { std::slice::from_raw_parts(plain.pbData.cast::<u16>(), u16_len) };
        let value = Zeroizing::new(String::from_utf16(raw_u16).ok()?);
        if value.is_empty() {
            None
        } else {
            Some((*value).clone())
        }
    })();
    unsafe {
        if !plain.pbData.is_null() {
            std::ptr::write_bytes(plain.pbData, 0, plain.cbData as usize);
            LocalFree(plain.pbData.cast());
        }
        if !desc_ptr.is_null() {
            LocalFree(desc_ptr.cast());
        }
    }
    Ok(result)
}

pub(crate) struct WorkspaceTransforms {
    policy: TransformPolicyV2,
}

impl WorkspaceTransforms {
    /// Load a workspace transform policy from storage `options` and `credentials`.
    /// Returns `Ok(None)` when no transform option and no crypt key are configured.
    pub(crate) fn from_config(
        options: &BTreeMap<String, String>,
        credentials: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        Self::from_config_with_context(None, "", options, credentials)
    }

    pub(crate) fn from_config_with_context(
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
        let policy = TransformPolicyV2::from_sources_with_resolver(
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

    pub(crate) fn policy(&self) -> &TransformPolicyV2 {
        &self.policy
    }

    pub(crate) fn any_active(&self) -> bool {
        self.policy.any_active()
    }

    pub(crate) fn crypt_key_fingerprint(&self) -> Option<String> {
        self.policy.crypt_key_fingerprint()
    }

    pub(crate) fn codec_tag_for_path(&self, relative_path: &str) -> Result<&'static str> {
        Ok(self.policy.resolve(relative_path)?.codec_tag())
    }

    pub(crate) fn active_for_path(&self, relative_path: &str) -> Result<bool> {
        Ok(self.policy.resolve(relative_path)?.active())
    }

    /// Encode `src` into a temporary file inside `work` according to the current
    /// policy for `relative_path`. Returns `Ok(None)` when the path is plaintext.
    pub(crate) fn encode_for_path(
        &self,
        relative_path: &str,
        src: &Path,
        work: &Path,
    ) -> Result<Option<(tempfile::NamedTempFile, u64, &'static str)>> {
        let Some(tx) = self.policy.transform_for_path(relative_path)? else {
            return Ok(None);
        };
        let cfg = tx.config();
        let codec = TransformEffectiveV2 {
            encrypt: cfg.encrypt,
            compress: cfg.compress,
        }
        .codec_tag();
        let (staged, size) = tx.encode_to_temp(src, work)?;
        Ok(Some((staged, size, codec)))
    }

    /// Decode `src` into `dst` using the recorded codec tag when known, or
    /// magic-byte auto-detection for legacy/untagged objects.
    pub(crate) fn decode_to_file(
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

/// Touch `<state_dir>/policy.reload` so any running sync daemon wakes up within
/// ~250ms and reloads preprocessor rules without reconnecting.
pub(crate) fn touch_policy_reload(state_dir: &Path) {
    let marker = state_dir.join(POLICY_RELOAD_FILE);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .to_string();
    let _ = fs::write(marker, stamp);
}

pub(crate) fn policy_reload_pending(state_dir: &Path) -> bool {
    state_dir.join(POLICY_RELOAD_FILE).try_exists().unwrap_or(false)
}

/// Watches a workspace's storage JSON config and `policy.reload` marker so all
/// storage drivers hot-reload preprocessor rules seamlessly on every pass.
pub(crate) struct TransformReloader {
    storage_path: Option<PathBuf>,
    state_dir: PathBuf,
    last_stamp: Option<(Option<SystemTime>, u64, String)>,
}

impl TransformReloader {
    pub(crate) fn new(state_dir: PathBuf, storage_path: Option<PathBuf>) -> Self {
        let last_stamp = storage_path.as_deref().and_then(Self::read_stamp);
        Self {
            storage_path,
            state_dir,
            last_stamp,
        }
    }

    pub(crate) fn storage_path(&self) -> Option<&Path> {
        self.storage_path.as_deref()
    }

    pub(crate) fn set_storage_path(&mut self, path: PathBuf) {
        self.last_stamp = Self::read_stamp(&path);
        self.storage_path = Some(path);
    }

    fn read_stamp(path: &Path) -> Option<(Option<SystemTime>, u64, String)> {
        let meta = fs::metadata(path).ok()?;
        let bytes = fs::read(path).ok()?;
        let raw = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        let digest = blake3::hash(raw).to_hex().to_string();
        Some((meta.modified().ok(), meta.len(), digest))
    }

    /// Consume `policy.reload` if present and return `Ok(Some(config))` when the
    /// storage JSON changed since the last observed stamp.
    pub(crate) fn reload_if_changed(&mut self) -> Result<Option<crate::remote_store::Config>> {
        let Some(path) = self.storage_path.clone() else {
            return Ok(None);
        };
        let marker = self.state_dir.join(POLICY_RELOAD_FILE);
        let signaled = marker.is_file();
        let Some(next_stamp) = Self::read_stamp(&path) else {
            return Ok(None);
        };
        if !signaled && self.last_stamp.as_ref().is_some_and(|old| old.2 == next_stamp.2) {
            return Ok(None);
        }
        let changed = self.last_stamp.as_ref().is_none_or(|old| old.2 != next_stamp.2);
        if !changed {
            if signaled {
                let _ = fs::remove_file(&marker);
            }
            return Ok(None);
        }
        let cfg = crate::remote_store::Config::read_or_recover(&path, Some(&self.state_dir))
            .with_context(|| format!("reload storage config {}", path.display()))?;
        self.last_stamp = Some(next_stamp);
        if signaled {
            let _ = fs::remove_file(&marker);
        }
        Ok(Some(cfg))
    }
}

/// Bitmask for Explorer preprocessor badges (`#241..#245` / custom IDs `9011..=9015`).
pub(crate) const BADGE_CRYPT: u32 = 1;
pub(crate) const BADGE_COMPRESS: u32 = 2;
pub(crate) const BADGE_PACK: u32 = 4;
pub(crate) const BADGE_PREVIEW: u32 = 8;
pub(crate) const BADGE_SPLIT: u32 = 16;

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

pub(crate) fn mask_from_effective(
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

/// Session-local cache of published Explorer preprocessor badges so steady-state
/// passes perform zero COM calls for unchanged items.
#[derive(Default)]
pub(crate) struct ExplorerBadgeCache {
    last: HashMap<PathBuf, u32>,
}

impl ExplorerBadgeCache {
    pub(crate) const MAX_ENTRIES: usize = 262_144;

    pub(crate) fn update(&mut self, path: &Path, mask: u32) {
        let mask = mask & 31;
        if self.last.get(path).copied() == Some(mask) {
            return;
        }
        if crate::cloud::shell_processor_badges(path, mask).is_ok() {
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
        self.last.insert(path, mask & 31);
    }

    pub(crate) fn len(&self) -> usize {
        self.last.len()
    }

    pub(crate) fn get_cached(&self, path: &Path) -> Option<u32> {
        self.last.get(path).copied()
    }

    pub(crate) fn clear(&mut self) {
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
pub(crate) struct ReconcileJob {
    pub path: String,
    pub kind: ReconcileKind,
    pub not_before_unix: u64,
    pub requested_at_unix: u64,
}

pub(crate) fn codec_mismatch(recorded: Option<&str>, desired: &str) -> bool {
    fn norm(s: &str) -> &str {
        let t = s.trim();
        if t.is_empty() { "plain" } else { t }
    }
    norm(recorded.unwrap_or("plain")) != norm(desired)
}

pub(crate) fn job_matches_file(job: &ReconcileJob, rel_file: &str) -> bool {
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

pub(crate) struct PreprocessorReconcileQueue;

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
        let path = Self::queue_path(state_dir);
        let bytes = match fs::File::open(&path) {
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
                let _ = crate::db_recovery::quarantine_file(state_dir, &path, false);
                let _ = fs::remove_file(&path);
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
    pub(crate) fn enqueue_file_debounced(
        state_dir: &Path,
        rel_path: &str,
        delay_secs: u64,
    ) -> Result<()> {
        let norm = rel_path.replace('\\', "/").trim_matches('/').to_owned();
        if norm.is_empty() {
            return Ok(());
        }
        Self::with_lock(state_dir, || {
            let mut jobs = Self::load_all(state_dir).unwrap_or_default();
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

    /// Immediately request reconciliation of all existing files under a directory
    /// (or `""` for the entire workspace) whose stored codec disagrees with the
    /// current effective policy.
    pub(crate) fn enqueue_directory_now(state_dir: &Path, rel_dir: &str) -> Result<()> {
        let norm = rel_dir.replace('\\', "/").trim_matches('/').to_owned();
        Self::with_lock(state_dir, || {
            let mut jobs = Self::load_all(state_dir).unwrap_or_default();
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

    pub(crate) fn next_due_delay(state_dir: &Path) -> Option<Duration> {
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

    pub(crate) fn due_jobs(state_dir: &Path) -> Result<Vec<ReconcileJob>> {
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
    pub(crate) fn complete_jobs(state_dir: &Path, completed: &[ReconcileJob]) -> Result<()> {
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
    fn dynamic_mixed_codecs_roundtrip_safely() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain_src = dir.path().join("plain.txt");
        fs::write(&plain_src, b"hello plaintext world across dynamic toggle")?;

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
}
