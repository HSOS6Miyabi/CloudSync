//! Revocable public share links with atomic persistence, TTL, optional
//! salted password verification (constant-time), and download limits.
use super::backend::valid;
use anyhow::{anyhow, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use protocol_digest::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const SCHEMA_VERSION: u32 = 1;
const LEGACY_PASSWORD_ROUNDS: usize = 4096;
const SCRYPT_PREFIX: &str = "scrypt:17:8:1:";
// Limit scrypt to one 128 MiB working set, including after request cancellation.
static PASSWORD_WORK: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);
const MAX_SHARES: usize = 4096;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ShareFile {
    version: u32,
    shares: Vec<ShareEntry>,
}

impl Default for ShareFile {
    fn default() -> Self {
        Self {
            version: SCHEMA_VERSION,
            shares: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct ShareEntry {
    pub id: String,
    token_salt: String,
    token_hash: String,
    pub token_prefix: String,
    pub path: String,
    pub is_dir: bool,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    password_salt: Option<String>,
    password_hash: Option<String>,
    pub max_downloads: Option<u64>,
    pub downloads: u64,
    pub allow_zip: bool,
}

/// Public representation returned to authenticated admins.
/// Never exposes password hashes/salts or raw token hashes/salts.
#[derive(Clone, Debug, Serialize)]
pub(super) struct ShareView {
    pub id: String,
    pub token_prefix: String,
    pub path: String,
    pub is_dir: bool,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub has_password: bool,
    /// Existing record retained but inaccessible unless explicitly upgraded.
    pub requires_legacy_hash_upgrade: bool,
    pub max_downloads: Option<u64>,
    pub downloads: u64,
    pub allow_zip: bool,
    pub expired: bool,
    pub exhausted: bool,
}

#[derive(Clone, Debug, Serialize)]
pub(super) struct CreatedShare {
    pub share: ShareView,
    pub token: String,
    pub url: String,
}

#[derive(Clone, Debug)]
pub(super) struct CreateRequest {
    pub path: String,
    pub is_dir: bool,
    pub ttl_secs: Option<u64>,
    pub password: Option<String>,
    pub max_downloads: Option<u64>,
    pub allow_zip: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ShareError {
    NotFound,
    Expired,
    LimitReached,
    PasswordRequired,
    WrongPassword,
    LegacyUpgradeFailed,
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotFound => "share link not found",
            Self::Expired => "share link expired",
            Self::LimitReached => "share download limit reached",
            Self::PasswordRequired => "share password required",
            Self::WrongPassword => "invalid share password",
            Self::LegacyUpgradeFailed => "share hash upgrade could not be persisted",
        })
    }
}

impl std::error::Error for ShareError {}

impl ShareError {
    pub fn status(&self) -> axum::http::StatusCode {
        use axum::http::StatusCode as C;
        match self {
            Self::NotFound => C::NOT_FOUND,
            Self::Expired => C::GONE,
            Self::LimitReached => C::TOO_MANY_REQUESTS,
            Self::PasswordRequired => C::UNAUTHORIZED,
            Self::WrongPassword => C::FORBIDDEN,
            Self::LegacyUpgradeFailed => C::SERVICE_UNAVAILABLE,
        }
    }
}

pub(super) struct AuthorizedShare {
    pub view: ShareView,
    token_hash: String,
}

pub(super) struct ShareStore {
    file: PathBuf,
    inner: Mutex<ShareFile>,
    upgrade_legacy_hashes: bool,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn random_hex(bytes: usize) -> Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| anyhow!("random source failed: {e}"))?;
    let mut out = String::with_capacity(bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn hash_token(salt: &str, token: &str) -> String {
    let mut h = blake3::Hasher::new_derive_key("CloudSync public share token v2");
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(token.as_bytes());
    format!("blake3:{}", h.finalize().to_hex())
}

// Verification for explicit legacy upgrades only. Never retry a tagged hash as v1.
fn is_legacy_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_native_token_hash(value: &str) -> bool {
    value.strip_prefix("blake3:").is_some_and(is_legacy_hash)
}

impl ShareEntry {
    fn requires_legacy_hash_upgrade(&self) -> bool {
        is_legacy_hash(&self.token_hash)
            || self.password_hash.as_deref().is_some_and(is_legacy_hash)
    }
}

fn legacy_hash_token(salt: &str, token: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"cloudsync-share-token-v1:");
    h.update(salt.as_bytes());
    h.update(b":");
    h.update(token.as_bytes());
    ::hex::encode(h.finalize())
}

fn legacy_hash_password(salt: &str, password: &str) -> String {
    let pw = Zeroizing::new(password.as_bytes().to_vec());
    let mut state = {
        let mut h = Sha256::new();
        h.update(b"cloudsync-share-pw-v1:");
        h.update(salt.as_bytes());
        h.update(b":");
        h.update(&*pw);
        h.finalize()
    };
    for i in 1..LEGACY_PASSWORD_ROUNDS {
        let mut h = Sha256::new();
        h.update(state);
        h.update(salt.as_bytes());
        h.update(&(i as u32).to_le_bytes());
        h.update(&*pw);
        state = h.finalize();
    }
    ::hex::encode(state)
}

async fn password_digest(salt: String, password: &str, legacy: bool) -> Result<String> {
    let permit = PASSWORD_WORK.acquire().await?;
    let password = Zeroizing::new(password.to_owned());
    let (send, receive) = tokio::sync::oneshot::channel();
    rayon::spawn(move || {
        let _permit = permit;
        let derive = || -> Result<String> {
            if legacy {
                return Ok(legacy_hash_password(&salt, &password));
            }
            let params = scrypt::Params::new(17, 8, 1).map_err(|_| anyhow!("invalid scrypt parameters"))?;
            let mut key = Zeroizing::new([0u8; 32]);
            scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut key[..])
                .map_err(|_| anyhow!("share password derivation failed"))?;
            use base64::Engine;
            Ok(format!("{SCRYPT_PREFIX}{}", base64::engine::general_purpose::STANDARD.encode(&key[..])))
        };
        let _ = send.send(derive());
    });
    receive.await?
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn to_view(e: &ShareEntry, now: u64) -> ShareView {
    ShareView {
        id: e.id.clone(),
        token_prefix: e.token_prefix.clone(),
        path: e.path.clone(),
        is_dir: e.is_dir,
        created_at: e.created_at,
        expires_at: e.expires_at,
        has_password: e.password_hash.is_some(),
        requires_legacy_hash_upgrade: e.requires_legacy_hash_upgrade(),
        max_downloads: e.max_downloads,
        downloads: e.downloads,
        allow_zip: e.allow_zip,
        expired: e.expires_at.is_some_and(|exp| now >= exp),
        exhausted: e.max_downloads.is_some_and(|max| e.downloads >= max),
    }
}

pub(super) fn validate_share_path(p: &str) -> Result<String> {
    let trimmed = p.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    ensure!(valid(trimmed), "invalid share path");
    ensure!(
        !trimmed
            .split('/')
            .any(|seg| seg == "." || seg == ".." || seg.is_empty()),
        "invalid share path segment"
    );
    Ok(trimmed.to_owned())
}

/// Resolve a relative subpath inside a shared root without allowing escape.
pub(super) fn resolve_subpath(share_path: &str, is_dir: bool, sub: &str) -> Result<String> {
    let sub = sub.trim_matches('/');
    if sub.is_empty() {
        return Ok(share_path.to_owned());
    }
    ensure!(is_dir, "cannot traverse beneath a file share");
    ensure!(
        !sub.contains('\\') && !sub.contains(':') && !sub.contains('\0'),
        "invalid subpath characters"
    );
    ensure!(valid(sub), "invalid subpath");
    ensure!(
        !sub.split('/')
            .any(|seg| seg == "." || seg == ".." || seg.is_empty()),
        "subpath escape rejected"
    );
    if share_path.is_empty() {
        Ok(sub.to_owned())
    } else {
        Ok(format!("{share_path}/{sub}"))
    }
}

impl ShareStore {
    pub fn open(state_dir: &Path) -> Result<Self> {
        Self::open_mode(state_dir, false)
    }

    /// Local administrator opt-in: verify old credentials only to upgrade the
    /// authenticated record. Opening/listing never modifies legacy records.
    pub fn open_for_legacy_hash_upgrade(state_dir: &Path) -> Result<Self> {
        Self::open_mode(state_dir, true)
    }

    fn open_mode(state_dir: &Path, upgrade_legacy_hashes: bool) -> Result<Self> {
        std::fs::create_dir_all(state_dir)?;
        let file = state_dir.join("shares.json");
        let bak = state_dir.join("shares.json.bak");
        let loaded = if file.try_exists()? {
            let parsed = std::fs::File::open(&file).ok().and_then(|f| {
                use std::io::Read;
                let mut bytes = Vec::new();
                f.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes).ok()?;
                let trimmed = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
                serde_json::from_slice::<ShareFile>(trimmed).ok()
            });
            if let Some(sf) = parsed {
                sf
            } else {
                cloudsync_base::db_recovery::quarantine_file(state_dir, &file, false)
                    .context("back up the unreadable share list; original kept")?;
                let restored = std::fs::File::open(&bak).ok().and_then(|f| {
                    use std::io::Read;
                    let mut bytes = Vec::new();
                    f.take(4 * 1024 * 1024 + 1).read_to_end(&mut bytes).ok()?;
                    serde_json::from_slice::<ShareFile>(&bytes).ok()
                });
                if let Some(sf) = restored {
                    std::fs::copy(&bak, &file).context("restore the share list")?;
                    cloudsync_base::sync_protocol::emit_auto_repair("serve-shares", "restored-backup", true, "shares.json");
                    sf
                } else {
                    cloudsync_base::sync_protocol::emit_auto_repair("serve-shares", "quarantined-corrupt-reset", true, "shares.json");
                    ShareFile::default()
                }
            }
        } else {
            ShareFile::default()
        };
        Ok(Self {
            file,
            inner: Mutex::new(loaded),
            upgrade_legacy_hashes,
        })
    }

    fn persist_locked(&self, data: &ShareFile) -> Result<()> {
        let dir = self.file.parent().context("missing shares parent dir")?;
        let bytes = serde_json::to_vec_pretty(data)?;
        let mut tmp = tempfile::Builder::new()
            .prefix(".shares-")
            .suffix(".tmp")
            .tempfile_in(dir)?;
        use std::io::Write;
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        if self.file.is_file() {
            std::fs::copy(&self.file, self.file.with_extension("json.bak"))
                .context("back up the share list; original kept")?;
        }
        tmp.persist(&self.file).map_err(|e| e.error)?;
        Ok(())
    }

    pub async fn create(&self, req: CreateRequest) -> Result<CreatedShare> {
        let path = validate_share_path(&req.path)?;
        let (password_salt, password_hash) = match req.password.as_deref() {
            Some(pw) if !pw.is_empty() => {
                let salt = random_hex(16)?;
                let hash = password_digest(salt.clone(), pw, false).await?;
                (Some(salt), Some(hash))
            }
            _ => (None, None),
        };
        let mut data = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_secs();
        // Opportunistically drop long-expired entries if table is full.
        if data.shares.len() >= MAX_SHARES {
            data.shares
                .retain(|s| s.expires_at.is_none_or(|exp| now < exp));
        }
        ensure!(data.shares.len() < MAX_SHARES, "share limit reached");
        let id = random_hex(8)?;
        let token = random_hex(24)?; // 48 hex chars = 192 bits of entropy
        let token_salt = random_hex(16)?;
        let token_hash = hash_token(&token_salt, &token);
        let token_prefix = token[..8].to_owned();
        let expires_at = req
            .ttl_secs
            .filter(|&ttl| ttl > 0)
            .and_then(|ttl| now.checked_add(ttl));
        let entry = ShareEntry {
            id,
            token_salt,
            token_hash,
            token_prefix,
            path,
            is_dir: req.is_dir,
            created_at: now,
            expires_at,
            password_salt,
            password_hash,
            max_downloads: req.max_downloads.filter(|&m| m > 0),
            downloads: 0,
            allow_zip: req.allow_zip && req.is_dir,
        };
        let view = to_view(&entry, now);
        data.shares.push(entry);
        if let Err(e) = self.persist_locked(&data) {
            data.shares.pop();
            return Err(e);
        }
        let url = format!("/s/{token}");
        Ok(CreatedShare {
            share: view,
            token,
            url,
        })
    }

    pub fn list(&self) -> Vec<ShareView> {
        let data = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = now_secs();
        data.shares.iter().map(|e| to_view(e, now)).collect()
    }

    pub fn revoke(&self, id: &str) -> Result<bool> {
        let mut data = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pos) = data.shares.iter().position(|e| e.id == id) else {
            return Ok(false);
        };
        let removed = data.shares.remove(pos);
        if let Err(e) = self.persist_locked(&data) {
            data.shares.insert(pos, removed);
            return Err(e);
        }
        Ok(true)
    }

    // Only creation, removal and quota updates can change entries. Bind the
    // grant to an immutable share generation and recheck it after the KDF
    // and again at download admission, without repeating expensive work.
    pub async fn authorize(
        &self,
        token: &str,
        password: Option<&str>,
    ) -> Result<AuthorizedShare, ShareError> {
        if token.len() != 48 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(ShareError::NotFound);
        }
        let entry = {
            let data = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            let mut matched = None;
            for entry in &data.shares {
                if !self.upgrade_legacy_hashes && entry.requires_legacy_hash_upgrade() {
                    continue;
                }
                // A prefix match is only a prefilter, never authentication.
                // It also avoids hashing unrelated entries during explicit
                // migration, without calculating a second fingerprint.
                if entry.token_prefix != token[..8] {
                    continue;
                }
                let candidate = if is_native_token_hash(&entry.token_hash) {
                    hash_token(&entry.token_salt, token)
                } else if self.upgrade_legacy_hashes && is_legacy_hash(&entry.token_hash) {
                    legacy_hash_token(&entry.token_salt, token)
                } else {
                    continue;
                };
                if ct_eq_hex(&candidate, &entry.token_hash) {
                    matched = Some(entry);
                }
            }
            matched.ok_or(ShareError::NotFound)?.clone()
        };
        if entry.expires_at.is_some_and(|exp| now_secs() >= exp) {
            return Err(ShareError::Expired);
        }
        let mut upgraded_password = None;
        match (&entry.password_salt, &entry.password_hash) {
            (None, None) => {}
            (Some(salt), Some(expected)) => {
                let pw = password.filter(|s| !s.is_empty()).ok_or(ShareError::PasswordRequired)?;
                let legacy = is_legacy_hash(expected);
                if legacy && !self.upgrade_legacy_hashes {
                    return Err(ShareError::NotFound);
                }
                if !legacy && !expected.starts_with(SCRYPT_PREFIX) {
                    return Err(ShareError::WrongPassword);
                }
                let actual = password_digest(salt.clone(), pw, legacy).await
                    .map_err(|_| ShareError::WrongPassword)?;
                if !ct_eq_hex(&actual, expected) {
                    return Err(ShareError::WrongPassword);
                }
                if legacy {
                    // Explicit migration uses the authenticated password for a
                    // new memory-hard verifier; no legacy grant is published.
                    let salt = random_hex(16).map_err(|_| ShareError::LegacyUpgradeFailed)?;
                    let hash = password_digest(salt.clone(), pw, false).await
                        .map_err(|_| ShareError::LegacyUpgradeFailed)?;
                    upgraded_password = Some((salt, hash));
                }
            }
            _ => return Err(ShareError::WrongPassword),
        }
        let entry = if entry.requires_legacy_hash_upgrade() {
            let upgraded_token = if is_legacy_hash(&entry.token_hash) {
                let salt = random_hex(16).map_err(|_| ShareError::LegacyUpgradeFailed)?;
                let hash = hash_token(&salt, token);
                Some((salt, hash))
            } else {
                None
            };
            self.upgrade_verified_hashes(&entry, upgraded_token, upgraded_password)?
        } else {
            entry
        };
        let mut grant = AuthorizedShare {
            view: to_view(&entry, now_secs()),
            token_hash: entry.token_hash,
        };
        grant.view = self.check_grant(&grant, false)?;
        Ok(grant)
    }

    // Requalify the exact credential tuple after the KDF, preserving any
    // concurrent quota updates. Never recreate a removed or changed record.
    fn upgrade_verified_hashes(
        &self,
        expected: &ShareEntry,
        token: Option<(String, String)>,
        password: Option<(String, String)>,
    ) -> Result<ShareEntry, ShareError> {
        if !self.upgrade_legacy_hashes
            || is_legacy_hash(&expected.token_hash) != token.is_some()
            || expected.password_hash.as_deref().is_some_and(is_legacy_hash) != password.is_some()
        {
            return Err(ShareError::LegacyUpgradeFailed);
        }
        let mut data = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let idx = data.shares.iter().position(|e| {
            e.id == expected.id
                && e.token_prefix == expected.token_prefix
                && e.token_salt == expected.token_salt
                && ct_eq_hex(&e.token_hash, &expected.token_hash)
                && e.password_salt == expected.password_salt
                && e.password_hash == expected.password_hash
        }).ok_or(ShareError::NotFound)?;
        if data.shares[idx].expires_at.is_some_and(|exp| now_secs() >= exp) {
            return Err(ShareError::Expired);
        }
        let old = data.shares[idx].clone();
        if let Some((salt, hash)) = token {
            data.shares[idx].token_salt = salt;
            data.shares[idx].token_hash = hash;
        }
        if let Some((salt, hash)) = password {
            data.shares[idx].password_salt = Some(salt);
            data.shares[idx].password_hash = Some(hash);
        }
        if self.persist_locked(&data).is_err() {
            data.shares[idx] = old;
            return Err(ShareError::LegacyUpgradeFailed);
        }
        Ok(data.shares[idx].clone())
    }

    pub fn consume(&self, grant: &AuthorizedShare) -> Result<ShareView, ShareError> {
        self.check_grant(grant, true)
    }

    fn check_grant(&self, grant: &AuthorizedShare, consume_download: bool) -> Result<ShareView, ShareError> {
        let mut data = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let idx = data.shares.iter().position(|e| {
            e.id == grant.view.id && ct_eq_hex(&e.token_hash, &grant.token_hash)
        }).ok_or(ShareError::NotFound)?;
        let now = now_secs();
        let entry = &data.shares[idx];
        if entry.expires_at.is_some_and(|exp| now >= exp) {
            return Err(ShareError::Expired);
        }
        if consume_download
            && entry
                .max_downloads
                .is_some_and(|max| entry.downloads >= max)
        {
            return Err(ShareError::LimitReached);
        }
        if consume_download {
            data.shares[idx].downloads = data.shares[idx].downloads.saturating_add(1);
            if self.persist_locked(&data).is_err() {
                data.shares[idx].downloads = data.shares[idx].downloads.saturating_sub(1);
                return Err(ShareError::LimitReached);
            }
        }
        Ok(to_view(&data.shares[idx], now))
    }

    #[cfg(test)]
    fn expire_for_test(&self, id: &str, ts: u64) {
        let mut data = self.inner.lock().unwrap();
        if let Some(e) = data.shares.iter_mut().find(|e| e.id == id) {
            e.expires_at = Some(ts);
            let _ = self.persist_locked(&data);
        }
    }
}

pub(super) fn escape_html(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

pub(super) fn render_password_prompt(token: &str, error: Option<&str>) -> String {
    let err_html = error
        .map(|e| format!("<p class=\"err\">{}</p>", escape_html(e)))
        .unwrap_or_default();
    let action = format!("/s/{}", escape_html(token));
    format!(
        r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>需要提取码 · CloudSync</title><style>body{{margin:0;min-height:100vh;display:grid;place-items:center;background:#f6f8f7;color:#183a34;font:14px/1.5 'Segoe UI','Microsoft YaHei',sans-serif}}form{{background:#fff;padding:32px;border-radius:18px;border:1px solid #e6ece9;box-shadow:0 8px 32px #193e3310;width:min(360px,90vw);display:grid;gap:14px}}h1{{margin:0;font-size:20px}}input{{padding:10px 12px;border:1px solid #dfe7e4;border-radius:10px;font:inherit}}button{{padding:10px 16px;border:0;border-radius:10px;background:#117662;color:#fff;font:inherit;cursor:pointer}}button:hover{{background:#095e4e}}.err{{margin:0;color:#b93e36;font-size:13px}}</style><form method="post" action="{action}"><h1>请输入分享密码</h1>{err_html}<input name="pwd" type="password" placeholder="提取码 / 密码" autofocus required><button type="submit">验证并打开</button></form></html>"#
    )
}

pub(super) fn render_dir_html(
    token: &str,
    subpath: &str,
    allow_zip: bool,
    pwd_param: Option<&str>,
    items: &[(String, bool, u64)],
) -> String {
    let enc_seg = |s: &str| {
        s.split('/')
            .filter(|x| !x.is_empty())
            .map(|x| percent_encoding::utf8_percent_encode(x, percent_encoding::NON_ALPHANUMERIC))
            .map(|x| x.to_string())
            .collect::<Vec<_>>()
            .join("/")
    };
    let qs_suffix = pwd_param
        .filter(|p| !p.is_empty())
        .map(|p| {
            format!(
                "?pwd={}",
                percent_encoding::utf8_percent_encode(p, percent_encoding::NON_ALPHANUMERIC)
            )
        })
        .unwrap_or_default();
    let dl_suffix = if qs_suffix.is_empty() {
        "?download=1".to_owned()
    } else {
        format!("{qs_suffix}&download=1")
    };
    let title = if subpath.is_empty() {
        "共享文件夹"
    } else {
        subpath
    };
    let mut rows = String::new();
    if !subpath.is_empty() {
        let parent = subpath.rsplit_once('/').map(|x| x.0).unwrap_or("");
        let href = if parent.is_empty() {
            format!("/s/{}{}", escape_html(token), qs_suffix)
        } else {
            format!("/s/{}/{}{}", escape_html(token), enc_seg(parent), qs_suffix)
        };
        rows.push_str(&format!(
            "<tr><td><a href=\"{href}\">.. 上一级</a></td><td>—</td><td></td></tr>"
        ));
    }
    for (name, is_dir, size) in items {
        let child = if subpath.is_empty() {
            name.clone()
        } else {
            format!("{subpath}/{name}")
        };
        let encoded = enc_seg(&child);
        let disp = escape_html(name);
        if *is_dir {
            let href = format!("/s/{}/{}{}", escape_html(token), encoded, qs_suffix);
            rows.push_str(&format!(
                "<tr><td><a href=\"{href}\">📁 {disp}</a></td><td>—</td><td></td></tr>"
            ));
        } else {
            let view_href = format!("/s/{}/{}{}", escape_html(token), encoded, qs_suffix);
            let dl_href = format!("/s/{}/{}{}", escape_html(token), encoded, dl_suffix);
            rows.push_str(&format!(
                "<tr><td><a href=\"{view_href}\">📄 {disp}</a></td><td>{}</td><td><a href=\"{dl_href}\">下载</a></td></tr>",
                format_bytes(*size)
            ));
        }
    }
    let zip_btn = if allow_zip {
        let zip_qs = if qs_suffix.is_empty() {
            "?zip=1".to_owned()
        } else {
            format!("{qs_suffix}&zip=1")
        };
        let base = if subpath.is_empty() {
            format!("/s/{}{}", escape_html(token), zip_qs)
        } else {
            format!(
                "/s/{}/{}{}",
                escape_html(token),
                enc_seg(subpath),
                zip_qs
            )
        };
        format!("<a class=\"zip\" href=\"{base}\">打包下载 ZIP</a>")
    } else {
        String::new()
    };
    format!(
        r#"<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{} · CloudSync 分享</title><style>body{{margin:0;padding:24px;background:#f6f8f7;color:#183a34;font:14px/1.5 'Segoe UI','Microsoft YaHei',sans-serif}}.card{{max-width:960px;margin:auto;background:#fff;border-radius:18px;border:1px solid #e6ece9;padding:24px}}.head{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:16px}}h1{{margin:0;font-size:20px;overflow-wrap:anywhere}}a{{color:#117662;text-decoration:none}}a:hover{{text-decoration:underline}}.zip{{background:#117662;color:#fff;padding:8px 14px;border-radius:10px}}.zip:hover{{background:#095e4e;text-decoration:none}}table{{width:100%;border-collapse:collapse}}th,td{{text-align:left;padding:10px 8px;border-bottom:1px solid #eef1f0}}th{{color:#526d66;font-weight:600}}</style><div class="card"><div class="head"><h1>{}</h1>{zip_btn}</div><table><thead><tr><th>名称</th><th>大小</th><th>操作</th></tr></thead><tbody>{rows}</tbody></table></div></html>"#,
        escape_html(title),
        escape_html(title)
    )
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = n as f64;
    let mut i = 0;
    while val >= 1024.0 && i < UNITS.len() - 1 {
        val /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{val:.1} {}", UNITS[i])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn share_list_is_replaced_only_after_it_was_backed_up() -> Result<()> {
        let request = || CreateRequest {
            path: "docs/report.pdf".into(),
            is_dir: false,
            ttl_secs: None,
            password: None,
            max_downloads: None,
            allow_zip: false,
        };
        // Neither readable nor possible to quarantine: not an empty list.
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("shares.json"))?;
        assert!(ShareStore::open(dir.path()).is_err());

        let dir = tempfile::tempdir()?;
        let store = ShareStore::open(dir.path())?;
        store.create(request()).await?;
        let saved = std::fs::read(&store.file)?;
        let backup = dir.path().join("shares.json.bak");
        std::fs::create_dir(&backup)?;
        assert!(store.create(request()).await.is_err());
        assert_eq!(std::fs::read(&store.file)?, saved);
        assert_eq!(store.list().len(), 1);

        // A corrupt list is quarantined and restored from the backup.
        std::fs::remove_dir(&backup)?;
        store.create(request()).await?;
        std::fs::write(&store.file, b"{")?;
        assert_eq!(ShareStore::open(dir.path())?.list().len(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn share_lifecycle_password_limit_expiry_revoke() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = ShareStore::open(dir.path())?;
        let created = store.create(CreateRequest {
            path: "docs/report.pdf".into(),
            is_dir: false,
            ttl_secs: Some(3600),
            password: Some("s3cr3t!".into()),
            max_downloads: Some(2),
            allow_zip: false,
        }).await?;
        let token = created.token.clone();
        let id = created.share.id.clone();
        let file: ShareFile = serde_json::from_slice(&std::fs::read(&store.file)?)?;
        let saved = &file.shares[0];
        assert!(saved.token_hash.starts_with("blake3:"));
        assert!(saved.password_hash.as_deref().unwrap().starts_with(SCRYPT_PREFIX));
        let store = ShareStore::open(dir.path())?;

        // Admin list never leaks raw password hash or token hash.
        let json = serde_json::to_string(&store.list())?;
        assert!(!json.contains("password_hash"));
        assert!(!json.contains("token_hash"));
        assert!(!json.contains(&token));
        assert!(!json.contains("s3cr3t!"));

        // Missing & wrong passwords rejected.
        assert_eq!(
            store.authorize(&token, None).await.err().unwrap(),
            ShareError::PasswordRequired
        );
        assert_eq!(
            store.authorize(&token, Some("wrong")).await.err().unwrap(),
            ShareError::WrongPassword
        );

        // Right password allowed; non-consuming check does not burn quota.
        let grant = store.authorize(&token, Some("s3cr3t!")).await?;
        let v = &grant.view;
        assert_eq!(v.downloads, 0);
        assert_eq!(v.path, "docs/report.pdf");

        // Consume download quota (2 allowed).
        assert_eq!(store.consume(&grant)?.downloads, 1);
        assert_eq!(store.consume(&grant)?.downloads, 2);
        assert_eq!(
            store.consume(&grant).unwrap_err(),
            ShareError::LimitReached
        );

        // Expiry check.
        store.expire_for_test(&id, 1);
        assert_eq!(store.consume(&grant).unwrap_err(), ShareError::Expired);
        assert_eq!(
            store.authorize(&token, Some("s3cr3t!")).await.err().unwrap(),
            ShareError::Expired
        );

        // Persisted across reopen.
        let reopened = ShareStore::open(dir.path())?;
        assert_eq!(reopened.list().len(), 1);
        assert!(reopened.list()[0].expired);

        // Revoke removes immediately.
        assert!(reopened.revoke(&id)?);
        assert!(!reopened.revoke(&id)?);
        assert_eq!(
            reopened.authorize(&token, Some("s3cr3t!")).await.err().unwrap(),
            ShareError::NotFound
        );
        Ok(())
    }

    #[tokio::test]
    async fn legacy_share_default_holds_and_explicit_authenticated_upgrade_preserves_identity() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let token = "b".repeat(48);
        let mut file = serde_json::json!({"version":1,"shares":[{
            "id":"old", "token_prefix":"bbbbbbbb", "token_salt":"a".repeat(32),
            "token_hash":"d7cf4509b9e2278f8d3664ae68fef493e6bcdda924518a10e69c4a6d32869006",
            "password_salt":"c".repeat(32),
            "password_hash":"5b3caa88d27508c4ee13be5a3609a11b290cbdcc13331f04771030b4e2488b80",
            "path":"test", "is_dir":false, "created_at":1, "downloads":3,
            "max_downloads":8, "allow_zip":false
        }]});
        let path = dir.path().join("shares.json");
        let legacy_bytes = serde_json::to_vec(&file)?;
        std::fs::write(&path, &legacy_bytes)?;
        let store = ShareStore::open(dir.path())?;
        assert!(store.list()[0].requires_legacy_hash_upgrade);
        assert_eq!(store.authorize(&token, Some("test")).await.err(), Some(ShareError::NotFound));
        assert_eq!(std::fs::read(&path)?, legacy_bytes);
        drop(store);

        let store = ShareStore::open_for_legacy_hash_upgrade(dir.path())?;
        assert_eq!(store.authorize(&token, Some("wrong")).await.err(), Some(ShareError::WrongPassword));
        assert_eq!(std::fs::read(&path)?, legacy_bytes);
        let grant = store.authorize(&token, Some("test")).await?;
        assert!(!grant.view.requires_legacy_hash_upgrade);
        assert_eq!(grant.view.id, "old");
        assert_eq!(grant.view.created_at, 1);
        assert_eq!(grant.view.path, "test");
        assert_eq!(grant.view.downloads, 3);
        assert_eq!(grant.view.max_downloads, Some(8));
        assert_eq!(std::fs::read(path.with_extension("json.bak"))?, legacy_bytes);
        let upgraded: ShareFile = serde_json::from_slice(&std::fs::read(&path)?)?;
        assert!(upgraded.shares[0].token_hash.starts_with("blake3:"));
        assert!(upgraded.shares[0].password_hash.as_deref().unwrap().starts_with(SCRYPT_PREFIX));
        drop(store);

        let store = ShareStore::open(dir.path())?;
        let grant = store.authorize(&token, Some("test")).await?;
        assert_eq!(store.consume(&grant)?.downloads, 4);
        assert!(store.revoke("old")?);
        assert_eq!(store.consume(&grant).unwrap_err(), ShareError::NotFound);
        drop(store);

        file["shares"][0]["password_salt"] = serde_json::Value::Null;
        let malformed = serde_json::to_vec(&file)?;
        std::fs::write(&path, &malformed)?;
        let store = ShareStore::open_for_legacy_hash_upgrade(dir.path())?;
        assert_eq!(store.authorize(&token, None).await.err(), Some(ShareError::WrongPassword));
        assert_eq!(std::fs::read(&path)?, malformed);
        Ok(())
    }

    #[test]
    fn share_path_traversal_rejected() {
        assert!(validate_share_path("../etc/passwd").is_err());
        assert!(validate_share_path(".cloudsync-direct/owner.json").is_err());
        assert!(resolve_subpath("shared", true, "../secret").is_err());
        assert!(resolve_subpath("shared", true, "a\\b").is_err());
        assert!(resolve_subpath("shared", true, "C:/x").is_err());
        assert!(resolve_subpath("file.txt", false, "sub").is_err());
        assert_eq!(resolve_subpath("shared", true, "a/b.txt").unwrap(), "shared/a/b.txt");
        assert_eq!(resolve_subpath("", true, "sub/file.txt").unwrap(), "sub/file.txt");
    }

    #[test]
    fn html_escaping_blocks_xss() {
        let escaped = escape_html("<script>alert(\"x\")</script>");
        assert!(!escaped.contains('<'));
        assert!(!escaped.contains('>'));
        let html = render_password_prompt("abcd", Some("<b>bad</b>"));
        assert!(!html.contains("<b>bad</b>"));
        assert!(html.contains("&lt;b&gt;bad&lt;/b&gt;"));
    }
}
