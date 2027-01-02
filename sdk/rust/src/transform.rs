//! Transparent content transforms based on rclone wire formats.
//!
//! The transform pipeline sits in front of the stored object: every write is
//! `compress` then `encrypt` (when both are enabled) and every read is
//! `decrypt` then `decompress`. Both stages are opt-in and disabled by default.
//!
//! # Encryption format (rclone `crypt` / OpenList `crypt` driver)
//!
//! The content format is the one implemented by `rclone/backend/crypt` and
//! used unchanged by OpenList's `drivers/crypt`:
//!
//! * 8-byte magic `RCLONE\0\0` followed by a 24-byte random nonce;
//! * the plaintext is split into 64 KiB blocks;
//! * each block is sealed with NaCl `secretbox` (XSalsa20-Poly1305), i.e.
//!   16-byte Poly1305 tag followed by the ciphertext (16 bytes larger than the
//!   plaintext block);
//! * the 24-byte little-endian nonce is incremented after each block.
//!
//! The 32-byte data key is the first 32 bytes of
//! `scrypt(password, salt, N=16384, r=8, p=1, 80)`; `salt` is `password2`
//! (the OpenList "salt" field) or rclone's built-in default salt when empty.
//! Only content encryption is implemented here. Filename and directory name
//! encryption are not implemented. A matching content cipher does not establish
//! end-to-end interoperability: the stored object names and transform layout
//! must also match. Independent cross-tool roundtrips remain to be established.
//!
//! # Compression format
//!
//! The compression stage emits a single RFC 1952 gzip member using the same
//! 1 MiB independent-block framing as `rclone/backend/compress`'s `sgzip`
//! writer (`BlockSize=1048576`, each block ended with a sync flush and the
//! final block closed). It is readable by standard gzip and by rclone's
//! decompressor once the rclone `compress` metadata sidecar is available.
//!
//! rclone's `compress` backend stores *two* objects per logical file (the
//! gzip data object named `<name>.<base64-size>.gz` plus `<name>.json`
//! metadata). The WPS sync layer maps one logical file to one WPS object, so
//! its transparent pipeline stores the gzip stream alone under the logical
//! name. [`compress_rclone_parts`] and [`decompress_rclone_parts`] implement
//! the two-object layout with a CloudSync `blake3` sidecar field, including
//! the incompressible `.bin` fallback. Historical rclone `MD5` sidecars are
//! verified on read. SDK helper roundtrips and an independent rclone reference fixture
//! are distinct evidence; full SDK/rclone cross-tool roundtrips remain pending.
//!
//! The WPS integration leaves stored file names unchanged. Both rclone and
//! OpenList crypt normally append a suffix (default `.bin`) in filename-off
//! mode. OpenList v4.2.10 rejects an empty or `none` suffix, so the unchanged
//! WPS names cannot be exposed directly through that driver configuration.
//! This is a layout limitation, not a request to rename or migrate existing data.
//! OpenList transparent gzip/Zstd and combined layout interoperability are unverified.

use anyhow::{bail, ensure, Context, Result};
use crypto_secretbox::aead::{AeadInPlace, KeyInit};
use crypto_secretbox::{Nonce, Tag, XSalsa20Poly1305};
use flate2::{Compress, Compression, FlushCompress, Status};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::File;
use cloudsync_transfer_io::file as payload;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::Path;

/// rclone crypt file magic (`backend/crypt/cipher.go: fileMagic`).
pub const CRYPT_MAGIC: &[u8; 8] = b"RCLONE\0\0";
/// Size of the rclone crypt header: magic (8) + nonce (24).
pub const CRYPT_HEADER_SIZE: usize = 32;
/// Plaintext bytes per rclone crypt block (`blockDataSize` in rclone).
pub const CRYPT_BLOCK_DATA_SIZE: usize = 64 * 1024;
/// Authentication tag / framing overhead per rclone crypt block.
pub const CRYPT_BLOCK_OVERHEAD: usize = 16;
/// Full ciphertext block size: plaintext block + Poly1305 tag.
pub const CRYPT_BLOCK_SIZE: usize = CRYPT_BLOCK_DATA_SIZE + CRYPT_BLOCK_OVERHEAD;
/// rclone's built-in salt when `password2` is empty.
pub const RCLONE_DEFAULT_SALT: [u8; 16] = [
    0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08, 0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
];
/// Plaintext bytes per gzip block in rclone's `sgzip` writer (`defaultBlockSize`).
pub const GZIP_BLOCK_SIZE: usize = 1024 * 1024;
/// rclone compress only stores the compressed stream when it saves >10%.
pub const RCLONE_COMPRESS_MIN_RATIO: f64 = 1.1;
/// rclone compress `Mode` value for gzip.
pub const RCLONE_COMPRESS_MODE_GZIP: u8 = 2;
/// rclone compress Zstandard mode.
pub const RCLONE_COMPRESS_MODE_ZSTD: u8 = 4;
pub const ZSTD_BLOCK_SIZE: usize = 1024 * 1024;
/// rclone compress `Mode` value for a raw (uncompressed) `.bin` object.
pub const RCLONE_COMPRESS_MODE_UNCOMPRESSED: u8 = 0;
/// rclone sgzip gzip header: ID1 ID2 CM FLG, MTIME (Go zero time low 32 bits),
/// XFL, OS=255. rclone writes exactly these bytes for the default level.
pub const SGZIP_GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x09, 0x6e, 0x88, 0x00, 0xff];

/// Content compression mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressMode {
    /// No compression stage.
    #[default]
    Off,
    /// gzip (rclone `sgzip`-compatible block framing, standard RFC 1952).
    Gzip,
}

impl CompressMode {
    fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("off") | Some("false") | Some("0") | Some("no") => Ok(Self::Off),
            Some("gzip") | Some("true") | Some("on") | Some("yes") | Some("1") => Ok(Self::Gzip),
            Some(other) => bail!("WPS option transform_compress must be 'off' or 'gzip', got {other:?}"),
        }
    }
}

/// Configuration for the transparent transform pipeline.
///
/// The default (`TransformConfig::default()`) has both stages off, so existing
/// callers see plaintext bytes. `Debug` redacts the crypt password.
#[derive(Clone, PartialEq, Eq)]
pub struct TransformConfig {
    /// Encrypt every stored object with rclone/OpenList-compatible crypt.
    pub encrypt: bool,
    /// Compress before encrypting (on write) / decompress after decrypting.
    pub compress: CompressMode,
    /// rclone `password` (OpenList crypt `password`). Never logged.
    pub crypt_password: String,
    /// Optional rclone `password2` (OpenList crypt `salt`). Empty uses rclone's default salt.
    pub crypt_password2: Option<String>,
    /// gzip level 1..=9 (6 is the default).
    pub gzip_level: u32,
}

impl Default for TransformConfig {
    fn default() -> Self {
        Self { encrypt: false, compress: CompressMode::Off, crypt_password: String::new(), crypt_password2: None, gzip_level: 6 }
    }
}

impl fmt::Debug for TransformConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransformConfig")
            .field("encrypt", &self.encrypt)
            .field("compress", &self.compress)
            .field("crypt_password", &if self.crypt_password.is_empty() { "<unset>" } else { "<redacted>" })
            .field("crypt_password2", &self.crypt_password2.as_ref().map(|v| if v.is_empty() { "<empty>" } else { "<redacted>" }))
            .field("gzip_level", &self.gzip_level)
            .finish()
    }
}

impl TransformConfig {
    /// Whether any stage is enabled.
    pub fn active(&self) -> bool {
        self.encrypt || self.compress != CompressMode::Off
    }

    /// Stable, non-reversible fingerprint stored in the WPS workspace binding.
    /// It distinguishes plaintext, compressed-only, encrypted and changed-key
    /// configurations without persisting the password or salt.
    pub fn fingerprint(&self) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"wps365-transform-v1\0");
        hasher.update(&[u8::from(self.encrypt)]);
        hasher.update(&[match self.compress { CompressMode::Off => 0u8, CompressMode::Gzip => 1u8 }]);
        hasher.update(&self.gzip_level.to_le_bytes());
        if self.encrypt {
            hasher.update(blake3::hash(self.crypt_password.as_bytes()).as_bytes());
            hasher.update(blake3::hash(self.crypt_password2.as_deref().unwrap_or("").as_bytes()).as_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Build a configuration from WPS-style `options` / `credentials` maps.
    ///
    /// Credential entries are *names of environment variables* and take
    /// precedence over inline `options` (matching `credentials.cookie`):
    /// `credentials.transform_crypt_password` and optionally
    /// `credentials.transform_crypt_password2`.
    pub fn from_sources(
        option: impl Fn(&str) -> Option<String>,
        credential: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        Self::from_sources_with_resolver(option, credential, |key, name| {
            let value = std::env::var(name).with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
            Ok(Some(value))
        })
    }

    /// Build a configuration using a caller-supplied secret resolver
    /// `(credential_key, env_var_name) -> Result<Option<String>>`.
    /// Lets running daemons resolve newly saved OS secrets without mutating
    /// process-wide environment variables.
    pub fn from_sources_with_resolver(
        option: impl Fn(&str) -> Option<String>,
        credential: impl Fn(&str) -> Option<String>,
        resolve_secret: impl Fn(&str, &str) -> Result<Option<String>>,
    ) -> Result<Self> {
        let raw = |key: &str| option(key);
        let secret = |key: &str| -> Result<Option<String>> {
            if let Some(name) = credential(key).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) {
                let value = resolve_secret(key, &name)?
                    .with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
                ensure!(!value.is_empty(), "WPS credential environment variable {name} ({key}) is empty");
                return Ok(Some(value));
            }
            Ok(raw(key).filter(|v| !v.is_empty()))
        };
        let encrypt = match raw("transform_encrypt").map(|v| v.trim().to_ascii_lowercase()) {
            None => false,
            Some(value) if matches!(value.as_str(), "true" | "1" | "yes" | "on") => true,
            Some(value) if matches!(value.as_str(), "false" | "0" | "no" | "off" | "") => false,
            Some(other) => bail!("WPS option transform_encrypt must be true or false, got {other:?}"),
        };
        let compress = CompressMode::parse(raw("transform_compress").as_deref())?;
        let gzip_level = match raw("transform_compress_level").map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) {
            None => 6,
            Some(value) => {
                let parsed: i64 = value.parse().context("WPS option transform_compress_level must be an integer")?;
                // rclone accepts -1 as its default (about level 5); accept it
                // as an alias and reject the other negative pseudo-levels.
                let level = if parsed == -1 { 6 } else { parsed };
                ensure!((1..=9).contains(&level), "WPS option transform_compress_level must be between 1 and 9 (or -1 for the default)");
                level as u32
            }
        };
        let crypt_password = secret("transform_crypt_password")?.unwrap_or_default();
        let crypt_password2 = secret("transform_crypt_password2")?;
        let config = Self { encrypt, compress, crypt_password, crypt_password2, gzip_level };
        if config.encrypt {
            ensure!(!config.crypt_password.is_empty(), "WPS option transform_encrypt requires transform_crypt_password (option) or credentials.transform_crypt_password (environment variable name)");
        }
        Ok(config)
    }

    /// Build a configuration from plain maps. As with [`Self::from_sources`],
    /// credential values are *environment variable names* and take precedence
    /// over inline options. Pass an empty credentials map to use only options.
    pub fn from_options(options: &std::collections::BTreeMap<String, String>, credentials: &std::collections::BTreeMap<String, String>) -> Result<Self> {
        Self::from_sources(|k| options.get(k).cloned(), |k| credentials.get(k).cloned())
    }

    /// `options` map representation (credentials are not included).
    pub fn to_options(&self) -> std::collections::BTreeMap<String, String> {
        let mut out = std::collections::BTreeMap::new();
        out.insert("transform_encrypt".into(), self.encrypt.to_string());
        out.insert("transform_compress".into(), match self.compress { CompressMode::Off => "off", CompressMode::Gzip => "gzip" }.into());
        out.insert("transform_compress_level".into(), self.gzip_level.to_string());
        if !self.crypt_password.is_empty() {
            out.insert("transform_crypt_password".into(), self.crypt_password.clone());
        }
        if let Some(salt) = self.crypt_password2.as_ref().filter(|v| !v.is_empty()) {
            out.insert("transform_crypt_password2".into(), salt.clone());
        }
        out
    }
}

/// Content compression mode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CompressModeV2 {
    /// No compression stage.
    #[default]
    Off,
    /// gzip (rclone `sgzip`-compatible block framing, standard RFC 1952).
    Gzip,
    /// Standard checksummed Zstandard stream.
    Zstd,
}

/// Positive encoder strengths. Off retains the legacy configuration range.
pub const fn max_compression_level(mode: CompressModeV2) -> u32 {
    match mode {
        CompressModeV2::Zstd => 22,
        CompressModeV2::Off | CompressModeV2::Gzip => 9,
    }
}

/// Validate a resolved encoder strength, after defaults and inheritance.
pub const fn valid_compression_level(mode: CompressModeV2, level: u32) -> bool {
    level >= 1 && level <= max_compression_level(mode)
}

impl CompressModeV2 {
    fn parse(value: Option<&str>) -> Result<Self> {
        match value.map(|v| v.trim().to_ascii_lowercase()).as_deref() {
            None | Some("") | Some("off") | Some("false") | Some("0") | Some("no") => Ok(Self::Off),
            Some("gzip") | Some("true") | Some("on") | Some("yes") | Some("1") => Ok(Self::Gzip),
            Some("zstd") => Ok(Self::Zstd),
            Some(other) => bail!("WPS option transform_compress must be off, gzip or zstd, got {other:?}"),
        }
    }
}

/// Configuration for the transparent transform pipeline.
///
/// The default (`TransformConfigV2::default()`) has both stages off, so existing
/// callers see plaintext bytes. `Debug` redacts the crypt password.
#[derive(Clone, PartialEq, Eq)]
pub struct TransformConfigV2 {
    /// Encrypt stored content using the rclone crypt content framing.
    pub encrypt: bool,
    /// Compress before encrypting (on write) / decompress after decrypting.
    pub compress: CompressModeV2,
    /// rclone `password` (OpenList crypt `password`). Never logged.
    pub crypt_password: String,
    /// Optional rclone `password2` (OpenList crypt `salt`). Empty uses rclone's default salt.
    pub crypt_password2: Option<String>,
    /// Gzip accepts 1..=9 (default 6), Zstd 1..=22 (default 3).
    /// Historical field name retained for callers.
    pub gzip_level: u32,
}

impl Default for TransformConfigV2 {
    fn default() -> Self {
        Self { encrypt: false, compress: CompressModeV2::Off, crypt_password: String::new(), crypt_password2: None, gzip_level: 6 }
    }
}

impl fmt::Debug for TransformConfigV2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransformConfigV2")
            .field("encrypt", &self.encrypt)
            .field("compress", &self.compress)
            .field("crypt_password", &if self.crypt_password.is_empty() { "<unset>" } else { "<redacted>" })
            .field("crypt_password2", &self.crypt_password2.as_ref().map(|v| if v.is_empty() { "<empty>" } else { "<redacted>" }))
            .field("gzip_level", &self.gzip_level)
            .finish()
    }
}

impl TransformConfigV2 {
    /// Whether any stage is enabled.
    pub fn active(&self) -> bool {
        self.encrypt || self.compress != CompressModeV2::Off
    }

    /// Stable, non-reversible fingerprint stored in the WPS workspace binding.
    /// It distinguishes plaintext, compressed-only, encrypted and changed-key
    /// configurations without persisting the password or salt.
    pub fn fingerprint(&self) -> String {
        self.fingerprint_for(&self.crypt_password, self.crypt_password2.as_deref().unwrap_or(""))
    }

    fn fingerprint_for(&self, password: &str, salt: &str) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"wps365-transform-v1\0");
        hasher.update(&[u8::from(self.encrypt)]);
        hasher.update(&[match self.compress { CompressModeV2::Off => 0u8, CompressModeV2::Gzip => 1u8, CompressModeV2::Zstd => 2u8 }]);
        hasher.update(&self.gzip_level.to_le_bytes());
        if self.encrypt {
            hasher.update(blake3::hash(password.as_bytes()).as_bytes());
            hasher.update(blake3::hash(salt.as_bytes()).as_bytes());
        }
        hasher.finalize().to_hex().to_string()
    }

    /// Build a configuration from WPS-style `options` / `credentials` maps.
    ///
    /// Credential entries are *names of environment variables* and take
    /// precedence over inline `options` (matching `credentials.cookie`):
    /// `credentials.transform_crypt_password` and optionally
    /// `credentials.transform_crypt_password2`.
    pub fn from_sources(
        option: impl Fn(&str) -> Option<String>,
        credential: impl Fn(&str) -> Option<String>,
    ) -> Result<Self> {
        Self::from_sources_with_resolver(option, credential, |key, name| {
            let value = std::env::var(name).with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
            Ok(Some(value))
        })
    }

    /// Build a configuration using a caller-supplied secret resolver
    /// `(credential_key, env_var_name) -> Result<Option<String>>`.
    /// Lets running daemons resolve newly saved OS secrets without mutating
    /// process-wide environment variables.
    pub fn from_sources_with_resolver(
        option: impl Fn(&str) -> Option<String>,
        credential: impl Fn(&str) -> Option<String>,
        resolve_secret: impl Fn(&str, &str) -> Result<Option<String>>,
    ) -> Result<Self> {
        let raw = |key: &str| option(key);
        let secret = |key: &str| -> Result<Option<String>> {
            if let Some(name) = credential(key).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) {
                let value = resolve_secret(key, &name)?
                    .with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
                ensure!(!value.is_empty(), "WPS credential environment variable {name} ({key}) is empty");
                return Ok(Some(value));
            }
            Ok(raw(key).filter(|v| !v.is_empty()))
        };
        let encrypt = match raw("transform_encrypt").map(|v| v.trim().to_ascii_lowercase()) {
            None => false,
            Some(value) if matches!(value.as_str(), "true" | "1" | "yes" | "on") => true,
            Some(value) if matches!(value.as_str(), "false" | "0" | "no" | "off" | "") => false,
            Some(other) => bail!("WPS option transform_encrypt must be true or false, got {other:?}"),
        };
        let compress = CompressModeV2::parse(raw("transform_compress").as_deref())?;
        let default_level = if compress == CompressModeV2::Zstd { 3 } else { 6 };
        let gzip_level = match raw("transform_compress_level").map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) {
            None => default_level as u32,
            Some(value) => {
                let parsed: i64 = value.parse().context("WPS option transform_compress_level must be an integer")?;
                // rclone accepts -1 as its default (about level 5); accept it
                // as an alias and reject the other negative pseudo-levels.
                let level = if parsed == -1 { default_level } else { parsed };
                let max = i64::from(max_compression_level(compress));
                ensure!((1..=max).contains(&level), "WPS option transform_compress_level must be between 1 and {max} (or -1 for the default)");
                level as u32
            }
        };
        let crypt_password = secret("transform_crypt_password")?.unwrap_or_default();
        let crypt_password2 = secret("transform_crypt_password2")?;
        let config = Self { encrypt, compress, crypt_password, crypt_password2, gzip_level };
        if config.encrypt {
            ensure!(!config.crypt_password.is_empty(), "WPS option transform_encrypt requires transform_crypt_password (option) or credentials.transform_crypt_password (environment variable name)");
        }
        Ok(config)
    }

    /// Build a configuration from plain maps. As with [`Self::from_sources`],
    /// credential values are *environment variable names* and take precedence
    /// over inline options. Pass an empty credentials map to use only options.
    pub fn from_options(options: &std::collections::BTreeMap<String, String>, credentials: &std::collections::BTreeMap<String, String>) -> Result<Self> {
        Self::from_sources(|k| options.get(k).cloned(), |k| credentials.get(k).cloned())
    }

    /// `options` map representation (credentials are not included).
    pub fn to_options(&self) -> std::collections::BTreeMap<String, String> {
        let mut out = std::collections::BTreeMap::new();
        out.insert("transform_encrypt".into(), self.encrypt.to_string());
        out.insert("transform_compress".into(), match self.compress { CompressModeV2::Off => "off", CompressModeV2::Gzip => "gzip", CompressModeV2::Zstd => "zstd" }.into());
        out.insert("transform_compress_level".into(), self.gzip_level.to_string());
        if !self.crypt_password.is_empty() {
            out.insert("transform_crypt_password".into(), self.crypt_password.clone());
        }
        if let Some(salt) = self.crypt_password2.as_ref().filter(|v| !v.is_empty()) {
            out.insert("transform_crypt_password2".into(), salt.clone());
        }
        out
    }
}

fn read_full<R: Read>(reader: &mut R, buffer: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buffer.len() {
        match reader.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

fn increment_nonce(nonce: &mut [u8; 24]) {
    for byte in nonce.iter_mut() {
        let (next, carry) = byte.overflowing_add(1);
        *byte = next;
        if !carry {
            break;
        }
    }
}

/// Independent CS-internal crypt metadata domains. These are not the
/// ordinary sync/content IDs, provider wire checksums, an AEAD replacement,
/// or any part of the external rclone format.
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum CryptIdentityDomain {
    ContentKeyIdentity,
    TransformPolicyIdentity,
    VersionedContentKeyTag,
    HeldMountedSourceRecipe,
}
impl CryptIdentityDomain {
    fn label(self)->&'static [u8]{
        match self{
            Self::ContentKeyIdentity=>b"CS/internal/crypt/content-key-identity/v2",
            Self::TransformPolicyIdentity=>b"CS/internal/crypt/transform-policy-identity/v2",
            Self::VersionedContentKeyTag=>b"CS/internal/crypt/versioned-content-key-tag/v5",
            Self::HeldMountedSourceRecipe=>b"CS/internal/crypt/held-mounted-source-recipe/v2",
        }
    }
}
#[cfg(test)]
#[test]
fn crypt_internal_keyed_metadata_domains_are_explicit_and_wire_compatible()->Result<()>{
    let plain=b"actual synthetic rclone payload";
    let legacy=RcloneCrypt::new("fixture-password",Some("fixture-salt"))?;
    let crypt=RcloneCrypt::new_with_internal_digest_key("fixture-password",Some("fixture-salt"))?;
    let same=RcloneCrypt::new_with_internal_digest_key("fixture-password",Some("fixture-salt"))?;
    let wrong=RcloneCrypt::new_with_internal_digest_key("different-password",Some("fixture-salt"))?;
    let different_salt=RcloneCrypt::new_with_internal_digest_key("fixture-password",Some("different-salt"))?;
    use CryptIdentityDomain::*;
    assert!(legacy.internal_key_identity(ContentKeyIdentity,b"").is_none());
    let id=crypt.internal_key_identity(ContentKeyIdentity,b"").context("internal identity")?;
    assert_eq!(same.internal_key_identity(ContentKeyIdentity,b""),Some(id));
    assert_ne!(crypt.internal_key_identity(TransformPolicyIdentity,b""),Some(id));
    assert_ne!(crypt.internal_key_identity(VersionedContentKeyTag,b""),Some(id));
    assert_ne!(crypt.internal_key_identity(ContentKeyIdentity,b"context"),Some(id));
    assert_ne!(wrong.internal_key_identity(ContentKeyIdentity,b""),Some(id));
    assert_ne!(different_salt.internal_key_identity(ContentKeyIdentity,b""),Some(id));
    let mut a=Vec::new();let mut b=Vec::new();
    legacy.encrypt_with_nonce(&plain[..],&mut a,[7;24])?;
    crypt.encrypt_with_nonce(&plain[..],&mut b,[7;24])?;
    assert_eq!(a,b);
    let mut output=Vec::new();legacy.decrypt(&b[..],&mut output)?;assert_eq!(output,plain);
    b[CRYPT_HEADER_SIZE]^=1;assert!(crypt.decrypt(&b[..],std::io::sink()).is_err());
    Ok(())
}
/// rclone crypt content cipher (XSalsa20-Poly1305, 64 KiB blocks).
#[derive(Clone)]
pub struct RcloneCrypt {
    cipher: XSalsa20Poly1305,
    internal_digest_key: Option<std::sync::Arc<zeroize::Zeroizing<[u8;32]>>>,
}

impl RcloneCrypt {
    /// Derive the rclone data key with scrypt and initialise the cipher.
    ///
    /// `password2` maps to rclone `password2` / OpenList crypt `salt`; `None`
    /// or `Some("")` selects rclone's built-in default salt.
    pub fn new(password: &str, password2: Option<&str>) -> Result<Self> {
        Self::new_inner(password,password2,false)
    }
    /// Explicit internal mode only for a caller that already requires an
    /// independent crypt metadata identity. Reuse the standard scrypt output
    /// once, without retaining that AEAD key as an extra raw key copy. The
    /// separate digest subkey and all output domains are CloudSync-specific;
    /// the existing rclone cipher/nonce/framing bytes are unchanged.
    pub fn new_with_internal_digest_key(password:&str,password2:Option<&str>)->Result<Self>{
        Self::new_inner(password,password2,true)
    }
    fn new_inner(password:&str,password2:Option<&str>,need_internal_digest:bool)->Result<Self>{
        ensure!(!password.is_empty(), "rclone crypt password must not be empty");
        let salt: &[u8] = match password2 {
            Some(salt) if !salt.is_empty() => salt.as_bytes(),
            _ => &RCLONE_DEFAULT_SALT,
        };
        let params = scrypt::Params::new(14, 8, 1).context("invalid rclone scrypt parameters")?;
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        scrypt::scrypt(password.as_bytes(), salt, &params, &mut key[..]).context("derive rclone crypt key")?;
        let cipher = XSalsa20Poly1305::new_from_slice(&key[..]).map_err(|_| anyhow::anyhow!("invalid rclone crypt key length"))?;
        let internal_digest_key=need_internal_digest.then(||{
            let mut subkey=zeroize::Zeroizing::new([0u8;32]);
            blake3::Hasher::new_keyed(&*key).update(b"CS/internal/crypt/independent-digest-subkey/v1")
                .finalize_xof().fill(&mut subkey[..]);
            std::sync::Arc::new(subkey)
        });
        Ok(Self { cipher,internal_digest_key })
    }
    /// A required metadata identity uses one keyed BLAKE3, domain-separated
    /// from all other purposes. No payload hashing/reading, no additional
    /// scrypt, no fallback to fast password hashing. Legacy constructors do
    /// not allocate/derive the optional digest key.
    pub fn internal_key_identity(&self,domain:CryptIdentityDomain,context:&[u8])->Option<blake3::Hash>{
        let key=self.internal_digest_key.as_ref()?;
        let mut hasher=blake3::Hasher::new_keyed(&***key);
        let label=domain.label();
        hasher.update(&(label.len()as u64).to_le_bytes());hasher.update(label);
        hasher.update(&(context.len()as u64).to_le_bytes());hasher.update(context);
        Some(hasher.finalize())
    }

    /// Encrypt a reader into a writer with a fresh random nonce.
    ///
    /// Returns the number of ciphertext bytes written. Memory use is bounded
    /// by one 64 KiB block.
    pub fn encrypt<R: Read, W: Write>(&self, input: R, output: W) -> Result<u64> {
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(|error| anyhow::anyhow!("generate rclone crypt nonce: {error}"))?;
        self.encrypt_with_nonce(input, output, nonce)
    }

    /// Encrypt with a caller-supplied nonce (deterministic; used by tests).
    pub fn encrypt_with_nonce<R: Read, W: Write>(&self, mut input: R, mut output: W, mut nonce: [u8; 24]) -> Result<u64> {
        let mut header = [0u8; CRYPT_HEADER_SIZE];
        header[..CRYPT_MAGIC.len()].copy_from_slice(CRYPT_MAGIC);
        header[CRYPT_MAGIC.len()..].copy_from_slice(&nonce);
        output.write_all(&header).context("write rclone crypt header")?;
        let mut written = header.len() as u64;
        // Single reusable frame buffer: [16-byte Poly1305 tag || up to 64 KiB payload]
        // matching XSalsa20-Poly1305 secretbox wire layout with zero per-block heap allocs.
        let mut frame = vec![0u8; CRYPT_BLOCK_SIZE];
        loop {
            let count = read_full(&mut input, &mut frame[CRYPT_BLOCK_OVERHEAD..]).context("read rclone crypt plaintext")?;
            if count == 0 {
                break;
            }
            let tag = self
                .cipher
                .encrypt_in_place_detached(
                    Nonce::from_slice(&nonce),
                    &[],
                    &mut frame[CRYPT_BLOCK_OVERHEAD..CRYPT_BLOCK_OVERHEAD + count],
                )
                .map_err(|_| anyhow::anyhow!("rclone crypt: encryption failed"))?;
            frame[..CRYPT_BLOCK_OVERHEAD].copy_from_slice(tag.as_slice());
            let frame_len = CRYPT_BLOCK_OVERHEAD + count;
            output.write_all(&frame[..frame_len]).context("write rclone crypt block")?;
            written += frame_len as u64;
            increment_nonce(&mut nonce);
            if count < CRYPT_BLOCK_DATA_SIZE {
                break;
            }
        }
        output.flush().context("flush rclone crypt output")?;
        Ok(written)
    }

    /// Decrypt a reader into a writer, authenticating the header and every
    /// block. Returns the number of plaintext bytes written.
    ///
    /// Wrong passwords and corrupted/truncated blocks are reported as errors;
    /// a ciphertext truncated exactly at a 64 KiB block boundary is
    /// indistinguishable from a shorter file in the rclone format.
    pub fn decrypt<R: Read, W: Write>(&self, mut input: R, mut output: W) -> Result<u64> {
        let mut header = [0u8; CRYPT_HEADER_SIZE];
        let got = read_full(&mut input, &mut header).context("read rclone crypt header")?;
        if got < CRYPT_HEADER_SIZE {
            bail!("rclone crypt: file is too short to be encrypted ({got} bytes)");
        }
        if &header[..CRYPT_MAGIC.len()] != CRYPT_MAGIC {
            bail!("rclone crypt: not an encrypted file - bad magic string");
        }
        let mut nonce: [u8; 24] = header[CRYPT_MAGIC.len()..].try_into().expect("24-byte nonce");
        let mut frame = vec![0u8; CRYPT_BLOCK_SIZE];
        let mut written = 0u64;
        loop {
            let count = read_full(&mut input, &mut frame).context("read rclone crypt block")?;
            if count == 0 {
                break;
            }
            if count == CRYPT_BLOCK_SIZE {
                let plain = self.open_block_in_place(&nonce, &mut frame[..count])?;
                output.write_all(plain).context("write rclone crypt plaintext")?;
                written += plain.len() as u64;
                increment_nonce(&mut nonce);
            } else {
                if count <= CRYPT_BLOCK_OVERHEAD {
                    bail!("rclone crypt: file has a truncated final block header ({count} bytes)");
                }
                let plain = self.open_block_in_place(&nonce, &mut frame[..count])?;
                output.write_all(plain).context("write rclone crypt plaintext")?;
                written += plain.len() as u64;
                // A short frame can only be the last block. Detect trailing
                // garbage that did not fit into our frame.
                let mut trailing = [0u8; 1];
                if input.read(&mut trailing).context("read trailing rclone crypt bytes")? != 0 {
                    bail!("rclone crypt: trailing data after the final block");
                }
                break;
            }
        }
        output.flush().context("flush rclone crypt plaintext")?;
        Ok(written)
    }

    fn open_block_in_place<'b>(&self, nonce: &[u8; 24], frame: &'b mut [u8]) -> Result<&'b [u8]> {
        ensure!(
            frame.len() > CRYPT_BLOCK_OVERHEAD,
            "rclone crypt: block shorter than authentication tag"
        );
        let (tag_bytes, payload) = frame.split_at_mut(CRYPT_BLOCK_OVERHEAD);
        self.cipher
            .decrypt_in_place_detached(Nonce::from_slice(nonce), &[], payload, Tag::from_slice(tag_bytes))
            .map_err(|_| anyhow::anyhow!("rclone crypt: block authentication failed (wrong password or corrupted data)"))?;
        Ok(payload)
    }

    /// Ciphertext length for a plaintext of `plaintext_len` bytes.
    pub fn encrypted_size(plaintext_len: u64) -> u64 {
        let blocks = if plaintext_len == 0 { 0 } else { plaintext_len.div_ceil(CRYPT_BLOCK_DATA_SIZE as u64) };
        CRYPT_HEADER_SIZE as u64 + plaintext_len + blocks * CRYPT_BLOCK_OVERHEAD as u64
    }
}

fn gzip_header(level: u32) -> [u8; 10] {
    let mut header = SGZIP_GZIP_HEADER;
    // Match sgzip: XFL=2 for best compression, 4 for best speed, 0 otherwise.
    header[8] = match level {
        9 => 2,
        1 => 4,
        _ => 0,
    };
    header
}

// Encode exactly one raw deflate block stream with an explicit complete
// flush. flate2 1.1.11's write::DeflateEncoder::flush_finish can return a
// partial level-1 Sync flush on high-entropy 1 MiB inputs. Concatenating a
// nonfinal incomplete block corrupts every subsequent byte/index offset.
// Keep the same requested level, independent dictionary and sgzip framing.
// The backend must consume all input and leave output room after Sync,
// including the byte-aligned empty stored-block marker. A full output or
// no-progress backend is never treated as a completed block.
fn gzip_deflate_block(input:&[u8],level:u32,last:bool,mut output:Vec<u8>)->Result<Vec<u8>>{
    ensure!((1..=9).contains(&level)&&input.len()<=GZIP_BLOCK_SIZE,"invalid gzip block bounds");
    let bound=GZIP_BLOCK_SIZE.checked_mul(2).and_then(|v|v.checked_add(64)).context("gzip block capacity overflow")?;
    output.clear();output.resize(bound,0);
    let mut encoder=Compress::new(Compression::new(level),false);
    let flush=if last{FlushCompress::Finish}else{FlushCompress::Sync};
    loop{
        let before_in=usize::try_from(encoder.total_in())?;
        let before_out=usize::try_from(encoder.total_out())?;
        ensure!(before_in<=input.len()&&before_out<bound,"gzip block encoder exceeded bounds");
        let status=encoder.compress(&input[before_in..],&mut output[before_out..],flush).context("complete gzip block flush")?;
        let used_in=usize::try_from(encoder.total_in())?;
        let used_out=usize::try_from(encoder.total_out())?;
        ensure!(used_in<=input.len()&&used_out<=bound,"gzip block encoder exceeded bounds");
        if last&&status==Status::StreamEnd{
            ensure!(used_in==input.len(),"final gzip block truncated input");
            output.truncate(used_out);return Ok(output);
        }
        ensure!(status!=Status::StreamEnd,"nonfinal gzip block unexpectedly ended");
        if !last&&status==Status::Ok&&used_in==input.len()&&used_out<bound
            &&output[..used_out].ends_with(&[0,0,0xff,0xff]){
            output.truncate(used_out);return Ok(output);
        }
        ensure!(used_in>before_in||used_out>before_out,"gzip block flush made no progress");
        ensure!(used_out<bound,"gzip block output exceeds bounded capacity");
    }
}

/// Compress `input` into an rclone-`sgzip`-framed gzip stream written to
/// `output`. Returns `(plaintext_size, block_data)` where `block_data` is the
/// sgzip block table (header length first, then each compressed block length).
///
/// This is the same block framing as rclone's `sgzip` writer, so the result is
/// both a standard single-member gzip stream and acceptable data for rclone's
/// `compress` backend when paired with its JSON metadata sidecar.
pub fn gzip_compress<R: Read, W: Write>(input: R, mut output: W, level: u32) -> Result<(u64, Vec<u32>)> {
    ensure!((1..=9).contains(&level), "gzip level must be between 1 and 9");
    let mut reader = BufReader::with_capacity(128 * 1024, input);
    output.write_all(&gzip_header(level)).context("write gzip header")?;
    let mut block_data = vec![10u32];
    let mut crc = crc32fast::Hasher::new();
    let mut total = 0u64;
    let mut buffer = vec![0u8; GZIP_BLOCK_SIZE];
    let mut compressed_buf = Vec::with_capacity(GZIP_BLOCK_SIZE / 2 + 64);
    loop {
        let count = read_full(&mut reader, &mut buffer).context("read gzip plaintext")?;
        let last = if count < GZIP_BLOCK_SIZE { true } else { reader.fill_buf().context("probe gzip input")?.is_empty() };
        compressed_buf=gzip_deflate_block(&buffer[..count],level,last,compressed_buf)?;
        ensure!(compressed_buf.len() <= u32::MAX as usize, "gzip block too large");
        output.write_all(&compressed_buf).context("write gzip block")?;
        block_data.push(compressed_buf.len() as u32);
        crc.update(&buffer[..count]);
        total += count as u64;
        if last {
            break;
        }
    }
    let mut trailer = [0u8; 8];
    trailer[..4].copy_from_slice(&crc.finalize().to_le_bytes());
    trailer[4..].copy_from_slice(&(total as u32).to_le_bytes());
    output.write_all(&trailer).context("write gzip trailer")?;
    output.flush().context("flush gzip output")?;
    Ok((total, block_data))
}

/// Decompress a gzip stream (our sgzip-framed output, rclone compress data
/// objects, or any single-member gzip), verifying CRC32 and length.
pub fn gzip_decompress<R: Read, W: Write>(input: R, mut output: W) -> Result<u64> {
    let mut decoder = flate2::read::GzDecoder::new(input);
    let mut buffer = vec![0u8; 256 * 1024];
    let mut total = 0u64;
    loop {
        match decoder.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => {
                output.write_all(&buffer[..count]).context("write gunzip output")?;
                total += count as u64;
            }
            Err(error) => return Err(error).context("rclone/gzip: decompression failed (corrupted or truncated stream)"),
        }
    }
    output.flush().context("flush gunzip output")?;
    Ok(total)
}

/// Standard checksummed Zstandard stream. Single-object pipeline form,
/// separate from the two-object rclone remote representation.
pub fn zstd_compress<R: Read, W: Write>(mut input: R, output: W, level: u32) -> Result<u64> {
    ensure!(valid_compression_level(CompressModeV2::Zstd, level), "zstd level must be 1..=22");
    // Unknown-size ultra-level streams otherwise allocate large tables even
    // for a tiny input. Probe at most one block plus the EOF discriminator.
    if level > 9 {
        let mut prefix = Vec::new();
        input.by_ref().take(ZSTD_BLOCK_SIZE as u64 + 1).read_to_end(&mut prefix)?;
        let size = (prefix.len() <= ZSTD_BLOCK_SIZE).then_some(prefix.len() as u64);
        return encode_zstd_stream(prefix.as_slice().chain(input), output, level, size);
    }
    encode_zstd_stream(input, output, level, None)
}

fn encode_zstd_stream<R: Read, W: Write>(mut input: R, output: W, level: u32, size: Option<u64>) -> Result<u64> {
    let mut encoder = zstd::stream::write::Encoder::new(output, level as i32)?;
    if level > 9 {
        // Keep the same decoder budget as already deployed clients.
        encoder.window_log(RCLONE_ZSTD_MAX_WINDOW_LOG)?;
        encoder.set_pledged_src_size(size)?;
    }
    encoder.include_checksum(true)?;
    let size = std::io::copy(&mut input, &mut encoder)?;
    let mut output = encoder.finish()?;
    output.flush()?;
    Ok(size)
}
pub fn zstd_decompress<R: Read, W: Write>(input: R, mut output: W) -> Result<u64> {
    let mut decoder = zstd::stream::read::Decoder::new(input)?;
    let size = std::io::copy(&mut decoder, &mut output)?;
    output.flush()?;
    Ok(size)
}

// ---------------------------------------------------------------------------
// Full rclone `compress` two-object layout helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RcloneGzipMetadata {
    #[serde(rename = "BlockSize")]
    pub block_size: usize,
    #[serde(rename = "Size")]
    pub size: i64,
    #[serde(rename = "BlockData")]
    pub block_data: Option<Vec<u32>>,
}

/// CloudSync writes a lowercase BLAKE3 field. Only historical rclone
/// sidecars use MD5. A missing digest must not become a valid empty one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RcloneObjectMetadata {
    #[serde(rename = "Mode")]
    pub mode: u8,
    #[serde(rename = "Size")]
    pub size: i64,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "present_digest")]
    pub blake3: Option<String>,
    #[serde(rename = "MD5", default, skip_serializing_if = "Option::is_none", deserialize_with = "present_digest")]
    pub md5: Option<String>,
    #[serde(rename = "MimeType")]
    pub mime_type: String,
    #[serde(rename = "CompressionMetadataGzip")]
    pub gzip: Option<RcloneGzipMetadata>,
    #[serde(rename = "CompressionMetadataZstd")]
    pub zstd: Option<serde_json::Value>,
}

// An explicit null is invalid even when another digest is present.
fn present_digest<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

impl RcloneObjectMetadata {
    /// Native CS default: a sidecar must contain the BLAKE3 logical digest,
    /// never silently select an MD5 compatibility decoder. This is merely
    /// format admission; the actual logical bytes must still be verified.
    /// Call before any body read or private final-stage creation.
    ///
    /// Builds up to 0.1.4 stored only an MD5 here. Such a sidecar is readable when
    /// the caller has the BLAKE3 of the content from its authenticated record: that
    /// one proves every byte, and the MD5 is neither computed nor trusted.
    pub fn require_native_blake3(&self,expected:Option<&[u8;32]>)->Result<()>{
        ensure!(expected.is_some()||(self.md5.is_none()&&self.blake3.is_some()),
            "historical rclone MD5 sidecar requires explicit checksum compatibility");
        self.validate_digest(expected)
    }
    fn validate_digest(&self, expected: Option<&[u8; 32]>) -> Result<()> {
        match (&self.blake3, &self.md5) {
            (Some(hex), None) => {
                let hash = blake3::Hash::from_hex(hex).context("invalid compress blake3")?;
                ensure!(expected.is_none_or(|e| e == hash.as_bytes()), "compress blake3 mismatch");
            }
            (None, Some(hex)) => {
                // Historical raw/gzip writers sometimes supplied an empty MD5.
                ensure!((hex.is_empty() && self.mode != RCLONE_COMPRESS_MODE_ZSTD)
                    || (hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit())),
                    "invalid legacy rclone MD5");
            }
            _ => bail!("missing or ambiguous compress digest"),
        }
        Ok(())
    }
}

/// Data + metadata objects of one logical file in rclone compress layout.
#[derive(Debug, Clone)]
pub struct RcloneCompressedParts {
    pub data_name: String,
    pub data: Vec<u8>,
    pub metadata_name: String,
    pub metadata: Vec<u8>,
    pub metadata_struct: RcloneObjectMetadata,
}

fn base64_size(size: u64) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(size.to_le_bytes())
}

fn decode_base64_size(value: &str) -> Result<u64> {
    use base64::Engine as _;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(value).context("invalid rclone compress size suffix")?;
    ensure!(bytes.len() == 8, "invalid rclone compress size suffix length");
    Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
}

/// Build the rclone compress data object name, e.g. `file.txt.qGEAAAAAAAA.gz`
/// for 25000 bytes. `mode` must be gzip or uncompressed.
pub fn rclone_compress_data_name(name: &str, original_size: u64, mode: u8) -> Result<String> {
    match mode {
        RCLONE_COMPRESS_MODE_GZIP => Ok(format!("{name}.{}.gz", base64_size(original_size))),
        RCLONE_COMPRESS_MODE_ZSTD => Ok(format!("{name}.{}.zst", base64_size(original_size))),
        RCLONE_COMPRESS_MODE_UNCOMPRESSED => Ok(format!("{name}.bin")),
        other => bail!("unsupported rclone compress mode {other}"),
    }
}

/// Produce rclone-framed data and CloudSync BLAKE3 metadata for one file.
///
/// This mirrors rclone's `Put`: if gzip does not shrink the input by more than
/// 10%, the raw bytes are stored with `Mode: 0` under `<name>.bin`; otherwise
/// the sgzip-framed gzip stream is stored with `Mode: 2` under
/// `<name>.<base64-url-size>.gz`. The metadata object is `<name>.json`.
pub fn compress_rclone_parts(name: &str, input: &[u8], level: u32) -> Result<RcloneCompressedParts> {
    let (mut gzipped, block_data, plain_size) = {
        let mut out = Vec::new();
        let (plain_size, block_data) = gzip_compress(input, &mut out, level).context("compress rclone part")?;
        (out, block_data, plain_size)
    };
    let compressible = !input.is_empty() && (plain_size as f64) / (gzipped.len().max(1) as f64) > RCLONE_COMPRESS_MIN_RATIO;
    let blake3 = Some(blake3::hash(input).to_hex().to_string());
    let mime = mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned();
    if compressible {
        let data_name = rclone_compress_data_name(name, input.len() as u64, RCLONE_COMPRESS_MODE_GZIP)?;
        let metadata_struct = RcloneObjectMetadata {
            mode: RCLONE_COMPRESS_MODE_GZIP,
            size: input.len() as i64,
            blake3,
            md5: None,
            mime_type: mime,
            gzip: Some(RcloneGzipMetadata { block_size: GZIP_BLOCK_SIZE, size: input.len() as i64, block_data: Some(block_data) }),
            zstd: None,
        };
        let metadata = serde_json::to_vec(&metadata_struct).context("serialize rclone compress metadata")?;
        Ok(RcloneCompressedParts { data_name, data: std::mem::take(&mut gzipped), metadata_name: format!("{name}.json"), metadata, metadata_struct })
    } else {
        let data_name = rclone_compress_data_name(name, input.len() as u64, RCLONE_COMPRESS_MODE_UNCOMPRESSED)?;
        let metadata_struct = RcloneObjectMetadata {
            mode: RCLONE_COMPRESS_MODE_UNCOMPRESSED,
            size: input.len() as i64,
            blake3,
            md5: None,
            mime_type: mime,
            gzip: Some(RcloneGzipMetadata { block_size: 0, size: 0, block_data: None }),
            zstd: None,
        };
        let metadata = serde_json::to_vec(&metadata_struct).context("serialize rclone compress metadata")?;
        Ok(RcloneCompressedParts { data_name, data: input.to_vec(), metadata_name: format!("{name}.json"), metadata, metadata_struct })
    }
}

/// rclone Zstd sidecar format. The official v1.72.1 writer records cumulative logical positions; older CloudSync writers recorded cumulative compressed positions. Both are checked against every authoritative seek-table entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RcloneZstdMetadata {
    #[serde(rename = "BlockSize")]
    pub block_size: usize,
    #[serde(rename = "Size")]
    pub size: i64,
    #[serde(rename = "BlockData")]
    pub block_data: Option<Vec<u32>>,
}

const SEEK_TABLE_SKIPPABLE: u32 = 0x184D2A5E;
const SEEKABLE_MAGIC: u32 = 0x8F92EAB1;

fn zstd_frame_checksum(bytes: &[u8]) -> u32 {
    // Seekable format specifies the low 32 bits of XXH64 with seed zero.
    xxhash_rust::xxh64::xxh64(bytes, 0) as u32
}

/// Encode independent 1 MiB frames and a standard seek table. This whole-object
/// helper serves callers already holding bytes, not the streaming WPS path.
fn encode_seekable_zstd(input: &[u8], level: u32) -> Result<(Vec<u8>, Vec<u32>)> {
    let mut encoded = Vec::new();
    let mut offsets = vec![0u32];
    let mut entries = Vec::new();
    for block in input.chunks(ZSTD_BLOCK_SIZE) {
        let mut frame = Vec::new();
        encode_zstd_stream(block, &mut frame, level, Some(block.len() as u64))?;
        let compressed = u32::try_from(frame.len()).context("zstd frame too large")?;
        let next = offsets.last().copied().unwrap().checked_add(compressed).context("zstd sidecar offset exceeds u32")?;
        offsets.push(next);
        entries.extend_from_slice(&compressed.to_le_bytes());
        entries.extend_from_slice(&(block.len() as u32).to_le_bytes());
        entries.extend_from_slice(&zstd_frame_checksum(block).to_le_bytes());
        encoded.extend_from_slice(&frame);
    }
    let count = u32::try_from(offsets.len()-1).context("too many zstd frames")?;
    let length = u32::try_from(entries.len()).context("zstd table too large")?.checked_add(9).context("zstd table too large")?;
    encoded.extend_from_slice(&SEEK_TABLE_SKIPPABLE.to_le_bytes());
    encoded.extend_from_slice(&length.to_le_bytes());
    encoded.extend_from_slice(&entries);
    encoded.extend_from_slice(&count.to_le_bytes());
    encoded.push(0x80);
    encoded.extend_from_slice(&SEEKABLE_MAGIC.to_le_bytes());
    Ok((encoded, offsets))
}

fn read_seek_u32(bytes: &[u8]) -> Result<u32> {
    let word: [u8; 4] = bytes.get(..4).context("truncated zstd seek table")?.try_into()?;
    Ok(u32::from_le_bytes(word))
}

/// A decoded frame or sidecar can never allocate more than its declared, validated size.
struct LimitedDecoded { bytes: Vec<u8>, limit: usize }
impl LimitedDecoded { fn new(limit: usize) -> Self { Self { bytes: Vec::new(), limit } } }
impl std::io::Write for LimitedDecoded {
    fn write(&mut self, input: &[u8]) -> std::io::Result<usize> {
        if self.bytes.len().checked_add(input.len()).is_none_or(|n| n > self.limit) {
            return Err(std::io::Error::other("decoded output exceeds declared or allowed size"));
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }
    fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
}

/// rclone seekable frames have at most 1 MiB of logical data; an 8 MiB maximum
/// decoder window allows normal framed writers while refusing oversized windows.
const RCLONE_ZSTD_MAX_WINDOW_LOG: u32 = 23;

/// Authoritative frame spans come only from the seek table, not the sidecar.
/// Sidecar offsets must be one consistent convention over the entire object:
/// legacy compressed offsets or official cumulative logical offsets. The two
/// booleans can only become false, so a per-frame hybrid cannot pass.
struct SeekOffsetMatch{stored:u64,logical:u64,compressed_sidecar:bool,logical_sidecar:bool}
impl SeekOffsetMatch{
    fn new()->Self{Self{stored:0,logical:0,compressed_sidecar:true,logical_sidecar:true}}
    fn advance(&mut self,compressed:usize,decoded:usize,declared:u32,table_start:u64,logical_size:u64)->Result<(u64,u64)>{
        ensure!(compressed>0&&compressed<=8*1024*1024&&decoded>0&&decoded<=ZSTD_BLOCK_SIZE,"invalid or excessive zstd frame sizes");
        let a=self.stored;
        self.stored=self.stored.checked_add(compressed as u64).context("compressed seek offset overflow")?;
        self.logical=self.logical.checked_add(decoded as u64).context("logical seek offset overflow")?;
        ensure!(self.stored<=table_start&&self.logical<=logical_size,"zstd seek entry exceeds declared bounds");
        self.compressed_sidecar&=u64::from(declared)==self.stored;
        self.logical_sidecar&=u64::from(declared)==self.logical;
        ensure!(self.compressed_sidecar||self.logical_sidecar,"zstd metadata offset sequence mismatch");
        Ok((a,self.stored))
    }
    fn finish(self,table_start:u64,logical_size:u64)->Result<()> {
        ensure!(self.stored==table_start&&self.logical==logical_size,"zstd seek table final size mismatch");
        ensure!(self.compressed_sidecar||self.logical_sidecar,"zstd metadata offset sequence mismatch");Ok(())
    }
}
/// Decode known-rclone frame layout, checking table/sidecar before reading
/// bounded-size frames and validating every declared checksum.
fn decode_seekable_zstd(data: &[u8], meta: &RcloneZstdMetadata) -> Result<Vec<u8>> {
    ensure!(meta.size >= 0 && data.len() >= 17, "invalid zstd size/seek table");
    let footer = &data[data.len()-9..];
    ensure!(read_seek_u32(&footer[5..])? == SEEKABLE_MAGIC, "missing zstd seekable footer");
    let n = read_seek_u32(footer)? as usize;
    let desc = footer[4];
    ensure!(desc & 0x7c == 0, "unsupported zstd seek table descriptor");
    let checksum = desc & 0x80 != 0;
    let entry_size = if checksum { 12usize } else { 8usize };
    let table_len = n.checked_mul(entry_size).and_then(|x| x.checked_add(17)).context("zstd seek table overflow")?;
    let start = data.len().checked_sub(table_len).context("truncated zstd seek table")?;
    ensure!(read_seek_u32(&data[start..])? == SEEK_TABLE_SKIPPABLE, "bad zstd seek table magic");
    ensure!(read_seek_u32(&data[start+4..])? as usize == table_len-8, "bad zstd seek table size");
    let offsets = meta.block_data.as_ref().context("missing zstd block table")?;
    ensure!(offsets.len() == n.checked_add(1).context("zstd frame count overflow")? && offsets.first() == Some(&0), "zstd block table mismatch");
    let mut positions=SeekOffsetMatch::new();
    let mut plain = Vec::new();
    for i in 0..n {
        let off = start + 8 + i*entry_size;
        let compressed = read_seek_u32(&data[off..])? as usize;
        let decoded = read_seek_u32(&data[off+4..])? as usize;
        let (a,b)=positions.advance(compressed,decoded,offsets[i+1],start as u64,meta.size as u64)?;
        let (a,b)=(usize::try_from(a)?,usize::try_from(b)?);
        ensure!(plain.len().checked_add(decoded).is_some_and(|x| x as u64 <= meta.size as u64), "zstd decoded data exceeds sidecar size");
        ensure!(zstd::zstd_safe::find_frame_compressed_size(&data[a..b]).ok() == Some(compressed), "zstd seek table does not describe exactly one frame");
        let mut decoder = zstd::stream::read::Decoder::new(&data[a..b])?;
        decoder.window_log_max(RCLONE_ZSTD_MAX_WINDOW_LOG)?;
        let mut output = LimitedDecoded::new(decoded);
        std::io::copy(&mut decoder, &mut output).context("decode bounded zstd seekable frame")?;
        let bytes = output.bytes;
        ensure!(bytes.len() == decoded, "zstd frame decoded length mismatch");
        if checksum {
            ensure!(zstd_frame_checksum(&bytes) == read_seek_u32(&data[off+8..])?, "zstd seek table checksum mismatch");
        }
        plain.extend_from_slice(&bytes);
    }
    positions.finish(start as u64,meta.size as u64)?;
    ensure!(plain.len() as i64 == meta.size, "zstd decoded size mismatch");
    Ok(plain)
}

/// Candidate rclone Zstd two-object layout. Official-rclone interoperability
/// must be independently validated before claiming whole-remote support.
pub fn compress_rclone_zstd_parts(name: &str, input: &[u8], level: u32) -> Result<RcloneCompressedParts> {
    ensure!(valid_compression_level(CompressModeV2::Zstd, level), "zstd level must be 1..=22");
    let (encoded, offsets) = encode_seekable_zstd(input, level)?;
    let size = i64::try_from(input.len()).context("logical file too large")?;
    let compressible = !input.is_empty() && (input.len() as f64) / (encoded.len().max(1) as f64) > RCLONE_COMPRESS_MIN_RATIO;
    let blake3 = Some(blake3::hash(input).to_hex().to_string());
    let mime_type = mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned();
    let mode = if compressible { RCLONE_COMPRESS_MODE_ZSTD } else { RCLONE_COMPRESS_MODE_UNCOMPRESSED };
    let zstd_meta = if compressible { RcloneZstdMetadata { block_size: ZSTD_BLOCK_SIZE, size, block_data: Some(offsets) } } else { RcloneZstdMetadata { block_size: 0, size: 0, block_data: None } };
    let metadata_struct = RcloneObjectMetadata { mode, size, blake3, md5: None, mime_type, gzip: None, zstd: Some(serde_json::to_value(zstd_meta)?) };
    let metadata = serde_json::to_vec(&metadata_struct)?;
    let data_name = rclone_compress_data_name(name, input.len() as u64, mode)?;
    Ok(RcloneCompressedParts { data_name, data: if compressible { encoded } else { input.to_vec() }, metadata_name: format!("{name}.json"), metadata, metadata_struct })
}

/// Decompress one rclone-compress object pair from its raw bytes.
///
/// `data_name` is the stored data object name; `metadata` is the JSON sidecar.
/// `Mode: 0` (`.bin`), `Mode: 2` (gzip), and `Mode: 4` (seekable Zstd) are supported; the decoded
/// length and declared digest are verified against the metadata.
pub fn decompress_rclone_parts(data_name: &str, data: &[u8], metadata: &[u8]) -> Result<Vec<u8>> {
    // Preserve the historical buffered API. New untrusted-input callers must
    // explicitly set their resource policy through the bounded entry point.
    decompress_rclone_parts_bounded(data_name, data, metadata, usize::MAX, usize::MAX)
}

/// Single-pass, explicitly limited object-pair decoding. Validate the declared
/// logical size and sidecar bytes before decoding; never silently treat corrupt
/// compressed input as raw. Large streaming callers need a separate reader.
pub fn decompress_rclone_parts_bounded(data_name: &str, data: &[u8], metadata: &[u8], max_plain: usize, max_metadata: usize) -> Result<Vec<u8>> {
    ensure!(metadata.len() <= max_metadata, "rclone sidecar exceeds caller limit");
    let meta: RcloneObjectMetadata = serde_json::from_slice(metadata).context("decode rclone compress metadata")?;
    meta.validate_digest(None)?;
    let declared = usize::try_from(meta.size).context("invalid rclone logical size")?;
    ensure!(declared <= max_plain, "rclone logical size exceeds caller limit");
    let mut plain = Vec::new();
    match meta.mode {
        RCLONE_COMPRESS_MODE_UNCOMPRESSED => {
            ensure!(data_name.ends_with(".bin"), "rclone compress: Mode 0 data object must end in .bin, got {data_name}");
            ensure!(data.len() == declared, "rclone raw object differs from declared size");
            plain.extend_from_slice(data);
        }
        RCLONE_COMPRESS_MODE_GZIP => {
            ensure!(rclone_gzip_name_matches_size(data_name,declared as u64), "rclone compress: gzip data name/size mismatch");
            let gz = meta.gzip.as_ref().context("rclone compress: missing gzip metadata")?;
            ensure!(gz.block_size == GZIP_BLOCK_SIZE, "rclone compress: unsupported gzip block size {}", gz.block_size);
            ensure!(gz.size == meta.size, "rclone compress: gzip metadata size does not match object size");
            // Validate the block table before decoding so a truncated sidecar
            // cannot silently pass.
            let block_data = gz.block_data.as_ref().context("rclone compress: missing gzip block table")?;
            ensure!(!block_data.is_empty(), "rclone compress: empty gzip block table");
            let expected_blocks = if meta.size <= 0 { 1 } else { (meta.size as u64).div_ceil(GZIP_BLOCK_SIZE as u64) };
            ensure!(block_data.len() as u64 >= expected_blocks, "rclone compress: gzip block table is incomplete");
            let stored: u64 = block_data.iter().map(|v| *v as u64).sum();
            ensure!(stored + 8 == data.len() as u64, "rclone compress: gzip block table does not match object length");
            let mut output = LimitedDecoded::new(declared);
            // The seekable rclone pair has one gzip member with one trailer,
            // like the streaming pair path. Keep general/legacy gzip separate.
            let mut decoder = flate2::bufread::GzDecoder::new(data);
            std::io::copy(&mut decoder, &mut output).context("rclone compress: decompress bounded gzip object")?;
            ensure!(decoder.into_inner().is_empty(), "unexpected trailing gzip bytes");
            output.flush().context("flush gunzip output")?;
            plain = output.bytes;
        }
        RCLONE_COMPRESS_MODE_ZSTD => {
            let size = u64::try_from(meta.size).context("rclone compress: invalid zstd logical size")?;
            ensure!(rclone_compress_original_size(data_name) == Some(size) && data_name.ends_with(".zst"), "rclone compress: zstd data name/size mismatch");
            let z: RcloneZstdMetadata = serde_json::from_value(meta.zstd.clone().context("missing zstd metadata")?)?;
            ensure!(z.size == meta.size && z.block_size == ZSTD_BLOCK_SIZE, "rclone compress: invalid zstd metadata size/block size");
            plain = decode_seekable_zstd(data, &z)?;
        }
        other => bail!("rclone compress: unsupported compression mode {other}"),
    }
    ensure!(plain.len() as i64 == meta.size, "rclone compress: decoded size {} differs from metadata size {}", plain.len(), meta.size);
    if let Some(expected) = &meta.blake3 {
        ensure!(blake3::hash(&plain).to_hex().as_str().eq_ignore_ascii_case(expected), "compress blake3 mismatch");
    } else if let Some(expected) = meta.md5.as_deref().filter(|s| !s.is_empty()) {
        use protocol_digest::Digest as _;
        let actual = ::hex::encode(protocol_digest::Md5::digest(&plain));
        ensure!(actual.eq_ignore_ascii_case(expected), "rclone compress: decoded MD5 mismatch");
    }
    Ok(plain)
}

/// Parse a stored rclone compress data filename into `(logical_name, mode)`.
/// Returns `None` when the name is not a rclone compress data object.
pub fn parse_rclone_compress_data_name(data_name: &str) -> Option<(String, u8)> {
    if let Some(base) = data_name.strip_suffix(".bin") {
        if !base.is_empty() {
            return Some((base.to_owned(), RCLONE_COMPRESS_MODE_UNCOMPRESSED));
        }
    }
    let (stem, mode) = if let Some(stem) = data_name.strip_suffix(".gz") { (stem, RCLONE_COMPRESS_MODE_GZIP) } else { (data_name.strip_suffix(".zst")?, RCLONE_COMPRESS_MODE_ZSTD) };
    let (head, size_part) = stem.rsplit_once('.')?;
    if size_part.len() != 11 || head.is_empty() {
        return None;
    }
    decode_base64_size(size_part).ok()?;
    Some((head.to_owned(), mode))
}

/// Parsed gzip size hint from a rclone compress data object name.
pub fn rclone_compress_original_size(data_name: &str) -> Option<u64> {
    let stem = data_name.strip_suffix(".gz").or_else(|| data_name.strip_suffix(".zst"))?;
    let (_, size_part) = stem.rsplit_once('.')?;
    if size_part.len() != 11 {
        return None;
    }
    decode_base64_size(size_part).ok()
}

// A Mode 2 object is a rclone two-object pair, not a legacy single gzip
// stream. rclone 1.54, 1.72 and 1.76 all write <logical>.<size>.gz,
// where size is the eight-byte little-endian value encoded without padding.
// Accept Unicode/dots/nested logical names and leave binding of the logical
// name to the authenticated manifest caller; validate the size hint here.
fn rclone_gzip_name_matches_size(data_name:&str,expected:u64)->bool{
    let Some((logical,hint))=data_name.strip_suffix(".gz").and_then(|s|s.rsplit_once('.')) else {return false};
    !logical.is_empty()&&hint.len()==11&&decode_base64_size(hint).ok()==Some(expected)
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------


/// Legacy transform type retains its original concrete configuration and all
/// original methods. The shared engine contains only mode, level and derived
/// crypt state; it does not clone the password-bearing configuration.
pub struct Transform { config:TransformConfig, engine:TransformEngine }
#[derive(Clone)]
pub struct TransformV2 { config:TransformConfigV2, engine:TransformEngine }

macro_rules! transform_forward_methods {
    () => {
        pub(crate) fn engine(&self)->&TransformEngine{&self.engine}
        pub fn active(&self)->bool{self.engine.active()}
        pub fn encode_reader<R:Read,W:Write>(&self,input:R,output:W)->Result<u64>{self.engine.encode_reader(input,output)}
        /// Known length allows a CSCOMP header to be written before streaming
        /// its body, eliminating the historical compression intermediate.
        /// Callers must supply a stable/verified source and a private final
        /// destination; only successful completion authorizes publication.
        pub fn encode_reader_known_len<R:Read,W:Write>(&self,input:R,plain_len:u64,output:W)->Result<u64>{self.engine.encode_reader_known_len(input,plain_len,output)}
        pub fn decode_reader<R:Read,W:Write>(&self,input:R,output:W)->Result<u64>{self.engine.decode_reader(input,output)}
        pub fn decode_reader_bounded<R:Read,W:Write>(&self,input:R,stored_len:u64,output:W,intermediate:Option<&mut File>,budget:BoundedDecodeBudget)->Result<u64>{
            self.engine.decode_reader_bounded(input,stored_len,output,intermediate,budget)
        }
        pub fn encode_bytes(&self,input:&[u8])->Result<Vec<u8>>{self.engine.encode_bytes(input)}
        pub fn decode_bytes(&self,input:&[u8])->Result<Vec<u8>>{self.engine.decode_bytes(input)}
        pub fn encode_file(&self,src:&Path,dst:&Path)->Result<u64>{self.engine.encode_file(src,dst)}
        pub fn decode_file(&self,src:&Path,dst:&Path)->Result<u64>{self.engine.decode_file(src,dst)}
        pub fn encode_to_temp(&self,src:&Path,work:&Path)->Result<(tempfile::NamedTempFile,u64)>{self.engine.encode_to_temp(src,work)}
        /// Adaptive upload encoder: applies the `CSCOMP\0\x01` self-describing
        /// header, skips compression for blacklisted extensions / high-entropy
        /// content / incompressible streams (<5% savings), and preserves
        /// encryption independently. Returns `Ok(None)` when plaintext stays raw.
        pub fn encode_to_temp_adaptive(&self,relative_path:Option<&str>,src:&Path,work:&Path)->Result<Option<(tempfile::NamedTempFile,u64,&'static str)>>{
            self.engine.encode_to_temp_adaptive(relative_path,src,work)
        }
    };
}
impl Transform {
    pub fn new(config:TransformConfig)->Result<Self>{
        let engine=TransformEngine::new(config.compress.into(),config.gzip_level,config.encrypt,&config.crypt_password,config.crypt_password2.as_deref())?;
        Ok(Self{config,engine})
    }
    pub fn config(&self)->&TransformConfig{&self.config}
    transform_forward_methods!();
}
/// Explicit policy for a known-length, non-replayable ingress. This is not
/// the exact adaptive policy: the chosen codec is fixed before the body is
/// emitted and no whole-input savings fallback is attempted afterward.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum OneShotCompressionStrategy { Always, BoundedPrefix }
impl TransformV2 {
    pub fn new(config:TransformConfigV2)->Result<Self>{
        let engine=TransformEngine::new(config.compress,config.gzip_level,config.encrypt,&config.crypt_password,config.crypt_password2.as_deref())?;
        Ok(Self{config,engine})
    }
    pub fn config(&self)->&TransformConfigV2{&self.config}
    transform_forward_methods!();
    /// Encode a one-shot known-length body into the caller's single private
    /// final sink, with an explicit non-replay policy. BoundedPrefix examines
    /// at most 64 KiB of the initial bytes, never the complete source or a
    /// second pass. Wire framing is identical to the configured codec/crypt.
    /// The caller must still verify transport authorization and final sink
    /// integrity before publication. The returned boolean is the actual
    /// selected compression (encryption is never disabled by this choice).
    pub fn encode_reader_one_shot<R:Read,W:Write>(&self,path:Option<&str>,mut input:R,plain_len:u64,output:W,strategy:OneShotCompressionStrategy)->Result<(u64,bool)>{
        let configured=self.engine.compress;
        if configured==CompressModeV2::Off||strategy==OneShotCompressionStrategy::Always{
            return Ok((self.engine.encode_reader_known_len(input,plain_len,output)?,configured!=CompressModeV2::Off));
        }
        let mut prefix=vec![0u8;plain_len.min(64*1024) as usize];
        input.read_exact(&mut prefix).context("one-shot compression sample incomplete")?;
        // A raw fallback may itself begin with a transport magic or a legacy
        // codec header. The verified decoder would interpret it as an
        // envelope instead of the user's bytes. Wrap that ambiguous prefix
        // in the configured CSCOMP codec even when entropy/extension skips it.
        // Reuse the decoder classifier; malformed reserved headers are also
        // ambiguous, never a reason to expose an undecodable raw object.
        let legacy=Some(TransformEffectiveV2{encrypt:self.config.encrypt,compress:configured});
        let ambiguous=prefix.starts_with(CRYPT_MAGIC)||
            !matches!(detected_auto_compression(&prefix,legacy),Ok(CompressModeV2::Off));
        let use_compress=ambiguous||should_attempt_compression_for_bytes(path,&prefix);
        let mode=if use_compress{configured}else{CompressModeV2::Off};
        let joined=std::io::Cursor::new(prefix).chain(input);
        let written=self.engine.encode_reader_known_len_mode(mode,joined,plain_len,output)?;
        Ok((written,use_compress))
    }
    /// Plan a bounded-memory, no-spool upload from a re-openable verified
    /// source. The opener must revalidate the same physical source and must
    /// not deny other applications sharing. The consumer must exhaust the
    /// stream (including one EOF probe) and revalidate source identity before
    /// publishing its remote transaction. Never replay a consumed plan.
    pub fn plan_streaming_upload(
        &self, relative_path:Option<&str>, plain_len:u64, expected_plain_blake3:&str,
        open:impl Fn()->Result<File>+Send+Sync+'static,
    )->Result<Option<StreamingUploadPlan>>{
        self.engine.plan_streaming_upload(relative_path,plain_len,expected_plain_blake3,PlanStreamOpener::File(std::sync::Arc::new(open)))
    }
    /// Same adaptive wire plan for an actual exclusively-held ingress or
    /// other positional reader factory. Never reopens the protected name.
    /// The caller validates native source identity and exact extent at each
    /// open and retains ownership until the verified final sink settles.
    /// Every complete pass independently verifies plaintext BLAKE3/EOF.
    #[doc(hidden)]
    pub fn plan_streaming_upload_held(&self,relative_path:Option<&str>,plain_len:u64,expected_plain_blake3:&str,
        open_at:impl Fn(u64)->Result<Box<dyn Read+Send>>+Send+Sync+'static)->Result<Option<StreamingUploadPlan>>{
        self.engine.plan_streaming_upload(relative_path,plain_len,expected_plain_blake3,PlanStreamOpener::Held(std::sync::Arc::new(open_at)))
    }
    /// Explicit controlled policy (not adaptive): always use the configured
    /// codec, even for incompressible input. No change to the envelope format.
    pub fn plan_streaming_upload_exact(&self,plain_len:u64,expected_plain_blake3:&str,open:impl Fn()->Result<File>+Send+Sync+'static)->Result<Option<StreamingUploadPlan>>{
        self.engine.plan_streaming_upload_mode(None,plain_len,expected_plain_blake3,PlanStreamOpener::File(std::sync::Arc::new(open)),false)
    }
    /// Bounded generated metadata (e.g. link projection), not a user file.
    /// Produces the final tiny wire object directly in memory without staging.
    pub fn encode_adaptive_generated_bytes(&self,path:Option<&str>,bytes:&[u8])->Result<Option<(Vec<u8>,&'static str)>>{
        ensure!(bytes.len()<=64*1024,"generated upload metadata exceeds 64KiB");
        let mut mode=CompressModeV2::Off;let mut compressed=Vec::new();
        if self.engine.compress!=CompressModeV2::Off&&should_attempt_compression_for_bytes(path,bytes){
            let codec=self.engine.compress;
            compressed.extend_from_slice(&CsCompHeader{codec,original_len:bytes.len() as u64}.encode());
            match codec{CompressModeV2::Gzip=>{gzip_compress(bytes,&mut compressed,self.engine.level)?;},CompressModeV2::Zstd=>{zstd_compress(bytes,&mut compressed,self.engine.level)?;},CompressModeV2::Off=>unreachable!()}
            if compressed.len()<bytes.len()&&compressed.len() as f64<=bytes.len() as f64*COMPRESS_MAX_RATIO{mode=codec;}
        }
        if mode==CompressModeV2::Off&&self.engine.crypt.is_none(){return Ok(None)}
        if let Some(crypt)=&self.engine.crypt{
            let input=if mode==CompressModeV2::Off{bytes}else{&compressed};let mut output=Vec::new();crypt.encrypt(input,&mut output)?;
            return Ok(Some((output,match mode{CompressModeV2::Gzip=>"gzip+crypt",CompressModeV2::Zstd=>"zstd+crypt",CompressModeV2::Off=>"crypt"})))
        }
        Ok(Some((compressed,match mode{CompressModeV2::Gzip=>"gzip",CompressModeV2::Zstd=>"zstd",CompressModeV2::Off=>unreachable!()})))
    }
}
impl From<CompressMode> for CompressModeV2 {
    fn from(value:CompressMode)->Self{match value{CompressMode::Off=>Self::Off,CompressMode::Gzip=>Self::Gzip}}
}
#[derive(Clone)]
pub(crate) struct TransformEngine{compress:CompressModeV2,level:u32,crypt:Option<RcloneCrypt>}
// This upload API is additive: legacy callers retain their exact API/format.
// Neither preparation nor consumption of the new plan creates a payload file.
pub(crate) type StreamOpener=std::sync::Arc<dyn Fn()->Result<File>+Send+Sync>;
#[derive(Clone)]
enum PlanStreamOpener{
    File(std::sync::Arc<dyn Fn()->Result<File>+Send+Sync>),
    Held(std::sync::Arc<dyn Fn(u64)->Result<Box<dyn Read+Send>>+Send+Sync>),
}
type UploadReader=Box<dyn Read+Send>;
pub struct StreamingUploadPlan{
    open:PlanStreamOpener, plain_len:u64, digest:blake3::Hash,
    compression:CompressModeV2, level:u32, crypt:Option<RcloneCrypt>,
    precrypt_len:u64, len:u64, tag:&'static str,
}
impl StreamingUploadPlan{
    pub fn wire_len(&self)->u64{self.len}
    pub fn codec(&self)->&'static str{self.tag}
    pub fn start(self)->Result<UploadReader>{
        let mut stream=stream_compressed(&self.open,self.plain_len,self.digest,self.compression,self.level)?;
        if let Some(crypt)=self.crypt{
            // Fresh nonce for this single consuming stream, never regenerated
            // from a potentially changed source for range retry.
            stream=Box::new(CryptUploadReader::new(stream,crypt)?);
        }
        Ok(Box::new(ExactWireReader{inner:stream,remaining:self.len,finished:false,failed:false}))
    }
    /// For protocols that require the complete stored checksums *before*
    /// accepting a single byte. Prepare the wire identity without storing
    /// the wire payload. Retain only content proofs of bounded pre-encryption
    /// groups. The second pass is allowed to reuse a nonce exclusively for
    /// byte-identical groups; drift aborts BEFORE encrypting a changed group.
    pub fn prepare_replay(self,need_sha256:bool,need_md5:bool)->Result<PreparedStreamingUpload>{
        self.prepare_replay_receipt(true,need_sha256,need_md5)
    }
    /// Transports with no predeclared external checksum requirement should
    /// not pay for protocol hashes merely to establish their wire identity.
    pub fn prepare_replay_blake3_only(self)->Result<PreparedBlake3StreamingUpload>{
        self.prepare_replay_receipt(false,false,false).map(PreparedBlake3StreamingUpload)
    }
    fn prepare_replay_receipt(self,need_sha1:bool,need_sha256:bool,need_md5:bool)->Result<PreparedStreamingUpload>{
        use protocol_digest::Digest;
        let group_size=replay_group_size(self.precrypt_len)?;
        let proofs=std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let source=stream_compressed(&self.open,self.plain_len,self.digest,self.compression,self.level)?;
        let mut stream:UploadReader=Box::new(ProofGroupReader::record(source,proofs.clone(),group_size));
        let nonce=if let Some(crypt)=self.crypt.clone(){
            let mut nonce=[0u8;24];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("generate upload nonce: {e}"))?;
            stream=Box::new(CryptUploadReader::with_nonce(stream,crypt,nonce));Some(nonce)
        }else{None};
        let mut wire=ExactWireReader{inner:stream,remaining:self.len,finished:false,failed:false};
        let mut b3=blake3::Hasher::new();let mut sha1=need_sha1.then(protocol_digest::Sha1::new);
        let mut sha256=need_sha256.then(protocol_digest::Sha256::new);let mut md5=need_md5.then(protocol_digest::Md5::new);
        let mut buf=vec![0u8;128*1024];loop{let n=wire.read(&mut buf)?;if n==0{break}let data=&buf[..n];b3.update(data);if let Some(v)=&mut sha1{v.update(data)}if let Some(v)=&mut sha256{v.update(data)}if let Some(v)=&mut md5{v.update(data)}}
        drop(wire);
        let proofs=std::sync::Arc::try_unwrap(proofs).map_err(|_|anyhow::anyhow!("upload proof ownership lost"))?.into_inner().map_err(|_|anyhow::anyhow!("upload proof poisoned"))?;
        Ok(PreparedStreamingUpload{plan:self,nonce,proofs,group_size,wire_blake3:b3.finalize(),wire_sha1:sha1.map(|v|hex::encode(v.finalize())).unwrap_or_default(),wire_sha256:sha256.map(|v|hex::encode(v.finalize())),wire_md5:md5.map(|v|hex::encode(v.finalize()))})
    }
}

const REPLAY_PROOF_GROUP:usize=1024*1024;
const REPLAY_PROOF_GROUP_MAX:usize=64*1024*1024;
const REPLAY_PROOF_MAX_GROUPS:usize=262144; // proof metadata ~9 MiB, not payload
fn replay_group_size(precrypt_len:u64)->Result<usize>{
    let align=CRYPT_BLOCK_DATA_SIZE as u64;
    let requested=precrypt_len.div_ceil(REPLAY_PROOF_MAX_GROUPS as u64).max(REPLAY_PROOF_GROUP as u64);
    let rounded=requested.div_ceil(align).checked_mul(align).context("predeclared upload proof size overflow")?;
    ensure!(rounded<=REPLAY_PROOF_GROUP_MAX as u64,"predeclared upload proof size exceeds 16 TiB supported bound");
    Ok(rounded as usize)
}
#[derive(Clone,Copy,PartialEq,Eq)]
struct ReplayGroup{size:u32,digest:blake3::Hash}
enum GroupProofMode{Record(std::sync::Arc<std::sync::Mutex<Vec<ReplayGroup>>>),Check(Vec<ReplayGroup>)}
struct ProofGroupReader{inner:UploadReader,proof:GroupProofMode,index:usize,group_size:usize,pending:std::io::Cursor<Vec<u8>>,finished:bool,failed:bool}
impl ProofGroupReader{
    fn record(inner:UploadReader,proof:std::sync::Arc<std::sync::Mutex<Vec<ReplayGroup>>>,group_size:usize)->Self{Self{inner,proof:GroupProofMode::Record(proof),index:0,group_size,pending:std::io::Cursor::new(Vec::new()),finished:false,failed:false}}
    fn check(inner:UploadReader,proof:Vec<ReplayGroup>,group_size:usize)->Self{Self{inner,proof:GroupProofMode::Check(proof),index:0,group_size,pending:std::io::Cursor::new(Vec::new()),finished:false,failed:false}}
}
impl Read for ProofGroupReader{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}if self.failed{return Err(stream_error("replay proof already failed"))}
        let result=(||{
            let n=self.pending.read(out)?;if n!=0{return Ok(n)}if self.finished{return Ok(0)}
            let mut group=std::mem::take(self.pending.get_mut());group.resize(self.group_size,0);let n=read_full(&mut self.inner,&mut group)?;
            if n==0{
                if matches!(&self.proof,GroupProofMode::Check(p) if self.index!=p.len()){return Err(stream_error("wire proof truncated"))}
                self.finished=true;return Ok(0)
            }
            if self.index>=REPLAY_PROOF_MAX_GROUPS{return Err(stream_error("predeclared upload proof budget exceeded"))}
            group.truncate(n);let record=ReplayGroup{size:n as u32,digest:blake3::hash(&group)};
            match &mut self.proof{
                GroupProofMode::Record(table)=>table.lock().map_err(|_|stream_error("upload proof poisoned"))?.push(record),
                GroupProofMode::Check(table)=>if table.get(self.index)!=Some(&record){return Err(stream_error("pre-encryption replay group changed; nonce reuse refused"))},
            }
            self.index+=1;self.pending=std::io::Cursor::new(group);self.pending.read(out)
        })();if result.is_err(){self.failed=true}result
    }
}

pub struct PreparedStreamingUpload{
    plan:StreamingUploadPlan,nonce:Option<[u8;24]>,proofs:Vec<ReplayGroup>,group_size:usize,wire_blake3:blake3::Hash,
    wire_sha1:String,wire_sha256:Option<String>,wire_md5:Option<String>,
}
impl PreparedStreamingUpload{
    /// Logical content identity already verified during bounded preparation;
    /// independent of compression/crypt representations and fresh nonce.
    pub fn logical_blake3(&self)->blake3::Hash{self.plan.digest}
    pub fn logical_len(&self)->u64{self.plan.plain_len}
    pub fn wire_len(&self)->u64{self.plan.len}
    pub fn codec(&self)->&'static str{self.plan.tag}
    pub fn wire_blake3(&self)->blake3::Hash{self.wire_blake3}
    pub fn wire_sha1(&self)->&str{&self.wire_sha1}
    pub fn wire_sha256(&self)->Option<&str>{self.wire_sha256.as_deref()}
    pub fn wire_md5(&self)->Option<&str>{self.wire_md5.as_deref()}
    /// Single second pass. In-range network retries retain already-generated
    /// chunks, not this plan or a mutable source re-encryption.
    pub fn start(self)->Result<UploadReader>{
        let source=stream_compressed(&self.plan.open,self.plan.plain_len,self.plan.digest,self.plan.compression,self.plan.level)?;
        let mut stream:UploadReader=Box::new(ProofGroupReader::check(source,self.proofs,self.group_size));
        if let Some(crypt)=self.plan.crypt{stream=Box::new(CryptUploadReader::with_nonce(stream,crypt,self.nonce.context("missing replay nonce")?));}
        Ok(Box::new(ExactWireReader{inner:stream,remaining:self.plan.len,finished:false,failed:false}))
    }
}

/// Strong internal identity only; protocol checksums are instead calculated
/// where required by the actual transport in its own streaming pass.
pub struct PreparedBlake3StreamingUpload(PreparedStreamingUpload);
impl PreparedBlake3StreamingUpload{
    pub fn logical_blake3(&self)->blake3::Hash{self.0.logical_blake3()}
    pub fn logical_len(&self)->u64{self.0.logical_len()}
    pub fn wire_len(&self)->u64{self.0.wire_len()}
    pub fn codec(&self)->&'static str{self.0.codec()}
    pub fn wire_blake3(&self)->blake3::Hash{self.0.wire_blake3()}
    pub fn start(self)->Result<UploadReader>{self.0.start()}
}

fn stream_error(s:impl std::fmt::Display)->std::io::Error{std::io::Error::other(s.to_string())}
fn local_source_read_error(error:std::io::Error)->std::io::Error{
    cloudsync_transfer_io::source::deferred_error(&error).map(std::io::Error::from).unwrap_or(error)
}
fn logical_source_changed()->std::io::Error{cloudsync_transfer_io::source::UploadSourceError::Changed.into()}

/// Check the bytes that actually flow into the encoder; metadata checks alone
/// cannot prove a concurrently edited file's content. Never yield success at
/// EOF until exact expected count and digest have been verified.
struct ExactPlainReader<R>{inner:R,remaining:u64,digest:blake3::Hash,hash:blake3::Hasher,finished:bool,failed:bool}
impl<R:Read> Read for ExactPlainReader<R>{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        if self.failed{return Err(stream_error("upload source already failed"))}
        if self.finished{return Ok(0)}
        let result=(||{
            let limit=(out.len() as u64).min(self.remaining) as usize;
            let n=if limit==0{0}else{self.inner.read(&mut out[..limit]).map_err(local_source_read_error)?};
            if n==0&&self.remaining!=0{return Err(logical_source_changed())}
            self.hash.update(&out[..n]);self.remaining-=n as u64;
            if self.remaining==0{
                let mut probe=[0u8;1];
                if self.inner.read(&mut probe).map_err(local_source_read_error)?!=0||self.hash.finalize()!=self.digest{return Err(logical_source_changed())}
                self.finished=true;
            }
            Ok(n)
        })();
        if result.is_err(){self.failed=true}result
    }
}
fn plain_reader(open:&PlanStreamOpener,len:u64,digest:blake3::Hash)->Result<UploadReader>{
    fn exact<R:Read+Send+'static>(inner:R,len:u64,digest:blake3::Hash)->UploadReader{
        Box::new(ExactPlainReader{inner,remaining:len,digest,hash:blake3::Hasher::new(),finished:false,failed:false})
    }
    match open{
        PlanStreamOpener::File(open)=>{let f=open()?;if f.metadata()?.len()!=len{return Err(cloudsync_transfer_io::source::UploadSourceError::Changed.into())}
            Ok(exact(payload::Reader::new(&f,0)?,len,digest))},
        PlanStreamOpener::Held(open)=>Ok(exact(open(0)?,len,digest)),
    }
}

// The gzip framing is identical to gzip_compress: bounded 1MiB independent
// deflate blocks, one header/trailer, no complete compressed object in RAM.
struct GzipUploadReader{inner:UploadReader,len:u64,read:u64,level:u32,crc:Option<crc32fast::Hasher>,pending:std::io::Cursor<Vec<u8>>,done:bool}
impl Read for GzipUploadReader{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        let n=self.pending.read(out)?;if n!=0{return Ok(n)}if self.done{return Ok(0)}
        let mut buf=vec![0u8;GZIP_BLOCK_SIZE];let n=read_full(&mut self.inner,&mut buf)?;
        self.read=self.read.checked_add(n as u64).ok_or_else(||stream_error("gzip input size overflow"))?;
        let last=self.read==self.len;
        if self.read>self.len || (!last&&n!=GZIP_BLOCK_SIZE){return Err(stream_error("gzip input changed"))}
        if last{let mut probe=[0u8;1];if self.inner.read(&mut probe)?!=0{return Err(stream_error("gzip input grew"))}}
        self.crc.as_mut().ok_or_else(||stream_error("gzip finished"))?.update(&buf[..n]);
        let mut frame=gzip_deflate_block(&buf[..n],self.level,last,Vec::new()).map_err(std::io::Error::other)?;
        if last{frame.extend_from_slice(&self.crc.take().unwrap().finalize().to_le_bytes());frame.extend_from_slice(&(self.read as u32).to_le_bytes());self.done=true;}
        self.pending=std::io::Cursor::new(frame);self.pending.read(out)
    }
}

// Feed a streaming zstd encoder in bounded blocks and drain its output after
// each write. Keeping one encoder preserves a single checksummed frame and
// existing high-level window/pledged-source settings.
struct ZstdUploadReader{inner:UploadReader,encoder:Option<zstd::stream::write::Encoder<'static,Vec<u8>>>,pending:std::io::Cursor<Vec<u8>>}
impl Read for ZstdUploadReader{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        loop{
            let n=self.pending.read(out)?;if n!=0{return Ok(n)}
            let Some(encoder)=self.encoder.as_mut() else{return Ok(0)};
            let mut block=[0u8;128*1024];let n=self.inner.read(&mut block)?;
            let data=if n==0{self.encoder.take().unwrap().finish()?}else{encoder.write_all(&block[..n])?;std::mem::take(encoder.get_mut())};
            self.pending=std::io::Cursor::new(data);
        }
    }
}
fn stream_compressed(open:&PlanStreamOpener,len:u64,digest:blake3::Hash,mode:CompressModeV2,level:u32)->Result<UploadReader>{
    let plain=plain_reader(open,len,digest)?;
    let body:UploadReader=match mode{
        CompressModeV2::Off=>return Ok(plain),
        CompressModeV2::Gzip=>Box::new(GzipUploadReader{inner:plain,len,read:0,level,crc:Some(crc32fast::Hasher::new()),pending:std::io::Cursor::new(gzip_header(level).to_vec()),done:false}),
        CompressModeV2::Zstd=>{
            let mut encoder=zstd::stream::write::Encoder::new(Vec::new(),level as i32)?;
            if level>9{encoder.window_log(RCLONE_ZSTD_MAX_WINDOW_LOG)?;encoder.set_pledged_src_size((len<=ZSTD_BLOCK_SIZE as u64).then_some(len))?;}
            encoder.include_checksum(true)?;
            Box::new(ZstdUploadReader{inner:plain,encoder:Some(encoder),pending:std::io::Cursor::new(Vec::new())})
        }
    };
    Ok(Box::new(std::io::Cursor::new(CsCompHeader{codec:mode,original_len:len}.encode()).chain(body)))
}

struct CryptUploadReader{inner:UploadReader,crypt:RcloneCrypt,nonce:[u8;24],pending:std::io::Cursor<Vec<u8>>,done:bool}
impl CryptUploadReader{
    fn new(inner:UploadReader,crypt:RcloneCrypt)->Result<Self>{
        let mut nonce=[0u8;24];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("generate upload nonce: {e}"))?;
        Ok(Self::with_nonce(inner,crypt,nonce))
    }
    fn with_nonce(inner:UploadReader,crypt:RcloneCrypt,nonce:[u8;24])->Self{
        let mut header=CRYPT_MAGIC.to_vec();header.extend_from_slice(&nonce);
        Self{inner,crypt,nonce,pending:std::io::Cursor::new(header),done:false}
    }
}

/// A pull decoder for private, not-yet-published destinations. Every frame
/// is authenticated before exposing its plaintext; the consumer must finish
/// the stream and verify the outer stored length/digest before publication.
struct CryptDecodeReader<'a,R>{inner:R,crypt:&'a RcloneCrypt,nonce:[u8;24],pending:std::io::Cursor<Vec<u8>>,remaining_budget:u64,done:bool,failed:bool}
impl<'a,R:Read> CryptDecodeReader<'a,R>{
    fn new(mut inner:R,crypt:&'a RcloneCrypt,limit:u64)->Result<Self>{
        let mut header=[0u8;CRYPT_HEADER_SIZE];let n=read_full(&mut inner,&mut header)?;
        ensure!(n==CRYPT_HEADER_SIZE,"rclone crypt: file is too short to be encrypted ({n} bytes)");
        // Callers recognize a wrong key by this text, as in RcloneCrypt::decrypt.
        ensure!(&header[..CRYPT_MAGIC.len()]==CRYPT_MAGIC,"rclone crypt: not an encrypted file - bad magic string");
        Ok(Self{inner,crypt,nonce:header[CRYPT_MAGIC.len()..].try_into().expect("nonce length"),pending:std::io::Cursor::new(Vec::new()),remaining_budget:limit,done:false,failed:false})
    }
}

// Push counterpart for writing a known-length transform directly to its
// eventual final stage. A crypt frame is bounded to 64KiB and only the final
// explicit finish emits a short frame; compressor flushes never split blocks.
struct CryptStreamWriter<'a,W>{crypt:&'a RcloneCrypt,output:W,nonce:[u8;24],pending:Vec<u8>,written:u64}
impl<'a,W:Write> CryptStreamWriter<'a,W>{
    fn new(crypt:&'a RcloneCrypt,output:W)->Result<Self>{
        let mut nonce=[0u8;24];getrandom::fill(&mut nonce).map_err(|e|anyhow::anyhow!("generate transform nonce: {e}"))?;
        Self::with_nonce(crypt,output,nonce)
    }
    fn with_nonce(crypt:&'a RcloneCrypt,mut output:W,nonce:[u8;24])->Result<Self>{
        output.write_all(CRYPT_MAGIC)?;output.write_all(&nonce)?;
        Ok(Self{crypt,output,nonce,pending:Vec::with_capacity(CRYPT_BLOCK_DATA_SIZE),written:CRYPT_HEADER_SIZE as u64})
    }
    fn emit(&mut self)->std::io::Result<()>{
        if self.pending.is_empty(){return Ok(())}
        let tag=self.crypt.cipher.encrypt_in_place_detached(Nonce::from_slice(&self.nonce),&[],&mut self.pending).map_err(|_|stream_error("transform encryption failed"))?;
        self.output.write_all(tag.as_slice())?;self.output.write_all(&self.pending)?;
        self.written=self.written.checked_add((self.pending.len()+CRYPT_BLOCK_OVERHEAD) as u64).ok_or_else(||stream_error("transform wire length overflow"))?;
        increment_nonce(&mut self.nonce);self.pending.clear();Ok(())
    }
    fn finish(mut self)->Result<u64>{self.emit()?;self.output.flush()?;Ok(self.written)}
}
impl<W:Write> Write for CryptStreamWriter<'_,W>{
    fn write(&mut self,mut input:&[u8])->std::io::Result<usize>{let len=input.len();while !input.is_empty(){let n=input.len().min(CRYPT_BLOCK_DATA_SIZE-self.pending.len());self.pending.extend_from_slice(&input[..n]);input=&input[n..];if self.pending.len()==CRYPT_BLOCK_DATA_SIZE{self.emit()?}}Ok(len)}
    fn flush(&mut self)->std::io::Result<()>{self.output.flush()}
}

fn write_known_compression<R:Read,W:Write>(mode:CompressModeV2,level:u32,input:R,len:u64,mut output:W)->Result<u64>{
    let mut exact=ExactStoredReader{input,remaining:len,ended:false};
    let mut count=0u64;
    // Count the actual emitted wire bytes without buffering them.
    let mut counting=CountingOutput{output:&mut output,count:&mut count};
    if mode==CompressModeV2::Off{ensure!(std::io::copy(&mut exact,&mut counting)?==len,"plain transform length changed");}
    else{
        counting.write_all(&CsCompHeader{codec:mode,original_len:len}.encode())?;
        let plain=match mode{CompressModeV2::Gzip=>gzip_compress(&mut exact,&mut counting,level)?.0,CompressModeV2::Zstd=>zstd_compress(&mut exact,&mut counting,level)?,CompressModeV2::Off=>unreachable!()};
        ensure!(plain==len,"compressed input length changed");
    }
    exact.finish()?;counting.flush()?;Ok(count)
}
struct CountingOutput<'a,W>{output:W,count:&'a mut u64}
impl<W:Write> Write for CountingOutput<'_,W>{
    fn write(&mut self,b:&[u8])->std::io::Result<usize>{let n=self.output.write(b)?;if n>b.len(){return Err(stream_error("invalid transform write count"))}*self.count=self.count.checked_add(n as u64).ok_or_else(||stream_error("transform size overflow"))?;Ok(n)}
    fn flush(&mut self)->std::io::Result<()>{self.output.flush()}
}
impl<R:Read> Read for CryptDecodeReader<'_,R>{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}if self.failed{return Err(stream_error("decrypt stream already failed"))}
        let result=(||{
            let n=self.pending.read(out)?;if n!=0{return Ok(n)}if self.done{return Ok(0)}
            let mut frame=vec![0u8;CRYPT_BLOCK_SIZE];let n=read_full(&mut self.inner,&mut frame)?;
            if n==0{self.done=true;return Ok(0)}
            let plain=self.crypt.open_block_in_place(&self.nonce,&mut frame[..n]).map_err(stream_error)?;
            if plain.len() as u64>self.remaining_budget{return Err(stream_error("bounded decrypted stream exceeds budget"))}
            self.remaining_budget-=plain.len() as u64;increment_nonce(&mut self.nonce);
            if n<CRYPT_BLOCK_SIZE{let mut probe=[0u8;1];if self.inner.read(&mut probe)?!=0{return Err(stream_error("trailing encrypted content"))}self.done=true;}
            self.pending=std::io::Cursor::new(plain.to_vec());self.pending.read(out)
        })();if result.is_err(){self.failed=true}result
    }
}
impl Read for CryptUploadReader{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        let n=self.pending.read(out)?;if n!=0{return Ok(n)}if self.done{return Ok(0)}
        let mut frame=vec![0u8;CRYPT_BLOCK_SIZE];let n=read_full(&mut self.inner,&mut frame[CRYPT_BLOCK_OVERHEAD..])?;
        if n==0{self.done=true;return Ok(0)}
        let tag=self.crypt.cipher.encrypt_in_place_detached(Nonce::from_slice(&self.nonce),&[],&mut frame[CRYPT_BLOCK_OVERHEAD..CRYPT_BLOCK_OVERHEAD+n]).map_err(|_|stream_error("upload encryption failed"))?;
        frame[..CRYPT_BLOCK_OVERHEAD].copy_from_slice(tag.as_slice());frame.truncate(CRYPT_BLOCK_OVERHEAD+n);
        increment_nonce(&mut self.nonce);self.pending=std::io::Cursor::new(frame);self.pending.read(out)
    }
}

/// Verify the count from the sizing pass on the actual encoder pass, and
/// require an EOF probe even for the empty payload. Errors poison completion.
struct ExactWireReader{inner:UploadReader,remaining:u64,finished:bool,failed:bool}
impl Read for ExactWireReader{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}if self.failed{return Err(stream_error("wire stream already failed"))}if self.finished{return Ok(0)}
        let result=(||{
            let len=(out.len() as u64).min(self.remaining) as usize;
            let n=if len==0{0}else{self.inner.read(&mut out[..len])?};
            if n==0&&self.remaining!=0{return Err(stream_error("wire stream shortened"))}
            self.remaining-=n as u64;
            if self.remaining==0{let mut probe=[0u8;1];if self.inner.read(&mut probe)?!=0{return Err(stream_error("wire stream grew"))}self.finished=true;}
            Ok(n)
        })();if result.is_err(){self.failed=true}result
    }
}

#[cfg(test)]
mod streaming_upload_tests{
    use super::*;
    #[test]
    fn streaming_upload_replay_group_boundaries_are_aligned_and_bounded()->Result<()> {
        let gib=1024u64.pow(3);let tib=1024*gib;
        assert_eq!(replay_group_size(0)?,REPLAY_PROOF_GROUP);
        assert_eq!(replay_group_size(256*gib)?,REPLAY_PROOF_GROUP);
        assert_eq!(replay_group_size(256*gib+1)?,REPLAY_PROOF_GROUP+CRYPT_BLOCK_DATA_SIZE);
        let group=replay_group_size(5*tib)?;assert_eq!(group%CRYPT_BLOCK_DATA_SIZE,0);assert!(group<=REPLAY_PROOF_GROUP_MAX);assert!((5*tib).div_ceil(group as u64)<=REPLAY_PROOF_MAX_GROUPS as u64);
        assert_eq!(replay_group_size(16*tib)?,REPLAY_PROOF_GROUP_MAX);assert!(replay_group_size(16*tib+1).is_err());Ok(())
    }
    #[test]
    fn streaming_upload_wire_matches_legacy_and_creates_no_spool()->Result<()> {
        let d=tempfile::tempdir()?;let path=d.path().join("source.txt");
        let mut data=vec![b'X';GZIP_BLOCK_SIZE*2+17];data[10000]=b'Y';
        std::fs::write(&path,&data)?;let hash=blake3::hash(&data).to_hex().to_string();
        for (mode,crypt,level) in [(CompressModeV2::Gzip,false,6),(CompressModeV2::Zstd,false,6),(CompressModeV2::Zstd,false,12),(CompressModeV2::Off,true,6),(CompressModeV2::Gzip,true,6),(CompressModeV2::Zstd,true,12)]{
            let t=TransformV2::new(TransformConfigV2{compress:mode,encrypt:crypt,crypt_password:"synthetic".into(),crypt_password2:None,gzip_level:level})?;
            let p=path.clone();let plan=t.plan_streaming_upload(Some("source.txt"),data.len() as u64,&hash,move||Ok(File::open(&p)?))?.unwrap();
            let len=plan.wire_len();let mut reader=plan.start()?;let mut wire=Vec::new();reader.read_to_end(&mut wire)?;assert_eq!(wire.len() as u64,len);
            let mut probe=[0u8;1];assert_eq!(reader.read(&mut probe)?,0);
            assert_eq!(t.decode_bytes(&wire)?,data);
            if !crypt {let (legacy,legacy_len,_)=t.encode_to_temp_adaptive(Some("source.txt"),&path,d.path())?.unwrap();assert_eq!(legacy_len,len);assert_eq!(std::fs::read(legacy.path())?,wire);}
            assert_eq!(std::fs::read_dir(d.path())?.count(),1);
        }
        Ok(())
    }
    fn auto_decode_fixture(transform:&TransformV2,wire:&[u8],tag:&str)->Result<Vec<u8>>{
        let config=transform.config();
        let key=config.encrypt.then(||RcloneCrypt::new(&config.crypt_password,config.crypt_password2.as_deref())).transpose()?;
        let legacy=Some(TransformEffectiveV2{encrypt:config.encrypt,compress:config.compress});
        let extent=wire.len() as u64;
        let budget=BoundedDecodeBudget{max_cipher_bytes:extent,max_decoded_bytes:8<<20,max_intermediate_bytes:extent,max_peak_bytes:extent+(8<<20),max_zstd_window_log:27};
        let mut decoded=Vec::new();
        let (len,actual)=decode_self_describing_reader_bounded(wire,extent,&mut decoded,key.as_ref(),legacy,budget)?;
        assert_eq!(actual,tag);assert_eq!(len,decoded.len() as u64);Ok(decoded)
    }

    #[test]
    fn explicit_one_shot_prefix_and_always_have_fixed_compatible_wire()->Result<()>{
        let transform=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Zstd,encrypt:true,
            crypt_password:"synthetic one-shot key".into(),crypt_password2:None,gzip_level:3})?;
        let mut plain=vec![b'Z';2*1024*1024];let mut seed=blake3::Hasher::new();seed.update(b"fixed entropy prefix");seed.finalize_xof().fill(&mut plain[..64*1024]);
        let mut prefix_wire=Vec::new();let(n,compressed)=transform.encode_reader_one_shot(Some("mixed.txt"),plain.as_slice(),plain.len() as u64,&mut prefix_wire,OneShotCompressionStrategy::BoundedPrefix)?;
        assert!(!compressed);assert_eq!(n,RcloneCrypt::encrypted_size(plain.len() as u64));assert_eq!(auto_decode_fixture(&transform,&prefix_wire,"crypt")?,plain);
        let mut always_wire=Vec::new();let(n,compressed)=transform.encode_reader_one_shot(Some("mixed.txt"),plain.as_slice(),plain.len() as u64,&mut always_wire,OneShotCompressionStrategy::Always)?;
        assert!(compressed&&n<(plain.len()/2) as u64);assert_eq!(auto_decode_fixture(&transform,&always_wire,"zstd+crypt")?,plain);
        // The declared header extent is a mandatory input, not a guessed or
        // silently corrected value. Callers must never publish partial output.
        assert!(transform.encode_reader_one_shot(None,plain.as_slice(),plain.len() as u64+1,&mut std::io::sink(),OneShotCompressionStrategy::Always).is_err());
        Ok(())
    }
    #[test]
    fn one_shot_wraps_ambiguous_reserved_and_legacy_raw_prefixes()->Result<()>{
        for encrypt in [false,true]{
            for mode in [CompressModeV2::Gzip,CompressModeV2::Zstd]{
                let tx=TransformV2::new(TransformConfigV2{compress:mode,encrypt,
                    crypt_password:"owned magic fixture".into(),crypt_password2:None,gzip_level:3})?;
                let legacy=Some(TransformEffectiveV2{encrypt,compress:mode});
                let key=encrypt.then(||RcloneCrypt::new("owned magic fixture",None)).transpose()?;
                let matching:&[u8]=if mode==CompressModeV2::Gzip{&[0x1f,0x8b]}else{&[0x28,0xb5,0x2f,0xfd]};
                for magic in [CS_COMP_MAGIC.as_slice(),CRYPT_MAGIC.as_slice(),matching]{
                    let mut plain=vec![0u8;128<<10];let mut seed=blake3::Hasher::new();seed.update(b"owned ambiguous prefix");
                    seed.finalize_xof().fill(&mut plain);plain[..magic.len()].copy_from_slice(magic);
                    let mut wire=Vec::new();
                    let (extent,compressed)=tx.encode_reader_one_shot(Some("looks-incompressible.zip"),plain.as_slice(),plain.len() as u64,&mut wire,OneShotCompressionStrategy::BoundedPrefix)?;
                    assert!(compressed,"ambiguous raw prefix was not wrapped");
                    assert_eq!(extent,wire.len() as u64);
                    let mut output=Vec::new();let budget=BoundedDecodeBudget{max_cipher_bytes:extent,max_decoded_bytes:1<<20,max_intermediate_bytes:extent,max_peak_bytes:extent+(1<<20),max_zstd_window_log:27};
                    let (len,tag)=decode_self_describing_reader_bounded(wire.as_slice(),extent,&mut output,key.as_ref(),legacy,budget)?;
                    assert_eq!(len,plain.len() as u64);assert_eq!(output,plain);
                    assert_eq!(tag,match(mode,encrypt){(CompressModeV2::Gzip,false)=>"gzip",(CompressModeV2::Zstd,false)=>"zstd",(CompressModeV2::Gzip,true)=>"gzip+crypt",_=>"zstd+crypt"});
                }
            }
        }
        Ok(())
    }

    #[test]
    fn replayable_file_retains_exact_adaptive_five_percent_fallback_without_spool()->Result<()>{
        let d=tempfile::tempdir()?;let path=d.path().join("source.txt");
        let tx=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Zstd,encrypt:true,
            crypt_password:"synthetic exact adaptive key".into(),crypt_password2:None,gzip_level:3})?;
        let n=4usize<<20;
        for savings in [true,false]{
            let mut data=vec![b'X';n];
            let mut rng=blake3::Hasher::new();rng.update(b"replayable exact reduction fixture");
            if savings{rng.finalize_xof().fill(&mut data[..64<<10]);}
            else{
                rng.finalize_xof().fill(&mut data);
                // All three bounded positional windows suggest compression,
                // but savings over the actual whole stream are under 5%.
                data[..32<<10].fill(b'X');
                data[n/2-(8<<10)..n/2+(8<<10)].fill(b'X');
                data[n-(16<<10)..].fill(b'X');
            }
            std::fs::write(&path,&data)?;
            assert!(should_attempt_compression_for_file(Some("source.txt"),&File::open(&path)?,n as u64)?);
            let expected=blake3::hash(&data).to_hex().to_string();let source=path.clone();
            let plan=tx.plan_streaming_upload(Some("source.txt"),n as u64,&expected,move||Ok(File::open(&source)?))?.unwrap();
            assert_eq!(plan.codec(),if savings{"zstd+crypt"}else{"crypt"});
            let length=plan.wire_len();let mut wire=Vec::new();plan.start()?.read_to_end(&mut wire)?;
            assert_eq!(wire.len() as u64,length);assert_eq!(auto_decode_fixture(&tx,&wire,if savings{"zstd+crypt"}else{"crypt"})?,data);
            assert_eq!(std::fs::read_dir(d.path())?.count(),1,"real source was copied");
            assert_eq!(std::fs::read(&path)?,data);
        }
        Ok(())
    }
    #[test]
    fn streaming_upload_same_len_changed_source_never_reaches_success()->Result<()> {
        let d=tempfile::tempdir()?;let path=d.path().join("source.txt");let data=vec![b'A';GZIP_BLOCK_SIZE+23];
        std::fs::write(&path,&data)?;let hash=blake3::hash(&data).to_hex().to_string();
        let t=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Gzip,encrypt:true,crypt_password:"synthetic".into(),crypt_password2:None,gzip_level:6})?;
        let p=path.clone();let plan=t.plan_streaming_upload(Some("source.txt"),data.len() as u64,&hash,move||Ok(File::open(&p)?))?.unwrap();
        let mut changed=data;changed[0]=b'B';std::fs::write(&path,changed)?;
        let mut reader=plan.start()?;assert!(std::io::copy(&mut reader,&mut std::io::sink()).is_err());assert!(reader.read(&mut [0u8;1]).is_err());
        assert_eq!(std::fs::read_dir(d.path())?.count(),1);Ok(())
    }
    #[test]
    fn streaming_upload_predeclared_wire_identity_and_nonce_guard()->Result<()> {
        use protocol_digest::Digest;
        let d=tempfile::tempdir()?;let path=d.path().join("source.txt");let data=vec![b'Q';GZIP_BLOCK_SIZE*2+19];
        std::fs::write(&path,&data)?;let expected=blake3::hash(&data).to_hex().to_string();
        let t=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Off,encrypt:true,crypt_password:"synthetic proof".into(),crypt_password2:None,gzip_level:6})?;
        let make=||{let p=path.clone();t.plan_streaming_upload(Some("source.txt"),data.len() as u64,&expected,move||Ok(File::open(&p)?))};
        let prepared=make()?.unwrap().prepare_replay(true,true)?;let b3=prepared.wire_blake3();let sha1=prepared.wire_sha1().to_owned();let sha256=prepared.wire_sha256().unwrap().to_owned();let md5=prepared.wire_md5().unwrap().to_owned();
        let mut wire=Vec::new();prepared.start()?.read_to_end(&mut wire)?;assert_eq!(blake3::hash(&wire),b3);assert_eq!(hex::encode(protocol_digest::Sha1::digest(&wire)),sha1);assert_eq!(hex::encode(protocol_digest::Sha256::digest(&wire)),sha256);assert_eq!(hex::encode(protocol_digest::Md5::digest(&wire)),md5);assert_eq!(t.decode_bytes(&wire)?,data);
        let prepared=make()?.unwrap().prepare_replay_blake3_only()?;assert!(prepared.0.wire_sha1.is_empty()&&prepared.0.wire_sha256.is_none()&&prepared.0.wire_md5.is_none());let expected=prepared.wire_blake3();let mut wire=Vec::new();prepared.start()?.read_to_end(&mut wire)?;assert_eq!(blake3::hash(&wire),expected);assert_eq!(t.decode_bytes(&wire)?,data);
        let prepared=make()?.unwrap().prepare_replay(false,false)?;let mut changed=data.clone();changed[REPLAY_PROOF_GROUP+7]=b'Z';std::fs::write(&path,changed)?;
        let mut reader=prepared.start()?;let mut prefix=Vec::new();assert!(reader.read_to_end(&mut prefix).is_err());
        // A different second group is rejected before any of its plaintext
        // gets encrypted with the first pass's nonce schedule.
        assert!(prefix.len()<=RcloneCrypt::encrypted_size(REPLAY_PROOF_GROUP as u64) as usize);
        assert_eq!(std::fs::read_dir(d.path())?.count(),1);Ok(())
    }
}

impl TransformEngine{
    fn new(compress:CompressModeV2,level:u32,encrypt:bool,password:&str,salt:Option<&str>)->Result<Self>{
        ensure!(valid_compression_level(compress,level),"invalid compression level for {compress:?}");
        let crypt=if encrypt{
            ensure!(!password.is_empty(),"transform_encrypt requires transform_crypt_password");
            Some(RcloneCrypt::new(password,salt)?)
        }else{None};
        Ok(Self{compress,level,crypt})
    }
    fn active(&self)->bool{self.crypt.is_some()||self.compress!=CompressModeV2::Off}
    fn encode_reader_known_len<R:Read,W:Write>(&self,input:R,len:u64,output:W)->Result<u64>{
        self.encode_reader_known_len_mode(self.compress,input,len,output)
    }
    #[inline]
    fn encode_reader_known_len_mode<R:Read,W:Write>(&self,mode:CompressModeV2,input:R,len:u64,output:W)->Result<u64>{
        if let Some(crypt)=&self.crypt{
            let mut writer=CryptStreamWriter::new(crypt,output)?;
            write_known_compression(mode,self.level,input,len,&mut writer)?;
            writer.finish()
        }else{write_known_compression(mode,self.level,input,len,output)}
    }
    pub(crate) fn plan_streaming_upload(&self,path:Option<&str>,plain_len:u64,expected:&str,open:PlanStreamOpener)->Result<Option<StreamingUploadPlan>>{
        self.plan_streaming_upload_mode(path,plain_len,expected,open,true)
    }
    fn plan_streaming_upload_mode(&self,path:Option<&str>,plain_len:u64,expected:&str,open:PlanStreamOpener,adaptive:bool)->Result<Option<StreamingUploadPlan>>{
        if !self.active(){return Ok(None)}
        let digest=blake3::Hash::from_hex(expected).context("invalid expected upload BLAKE3")?;
        let mut mode=CompressModeV2::Off;let mut len=plain_len;
        if self.compress!=CompressModeV2::Off{
            let attempt=match &open{
                PlanStreamOpener::File(open)=>{let f=open()?;ensure!(f.metadata()?.len()==plain_len,"upload source size changed");!adaptive||should_attempt_compression_for_file(path,&f,plain_len)?},
                PlanStreamOpener::Held(open)=>!adaptive||should_attempt_compression_for_positional(path,plain_len,|offset|open(offset))?,
            };
            if attempt{
                let mut reader=stream_compressed(&open,plain_len,digest,self.compress,self.level)?;
                let compressed=std::io::copy(&mut reader,&mut std::io::sink())?;
                if !adaptive||(compressed<plain_len&&(compressed as f64)<=plain_len as f64*COMPRESS_MAX_RATIO){mode=self.compress;len=compressed;}
            }
        }
        if mode==CompressModeV2::Off&&self.crypt.is_none(){return Ok(None)}
        let tag=match (mode,self.crypt.is_some()){
            (CompressModeV2::Off,true)=>"crypt",(CompressModeV2::Gzip,true)=>"gzip+crypt",(CompressModeV2::Zstd,true)=>"zstd+crypt",
            (CompressModeV2::Gzip,false)=>"gzip",(CompressModeV2::Zstd,false)=>"zstd",_=>"plain",
        };
        let precrypt_len=len;
        if self.crypt.is_some(){let overhead=len.div_ceil(CRYPT_BLOCK_DATA_SIZE as u64).checked_mul(CRYPT_BLOCK_OVERHEAD as u64).context("encrypted upload size overflow")?;len=len.checked_add(overhead).and_then(|n|n.checked_add(CRYPT_HEADER_SIZE as u64)).context("encrypted upload size overflow")?;}
        Ok(Some(StreamingUploadPlan{open,plain_len,digest,compression:mode,level:self.level,crypt:self.crypt.clone(),precrypt_len,len,tag}))
    }
    /// Encrypt-then/after-compress one reader into a writer.
    ///
    /// Order is fixed: compress first, encrypt second. Returns stored bytes.
    /// Compatibility-only unknown-length Reader: CSCOMP puts logical length
    /// in its leading header, so a one-shot generic Reader requires a
    /// private compressed spill before that header can be emitted. Product
    /// uploads and known-length callers use encode_reader_known_len or the
    /// streaming plan instead; no hidden plaintext or wire payload copy.
    pub fn encode_reader<R: Read, W: Write>(&self, input: R, output: W) -> Result<u64> {
        if !self.active() {
            let mut reader = input;
            let mut output = output;
            return Ok(std::io::copy(&mut reader, &mut output).context("copy untransformed content")?);
        }
        let compressed = self.compress_reader(input)?;
        if let Some(crypt) = &self.crypt {
            crypt.encrypt(compressed, output).context("encrypt transformed content")
        } else {
            let mut compressed = compressed;
            let mut output = output;
            let copied = std::io::copy(&mut compressed, &mut output).context("copy compressed content")?;
            output.flush().context("flush compressed output")?;
            Ok(copied)
        }
    }

    fn compress_reader<'a, R: Read + 'a>(&self, input: R) -> Result<Box<dyn Read + 'a>> {
        if self.compress == CompressModeV2::Zstd || self.compress == CompressModeV2::Gzip {
            let (spool, _stored, _plain) =
                compress_to_cscomp_stage(self.compress, self.level, input, &std::env::temp_dir())?;
            Ok(Box::new(BufReader::with_capacity(128 * 1024, spool.reader()?)))
        } else {
            Ok(Box::new(input))
        }
    }

    /// Decrypt (if enabled) then decompress (if enabled) one reader into a
    /// writer. Accepts CSCOMP and legacy raw gzip/zstd, without a plaintext
    /// or decrypted spill. The caller's writer may contain partial verified
    /// frames on a later error; publish only when this method succeeds.
    pub fn decode_reader<R: Read, W: Write>(&self, input: R, output: W) -> Result<u64> {
        if let Some(crypt)=&self.crypt{
            // Historical generic Reader API has no caller-provided extent or
            // output budget. Keep that contract, but use bounded crypt frames
            // and the same deployed zstd window as the verified decoder.
            let mut decrypted=CryptDecodeReader::new(input,crypt,u64::MAX)?;
            let written=decode_compression_bounded(self.compress,&mut decrypted,output,u64::MAX,27)?;
            let mut extra=[0u8;1];
            ensure!(decrypted.read(&mut extra)?==0&&decrypted.done&&!decrypted.failed,"unconsumed decrypted content");
            Ok(written)
        }else{
            decode_compression_bounded(self.compress,input,output,u64::MAX,27)
        }
    }

    /// Bounded one-object decode for caller-owned private staging, not rclone
    /// two-object layout. Caller first independently validates stored digest
    /// and exact length; all published targets remain outside this method.
    /// The legacy optional intermediate must be empty if supplied, but is
    /// no longer populated. Decrypt+decompress streams authenticated blocks
    /// directly into the bounded private final destination.
    pub fn decode_reader_bounded<R:Read,W:Write>(
        &self,input:R,stored_len:u64,output:W,intermediate:Option<&mut File>,budget:BoundedDecodeBudget,
    )->Result<u64>{
        budget.validate(stored_len)?;
        let mut stored=ExactStoredReader{input,remaining:stored_len,ended:false};
        let available=budget.max_peak_bytes-stored_len;
        if let Some(crypt)=&self.crypt{
            if self.compress==CompressModeV2::Off{
                let mut bounded=BoundedOutput::new(output,budget.max_decoded_bytes.min(available));
                let count=crypt.decrypt(&mut stored,&mut bounded)?;
                stored.finish()?;
                ensure!(count==bounded.written,"bounded decrypt length mismatch");
                return Ok(count)
            }
            if let Some(spill)=intermediate{ensure!(spill.metadata()?.len()==0,"bounded transform intermediate must be new and empty");}
            let mut decrypted=CryptDecodeReader::new(&mut stored,crypt,budget.max_intermediate_bytes)?;
            let n=decode_compression_bounded(self.compress,&mut decrypted,output,budget.max_decoded_bytes.min(available),budget.max_zstd_window_log)?;
            let mut probe=[0u8;1];ensure!(decrypted.read(&mut probe)?==0,"unconsumed decrypted transform data");
            drop(decrypted);stored.finish()?;
            Ok(n)
        }else{
            let n=decode_compression_bounded(self.compress,&mut stored,output,
                budget.max_decoded_bytes.min(available),budget.max_zstd_window_log)?;
            stored.finish()?;
            Ok(n)
        }
    }

    /// Encode `input` bytes into a new `Vec<u8>` (convenience for small data).
    pub fn encode_bytes(&self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode_reader_known_len(input,input.len() as u64,&mut out)?;
        Ok(out)
    }

    /// Decode `input` bytes into a new `Vec<u8>` (convenience for small data).
    pub fn decode_bytes(&self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decode_reader(input, &mut out)?;
        Ok(out)
    }

    /// TransformV2 `src` into the newly created file `dst` (truncating it).
    /// Content is fully written and flushed before returning; callers that
    /// need atomic publication should stage into a temporary file first.
    pub fn encode_file(&self, src: &Path, dst: &Path) -> Result<u64> {
        let input = File::open(src).with_context(|| format!("open transform input {}", src.display()))?;
        let output = File::create(dst).with_context(|| format!("create transform output {}", dst.display()))?;
        let written = self.encode_reader_known_len(payload::input(&input)?,input.metadata()?.len(),payload::Writer::new(&output, 0)?).with_context(|| format!("encode {} -> {}", src.display(), dst.display()))?;
        output.sync_all().with_context(|| format!("sync transform output {}", dst.display()))?;
        Ok(written)
    }

    /// Decode into the explicit destination (truncating it as before).
    /// No intermediate file is created. On error the caller must not publish
    /// partial output; use an owned private destination for atomic publication.
    pub fn decode_file(&self, src: &Path, dst: &Path) -> Result<u64> {
        let (source,mut input)=open_explicit_path_source(src,dst)?;
        let output=File::create(dst).with_context(||format!("create transform output {}",dst.display()))?;
        let written=self.decode_reader(&mut input,payload::Writer::new(&output,0)?)?;
        input.finish(&source)?;
        output.sync_all().with_context(||format!("sync transform output {}",dst.display()))?;
        Ok(written)
    }

    /// Stage `src` through the pipeline into a new temporary file in `work`.
    /// The returned file is fully written and synced, so a failed transform
    /// never exposes a partial upload; callers may persist it atomically.
    pub fn encode_to_temp(&self, src: &Path, work: &Path) -> Result<(tempfile::NamedTempFile, u64)> {
        let temp = tempfile::NamedTempFile::new_in(work).with_context(|| format!("create transform staging file in {}", work.display()))?;
        let input = File::open(src).with_context(|| format!("open transform input {}", src.display()))?;
        let written = self.encode_reader_known_len(payload::input(&input)?,input.metadata()?.len(),payload::Writer::new(temp.as_file(), 0)?).with_context(|| format!("transform {}", src.display()))?;
        temp.as_file().sync_all().context("sync transform staging file")?;
        Ok((temp, written))
    }

    pub(crate) fn encode_to_temp_adaptive(
        &self,
        relative_path: Option<&str>,
        src: &Path,
        work: &Path,
    ) -> Result<Option<(tempfile::NamedTempFile, u64, &'static str)>> {
        use cloudsync_transfer_io::source::{StableSource,ContentProofObserver,ContentProofMode};
        if !self.active(){return Ok(None)}
        let stable=std::sync::Arc::new(StableSource::open_caller_path(src)?);
        let len=stable.len();
        let file=stable.open_reader()?;
        let mut input=payload::Reader::new(&file,0)?;
        let mut observer=ContentProofObserver::new(len);
        let mut buf=vec![0u8;1024*1024];
        loop{let n=input.read(&mut buf)?;if n==0{break}observer.observe(&buf[..n])?;}
        drop(input);drop(file);
        let actual=observer.finish()?;
        // The subsequent plan and single consuming stream check the exact
        // observed logical digest, including a compression ratio fallback.
        stable.verify_consumed_content(ContentProofMode::ExpectedContentDigest(actual.digest()),actual)?;
        let digest=blake3::Hash::from_bytes(actual.digest().blake3).to_hex().to_string();
        let opener=stable.clone();
        let Some(plan)=self.plan_streaming_upload(relative_path,len,&digest,PlanStreamOpener::File(std::sync::Arc::new(move||Ok(opener.open_reader()?))))? else{
            stable.verify_no_body_content(actual.digest())?;return Ok(None);
        };
        let len=plan.wire_len();let tag=plan.codec();
        let temp=tempfile::NamedTempFile::new_in(work).context("create final transform output")?;
        let mut writer=payload::Writer::new(temp.as_file(),0)?;
        // This is an explicitly returned output object, not a protocol
        // predeclared checksum. Use one fresh nonce and encode directly to it.
        let mut reader=plan.start()?;
        let written=std::io::copy(&mut reader,&mut writer)?;
        ensure!(written==len,"explicit transform output length differs");
        writer.flush()?;drop(writer);temp.as_file().sync_all()?;
        stable.verify_unchanged()?;
        ensure!(temp.as_file().metadata()?.len()==written,"explicit transform stage extent differs");
        Ok(Some((temp,written,tag)))
    }
}

// Standalone explicit file operations preserve the caller's output handle
// contract (truncate/write the requested path, not silently replace it).
// Read the actual admitted source once through the decoder, then verify its
// consumed BLAKE3 with an independent same-identity read. Never spool bytes.
struct ExplicitPathObservedReader{
    input:payload::Reader,observer:cloudsync_transfer_io::source::ContentProofObserver,eof:bool,
}
impl Read for ExplicitPathObservedReader{
    fn read(&mut self,out:&mut[u8])->std::io::Result<usize>{
        if out.is_empty(){return Ok(0)}
        let n=self.input.read(out)?;
        if n==0{self.eof=true;}else{self.observer.observe(&out[..n]).map_err(std::io::Error::from)?;}
        Ok(n)
    }
}
impl ExplicitPathObservedReader{
    fn finish(self,source:&cloudsync_transfer_io::source::StableSource)->Result<()>{
        ensure!(self.eof,"explicit transform source EOF unavailable");
        source.verify_consumed_content(cloudsync_transfer_io::source::ContentProofMode::NeedsIndependentReadback,self.observer.finish()?)?;
        Ok(())
    }
}
fn open_explicit_path_source(src:&Path,dst:&Path)->Result<(cloudsync_transfer_io::source::StableSource,ExplicitPathObservedReader)>{
    let source=cloudsync_transfer_io::source::StableSource::open_caller_path(src)?;
    // Reject an identical object before the caller's destructive output open,
    // including hardlinks and aliases. The output itself still follows the
    // explicit existing-file writer contract; it is not a second payload.
    match std::fs::symlink_metadata(dst){
        Ok(_)=>{
            let other=cloudsync_transfer_io::source::StableSource::open_caller_path(dst)?;
            ensure!(other.legacy_file_key()!=source.legacy_file_key(),"transform source and destination alias");
        },
        Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
        Err(e)=>return Err(e.into()),
    }
    let file=source.open_reader()?;
    let input=payload::Reader::new(&file,0)?;
    let observer=cloudsync_transfer_io::source::ContentProofObserver::new(source.len());
    Ok((source,ExplicitPathObservedReader{input,observer,eof:false}))
}
/// Anonymous plaintext never acquires a shareable Windows handle. Readers
/// outlive the wrapper by retaining the same completion port (or Linux fd).
pub(crate) struct PrivateStage {
    #[cfg(windows)]
    file: payload::Exclusive,
    #[cfg(not(windows))]
    file: File,
}

impl PrivateStage {
    pub(crate) fn new_in(dir: &Path) -> std::io::Result<Self> {
        #[cfg(windows)]
        let file = tempfile::Builder::new().disable_cleanup(true)
            .make_in(dir, payload::Exclusive::create_temp)?.into_file();
        #[cfg(not(windows))]
        let file = tempfile::tempfile_in(dir)?;
        Ok(Self { file })
    }

    pub(crate) fn file(&self) -> &File { &self.file }

    pub(crate) fn writer(&self) -> std::io::Result<payload::Writer> {
        self.writer_at(0)
    }

    pub(crate) fn writer_at(&self, offset: u64) -> std::io::Result<payload::Writer> {
        #[cfg(windows)]
        return Ok(self.file.writer_at(offset));
        #[cfg(not(windows))]
        payload::Writer::new(&self.file, offset)
    }

    pub(crate) fn reader(&self) -> std::io::Result<payload::Reader> {
        self.reader_at(0)
    }

    pub(crate) fn reader_at(&self, offset: u64) -> std::io::Result<payload::Reader> {
        #[cfg(windows)]
        return Ok(self.file.reader_at(offset));
        #[cfg(not(windows))]
        payload::Reader::new(&self.file, offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypt_roundtrip_and_size_formula() {
        let crypt = RcloneCrypt::new("password", Some("salt")).unwrap();
        for size in [0usize, 1, 15, 16, 65535, 65536, 65537, 131072, 200_000] {
            let data: Vec<u8> = (0..size).map(|i| (i * 31 + 7) as u8).collect();
            let mut ciphertext = Vec::new();
            crypt.encrypt(&data[..], &mut ciphertext).unwrap();
            assert_eq!(ciphertext.len() as u64, RcloneCrypt::encrypted_size(size as u64), "size {size}");
            assert!(ciphertext.starts_with(CRYPT_MAGIC));
            let mut plain = Vec::new();
            crypt.decrypt(&ciphertext[..], &mut plain).unwrap();
            assert_eq!(plain, data, "size {size}");
        }
    }

    #[test]
    fn crypt_rejects_wrong_password_and_corruption() {
        let crypt = RcloneCrypt::new("password", Some("salt")).unwrap();
        let data = vec![0x5au8; 70_000];
        let ciphertext = {
            let mut out = Vec::new();
            crypt.encrypt(&data[..], &mut out).unwrap();
            out
        };
        let wrong = RcloneCrypt::new("wrong", Some("salt")).unwrap();
        let err = wrong.decrypt(&ciphertext[..], &mut Vec::new()).unwrap_err().to_string();
        assert!(err.contains("authentication failed"), "{err}");
        let wrong_salt = RcloneCrypt::new("password", Some("other-salt")).unwrap();
        let err = wrong_salt.decrypt(&ciphertext[..], &mut Vec::new()).unwrap_err().to_string();
        assert!(err.contains("authentication failed"), "{err}");
        // Flip one ciphertext byte in the first block.
        let mut corrupt = ciphertext.clone();
        corrupt[CRYPT_HEADER_SIZE + 20] ^= 0x01;
        let err = crypt.decrypt(&corrupt[..], &mut Vec::new()).unwrap_err().to_string();
        assert!(err.contains("authentication failed"), "{err}");
        // Bad magic.
        let mut bad_magic = ciphertext.clone();
        bad_magic[0] = b'X';
        let err = crypt.decrypt(&bad_magic[..], &mut Vec::new()).unwrap_err().to_string();
        assert!(err.contains("bad magic"), "{err}");
        // Truncated header.
        let err = crypt.decrypt(&ciphertext[..20], &mut Vec::new()).unwrap_err().to_string();
        assert!(err.contains("too short"), "{err}");
        // Truncated inside the final frame.
        let cut = ciphertext[..ciphertext.len() - 3].to_vec();
        assert!(crypt.decrypt(&cut[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn pipeline_ordering_is_compress_then_encrypt() {
        let plain: Vec<u8> = b"the quick brown fox jumps over the lazy dog. ".iter().cycle().take(200_000).copied().collect();
        let config = TransformConfigV2 { encrypt: true, compress: CompressModeV2::Gzip, crypt_password: "pw".into(), crypt_password2: Some("salt".into()), gzip_level: 6 };
        let transform = TransformV2::new(config.clone()).unwrap();
        let stored = transform.encode_bytes(&plain).unwrap();
        assert!(stored.starts_with(CRYPT_MAGIC), "combined output must be rclone crypt ciphertext");
        // Decrypt only: inner payload must be CSCOMP-framed gzip (compress happened before encryption).
        let crypt = RcloneCrypt::new("pw", Some("salt")).unwrap();
        let mut after_decrypt = Vec::new();
        crypt.decrypt(&stored[..], &mut after_decrypt).unwrap();
        let hdr = CsCompHeader::parse(&after_decrypt).expect("inner CSCOMP header expected");
        assert_eq!(hdr.codec, CompressModeV2::Gzip);
        assert_eq!(hdr.original_len as usize, plain.len());
        assert_eq!(&after_decrypt[CS_COMP_HEADER_SIZE..CS_COMP_HEADER_SIZE + 2], &[0x1f, 0x8b], "after decrypting + CSCOMP header, content must be a gzip stream");
        assert!(after_decrypt.len() < plain.len(), "gzip must have compressed the plaintext");
        // Decompress only: gzip bytes after CSCOMP header decode to plaintext.
        let mut after_decompress = Vec::new();
        gzip_decompress(&after_decrypt[CS_COMP_HEADER_SIZE..], &mut after_decompress).unwrap();
        assert_eq!(after_decompress, plain);
        assert_eq!(transform.decode_bytes(&stored).unwrap(), plain);
        // Encrypt-only is NOT gzip; compress-only is NOT rclone crypt.
        let enc_only = TransformV2::new(TransformConfigV2 { compress: CompressModeV2::Off, ..config.clone() }).unwrap();
        let encrypted = enc_only.encode_bytes(&plain).unwrap();
        assert!(encrypted.starts_with(CRYPT_MAGIC));
        let mut decrypted_only = Vec::new();
        crypt.decrypt(&encrypted[..], &mut decrypted_only).unwrap();
        assert_eq!(decrypted_only, plain, "encrypt-only must not add a gzip layer");
        let comp_only = TransformV2::new(TransformConfigV2 { encrypt: false, ..config }).unwrap();
        let gz = comp_only.encode_bytes(&plain).unwrap();
        assert_eq!(&gz[..8], CS_COMP_MAGIC);
        assert_eq!(&gz[CS_COMP_HEADER_SIZE..CS_COMP_HEADER_SIZE + 2], &[0x1f, 0x8b]);
        assert!(!gz.starts_with(CRYPT_MAGIC));
    }

    #[test]
    fn gzip_framing_roundtrips_at_block_boundaries() {
        let plain: Vec<u8> = (0..(GZIP_BLOCK_SIZE * 2 + 12345)).map(|i| ((i * 7 + i / 13) % 251) as u8).collect();
        let mut gz = Vec::new();
        let (size, blocks) = gzip_compress(&plain[..], &mut gz, 6).unwrap();
        assert_eq!(size as usize, plain.len());
        assert_eq!(blocks[0], 10);
        assert_eq!(blocks.len(), 4, "header + 3 blocks");
        assert_eq!(blocks.iter().map(|v| *v as usize).sum::<usize>() + 8, gz.len());
        let mut out = Vec::new();
        gzip_decompress(&gz[..], &mut out).unwrap();
        assert_eq!(out, plain);
        // Corrupt the gzip trailer/CRC.
        let mut bad = gz.clone();
        let trailer_index = bad.len() - 6;
        bad[trailer_index] ^= 0xff;
        assert!(gzip_decompress(&bad[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn rclone_compress_parts_roundtrip_and_naming() {
        let plain = b"compress me ".repeat(5000);
        let parts = compress_rclone_parts("note.txt", &plain, 6).unwrap();
        assert_eq!(parts.metadata_struct.mode, RCLONE_COMPRESS_MODE_GZIP);
        assert!(parts.data_name.starts_with("note.txt.") && parts.data_name.ends_with(".gz"));
        assert_eq!(parts.metadata_name, "note.txt.json");
        assert_eq!(parse_rclone_compress_data_name(&parts.data_name), Some(("note.txt".to_owned(), RCLONE_COMPRESS_MODE_GZIP)));
        assert_eq!(rclone_compress_original_size(&parts.data_name), Some(plain.len() as u64));
        let decoded = decompress_rclone_parts(&parts.data_name, &parts.data, &parts.metadata).unwrap();
        assert_eq!(decoded, plain);
        // Incompressible/empty data falls back to `.bin` with Mode 0.
        let random: Vec<u8> = (0..128u32).flat_map(|i| *blake3::hash(&i.to_le_bytes()).as_bytes()).collect();
        let parts = compress_rclone_parts("rand.bin", &random, 6).unwrap();
        assert_eq!(parts.metadata_struct.mode, RCLONE_COMPRESS_MODE_UNCOMPRESSED);
        assert_eq!(parts.data_name, "rand.bin.bin");
        assert_eq!(decompress_rclone_parts(&parts.data_name, &parts.data, &parts.metadata).unwrap(), random);
        let empty = compress_rclone_parts("empty.txt", b"", 6).unwrap();
        assert_eq!(empty.metadata_struct.mode, RCLONE_COMPRESS_MODE_UNCOMPRESSED);
        assert_eq!(decompress_rclone_parts(&empty.data_name, &empty.data, &empty.metadata).unwrap(), b"");
        // Tampered metadata fails closed.
        let good = compress_rclone_parts("note.txt", &plain, 6).unwrap();
        let mut meta: RcloneObjectMetadata = serde_json::from_slice(&good.metadata).unwrap();
        meta.blake3 = Some("0".repeat(64));
        assert!(decompress_rclone_parts(&good.data_name, &good.data, &serde_json::to_vec(&meta).unwrap()).is_err());
    }

    #[test]
    fn buffered_compatible_gzip_pair_rejects_unconsumed_input() {
        let plain = b"ordinary synthetic gzip content ".repeat(5000);
        let parts = compress_rclone_parts("fixture.multi.txt", &plain, 6).unwrap();
        assert_eq!(parts.metadata_struct.mode, RCLONE_COMPRESS_MODE_GZIP);
        assert_eq!(decompress_rclone_parts_bounded(&parts.data_name, &parts.data, &parts.metadata, plain.len(), 256 * 1024).unwrap(), plain);
        // Model a malformed producer whose length bookkeeping includes an
        // accidental trailer; reach the gzip EOF check, not a size precheck.
        let mut stored = parts.data.clone();
        stored.extend_from_slice(b"trailing fixture");
        let mut meta = parts.metadata_struct.clone();
        let block = meta.gzip.as_mut().unwrap().block_data.as_mut().unwrap().last_mut().unwrap();
        *block = block.checked_add(b"trailing fixture".len() as u32).unwrap();
        let encoded = serde_json::to_vec(&meta).unwrap();
        let err = decompress_rclone_parts_bounded(&parts.data_name, &stored, &encoded, plain.len(), 256 * 1024).unwrap_err();
        assert!(err.to_string().contains("unexpected trailing gzip bytes"));
    }

    #[test]
    fn config_defaults_off_and_requires_password() {
        let options = std::collections::BTreeMap::new();
        let creds = std::collections::BTreeMap::new();
        let config = TransformConfigV2::from_options(&options, &creds).unwrap();
        assert!(!config.active());
        assert_eq!(config.compress, CompressModeV2::Off);
        let mut options = std::collections::BTreeMap::new();
        options.insert("transform_encrypt".into(), "true".into());
        assert!(TransformConfigV2::from_options(&options, &creds).unwrap_err().to_string().contains("transform_crypt_password"));
        options.insert("transform_crypt_password".into(), "secret".into());
        let config = TransformConfigV2::from_options(&options, &creds).unwrap();
        assert!(config.active() && config.encrypt);
        assert_eq!(config.crypt_password, "secret");
        // Debug must not leak the password.
        assert!(!format!("{config:?}").contains("secret"));
        let mut options = std::collections::BTreeMap::new();
        options.insert("transform_compress".into(), "zstd".into());
        let cfg = TransformConfigV2::from_options(&options, &creds).unwrap();
        assert_eq!(cfg.compress, CompressModeV2::Zstd);
        assert_eq!(cfg.gzip_level, 3);
        options.insert("transform_compress".into(), "unsupported".into());
        assert!(TransformConfigV2::from_options(&options, &creds).is_err());
    }
}


/// Resource limits for decoding an exact rclone-compatible data/sidecar pair
/// already staged in a trusted private seekable source. No provider operations.
#[derive(Clone,Copy,Debug)]
pub struct DecodeStageLimits{pub max_plain:u64,pub max_stored:u64,pub max_metadata:usize}
/// The caller obtains this from an authenticated logical manifest. Sidecar
/// digests alone cannot establish the identity of the requested object.
#[derive(Clone,Copy,Debug)]
pub struct ExpectedLogical{pub len:u64,pub blake3:[u8;32]}
/// A successful object is still a private temporary file; the caller must use
/// its verified conditional publication protocol, not blindly replace a file.
pub struct VerifiedDecoded{stage:tempfile::NamedTempFile,expected:ExpectedLogical}
impl VerifiedDecoded{pub fn path(&self)->&Path{self.stage.path()}pub fn len(&self)->u64{self.expected.len}pub fn is_empty(&self)->bool{self.expected.len==0}pub fn digest(&self)->[u8;32]{self.expected.blake3}
 /// Transfer the owned verified temporary name to a no-copy publisher.
 /// Caller must revalidate identity, bytes and scope after reopening.
 pub fn into_temp_path(self)->tempfile::TempPath{self.stage.into_temp_path()}
}
struct StageDigest<W>{out:W,hash:blake3::Hasher,md5:Option<protocol_digest::Md5>,total:u64,limit:u64}
impl<W> StageDigest<W> {
    fn new(out: W, limit: u64, sidecar_md5: &str) -> Self {
        // Raw and gzip sidecars may leave MD5 empty. Both decoders still
        // enforce the logical length and authenticated BLAKE3 for every byte.
        Self {
            out,
            hash: blake3::Hasher::new(),
            md5: (!sidecar_md5.is_empty()).then(protocol_digest::Md5::default),
            total: 0,
            limit,
        }
    }

    fn verify_observed(&self, meta: &RcloneObjectMetadata) -> Result<[u8;32]> {
        let digest=*self.hash.finalize().as_bytes();
        ensure!(self.total==u64::try_from(meta.size).context("invalid sidecar logical size")?,
            "logical file length differs from sidecar");
        meta.validate_digest(Some(&digest))?;
        if let Some(legacy)=&self.md5{
            use protocol_digest::Digest;
            let actual=::hex::encode(legacy.clone().finalize());
            ensure!(meta.md5.as_deref().is_some_and(|s|s.eq_ignore_ascii_case(&actual)),"rclone pair MD5 mismatch");
        }
        // Historical raw/gzip empty MD5 is a structurally verified observed
        // BLAKE3, NOT an independent authenticated expected digest.
        Ok(digest)
    }
    fn verify(&self, expected: ExpectedLogical, meta: &RcloneObjectMetadata) -> Result<[u8;32]> {
        let digest=self.verify_observed(meta)?;
        ensure!(self.total==expected.len&&digest==expected.blake3,
            "logical file length or strong BLAKE3 digest mismatch");
        Ok(digest)
    }
}
impl<W:Write> Write for StageDigest<W>{
 fn write(&mut self,b:&[u8])->std::io::Result<usize>{
  use protocol_digest::Digest;
  if self.total.checked_add(b.len() as u64).is_none_or(|n|n>self.limit){return Err(std::io::Error::other("logical file exceeds expected size"));}
  let n=self.out.write(b)?;self.hash.update(&b[..n]);
  if let Some(md5)=&mut self.md5{md5.update(&b[..n]);}
  self.total+=n as u64;Ok(n)
 }
 fn flush(&mut self)->std::io::Result<()>{self.out.flush()}
}
fn decode_seekable_zstd_to_stage<R:Read+std::io::Seek,W:Write>(data:&mut R,stored:u64,meta:&RcloneZstdMetadata,out:&mut W)->Result<u64>{
 use std::io::SeekFrom;
 ensure!(meta.size>=0&&stored>=17,"invalid zstd size/seek table");
 data.seek(SeekFrom::End(-9))?;let mut footer=[0u8;9];data.read_exact(&mut footer)?;
 ensure!(read_seek_u32(&footer[5..])?==SEEKABLE_MAGIC,"missing zstd seekable footer");
 let n=u64::from(read_seek_u32(&footer)?);let desc=footer[4];ensure!(desc&0x7c==0,"unsupported zstd descriptor");let checksum=desc&0x80!=0;
 let entry_size=if checksum{12u64}else{8u64};let table_len=n.checked_mul(entry_size).and_then(|x|x.checked_add(17)).context("zstd seek table overflow")?;
 let start=stored.checked_sub(table_len).context("truncated zstd seek table")?;
 data.seek(SeekFrom::Start(start))?;let mut header=[0u8;8];data.read_exact(&mut header)?;
 ensure!(read_seek_u32(&header)?==SEEK_TABLE_SKIPPABLE&&u64::from(read_seek_u32(&header[4..])?)==table_len-8,"invalid zstd seek table header");
 let offsets=meta.block_data.as_ref().context("missing zstd block table")?;ensure!(offsets.len() as u64==n.checked_add(1).context("frame count overflow")?&&offsets.first()==Some(&0),"zstd block table mismatch");
 let mut positions=SeekOffsetMatch::new();
 for index in 0..n{
  let i=usize::try_from(index)?;let entry_pos=start.checked_add(8).and_then(|x|x.checked_add(index.checked_mul(entry_size)?)).context("zstd entry offset overflow")?;
  data.seek(SeekFrom::Start(entry_pos))?;let mut entry=[0u8;12];data.read_exact(&mut entry[..entry_size as usize])?;
  let compressed=read_seek_u32(&entry)? as usize;let decoded=read_seek_u32(&entry[4..])? as usize;
  let (a,_b)=positions.advance(compressed,decoded,offsets[i+1],start,meta.size as u64)?;
  data.seek(SeekFrom::Start(a))?;let mut frame=vec![0u8;compressed];data.read_exact(&mut frame)?;
  ensure!(zstd::zstd_safe::find_frame_compressed_size(&frame).ok()==Some(compressed),"seek entry must describe exactly one zstd frame");
  let mut decoder=zstd::stream::read::Decoder::new(&frame[..])?;decoder.window_log_max(RCLONE_ZSTD_MAX_WINDOW_LOG)?;
  let mut output=LimitedDecoded::new(decoded);std::io::copy(&mut decoder,&mut output)?;ensure!(output.bytes.len()==decoded,"zstd frame logical length mismatch");
  if checksum{ensure!(zstd_frame_checksum(&output.bytes)==read_seek_u32(&entry[8..])?,"zstd frame checksum mismatch");}
  out.write_all(&output.bytes)?;
 }
 let total=positions.logical;positions.finish(start,meta.size as u64)?;Ok(total)
}
/// Decode raw/gzip/Zstd pair using bounded per-frame memory and a private staging
/// file. The caller must provide the exact expected strong logical hash/length,
/// and a trusted workspace-private staging directory. Encrypted pair inputs
/// are decrypted separately into private temporary sources first. No partial
/// output is returned on failure, and no destination file is modified.
pub fn decode_rclone_pair_to_private_stage<R:Read+std::io::Seek>(data_name:&str,data:R,metadata:&[u8],expected:ExpectedLogical,limits:DecodeStageLimits,stage_dir:&Path)->Result<VerifiedDecoded>{
 decode_rclone_pair_private_stage_inner(data_name,data,metadata,expected,limits,stage_dir,false)
}
/// Native CloudSync manifest decoder; no fallback to legacy MD5. Legacy
/// external consumers retain the old explicitly named compatibility API.
pub fn decode_native_blake3_pair_to_private_stage<R:Read+std::io::Seek>(data_name:&str,data:R,metadata:&[u8],expected:ExpectedLogical,limits:DecodeStageLimits,stage_dir:&Path)->Result<VerifiedDecoded>{
 decode_rclone_pair_private_stage_inner(data_name,data,metadata,expected,limits,stage_dir,true)
}
fn decode_rclone_pair_private_stage_inner<R:Read+std::io::Seek>(data_name:&str,mut data:R,metadata:&[u8],expected:ExpectedLogical,limits:DecodeStageLimits,stage_dir:&Path,blake3_only:bool)->Result<VerifiedDecoded>{
 use std::io::SeekFrom;
 ensure!(metadata.len()<=limits.max_metadata&&expected.len<=limits.max_plain,"object exceeds caller resource limits");
 let m=std::fs::symlink_metadata(stage_dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid private staging directory");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"private staging reparse point");}
 let meta:RcloneObjectMetadata=serde_json::from_slice(metadata).context("decode rclone sidecar")?;
 ensure!(u64::try_from(meta.size).ok()==Some(expected.len),"sidecar and authenticated logical size disagree");
 if blake3_only{meta.require_native_blake3(Some(&expected.blake3))?;}else{meta.validate_digest(Some(&expected.blake3))?;}
 let stored=data.seek(SeekFrom::End(0))?;ensure!(stored<=limits.max_stored,"stored object exceeds caller limit");data.seek(SeekFrom::Start(0))?;
 let stage=tempfile::NamedTempFile::new_in(stage_dir)?;
 let md5=if blake3_only{""}else{meta.md5.as_deref().unwrap_or_default()};
 let mut out=StageDigest::new(payload::Writer::new(stage.as_file(), 0)?,expected.len,md5);
 match meta.mode{
  RCLONE_COMPRESS_MODE_UNCOMPRESSED=>{ensure!(data_name.ends_with(".bin")&&stored==expected.len,"raw pair name/size mismatch");std::io::copy(&mut data,&mut out)?;}
  RCLONE_COMPRESS_MODE_GZIP=>{
   ensure!(rclone_gzip_name_matches_size(data_name,expected.len),"gzip pair name/size mismatch");
   let gz=meta.gzip.as_ref().context("missing gzip metadata")?;ensure!(gz.block_size==GZIP_BLOCK_SIZE&&gz.size==meta.size,"invalid gzip block metadata");
   let blocks=gz.block_data.as_ref().context("missing gzip block table")?;let min=if expected.len==0{1}else{expected.len.div_ceil(GZIP_BLOCK_SIZE as u64)};
   ensure!(!blocks.is_empty()&&blocks.len() as u64>=min,"incomplete gzip block table");
   let sum=blocks.iter().try_fold(0u64,|sum,&n|sum.checked_add(u64::from(n)).context("gzip table overflow"))?;
   ensure!(sum.checked_add(8)==Some(stored),"gzip block table stored length mismatch");
   // BufRead preserves unread trailing bytes. Accept the official single-member
   // rclone stream; reject additional/trailing data rather than silently ignore.
   let mut decoder=flate2::bufread::GzDecoder::new(BufReader::new(&mut data));std::io::copy(&mut decoder,&mut out)?;
   let mut source=decoder.into_inner();ensure!(source.fill_buf()?.is_empty(),"unexpected trailing gzip bytes");
  }
  RCLONE_COMPRESS_MODE_ZSTD=>{
   ensure!(data_name.ends_with(".zst")&&rclone_compress_original_size(data_name)==Some(expected.len),"zstd pair name/size mismatch");
   let z:RcloneZstdMetadata=serde_json::from_value(meta.zstd.clone().context("missing zstd metadata")?)?;
   ensure!(z.size==meta.size&&z.block_size==ZSTD_BLOCK_SIZE,"zstd sidecar data mismatch");
   decode_seekable_zstd_to_stage(&mut data,stored,&z,&mut out)?;
  }
  _=>bail!("unsupported rclone compression mode"),
 }
 out.verify(expected, &meta)?;
 out.flush()?;drop(out);stage.as_file().sync_all()?;
 Ok(VerifiedDecoded{stage,expected})
}


/// A private staged rclone-compatible pair. Wire names describe the external
/// compatible layout; an actual provider must separately prove safe conditional
/// publication of both immutable objects and the authenticated manifest.
pub struct StagedRclonePair{
 data:tempfile::NamedTempFile,pub data_name:String,pub metadata_name:String,
 pub metadata:Vec<u8>,pub metadata_struct:RcloneObjectMetadata,pub data_len:u64,pub data_blake3:[u8;32],
}
impl StagedRclonePair{pub fn data_path(&self)->&Path{self.data.path()} pub fn data_file(&self)->&std::fs::File{self.data.as_file()} pub fn disarm_data_cleanup(&mut self){self.data.disable_cleanup(true);} pub fn into_owned_data_temp(self)->tempfile::NamedTempFile{self.data}}
struct InputDigest<R>{source:R,hash:blake3::Hasher,total:u64,len:u64,expected:Option<[u8;32]>}
impl<R:Read> Read for InputDigest<R>{
 fn read(&mut self,b:&mut[u8])->std::io::Result<usize>{
  if b.is_empty(){return Ok(0)}
  let remaining=self.len.checked_sub(self.total).ok_or_else(||std::io::Error::other("source exceeds expected size"))?;
  let capacity=b.len().min(usize::try_from(remaining.saturating_add(1)).unwrap_or(usize::MAX));
  let n=self.source.read(&mut b[..capacity])?;
  if n as u64>remaining{return Err(std::io::Error::other("source exceeds expected size"));}
  self.total+=n as u64;self.hash.update(&b[..n]);Ok(n)
 }
}
impl<R> InputDigest<R>{
 fn new(source:R,expected:ExpectedLogical)->Self{
  Self::with_pin(source, expected.len, Some(expected.blake3))
 }
 fn with_pin(source:R,len:u64,expected:Option<[u8;32]>)->Self{
  Self{source,hash:blake3::Hasher::new(),total:0,len,expected}
 }
 fn verify(&self)->Result<[u8;32]>{
  let digest = *self.hash.finalize().as_bytes();
  ensure!(self.total==self.len && self.expected.is_none_or(|pin|pin==digest),
          "source size or strong digest changed");
  Ok(digest)
 }
}
// Raw output is byte-identical to InputDigest. Only compressed output needs
// its own stored-byte hasher. All modes retain the same write limit.
struct LimitedStored<W>{out:W,hash:Option<blake3::Hasher>,total:u64,max:u64}
impl<W:Write> Write for LimitedStored<W>{
 fn write(&mut self,b:&[u8])->std::io::Result<usize>{
  if self.total.checked_add(b.len() as u64).is_none_or(|n|n>self.max){return Err(std::io::Error::other("stored output exceeds caller limit"));}
  let n=self.out.write(b)?;
  if let Some(h)=&mut self.hash{h.update(&b[..n]);}
  self.total+=n as u64;Ok(n)
 }
 fn flush(&mut self)->std::io::Result<()>{self.out.flush()}
}
impl<W> LimitedStored<W>{
 fn new(out:W,max:u64,compressed:bool)->Self{Self{out,hash:compressed.then(blake3::Hasher::new),total:0,max}}
 fn digest(&self,expected:ExpectedLogical)->[u8;32]{
  self.hash.as_ref().map_or(expected.blake3,|h|*h.finalize().as_bytes())
 }
}
fn encode_seekable_zstd_to_stage<R:Read,W:Write>(mut input:R,mut out:W,level:u32,max_metadata:usize,max_offset:u32)->Result<Option<Vec<u32>>>{
 ensure!(valid_compression_level(CompressModeV2::Zstd,level),"zstd level must be 1..=22");
 let mut offsets=vec![0u32];let mut entries=Vec::new();let mut block=vec![0u8;ZSTD_BLOCK_SIZE];
 loop{
  let n=read_full(&mut input,&mut block)?;if n==0{break}
  // Bound the metadata/footer growth before allocating, independently of the
  // stored data or the caller's logical size.
  ensure!(entries.len().checked_add(12).is_some_and(|n|n<=max_metadata.saturating_mul(4)),"zstd table exceeds resource limit");
  let mut frame=Vec::new();encode_zstd_stream(&block[..n],&mut frame,level,Some(n as u64))?;
  let compressed=u32::try_from(frame.len()).context("zstd frame too large")?;let Some(next)=offsets.last().copied().unwrap().checked_add(compressed).filter(|n|*n<=max_offset) else{return Ok(None)};
  offsets.push(next);entries.extend(compressed.to_le_bytes());entries.extend((n as u32).to_le_bytes());entries.extend(zstd_frame_checksum(&block[..n]).to_le_bytes());out.write_all(&frame)?;
 }
 let count=u32::try_from(offsets.len()-1).context("too many Zstd frames")?;let len=u32::try_from(entries.len()).context("zstd table too large")?.checked_add(9).context("zstd table too large")?;
 out.write_all(&SEEK_TABLE_SKIPPABLE.to_le_bytes())?;out.write_all(&len.to_le_bytes())?;out.write_all(&entries)?;out.write_all(&count.to_le_bytes())?;out.write_all(&[0x80])?;out.write_all(&SEEKABLE_MAGIC.to_le_bytes())?;
 Ok(Some(offsets))
}
/// Encode a validated private seekable source without holding whole logical or
/// compressed objects in RAM. Incompressible candidates are discarded and the
/// source is re-read to a raw stage, with its authenticated strong hash checked
/// a second time. No live destination is written. Caller must choose a private
/// staging directory and perform the separate verified publication transaction.
pub fn encode_rclone_pair_to_private_stage<R:Read+std::io::Seek>(name:&str,source:R,expected:ExpectedLogical,mode:CompressMode,level:u32,limits:DecodeStageLimits,stage_dir:&Path)->Result<StagedRclonePair>{encode_rclone_pair_to_private_stage_v2(name,source,expected,mode.into(),level,limits,stage_dir)}
pub fn encode_rclone_pair_to_private_stage_v2<R:Read+std::io::Seek>(name:&str,source:R,expected:ExpectedLogical,mode:CompressModeV2,level:u32,limits:DecodeStageLimits,stage_dir:&Path)->Result<StagedRclonePair>{encode_rclone_pair_stage_inner(name,source,expected,mode,level,limits,stage_dir,u32::MAX)}
fn encode_rclone_pair_stage_inner<R:Read+std::io::Seek>(name:&str,mut source:R,expected:ExpectedLogical,mode:CompressModeV2,level:u32,limits:DecodeStageLimits,stage_dir:&Path,zstd_offset_limit:u32)->Result<StagedRclonePair>{
 encode_rclone_pair_stage_with_factory(name,&mut source,expected,mode,level,limits,stage_dir,zstd_offset_limit,None,|dir|Ok(tempfile::NamedTempFile::new_in(dir)?))
}
/// Additive encoder entry for an owner-controlled private generated-output
/// stage. The SDK's ordinary staged contract and wire format remain unchanged.
pub fn encode_rclone_pair_to_private_stage_v2_with_factory<R:Read+std::io::Seek,F:FnMut(&Path)->Result<tempfile::NamedTempFile>>(name:&str,source:R,expected:ExpectedLogical,mode:CompressModeV2,level:u32,limits:DecodeStageLimits,stage_dir:&Path,factory:F)->Result<StagedRclonePair>{
 encode_rclone_pair_stage_with_factory(name,source,expected,mode,level,limits,stage_dir,u32::MAX,None,factory)
}
/// Additive private-stage encoder with a streaming rclone crypt output. Data
/// path, length and digest describe the actual encrypted stored data; pair
/// names/metadata still describe the inner compatible rclone compress layout.
pub fn encode_rclone_pair_crypt_to_private_stage_v2_with_factory<R:Read+std::io::Seek,F:FnMut(&Path)->Result<tempfile::NamedTempFile>>(
    name:&str, source:R, expected:ExpectedLogical, mode:CompressModeV2, level:u32,
    limits:DecodeStageLimits, stage_dir:&Path, crypt:&RcloneCrypt, factory:F,
)->Result<StagedRclonePair>{
    encode_rclone_pair_stage_with_factory(name,source,expected,mode,level,limits,stage_dir,u32::MAX,Some(crypt),factory)
}

fn encode_pair_attempt<R:Read,W:Write>(reader:&mut InputDigest<R>,out:W,expected:ExpectedLogical,mode:CompressModeV2,
    level:u32,limits:DecodeStageLimits,zstd_offset_limit:u32)
    ->Result<(bool,Option<RcloneGzipMetadata>,Option<RcloneZstdMetadata>,u64,[u8;32])>{
    let mut writer=LimitedStored::new(out,limits.max_stored,mode!=CompressModeV2::Off);
    let mut representable=true;
    let (gzip,zstd)=match mode{
        CompressModeV2::Off=>{std::io::copy(reader,&mut writer)?;(None,None)},
        CompressModeV2::Gzip=>{let(size,index)=gzip_compress(reader,&mut writer,level)?;ensure!(size==expected.len,"gzip source size changed");
            (Some(RcloneGzipMetadata{block_size:GZIP_BLOCK_SIZE,size:expected.len as i64,block_data:Some(index)}),None)},
        CompressModeV2::Zstd=>match encode_seekable_zstd_to_stage(reader,&mut writer,level,limits.max_metadata,zstd_offset_limit)?{
            Some(index)=>(None,Some(RcloneZstdMetadata{block_size:ZSTD_BLOCK_SIZE,size:expected.len as i64,block_data:Some(index)})),
            None=>{representable=false;(None,None)}
        },
    };
    writer.flush()?;
    Ok((representable,gzip,zstd,writer.total,writer.digest(expected)))
}
fn write_pair_attempt<R:Read>(reader:&mut InputDigest<R>,stage:&tempfile::NamedTempFile,expected:ExpectedLogical,
    mode:CompressModeV2,level:u32,limits:DecodeStageLimits,zstd_offset_limit:u32,crypt:Option<&RcloneCrypt>)
    ->Result<(bool,Option<RcloneGzipMetadata>,Option<RcloneZstdMetadata>,u64,u64,[u8;32],[u8;32])>{
    if let Some(crypt)=crypt{
        let mut wire=LimitedStored::new(payload::Writer::new(stage.as_file(),0)?,limits.max_stored,true);
        let mut enc=CryptStreamWriter::new(crypt,&mut wire)?;
        let (ok,gzip,zstd,plain_size,plain_hash)=encode_pair_attempt(reader,&mut enc,expected,mode,level,limits,zstd_offset_limit)?;
        let cipher_size=enc.finish()?;
        ensure!(cipher_size==wire.total && cipher_size==RcloneCrypt::encrypted_size(plain_size),"encrypted pair extent differs");
        wire.flush()?;
        Ok((ok,gzip,zstd,plain_size,wire.total,wire.digest(expected),plain_hash))
    }else{
        let (ok,gzip,zstd,size,hash)=encode_pair_attempt(reader,payload::Writer::new(stage.as_file(),0)?,expected,mode,level,limits,zstd_offset_limit)?;
        Ok((ok,gzip,zstd,size,size,hash,hash))
    }
}

fn encode_rclone_pair_stage_with_factory<R:Read+std::io::Seek,F:FnMut(&Path)->Result<tempfile::NamedTempFile>>(name:&str,mut source:R,expected:ExpectedLogical,mode:CompressModeV2,level:u32,limits:DecodeStageLimits,stage_dir:&Path,zstd_offset_limit:u32,crypt:Option<&RcloneCrypt>,mut factory:F)->Result<StagedRclonePair>{
 use std::io::SeekFrom;
 ensure!(!name.is_empty()&&!name.contains(['/', '\\', '\0'])&&expected.len<=limits.max_plain&&expected.len<=i64::MAX as u64,"invalid logical name or resource size");
 ensure!(valid_compression_level(mode,level),"invalid compression level for {mode:?}");
 let m=std::fs::symlink_metadata(stage_dir)?;ensure!(m.is_dir()&&!m.file_type().is_symlink(),"invalid private staging directory");
 #[cfg(windows)]{use std::os::windows::fs::MetadataExt;ensure!(m.file_attributes()&0x400==0,"private staging reparse point");}
 ensure!(source.seek(SeekFrom::End(0))?==expected.len,"source size changed");source.seek(SeekFrom::Start(0))?;
 // The existing gzip compressor allocates its block table; bound its maximum
 // size before calling it. For other codecs this is also a metadata budget.
 let blocks=expected.len.div_ceil(GZIP_BLOCK_SIZE as u64).max(1);
 if mode!=CompressModeV2::Off{ensure!(blocks<=limits.max_metadata as u64,"compression metadata exceeds caller limit");}
 // Measure the adaptive compressed candidate into a bounded hash sink before
 // allocating any generated output file. Rewind and write only the chosen
 // compatible representation; the actual replay must independently match.
 let measured=if mode!=CompressModeV2::Off{
    let mut reader=InputDigest::new(&mut source,expected);
    let attempt=encode_pair_attempt(&mut reader,std::io::sink(),expected,mode,level,limits,zstd_offset_limit)?;
    if attempt.0{reader.verify()?;}
    Some(attempt)
 }else{None};
 let useful=measured.as_ref().is_some_and(|(ok,_,_,size,_)|*ok&&expected.len>0&&(expected.len as f64)/((*size).max(1) as f64)>RCLONE_COMPRESS_MIN_RATIO);
 let selected=if useful{mode}else{CompressModeV2::Off};
 source.seek(SeekFrom::Start(0))?;
 let stage=factory(stage_dir)?;
 let mut reader=InputDigest::new(&mut source,expected);
 let (ok,mut gzip,mut zstd,plain_size,size,hash,plain_hash)=write_pair_attempt(
    &mut reader,&stage,expected,selected,level,limits,zstd_offset_limit,crypt)?;
 reader.verify()?;
 ensure!(ok,"selected pair encoding not representable");
 if useful{
    let (_,_,_,want_size,want_hash)=measured.context("missing compression measurement")?;
    ensure!(plain_size==want_size&&plain_hash==want_hash,"compressed replay changed");
 }else{
    if mode==CompressModeV2::Gzip{gzip=Some(RcloneGzipMetadata{block_size:0,size:0,block_data:None});}
    if mode==CompressModeV2::Zstd{zstd=Some(RcloneZstdMetadata{block_size:0,size:0,block_data:None});}
 }
 let actual=match selected{
    CompressModeV2::Off=>RCLONE_COMPRESS_MODE_UNCOMPRESSED,
    CompressModeV2::Gzip=>RCLONE_COMPRESS_MODE_GZIP,
    CompressModeV2::Zstd=>RCLONE_COMPRESS_MODE_ZSTD,
 };
 let meta=RcloneObjectMetadata{mode:actual,size:expected.len as i64,blake3:Some(blake3::Hash::from(expected.blake3).to_hex().to_string()),md5:None,mime_type:mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned(),gzip,zstd:zstd.map(serde_json::to_value).transpose()?};
 let metadata=serde_json::to_vec(&meta)?;ensure!(metadata.len()<=limits.max_metadata,"rclone sidecar exceeds caller limit");
 stage.as_file().sync_all()?;let data_name=rclone_compress_data_name(name,expected.len,actual)?;
 Ok(StagedRclonePair{data:stage,data_name,metadata_name:format!("{name}.json"),metadata,metadata_struct:meta,data_len:size,data_blake3:hash})
}


#[cfg(test)]
mod managed_pair_no_duplicate_tests {
 use super::*;
 #[test]
 fn managed_encrypted_pair_only_one_generated_stage_and_exact_replay() -> Result<()> {
    let dir=tempfile::tempdir()?;
    let body=b"synthetic cloudsync test; no actual user data".repeat(15000);
    let expected=ExpectedLogical{len:body.len() as u64,blake3:*blake3::hash(&body).as_bytes()};
    let limits=DecodeStageLimits{max_plain:16*1024*1024,max_stored:16*1024*1024,max_metadata:65536};
    let key=RcloneCrypt::new("test fixture only",Some("fixture salt"))?;
    for mode in [CompressModeV2::Gzip,CompressModeV2::Zstd]{
        let mut creates=0;
        let pair=encode_rclone_pair_crypt_to_private_stage_v2_with_factory("fixture.bin",std::io::Cursor::new(&body),
            expected,mode,3,limits,dir.path(),&key,|p|{creates+=1;Ok(tempfile::NamedTempFile::new_in(p)?)})?;
        assert_eq!(creates,1);
        assert_eq!(std::fs::read_dir(dir.path())?.count(),1);
        let encrypted=std::fs::read(pair.data_path())?;
        assert_eq!(encrypted.len() as u64,pair.data_len);
        assert_eq!(blake3::hash(&encrypted).as_bytes(),&pair.data_blake3);
        let mut decoded=Vec::new();
        let plaintext_bytes=RcloneCrypt::plaintext_size(pair.data_len)?;
        let dec=key.decrypt_stream(std::io::Cursor::new(&encrypted))?;
        let (size,hash)=decode_rclone_pair_streaming_with_receipt(&pair.data_name,dec,plaintext_bytes,&pair.metadata,expected,limits,&mut decoded)?;
        assert_eq!(size,expected.len);assert_eq!(hash,expected.blake3);assert_eq!(decoded,body);
        drop(pair);assert_eq!(std::fs::read_dir(dir.path())?.count(),0);
        let plan=plan_new_large_rclone_pair("fixture.bin",std::io::Cursor::new(&body),expected.len,mode,3,limits)?;
        let mut wire=Vec::new();let count=plan.write_data(std::io::Cursor::new(&body),&mut wire,Some(&key))?;
        assert_eq!(count,wire.len() as u64);
        let mut decoded=Vec::new();
        let (size,hash)=decode_rclone_pair_streaming_with_receipt(&plan.data_name,key.decrypt_stream(std::io::Cursor::new(&wire))?,
            plan.data_len,&plan.metadata,expected,limits,&mut decoded)?;
        assert_eq!(size,expected.len);assert_eq!(hash,expected.blake3);assert_eq!(decoded,body);
        assert_eq!(std::fs::read_dir(dir.path())?.count(),0);
    }
    // Incompressible candidate is measured to sink and rejected without
    // allocating a full compressed candidate file or encrypting it to disk.
    let mut rng=0x123456789abcdef0u64;let raw=(0..1024*1024).map(|_|{
        rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;rng as u8
    }).collect::<Vec<_>>();
    let raw_expected=ExpectedLogical{len:raw.len() as u64,blake3:*blake3::hash(&raw).as_bytes()};
    for mode in [CompressModeV2::Gzip,CompressModeV2::Zstd]{
        let mut creates=0;
        let pair=encode_rclone_pair_crypt_to_private_stage_v2_with_factory("random.bin",std::io::Cursor::new(&raw),
            raw_expected,mode,3,limits,dir.path(),&key,|p|{creates+=1;Ok(tempfile::NamedTempFile::new_in(p)?)})?;
        assert_eq!(creates,1);assert_eq!(pair.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);
        assert_eq!(pair.data_len,RcloneCrypt::encrypted_size(raw_expected.len));
        let mut plain=Vec::new();key.decrypt(std::fs::File::open(pair.data_path())?,&mut plain)?;
        assert_eq!(plain,raw);drop(pair);assert_eq!(std::fs::read_dir(dir.path())?.count(),0);
    }
    Ok(())
 }
}

#[cfg(test)]
mod stream_encode_offset_tests{
 use super::*;
 #[test]fn unrepresentable_zstd_offset_explicit_raw_fallback(){
  let temp=std::env::temp_dir().join(format!("dot-cs-stream-offset-{}",std::process::id()));std::fs::create_dir(&temp).unwrap();
  let bytes=b"synthetic data to force small offset limit".repeat(50000);let expected=ExpectedLogical{len:bytes.len() as u64,blake3:*blake3::hash(&bytes).as_bytes()};
  let limits=DecodeStageLimits{max_plain:8*1024*1024,max_stored:8*1024*1024,max_metadata:65536};
  // Artificially small limit proves the offset-overflow branch without writing
  // a multi-gigabyte synthetic object; production uses the actual u32 limit.
  let stage=encode_rclone_pair_stage_inner("offset.txt",std::io::Cursor::new(&bytes),expected,CompressModeV2::Zstd,3,limits,&temp,16).unwrap();
  assert_eq!(stage.metadata_struct.mode,RCLONE_COMPRESS_MODE_UNCOMPRESSED);assert_eq!(std::fs::read(stage.data_path()).unwrap(),bytes);
  assert_eq!(stage.metadata_struct.zstd.as_ref().unwrap()["BlockSize"],0);drop(stage);assert_eq!(std::fs::read_dir(&temp).unwrap().count(),0);
  println!("artificial offset-representation boundary raw fallback evidence={}",temp.display());
 }
}


#[cfg(test)]
mod gzip_pair_name_identity_tests{
 use super::*;
 #[test]
 fn staged_writers_emit_only_logical_blake3() {
    let dir = tempfile::tempdir().unwrap();
    let limits = DecodeStageLimits { max_plain: 100_000, max_stored: 100_000, max_metadata: 65536 };
    for mode in [CompressModeV2::Off, CompressModeV2::Gzip, CompressModeV2::Zstd] {
        for plain in [b"abc".to_vec(), vec![b'z'; 8192]] {
            let hash = blake3::hash(&plain);
            let expected = ExpectedLogical { len: plain.len() as u64, blake3: *hash.as_bytes() };
            for stage in [
                encode_rclone_pair_to_private_stage_v2("x", std::io::Cursor::new(&plain), expected, mode, 3, limits, dir.path()).unwrap(),
                encode_rclone_pair_large_to_private_stage("x", std::io::Cursor::new(&plain), expected, mode, 3, limits, dir.path()).unwrap(),
                encode_new_large_to_private_stage("x", std::io::Cursor::new(&plain), expected.len, mode, 3, limits, dir.path()).unwrap(),
            ] {
                let json: serde_json::Value = serde_json::from_slice(&stage.metadata).unwrap();
                assert_eq!(json["blake3"], hash.to_hex().as_str());
                assert!(json.get("MD5").is_none());
                let stored = std::fs::read(stage.data_path()).unwrap();
                assert_eq!(stage.data_blake3, *blake3::hash(&stored).as_bytes());
                assert_eq!(decompress_rclone_parts(&stage.data_name, &stored, &stage.metadata).unwrap(), plain);
            }
        }
    }
 }
 #[test]
 fn optional_sidecar_md5_preserves_both_decoders_and_strong_checks() {
    let dir = tempfile::tempdir().unwrap();
    let limits = DecodeStageLimits { max_plain: 100_000, max_stored: 100_000, max_metadata: 65536 };
    let mut sink = StageDigest::new(std::io::sink(), 3, "");
    sink.write_all(b"abc").unwrap();
    assert!(sink.md5.is_none());
    assert_eq!(sink.hash.finalize(), blake3::hash(b"abc"));
    for mode in [RCLONE_COMPRESS_MODE_UNCOMPRESSED, RCLONE_COMPRESS_MODE_GZIP, RCLONE_COMPRESS_MODE_ZSTD] {
        let plain = vec![b'a'; if mode == RCLONE_COMPRESS_MODE_UNCOMPRESSED { 3 } else { 8192 }];
        let pair = if mode == RCLONE_COMPRESS_MODE_ZSTD {
            compress_rclone_zstd_parts("test.txt", &plain, 3).unwrap()
        } else {
            compress_rclone_parts("test.txt", &plain, 6).unwrap()
        };
        assert_eq!(pair.metadata_struct.mode, mode);
        let expected = ExpectedLogical { len: plain.len() as u64, blake3: *blake3::hash(&plain).as_bytes() };
        let check = |blake3: Option<String>, md5: Option<String>, identity: ExpectedLogical, ok: bool| {
            let mut meta = pair.metadata_struct.clone();
            meta.blake3 = blake3;
            meta.md5 = md5;
            let sidecar = serde_json::to_vec(&meta).unwrap();
            if identity.blake3 == expected.blake3 {
                assert_eq!(decompress_rclone_parts(&pair.data_name, &pair.data, &sidecar).is_ok(), ok);
            }
            let mut out = Vec::new();
            let stream = decode_rclone_pair_streaming(&pair.data_name, pair.data.as_slice(),
                pair.data.len() as u64, &sidecar, identity, limits, &mut out);
            let receipt = decode_rclone_pair_streaming_with_receipt(
                &pair.data_name, pair.data.as_slice(), pair.data.len() as u64,
                &sidecar, identity, limits, std::io::sink(),
            );
            assert_eq!(receipt.is_ok(), ok);
            if ok {
                assert_eq!(receipt.unwrap(), (expected.len, expected.blake3));
            }
            let staged = decode_rclone_pair_to_private_stage(&pair.data_name,
                std::io::Cursor::new(&pair.data), &sidecar, identity, limits, dir.path());
            assert_eq!(stream.is_ok(), ok);
            assert_eq!(staged.is_ok(), ok);
            if ok {
                assert_eq!(out, plain);
                assert_eq!(std::fs::read(staged.unwrap().path()).unwrap(), plain);
            }
        };
        use protocol_digest::Digest as _;
        let legacy = ::hex::encode_upper(protocol_digest::Md5::digest(&plain));
        let strong = Some(blake3::hash(&plain).to_hex().to_string());
        assert_eq!(pair.metadata_struct.blake3, strong);
        assert!(pair.metadata_struct.md5.is_none());
        let mut invalid: serde_json::Value = serde_json::from_slice(&pair.metadata).unwrap();
        invalid["MD5"] = serde_json::Value::Null;
        assert!(decompress_rclone_parts(&pair.data_name, &pair.data, &serde_json::to_vec(&invalid).unwrap()).is_err());
        check(strong.clone(), None, expected, true);
        check(Some("0".repeat(64)), None, expected, false);
        check(Some(String::new()), None, expected, false);
        check(None, None, expected, false);
        check(strong, Some(legacy.clone()), expected, false);
        check(None, Some(String::new()), expected, mode != RCLONE_COMPRESS_MODE_ZSTD);
        check(None, Some(String::new()), ExpectedLogical { blake3: [0; 32], ..expected }, false);
        check(None, Some(legacy), expected, true);
        check(None, Some("0".repeat(32)), expected, false);
        check(None, Some("invalid".into()), expected, false);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
 }
 #[test]
 fn official_historical_gzip_names_are_preserved_and_mismatch_rejected(){
  for (name,size) in [("fixture.txt",25000usize),("nested/fixture.bin",131103),("nested/fixture.bin",150017),("nested/资料.多点.txt",131103)]{
   let plain=vec![b'A';size];
   let p=compress_rclone_parts(name,&plain,6).unwrap();
   assert_eq!(p.metadata_struct.mode,RCLONE_COMPRESS_MODE_GZIP);
   assert_eq!(p.data_name,rclone_compress_data_name(name,size as u64,RCLONE_COMPRESS_MODE_GZIP).unwrap());
   if size==25000{assert_eq!(p.data_name,"fixture.txt.qGEAAAAAAAA.gz");}
   let expected=ExpectedLogical{len:size as u64,blake3:*blake3::hash(&plain).as_bytes()};
   let limits=DecodeStageLimits{max_plain:1_000_000,max_stored:1_000_000,max_metadata:65536};
   let d=tempfile::tempdir().unwrap();
   assert_eq!(decompress_rclone_parts_bounded(&p.data_name,&p.data,&p.metadata,1_000_000,65536).unwrap(),plain);
   let v=decode_rclone_pair_to_private_stage(&p.data_name,std::io::Cursor::new(&p.data),&p.metadata,expected,limits,d.path()).unwrap();
   assert_eq!(std::fs::read(v.path()).unwrap(),plain);drop(v);
   for wrong in [rclone_compress_data_name(name,size as u64+1,RCLONE_COMPRESS_MODE_GZIP).unwrap(),format!("{name}.gz"),format!(".{}.gz",base64_size(size as u64)),format!("{name}.{}.zst",base64_size(size as u64))]{
    assert!(decompress_rclone_parts_bounded(&wrong,&p.data,&p.metadata,1_000_000,65536).is_err());
    assert!(decode_rclone_pair_to_private_stage(&wrong,std::io::Cursor::new(&p.data),&p.metadata,expected,limits,d.path()).is_err());
    assert_eq!(std::fs::read_dir(d.path()).unwrap().count(),0);
   }
  }
 }
}

/// Independent limits for a verified stored object, final logical output,
/// decrypt spill and simultaneous stored+spill+output bytes. Zstd window is
/// a decoder memory bound (not a maximum file size). Limits are chosen by the
/// authenticated caller, based on actual available stage volume and policy.
#[derive(Clone,Copy,Debug,Eq,PartialEq)]
pub struct BoundedDecodeBudget {
    pub max_cipher_bytes:u64,
    pub max_decoded_bytes:u64,
    pub max_intermediate_bytes:u64,
    pub max_peak_bytes:u64,
    pub max_zstd_window_log:u32,
}
impl BoundedDecodeBudget {
    fn validate(self,stored:u64)->Result<()>{
        ensure!(stored<=self.max_cipher_bytes&&stored<=self.max_peak_bytes,"bounded transform stored size exceeds budget");
        ensure!((10..=27).contains(&self.max_zstd_window_log),"bounded zstd window log must be between 10 and 27");
        Ok(())
    }
}
struct ExactStoredReader<R>{input:R,remaining:u64,ended:bool}
impl<R:Read> Read for ExactStoredReader<R>{
    fn read(&mut self,b:&mut [u8])->std::io::Result<usize>{
        if b.is_empty(){return Ok(0)}
        if self.remaining==0{
            if !self.ended{
                let mut extra=[0u8;1];
                if self.input.read(&mut extra)?!=0{return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"extra stored transform byte"))}
                self.ended=true;
            }
            return Ok(0)
        }
        let cap=self.remaining.min(b.len() as u64) as usize;
        let n=self.input.read(&mut b[..cap])?;
        if n==0{return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof,"truncated stored transform"))}
        if n>cap{return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"invalid stored read count"))}
        self.remaining-=n as u64;Ok(n)
    }
}
impl<R:Read> ExactStoredReader<R>{
    fn finish(&mut self)->Result<()>{
        ensure!(self.remaining==0,"stored transform bytes were not completely consumed");
        let mut one=[0u8;1];ensure!(self.read(&mut one)?==0&&self.ended,"stored transform EOF unavailable");
        Ok(())
    }
}
struct BoundedOutput<W>{output:W,limit:u64,written:u64}
impl<W> BoundedOutput<W>{
    fn new(output:W,limit:u64)->Self{Self{output,limit,written:0}}
}
impl<W:Write> Write for BoundedOutput<W>{
    fn write(&mut self,b:&[u8])->std::io::Result<usize>{
        if b.len() as u64>self.limit-self.written{
            return Err(std::io::Error::new(std::io::ErrorKind::Other,"bounded transform output exceeds budget"))
        }
        let n=self.output.write(b)?;
        if n>b.len(){return Err(std::io::Error::new(std::io::ErrorKind::InvalidData,"invalid output write count"))}
        self.written+=n as u64;Ok(n)
    }
    fn flush(&mut self)->std::io::Result<()>{self.output.flush()}
}
fn decode_compression_bounded<R:Read,W:Write>(mode:CompressModeV2,mut input:R,output:W,cap:u64,window:u32)->Result<u64>{
    let mut out=BoundedOutput::new(output,cap);
    let mut expected_plain:Option<u64>=None;
    let count=match mode{
        CompressModeV2::Off=>std::io::copy(&mut std::io::BufReader::with_capacity(65536,input),&mut out)?,
        CompressModeV2::Gzip|CompressModeV2::Zstd=>{
            let mut head=[0u8;CS_COMP_HEADER_SIZE];
            let head_len=peek_header(&mut input,&mut head)?;
            let source:Box<dyn Read>=if let Some(hdr)=CsCompHeader::parse(&head[..head_len]){
                ensure!(hdr.codec==mode,"CSCOMP codec mismatch in bounded decode");
                expected_plain=Some(hdr.original_len);
                // Stop at the stated length instead of finding out at the end.
                out.limit=out.limit.min(hdr.original_len);
                Box::new(input)
            }else{
                Box::new(std::io::Cursor::new(head[..head_len].to_vec()).chain(input))
            };
            let source=std::io::BufReader::with_capacity(65536,source);
            if mode==CompressModeV2::Gzip{
                // Single member; reject trailing non-gzip bytes.
                let mut decoder=flate2::bufread::GzDecoder::new(source);
                let n=std::io::copy(&mut decoder,&mut out)?;
                let mut rest=decoder.into_inner();let mut one=[0u8;1];
                ensure!(rest.read(&mut one)?==0,"trailing data after gzip member");
                n
            }else{
                let mut decoder=zstd::stream::read::Decoder::with_buffer(source)?;
                decoder.window_log_max(window)?;
                let n=std::io::copy(&mut decoder,&mut out)?;
                let mut rest=decoder.finish();let mut one=[0u8;1];
                ensure!(rest.read(&mut one)?==0,"trailing data after zstd stream");
                n
            }
        }
    };
    if let Some(exp)=expected_plain{ensure!(count==exp,"CSCOMP bounded decoded length mismatch");}
    ensure!(count==out.written,"bounded decoded length mismatch");
    out.flush()?;Ok(count)
}

#[cfg(test)]
mod bounded_one_object_decode_tests{
 use super::*;
 use std::io::Cursor;
 #[test]
 fn bounded_one_object_decode_limits_plain_intermediate_peak_and_corruption(){
    let data=vec![b'q';192*1024];
    let budget=BoundedDecodeBudget{max_cipher_bytes:1024*1024,max_decoded_bytes:1024*1024,
        max_intermediate_bytes:1024*1024,max_peak_bytes:3*1024*1024,max_zstd_window_log:23};
    for compress in [CompressModeV2::Off,CompressModeV2::Gzip,CompressModeV2::Zstd]{
      for encrypt in [false,true]{
        let t=TransformV2::new(TransformConfigV2{encrypt,compress,crypt_password:"synthetic-password".into(),
          crypt_password2:None,gzip_level:3}).unwrap();
        let stored=t.encode_bytes(&data).unwrap();
        let stage=tempfile::tempdir().unwrap();
        let mut spill=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
        let mut output=Vec::new();
        let n=t.decode_reader_bounded(Cursor::new(&stored),stored.len() as u64,&mut output,Some(spill.as_file_mut()),budget).unwrap();
        assert_eq!(n,data.len() as u64);assert_eq!(output,data);
        let mut spill=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
        let low=BoundedDecodeBudget{max_decoded_bytes:1,..budget};
        let mut output=Vec::new();
        assert!(t.decode_reader_bounded(Cursor::new(&stored),stored.len() as u64,&mut output,Some(spill.as_file_mut()),low).is_err());
        assert!(output.len()<=1);
        let mut spill=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
        let low=BoundedDecodeBudget{max_peak_bytes:stored.len() as u64,..budget};
        let mut output=Vec::new();
        assert!(t.decode_reader_bounded(Cursor::new(&stored),stored.len() as u64,&mut output,Some(spill.as_file_mut()),low).is_err());
        assert!(output.is_empty());
        let mut spill=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
        assert!(t.decode_reader_bounded(Cursor::new(&stored[..stored.len()-1]),stored.len() as u64,&mut Vec::new(),Some(spill.as_file_mut()),budget).is_err());
        if encrypt&&compress!=CompressModeV2::Off{
          let low=BoundedDecodeBudget{max_intermediate_bytes:1,..budget};
          let mut spill=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
          assert!(t.decode_reader_bounded(Cursor::new(&stored),stored.len() as u64,&mut Vec::new(),Some(spill.as_file_mut()),low).is_err());
          assert!(spill.as_file().metadata().unwrap().len()<=1);
        }
      }
    }
 }
}

#[cfg(test)]
#[test]
fn bounded_one_object_decode_rejects_wrong_key_checksum_trailing_and_zero_pub(){
    use std::io::Cursor;
    let bytes=b"synthetic authenticated historical bytes".repeat(4096);
    let budget=BoundedDecodeBudget{max_cipher_bytes:1024*1024,max_decoded_bytes:1024*1024,
        max_intermediate_bytes:1024*1024,max_peak_bytes:3*1024*1024,max_zstd_window_log:23};
    let stage=tempfile::tempdir().unwrap();
    for compress in [CompressModeV2::Off,CompressModeV2::Gzip,CompressModeV2::Zstd]{
        let encrypted=TransformV2::new(TransformConfigV2{encrypt:true,compress,
            crypt_password:"synthetic-original-key".into(),crypt_password2:None,gzip_level:3}).unwrap();
        let wrong=TransformV2::new(TransformConfigV2{encrypt:true,compress,
            crypt_password:"synthetic-wrong-key".into(),crypt_password2:None,gzip_level:3}).unwrap();
        let stored=encrypted.encode_bytes(&bytes).unwrap();
        let mut spill=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
        let mut output=Vec::new();
        assert!(wrong.decode_reader_bounded(Cursor::new(&stored),stored.len() as u64,&mut output,Some(spill.as_file_mut()),budget).is_err());
        assert!(output.is_empty());
    }
    for compress in [CompressModeV2::Gzip,CompressModeV2::Zstd]{
        let transform=TransformV2::new(TransformConfigV2{encrypt:false,compress,crypt_password:String::new(),
            crypt_password2:None,gzip_level:3}).unwrap();
        let stored=transform.encode_bytes(&bytes).unwrap();
        let mut damaged=stored.clone();
        *damaged.last_mut().unwrap()^=1;
        let target=stage.path().join(format!("existing-{:?}",compress));
        std::fs::write(&target,b"preserve-old-version").unwrap();
        let mut partial=tempfile::NamedTempFile::new_in(stage.path()).unwrap();
        let result=transform.decode_reader_bounded(Cursor::new(&damaged),damaged.len() as u64,partial.as_file_mut(),None,budget);
        assert!(result.is_err());
        // Complete decode is a prerequisite to persist; no target publication
        // on a failed checksum even if valid earlier bytes were staged.
        assert_eq!(std::fs::read(&target).unwrap(),b"preserve-old-version");
        let mut trailing=stored;
        trailing.push(0xff);
        assert!(transform.decode_reader_bounded(Cursor::new(&trailing),trailing.len() as u64,&mut Vec::new(),None,budget).is_err());
    }
}

mod histogram;
include!("transform_entropy.rs");
include!("unknown_decode.rs");
#[path="transform_range.rs"] mod logical_range;
pub use logical_range::{LogicalRangeSink, LogicalRangeReceipt};
include!("transform_streaming_large.rs");
include!("pair_replay.rs");
include!("transform_policy.rs");
include!("recovery_precrypt.rs");

#[path = "transform_name_crypt.rs"]
pub mod name_crypt;
pub use name_crypt::{NameEncoding, NameEncryptionMode, RcloneNameCipher};

#[cfg(test)]
mod gzip_complete_flush_tests{
    use super::*;
    fn alternating(blocks:usize,tail:usize)->Vec<u8>{
        let mut result=Vec::new();let mut block=vec![0;GZIP_BLOCK_SIZE];let mut rng=0x92de8472f19b792du64;
        for i in 0..blocks{
            if i%2==0{for c in block.chunks_exact_mut(8){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;c.copy_from_slice(&rng.to_le_bytes());}}
            else{block.fill(0);block[..8].copy_from_slice(&(i as u64).to_le_bytes());}
            result.extend_from_slice(&block);
        }
        result.extend((0..tail).map(|i|(i%251)as u8));result
    }
    fn verify_both_wire_and_index(data:&[u8],level:u32)->Result<()>{
        let mut gzip=Vec::new();let (length,index)=gzip_compress(data,&mut gzip,level)?;
        assert_eq!(length,data.len() as u64);assert_eq!(index[0],10);
        assert_eq!(index.iter().map(|n|*n as usize).sum::<usize>()+8,gzip.len());
        let mut standard=Vec::new();flate2::read::GzDecoder::new(&gzip[..]).read_to_end(&mut standard)?;
        assert_eq!(standard,data,"independent standard gzip level {level}");
        let mut other=Vec::new();
        let mut streaming=GzipUploadReader{inner:Box::new(std::io::Cursor::new(data.to_vec())),len:data.len() as u64,read:0,
            level,crc:Some(crc32fast::Hasher::new()),pending:std::io::Cursor::new(gzip_header(level).to_vec()),done:false};
        streaming.read_to_end(&mut other)?;assert_eq!(other,gzip,"push/pull sgzip representation differs");
        let mut offset=index[0] as usize;
        for (i,n) in index[1..].iter().enumerate(){
            let mut deflate=gzip[offset..offset+*n as usize].to_vec();offset+=*n as usize;
            if i+1<index.len()-1{
                assert!(deflate.ends_with(&[0,0,0xff,0xff]),"nonfinal block not byte aligned");
                // Stop this independent raw random-read member with an
                // empty final block; input begins exactly at recorded offset.
                deflate.extend_from_slice(&[1,0,0,0xff,0xff]);
            }
            let mut decoded=Vec::new();flate2::read::DeflateDecoder::new(&deflate[..]).read_to_end(&mut decoded)?;
            let start=i*GZIP_BLOCK_SIZE;let end=(start+GZIP_BLOCK_SIZE).min(data.len());
            assert_eq!(decoded,&data[start..end],"indexed independent block {i}, level {level}");
        }
        assert_eq!(offset+8,gzip.len());Ok(())
    }
    #[test]fn level_1_through_9_alternating_high_entropy_exact_old_new_and_index()->Result<()>{
        let data=alternating(8,12345);
        for level in 1..=9{verify_both_wire_and_index(&data,level)?;}
        Ok(())
    }
    #[test]fn exact_final_boundary_and_empty_every_level()->Result<()>{
        for level in 1..=9{
            for data in [Vec::new(),alternating(0,1),alternating(1,0),alternating(1,1)]{
                verify_both_wire_and_index(&data,level)?;
            }
        }
        Ok(())
    }
    #[test]fn previously_valid_legacy_sgzip_still_decodes()->Result<()>{
        use flate2::write::DeflateEncoder;
        let data=alternating(3,12345);let mut old=gzip_header(6).to_vec();let blocks=data.chunks(GZIP_BLOCK_SIZE).len();
        for (i,block) in data.chunks(GZIP_BLOCK_SIZE).enumerate(){
            let mut encoder=DeflateEncoder::new(Vec::new(),Compression::new(6));encoder.write_all(block)?;
            let block=if i+1==blocks{encoder.finish()?}else{encoder.flush_finish()?};old.extend_from_slice(&block);
        }
        old.extend_from_slice(&crc32fast::hash(&data).to_le_bytes());old.extend_from_slice(&(data.len() as u32).to_le_bytes());
        let mut clear=Vec::new();gzip_decompress(&old[..],&mut clear)?;assert_eq!(clear,data);
        Ok(())
    }
}

#[cfg(test)]
#[test]
fn actual_owned_positional_plan_reuses_shared_adaptive_codec_and_exact_logical_eof()->Result<()>{
    use std::io::Read;
    let plain:std::sync::Arc<[u8]>=vec![0x6au8;4*1024*1024].into();
    let digest=blake3::hash(&plain).to_hex().to_string();
    let tx=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Zstd,encrypt:true,crypt_password:"fixture-positional".into(),..Default::default()})?;
    let plan=tx.plan_streaming_upload_held(Some("fixture.bin"),plain.len() as u64,&digest,{
        let plain=plain.clone();move|at|{let mut r=std::io::Cursor::new(plain.clone());r.set_position(at);Ok(Box::new(r))}
    })?.context("compressible held fixture must transform")?;
    assert_eq!(plan.codec(),"zstd+crypt");
    let mut wire=Vec::new();plan.start()?.read_to_end(&mut wire)?;
    let mut decoded=Vec::new();tx.decode_reader(wire.as_slice(),&mut decoded)?;assert_eq!(decoded.as_slice(),plain.as_ref());
    let raw=TransformV2::new(TransformConfigV2{compress:CompressModeV2::Zstd,..Default::default()})?;
    // A blacklisted extension declines compression before any body replay.
    assert!(raw.plan_streaming_upload_held(Some("fixture.zip"),plain.len() as u64,&digest,|_|anyhow::bail!("blacklisted sample must not read"))?.is_none());
    Ok(())
}
