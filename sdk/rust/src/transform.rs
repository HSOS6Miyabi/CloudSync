//! OpenList/rclone-compatible transparent content transforms.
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
//! Only content encryption is implemented here: use
//! `filename_encryption=off` and `directory_name_encryption=false` in the
//! rclone/OpenList crypt configuration. Content written by this module is
//! decryptable by rclone/OpenList with the same `password`/`password2`, and
//! ciphertext produced by them is decryptable here.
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
//! the full two-object rclone `compress` layout (including the incompressible
//! `.bin` fallback and JSON metadata) for callers that can store multiple
//! objects, and are verified against the `rclone compress` oracle in tests.
//!
//! The WPS integration also leaves stored file names unchanged. rclone's
//! `crypt` driver with `filename_encryption=off` normally appends a suffix
//! (default `.bin`); pass `--crypt-suffix ""` or name the OpenList crypt layer
//! accordingly when exposing the same directory through rclone/OpenList.

use anyhow::{bail, ensure, Context, Result};
use crypto_secretbox::aead::{Aead, KeyInit};
use crypto_secretbox::{Nonce, XSalsa20Poly1305};
use flate2::write::DeflateEncoder;
use flate2::Compression;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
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
        let raw = |key: &str| option(key);
        let secret = |key: &str| -> Result<Option<String>> {
            if let Some(name) = credential(key).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()) {
                let value = std::env::var(&name).with_context(|| format!("missing WPS credential environment variable {name} ({key})"))?;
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

/// rclone/OpenList crypt content cipher (XSalsa20-Poly1305, 64 KiB blocks).
pub struct RcloneCrypt {
    cipher: XSalsa20Poly1305,
}

impl RcloneCrypt {
    /// Derive the rclone data key with scrypt and initialise the cipher.
    ///
    /// `password2` maps to rclone `password2` / OpenList crypt `salt`; `None`
    /// or `Some("")` selects rclone's built-in default salt.
    pub fn new(password: &str, password2: Option<&str>) -> Result<Self> {
        ensure!(!password.is_empty(), "rclone crypt password must not be empty");
        let salt: &[u8] = match password2 {
            Some(salt) if !salt.is_empty() => salt.as_bytes(),
            _ => &RCLONE_DEFAULT_SALT,
        };
        let params = scrypt::Params::new(14, 8, 1).context("invalid rclone scrypt parameters")?;
        let mut key = [0u8; 32];
        scrypt::scrypt(password.as_bytes(), salt, &params, &mut key).context("derive rclone crypt key")?;
        let cipher = XSalsa20Poly1305::new_from_slice(&key).map_err(|_| anyhow::anyhow!("invalid rclone crypt key length"))?;
        Ok(Self { cipher })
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
        let mut buffer = vec![0u8; CRYPT_BLOCK_DATA_SIZE];
        loop {
            let count = read_full(&mut input, &mut buffer).context("read rclone crypt plaintext")?;
            if count == 0 {
                break;
            }
            let sealed = self
                .cipher
                .encrypt(Nonce::from_slice(&nonce), &buffer[..count])
                .map_err(|_| anyhow::anyhow!("rclone crypt: encryption failed"))?;
            debug_assert_eq!(sealed.len(), count + CRYPT_BLOCK_OVERHEAD);
            output.write_all(&sealed).context("write rclone crypt block")?;
            written += sealed.len() as u64;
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
                let plain = self.open_block(&nonce, &frame[..count])?;
                output.write_all(&plain).context("write rclone crypt plaintext")?;
                written += plain.len() as u64;
                increment_nonce(&mut nonce);
            } else {
                if count <= CRYPT_BLOCK_OVERHEAD {
                    bail!("rclone crypt: file has a truncated final block header ({count} bytes)");
                }
                let plain = self.open_block(&nonce, &frame[..count])?;
                output.write_all(&plain).context("write rclone crypt plaintext")?;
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

    fn open_block(&self, nonce: &[u8; 24], frame: &[u8]) -> Result<Vec<u8>> {
        self.cipher
            .decrypt(Nonce::from_slice(nonce), frame)
            .map_err(|_| anyhow::anyhow!("rclone crypt: block authentication failed (wrong password or corrupted data)"))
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
    loop {
        let count = read_full(&mut reader, &mut buffer).context("read gzip plaintext")?;
        let last = if count < GZIP_BLOCK_SIZE { true } else { reader.fill_buf().context("probe gzip input")?.is_empty() };
        let mut encoder = DeflateEncoder::new(Vec::with_capacity(count / 2 + 64), Compression::new(level));
        encoder.write_all(&buffer[..count]).context("compress gzip block")?;
        let compressed = if last { encoder.finish().context("finish gzip block")? } else { encoder.flush_finish().context("flush gzip block")? };
        ensure!(compressed.len() <= u32::MAX as usize, "gzip block too large");
        output.write_all(&compressed).context("write gzip block")?;
        block_data.push(compressed.len() as u32);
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

/// JSON sidecar exactly matching `rclone/backend/compress.ObjectMetadata`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RcloneObjectMetadata {
    #[serde(rename = "Mode")]
    pub mode: u8,
    #[serde(rename = "Size")]
    pub size: i64,
    #[serde(rename = "MD5")]
    pub md5: String,
    #[serde(rename = "MimeType")]
    pub mime_type: String,
    #[serde(rename = "CompressionMetadataGzip")]
    pub gzip: Option<RcloneGzipMetadata>,
    #[serde(rename = "CompressionMetadataZstd")]
    pub zstd: Option<serde_json::Value>,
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
        RCLONE_COMPRESS_MODE_UNCOMPRESSED => Ok(format!("{name}.bin")),
        other => bail!("unsupported rclone compress mode {other} (zstd is not implemented; use gzip)"),
    }
}

/// Produce rclone-compress-compatible data and metadata objects for one file.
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
    let md5 = {
        use md5::Digest as _;
        let mut hasher = md5::Md5::new();
        hasher.update(input);
        hasher.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
    };
    let mime = mime_guess::from_path(name).first_or_octet_stream().essence_str().to_owned();
    if compressible {
        let data_name = rclone_compress_data_name(name, input.len() as u64, RCLONE_COMPRESS_MODE_GZIP)?;
        let metadata_struct = RcloneObjectMetadata {
            mode: RCLONE_COMPRESS_MODE_GZIP,
            size: input.len() as i64,
            md5,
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
            md5,
            mime_type: mime,
            gzip: Some(RcloneGzipMetadata { block_size: 0, size: 0, block_data: None }),
            zstd: None,
        };
        let metadata = serde_json::to_vec(&metadata_struct).context("serialize rclone compress metadata")?;
        Ok(RcloneCompressedParts { data_name, data: input.to_vec(), metadata_name: format!("{name}.json"), metadata, metadata_struct })
    }
}

/// Decompress one rclone-compress object pair from its raw bytes.
///
/// `data_name` is the stored data object name; `metadata` is the JSON sidecar.
/// Both `Mode: 0` (`.bin`) and `Mode: 2` (gzip) are supported, and the decoded
/// length and MD5 are verified against the metadata.
pub fn decompress_rclone_parts(data_name: &str, data: &[u8], metadata: &[u8]) -> Result<Vec<u8>> {
    let meta: RcloneObjectMetadata = serde_json::from_slice(metadata).context("decode rclone compress metadata")?;
    let mut plain = Vec::new();
    match meta.mode {
        RCLONE_COMPRESS_MODE_UNCOMPRESSED => {
            ensure!(data_name.ends_with(".bin"), "rclone compress: Mode 0 data object must end in .bin, got {data_name}");
            plain.extend_from_slice(data);
        }
        RCLONE_COMPRESS_MODE_GZIP => {
            ensure!(data_name.ends_with(".gz"), "rclone compress: Mode 2 data object must end in .gz, got {data_name}");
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
            gzip_decompress(data, &mut plain).context("rclone compress: decompress gzip object")?;
        }
        other => bail!("rclone compress: unsupported compression mode {other} (zstd is not implemented; use gzip)"),
    }
    ensure!(plain.len() as i64 == meta.size, "rclone compress: decoded size {} differs from metadata size {}", plain.len(), meta.size);
    if !meta.md5.is_empty() {
        use md5::Digest as _;
        let mut hasher = md5::Md5::new();
        hasher.update(&plain);
        let actual: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
        ensure!(actual.eq_ignore_ascii_case(&meta.md5), "rclone compress: decoded MD5 mismatch");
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
    let (head, size_part) = data_name.strip_suffix(".gz")?.rsplit_once('.')?;
    if size_part.len() != 11 || head.is_empty() {
        return None;
    }
    decode_base64_size(size_part).ok()?;
    Some((head.to_owned(), RCLONE_COMPRESS_MODE_GZIP))
}

/// Parsed gzip size hint from a rclone compress data object name.
pub fn rclone_compress_original_size(data_name: &str) -> Option<u64> {
    let (_, size_part) = data_name.strip_suffix(".gz")?.rsplit_once('.')?;
    if size_part.len() != 11 {
        return None;
    }
    decode_base64_size(size_part).ok()
}

// ---------------------------------------------------------------------------
// Pipeline
// ---------------------------------------------------------------------------

/// A configured compress-then-encrypt pipeline. Reads run decrypt-then-decompress.
pub struct Transform {
    config: TransformConfig,
    crypt: Option<RcloneCrypt>,
}

impl Transform {
    /// Validate a configuration and derive the crypt key if encryption is on.
    pub fn new(config: TransformConfig) -> Result<Self> {
        ensure!((1..=9).contains(&config.gzip_level), "gzip level must be between 1 and 9");
        let crypt = if config.encrypt {
            ensure!(!config.crypt_password.is_empty(), "transform_encrypt requires transform_crypt_password");
            Some(RcloneCrypt::new(&config.crypt_password, config.crypt_password2.as_deref())?)
        } else {
            None
        };
        Ok(Self { config, crypt })
    }

    /// The configuration this pipeline was built from.
    pub fn config(&self) -> &TransformConfig {
        &self.config
    }

    /// Whether either stage is enabled.
    pub fn active(&self) -> bool {
        self.config.active()
    }

    /// Encrypt-then/after-compress one reader into a writer.
    ///
    /// Order is fixed: compress first, encrypt second. Returns stored bytes.
    /// Intermediate compressed data spills to an unnamed temporary file so
    /// memory stays bounded for large inputs.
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
        if self.config.compress == CompressMode::Gzip {
            let mut spool = tempfile::tempfile().context("create compression spill file")?;
            let (size, _blocks) = gzip_compress(input, &mut spool, self.config.gzip_level)?;
            spool.seek_to_start()?;
            let _ = size;
            Ok(Box::new(spool))
        } else {
            Ok(Box::new(input))
        }
    }

    /// Decrypt (if enabled) then decompress (if enabled) one reader into a
    /// writer. Order is the exact reverse of [`Self::encode_reader`].
    pub fn decode_reader<R: Read, W: Write>(&self, input: R, output: W) -> Result<u64> {
        if !self.active() {
            let mut reader = input;
            let mut output = output;
            return Ok(std::io::copy(&mut reader, &mut output).context("copy untransformed content")?);
        }
        let decrypted = self.decrypt_reader(input)?;
        if self.config.compress == CompressMode::Gzip {
            gzip_decompress(decrypted, output).context("decompress transformed content")
        } else {
            let mut decrypted = decrypted;
            let mut output = output;
            let copied = std::io::copy(&mut decrypted, &mut output).context("copy decrypted content")?;
            output.flush().context("flush decrypted output")?;
            Ok(copied)
        }
    }

    fn decrypt_reader<'a, R: Read + 'a>(&self, input: R) -> Result<Box<dyn Read + 'a>> {
        if let Some(crypt) = &self.crypt {
            let mut spool = tempfile::tempfile().context("create decryption spill file")?;
            crypt.decrypt(input, &mut spool).context("decrypt stored content")?;
            spool.seek_to_start()?;
            Ok(Box::new(spool))
        } else {
            Ok(Box::new(input))
        }
    }

    /// Encode `input` bytes into a new `Vec<u8>` (convenience for small data).
    pub fn encode_bytes(&self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.encode_reader(input, &mut out)?;
        Ok(out)
    }

    /// Decode `input` bytes into a new `Vec<u8>` (convenience for small data).
    pub fn decode_bytes(&self, input: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decode_reader(input, &mut out)?;
        Ok(out)
    }

    /// Transform `src` into the newly created file `dst` (truncating it).
    /// Content is fully written and flushed before returning; callers that
    /// need atomic publication should stage into a temporary file first.
    pub fn encode_file(&self, src: &Path, dst: &Path) -> Result<u64> {
        let input = File::open(src).with_context(|| format!("open transform input {}", src.display()))?;
        let mut output = File::create(dst).with_context(|| format!("create transform output {}", dst.display()))?;
        let written = self.encode_reader(input, &mut output).with_context(|| format!("encode {} -> {}", src.display(), dst.display()))?;
        output.sync_all().with_context(|| format!("sync transform output {}", dst.display()))?;
        Ok(written)
    }

    /// Decode `src` into the newly created file `dst` (truncating it).
    pub fn decode_file(&self, src: &Path, dst: &Path) -> Result<u64> {
        let input = File::open(src).with_context(|| format!("open transform input {}", src.display()))?;
        let mut output = File::create(dst).with_context(|| format!("create transform output {}", dst.display()))?;
        let written = self.decode_reader(input, &mut output).with_context(|| format!("decode {} -> {}", src.display(), dst.display()))?;
        output.sync_all().with_context(|| format!("sync transform output {}", dst.display()))?;
        Ok(written)
    }

    /// Stage `src` through the pipeline into a new temporary file in `work`.
    /// The returned file is fully written and synced, so a failed transform
    /// never exposes a partial upload; callers may persist it atomically.
    pub fn encode_to_temp(&self, src: &Path, work: &Path) -> Result<(tempfile::NamedTempFile, u64)> {
        let mut temp = tempfile::NamedTempFile::new_in(work).with_context(|| format!("create transform staging file in {}", work.display()))?;
        let input = File::open(src).with_context(|| format!("open transform input {}", src.display()))?;
        let written = self.encode_reader(input, &mut temp).with_context(|| format!("transform {}", src.display()))?;
        temp.flush().context("flush transform staging file")?;
        temp.as_file().sync_all().context("sync transform staging file")?;
        Ok((temp, written))
    }
}

trait SeekStart {
    fn seek_to_start(&mut self) -> Result<()>;
}

impl SeekStart for File {
    fn seek_to_start(&mut self) -> Result<()> {
        use std::io::{Seek, SeekFrom};
        self.seek(SeekFrom::Start(0)).context("rewind transform spill file")?;
        Ok(())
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
        let config = TransformConfig { encrypt: true, compress: CompressMode::Gzip, crypt_password: "pw".into(), crypt_password2: Some("salt".into()), gzip_level: 6 };
        let transform = Transform::new(config.clone()).unwrap();
        let stored = transform.encode_bytes(&plain).unwrap();
        assert!(stored.starts_with(CRYPT_MAGIC), "combined output must be rclone crypt ciphertext");
        // Decrypt only: the result must be gzip (compress happened before encryption).
        let crypt = RcloneCrypt::new("pw", Some("salt")).unwrap();
        let mut after_decrypt = Vec::new();
        crypt.decrypt(&stored[..], &mut after_decrypt).unwrap();
        assert_eq!(&after_decrypt[..2], &[0x1f, 0x8b], "after decrypting, content must be a gzip stream");
        assert!(after_decrypt.len() < plain.len(), "gzip must have compressed the plaintext");
        // Decompress only: gzip bytes alone decode to plaintext.
        let mut after_decompress = Vec::new();
        gzip_decompress(&after_decrypt[..], &mut after_decompress).unwrap();
        assert_eq!(after_decompress, plain);
        assert_eq!(transform.decode_bytes(&stored).unwrap(), plain);
        // Encrypt-only is NOT gzip; compress-only is NOT rclone crypt.
        let enc_only = Transform::new(TransformConfig { compress: CompressMode::Off, ..config.clone() }).unwrap();
        let encrypted = enc_only.encode_bytes(&plain).unwrap();
        assert!(encrypted.starts_with(CRYPT_MAGIC));
        let mut decrypted_only = Vec::new();
        crypt.decrypt(&encrypted[..], &mut decrypted_only).unwrap();
        assert_eq!(decrypted_only, plain, "encrypt-only must not add a gzip layer");
        let comp_only = Transform::new(TransformConfig { encrypt: false, ..config }).unwrap();
        let gz = comp_only.encode_bytes(&plain).unwrap();
        assert_eq!(&gz[..2], &[0x1f, 0x8b]);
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
        meta.md5 = "0".repeat(32);
        assert!(decompress_rclone_parts(&good.data_name, &good.data, &serde_json::to_vec(&meta).unwrap()).is_err());
    }

    #[test]
    fn config_defaults_off_and_requires_password() {
        let options = std::collections::BTreeMap::new();
        let creds = std::collections::BTreeMap::new();
        let config = TransformConfig::from_options(&options, &creds).unwrap();
        assert!(!config.active());
        assert_eq!(config.compress, CompressMode::Off);
        let mut options = std::collections::BTreeMap::new();
        options.insert("transform_encrypt".into(), "true".into());
        assert!(TransformConfig::from_options(&options, &creds).unwrap_err().to_string().contains("transform_crypt_password"));
        options.insert("transform_crypt_password".into(), "secret".into());
        let config = TransformConfig::from_options(&options, &creds).unwrap();
        assert!(config.active() && config.encrypt);
        assert_eq!(config.crypt_password, "secret");
        // Debug must not leak the password.
        assert!(!format!("{config:?}").contains("secret"));
        let mut options = std::collections::BTreeMap::new();
        options.insert("transform_compress".into(), "zstd".into());
        assert!(TransformConfig::from_options(&options, &creds).is_err());
    }
}
