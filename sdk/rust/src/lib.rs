//! # wps365-sdk
//!
//! A reusable Rust SDK for WPS365 cloud-drive file operations and file sync.
//! It was extracted from CloudSync's WPS modules so other applications (and
//! CloudSync itself) can use the same protocol implementation.
//!
//! ## What is included
//!
//! * **Authentication and session renewal** — Cookie-authenticated [`WpsClient`]
//!   with the native `grant_token` renewal flow, cookie rotation persistence,
//!   retry/backoff and automatic re-authentication on auth errors. The
//!   [`auth`] module provides pure-HTTP NWAFU campus SSO + TOTP login; a client
//!   with NWAFU credentials automatically falls back to a fresh campus login
//!   when renewal fails. WPS native email/password login
//!   ([`auth::wps_email`]) uses the bundled browser helper (Geetest v4 is
//!   solved there) and takes precedence over NWAFU when both are configured.
//! * **File operations** — space/account discovery, paginated listing, metadata,
//!   folder creation, rename, move, delete, streaming download, random-access
//!   range reads, upload (rapid upload, direct tickets, and block/multipart
//!   upload for large files) and native file history (list, download, recover).
//! * **Cloudpush probe** — [`cloudpush::auth_probe`] speaks the recovered native
//!   TCP Auth handshake with a fresh connector token.
//! * **Two-way file sync** — [`Syncer`] with a SQLite baseline, configurable
//!   [`ConflictPolicy`] (`copy`, `latest`, `local`, `remote`), independent
//!   delete flags and glob exclusions. See the [`sync`] module.
//! * **Inspection helpers** — [`ops::inspect`], [`ops::inspect_children`]
//!   (scoped, direct-child listing for lazy setup trees) and
//!   [`ops::connection_test`] back setup wizards without rotating a freshly
//!   entered session.
//! * **Transparent transforms** — opt-in gzip (`sgzip` framing) or Zstd
//!   compression, followed by rclone/OpenList-compatible `crypt` content
//!   encryption when enabled. Downloads reverse that order. See [`transform`],
//!   [`TransformConfig`] and [`WpsClient::upload_file_with_stats`].
//!
//! ## Quick start
//!
//! ```no_run
//! use wps365_sdk::{Config, WpsClient};
//!
//! # fn main() -> anyhow::Result<()> {
//! // The cookie can come from an environment variable (recommended) or
//! // `options.cookie`. No secret is stored in configuration files.
//! let config = Config::wps().with_cookie_env("WPS_COOKIE");
//! let client = WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?;
//!
//! let account = client.login_info()?;
//! let spaces = client.list_spaces()?;
//! println!("user {} has {} accessible space(s)", account.userid, spaces.len());
//!
//! if let Some(space) = spaces.first() {
//!     let entries = client.list_children(space.group_id, 0)?;
//!     println!("{} entries under {}", entries.len(), space.name);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Upload a file (the client picks rapid upload, a direct ticket, or block
//! upload automatically based on size and server capabilities), download a
//! file, and inspect history:
//!
//! ```no_run
//! use std::path::Path;
//! use wps365_sdk::{Config, WpsClient};
//!
//! # fn main() -> anyhow::Result<()> {
//! let config = Config::wps().with_cookie_env("WPS_COOKIE");
//! let client = WpsClient::from_config(&config, Some(Path::new("./state")))?;
//! let group_id = 12345i64;
//!
//! let saved = client.upload_file(group_id, 0, "report.pdf", Path::new("./report.pdf"), None)?;
//! let file = saved.expect("the server returned the committed file");
//! let download = client.download_to(group_id, file.id, Path::new("./work"))?;
//! assert_eq!(download.size, file.fsize.max(0) as u64);
//!
//! let history = client.list_histories(group_id, file.id, 0, 20)?;
//! if let Some(old) = history.iter().find(|entry| entry.id != 0) {
//!     client.download_history_to(group_id, file.id, old.id, Path::new("./old-report.pdf"))?;
//! }
//! # Ok(())
//! # }
//! ```
//!
//! Two-way sync:
//!
//! ```no_run
//! use std::sync::Arc;
//! use wps365_sdk::{Config, ConflictPolicy, SyncOptions, SyncScope, Syncer, WpsClient};
//!
//! # fn main() -> anyhow::Result<()> {
//! let config = Config::wps().with_cookie_env("WPS_COOKIE");
//! let client = Arc::new(WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?);
//! let options = SyncOptions::default()
//!     .with_conflict_policy(ConflictPolicy::Copy)
//!     .with_excludes(["node_modules/**", "*.tmp"]);
//! let mut syncer = Syncer::open(
//!     std::path::Path::new("./local-root"),
//!     std::path::Path::new("./state"),
//!     client,
//!     SyncScope::folder(12345, 0),
//!     options,
//! )?;
//! let report = syncer.sync_once()?;
//! println!("uploaded={} downloaded={} conflicts={}", report.uploaded, report.downloaded, report.conflicts);
//! # Ok(())
//! # }
//! ```
//!
//! ## Options
//!
//! | Option | Meaning |
//! | --- | --- |
//! | `drive_base` | WPS drive API base (default `https://drive.wps.cn`) |
//! | `account_base` | Account API base (default `https://account.wps.cn`) |
//! | `plus_base` | Plus/KDocs base (default `https://365.kdocs.cn`) |
//! | `cookie` | Inline Cookie header; prefer `credentials.cookie` (env var name) |
//! | `wps_email`, `wps_password` | WPS native email/password login; prefer `credentials.wps_email` / `credentials.wps_password` (env var names), fallback `WPS_EMAIL` / `WPS_PASSWORD` |
//! | `wps_email_helper` | Optional `wps-email-login.exe`/`.mjs` path; fallback `CLOUDSYNC_WPS_EMAIL_HELPER`, then auto-discovery in `tools/wps-email-login` |
//! | `wps_email_headless`, `wps_email_timeout_secs` | Helper browser mode (default headless) and process timeout (default 240 s) |
//! | `scope`, `folders` | Used by inspection/connection-test helpers |
//! | `transform_compress` | `off` (default), `gzip` or `zstd`; runs before encryption |
//! | `transform_encrypt`, `transform_crypt_password`, `transform_crypt_password2` | rclone/OpenList-compatible crypt stage (off by default); passwords may instead be referenced via `credentials.transform_crypt_password[_2]` |
//! | `transform_compress_level` | gzip 1–9 (default `6`) or Zstd 1–22 (default `3`); `-1` selects that mode's default |
//!
//! Content-format compatibility does not imply remote-layout interoperability.
//! The WPS upload path stores one transformed object under the original name;
//! it does not publish rclone Compress's data-plus-metadata sidecar pair or
//! implement rclone/OpenList filename encryption. The separate `transform`
//! helpers support rclone Compress pair formats for gzip and seekable Zstd;
//! that is not a claim that WPS objects, other backends or existing repositories
//! can be opened directly by those tools without a verified layout conversion.
//!
//! With transforms enabled, `WpsClient::download_to` returns plaintext in
//! `Download::{file,size,hash,sha1}` and the stored object identity in
//! `Download::{stored_size,stored_sha1}`; `upload_file_with_stats` reports the
//! stored size/SHA-1 for remote verification. [`Syncer`] and CloudSync handle
//! this automatically.
//!
//! ## Security notes
//!
//! * Credentials are referenced by environment variable name through
//!   `credentials.cookie`; `options.cookie` is supported for compatibility.
//! * Cookies are sent in `Cookie` headers to WPS API hosts. With explicit
//!   `state_dir`, rotation uses legacy unencrypted `wps-session.json`.
//!   The caller must choose a private directory. `None` is memory-only;
//!   this legacy path does not automatically migrate or enable protected storage.
//! * Token values are never logged or embedded in URLs by this crate.
//! * NWAFU credentials can be supplied inline (`nwafu_username`,
//!   `nwafu_password`, `nwafu_totp_secret`) or as env-variable references;
//!   passwords and TOTP secrets are never logged. The pure-HTTP login performs
//!   the official campus SSO + TOTP flow and captures fresh WPS session cookies.
//! * WPS email/password credentials can be supplied inline or via environment
//!   variables and are passed to the bundled helper through its environment,
//!   never argv. The helper writes the cookie to a temporary `--cookie-out`
//!   file; neither the password nor the cookie value is logged. Credential-only
//!   email sessions reuse `wps-session.json` keyed by the email address and
//!   trigger exactly one helper re-login after a failed renewal/auth check.

#![forbid(unsafe_code)]

#[cfg(all(feature="owned-wps-loopback-fixture",not(debug_assertions)))]
compile_error!("owned WPS loopback fixtures are debug-only and cannot be released");

pub mod auth;
pub mod captcha;
pub mod client;
pub mod cloud_media;
pub mod cloudpush;
pub mod config;
pub mod cookie;
pub mod model;
pub mod ops;
pub mod sync;
pub mod transform;
pub mod bounded_producer;

pub use client::{parse_folders, ApiError, Download, B3Download, HistoryDownloadBudget, HistoryPrivateStage, OwnedFinalDownload, OwnedDownloadReceipt, OwnedB3FinalDownload, OwnedB3DownloadReceipt, OwnedFinalDownloadStage, LoginInfo, UploadOutcome, ObservedUploadOutcome, CommitIdentityHint, WpsClient, WpsFile, WpsHistoryEntry, WpsIdentity, WpsRecycleEntry, WpsRecycleScan, WpsRecycleTarget, WpsSpace};
pub use cloud_media::{CloudFileProperties, CloudGroupInfo, CloudMedia, CloudMediaOptions, CloudStorageZone, CloudThumbnail, ThumbnailFormat, ThumbnailInfo, ThumbnailPolicy, ThumbnailSource};
pub use cloudpush::CloudPushAuthProbe;
pub use config::{Config, WpsConfig};
pub use sync::{ConflictPolicy, SyncOptions, SyncReport, SyncScope, Syncer};
pub use transform::{
    BoundedDecodeBudget, CompressMode, CompressModeV2, CsCompHeader, NameEncoding,
    NameEncryptionMode, RcloneCompressedParts, RcloneCrypt, RcloneNameCipher, RcloneObjectMetadata,
    SelfDescribingKind, Transform, TransformConfig, TransformConfigV2, TransformEffectiveV2,
    TransformPathRuleV2, TransformPolicyV2, TransformRuleKindV2, TransformRulePatchV2,
    TransformV2, StreamingUploadPlan, PreparedStreamingUpload, PreparedBlake3StreamingUpload, COMPRESS_MAX_RATIO, COMPRESS_MIN_BYTES, CS_COMP_CODEC_GZIP, CS_COMP_CODEC_ZSTD,
    CS_COMP_HEADER_SIZE, CS_COMP_MAGIC, HIGH_ENTROPY_EXTENSIONS, SHANNON_ENTROPY_MAX_BITS,
    decode_self_describing_file, is_high_entropy_extension, probe_file_self_describing_header,
    probe_self_describing_header, sample_file_entropy, shannon_entropy_bits,
    should_attempt_compression_for_bytes, should_attempt_compression_for_file,
};
