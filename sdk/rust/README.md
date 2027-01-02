# wps365-sdk

Reusable Rust SDK for WPS365 cloud-drive authentication, file operations, cloudpush probing and two-way file sync.

It is the WPS protocol implementation extracted from [CloudSync](../../README.md); CloudSync now depends on this crate instead of carrying its own copy. The SDK has no dependency on CloudSync internals: it exposes a small [`WpsConfig`](src/config.rs) trait (implemented for the SDK's own `Config`) so host applications can pass their existing configuration types.

## Content identity change

Keep the sibling [protocol-digest](../protocol-digest/) and [vendored MD5](../vendor/md-5/) directories when building the SDK from source. The SDK uses the same AWS-LC SHA dispatch and cached x64 BMI1 MD5 dispatch as the application. Standalone builds now require the native AWS-LC build toolchain. Test with `cargo test --locked -p wps365-sdk --test protocol_digests`. A protocol digest must have a named consumer. Reuse the result for the same verified byte stream.

The digest after the WPS SHA-1 in `readback_commit_exact`, `block_journal_name` and `inspect_block_journal` now takes a BLAKE3 hex string. Read the verified digest from `CommitReadback.download.hash`. The `sha256` field was removed. Direct and rapid requests still supply their required WPS checksums. Non-rapid block uploads skip whole-file SHA-256 and MD5.

Block receipts now use `wps-block-session-b3-<digest>.json` and `scope.blake3`. A matching legacy receipt or an unreadable legacy scope blocks another attempt until the owner reconciles the earlier operation.

## Features

- **Client and session** — cookie-authenticated `WpsClient` with native `grant_token` renewal, automatic cookie rotation persisted to legacy unencrypted `state_dir/wps-session.json` only when a state directory is supplied, retry/backoff, and re-authentication on auth errors.
- **File operations** — account/space discovery, paginated listing, metadata, folder creation, rename, move, delete, streaming download with BLAKE3/SHA-1 verification, random-access range reads, upload with rapid upload / direct ticket / block (multipart) handling, native file history (list, download, recover), and v5 recycle-bin pagination/qualification plus single-shot v3 original-object restore submission (`list_recycles_page`, `scan_recycles`, `WpsRecycleScan::find_unique_recoverable`, `recover_recycle_entry_once`; see [`../../docs/wps-recycle-sdk-contract-g.md`](../../docs/wps-recycle-sdk-contract-g.md)).
- **Cloudpush probe** — `cloudpush::auth_probe` performs the recovered native TCP Auth handshake with a fresh connector token.
- **Two-way sync** — `Syncer` with a SQLite baseline, conflict policies (`copy`, `latest`, `local`, `remote`), independent local/remote delete switches and glob exclusions. See [`src/sync.rs`](src/sync.rs).
- **Inspection** — `ops::inspect` and `ops::connection_test` back setup wizards without rotating a freshly entered session.
- **Transparent compression and encryption** — opt-in CloudSync `compress` then rclone/OpenList-compatible `encrypt` pre-write stages on the upload/download path, with streaming 64 KiB crypt blocks, per-block authentication, gzip framing and rclone oracle tests. See [`src/transform.rs`](src/transform.rs) and the section below.
- **NWAFU direct login** — `auth::nwafu::login` performs the official pure-HTTP NWAFU campus SSO flow (CAS password AES encryption, RFC 6238 TOTP, WPS SSO ticket exchange) and returns WPS cookies; `WpsClient` can also use configured NWAFU credentials to log in on demand and automatically fall back to a full re-login when session renewal fails.
- **WPS native email/password login** — `auth::wps_email::login` runs the bundled browser helper (Geetest v4 solved by the helper) and returns WPS cookies without NWAFU SSO; `WpsClient` reuses `wps-session.json` keyed by email and invokes the helper once for the initial login and once after a failed `grant_token` renewal/auth error. See [Native WPS email/password login](#native-wps-emailpassword-login-and-automatic-re-login).

## Installation

```toml
[dependencies]
wps365-sdk = { path = "../sdk/rust" }
anyhow = "1"
```

The crate requires Rust 2021 and builds on Windows and Linux. TLS uses rustls (no system OpenSSL).

## Configuration

`Config` mirrors the fields CloudSync uses for WPS:

```rust
use wps365_sdk::Config;

let config = Config::wps()
    .with_cookie_env("WPS_COOKIE")       // recommended: env var holding the Cookie header
    .with_option("scope", "folders")
    .with_option("folders", "12345:0");  // group:file selections
```

| Option | Default | Meaning |
| --- | --- | --- |
| `drive_base` | `https://drive.wps.cn` | Drive API base URL |
| `account_base` | `https://account.wps.cn` | Account/renewal API base URL |
| `plus_base` | `https://365.kdocs.cn` | Plus/KDocs API base URL |
| `cookie` | — | Inline Cookie header (prefer `credentials.cookie`) |
| `wps_email`, `wps_password` | — | WPS native email/password login; may instead reference env vars via `credentials.wps_email` / `credentials.wps_password` (env fallback `WPS_EMAIL` / `WPS_PASSWORD`) |
| `wps_email_helper` | auto-discovered | Optional path to `wps-email-login.exe` / `.mjs` (or its directory); env fallback `CLOUDSYNC_WPS_EMAIL_HELPER` |
| `wps_email_headless` | `true` | `false` passes `--headed` to the helper; env fallback `CLOUDSYNC_WPS_EMAIL_HEADLESS` |
| `wps_email_timeout_secs` | `240` | Helper process timeout, 5–900 s; env fallback `CLOUDSYNC_WPS_EMAIL_TIMEOUT_SECS` |
| `enable_rapid_upload` | `true` | `"true"` attempts `GET /api/v5/files/rapidupload` before new-file uploads; `"false"` bypasses rapid lookup and forces ordinary direct (`< 20 MiB`) or multipart block (`>= 20 MiB`, including `bigks3` empty-`Content-MD5` signed `CompleteMultipartUpload` merge tickets) upload; any value other than exact `"true"` / `"false"` is rejected |
| `scope`, `folders` | `drive`, empty | Used by inspection/connection-test helpers |

`credentials.cookie` names an environment variable; the SDK reads it when constructing the client, so secrets need not be stored in configuration files. The `CLOUDSYNC_WPS_COOKIE` environment variable is also accepted as a fallback.

### Shared connection security

These four non-secret options use the same exact `true`/`false` strings and defaults as CloudSync storage connections:

| Option | Default |
| --- | --- |
| `ignore_tls_certificate_errors` | `false` |
| `follow_redirects` | `true` |
| `allow_cross_domain_redirects` | `false` |
| `allow_credential_forwarding` | `false` |

Ordinary bodyless HTTP reads use the shared per-hop policy. A redirect is anonymous unless explicitly permitted to forward credentials; credentials removed on any hop are never restored on a later hop. Changing origin (including port) requires its own opt-in. HTTPS downgrade, URL userinfo and automatic mutation replay are not permitted. WPS login identity, session renewal, signed URL issuance and storage/thumbnail requests are exact protocol routes, not generic redirects. They retain the exact provider endpoint and signed-ticket constraints. The ordinary storage TLS setting does not disable verification in the NWAFU/email credential-producing identity-provider flows; their prescribed OAuth/browser continuation is independent of generic storage HTTP redirection. Explicit isolated saved-seed/raw proof owners require verified TLS and reject an incompatible exception at admission.

The four connection options bind to the client when created. The normal desktop settings workflow disconnects before editing and reconnects afterward. `WpsClient::require_connection_security_config` detects an incompatible or invalid externally edited snapshot and holds new admissions until the caller reconnects; transform-policy reloads cannot silently leave a stale, weaker HTTP connection in use.

### Transparent compression and encryption

**Breaking metadata change.** CloudSync's two-object compression writers store a lowercase `blake3` digest of plaintext. `RcloneObjectMetadata` exposes `blake3` and legacy `md5` as `Option<String>`. Read exactly one declared field and verify it. Legacy MD5 pairs remain readable, including historical empty raw/gzip digests. A new sidecar does not advertise an rclone MD5. Upgrade consumers before enabling new writes. Crypt and the WPS single-object framing are unchanged.

Use `encode_new_large_to_private_stage` only for a stable new source without a previously known digest. Use the pinned encoder for an existing identity. `decode_rclone_pair_streaming_with_receipt` returns the verified byte count and BLAKE3 for the caller to reuse. See the [project hash rules and migration notes](../../docs/HASH-POLICY-ZH.md).

The client can transparently **compress then encrypt** every uploaded object and
**decrypt then decompress** every downloaded object. Both stages are off by
default and are configured with `transform_*` options / credentials:

| Option | Default | Meaning |
| --- | --- | --- |
| `transform_compress` | `off` | `gzip` enables the compression stage (applied before encryption) |
| `transform_encrypt` | `false` | `true` enables rclone/OpenList `crypt` content encryption |
| `transform_crypt_password` | — | rclone `password` / OpenList crypt `password`; prefer `credentials.transform_crypt_password` (env var name) |
| `transform_crypt_password2` | empty | optional rclone `password2` / OpenList crypt `salt`; empty uses rclone's default salt |
| `transform_compress_level` | `6` | gzip level 1–9 (`-1` selects the default) |

```rust
use wps365_sdk::{CompressMode, Config, TransformConfig};

let config = Config::wps()
    .with_cookie_env("WPS_COOKIE")
    .with_transform(&TransformConfig {
        encrypt: true,
        compress: CompressMode::Gzip,
        crypt_password: String::new(), // supplied through the env var below
        crypt_password2: None,
        gzip_level: 6,
    })
    .with_transform_secrets_from_env_only("CLOUDSYNC_WPS_CRYPT_PASSWORD", None);

let client = wps365_sdk::WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?;
assert!(client.transform_active());
```

`upload_file` stages the transformed bytes in a synced temporary file before
hashing/rapid-upload/ticket/block processing, so WPS only ever receives the
transformed object and a failed transform uploads nothing. `download_to`
returns `size`/`hash`/`sha1` of the decoded plaintext plus `stored_size`/
`stored_sha1` of the object WPS actually stored; `upload_file_with_stats`
returns the same stored values for remote-listing/baseline verification.
`Syncer` and CloudSync use the stored values for remote identity and plaintext
values for local identity.

**Formats.** Encryption is byte-compatible with `rclone crypt` / OpenList
`drivers/crypt`: `RCLONE\0\0` magic + 24-byte nonce, 64 KiB
XSalsa20-Poly1305 (NaCl secretbox) blocks with a 16-byte tag and an
incremented nonce, key = first 32 bytes of `scrypt(password, salt, N=16384,
r=8, p=1, 80)`. Supported crypt options are `filename_encryption=off` and
`directory_name_encryption=false`; content produced here decrypts in
rclone/OpenList and vice versa (validated against official `rclone v1.72.1`
and `v1.76.1`, and `OpenList 812488e2`). Compression supports both standard
gzip with rclone `sgzip`'s 1 MiB independent-block framing (`CompressModeV2::Gzip`,
`Mode 2`) and seekable Zstd framing (`CompressModeV2::Zstd`, `Mode 4`, 32 KiB
independent frames + skippable seek table footer `0x8F92EAB1` and cumulative
logical offsets in `CompressionMetadataZstd.BlockData`). For the full two-object
`rclone compress` layout (`<name>.<len_b64>.gz` / `<name>.<len_b64>.zst` +
`<name>.json`, plus `.bin` for incompressible `Mode 0` fallback), use
`transform::compress_rclone_parts` / `decompress_rclone_parts` or the
large-file streaming helpers below; the WPS single-object path stores the
compressed stream alone and leaves the logical name unchanged, so
OpenList/rclone `crypt` should use an empty suffix (`suffix = ""`) on single-object
WPS paths while external `rclone compress` backends use the two-object sidecar pair.

**Large-file (`>1 GiB`) O(1)-memory & zero-spill streaming transform APIs.**
For multi-GiB chunked pipelines (`Compress -> Encrypt -> Split` with
`filename_encryption=off`, see [`../../docs/LARGE-FILE-STREAMING-CHUNK-P5-CONTRACT-ZH.md`](../../docs/LARGE-FILE-STREAMING-CHUNK-P5-CONTRACT-ZH.md)),
`wps365_sdk::transform` exposes additive streaming primitives (implemented in
[`src/transform_streaming_large.rs`](src/transform_streaming_large.rs)) that
preserve all existing `WpsClient` and small-file stage APIs unchanged:

- `RcloneCrypt::plaintext_size(encrypted_len: u64) -> Result<u64>` — exact
  ciphertext-to-plaintext length calculation rejecting truncated headers or
  incomplete trailing Poly1305 tags.
- `RcloneCrypt::decrypt_stream<'a, R: Read>(&'a self, input: R) -> Result<RcloneCryptStreamReader<'a, R>>`
  and `RcloneCryptStreamReader` — incremental `Read` adapter authenticating the
  32-byte `RCLONE\0\0` + nonce header and each 64 KiB XSalsa20-Poly1305 block
  on the fly with zero intermediate disk spill and O(1) memory (`~128 KiB`
  internal frame buffers).
- `transform::encode_rclone_pair_large_to_private_stage(name, source, expected, mode, level, limits, stage_dir) -> Result<StagedRclonePair>` —
  streams multi-GiB inputs into a private staging pair (`Mode 0` `.bin`,
  `Mode 2` `sgzip` `.gz`, or `Mode 4` 32 KiB seekable Zstd `.zst` + `.json`
  sidecar with official `rclone v1.76.1` cumulative logical `BlockData` offsets
  and automatic `RCLONE_COMPRESS_MIN_RATIO` incompressible fallback).
- `transform::decode_rclone_pair_streaming(data_name, data, stored_len, metadata, expected, limits, out) -> Result<u64>` —
  single-pass forward `Read -> Write` decoder (requiring no `Seek` and zero
  temporary spill files) for `Mode 0`, `Mode 2`, and `Mode 4`, verifying exact
  logical length, BLAKE3, legacy MD5 when supplied, Gzip block sums, and Zstd seek-table
  frame descriptors/XXH64 checksums.
- `transform::gzip_decompress_streaming(data, out) -> Result<u64>` — single-pass
  streaming Gzip decompressor verifying zero trailing unconsumed bytes for
  foreign unpinned streams.

**Operational notes.** With transforms enabled on `WpsClient`, Files On-Demand
placeholders and encrypted range reads fall back to whole-object decode
(`read_range*` decodes and slices). A wrong password, bad magic, corrupt
block or truncated stream is an error; a ciphertext truncated exactly at a
64 KiB block boundary is indistinguishable from a shorter file unless wrapped in
an authenticated size/chunk manifest or compress sidecar (same as rclone).
The `WpsClient` single-object upload/download pipeline keeps stored remote object
names unchanged (`filename_encryption=off` on the automatic `WpsClient` write
path). For selective-sync folder pickers, directory browsers, and external
`rclone crypt` / OpenList `drivers/crypt` repositories where some or all folder
names are transparently encrypted, `wps365_sdk::transform` (re-exported at the
crate root) provides `RcloneNameCipher`, `NameEncryptionMode` (`Off`,
`Standard`, `Obfuscate`, `Auto`), and `NameEncoding` (`Base32`, `Base64`,
`Base32768`):

- `RcloneNameCipher::new(password, password2) -> Result<Self>` — derives bytes
  `32..64` (AES-256 EME name key) and `64..80` (16-byte EME tweak) from
  `scrypt(password, salt, N=16384, r=8, p=1, 80)` and zeroizes key material on
  drop.
- `RcloneNameCipher::decrypt_segment(segment, mode, encoding) -> Result<String>`
  and `encrypt_segment(plaintext, mode, encoding) -> Result<String>` — exact
  Halevi-Rogaway EME-AES-256 + PKCS#7 (`Base32` `rclone` default, `Base64`
  `OpenList` default, `Base32768` `SafeEncoding`) and `Obfuscate` (`<0..255>.`
  rune rotation with checksum verification).
- `RcloneNameCipher::decrypt_segment_lossy` and `decrypt_path_lossy` — decrypt
  transparently encrypted folder/path segments for human-readable UI display
  while preserving unencrypted sibling folders or unmatched segments verbatim
  as-is. `cargo test -p wps365-sdk --test transform` runs the roundtrip/safety
tests and the rclone crypt/compress oracle (set `RCLONE_BIN` or have `rclone`
on `PATH`; oracle tests skip cleanly when rclone is absent).

Any host configuration type can be used directly by implementing `wps365_sdk::WpsConfig`:

```rust
impl wps365_sdk::WpsConfig for MyConfig {
    fn backend(&self) -> &str { &self.backend }
    fn option(&self, key: &str) -> Option<&str> { self.options.get(key).map(String::as_str) }
    fn credential(&self, key: &str) -> Option<&str> { self.credentials.get(key).map(String::as_str) }
}
```

## Examples

### Client, account and listing

```rust
use wps365_sdk::{Config, WpsClient};

let config = Config::wps().with_cookie_env("WPS_COOKIE");
let client = WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?;
let account = client.login_info()?;
let spaces = client.list_spaces()?;
let space = spaces.first().expect("at least one accessible WPS space");
let items = client.list_children(space.group_id, 0)?;
println!("user {} sees {} items in {}", account.userid, items.len(), space.name);
```

`login_info`/`authenticate` verify the session; `refresh_session` explicitly renews it (normal API calls renew automatically near expiry or on auth errors).

### Upload (rapid, direct ticket and block/multipart)

`upload_file` chooses the protocol transparently: small unchanged content may use WPS rapid upload, ordinary files use a direct upload ticket, and large files use the block API (with part ETags cached under `state_dir` for resumption). Passing `existing` makes it a new version of that file and verifies the base revision before commit. Direct and multipart ticket validation allows the observed live provider headers per store: `x-kss-meta-skipcrr` and `x-kss-auto-compress` (`"true"`/`"false"`) on KSS-signed `ks3`/`bigks3` tickets (requiring `Authorization` + `x-kss-date`), empty `Content-MD5` only on `bigks3` `block-merge`, and `x-obs-meta-skipcrr` (`"true"`/`"false"`) on URL-signed `obscn` tickets (no `Authorization` header).

```rust
use std::path::Path;

let saved = client.upload_file(group_id, 0, "report.pdf", Path::new("./report.pdf"), None)?;
let file = saved.expect("server returned the committed file info");
```

### Download, range reads and history

```rust
let download = client.download_to(group_id, file.id, Path::new("./work"))?;
assert_eq!(download.size, file.fsize.max(0) as u64);

let head = client.read_range(group_id, file.id, 0, 4096)?;

let versions = client.list_histories(group_id, file.id, 0, 50)?;
if let Some(old) = versions.iter().find(|entry| entry.id != 0) {
    client.download_history_to(group_id, file.id, old.id, Path::new("./old-report.pdf"))?;
    // client.recover_history(group_id, file.id, old.id)?; // restore as current
}
```

`download_to` returns a temporary file plus the BLAKE3 and SHA-1 digests of the downloaded bytes.

### Metadata, folders, rename, move, delete

```rust
let meta = client.metadata(file.id)?;
let folder = client.create_folder(group_id, 0, "Reports")?;
client.rename(group_id, file.id, "report-final.pdf")?;
client.move_node(group_id, file.id, group_id, folder.id)?;
client.delete_node(group_id, file.id)?;
```

`rename_node_once` accepts both `{"result":"ok"}` envelopes and live WPS 365 `PUT /api/v3/groups/{group}/files/{id}` responses that return the updated file/folder object directly without a `result` field, provided `id`/`fileid`, `groupid`, and `fname` match the request exactly and `deleted != true`. `move_node_once` (`batch/move`) continues to require `"result":"ok"`.

### Recycle-bin scan, pre-flight qualification and single-shot restore

```rust
use wps365_sdk::WpsRecycleTarget;

let scan = client.scan_recycles(None, 100, 50, Some(now_unix_secs))?;
let target = WpsRecycleTarget::new(
    group_id,
    file.id,
    0,
    "report-final.pdf",
    "file",
    file.fver,
    file.fsize,
    Some(file.fsha.clone()),
)?;
let qualified = scan.find_unique_recoverable(&target)?;
let raw_ack = client.recover_recycle_entry_once(qualified)?;
// Live GET /api/v5/recycles reports `ftype: "delfile"` / `"delfolder"`, which
// `WpsRecycleTarget` and `find_unique_recoverable` match canonically against `"file"` / `"folder"`.
// `recover_recycle_entry_once` sends `{"fileids":[...],"groupids":[]}` (`groupids` is reserved
// for deleted teams `delGroup`) and rejects HTTP 200 `"faillist"` partial failures.
// Because native POST /api/v3/recycles/batch/recover carries no server-side version/SHA-1 CAS
// guard and silently auto-renames on target-name conflict (e.g. `name(1).ext`), always check
// parent-directory conflict before submission and independently read back live metadata &
// parent listing afterwards before treating the original object as restored at its original path.
```

### Two-way sync

```rust
use std::sync::Arc;
use wps365_sdk::{Config, ConflictPolicy, SyncOptions, SyncScope, Syncer, WpsClient};

let config = Config::wps().with_cookie_env("WPS_COOKIE");
let client = Arc::new(WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?);
let options = SyncOptions::default()
    .with_conflict_policy(ConflictPolicy::Copy)
    .with_excludes(["node_modules/**", "*.tmp"]);
let mut syncer = Syncer::open(
    std::path::Path::new("./local-root"),
    std::path::Path::new("./state"),   // must be outside local-root
    client,
    SyncScope::folder(12345, 0),       // or SyncScope::space(12345)
    options,
)?;
let report = syncer.sync_once()?;
println!(
    "uploaded={} downloaded={} deleted_local={} deleted_remote={} conflicts={}",
    report.uploaded, report.downloaded, report.deleted_local, report.deleted_remote, report.conflicts
);
```

Behaviour:

- The state directory holds `wps-sdk-sync.db` (SQLite baseline + scope binding) and temporary download files. Reusing a state directory for a different space/folder fails unless you use a new state directory.
- Dot-prefixed paths (including `.cloudsync-work`) and `exclude` glob matches are ignored on both sides.
- Only one-sided changes apply automatically. Concurrent edits follow `ConflictPolicy`:
  - `Copy` (default): the cloud version stays canonical; the local edit is renamed to `name (conflict <timestamp>)` and uploaded as a new file. File/directory type mismatches always use this preservation.
  - `Latest`: the newer modification time wins; a tie favours local.
  - `Local`: upload the local version.
  - `Remote`: download the cloud version.
- Local edits survive a cloud deletion (the file is re-uploaded); cloud edits survive a local deletion (the file is restored locally).
- `SyncOptions::keep_deleted()` keeps both copies when one side is deleted; `delete_local`/`delete_remote` can be toggled independently.
- Keep one live `Syncer` per state directory. The SDK records the canonical path and directory identity (volume and file ID on Windows, device and inode on Unix). If an indexed root disappears or its identity changes, restore the original directory before reopening. Windows also holds the directory open without delete sharing.
- Upgrade an older index only against the original directory. If the index contains tracked entries but no directory ID, at least one tracked path must still match its original type. This rejects an empty replacement but cannot prove that a partially matching directory is the original. Filesystems can also reuse IDs after deletion.
- Remote deletes require a complete listing, an exact parent, name and object revision, and an absent local path. A folder must also be empty in an unfiltered listing. The WPS endpoint does not offer atomic conditional deletion. A change between the final check and submission can still race.
- The SDK journals one pending delete before sending it. If confirmation fails, keep the state directory intact. Later calls check for absence without resubmitting, including after a restart. A still-visible target or same-name replacement holds related paths and other remote deletions. Unrelated changes may sync while the call reports an unresolved deletion. A restored local path or changed binding stops reconciliation.
- Failed actions return an error. Committed baseline changes are immediately visible on the same instance.

CloudSync's desktop agent keeps its own Files-On-Demand sync orchestration (`crates/wps/src/wps/sync.rs`) because it integrates Windows Cloud Filter placeholders, exclusions and pause/detach signals; it calls the SDK's `WpsClient` for every WPS protocol operation. The SDK `Syncer` is the standalone two-way sync API for ordinary local files and other consumers.

### NWAFU direct login and automatic re-login

```rust
use wps365_sdk::auth::nwafu::{login, NwafuLoginRequest};

let request = NwafuLoginRequest::new(
    std::env::var("NWAFU_USERNAME")?,
    std::env::var("NWAFU_PASSWORD")?,
    std::env::var("NWAFU_TOTP_SECRET")?, // base32, RFC 6238 (SHA1/30s/6 digits)
);
let session = login(&request)?;
println!("signed in WPS user {} ({:?})", session.user_id, session.display_name);
// session.cookie is ready for Config / another SDK client; never log it.
```

Configuration can instead make `WpsClient` log in automatically:

```json
{
  "backend": "wps",
  "options": {
    "nwafu_username": "2012110003",
    "nwafu_password": "...",
    "nwafu_totp_secret": "BASE32..."
  }
}
```

`nwafu_username` / `nwafu_password` / `nwafu_totp_secret` may also live in
`credentials` as environment-variable names; `NWAFU_USERNAME`,
`NWAFU_PASSWORD`, `NWAFU_TOTP_SECRET` are fallback environment variables.
When a cookie is absent, `WpsClient::from_config` performs the full login. If
`grant_token` renewal fails later, `refresh_session` falls back to a fresh
NWAFU login and persists the new cookie atomically in `wps-session.json`.
`cargo run -p wps365-sdk --example nwafu_login` runs the flow from the three
`NWAFU_*` environment variables and, with `WPS_COOKIE_OUT` set, writes the
resulting cookie to a file. Passwords/TOTP secrets/cookies are redacted from
`Debug`/error output and are not stored in source code.

**CAS slider captcha (automatic):** If CAS requests its jigsaw captcha
(`captchaSwitch=2`, `checkNeedCaptcha` → `isNeed:true`), the SDK solves it in
the same session and retries the password POST: `auth::captcha` detects the
hole from the alpha outline of `smallImage` and the white outline in
`bigImage`, builds a human-like 19–22 point drag track, encrypts
`{canvasLength:280,moveLength,tracks}` with the challenge's last-16-`atob`-
character key, and posts `verifySliderCaptcha.htl`. No browser, OCR model or
external API is used; the code and three challenge fixtures ship with the
crate and the standalone `nwafu-captcha` binary. Enabled by default; disable
with `NwafuLoginRequest::without_captcha()` or `NWAFU_CAPTCHA_SLIDER=off`
(`NwafuCaptchaConfig::disabled()`). `NWAFU_CAPTCHA_TRACE=1` prints
target/score/moveLength diagnostics; `NWAFU_CAPTCHA_FORCE=1` forces a slider
self-test even when CAS currently reports `isNeed:false`. Protocol, live
evidence and limitations (image-code `captchaSwitch=1` OCR is not covered) are
in [`sdk/captcha/README.md`](../captcha/README.md).

### Native WPS email/password login and automatic re-login

WPS native email/password login (`https://account.wps.cn`) is protected by a
Geetest v4 slider whose `w` token requires browser JavaScript. The SDK ships a
tested helper in [`tools/wps-email-login`](../../tools/wps-email-login/README.md)
and treats it as a credential source; it does **not** need NWAFU SSO/TOTP:

```rust
use wps365_sdk::{Config, WpsClient};

// Inline credentials; for config files prefer with_wps_email_from_env().
let config = Config::wps().with_wps_email("account@example.com", "password");
let client = WpsClient::from_config(&config, Some(std::path::Path::new("./state")))?;
let account = client.login_info()?;
```

The same configuration can be expressed as options or environment-variable
references (recommended; no password in the config file):

```json
{
  "backend": "wps",
  "options": { "wps_email_helper": "tools/wps-email-login/wps-email-login.mjs" },
  "credentials": {
    "wps_email": "MY_WPS_EMAIL",
    "wps_password": "MY_WPS_PASSWORD"
  }
}
```

`WPS_EMAIL` / `WPS_PASSWORD` are fallback environment variables when no
`wps_email` / `wps_password` option or credential reference is set. Precedence:
explicit cookie (`credentials.cookie`, `options.cookie`, `CLOUDSYNC_WPS_COOKIE`)
→ complete `wps_email` / `wps_password` → complete NWAFU credentials. A
partial lower-precedence credential set is ignored when a higher-precedence
mode is selected or another complete credential mode exists (so a stray
`NWAFU_USERNAME` does not break a complete email configuration, and partial
email settings do not break cookie mode or a complete NWAFU configuration).
Partial credentials remain an error when no complete mode is available. A
configured `credentials.cookie` whose environment variable is missing or empty
is an error and does **not** fall through to email/NWAFU. When both email and
NWAFU credentials are complete, the native email flow is used.

**Session reuse and re-login.** An explicit state directory preserves the historical
unencrypted `state_dir/wps-session.json` format, under a stable key derived from
`wps-email-login-v1:{lowercased email}:{account_base}`. A subsequent client
reuses that cookie without running the helper. Choose a caller-owned private
state directory; `None` keeps rotation in memory. The legacy API does not
silently migrate or enable protected storage. If `grant_token` renewal fails
or an authenticated request returns an auth error (`TokenInvalid`,
`InvalidWpssid`, `userNotLogin`, HTTP 401, ...), the client invokes the helper
**once** and retries the request; the new cookie is persisted. There is no
extra retry loop around a failed helper login (WPS risk-controls repeated
logins); a later call may try again. Cookie-seeded and NWAFU modes are
unchanged; email can also serve as the re-login fallback when an explicit
cookie is configured. Renewals are serialized and guarded by a completion
generation: concurrent callers that observed the same expired session share
one `grant_token`/helper attempt instead of performing N sequential browser
logins.

**Helper contract.** The helper receives `WPS_EMAIL` / `WPS_PASSWORD` only via
its environment (never argv), writes the raw `Cookie` header to an isolated
temporary `--cookie-out` file, and prints one JSON summary line on stdout
(`{"result":"ok",...}`). The SDK reads the cookie, removes the temporary file,
and never logs the password or cookie value. The cookie must be a raw,
parseable `Cookie` header with a non-empty `wps_sid`; a `Cookie:` prefix,
malformed pairs, control characters and whitespace in values are rejected.
Helper stderr/stdout diagnostics embedded in errors are truncated and redacted
(password/email strings plus cookie/token-like `key=value` patterns). Its
process timeout defaults to 240 s (`wps_email_timeout_secs`); the helper itself
waits up to 45 s per browser attempt and tries a headed fallback once after a
headless failure.

**Locating the helper.** `wps_email_helper` / `CLOUDSYNC_WPS_EMAIL_HELPER` is
an explicit path (a directory containing `wps-email-login.*` is accepted).
Otherwise the SDK searches beside the current executable and in
`tools/wps-email-login` relative to the executable directory / nearby
ancestors, then in the repository `tools/wps-email-login`. **The current
working directory is not auto-searched**: the helper receives the plaintext
`WPS_PASSWORD` via environment, so a helper in an untrusted working directory
must be selected explicitly with `wps_email_helper` /
`CLOUDSYNC_WPS_EMAIL_HELPER`. `.exe` runs directly; `.mjs`/`.js`/`.cjs` run
with `node` (Node.js 20+, system Chrome or Edge required; `CLOUDSYNC_NODE` can
select a specific node binary); `.cmd`/`.bat` run through `cmd.exe`.
The current helper copy ships the Node `.mjs` entry point only (no packaged
`.exe`), so Node.js 20+ is required at deployment time; the `.exe` and `.cmd`
dispatch paths are implemented and mock-tested for packaged helpers.

**Testing.** `cargo test -p wps365-sdk --test wps_email` covers config/session
reuse, email-over-NWAFU and cookie-over-email precedence, partial
lower-precedence credentials and explicit-cookie errors, auth-error and
`grant_token` re-login, concurrent expiry deduplication,
env-only helper invocation, diagnostic redaction, strict cookie validation
and a bounded helper timeout using mock helper scripts and a mock WPS server.
The opt-in live test performs at most one real helper login and then verifies
session reuse:

```powershell
$env:WPS_EMAIL = '<account email>'
$env:WPS_PASSWORD = '<account password>'
cargo test -p wps365-sdk --test wps_email_live -- --ignored --nocapture
```

See [`tools/wps-email-login/README.md`](../../tools/wps-email-login/README.md)
for helper dependencies, packaging and limitations (GeeTest slide only,
risk-control throttling, no cross-process login lock).

### Cloudpush probe

```rust
let probe = wps365_sdk::cloudpush::auth_probe(&client, "tcp")?;
println!("cloudpush {} at {}: result={}", probe.protocol, probe.endpoint, probe.result);
```

### Inspection helpers

```rust
let tree = wps365_sdk::ops::inspect(&config, 4, 500)?;
wps365_sdk::ops::connection_test(&config, false)?; // read-only listing; true also uploads/read-backs/deletes a temp file
```

## Testing

```sh
cd sdk/rust
cargo test
```

Unit tests cover cookie rotation, cloudpush frame layout, placeholder identity hashing, range parsing, config/NWAFU redaction, TOTP RFC6238 vector, CAS password encryption and sync planning (conflict policies, deletion flags, directory handling, path validation).

`tests/wps_email.rs` covers native WPS email/password config resolution, helper invocation/validation/timeout and automatic re-login with mock helpers and a mock WPS server; `tests/wps_email_live.rs` is the opt-in single-login live test (see above).

CloudSync's existing WPS mock suites exercise the full SDK client through `cloudsync::wps`:

```sh
cargo test --test wps_mock
```

## Layout

| File | Contents |
| --- | --- |
| `crates/server/src/client.rs` | `WpsClient`, types, upload/download/history/file operations, session renewal |
| `src/cookie.rs` | Cookie header merge/rotation helpers |
| `src/cloudpush.rs` | Native TCP cloudpush Auth probe |
| `src/ops.rs` | Setup-wizard inspection and connection test |
| `src/config.rs` | `WpsConfig` trait and standalone `Config` |
| `crates/base/src/model.rs` | `Entry`, BLAKE3/path helpers shared with the client |
| `src/sync.rs` | Standalone baseline-backed two-way `Syncer` |
| `src/strict_raw_range.rs` | Strict DNS-pinned HTTPS HTTP `206 Partial Content` byte-range reader, `Content-Range` verifier, and range digest checks |
| `src/transform.rs`, `src/transform_streaming_large.rs`, `src/transform_name_crypt.rs` | Transparent compression (`sgzip` / seekable Zstd), `RCLONE\0\0` content encryption, `>1 GiB` streaming transforms, and `RcloneNameCipher` directory/filename decryption |
| `src/auth/nwafu.rs` | pure-HTTP NWAFU SSO + TOTP login and redacted session result |
| `src/auth/wps_email.rs` | WPS native email/password login via the bundled helper, helper discovery, bounded execution and redacted session result |

## License

[MITNC-1.0](../../LICENSE) (same as CloudSync).

### Explicit per-path content policy (V2)

Optional `transform_rules` JSON array: [{"kind":"directory","path":"Vault","patch":{"encrypt":true}},{"kind":"file","path":"Vault/public.bin","patch":{"encrypt":false}}].
Absent patch fields inherit; directory ancestors apply shallow-to-deep and exact
file overrides win. Paths use forward slashes and case-insensitive matching.
The SDK Syncer uses path-aware transfer calls. Active rules require explicit
workspace-relative paths; pathless content operations refuse rather than
assuming the default or exposing raw bytes. Use additive
upload_file_for_path_with_stats and download_to_for_path. With no rules the old
methods, defaults, binding fingerprint and wire format remain unchanged.
Policy changes require a separately qualified workspace binding, not migration
of existing objects. NameCipher is independent.

### Strict read-only live v5 corroboration and HTTP 206 range observation

`FreshCodecReadOnlyOwnerV2` (`wps_fresh_path_policy_readonly_v1 = "true"`) disables
automatic HTTP transport decompression (`Accept-Encoding: identity`) so control-plane
`Content-Length` framing matches wire bytes on live `drive.wps.cn`, and corroborates
live `GET /api/v5/files/{id}/metadata?include=group` responses (which return `fileid`,
`sharefolder`, and omit `deleted` for active entries) against a complete terminal
`GET /api/v5/groups/{gid}/files` parent listing (`observe_directory_children_v2`).
For encrypted remote preview packs (`Domain::Preview`), `resolve_approved_storage_v2`,
`read_strict_raw_range_observed_v2`, and `read_strict_head_envelope_v2` perform
DNS-pinned HTTPS `Range: bytes=start-end` requests against signed `ks3`/`kdocs`
download URLs, accepting only `206 Partial Content` with exact `Content-Range`,
`Content-Length`, and digest verification (`StrictRawRangeReceiptV2`). WPS OpenAPI v5
provides no server-side atomic CAS precondition (`atomic_provider_cas = false`);
concurrent mutations and multi-head states are observed and held rather than
claimed atomic. See [`../../docs/P5-WPS-CONTROLLED-PATH-POLICY-PREVIEW-PACK-20261228-ZH.md`](../../docs/P5-WPS-CONTROLLED-PATH-POLICY-PREVIEW-PACK-20261228-ZH.md).
