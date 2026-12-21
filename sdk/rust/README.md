# wps365-sdk

Reusable Rust SDK for WPS365 cloud-drive authentication, file operations, cloudpush probing and two-way file sync.

It is the WPS protocol implementation extracted from [CloudSync](../../README.md); CloudSync now depends on this crate instead of carrying its own copy. The SDK has no dependency on CloudSync internals: it exposes a small [`WpsConfig`](src/config.rs) trait (implemented for the SDK's own `Config`) so host applications can pass their existing configuration types.

## Features

- **Client and session** — cookie-authenticated `WpsClient` with native `grant_token` renewal, automatic cookie rotation persisted to `state_dir/wps-session.json`, retry/backoff, and re-authentication on auth errors.
- **File operations** — account/space discovery, paginated listing, metadata, folder creation, rename, move, delete, streaming download with BLAKE3/SHA-1 verification, random-access range reads, upload with rapid upload / direct ticket / block (multipart) handling, and native file history (list, download, recover).
- **Cloudpush probe** — `cloudpush::auth_probe` performs the recovered native TCP Auth handshake with a fresh connector token.
- **Two-way sync** — `Syncer` with a SQLite baseline, conflict policies (`copy`, `latest`, `local`, `remote`), independent local/remote delete switches and glob exclusions. See [`src/sync.rs`](src/sync.rs).
- **Inspection** — `ops::inspect` and `ops::connection_test` back setup wizards without rotating a freshly entered session.
- **NWAFU direct login** — `auth::nwafu::login` performs the official pure-HTTP NWAFU campus SSO flow (CAS password AES encryption, RFC 6238 TOTP, WPS SSO ticket exchange) and returns WPS cookies; `WpsClient` can also use configured NWAFU credentials to log in on demand and automatically fall back to a full re-login when session renewal fails.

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
| `scope`, `folders` | `drive`, empty | Used by inspection/connection-test helpers |

`credentials.cookie` names an environment variable; the SDK reads it when constructing the client, so secrets need not be stored in configuration files. The `CLOUDSYNC_WPS_COOKIE` environment variable is also accepted as a fallback.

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

`upload_file` chooses the protocol transparently: small unchanged content may use WPS rapid upload, ordinary files use a direct upload ticket, and large files use the block API (with part ETags cached under `state_dir` for resumption). Passing `existing` makes it a new version of that file and verifies the base revision before commit.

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
- A failed action returns an error; actions already committed are baselined so the next `sync_once()` resumes.

CloudSync's desktop agent keeps its own Files-On-Demand sync orchestration (`src/wps/sync.rs`) because it integrates Windows Cloud Filter placeholders, exclusions and pause/detach signals; it calls the SDK's `WpsClient` for every WPS protocol operation. The SDK `Syncer` is the standalone two-way sync API for ordinary local files and other consumers.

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

CloudSync's existing WPS mock suites exercise the full SDK client through `cloudsync::wps`:

```sh
cargo test --test wps_mock
```

## Layout

| File | Contents |
| --- | --- |
| `src/client.rs` | `WpsClient`, types, upload/download/history/file operations, session renewal |
| `src/cookie.rs` | Cookie header merge/rotation helpers |
| `src/cloudpush.rs` | Native TCP cloudpush Auth probe |
| `src/ops.rs` | Setup-wizard inspection and connection test |
| `src/config.rs` | `WpsConfig` trait and standalone `Config` |
| `src/model.rs` | `Entry`, BLAKE3/path helpers shared with the client |
| `src/sync.rs` | Standalone baseline-backed two-way `Syncer` |
| `src/auth/nwafu.rs` | pure-HTTP NWAFU SSO + TOTP login and redacted session result |

## License

MIT (same as CloudSync).
