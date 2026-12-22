# WinFsp virtual disk mounts (`cloudsync mount`)

CloudSync can expose a local workspace or a CloudSync storage configuration as
a native Windows virtual disk through [WinFsp](https://winfsp.dev). The mount is
served by a bundled helper executable (`cloudsync-mount-helper.exe`) that uses
`github.com/winfsp/go-winfsp` directly — no rclone, WebDAV loopback, Dokan or
third-party filesystem driver is involved.

The mount core (VFS, bounded range cache, rclone-style option resolution and
auto-tuning, gofs adapter) is adapted from OpenList's proven native WinFsp
implementation; CloudSync adds its own local-storage and direct-storage
backends, CLI, state registry, background supervision, unmount control and
capacity reporting.

> **Windows only.** The Rust CLI and the option/capacity logic build on other
> platforms (status/unmount/storage-usage work), but creating a mount requires
> Windows and WinFsp 2.x. The default mount is a **network drive**
> (`Win32_LogicalDisk.DriveType = 4`, shown as `\\CloudSync\<label>-<letter>`);
> pass `--network-mode=false` for a local disk drive (`DriveType = 3`).

## Quick start

```powershell
# Mount a local CloudSync workspace / synced folder as a network drive (default).
cloudsync mount local:D:\Documents R: --background --json

# Same folder as a local disk drive instead of a network drive.
cloudsync mount local:D:\Documents R: --network-mode=false --background --json

# Mount a CloudSync direct-storage config. With backend "local" the virtual
# disk exposes <options.root>\files (the logical tree written by `cloudsync direct`).
cloudsync mount --storage C:\Users\me\storage.json T: --background --json

# Mount a WPS 365 synced workspace (the local synced folder for that config).
cloudsync mount --storage C:\Users\me\wps.json --root D:\WPSDrive W: --background --json

# Mount a WPS 365 config directly against the remote WPS tree (no local sync
# folder needed; read-only shown). `--root` is omitted on purpose.
cloudsync mount --storage C:\Users\me\wps.json R: --read-only --background --json
cloudsync mount "wps:C:\Users\me\wps.json:MoeTeam/Docs" R: --background --json

# Preview the resolution and auto-tuned effective options without mounting.
cloudsync mount local:D:\Documents R: --dry-run --json

# List / unmount. Both work from any terminal.
cloudsync mount-status --json
cloudsync unmount R: --json
```

`Ctrl+C` in a foreground mount (without `--background`) unmounts cleanly. The
foreground process blocks like `rclone mount`; `--background` (`--daemon`)
detaches and returns after the drive is ready (or with an error).

### Requirements

* Windows 10/11, WinFsp 2.x installed (`C:\Program Files (x86)\WinFsp\bin`) and
  the `WinFsp.Launcher` service running.
* The drive letter must be free. For directory mount points: network mode only
  works with a drive letter; `--network-mode=false` with a directory creates a
  temporary WinFsp junction at a path that **must not exist yet**.
* `cloudsync-mount-helper.exe` must be shipped **beside `cloudsync.exe`**, in
  `mount-helper/` next to the executable, on `PATH`, or named by
  `CLOUDSYNC_MOUNT_HELPER`. In a source checkout it is found at
  `CloudSync/mount-helper/cloudsync-mount-helper.exe`.

## Remote syntax (`<remote:path>`)

`<remote:path>` follows rclone's shape; CloudSync-specific schemes select what
is mounted:

| Remote | Meaning |
| --- | --- |
| `local:<dir>` (also `workspace:<dir>`, `dir:<dir>`) | Mount an existing local folder: a CloudSync workspace/synced folder (native, direct or WPS local sync), or any directory. Read/write unless `--read-only`. |
| `storage:<config.json>[:<subpath>]` | Mount a CloudSync storage config. `local` backend → `<options.root>\files[\<subpath>]`. `s3`/`webdav`/`ftp`/`ftps`/`sftp` → the remote logical tree `files/[\<subpath>]` through a loopback bridge. `wps` → the **direct remote WPS tree** through the WPS bridge; with `--root <local synced folder>` it instead exposes that local workspace. |
| `wps:<config.json>[:<subpath>]` | Same as `storage:` for a WPS config. The optional embedded/path subpath selects a folder in the remote tree (for example a space label followed by folders); with `--root` it is a subfolder of the local workspace. |
| `<name>:<path>` | rclone-style registry remote resolved from `--config <remotes.json>` or `%APPDATA%\CloudSync\remotes.json`: `{"nas":{"storage":"C:\\nas.json","path":"docs"}}` or `{"work":{"local":"D:\\Work"}}`; optional `root`, `read_only`. |
| bare existing directory | Same as `local:<dir>`. |
| bare existing `*.json` | Same as `storage:<config.json>`. |
| `--storage <config.json> [--remote-path <subpath>] <mountpoint>` | GUI-friendly form of the above; the only positional is the mount point. |

`--root <dir>` is now **optional** for a WPS config. Without it, the direct
remote WPS tree is mounted through an authenticated loopback WPS bridge (no
local sync root, `cloudsync wps` agent or on-disk copy required). With
`--root <dir>` the previous local synced-workspace behaviour is unchanged
(`wps-local` / local profile, no WPS network access).

### Direct remote WPS mounts

The remote root follows the WPS config's `options.scope` / `options.folders`
(the same selection used by `cloudsync wps`):

| Config | Mounted root |
| --- | --- |
| `scope` absent/`drive` (default) | A **virtual root directory** listing all accessible WPS spaces. Each space is a real folder root: browse and read/write inside it. The virtual root itself is read-only (it has no WPS file id). |
| `scope=folders` with **one** selection in `options.folders` | That selected folder (or a space root `group:0`) mounted directly as a read/write root. |
| `scope=folders` with **several** selections | A virtual root directory of the selected folder/space roots. |
| `wps:<config>:<subpath>` / `--remote-path <subpath>` | Resolves below the root above and mounts that real folder directly (read/write). The first component can be a space/selection label (or raw name); remaining components are folder names, case-insensitive. Missing trailing folders are created on a writable mount; a read-only mount requires the whole subpath to exist. An unknown top-level space, or a subpath that names a file, is an error. |

Examples: `wps:cfg.json:MoeTeam/Docs` mounts the `Docs` folder of the `MoeTeam`
space (creating missing trailing folders unless `--read-only`);
`wps:cfg.json:MoeTeam` mounts the whole space read/write. Duplicate space labels
are made unique (`Team`, `Team (2)`); invalid Windows name characters in a
space label are displayed as `_`.

Authentication is the same as `cloudsync wps`: `options.cookie`, a cookie
environment reference in `credentials.cookie`, or NWAFU username/password/TOTP
credentials. `--state <dir>` (when given) is the session state directory: the
bridge uses `<dir>/wps-session.json` exactly like the sync agent, so pointing
`--state` at an existing WPS sync state directory reuses a rotated session and
avoids extra password/TOTP logins. Without `--state`,
`<mount-state-dir>/wps-state/<first16-blake3-of-config-path>` is used so
different WPS accounts/configs cannot overwrite one another's rotated session.
Credentials and the state file are never
written to the mount record or logs.

Remote reads use the WPS signed-URL range API (`read_range_with_size`) in
<= 4 MiB pieces; ordinary files are never downloaded whole for a range request.
Writes are streamed to a local temp file by the bridge and then uploaded with
`WpsClient::upload_file` (new object, or an update carrying the current
`fver`/`fsize`/`fsha`; the SDK re-checks for a version conflict before commit).
`mkdir`, rename, move (including across spaces), overwrite and delete are
supported; `--read-only` rejects every mutation. The bridge keeps a short-lived
(2 s) per-directory `path -> WpsFile` cache. A stale read/upload/rename (404,
conflict, expected-size mismatch) clears the cache, re-lists and retries once;
mutations always re-list the affected folder fresh before deciding.

Directory deletion is recursive but **confirmed**: each child is deleted
explicitly, then fresh listings must show the folder empty before the folder
itself is deleted. Because WPS folder deletes are asynchronous in practice, the
bridge re-lists and retries a few times; a folder that keeps containing items
is refused rather than removed with unconfirmed children. Rename over an
existing remote file removes the destination first and then moves the source
(not atomic; an error names the removed destination); a directory can replace
only an empty directory, and moving a folder into itself is refused.

Restic repositories are snapshots, not file trees, and are not mountable with
this command (the existing `cloudsync restic ... mount` command continues to
project repository snapshots unchanged). Mount a local synced folder with
`local:<dir>` instead.

### Backends and what is exposed

| Storage config backend | Mounted root | How | Auto profile |
| --- | --- | --- | --- |
| `local` via `--storage` | `<options.root>/files[/subpath]` | in-helper local backend | `local` |
| `local:<dir>` workspace | that directory | in-helper local backend | `local` |
| `wps` via `--storage` + `--root` | `<root>[/subpath]` local synced workspace | in-helper local backend | `local` |
| `wps` via `--storage` (no `--root`) | accessible spaces (virtual root) / selected folder(s) / subpath | loopback WPS bridge → `WpsClient` | `cloud` |
| `s3`, `webdav`, `ftp`, `ftps`, `sftp` via `--storage` | `files/[/subpath]` in the store | loopback HTTP bridge → `remote_store::Store` | `cloud` |

`files/` is the logical file tree used by CloudSync direct storage
(`cloudsync direct` uploads files under `files/`). Mounting with `--storage`
never exposes `.cloudsync-direct/` indexes. For a local direct-storage config
the `<root>/files` directory is created when missing on a writable mount; a
read-only mount requires it to exist.

## Options (rclone-style)

| Flag | Default | Meaning |
| --- | --- | --- |
| `--vfs-cache-mode MODE` | `auto` | `auto`, `off`, `minimal`, `writes` or `full`. `auto` chooses from the backend profile. `off` is rejected for non-range backends. |
| `--vfs-cache-max-size SIZE` | auto (`local`: unlimited; `cloud`: 10Gi) | Maximum disk cache size; `0`/`off` = unlimited. Bounded LRU eviction. |
| `--vfs-cache-max-age DURATION` | auto (`cloud`: 24h) | Cache retention; `0`/`off` = never expire. |
| `--vfs-cache-dir DIR` (alias `--cache-dir`) | `%LOCALAPPDATA%\CloudSync\mount-cache\<id>` | Disk cache and staged-upload directory. |
| `--vfs-read-ahead SIZE` | auto (`cloud`: 16Mi) | Extra prefetch per request; `0` disables. |
| `--vfs-read-chunk-size SIZE` | auto (`cloud`: 4Mi) | Initial/read block size; must be > 0 if set explicitly. |
| `--vfs-read-chunk-size-limit SIZE` | auto (`cloud`: 64Mi) | Upper bound for chunk growth; `0` = unlimited. Must be 0 or ≥ chunk size. |
| `--buffer-size SIZE` | auto (`cloud`: 1Mi) | Per-stream in-memory buffer; `0` disables. |
| `--dir-cache-time DURATION` | auto (`cloud`: 1m) | Directory listing TTL; `0` disables. |
| `--attr-timeout DURATION` | auto (`cloud`: 1s) | File attribute TTL; `0` disables. |
| `--volname NAME` | `CloudSync` | Volume label / filesystem name (31 UTF-16 units kept). |
| `--read-only` | off | Force read-only mount (backend may also force it). |
| `--network-mode[=BOOL]` | `true` | `true` = Windows network drive (`DriveType=4`); `false` = local disk (`DriveType=3`). `--network-mode`, `--network-mode=true` and `--network-mode=false` are all accepted. |
| `--dry-run` | off | Resolve everything and print effective tuning; mounts nothing. |
| `--background` (alias `--daemon`) | off | Detach and return after ready; one JSON result. |
| `--json` | off | Machine-readable output. |
| `--debug` | off | WinFsp debug logging in the helper log. |

Sizes accept `B`, `K`/`Ki`/`KB`/`KiB`, `M`/`Mi`, `G`/`Gi`, `T`/`Ti`, `P`/`Pi`
(single-letter and IEC suffixes are 1024-based like rclone), decimals, and
`off`/`0`. Durations accept Go-style `ms`, `s`, `m`, `h` plus `d` and `w`,
compound forms such as `1h30m`, and `off`/`0`.

### Auto-tuning

Automatic values are identical to OpenList's proven profiles:

| Profile | Selected when | Cache mode | Cache max / age | Chunk / limit | Read-ahead / buffer | Dir TTL / attr TTL |
| --- | --- | --- | --- | --- | --- | --- |
| `local` | local folder/local direct/WPS local workspace | `off` | unlimited / never | 256Ki / unlimited | 0 / 256Ki | 1s / 1s |
| `cloud` | direct remote with range reads (S3, WebDAV, SFTP, FTP/FTPS) | `full` | 10Gi / 24h | 4Mi / 64Mi | 16Mi / 1Mi | 1m / 1s |
| `streaming` | backend without range reads (future / non-local) | `full` | 20Gi / 24h | 8Mi / 256Mi | 32Mi / 1Mi | 5m / 1s |
| `generic` | range backend flagged proxy/no-cache (future) | `full` | 20Gi / 24h | 8Mi / 256Mi | 32Mi / 1Mi | 5m / 1s |

Every automatic value can be overridden explicitly. An explicit flag always
wins, including explicit zero (`--vfs-read-ahead 0`, `--dir-cache-time 0`,
`--vfs-cache-max-size 0`, `--attr-timeout 0`). A concrete `--vfs-cache-mode`
wins over the profile. `--dry-run --json` reports `profile` and the full
`effective` values so the GUI can preview them. Invalid combinations (negative
or unparsable values, explicit chunk size 0, limit < chunk size, empty cache
dir with caching enabled, `off` on a non-range backend) are rejected before any
mount is attempted.

`--read-only` and the backend's read-only state set `read_only`; the VFS
enforces it (writes return permission denied) and WinFsp marks files read-only.

## Cache and read/write semantics

The value passed to WinFsp is a resolved `Effective` option set; the helper
runs the same portable VFS as OpenList:

* `auto`/`off`: no disk range cache. Local backends read directly in small
  chunks. Writes are staged in memory or the cache directory, uploaded on close,
  and atomically published so a failed write does not truncate the old file.
* `minimal`: only files opened for writing are staged/cached.
* `writes`: files opened for writing are cached; read-only files bypass cache.
* `full`: reads use a sparse, bounded block cache under `--vfs-cache-dir`: blocks
  are fetched with singleflight, validated before use, atomically written,
  pinned while read, evicted by LRU/size and expired by age; read-ahead is
  bounded; failures/short reads are never cached. Writes are staged in the
  cache directory and published on close.
* Writes through Windows are staged, so write-heavy workloads need free space
  in the cache directory (`--vfs-cache-max-size` bounds the range cache; staging
  files for currently open writers are tracked separately).
* Staging lives in `<cache-dir>/cloudsync-vfs-writes/<sha256>.tmp`. A failed
  upload **never deletes the only copy**: the staging file and write session are
  retained, the close reports an error naming the staging path and
  `recovery.json`, and a retry happens when the file is reopened or at unmount
  (`VFS.Close` retries every retained session). `recovery.json` in that
  directory lists each retained `rel`, `staging` path, `error` and `updated_at`.
  Staging and its manifest entry are removed only after an upload succeeds.
  Reopening a retained path continues from the retained bytes. If unmount is
  the last retry and still fails, the unmount error includes the recovery path
  and the staging data stays on disk for manual recovery (for example copy the
  `.tmp` file to its destination, or mount again and copy it back).
* Renaming a file/directory with an open write session remaps the session (and
  recovery record) to the new path, so closing the handle uploads to the new
  name instead of resurrecting the old one.
* One mount is one writer; do not run two CloudSync mounts or a sync agent
  writing the same local folder concurrently unless that is intended (local
  folder mounts reflect direct filesystem changes immediately).
* On unmount the helper commits pending write sessions where possible, closes
  the VFS (which shuts down the range cache and removes its cache subdirectory)
  and releases the mount point.

Remote direct backends (S3/WebDAV/SFTP/FTP/FTPS) are exposed through a
loopback-only bridge to `remote_store::Store`. The bridge validates the token on
every request and maps rel paths under `files/`. **All store calls run on
Tokio's blocking pool** (`spawn_blocking`), because S3/WebDAV/FTP/FTPS stores
own a Tokio runtime and call `runtime.block_on()` internally; no store mutex is
held across an `.await`. Reads larger than `Store`'s 128 MiB per-call limit are
served in 64 MiB pieces. Writes stream the HTTP body to a temp file and use
`Store::publish` (staging + atomic publication where the backend supports it).
Rename streams source files in 8 MiB pieces into a local temp file and publishes
only after a complete read: an existing destination file is preserved until
that publish succeeds. Replacing an existing directory first stages the whole
source tree into a sibling `.cloudsync-rename-<uuid>` directory (target remains
intact during the read), then swaps and cleans up; the staged directory is kept
and named in the error if the swap fails. Directory moves remain copy+delete
(not atomic) and case-only renames are best-effort. Remote mtimes are parsed
from storage metadata when available.

Direct WPS mounts use a second loopback bridge (`wps_bridge.rs`) serving the
same `/vfs/*` protocol with a random per-mount token; the Go helper runs its
ordinary `bridge` backend unchanged. Every `WpsClient` call (synchronous,
blocking HTTP) executes on Tokio's blocking pool via `spawn_blocking`; no
`WpsClient` call runs on an async worker thread. The helper addresses the root
as `.`; both bridges accept `.` as the root path (this also fixes root listing
for the pre-existing direct-storage bridge, which previously rejected `.`).
Reads above 4 MiB are looped in 4 MiB `read_range_with_size` calls; upload
bodies are streamed to a private temp file and removed after the upload
attempt. Transparent compression/encryption configured on the WPS config is
honoured by the SDK: listings expose the logical (plaintext) size (the bridge
decodes an object's size when needed, cached per `id`/`fver`/`size`) and range
reads decode the whole object, as `WpsClient` does for transformed files.

## JSON contracts

All JSON is one line on stdout; diagnostics/logs go to stderr or the per-mount
helper log. Exit codes: `0` success; `1` failure (JSON error object still
printed on stdout when `--json` is used); `2` clap usage error.

### `mount --dry-run --json`

```json
{"version":1,"dry_run":true,"ok":true,"mount_point":"R:","remote":"local:D:\\Docs",
 "backend":"local","profile":"local","network_mode":true,"drive_type":4,
 "effective":{"profile":"local","cache_mode":"off","cache_dir":"","cache_max_size":0,
   "cache_max_age_ms":0,"read_ahead":0,"read_chunk_size":262144,
   "read_chunk_size_limit":0,"buffer_size":262144,"dir_cache_time_ms":1000,
   "attr_timeout_ms":1000,"read_only":false,"network_mode":true,"volname":"CloudSync"},
 "capabilities":{"driver":"local","label":"CloudSync local workspace","local":true,"range_reads":true,"read_only":false}}
```

### `mount --background --json`

```json
{"version":1,"ok":true,"mount":{"mountpoint":"R:","remote":"local:D:\\Docs",
  "backend":"local","driver":"local","state":"mounted","pid":16596,
  "network_mode":true,"drive_type":4,"volname":"CloudSync","read_only":false,
  "profile":"local","cache_mode":"off","cache_dir":"","cache_max_size":"unlimited",
  "cache_max_age":"never","read_ahead":"disabled","read_chunk_size":"256Ki",
  "dir_cache_time":"1s","attr_timeout":"1s","started_at":1797911656,
  "error":null,"control_port":63849,"control_token":"…","daemon_pid":24320,
  "effective":{…},"root":"D:\\Docs"}}
```

On failure: `{"version":1,"ok":false,"mountpoint":"R:","error":"…"}` (exit 1).
The parent returns as soon as the drive is mounted. With `--json` in
foreground mode the command prints the ready object on start and
`{"version":1,"ok":true,"event":"unmounted","mountpoint":"R:"}` after a clean
unmount (a JSON-lines stream; use `--background` for a single JSON document).

### `mount-status --json`

Always exit 0 when the query itself succeeds, even with no mounts. It reflects
live system state: process alive + authenticated helper health + mount point
reachable ⇒ `state:"mounted"`; alive but not reachable ⇒ `state:"starting"`;
dead/missing helper records go to `stale` (not `mounts`).

```json
{"version":1,"mounts":[{"mountpoint":"R:","remote":"local:D:\\Docs","backend":"local","driver":"local","state":"mounted","pid":16596,"network_mode":true,"drive_type":4,"volname":"CloudSync","read_only":false,"profile":"local","cache_mode":"off","cache_dir":"","cache_max_size":"unlimited","cache_max_age":"never","read_ahead":"disabled","read_chunk_size":"256Ki","dir_cache_time":"1s","attr_timeout":"1s","started_at":1797911656,"error":null,"control_port":63849,"control_token":"…","daemon_pid":24320,"effective":{…},"root":"D:\\Docs"}],"stale":[],"updated_at":1797911657}
```

`mountpoint` is normalized: drive letters are upper-case `X:`; directory mount
points are absolute. `drive_type` is the live Win32 value (4 network, 3 fixed
local) when available. `mountpoint` + `pid` identify a mount; `control_token` is
a random per-mount loopback token, not a storage credential.

### `unmount <mountpoint> --json`

`{"version":1,"ok":true,"mounted":false,"mountpoint":"R:","event":"unmounted","via":"helper"}`
(`via` may be `helper`, `already-gone`, or `already-unmounted`). Unmounting
something that is not recorded and not present is an idempotent success with
`"mounted":false`. Errors print `{"version":1,"ok":false,"mountpoint":"R:","error":"…"}`
and exit 1. A dead helper whose drive mapping is still present gets a `net use
X: /delete /y` recovery attempt; if the mount point remains, the error names
the pid and what to do.

### `storage-usage --json` (alias: `capacity`)

Accepts `--storage <config.json>` and/or `--root <dir>` (`--root` alone is
valid and returns local volume quota + workspace size; `--state` is accepted but
not required). Exit 0 for `ok`, `unknown` and `unsupported`; exit 1 for
`state:"error"` (bad/missing configuration; JSON is still printed).

```json
{"version":1,"state":"ok","backend":"local","source":"local-volume",
 "total_bytes":274861109248,"used_bytes":165836124160,"free_bytes":109024985088,
 "percent_used":60.33,"workspace_bytes":136,
 "detail":"Local volume containing D:\\Docs","error":null,"collected_at":1797911676}
```

* Local volume (`--root` alone, or `--storage` with backend `local` /
  `--root` workspace sizing): real `GetDiskFreeSpaceEx`-equivalent totals from
  `fs2`; `used = total - free`; `percent_used` rounded to 2 decimals;
  `workspace_bytes` is a bounded walk (≤200k entries / 4 s, symlinks not
  followed) or `null` if too expensive/unavailable.
* WPS (`backend:"wps"`): provider quota via the authenticated WPS session
  (`https://plussvr.wps.cn/spaces/v2/user/spaces/usage/companies/{companyid}`,
  fallback `/spaces/v1/companies/{id}/space`), parsed as `quota`/`usage` or
  `total`/`usage`. `source:"provider-quota"`, `state:"ok"` when available;
  otherwise `state:"unknown"` with nulls and a detailed `detail` (never
  synthesized).
* S3/WebDAV/SFTP/FTP/FTPS: no standard quota → `state:"unknown"`,
  `source:"none"`, `total_bytes/used_bytes/free_bytes/percent_used:null` (no
  fake bar); `workspace_bytes` from `--root` if given.

## State files

`%LOCALAPPDATA%\CloudSync\mounts` (override with `CLOUDSYNC_MOUNT_STATE_DIR`):

* `<mount-id>.json` — per-mount record (`mount-id` = first 16 hex chars of
  SHA-256 of the lower-cased normalized mount point).
* `state.json` — same shape as `mount-status --json`: `{"version":1,"mounts":[…],"stale":[…],"updated_at":<unix>}`.
  Written on mount ready/error, unmount and refreshed by `mount-status`.
  Shell extensions can read this file directly for menu enablement.
* `<mount-id>.ready` (transient background handshake), `<mount-id>.helper-ready`,
  `<mount-id>.log`, `<mount-id>.daemon.log` (diagnostics; never contain storage
  credentials).

Default cache base: `%LOCALAPPDATA%\CloudSync\mount-cache\<mount-id>` (if the
state dir is overridden, `<state-dir>/cache/<mount-id>`). The cache subdirectory
is removed when the mount closes.

## Architecture & source layout

| Path | Purpose |
| --- | --- |
| `src/vfs_mount/` | Rust: CLI args, option parsing/auto-tune (`options.rs`), state/status/unmount (`status.rs`), helper spawn/supervision (`helper.rs`), storage-usage/WPS quota (`capacity.rs`), loopback direct-storage bridge (`bridge.rs`), loopback direct-WPS bridge (`wps_bridge.rs` + `wps_bridge_tests.rs`), orchestration (`mod.rs`). |
| `mount-helper/` | Go module: WinFsp host. `contract.go`, `options.go`, `cache.go`, `vfs.go`, `service.go`, `winfs_windows.go`, `winfs_other.go` adapted from OpenList (`internal/mount`); `local_backend.go`, `bridge_backend.go`, `main.go`, `cmd/cloudsync-mount-helper/`, `singleflight/`. |
| `mount-helper/cloudsync-mount-helper.exe` | Prebuilt Windows x64 helper (Go, pure Go WinFsp FFI, `CGO_ENABLED=0`-compatible). Rebuild: `cd mount-helper && go build -o cloudsync-mount-helper.exe ./cmd/cloudsync-mount-helper`. |
| `docs/winfsp-mount.md` | This contract. |

Linux/macOS: the Go helper still builds (`winfs_other.go`); `cloudsync mount`
returns "WinFsp mounts are only supported on Windows"; status/unmount/capacity
still operate on the registry.

The Rust `main` runs on a dedicated 32 MiB-stack thread because clap's generated
command tree for the full CloudSync CLI can exceed the 1 MiB Windows main-thread
stack in debug builds (this was observed as a stack overflow on `--version`
after adding the mount flags; the old release binary was unaffected).

### Packaging note

`cloudsync-mount-helper.exe` is currently not copied by the installer script
(`windows/installer/build.ps1` is outside this module's ownership). It must be
placed beside `cloudsync.exe` in the installed directory (and next to
`target/release/cloudsync.exe` for release testing), or the CLI will not find
it. Source binary: `mount-helper/cloudsync-mount-helper.exe`. The CLI searches
`CLOUDSYNC_MOUNT_HELPER`, the executable directory, sibling `mount-helper/`
directories, and `PATH`.

## Testing & verification

* Go: `cd mount-helper && go test ./...` — adapted OpenList tests for option
  resolution, range cache and VFS pass alongside the new local backend; helper
  builds with Go 1.27.5 (`go-winfsp v1.0.6`).
* Rust: `cargo test --lib vfs_mount` — size/duration parsing, cache-mode
  validation, cloud/local/streaming auto profiles, explicit overrides (including
  zero), network-mode default, remote-path validation, status normalization,
  liveness/stale reconciliation, local/WPS-quota JSON parsing, bridge mtime
  parsing, embedded-subpath/registry traversal rejection, i64-edge clamping,
  clap flag forms, streaming rename >128 MiB, directory rename staging, direct
  WPS resolution (`--root` local vs no-`--root` remote/subpath/scope/read-only),
  and 15 WPS bridge tests (root models, case-insensitive paths, bounded range
  loops, cache refresh on stale read/upload/rename, write/overwrite conflict,
  mkdir, confirmed recursive delete, rename/move/collision/cross-space,
  read-only enforcement, token auth, HTTP protocol contract).
  Latest run: **38 passed, 0 failed** (`vfs_mount`).
* Opt-in live WPS checks (`tests/wps_remote_live.rs`, `WPS365_LIVE_COOKIE_FILE`):
  `cargo test --test wps_remote_live -- --nocapture`; the bridge HTTP RW probe
  runs only with `WPS365_LIVE_BRIDGE_RW=1` and uses a uniquely named scratch
  folder in `MoeTeam`.
* Live direct WPS mount (saved cookie in an env-referenced config, isolated
  `CLOUDSYNC_MOUNT_STATE_DIR`/`--state`, `target/debug/cloudsync.exe`):
  * `mount --storage wps.json R: --read-only --background --json` → `ok:true`,
    `backend:"wps"`, `driver:"wps-remote"`, `profile:"cloud"`,
    `cache_mode:"full"`, `network_mode:true`, `read_only:true`; `R:\` was a
    network volume listing 4 real spaces (`数据集`, `我的企业文档`, `自动备份`,
    `MoeTeam`) and their real files/sizes.
  * A 4,510,618-byte PDF under `MoeTeam` was read through `R:` byte-exact in
    ~1 s (multi-range >4 MiB; `%PDF-1.7`, SHA-256
    `15D6CC4CDB90C3FA06663A65B9EAE0BAD5ACA3D0DB102E31371C93FD85828504`);
    `Set-Content` on the read-only mount was denied.
  * `unmount R: --json` → `ok:true`, `via:"helper"`; `R:\` gone; `mount-status`
    empty; no `cloudsync`/helper processes left.
  * Live write smoke on a writable `scope=folders` mount of `MoeTeam`:
    mkdir, create file, read back, overwrite with 558-byte content, rename,
    move into a subfolder and read back all succeeded (the scratch folder was
    then deleted directly through the SDK; mounted folder deletion is covered
    by the limitation below).
  * Bridge-level live HTTP probe (`WPS365_LIVE_BRIDGE_RW=1`): mkdir → write →
    range read → rename → remove file → remove folder → stat 404 all passed.
    Direct SDK live range check (`WPS365_LIVE_RANGE_NAME=<4.5MB pdf>`) passed;
    a `.ckt` file is not downloadable (`ErrNotSupportCkt`, HTTP 403) and a
    `.pof` file's download body differed from its listed size (see limitations).
  * `mount --storage wps.json R: --dry-run --json` reports `backend:"wps"`,
    `profile:"cloud"`, `driver:"wps-remote"`, network mode and full effective
    options without contacting WPS.
* Go: new tests cover failed-upload staging retention + close/unmount retry +
  recovery manifest + reopen continuation, write-session remap across rename,
  multi-mount `state.json` preservation and stale classification (hex mount
  IDs), and `msDuration` int64 clamping. `go test ./...` passes.
* Real WinFsp E2E (Windows, WinFsp 2.x installed; `target/debug/cloudsync.exe`,
  helper beside it):
  * `mount local:<temp dir> R: --background --json` → `ok:true`, `DriveType=4`,
    `ProviderName=\\CloudSync\CloudSync-R`, `VolumeName=CloudSync`.
  * Directory list/read, file write through the drive (visible in the backing
    directory), mkdir, rename, delete all succeeded.
  * `mount-status --json` reported the mount as `mounted`; `state.json` matched.
  * `unmount R: --json` → `ok:true`, `via:"helper"`; status empty; `R:\` gone;
    helper/daemon exited; `state.json` cleaned.
  * `--network-mode=false` on `S:` → `DriveType=3`, local disk; content
    readable; unmounted cleanly.
  * `--storage <local direct config>` on `T:` → `backend:"direct"`, mounted
    `<root>/files` as a network drive (4), content read; unmounted cleanly.
  * `storage-usage --root <dir> --json` → `state:"ok"`, real volume
    total/used/free; `--storage <s3 config> --root <dir> --json` → `unknown`
    with null quota and `workspace_bytes`.
  * Foreground helper mount/unmount smoke also passed (network drive on `R:`,
    control-endpoint unmount, state cleanup).
  * Multi-mount: `R:` and `S:` mounted together; after `unmount R:` the helper's
    rewritten `state.json` still listed `S:` as mounted and `S:\s.txt` remained
    readable; after `unmount S:` both state entries were gone and both drives
    were released.
  * Extreme flags: `--vfs-cache-max-size 999999999999999999999999P
    --vfs-cache-max-age 999999999999999999w --dry-run --json` resolves to
    `cache_max_size=9223372036854775807`, `cache_max_age_ms=9223372036854`
    (inside Go int64 / `time.Duration` range).

### Live direct-storage mount tests (WebDAV / FTP / SFTP / S3 / FTPS)

Opt-in harness: `tests/remote_bridge_live.py` (requires
`CLOUDSYNC_LIVE_REMOTE_MOUNT=1`). It starts real loopback servers with fresh
temporary roots and random ports, writes disposable configs outside the repo,
mounts through WinFsp, exercises the drive, and always tears servers, mounts
and temporary directories down. Requirements: Python with `wsgidav`, `cheroot`,
`pyftpdlib`, `paramiko`, `moto[server]`, `boto3`; `rclone` (SFTP server);
`ssh-keygen`; a free drive letter and WinFsp. (`G:`/`H:` can be CD-ROM drives
on this host, which WinFsp refuses to shadow — pass `--drive R:` and another
free letter for parallel runs.)

```
set CLOUDSYNC_LIVE_REMOTE_MOUNT=1
python tests\remote_bridge_live.py --exe target\debug\cloudsync.exe ^
    --drive R: --json-out live.json
```

The default backend list is `webdav,ftp,sftp,s3,ftps` (pass `--backends` for
a subset). Set `CLOUDSYNC_LIVE_DEBUG_FTP=1` to capture pyftpdlib's DEBUG
server log (commands, TLS handshakes and DTP events) when investigating FTPS.

The harness writes each config and reads the server directly to confirm what
was actually stored. Every backend runs two layers:

* **Bridge HTTP protocol** — the CLI writes the ephemeral bridge endpoint and
  token to the file named by `CLOUDSYNC_MOUNT_BRIDGE_INFO` (opt-in diagnostics
  hook; never logged, absent from normal runs). The harness then checks
  missing-token 401, root stat/list, 300 KiB binary write, stat size, range
  read (middle and past-EOF), full read, conflict 409 without `overwrite`,
  overwrite, mkdir + stat of an empty directory, read-of-directory 400,
  nested write, root/dir listings, file rename, directory rename, recursive
  directory remove, file remove, `..` traversal 400, close, and empty root at
  the end.
* **WinFsp drive** — real drive-letter operations through the Go helper:
  empty root, mkdir, write, stat, read-back, overwrite, a 4,206,649-byte write
  + whole-file SHA-256 + mid/tail seek reads, VFS `full` cache population
  (3 files / 4,206,725 bytes) and invalidation after overwrite, root write,
  nested mkdir, file rename, cross-directory move, directory rename, directory
  move, file delete, empty-dir delete, tree delete, final server-side tree
  check, `mount-status`, `unmount --json`, drive disappearance and empty
  status.

Results with `target/debug/cloudsync.exe` built from the fixes below
(2026-12-23, default backend list, 50 checks per backend; each run's full
check list is in its `--json-out`):

| Backend | Local real server | Result |
| --- | --- | --- |
| WebDAV | `wsgidav` + `cheroot`, temp root, basic auth | PASS — 26.0s, 23 bridge + 27 mount/drive checks |
| FTP | `pyftpdlib` 1.5.10, temp root, passive ports 50000–50999 | PASS — 5.1s, 23 bridge + 27 mount/drive checks |
| SFTP | `rclone serve sftp` 1.72.1 with generated RSA host key + `known_hosts` | PASS — 4.2s, 23 bridge + 27 mount/drive checks |
| S3 | `moto_server` 5.2.7 (`enable_virtual_host_style=false`, bucket + `/s3-root` prefix, multipart 5 MiB) | PASS — 16.7s, 23 bridge + 27 mount/drive checks |
| FTPS | `pyftpdlib` 1.5.10 TLS, temp CA trusted in the machine Root store for the run | PASS — 6.7s, 23 bridge + 27 mount/drive checks |

FTPS: the harness builds a throwaway CA + loopback certificate with
`cryptography` (no OpenSSL binary needed), imports the CA into the Windows
machine Root store when elevated (removed again by a cleanup hook) and runs
`TLS_FTPHandler` with `tls_control_required`/`tls_data_required`. It passes the
same direct bridge protocol and WinFsp drive checks as the other backends,
including overwrite, 4.2 MiB whole-file SHA-256, mid/tail range reads, rename,
directory move and tree delete. FTPS passed three consecutive runs — 9.9s,
7.6s and 6.7s (the last via the default backend list shown above; an earlier
explicit `--backends webdav,ftp,sftp,s3,ftps` run also passed 5/5). Cleanup
verified: no `CloudSync Live FTPS` CA is left in either Root store.

FTPS overwrite timeout — diagnosis and fix:

* **Symptom.** The first upload/read succeeded, but the first overwrite hung
  for the harness's 40s HTTP timeout. With pyftpdlib INFO logs the last lines
  were two `MKD …files` → `550 File exists.`; no `APPE`, `RNFR`/`RNTO` at the
  destination or bridge error was recorded.
* **Diagnosis.** Enabling `CLOUDSYNC_LIVE_DEBUG_FTP=1` showed the upload data
  channel (`APPE` via OpenDAL's FTP writer, rustls TLS 1.3) completing its TLS
  handshake and then immediately aborting with zero payload bytes
  (`WSAECONNABORTED`, `recv()`), after which pyftpdlib's single-threaded async
  loop spun forever in `_do_ssl_shutdown()` (`err: Error([])`), starving the
  control connection. A first attempt at routing uploads through our own
  suppaftp/native-tls `STOR` session hit the same wall with TLS 1.3
  (`WSAECONNRESET` after 90,112 of 307,217 bytes). This matches the known
  OpenSSL/pyftpdlib TLS 1.3 *upload* problem (proftpd#959, pyftpdlib#602):
  the server writes post-handshake session tickets on the upload data
  channel, where the client is only supposed to send, and the transfer
  collapses; TLS 1.2 uploads are unaffected.
* **Fix.** (1) `Store::publish` for FTP/FTPS no longer uses OpenDAL's writer
  (which issues `APPE` on a root-level temporary object and opens a fresh
  rustls data channel); it uploads with a native-tls `STOR` on the same
  serialized suppaftp session that already handles reads and the
  backup-preserving rename. A failed attempt drops the possibly desynchronized
  control connection and retries once with a fresh session (safe because
  `STOR` truncates the unique staging object, which is not renamed into place
  until the upload succeeds). (2) For `ftps://` only, that suppaftp session
  negotiates **TLS 1.2 maximum** (`max_protocol_version(Tlsv12)`), avoiding
  the TLS 1.3 upload reset. OpenDAL's separate rustls connection is still
  used for control operations (`stat`, `list`, `mkdir`, `delete`) and may
  negotiate TLS 1.3; only the upload/read/rename session is pinned to TLS
  1.2.

Live-run bug fixes:

1. **FTP overwrite on Windows-hosted FTP servers.** `pyftpdlib` implements
   `RNTO` with `os.rename`, which refuses an existing destination with
   `550 File exists.`; `Store::publish` stages an object and renames it over the
   destination, so every overwrite failed (and the bridge retained staging).
   `Ftp::rename` now verifies this is a destination-exists error (not a missing
   source), renames the destination to a sibling `.cloudsync-old-<id>` backup,
   then retries the rename. On failure it restores the backup; if restoration
   itself fails the error names the backup path. Only on success is the backup
   removed. Staging is retained when publish fails, so both versions survive a
   failed overwrite. This is still non-atomic (two renames), but no longer
   deletes the old destination before proving the replacement can land.
2. **S3 virtual directories were unmountable.** S3 has no directory inodes and
   OpenDAL's S3 `create_dir` is `Unsupported`, so `Store::stat("files")` and
   `stat("files/<dir>")` returned 404 for common prefixes. The mounted root
   never became accessible and directory entries were skipped/404. Fixes:
   `Store::mkdir` writes an empty `dir/` marker object on S3; new
   `Store::stat_dir_or_file` recognizes a marker, non-empty prefix, or a
   directory common-prefix in the parent listing; the bridge stat/list/read/
   mkdir/remove/rename paths use it; `list_typed` ignores the directory's own
   marker. The bridge protocol checks above cover empty-dir stat, directory
   listing, directory rename and recursive delete on S3.
3. **FTPS overwrite timeout.** See "FTPS overwrite timeout — diagnosis and
   fix" above: FTP/FTPS uploads now use suppaftp `STOR` on our serialized
   session and the FTPS session is pinned to TLS 1.2 to avoid the
   OpenSSL/pyftpdlib TLS 1.3 upload-channel reset. FTPS is included in the
   default live-backend list.

### Review hardening (post-review fixes)

1. Bridge handlers no longer call `Store` on Tokio worker threads: stat/list/
   read/write existence/publish/mkdir/delete/rename all go through
   `spawn_blocking` with the store mutex held only inside the blocking closure.
2. Failed uploads retain staging + session; manifest + errors name the recovery
   path; only successful uploads delete staging; close is retryable by reopen
   and unmount retries all retained sessions and reports remaining failures.
3. Go `rebuildStateFile` now matches mount record IDs with
   `^[0-9a-f]{16}\.json$` (no hyphen), classifies dead PIDs as `stale`, and
   preserves other live mounts; covered by a multi-record unit test and a
   two-mount WinFsp E2E.
4. Bridge rename/copy streams in chunks (no `read_all` 128 MiB ceiling), stages
   before replacing an existing directory, and does not delete an existing file
   destination before the new object is published. Bridge reads loop in 64 MiB
   chunks for requests above the store's single-read limit.
5. Embedded `storage:<cfg>:<sub>` / registry `path` segments are validated
   (`..`, empty, `:`, NUL rejected) and local/WPS/registry targets are
   canonicalized and checked to stay under the mount root.
6. Sizes clamp to `i64::MAX`; durations clamp to `floor(i64::MAX/1e6)` ms so the
   Go helper's `int64` and `time.Duration` arithmetic cannot overflow; the
   helper clamps again in `msDuration` as defense in depth.
7. Rename with an open write session remaps the session/recovery path to the
   new name.

## Known limitations

* **WPS remote tree mount**: implemented for Windows drives through the
  loopback WPS bridge (see "Direct remote WPS mounts"). Known provider/scope
  limits:
  * In the default `scope=drive` layout the root is a virtual list of spaces;
    items directly in that root cannot be created/renamed/deleted (and nothing
    can be moved into it). Mount a space/folder subpath or use `scope=folders`
    for a real read/write root.
  * WPS batch folder deletion is asynchronous. The bridge retries/confirms
    emptiness and only then deletes the folder, but a just-deleted folder may
    remain visible in listings for a short time. After mapping Windows
    `ERROR_DIR_NOT_EMPTY` correctly in the helper, `cmd.exe` deletion works:
    `rd /s /q <drive>:\dir` recursively removes files and folders, and a
    non-recursive `rmdir <drive>:\nonempty` now returns the proper
    "directory is not empty" (exit 145) so shells can enumerate and retry.
    PowerShell `Remove-Item <file>` still reports **Access denied** through
    local and WPS WinFsp mounts (even though `del`/`rd` work); use `cmd /c del`
    or `cmd /c rd /s /q`, or Explorer, for removal. The bridge's own `remove`
    (including recursive directory delete) also passes the live HTTP probe.
  * WPS does not make every file type downloadable with range reads:
    unsupported types (for example `.ckt` → `ErrNotSupportCkt`, HTTP 403) map
    to Access denied, and some types (for example `.pof`) return a 200
    converted body whose length differs from the listed metadata size; the SDK
    refuses that size mismatch (the live `.pof` probe failed this way while a
    4.5 MB `.pdf` ranged correctly). Files from a different provider-side
    conversion may therefore be readable only through WPS itself.
  * WPS allows duplicate names in one folder; the mount exposes the first
    deterministic entry (case-insensitive name order, then id). Directory
    names invalid for Windows are shown with `_` for virtual space labels.
  * Transparent compression/encryption (`transform_*`) works through the SDK
    but has no seekable range: listing an object may download/decode it to
    learn its logical size, and each range read decodes the whole object.
  * Rename over an existing remote file deletes the destination before moving
    the source (not atomic); a directory replaces only an empty directory;
    moving a folder into itself is refused. If a rename target was replaced
    and the move then fails, the error says the destination was removed.
  * WPS provider quota is read live for `storage-usage`; when the cookie is
    unavailable it reports `state:"unknown"` with details (quota parsing is
    unit-tested against `{quota,usage}` and `{total,usage}`).
  * `--root` WPS mounts remain local-only (no network); `--state` is used as
    the WPS session directory only for direct WPS mounts; existing local
    workspace mounts ignore it.
* **Remote direct-storage mounts** (S3, WebDAV, SFTP, FTP/FTPS via `--storage`)
  are implemented through the loopback bridge. WebDAV, FTP, SFTP, S3 and FTPS
  were exercised end-to-end against real loopback servers with both direct
  bridge HTTP checks and WinFsp drive operations (see the live-test section
  above). Remaining limits: FTPS is live-tested only against loopback
  `pyftpdlib` (the upload/read/rename session negotiates TLS 1.2, which avoids
  the OpenSSL/pyftpdlib TLS 1.3 upload-channel reset; an FTPS server that only
  allows TLS 1.3 would fail for those operations, while the OpenDAL control
  connection may still use TLS 1.3); the live runs used loopback servers and
  disposable credentials, not public cloud endpoints. FTP/FTPS uploads use
  `STOR` on the serialized suppaftp session rather than OpenDAL's `APPE`
  writer; a failed upload leaves its partial `.cloudsync-upload-<id>` staging
  object in the destination folder (the old destination is untouched).
  Bridge rename is streamed copy+delete
  (staged for directory replacement, not atomic); an FTP overwrite that hits a
  server refusing `RNTO` over an existing file uses a backup name and restores
  it if the replacement rename fails (still non-atomic but both versions are
  preserved on failure). S3 directories are represented
  by zero-byte `dir/` marker objects created by `Store::mkdir`; other S3 clients
  can see those keys (listed as `dir/`), and removing the marker of an otherwise
  empty directory makes that empty directory disappear. Object mtimes come
  from backend metadata (0 when the backend reports none).
* **Restic configs** cannot be auto-distinguished from direct configs by the
  storage JSON alone; `--storage` treats a `local` config as direct storage
  (`<root>/files`). Restic repositories are not file trees — mount the local
  workspace with `local:<dir>`, or use the existing `cloudsync restic ...
  mount` snapshot projector.
* **Network mode** requires a drive-letter mount point. Directory mount points
  require `--network-mode=false` and must not exist before mounting (WinFsp
  creates and removes a temporary junction).
* **Case-only renames** over the remote bridge are best-effort; local mode
  delegates to NTFS semantics.
* **Multiple mounts of the same local folder** are allowed by WinFsp but are
  independent writers; keep one writer for predictable results.
* `--background` relies on `CLOUDSYNC_MOUNT_DAEMON_CHILD=1` and clears
  inheritable std handles so callers capturing output do not block until
  unmount; the daemon and helper are detached from the parent's console. Use
  `cloudsync unmount` to stop background mounts.
* If a helper is force-killed, WinFsp may leave the drive mapping until the
  next `unmount` (which tries `net use X: /delete /y` and reports if the mount
  point is still present); `mount-status` lists such records under `stale`.
* A retained staging file from a failed upload is deliberately kept under
  `<cache-dir>/cloudsync-vfs-writes/` (see `recovery.json`); it is not
  auto-deleted on the next mount. Copy/recover it as needed, then remove it.
