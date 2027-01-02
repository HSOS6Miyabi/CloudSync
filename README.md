# CloudSync

Licensed under [MITNC-1.0](LICENSE) (`LicenseRef-MITNC-1.0`). Components with separate license notices retain their stated terms.

Native file synchronization for ordinary filesystem directories.

- Rust server and synchronization agent, with a separate SQLite index.
- HTTP/1.1 and HTTP/2, SSE and WebSocket notifications, and WebDAV access.
- Content-defined BLAKE3 chunks, resumable transfers, bounded parallel data transfers and optional Zstandard compression.
- Incremental filesystem observation, periodic verification, and directory-aware conflict preservation.
- Windows Cloud Filter integration for on-demand files.
- Bidirectional WPS 365 drive synchronization (whole drive or selected team folders) with native Cookie rotation and conflict copies.
- WinFsp virtual-disk mounts (`cloudsync mount` / `unmount`) with rclone-style cache tuning, network-drive default and GUI integration.
- OneDrive-style Cloud drive UI, Explorer shell mount/unmount integration and storage-capacity reporting.
- NWAFU login with TOTP, distributable pure-Rust/Go/Java slider solvers and an offline YOLO11n image-captcha (captchaSwitch=1) recognizer with native ONNX Runtime (CPU/DirectML/CUDA, session unloaded after each one-shot inference).
- WPS native account email/password login (plus auto re-login) through the bundled Node/Playwright helper; WPS's GeeTest v4 slider uses a trained SlotNet candidate verifier with CV fallback.

See the [0.1.3–0.1.4 desktop guide](docs/DESKTOP-RECOVERY-V13-ZH.md) for folder status, compression levels, file history and preview startup. See [directory junctions, hard links & `.strm` / `.strma` symlinks (Chinese)](docs/LINKS-AND-STRM-ZH.md) for linking external folders/files into sync, literal slash-separated `.strm` paths (`/` means sync root, only external HTTP(S) URLs are decoded) and native absolute `.strma` paths outside the root, NTFS `CS.LINK` duplicate protection, recursive remote moves on junction rename, Windows Developer Mode guidance, and Explorer right-click menu support. See the [0.1.2 transfer and recovery guide](docs/TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md) (Chinese) for per-workspace concurrency limits, temporary reductions under load, optional extension mapping and startup checks for older files.

For Windows desktop, see the [transfer settings and backend support matrix](docs/TRANSFER-AND-EXPLORER-V9-ZH.md), [batch decisions in Windows notifications](docs/SYNC-ONE-CLICK-RECOVERY-ZH.md), and [WPS large uploads and shared Explorer progress](docs/WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md) (Chinese). See [build verification](docs/build-verification.md) for dated Windows build records and installer checksums. Match the build directory and checksum before using a package.

See [Serve usage and protocol limits](docs/serve.md) and the [proposed Linux sync-drive Web UI work plan (Chinese)](docs/SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md). The Linux sync-drive management endpoints are planned work.

## Build and run

Install a current stable Rust toolchain. On Windows install the Visual Studio C++ Desktop workload and Windows SDK.

    cargo build --release
    cargo test --all-targets

Set CLOUDSYNC_TOKEN to a strong random secret, then run:

    cloudsync server --desktop-profile projects-server --processor-family cloudsync --enroll-processor-family --root /srv/projects --state /var/lib/cloudsync/projects
    cloudsync client --desktop-profile projects-client --processor-family cloudsync --enroll-processor-family --root /home/user/projects --state /home/user/.local/state/cloudsync/projects --server https://sync.example.com

Use --cloud-files on a supported Windows NTFS volume to enable on-demand placeholders. Use --notify sse, --notify websocket, or --notify poll; --once performs one pass.

WebDAV is available at /dav/ with username cloudsync and the configured token as password. Native synchronization uses /v1/ and does not use WebDAV.

Deploy behind a TLS reverse proxy with HTTP/1.1 upstream, forwarded Upgrade/Connection headers for WebSockets, and buffering disabled for SSE. Keep the state directory outside the workspace, and exclude .cloudsync-work from unrelated backup or synchronization tools. On Linux and macOS CloudSync creates both folders without write permission for group and others. It leaves the permissions of an existing folder unchanged; if others can write to it, finished temporary files stay there, and a message at the start says so.

## Windows desktop

Current x64 builds require AVX2. Windows setup checks CPU support before installing.
It requires Windows 10 build 19041 or later to verify AVX2. ARM64 builds are separate.
For build flags and performance checks see [CPU acceleration](docs/CPU-ACCELERATION-ZH.md).

Use `CloudSync-Setup-<version>-x64.exe` from the Windows installer artifact or a release. Setup installs the desktop application and Rust synchronization agent for the current Windows user, includes the Windows App Runtime 1.8 redistributable, and adds a Start menu shortcut. A desktop shortcut and startup on sign-in are optional. Silent installation: `CloudSync-Setup-<version>-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART`.

Upgrades stop the desktop agent gracefully and retain the workspace, index and settings. Uninstall preserves user files and the index, removes the startup entry and remembered token, and removes the Cloud Filter registration only after all placeholders have been restored to ordinary files. If online-only files remain, use **Account → Keep files locally and disconnect** while connected before retrying uninstall. The equivalent CLI command is `cloudsync detach --root <directory> --server <URL>` with `CLOUDSYNC_TOKEN` set. Without `--server`, detachment only proceeds for locally available files. For WPS Files-On-Demand, the running agent handles `detach.request`; the CLI equivalent is `cloudsync wps-detach --root <directory> --state <state> --storage <config>` (the UI also runs it for a disconnected WPS workspace and during uninstall cleanup).


The native C++/WinRT desktop application uses WinUI 3. Build the Rust agent first, then run:

    cmake -S windows -B windows/build -A x64
    cmake --build windows/build --config Release
    Copy-Item target/release/cloudsync.exe windows/build/Release/

When running directly from the build directory, install the Windows App SDK 1.8 runtime before starting CloudSyncDesktop.exe. To build the offline installer after compiling both binaries, run `pwsh -File windows/installer/build.ps1`. Inno Setup 6.3 or later and the Visual Studio x64 CRT redistributables are used by the packaging script. The installer and its SHA-256 checksum are written to `dist/installer`. Choose the server URL, local folder and separate index directory. The desktop application runs in the Windows notification area. Select its icon to open the activity center, or use the gear menu to open the settings window. The activity center displays recent file operations, current synchronization state, and shortcuts to the local folder and authenticated server file browser. Settings are organized into Sync and backup, Account, Notifications, and About. The UI is available in English and Simplified Chinese (`Display language` on About, persisted as `UiLanguage`, default follows Windows UI language). Pause for 2, 8, or 24 hours, or until manually resumed; the agent remains connected to Cloud Filter during the pause. Closing the settings window keeps synchronization running in the notification area. Remembered access tokens are encrypted using Windows DPAPI.

The repository folder and registered CloudSync provider roots use the CloudSync cloud-arrow logo (`windows/assets/cloudsync.ico`, also embedded/fallback for agent-registered roots) instead of a generic folder icon.

## Unix domain socket upstream

On Linux, macOS and other Unix-like hosts, create a socket directory owned by the service account, with a group accessible to the reverse proxy. The socket path must be outside the synchronized directory.

    cloudsync server --root /srv/projects --state /var/lib/cloudsync/projects \
        --unix-socket /run/cloudsync/projects.sock --socket-mode 0660

If both TCP and Unix listeners are required, also specify --listen. Without either option, the default TCP address is 127.0.0.1:8080. The socket uses mode 0660 by default; its group follows the host's directory and process group configuration. Authentication applies to both listeners. A terminated process removes only its own socket; an abandoned socket owned by the service account can be recovered on restart.

Example nginx configuration (inside the http block):

    map $http_upgrade $connection_upgrade {
        default upgrade;
        '' '';
    }
    upstream cloudsync {
        server unix:/run/cloudsync/projects.sock;
        keepalive 64;
    }
    server {
        listen 443 ssl;
        server_name sync.example.com;
        ssl_certificate /etc/nginx/tls/fullchain.pem;
        ssl_certificate_key /etc/nginx/tls/privkey.pem;
        location / {
            proxy_pass http://cloudsync;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_buffering off;
            proxy_request_buffering off;
            proxy_read_timeout 120s;
            client_max_body_size 0;
        }
    }

For systemd, RuntimeDirectory=cloudsync and RuntimeDirectoryMode=0750 can manage the socket directory. Set the service's Group to an appropriate shared group and grant the nginx workers membership. An empty Connection header for ordinary requests allows upstream keep-alive; WebSocket requests receive the upgrade header.

## Selective synchronization

The client reads UTF-8 `exclusions.txt` from its separate index directory before each pass. Existing local and remote files are retained. Excluded paths do not participate in transfers or deletions. Use one rule per line:

    # Literal workspace-relative paths
    Documents/Private
    path:reports/literal[1]
    # Match names at any directory depth
    glob:node_modules
    glob:*.bak
    # Match workspace-relative paths
    glob:projects/**/cache

The default rules exclude `*.crdownload`, `*.tmp` and `*.temp`. Add `@no-defaults` to disable those defaults. Matching is case-insensitive, directory matches include all descendants, and literal paths accept Windows backslashes. Rules selected through the file exclusion commands are stored separately in `exclusions.manual.txt`. Removing a manual rule does not override a matching custom glob. Removing exclusions reconciles retained versions and preserves conflicts. Directory changes that would affect known excluded descendants are deferred.

In the Windows desktop settings, choose **Sync and backup → Selective synchronization → Edit synchronization exclusions**.

## Workspace safety

The index is bound to the workspace's filesystem identity as well as its configured path. On Windows and Unix, a different directory or an unmounted volume exposing an underlying directory at the same path is rejected on restart. Reconnect the original volume before restarting synchronization. When intentionally migrating to a different filesystem, create a separate index after securing and reviewing existing data on both peers.

## Synchronization performance

The native client uses eight simultaneous chunk transfers by default. Set `--parallelism 1` through `--parallelism 32`, or change the concurrency in the desktop advanced settings. Filesystem notifications restrict ordinary scans to affected paths and subtrees. On local NTFS volumes, the agent and server save a USN journal checkpoint in SQLite and replay affected file IDs and paths after restart. Both query indexed file identities, and the server stages only affected paths and subtrees in SQLite before committing changes. An idle or small incremental observation does not enumerate the complete server index. CloudSync first attempts read-only volume access and can use the Windows nonprivileged USN read control with limited access when ordinary volume access is denied. It checks both query and read capability before accepting a checkpoint. CloudSync never creates or resets the volume journal or requests elevation. Set `CLOUDSYNC_USN_ACCESS=limited` to restrict the agent to limited-access journal reads, or `CLOUDSYNC_USN_ACCESS=off` to use directory notifications and verification alone. Journal rollover, unavailable access, unsupported records and replay limits trigger directory verification. Other filesystems use notification-driven scans and startup verification. Periodic full content verification remains enabled on every platform. Server WebDAV locks prevent native protocol mutations until the corresponding DAV lock is released.

The SQLite content catalog records verified chunk hashes and offsets in existing ordinary files. Uploads and downloads can reuse matching chunks from other indexed files, including copies and moved files. No separate permanent content store is required. Both transfer directions negotiate Zstandard compression when it reduces the payload.

Expired server change logs are first reconciled using a persistent two-level Merkle index. Stable path-hash prefixes identify 256 branches and up to 65,536 leaves; dirty leaves are tracked transactionally. Clients request only differing branches and leaf records, and verify the resulting branch digests before updating the remote cursor. When the difference exceeds the range budget or a peer lacks the range protocol, recovery uses bounded Rateless IBLT difference sketches for large indexes. Every decoded result is verified against the server's BLAKE3 partition summaries. If the sketch budget is exhausted or a snapshot changes, the client uses the partition or complete-snapshot recovery path. The sketch stream uses a compact binary representation over HTTP/1.1 or HTTP/2.


## Server history recovery

Clients save a history checkpoint atomically with each remote journal cursor. Checkpoints form a BLAKE3 chain of committed changes and remain available after the detailed journal expires. A lower sequence, different history epoch, or mismatched checkpoint initiates additive reconciliation of the live server and client trees. The restored server's existing version keeps its path; concurrent local content is uploaded as a conflict copy. Files available only on a client are uploaded, and server-only files are downloaded. Previously acknowledged deletions are reconsidered during recovery because the common history is no longer valid.

If only the server files were restored while the original index remained intact, stop the server and begin a new history before accepting client connections:

    cloudsync recover-history --root /srv/projects --state /var/lib/cloudsync/projects

This command holds the exclusive workspace and index locks, changes the epoch, invalidates old operation receipts, and discards the old journal and filesystem observation cursor. It leaves the workspace and retained historical files in place. Restart the server normally afterward. An unresolved filesystem transaction must be preserved and resolved before starting a new history.

An online-only placeholder whose previous content no longer exists on any accessible peer cannot be reconstructed; the affected operation reports an error without silently overwriting its local state. Retain independent backups of the workspace and its index. When upgrading an existing index, the first checkpoint is created at its current sequence. Native mutation requests from checkpoint-aware clients carry their history anchor, and a server rejects anchors from another history.

## Large workspaces and native moves

The server stages complete scans in SQLite temporary tables and commits only after successful enumeration. Snapshot responses are paginated. Partition digests are calculated when requested. Content-defined chunk boundaries and BLAKE3 hashes are calculated using a bounded worker pool while preserving the existing wire format. Clients can apply clean file and directory renames without transferring file data, including Cloud Filter files with unchanged data. The provider can resolve a moved file by its stable server object identity and refresh the placeholder identity without invalidating cached ranges; source revisions and destination vacancy are verified before the server renames an object.

The Linux scale job measures one million index records and a real one-million-file directory tree, recording elapsed time, index size and peak resident memory in the CI log. The physical workload contains mostly empty files with small nonempty files distributed throughout the directory tree. The client persists journal pages independently and allocates reconciliation paths only for changed entries.

## Storage management

Configure the server with --workspace-bytes, --staging-bytes, --history-days, --history-bytes and --staging-days. A zero workspace or staging limit means unlimited. Historical versions default to 30 days and 10 GiB; stale staging data defaults to seven days. Versions created by native synchronization and WebDAV overwrites or deletions are available through authenticated GET /v1/history, GET /v1/history/file?id=ID and POST /v1/history/restore. Restore takes id, operation (a unique 64-character hexadecimal ID), epoch, basis (current target revision, or zero if absent), and optional path. GET /v1/usage reports logical live, retained, staging and unmanaged bytes. Direct filesystem changes are not intercepted before they occur; filesystem-level quotas or snapshots are needed to enforce limits or preserve versions of externally overwritten files.

## Windows releases and updates

The desktop and offline installer build for x64 and ARM64 Windows. About includes update checking, manual installation of signed updates and opt-in automatic installation. The updater downloads from the project's GitHub Releases and checks the installer against its `.exe.blake3` sidecar. When GitHub supplies a SHA-256 asset digest, the updater verifies it independently. Windows Authenticode and the installed desktop's exact signer certificate are required for automatic installation. The desktop rechecks BLAKE3 while holding the installer open before launch.

**Upgrading from a version that only recognizes `.sha256` requires one manual installation.** Download the installer and its `.exe.blake3` sidecar for your architecture, verify the BLAKE3 digest and publisher, and run the installer. Unsigned installations and certificate changes also require a manual upgrade.

Portable release archives include both Windows architectures with the required app-local runtime libraries. Linux and macOS archives preserve the executable permission of the agent. CI verifies all six archives against `portable.blake3` and runs the extracted Linux agent before release publication. Packaging uses Cargo to build the pinned host utility in `scripts/release-hash`. To check an archive set with the official BLAKE3 CLI, run `b3sum --check portable.blake3` in the release directory.

The Signed release workflow runs when a version is introduced on main, when a matching vX.Y.Z tag is pushed, or when manually dispatched from main. Configure the repository signing secrets CLOUDSYNC_SIGNING_PFX_BASE64 and CLOUDSYNC_SIGNING_PASSWORD with a valid code-signing certificate and its password. After successful signed builds and tests, the workflow creates or verifies the immutable version tag and publishes the release. Signing is required for release publication; ordinary CI builds remain available as test artifacts.


The client persists dirty paths, namespace observations and snapshot pages in SQLite. Normal synchronization reads only pending paths; complete observations and reconciliation plans are staged in disk-backed temporary tables. Client Rateless IBLT decoding uses a fixed array of cells, then verifies the decoded difference against partition summaries before changing the remote cursor. The client scale job creates one million files on each peer, checks initial synchronization and an active incremental change, and measures the client process's resident-memory high-water mark independently of the server.

The signed-update CI matrix creates disposable trusted certificates on separate native x64 and ARM64 Windows runners, builds two different application versions, verifies a signed update using the production download-verification routine, rejects a modified installer and a different trusted publisher, and exercises upgrade, restart, and uninstall. These certificates are never used for production release artifacts. Signed release builds also sign the native Windows programs in the portable packages.

Release tags must match the application version and reference a commit in `main`. Production signing validates the publisher and trusted timestamp of both native executables and the installer before packaging. The test signing job installs and removes temporary certificate trust only on disposable GitHub-hosted Windows runners.

## Client-owned storage and Restic repositories

Choose **CloudSync server**, **Direct storage**, or **Restic repository** in the desktop Account settings. Each named workspace has its own local folder, separate index directory, settings, exclusion rules and synchronization process. Use the workspace profile controls to create and open another independent workspace. Workspace and index directories must not overlap those of another profile.

### Graphical storage configuration

In Windows desktop **Account**, select **Direct storage** or **Restic repository**, then choose **Configure storage**. Select the protocol and fill in the Connection, Credentials, Transfer and Advanced categories as available. Local folders and operating-system mounted shares use a folder picker. The SFTP private-key and verified OpenSSH known_hosts paths have file pickers. Use **Import configuration** to edit an existing JSON configuration.

Credentials entered in the editor are protected using Windows DPAPI for the current Windows account. The generated JSON contains environment-variable references; the desktop supplies the decrypted values to its agent processes. For externally managed secrets, enter environment variable names in the Credentials category. Keep the configuration and its credentials on the original Windows account, or provision equivalent environment variables when migrating.

**Test connection** checks listing, writing, reading back and deleting a uniquely named temporary object. It does not initialize a repository or a synchronization index. Disconnect the agent before changing settings; changing the destination of a registered workspace requires keeping its files locally and disconnecting first.

For S3, leave the endpoint empty for AWS or specify the provider's endpoint URL. An empty signing region on a non-AWS custom endpoint uses `us-east-1`; enter another signing region explicitly if required by the provider. Choose path-style addressing for compatible services that expect `endpoint/bucket/object`, or virtual-host addressing for services that expect `bucket.endpoint/object`. HTTPS and certificate validation remain enabled when an HTTPS endpoint is used.

The Transfer category configures S3 multipart uploads: part size 5–512 MiB (default 16 MiB), concurrency 1–16 (default 4), with a configured part-buffer budget of 1024 MiB. Objects larger than one part use multipart upload. Part size grows automatically when necessary to stay within 10,000 parts. The same S3 upload implementation serves direct storage and Restic objects. The Advanced category includes AWS profile/role discovery, compatibility options, checksums, storage class and server-side encryption.

### Storage configuration

Direct storage and Restic use a JSON file with a backend name, backend-specific options, and optional credential mappings. Credential mappings name environment variables containing secrets, so the JSON file need not contain passwords or access keys. Start the agent or desktop with those environment variables available.

Local destination:

```json
{"backend":"local","options":{"root":"/path/to/destination"}}
```

S3 or compatible object storage:

```json
{
  "backend":"s3",
  "options":{"endpoint":"https://s3.example.com","bucket":"backups","root":"/documents","enable_virtual_host_style":"false","multipart_part_mib":"16","multipart_concurrency":"4"},
  "credentials":{"access_key_id":"CLOUDSYNC_S3_ACCESS_KEY","secret_access_key":"CLOUDSYNC_S3_SECRET_KEY"}
}
```

For CLI connection verification, run `cloudsync storage-test --storage storage.json` (list only) or add `--write` for the temporary-object write/read/delete check.

WebDAV:

```json
{
  "backend":"webdav",
  "options":{"endpoint":"https://dav.example.com","root":"/documents","username":"sync"},
  "credentials":{"password":"CLOUDSYNC_DAV_PASSWORD"}
}
```

SFTP, with an independently verified SSH host key in the OpenSSH known_hosts file:

```json
{
  "backend":"sftp",
  "options":{"endpoint":"sftp://ssh.example.com:22","root":"/documents","user":"sync","known_hosts":"/home/user/.ssh/known_hosts"},
  "credentials":{"password":"CLOUDSYNC_SFTP_PASSWORD"}
}
```

For SSH key authentication, specify `private_key` in options instead of a password, with a credential mapping for `passphrase` if required.

Explicit FTPS:

```json
{
  "backend":"ftps",
  "options":{"endpoint":"ftps://ftp.example.com:21","root":"/documents","user":"sync"},
  "credentials":{"password":"CLOUDSYNC_FTP_PASSWORD"}
}
```

For unencrypted FTP, use backend `ftp` and an `ftp://` endpoint. Prefer a protected transport for remote storage. Create an empty destination dedicated to the selected workspace before initialization.

### Microsoft OneDrive

Use [OneDrive Personal or Business](docs/onedrive.md) with Microsoft Graph for ordinary two-way file synchronization. The native `cloudsync onedrive` command tracks item IDs, eTags and delta cursors. It preserves conflicting edits and only propagates deletions in directions explicitly enabled by the user.

### Direct storage

Initialize and start mirroring:

    cloudsync direct --desktop-profile documents-direct --processor-family cloudsync --enroll-processor-family --root ./documents --state ./state --storage storage.json --initialize

For a Windows CLI workspace that only receives new files and folders in either direction, start with a separate local folder, a fresh index and an empty Local, S3 or WebDAV destination. Run the following once, then repeat without `--initialize` for each pass.

    cloudsync direct --root ./incoming --state ./incoming-state --storage incoming.json --sync-additions --once --initialize

This experimental mode permanently binds the index to `--sync-additions`. Add remote files under `files/`. Each pass checks selected content in full, with two remote reads for a new download. The client stages and verifies the bytes before an exclusive local rename. If index settlement fails after rename, the next pass can adopt the equal pair after checking both copies. A failed pass can leave earlier files committed. A crash before rename can leave an unpublished stage in the work directory.

Edits, removals, type changes and differing same-name files stop the pass. Preserve both versions and resolve the difference before retrying. Discovery is limited to 100,000 selected or traversed entries. S3 uploads require conditional creation and are limited to 8 MiB each. WebDAV requires a server honoring MOVE with `Overwrite: F`. Uncertain HTTP writes still require separate recovery. This mode has no continuous or desktop support.

For two-way additions **and updates** on two local Windows NTFS folders, set the storage backend to `local` with an empty peer folder. Use a fresh, separate index for this experimental CLI mode. Repeat without `--initialize` on later passes.

    cloudsync direct --root ./documents --state ./updates-state --storage local-peer.json --sync-local-updates --once --initialize

The mode accepts new files in both directions. For files with a shared baseline it reads both copies under exclusive locks. An edit on exactly one side replaces the unchanged copy. Edits on both sides, missing files, type changes and busy files stop the pass. It never propagates deletions. Earlier files in a pass can already be committed.

Each update retains the old file as `previous-<id>` in the receiving folder's `.cloudsync-work` or the peer's `.cloudsync-direct`. Allow space for these archives, which have no automatic expiry. Publication uses two no-overwrite renames, so the receiving path can briefly be absent. If interrupted after the intent is recorded, synchronization stops even after reopening. Keep the index, archives, staging files and both folders intact. Run a separate recovery pass with the original paths and storage configuration.

    cloudsync direct --root ./documents --state ./updates-state --storage local-peer.json --recover-local-update --once

Recovery uses the `direct_local_update_pending_v1` receipt in the index's `meta` table. It verifies the workspace, baseline, selection, file identities and contents before acting. `SETTLED` means the new file was already published and the index now records it. `ROLLED_BACK` means the original file is back at the destination and the proposed version is retained as `retained-<id>` in the same directory used for archives. The source remains unchanged. Inspect both copies before the next ordinary update pass, which can propose the edit again.

Recovery never runs ordinary synchronization. If files have changed, an unrelated file occupies a required path or the receipt is ambiguous, stop and preserve all versions for manual resolution. Never switch modes or remove the marker to resume.

Direct defaults to one-way synchronization. The agent uploads ordinary local files under `files/` and maintains sharded SQLite indexes under `.cloudsync-direct/index/`. The destination belongs to one synchronization instance. Remote modification-time checking and propagation of local deletions are opt-in (`--check-remote-mtime`, `--delete-remote`). Modification-time checking compares selected baseline file metadata before a pass; it does not make uploads conditional or protect against every concurrent remote change.

With encryption enabled, every start of a Direct, OneDrive or Google Drive workspace checks the password and salt before any file is transferred or deleted. A key that does not match the files already stored is refused and nothing changes; restore the original password and salt. In a Direct workspace whose key was not recorded yet, every encrypted file must confirm it; files that are missing or replaced in the storage cannot, and the error names them: restore them, or keep the key as described below. Empty files need no confirmation. If the files were stored with two different keys, the error names examples. To keep the configured key, run once with `--once --accept-encryption-key`; it lists every file that this key cannot read, and those files must be uploaded again. Turning encryption off while keeping the password remains possible; new and changed files are then stored unencrypted.

Deletion propagation requires verified file identity and a qualified backend operation. File deletion currently uses retained identity evidence on Windows Local storage; unqualified backends, including ordinary S3, FTP, SFTP and WebDAV, refuse unsafe file deletion and preserve the pending baseline. Directory removal is planned from known, selected descendants, and removes only verified empty directories rather than blindly deleting a remote subtree. A directory-to-file replacement requires `--delete-remote` and the same safety checks, or explicit resolution of the existing remote directory. With deletion propagation disabled, deleting local files or directories retains their remote versions. Exclusions retain existing local and remote versions.

If an interrupted remote publication leaves its result unclear, stop automatic or manual retries against a destination that may have changed externally. Preserve the local source, remote object and complete state/index directory for explicit recovery; do not delete the index, force-unlock to bypass a conflict, or assume a matching size or timestamp proves the remote revision. Standard S3 uploads are supported, but conditional recovery of an ambiguous PUT or multipart completion has not been qualified for general S3-compatible endpoints. A successful ordinary upload is not proof of conditional replacement or recovery support.

Direct starts again after a hard kill. It admits `direct.db-wal` only if every byte after the last commit belongs to an interrupted transaction or to an earlier cycle; otherwise it stops and keeps everything. For this check the index is copied into the temporary folder, on Linux `/var/tmp` unless `TMPDIR` names another one; with too little free space it stops and says how much is needed. In one-way mode an upload that was finished but not recorded is recorded if the destination holds exactly the same bytes.

If something outside CloudSync cuts the end off the WAL, one-way synchronization starts with an older index. It loses no file: the local files alone decide what the destination should hold, and they are compared again. Two-way synchronization stops instead, because an older index can make a restored file look like one that was deleted. It notices this from `direct.db-shm`, so keep `direct.db`, `direct.db-wal` and `direct.db-shm` together. If both `direct.db-wal` and `direct.db-shm` are removed after a kill, CloudSync cannot notice it.

### Restic repositories

CloudSync uses a native Rust repository engine. The storage configuration names the repository format. Use `restic_sha256`, the format of the official Restic tools:

```json
{"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256","options":{"root":"/path/to/repository"}}
```

A configuration written before this field existed keeps working if the repository itself confirms that it uses this format. CloudSync does not change the file. A new repository always needs the field.

Set `RESTIC_PASSWORD` in the agent environment, then initialize and back up:

    cloudsync restic --storage storage.json init --processor-family restic
    cloudsync restic --storage storage.json backup --desktop-profile documents-restic --processor-family restic --enroll-processor-family --root ./documents --state ./state --label documents

Use `snapshots`, `tree`, `history`, `export` and `check --read-data` to inspect, restore and verify repository contents. On Windows, `mount --root D:\Documents --state D:\Index --label documents` projects a snapshot as directories and online-only file placeholders. Choose a specific snapshot with `--snapshot` and a directory in it with `--snapshot-path`. The default snapshot path is `workspace`.

The mounted workspace groups changes into snapshots using a 30-second quiet period, a 120-second maximum delay and a 30-second minimum interval between attempts. Tune these with `--quiet-seconds`, `--max-delay-seconds` and `--min-interval-seconds`. Unchanged snapshots are skipped, and existing encrypted data packs are reused. Set `--remote-check-seconds 0` for a single writer without periodic remote checks.

With a known parent snapshot, the backup agent records local changes in its state directory and reuses unchanged repository trees. A lost notification, an expired journal cursor, or a change in the exclusion rules triggers verification. Keep the state directory when restarting an interrupted publication: CloudSync retains the verified snapshot metadata there until it has confirmed the remote object and updated local state.

CloudSync serializes snapshot writers using a filesystem lock on local storage, a conditional object write on S3, and ordered, independently named claim records on SFTP, FTP, FTPS and WebDAV. Use one authoritative endpoint with read-after-write directory listings for these protocols. Clients using independent, eventually consistent gateways must not share a writable repository. Multiple workspaces may read the same repository. If another writer advanced the parent while publication was interrupted, CloudSync retains the unpublished metadata locally and reconciles the queued edits with the new snapshot. Stop older CloudSync clients before switching a shared repository to this locking format. Stop all clients before using destructive maintenance or removing abandoned access records. For an abandoned CloudSync repository lock, run `cloudsync restic --storage storage.json unlock --all-clients-stopped`. For a direct-storage destination, use `cloudsync storage-unlock --storage storage.json --all-clients-stopped`.

To inspect retention and pack usage:

    cloudsync restic --storage storage.json maintain

The default policy keeps 24 hourly, 30 daily, 12 weekly and 12 monthly snapshots, and at least the newest snapshot in each group. CloudSync also preserves snapshots tagged `cloudsync-keep` and snapshots listed in durable workspace reference manifests. Stop every repository client before running `maintain --apply --exclusive`. Official Restic does not interpret CloudSync's manifests; protect the referenced snapshots before running external forget or prune operations.

In Windows Explorer, Cloud Files supplies the online-only, locally available and pinned file states, together with the keep-local and free-space commands. CloudSync adds exclusion, inclusion and file-version history commands for registered workspaces. The signed Windows 11 installer registers the modern Explorer extension using a sparse package; Windows 10 and unsigned installations use classic context-menu registration. The file history window can restore a separate copy without replacing the current file. To remove a mounted workspace, choose **Keep files locally and disconnect** while connected, so every referenced file is available locally before unregistering the sync root.

## Google Drive synchronization

Use `google-drive` to sync an existing local directory with a My Drive or shared drive folder through the Google Drive v3 API. Set [OAuth credentials](docs/google-drive.md) in environment variables and put their names and the folder ID in `drive.json`. Run a read-only connection check before the first **two-way** sync.

On Windows, select **Google Drive** in the workspace connection details, import the JSON file from outside the sync folder, test access and connect. The desktop process must inherit the credential variables. Desktop sync uses ordinary local files and leaves deletion propagation off. To run from the command line, use the following commands.

    cloudsync storage-test --storage drive.json
    cloudsync google-drive --storage drive.json --root ./documents --state ./drive-state --once

Omit `--once` for continuous sync. CloudSync tracks Drive file IDs across edits and moves. Use one writer per scope. Concurrent edits stop reconciliation for review. Deletion propagation is off by default. `--delete-remote` can move verified files to Drive Trash, and `--delete-local` can retire unchanged local files after confirmed trashing on Drive. Google Docs, Sheets, Slides and shortcuts are skipped.

## WPS 365 synchronization

CloudSync also supports WPS 365 as a two-way synchronized destination without requiring the WPS desktop client to be installed. In Windows settings choose **Synchronization mode → WPS 365**, then follow the guided setup: use the built-in **Sign in in CloudSync** WebView2 window to sign in on WPS's official account page (password and Geetest stay on WPS; CloudSync captures the session cookies automatically after login, with browser-login + clipboard paste as fallback), store the cookie encrypted with Windows DPAPI, verify the account, choose either the entire WPS drive or specific teams/folders, choose the local folder, test access, and connect. Folder discovery uses stable numeric WPS IDs; display names are never used to target destructive operations. The agent renews the native session with `account.wps.cn/passport/secure/api/grant_token`, merges rotated cookies into `<state>/wps-session.json`, and continues after restarts.

WPS mode reconciles changes in both directions: initial remote files become Files On-Demand placeholders by default on supported NTFS volumes (or ordinary downloads when Cloud Filter is unavailable); local creates and edits upload (updating the same WPS file ID); remote edits/downloads propagate. If legacy deletion directions are enabled, individual files may be deleted only after identity/version or unchanged-local checks; recursive directory deletion is refused. Remote deletion uses a durable pending record and ordinary legacy single-file deletion, not a guarantee of WPS Recycle Bin membership: an uncertain outcome is not automatically replayed. Locally downloaded content (including partially downloaded placeholders) may be permanently removed without entering the Windows Recycle Bin; online-only placeholders may have no local contents to recover. Explicit recycling and original-object restoration in both directions remain unsupported; file-revision history and re-upload are not original recycle-item restoration. By default concurrent edits preserve the cloud original at its path and save the local edit as a conflict copy (`conflict_policy=copy`) that is uploaded on the next pass. Conflict copies can be opted out with `conflict_policy=latest` (newer edit wins, tie local) or forced with `local`/`remote`. File renames use WPS rename/move; folder rename falls back to safe remove-and-recreate. New files use WPS native rapid upload when the content hash already exists; otherwise upload uses native v5 ticket/commit. `wps-history` exposes WPS native file history: list revisions, download a SHA-1-verified historical copy, or restore a revision remotely. Communication uses WPS's native cookie-authenticated v5 upload-ticket/commit and file-operation APIs; remote changes are surfaced through the native HTTP event feed (`/api/v3/events/status_info` change cursors) and trigger reconciliation immediately, with interval checks as a safety fallback. The installed WPS client also has a proprietary persistent encrypted TCP/UDP push channel (`cloudpushsdk.dll`). CloudSync now implements its connector discovery and native TCP v3 Auth handshake (`wps-cloudpush-probe`), live-verified OK; decrypting and subscribing to encrypted business frames still awaits connector `EncryptInfo` keys, so sync notifications continue to use the native HTTP event feed. Full-listing revision checks remain authoritative. WPS uses a local baseline (`wps-sync.db`) instead of writing CloudSync metadata into the user's drive, skips dot-prefixed local names (which WPS cannot upload), and is intended for one CloudSync writer per selected WPS scope.

Optional **transparent compression and encryption** (rclone/OpenList-compatible) can be enabled with the `transform_compress=gzip`, `transform_encrypt=true`, `transform_crypt_password` / `transform_crypt_password2` options; when combined the write path is compress-then-encrypt and reads decrypt-then-decompress, with plaintext local files and baseline hash/size against ciphertext WPS objects. See [docs/wps-sync.md](docs/wps-sync.md#透明压缩与加密openlist--rclone-兼容).

See [docs/wps-sync.md](docs/wps-sync.md) for setup, configuration, security, limitations, and live validation details, and [docs/build-verification.md](docs/build-verification.md) for the local Rust/WinUI toolchain and test evidence.

### SDKs

- **Rust SDK** (`sdk/rust`, crate `wps365-sdk`): the CloudSync WPS client/cookie/cloudpush/ops modules extracted into a reusable crate, plus a standalone two-way `Syncer`, pure-HTTP NWAFU SSO+TOTP login and automatic re-login. CloudSync now calls this SDK for all WPS protocol operations. See [sdk/rust/README.md](sdk/rust/README.md).
- **Java SDK** (`sdk/java`): standalone JDK17 library with a direct `Wps365Client` API and a `wps365://` `java.nio.file.FileSystemProvider`, folder sync (`WpsFolderSync`), history/upload/download and NWAFU direct login/auto re-login. See [sdk/java/README.md](sdk/java/README.md).

### WinFsp virtual disks and cloud-drive UI

`cloudsync mount <remote:path> <mountpoint>` and `cloudsync unmount <mountpoint>` expose a CloudSync workspace or storage configuration as a native WinFsp virtual disk on Windows. The default is a network drive (`--network-mode=true`, DriveType 4); `--network-mode=false` creates a local disk drive. rclone-style flags cover `--vfs-cache-mode`, cache size/age/dir, read-ahead, read chunk size/limit, buffer size, directory/attribute TTLs, read-only and volume name; per-backend auto-tuning supplies defaults and every explicit flag overrides it. `mount-status --json` and `storage-usage --json` provide state and OneDrive-style capacity data for the GUI. See [docs/winfsp-mount.md](docs/winfsp-mount.md) and [docs/windows-shell-capacity.md](docs/windows-shell-capacity.md).

NWAFU CAS slider captchas are solved automatically during login by native implementations in the Rust SDK/CloudSync, the OpenList WPS Go driver and the Java SDK (pure language code, no browser/model/cloud API). The standalone `nwafu-captcha` helper (`--open-json` or `--big/--small`) is also distributed for other consumers; see [sdk/captcha/README.md](sdk/captcha/README.md).

## DocumentIndexer integration

CloudSync's native server can provide full-text search, indexed document pages and
file thumbnails through [DocumentIndexer](https://github.com/HSOS6Miyabi/DocumentIndexer).
For managed deployment, start DocumentIndexer with its CloudSync executable,
workspace, and server listen address configured. DocumentIndexer starts the native
server as a child process. The two processes use inherited anonymous pipes with
length-prefixed requests and binary responses, concurrent request identifiers and
bounded message sizes. The server exits when its parent closes the pipes.
No loopback HTTP listener is needed for this internal exchange.

On Linux/macOS and Windows, managed deployment also supports an optional 32 MiB
OS-backed shared-memory region (four 8 MiB slots). Replies of at least 64 KiB
that fit in a reserved slot are published there; the pipe carries the response
identifier, slot and length. Small replies, oversized replies, occupied slots
and unavailable shared memory use the same inline binary pipe protocol. A slot
is not reused until its reply is consumed, even after request cancellation.
No shared-memory name or contents are sent over the network.

For independent deployment, both services must use the same workspace directory;
keep both state directories outside that workspace. Start DocumentIndexer with
`DOCUMENT_INDEXER_CLOUD_EXPORT_ROOT` set to the workspace and
`DOCUMENT_INDEXER_TOKEN` set to a private token of at least 24 characters.
Then start CloudSync's server with `CLOUDSYNC_DOCUMENT_INDEXER_URL=http://127.0.0.1:9140`
and `CLOUDSYNC_DOCUMENT_INDEXER_TOKEN` set to that token. The sidecar must bind
to loopback; the existing CloudSync bearer token authenticates desktop requests.

The optional native API exposes:

- `POST /v1/index/search`: JSON query, limit (1–50), optional directory,
  recursive and extensions; returns indexed passages with relative paths.
- `GET /v1/index/document`: path, modified, size, offset, limit and optional revision.
- `GET /v1/thumbnail`: path, modified and size; returns a PNG or JPEG thumbnail.
  Both file endpoints also accept an optional existing synchronization hash.

Here `modified` is the file's modification time in decimal Unix nanoseconds,
encoded as a string. The server checks the current indexed version and rejects
obsolete requests. Index results are limited to the native workspace and its
current file versions. When the optional service is unavailable the endpoints
return 503; the synchronization protocol is unaffected.

DocumentIndexer can launch the existing `cloudsync client` agent for a desktop
workspace. The integration sets `CLOUDSYNC_DOCUMENT_INDEXER_CLIENT=1` to keep
DocumentIndexer's private temporary files out of synchronization.

