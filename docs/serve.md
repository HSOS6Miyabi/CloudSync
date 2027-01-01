# CloudSync Serve

`cloudsync serve` shares one storage tree on a single HTTP listener. Anyone who can reach the listener can browse file names and download files. Select a dedicated directory or subtree. Keep configurations, credentials, indexes, staging space and private files outside it.

## Linux sync-drive Web UI roadmap

The [Linux maintainer handoff and task list (Chinese)](SERVE-LINUX-SYNC-DRIVE-HANDOFF-ZH.md) covers the proposed persistent workspace, transfer queue and review UI. Its routes and service configuration are proposals. Current Serve exposes a storage tree. Browser uploads, multipart resumption, share links, and a continuously running two-way synchronization workspace have different lifetimes and guarantees.

On Linux, use `--root` or `--storage`. A configured storage source alone does not start a sync agent. The current browser uploader processes its file and part loops in order. Increasing `--transfers` changes HTTP admission. It does not set the number of files each browser sends at once. The desktop [size-based scheduling policy](TRANSFER-AND-EXPLORER-V9-ZH.md) has separate limits, and its Web UI controls are still to be implemented.

## Start a share

Set `CLOUDSYNC_SERVE_PASSWORD` in the service environment. Use a strong, unique password. For an interactive PowerShell 7 session, read it without recording it in the command history.

```powershell
$env:CLOUDSYNC_SERVE_PASSWORD = Read-Host 'Serve password' -MaskInput
cloudsync serve --root 'D:\Public' --listen 127.0.0.1:8080
```

On Linux or macOS, with the same variable supplied by the service manager, run one of the following commands.

```sh
cloudsync serve --root /srv/public
cloudsync serve --storage /etc/cloudsync/storage.json --prefix shared
```

Open [the browser](http://127.0.0.1:8080/). The default user is `admin`. Change it using `--user` or `CLOUDSYNC_SERVE_USER`. A password is required. The `--password` alternative may expose it in process listings. Serve uses a separate credential from the native sync token and the upstream storage account.

The HTML, styles, icons and scripts ship in the binary. Visitors can browse, sort, filter the current directory, run bounded recursive search, switch between list and gallery views (with image thumbnails), preview images/video/audio/PDF/text inline, download files or streaming ZIP archives, and copy links. Sign in to create folders or text files, edit text files inline (up to 2 MiB), upload multiple files or entire folders via drag-and-drop, manage revocable public share links, move, copy, rename and permanently delete items (single or batch). The browser keeps its login token in tab session storage. Tokens expire after 12 hours or on logout or restart.

## Reuse a storage configuration

Choose one source.

| Option | Source |
| --- | --- |
| `--root PATH` | An existing local directory |
| `--storage PATH` | A trusted Direct JSON file for local, S3, WebDAV, SFTP, FTP or FTPS |
| `--profile default` or `--profile ID` | A saved Windows Desktop profile for the current user (Direct, WPS, OneDrive, or Google Drive, merging preprocessor defaults) |

`--prefix` restricts access to an existing relative directory. The default for a Desktop profile is `files`, the visible tree used by Direct. The other sources default to the configured root. When using a Direct mirror via JSON, select `--prefix files`. For a new local share create the directory first.

Windows profile mode reads the saved profile configuration, `state_dir`, `root_dir`, mode, preprocessor defaults, and only the managed credentials referenced by that configuration using the current user's DPAPI identity. Desktop need not be running. Explicit CLI flags override profile preprocessor defaults. Standalone JSON mode resolves the names in `credentials` from the process environment on every platform. For example, a remote WebDAV configuration can contain the following.

```json
{
  "backend": "webdav",
  "options": { "endpoint": "https://dav.example.org/", "root": "/public/" },
  "credentials": { "username": "DAV_USER", "password": "DAV_PASSWORD" }
}
```

## Preprocessor options (compression, encryption, splitting, packing)

When serving trees processed by CloudSync's pipeline (or a Desktop profile using them), Serve can transparently read and present logical files without modifying the underlying objects:

| Option | Env / Values | Description |
| --- | --- | --- |
| `--policy PATH` | File path | Optional `explorer-processor-policy.json` or route JSON defining per-path rules |
| `--crypt-password VALUE` | `CLOUDSYNC_SERVE_CRYPT_PASSWORD` | Password for decrypting encrypted objects (env value hidden from `--help`) |
| `--crypt-salt VALUE` | `CLOUDSYNC_SERVE_CRYPT_SALT` | Optional salt for encrypted objects (env value hidden from `--help`) |
| `--compression MODE` | `off` \| `gzip` \| `zstd` | Transparent decompression codec |
| `--split-mode MODE` | `off` \| `rclone` \| `openlist` \| `v4` | Reassemble split/chunked objects transparently |
| `--pack BOOL` | `true` \| `false` | Enable packed object catalog resolution |

If an object requires encryption keys that are not supplied, Serve fails closed instead of returning ciphertext or garbage. Transformed paths are never redirected to raw upstream presigned URLs.

## Connect clients

| Client | Default endpoint | Authentication |
| --- | --- | --- |
| Browser | `http://127.0.0.1:8080/` | Public reading, administrator sign-in for changes |
| WebDAV | `http://127.0.0.1:8080/dav/` | Basic authentication with Serve user and password. File GET/HEAD are public |
| S3 | `http://127.0.0.1:8080` | Path style, bucket `cloudsync`, access key = Serve user, secret = Serve password, region `us-east-1` |
| Public Share | `http://127.0.0.1:8080/s/{token}` | Token-based, optional password (`Authorization`, `X-Share-Password`, `?pwd=`, or POST prompt) |

### Web API endpoints

| Endpoint | Auth | Description |
| --- | --- | --- |
| `GET /_cloudsync/info` | Public (extra info when signed in) | Returns `{source, backend, prefix, authenticated, preprocess, quota}`. Never exposes secrets or credentials. |
| `GET /_cloudsync/search?q=<query>&path=<base>` | Public | Case-insensitive recursive filename search (max depth 16, max visited 5,000, max results 200). |
| `GET /_cloudsync/file?path=<p>` | Public | Reads UTF-8 text files up to 2 MiB for inline preview/editing. |
| `PUT /_cloudsync/file?path=<p>` | Admin | Atomically saves edited UTF-8 text file content (up to 2 MiB). |
| `GET /_cloudsync/thumb?path=<p>` | Public | Streams image previews safely with `X-Content-Type-Options: nosniff` (rejects non-images and files >25 MiB). |
| `POST /_cloudsync/zip` / `GET /_cloudsync/zip?path=<p>` | Public | Zero-buffering streaming ZIP archive (STORE method 0, IEEE CRC-32, data descriptor bit 3, UTF-8 bit 11, ZIP64 support, max 10,000 entries, rejects `..`/absolute/drive-letter paths). |
| `POST /_cloudsync/share` | Admin | Creates a revocable share link (`path`, optional `ttl_secs`, `password`, `max_downloads`, `allow_zip`). |
| `GET /_cloudsync/shares` | Admin | Lists shares without exposing raw tokens, salts, or password hashes. |
| `DELETE /_cloudsync/share?id=<id>` | Admin | Immediately revokes a share link. |
| `GET`/`POST /s/{token}` and `/s/{token}/{*sub}` | Share token (+ optional password) | Browses shared folders (HTML or `?json=1`), downloads/previews shared files with byte ranges, or streams folder ZIP when `?zip=1` and `allow_zip` is enabled. |

Share links are persisted atomically to `<state>/shares.json` behind a mutex using temp-file + `sync_all` + rename. Both share tokens and optional passwords are stored as salted SHA-256 hashes (passwords iterated) and verified in constant time using `subtle::ConstantTimeEq`. Plaintext share tokens are returned only once at creation.

## Security notes

- Active web content (`.html`, `.htm`, `.xhtml`, `.svg`, `.js`, `.mjs`) is always served with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` to prevent inline script execution.
- Safe inline preview types (images, video, audio, PDF, plain text/code) are served inline when `?download=1` is absent, and as attachments when `?download=1` is present.
- Responses include strict `Content-Security-Policy` headers (`default-src 'none'; sandbox` on downloads/API, locked-down self-only policy on the Web UI).
- The embedded Web UI builds dynamic DOM elements with `textContent` and `createElement`, avoiding unsafe `innerHTML` injection.
- Missing encryption keys fail closed; raw credentials, DPAPI blobs, password hashes, and token hashes are never exposed in `/_cloudsync/info` or `/_cloudsync/shares`.
- Path validation blocks traversal (`..`), absolute paths, Windows drive letters, backslashes, control characters, and `.cloudsync*` internal paths.

## Transfer paths and limits

```sh
cloudsync serve --storage storage.json --prefix public --state /var/lib/cloudsync/serve \
  --transfers 16 --memory-mib 256 --staging-mib 65536 --upload-mode auto --download-mode auto --link-ttl 900
```

| Setting | Behavior |
| --- | --- |
| `--upload-mode auto` | Prefer browser-to-S3 PUTs for all file sizes. Relay parts if browser access fails. Other backends use a stream or optional resumable staging. |
| `--upload-mode direct` | Require native S3 at startup. Browser uploads fail visibly if a part cannot be sent directly. The parts API refuses relay requests. |
| `--upload-mode proxy` | Send browser uploads through Serve. The parts API issues no upload URLs. Native upstream multipart remains available. |
| `--download-mode auto` | Browser and DAV file GETs use HTTP 302 for a usable signed S3 URL or a temporary HTTPS redirect from the configured WebDAV server. Otherwise Serve streams the response. |
| `--download-mode proxy` | Always stream through the gateway. Use this for private endpoints that clients cannot reach. |
| `--download-mode redirect` | Require a direct link for ordinary browser and DAV file GETs. Return 502 when no link can be issued. |
| `--link-ttl 900` | S3 download URL lifetime in seconds. A provider can expire credentials sooner. WebDAV controls its own expiry. |
| `--transfers 16` | Maximum active HTTP requests through response completion. Overload returns 503 with Retry-After. Clients should retry with backoff. |
| `--memory-mib 256` | Budget for transfer admission and multipart writer buffers. Each slot reserves 4 MiB of planning capacity and at least half the budget is available to buffered S3 writers. At most one slot per 8 MiB. |
| `--staging-mib 65536` | Aggregate fallback multipart part-file quota. Zero disables nonempty disk-backed parts. Set this high enough for all incomplete fallback uploads and any in-flight replacement parts. |
| `--state PATH` | Private persistent directory outside the share. Defaults to `.cloudsync-serve` under LOCALAPPDATA on Windows or HOME on Unix. Give one gateway exclusive ownership of each destination namespace. |

A redirect gives the client temporary access to that object. Anyone with the signed URL can use it until expiry. Keep signed query strings out of access logs. Use an endpoint reachable from the browser and HTTPS in production. After a redirect the client is responsible for connecting to the provider. Signed S3 API requests, HEAD, and private CloudSync staging names stay on the gateway. S3 clients can keep using their original request signatures and byte ranges.

Ordinary uploads pass through a 256 KiB bounded pipe. Local uploads use one temporary file in the destination directory with atomic publication. WebDAV uses one streaming PUT to a remote temporary key followed by MOVE. FTP and SFTP stream to remote siblings before rename. A successful EOF alone cannot publish a truncated upload. Content length, S3 Content-MD5 when supplied, part order, part validators and the lengths and hashes of reassembled local parts are checked. Reserve disk for the destination file and any previous version during replacement.

With an S3 backend using explicit access and secret keys, including environment references, Serve maps incoming multipart operations to upstream operations and stores only session metadata. It supports session tokens and ordinary server-side encryption settings. Known-length single uploads can also use native multipart with bounded streaming parts. Configurations requiring role discovery, customer encryption keys, special checksums or requester-pays handling use the existing OpenDAL writer and disk-backed incoming multipart fallback to preserve provider settings. Unknown-length uploads use the bounded OpenDAL writer. Use multipart with known part sizes for very large objects.

Set `CLOUDSYNC_SERVE_UPLOAD_MODE` or pass `--upload-mode` (takes precedence). This controls the web uploader, including resumed sessions. It leaves WebDAV PUTs, web text creation, signed S3 clients and download policy unchanged. Reload open tabs after changing modes. Previously issued URLs remain valid until expiration or session completion/abort.

The native S3 path signs one part URL at a time. Small files use a single part so that publication still goes through Serve. Allow the exact web origin and PUT in bucket CORS and expose the ETag response header. In auto mode, without browser access, Serve relays the same part to S3, with bounded retries. Use the browser's pause action to retain a session, then reselect the same file after login. On HTTPS or localhost the browser fingerprints slices in 4 MiB windows before skipping completed parts. Without Web Crypto it retransmits the slices. Cancel requests an abort. For other backends the optional **分片续传** checkbox trades staging space for resumability. Ordinary single-request PUTs restart from the beginning.

The SQLite journal maps client upload IDs to keys and upstream IDs. On a non-native backend, parts are stored separately and streamed into the destination during completion. The gateway does not create another combined staging file. Preserve the state directory and use the same destination, prefix and bucket after a restart. Sessions idle for a day are eligible for cleanup at startup and hourly. Configure an upstream incomplete-multipart lifecycle rule as a backstop for abrupt termination or provider outages. Review abandoned hidden temporary siblings after a hard crash. Quotas exclude final destination files, SQLite metadata and provider-side storage. Memory settings govern transfer buffers, not total process RSS, protocol libraries, directory listings or OS file caches.

### Files stored under another name

Serve stores a name that begins with a dot with the prefix `_csdot_`, so `.env` becomes `_csdot_.env`. A rule for an extension adds `.clsy`. Clients always see the original name.

If a folder contains both `.env` and `_csdot_.env`, clients see one file. The listing, the size and the content always come from the same stored file:

| Client name | Shown | Hidden |
|---|---|---|
| `.env` | `_csdot_.env` | `.env` |
| `a.clsy` | `a.clsy.clsy` | `a.clsy` |
| `setup.exe`, without a rule for `exe` | `setup.exe` | `setup.exe.clsy` |

The hidden file can be the newer one. Older versions put large uploads to an S3 storage under the plain name. Serve never removes the hidden file. It appears once the shown file is deleted. To keep the hidden version, save it from the storage itself before you upload or delete the file in Serve.

With `--upload-mode direct`, the browser cannot upload such names.

## Operations

- The listener defaults to loopback. For network access, terminate TLS in a reverse proxy. Preserve Host, URI, query, authorization, DAV Destination and S3 headers. Allow large streaming requests and the required HTTP methods. Apply access and rate limits at the proxy.
- Writes affect the actual storage. Serve provides no recycle bin or native server history. Direct is a one-way mirror and a subsequent sync can overwrite changes. Prefer a separate writable destination. Serve takes the Direct write lock during individual mutations for Desktop profiles and detected Direct `files` trees. A recursive operation can partially succeed.
- The gateway uses native rename and server-side copy where supported. A file COPY without native support can still require a temporary file on the Serve host. Disable reverse-proxy request buffering for end-to-end streaming.
- Keep the export root under trusted local control. CloudSync internal names are filtered. Avoid local writers changing links, mount points or file contents during transfers.
- To run the isolated protocol checks, build with `cargo build --bin cloudsync` and run `node tests/serve.cjs` with Node 20+ and a curl build supporting `--aws-sigv4`.

## Maintainer TODO for Linux

- [ ] Bind a private workspace to one coordinator. Keep the existing public share and private management API separate. Route every authorized write for the workspace through its version and scope checks.
- [ ] Supply a paged status snapshot, resumable change stream and idempotent commands. Reuse the sync engine's capability model, exclusion results, conflict batches and recovery operations. Keep the active browse path free of per-item remote status requests.
- [ ] Add the activity queue, one place to review missing items and conflicts, processor controls and conditional actions. Explain unsupported operations. Distinguish server work that survives a tab closing from unfinished browser uploads.
- [ ] Implement independent per-file sessions and size-aware part scheduling under the existing HTTP, memory and disk budgets. Keep ordered-only protocols ordered. Measure concurrent requests, receipt integrity, crash recovery and peak resources on Linux.
- [ ] Add Linux service lifecycle and Web UI coverage. Publish deployment and rollback instructions with the tested features. The detailed handoff defines dependencies and acceptance cases for these tasks.

## Reproduce the streaming tests

See [Windows loopback measurements](serve-transfer-results.json) for file sizes, SHA-256 checks, gateway peak working sets and state-directory samples.

Build the debug executable with `cargo build --locked --bin cloudsync`. The tests launch isolated loopback processes with generated credentials. They write and read real data. Reserve space in the system temporary directory for the test shares and the simulated upstream's multipart files.

```powershell
node tests/serve.cjs
node tests/serve_stream.cjs
$env:SERVE_TEST = 'local'
$env:SERVE_MIB = '5120'
$env:SERVE_CLIENTS = '32'
$env:SERVE_EACH_MIB = '32'
node tests/serve_stream.cjs
$env:SERVE_TEST = 's3'
$env:SERVE_MIB = '1024'
$env:SERVE_CLIENTS = '24'
node tests/serve_stream.cjs
$env:SERVE_TEST = 'webdav'
$env:SERVE_MIB = '512'
node tests/serve_stream.cjs
$env:SERVE_TEST = 'browser'
node tests/serve_stream.cjs
```

The optional browser case uses Chrome and the repository's Playwright installation. Other cases require Node 20+ and curl with SigV4. The test harness generates deterministic 256 KiB blocks with sequence numbers and adds a non-aligned tail. It independently computes SHA-256 on send and receive. Each run reports elapsed milliseconds and process-lifetime peak resident bytes for the gateway on Windows or Linux. The state-directory sample runs every 100 ms. It excludes the destination volume, upstream process, client buffers and system caches. These are loopback measurements, not Internet throughput predictions.
