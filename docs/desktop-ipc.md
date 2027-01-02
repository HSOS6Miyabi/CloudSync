# Desktop ↔ CLI persistent binary IPC

## Shared transfer and shell events

The worker emits additive ProviderNotice codes in the `cloudsync` namespace. Ignore unknown codes. Scope and capabilities are valid for the current child, workspace and root only. Clear both on detach or worker replacement.

- `transfer-capabilities-v1` carries `files` (boolean), `upload` and `download` (method names). Methods allowing parallel work inside a file are `chunks`, `multipart`, `new-parts`, `verified-ranges` and `conditional-ranges`. Other values explain restrictions for each direction. A later event can replace the method during a session. In particular, `part-contention` means a storage endpoint rejected overlapping part writes and the worker temporarily serializes that file's parts. Keep file concurrency and download capability separate. The worker advertises the normal method again after the cooldown on the next sync pass. Unknown methods do not enable parallel work. The four limits are worker launch parameters, effective after reconnect. See the [matrix and defaults](TRANSFER-AND-EXPLORER-V9-ZH.md).
- `transfer-backoff-v1` reports temporary limits for future work in this worker. Here `files` and `parts` are numeric ceilings. `serial_upload` flags affected upload sessions only. `active` indicates pressure and `seconds` gives the window (900 seconds since the last pressure event). The next limits query after expiry reports `active=false`. Clear temporary state on detach. `advise=true` requests a single actionable suggestion after repeated pressure. On Windows 10 use ToastGeneric with a direct action to lower and save limits, retaining the in-app action if delivery fails. The event itself never changes preferences or authorizes a retry. See [transfer recovery](TRANSFER-RECOVERY-AND-NAMES-V12-ZH.md).
- `shell-scope-v1` carries `valid`, an opaque `epoch` for the current rule snapshot (added in v10), `default_include`, `roots` (relative prefix and boolean pairs), `manual`, `blocked`, `patterns` and `skip_dot`. An invalid or oversized scope disables dependent commands. The processor snapshot adds `processor_mask`, using bits 1, 2, 4, 8 and 16 for compression, encryption, splitting, packing and previews. The desktop combines these with pending decisions in a bounded local mapping for Explorer. A cached bit grants no write permission. Revalidate the workspace, scope, effective rule and configuration when executing a command.

- `shell-items-v1` is optional in v10. The payload carries the same `epoch` and an ASCII `items` string in ascending numeric key order. Each 17-character entry starts with `i` (included), `e` (excluded) or `o` (outside selection), followed by 16 lowercase hexadecimal digits. The key is the same 64-bit FNV-1a over lowercased relative UTF-16 code units with `/` separators used by Explorer. A report contains at most 32,768 hints, with 8,192 slots reserved against saturation by included items. Identical batches are suppressed. Ignore malformed, unordered and mismatched-epoch reports. Merge deltas within one epoch. Invalidate hints with their scope. Missing hints retain bounded rule matching. Hashes never authorize writes or stand in for file identity.

Ordinary `upload` and `download` records use the shared transfer observer. Close the active row on the matching `complete` or `error` phase even if a sync cycle for another file is still running. Reaching the total only marks the end of byte transfer. The Windows client can also display a provider-owned meter on an uploading file. That indicator is local presentation and never a command or a receipt. See the [v11 verification notes](WPS-EXE-AND-SHARED-PROGRESS-V11-ZH.md).

WPS diagnostics distinguish `upload-type-denied`, `upload-block-failed`, `upload-send-failed`, `upload-commit-pending`, `file-locked` and `file-protection`. Preserve these keys when mapping the synchronization stage to a recovery action. Transport failure before commit and an uncertain commit have different recovery rules. Only bounded, classified details belong in activity logs. Do not log ticket URLs, response data or authentication headers.

A metadata-only file change uses the existing Activity envelope. In 0.1.4, `cloud-entry-synced` records a cloud file entry created or refreshed by the provider, and `entry-moved` records a verified rename or move. The `size` field describes logical file length. Neither activity declares transferred bytes or starts a transfer. The panel omits byte totals on both rows. An actual content fetch can generate its own transfer and terminal activity, including after a pin request.

Transfer records with direction `hydrate` or `dehydrate` include a worker-scoped `operation_id`, relative `path`, `phase` (start, progress, complete, error), `completed_bytes` and nullable `total_bytes`. A release can finish without a byte count. Coalescing may omit intermediate progress. A regular sync pass ending does not end pending cache requests. Terminal Activity actions are `hydrated`, `dehydrated`, `hydrate-error` or `dehydrate-error`. No command or event ordinal changed.

## Desktop request and event channels

WinUI sends short requests to a resident `cloudsync.exe ipc-server` over CSIP/CSRP v1. Some operations carry JSON inside binary frames. The standalone CLI retains its JSON output for callers and parity tests. The desktop reports unavailable mount status, shell selection or local capacity directly when those IPC queries fail.

Long-running workers send events separately over CSAE v1. Native transfer advisories use CSAP v2. A successful RPC does not establish an event connection or acknowledge a sync pass.

### Transport and backpressure in 0.1.2

The Windows worker owns a 128-slot CSAE queue and a single Tokio named-pipe writer. Control, activity, transfer start and terminal frames keep their original ordering. Intermediate transfer samples return without waiting for a pipe acknowledgement and leave 32 slots for the other frames. A stalled reader cannot pin an attempt's progress lock. A closed pipe, a failed control frame, or a write timeout fails the connection. Never forward private events to stdout after an IPC failure.

For the native watch process, the desktop probes `native-transfer-advisory-capabilities --iocp` before passing a separate, inherited, overlapped writer. The child verifies the handle mode against `--desktop-advisory-v2-iocp`. CSAP v2 advisory frames retain the 8192-byte maximum and 64 active slots. Only the paired child may send the `cloudsync/advisory-pass-v2` CSAE notice with the current generation and pass, both as strings. The desktop ignores text anchors when using the new transport. Keep pass ordering and reject old generations even if progress arrives late. An advisory frame never authorizes publication or deletion. Old desktop versions retain a compatibility path with a synchronous inherited handle in nonblocking mode. The new desktop does not hand an overlapped writer to an old child.

### Desktop pipe ownership in 0.1.4

The desktop uses one outstanding operation per inbound stream. `pipe_input_iocp.h` owns the private completion port, byte buffer and stable `OVERLAPPED` address. Both an immediately successful operation and a pending request own their slot until the completion packet is collected. A client that connected before `ConnectNamedPipe` returns `ERROR_PIPE_CONNECTED` has no accept packet. Cancelling a pending read must still collect its completion before reusing or releasing the buffer.

The desktop drains up to 256 CSAE frames per tick. A 257th frame can remain buffered even if stdout has closed. After process exit, the two-second drain budget also covers CSAE. An unfinished frame or an expired budget cannot confirm an operation. Progress advisories run only after authoritative events. A language change recreates the timer with the same shutdown condition. Keep it running while the media companion or a cancelled worker pipe remains.

Use `child_pipe_iocp.h` for child stdio and `process_runner.h` for short commands. Each child receives its explicit handle list. Managed commands keep the restricted private environment. Preserve separate stdout and stderr limits and use only a complete result to update state. A timed-out write may still commit. Never launch a second write to find out. Reconcile with the owner first. Background media startup reads a published snapshot and cannot grant itself writer access.

### Compression write policy

For a default or rule update, `compression_level` and the CLI option `--compression-level` select levels 1–9 for Gzip or 1–22 for Zstd. Zero chooses the encoder default. A rule can use -1 to inherit. Leaving the field out permits older clients to change other policy fields without resetting this one. Read the effective policy again after a change. WPS keeps the future write policy separate from the existing format binding. Changing the level does not schedule a rewrite of unchanged bytes. See [compression and restart checks](DESKTOP-RECOVERY-V13-ZH.md).

### External DocumentIndexer transport

On Windows the optional indexer parent can set `CLOUDSYNC_DOCUMENT_INDEXER_PIPE=2` and provide `CLOUDSYNC_DOCUMENT_INDEXER_IOCP_V1=<pid>/<32 hexadecimal digits>`. It must first create a private single-instance local duplex byte pipe named `\\.\pipe\di-cloudsync-<32 hexadecimal digits>` for this child. The child checks the server PID and pipe information. The request framing, shared-memory protocol and eight request slots are unchanged. The parent must close the endpoint when it stops accepting requests. A deployment needs both endpoints before selecting this mode.

The old `PIPE=1` Windows transport inherits synchronous stdio. Its compatibility adapter uses Tokio timers, a nonblocking write mode, and one exclusive stdin reader. The reader uses a bounded peek when it lacks permission to change the read mode. Windows does not guarantee nonblocking [PeekNamedPipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-peeknamedpipe) on a synchronous handle in a multithreaded application. [Anonymous pipes cannot be converted to overlapped I/O](https://learn.microsoft.com/en-us/windows/win32/ipc/anonymous-pipe-operations). Use the paired version 2 endpoint for IOCP. End-to-end tests with an external indexer parent are pending.

## CloudSync WPS recovery notices

These messages travel on the paired watcher’s **CSAE v1 event pipe**. CSIP/CSRP does not carry these watcher decisions. CSAE uses its existing binary envelope with JSON payloads. Reading stdout, stderr or older activity entries never authorizes a repair.

- A WPS `sync_status_error` can include a fixed `category` alongside the existing state, reason and public message. A typed fault determines the protection level. A category selects the explanation and eligible action. A successful `SyncSummary` includes `retained_remote_directories` and `retained_remote_files`, with an explicit zero to retire previous warnings.
- WPS emits `Activity` rows for the first 20 missing roots in ordered path order, using `wps-retained-remote-dir` or `wps-retained-remote-file` and the corresponding `dir` or `file` kind. The complete list travels in zero or more `ProviderNotice` frames with provider `wps` and code `repair-items-v1`, then a terminal `repair-held-v1` frame. Each payload contains a 32-character lowercase hexadecimal `signal`, a zero-based `offset` and up to 64 `items`. The final payload also has `count`, `uploads`, `verify` and `apply`. Rows carry `path`, `file`, `children`, `online` and `blocked`. A nonempty block reason always prohibits removal.
- The desktop discards incomplete or mixed lists. The count must match the assembled list, at most 500,000 rows, and the preview must match its first 20 paths. A verification-only offer can have no rows and 1–20 uploads. A new pass clears staging. Notifications wait for a compatible terminal status and five seconds of quiet after pending events drain.
- The final frame carries `verify` for uploads. Signal `Local\CloudSync-Verify-<verify>` to check only uploads. A selection uses `Local\CloudSync-Apply-<apply>` and the mapping `Local\CloudSync-Selection-<apply>`. Write one byte per displayed row and unmap before signalling. Values are 0 to defer, 1 to restore and 2 to remove. Assign 0 to protected rows when removing the eligible subset. Invalid values, removal of a protected row, mixed actions or simultaneous signals invalidate the request. Legacy `Local\CloudSync-Restore-<signal>` requests the entire offer, including uploads. Never use it to submit a choice from a mixed offer.
- The worker keeps an offer live across identical passes only. It consumes a private copy of the mask, retires the handles and revalidates identities against a fresh snapshot before mutation. No user path or persistent control file grants removal authority.
- Use modern interactive Windows app notifications only. Never emit a classic balloon. Missing-item buttons send `.remove` for the eligible rows or `.restore` for all rows. The body and `.review` open the same selection window as the tray, Explorer and settings. All entry points use the same mask. Recovery actions `.verify`, `.retry` and `.repair` have a separate route and validate the current fix. The `.details` action only opens diagnostics. A rescan can defer a click for up to 90 seconds through the next terminal state. Discard superseded routes and expired choices.

See [the recovery workflow](SYNC-ONE-CLICK-RECOVERY-ZH.md) and [the paired event tests](../tests/support/wps_repair_pipe.rs).

## Shared desktop decisions

The same CSAE connection carries both kinds of review. The child must belong to the current workspace. It sends `SyncSummary` first, then complete lists, followed by the compatible terminal event. The UI stages each list separately. An incomplete pass, a stopped child or a disconnected event pipe cannot authorize a write. A new pass clears staging. A change of workspace also retires the notification keys.

* **Missing local items.** Other participating watchers use provider `cloudsync`, activities `retained-remote-file` and `retained-remote-dir`, and the same `repair-items-v1` and `repair-held-v1` payloads as WPS. Only WPS can include pending uploads. The mask indexes the ordered full list. Blocked entries may be restored only within the driver's normal verification limits. The UI never sends a path to delete.
* **File conflicts.** All participating watchers, including WPS, publish `file_conflicts` and `resolved_file_conflicts` in their summary. For a nonempty list they send zero or more `conflict-items-v1` pages and one `conflict-held-v1` page under provider `cloudsync`. The pages share a signal, use contiguous offsets starting at zero and contain 1–64 records each. The final count must match the summary and the list, with a desktop limit of 500,000. Fields are `path`, `local_time`, `remote_time` (Unix seconds, zero if unknown), `local_size`, `remote_size` (bytes) and `can_local`. An identical list can retain its handles across polls.
* **Authority.** The final payload includes four distinct random 32-digit lowercase hexadecimal values. The worker holds manual-reset events in the session namespace. The desktop signals exactly one. Multiple conflicting signals never authorize a choice.

| Payload field | Event | Meaning |
|---|---|---|
| `signal` | `Local\CloudSync-KeepBoth-<signal>` | Preserve both versions |
| `latest` | `Local\CloudSync-KeepLatest-<latest>` | Compare each pair, retain both if tied or unknown |
| `remote` | `Local\CloudSync-KeepRemote-<remote>` | Keep the observed remote version |
| `local` | `Local\CloudSync-KeepLocal-<local>` | Keep the observed local version |

The Windows notification [selection input](https://learn.microsoft.com/en-us/windows/windows-app-sdk/api/winrt/microsoft.windows.appnotifications.builder.appnotificationcombobox?view=windows-app-sdk-2.0) is named `decision`. The default `details`, a body click or an unknown choice only opens review. The `.resolve` command reads the [activation input](https://learn.microsoft.com/en-us/windows/windows-app-sdk/api/winrt/microsoft.windows.appnotifications.appnotificationactivatedeventargs?view=windows-app-sdk-2.0) and accepts `both`, `latest`, `remote` or `local`. The notification carries a separate window key, never a file path or worker signal. If any row disallows replacing the remote file, Latest and Local are unavailable. Missing-item and conflict prompts use independent keys and tags. A quiet period and full path sets coalesce repeated scans.

[The shared controller](../crates/base/src/sync_decision.rs) binds a choice to the compared local and remote facts and baseline supplied by the driver. [WPS](../crates/wps/src/wps/sync/conflict_review.rs) requires equality of the entire conflict inventory. The shared per-item planner rechecks each requested path against its prior facts. A changed or new path needs another choice. There is no cross-file transaction. The driver still checks its live version, destination and publication constraints. See [driver coverage and outstanding validation](SYNC-ONE-CLICK-RECOVERY-ZH.md#驱动范围和待办).

## Files

| File | Role |
| --- | --- |
| `src/desktop_ipc.rs` | Protocol, binary codecs, request dispatch, named-pipe server, Rust unit/parity tests |
| `src/main.rs` | New `ipc-server --pipe <\\.\pipe\...> [--once]` subcommand |
| `src/lib.rs` | Exposes `desktop_ipc` |
| `crates/engine/src/workspaces.rs` | Read-only `Registration::root_id()` / `state_id()` accessors for the binary selection payload |
| `windows/desktop_ipc.h` | C++ client: random pipe name, lazy server start, persistent connection, binary encode/decode, error reporting, Job-object lifecycle |
| `windows/main.cpp` | Desktop request routing, watcher events and shutdown hooks |
| `windows/ipc_smoke.cpp` | End-to-end C++ smoke: binary decoding, CLI parity, crash recovery, shutdown, latency benchmark |
| `windows/CMakeLists.txt` | Adds the `CloudSyncIpcTest` target |

## Architecture and lifecycle

* WinUI binds the validated workspace profile during startup. If shell lookup already started a helper for another profile, close it before binding the selected workspace. Every launch and reconnect replaces the inherited `CLOUDSYNC_DESKTOP_PROFILE` with that ID. Managed storage secrets remain outside the helper environment.
* WPS `storage_usage_v2` uses the selected profile's saved login and matching session state. The quota client ignores file transforms and rapid upload settings. Never reuse that client for file transfers. A missing explicit cookie reference yields `quota-credential` with no capacity values. A report with `source=none` has no source line in the desktop tooltip.

* WinUI lazily starts `cloudsync.exe ipc-server --pipe <name>` with a random per-launch pipe name. The initial listener requires the first instance and rejects remote clients. A pipe name identifies an endpoint and grants no workspace authority.
* Channel A serializes fast requests on one persistent connection. Channel B uses separate connections for concurrent RPCs and retains up to four idle connections. The Tokio server admits up to 16 clients and creates the next listener before starting each connection task. Test mode `--once` serves one client.
* `call_fast` and `call_concurrent` allow up to two attempts for transport failures. They return server errors directly. A lost reply can leave a mutation's outcome uncertain. Recheck state before issuing a new command. Neither the client retry nor an RPC error authorizes replay of a sync decision.
* Disconnecting one client leaves the server available to others. The desktop uses a Job object for process cleanup and requests shutdown with `quit`. Workspace retirement has a separate quiescence check.

### Security model

The launcher filters ambient credentials. Certain requests can carry transient secrets. Keep payloads out of logs and use the dedicated secret-handling helpers. The server validates operation codes, payloads and per-operation parameters. The structured RPC dispatcher accepts only listed operations. Binary strings are limited to 65,535 UTF-8 bytes, paths to 32 KiB and mount lists to 256 entries. See the framing limits below.

## Wire protocol (version 1)

All integers are little-endian.  `str` = `u32` byte length followed by that
many UTF-8 bytes.  `opt<T>` = `u8` tag `0` (absent) or `1` followed by `T`.
`bool` = `u8` `0`/`1`.  No padding/alignment.  Decoders require exact payload
length (no trailing bytes).

### Request header (12 bytes)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `CSIP` |
| 4 | 1 | version = 1 |
| 5 | 1 | op |
| 6 | 2 | reserved = 0 |
| 8 | 4 | payload length (≤ 65,536) |
| 12 | n | payload |

| Op | Channel | Request | Success payload |
| --- | --- | --- | --- |
| 1 `mount_status` | A | Empty | Binary mount snapshot |
| 2 `shell_lookup` | A | `str` path | Binary selection |
| 3 `storage_usage` | A | `str` local root | Binary local capacity |
| 4 `quit` | Shutdown | Empty | Empty acknowledgement |
| 5 `storage_usage_v2` | B | Binary root, storage and state strings, with optional extended fields for source type, server, repository and transient secret | JSON usage report |
| 6 `processor_policy` | B | JSON `get`, `set-default`, `set-rule` or `remove-rule` | JSON policy snapshot |
| 7 `wps_inspect` | B | JSON folder or space query | JSON inspection result |
| 8 `cli_json_rpc` | B | Allowlisted structured request, including `ping` and `unmount` | JSON result |
| 9 `key_backup` | B | Private binary request for content keys | Encrypted file bytes, a length-prefixed password pair or a one-byte verification result |

Op 9 uses an action byte followed by fields with little-endian u32 byte lengths. Actions 1 (export) and 2 (import) take a backup passphrase (12–1,024 UTF-8 bytes), primary and optional second content passwords (up to 4,096 UTF-8 bytes each), then encrypted file bytes (up to 16 KiB). On export the first password must be present and the file field empty. On import both password fields must be empty. The export response contains the file as-is. The import response contains the two length-prefixed fields. Never log either direction, send values via command-line arguments or replay a write on timeout.

Action 3 on Windows verifies the WPS binding. It takes three absolute local paths (root, state and storage config) followed by the two candidate passwords. A successful response byte of 1 confirms the existing encrypted binding. A value of 2 permits preparation for an unchanged, unencrypted workspace without rules. Neither outcome authorizes rewriting historical objects. A processing failure returns the fixed error `key-backup-failed`. Keep the backup file outside the sync root. See [Windows recovery and test scope](WINDOWS-CLOUD-RECOVERY-V14-ZH.md).

### Response header (12 bytes)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `CSRP` |
| 4 | 1 | version = 1 |
| 5 | 1 | status |
| 6 | 1 | op (echo of request op) |
| 7 | 1 | reserved = 0 |
| 8 | 4 | payload length (≤ 4 MiB) |
| 12 | n | payload |

Status: `0` OK (operation-specific payload above), `1` operation error, `2` unknown op,
`3` bad request.  Non-zero status payloads are a UTF-8 error message string
(no length prefix; the header length frames it).

### `mount_status` response payload (op 1)

`u64 updated_at`, `u32 mount_count`, `mount_count` × mount record,
`u32 stale_count`, `stale_count` × mount record.  Counts ≤ 256.

Mount record field order (all fields from `vfs_mount::status::MountRecord`
except `effective`):

```
mountpoint:str, remote:str, backend:str, state:str, pid:u32,
network_mode:bool, drive_type:opt<u32>, volname:str, read_only:bool,
profile:str, cache_mode:str, cache_dir:str, cache_max_size:str,
cache_max_age:str, read_ahead:str, read_chunk_size:str, dir_cache_time:str,
attr_timeout:str, started_at:u64, error:opt<str>, control_port:opt<u32>,
control_token:opt<str>, daemon_pid:opt<u32>, root:opt<str>, driver:opt<str>
```

`MountRecord.effective` (an arbitrary JSON value in CLI output) is omitted
from the binary projection; CLI JSON keeps it.  `control_token` is the existing
loopback control token already exposed by `mount-status --json`; it is sent
only over the same-user pipe and is never logged.

### `storage_usage` response payload (op 3)

```
version:u32 (=1), state:str, backend:str, source:str,
total_bytes:opt<u64>, used_bytes:opt<u64>, free_bytes:opt<u64>,
percent_used:opt<f64>, workspace_bytes:opt<u64>, detail:str,
error:opt<str>, collected_at:u64
```

This is the `vfs_mount::capacity::UsageReport` report for the supplied local
root (same computation as `storage-usage --root <dir> --json`).  A missing
root still yields `state=ok`, volume quota from the nearest existing ancestor
and `workspace_bytes` absent; this matches the CLI.  `error` is set for
backend errors.  `available` will return `state=ok` and the same nullable
numeric fields.

### `shell_lookup` response payload (op 2)

```
profile:str, root:str, state:str, mode:str, cloud:bool,
root_id:str, state_id:str, relative:str, excluded:bool, repository_path:str,
processor_family:str
```

Equivalent to the CLI `shell-lookup --path ...` JSON object's `workspace.*`
fields plus `relative`, `excluded`, `repository_path`. `processor_family` is mandatory (`cloudsync` or `restic`) and must agree with whether the registered mode is `restic`. This replaces the older op 2 payload that omitted the family: a missing or unknown family fails decoding, never implicitly becomes CloudSync. The paired Desktop and CLI must be updated together; other operation layouts are unchanged. Paths use UTF-8 with lossy conversion for non-Unicode Windows paths. The desktop reports shell lookup failures directly.

## Desktop integration details

Channel A uses `mount_status`, `shell_lookup` and `storage_usage_root`. Channel B uses `storage_usage_json` or `storage_usage_v2_json`, `processor_policy_json`, `wps_inspect` and the `cli_json_rpc` helpers in `windows/desktop_ipc.h`. Op 8 `ping` reports protocol version, supported opcodes and the server's concurrent client limit. That list describes IPC operations. Use `transfer-capabilities-v1` from the active worker for transfer decisions.

## Tests and benchmarks

Rust (Windows, debug or release):

```
cargo test --lib desktop_ipc
```

* `protocol_codec_roundtrip_and_validation`: header roundtrip, bad magic/
  version/oversized/truncated requests, unknown ops, malformed payloads.
* `binary_vs_cli_semantic_parity`: writes a full optional-field stale mount
  record, a local workspace (UTF-8 file name) and a registry record; compares
  binary-decoded mount records, capacity report and workspace selection with
  the CLI JSON values (semantic equality).  Volume free/used bytes are live
  counters and are compared with a tolerance before normalizing the volatile
  fields.
* `named_pipe_framing_reconnect_and_quit`: real named-pipe server/client on a
  random pipe: binary `mount_status`, unknown op rejection, reconnect after
  the first client disconnects, `storage_usage`, `quit` exit.

C++ end-to-end (after building release `cloudsync.exe`):

```
cl /nologo /std:c++20 /EHsc /utf-8 /W4 /O2 /Fe:target\ipc-smoke.exe windows\ipc_smoke.cpp advapi32.lib bcrypt.lib
target\ipc-smoke.exe target\release\cloudsync.exe
```

or build the `CloudSyncIpcTest` CMake target and run
`windows/build/Release/CloudSyncIpcTest.exe windows/build/Release/cloudsync.exe`.

The smoke checks binary decoding, server reuse, concurrent calls, recovery, shutdown and latency. Its simulated fallback explicitly increments a test counter and launches a CLI comparison. That test does not establish production desktop routing.

### Measured results (this host, 2026-12-23, release build)

`target\ipc-smoke.exe target\release\cloudsync.exe` — all checks PASS:

```
mount_status warm IPC n=300: p50=1.2754ms p95=1.7887ms mean=1.39918ms
mount_status spawn   n=25:  p50=59.7967ms p95=68.6183ms mean=60.0944ms
p50 speedup=46.8847x
```

Earlier repeat: warm IPC p50=1.2693ms, p95=1.5409ms; spawn p50=59.3876ms,
p95=62.9154ms.  Warm IPC latency is ~1.3 ms (not the 0.x ms of an empty
roundtrip): `mount_status` itself reads the mount registry and probes stale
helpers before encoding.  Even so, p95 is ~40× below a single spawn.

The smoke also verifies: one persistent server reused for
`mount_status` + `storage_usage` + `shell_lookup`; CLI JSON parity for the
same fixture; recovery after `TerminateProcess` on the server
(`server_starts` 2, `reconnects` 1); fallback signalling when the server
binary is unavailable (fallback CLI JSON still complete, then IPC restarts);
and clean `shutdown` with the server process exited and no handle left.

The parity checks in the C++ smoke compare the GUI-consumed values
(mountpoints, remote, state, cache/control/driver fields, UTF-8 selection
paths, capacity state/backend/source/workspace_bytes) against a separately
spawned CLI run.  The Rust parity test compares the full decoded binary
payloads (all mount record fields, all capacity fields including nullable
quota values, all selection fields) against the CLI's JSON values.

## Limits

The named-pipe server is Windows-only. Keep the desktop and worker protocol versions compatible. The benchmark above describes the dated build and host only. Recheck current latency and transport behavior with a matched pair.
