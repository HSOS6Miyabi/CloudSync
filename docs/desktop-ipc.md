# Desktop ↔ CLI persistent binary IPC

The WinUI desktop used to spawn `cloudsync.exe` for every hot read-only query
(`mount-status --json` every 5 s while settings are visible, local
`storage-usage --root ... --json` every 30 s, and `shell-lookup --path ...`
for Shell history/actions).  Each spawn costs ~35–45 ms on this machine.  The
desktop now lazily starts one read-only `cloudsync.exe ipc-server` process per
launch and talks to it over a Windows named pipe using a compact, versioned
**binary** protocol.

JSON is **not** used on the IPC channel.  The CLI commands keep their existing
JSON stdout contract unchanged; the desktop keeps its existing JSON parsers
only for the spawn fallback path.  `src/desktop_ipc.rs` tests assert semantic
parity between binary responses and the CLI JSON output.

## Files

| File | Role |
| --- | --- |
| `src/desktop_ipc.rs` | Protocol, binary codecs, request dispatch, named-pipe server, Rust unit/parity tests |
| `src/main.rs` | New `ipc-server --pipe <\\.\pipe\...> [--once]` subcommand |
| `src/lib.rs` | Exposes `desktop_ipc` |
| `src/workspaces.rs` | Read-only `Registration::root_id()` / `state_id()` accessors for the binary selection payload |
| `windows/desktop_ipc.h` | C++ client: random pipe name, lazy server start, persistent connection, binary encode/decode, fallback signalling, Job-object lifecycle |
| `windows/main.cpp` | Hot call sites use the typed binary client first and the existing spawn+JSON path as fallback; job/shutdown hooks |
| `windows/ipc_smoke.cpp` | End-to-end C++ smoke: binary decoding, CLI parity, crash recovery, shutdown, latency benchmark |
| `windows/CMakeLists.txt` | Adds the `CloudSyncIpcTest` target |

## Architecture and lifecycle

* On the first hot call, the desktop generates a fresh 128-bit random pipe name
  (`BCryptGenRandom`) of the form `\\.\pipe\cloudsync-ipc-<32 hex>` and starts
  `cloudsync.exe ipc-server --pipe <name>`.  The server uses
  `first_pipe_instance(true)` and the default same-user DACL.
* The client keeps one overlapped named-pipe connection open and serializes
  all calls behind a mutex.  The server creates the next pipe instance before
  serving the current client, so a reconnect after a dropped connection works
  without restarting the process.
* `ipc-server` reads requests until the client disconnects or sends `quit`.
  On disconnect it waits for a reconnect (persistent mode).  `--once` exits
  after the first client (tests).
* The server process is assigned to the desktop's existing
  `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` Job object (`desktop_ipc::set_job`),
  so it cannot outlive the desktop.  `finish_quit` also sends `quit` and waits
  for the server to exit (`desktop_ipc::shutdown`) before closing the Job.
* On any transport/protocol failure the client kills the stuck server, retries
  once with a new connection/server, and if that still fails the caller falls
  back to the unchanged spawn path (`run_agent` + JSON parser).  Operation
  errors from the server (e.g. `shell-lookup` path outside a workspace) return
  the error message and the caller also uses the spawn fallback so the user
  sees the exact CLI error behaviour.  Fallback counts are in
  `desktop_ipc::stats()`.
* The server is started with `CLOUDSYNC_TOKEN`, `RESTIC_PASSWORD`,
  `CLOUDSYNC_WPS_STORAGE` and `CLOUDSYNC_WPS_THUMBNAIL_POLICY` removed from
  its environment.  Only local read-only operations are served; the
  `--storage` capacity path (which may need secret env references or WPS
  network auth) remains on the existing spawn path.

### Security model

* The random per-launch pipe name prevents collisions and predictable-name
  squatting; `first_pipe_instance` refuses to attach to a pre-existing pipe.
* Access control is the Windows default named-pipe DACL (same user, SYSTEM,
  Administrators); no cross-user access is intended.  The pipe name is an
  address, not a bearer credential; no token/password is passed in argv.
* Only four operations exist: `mount_status`, `shell_lookup` (canonicalized
  path must be inside a registered workspace), local `storage_usage` with a
  root path, and `quit`.  Unknown ops are rejected.
* All lengths and counts are bounded: request payload ≤ 64 KiB, response
  payload ≤ 4 MiB, strings ≤ 65,535 UTF-8 bytes, paths ≤ 32 KiB, mounts ≤ 256
  per list.  Truncated, over-long, trailing-byte, bad-magic/version/boolean/
  tag payloads are rejected or cause fallback.
* Server output is raw binary data, not executable; the desktop never invokes
  a shell for it.  Server stdout/stderr are not piped (`CREATE_NO_WINDOW`,
  no inherited std handles); the server must not log secrets (none are passed).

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

Ops: `1` mount_status (empty payload), `2` shell_lookup (`str` path),
`3` storage_usage (`str` local root), `4` quit (empty payload, server replies
OK then exits).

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

Status: `0` OK (binary payload below), `1` operation error, `2` unknown op,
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
root_id:str, state_id:str, relative:str, excluded:bool, repository_path:str
```

Equivalent to the CLI `shell-lookup --path ...` JSON object's `workspace.*`
fields plus `relative`, `excluded`, `repository_path`.  Paths are UTF-8
(LLVM lossy for non-Unicode Windows paths).  A path outside every registered
workspace produces status `1` with the CLI error message; the desktop then
runs the CLI fallback.

## Desktop integration details

* `desktop_ipc::mount_status(MountSnapshot&)`
* `desktop_ipc::storage_usage_root(std::wstring const& root, CapacityInfo&)`
  — local `--root` capacity branch only (`mode()` 0/2); modes 1/3
  (`--storage`) still spawn.
* `desktop_ipc::shell_lookup(std::wstring const& path, ShellSelection&)`
* `desktop_ipc::record_fallback()` — callers increment `fallbacks` when they
  fall back to spawn.
* `desktop_ipc::set_job(HANDLE)` / `desktop_ipc::shutdown()` /
  `desktop_ipc::server_pid()` / `desktop_ipc::stats()`.
* `MountInfo`, `MountSnapshot`, `CapacityInfo`, `ShellSelection` live in
  `windows/desktop_ipc.h`; the JSON fallback parsers in `main.cpp` populate the
  same structs, so both paths drive the same UI state.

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

The smoke asserts binary decoding of every GUI-consumed field, that the one
persistent server was reused for all ops (`stats().binary_ok==3`,
`server_starts==1`), the CLI JSON fallback produces matching mount/capacity/
selection values, recovery after killing the server, clean shutdown with no
remaining `ipc-server` process, and warm-IPC vs spawn latency.  It prints p50,
p95 and mean for both.  Results are recorded below.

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

## Limits / non-goals

* Read-only hot calls only.  Mutating commands (`mount`, `unmount`,
  `shell-exclude`, WPS login, updates, restic, etc.) still spawn.
* Capacity for `--storage` (direct/WPS) remains on the spawn path because it
  may require secret environment/DPAPI material; only local `--root` reports
  use IPC.
* The pipe is Windows-only; on other platforms `ipc-server` reports an error.
  The desktop is Windows-only anyway and the CLI fallback is unchanged.
* Binary `MountRecord` omits `effective`; all GUI-consumed and other CLI
  fields are carried.  `shell_lookup` paths use lossy UTF-8 conversion.
* The protocol is versioned but has no capability negotiation yet: a version
  or magic mismatch makes the client restart its own server and/or fall back
  to spawn.  A future protocol version should bump both `PROTOCOL_VERSION`
  constants and the docs.
* Server has no idle timeout; its lifetime is tied to the desktop Job object
  and graceful `quit`/EOF.  If the desktop is killed without the Job closing
  (unusual), the server exits when the pipe connection drops?  No: it waits
  for a reconnect.  The Job is the authoritative cleanup path; the standalone
  `ipc-server` can be stopped with `quit` or Ctrl+C.
* Latency numbers are host-specific (VM, antivirus, debug vs release); use the
  smoke output on the target machine for regression tracking.
