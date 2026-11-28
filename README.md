# CloudSync

Native file synchronization for ordinary filesystem directories.

- Rust server and synchronization agent, with a separate SQLite index.
- HTTP/1.1 and HTTP/2, SSE and WebSocket notifications, and WebDAV access.
- Content-defined BLAKE3 chunks, resumable transfers and optional Zstandard compression.
- Windows Cloud Filter integration for on-demand files.

## Build and run

Install a current stable Rust toolchain. On Windows install the Visual Studio C++ Desktop workload and Windows SDK.

    cargo build --release
    cargo test --all-targets

Set CLOUDSYNC_TOKEN to a strong random secret, then run:

    cloudsync server --root /srv/projects --state /var/lib/cloudsync/projects
    cloudsync client --root /home/user/projects --state /home/user/.local/state/cloudsync/projects --server https://sync.example.com

Use --cloud-files on a supported Windows NTFS volume to enable on-demand placeholders. Use --notify sse, --notify websocket, or --notify poll; --once performs one pass.

WebDAV is available at /dav/ with username cloudsync and the configured token as password. Native synchronization uses /v1/ and does not use WebDAV.

Deploy behind a TLS reverse proxy with HTTP/1.1 upstream, forwarded Upgrade/Connection headers for WebSockets, and buffering disabled for SSE. Keep the state directory outside the workspace, and exclude .cloudsync-work from unrelated backup or synchronization tools.
