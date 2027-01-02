//! Frames in `tests/golden/ipc` are written down once from the documented layout.
//! `windows/ipc_golden_test.cpp` reads the same files, so a change on one side only
//! fails here or there. Never regenerate a file from the code it checks.
use super::*;
use crate::sync_protocol::{self as event, EventKind};

const PATH: &str = "D:\\同步\\报告.txt";

fn golden(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/ipc").join(name).with_extension("bin");
    std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn response(name: &str, op: u8) -> Vec<u8> {
    let frame = golden(name);
    let header = decode_response_header(&frame[..HEADER_LEN]).unwrap();
    assert_eq!((header.op, header.status), (op, STATUS_OK), "{name}");
    assert_eq!(frame.len(), HEADER_LEN + header.payload_len, "{name}");
    frame[HEADER_LEN..].to_vec()
}

#[test]
fn events_match_the_golden_frames() {
    for (name, kind, payload) in [
        ("event-lifecycle", EventKind::SyncLifecycle, r#"{"event":"sync_start"}"#),
        ("event-transfer", EventKind::Transfer, r#"{"path":"文档/a.txt","completed_bytes":4096}"#),
        ("event-empty", EventKind::ProviderNotice, ""),
    ] {
        let frame = golden(name);
        assert_eq!(event::encode_frame(kind, payload.as_bytes()).unwrap(), frame, "{name}");
        assert_eq!(event::decode_frame(&frame).unwrap(), (kind, payload.as_bytes().to_vec()), "{name}");
    }
    let header = event::decode_header(&golden("event-max-length-header")).unwrap();
    assert_eq!(header.length, event::MAX_EVENT_PAYLOAD);
    for (name, reason) in [
        ("event-unknown-kind", "unknown CSAE event kind: 7"),
        ("event-kind-zero", "unknown CSAE event kind: 0"),
        ("event-wrong-version", "unsupported CSAE event protocol version: 2"),
        ("event-wrong-magic", "magic is invalid"),
        ("event-truncated", "length mismatch"),
        ("event-truncated-header", "truncated"),
        ("event-over-max-header", "exceeds 4 MiB limit"),
    ] {
        let error = format!("{:#}", event::decode_frame(&golden(name)).unwrap_err());
        assert!(error.contains(reason), "{name}: {error}");
    }
}

#[test]
fn requests_match_the_golden_frames() {
    let path = encode_path_request(PATH).unwrap();
    let usage = encode_storage_usage_v2_extended_request(
        STORAGE_USAGE_KIND_RESTIC_REPO, "D:\\同步", "C:\\s.json", "", "https://example.test", "D:\\repo", "geheim",
    )
    .unwrap();
    for (name, op, payload) in [
        ("request-mount-status", OP_MOUNT_STATUS, &[][..]),
        ("request-quit", OP_QUIT, &[][..]),
        ("request-shell-lookup", OP_SHELL_LOOKUP, &path),
        ("request-storage-usage", OP_STORAGE_USAGE, &path),
        ("request-storage-usage-v2", OP_STORAGE_USAGE_V2, &usage),
    ] {
        let frame = golden(name);
        assert_eq!(encode_request(op, payload).unwrap(), frame, "{name}");
        assert_eq!(decode_request(&frame).unwrap(), (op, payload.to_vec()), "{name}");
    }
    assert_eq!(read_single_path(&path).unwrap(), PATH);
    let decoded = decode_storage_usage_v2_request(&usage).unwrap();
    assert_eq!((decoded.kind, decoded.root.as_str(), decoded.storage.as_str(), decoded.state.as_str()),
        (STORAGE_USAGE_KIND_RESTIC_REPO, "D:\\同步", "C:\\s.json", ""));
    assert_eq!((decoded.server_url.as_str(), decoded.restic_repo.as_str(), decoded.secret.as_str()),
        ("https://example.test", "D:\\repo", "geheim"));
    assert_eq!(decode_request_header(&golden("request-max-length-header")).unwrap().payload_len, MAX_REQUEST_PAYLOAD);
    for (name, reason) in [
        ("request-wrong-version", "unsupported IPC protocol version"),
        ("request-wrong-magic", "magic is invalid"),
        ("request-truncated", "length does not match"),
        ("request-over-max-header", "payload is too large"),
    ] {
        let error = format!("{:#}", decode_request(&golden(name)).unwrap_err());
        assert!(error.contains(reason), "{name}: {error}");
    }
}

fn mount(mountpoint: &str, full: bool) -> MountRecord {
    let text = |value: &str| full.then(|| value.to_owned());
    MountRecord {
        mountpoint: mountpoint.into(), remote: "remote:桶".into(), backend: "s3".into(), state: "mounted".into(),
        pid: 1234, network_mode: true, drive_type: full.then_some(3), volname: "云盘".into(), read_only: false,
        profile: "default".into(), cache_mode: "full".into(), cache_dir: "C:\\cache".into(),
        cache_max_size: "10G".into(), cache_max_age: "1h".into(), read_ahead: "128M".into(),
        read_chunk_size: "8M".into(), dir_cache_time: "5m".into(), attr_timeout: "1s".into(),
        started_at: 1_700_000_000_123, error: text("boom"), control_port: full.then_some(65535),
        control_token: text("token"), daemon_pid: full.then_some(4242), effective: None,
        root: text("D:\\同步"), driver: text("winfsp"),
    }
}

#[test]
fn responses_match_the_golden_frames() {
    let frame = |op, payload: Vec<u8>| encode_response_frame(op, &ok(payload)).unwrap();

    let payload = response("response-mount-status", OP_MOUNT_STATUS);
    let (updated, live, stale) = decode_mount_status(&payload).unwrap();
    assert_eq!(updated, 1_700_000_000_456);
    assert_eq!(serde_json::to_value([&live, &stale]).unwrap(),
        serde_json::to_value([[mount("Z:", true)], [mount("Y:", false)]]).unwrap());
    assert_eq!(frame(OP_MOUNT_STATUS, encode_mount_status(updated, &live, &stale).unwrap()), golden("response-mount-status"));

    let usage = decode_storage_usage(&response("response-storage-usage", OP_STORAGE_USAGE)).unwrap();
    assert_eq!(serde_json::to_value(&usage).unwrap(), serde_json::json!({
        "version": 1, "state": "ok", "backend": "s3", "source": "provider", "total_bytes": 1u64 << 40,
        "used_bytes": null, "free_bytes": 5, "percent_used": 12.5, "workspace_bytes": 0, "detail": "细节",
        "error": null, "collected_at": 1_700_000_000u64,
    }));
    assert_eq!(frame(OP_STORAGE_USAGE, encode_storage_usage(&usage).unwrap()), golden("response-storage-usage"));

    let selection = crate::workspaces::Selection {
        workspace: serde_json::from_value(serde_json::json!({
            "profile": "default", "root": "D:\\同步", "state": "C:\\state", "mode": "client", "cloud": true,
            "processor_family": "cloudsync", "root_id": "root-id", "state_id": "state-id",
        }))
        .unwrap(),
        relative: "报告.txt".into(), excluded: false, repository_path: "报告.txt".into(),
    };
    assert_eq!(frame(OP_SHELL_LOOKUP, encode_shell_selection(&selection).unwrap()), golden("response-shell-lookup"));
    let payload = response("response-shell-lookup", OP_SHELL_LOOKUP);
    let wire = decode_shell_selection(&payload).unwrap();
    assert_eq!(wire.processor_family, crate::processor_family::ProcessorFamily::CloudSync);
    let legacy = &payload[..payload.len() - (4 + "cloudsync".len())];
    assert!(decode_shell_selection(legacy).is_err());
    let mut unknown = payload.clone();
    unknown[legacy.len() + 4..].copy_from_slice(b"undefined");
    assert!(decode_shell_selection(&unknown).is_err());
    let mut mismatch = legacy.to_vec();
    mismatch.extend_from_slice(&6u32.to_le_bytes());
    mismatch.extend_from_slice(b"restic");
    assert!(decode_shell_selection(&mismatch).is_err());
    let mut trailing = payload.clone(); trailing.push(0);
    assert!(decode_shell_selection(&trailing).is_err());
    assert_eq!((wire.root.as_str(), wire.state.as_str(), wire.cloud, wire.root_id.as_str(), wire.state_id.as_str()),
        ("D:\\同步", "C:\\state", true, "root-id", "state-id"));
    assert_eq!((wire.relative.as_str(), wire.excluded, wire.repository_path.as_str()), ("报告.txt", false, "报告.txt"));
    let mut restic = selection;
    restic.workspace.mode = "restic".into();
    restic.workspace.cloud = false;
    restic.workspace.processor_family = crate::processor_family::ProcessorFamily::Restic;
    assert_eq!(frame(OP_SHELL_LOOKUP, encode_shell_selection(&restic).unwrap()), golden("response-shell-lookup-restic"));
    let wire = decode_shell_selection(&response("response-shell-lookup-restic", OP_SHELL_LOOKUP)).unwrap();
    assert_eq!(wire.processor_family, crate::processor_family::ProcessorFamily::Restic);
    assert_eq!((wire.mode.as_str(), wire.cloud), ("restic", false));
    restic.workspace.mode = "native".into();
    assert!(encode_shell_selection(&restic).is_err());

    for (name, status, message) in [
        ("response-error", STATUS_ERROR, "云端不可用"),
        ("response-bad-request", STATUS_BAD_REQUEST, "bad path"),
        ("response-unknown-op", STATUS_UNKNOWN_OP, "unknown"),
    ] {
        assert_eq!(encode_response_frame(OP_MOUNT_STATUS, &error(status, message)).unwrap(), golden(name), "{name}");
    }
    for (name, reason) in [
        ("response-wrong-version", "unsupported IPC protocol version"),
        ("response-wrong-magic", "magic is invalid"),
        ("response-over-max-header", "payload is too large"),
    ] {
        let error = format!("{:#}", decode_response_header(&golden(name)[..HEADER_LEN]).unwrap_err());
        assert!(error.contains(reason), "{name}: {error}");
    }
    let error = decode_mount_status(&golden("response-trailing-bytes")[HEADER_LEN..]).unwrap_err();
    assert!(error.to_string().contains("trailing bytes"), "{error}");
}
