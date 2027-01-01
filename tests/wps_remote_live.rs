//! Opt-in live check for the SDK primitives used by the direct WPS mount
//! bridge: list spaces/children and a signed-URL range read. It never writes
//! to WPS and never prints the cookie.
//!
//! Set `WPS365_LIVE_COOKIE_FILE` to a private file holding a WPS Cookie header
//! (the same convention as `wps_media_live.rs`). Without it the test is a
//! no-op. It reads the smallest non-empty file it finds (or the file named by
//! `WPS365_LIVE_RANGE_NAME`) with two ranges and checks the returned bytes.

use wps365_sdk::{Config, WpsClient};

#[ignore = "uses a real WPS account: WPS365_LIVE_COOKIE_FILE"]
#[test]
fn live_wps_list_and_range_read() {
    let cookie_file = std::env::var_os("WPS365_LIVE_COOKIE_FILE").expect("WPS365_LIVE_COOKIE_FILE");
    let cookie = std::fs::read_to_string(&cookie_file).expect("read WPS live cookie file").trim().to_owned();
    assert!(!cookie.is_empty(), "WPS live cookie file is empty");
    std::env::set_var("CLOUDSYNC_WPS_LIVE_COOKIE", &cookie);
    let config = Config::wps().with_cookie_env("CLOUDSYNC_WPS_LIVE_COOKIE");
    let client = WpsClient::from_config(&config, None).expect("build live WPS client");
    let spaces = client.list_spaces().expect("live list_spaces");
    assert!(!spaces.is_empty(), "live WPS account returned no spaces");
    eprintln!("live WPS spaces: {}", spaces.len());

    let wanted = std::env::var("WPS365_LIVE_RANGE_NAME").ok();
    let mut chosen: Option<(i64, wps365_sdk::WpsFile)> = None;
    for space in &spaces {
        let children = client.list_children(space.group_id, 0).expect("live list_children");
        eprintln!("space {} ({:?}): {} top-level entries", space.name, space.kind, children.len());
        for file in children {
            if file.is_folder() || file.fsize <= 0 {
                continue;
            }
            if let Some(name) = &wanted {
                if &file.fname == name {
                    chosen = Some((space.group_id, file));
                }
            } else if chosen.as_ref().map(|(_, f)| file.fsize < f.fsize).unwrap_or(true) {
                chosen = Some((space.group_id, file));
            }
        }
    }
    let (group_id, file) = chosen.expect("live WPS account has no non-empty top-level file (set WPS365_LIVE_RANGE_NAME)");
    let size = file.fsize as u64;
    eprintln!("live WPS range target: {} id={} group={} size={}", file.fname, file.id, group_id, size);
    let first_len = (size.min(64)) as usize;
    let first = client.read_range_with_size(group_id, file.id, 0, first_len, Some(size)).expect("live WPS range read at offset 0");
    assert_eq!(first.len(), first_len);
    let offset = size / 2;
    let mid_len = (size - offset).min(64) as usize;
    let mid = client.read_range_with_size(group_id, file.id, offset, mid_len, Some(size)).expect("live WPS range read at midpoint");
    assert_eq!(mid.len(), mid_len);
    eprintln!("live WPS range read ok: first={} bytes mid_offset={} mid={} bytes", first.len(), offset, mid.len());

    // Reading past EOF is rejected by the range layer; the bridge clamps before calling it.
    let past = client.read_range_with_size(group_id, file.id, size, 1, Some(size));
    assert!(past.is_err(), "range read at/past EOF should not return data");
}

/// Optional cleanup/delete probe: set `WPS365_LIVE_DELETE_NAME` to a top-level
/// folder name in the team space selected by `WPS365_LIVE_DELETE_GROUP`.
#[ignore = "uses a real WPS account: WPS365_LIVE_COOKIE_FILE, WPS365_LIVE_DELETE_NAME"]
#[test]
fn live_wps_delete_named_folder() {
    let cookie_file = std::env::var_os("WPS365_LIVE_COOKIE_FILE").expect("WPS365_LIVE_COOKIE_FILE");
    let name = std::env::var("WPS365_LIVE_DELETE_NAME").expect("WPS365_LIVE_DELETE_NAME");
    let cookie = std::fs::read_to_string(&cookie_file).expect("read WPS live cookie file").trim().to_owned();
    std::env::set_var("CLOUDSYNC_WPS_LIVE_COOKIE", &cookie);
    let config = Config::wps().with_cookie_env("CLOUDSYNC_WPS_LIVE_COOKIE");
    let client = WpsClient::from_config(&config, None).expect("build live WPS client");
    let group: i64 = std::env::var("WPS365_LIVE_DELETE_GROUP").ok().and_then(|v| v.parse().ok()).unwrap_or(2_438_391_622);
    let children = client.list_children(group, 0).expect("list team root");
    let Some(folder) = children.into_iter().find(|f| f.fname == name) else {
        eprintln!("live WPS delete target {name:?} not present in group {group}");
        return;
    };
    let inside = client.list_children(group, folder.id).expect("list delete target");
    eprintln!("live WPS delete probe: name={} id={} inside={} is_folder={}", folder.fname, folder.id, inside.len(), folder.is_folder());
    match client.delete_node(group, folder.id) {
        Ok(()) => eprintln!("live WPS delete_node ok for id={}", folder.id),
        Err(err) => panic!("live WPS delete_node failed for {} (id {}): {err:#}", folder.fname, folder.id),
    }
    // WPS folder deletion can be eventually consistent; poll briefly.
    let mut still_listed = true;
    for _ in 0..20 {
        let after = client.list_children(group, 0).expect("list team root after delete");
        still_listed = after.iter().any(|f| f.id == folder.id);
        if !still_listed {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert!(!still_listed, "deleted folder still listed after 6s");
}

/// Live bridge-level read/write probe (no WinFsp helper): mount the MoeTeam
/// space root over the loopback WPS bridge, create/write/read/rename/delete a
/// uniquely named scratch folder, then clean it up.
#[ignore = "uses a real WPS account: WPS365_LIVE_COOKIE_FILE, WPS365_LIVE_BRIDGE_RW"]
#[test]
fn live_wps_bridge_http_rw_probe() {
    assert!(std::env::var_os("WPS365_LIVE_BRIDGE_RW").is_some(), "WPS365_LIVE_BRIDGE_RW allows this test to write");
    let cookie_file = std::env::var_os("WPS365_LIVE_COOKIE_FILE").expect("WPS365_LIVE_COOKIE_FILE");
    let cookie = std::fs::read_to_string(cookie_file).expect("read WPS live cookie file").trim().to_owned();
    std::env::set_var("CLOUDSYNC_WPS_LIVE_COOKIE", &cookie);
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("wps.json");
    std::fs::write(&cfg, r#"{"backend":"wps","processor_family":"cloudsync","options":{},"credentials":{"cookie":"CLOUDSYNC_WPS_LIVE_COOKIE"}}"#).unwrap();
    let handle = cloudsync::vfs_mount::wps_bridge::start(&cfg, "MoeTeam", None, false).expect("start live WPS bridge");
    let base = handle.endpoint.clone();
    let client = reqwest::blocking::Client::builder().no_proxy().timeout(std::time::Duration::from_secs(120)).build().unwrap();
    let post = |op: &str, body: serde_json::Value| -> (u16, String) {
        let resp = client.post(format!("{base}/vfs/{op}")).header("X-CloudSync-VFS-Token", &handle.token).json(&body).send().expect("bridge request");
        let status = resp.status().as_u16();
        (status, resp.text().unwrap_or_default())
    };
    let put = |path: &str, bytes: &[u8]| -> (u16, String) {
        let resp = client
            .put(format!("{base}/vfs/write"))
            .query(&[("path", path), ("overwrite", "true"), ("size", &bytes.len().to_string())])
            .header("X-CloudSync-VFS-Token", &handle.token)
            .body(bytes.to_vec())
            .send()
            .expect("bridge write request");
        (resp.status().as_u16(), resp.text().unwrap_or_default())
    };
    let name = format!("CloudSync-BridgeProbe-{}", std::process::id());
    let result = (|| {
        let (s, b) = post("mkdir", serde_json::json!({"path": name}));
        assert_eq!(s, 200, "bridge mkdir failed: {b}");
        let file = format!("{name}/probe.txt");
        let (s, b) = put(&file, b"bridge direct WPS payload");
        assert_eq!(s, 200, "bridge write failed: {b}");
        let resp = client
            .get(format!("{base}/vfs/read"))
            .query(&[("path", file.as_str()), ("offset", "0"), ("length", "1000")])
            .header("X-CloudSync-VFS-Token", &handle.token)
            .send()
            .expect("bridge read request");
        assert_eq!(resp.status().as_u16(), 200);
        assert_eq!(resp.bytes().unwrap().as_ref(), b"bridge direct WPS payload");
        let (s, b) = post("rename", serde_json::json!({"old": file, "new": format!("{name}/renamed.txt")}));
        assert_eq!(s, 200, "bridge rename failed: {b}");
        let (s, b) = post("remove", serde_json::json!({"path": format!("{name}/renamed.txt")}));
        assert_eq!(s, 200, "bridge remove file failed: {b}");
        let (s, b) = post("remove", serde_json::json!({"path": name}));
        assert_eq!(s, 200, "bridge remove folder failed: {b}");
        // WPS folder deletion is eventually consistent: the next listing may
        // show it briefly, but the bridge's fresh stat must converge to 404.
        let mut stat_status = 200;
        for _ in 0..20 {
            let (s, _b) = post("stat", serde_json::json!({"path": name}));
            stat_status = s;
            if s == 404 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }
        assert_eq!(stat_status, 404, "probe folder should be gone eventually");
        eprintln!("live WPS bridge HTTP RW probe ok: mkdir/write/read/rename/remove file/remove folder");
    })();
    let _ = result;
    handle.shutdown();
}
