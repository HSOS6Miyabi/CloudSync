
use std::{fs, path::Path, process::Command};

#[test]
fn wps_history_rejects_unproven_local_paths_before_authentication() {
    let t = tempfile::tempdir().unwrap();
    // macOS temporary paths can have a symlink ancestor. The legitimate
    // cases exercise the later profile/baseline gate, not that earlier guard.
    let fixture = t.path().canonicalize().unwrap();
    assert!(fixture.ancestors().filter(|p| p.file_name().is_some()).all(|p|
        !fs::symlink_metadata(p).unwrap().file_type().is_symlink()));
    let appdata = fixture.join("profile-data");
    let root = fixture.join("workspace");
    let state = fixture.join("state");
    fs::create_dir_all(root.join(".cloudsync-work")).unwrap();
    fs::create_dir_all(root.join("folder")).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&appdata).unwrap();
    let file = root.join("new.txt");
    fs::write(&file, b"local-only").unwrap();
    let outside = fixture.join("outside.txt");
    fs::write(&outside, b"unrelated").unwrap();

    // This is an isolated subprocess-only workspace registry, not the user's
    // HKCU or the user application's real LOCALAPPDATA registry.
    let prior = std::env::var_os("LOCALAPPDATA");
    std::env::set_var("LOCALAPPDATA", &appdata);
    let registry=cloudsync::workspaces::Registry::user().unwrap();
    registry.register("fixture", &root, &state, "wps", false).unwrap();
    match prior {
        Some(value) => std::env::set_var("LOCALAPPDATA", value),
        None => std::env::remove_var("LOCALAPPDATA"),
    }
    let config = fixture.join("storage.json");
    fs::write(
        &config,
        serde_json::to_vec(&serde_json::json!({
            "backend":"wps","processor_family":"cloudsync","options":{"scope":"drive"},"credentials":{}
        })).unwrap(),
    ).unwrap();

    let isolated = || {
        let mut command = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        command.env_clear().env("LOCALAPPDATA", &appdata);
        // The test child must not inherit a user's authenticated session.
        for key in ["SystemRoot", "WINDIR"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        command
    };
    let invoke = |profile: &str, path: &Path| {
        let output = isolated().args(["wps-path-history", "--profile", profile,"--path"])
            .arg(path).arg("--storage").arg(&config).arg("list")
            .output().unwrap();
        assert!(!output.status.success(), "unproven path was accepted");
        assert!(output.stdout.is_empty(), "no history data may be returned");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };

    let wrong = invoke("other-profile", &file);
    assert!(wrong.contains("Select a synchronized WPS file"), "{wrong}");
    let external = invoke("fixture", &outside);
    assert!(!external.contains("sign in to WPS"), "{external}");
    let folder = invoke("fixture", &root.join("folder"));
    assert!(folder.contains("Select a synchronized WPS file"), "{folder}");

    fs::write(state.join("exclusions.txt"), b"new.txt\n").unwrap();
    let excluded = invoke("fixture", &file);
    assert!(excluded.contains("Select a synchronized WPS file"), "{excluded}");
    fs::write(state.join("exclusions.txt"), b"").unwrap();

    // A path that is genuinely contained in the registered workspace still
    // may not be used unless its synced baseline identity is proven.
    let missing=invoke("fixture",&file);assert!(missing.contains("No synchronized WPS version is available"), "{missing}");
    // Keep both instance locks, the active desktop lease and a WAL writer
    // alive across the actual CLI calls. No real WPS credentials or network.
    let _lease=registry.admit_desktop_profile("fixture").unwrap();
    let _owner=cloudsync::model::Workspace::open(&root,&state).unwrap();
    let lookup=isolated().args(["shell-lookup","--path"]).arg(&file).output().unwrap();
    assert!(lookup.status.success(),"{}",String::from_utf8_lossy(&lookup.stderr));
    let selected:serde_json::Value=serde_json::from_slice(&lookup.stdout).unwrap();
    assert_eq!(selected["workspace"]["profile"],"fixture");
    assert_eq!(selected["relative"],"new.txt");
    let connection=rusqlite::Connection::open(state.join("wps-sync.db")).unwrap();
    connection.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    let empty=invoke("fixture",&file);
    assert!(empty.contains("No synchronized WPS version is available"),"{empty}");
    connection.execute_batch("CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL);").unwrap();
    let row=serde_json::json!({
        "kind":"file","hash":"0000000000000000000000000000000000000000000000000000000000000000",
        "size":10,"local_mtime":0,"local_file_key":"",
        "group_id":1,"remote_id":1,"parent_id":1,"remote_name":"new.txt",
        "fver":1,"remote_mtime":0,"remote_size":10,"fsha":"0000000000000000000000000000000000000000"
    });
    connection.execute("INSERT INTO wps_base VALUES(?1,?2)",rusqlite::params!["new.txt",row.to_string()]).unwrap();
    let changed = invoke("fixture", &file);
    assert!(changed.contains("No synchronized WPS version is available"), "{changed}");
    let mut current=row.clone();
    current["hash"]=cloudsync::model::digest(b"local-only").into();
    connection.execute("UPDATE wps_base SET data=?1",[current.to_string()]).unwrap();
    connection.execute_batch("CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
        INSERT INTO wps_meta VALUES('binding','synthetic');
        BEGIN IMMEDIATE; DELETE FROM wps_base;").unwrap();
    // Stop at config validation, after checking the last committed snapshot.
    fs::write(&config,br#"{"backend":"wps","processor_family":"cloudsync","options":{"scope":"invalid-fixture"},"credentials":{}}"#).unwrap();
    let live = invoke("fixture",&file);
    assert!(live.contains("WPS option scope"),"{live}");
    connection.execute_batch("ROLLBACK").unwrap();
    drop(connection);

    let alias=root.join("link.txt");let inside_alias=root.join("inside-alias.txt");
    #[cfg(unix)]
    let made_link=std::os::unix::fs::symlink(&outside,&alias).is_ok();
    #[cfg(windows)]
    let made_link=std::os::windows::fs::symlink_file(&outside,&alias).is_ok();
    #[cfg(not(any(unix,windows)))]
    let made_link=false;
    if made_link { println!("EXTERNAL_SYMLINK_CASE=verified");
        let rejected=invoke("fixture",&alias);
        assert!(!rejected.contains("sign in to WPS"), "{rejected}");
        assert_eq!(fs::read(&outside).unwrap(),b"unrelated");assert!(rejected.contains("Symbolic links")||rejected.contains("reparse point"), "{rejected}");
    } else { println!("EXTERNAL_SYMLINK_CASE=not available under test user"); }
    #[cfg(unix)]
    let inside_made=std::os::unix::fs::symlink(&file,&inside_alias).is_ok();
    #[cfg(windows)]
    let inside_made=std::os::windows::fs::symlink_file(&file,&inside_alias).is_ok();
    #[cfg(not(any(unix,windows)))]
    let inside_made=false;
    if inside_made {
        let rejected=invoke("fixture",&inside_alias);
        assert!(rejected.contains("Symbolic links")||rejected.contains("reparse point"),"{rejected}");
        println!("INTERNAL_ALIAS_CASE=verified");
    }else{println!("INTERNAL_ALIAS_CASE=not available under test user");}
}
