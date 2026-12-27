#![cfg(windows)]
use std::{fs,process::Command};

// Real CLI entry point, invalid inputs only. Every case uses an independent
// temp profile root; no endpoint request, CF setup, user registry or files.
#[test]
fn native_invalid_startup_never_creates_desktop_registry() {
    for (token,endpoint,error) in [
        (None,"http://127.0.0.1:1","CLOUDSYNC_TOKEN is required"),
        (Some("tiny"),"http://127.0.0.1:1","token must contain at least 16 characters"),
        (Some("synthetic-test-token"),"ftp://example.invalid","invalid endpoint"),
    ] {
        let t=tempfile::tempdir().unwrap();
        let app=t.path().join("app");
        let root=t.path().join("root");
        let state=t.path().join("state");
        fs::create_dir(&app).unwrap();
        fs::create_dir(&root).unwrap();
        let mut cmd=Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        cmd.current_dir(t.path()).env("LOCALAPPDATA",&app).env("APPDATA",&app)
            .env_remove("CLOUDSYNC_TOKEN").env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["client","--desktop-profile","native-preflight-fixture","--root"])
            .arg(&root).arg("--state").arg(&state).arg("--server").arg(endpoint)
            .args(["--once","--cloud-files"]);
        if let Some(token)=token {cmd.env("CLOUDSYNC_TOKEN",token);}
        let got=cmd.output().unwrap();
        assert!(!got.status.success(),"malformed startup must fail");
        let err=String::from_utf8_lossy(&got.stderr);
        assert!(err.contains(error),"expected fixed startup error classification");
        if let Some(token)=token {
            assert!(!err.contains(token),"startup error printed token");
            assert!(!String::from_utf8_lossy(&got.stdout).contains(token),"startup output printed token");
        }
        assert!(!app.join("CloudSync").join("Workspaces").exists(),"invalid startup created registry metadata");
        assert!(!state.exists(),"invalid startup created sync state");
        assert_eq!(fs::read_dir(&root).unwrap().count(),0,"invalid startup modified fixture root");
    }
}
