#![cfg(windows)]
use std::{fs, process::Command};

// Real CLI entry point, invalid inputs only. Every case uses an independent
// temp profile root; no endpoint request, CF setup, user registry or files.
#[test]
fn native_invalid_startup_never_creates_desktop_registry() {
    struct Case<'a> {
        profile: &'a str,
        token: Option<&'a str>,
        endpoint: &'a str,
        once: bool,
        extra: &'a [&'a str],
        error: &'a str,
    }
    let valid_gen = "123456789abcdef0123456789abcdef0";
    let cases = [
        Case {
            profile: "native-preflight-fixture",
            token: None,
            endpoint: "http://127.0.0.1:1",
            once: true,
            extra: &[],
            error: "CLOUDSYNC_TOKEN is required",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("tiny"),
            endpoint: "http://127.0.0.1:1",
            once: true,
            extra: &[],
            error: "token must contain at least 16 characters",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "ftp://example.invalid",
            once: true,
            extra: &[],
            error: "invalid endpoint",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "https://user@example.invalid",
            once: true,
            extra: &[],
            error: "invalid endpoint",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "https://:secret@example.invalid",
            once: true,
            extra: &[],
            error: "invalid endpoint",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "https://example.invalid/?q=x",
            once: true,
            extra: &[],
            error: "invalid endpoint",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "https://example.invalid/#fragment",
            once: true,
            extra: &[],
            error: "invalid endpoint",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "not a URL",
            once: true,
            extra: &[],
            error: "relative URL without a base",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: true,
            extra: &["--interval", "0"],
            error: "invalid interval",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: true,
            extra: &["--pause-hydration", "reject"],
            error: "pause hydration policy is for a connected watch; --once retains its explicit behavior",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: false,
            extra: &["--desktop-advisory-v2-pipe-handle", "1"],
            error: "native desktop advisory pipe requires both handle and generation",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: true,
            extra: &[
                "--desktop-advisory-v2-pipe-handle",
                "1",
                "--desktop-advisory-v2-generation",
                valid_gen,
            ],
            error: "native desktop advisory pipe is for a paired desktop watch",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: false,
            extra: &[
                "--desktop-advisory-v2-pipe-handle",
                "0",
                "--desktop-advisory-v2-generation",
                valid_gen,
            ],
            error: "invalid native desktop advisory pipe handle",
        },
        Case {
            profile: "native-preflight-fixture",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: false,
            extra: &[
                "--desktop-advisory-v2-pipe-handle",
                "1",
                "--desktop-advisory-v2-generation",
                "00000000000000000000000000000000",
            ],
            error: "invalid native desktop advisory generation",
        },
        Case {
            profile: "Invalid Profile",
            token: Some("synthetic-test-token"),
            endpoint: "http://127.0.0.1:1",
            once: true,
            extra: &[],
            error: "invalid desktop profile",
        },
    ];

    for case in cases {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        let root = t.path().join("root");
        let state = t.path().join("state");
        fs::create_dir(&app).unwrap();
        fs::create_dir(&root).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_cloudsync"));
        cmd.current_dir(t.path())
            .env("LOCALAPPDATA", &app)
            .env("APPDATA", &app)
            .env_remove("CLOUDSYNC_TOKEN")
            .env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["client", "--desktop-profile", case.profile, "--root"])
            .arg(&root)
            .arg("--state")
            .arg(&state)
            .arg("--server")
            .arg(case.endpoint)
            .arg("--cloud-files");
        if case.once {
            cmd.arg("--once");
        }
        cmd.args(case.extra);
        if let Some(token) = case.token {
            cmd.env("CLOUDSYNC_TOKEN", token);
        }
        let got = cmd.output().unwrap();
        assert!(
            !got.status.success(),
            "malformed startup must fail for expected error: {}",
            case.error
        );
        let err = String::from_utf8_lossy(&got.stderr);
        assert!(
            err.contains(case.error),
            "expected fixed startup error classification `{}`, got stderr: `{err}`",
            case.error
        );
        if let Some(token) = case.token {
            assert!(!err.contains(token), "startup error printed token");
            assert!(
                !String::from_utf8_lossy(&got.stdout).contains(token),
                "startup output printed token"
            );
        }
        assert!(
            !app.join("CloudSync").join("Workspaces").exists(),
            "invalid startup created registry metadata for error `{}`",
            case.error
        );
        assert!(
            !state.exists(),
            "invalid startup created sync state for error `{}`",
            case.error
        );
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            0,
            "invalid startup modified fixture root for error `{}`",
            case.error
        );
    }
}

#[test]
fn native_directory_and_layout_failure_stages_leave_no_profile_record() {
    let token = "synthetic-test-token";
    // 1. Missing root directory
    {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        let missing_root = t.path().join("missing-root");
        let state = t.path().join("state");
        fs::create_dir(&app).unwrap();
        let got = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .current_dir(t.path())
            .env("LOCALAPPDATA", &app)
            .env("APPDATA", &app)
            .env("CLOUDSYNC_TOKEN", token)
            .env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["client", "--desktop-profile", "native-missing-root", "--root"])
            .arg(&missing_root)
            .arg("--state")
            .arg(&state)
            .args(["--server", "http://127.0.0.1:1", "--once", "--cloud-files"])
            .output()
            .unwrap();
        assert!(!got.status.success());
        assert!(
            !app.join("CloudSync").join("Workspaces").exists(),
            "missing root created registry metadata"
        );
        assert!(!state.exists(), "missing root created state directory");
    }

    // 2. Root path points to an ordinary file instead of a directory
    {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        let file_root = t.path().join("file-root.bin");
        let state = t.path().join("state");
        fs::create_dir(&app).unwrap();
        fs::write(&file_root, b"original-bytes-untouched").unwrap();
        let got = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .current_dir(t.path())
            .env("LOCALAPPDATA", &app)
            .env("APPDATA", &app)
            .env("CLOUDSYNC_TOKEN", token)
            .env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["client", "--desktop-profile", "native-file-root", "--root"])
            .arg(&file_root)
            .arg("--state")
            .arg(&state)
            .args(["--server", "http://127.0.0.1:1", "--once", "--cloud-files"])
            .output()
            .unwrap();
        assert!(!got.status.success());
        assert!(
            !app.join("CloudSync").join("Workspaces").exists(),
            "file root created registry metadata"
        );
        assert!(!state.exists(), "file root created state directory");
        assert_eq!(fs::read(&file_root).unwrap(), b"original-bytes-untouched");
    }

    // 3. Disjointness violation: state directory overlaps root outside .cloudsync-work/index
    {
        let t = tempfile::tempdir().unwrap();
        let app = t.path().join("app");
        let root = t.path().join("root");
        let overlapping_state = root.join("nested-index");
        fs::create_dir(&app).unwrap();
        fs::create_dir(&root).unwrap();
        fs::create_dir(&overlapping_state).unwrap();
        let resident = root.join("keep.bin");
        fs::write(&resident, b"keep-local-original").unwrap();
        let got = Command::new(env!("CARGO_BIN_EXE_cloudsync"))
            .current_dir(t.path())
            .env("LOCALAPPDATA", &app)
            .env("APPDATA", &app)
            .env("CLOUDSYNC_TOKEN", token)
            .env_remove("CLOUDSYNC_DESKTOP_PROFILE")
            .args(["client", "--desktop-profile", "native-overlap", "--root"])
            .arg(&root)
            .arg("--state")
            .arg(&overlapping_state)
            .args(["--server", "http://127.0.0.1:1", "--once", "--cloud-files"])
            .output()
            .unwrap();
        assert!(!got.status.success());
        let err = String::from_utf8_lossy(&got.stderr);
        assert!(
            err.contains("workspace and index must be disjoint except reserved .cloudsync-work/index"),
            "unexpected overlap stderr: {err}"
        );
        assert!(
            !app.join("CloudSync").join("Workspaces").exists(),
            "overlapping state created registry metadata"
        );
        assert_eq!(fs::read(&resident).unwrap(), b"keep-local-original");
    }
}
