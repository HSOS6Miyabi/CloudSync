//! Phase 4 Corruption, Auto-Repair & Self-Healing Integration Suite.
//! Covers config corruption/BOM/salvage/LKG restore, partial transform_rules
//! salvage, encryption fail-closed across ALL drivers, S3 multipart clamping,
//! exclusions lenient vs strict split, non-UTF8 pause.request fail-closed,
//! all 4 stages of SQLite recovery (`db_recovery::open_or_recover_sqlite`),
//! and zero-panic handling of malformed inputs.

use anyhow::Result;
use cloudsync::db_recovery::{
    apply_standard_pragmas, cleanup_orphan_shm, load_lkg_meta, open_or_recover_sqlite,
    save_lkg_meta, LkgMeta, RebuildSafety,
};
use cloudsync::exclusions::Rules;
use cloudsync::remote_store::Config;
use cloudsync::sync_autorepair::{
    auto_repair_storage_config, save_last_known_good_config, workspace_has_encrypted_files,
};
use cloudsync::sync_runtime::ControlFiles;
use rusqlite::Connection;
use std::collections::BTreeMap;
use std::fs;

fn has_quarantine_dir(state: &std::path::Path) -> bool {
    fs::read_dir(state)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("corrupt-quarantine-")
        })
}

#[test]
fn config_read_or_recover_handles_bom_typed_fields_salvage_lkg_and_corrupt_creds() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");
    fs::create_dir(&state)?;
    let cfg_path = dir.path().join("storage.json");

    // 1. UTF-8 BOM + valid config.
    let valid_json = r#"{"backend":"local","processor_family":"cloudsync","options":{"root":"C:\\tmp"},"credentials":{}}"#;
    let mut with_bom = b"\xEF\xBB\xBF".to_vec();
    with_bom.extend_from_slice(valid_json.as_bytes());
    fs::write(&cfg_path, &with_bom)?;
    let cfg = Config::read_or_recover(&cfg_path, Some(&state))?;
    assert_eq!(cfg.backend, "local");
    save_last_known_good_config(&state, &cfg);
    assert!(state.join("last-known-good-config.json").is_file());

    // 2. Typed bool/number options + unknown field -> salvaged cleanly.
    fs::write(
        &cfg_path,
        r#"{"backend":"s3","processor_family":"cloudsync","options":{"multipart_part_mib":64,"use_ssl":true,"ignored_nested":{"x":1}},"credentials":{"access_key_id":"MY_KEY_ENV"},"unknown_top_level":42}"#,
    )?;
    let salvaged = Config::read_or_recover(&cfg_path, Some(&state))?;
    assert_eq!(salvaged.backend, "s3");
    assert_eq!(
        salvaged.options.get("multipart_part_mib").map(String::as_str),
        Some("64")
    );
    assert_eq!(
        salvaged.options.get("use_ssl").map(String::as_str),
        Some("true")
    );
    assert_eq!(
        salvaged.credentials.get("access_key_id").map(String::as_str),
        Some("MY_KEY_ENV")
    );
    assert!(has_quarantine_dir(&state));

    // 3. Truncated garbage JSON has no authoritative family. Never guess
    // from an otherwise valid last-known-good backup.
    fs::write(&cfg_path, b"{truncated garbage")?;
    assert!(Config::read_or_recover(&cfg_path, Some(&state)).is_err());
    assert_eq!(fs::read(&cfg_path)?,b"{truncated garbage");

    // 4. Corrupt non-object credentials without LKG -> fails closed!
    let state_no_lkg = dir.path().join("state-no-lkg");
    fs::create_dir(&state_no_lkg)?;
    fs::write(
        &cfg_path,
        r#"{"backend":"s3","processor_family":"cloudsync","options":{},"credentials":["bad"]}"#,
    )?;
    assert!(
        Config::read_or_recover(&cfg_path, Some(&state_no_lkg)).is_err(),
        "non-object credentials must fail closed when no LKG exists"
    );

    // 5. Missing storage.json and oversized (> 1 MiB) storage.json must NEVER
    //    silently fall back to last-known-good-config.json!
    let missing_path = dir.path().join("does-not-exist.json");
    assert!(
        Config::read_or_recover(&missing_path, Some(&state)).is_err(),
        "missing config file must fail closed even when LKG exists"
    );
    let oversized_path = dir.path().join("oversized.json");
    fs::write(&oversized_path, vec![b' '; 1024 * 1024 + 64])?;
    assert!(
        Config::read_or_recover(&oversized_path, Some(&state)).is_err(),
        "oversized config file must fail closed even when LKG exists"
    );
    Ok(())
}

#[test]
fn partial_transform_rules_salvage_and_s3_multipart_clamping() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("state");
    fs::create_dir(&state)?;
    let cfg_path = dir.path().join("storage.json");

    let mut cfg = Config {
        processor_family:cloudsync::processor_family::ProcessorFamily::CloudSync,
        restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,
        backend: "s3".into(),
        options: BTreeMap::from([
            (
                "transform_rules".into(),
                r#"[
                    {"kind":"directory","path":"docs","patch":{"compress":"zstd"}},
                    {"kind":"bogus","path":"../escape","patch":{"compress":"invalid"}},
                    {"kind":"file","path":"notes.txt","patch":{"compress":"gzip"}}
                ]"#
                .into(),
            ),
            ("multipart_part_mib".into(), "2".into()),
            ("multipart_concurrency".into(), "500".into()),
            ("transform_compress".into(), "gzip".into()),
            ("transform_compress_level".into(), "99".into()),
            ("check_seconds".into(), "1".into()),
        ]),
        credentials: BTreeMap::new(),
    };
    let repairs = auto_repair_storage_config(&cfg_path, Some(&state), &mut cfg)?;
    assert!(!repairs.is_empty());

    // Malformed entry dropped, 2 valid rules preserved.
    let saved_rules = cfg
        .options
        .get("transform_rules")
        .expect("valid rules must be preserved");
    let parsed: serde_json::Value = serde_json::from_str(saved_rules)?;
    let arr = parsed.as_array().expect("rules JSON array");
    assert_eq!(arr.len(), 2, "expected 2 salvaged rules, got {saved_rules}");

    // Gzip level clamped to 9, check_seconds clamped to >= 10.
    assert_eq!(
        cfg.options.get("transform_compress_level").map(String::as_str),
        Some("9")
    );
    assert_eq!(
        cfg.options.get("check_seconds").map(String::as_str),
        Some("10")
    );

    // S3 multipart clamped to 5..=512 MiB and part * concurrency <= 1024 MiB.
    let part: u64 = cfg
        .options
        .get("multipart_part_mib")
        .unwrap()
        .parse()
        .unwrap();
    let conc: u64 = cfg
        .options
        .get("multipart_concurrency")
        .unwrap()
        .parse()
        .unwrap();
    assert!((5..=512).contains(&part), "part={part}");
    assert!(conc >= 1 && part * conc <= 1024, "part={part} conc={conc}");
    Ok(())
}

#[test]
fn encryption_fail_closed_across_all_drivers() -> Result<()> {
    // 1. WPS DB with has_encrypted_files_v1 = '1'
    {
        let dir = tempfile::tempdir()?;
        let db = Connection::open(dir.path().join("wps-sync.db"))?;
        db.execute_batch(
            "CREATE TABLE wps_meta(key TEXT PRIMARY KEY, value TEXT);
             INSERT INTO wps_meta VALUES('has_encrypted_files_v1','1');
             CREATE TABLE wps_base(path TEXT PRIMARY KEY, data TEXT);",
        )?;
        assert!(workspace_has_encrypted_files(Some(dir.path())));
    }
    // 2. WPS DB with stored_codec containing crypt
    {
        let dir = tempfile::tempdir()?;
        let db = Connection::open(dir.path().join("wps-sync.db"))?;
        db.execute_batch(
            "CREATE TABLE wps_meta(key TEXT PRIMARY KEY, value TEXT);
             CREATE TABLE wps_base(path TEXT PRIMARY KEY, data TEXT);
             INSERT INTO wps_base VALUES('a.txt', '{\"stored_codec\":\"zstd+crypt\"}');",
        )?;
        assert!(workspace_has_encrypted_files(Some(dir.path())));
    }
    // 3. OneDrive onedrive-v1.json containing crypt marker
    {
        let dir = tempfile::tempdir()?;
        fs::write(
            dir.path().join("onedrive-v1.json"),
            r#"{"baseline":{"secret.bin":{"stored_codec":"zstd+crypt"}}}"#,
        )?;
        assert!(workspace_has_encrypted_files(Some(dir.path())));
    }
    // 4. LKG meta flag (even if primary DB is completely missing/corrupt)
    {
        let dir = tempfile::tempdir()?;
        save_lkg_meta(
            dir.path(),
            &LkgMeta {
                backend: "wps".into(),
                binding_digest: Some("abc".into()),
                has_encrypted_files: true,
                crypt_key_fingerprint: Some("fp1".into()),
                updated_at_unix: 0,
            },
        );
        assert_eq!(
            load_lkg_meta(dir.path()).unwrap().crypt_key_fingerprint.as_deref(),
            Some("fp1")
        );
        assert!(workspace_has_encrypted_files(Some(dir.path())));
    }
    // 5. Direct One-Way ledger
    {
        let dir = tempfile::tempdir()?;
        let db = Connection::open(dir.path().join("direct.db"))?;
        db.execute_batch(
            "CREATE TABLE direct_oneway_transform_v1(path TEXT PRIMARY KEY, codec TEXT);
             INSERT INTO direct_oneway_transform_v1 VALUES('a.bin','crypt');",
        )?;
        assert!(workspace_has_encrypted_files(Some(dir.path())));
    }
    // 6. Direct Bidirectional ledger
    {
        let dir = tempfile::tempdir()?;
        let db = Connection::open(dir.path().join("direct.db"))?;
        db.execute_batch(
            "CREATE TABLE direct_bidirectional_transform_v1(path TEXT PRIMARY KEY, codec TEXT);
             INSERT INTO direct_bidirectional_transform_v1 VALUES('b.bin','gzip+crypt');",
        )?;
        assert!(workspace_has_encrypted_files(Some(dir.path())));
    }
    // 7. Empty fresh workspace -> false
    {
        let dir = tempfile::tempdir()?;
        assert!(!workspace_has_encrypted_files(Some(dir.path())));
    }
    Ok(())
}

#[test]
fn exclusions_strict_vs_lenient_and_pause_non_utf8_fail_closed() -> Result<()> {
    // Strict parse still rejects invalid lines.
    assert!(Rules::parse("../escape\n").is_err());
    assert!(Rules::parse("glob:/bad\n").is_err());

    // Lenient parse skips malformed lines while preserving valid rules & @no-defaults.
    let lenient = Rules::parse_lenient("@no-defaults\n../escape\nglob:/bad\nglob:cache\nvalid/dir\n")?;
    assert!(!lenient.excludes("foo.tmp"));
    assert!(lenient.excludes("x/cache/a"));
    assert!(lenient.excludes("valid/dir/item"));

    // On-disk Rules::read restores .bak when exclusions.txt has invalid UTF-8.
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("exclusions.txt.bak"), b"glob:from_backup\n")?;
    fs::write(dir.path().join("exclusions.txt"), &[0xFF, 0xFE, 0x00, 0x80])?;
    let loaded = Rules::read(dir.path())?;
    assert!(loaded.excludes("a/from_backup/b"));
    assert!(has_quarantine_dir(dir.path()));

    // Non-UTF8 pause.request returns Err from pause_active and fails closed via pause_requires_interrupt.
    let pause_dir = tempfile::tempdir()?;
    fs::write(pause_dir.path().join("pause.request"), &[0xFF, 0xFE, 0xFA])?;
    let controls = ControlFiles::new(pause_dir.path());
    assert!(controls.pause_active().is_err(), "non-UTF8 pause.request must report error");
    assert!(controls.pause_requires_interrupt(), "non-UTF8 pause.request must fail closed paused");
    Ok(())
}

#[test]
fn sqlite_4_stage_recovery_and_fail_closed_safety_gate() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let state = dir.path();

    // Stage 0: healthy open + PRAGMA verification.
    let healthy_path = state.join("healthy.db");
    {
        let rec = open_or_recover_sqlite(
            &healthy_path,
            state,
            "test",
            true,
            || RebuildSafety::SafeNonDeletingRebuild,
        )?;
        assert!(rec.recovery_action.is_none());
        let jm: String = rec.conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        let sync: i64 = rec.conn.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
        let trusted: i64 = rec.conn.query_row("PRAGMA trusted_schema", [], |r| r.get(0))?;
        assert_eq!(jm.to_ascii_lowercase(), "wal");
        assert!(sync >= 2, "expected FULL synchronous >= 2, got {sync}");
        assert_eq!(trusted, 0);
        rec.conn.execute_batch(
            "CREATE TABLE items(k TEXT PRIMARY KEY, v TEXT);
             CREATE INDEX items_v ON items(v);
             INSERT INTO items VALUES('a','1'),('b','2'),('c','3');",
        )?;
    }

    // Stage 1: orphan -shm cleanup when -wal is absent.
    let shm_path = state.join("healthy.db-shm");
    fs::write(&shm_path, b"stale shm garbage")?;
    assert!(cleanup_orphan_shm(&healthy_path));
    assert!(!shm_path.exists());

    // Stage 2: completely smashed header + HoldFailClosed refuses rebuild!
    let smashed_path = state.join("smashed-hold.db");
    fs::write(&smashed_path, vec![0xDEu8; 8192])?;
    let err = open_or_recover_sqlite(
        &smashed_path,
        state,
        "wps",
        true,
        || RebuildSafety::HoldFailClosed("unresolved delete journal"),
    )
    .err()
    .expect("HoldFailClosed must refuse Stage 4 rebuild");
    assert!(err.to_string().contains("unresolved delete journal"));
    assert!(!has_quarantine_dir(state), "HoldFailClosed must not mutate disk");

    // Stage 4: completely smashed header + SafeNonDeletingRebuild creates clean DB.
    let rebuild_path = state.join("smashed-rebuild.db");
    fs::write(&rebuild_path, vec![0u8; 8192])?;
    let rebuilt = open_or_recover_sqlite(
        &rebuild_path,
        state,
        "direct",
        true,
        || RebuildSafety::SafeNonDeletingRebuild,
    )?;
    assert_eq!(rebuilt.recovery_action, Some("safe-non-deleting-rebuild"));
    assert!(rebuilt.rebuilt_from_scratch);
    assert!(has_quarantine_dir(state), "Stage 4 rebuild must quarantine smashed db");
    let ok: String = rebuilt
        .conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
    assert_eq!(ok, "ok");

    // Helper sanity: apply_standard_pragmas keeps synchronous=FULL when requested.
    let mem = Connection::open_in_memory()?;
    apply_standard_pragmas(&mem, true)?;
    let sync: i64 = mem.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
    assert!(sync >= 2);
    Ok(())
}

#[test]
fn zero_panic_on_malformed_inputs() -> Result<()> {
    for bad in [
        "",
        "x",
        "🔥🔥🔥",
        "2026-99-99T99:99:99Z",
        "a\0b\0c",
        &"a".repeat(20_000),
    ] {
        let _ = Rules::parse_lenient(bad);
    }
    Ok(())
}
