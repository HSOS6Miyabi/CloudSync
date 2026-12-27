//! Explicit single-object production SDK acceptance. See docs/wps-sync.md.
//! Never print SDK errors, account data, session material or journal contents.
use crate::managed_local_security as security;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use sha1::Digest;
use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use wps365_sdk::{Config, WpsClient};

const SIZE: u64 = 21 * 1024 * 1024 + 37;

fn journal(path: &Path, scope: Value, id: i64, version: i64) -> Result<usize> {
    let bytes = fs::read(path)?;
    ensure!(bytes.ends_with(b"\n"), "incomplete journal");
    let rows: Vec<Value> = bytes[..bytes.len() - 1]
        .split(|b| *b == b'\n')
        .map(serde_json::from_slice)
        .collect::<serde_json::Result<_>>()?;
    let mut records = rows.iter().enumerate();
    let mut next = |phase: &str, count: usize| -> Result<&Value> {
        let (index, row) = records.next().context("missing block journal phase")?;
        ensure!(
            row["schema"] == 2
                && row["sequence"] == json!(index)
                && row["observed_parts"] == json!(count)
                && row["phase"] == phase,
            "invalid multipart journal order"
        );

        Ok(row)
    };
    ensure!(
        next("create-armed", 0)?["scope"] == scope,
        "different block scope"
    );
    next("created", 0)?;
    let mut parts = 0;
    let mut length = 0u64;
    while length < SIZE {
        ensure!(parts < 10_000, "excess part count");
        for phase in ["part-ticket-armed", "part-send-armed"] {
            ensure!(
                next(phase, parts)?["next_part"] == json!(parts + 1),
                "unexpected part"
            );
        }
        parts += 1;
        let record = next("part-observed", parts)?;
        ensure!(
            record["part"]["part_number"] == json!(parts)
                && record["part"]["etag"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty()),
            "missing part observation"
        );
        let n = record["part_size"]
            .as_u64()
            .context("missing part length")?;
        ensure!(n > 0 && n <= SIZE - length, "part size outside payload");
        length += n;
    }
    ensure!(parts >= 2, "provider returned a single part");
    for phase in [
        "merge-ticket-armed",
        "merge-send-armed",
        "commit-armed",
        "commit-response-seen",
    ] {
        next(phase, parts)?;
    }
    let identity = next("commit-identity-observed", parts)?;
    ensure!(
        identity["file_id"] == id && identity["version"] == version && records.next().is_none(),
        "multipart commit identity mismatch"
    );
    Ok(parts)
}

fn positive(key: &str) -> Result<i64> {
    env::var(key)?
        .parse::<i64>()
        .ok()
        .filter(|n| *n > 0)
        .context("expected positive ID")
}

#[test]
#[ignore = "writes and retains one new object in a dedicated empty online WPS folder"]
fn live_new_multipart_round_trip() -> Result<()> {
    ensure!(
        env::var("WPS_BLOCK_ACCEPT").ok().as_deref() == Some("CREATE_AND_RETAIN_ONE"),
        "explicit WPS block authorization required"
    );
    let (user, group, parent) = (
        positive("WPS_BLOCK_USER")?,
        positive("WPS_BLOCK_GROUP")?,
        positive("WPS_BLOCK_FOLDER")?,
    );
    let nonce = env::var("WPS_BLOCK_NONCE")?;
    ensure!(
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "invalid nonce"
    );
    let root = PathBuf::from(
        env::var_os("WPS_BLOCK_PRIVATE_DIR").context("private evidence parent required")?,
    );
    ensure!(root.is_absolute(), "absolute evidence parent required");
    let root = security::existing_dir(&root)?;
    let _leases = root
        .ancestors()
        .filter(|p| p.is_absolute())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .map(crate::model::ordinary_directory_lease)
        .collect::<Result<Vec<_>>>()?;
    let state = root.join(format!("wps-block-{nonce}"));
    security::create_private(&state)?;
    let _state_lease = crate::model::ordinary_directory_lease(&state)?;
    let mut data = vec![0u8; SIZE as usize];
    getrandom::fill(&mut data)
        .ok()
        .context("payload generation failed")?;
    let name = format!("block-{}.bin", uuid::Uuid::new_v4().simple());
    let hash = blake3::hash(&data).to_hex().to_string();
    let sha1 = format!("{:x}", sha1::Sha1::digest(&data));
    let sha256 = format!("{:x}", sha2::Sha256::digest(&data));
    let mut source = tempfile::tempfile_in(&state)?;
    source.write_all(&data)?;
    source.sync_all()?;
    let config = Config::wps()
        .with_cookie_env("WPS_BLOCK_COOKIE")
        .with_option("enable_rapid_upload", "false");
    let client = WpsClient::from_config_checked(&config, &state, |c| {
        let info = c.authenticate_for_bound_sync()?;
        ensure!(info.userid == user, "different WPS account");
        let folder = c.resolve_folder(group, parent)?;
        ensure!(
            folder.group_id == group
                && folder.root_folder_id == parent
                && folder.name == format!("CloudSync-Test-{nonce}"),
            "different WPS folder"
        );
        ensure!(
            c.list_children(group, parent)?.is_empty(),
            "non-empty WPS folder"
        );
        c.check_bound_sync_session()
    })
    .ok()
    .context("dedicated WPS account and empty folder preflight failed")?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let log = events.clone();
    let callback: wps365_sdk::client::TransferProgress =
        Arc::new(move |n, t| log.lock().unwrap().push((n, t)));
    let upload = client
        .upload_ordinary_new_block_with_transport_progress(
            group,
            parent,
            &name,
            &source,
            SIZE,
            &hash,
            &sha1,
            Some(&callback),
        )
        .ok()
        .context("multipart outcome unresolved; retain private journal, do not retry")?;
    let hint = upload
        .commit_identity_hint
        .context("missing commit identity")?;
    ensure!(
        hint.file_id > 0 && hint.version > 0 && upload.stored_size == SIZE,
        "invalid upload identity"
    );
    let scope = serde_json::to_vec(&json!([group, parent, name, SIZE, sha1, sha256]))?;
    let receipt = state.join(format!(
        "wps-block-session-{}.json",
        blake3::hash(&scope).to_hex()
    ));
    let parts = journal(
        &receipt,
        json!({"group_id":group,"parent_id":parent,"name":name,"size":SIZE,"sha1":sha1,"sha256":sha256}),
        hint.file_id,
        hint.version,
    )?;
    {
        let samples = events.lock().unwrap();
        ensure!(
            samples.first() == Some(&(0, SIZE))
                && samples.last() == Some(&(SIZE, SIZE))
                && samples.iter().all(|&(n, t)| t == SIZE && n <= t)
                && samples.iter().any(|&(n, _)| n > 0 && n < SIZE)
                && samples.windows(2).all(|w| w[0].0 <= w[1].0),
            "incomplete multipart progress"
        );
    }
    let verify = || -> Result<()> {
        let files = client
            .list_children(group, parent)
            .ok()
            .context("listing unavailable")?;
        ensure!(files.len() == 1, "unexpected folder contents");
        let f = &files[0];
        ensure!(
            !f.deleted
                && !f.is_folder()
                && f.groupid == group
                && f.parentid == parent
                && f.id == hint.file_id
                && f.fver == hint.version
                && f.fname == name
                && f.fsize == SIZE as i64
                && f.fsha.eq_ignore_ascii_case(&sha1),
            "listing disagrees with upload"
        );
        Ok(())
    };
    verify()?;
    let copy = client
        .download_to(group, hint.file_id, &state)
        .ok()
        .context("independent download failed")?;
    ensure!(
        copy.size == SIZE && copy.hash == hash && fs::read(copy.file.path())? == data,
        "readback mismatch"
    );
    verify()?;
    println!("WPS_LIVE_MULTIPART_OK parts={parts} bytes={SIZE} exact_readback=true");
    Ok(())
}

#[test]
fn block_receipt_needs_both_parts_merge_and_exact_commit() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("synthetic.json");
    let scope = json!({"name":"test.bin","size":SIZE});
    let mut rows = Vec::new();
    let mut push = |phase: &str, count: u64, mut fields: Value| {
        fields["schema"] = json!(2);
        fields["phase"] = json!(phase);
        fields["sequence"] = json!(rows.len());
        fields["observed_parts"] = json!(count);
        rows.push(fields);
    };
    push("create-armed", 0, json!({"scope":scope}));
    push("created", 0, json!({}));
    for n in 1..=2 {
        push("part-ticket-armed", n - 1, json!({"next_part":n}));
        push("part-send-armed", n - 1, json!({"next_part":n}));
        let len = if n == 1 { SIZE / 2 } else { SIZE - SIZE / 2 };
        push(
            "part-observed",
            n,
            json!({"part":{"part_number":n,"etag":"synthetic"},"part_size":len}),
        );
    }
    for phase in [
        "merge-ticket-armed",
        "merge-send-armed",
        "commit-armed",
        "commit-response-seen",
    ] {
        push(phase, 2, json!({}));
    }
    push(
        "commit-identity-observed",
        2,
        json!({"file_id":7,"version":3}),
    );
    let write = |list: &[Value]| {
        fs::write(
            &path,
            list.iter().map(|r| format!("{r}\n")).collect::<String>(),
        )
        .unwrap()
    };
    write(&rows);
    assert_eq!(journal(&path, scope.clone(), 7, 3).unwrap(), 2);
    assert!(journal(&path, scope.clone(), 7, 4).is_err());
    for missing in 0..rows.len() {
        let mut incomplete = rows.clone();
        incomplete.remove(missing);
        write(&incomplete);
        assert!(journal(&path, scope.clone(), 7, 3).is_err());
    }
    rows[4]["part_size"] = json!(1);
    write(&rows);
    assert!(journal(&path, scope, 7, 3).is_err());
}
