//! Receipt verification shared by the opt-in Windows test and debug sync-large probe.
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::{fs, path::Path};

pub(super) const SIZE: u64 = 21 * 1024 * 1024 + 37;

pub(super) fn journal(path: &Path, scope: Value, id: i64, version: i64) -> Result<usize> {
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

pub(super) fn validate_scope(config: &crate::remote_store::Config, folder: &str) -> Result<()> {
    ensure!(
        config.backend == "wps"
            && config.options.get("scope").map(String::as_str) == Some("folders")
            && folder
                .strip_prefix("CloudSync-Acceptance-")
                .is_some_and(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())),
        "stage=pair-scope"
    );
    for (key, origin) in [
        ("drive_base", "https://drive.wps.cn"),
        ("account_base", "https://account.wps.cn"),
        ("plus_base", "https://365.kdocs.cn"),
    ] {
        ensure!(
            config.options.get(key).is_none_or(|v| v == origin)
                && !config.credentials.contains_key(key),
            "stage=pair-authority"
        );
    }
    Ok(())
}

#[cfg(windows)]
fn ordinary_file_metadata(path: &Path) -> Result<fs::Metadata> {
    crate::managed_local_security::ordinary(path, false)
}

#[cfg(not(windows))]
fn ordinary_file_metadata(path: &Path) -> Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "unsafe local file type"
    );
    Ok(meta)
}

pub(super) fn verify_upload(
    state: &Path,
    group: i64,
    parent: i64,
    name: &str,
    data: &[u8],
    (id, version): (i64, i64),
) -> Result<()> {
    use sha2::Digest;
    ensure!(
        data.len() as u64 == SIZE && id > 0 && version > 0,
        "large object"
    );
    let sha1 = format!("{:x}", sha1::Sha1::digest(data));
    let sha256 = format!("{:x}", sha2::Sha256::digest(data));
    let key = serde_json::to_vec(&json!([group, parent, name, SIZE, sha1, sha256]))?;
    let receipt = state.join(format!(
        "wps-block-session-{}.json",
        blake3::hash(&key).to_hex()
    ));
    let meta = ordinary_file_metadata(&receipt)?;
    ensure!(
        meta.len() > 0 && meta.len() <= 16 * 1024 * 1024,
        "journal size"
    );
    journal(
        &receipt,
        json!({"group_id":group,"parent_id":parent,"name":name,"size":SIZE,"sha1":sha1,"sha256":sha256}),
        id,
        version,
    )?;
    Ok(())
}

#[test]
fn large_scope_refuses_alternate_origins_before_client_creation() {
    let mut config = crate::remote_store::Config {
        backend: "wps".into(),
        options: Default::default(),
        credentials: Default::default(),
    };
    config.options.insert("scope".into(), "folders".into());
    let folder = "CloudSync-Acceptance-0123456789abcdef0123456789abcdef";
    assert!(validate_scope(&config, folder).is_ok());
    for invalid in [
        "CloudSync-Other",
        &folder[..folder.len() - 1],
        "CloudSync-Acceptance-0123456789abcdef0123456789abcdeg",
    ] {
        assert!(validate_scope(&config, invalid).is_err());
    }
    for key in ["drive_base", "account_base", "plus_base"] {
        config
            .options
            .insert(key.into(), "https://example.invalid".into());
        assert!(validate_scope(&config, folder).is_err());
        config.options.remove(key);
    }
}
