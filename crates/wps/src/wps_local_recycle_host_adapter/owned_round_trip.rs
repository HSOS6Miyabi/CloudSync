//! Opt-in Windows integration. The provider side is a fixed synthetic revision.
//! Only the private leaf created by the ignored fixture can enter this path.
use super::*;
use crate::wps::sync::{audit_fixture_restore, check_fixture_shield};
use crate::wps_shell_recycle_leaf_fixture::own_recycle_fixture::FreshLeaf;
use wps365_sdk::client::WpsFile;

extern "C" {
    fn cs_restore_fixture_once(
        target: *const u16,
        held: *mut std::ffi::c_void,
        bytes: *const u8,
        size: u32,
        diagnostic: *mut u32,
        count: u32,
    ) -> u32;
}

fn open(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA synchronous=FULL;")?;
    Ok(db)
}

pub(crate) fn exercise(leaf: FreshLeaf, data: &[u8]) -> Result<()> {
    let (mut source, parent, dest) = leaf.into_parts();
    let (legacy, volume, id) = held_keys(&source)?;
    let hash = blake3::hash(data).to_hex().to_string();
    let size = data.len() as u64;
    recalc(&mut source, size, &hash)?;
    let dir = dest.parent().context("missing fixture parent")?;
    let name = "owned-synthetic-recycle-leaf.bin";
    ensure!(
        dest == dir.join(name) && dir.starts_with(std::env::temp_dir()),
        "unexpected fixture path"
    );
    let path = format!("fixture/{name}");
    let scope = blake3::hash(uuid::Uuid::new_v4().as_bytes())
        .to_hex()
        .to_string();
    let mut owner = QualifiedLocalRecycle {
        owned_scope: scope.clone(),
        logical_path: path.clone(),
        exact_path: dest.clone(),
        source,
        _parent: parent,
        legacy_key: legacy.clone(),
        full_volume: volume,
        full_file_id: id,
        hash: hash.clone(),
        size,
        current_item: None,
    };
    let remote = WpsFile {
        id: 103,
        groupid: 101,
        parentid: 102,
        fver: 4,
        fname: name.into(),
        ftype: "file".into(),
        fsize: size as i64,
        fsha: "a".repeat(40),
        ..Default::default()
    };
    let raw = serde_json::json!({
        "kind":"file","hash":hash,"size":size,"local_mtime":1,"local_file_key":legacy,
        "group_id":remote.groupid,"remote_id":remote.id,"parent_id":remote.parentid,
        "remote_name":name,"fver":remote.fver,"remote_mtime":2,"remote_size":size,"fsha":remote.fsha
    })
    .to_string();
    let index = dir.join("owner.sqlite");
    fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&index)?
        .sync_all()?;
    cloudsync_base::managed_local_security::private_file(&index)?;
    let mut db = open(&index)?;
    db.execute_batch(
        "CREATE TABLE wps_meta(key TEXT PRIMARY KEY,value TEXT);
        CREATE TABLE wps_base(path TEXT PRIMARY KEY,data TEXT NOT NULL) WITHOUT ROWID;",
    )?;
    db.execute("INSERT INTO wps_meta VALUES('binding',?1)", [&scope])?;
    db.execute("INSERT INTO wps_base VALUES(?1,?2)", params![path, raw])?;
    let receipt = execute_qualified(
        &mut db,
        &mut owner,
        &path,
        &dest,
        remote.groupid,
        remote.parentid,
        remote.id,
        remote.fver,
        name,
        &raw,
        &legacy,
        &hash,
        size,
    )?;
    ensure!(
        receipt.disposition == Disposition::Observed,
        "unverified recycle {receipt:?}; do not retry"
    );
    let (intent, pidl, digest) = owner.current_item.take().context("missing live receipt")?;
    ensure!(
        digest == blake3::hash(&pidl).to_hex().as_str(),
        "live receipt mismatch"
    );
    drop(db);
    let mut db = open(&index)?;
    check_fixture_shield(&db, &path, false)?;
    let stored: (String, String, String) = db.query_row(
        "SELECT phase,nonce,receipt_digest FROM wps_local_recycle_intent_v1 WHERE path=?1",
        [&path],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    ensure!(
        stored
            == (
                "observed-current-only".into(),
                intent.nonce.clone(),
                digest.clone()
            ),
        "reopened journal differs"
    );
    ensure!(
        arm(&mut db, &intent).is_err(),
        "reopened journal allowed replay"
    );
    let wide: Vec<_> = dest.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut d = [u32::MAX; 8];
    let stage = unsafe {
        cs_restore_fixture_once(
            wide.as_ptr(),
            owner.source.as_raw_handle(),
            pidl.as_ptr(),
            pidl.len() as u32,
            d.as_mut_ptr(),
            8,
        )
    };
    drop(pidl);
    ensure!(
        stage == 0,
        "Shell restore not verified stage {stage} {d:x?}; do not retry"
    );
    cloudsync_base::managed_local_security::private_file(&dest)?;
    let mut changed = remote.clone();
    changed.fver += 1;
    ensure!(
        audit_fixture_restore(&mut db, &owner, &changed, &intent.nonce, &digest).is_err(),
        "changed provider revision accepted"
    );
    check_fixture_shield(&db, &path, false)?;
    audit_fixture_restore(&mut db, &owner, &remote, &intent.nonce, &digest)?;
    drop(db);
    let mut db = open(&index)?;
    check_fixture_shield(&db, &path, true)?;
    let verified: i64 = db.query_row(
        "SELECT COUNT(*) FROM wps_local_restore_verified_v1
        WHERE path=?1 AND nonce=?2 AND receipt_digest=?3 AND base_data=?4",
        params![path, intent.nonce, digest, raw],
        |r| r.get(0),
    )?;
    ensure!(
        verified == 1 && arm(&mut db, &intent).is_err(),
        "restore did not retain protection"
    );
    Ok(())
}
