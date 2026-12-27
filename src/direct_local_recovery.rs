//! Explicit recovery for Direct's two-rename Windows Local update.
//! Keep the receipt armed across both rollback moves. A repeated invocation
//! can qualify the original, restored or retained location by exact file ID.
use super::*;
use rusqlite::{Transaction, TransactionBehavior};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    id: String,
    path: String,
    upload: bool,
    epoch: String,
    source_id: String,
    old_id: String,
    stage_id: String,
    old: Entry,
    new: Entry,
}

fn present(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            sec::ordinary(path, false)?;
            Ok(true)
        }
        Err(e) if e.raw_os_error() == Some(2) => Ok(false), // ERROR_FILE_NOT_FOUND only
        Err(e) => Err(e.into()),
    }
}

fn verify(f: &mut File, id: &str, entry: &Entry) -> Result<()> {
    ensure!(
        direct_local_file_id(f)? == id && content(f)?.same(entry),
        "Direct Local recovery file identity or content differs; preserve all versions"
    );
    Ok(())
}

fn hold(path: &Path, id: &str, entry: &Entry) -> Result<File> {
    let mut file = sec::open_move_locked(path, false)?;
    verify(&mut file, id, entry)?;
    Ok(file)
}

impl Direct {
    pub(in crate::direct) fn reconcile_local_update(&self) -> Result<&'static str> {
        let Store::Local(remote) = &self.store else {
            anyhow::bail!("Direct Local recovery requires a local peer")
        };
        let db = &self.db.db;
        ensure!(
            self.mode == DirectMode::LocalRecovery
                && db.is_autocommit()
                && db.query_row("PRAGMA main.synchronous", [], |r| r.get::<_, i64>(0))? >= 2,
            "Direct Local recovery requires an independent durable transaction"
        );
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        direct_mode_gate(&tx, self.mode)?;
        ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN ('meta','direct_files','direct_dirty','client_pending','direct_delete_identity')) OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN ('meta','direct_files','direct_dirty','client_pending','direct_delete_identity'))",[],|row|row.get::<_,bool>(0))?,"Direct Local recovery found an unexpected settlement trigger");
        ensure!(tx.query_row("SELECT EXISTS(SELECT 1 FROM main.meta WHERE key='direct_reverse_required_v1' AND value='local-updates-v1')",[],|r|r.get::<_,bool>(0))?,"Direct Local recovery binding missing");
        let raw: String =
            tx.query_row("SELECT value FROM main.meta WHERE key=?1", [PENDING], |r| {
                r.get(0)
            })?;
        let r: Receipt = serde_json::from_str(&raw)?;
        let p = &r.path;
        let id = &r.id;
        ensure!(
            id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && model::valid_path(p)
                && !p
                    .split('/')
                    .any(|s| s.to_ascii_lowercase().starts_with(".cloudsync-upload-"))
                && r.old.kind == "file"
                && r.new.kind == "file"
                && r.old.valid()
                && r.new.valid()
                && !r.old.same(&r.new)
                && r.epoch == self.db.epoch()?
                && r.old_id != r.stage_id
                && r.source_id != r.old_id
                && r.source_id != r.stage_id,
            "Direct Local recovery receipt invalid"
        );
        ensure!(
            !self.read_rules()?.excludes(p),
            "Direct Local recovery path no longer selected"
        );
        let (original, stamp): (String, String) = tx.query_row(
            "SELECT entry,stamp FROM main.direct_files WHERE path=?1 AND shard=?2",
            params![p, model::prefix(p) as i64],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        ensure!(
            serde_json::from_str::<Entry>(&original)? == r.old,
            "Direct Local recovery baseline changed"
        );
        ensure!(
            !tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM main.meta WHERE key IN (?1,?2))",
                params![
                    format!("direct_local_rollback_v1_{id}"),
                    format!("direct_local_archive_v1_{id}")
                ],
                |row| row.get::<_, bool>(0)
            )?,
            "Direct Local recovery operation already recorded"
        );

        let (left, _left) =
            direct_local_path_lease(&self.w.root, p)?.context("Local recovery parent missing")?;
        let (right, _right) = direct_local_path_lease(remote, &Self::remote_path(p))?
            .context("Peer recovery parent missing")?;
        let (source, target, archive_root, archive_dir) = if r.upload {
            (left, right, remote, ".cloudsync-direct")
        } else {
            (right, left, &self.w.root, model::WORK)
        };
        let (archive, _archive) =
            direct_local_path_lease(archive_root, &format!("{archive_dir}/previous-{id}"))?
                .context("Local recovery archive parent missing")?;
        let stage = target.with_file_name(format!(".cloudsync-upload-{id}"));
        let retained = archive.with_file_name(format!("retained-{id}"));
        self.w.verify()?;
        ensure!(
            self.store.read_all(OWNER)? == self.owner,
            "Direct Local recovery owner changed"
        );
        let mut source = hold(&source, &r.source_id, &r.new)?;
        let slots = (
            present(&target)?,
            present(&archive)?,
            present(&stage)?,
            present(&retained)?,
        );
        match slots {
            (true,true,false,false)=>{
                // Both moves succeeded, but the previous process failed to
                // commit the new baseline. No filesystem mutation is needed.
                let published=hold(&target,&r.stage_id,&r.new)?;
                let _previous=hold(&archive,&r.old_id,&r.old)?;
                self.w.verify()?;
                ensure!(!present(&stage)?&&!present(&retained)?,"Direct Local recovery contender appeared");
                let peer=if r.upload{&published}else{&source};
                settle(tx,peer,&raw,&original,&stamp)?;
                Ok("SETTLED")
            }
            (false,true,true,false)|(true,false,true,false)|(true,false,false,true)=>{
                // Missing target between moves, stopped before the first
                // move, or rollback already moved the staged file aside.
                let mut previous=hold(if slots.1{&archive}else{&target},&r.old_id,&r.old)?;
                let mut proposed=hold(if slots.2{&stage}else{&retained},&r.stage_id,&r.new)?;
                self.w.verify()?;
                if slots.1{sec::rename_locked(&previous,&target)?;}
                if slots.2{sec::rename_locked(&proposed,&retained)?;}
                verify(&mut previous,&r.old_id,&r.old)?;
                verify(&mut proposed,&r.stage_id,&r.new)?;
                verify(&mut source,&r.source_id,&r.new)?;
                ensure!(!present(&archive)?&&!present(&stage)?,"Direct Local recovery contender appeared");
                self.w.verify()?;
                ensure!(tx.execute("UPDATE main.meta SET key=?1 WHERE key=?2 AND value=?3",
                    params![format!("direct_local_rollback_v1_{id}"),PENDING,raw])?==1,"Direct Local recovery marker changed");
                tx.commit()?;
                Ok("ROLLED_BACK")
            }
            _=>anyhow::bail!("Direct Local recovery ambiguous or occupied; preserve all versions for manual resolution"),
        }
    }
}

pub(super) fn settle(
    tx: Transaction<'_>,
    new_peer: &File,
    receipt: &str,
    original: &str,
    stamp: &str,
) -> Result<()> {
    let r: Receipt = serde_json::from_str(receipt)?;
    let p = &r.path;
    let id = &r.id;
    let shard = model::prefix(p) as i64;
    let desired = &r.new;
    let meta = new_peer.metadata()?;
    let modified = meta
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_nanos()
        .to_string();
    let observed = Stat {
        file: true,
        size: meta.len(),
        modified: Some(modified),
    };

    ensure!(tx.execute("UPDATE main.direct_files SET entry=?1,stamp=?2 WHERE path=?3 AND entry=?4 AND stamp=?5 AND shard=?6",params![serde_json::to_string(&desired.wire())?,serde_json::to_string(&observed)?,p,original,stamp,shard])?==1,"Direct Local baseline settlement refused");
    // This route never grants deletion authority over the new version.
    tx.execute("DELETE FROM main.direct_delete_identity WHERE path=?1", [p])?;
    tx.execute(
        "INSERT OR IGNORE INTO main.direct_dirty VALUES(?1)",
        [shard],
    )?;
    tx.execute("DELETE FROM main.client_pending WHERE path=?1", [p])?;
    ensure!(
        tx.execute(
            "UPDATE main.meta SET key=?1 WHERE key=?2 AND value=?3",
            params![format!("direct_local_archive_v1_{id}"), PENDING, receipt]
        )? == 1,
        "Direct Local recovery descriptor changed"
    );
    tx.commit()?;
    Ok(())
}
