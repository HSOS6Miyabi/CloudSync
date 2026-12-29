//! Local-only identity baseline and restart journal. Workspace holds both locks.
use super::{valid_id, Item, Record, Scope};
use crate::model::{self, valid_path, Apply, Workspace};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension};
use std::{collections::BTreeMap, fs, io, path::Path};

const DB: &str = "google-drive.db";

pub(super) struct Index(Connection);

fn ordinary(path: &Path, directory: bool) -> Result<bool> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        if directory { m.is_dir() } else { m.is_file() },
        "unexpected Drive metadata file type"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            m.file_attributes() & 0x400 == 0,
            "Drive metadata cannot be a reparse point"
        );
    }
    Ok(true)
}

fn check_record(path: &str, row: &Record) -> Result<()> {
    let item = &row.remote;
    super::listing::validate_metadata(item)?;
    ensure!(
        valid_path(path)
            && path.rsplit('/').next() == Some(item.name.as_str())
            && !item.trashed
            && !item.unsupported()
            && item.parents.len() == 1
            && row.local.valid()
            && row.local.exists()
            && item.folder() == (row.local.kind == "dir"),
        "invalid Google Drive baseline entry"
    );
    Ok(())
}

fn check_apply(a: &Apply) -> Result<()> {
    let backup = a
        .backup
        .strip_prefix("drive-backup-")
        .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()));
    let stage = match (a.old.kind.as_str(), a.new.kind.as_str()) {
        ("" | "file", "file") => a
            .stage
            .strip_prefix("google-drive-download-")
            .is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_alphanumeric())),
        ("file", "") | ("", "dir") => a.stage.is_empty(),
        _ => false,
    };
    ensure!(
        valid_path(&a.path) && a.old.valid() && a.new.valid() && backup && stage,
        "invalid Google Drive apply journal"
    );
    Ok(())
}

impl Index {
    pub(super) fn open(w: &Workspace, scope: &Scope, account: &str) -> Result<Self> {
        w.verify()?;
        ensure!(
            ordinary(&w.state, true)?
                && w.state.canonicalize()? == w.state
                && ordinary(&w.root, true)?
                && w.root.canonicalize()? == w.root,
            "Google Drive workspace or index changed"
        );
        let key = model::file_key(&w.root, &fs::metadata(&w.root)?);
        ensure!(
            !key.is_empty() && !account.is_empty() && valid_id(&scope.root_id),
            "missing Google Drive workspace identity"
        );
        let binding = model::digest(&serde_json::to_vec(&(
            "drive-v1", &w.root, key, scope, account,
        ))?);
        for suffix in ["", "-journal", "-wal", "-shm"] {
            ordinary(&w.state.join(format!("{DB}{suffix}")), false)?;
        }
        let mut db = Connection::open_with_flags(
            w.state.join(DB),
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NOFOLLOW,
        )?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL;")?;
        let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        ensure!(
            mode == "delete" || mode == "wal",
            "unsafe Drive index journal mode"
        );
        let tx = db.transaction()?;
        if tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r| {
            r.get::<_, i64>(0)
        })? == 0
        {
            tx.execute_batch("
                CREATE TABLE binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT NOT NULL);
                CREATE TABLE baseline(path TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, record TEXT NOT NULL);
                CREATE TABLE creates(path TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE);
                CREATE TABLE journal(singleton INTEGER PRIMARY KEY CHECK(singleton=1), pending TEXT NOT NULL);")?;
            tx.execute("INSERT INTO binding VALUES(1, ?1)", [&binding])?;
        }
        let saved: String =
            tx.query_row("SELECT identity FROM binding WHERE singleton=1", [], |r| {
                r.get(0)
            })?;
        ensure!(
            saved == binding,
            "Google Drive account, folder or local root differs from this index"
        );
        tx.commit()?;
        Ok(Self(db))
    }

    pub(super) fn load(&self) -> Result<BTreeMap<String, Record>> {
        let mut q = self.0.prepare("SELECT path,id,record FROM baseline")?;
        let mut rows = q.query([])?;
        let mut out = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let item: Record = serde_json::from_str(&row.get::<_, String>(2)?)?;
            check_record(&path, &item)?;
            ensure!(
                item.remote.id == row.get::<_, String>(1)?,
                "Drive baseline identity differs"
            );
            out.insert(path, item);
        }
        Ok(out)
    }

    pub(super) fn put(&self, path: &str, row: &Record) -> Result<()> {
        check_record(path, row)?;
        let tx = self.0.unchecked_transaction()?;
        let id = &row.remote.id;
        tx.execute(
            "DELETE FROM creates WHERE path=?1 AND id=?2",
            params![path, id],
        )?;
        ensure!(
            tx.execute(
                "INSERT INTO baseline(path,id,record)
            SELECT ?1,?2,?3 WHERE NOT EXISTS (SELECT 1 FROM creates WHERE path=?1 OR id=?2)
            ON CONFLICT(path) DO UPDATE SET record=excluded.record WHERE id=excluded.id",
                params![path, id, serde_json::to_string(row)?]
            )? == 1,
            "Drive object differs from baseline or reserved ID"
        );
        tx.commit()?;
        Ok(())
    }

    pub(super) fn remove(&self, path: &str) -> Result<()> {
        ensure!(valid_path(path), "invalid Drive removal path");
        self.0
            .execute("DELETE FROM baseline WHERE path=?1", [path])?;
        Ok(())
    }

    /// Move the entire prefix in one transaction, without treating user names
    /// as SQL LIKE patterns. Descendant IDs and parent IDs stay unchanged.
    pub(super) fn relocate(&self, old: &str, new: &str, remote: &Item) -> Result<()> {
        ensure!(
            valid_path(old) && valid_path(new) && !new.starts_with(&format!("{old}/")),
            "invalid Drive relocation"
        );
        let tx = self.0.unchecked_transaction()?;
        let raw: String = tx.query_row(
            "SELECT record FROM baseline WHERE path=?1 AND id=?2",
            params![old, remote.id],
            |r| r.get(0),
        )?;
        let mut row: Record = serde_json::from_str(&raw)?;
        check_record(old, &row)?;
        row.remote = remote.clone();
        check_record(new, &row)?;
        tx.execute(
            "UPDATE baseline SET path=?2, record=?3 WHERE path=?1",
            params![old, new, serde_json::to_string(&row)?],
        )?;
        if remote.folder() {
            for table in ["baseline", "creates"] {
                tx.execute(
                    &format!(
                        "UPDATE {table} SET path=?2 || substr(path,length(?1)+1)
                    WHERE substr(path,1,length(?1)+1)=?1 || '/'"
                    ),
                    params![old, new],
                )?;
            }
        }
        let collision: bool = tx.query_row(
            "SELECT EXISTS (SELECT 1 FROM creates JOIN baseline USING(path))",
            [],
            |r| r.get(0),
        )?;
        ensure!(!collision, "Drive move overlaps a reserved creation");
        tx.commit()?;
        Ok(())
    }

    pub(super) fn pending(&self) -> Result<BTreeMap<String, String>> {
        let mut q = self.0.prepare("SELECT path,id FROM creates")?;
        let mut rows = q.query([])?;
        let mut out = BTreeMap::new();
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let id: String = row.get(1)?;
            ensure!(
                valid_path(&path) && valid_id(&id),
                "invalid pending Drive creation"
            );
            out.insert(path, id);
        }
        Ok(out)
    }

    pub(super) fn reserve(&self, path: &str, id: &str) -> Result<()> {
        ensure!(
            valid_path(path) && valid_id(id),
            "invalid Drive reservation"
        );
        ensure!(
            self.0.execute(
                "INSERT INTO creates SELECT ?1,?2
            WHERE NOT EXISTS (SELECT 1 FROM baseline WHERE path=?1 OR id=?2)",
                params![path, id]
            )? == 1,
            "Drive creation would replace an existing object"
        );
        Ok(())
    }

    pub(super) fn set_apply(&self, apply: &Apply) -> Result<()> {
        check_apply(apply)?;
        self.0.execute(
            "INSERT INTO journal VALUES(1, ?1)",
            [serde_json::to_string(apply)?],
        )?;
        Ok(())
    }

    pub(super) fn recover_apply(&self, w: &Workspace) -> Result<()> {
        let raw: Option<String> = self
            .0
            .query_row("SELECT pending FROM journal WHERE singleton=1", [], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(raw) = raw else { return Ok(()) };
        let a: Apply = serde_json::from_str(&raw)?;
        check_apply(&a)?;
        w.verify()?;
        let dest = w.path(&a.path)?;
        for parent in dest.ancestors().skip(1).take_while(|p| *p != w.root) {
            ensure!(ordinary(parent, true)?, "missing Drive destination parent");
        }
        ordinary(&dest, a.new.kind == "dir")?;
        let backup = w.work.join(&a.backup);
        if ordinary(&backup, false)? {
            ensure!(a.old.kind == "file", "unexpected Drive backup");
            model::verify_file(&backup, &a.old)?;
        }
        let stage = w.work.join(&a.stage);
        let staged = !a.stage.is_empty() && ordinary(&stage, false)?;
        w.apply(&a)
            .context("Drive local apply unresolved, retained for recovery")?;
        ensure!(
            w.inspect(&a.path, None, true)?.same(&a.new),
            "Drive destination changed during apply"
        );
        self.0
            .execute("DELETE FROM journal WHERE singleton=1", [])?;
        if staged {
            fs::remove_file(stage)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{new_id, Entry};

    fn fixture() -> Result<(tempfile::TempDir, Workspace, Scope)> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("root");
        fs::create_dir(&root)?;
        let w = Workspace::open(&root, &tmp.path().join("state"))?;
        Ok((
            tmp,
            w,
            Scope {
                root_id: "scope".into(),
                drive_id: None,
            },
        ))
    }

    fn folder(id: &str, name: &str) -> Record {
        Record {
            local: Entry::directory(),
            remote: serde_json::from_value(serde_json::json!({
                "id": id, "name": name, "mimeType": super::super::FOLDER,
                "version":"1", "trashed": false, "parents": ["scope"]
            }))
            .unwrap(),
        }
    }

    #[test]
    fn creation_reservation_and_identity_survive_reopen() -> Result<()> {
        let (_tmp, w, scope) = fixture()?;
        let db = Index::open(&w, &scope, "account")?;
        db.reserve("a", "id")?;
        assert!(db.reserve("a", "different").is_err());
        assert!(db.put("a", &folder("other", "a")).is_err());
        drop(db);
        assert!(Index::open(&w, &scope, "someone-else").is_err());
        let mut other = scope.clone();
        other.root_id = "different".into();
        assert!(Index::open(&w, &other, "account").is_err());
        let db = Index::open(&w, &scope, "account")?;
        assert_eq!(db.pending()?["a"], "id");
        db.put("a", &folder("id", "a"))?;
        assert!(db.pending()?.is_empty());
        assert!(db.put("a", &folder("other", "a")).is_err());
        assert!(db.put("b", &folder("id", "b")).is_err());
        assert_eq!(db.load()?["a"].remote.id, "id");
        Ok(())
    }

    #[test]
    fn folder_move_is_literal_and_atomic() -> Result<()> {
        let (_tmp, w, scope) = fixture()?;
        let db = Index::open(&w, &scope, "account")?;
        db.put("中%_", &folder("id", "中%_"))?;
        db.put("中%_/x", &folder("child", "x"))?;
        db.put("中abc/x", &folder("unrelated", "x"))?;
        db.put("new/x", &folder("collision", "x"))?;
        db.reserve("中%_/pending", "reserve")?;
        let name = folder("id", "new").remote;
        assert!(db.relocate("中%_", "new", &name).is_err());
        assert!(db.load()?.contains_key("中%_"));
        db.remove("new/x")?;
        db.relocate("中%_", "new", &name)?;
        let baseline = db.load()?;
        assert_eq!(baseline["new/x"].remote.id, "child");
        assert_eq!(baseline["中abc/x"].remote.id, "unrelated");
        assert_eq!(db.pending()?["new/pending"], "reserve");
        Ok(())
    }

    #[test]
    fn interrupted_apply_recovers_after_backup_and_retains_original() -> Result<()> {
        let (_tmp, w, scope) = fixture()?;
        let db = Index::open(&w, &scope, "account")?;
        let dest = w.root.join("file");
        fs::write(&dest, b"old")?;
        let mut a = Apply {
            path: "file".into(),
            old: w.inspect("file", None, true)?,
            new: Entry {
                kind: "file".into(),
                size: 3,
                hash: model::digest(b"new"),
                ..Entry::default()
            },
            stage: "../escape".into(),
            backup: format!("drive-backup-{}", new_id()),
        };
        assert!(db.set_apply(&a).is_err());
        a.stage = format!("google-drive-download-{}", new_id());
        fs::write(w.work.join(&a.stage), b"new")?;
        db.set_apply(&a)?;
        fs::rename(&dest, w.work.join(&a.backup))?;
        drop(db);
        let db = Index::open(&w, &scope, "account")?;
        db.recover_apply(&w)?;
        db.recover_apply(&w)?;
        assert_eq!(fs::read(&dest)?, b"new");
        assert_eq!(fs::read(w.work.join(&a.backup))?, b"old");
        assert!(!w.work.join(&a.stage).exists());
        a.old = w.inspect("file", None, true)?;
        a.new = Entry::default();
        a.stage.clear();
        a.backup = format!("drive-backup-{}", new_id());
        db.set_apply(&a)?;
        db.recover_apply(&w)?;
        assert!(!dest.exists());
        assert_eq!(fs::read(w.work.join(&a.backup))?, b"new");
        Ok(())
    }
}
