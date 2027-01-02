//! Local-only identity baseline, durable Drive change cursor + remote tree
//! snapshot, and restart journal. Workspace holds both locks.
use super::{
    changes::check_token, listing::validate_metadata, valid_id, Item, Record, Scope, Tree,
};
use cloudsync_base::model::{self, valid_path, Apply, Workspace};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use std::{
    collections::{BTreeMap, HashSet},
    fs, io,
    path::Path,
    time::Duration,
};

const DB: &str = "google-drive.db";

pub(super) struct Index(Connection);

const ENCRYPTED: &str =
    "CASE WHEN json_valid(record) THEN json_extract(record,'$.stored_codec') END LIKE '%crypt%'";

fn ordinary(path: &Path, directory: bool) -> Result<bool> {
    let m = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        !m.file_type().is_symlink() && if directory { m.is_dir() } else { m.is_file() },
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
    validate_metadata(item)?;
    ensure!(
        valid_path(path)
            && cloudsync_base::extension_rules::bound_leaf(path.rsplit('/').next().unwrap_or(""),&item.name,item.folder())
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
        ("file" | "dir", "") | ("", "dir") => a.stage.is_empty(),
        _ => false,
    };
    ensure!(
        valid_path(&a.path) && a.old.valid() && a.new.valid() && backup && stage,
        "invalid Google Drive apply journal"
    );
    Ok(())
}

impl Index {
    fn expected_binding(w:&Workspace,scope:&Scope,account:&str)->Result<String>{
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
        Ok(model::digest(&serde_json::to_vec(&(
            "drive-v1", &w.root, key, scope, account,
        ))?))
    }
    /// Existing actual Google Drive account/root binding, without opening the
    /// mutating sync index path or migrating a stale schema. Only queued
    /// owner metadata observation enters this checkpointed read route.
    pub(super) fn inspect_authenticated_config_scope(w:&Workspace,scope:&Scope,account:&str)->Result<String>{
        let expected=Self::expected_binding(w,scope,account)?;
        cloudsync_base::db_recovery::inspect_checkpointed_owned_index(w,DB,|conn|{
            let mut stmt=conn.prepare("SELECT type,name FROM main.sqlite_schema WHERE name NOT LIKE 'sqlite_%'")?;
            let mut rows=stmt.query([])?;let mut tables=HashSet::new();
            while let Some(row)=rows.next()?{
                let kind:String=row.get(0)?;let name:String=row.get(1)?;
                ensure!(kind=="table","unexpected Google Drive observed schema object");
                tables.insert(name);
            }
            let current:HashSet<String>=["binding","baseline","creates","journal","change_state","remote_cache"].into_iter().map(str::to_owned).collect();
            ensure!(tables==current,"Google Drive observed current schema unavailable; no migration");
            ensure!(!conn.query_row("SELECT EXISTS(SELECT 1 FROM journal) OR EXISTS(SELECT 1 FROM creates)",[],|r|r.get::<_,bool>(0))?,"Google Drive pending index apply/create; owner observation held");
            let binding:String=conn.query_row("SELECT identity FROM binding WHERE singleton=1",[],|r|r.get(0))?;
            ensure!(binding==expected&&model::valid_hash(&binding),"Google Drive authenticated index binding differs");
            Ok(model::digest(&serde_json::to_vec(&("google-drive-authenticated-config-v1",binding))?))
        })
    }
    pub(super) fn open(w: &Workspace, scope: &Scope, account: &str) -> Result<Self> {
        Self::open_impl(w,scope,account,None)
    }
    pub(super) fn open_owned(w:&Workspace,scope:&Scope,account:&str,fresh:bool)->Result<Self>{
        w.require_exclusive_owner()?;
        Self::open_impl(w,scope,account,Some(fresh))
    }
    pub(super) fn open_for_sync(w:&Workspace,scope:&Scope,account:&str,registered:bool)->Result<Self>{
        if registered{Self::open_owned(w,scope,account,false)}else{Self::open(w,scope,account)}
    }
    fn open_impl(w:&Workspace,scope:&Scope,account:&str,owned:Option<bool>)->Result<Self> {
        let binding=Self::expected_binding(w,scope,account)?;
        for suffix in ["", "-journal", "-wal", "-shm"] {
            let exists=ordinary(&w.state.join(format!("{DB}{suffix}")), false)?;
            if owned==Some(true){ensure!(!exists,"fresh Google Drive index has prior authority or sidecar");}
            if owned==Some(false)&&suffix.is_empty(){ensure!(exists,"registered Google Drive index missing; HOLD");}
        }
        let db_path = w.state.join(DB);
        if owned==Some(true){
            // Reserve only this new index name, never overwrite a foreign or
            // interrupted authority. SQLite opens this exact existing file.
            fs::OpenOptions::new().write(true).create_new(true).open(&db_path)?.sync_all()?;
        }
        let gate=||cloudsync_base::db_recovery::staged_work_safety(&w.work,&w.state);
        let recovered=if owned.is_some(){
            cloudsync_base::db_recovery::open_existing_sqlite_strict(&db_path,&w.state,"google-drive",true,gate)?
        }else{
            cloudsync_base::db_recovery::open_or_recover_sqlite(&db_path,&w.state,"google-drive",true,gate)?
        };
        let mut db = recovered.conn;
        db.execute_batch("PRAGMA foreign_keys=ON;")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let empty=tx.query_row("SELECT count(*) FROM sqlite_schema", [], |r|r.get::<_,i64>(0))?==0;
        ensure!(owned!=Some(false)||!empty,"registered Google Drive index schema missing; HOLD");
        ensure!(owned!=Some(true)||empty,"fresh Google Drive index changed; HOLD");
        if empty {
            tx.execute_batch(
                "CREATE TABLE binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1), identity TEXT NOT NULL);
                CREATE TABLE baseline(path TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE, record TEXT NOT NULL);
                CREATE TABLE creates(path TEXT PRIMARY KEY, id TEXT NOT NULL UNIQUE);
                CREATE TABLE journal(singleton INTEGER PRIMARY KEY CHECK(singleton=1), pending TEXT NOT NULL);
                CREATE TABLE change_state(
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    token TEXT NOT NULL,
                    incremental_passes INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE remote_cache(
                    path TEXT PRIMARY KEY,
                    id TEXT NOT NULL UNIQUE,
                    item TEXT NOT NULL
                );",
            )?;
            tx.execute("INSERT INTO binding VALUES(1, ?1)", [&binding])?;
        } else {
            let mut stmt = tx.prepare(
                "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
            )?;
            let mut rows = stmt.query([])?;
            let mut tables = HashSet::new();
            while let Some(row) = rows.next()? {
                let kind: String = row.get(0)?;
                let name: String = row.get(1)?;
                ensure!(
                    kind == "table",
                    "unexpected object in Google Drive index schema"
                );
                tables.insert(name);
            }
            drop(rows);
            drop(stmt);
            let legacy: HashSet<String> = ["binding", "baseline", "creates", "journal"]
                .into_iter()
                .map(str::to_owned)
                .collect();
            let current: HashSet<String> = [
                "binding",
                "baseline",
                "creates",
                "journal",
                "change_state",
                "remote_cache",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            ensure!(
                tables == current || tables == legacy,
                "unexpected tables in Google Drive index schema"
            );
            if tables == legacy {
                tx.execute_batch(
                    "CREATE TABLE change_state(
                        singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                        token TEXT NOT NULL,
                        incremental_passes INTEGER NOT NULL DEFAULT 0
                    );
                    CREATE TABLE remote_cache(
                        path TEXT PRIMARY KEY,
                        id TEXT NOT NULL UNIQUE,
                        item TEXT NOT NULL
                    );",
                )?;
            }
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

    pub(super) fn load_change_state(&self) -> Result<Option<(String, u64, Tree)>> {
        let row: Option<(String, i64)> = self
            .0
            .query_row(
                "SELECT token, incremental_passes FROM change_state WHERE singleton=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((token, passes)) = row else {
            return Ok(None);
        };
        if check_token(&token).is_err() || passes < 0 {
            return Ok(None);
        }
        let mut q = self.0.prepare("SELECT path, id, item FROM remote_cache")?;
        let mut rows = q.query([])?;
        let mut tree = Tree::new();
        let mut folded = HashSet::new();
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            let id: String = row.get(1)?;
            let raw: String = row.get(2)?;
            if !folded.insert(path.to_lowercase()) {
                return Ok(None);
            }
            let Ok(item) = serde_json::from_str::<Item>(&raw) else {
                return Ok(None);
            };
            if !valid_path(&path)
                || path.rsplit('/').next() != Some(item.name.as_str())
                || item.id != id
                || item.trashed
                || item.parents.len() != 1
                || validate_metadata(&item).is_err()
            {
                return Ok(None);
            }
            tree.insert(path, item);
        }
        Ok(Some((token, passes as u64, tree)))
    }

    pub(super) fn save_change_state(
        &self,
        token: &str,
        incremental_passes: u64,
        remote: &Tree,
    ) -> Result<()> {
        check_token(token)?;
        let passes = i64::try_from(incremental_passes).context("invalid incremental pass count")?;
        let tx = self.0.unchecked_transaction()?;
        // Diff-update remote_cache instead of DELETE-all + re-INSERT-all to avoid
        // massive WAL write amplification on 10M-file workspaces.
        // Delete removed/replaced paths BEFORE upserting so moving an item with
        // the same `id` to a new path never hits `UNIQUE constraint failed: remote_cache.id`.
        let mut existing: std::collections::HashMap<String, (String, String)> =
            std::collections::HashMap::new();
        {
            let mut q = tx.prepare("SELECT path, id, item FROM remote_cache")?;
            let mut rows = q.query([])?;
            while let Some(row) = rows.next()? {
                existing.insert(row.get(0)?, (row.get(1)?, row.get(2)?));
            }
        }
        let mut to_upsert: Vec<(&String, &String, String)> = Vec::new();
        for (path, item) in remote {
            ensure!(
                valid_path(path)
                    && path.rsplit('/').next() == Some(item.name.as_str())
                    && !item.trashed
                    && item.parents.len() == 1,
                "invalid Google Drive remote cache entry"
            );
            validate_metadata(item)?;
            let json = serde_json::to_string(item)?;
            let unchanged = existing
                .get(path)
                .is_some_and(|(old_id, old_json)| old_id == &item.id && old_json == &json);
            if !unchanged {
                to_upsert.push((path, &item.id, json));
            }
        }
        let to_delete: Vec<String> = existing
            .iter()
            .filter(|(path, (old_id, _))| {
                !remote.get(*path).is_some_and(|item| &item.id == old_id)
            })
            .map(|(path, _)| path.clone())
            .collect();
        if !to_delete.is_empty() {
            let mut del = tx.prepare("DELETE FROM remote_cache WHERE path=?1")?;
            for path in to_delete {
                del.execute(params![path])?;
            }
        }
        if !to_upsert.is_empty() {
            let mut upsert = tx.prepare(
                "INSERT INTO remote_cache(path, id, item) VALUES(?1, ?2, ?3)
                 ON CONFLICT(path) DO UPDATE SET id=excluded.id, item=excluded.item",
            )?;
            for (path, id, json) in to_upsert {
                upsert.execute(params![path, id, json])?;
            }
        }
        tx.execute(
            "INSERT INTO change_state(singleton, token, incremental_passes)
             VALUES(1, ?1, ?2)
             ON CONFLICT(singleton) DO UPDATE SET token=excluded.token, incremental_passes=excluded.incremental_passes",
            params![token, passes],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn clear_change_state(&self) -> Result<()> {
        let tx = self.0.unchecked_transaction()?;
        tx.execute("DELETE FROM change_state", [])?;
        tx.execute("DELETE FROM remote_cache", [])?;
        tx.commit()?;
        Ok(())
    }

    pub(super) fn load(&self) -> Result<BTreeMap<String, Record>> {
        let mut q = self.0.prepare("SELECT path,id,record FROM baseline")?;
        let mut rows = q.query([])?;
        let mut out = BTreeMap::new();
        let mut folded = HashSet::new();
        while let Some(row) = rows.next()? {
            let path: String = row.get(0)?;
            ensure!(
                folded.insert(path.to_lowercase()),
                "case-insensitive collision in Google Drive baseline"
            );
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

    pub(super) fn encrypted_count(&self) -> Result<usize> {
        Ok(self.0.query_row(&format!("SELECT COUNT(*) FROM baseline WHERE {ENCRYPTED}"), [], |r| r.get(0))?)
    }

    /// Files stored encrypted, in path order, with their local modification time.
    pub(super) fn each_encrypted(&self, visit: &mut dyn FnMut(&str, i64) -> Result<()>) -> Result<()> {
        let mut query = self.0.prepare(&format!(
            "SELECT path,json_extract(record,'$.local.modified') FROM baseline WHERE {ENCRYPTED} ORDER BY path"
        ))?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            visit(&row.get::<_, String>(0)?, row.get::<_, Option<i64>>(1)?.unwrap_or(0))?;
        }
        Ok(())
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

    pub(super) fn get(&self, path: &str) -> Result<Option<Record>> {
        let raw: Option<String> = self
            .0
            .query_row(
                "SELECT record FROM baseline WHERE path=?1",
                [path],
                |r| r.get(0),
            )
            .optional()?;
        match raw {
            Some(s) => match serde_json::from_str::<Record>(&s) {
                Ok(r) => Ok(Some(r)),
                Err(_) => {
                    let _ = self.0.execute("DELETE FROM baseline WHERE path=?1", [path]);
                    cloudsync_base::sync_protocol::emit_auto_repair("google-drive-index", "dropped-corrupt-row", true, "baseline");
                    Ok(None)
                }
            },
            None => Ok(None),
        }
    }

    /// Native replacement scope is derived from the already-open, account-
    /// bound index and actual workspace native ownership, not credentials or
    /// a caller-supplied arbitrary label.
    #[cfg(windows)]
    pub(super) fn native_replacement_scope(&self,w:&Workspace)->Result<String>{
        w.require_exclusive_owner()?;
        let binding:String=self.0.query_row("SELECT identity FROM binding WHERE singleton=1",[],|r|r.get(0))?;
        ensure!(binding.len()==64&&binding.bytes().all(|c|c.is_ascii_hexdigit()),"Drive index binding invalid");
        let root=model::ordinary_directory_full_identity(&w.root)?;
        let state=model::ordinary_directory_full_identity(&w.state)?;
        Ok(model::digest(&serde_json::to_vec(&("google-drive-native-replacement-v1",root,state,binding))?))
    }

    /// Never use the ordinary self-healing read for positive transaction
    /// evidence: corrupt or foreign baseline metadata must remain HOLD.
    #[cfg(windows)]
    pub(super) fn native_prior_raw(&self,path:&str)->Result<Option<String>>{
        ensure!(valid_path(path),"invalid Drive native projection path");
        let raw:Option<(String,String)>=self.0.query_row(
            "SELECT id,record FROM baseline WHERE path=?1 COLLATE BINARY",[path],|r|Ok((r.get(0)?,r.get(1)?)))
            .optional()?;
        if let Some((id,raw))=raw{
            let row:Record=serde_json::from_str(&raw)?;
            check_record(path,&row)?;
            ensure!(id==row.remote.id,"Drive native projection record ID differs");
            Ok(Some(raw))
        }else{Ok(None)}
    }

    /// Phase-7 native receipt held by the caller throughout this transaction.
    /// Exact prior raw row CAS, or exact already-projected restart row; never
    /// adopt another ID, clear a create reservation or auto-repair uncertainty.
    #[cfg(windows)]
    pub(super) fn commit_native_projection(&self,path:&str,prior:Option<&str>,row:&Record)->Result<String>{
        check_record(path,row)?;
        ensure!(row.local.kind=="file"&&!row.local.file_key.is_empty(),"Drive native projection missing local identity");
        let raw=serde_json::to_string(row)?;
        let tx=self.0.unchecked_transaction()?;
        let current:Option<(String,String)>=tx.query_row(
            "SELECT id,record FROM baseline WHERE path=?1 COLLATE BINARY",[path],|r|Ok((r.get(0)?,r.get(1)?)))
            .optional()?;
        let prefix=format!("{path}/");let upper=format!("{path}0");
        ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM creates WHERE path=?1 OR id=?2 OR (path>=?3 AND path<?4))",
            params![path,row.remote.id,prefix,upper],|r|r.get::<_,bool>(0))?,
            "Drive native projection overlaps creation reservation");
        ensure!(!tx.query_row("SELECT EXISTS(SELECT 1 FROM baseline WHERE path>=?1 AND path<?2)",
            params![prefix,upper],|r|r.get::<_,bool>(0))?,"Drive native file baseline contains descendants");
        if current.as_ref().is_some_and(|(id,s)|id==&row.remote.id&&s==&raw){
            // Actual already-projected receipt after an interrupted phase8.
        }else{
            ensure!(current.as_ref().map(|(_,s)|s.as_str())==prior,
                "Drive native projection exact prior baseline differs");
            if let Some((id,s))=current{
                ensure!(id==row.remote.id,"Drive native projection remote ID differs");
                ensure!(tx.execute("UPDATE baseline SET record=?1 WHERE path=?2 COLLATE BINARY AND id=?3 AND record=?4 COLLATE BINARY",
                    params![raw,path,id,s])?==1,"Drive native projection prior CAS failed");
            }else{
                ensure!(tx.execute("INSERT INTO baseline(path,id,record) VALUES(?1,?2,?3)",
                    params![path,row.remote.id,raw])?==1,"Drive native projection absent row CAS failed");
            }
        }
        tx.commit()?;
        ensure!(self.native_prior_raw(path)?.as_deref()==Some(raw.as_str()),"Drive native projection durable readback differs");
        Ok(model::digest(raw.as_bytes()))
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
        cloudsync_base::reconcile::validate_paths(old, new)?;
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
            // Indexed range scan (`path >= prefix AND path < upper`) replaces
            // unindexed `substr(path, ...)` full-table scan on 10M-row DBs.
            let prefix = format!("{old}/");
            let upper = format!("{old}0");
            for table in ["baseline", "creates"] {
                tx.execute(
                    &format!(
                        "UPDATE {table} SET path=?2 || substr(path,length(?1)+1)
                    WHERE path >= ?3 AND path < ?4 AND substr(path,1,length(?1)+1)=?3"
                    ),
                    params![old, new, prefix, upper],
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

    pub(super) fn unreserve(&self, path: &str, id: &str) -> Result<()> {
        ensure!(
            valid_path(path) && valid_id(id),
            "invalid Drive reservation removal"
        );
        self.0.execute(
            "DELETE FROM creates WHERE path=?1 AND id=?2",
            params![path, id],
        )?;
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
        ordinary(
            &dest,
            a.new.kind == "dir" || (a.old.kind == "dir" && a.new.kind.is_empty()),
        )?;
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
            w.inspect_apply_destination(&a)?.same(&a.new),
            "Drive destination changed during apply"
        );
        if staged {
            w.cleanup_apply_stage_alias(&a)?;
        }
        // Cleanup is now known durable. If SQL fails here, a restart can
        // verify the single-link destination and finish without reapplying.
        self.0
            .execute("DELETE FROM journal WHERE singleton=1", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cloudsync_base::model::{new_id, Entry};

    #[test]
    fn registered_index_never_creates_on_existing_loss_and_fresh_reuses_owner()->Result<()>{
        let (_tmp,w,scope)=fixture()?;
        let path=w.state.join(DB);
        assert!(Index::open_owned(&w,&scope,"account",false).is_err());
        assert!(!path.exists());
        drop(Index::open_owned(&w,&scope,"account",true)?);
        assert!(Index::open_owned(&w,&scope,"account",true).is_err());
        drop(Index::open_owned(&w,&scope,"account",false)?);
        let saved=w.state.join("fixture-retained-index.db");
        fs::rename(&path,&saved)?;
        let bytes=fs::read(&saved)?;
        assert!(Index::open_owned(&w,&scope,"account",false).is_err());
        assert!(!path.exists());assert_eq!(fs::read(&saved)?,bytes);
        let wal=w.state.join(format!("{DB}-wal"));
        fs::write(&wal,b"unknown prior evidence")?;
        assert!(Index::open_owned(&w,&scope,"account",true).is_err());
        assert!(!path.exists());assert_eq!(fs::read(wal)?,b"unknown prior evidence");Ok(())
    }
    #[cfg(windows)]
    #[test]
    fn actual_owned_index_binding_readonly_no_recovery_or_sidecars()->Result<()>{
        use std::collections::BTreeSet;
        let(_tmp,w,scope)=fixture()?;
        let path=w.state.join(DB);
        assert!(Index::inspect_authenticated_config_scope(&w,&scope,"account").is_err());
        assert!(!path.exists());
        drop(Index::open_owned(&w,&scope,"account",true)?);
        let names=||->Result<BTreeSet<std::ffi::OsString>>{
            fs::read_dir(&w.state)?.map(|entry|Ok(entry?.file_name())).collect()
        };
        let before=names()?;let raw=fs::read(&path)?;
        let binding=Index::expected_binding(&w,&scope,"account")?;
        let expected=model::digest(&serde_json::to_vec(&("google-drive-authenticated-config-v1",binding))?);
        assert_eq!(Index::inspect_authenticated_config_scope(&w,&scope,"account")?,expected);
        assert!(Index::inspect_authenticated_config_scope(&w,&scope,"different-account").is_err());
        let changed=Scope{root_id:"another".into(),drive_id:None};
        assert!(Index::inspect_authenticated_config_scope(&w,&changed,"account").is_err());
        assert_eq!(names()?,before);assert_eq!(fs::read(&path)?,raw);
        // Positive settled index must be rejected solely for foreign hardlink.
        let alias=w.state.join("fixture-alias.db");fs::hard_link(&path,&alias)?;
        assert!(Index::inspect_authenticated_config_scope(&w,&scope,"account").is_err());
        assert_eq!(fs::read(&alias)?,raw);fs::remove_file(&alias)?;
        assert_eq!(Index::inspect_authenticated_config_scope(&w,&scope,"account")?,expected);
        // Existing live writer/actual sidecar conflicts remain HOLD. Neither
        // path removal nor migration is permitted by an observation.
        let writer=Index::open_owned(&w,&scope,"account",false)?;
        let live=names()?;assert!(w.state.join(format!("{DB}-wal")).is_file());
        assert!(Index::inspect_authenticated_config_scope(&w,&scope,"account").is_err());
        assert_eq!(names()?,live);
        writer.reserve("pending.bin","pending-object")?;drop(writer);
        let pending=fs::read(&path)?;
        assert!(Index::inspect_authenticated_config_scope(&w,&scope,"account").is_err());
        assert_eq!(fs::read(&path)?,pending);
        // Missing main is never recreated.
        let kept=w.state.join("fixture-kept-index.db");fs::rename(&path,&kept)?;
        let held=names()?;
        assert!(Index::inspect_authenticated_config_scope(&w,&scope,"account").is_err());
        assert_eq!(names()?,held);assert!(!path.exists());assert_eq!(fs::read(&kept)?,pending);Ok(())
    }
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
            stored_codec: None,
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
    fn change_cursor_and_remote_cache_survive_reopen_and_clear() -> Result<()> {
        let (_tmp, w, scope) = fixture()?;
        let db = Index::open(&w, &scope, "account")?;
        assert!(db.load_change_state()?.is_none());
        let mut tree = Tree::new();
        tree.insert("dir".into(), folder("id1", "dir").remote);
        db.save_change_state("token-42", 3, &tree)?;
        drop(db);
        let db = Index::open(&w, &scope, "account")?;
        let (tok, passes, loaded) = db.load_change_state()?.unwrap();
        assert_eq!(tok, "token-42");
        assert_eq!(passes, 3);
        assert_eq!(loaded, tree);
        db.clear_change_state()?;
        assert!(db.load_change_state()?.is_none());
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

    #[test]
    fn recovered_private_apply_alias_requires_exact_two_links_and_content() -> Result<()> {
        let (tmp,w,scope)=fixture()?;
        let dest=w.root.join("file");
        let a=Apply{path:"file".into(),old:Entry::default(),
            new:Entry{kind:"file".into(),size:3,hash:model::digest(b"new"),..Entry::default()},
            stage:format!("google-drive-download-{}",new_id()),backup:format!("drive-backup-{}",new_id())};
        let stage=w.work.join(&a.stage);
        fs::write(&stage,b"new")?;
        let db=Index::open(&w,&scope,"account")?;
        db.set_apply(&a)?;
        // Interrupted precisely after the hardlink publication, before
        // clearing the journal/stage. User-facing scanner still refuses it.
        fs::hard_link(&stage,&dest)?;
        assert!(w.inspect("file",None,true).is_err());
        let three=tmp.path().join("foreign");
        fs::hard_link(&dest,&three)?;
        assert!(db.recover_apply(&w).is_err());
        assert!(stage.is_file()&&dest.is_file()&&three.is_file());
        fs::remove_file(&three)?;
        // Same physical ID and two links are not a substitute for content.
        fs::write(&stage,b"bad")?;
        assert!(db.recover_apply(&w).is_err());
        assert_eq!(fs::read(&dest)?,b"bad");
        fs::write(&stage,b"new")?;
        db.recover_apply(&w)?;
        assert_eq!(fs::read(&dest)?,b"new");
        assert!(!stage.exists());
        assert!(w.inspect("file",None,true)?.same(&a.new));
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn apply_cleanup_share_failure_retains_journal_for_restart() -> Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ,FILE_SHARE_WRITE};
        let (_tmp,w,scope)=fixture()?;
        let dest=w.root.join("file");
        let a=Apply{path:"file".into(),old:Entry::default(),
            new:Entry{kind:"file".into(),size:3,hash:model::digest(b"new"),..Entry::default()},
            stage:format!("google-drive-download-{}",new_id()),backup:format!("drive-backup-{}",new_id())};
        let stage=w.work.join(&a.stage);
        fs::write(&stage,b"new")?;
        let db=Index::open(&w,&scope,"account")?;
        db.set_apply(&a)?;
        fs::hard_link(&stage,&dest)?;
        let blocker=fs::OpenOptions::new().read(true)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE).open(&stage)?;
        assert!(db.recover_apply(&w).is_err());
        assert!(stage.is_file()&&dest.is_file());
        assert_eq!(db.0.query_row("SELECT count(*) FROM journal",[],|r|r.get::<_,i64>(0))?,1);
        drop(blocker);drop(db);
        let db=Index::open(&w,&scope,"account")?;
        db.recover_apply(&w)?;
        assert!(!stage.exists());
        assert_eq!(fs::read(&dest)?,b"new");
        assert_eq!(db.0.query_row("SELECT count(*) FROM journal",[],|r|r.get::<_,i64>(0))?,0);
        Ok(())
    }

    #[test]
    fn index_enables_wal_foreign_keys_and_rejects_tampered_schema_and_case_collisions() -> Result<()>
    {
        let (_tmp, w, scope) = fixture()?;
        let db = Index::open(&w, &scope, "account")?;
        let mode: String = db.0.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let fk: i64 = db.0.query_row("PRAGMA foreign_keys", [], |r| r.get(0))?;
        assert_eq!(fk, 1);

        // Self-relocation and case-insensitive overlap must be rejected.
        db.put("Dir", &folder("d1", "Dir"))?;
        assert!(db.relocate("Dir", "Dir", &folder("d1", "Dir").remote).is_err());
        assert!(db.relocate("Dir", "dir/sub", &folder("d1", "sub").remote).is_err());

        // Case-insensitive collision in baseline must be caught by load().
        let row2 = folder("d2", "dir");
        db.0.execute(
            "INSERT INTO baseline(path,id,record) VALUES(?1,?2,?3)",
            params!["dir", "d2", serde_json::to_string(&row2)?],
        )?;
        assert!(db.load().is_err());
        db.0.execute("DELETE FROM baseline WHERE path='dir'", [])?;
        assert!(db.load().is_ok());

        // Tampered schema (injected view) must be rejected on reopen.
        db.0.execute_batch("CREATE VIEW rogue AS SELECT 1")?;
        drop(db);
        assert!(Index::open(&w, &scope, "account").is_err());
        Ok(())
    }

    #[test]
    fn corrupt_index_recovers_only_when_nothing_is_staged_or_lost() -> Result<()> {
        let mut replaced = Vec::new();
        // `creates` maps a path to the ID reserved for it; losing a row repeats the create.
        for (case, broken) in [
            ("idle", "sqlite_autoindex_baseline_1"),
            ("staged", "sqlite_autoindex_baseline_1"),
            ("journal lost", "creates"),
        ] {
            let (_tmp, w, scope) = fixture()?;
            let path = w.state.join(DB);
            Index::open(&w, &scope, "account")?.put("Dir", &folder("d1", "Dir"))?;
            cloudsync_base::db_recovery::break_schema_entry(&path, broken);
            if case == "staged" {
                fs::write(w.work.join("google-drive-download-1"), b"partial")?;
            }
            let original = fs::read(&path)?;
            let opened = Index::open(&w, &scope, "account");
            if case == "idle" {
                assert!(opened?.load()?.contains_key("Dir"));
            } else if opened.is_ok() || fs::read(&path)? != original {
                replaced.push(case);
            }
        }
        assert!(replaced.is_empty(), "{replaced:?}");
        Ok(())
    }
}
