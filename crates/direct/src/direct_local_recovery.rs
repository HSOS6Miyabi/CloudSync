//! Explicit recovery for Direct's two-rename Windows Local update.
//! Keep the receipt armed across both rollback moves. A repeated invocation
//! can qualify the original, restored or retained location by exact file ID.
use super::*;
use rusqlite::{Transaction, TransactionBehavior};

// Only the exact normal Direct index schema is allowed to authorize
// recovery moves. The original tables already have these definitions; no
// migration or repair of a malformed database is attempted by this gate.
const RECOVERY_TABLES:&[(&str,&str)]=&[
    ("meta","CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)"),
    ("direct_files","CREATE TABLE direct_files(path TEXT PRIMARY KEY,shard INTEGER NOT NULL,entry TEXT NOT NULL,stamp TEXT NOT NULL) WITHOUT ROWID"),
    ("direct_dirty","CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY)"),
    ("client_pending","CREATE TABLE client_pending(path TEXT PRIMARY KEY) WITHOUT ROWID"),
    ("direct_delete_identity","CREATE TABLE direct_delete_identity(path TEXT PRIMARY KEY,physical TEXT NOT NULL) WITHOUT ROWID"),
];
fn normalized_ddl(sql:&str)->String{
    // Keep token boundaries. The normal schema uses these exact unquoted
    // forms; SQLite may strip IF NOT EXISTS from its stored schema text.
    // Never conflate TEXT NOT NULL with a distinct type such as TEXTNOT.
    let words=sql.split_ascii_whitespace().collect::<Vec<_>>().join(" ").to_ascii_lowercase();
    words.strip_prefix("create table if not exists ").map(|tail|format!("create table {tail}"))
        .or_else(||words.strip_prefix("create index if not exists ").map(|tail|format!("create index {tail}")))
        .unwrap_or(words)
}
// The ordinary rowid tables permit NULL metadata for their implicit primary
// key in SQLite table_xinfo. WITHOUT ROWID keys are implicitly NOT NULL.
// This is an exact schema observation, not a request to alter any table.
fn expected_columns(name:&str)->Option<&'static [(&'static str,&'static str,i64,i64)]>{
    Some(match name{
        "meta"=>&[("key","TEXT",0,1),("value","TEXT",1,0)],
        "direct_files"=>&[("path","TEXT",1,1),("shard","INTEGER",1,0),("entry","TEXT",1,0),("stamp","TEXT",1,0)],
        "direct_dirty"=>&[("shard","INTEGER",0,1)],
        "client_pending"=>&[("path","TEXT",1,1)],
        "direct_delete_identity"=>&[("path","TEXT",1,1),("physical","TEXT",1,0)],
        _=>return None,
    })
}
fn qualify_columns(db:&Connection,name:&str)->Result<()>{
    let expected=expected_columns(name).context("Direct Local recovery unknown table")?;
    let mut q=db.prepare("SELECT cid,name,type,\"notnull\",dflt_value,pk,hidden FROM pragma_table_xinfo(?1,'main') ORDER BY cid")?;
    let actual=q.query_map([name],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,i64>(5)?,r.get::<_,i64>(6)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(actual.len()==expected.len()&&actual.iter().zip(expected).enumerate().all(|(i,(a,e))|
        a.0==i as i64&&a.1==e.0&&a.2==e.1&&a.3==e.2&&a.4.is_none()&&a.5==e.3&&a.6==0),
        "Direct Local recovery unexpected column schema");
    Ok(())
}
// Match the existing post-open exact binding requirement before a recovery
// can call Index::open. Config fingerprint derivation is pure and does not
// resolve credentials, open storage or mutate the index.
pub(in crate::direct) fn qualify_recovery_binding(db:&Connection,config:&Config)->Result<()>{
    let fingerprint=config.fingerprint()?;
    let destination=config.destination_fingerprint()?;
    let stored:Option<String>=db.query_row(
        "SELECT value FROM main.meta WHERE key=?1 COLLATE BINARY",
        ["direct_storage"],|r|r.get(0)).optional()?;
    let bound:Option<String>=db.query_row(
        "SELECT value FROM main.meta WHERE key=?1 COLLATE BINARY",
        ["direct_destination"],|r|r.get(0)).optional()?;
    ensure!(stored.as_deref()==Some(fingerprint.as_str())&&bound.as_deref()==Some(destination.as_str()),
        "Direct Local recovery requires original storage binding");
    Ok(())
}
pub(in crate::direct) fn qualify_recovery_schema(db:&Connection)->Result<()>{
    const PROTECTED:&str="('meta','direct_files','direct_dirty','client_pending','direct_delete_identity')";
    for &(name,expected) in RECOVERY_TABLES{
        let row:Option<(String,String,String)>=db.query_row(
            "SELECT type,name,sql FROM main.sqlite_schema WHERE name=?1 COLLATE NOCASE",
            [name],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
        ensure!(row.is_some_and(|(kind,actual,sql)|kind=="table"&&actual==name
            &&normalized_ddl(&sql)==normalized_ddl(expected)),"Direct Local recovery unexpected table schema");
        qualify_columns(db,name)?;
        let mut ix=db.prepare("SELECT name,\"unique\",origin,partial FROM pragma_index_list(?1,'main') ORDER BY name")?;
        let actual=ix.query_map([name],|r|Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let mut expected_indexes=Vec::new();
        if name=="direct_files"{expected_indexes.push(("direct_shard".to_owned(),0,"c".to_owned(),0));}
        if name!="direct_dirty"{expected_indexes.push((format!("sqlite_autoindex_{name}_1"),1,"pk".to_owned(),0));}
        ensure!(actual==expected_indexes,"Direct Local recovery unexpected index topology");
    }
    ensure!(!db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE name COLLATE NOCASE IN {PROTECTED})"),[],|r|r.get::<_,bool>(0))?,
        "Direct Local recovery unexpected temporary schema");
    ensure!(!db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN {PROTECTED}) OR EXISTS(SELECT 1 FROM temp.sqlite_schema WHERE type='trigger' AND tbl_name COLLATE NOCASE IN {PROTECTED})"),[],|r|r.get::<_,bool>(0))?,
        "Direct Local recovery found an unexpected settlement trigger");
    // The only explicit normal index on these tables is this nonunique
    // lookup index; implicit primary-key indexes are defined by exact DDL.
    let mut q=db.prepare(&format!("SELECT name,tbl_name,sql FROM main.sqlite_schema WHERE type='index' AND sql IS NOT NULL AND tbl_name COLLATE NOCASE IN {PROTECTED}"))?;
    let indexes=q.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    ensure!(indexes.len()==1&&indexes[0].0=="direct_shard"&&indexes[0].1=="direct_files"
        &&normalized_ddl(&indexes[0].2)==normalized_ddl("CREATE INDEX direct_shard ON direct_files(shard,path)"),
        "Direct Local recovery unexpected index schema");
    drop(q);
    // No FK can cascade a settlement into another table. Never toggle
    // foreign_keys to make a malformed schema appear safe.
    ensure!(!db.query_row(&format!("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema AS s, pragma_foreign_key_list(s.name,'main') AS f WHERE s.type='table' AND f.\"table\" COLLATE NOCASE IN {PROTECTED})"),[],|r|r.get::<_,bool>(0))?,
        "Direct Local recovery unexpected incoming foreign key");
    Ok(())
}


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

// Presence alone never authorizes a move. This classifies only the four
// locations named in the durable receipt; the caller must still hold and
// verify the expected identities and contents before acting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecoveryLayout {
    Published,
    BetweenMoves,
    BeforeFirstMove,
    RolledBackFiles,
    Ambiguous,
}

fn recovery_layout(target: bool, archive: bool, stage: bool, retained: bool) -> RecoveryLayout {
    match (target, archive, stage, retained) {
        (true, true, false, false) => RecoveryLayout::Published,
        (false, true, true, false) => RecoveryLayout::BetweenMoves,
        (true, false, true, false) => RecoveryLayout::BeforeFirstMove,
        (true, false, false, true) => RecoveryLayout::RolledBackFiles,
        _ => RecoveryLayout::Ambiguous,
    }
}

impl Direct {
    pub(in crate::direct) fn reconcile_local_update(&self) -> Result<&'static str> {
        let Store::Local(remote) = &self.store else {
            anyhow::bail!("Direct Local recovery requires a local peer")
        };
        let db = &self.db.db;
        let owner_lease=self.local_update_owner.as_ref().context("Direct Local recovery owner lease missing")?;
        owner_lease.verify(&self.owner)?;
        ensure!(
            self.mode == DirectMode::LocalRecovery
                && db.is_autocommit()
                && db.query_row("PRAGMA main.journal_mode",[],|r|r.get::<_,String>(0))?.eq_ignore_ascii_case("wal")
                && db.query_row("PRAGMA main.synchronous", [], |r| r.get::<_, i64>(0))? >= 2,
            "Direct Local recovery requires an independent durable transaction"
        );
        let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
        direct_mode_gate(&tx, self.mode)?;
        qualify_recovery_schema(&tx)?;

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
        owner_lease.verify(&self.owner)?;
        let mut source = hold(&source, &r.source_id, &r.new)?;
        let layout = recovery_layout(
            present(&target)?,
            present(&archive)?,
            present(&stage)?,
            present(&retained)?,
        );
        match layout {
            RecoveryLayout::Published => {
                // Both moves succeeded, but the previous process failed to
                // commit the new baseline. No filesystem mutation is needed.
                let published=hold(&target,&r.stage_id,&r.new)?;
                let _previous=hold(&archive,&r.old_id,&r.old)?;
                self.w.verify()?;
                ensure!(!present(&stage)?&&!present(&retained)?,"Direct Local recovery contender appeared");
                let peer=if r.upload{&published}else{&source};
                settle(tx,peer,&raw,&original,&stamp,owner_lease,&self.owner)?;
                owner_lease.verify(&self.owner)?;
                Ok("SETTLED")
            }
            RecoveryLayout::BetweenMoves | RecoveryLayout::BeforeFirstMove | RecoveryLayout::RolledBackFiles => {
                // Missing target between moves, stopped before the first
                // move, or rollback already moved the staged file aside.
                // Keep these booleans tied to the classified layout, not to
                // new filesystem observations between the two locked moves.
                let restore_previous = layout == RecoveryLayout::BetweenMoves;
                let retain_stage = layout != RecoveryLayout::RolledBackFiles;
                let mut previous=hold(if restore_previous{&archive}else{&target},&r.old_id,&r.old)?;
                let mut proposed=hold(if retain_stage{&stage}else{&retained},&r.stage_id,&r.new)?;
                self.w.verify()?;
                owner_lease.verify(&self.owner)?;
                if restore_previous{sec::rename_locked(&previous,&target)?;}
                owner_lease.verify(&self.owner)?;
                if retain_stage{sec::rename_locked(&proposed,&retained)?;}
                verify(&mut previous,&r.old_id,&r.old)?;
                verify(&mut proposed,&r.stage_id,&r.new)?;
                verify(&mut source,&r.source_id,&r.new)?;
                ensure!(!present(&archive)?&&!present(&stage)?,"Direct Local recovery contender appeared");
                self.w.verify()?;
                ensure!(tx.execute("UPDATE main.meta SET key=?1 WHERE key=?2 AND value=?3",
                    params![format!("direct_local_rollback_v1_{id}"),PENDING,raw])?==1,"Direct Local recovery marker changed");
                owner_lease.verify(&self.owner)?;
                tx.commit()?;
                owner_lease.verify(&self.owner)?;
                Ok("ROLLED_BACK")
            }
            RecoveryLayout::Ambiguous => anyhow::bail!("Direct Local recovery ambiguous or occupied; preserve all versions for manual resolution"),
        }
    }
}

pub(super) fn settle(
    tx: Transaction<'_>,
    new_peer: &File,
    receipt: &str,
    original: &str,
    stamp: &str,
    owner_lease: &LocalUpdateOwnerLease,
    expected_owner: &[u8],
) -> Result<()> {
    owner_lease.verify(expected_owner)?;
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
    owner_lease.verify(expected_owner)?;
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
mod schema_tests{
    use super::*;
    #[test]
    fn recovery_layout_preserves_all_sixteen_presence_cases() {
        // Exhaustive presence census: previously accepted tuple patterns and
        // their two rollback move decisions must remain exactly unchanged.
        for bits in 0..16 {
            let slots = (bits & 8 != 0, bits & 4 != 0, bits & 2 != 0, bits & 1 != 0);
            let layout = recovery_layout(slots.0, slots.1, slots.2, slots.3);
            match slots {
                (true, true, false, false) => assert_eq!(layout, RecoveryLayout::Published),
                (false, true, true, false) | (true, false, true, false) | (true, false, false, true) => {
                    assert!(matches!(layout, RecoveryLayout::BetweenMoves | RecoveryLayout::BeforeFirstMove | RecoveryLayout::RolledBackFiles));
                    assert_eq!(layout == RecoveryLayout::BetweenMoves, slots.1);
                    assert_eq!(layout != RecoveryLayout::RolledBackFiles, slots.2);
                }
                _ => assert_eq!(layout, RecoveryLayout::Ambiguous),
            }
        }
    }
    fn fixture()->Result<Connection>{
        let db=Connection::open_in_memory()?;
        for &(_,ddl) in RECOVERY_TABLES{db.execute_batch(ddl)?;}
        db.execute_batch("CREATE INDEX direct_shard ON direct_files(shard,path)")?;
        qualify_recovery_schema(&db)?;
        Ok(db)
    }
    #[test]
    fn local_recovery_readonly_other_gates_preserve_incompatible_state()->Result<()>{
        for (marker,expected) in [
            (None,None),
            (Some("direct_recycle_required_v1"),Some("Direct recycle state")),
            (Some("direct_webdav_move_required_v1"),Some("Direct WebDAV MOVE outcome unresolved")),
            (Some("direct_s3_publication_required_v1"),Some("Direct S3 publication outcome unresolved")),
        ] {
            let db=fixture()?;
            db.execute("INSERT INTO main.meta VALUES('direct_local_update_pending_v1','synthetic-receipt')",[])?;
            db.execute("INSERT INTO main.meta VALUES('direct_reverse_required_v1','local-updates-v1')",[])?;
            if let Some(m)=marker{db.execute("INSERT INTO main.meta VALUES(?1,'synthetic-held')",[m])?;}
            let rows=||->Result<Vec<(String,String)>>{
                let mut q=db.prepare("SELECT key,value FROM main.meta ORDER BY key")?;
                let values=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(values)
            };
            let before=rows()?;
            let schema:i64=db.query_row("PRAGMA main.schema_version",[],|r|r.get(0))?;
            db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;")?;
            qualify_recovery_schema(&db)?;
            direct_mode_gate(&db,DirectMode::LocalRecovery)?;
            let result=direct_local_recovery_other_gates(&db);
            match expected{
                Some(message)=>assert!(result.unwrap_err().to_string().contains(message)),
                None=>result?,
            }
            assert_eq!(rows()?,before);
            assert_eq!(db.query_row("PRAGMA main.schema_version",[],|r|r.get::<_,i64>(0))?,schema);
        }
        Ok(())
    }
    #[test]
    fn local_recovery_readonly_binding_refuses_missing_or_changed_fingerprints()->Result<()>{
        let db=fixture()?;
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::CloudSync,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:[("root".into(),"synthetic-peer".into())].into_iter().collect(),credentials:Default::default()};
        let fp=config.fingerprint()?;
        let dest=config.destination_fingerprint()?;
        let schema:i64=db.query_row("PRAGMA main.schema_version",[],|r|r.get(0))?;
        for (stored,bound,ok) in [
            (None,None,false),
            (Some(fp.as_str()),None,false),
            (None,Some(dest.as_str()),false),
            (Some("different"),Some(dest.as_str()),false),
            (Some(fp.as_str()),Some("different"),false),
            (Some(fp.as_str()),Some(dest.as_str()),true),
        ] {
            db.execute("DELETE FROM main.meta WHERE key IN ('direct_storage','direct_destination')",[])?;
            if let Some(v)=stored{db.execute("INSERT INTO main.meta VALUES('direct_storage',?1)",[v])?;}
            if let Some(v)=bound{db.execute("INSERT INTO main.meta VALUES('direct_destination',?1)",[v])?;}
            let rows=||->Result<Vec<(String,String)>> {
                let mut q=db.prepare("SELECT key,value FROM main.meta ORDER BY key")?;
                let values=q.query_map([],|r|Ok((r.get(0)?,r.get(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(values)
            };
            let before=rows()?;
            db.execute_batch("PRAGMA query_only=ON;")?;
            assert_eq!(qualify_recovery_binding(&db,&config).is_ok(),ok);
            assert_eq!(rows()?,before);
            assert_eq!(db.query_row("PRAGMA main.schema_version",[],|r|r.get::<_,i64>(0))?,schema);
            db.execute_batch("PRAGMA query_only=OFF;")?;
        }
        Ok(())
    }
    #[test]
    fn local_recovery_schema_refuses_concatenated_type_and_column_contract_drift()->Result<()>{
        let db=Connection::open_in_memory()?;
        for &(name,ddl) in RECOVERY_TABLES{
            if name=="meta"{
                // Valid SQLite but a different declared type and NULL policy;
                // the previous whitespace-erasing comparison conflated them.
                db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXTNOT NULL)")?;
            }else{db.execute_batch(ddl)?;}
        }
        db.execute_batch("CREATE INDEX direct_shard ON direct_files(shard,path)")?;
        assert_ne!(normalized_ddl("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXTNOT NULL)"),normalized_ddl(RECOVERY_TABLES[0].1));
        assert!(qualify_columns(&db,"meta").unwrap_err().to_string().contains("column schema"));
        assert!(qualify_recovery_schema(&db).unwrap_err().to_string().contains("table schema"));
        let db=Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE direct_dirty(shard INTEGER PRIMARY KEY DEFAULT 0)")?;
        assert!(qualify_columns(&db,"direct_dirty").unwrap_err().to_string().contains("column schema"));
        Ok(())
    }
    #[test]
    fn local_recovery_schema_rejects_temp_shadow_extra_index_and_incoming_fk()->Result<()>{
        let db=fixture()?;
        db.execute_batch("CREATE TEMP TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL)")?;
        assert!(qualify_recovery_schema(&db).unwrap_err().to_string().contains("temporary schema"));
        let db=fixture()?;
        db.execute_batch("CREATE INDEX unexpected_content ON direct_files(entry)")?;
        assert!(qualify_recovery_schema(&db).unwrap_err().to_string().contains("index"));
        let db=fixture()?;
        db.execute_batch("CREATE TABLE child(path TEXT REFERENCES direct_files(path) ON DELETE CASCADE)")?;
        assert!(qualify_recovery_schema(&db).unwrap_err().to_string().contains("incoming foreign key"));
        Ok(())
    }
}