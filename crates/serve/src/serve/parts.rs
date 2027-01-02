//! Durable multipart journal. Upstream sessions store metadata only. When a
//! provider lacks multipart support each immutable part is charged before write.
use super::{backend::Backend, stream::{Pipe, Publication}};
use anyhow::{ensure, Context, Result};
use base64::Engine;
use futures_util::StreamExt;
use protocol_digest::{Digest, Md5};
use rusqlite::{params, Connection, OptionalExtension};
use s3s::dto::StreamingBlob;
use std::{
    collections::BTreeMap,
    fs::File,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};
use tokio::sync::RwLock;
pub const MAX_PART: u64 = 5 << 30;
pub struct Journal {
    root: PathBuf,
    conn: Mutex<Connection>,
    _lock: File,
    gates: Vec<RwLock<()>>,
    used: AtomicU64,
    quota: u64,
    pub memory: u32,
}
#[derive(Clone)]
pub struct Session {
    pub id: String,
    pub key: String,
    pub created: u64,
    pub remote: Option<String>,
    scheme: PartScheme,
}
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
enum PartScheme { Blake3, LegacyMd5, Upstream }
impl PartScheme {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "blake3-v1"=>Ok(Self::Blake3),"legacy-md5-v1"=>Ok(Self::LegacyMd5),
            "upstream-opaque-v1"=>Ok(Self::Upstream),_=>anyhow::bail!("unknown multipart checksum scheme; retain"),
        }
    }
    fn wire(self)-> &'static str { match self {Self::Blake3=>"blake3-v1",Self::LegacyMd5=>"legacy-md5-v1",Self::Upstream=>"upstream-opaque-v1"} }
    fn local_hash(self)->Result<PartHash>{
        match self {Self::Blake3=>Ok(PartHash::B3(blake3::Hasher::new())),Self::LegacyMd5=>Ok(PartHash::Md5(Md5::new())),Self::Upstream=>anyhow::bail!("upstream has no local checksum")}
    }
}
enum PartHash { B3(blake3::Hasher), Md5(Md5) }
impl PartHash {
    fn update(&mut self,b:&[u8]) {match self {Self::B3(h)=>{h.update(b);},Self::Md5(h)=>h.update(b)}}
    fn finish(self)->Vec<u8>{match self {Self::B3(h)=>h.finalize().as_bytes().to_vec(),Self::Md5(h)=>h.finalize().to_vec()}}
}
fn read_scheme(row:&rusqlite::Row<'_>,column:usize)->rusqlite::Result<PartScheme>{
    let value:String=row.get(column)?;
    PartScheme::parse(&value).map_err(|_|rusqlite::Error::InvalidQuery)
}
pub struct Part {
    pub tag: String,
    pub len: u64,
    file: Option<String>,
}
fn now() -> u64 {
    cloudsync_engine::storage::now()
}
// Inspect the specific journal entries without following a symlink/reparse
// leaf. Missing is distinct from an unqualified metadata error.
fn journal_metadata(path: &Path, directory: bool) -> Result<Option<std::fs::Metadata>> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        !m.file_type().is_symlink() && if directory { m.is_dir() } else { m.is_file() },
        "unsafe multipart journal entry"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(m.file_attributes() & 0x400 == 0, "unsafe multipart journal reparse entry");
    }
    Ok(Some(m))
}

// A missing/empty database is fresh only without an earlier lock or local
// recovery artifacts. A previous lock can represent remote-only pending
// sessions even when no staged part exists. A first-start crash just after
// creating the lock can also produce this ambiguity; preserve it for review.
fn journal_history_present(root: &Path) -> Result<bool> {
    for entry in std::fs::read_dir(root)? {
        let entry = entry?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("serve-part-")
            || matches!(name.as_ref(), "uploads.db-wal" | "uploads.db-shm" | "uploads.db-journal")
            || name.starts_with("corrupt-quarantine-")
            || name.starts_with(".salvage-")
        {
            // The name is enough to HOLD; never open/follow this entry.
            return Ok(true);
        }
    }
    Ok(false)
}

impl Journal {
    pub fn open(root: PathBuf, memory: u32, quota: u64) -> Result<Self> {
        std::fs::create_dir_all(&root)?;
        ensure!(journal_metadata(&root, true)?.is_some(), "multipart journal directory unavailable");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))?;
        }
        let lock_path = root.join("serve.lock");
        let previous_lock = journal_metadata(&lock_path, false)?.is_some();
        let lock = File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&lock_path)?;
        fs2::FileExt::try_lock_exclusive(&lock)
            .context("another serve instance owns the multipart journal")?;
        let db_path = root.join("uploads.db");
        let has_history = previous_lock || journal_history_present(&root)?;
        let db_meta = journal_metadata(&db_path, false)?;
        let empty_or_missing = db_meta.as_ref().is_none_or(|m| m.len() == 0);
        ensure!(
            !empty_or_missing || !has_history,
            "multipart journal recovery requires preserving pending uploads"
        );
        let recovered = cloudsync_base::db_recovery::open_or_recover_sqlite(
            &db_path,
            &root,
            "serve-uploads",
            true,
            // Lost multipart metadata does not prove the staged bytes or
            // remote sessions are orphaned. The ordinary startup reconciliation
            // is safe only when the original journal has been retained.
            || cloudsync_base::db_recovery::RebuildSafety::HoldFailClosed(
                "multipart journal recovery requires preserving pending uploads",
            ),
        )?;
        ensure!(
            !recovered.rebuilt_from_scratch
                && recovered.recovery_action != Some("row-salvage"),
            "multipart journal recovery requires preserving pending uploads"
        );
        let mut db = recovered.conn;
        // Missing journal tables cannot prove old staged or remote-only
        // work is absent. Hold before bootstrap/reconciliation.
        if has_history || !empty_or_missing {
            let journal_tables: i64 = db.query_row(
                "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name IN ('pending','uploads','parts')",
                [], |r| r.get(0),
            )?;
            ensure!(journal_tables == 3, "multipart journal recovery requires preserving pending uploads");
        }
        db.execute_batch("PRAGMA foreign_keys=ON;
 CREATE TABLE IF NOT EXISTS pending(key TEXT,remote TEXT,PRIMARY KEY(key,remote));
 CREATE TABLE IF NOT EXISTS uploads(id TEXT PRIMARY KEY,key TEXT NOT NULL,created INTEGER NOT NULL,touched INTEGER NOT NULL,remote TEXT,digest_scheme TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS parts(id TEXT REFERENCES uploads(id) ON DELETE CASCADE,n INTEGER,tag TEXT,len INTEGER,file TEXT,PRIMARY KEY(id,n));
 CREATE UNIQUE INDEX IF NOT EXISTS part_file ON parts(file);")?;
        // Explicit migration of exactly the historical five-column upload
        // schema. Never infer an algorithm by digest length or retry another
        // hash on mismatch. New insertions always specify their scheme.
        {
            let columns:Vec<String>={
                let mut q=db.prepare("SELECT name FROM pragma_table_info('uploads') ORDER BY cid")?;
                let rows=q.query_map([],|r|r.get::<_,String>(0))?;
                rows.collect::<rusqlite::Result<_>>()?
            };
            let prior=["id","key","created","touched","remote"];
            if columns.iter().map(String::as_str).eq(prior){
                let tx=db.transaction()?;
                tx.execute_batch("ALTER TABLE uploads ADD COLUMN digest_scheme TEXT;
                    UPDATE uploads SET digest_scheme=CASE WHEN remote IS NULL THEN 'legacy-md5-v1' ELSE 'upstream-opaque-v1' END;")?;
                tx.commit()?;
            }else{
                ensure!(columns.iter().map(String::as_str).eq(prior.into_iter().chain(["digest_scheme"])),
                    "unknown multipart checksum schema; retain");
            }
            let invalid:i64=db.query_row("SELECT count(*) FROM uploads u WHERE
                digest_scheme IS NULL OR
                (remote IS NULL AND digest_scheme NOT IN ('legacy-md5-v1','blake3-v1')) OR
                (remote IS NOT NULL AND digest_scheme<>'upstream-opaque-v1')",[],|r|r.get(0))?;
            ensure!(invalid==0,"unknown multipart checksum scheme; retain");
        }
        // Receipts can outlive a missing or truncated staging file. Reconcile
        // the journal before advertising resumable parts. Quota reservations
        // and releases must use the same length, including after a crash.
        let mut used = 0u64;
        let tx = db.transaction()?;
        tx.execute_batch("CREATE TEMP TABLE present(file TEXT PRIMARY KEY) WITHOUT ROWID")?;
        {
            let mut expected = tx.prepare("SELECT len FROM parts WHERE file=?")?;
            let mut present = tx.prepare("INSERT INTO present VALUES(?)")?;
            for entry in std::fs::read_dir(&root)? {
                let entry = entry?;
                let name = entry.file_name();
                if !name.to_string_lossy().starts_with("serve-part-") {
                    continue;
                }
                let name = name.to_str().context("invalid staged multipart name")?;
                let path = entry.path();
                let meta = journal_metadata(&path, false)?
                    .context("staged multipart file disappeared")?;
                let length = meta.len();
                let saved = expected.query_row([name], |row| row.get::<_, u64>(0)).optional()?;
                if saved == Some(length) {
                    present.execute([name])?;
                    used = used.checked_add(length).context("staging size overflow")?;
                } else {
                    std::fs::remove_file(entry.path())?;
                }
            }
        }
        tx.execute_batch("DELETE FROM parts WHERE file IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM present WHERE present.file=parts.file);
            DROP TABLE present;")?;
        tx.commit()?;
        Ok(Self {
            root,
            conn: Mutex::new(db),
            _lock: lock,
            gates: (0..256).map(|_| RwLock::new(())).collect(),
            used: AtomicU64::new(used),
            quota,
            memory,
        })
    }
    // Ordinary PUTs have no client upload ID. Reap their upstream sessions
    // after a crash, before accepting any new requests.
    pub fn pending(&self, key: &str, id: &str, add: bool) -> Result<()> {
        let sql = if add {
            "INSERT INTO pending VALUES(?,?)"
        } else {
            "DELETE FROM pending WHERE key=? AND remote=?"
        };
        self.conn.lock().unwrap_or_else(|e| e.into_inner()).execute(sql, params![key, id])?;
        Ok(())
    }
    pub fn unfinished(&self) -> Result<Vec<(String, String)>> {
        let c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut q = c.prepare("SELECT key,remote FROM pending")?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    pub fn gate(&self, id: &str) -> &RwLock<()> {
        &self.gates[blake3::hash(id.as_bytes()).as_bytes()[0] as usize]
    }
    pub fn sessions(&self, expired: bool) -> Result<Vec<Session>> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut q = conn.prepare(
            "SELECT id,key,created,remote,digest_scheme FROM uploads WHERE touched<=? ORDER BY key,id",
        )?;
        let rows = q.query_map(
            [if expired {
                now().saturating_sub(86400)
            } else {
                now()
            }],
            |r| {
                Ok(Session {
                    id: r.get(0)?,
                    key: r.get(1)?,
                    created: r.get(2)?,
                    remote: r.get(3)?,
                    scheme: read_scheme(r,4)?,
                })
            },
        )?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub fn get(&self, id: &str, key: &str) -> Result<Session> {
        let c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (u, touched) = c.query_row(
            "SELECT created,remote,touched,digest_scheme FROM uploads WHERE id=? AND key=?",
            params![id, key],
            |r| {
                Ok((Session {
                    id: id.into(),
                    key: key.into(),
                    created: r.get(0)?,
                    remote: r.get(1)?,
                    scheme: read_scheme(r,3)?,
                }, r.get::<_,u64>(2)?))
            },
        )?;
        // Timestamps have second precision. Multiple requests within a
        // second do not need duplicate SQLite writer transactions.
        let t = now();
        if t != touched {
            c.execute("UPDATE uploads SET touched=? WHERE id=?", params![t, id])?;
        }
        Ok(u)
    }
    pub fn parts(&self, id: &str) -> Result<BTreeMap<i32, Part>> {
        let c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let mut q = c.prepare("SELECT n,tag,len,file FROM parts WHERE id=? ORDER BY n")?;
        let rows = q.query_map([id], |r| {
            Ok((
                r.get(0)?,
                Part {
                    tag: r.get(1)?,
                    len: r.get(2)?,
                    file: r.get(3)?,
                },
            ))
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
    fn discard(&self, file: &str, len: u64) {
        if file.starts_with("serve-part-")
            && !file.contains(['/', '\\'])
        {
            match std::fs::remove_file(self.root.join(file)) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return,
            }
            self.used.fetch_sub(len, Ordering::AcqRel);
        }
    }
    fn record(&self, id: &str, n: i32, tag: &str, len: u64, file: Option<&str>) -> Result<()> {
        ensure!(
            (1..=10000).contains(&n)
                && len <= MAX_PART
                && !tag.is_empty()
                && tag.len() <= 256
                && !tag.chars().any(char::is_control),
            "invalid part"
        );
        let mut c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = c.transaction()?;
        let old = tx
            .query_row(
                "SELECT file,len FROM parts WHERE id=? AND n=? AND file IS NOT NULL",
                params![id, n],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?)),
            )
            .optional()?;
        tx.execute(
            "INSERT OR REPLACE INTO parts VALUES(?,?,?,?,?)",
            params![id, n, tag, len, file],
        )?;
        // A long part transfer may finish well after the initial touch.
        tx.execute("UPDATE uploads SET touched=?1 WHERE id=?2 AND touched<>?1", params![now(), id])?;
        tx.commit()?;
        drop(c);
        if let Some((path, size)) = old {
            self.discard(&path, size)
        }
        Ok(())
    }
    pub fn remove(&self, id: &str) -> Result<()> {
        let parts = self.parts(id)?;
        self.conn
            .lock()
            .unwrap()
            .execute("DELETE FROM uploads WHERE id=?", [id])?;
        for part in parts.into_values() {
            if let Some(file) = part.file {
                self.discard(&file, part.len)
            }
        }
        Ok(())
    }
    pub fn receipt(&self, u: &Session, n: i32, tag: &str, len: u64) -> Result<()> {
        ensure!(u.remote.is_some(), "direct upload unavailable");
        self.record(&u.id, n, tag, len, None)
    }
    pub async fn local(
        &self,
        id: &str,
        n: i32,
        body: Option<StreamingBlob>,
        expected: Option<u64>,
        md5: Option<&str>,
    ) -> Result<String> {
        ensure!(expected.is_none_or(|n| n <= MAX_PART), "part too large");
        let mut reservation = Reservation(self, 0);
        let (file, path) = tempfile::Builder::new()
            .prefix("serve-part-")
            .tempfile_in(&self.root)?
            .into_parts();
        let mut file = cloudsync_transfer_io::file::StageWriter::new(file)?;
        let scheme={
            let c=self.conn.lock().unwrap_or_else(|e| e.into_inner());
            c.query_row("SELECT digest_scheme FROM uploads WHERE id=? AND remote IS NULL",[id],|r|read_scheme(r,0))?
        };
        let mut hash=scheme.local_hash()?;
        // Explicit Content-MD5 is checked separately only for new B3 sessions.
        let mut request_md5=(md5.is_some()&&scheme==PartScheme::Blake3).then(Md5::new);
        if let Some(mut stream) = body {
            while let Some(data) = stream.next().await {
                let b = data.map_err(|_| anyhow::anyhow!("incomplete part"))?;
                let size = b.len() as u64;
                ensure!(
                    reservation
                        .1
                        .checked_add(size)
                        .is_some_and(|v| v <= MAX_PART && expected.is_none_or(|n| v <= n)),
                    "part too large"
                );
                self.used
                    .try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                        old.checked_add(size).filter(|v| *v <= self.quota)
                    })
                    .map_err(|_| anyhow::anyhow!("multipart staging quota exhausted"))?;
                reservation.1 += size;
                hash.update(&b);
                if let Some(h)=request_md5.as_mut(){h.update(&b);}
                file.write_all(&b).await?;
            }
        }
        let digest=hash.finish();
        let explicit=request_md5.map(|h|h.finalize());
        ensure!(
            expected.is_none_or(|n| n == reservation.1)
                && md5.is_none_or(|m| {
                    let bytes=explicit.as_ref().map(|h|h.as_slice()).unwrap_or(digest.as_slice());
                    m==base64::engine::general_purpose::STANDARD.encode(bytes)
                }),
            "invalid upload"
        );
        file.finish()?;
        let tag = ::hex::encode(digest);
        let name = path.file_name().context("part staging path missing file name")?.to_string_lossy().into_owned();
        let persisted = path.keep()?;
        if let Err(e) = self.record(id, n, &tag, reservation.1, Some(&name)) {
            let _ = std::fs::remove_file(persisted);
            return Err(e);
        }
        reservation.1 = 0;
        Ok(tag)
    }
}
struct Reservation<'a>(&'a Journal, u64);
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.0.used.fetch_sub(self.1, Ordering::AcqRel);
    }
}
impl Backend {
    async fn check_strict_transformed_multipart(&self,p:&str)->Result<()> {
        if self.3.preprocess.active(){
            let pp=self.3.preprocess.clone();let p=p.to_owned();
            ensure!(self.call(move|s|pp.raw_upload_route(s,&p)).await?,
                "transformed multipart has no qualified no-copy route; preserve existing sessions");
        }
        Ok(())
    }
    pub async fn begin(&self, key: &str) -> Result<String> {
        let p = self.path(key)?;
        self.check_strict_transformed_multipart(&p).await?;
        ensure!(!key.is_empty(), "empty key");
        let journal = &self.3.parts;
        let id = uuid::Uuid::new_v4().to_string();
        // The storage itself can only assemble a file that it keeps under this
        // name and unchanged. Any other one is staged here and then stored.
        let (pp, path) = (self.3.preprocess.clone(), p.clone());
        let remote = match &self.3.native {
            Some(native) if self.call(move |s| pp.raw_upload_route(s, &path)).await? => Some(native.begin(&p).await?),
            _ => None,
        };
        let result = journal.conn.lock().unwrap_or_else(|e| e.into_inner()).execute(
            "INSERT INTO uploads(id,key,created,touched,remote,digest_scheme) SELECT ?,?,?,?,?,? WHERE (SELECT COUNT(*) FROM uploads)<1024",
            params![id, key, now(), now(), remote, if remote.is_some(){PartScheme::Upstream.wire()}else{PartScheme::Blake3.wire()}],
        );
        if !matches!(result, Ok(1)) {
            if let (Some(native), Some(up)) = (&self.3.native, &remote) {
                let _ = native.abort(&p, up).await;
            }
            anyhow::bail!("cannot register upload")
        }
        Ok(id)
    }
    pub async fn abort(&self, u: &Session) -> Result<()> {
        if let Some(id) = &u.remote {
            self.3
                .native
                .as_ref()
                .context("missing upstream")?
                .abort(&self.path(&u.key)?, id)
                .await?;
        }
        self.3.parts.remove(&u.id)
    }
    pub async fn sweep(&self) {
        let j = &self.3.parts;
        if let Ok(sessions) = j.sessions(true) {
            for u in sessions {
                let Ok(_guard) = j.gate(&u.id).try_write() else {
                    continue;
                };
                let expired = j
                    .conn
                    .lock()
                    .unwrap()
                    .query_row(
                        "SELECT touched<=? FROM uploads WHERE id=?",
                        params![now().saturating_sub(86400), u.id],
                        |r| r.get::<_, bool>(0),
                    )
                    .unwrap_or(false);
                if expired {
                    let _ = self.abort(&u).await;
                }
            }
        }
    }
    pub async fn part(
        &self,
        u: &Session,
        n: i32,
        body: Option<StreamingBlob>,
        len: Option<u64>,
        md5: Option<&str>,
    ) -> Result<String> {
        self.check_strict_transformed_multipart(&self.path(&u.key)?).await?;
        ensure!(
            (1..=10000).contains(&n) && len.is_none_or(|n| n <= MAX_PART),
            "invalid part"
        );
        if let Some(id) = &u.remote {
            ensure!(len.is_some(), "native upstream requires Content-Length");
            let stream = body.unwrap_or_else(|| StreamingBlob::from_bytes(bytes::Bytes::new()));
            let body = reqwest013::Body::wrap_stream(stream);
            let tag = self
                .3
                .native
                .as_ref()
                .context("missing upstream")?
                .part(&self.path(&u.key)?, id, n, len, md5, body)
                .await?;
            self.3
                .parts
                .receipt(u, n, &tag, len.context("missing length")?)?;
            return Ok(tag);
        }
        self.3.parts.local(&u.id, n, body, len, md5).await
    }
    pub async fn assemble(
        &self,
        u: &Session,
        selected: &[(i32, String)],
        rule: Publication,
    ) -> Result<(String, cloudsync_store::remote_store::Stat)> {
        let j = &self.3.parts;
        let parts = j.parts(&u.id)?;
        let p = self.path(&u.key)?;
        self.check_strict_transformed_multipart(&p).await?;
        let mut total = 0u64;
        ensure!(
            !selected.is_empty() && selected.len() <= 10000,
            "invalid parts"
        );
        let mut prev = 0;
        for (i, (n, tag)) in selected.iter().enumerate() {
            let part = parts.get(n).context("missing part")?;
            ensure!(
                *n > prev && part.tag == *tag && (i + 1 == selected.len() || part.len >= 5 << 20),
                "invalid part"
            );
            prev = *n;
            total = total
                .checked_add(part.len)
                .context("upload size overflow")?;
        }
        let tag = if let Some(id) = &u.remote {
            ensure!(
                !self.3.preprocess.is_transformed_path(&p),
                "native upstream multipart upload is disabled for preprocessed paths; use proxied/staged upload"
            );
            let native = self.3.native.as_ref().context("missing upstream")?;
            let new = rule.new_only();
            self.remote_commit(p.clone(), rule, native.complete(&p, id, selected, new))
                .await?
        } else {
            let mut pipe = Pipe::start(self.clone(), p, Some(total), rule);
            let mut combined = u.scheme.local_hash()?;
            for (n, _) in selected {
                let part = &parts[n];
                let name = part.file.as_deref().context("missing file")?;
                ensure!(
                    Path::new(name).components().count() == 1 && name.starts_with("serve-part-"),
                    "invalid part path"
                );
                let file = cloudsync_transfer_io::file::Reader::new(&File::open(j.root.join(name))?,0)?;
                let mut hash = u.scheme.local_hash()?;
                let mut length = 0;
                loop {
                    let buf = file.read_at(length,128*1024).await?;
                    let n = buf.len();
                    if n == 0 {
                        break;
                    }
                    ensure!(n as u64 <= part.len - length, "damaged part");
                    hash.update(&buf[..n]);
                    length += n as u64;
                    pipe.push(&buf[..n]).await?;
                }
                let digest = hash.finish();
                ensure!(
                    length == part.len && ::hex::encode(&digest) == part.tag,
                    "damaged part"
                );
                combined.update(&digest);
            }
            let (rev, _) = pipe.finish(None).await?;
            (format!("{}-{}", ::hex::encode(combined.finish()), selected.len()), rev)
        };
        j.remove(&u.id)?;
        Ok(tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_multipart_db_preserves_staged_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let staged = dir.path().join("serve-part-generated");
        std::fs::write(&staged, b"staged bytes")?;
        assert!(Journal::open(dir.path().to_path_buf(), 8, 12).is_err());
        assert_eq!(std::fs::read(&staged)?, b"staged bytes");
        assert!(!dir.path().join("uploads.db").exists());
        Ok(())
    }

    #[test]
    fn missing_multipart_db_with_prior_lock_holds_unknown_remote_work() -> Result<()> {
        let dir = tempfile::tempdir()?;
        File::create(dir.path().join("serve.lock"))?;
        assert!(Journal::open(dir.path().to_path_buf(), 8, 12).is_err());
        assert!(!dir.path().join("uploads.db").exists());
        Ok(())
    }

    #[test]
    fn corrupt_multipart_db_preserves_primary_and_staged_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = dir.path().join("uploads.db");
        let staged = dir.path().join("serve-part-generated");
        std::fs::write(&db, b"not a sqlite database")?;
        std::fs::write(&staged, b"staged bytes")?;
        assert!(Journal::open(dir.path().to_path_buf(), 8, 12).is_err());
        assert_eq!(std::fs::read(&db)?, b"not a sqlite database");
        assert_eq!(std::fs::read(&staged)?, b"staged bytes");
        Ok(())
    }

    #[test]
    fn incomplete_multipart_schema_preserves_staged_bytes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Connection::open(dir.path().join("uploads.db"))?;
        db.execute_batch("CREATE TABLE unrelated(dummy INTEGER)")?;
        drop(db);
        let staged = dir.path().join("serve-part-generated");
        std::fs::write(&staged, b"staged bytes")?;
        assert!(Journal::open(dir.path().to_path_buf(), 8, 12).is_err());
        assert_eq!(std::fs::read(&staged)?, b"staged bytes");
        Ok(())
    }

    #[test]
    fn existing_incomplete_schema_without_prior_history_holds() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("uploads.db");
        let db = Connection::open(&path)?;
        db.execute_batch("CREATE TABLE unrelated(dummy INTEGER)")?;
        drop(db);
        assert!(!dir.path().join("serve.lock").exists());
        assert!(Journal::open(dir.path().to_path_buf(), 8, 12).is_err());
        let db = Connection::open(path)?;
        let parts_count: i64 = db.query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name='parts'", [], |r| r.get(0),
        )?;
        assert_eq!(parts_count, 0);
        Ok(())
    }

    #[test]
    fn fresh_multipart_journal_then_normal_reopen() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().to_path_buf();
        drop(Journal::open(root.clone(), 8, 12)?);
        drop(Journal::open(root, 8, 12)?);
        Ok(())
    }

    #[tokio::test]
    async fn multipart_hash_scheme_migration_and_content_md5_gate() -> Result<()> {
        let dir=tempfile::tempdir()?;
        let root=dir.path().to_path_buf();
        let db=Connection::open(root.join("uploads.db"))?;
        db.execute_batch("CREATE TABLE pending(key TEXT,remote TEXT,PRIMARY KEY(key,remote));
          CREATE TABLE uploads(id TEXT PRIMARY KEY,key TEXT NOT NULL,created INTEGER NOT NULL,touched INTEGER NOT NULL,remote TEXT);
          CREATE TABLE parts(id TEXT REFERENCES uploads(id) ON DELETE CASCADE,n INTEGER,tag TEXT,len INTEGER,file TEXT,PRIMARY KEY(id,n));
          INSERT INTO uploads VALUES('old','target',0,0,NULL),('remote','other',0,0,'provider');
          INSERT INTO parts VALUES('old',1,'900150983cd24fb0d6963f7d28e17f72',3,'serve-part-old');")?;
        drop(db);std::fs::write(root.join("serve-part-old"),b"abc")?;
        let journal=Journal::open(root.clone(),8,64)?;
        assert_eq!(journal.get("old","target")?.scheme,PartScheme::LegacyMd5);
        assert_eq!(journal.get("remote","other")?.scheme,PartScheme::Upstream);
        assert_eq!(std::fs::read(root.join("serve-part-old"))?,b"abc");
        journal.conn.lock().unwrap().execute("INSERT INTO uploads VALUES('new','new',0,0,NULL,'blake3-v1')",[])?;
        let body=||StreamingBlob::from_bytes(bytes::Bytes::from_static(b"abc"));
        assert_eq!(journal.local("new",1,Some(body()),Some(3),None).await?,blake3::hash(b"abc").to_hex().to_string());
        assert_eq!(journal.local("new",2,Some(body()),Some(3),Some("kAFQmDzST7DWlj99KOF/cg==")).await?,blake3::hash(b"abc").to_hex().to_string());
        assert!(journal.local("new",3,Some(body()),Some(3),Some("1B2M2Y8AsgTpgAmY7PhCfg==")).await.is_err());
        assert!(!journal.parts("new")?.contains_key(&3));
        assert_eq!(journal.local("old",2,Some(body()),Some(3),None).await?,"900150983cd24fb0d6963f7d28e17f72");
        drop(journal);
        let journal=Journal::open(root,8,64)?;
        assert_eq!(journal.get("new","new")?.scheme,PartScheme::Blake3);
        assert_eq!(journal.get("old","target")?.scheme,PartScheme::LegacyMd5);
        Ok(())
    }
    #[tokio::test]
    async fn restart_reconciles_partial_files_and_releases_exact_quota() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().to_path_buf();
        let journal = Journal::open(root.clone(), 8, 12)?;
        journal.conn.lock().unwrap().execute_batch(
            "INSERT INTO uploads VALUES('local','target',0,0,NULL,'blake3-v1'),('native','other',0,0,'upstream','upstream-opaque-v1');",
        )?;
        journal.record("native", 1, "remote", 4, None)?;
        for n in 1..=3 {
            let body = StreamingBlob::from_bytes(bytes::Bytes::from_static(b"data"));
            assert_eq!(journal.local("local", n, Some(body), Some(4), None).await?,blake3::hash(b"data").to_hex().to_string());
        }
        assert_eq!(journal.used.load(Ordering::Acquire), 12);
        let parts = journal.parts("local")?;
        drop(journal);
        std::fs::write(root.join(parts[&1].file.as_ref().unwrap()), b"x")?;
        std::fs::remove_file(root.join(parts[&2].file.as_ref().unwrap()))?;
        let journal = Journal::open(root.clone(), 8, 12)?;
        assert_eq!(journal.parts("local")?.keys().copied().collect::<Vec<_>>(), vec![3]);
        assert_eq!(journal.parts("native")?[&1].tag, "remote");
        assert_eq!(journal.used.load(Ordering::Acquire), 4);
        let body = StreamingBlob::from_bytes(bytes::Bytes::from_static(b"new data"));
        journal.local("local", 1, Some(body), Some(8), None).await?;
        assert_eq!(journal.used.load(Ordering::Acquire), 12);
        std::fs::remove_file(root.join(parts[&3].file.as_ref().unwrap()))?;
        journal.remove("local")?;
        assert_eq!(journal.used.load(Ordering::Acquire), 0);
        Ok(())
    }
}
