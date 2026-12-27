//! SQLite-backed client observations, journal state and reconciliation plans.
use crate::{catalog,index::{Index,ClientState},model::*,observer::Scan,reconcile::Side};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,functions::FunctionFlags};
use std::collections::{BTreeMap,BTreeSet};

pub const PAGE:usize=512;

pub fn register(db:&Connection)->Result<()>{
    db.create_scalar_function("cloudsync_fold",1,FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC,|ctx|{
        Ok(ctx.get::<String>(0)?.to_lowercase())
    })?;
    register_rules(db,&crate::exclusions::Rules::default())
}
fn register_rules(db:&Connection,rules:&crate::exclusions::Rules)->Result<()>{
    let excluded=rules.clone();
    db.create_scalar_function("cloudsync_excluded",1,FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC,move|ctx|{
        Ok(excluded.excludes(&ctx.get::<String>(0)?))
    })?;
    let overlap=rules.clone();
    db.create_scalar_function("cloudsync_overlap",1,FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC,move|ctx|{
        Ok(overlap.intersects(&ctx.get::<String>(0)?))
    })?;
    Ok(())
}
/// Requeue retained common and remote states whenever the client's scope changes.
pub fn configure_rules(db:&Index,rules:&crate::exclusions::Rules)->Result<bool>{
    register_rules(&db.db,rules)?;
    let next=serde_json::to_string(rules)?;
    let old:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='client_exclusions'",[],|r|r.get(0)).optional()?;
    if old.as_deref()!=Some(next.as_str()){
        let t=db.db.unchecked_transaction()?;
        t.execute("INSERT INTO meta VALUES('client_exclusions',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[next])?;
        if old.is_some()||!rules.is_empty(){
            t.execute("INSERT OR IGNORE INTO client_pending SELECT path FROM client_entries",[])?;
            t.execute("INSERT OR REPLACE INTO meta VALUES('client_exclusions_rescan','1')",[])?;
        }
        t.commit()?;
    }
    Ok(db.db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='client_exclusions_rescan')",[],|r|r.get(0))?)
}
pub fn finish_rules_scan(db:&Index)->Result<()>{
    db.db.execute("DELETE FROM meta WHERE key='client_exclusions_rescan'",[])?;Ok(())
}
pub fn init(db:&Connection)->Result<()>{
    db.execute_batch("
        CREATE TABLE IF NOT EXISTS client_totals(id INTEGER PRIMARY KEY CHECK(id=1),files INTEGER NOT NULL,bytes INTEGER NOT NULL);
        INSERT OR IGNORE INTO client_totals VALUES(1,0,0);
        CREATE TRIGGER IF NOT EXISTS client_total_insert AFTER INSERT ON client_entries WHEN new.scope=0 AND json_extract(new.entry,'$.kind')='file' BEGIN
            UPDATE client_totals SET files=files+1,bytes=bytes+CAST(json_extract(new.entry,'$.size') AS INTEGER) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS client_total_delete AFTER DELETE ON client_entries WHEN old.scope=0 AND json_extract(old.entry,'$.kind')='file' BEGIN
            UPDATE client_totals SET files=files-1,bytes=bytes-CAST(json_extract(old.entry,'$.size') AS INTEGER) WHERE id=1;
        END;
        CREATE TRIGGER IF NOT EXISTS client_total_update AFTER UPDATE ON client_entries WHEN old.scope=0 AND new.scope=0 BEGIN
            UPDATE client_totals SET files=files+(json_extract(new.entry,'$.kind')='file')-(json_extract(old.entry,'$.kind')='file'),
                bytes=bytes+CAST(json_extract(new.entry,'$.size') AS INTEGER)-CAST(json_extract(old.entry,'$.size') AS INTEGER) WHERE id=1;
        END;
        CREATE TABLE IF NOT EXISTS client_pending(path TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS client_cache_requests(path TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS client_cloud_remark(path TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS client_move_origins(path TEXT PRIMARY KEY,file_key TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS client_file_key ON client_entries(scope,json_extract(entry,'$.file_key'));
        CREATE INDEX IF NOT EXISTS client_object_id ON client_entries(scope,json_extract(entry,'$.object_id'));
        CREATE UNIQUE INDEX IF NOT EXISTS client_folded_path ON client_entries(scope,cloudsync_fold(path));
        DROP TRIGGER IF EXISTS client_pending_insert;
        DROP TRIGGER IF EXISTS client_pending_update;
        DROP TRIGGER IF EXISTS client_pending_delete;
        CREATE TRIGGER client_pending_insert AFTER INSERT ON client_entries BEGIN
            INSERT INTO client_pending VALUES(new.path) ON CONFLICT(path) DO NOTHING;
        END;
        CREATE TRIGGER client_pending_update AFTER UPDATE ON client_entries WHEN old.entry<>new.entry OR old.path<>new.path BEGIN
            INSERT INTO client_pending VALUES(old.path) ON CONFLICT(path) DO NOTHING;
            INSERT INTO client_pending VALUES(new.path) ON CONFLICT(path) DO NOTHING;
        END;
        CREATE TRIGGER client_pending_delete AFTER DELETE ON client_entries BEGIN
            INSERT INTO client_pending VALUES(old.path) ON CONFLICT(path) DO NOTHING;
        END;
        DROP VIEW IF EXISTS temp.client_comparison;
        CREATE TEMP VIEW client_comparison AS
        WITH parts AS (
          SELECT p.path,
            COALESCE(json_extract(b.entry,'$.kind'),'') AS bk,
            COALESCE(json_extract(l.entry,'$.kind'),'') AS lk,
            COALESCE(json_extract(r.entry,'$.kind'),'') AS rk,
            json_array(COALESCE(json_extract(b.entry,'$.kind'),''),COALESCE(json_extract(b.entry,'$.hash'),''),COALESCE(json_extract(b.entry,'$.size'),0)) AS bs,
            json_array(COALESCE(json_extract(l.entry,'$.kind'),''),COALESCE(json_extract(l.entry,'$.hash'),''),COALESCE(json_extract(l.entry,'$.size'),0)) AS ls,
            json_array(COALESCE(json_extract(r.entry,'$.kind'),''),COALESCE(json_extract(r.entry,'$.hash'),''),COALESCE(json_extract(r.entry,'$.size'),0)) AS rs,
            COALESCE(json_extract(b.entry,'$.revision'),0) AS br,
            COALESCE(json_extract(r.entry,'$.revision'),0) AS rr
          FROM client_pending p
          LEFT JOIN client_entries b ON b.scope=0 AND b.path=p.path
          LEFT JOIN client_entries l ON l.scope=2 AND l.path=p.path
          LEFT JOIN client_entries r ON r.scope=1 AND r.path=p.path
        )
        SELECT path,bk,lk,rk,ls=bs AS lb,rs=bs AS rb,ls=rs AS lr,br,rr FROM parts;
    ")?;
    let initialized:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='client_disk_plan')",[],|r|r.get(0))?;
    if !initialized{
        let t=db.unchecked_transaction()?;
        t.execute("INSERT OR IGNORE INTO client_pending SELECT path FROM client_entries",[])?;
        t.execute("INSERT INTO meta VALUES('client_disk_plan','1')",[])?;
        t.commit()?;
    }
    let totals:bool=db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='client_totals_version')",[],|r|r.get(0))?;
    if !totals{
        let t=db.unchecked_transaction()?;
        t.execute("UPDATE client_totals SET files=(SELECT COUNT(*) FROM client_entries WHERE scope=0 AND json_extract(entry,'$.kind')='file'),bytes=COALESCE((SELECT SUM(CAST(json_extract(entry,'$.size') AS INTEGER)) FROM client_entries WHERE scope=0),0) WHERE id=1",[])?;
        t.execute("INSERT INTO meta VALUES('client_totals_version','1')",[])?;t.commit()?;
    }
    Ok(())
}
pub fn cursor(db:&Index)->Result<(String,u64)>{
    let q=|name:&str|->Result<Option<String>>{Ok(db.db.prepare_cached("SELECT value FROM meta WHERE key=?1")?.query_row([name],|r|r.get(0)).optional()?)};
    let seq=q("remote_seq")?.map(|v|v.parse()).transpose()?.unwrap_or(0);
    Ok((q("remote_epoch")?.unwrap_or_default(),seq))
}
pub fn checkpoint(db:&Index)->Result<Option<String>>{
    let value:Option<String>=db.db.prepare_cached("SELECT value FROM meta WHERE key='remote_checkpoint'")?.query_row([],|r|r.get(0)).optional()?;
    ensure!(value.as_deref().is_none_or(valid_hash),"invalid remote history checkpoint");
    Ok(value)
}
pub(crate) fn set_checkpoint(db:&Connection,value:Option<&str>)->Result<()>{
    if let Some(value)=value{
        ensure!(valid_hash(value),"invalid remote history checkpoint");
        db.execute("INSERT INTO meta VALUES('remote_checkpoint',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[value])?;
    }else{db.execute("DELETE FROM meta WHERE key='remote_checkpoint'",[])?;}
    Ok(())
}
pub fn recovery_scan_pending(db:&Index)->Result<bool>{
    Ok(db.db.query_row("SELECT EXISTS(SELECT 1 FROM meta WHERE key='recovery_scan')",[],|r|r.get(0))?)
}
pub fn finish_recovery_scan(db:&Index)->Result<()>{
    db.db.execute("DELETE FROM meta WHERE key='recovery_scan'",[])?;Ok(())
}
pub fn entry(db:&Connection,scope:i64,p:&str)->Result<Entry>{
    let raw:Option<String>=db.prepare_cached("SELECT entry FROM client_entries WHERE scope=?1 AND path=?2")?.query_row(params![scope,p],|r|r.get(0)).optional()?;
    Ok(raw.map(|s|serde_json::from_str(&s)).transpose()?.unwrap_or_default())
}
pub fn has_pending(db:&Index)->Result<bool>{
    Ok(db.db.query_row("SELECT EXISTS(SELECT 1 FROM client_pending)",[],|r|r.get(0))?)
}
pub fn queue_cache(db:&Index,path:&str)->Result<()>{
    db.db.execute("INSERT OR IGNORE INTO client_cache_requests VALUES(?1)",[path])?;Ok(())
}
pub fn cache_pending(db:&Index)->Result<bool>{
    Ok(db.db.query_row("SELECT EXISTS(SELECT 1 FROM client_cache_requests)",[],|r|r.get(0))?)
}
pub fn cache_page(db:&Index,after:&str)->Result<Vec<String>>{
    let mut q=db.db.prepare_cached("SELECT path FROM client_cache_requests WHERE path>?1 ORDER BY path LIMIT 512")?;
    let rows=q.query_map([after],|r|r.get(0))?;Ok(rows.collect::<rusqlite::Result<_>>()?)
}
pub fn finish_cache(db:&Index,path:&str)->Result<()>{
    db.db.execute("DELETE FROM client_cache_requests WHERE path=?1",[path])?;Ok(())
}
pub fn queue_remark(db:&Index,path:&str)->Result<()>{
    let t=db.db.unchecked_transaction()?;
    t.execute("INSERT OR IGNORE INTO client_cloud_remark VALUES(?1)",[path])?;
    t.execute("INSERT OR IGNORE INTO client_pending VALUES(?1)",[path])?;
    t.commit()?;Ok(())
}
pub fn finish_remark(db:&Index,path:&str)->Result<()>{
    db.db.prepare_cached("DELETE FROM client_cloud_remark WHERE path=?1")?.execute([path])?;Ok(())
}
pub fn protected_count(db:&Index)->Result<u64>{
    Ok(db.db.query_row("SELECT count(*) FROM sync_protected_roots",[],|r|r.get(0))?)
}
pub fn count(db:&Index,scope:i64)->Result<u64>{Ok(db.db.query_row("SELECT COUNT(*) FROM client_entries WHERE scope=?1",[scope],|r|r.get(0))?)}
pub fn summary(db:&Index)->Result<(u64,u64)>{
    let (n,bytes):(u64,u64)=db.db.query_row("SELECT files,bytes FROM client_totals WHERE id=1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    Ok((n,bytes))
}
fn prefix_bounds(root:&str)->(String,String){(format!("{root}/"),format!("{root}0"))}
fn visit_scope(db:&Connection,scope:i64,mut visit:impl FnMut(String,Entry)->Result<()>)->Result<()>{
    let mut q=db.prepare_cached("SELECT path,entry FROM client_entries WHERE scope=?1 ORDER BY path")?;
    let mut rows=q.query([scope])?;
    while let Some(r)=rows.next()?{visit(r.get(0)?,serde_json::from_str(&r.get::<_,String>(1)?)?)?;}Ok(())
}
pub fn for_remote(db:&Index,visit:impl FnMut(String,Entry)->Result<()>)->Result<()>{visit_scope(&db.db,1,visit)}
fn digest_rows(db:&Connection,sql:&str)->Result<BTreeMap<u8,String>>{
    let mut q=db.prepare(sql)?;let mut rows=q.query([])?;let mut groups:BTreeMap<u8,blake3::Hasher>=BTreeMap::new();
    while let Some(r)=rows.next()?{
        let p:String=r.get(0)?;let e:Entry=serde_json::from_str(&r.get::<_,String>(1)?)?;
        let h=groups.entry(prefix(&p)).or_default();h.update(&(p.len() as u64).to_le_bytes());h.update(p.as_bytes());
        let mut e=e.wire();e.modified=0;h.update(&serde_json::to_vec(&e)?);
    }
    Ok(groups.into_iter().map(|(k,v)|(k,v.finalize().to_hex().to_string())).collect())
}
pub fn remote_summaries(db:&Index)->Result<BTreeMap<u8,String>>{
    digest_rows(&db.db,"SELECT path,entry FROM client_entries WHERE scope=1 ORDER BY path")
}
// The new cursor and all snapshot pages become durable together.
pub fn replace_remote(db:&Index,epoch:&str,seq:u64,expected:Option<&BTreeMap<u8,String>>,produce:impl FnOnce(&mut dyn FnMut(String,Entry)->Result<()>)->Result<()>)->Result<()>{
    replace_remote_checked(db,epoch,seq,expected,None,false,produce)
}
pub fn replace_remote_checked(db:&Index,epoch:&str,seq:u64,expected:Option<&BTreeMap<u8,String>>,checkpoint:Option<&str>,recover:bool,produce:impl FnOnce(&mut dyn FnMut(String,Entry)->Result<()>)->Result<()>)->Result<()>{
    let t=db.db.unchecked_transaction()?;
    t.execute_batch("DROP TABLE IF EXISTS temp.remote_stage;CREATE TEMP TABLE remote_stage(path TEXT PRIMARY KEY,folded TEXT UNIQUE NOT NULL,entry TEXT NOT NULL) WITHOUT ROWID;")?;
    {
        let mut put=t.prepare_cached("INSERT INTO remote_stage VALUES(?1,?2,?3)")?;
        produce(&mut |p,e|{
            ensure!(valid_path(&p)&&e.valid()&&e.exists(),"invalid snapshot entry");
            put.execute(params![p,p.to_lowercase(),serde_json::to_string(&e.wire())?])?;Ok(())
        })?;
    }
    if let Some(expected)=expected{ensure!(&digest_rows(&t,"SELECT path,entry FROM remote_stage ORDER BY path")?==expected,"remote snapshot summary mismatch");}
    t.execute_batch("
        DELETE FROM client_entries WHERE scope=1 AND NOT EXISTS(SELECT 1 FROM remote_stage s WHERE s.path=client_entries.path);
        INSERT INTO client_entries(scope,path,entry) SELECT 1,path,entry FROM remote_stage WHERE 1
          ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry WHERE client_entries.entry<>excluded.entry;
        DROP TABLE remote_stage;
    ")?;
    if recover{
        // Preserve both live trees when there is no trustworthy common ancestor.
        t.execute_batch("DELETE FROM client_entries WHERE scope=0;
            DELETE FROM client_operations;DELETE FROM client_move_origins;
            INSERT OR IGNORE INTO client_pending SELECT path FROM client_entries;
            INSERT OR REPLACE INTO meta VALUES('recovery_scan','1');")?;
    }
    set_cursor(&t,epoch,seq)?;set_checkpoint(&t,checkpoint)?;
    crate::range_tree::refresh(&t,crate::range_tree::REMOTE)?;
    t.commit()?;Ok(())
}
fn set_cursor(db:&Connection,epoch:&str,seq:u64)->Result<()>{
    db.execute("INSERT INTO meta VALUES('remote_epoch',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[epoch])?;
    db.execute("INSERT INTO meta VALUES('remote_seq',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[seq.to_string()])?;Ok(())
}
pub fn apply_sketch(db:&Index,epoch:&str,seq:u64,removed:&[String],received:&Entries,expected:&BTreeMap<u8,String>)->Result<()>{
    apply_sketch_checked(db,epoch,seq,removed,received,expected,None)
}
pub fn apply_sketch_checked(db:&Index,epoch:&str,seq:u64,removed:&[String],received:&Entries,expected:&BTreeMap<u8,String>,checkpoint:Option<&str>)->Result<()>{
    let t=db.db.unchecked_transaction()?;
    for p in removed{ensure!(t.execute("DELETE FROM client_entries WHERE scope=1 AND path=?1",[p])?==1,"missing decoded local symbol");}
    for(p,e)in received{
        ensure!(valid_path(p)&&e.valid()&&e.exists(),"invalid decoded remote entry");
        t.execute("INSERT INTO client_entries VALUES(1,?1,?2)",params![p,serde_json::to_string(&e.wire())?])?;
    }
    ensure!(&digest_rows(&t,"SELECT path,entry FROM client_entries WHERE scope=1 ORDER BY path")?==expected,"sketch snapshot verification failed");
    set_cursor(&t,epoch,seq)?;set_checkpoint(&t,checkpoint)?;
    crate::range_tree::refresh(&t,crate::range_tree::REMOTE)?;
    t.commit()?;Ok(())
}
pub fn replace_range_leaves(db:&Index,summary:&crate::range_tree::TreeSummary,selected:&BTreeSet<u16>,entries:Entries)->Result<()>{
    use crate::range_tree as tree;
    ensure!(selected.len()<=tree::MAX_LEAVES,"too many changed range leaves");
    let t=db.db.unchecked_transaction()?;
    for key in selected{
        t.prepare_cached("DELETE FROM client_entries INDEXED BY client_range_leaf WHERE scope=1 AND cloudsync_leaf(path)=?1")?.execute([i64::from(*key)])?;
    }
    for(p,e)in entries{
        ensure!(valid_path(&p)&&e.valid()&&e.exists()&&selected.contains(&tree::leaf(&p)),"invalid range record");
        t.prepare_cached("INSERT INTO client_entries VALUES(1,?1,?2)")?.execute(params![p,serde_json::to_string(&e.wire())?])?;
    }
    tree::refresh(&t,tree::REMOTE)?;
    ensure!(tree::groups(&t,tree::REMOTE)?==summary.branches,"range snapshot verification failed");
    set_cursor(&t,&summary.epoch,summary.seq)?;set_checkpoint(&t,summary.checkpoint.as_deref())?;
    t.commit()?;Ok(())
}
pub fn observe(w:&Workspace,db:&Index,mode:Scan)->Result<()>{
    observe_filtered(w,db,mode,&crate::exclusions::Rules::default())
}
pub fn observe_filtered(w:&Workspace,db:&Index,mode:Scan,rules:&crate::exclusions::Rules)->Result<()>{
    match mode{
        Scan::Unchanged=>w.verify(),
        Scan::Full(force)=>observe_inner(w,db,None,force,rules),
        // A structural change to a traversal-only ancestor can affect any
        // selected descendant. Re-observe the scoped tree without hashing
        // a replacement regular file at that unselected ancestor.
        Scan::Paths(paths) if paths.keys().any(|p|rules.scope(p)==crate::allow_roots::Scope::TraverseOnly)=>observe_inner(w,db,None,true,rules),
        Scan::Paths(paths)=>observe_inner(w,db,Some(paths),true,rules).or_else(|_|observe_inner(w,db,None,true,rules)),
    }
}
fn observe_inner(w:&Workspace,db:&Index,paths:Option<BTreeMap<String,bool>>,force:bool,rules:&crate::exclusions::Rules)->Result<()>{
    w.verify()?;
    let t=db.db.unchecked_transaction()?;
    t.execute_batch("
        DROP TABLE IF EXISTS temp.observed_stage;DROP TABLE IF EXISTS temp.observed_remove;
        CREATE TEMP TABLE observed_stage(path TEXT PRIMARY KEY,folded TEXT UNIQUE NOT NULL,entry TEXT NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE observed_remove(path TEXT PRIMARY KEY) WITHOUT ROWID;
    ")?;
    {
        let mut put=t.prepare_cached("INSERT INTO observed_stage VALUES(?1,?2,?3) ON CONFLICT(path) DO UPDATE SET folded=excluded.folded,entry=excluded.entry")?;
        let mut batch=catalog::Batch::default();
        let mut record=|p:String,e:Entry,m:Option<Manifest>|->Result<()>{
            ensure!(valid_path(&p)&&e.exists()&&e.valid(),"invalid observation");
            put.execute(params![p,p.to_lowercase(),serde_json::to_string(&e)?])?;
            if let Some(m)=m{batch.add(m,&mut |v|catalog::store_in(&t,v))?;}Ok(())
        };
        if let Some(paths)=paths{
            let mut paths:Vec<_>=paths.into_iter().collect();paths.sort_by_key(|(p,_)|(p.matches('/').count(),p.clone()));
            let mut covered=BTreeSet::new();
            for (p,structural) in paths{
                if rules.excludes(&p){continue;}
                if p.match_indices('/').any(|(i,_)|covered.contains(&p[..i])){continue;}
                let old=entry(&t,2,&p)?;
                let (e,m)=w.inspect_content(&p,Some(&old),force,true,false)?;
                let subtree=!e.exists()||e.kind=="dir"&&(structural||old.kind!="dir")||old.kind=="dir"&&e.kind!="dir";
                if subtree{
                    let (lo,hi)=prefix_bounds(&p);
                    t.execute("INSERT OR IGNORE INTO observed_remove SELECT path FROM client_entries WHERE scope=2 AND path=?1 UNION ALL SELECT path FROM client_entries WHERE scope=2 AND path>=?2 AND path<?3",params![p,lo,hi])?;
                    covered.insert(p.clone());
                }
                if !e.exists(){continue;}
                let directory=e.kind=="dir";
                record(p.clone(),e,m)?;
                if directory&&subtree{
                    let root=w.path(&p)?;
                    for d in walkdir::WalkDir::new(root).min_depth(1).into_iter().filter_entry(|d|{
                        !d.file_name().to_string_lossy().eq_ignore_ascii_case(WORK)&&d.path().strip_prefix(&w.root).ok().and_then(|p|p.to_str()).is_none_or(|p|rules.may_scan(&p.replace('\\',"/"),d.file_type().is_dir()))
                    }){
                        let d=d?;let n=d.path().strip_prefix(&w.root)?.to_str().context("unsupported local path")?.replace('\\',"/");
                        let old=entry(&t,2,&n)?;let (e,m)=w.inspect_content(&n,Some(&old),force,true,false)?;
                        ensure!(e.exists(),"directory changed during observation");
                        record(n,e,m)?;
                    }
                }
            }
        }else{
            w.scan_each_filtered_typed(force,|p|{let e=entry(&t,2,p)?;Ok(e.exists().then_some(e))},&mut record,|p,is_dir|rules.may_scan(p,is_dir))?;
            t.execute("INSERT INTO observed_remove SELECT path FROM client_entries WHERE scope=2 AND NOT EXISTS(SELECT 1 FROM observed_stage s WHERE s.path=client_entries.path)",[])?;
        }
        drop(record);batch.flush(&mut |v|catalog::store_in(&t,v))?;
    }
    w.verify()?;
    t.execute_batch("
        DELETE FROM observed_remove WHERE path IN (SELECT path FROM observed_stage);
        INSERT OR IGNORE INTO client_move_origins
          SELECT o.path,json_extract(o.entry,'$.file_key') FROM observed_remove d
          CROSS JOIN client_entries o ON o.scope=2 AND o.path=d.path
          CROSS JOIN client_entries b ON b.scope=0 AND b.path=d.path
          WHERE COALESCE(json_extract(o.entry,'$.file_key'),'')<>''
            AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=2 AND json_extract(x.entry,'$.file_key')=json_extract(o.entry,'$.file_key') LIMIT 1 OFFSET 1);
        DELETE FROM content_paths WHERE path IN (SELECT path FROM observed_remove);
        DELETE FROM client_entries WHERE scope=2 AND path IN (SELECT path FROM observed_remove);
        INSERT INTO client_entries(scope,path,entry) SELECT 2,path,entry FROM observed_stage WHERE 1
          ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry WHERE client_entries.entry<>excluded.entry;
        DELETE FROM content_paths WHERE path IN(SELECT path FROM observed_stage WHERE json_extract(entry,'$.kind')<>'file');
        INSERT INTO content_paths SELECT path,json_extract(entry,'$.hash') FROM observed_stage WHERE json_extract(entry,'$.kind')='file'
          ON CONFLICT(path) DO UPDATE SET file_hash=excluded.file_hash WHERE content_paths.file_hash<>excluded.file_hash;
        DROP TABLE observed_stage;DROP TABLE observed_remove;
    ")?;
    t.commit()?;Ok(())
}
pub fn begin_moves(db:&Index)->Result<()>{
    db.db.execute_batch("DROP TABLE IF EXISTS temp.handled_moves;CREATE TEMP TABLE handled_moves(path TEXT PRIMARY KEY) WITHOUT ROWID;")?;Ok(())
}
pub fn move_handled(db:&Index,p:&str)->Result<bool>{
    if db.db.query_row("SELECT EXISTS(SELECT 1 FROM handled_moves WHERE path=?1)",[p],|r|r.get::<_,bool>(0))?{return Ok(true);}
    for(i,_)in p.match_indices('/'){
        if db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM handled_moves WHERE path=?1)")?.query_row([&p[..i]],|r|r.get::<_,bool>(0))?{return Ok(true);}
    }
    Ok(false)
}
pub fn mark_move_handled(db:&Index,p:&str)->Result<()>{
    db.db.execute("INSERT OR IGNORE INTO handled_moves VALUES(?1)",[p])?;Ok(())
}
// Iterate the change queues in cursor order; the three namespace indexes can
// each contain millions of entries. The recorded key remains SQLite TEXT, but
// applying unary + discards its column affinity so the JSON expression index
// can compare the key directly.
const LOCAL_MOVE_CANDIDATES: &str = "
    SELECT o.path,n.path FROM client_move_origins o
      CROSS JOIN client_entries b ON b.scope=0 AND b.path=o.path
      CROSS JOIN client_entries n ON n.scope=2 AND json_extract(n.entry,'$.file_key')=+o.file_key
    WHERE o.path>?1 AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=2 AND x.path=o.path)
      AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=0 AND x.path=n.path)
      AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=2 AND json_extract(x.entry,'$.file_key')=+o.file_key LIMIT 1 OFFSET 1)
    ORDER BY o.path LIMIT 512";
const REMOTE_MOVE_CANDIDATES: &str = "
    SELECT p.path,n.path FROM client_pending p
      CROSS JOIN client_entries b ON b.scope=0 AND b.path=p.path
      CROSS JOIN client_entries n ON n.scope=1 AND json_extract(n.entry,'$.object_id')=json_extract(b.entry,'$.object_id')
    WHERE p.path>?1 AND COALESCE(json_extract(b.entry,'$.object_id'),'')<>''
      AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=1 AND x.path=p.path)
      AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=0 AND x.path=n.path)
      AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=0 AND json_extract(x.entry,'$.object_id')=json_extract(b.entry,'$.object_id') LIMIT 1 OFFSET 1)
      AND NOT EXISTS(SELECT 1 FROM client_entries x WHERE x.scope=1 AND json_extract(x.entry,'$.object_id')=json_extract(b.entry,'$.object_id') LIMIT 1 OFFSET 1)
    ORDER BY p.path LIMIT 512";
pub fn move_candidates(db:&Index,local:bool,after:&str)->Result<Vec<(String,String)>>{
    let sql=if local{LOCAL_MOVE_CANDIDATES}else{REMOTE_MOVE_CANDIDATES};
    let mut q=db.db.prepare_cached(sql)?;let rows=q.query_map([after],|r|Ok((r.get(0)?,r.get(1)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
pub fn tree_digest(db:&Index,scope:i64,root:&str,versioned:bool)->Result<(u64,String)>{
    let (lo,hi)=prefix_bounds(root);
    let mut q=db.db.prepare_cached("SELECT path,entry FROM client_entries WHERE scope=?1 AND path=?2 UNION ALL SELECT path,entry FROM client_entries WHERE scope=?1 AND path>=?3 AND path<?4 ORDER BY path")?;
    let mut rows=q.query(params![scope,root,lo,hi])?;let mut n=0;let mut h=crate::moves::tree_hasher(versioned);
    while let Some(r)=rows.next()?{
        let p:String=r.get(0)?;let e:Entry=serde_json::from_str(&r.get::<_,String>(1)?)?;
        crate::moves::hash_entry(&mut h,&p[root.len()..],&e,versioned);n+=1;
    }
    Ok((n,h.finalize().to_hex().to_string()))
}
pub fn move_intersects_rules(db:&Index,from:&str,to:&str)->Result<bool>{
    let (lo,hi)=prefix_bounds(&from.to_lowercase());
    Ok(db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope IN(0,1,2)
        AND cloudsync_fold(e.path)>=?1 AND cloudsync_fold(e.path)<?2
        AND (cloudsync_excluded(e.path) OR cloudsync_excluded(?3||substr(e.path,length(?4)+1))))")?
        .query_row(params![lo,hi,to,from],|r|r.get(0))?)
}
pub fn clean_move(db:&Index,unchanged:i64,moved:i64,source:&str,destination:&str)->Result<bool>{
    if crate::moves::validate_paths(source,destination).is_err(){return Ok(false);}
    let base=tree_digest(db,0,source,false)?;
    if base.0==0||!entry(&db.db,0,source)?.exists()||!entry(&db.db,unchanged,source)?.exists()||!entry(&db.db,moved,destination)?.exists(){return Ok(false);}
    Ok(tree_digest(db,0,destination,false)?.0==0&&tree_digest(db,unchanged,destination,false)?.0==0
        &&tree_digest(db,moved,source,false)?.0==0&&tree_digest(db,unchanged,source,false)?==base
        &&tree_digest(db,moved,destination,false)?==base)
}
pub fn verify_tree(w:&Workspace,db:&Index,root:&str)->Result<bool>{
    let indexed=entry(&db.db,2,root)?;
    let actual=w.inspect(root,None,true)?;
    if !indexed.exists()||!actual.same(&indexed)||actual.file_key!=indexed.file_key{return Ok(false);}
    let mut count=1u64;
    if indexed.kind=="dir"{
        for d in walkdir::WalkDir::new(w.path(root)?).min_depth(1){
            let d=d?;let p=d.path().strip_prefix(&w.root)?.to_str().context("unsupported move path")?.replace('\\',"/");
            let old=entry(&db.db,2,&p)?;
            let e=w.inspect(&p,None,true)?;
            if !old.exists()||!e.same(&old)||e.file_key!=old.file_key{return Ok(false);}
            count+=1;
        }
    }
    Ok(count==tree_digest(db,2,root,false)?.0)
}
pub fn prepare(db:&Index)->Result<()>{
    db.db.execute_batch("
        DROP TABLE IF EXISTS temp.sync_plan;DROP TABLE IF EXISTS temp.sync_dirs;DROP TABLE IF EXISTS temp.conflict_dirs;
        CREATE TEMP TABLE sync_plan AS SELECT *,0 AS side,0 AS phase,0 AS depth FROM client_comparison
          WHERE (NOT(lb AND rb AND br=rr) OR path IN(SELECT path FROM client_cloud_remark)) AND NOT cloudsync_excluded(path);
        CREATE UNIQUE INDEX sync_plan_path ON sync_plan(path);
        -- A directory containing an excluded item cannot be removed or replaced
        -- by synchronization. Leave its entire unresolved subtree pending.
        DROP TABLE IF EXISTS temp.sync_protected_roots;
        CREATE TEMP TABLE sync_protected_roots(path TEXT PRIMARY KEY) WITHOUT ROWID;
        INSERT INTO sync_protected_roots SELECT p.path FROM sync_plan p
          WHERE lk<>rk AND (bk='dir' OR (lk='dir' AND rk='file') OR (lk='file' AND rk='dir'))
          AND (cloudsync_overlap(p.path) OR EXISTS(
            SELECT 1 FROM client_entries e WHERE e.scope IN(0,1,2)
              AND cloudsync_fold(e.path)>=cloudsync_fold(p.path)||'/'
              AND cloudsync_fold(e.path)<cloudsync_fold(p.path)||'0'
              AND cloudsync_excluded(e.path)));
        DELETE FROM sync_plan WHERE EXISTS(SELECT 1 FROM sync_protected_roots r
          WHERE sync_plan.path=r.path OR (sync_plan.path>=r.path||'/' AND sync_plan.path<r.path||'0'));
        CREATE TEMP TABLE sync_dirs(path TEXT PRIMARY KEY,preserve INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE conflict_dirs(path TEXT PRIMARY KEY) WITHOUT ROWID;
    ")?;
    let mut after=String::new();
    loop{
        let root:Option<String>=db.db.prepare_cached("SELECT path FROM sync_plan WHERE path>?1 AND side=0 AND (lk='dir')<>(rk='dir') ORDER BY path LIMIT 1")?.query_row([&after],|r|r.get(0)).optional()?;
        let Some(root)=root else{break;};after=root.clone();
        let (lo,hi)=prefix_bounds(&root);
        let (l,r):(bool,bool)=db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM sync_plan WHERE (path=?1 OR(path>=?2 AND path<?3)) AND NOT lb),EXISTS(SELECT 1 FROM sync_plan WHERE (path=?1 OR(path>=?2 AND path<?3)) AND NOT rb)")?.query_row(params![root,lo,hi],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let side=if l&&!r{1}else{2};
        db.db.prepare_cached("UPDATE sync_plan SET side=?4 WHERE path=?1 OR(path>=?2 AND path<?3)")?.execute(params![root,lo,hi,side])?;
        db.db.prepare_cached("INSERT INTO sync_dirs VALUES(?1,?2)")?.execute(params![root,l&&r])?;
    }
    db.db.execute_batch("
        UPDATE sync_plan SET phase=CASE
          WHEN side=1 THEN CASE WHEN lk='dir' AND rk<>'dir' THEN 0 WHEN lk='' OR(rk='dir' AND lk<>'dir') THEN 2 ELSE 1 END
          WHEN side=2 THEN CASE WHEN rk='dir' AND lk<>'dir' THEN 0 WHEN rk='' OR(lk='dir' AND rk<>'dir') THEN 2 ELSE 1 END
          WHEN bk='' AND(lk='dir' OR rk='dir') THEN 0
          WHEN bk<>'' AND(lk='' OR rk='') THEN 2 ELSE 1 END;
        UPDATE sync_plan SET depth=(length(path)-length(replace(path,'/','')))*CASE WHEN phase=2 THEN -1 ELSE 1 END;
        CREATE INDEX sync_plan_order ON sync_plan(phase,depth,path);
    ")?;
    Ok(())
}
pub fn next_preserve(db:&Index,after:&str)->Result<Option<String>>{
    Ok(db.db.prepare_cached("SELECT path FROM sync_dirs WHERE preserve=1 AND path>?1 ORDER BY path LIMIT 1")?.query_row([after],|r|r.get(0)).optional()?)
}
pub fn changed_local(db:&Index,root:&str,after:&str)->Result<Vec<(String,Entry)>>{
    let (lo,hi)=prefix_bounds(root);
    let mut q=db.db.prepare_cached("SELECT p.path,e.entry FROM sync_plan p JOIN client_entries e ON e.scope=2 AND e.path=p.path
        WHERE (p.path=?1 OR(p.path>=?2 AND p.path<?3)) AND p.path>?4 AND NOT p.lb ORDER BY p.path LIMIT 512")?;
    let mut rows=q.query(params![root,lo,hi,after])?;let mut out=vec![];
    while let Some(r)=rows.next()?{out.push((r.get(0)?,serde_json::from_str(&r.get::<_,String>(1)?)?));}
    Ok(out)
}
pub fn remember_conflict_dir(db:&Index,p:&str)->Result<bool>{
    Ok(db.db.execute("INSERT OR IGNORE INTO conflict_dirs VALUES(?1)",[p])?!=0)
}
// Identical files need no filesystem mutations or network requests. Adopt
// their common remote revisions in one transaction rather than per file.
pub fn adopt_matching(db:&Index,cloud:bool)->Result<()>{
    let t=db.db.unchecked_transaction()?;
    let condition=if cloud{"lr AND rk<>'file'"}else{"lr"};
    t.execute(&format!("DELETE FROM client_entries WHERE scope=0 AND path IN(SELECT path FROM sync_plan WHERE {condition} AND rk='')"),[])?;
    t.execute(&format!("INSERT INTO client_entries(scope,path,entry) SELECT 0,r.path,r.entry FROM sync_plan p JOIN client_entries r ON r.scope=1 AND r.path=p.path WHERE {condition}
        ON CONFLICT(scope,path) DO UPDATE SET entry=excluded.entry WHERE client_entries.entry<>excluded.entry"),[])?;
    t.execute(&format!("DELETE FROM client_operations WHERE path IN(SELECT path FROM sync_plan WHERE {condition})"),[])?;
    t.execute(&format!("DELETE FROM sync_plan WHERE {condition}"),[])?;
    t.commit()?;Ok(())
}
pub fn work(db:&Index)->Result<Vec<(String,Option<Side>)>>{
    let mut q=db.db.prepare_cached("SELECT path,side FROM sync_plan ORDER BY phase,depth,path LIMIT 512")?;
    let rows=q.query_map([],|r|{
        let side:i64=r.get(1)?;
        Ok((r.get(0)?,match side{1=>Some(Side::Local),2=>Some(Side::Remote),_=>None}))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
pub fn done(db:&Index,p:&str)->Result<()>{db.db.prepare_cached("DELETE FROM sync_plan WHERE path=?1")?.execute([p])?;Ok(())}
pub fn settle(db:&Index)->Result<()>{
    let t=db.db.unchecked_transaction()?;
    t.execute("DELETE FROM client_pending WHERE (path IN(SELECT path FROM client_comparison WHERE lb AND rb AND br=rr) AND path NOT IN(SELECT path FROM client_cloud_remark)) OR cloudsync_excluded(path)",[])?;
    t.execute("DELETE FROM client_move_origins WHERE NOT EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=0 AND e.path=client_move_origins.path) OR EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2 AND e.path=client_move_origins.path)",[])?;
    t.commit()?;Ok(())
}
// One snapshot per path. Keep the three primary-key probes explicit so a
// sparse plan never scans unrelated paths, even with stale planner statistics.
const PATH_STATE_SQL:&str="SELECT
    (SELECT entry FROM client_entries WHERE scope=0 AND path=?1),
    (SELECT entry FROM client_entries WHERE scope=1 AND path=?1),
    (SELECT entry FROM client_entries WHERE scope=2 AND path=?1)";
pub fn path_state(db:&Index,epoch:&str,seq:u64,p:&str)->Result<(ClientState,Entry)>{
    let mut s=ClientState{epoch:epoch.into(),seq,..ClientState::default()};
    let raw:[Option<String>;3]=db.db.prepare_cached(PATH_STATE_SQL)?
        .query_row([p],|r|Ok([r.get(0)?,r.get(1)?,r.get(2)?]))?;
    let [b,r,l]=raw;
    let decode=|v:Option<String>| -> Result<Entry> {
        Ok(v.as_deref().map(serde_json::from_str).transpose()?.unwrap_or_default())
    };
    let (b,r,l)=(decode(b)?,decode(r)?,decode(l)?);
    if b.exists(){s.base.insert(p.into(),b);}
    if r.exists(){s.remote.insert(p.into(),r);}
    if l.exists(){s.observed.insert(p.into(),l.clone());}
    Ok((s,l))
}

/// A directory has no Native file placeholder identity. Bind its committed
/// server object and the actual local observation in one index snapshot.
#[cfg(windows)]
#[derive(Clone,Debug,PartialEq,Eq)]
pub(crate) struct DirectoryReincludeObservation{
    pub epoch:String,pub committed:Entry,pub observed_key:Option<String>,pub removed_key:Option<String>,
}
#[cfg(windows)]
pub(crate) fn directory_reinclude_observation(db:&Index,p:&str)->Result<Option<DirectoryReincludeObservation>>{
    let raw:[Option<String>;5]=db.db.query_row("SELECT
      (SELECT value FROM meta WHERE key='remote_epoch'),
      (SELECT entry FROM client_entries WHERE scope=0 AND path=?1),
      (SELECT entry FROM client_entries WHERE scope=1 AND path=?1),
      (SELECT entry FROM client_entries WHERE scope=2 AND path=?1),
      (SELECT file_key FROM client_move_origins WHERE path=?1)",[p],
      |r|Ok([r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?]))?;
    let [Some(epoch),Some(base),Some(remote),observed,removed_key]=raw else{return Ok(None)};
    let (base,remote):(Entry,Entry)=(serde_json::from_str(&base)?,serde_json::from_str(&remote)?);
    if epoch.is_empty()||base.kind!="dir"||!base.valid()||base.object_id.is_empty()||base.revision==0||base.wire()!=remote.wire(){return Ok(None)}
    let observed_key=match observed{
        Some(v)=>{let e:Entry=serde_json::from_str(&v)?;if e.kind!="dir"||!e.valid()||e.file_key.is_empty(){return Ok(None)}Some(e.file_key)}
        None=>None,
    };
    // The retained move-origin key is the actual prior scope-2 directory
    // observation removed by the exclusion scan, not a synthetic remote key.
    let removed_key=removed_key.filter(|v|!v.is_empty());
    Ok(Some(DirectoryReincludeObservation{epoch,committed:base.wire(),observed_key,removed_key}))
}
#[cfg(windows)]
impl DirectoryReincludeObservation{
    pub(crate) fn prior_matches(&self,key:&str)->bool{
        !key.is_empty()&&match self.observed_key.as_deref(){Some(k)=>k==key,None=>self.removed_key.as_deref()==Some(key)}
    }
    pub(crate) fn source_tag(&self,key:&str)->Option<String>{
        if !self.prior_matches(key){return None}
        let wire=serde_json::to_vec(&(self.epoch.as_str(),&self.committed,key)).ok()?;
        Some(format!("indexed-dir-v1:{}",crate::model::digest(&wire)))
    }
    pub(crate) fn current_matches(&self,prior:&Self,key:&str)->bool{
        self.epoch==prior.epoch&&self.committed==prior.committed&&prior.prior_matches(key)&&self.observed_key.as_deref()==Some(key)
    }
}
#[cfg(all(test,windows))]
#[test]
fn directory_reinclude_index_binds_retained_local_key_and_committed_remote_object()->Result<()>{
    let t=tempfile::tempdir()?;let db=Index::open(&t.path().join("directory-proof.db"),t.path())?;
    let object=Entry{kind:"dir".into(),revision:7,object_id:"directory-object".into(),..Entry::default()};
    let wire=serde_json::to_string(&object.wire())?;
    db.db.execute("INSERT OR REPLACE INTO meta VALUES('remote_epoch','epoch-one')",[])?;
    db.db.execute("INSERT INTO client_entries VALUES(0,'vault',?1),(1,'vault',?1)",[wire])?;
    assert!(!directory_reinclude_observation(&db,"vault")?.unwrap().prior_matches("4:5"));
    db.db.execute("INSERT INTO client_move_origins VALUES('vault','4:5')",[])?;
    let prior=directory_reinclude_observation(&db,"vault")?.unwrap();assert!(prior.prior_matches("4:5"));assert!(!prior.prior_matches("4:6"));
    let prior_tag=prior.source_tag("4:5").unwrap();assert!(prior.source_tag("4:6").is_none());
    assert!(!prior.current_matches(&prior,"4:5"),"removed observation is not a current live directory");
    let local=serde_json::to_string(&Entry{file_key:"4:5".into(),..Entry::directory()})?;
    db.db.execute("INSERT INTO client_entries VALUES(2,'vault',?1)",[local])?;
    db.db.execute("DELETE FROM client_move_origins WHERE path='vault'",[])?;
    let current=directory_reinclude_observation(&db,"vault")?.unwrap();assert!(current.current_matches(&prior,"4:5"));
    assert_eq!(current.source_tag("4:5").as_deref(),Some(prior_tag.as_str()));
    db.db.execute("UPDATE meta SET value='epoch-two' WHERE key='remote_epoch'",[])?;
    let changed=directory_reinclude_observation(&db,"vault")?.unwrap();assert!(!changed.current_matches(&prior,"4:5"),"server epoch rollover cannot clear the older directory");
    assert_ne!(changed.source_tag("4:5").as_deref(),Some(prior_tag.as_str()));
    db.db.execute("UPDATE meta SET value='epoch-one' WHERE key='remote_epoch'",[])?;
    db.db.execute("UPDATE client_entries SET entry=json_set(entry,'$.kind','file') WHERE scope=2 AND path='vault'",[])?;
    assert!(directory_reinclude_observation(&db,"vault")?.is_none(),"ordinary local file cannot be a directory identity");
    db.db.execute("UPDATE client_entries SET entry=json_set(entry,'$.kind','dir') WHERE scope=2 AND path='vault'",[])?;
    db.db.execute("UPDATE client_entries SET entry=json_set(entry,'$.file_key','4:6') WHERE scope=2 AND path='vault'",[])?;
    assert!(!directory_reinclude_observation(&db,"vault")?.unwrap().current_matches(&prior,"4:5"));
    db.db.execute("UPDATE client_entries SET entry=json_set(entry,'$.revision',8) WHERE scope=1 AND path='vault'",[])?;
    assert!(directory_reinclude_observation(&db,"vault")?.is_none());
    Ok(())
}
#[cfg(test)]
mod move_query_tests {
    use super::*;
    use rusqlite::StatementStatus;

    #[test]
    fn path_state_preserves_sparse_scopes_and_reads_fresh_values() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let db = Index::open(&dir.path().join("index.db"), dir.path())?;
        for mask in 0..8 {
            db.db.execute("DELETE FROM client_entries", [])?;
            for scope in 0..3 {
                if mask & (1 << scope) != 0 {
                    let e = Entry {kind:"file".into(),size:scope as u64 + 1,..Entry::default()};
                    db.db.execute("INSERT INTO client_entries VALUES(?1,'p',?2)",
                        params![scope,serde_json::to_string(&e)?])?;
                }
            }
            let (state,local) = path_state(&db,"epoch",7,"p")?;
            for (scope,entries) in [&state.base,&state.remote,&state.observed].iter().enumerate() {
                let expected = (mask & (1 << scope) != 0).then_some(scope as u64 + 1);
                assert_eq!(entries.get("p").map(|e|e.size),expected);
            }
            assert_eq!(local.size,if mask & 4 != 0 {3} else {0});
        }
        Ok(())
    }

    #[test]
    fn move_lookup_work_is_bounded_by_pending_paths() {
        let dir = tempfile::tempdir().unwrap();
        let db = Index::open(&dir.path().join("index.db"), dir.path()).unwrap();
        db.db.execute_batch(r#"
            BEGIN;
            WITH RECURSIVE numbers(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM numbers WHERE i<12000)
            INSERT INTO client_entries(scope,path,entry)
                SELECT scopes.scope,printf('unchanged/%05d',i),json_object('kind','file','size',0,'file_key',printf('local:%d',i),'object_id',printf('remote:%d',i))
                FROM numbers CROSS JOIN (SELECT 0 AS scope UNION ALL SELECT 1 UNION ALL SELECT 2) scopes;
            INSERT INTO client_entries VALUES
                (0,'old','{"kind":"file","size":0,"file_key":"v:move","object_id":"test-move"}'),
                (1,'remote-new','{"kind":"file","size":0,"file_key":"other","object_id":"test-move"}'),
                (2,'local-new','{"kind":"file","size":0,"file_key":"v:move","object_id":"other"}');
            DELETE FROM client_pending; DELETE FROM client_move_origins;
            INSERT INTO client_pending VALUES('old'); INSERT INTO client_move_origins VALUES('old','v:move');
            COMMIT;"#).unwrap();
        let mut lookup = db.db.prepare(PATH_STATE_SQL).unwrap();
        lookup.query_row(["unchanged/06000"], |_| Ok(())).unwrap();
        assert!(lookup.get_status(StatementStatus::VmStep)<200, "path lookup scanned unrelated entries");
        for (sql, destination) in [(LOCAL_MOVE_CANDIDATES,"local-new"),(REMOTE_MOVE_CANDIDATES,"remote-new")] {
            let mut q = db.db.prepare(sql).unwrap();
            let found = q.query_map([""], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))
                .unwrap().collect::<rusqlite::Result<Vec<_>>>().unwrap();
            assert_eq!(found, vec![(String::from("old"),destination.to_owned())]);
            assert!(q.get_status(StatementStatus::VmStep)<1000, "a single candidate scanned unrelated namespace entries");
        }
    }
}


#[cfg(test)]
mod selection_scope_observation_tests {
    use super::*;
    use crate::allow_roots::{Binding, LocalPolicyStore, Outcome, Proposal, Scope, Selection};
    use crate::exclusions::Rules;
    use std::fs;

    #[test]
    fn selected_descendant_scans_without_ancestor_or_excluded_transfer_plan() {
        let t = tempfile::tempdir().unwrap();
        let root = t.path().join("root");
        let state = t.path().join("state");
        for d in ["parent/selected/deeper", "parent/unselected", "elsewhere"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        for (p, b) in [("parent/selected/deeper/a.txt", &b"selected"[..]),
                       ("parent/unselected/b.txt", &b"retained sibling"[..]),
                       ("elsewhere/c.txt", &b"retained other"[..])] {
            fs::write(root.join(p), b).unwrap();
        }
        let w = Workspace::open(&root, &state).unwrap();
        let db = Index::open(&w.state.join("index.db"), &w.root).unwrap();
        let binding = Binding::new("fixture", "independent-client", "fixture-root").unwrap();
        let store = LocalPolicyStore::open(w.state.clone(), binding.clone()).unwrap();
        assert_eq!(store.apply(0, &binding, Proposal::Replace(Selection::Only(vec!["parent/selected/deeper".into()]))).unwrap(), Outcome::Committed(1));
        let rules = Rules::read(&w.state).unwrap().with_selection_policy(&store.load().unwrap());
        for path in ["parent", "parent/selected"] {
            assert_eq!(rules.scope(path), Scope::TraverseOnly);
            assert!(rules.may_scan(path, true));
            assert!(!rules.may_scan(path, false));
            assert!(rules.excludes(path));
        }
        assert_eq!(rules.scope("parent/selected/deeper/a.txt"), Scope::Include);
        assert_eq!(rules.scope("parent/unselected/b.txt"), Scope::Exclude);
        assert_eq!(rules.scope("elsewhere/c.txt"), Scope::Exclude);
        assert!(configure_rules(&db, &rules).unwrap());
        observe_filtered(&w, &db, Scan::Full(true), &rules).unwrap();
        for path in ["parent", "parent/selected"] {
            assert_eq!(entry(&db.db, 2, path).unwrap().kind, "dir");
        }
        assert_eq!(entry(&db.db, 2, "parent/selected/deeper/a.txt").unwrap().kind, "file");
        for path in ["parent/unselected/b.txt", "elsewhere/c.txt"] {
            assert!(!entry(&db.db, 2, path).unwrap().exists());
        }
        prepare(&db).unwrap();
        let planned: Vec<_> = work(&db).unwrap().into_iter().map(|(p, _)| p).collect();
        assert!(planned.iter().any(|p| p == "parent/selected/deeper/a.txt"));
        assert!(planned.iter().all(|p| p == "parent/selected/deeper" || p.starts_with("parent/selected/deeper/")));
        // A genuine observation can seed a synthetic, previously synchronized
        // index state. Empty selection must not plan a remote deletion or
        // remove the retained remote/common entries from the local index.
        let retained: Entries = db.client_state().unwrap().observed.into_iter()
            .filter(|(p, _)| !rules.excludes(p)).collect();
        assert_eq!(retained.len(), 2);
        db.save_remote(&Entries::new(), &retained, "fixture-epoch", 1).unwrap();
        for (p, e) in &retained {
            db.save_base(p, e).unwrap();
        }
        finish_rules_scan(&db).unwrap();
        assert_eq!(store.apply(1, &binding, Proposal::Replace(Selection::Only(vec![]))).unwrap(), Outcome::Committed(2));
        let empty = Rules::read(&w.state).unwrap().with_selection_policy(&store.load().unwrap());
        assert!(configure_rules(&db, &empty).unwrap());
        observe_filtered(&w, &db, Scan::Full(true), &empty).unwrap();
        prepare(&db).unwrap();
        assert!(work(&db).unwrap().is_empty());
        let after = db.client_state().unwrap();
        assert!(after.observed.is_empty());
        assert_eq!(after.remote, retained);
        assert_eq!(after.base, retained);
        assert_eq!(fs::read(root.join("parent/selected/deeper/a.txt")).unwrap(), b"selected");
        assert_eq!(fs::read(root.join("parent/unselected/b.txt")).unwrap(), b"retained sibling");
        assert_eq!(fs::read(root.join("elsewhere/c.txt")).unwrap(), b"retained other");
    }
}
