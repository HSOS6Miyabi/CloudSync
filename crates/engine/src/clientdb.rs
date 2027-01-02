//! SQLite-backed client observations, journal state and reconciliation plans.
//!
//! `Index::open` owns the durable schema. Scope values are persisted: 0 is
//! the common baseline, 1 the remote observation, and 2 the local observation.
//! `client_pending` is durable work, while the comparison view and sync plan
//! are per-connection TEMP objects rebuilt from that work. Removing a plan row
//! alone does not prove convergence or permit forgetting a durable operation.
use crate::{catalog,index::{Index,ClientState}};
use cloudsync_base::{model::*,observer::Scan,reconcile::Side};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,Connection,OptionalExtension,functions::FunctionFlags};
use std::collections::{BTreeMap,BTreeSet};

pub const PAGE:usize=512;

pub fn register(db:&Connection)->Result<()>{
    // Pure input-only mapping used by persistent expression indexes even
    // with trusted_schema=OFF; captured exclusion rules below are not innocuous.
    db.create_scalar_function("cloudsync_fold",1,FunctionFlags::SQLITE_UTF8|FunctionFlags::SQLITE_DETERMINISTIC|FunctionFlags::SQLITE_INNOCUOUS,|ctx|{
        Ok(ctx.get::<String>(0)?.to_lowercase())
    })?;
    register_rules(db,&cloudsync_base::exclusions::Rules::default())
}
fn register_rules(db:&Connection,rules:&cloudsync_base::exclusions::Rules)->Result<()>{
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
pub fn configure_rules(db:&Index,rules:&cloudsync_base::exclusions::Rules)->Result<bool>{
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
        CREATE TABLE IF NOT EXISTS client_scan_deferred(path TEXT PRIMARY KEY) WITHOUT ROWID;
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
// BINARY lexical interval for descendants only: '/' immediately precedes '0'.
// Include the root separately when needed; fold the root first only for a
// query using cloudsync_fold(path). Do not substitute a raw string prefix or
// LIKE (whose '%' and '_' are wildcards in valid file names).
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
        let mut e=e.wire();e.modified=0;serde_json::to_writer(&mut *h,&e)?;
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
    set_remote_position(&t,epoch,seq,checkpoint)?;
    crate::range_tree::refresh(&t,crate::range_tree::REMOTE)?;
    t.commit()?;Ok(())
}
// Keep all three remote-position fields together inside the caller's
// snapshot transaction. A missing checkpoint deliberately removes the old
// checkpoint. Invalid checkpoints fail the full transaction, including the
// staged observations and range-tree refresh; this helper never commits.
fn set_remote_position(db:&Connection,epoch:&str,seq:u64,checkpoint:Option<&str>)->Result<()>{
    db.execute("INSERT INTO meta VALUES('remote_epoch',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[epoch])?;
    db.execute("INSERT INTO meta VALUES('remote_seq',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[seq.to_string()])?;
    set_checkpoint(db,checkpoint)
}
pub fn apply_sketch(db:&Index,epoch:&str,seq:u64,removed:&[String],received:&Entries,expected:&BTreeMap<u8,String>)->Result<()>{
    apply_sketch_checked(db,epoch,seq,removed,received,expected,None)
}
pub fn apply_sketch_checked(db:&Index,epoch:&str,seq:u64,removed:&[String],received:&Entries,expected:&BTreeMap<u8,String>,checkpoint:Option<&str>)->Result<()>{
    let t=db.db.unchecked_transaction()?;
    {
        let mut del=t.prepare_cached("DELETE FROM client_entries WHERE scope=1 AND path=?1")?;
        for p in removed{ensure!(del.execute([p])?==1,"missing decoded local symbol");}
        let mut ins=t.prepare_cached("INSERT INTO client_entries VALUES(1,?1,?2)")?;
        for(p,e)in received{
            ensure!(valid_path(p)&&e.valid()&&e.exists(),"invalid decoded remote entry");
            ins.execute(params![p,serde_json::to_string(&e.wire())?])?;
        }
    }
    ensure!(&digest_rows(&t,"SELECT path,entry FROM client_entries WHERE scope=1 ORDER BY path")?==expected,"sketch snapshot verification failed");
    set_remote_position(&t,epoch,seq,checkpoint)?;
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
    set_remote_position(&t,&summary.epoch,summary.seq,summary.checkpoint.as_deref())?;
    t.commit()?;Ok(())
}
pub fn observe(w:&Workspace,db:&Index,mode:Scan)->Result<()>{
    observe_filtered(w,db,mode,&cloudsync_base::exclusions::Rules::default())
}
pub fn observe_filtered(w:&Workspace,db:&Index,mode:Scan,rules:&cloudsync_base::exclusions::Rules)->Result<()>{
    observe_filtered_deferred(w,db,mode,rules).map(|_|())
}
/// File-local holds survive the pass and process restart; a later sharing
/// release need not generate a change-journal event. Never settle them solely
/// because a watcher reports Unchanged.
pub fn source_deferrals(db:&Index)->Result<bool>{
    Ok(db.db.query_row("SELECT EXISTS(SELECT 1 FROM client_scan_deferred)",[],|r|r.get(0))?)
}
pub fn source_deferral_related(db:&Index,path:&str)->Result<bool>{
    let folded=path.to_lowercase();
    Ok(db.db.prepare_cached("SELECT EXISTS(SELECT 1 FROM client_scan_deferred d
        WHERE ?1='' OR d.path=?1 OR (d.path>=?1||'/' AND d.path<?1||'0')
            OR (?1>=d.path||'/' AND ?1<d.path||'0'))")?.query_row([folded],|r|r.get(0))?)
}
pub fn observe_filtered_deferred(w:&Workspace,db:&Index,mode:Scan,rules:&cloudsync_base::exclusions::Rules)
    ->Result<BTreeMap<String,cloudsync_base::upload_source::UploadSourceError>>{
    // A release may emit no watcher event. On an otherwise unchanged
    // pass, re-observe the entire namespace but force bytes only for the
    // held paths; do not hash every healthy unchanged sibling on each retry.
    let mode=if source_deferrals(db)?{
        match mode{Scan::Unchanged|Scan::Full(false)=>Scan::Full(false),_=>Scan::Full(true)}
    }else{mode};
    match mode{
        Scan::Unchanged=>{w.verify()?;Ok(BTreeMap::new())},
        Scan::Full(force)=>observe_inner(w,db,None,force,rules),
        // A structural change to a traversal-only ancestor can affect any
        // selected descendant. Re-observe the scoped tree without hashing
        // a replacement regular file at that unselected ancestor.
        Scan::Paths(paths) if paths.keys().any(|p|rules.scope(p)==cloudsync_base::allow_roots::Scope::TraverseOnly)=>observe_inner(w,db,None,true,rules),
        Scan::Paths(paths)=>observe_inner(w,db,Some(paths),true,rules).or_else(|_|observe_inner(w,db,None,true,rules)),
    }
}
fn observe_inner(w:&Workspace,db:&Index,paths:Option<BTreeMap<String,bool>>,force:bool,rules:&cloudsync_base::exclusions::Rules)
    ->Result<BTreeMap<String,cloudsync_base::upload_source::UploadSourceError>>{
    w.verify()?;
    // Only a scan of everything proves the entries it kept.
    let complete=paths.is_none();
    // Partial path scans are forced and do not consult or update global scan evidence.
    let unproven=if complete{crate::index::scan_unproven(&db.db)?}else{BTreeSet::new()};
    if complete{w.set_unproven(unproven.clone());w.begin_scan(crate::index::last_scan(&db.db)?);}
    let t=db.db.unchecked_transaction()?;
    t.execute_batch("
        DROP TABLE IF EXISTS temp.observed_stage;DROP TABLE IF EXISTS temp.observed_remove;
        CREATE TEMP TABLE observed_stage(path TEXT PRIMARY KEY,folded TEXT UNIQUE NOT NULL,entry TEXT NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE observed_remove(path TEXT PRIMARY KEY) WITHOUT ROWID;
    ")?;
    let prior_deferred:BTreeSet<String>={
        let mut q=t.prepare("SELECT path FROM client_scan_deferred")?;
        let rows=q.query_map([],|r|r.get(0))?;
        rows.collect::<rusqlite::Result<_>>()?
    };
    let mut deferred=BTreeMap::new();
    {
        let mut put=t.prepare_cached("INSERT INTO observed_stage VALUES(?1,?2,?3) ON CONFLICT(path) DO UPDATE SET folded=excluded.folded,entry=excluded.entry")?;
        let mut batch=catalog::Batch::default();
        let mut record=|p:String,e:Entry,m:Option<Manifest>|->Result<()>{
            ensure!(valid_path(&p)&&e.exists()&&e.valid(),"invalid observation");
            // Only the common tracker can clear a previous real sharing
            // conflict; it reopens the exact physical key/size with shared
            // read and does nothing for untracked paths or projected links.
            if e.kind=="file"&&!e.file_key.is_empty(){
                // valid_path was checked above and the scanner already
                // validated scope. Do not repeat an entire parent metadata
                // walk for every healthy file merely to check this tracker.
                let path=w.root.join(&p);
                if prior_deferred.contains(&p.to_lowercase()){
                    // A previous process may have published a real legacy
                    // clock. Exact persistent path plus native property
                    // readback and physical source validation are required.
                    cloudsync_base::upload_source::resolve_observed_waiting(&path,&e.file_key,e.size);
                }else{
                    cloudsync_base::upload_source::scan_resolved(&path,&e.file_key,e.size);
                }
            }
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
                let (e,m)=match w.inspect_content(&p,Some(&old),force,true,false){
                    Ok(observed)=>observed,
                    Err(error)=>{
                        let Some(reason)=cloudsync_base::upload_source::scan_deferred(&w.root.join(&p),error.as_ref())else{return Err(error)};
                        deferred.insert(p,reason);continue;
                    }
                };
                // The watcher reports a removed OS link by its physical name.
                // Only retire a projection if no real sibling owns that name.
                if !old.exists() {
                    for ext in [cloudsync_base::links::STRM_EXT, cloudsync_base::links::STRMA_EXT] {
                        let logical = format!("{p}{ext}");
                        if rules.excludes(&logical) || !entry(&t,2,&logical)?.exists() { continue; }
                        match std::fs::symlink_metadata(w.path(&logical)?) {
                            Ok(_) => {}
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                                t.prepare_cached("INSERT OR IGNORE INTO observed_remove VALUES(?1)")?.execute([logical])?;
                            }
                            Err(err) => return Err(err.into()),
                        }
                    }
                }
                let subtree=!e.exists()||e.kind=="dir"&&(structural||old.kind!="dir")||old.kind=="dir"&&e.kind!="dir";
                if subtree{
                    let (lo,hi)=prefix_bounds(&p);
                    t.prepare_cached("INSERT OR IGNORE INTO observed_remove SELECT path FROM client_entries WHERE scope=2 AND path=?1 UNION ALL SELECT path FROM client_entries WHERE scope=2 AND path>=?2 AND path<?3")?.execute(params![p,lo,hi])?;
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
                        let old=entry(&t,2,&n)?;
                        match w.inspect_content(&n,Some(&old),force,true,false){
                            Ok((e,m)) if e.exists()=>record(n,e,m)?,
                            Ok(_)=>{deferred.insert(n,cloudsync_base::upload_source::UploadSourceError::Changed);},
                            Err(error)=>{
                                let Some(reason)=cloudsync_base::upload_source::scan_deferred(d.path(),error.as_ref())else{return Err(error)};
                                deferred.insert(n,reason);
                            }
                        }
                    }
                }
            }
        }else{
            deferred=w.scan_each_filtered_deferred(force,|p|{
                let folded=p.to_lowercase();
                // Never use a cached digest for an exact/ancestor held
                // leaf: a resolved lock or changed source needs a physical
                // shared read after the previous indeterminate observation.
                if prior_deferred.contains(&folded)||folded.match_indices('/').any(|(i,_)|prior_deferred.contains(&folded[..i])) {
                    return Ok(None);
                }
                let e=entry(&t,2,p)?;Ok(e.exists().then_some(e))
            },&mut record,|p,is_dir|rules.may_scan(p,is_dir))?;
            t.execute("INSERT INTO observed_remove SELECT path FROM client_entries WHERE scope=2 AND NOT EXISTS(SELECT 1 FROM observed_stage s WHERE s.path=client_entries.path)",[])?;
        }
        drop(record);batch.flush(&mut |v|catalog::store_in(&t,v))?;
    }
    w.verify()?;
    // Existing deferrals force a full scan at admission, so a successful
    // transaction can replace the durable hold set atomically. A failed scan
    // rolls back the previous hold set and every observation together.
    t.execute("DELETE FROM client_scan_deferred",[])?;
    for p in deferred.keys(){
        t.prepare_cached("INSERT OR IGNORE INTO client_scan_deferred VALUES(?1)")?.execute([p.to_lowercase()])?;
        // A physical OS link may have an already indexed logical projection.
        // Retain both potential projections only when actually known.
        for ext in [cloudsync_base::links::STRM_EXT,cloudsync_base::links::STRMA_EXT]{
            let alias=format!("{p}{ext}");
            t.prepare_cached("INSERT OR IGNORE INTO client_scan_deferred SELECT cloudsync_fold(path) FROM client_entries WHERE cloudsync_fold(path)=?1")?.execute([alias.to_lowercase()])?;
        }
    }
    if !deferred.is_empty(){
        // Preserve confirmed missing old endpoints too: a hidden new
        // destination may be a rename, and a remote edit at its old name
        // must not create an unrelated replacement in this partial pass.
        // A directory still present, a scoped-out existing file, or a
        // healthy same-name observation is not such an endpoint.
        let candidates:Vec<String>={
            let mut q=t.prepare("SELECT r.path FROM observed_remove r
              WHERE NOT EXISTS(SELECT 1 FROM observed_stage s WHERE s.folded=cloudsync_fold(r.path))
                AND NOT cloudsync_excluded(r.path)")?;
            let rows=q.query_map([],|r|r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for p in candidates{
            ensure!(valid_path(&p),"invalid previous observation path");
            // Respect the already-established workspace path/symlink
            // policy. An unsafe or unsupported old namespace is not
            // confirmation of absence and must not be probed outside it.
            let Ok(path)=w.path(&p) else{continue};
            if matches!(std::fs::symlink_metadata(&path),Err(e) if e.kind()==std::io::ErrorKind::NotFound){
                t.prepare_cached("INSERT OR IGNORE INTO client_scan_deferred VALUES(?1)")?.execute([p.to_lowercase()])?;
            }
        }
        t.execute_batch("
            -- The unreadable new name might be the destination of a rename.
            -- Never infer source deletion/move origins from a partial census.
            DELETE FROM observed_remove;
            -- A directory/file replacement or case-only rename cannot be
            -- represented alongside the old retained namespace. Hold that
            -- whole structural root until the complete retry instead of
            -- inserting contradictory scope-2 descendants or an old spelling.
            INSERT OR IGNORE INTO client_scan_deferred
              SELECT s.folded FROM observed_stage s JOIN client_entries e
                ON e.scope=2 AND cloudsync_fold(e.path)=s.folded
              WHERE e.path<>s.path OR (json_extract(e.entry,'$.kind')<>json_extract(s.entry,'$.kind')
                AND (json_extract(e.entry,'$.kind')='dir' OR json_extract(s.entry,'$.kind')='dir'));
            -- Do not replace a held old entry, a held subtree, or collide with
            -- an old spelling retained because the case-only rename is not yet
            -- part of a complete namespace census.
            DELETE FROM observed_stage WHERE EXISTS(
                SELECT 1 FROM client_scan_deferred d WHERE observed_stage.folded=d.path
                OR (observed_stage.folded>=d.path||'/' AND observed_stage.folded<d.path||'0'))
             OR EXISTS(SELECT 1 FROM client_entries e WHERE e.scope=2
                AND cloudsync_fold(e.path)=observed_stage.folded AND e.path<>observed_stage.path);
        ")?;
    }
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
    ")?;
    let mut proven=None;let mut unseen=BTreeSet::new();
    if complete{
        // With a file on hold every entry stays, also one that this scan did not
        // see, for example because it is excluded.
        if !deferred.is_empty(){
            let mut q=t.prepare("SELECT path FROM client_entries WHERE scope=2 AND json_extract(entry,'$.kind')='file'
                AND NOT EXISTS(SELECT 1 FROM observed_stage s WHERE s.path=client_entries.path)")?;
            unseen=q.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
        }
        if unseen!=unproven{crate::index::set_scan_unproven(&t,&unseen)?;}
        proven=crate::index::store_scan(&t,w)?;
    }
    t.execute_batch("DROP TABLE observed_stage;DROP TABLE observed_remove;")?;
    t.commit()?;
    if complete{w.set_unproven(unseen);}
    if let Some(started)=proven{w.scan_stored(started);}
    Ok(deferred)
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
    // A missing old name could be the unreadable destination's rename
    // origin. Do not pair any structural move using that incomplete census.
    if source_deferrals(db)?{return Ok(Vec::new());}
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
    if source_deferrals(db)?{return Ok(false);}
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
    let t=db.db.unchecked_transaction()?;
    t.execute_batch("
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
          AND (cloudsync_overlap(p.path) OR EXISTS(SELECT 1 FROM client_scan_deferred) OR EXISTS(
            SELECT 1 FROM client_entries e WHERE e.scope IN(0,1,2)
              AND cloudsync_fold(e.path)>=cloudsync_fold(p.path)||'/'
              AND cloudsync_fold(e.path)<cloudsync_fold(p.path)||'0'
              AND cloudsync_excluded(e.path)));
        DELETE FROM sync_plan WHERE EXISTS(SELECT 1 FROM sync_protected_roots r
          WHERE sync_plan.path=r.path OR (sync_plan.path>=r.path||'/' AND sync_plan.path<r.path||'0'));
        -- Held observations are neither absent nor safe stale upload input.
        -- Only independent paths progress; any baseline absence is withheld
        -- until the complete, forced retry confirms the namespace.
        DELETE FROM sync_plan WHERE EXISTS(SELECT 1 FROM client_scan_deferred d
          WHERE cloudsync_fold(sync_plan.path)=d.path
             OR (cloudsync_fold(sync_plan.path)>=d.path||'/' AND cloudsync_fold(sync_plan.path)<d.path||'0')
             OR (d.path>=cloudsync_fold(sync_plan.path)||'/' AND d.path<cloudsync_fold(sync_plan.path)||'0'))
          OR (lk='' AND bk<>'' AND EXISTS(SELECT 1 FROM client_scan_deferred));
        CREATE TEMP TABLE sync_dirs(path TEXT PRIMARY KEY,preserve INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TEMP TABLE conflict_dirs(path TEXT PRIMARY KEY) WITHOUT ROWID;
    ")?;
    let mut after=String::new();
    loop{
        let root:Option<String>=t.prepare_cached("SELECT path FROM sync_plan WHERE path>?1 AND side=0 AND (lk='dir')<>(rk='dir') ORDER BY path LIMIT 1")?.query_row([&after],|r|r.get(0)).optional()?;
        let Some(root)=root else{break;};after=root.clone();
        let (lo,hi)=prefix_bounds(&root);
        let (l,r):(bool,bool)=t.prepare_cached("SELECT EXISTS(SELECT 1 FROM sync_plan WHERE (path=?1 OR(path>=?2 AND path<?3)) AND NOT lb),EXISTS(SELECT 1 FROM sync_plan WHERE (path=?1 OR(path>=?2 AND path<?3)) AND NOT rb)")?.query_row(params![root,lo,hi],|r|Ok((r.get(0)?,r.get(1)?)))?;
        let side=if l&&!r{1}else{2};
        t.prepare_cached("UPDATE sync_plan SET side=?4 WHERE path=?1 OR(path>=?2 AND path<?3)")?.execute(params![root,lo,hi,side])?;
        t.prepare_cached("INSERT INTO sync_dirs VALUES(?1,?2)")?.execute(params![root,l&&r])?;
    }
    t.execute_batch("
        UPDATE sync_plan SET phase=CASE
          WHEN side=1 THEN CASE WHEN lk='dir' AND rk<>'dir' THEN 0 WHEN lk='' OR(rk='dir' AND lk<>'dir') THEN 2 ELSE 1 END
          WHEN side=2 THEN CASE WHEN rk='dir' AND lk<>'dir' THEN 0 WHEN rk='' OR(lk='dir' AND rk<>'dir') THEN 2 ELSE 1 END
          WHEN bk='' AND(lk='dir' OR rk='dir') THEN 0
          WHEN bk<>'' AND(lk='' OR rk='') THEN 2 ELSE 1 END;
        UPDATE sync_plan SET depth=(length(path)-length(replace(path,'/','')))*CASE WHEN phase=2 THEN -1 ELSE 1 END;
        CREATE INDEX sync_plan_order ON sync_plan(phase,depth,path);
    ")?;
    t.commit()?;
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
    t.execute("DELETE FROM client_pending WHERE ((path IN(SELECT path FROM client_comparison WHERE lb AND rb AND br=rr) AND path NOT IN(SELECT path FROM client_cloud_remark)) OR cloudsync_excluded(path))
       AND NOT EXISTS(SELECT 1 FROM client_scan_deferred d
          WHERE cloudsync_fold(client_pending.path)=d.path
             OR (cloudsync_fold(client_pending.path)>=d.path||'/' AND cloudsync_fold(client_pending.path)<d.path||'0')
             OR (d.path>=cloudsync_fold(client_pending.path)||'/' AND d.path<cloudsync_fold(client_pending.path)||'0'))",[])?;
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

#[cfg(test)]
#[test]
fn malformed_complete_scan_evidence_is_held_but_forced_partial_is_bounded()->Result<()>{
    use cloudsync_base::exclusions::Rules;
    use crate::index::scan_clock_tests::{write_to,SECOND};
    let initial=1_700_000_000*SECOND;let t=tempfile::tempdir()?;let root=t.path().join("root");std::fs::create_dir(&root)?;
    let w=Workspace::open(&root,&t.path().join("state"))?;
    let mut db=Index::open(&w.state.join("index.db"),&w.root)?;
    let rules=Rules::parse("")?;w.set_disk_time(initial);
    write_to(&w,"selected.txt",b"one",initial);write_to(&w,"other.txt",b"old",initial);
    observe_filtered_deferred(&w,&db,Scan::Full(false),&rules)?;
    let corrupt="{bad json";
    db.db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('scan_unproven',?1)",[corrupt])?;
    write_to(&w,"selected.txt",b"two",initial);write_to(&w,"other.txt",b"new",initial);
    // Forced targeted path observation does not consume complete scan rows.
    let paths=BTreeMap::from([("selected.txt".to_owned(),false)]);
    assert!(observe_filtered_deferred(&w,&db,Scan::Paths(paths),&rules)?.is_empty());
    assert_eq!(entry(&db.db,2,"selected.txt")?.hash,digest(b"two"));
    assert_eq!(entry(&db.db,2,"other.txt")?.hash,digest(b"old"));
    let before:String=db.db.query_row("SELECT value FROM meta WHERE key='scan_unproven'",[],|r|r.get(0))?;
    assert_eq!(before,corrupt);
    assert!(observe_filtered_deferred(&w,&db,Scan::Full(false),&rules).is_err());
    assert_eq!(entry(&db.db,2,"other.txt")?.hash,digest(b"old"));
    db.db.execute("UPDATE meta SET value='[]' WHERE key='scan_unproven'",[])?;
    db.db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('last_scan','bad-clock')",[])?;
    assert!(observe_filtered_deferred(&w,&db,Scan::Full(false),&rules).is_err());
    assert!(db.observe_filesystem(&w,false).is_err());
    assert_eq!(entry(&db.db,2,"other.txt")?.hash,digest(b"old"));
    assert_eq!(std::fs::read(root.join("other.txt"))?,b"new");Ok(())
}

#[cfg(test)]
#[test]
fn the_client_scan_reads_a_fresh_file_again(){
    crate::index::scan_clock_tests::scenarios(|w,db|observe(w,db,Scan::Full(false)),|db|entry(&db.db,2,"a.txt").unwrap());
}

/// A scan that did not see a file proves nothing about it, whether the file was
/// on hold or excluded then. An edit that left the same time is found later.
#[cfg(test)]
#[test]
fn a_file_the_last_scan_did_not_see_is_read_again(){
    use cloudsync_base::exclusions::Rules;
    use crate::index::scan_clock_tests::{write_to,SECOND};
    let start=1_700_000_000*SECOND;
    let t=tempfile::tempdir().unwrap();let root=t.path().join("root");std::fs::create_dir(&root).unwrap();
    let w=Workspace::open(&root,&t.path().join("state")).unwrap();
    let db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
    let scan=|time:u64,rules:&Rules|{
        w.take_files_read();w.set_disk_time(time);
        observe_filtered_deferred(&w,&db,Scan::Full(false),rules).unwrap().len()
    };
    let hash=|name:&str|entry(&db.db,2,name).unwrap().hash;
    let (all,without)=(Rules::parse("").unwrap(),Rules::parse("excluded.txt").unwrap());
    for name in ["held.txt","excluded.txt","seen.txt"]{write_to(&w,name,b"one",start);}
    assert_eq!(scan(start,&all),0);
    for name in ["held.txt","excluded.txt"]{write_to(&w,name,b"two",start);}
    // Another name outside the folder puts the file on hold.
    let other=t.path().join("other-name");std::fs::hard_link(w.root.join("held.txt"),&other).unwrap();
    for time in [10,20]{
        assert_eq!(scan(start+time*SECOND,&without),1);
        assert_eq!(hash("held.txt"),digest(b"one"));
    }
    assert_eq!(w.take_files_read(),0,"a file that was seen is not read again meanwhile");
    std::fs::remove_file(&other).unwrap();
    assert_eq!(scan(start+30*SECOND,&all),0);
    for (name,content) in [("held.txt",b"two"),("excluded.txt",b"two"),("seen.txt",b"one")]{
        assert_eq!(hash(name),digest(content),"{name}");
    }
    assert_eq!(w.take_files_read(),2);
    assert_eq!(scan(start+40*SECOND,&all),0);
    assert_eq!(w.take_files_read(),0);

    // Excluded during a complete scan, then included again.
    write_to(&w,"excluded.txt",b"six",start+50*SECOND);
    scan(start+50*SECOND,&all);
    write_to(&w,"excluded.txt",b"ten",start+50*SECOND);
    scan(start+60*SECOND,&without);
    scan(start+70*SECOND,&all);
    assert_eq!(hash("excluded.txt"),digest(b"ten"));
}

#[cfg(test)]
mod move_query_tests {
    use super::*;
    use rusqlite::StatementStatus;

    #[test]
    fn descendant_lexical_bounds_preserve_component_identity() {
        for root in ["folder", "nested/child", "a_%", "科研"] {
            let (lo, hi) = prefix_bounds(root);
            for (suffix, expected) in [("", false), ("/child", true), ("/子/文件", true), ("0", false), ("00/child", false), ("._/child", false), ("-child", false)] {
                let path = format!("{root}{suffix}");
                assert_eq!(path >= lo && path < hi, expected, "{path}");
            }
        }
    }

    #[test]
    fn remote_position_commit_remove_checkpoint_and_rollback() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);")?;
        let checkpoint = "a".repeat(64);
        let read = |key:&str| -> Result<Option<String>> {
            Ok(db.query_row("SELECT value FROM meta WHERE key=?1",[key],|r|r.get(0)).optional()?)
        };
        {
            let t = db.unchecked_transaction()?;
            set_remote_position(&t,"epoch1",11,Some(&checkpoint))?;
            t.commit()?;
        }
        assert_eq!(read("remote_epoch")?.as_deref(),Some("epoch1"));
        assert_eq!(read("remote_seq")?.as_deref(),Some("11"));
        assert_eq!(read("remote_checkpoint")?,Some(checkpoint.clone()));
        {
            let t = db.unchecked_transaction()?;
            assert!(set_remote_position(&t,"invalid",12,Some("invalid hash")).is_err());
        }
        assert_eq!(read("remote_epoch")?.as_deref(),Some("epoch1"));
        assert_eq!(read("remote_seq")?.as_deref(),Some("11"));
        assert_eq!(read("remote_checkpoint")?,Some(checkpoint));
        {
            let t = db.unchecked_transaction()?;
            set_remote_position(&t,"epoch2",0,None)?;
            t.commit()?;
        }
        assert_eq!(read("remote_epoch")?.as_deref(),Some("epoch2"));
        assert_eq!(read("remote_seq")?.as_deref(),Some("0"));
        assert_eq!(read("remote_checkpoint")?,None);
        Ok(())
    }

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
    use cloudsync_base::allow_roots::{Binding, LocalPolicyStore, Outcome, Proposal, Scope, Selection};
    use cloudsync_base::exclusions::Rules;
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

#[cfg(all(test,windows))]
mod deferred_source_observation_tests {
    use super::*;
    use cloudsync_base::{exclusions::Rules,upload_source::UploadSourceError};
    use std::{fs,os::windows::fs::OpenOptionsExt};

    #[test]
    fn real_windows_shared_read_conflict_is_not_missing_and_healthy_paths_progress() {
        for full in [true,false] {
            let t=tempfile::tempdir().unwrap();
            let root=t.path().join("root");let state=t.path().join("state");
            fs::create_dir_all(root.join("docs")).unwrap();
            fs::write(root.join("docs/a-busy.bin"),b"old payload").unwrap();
            fs::write(root.join("docs/z-healthy.bin"),b"old healthy").unwrap();
            fs::write(root.join("docs/w-remote-healthy.bin"),b"old remote sibling").unwrap();
            fs::write(root.join("old-name.bin"),b"previous remote").unwrap();
            let w=Workspace::open(&root,&state).unwrap();
            let db=Index::open(&w.state.join("index.db"),&w.root).unwrap();
            let rules=Rules::default();
            assert!(observe_filtered_deferred(&w,&db,Scan::Full(true),&rules).unwrap().is_empty());
            let baseline=db.client_state().unwrap().observed;
            db.save_remote(&Entries::new(),&baseline,"fixture-epoch",1).unwrap();
            for(p,e)in &baseline{db.save_base(p,e).unwrap();}
            settle(&db).unwrap();
            let old=entry(&db.db,2,"docs/a-busy.bin").unwrap();
            fs::write(root.join("docs/a-busy.bin"),b"new payload!").unwrap();
            fs::write(root.join("docs/z-healthy.bin"),b"new healthy!").unwrap();
            fs::rename(root.join("old-name.bin"),root.join("a-new-blocked.bin")).unwrap();
            let exclusive=|p:&str|fs::OpenOptions::new().read(true).write(true).share_mode(0).open(root.join(p)).unwrap();
            let blocked=exclusive("docs/a-busy.bin");
            let blocked_new=exclusive("a-new-blocked.bin");
            let mode=if full{Scan::Full(true)}else{Scan::Paths(BTreeMap::from([
                ("docs/a-busy.bin".into(),false),("docs/z-healthy.bin".into(),false),
                ("old-name.bin".into(),true),("a-new-blocked.bin".into(),true),
            ]))};
            let held=observe_filtered_deferred(&w,&db,mode,&rules).unwrap();
            assert!(matches!(held.get("docs/a-busy.bin"),Some(UploadSourceError::Busy)));
            assert!(matches!(held.get("a-new-blocked.bin"),Some(UploadSourceError::Busy)));
            assert!(source_deferrals(&db).unwrap());
            assert!(source_deferral_related(&db,"DOCS").unwrap());
            assert!(source_deferral_related(&db,"OLD-NAME.BIN").unwrap(),"actual missing old rename endpoint was not retained");
            assert!(!source_deferral_related(&db,"docs/w-remote-healthy.bin").unwrap());
            assert!(source_deferral_related(&db,"docs/A-BUSY.BIN/child").unwrap());
            assert!(!source_deferral_related(&db,"docs/z-healthy.bin").unwrap());
            assert_eq!(entry(&db.db,2,"docs/a-busy.bin").unwrap(),old);
            assert_eq!(entry(&db.db,2,"old-name.bin").unwrap(),baseline["old-name.bin"]);
            assert!(!entry(&db.db,2,"a-new-blocked.bin").unwrap().exists());
            assert_eq!(entry(&db.db,2,"docs/z-healthy.bin").unwrap().hash,digest(b"new healthy!"));
            let stored:String=db.db.query_row("SELECT file_hash FROM content_paths WHERE path='docs/a-busy.bin'",[],|r|r.get(0)).unwrap();
            assert_eq!(stored,old.hash,"partial scan discarded old manifest identity");
            assert!(move_candidates(&db,true,"").unwrap().is_empty());
            // The remote-side revision concurrently edits the physically
            // absent old name *and* an independent healthy sibling. No
            // download may recreate the old name while its rename could
            // be the unreadable new endpoint. Unrelated download proceeds.
            let mut later_remote=baseline.clone();
            for (name,bytes) in [("old-name.bin",&b"remote edited old-name"[..]),("docs/w-remote-healthy.bin",&b"remote edited healthy"[..])]{
                let e=later_remote.get_mut(name).unwrap();
                e.hash=digest(bytes);e.size=bytes.len() as u64;
            }
            db.save_remote(&baseline,&later_remote,"fixture-epoch",2).unwrap();
            prepare(&db).unwrap();
            let planned=work(&db).unwrap().into_iter().map(|(p,_)|p).collect::<Vec<_>>();
            assert!(planned.iter().any(|p|p=="docs/z-healthy.bin"));
            assert!(planned.iter().any(|p|p=="docs/w-remote-healthy.bin"),"remote healthy sibling was wrongly held");
            for p in ["docs/a-busy.bin","a-new-blocked.bin","old-name.bin"]{
                assert!(!planned.iter().any(|x|x==p),"unsafe partial plan {p}");
            }
            settle(&db).unwrap();
            assert!(source_deferrals(&db).unwrap());
            drop(blocked);drop(blocked_new);
            // Actual compatible read-only handle is not a deferral. No new
            // filesystem notification is required to retry a durable hold.
            let reader=fs::OpenOptions::new().read(true).share_mode(7).open(root.join("docs/a-busy.bin")).unwrap();
            let held=observe_filtered_deferred(&w,&db,Scan::Unchanged,&rules).unwrap();
            assert!(held.is_empty()&&!source_deferrals(&db).unwrap());
            assert_eq!(entry(&db.db,2,"docs/a-busy.bin").unwrap().hash,digest(b"new payload!"));
            assert_eq!(entry(&db.db,2,"a-new-blocked.bin").unwrap().hash,digest(b"previous remote"));
            assert!(!entry(&db.db,2,"old-name.bin").unwrap().exists());
            drop(reader);
        }
    }
}
