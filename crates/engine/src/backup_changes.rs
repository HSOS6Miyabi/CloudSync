//! Durable changed-path queues and NTFS identity mapping for repository backup.
use crate::{index::Index,journal};
use cloudsync_base::{model::{self,Workspace},observer::Scan};
use anyhow::{ensure,Context,Result};
use rusqlite::{params,OptionalExtension};
use std::{collections::BTreeMap,fs,path::Path};

pub fn initialize(db:&Index)->Result<()>{
    db.db.execute_batch("CREATE TABLE IF NOT EXISTS backup_ids(path TEXT PRIMARY KEY,entry TEXT NOT NULL) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS backup_file_ids ON backup_ids(json_extract(entry,'$.file_key'));
        CREATE TABLE IF NOT EXISTS backup_dirty(path TEXT PRIMARY KEY,structural INTEGER NOT NULL) WITHOUT ROWID;
        INSERT OR IGNORE INTO meta VALUES('backup_full','1');")?;
    Ok(())
}
fn remember(db:&rusqlite::Connection,root:&Path,path:&Path)->Result<()>{
    let relative=path.strip_prefix(root)?.to_str().context("non-Unicode source path")?.replace('\\',"/");
    if relative.is_empty(){return Ok(())}
    ensure!(model::valid_path(&relative),"unsupported source path: {relative}");
    let metadata=fs::symlink_metadata(path)?;
    ensure!(!metadata.file_type().is_symlink()&&(metadata.is_file()||metadata.is_dir()),"unsupported backup file type: {relative}");
    let value=serde_json::json!({"file_key":model::file_key(path,&metadata),"kind":if metadata.is_dir(){"dir"}else{"file"}});
    db.prepare_cached("INSERT INTO backup_ids VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET entry=excluded.entry")?.execute(params![relative,serde_json::to_string(&value)?])?;
    Ok(())
}
fn subtree(db:&rusqlite::Connection,w:&Workspace,path:&Path,depth:usize)->Result<()>{
    let rules=cloudsync_base::exclusions::Rules::read(&w.state)?;
    for entry in walkdir::WalkDir::new(path).min_depth(depth).into_iter().filter_entry(|entry|{
        !entry.file_name().to_string_lossy().eq_ignore_ascii_case(model::WORK)&&
            entry.path().strip_prefix(&w.root).ok().and_then(Path::to_str).is_none_or(|path|!rules.excludes(&path.replace('\\',"/")))
    }){
        remember(db,&w.root,entry?.path())?;
    }
    Ok(())
}
pub fn observe(w:&Workspace,db:&Index,requested:Scan,resume:bool)->Result<Scan>{
    w.verify()?;
    let rules=serde_json::to_string(&cloudsync_base::exclusions::Rules::read(&w.state)?)?;
    let previous:Option<String>=db.db.query_row("SELECT value FROM meta WHERE key='backup_rules'",[],|row|row.get(0)).optional()?;
    let rules_changed=previous.as_deref()!=Some(rules.as_str());
    let requested=if rules_changed{Scan::Full(true)}else{requested};
    let (scan,cursor)=journal::plan_backup(w,db,requested,resume&&!rules_changed)?;
    if !rules_changed&&matches!(scan,Scan::Unchanged)&&cursor.is_none(){return Ok(scan)}
    let transaction=db.db.unchecked_transaction()?;
    match &scan{
        Scan::Unchanged=>{},
        Scan::Full(_)=>{
            transaction.execute("DELETE FROM backup_ids",[])?;
            subtree(&transaction,w,&w.root,1)?;
            transaction.execute("UPDATE meta SET value='1' WHERE key='backup_full'",[])?;
            transaction.execute("DELETE FROM backup_dirty",[])?;
        }
        Scan::Paths(paths)=>{
            let rules=cloudsync_base::exclusions::Rules::read(&w.state)?;
            for (name,structural) in paths{
                if rules.excludes(name){continue}
                ensure!(model::valid_path(name),"invalid backup notification path");
                transaction.prepare_cached("INSERT INTO backup_dirty VALUES(?1,?2) ON CONFLICT(path) DO UPDATE SET structural=MAX(structural,excluded.structural)")?.execute(params![name,structural])?;
                let path=w.path(name)?;
                let metadata=match fs::symlink_metadata(&path){Ok(value)=>Some(value),Err(error) if error.kind()==std::io::ErrorKind::NotFound=>None,Err(error)=>return Err(error.into())};
                if metadata.is_none()||*structural{
                    transaction.execute("DELETE FROM backup_ids WHERE path=?1 OR (path>=?2 AND path<?3)",params![name,format!("{name}/"),format!("{name}0")])?;
                }
                if let Some(metadata)=metadata{
                    if metadata.is_dir()&&*structural{subtree(&transaction,w,&path,0)?;}else{remember(&transaction,&w.root,&path)?;}
                }
            }
            let count:u64=transaction.query_row("SELECT count(*) FROM backup_dirty",[],|row|row.get(0))?;
            if count>8192{
                transaction.execute("UPDATE meta SET value='1' WHERE key='backup_full'",[])?;
                transaction.execute("DELETE FROM backup_dirty",[])?;
            }
        }
    }
    w.verify()?;
    if rules_changed{transaction.execute("INSERT INTO meta VALUES('backup_rules',?1) ON CONFLICT(key) DO UPDATE SET value=excluded.value",[rules])?;}
    journal::save(db,cursor.as_ref())?;
    transaction.commit()?;
    Ok(scan)
}
pub fn pending(db:&Index)->Result<Option<BTreeMap<String,bool>>>{
    let full:bool=db.db.query_row("SELECT value='1' FROM meta WHERE key='backup_full'",[],|row|row.get(0))?;
    if full{return Ok(None)}
    let mut query=db.db.prepare("SELECT path,structural FROM backup_dirty ORDER BY path")?;
    let paths=query.query_map([],|row|Ok((row.get(0)?,row.get(1)?)))?.collect::<rusqlite::Result<_>>()?;
    Ok(Some(paths))
}
pub fn complete(db:&Index)->Result<()>{
    let transaction=db.db.unchecked_transaction()?;
    transaction.execute("UPDATE meta SET value='0' WHERE key='backup_full'",[])?;
    transaction.execute("DELETE FROM backup_dirty",[])?;
    transaction.commit()?;Ok(())
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn pending_paths_survive_restart_and_are_cleared_after_commit(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");fs::create_dir(&root).unwrap();
        fs::write(root.join("file"),b"old").unwrap();let w=Workspace::open(&root,&temp.path().join("state")).unwrap();
        let index=w.state.join("backup.sqlite");let db=Index::open(&index,&w.root).unwrap();initialize(&db).unwrap();
        observe(&w,&db,Scan::Full(true),false).unwrap();assert!(pending(&db).unwrap().is_none());
        complete(&db).unwrap();fs::write(root.join("file"),b"new").unwrap();
        observe(&w,&db,Scan::Paths(BTreeMap::from([("file".into(),false)])),false).unwrap();drop(db);
        let db=Index::open(&index,&w.root).unwrap();initialize(&db).unwrap();
        assert_eq!(pending(&db).unwrap().unwrap(),BTreeMap::from([("file".into(),false)]));
        complete(&db).unwrap();assert!(pending(&db).unwrap().unwrap().is_empty());
        fs::remove_file(root.join("file")).unwrap();observe(&w,&db,Scan::Paths(BTreeMap::from([("file".into(),true)])),false).unwrap();
        assert_eq!(db.db.query_row("SELECT count(*) FROM backup_ids",[],|row|row.get::<_,u64>(0)).unwrap(),0);
    }
    #[test]
    fn exclusion_changes_while_stopped_require_complete_observation(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");fs::create_dir(&root).unwrap();
        fs::write(root.join("kept"),b"data").unwrap();let w=Workspace::open(&root,&temp.path().join("state")).unwrap();
        let path=w.state.join("backup.sqlite");let db=Index::open(&path,&w.root).unwrap();initialize(&db).unwrap();
        observe(&w,&db,Scan::Full(true),false).unwrap();complete(&db).unwrap();drop(db);
        fs::write(w.state.join("exclusions.txt"),"kept\n").unwrap();
        let db=Index::open(&path,&w.root).unwrap();initialize(&db).unwrap();
        assert!(matches!(observe(&w,&db,Scan::Unchanged,true).unwrap(),Scan::Full(_)));
        assert!(pending(&db).unwrap().is_none());
        assert_eq!(db.db.query_row("SELECT COUNT(*) FROM backup_ids",[],|row|row.get::<_,u64>(0)).unwrap(),0);
        complete(&db).unwrap();
        assert!(matches!(observe(&w,&db,Scan::Unchanged,true).unwrap(),Scan::Unchanged));
        fs::remove_file(w.state.join("exclusions.txt")).unwrap();
        assert!(matches!(observe(&w,&db,Scan::Unchanged,true).unwrap(),Scan::Full(_)));
        assert_eq!(db.db.query_row("SELECT COUNT(*) FROM backup_ids",[],|row|row.get::<_,u64>(0)).unwrap(),1);
    }

}
