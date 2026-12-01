//! Durable, idempotent publication of an already verified immutable snapshot.
use super::*;
use rusqlite::{params,Connection,OptionalExtension};

fn database(w:&Workspace)->Result<Connection>{
    let db=Connection::open(w.state.join("restic-publication.sqlite"))?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS publication(id INTEGER PRIMARY KEY CHECK(id=1),repository TEXT NOT NULL,label TEXT NOT NULL,path TEXT NOT NULL,payload BLOB NOT NULL,snapshot TEXT NOT NULL);")?;
    Ok(db)
}
fn send(store:&Store,path:&str,payload:&[u8])->Result<()> {
    let id=path.strip_prefix("snapshots/").context("invalid publication path")?;
    ensure!(model::valid_hash(id)&&crypto::hash(payload)==id,"invalid snapshot publication digest");
    if let Some(stat)=store.stat(path)?{
        ensure!(stat.file&&stat.size==payload.len() as u64&&store.read_all(path)?==payload,"repository snapshot object differs from pending publication");
    }else{
        store.put_bytes(path,payload)?;
        ensure!(store.read_all(path)?==payload,"snapshot publication verification failed");
    }
    Ok(())
}
pub(super) fn publish(w:&Workspace,store:&Store,repository:&str,label:&str,path:&str,payload:&[u8],snapshot:&Snapshot)->Result<()> {
    w.verify()?;
    ensure!(payload.len()<=16*1024*1024,"snapshot metadata too large");
    let db=database(w)?;
    ensure!(!db.query_row("SELECT EXISTS(SELECT 1 FROM publication)",[],|row|row.get::<_,bool>(0))?,"finish the pending snapshot before publishing another");
    db.execute("INSERT INTO publication VALUES(1,?1,?2,?3,?4,?5)",params![repository,label,path,payload,serde_json::to_string(snapshot)?])?;
    send(store,path,payload)
}
pub(super) fn resume(w:&Workspace,store:&Store,repository:&str,label:&str)->Result<Option<Snapshot>> {
    let writer=store.lock("cloudsync/writer.lock")?;
    let result=resume_locked(w,store,repository,label)?;
    writer.verify()?;
    Ok(result)
}
pub(super) fn resume_locked(w:&Workspace,store:&Store,repository:&str,label:&str)->Result<Option<Snapshot>> {
    let db=database(w)?;
    let row:Option<(String,String,String,Vec<u8>,String)>=db.query_row("SELECT repository,label,path,payload,snapshot FROM publication WHERE id=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).optional()?;
    let Some((expected,expected_label,path,payload,raw))=row else{return Ok(None)};
    ensure!(expected==repository&&expected_label==label,"pending snapshot belongs to a different repository or workspace");
    w.verify()?;
    send(store,&path,&payload)?;
    Ok(Some(serde_json::from_str(&raw)?))
}
pub fn acknowledge(w:&Workspace,snapshot:&str)->Result<()> {
    database(w)?.execute("DELETE FROM publication WHERE id=1 AND json_extract(snapshot,'$.id')=?1",[snapshot])?;
    Ok(())
}
pub fn recover(w:&Workspace,config:&Config,label:&str,session:&SharedSession)->Result<Option<Snapshot>> {
    let repository=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.repository_id();
    resume(w,&config.open()?,&repository,label)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn snapshot_publication_recovers_without_repeating_state_changes(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&temp.path().join("state")).unwrap();
        let store=Store::Local(temp.path().join("repo"));fs::create_dir(temp.path().join("repo")).unwrap();
        let payload=b"authenticated snapshot bytes";let id=crypto::hash(payload);let path=format!("snapshots/{id}");
        let snapshot=Snapshot{id:id.clone(),time:"time".into(),hostname:"test".into(),label:"test".into(),paths:vec!["workspace".into()],added_bytes:None,changed_paths:Some(vec!["a".into()])};
        publish(&w,&store,"repository","test",&path,payload,&snapshot).unwrap();
        assert!(publish(&w,&store,"repository","test",&path,payload,&snapshot).is_err());
        assert!(resume(&w,&store,"foreign","test").is_err());
        for _ in 0..2{assert_eq!(resume(&w,&store,"repository","test").unwrap().unwrap().id,id);}
        acknowledge(&w,"different").unwrap();
        assert!(resume(&w,&store,"repository","test").unwrap().is_some());
        acknowledge(&w,&id).unwrap();assert!(resume(&w,&store,"repository","test").unwrap().is_none());
        database(&w).unwrap().execute("INSERT INTO publication VALUES(1,?1,?2,?3,?4,?5)",params!["repository","test",path,payload,serde_json::to_string(&snapshot).unwrap()]).unwrap();
        store.delete_file(&path).unwrap();
        assert_eq!(resume(&w,&store,"repository","test").unwrap().unwrap().id,id);
        assert_eq!(store.read_all(&path).unwrap(),payload);
    }
    #[test]
    fn standalone_backup_completes_pending_publication_before_new_edits(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");fs::create_dir(&root).unwrap();
        let config=Config{backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),temp.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="publication-retry-test";init(&config,password).unwrap();fs::write(root.join("file"),b"before").unwrap();
        let first=backup(&root,&state,&config,password,"retry").unwrap().unwrap();
        let w=Workspace::open(&root,&state).unwrap();let store=config.open().unwrap();let session=Session::open(&config,password,None).unwrap();
        let path=format!("snapshots/{}",first.id);let bytes=store.read_all(&path).unwrap();
        publish(&w,&store,&session.repository_id(),"retry",&path,&bytes,&first).unwrap();
        store.delete_file(&path).unwrap();drop(session);
        fs::write(root.join("file"),b"after").unwrap();
        let second=backup_workspace(&w,&config,password,"retry").unwrap().unwrap();
        assert_ne!(first.id,second.id);
        let session=Session::open(&config,password,None).unwrap();
        assert_eq!(session.read_range(&first.id,"workspace/file",0,6).unwrap(),b"before");
        assert_eq!(session.read_range(&second.id,"workspace/file",0,5).unwrap(),b"after");
        assert!(resume(&w,&store,&session.repository_id(),"retry").unwrap().is_none());
    }

}
