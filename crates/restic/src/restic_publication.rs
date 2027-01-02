//! Durable, idempotent publication of an already verified immutable snapshot.
use super::*;
use rusqlite::{params,Connection,OptionalExtension};

fn database(w:&Workspace)->Result<Connection>{
    let db=Connection::open(w.state.join("restic-publication.sqlite"))?;
    db.busy_timeout(Duration::from_secs(10))?;
    db.execute_batch("PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;CREATE TABLE IF NOT EXISTS publication(id INTEGER PRIMARY KEY CHECK(id=1),repository TEXT NOT NULL,label TEXT NOT NULL,path TEXT NOT NULL,payload BLOB NOT NULL,snapshot TEXT NOT NULL);")?;
    Ok(db)
}
struct VerifiedPublication<'a>{path:&'a str,payload:&'a[u8]}
impl<'a> VerifiedPublication<'a>{
    fn qualify(algorithm:rc::RepositoryHashAlgorithm,path:&'a str,payload:&'a[u8],snapshot:&Snapshot,label:&str)->Result<Self>{
        ensure!(payload.len()<=16*1024*1024&&model::valid_hash(&snapshot.id)
            &&path==format!("snapshots/{}",snapshot.id)&&crypto::object_hash(algorithm,payload)==snapshot.id
            &&snapshot.label==label,"snapshot publication identity mismatch");
        Ok(Self{path,payload})
    }
}
fn send(store:&Store,verified:VerifiedPublication<'_>)->Result<()> {
    let VerifiedPublication{path,payload}=verified;
    if let Some(stat)=store.stat(path)?{
        ensure!(stat.file&&stat.size==payload.len() as u64&&store.read_all(path)?==payload,"repository snapshot object differs from pending publication");
    }else{
        store.put_bytes(path,payload)?;
        ensure!(store.read_all(path)?==payload,"snapshot publication verification failed");
    }
    Ok(())
}
pub(super) fn publish(w:&Workspace,store:&Store,algorithm:rc::RepositoryHashAlgorithm,repository:&str,label:&str,path:&str,payload:&[u8],snapshot:&Snapshot,parent:Option<Option<&str>>)->Result<()> {
    w.verify()?;
    let verified=VerifiedPublication::qualify(algorithm,path,payload,snapshot,label)?;
    let mut saved=serde_json::to_value(snapshot)?;
    saved["repository_hash_algorithm"]=serde_json::to_value(algorithm)?;
    if let Some(expected)=parent{saved["publication_parent"]=serde_json::to_value(expected)?;}
    let db=database(w)?;
    ensure!(!db.query_row("SELECT EXISTS(SELECT 1 FROM publication)",[],|row|row.get::<_,bool>(0))?,"finish the pending snapshot before publishing another");
    db.execute("INSERT INTO publication VALUES(1,?1,?2,?3,?4,?5)",params![repository,label,path,payload,serde_json::to_string(&saved)?])?;
    send(store,verified)
}
#[doc(hidden)] pub fn has_pending(w:&Workspace)->Result<bool>{
    Ok(database(w)?.query_row("SELECT EXISTS(SELECT 1 FROM publication WHERE id=1)",[],|r|r.get(0))?)
}
fn resume(w:&Workspace,store:&Store,algorithm:rc::RepositoryHashAlgorithm,repository:&str,label:&str,current:impl FnOnce()->Result<Option<String>>)->Result<Option<Snapshot>> {
    if !has_pending(w)?{return Ok(None)}
    let writer=store.lock("cloudsync/writer.lock")?;
    let result=resume_locked(w,store,algorithm,repository,label,current)?;
    writer.verify()?;
    Ok(result)
}
pub(super) fn resume_locked(w:&Workspace,store:&Store,algorithm:rc::RepositoryHashAlgorithm,repository:&str,label:&str,current:impl FnOnce()->Result<Option<String>>)->Result<Option<Snapshot>> {
    let mut db=database(w)?;
    let row:Option<(String,String,String,Vec<u8>,String)>=db.query_row("SELECT repository,label,path,payload,snapshot FROM publication WHERE id=1",[],|row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?,row.get(4)?))).optional()?;
    let Some((expected,expected_label,path,payload,raw))=row else{return Ok(None)};
    ensure!(expected==repository&&expected_label==label,"pending snapshot belongs to a different repository or workspace");
    let saved:serde_json::Value=serde_json::from_str(&raw)?;
    let snapshot:Snapshot=serde_json::from_value(saved.clone())?;
    // Missing marker belongs only to an explicitly standard legacy
    // publication. Native private records must persist their actual scheme.
    let saved_algorithm:rc::RepositoryHashAlgorithm=match saved.get("repository_hash_algorithm"){
        Some(v)=>serde_json::from_value(v.clone())?,
        None if algorithm==rc::RepositoryHashAlgorithm::Sha256=>rc::RepositoryHashAlgorithm::Sha256,
        None=>anyhow::bail!("native pending snapshot digest scheme absent; retain evidence"),
    };
    ensure!(saved_algorithm==algorithm,"pending snapshot belongs to different repository digest format");
    let verified=VerifiedPublication::qualify(algorithm,&path,&payload,&snapshot,label)?;
    w.verify()?;
    if let Some(parent)=saved.get("publication_parent"){
        let expected:Option<String>=serde_json::from_value(parent.clone())?;
        ensure!(expected.as_deref().is_none_or(model::valid_hash),"invalid pending snapshot parent");
        if store.stat(&path)?.is_none() && current()?!=expected{
            // Keep the candidate for recovery. Its original local edits remain queued.
            // The next normal synchronization reconciles against the newer remote head.
            let tx=db.transaction()?;
            tx.execute_batch("CREATE TABLE IF NOT EXISTS superseded_publications(path TEXT PRIMARY KEY,repository TEXT NOT NULL,label TEXT NOT NULL,payload BLOB NOT NULL,snapshot TEXT NOT NULL) WITHOUT ROWID;")?;
            tx.execute("INSERT OR IGNORE INTO superseded_publications SELECT path,repository,label,payload,snapshot FROM publication WHERE id=1",[])?;
            tx.execute("DELETE FROM publication WHERE id=1",[])?;tx.commit()?;
            return Ok(None)
        }
    }
    send(store,verified)?;
    Ok(Some(snapshot))
}
pub fn acknowledge(w:&Workspace,snapshot:&str)->Result<()> {
    database(w)?.execute("DELETE FROM publication WHERE id=1 AND json_extract(snapshot,'$.id')=?1",[snapshot])?;
    Ok(())
}
pub fn recover(w:&Workspace,config:&Config,label:&str,session:&SharedSession)->Result<Option<Snapshot>> {
    if !has_pending(w)?{return Ok(None)}
    let (repository,algorithm)={let prior=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
        (prior.repository_id(),prior.repo.repository_hash_algorithm())};
    resume(w,&checked_session_store(config,session)?,algorithm,&repository,label,||session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?.latest(label))
}

#[cfg(test)]
mod tests{
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    #[test]
    fn snapshot_publication_recovers_without_repeating_state_changes(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&temp.path().join("state")).unwrap();
        let store=Store::Local(temp.path().join("repo"));fs::create_dir(temp.path().join("repo")).unwrap();
        let payload=b"authenticated snapshot bytes";let id=crypto::object_hash(rc::RepositoryHashAlgorithm::Sha256,payload);let path=format!("snapshots/{id}");
        let snapshot=Snapshot{id:id.clone(),time:"time".into(),hostname:"test".into(),label:"test".into(),paths:vec!["workspace".into()],added_bytes:None,changed_paths:Some(vec!["a".into()]),description:None};
        publish(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repository","test",&path,payload,&snapshot,None).unwrap();
        assert!(publish(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repository","test",&path,payload,&snapshot,None).is_err());
        assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"foreign","test",||Ok(None)).is_err());
        for _ in 0..2{assert_eq!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repository","test",||Ok(None)).unwrap().unwrap().id,id);}
        acknowledge(&w,"different").unwrap();
        assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repository","test",||Ok(None)).unwrap().is_some());
        acknowledge(&w,&id).unwrap();assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repository","test",||Ok(None)).unwrap().is_none());
        database(&w).unwrap().execute("INSERT INTO publication VALUES(1,?1,?2,?3,?4,?5)",params!["repository","test",path,payload,serde_json::to_string(&snapshot).unwrap()]).unwrap();
        store.delete_file(&path).unwrap();
        assert_eq!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repository","test",||Ok(None)).unwrap().unwrap().id,id);
        assert_eq!(store.read_all(&path).unwrap(),payload);
    }
    #[test]
    fn recovery_rechecks_the_parent_before_republishing_missing_objects(){
        let tmp=tempfile::tempdir().unwrap();let root=tmp.path().join("root");fs::create_dir(&root).unwrap();
        let w=Workspace::open(&root,&tmp.path().join("state")).unwrap();
        let dir=tmp.path().join("repo");fs::create_dir(&dir).unwrap();let store=Store::Local(dir);
        let bytes=b"verified candidate";let id=crypto::object_hash(rc::RepositoryHashAlgorithm::Sha256,bytes);let path=format!("snapshots/{id}");
        let old=crypto::object_hash(rc::RepositoryHashAlgorithm::Sha256,b"old");let newer=crypto::object_hash(rc::RepositoryHashAlgorithm::Sha256,b"newer");
        let snapshot=Snapshot{id:id.clone(),time:"t".into(),hostname:"test".into(),label:"test".into(),paths:vec![],added_bytes:None,changed_paths:None,description:None};
        publish(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repo","test",&path,bytes,&snapshot,Some(Some(&old))).unwrap();
        assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repo","test",||panic!("published objects need no head lookup")).unwrap().is_some());
        store.delete_file(&path).unwrap();
        assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repo","test",||Ok(Some(newer))).unwrap().is_none());
        assert!(store.stat(&path).unwrap().is_none());assert!(!has_pending(&w).unwrap());
        let original:Vec<u8>=database(&w).unwrap().query_row("SELECT payload FROM superseded_publications WHERE path=?1",[&path],|r|r.get(0)).unwrap();
        assert_eq!(original,bytes);
        let _busy=store.lock("cloudsync/writer.lock").unwrap();
        assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,"repo","test",||panic!("idle recovery accessed repository")).unwrap().is_none());
    }
    #[test]
    fn standalone_backup_completes_pending_publication_before_new_edits(){
        let temp=tempfile::tempdir().unwrap();let root=temp.path().join("root");let state=temp.path().join("state");fs::create_dir(&root).unwrap();
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:std::collections::BTreeMap::from([("root".into(),temp.path().join("repo").to_str().unwrap().into())]),credentials:Default::default()};
        let password="publication-retry-test";init_with_cheap_key(&config,password).unwrap();fs::write(root.join("file"),b"before").unwrap();
        let first=backup(&root,&state,&config,password,"retry").unwrap().unwrap();
        let w=Workspace::open(&root,&state).unwrap();let store=config.open().unwrap();let session=Session::open(&config,password,None).unwrap();
        let path=format!("snapshots/{}",first.id);let bytes=store.read_all(&path).unwrap();
        publish(&w,&store,rc::RepositoryHashAlgorithm::Sha256,&session.repository_id(),"retry",&path,&bytes,&first,None).unwrap();
        store.delete_file(&path).unwrap();drop(session);
        fs::write(root.join("file"),b"after").unwrap();
        let second=backup_workspace(&w,&config,password,"retry").unwrap().unwrap();
        assert_ne!(first.id,second.id);
        let session=Session::open(&config,password,None).unwrap();
        assert_eq!(session.read_range(&first.id,"workspace/file",0,6).unwrap(),b"before");
        assert_eq!(session.read_range(&second.id,"workspace/file",0,5).unwrap(),b"after");
        assert!(resume(&w,&store,rc::RepositoryHashAlgorithm::Sha256,&session.repository_id(),"retry",||Ok(None)).unwrap().is_none());
    }

}
