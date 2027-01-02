use cloudsync_store::remote_store::OpenStore;
use super::*;

/// Persistent remote access records coordinate readers with destructive
/// maintenance. Only an explicit, quiescent recovery removes abandoned records.
pub(super) struct RemoteAccess {
    store: Store,
    path: String,
    owner: Vec<u8>,
}
impl RemoteAccess {
    pub(super) fn acquire(store: &Store, exclusive: bool) -> Result<Self> {
        let coordination=store.lock("cloudsync/coordination.lock")?;
        ensure!(store.stat("cloudsync/maintenance.json")?.is_none(),"repository maintenance is active; stop all clients before recovering an abandoned lock");
        if exclusive {
            ensure!(store.list("cloudsync/readers")?.is_empty(),"repository has active or unrecovered readers");
        }
        let id=model::new_id();
        let path=if exclusive{"cloudsync/maintenance.json".into()}else{format!("cloudsync/readers/{id}.json")};
        let owner=serde_json::to_vec(&serde_json::json!({"version":1,"owner":id,"exclusive":exclusive,"pid":std::process::id()}))?;
        store.put_bytes(&path,&owner)?;
        ensure!(store.read_all(&path)?==owner,"repository access record was not published correctly");
        coordination.release()?;
        Ok(Self{store:store.clone(),path,owner})
    }
    pub(super) fn release(&self) -> Result<()> {
        let stat=self.store.stat(&self.path)?.context("repository access record disappeared")?;
        ensure!(stat.file&&stat.size==self.owner.len() as u64&&self.store.read_all(&self.path)?==self.owner,"repository access ownership changed");
        self.store.delete_file(&self.path)
    }
}

pub fn unlock(config:&Config,password:&str,all_clients_stopped:bool)->Result<()> {
    require_restic_password(config,password)?;
    ensure!(all_clients_stopped,"--all-clients-stopped is required before removing repository locks");
    let store=config.open()?;
    // Explicit maintenance still needs an authenticated matching repository
    // format/identity before removing any coordination metadata.
    backup_identity_read(config,&store,password)?;
    unlock_store(store,all_clients_stopped)
}
fn unlock_store(store:Store,all_clients_stopped:bool)->Result<()> {
    ensure!(all_clients_stopped,"--all-clients-stopped is required before removing repository locks");
    if matches!(store,Store::Local(_)) {
        let _access=operation_lock(&store,true)?;
        let _writer=store.lock("cloudsync/writer.lock")?;
        return Ok(())
    }
    // Validate the entire reader listing before releasing either lock. A failed
    // publication can leave a sibling upload stage instead of a reader record.
    let readers=store.direct_list_children("cloudsync/readers")?;
    for (path,is_dir) in &readers {
        let unexpected=||format!("unexpected repository access record: {path}");
        let name=path.strip_prefix("cloudsync/readers/").filter(|_|!is_dir).with_context(unexpected)?;
        if cloudsync_store::remote_store::is_upload_stage(name){continue}
        let id=name.strip_suffix(".json").with_context(unexpected)?;
        ensure!(id.len()==32&&id.bytes().all(|v|v.is_ascii_hexdigit()),"invalid repository access record");
    }
    // The caller has explicitly confirmed that no process can still use these
    // claims. No age-based takeover is performed during normal operations.
    store.unlock("cloudsync/coordination.lock",true)?;
    store.unlock("cloudsync/writer.lock",true)?;
    for (path,_) in readers { store.delete_file(&path)?; }
    store.delete_file("cloudsync/maintenance.json")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    const READER:&str="cloudsync/readers/0123456789abcdef0123456789abcdef.json";
    const STAGE:&str="cloudsync/readers/.cloudsync-upload-abcdef0123456789abcdef0123456789";
    const MAINTENANCE:&str="cloudsync/maintenance.json";

    fn webdav()->Result<(tokio::runtime::Runtime,Config)>{
        let dav=dav_server::DavHandler::builder().filesystem(dav_server::memfs::MemFs::new()).build_handler();
        let router=axum::Router::new().fallback(move|req:axum::extract::Request|{
            let dav=dav.clone();
            async move{dav.handle(req).await.map(axum::body::Body::new)}
        });
        let runtime=tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build()?;
        let listener=runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))?;
        let endpoint=format!("http://{}",listener.local_addr()?);
        runtime.spawn(async move{axum::serve(listener,router).await.unwrap()});
        Ok((runtime,Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"webdav".into(),options:[("endpoint".into(),endpoint)].into(),credentials:Default::default()}))
    }

    #[test]
    fn unlock_recovers_staged_reader()->Result<()>{
        let (_server,config)=webdav()?;
        let store=config.open()?;
        store.put_bytes(STAGE,b"partial")?;
        let error=RemoteAccess::acquire(&store,true).err().expect("stage must block maintenance");
        assert_eq!(error.to_string(),"repository has active or unrecovered readers");
        store.put_bytes(READER,b"reader")?;
        store.put_bytes(MAINTENANCE,b"maintenance")?;
        unlock_store(store.clone(),true)?;
        assert!(store.list("cloudsync/readers")?.is_empty());
        assert!(store.stat(MAINTENANCE)?.is_none());
        RemoteAccess::acquire(&store,true)?.release()
    }

    #[test]
    fn unlock_rejects_unexpected_reader_before_removing_any_claims()->Result<()>{
        let records=["cloudsync/coordination.lock/owner.json","cloudsync/writer.lock/owner.json",READER,STAGE,MAINTENANCE];
        for (unexpected,dir) in [
            ("cloudsync/readers/note.txt",false),
            ("cloudsync/readers/.cloudsync-upload-1234",false),
            ("cloudsync/readers/.cloudsync-upload-ABCDEF0123456789abcdef0123456789",false),
            ("cloudsync/readers/.cloudsync-upload-00000000000000000000000000000000",true),
        ]{
            let (_server,config)=webdav()?;
            let store=config.open()?;
            for path in records{store.put_bytes(path,b"claim")?;}
            if dir{store.mkdir(unexpected)?;}else{store.put_bytes(unexpected,b"keep")?;}
            let error=unlock_store(store.clone(),true).unwrap_err();
            for path in records{assert!(store.stat(path)?.is_some(),"unlock deleted {path}");}
            assert_eq!(error.to_string(),format!("unexpected repository access record: {unexpected}"));
            assert!(store.list("cloudsync/readers")?.iter().any(|p|p==unexpected));
        }
        Ok(())
    }
}
