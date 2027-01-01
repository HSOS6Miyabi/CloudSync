use super::*;
use std::time::Instant;

fn claim_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn ticket(name: &str) -> Option<(u64, &str)> {
    let (number, id) = name.strip_prefix("ticket-")?.split_once('-')?;
    if number.len() != 20 || !number.bytes().all(|b| b.is_ascii_digit()) || !claim_id(id) { return None; }
    let number = number.parse().ok()?;
    (number != 0).then_some((number, id))
}
fn choosing(name: &str) -> bool { name.strip_prefix("choosing-").is_some_and(claim_id) }
pub(crate) fn staging(name: &str) -> bool { name.strip_prefix(".cloudsync-upload-").is_some_and(claim_id) }

// A lock owner token must be the whole observed object. A ranged read of a
// declared length can match a prefix without proving actual EOF or retaining
// the observation metadata. This remains observation, not a delete CAS.
fn verify_remote_owner(store:&Store,record:&str,owner:&[u8])->Result<()>{
    verify_remote_owner_with_http_budget(store,record,owner,Duration::from_secs(30))
}
fn verify_remote_owner_with_http_budget(store:&Store,record:&str,owner:&[u8],http_budget:Duration)->Result<()>{
    let mut actual=Vec::with_capacity(owner.len());
    if let Store::Remote{op,runtime,..}=store{
        checked_relative(record)?;
        // Tiny HTTP owner observations need a whole-operation deadline,
        // including metadata, body EOF and final stat. Cancelling this read
        // cannot acknowledge ownership or authorize deletion. No retry here.
        cloudsync_transfer_io::wait_on(runtime, async{
            tokio::time::timeout(http_budget,remote_full_read::copy(op,record,owner.len() as u64,&mut actual)).await
                .context("storage lock owner observation deadline")?
        })?;
    }else{
        // Preserve the existing native SFTP/FTP transport timeouts.
        store.copy_full_checked(record,owner.len() as u64,&mut actual)?;
    }
    ensure!(actual.as_slice()==owner,"storage lock ownership changed: {record}");
    Ok(())
}
pub struct StorageLock {
    store: Store,
    record: String,
    owner: Vec<u8>,
    local: Option<File>,
    active: bool,
}
impl StorageLock {
    pub fn verify(&self) -> Result<()> {
        ensure!(self.active, "storage lock already released");
        if self.local.is_none() {
            verify_remote_owner(&self.store,&self.record,&self.owner)?;
        }
        Ok(())
    }
    /// When the storage, by its own clock, stored this lock.
    pub(crate) fn stored_at(&self) -> Result<std::time::SystemTime> {
        let Store::Remote{op,runtime,..}=&self.store else {anyhow::bail!("local storage has no clock of its own")};
        let meta=cloudsync_transfer_io::wait_on(runtime, async{op.stat(&self.record).await})?;
        Ok(meta.last_modified().context("the storage reports no modification time")?.into())
    }
    pub fn release(mut self) -> Result<()> {
        // An explicit release has a single outcome. Do not silently retry an
        // uncertain ownership check or failed provider deletion from Drop.
        let result = self.release_inner();
        self.active = false;
        result
    }
    fn release_inner(&mut self) -> Result<()> {
        if !self.active { return Ok(()); }
        self.verify()?;
        self.active = false;
        if let Some(file) = &self.local { fs2::FileExt::unlock(file)?; }
        else { self.store.delete_file(&self.record)?; }
        Ok(())
    }
}
impl Drop for StorageLock {
    fn drop(&mut self) {
        if let Err(error) = self.release_inner() { eprintln!("Storage lock at {}: {error:#}", self.record); }
    }
}
impl Store {
    /// Direct's destination owner is an ordinary exact token. Never allocate
    /// from untrusted remote length; a definite wrong ordinary extent/content
    /// is false, while missing/type/transport/drift remain errors as before.
    /// This is only a current observation, not an atomic remote CAS.
    pub(crate) fn direct_owner_marker_matches(&self, record:&str, expected:&[u8])->Result<bool>{
        checked_relative(record)?;
        let size=expected.len() as u64;
        if let Store::Remote{op,runtime,..}=self{
            return cloudsync_transfer_io::wait_on(runtime, async{
                tokio::time::timeout(Duration::from_secs(30),async{
                    let initial=match op.stat(record).await{
                        Ok(m)=>m,
                        Err(e) if e.kind()==ErrorKind::NotFound=>anyhow::bail!("storage file missing"),
                        Err(e)=>return Err(e.into()),
                    };
                    ensure!(initial.is_file(),"storage entry is not a file");
                    if initial.content_length()!=size{return Ok(false)}
                    let mut actual=Vec::with_capacity(expected.len());
                    remote_full_read::copy(op,record,size,&mut actual).await?;
                    Ok(actual.as_slice()==expected)
                }).await.context("Direct owner marker observation deadline")?
            });
        }
        let initial=self.stat(record)?.context("storage file missing")?;
        ensure!(initial.file,"storage entry is not a file");
        if initial.size!=size{return Ok(false)}
        let mut actual=Vec::with_capacity(expected.len());
        self.copy_full_checked(record,size,&mut actual)?;
        Ok(actual.as_slice()==expected)
    }
    fn object_mutex(&self) -> bool { matches!(self, Self::Remote{op,..} if op.info().scheme()=="s3") }
    fn claim_names(&self, dir: &str) -> Result<Vec<String>> {
        let prefix = format!("{dir}/");
        let mut names = Vec::new();
        for path in self.list(dir)? {
            let name = path.strip_prefix(&prefix).context("lock listing outside directory")?;
            if staging(name) { continue; }
            ensure!(choosing(name) || ticket(name).is_some(), "unexpected or legacy lock record at {path}");
            names.push(name.to_owned());
        }
        Ok(names)
    }
    fn visible_claims(&self, dir: &str, own: &str) -> Result<Vec<String>> {
        let deadline=Instant::now()+Duration::from_secs(5);
        loop {
            let names=self.claim_names(dir)?;
            if names.iter().any(|n| n==own){return Ok(names)}
            ensure!(Instant::now()<deadline,"storage did not list its claim: {dir}/{own}");
            cloudsync_transfer_io::sleep(Duration::from_millis(40));
        }
    }
    // Each contender writes only its own records. On a coherent directory listing,
    // Lamport's choosing phase prevents a lower ticket appearing after entry.
    // A crashed contender retains its records until explicit administrative recovery.
    fn claim_ticket(&self, dir: &str, id: &str, owner: &[u8]) -> Result<String> {
        self.mkdir(dir)?;
        let selecting = format!("{dir}/choosing-{id}");
        self.put_bytes(&selecting, owner)?;
        let mut mine = None;
        let result = (|| -> Result<String> {
            let names = self.visible_claims(dir,&format!("choosing-{id}"))?;
            let highest = names.iter().filter_map(|n|ticket(n).map(|(v,_)|v)).max().unwrap_or(0);
            let number = highest.checked_add(1).context("storage ticket overflow")?;
            let name = format!("ticket-{number:020}-{id}");
            let record = format!("{dir}/{name}");
            mine = Some(record.clone());
            self.put_bytes(&record,owner)?;
            self.delete_file(&selecting)?;
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let names = self.visible_claims(dir,&name)?;
                ensure!(!names.iter().filter_map(|n|ticket(n)).any(|key|key < (number,id)), "storage is locked: {dir}");
                if !names.iter().any(|n|choosing(n)) { return Ok(record); }
                ensure!(Instant::now() < deadline, "another client is selecting a storage ticket: {dir}");
                cloudsync_transfer_io::sleep(Duration::from_millis(40));
            }
        })();
        if result.is_err() {
            if let Some(record) = mine { self.delete_file(&record)?; }
            self.delete_file(&selecting)?;
        }
        result
    }
    pub fn lock(&self, path: &str) -> Result<StorageLock> {
        checked_relative(path)?;
        if let Some((parent,_)) = path.rsplit_once('/') { self.mkdir_lock_parent(parent)?; }
        let id = crate::model::new_id();
        let owner = serde_json::to_vec(&serde_json::json!({"version":1,"owner":id,"pid":std::process::id()}))?;
        let (record,local) = match self {
            Self::Local(root) => {
                let file=fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(local_path(root,path)?)?;
                fs2::FileExt::try_lock_exclusive(&file).with_context(||format!("storage is locked: {path}"))?;
                (path.to_owned(),Some(file))
            }
            Self::Remote{op,runtime,..} if self.object_mutex() => {
                ensure!(op.info().capability().write_with_if_not_exists,"storage lacks conditional object creation");
                cloudsync_transfer_io::wait_on(runtime, async{op.write_with(path,owner.clone()).if_not_exists(true).await})
                    .with_context(||format!("storage lock exists or cannot be created: {path}"))?;
                (path.to_owned(),None)
            }
            _ => (self.claim_ticket(path,&id,&owner)?,None),
        };
        let guard=StorageLock{store:self.clone(),record,owner,local,active:true};
        guard.verify()?; Ok(guard)
    }
    pub fn unlock(&self, path: &str, all_clients_stopped: bool) -> Result<()> {
        ensure!(all_clients_stopped,"confirm that all destination clients have stopped before removing locks");
        checked_relative(path)?;
        if let Self::Local(_) = self { return self.lock(path)?.release(); }
        if self.object_mutex() { return self.delete_file(path); }
        let prefix=format!("{path}/"); let entries=self.list(path)?;
        for entry in &entries {
            let n=entry.strip_prefix(&prefix).context("unexpected lock path")?;
            ensure!(n=="owner.json"||choosing(n)||ticket(n).is_some()||staging(n),"unexpected lock recovery entry: {entry}");
        }
        for entry in entries { self.delete_file(&entry)?; } Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remote_owner_observation_requires_whole_object_not_ranged_prefix() {
        use axum::{body::Body,extract::Request,http::{Response,StatusCode},Router};
        use std::sync::{atomic::{AtomicBool,Ordering},mpsc};
        const OWNER:&[u8]=b"synthetic-owner";
        let changed=Arc::new(AtomicBool::new(false));let state=changed.clone();let delayed=Arc::new(AtomicBool::new(false));let wait=delayed.clone();
        let log=Arc::new(std::sync::Mutex::new(Vec::<(String,Option<String>)>::new()));let seen=log.clone();
        let (ready,addr)=mpsc::channel();let (stop,done)=tokio::sync::oneshot::channel();
        let server=std::thread::spawn(move||tokio::runtime::Runtime::new().unwrap().block_on(async{
            let router=Router::new().fallback(move|req:Request|{
                let state=state.clone();let seen=seen.clone();let wait=wait.clone();async move{
                    let method=req.method().as_str().to_owned();let range=req.headers().get("range").and_then(|h|h.to_str().ok()).map(str::to_owned);
                    seen.lock().unwrap().push((method.clone(),range.clone()));
                    let reply=Response::builder();
                    if req.uri().path()!="/fixture.lock"{return reply.status(404).body(Body::empty()).unwrap()}
                    if method=="PROPFIND"{
                        let xml=format!(r#"<D:multistatus xmlns:D="DAV:"><D:response><D:href>/fixture.lock</D:href><D:propstat><D:prop><D:resourcetype/><D:getcontentlength>{}</D:getcontentlength><D:getlastmodified>Sat, 26 Dec 2026 12:00:00 GMT</D:getlastmodified></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>"#,OWNER.len());
                        return reply.status(207).header("content-type","application/xml").body(Body::from(xml)).unwrap()
                    }
                    if method=="HEAD"{return reply.status(200).header("content-length",OWNER.len()).body(Body::empty()).unwrap()}
                    if method=="GET"{
                        let mut body=OWNER.to_vec();if state.load(Ordering::SeqCst){body.push(b'!');}
                        if range.as_deref()==Some(format!("bytes=0-{}",OWNER.len()-1).as_str()){
                            return reply.status(206).header("content-range",format!("bytes 0-{}/{}",OWNER.len()-1,body.len())).header("content-length",OWNER.len()).body(Body::from(OWNER.to_vec())).unwrap()
                        }
                        if range.is_some(){return reply.status(416).body(Body::empty()).unwrap()}
                        if wait.load(Ordering::SeqCst){tokio::time::sleep(Duration::from_secs(3)).await;}
                        return reply.status(200).header("content-length",body.len()).body(Body::from(body)).unwrap()
                    }
                    reply.status(StatusCode::METHOD_NOT_ALLOWED).body(Body::empty()).unwrap()
                }
            });
            let listener=tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();ready.send(listener.local_addr().unwrap()).unwrap();
            axum::serve(listener,router).with_graceful_shutdown(async{let _=done.await;}).await.unwrap();
        }));
        let endpoint=format!("http://{}",addr.recv().unwrap());
        crate::remote_store::initialize_tls();
        let op=Operator::from_iter::<opendal::services::Webdav>([("endpoint".to_owned(),endpoint)]).unwrap();
        let client=reqwest013::Client::builder().http1_only().no_proxy().redirect(reqwest013::redirect::Policy::none()).retry(reqwest013::retry::never()).timeout(Duration::from_secs(10)).build().unwrap();
        let op=op.with_context(opendal::OperationContext::new().with_http_transport(opendal::HttpTransporter::new(opendal_http_transport_reqwest::ReqwestTransport::new(client))));
        let store=Store::Remote{op,runtime:Arc::new(tokio::runtime::Runtime::new().unwrap()),multipart:None,webdav_empty:None,webdav_trust:None,s3_condition_qualification:Arc::new(tokio::sync::Mutex::new(S3ConditionQualification::default()))};
        let positive=verify_remote_owner(&store,"fixture.lock",OWNER);
        changed.store(true,Ordering::SeqCst);
        // The earlier ranged observation can see just the expected prefix.
        let prefix=store.read("fixture.lock",0,OWNER.len() as u64);
        let refused=verify_remote_owner(&store,"fixture.lock",OWNER);
        changed.store(false,Ordering::SeqCst);delayed.store(true,Ordering::SeqCst);
        let timeout=verify_remote_owner_with_http_budget(&store,"fixture.lock",OWNER,Duration::from_secs(1));
        drop(store);stop.send(()).unwrap();server.join().unwrap();
        assert!(positive.is_ok());assert_eq!(prefix.unwrap(),OWNER);assert!(refused.is_err());
        assert!(timeout.is_err_and(|e|e.downcast_ref::<tokio::time::error::Elapsed>().is_some()),"whole owner read must expire, not accept or replay");
        let log=log.lock().unwrap();let gets=log.iter().filter(|(method,_)|method=="GET").map(|(_,range)|range.clone()).collect::<Vec<_>>();
        assert_eq!(gets,vec![None,Some(format!("bytes=0-{}",OWNER.len()-1)),None,None]);
        assert!(log.iter().all(|(method,_)|matches!(method.as_str(),"HEAD"|"PROPFIND"|"GET")));
    }
    #[test]
    fn local_mutex_and_ticket_ordering() {
        let t=tempfile::tempdir().unwrap();let store=Store::Local(t.path().into());let path="locks/test";
        let guard=store.lock(path).unwrap();assert!(store.lock(path).is_err());assert!(store.unlock(path,true).is_err());guard.release().unwrap();
        let id=crate::model::new_id();let other=crate::model::new_id();let record=store.claim_ticket("tickets",&id,b"one").unwrap();
        assert!(store.claim_ticket("tickets",&other,b"two").is_err());assert_eq!(store.list("tickets").unwrap(),vec![record.clone()]);
        store.delete_file(&record).unwrap();assert!(store.claim_ticket("tickets",&other,b"two").is_ok());
        assert!(!choosing("choosing-../escape"));assert!(ticket("ticket-00000000000000000001-invalid").is_none());
    }
}

#[cfg(test)]
mod explicit_release_tests {
    use super::*;
    #[test]
    fn normal_local_release_allows_next_owner() -> Result<()> {
        let root = tempfile::tempdir()?;
        let store = Store::Local(root.path().to_path_buf());
        let guard = store.lock("fixture.lock")?;
        guard.verify()?;
        ensure!(store.lock("fixture.lock").is_err(), "another owner entered");
        guard.release()?;
        let next = store.lock("fixture.lock")?;
        next.verify()?;
        next.release()?;
        Ok(())
    }
}
