//! Restic-compatible shared and exclusive repository locks.
use super::{crypto, Store};
use anyhow::{ensure, Context, Result};
use rustic_core::{jiff::Timestamp, repofile::MasterKey};
use serde::{Deserialize, Serialize};
use std::{sync::{Arc, Mutex},time::{Duration,Instant}};

const REFRESH:Duration=Duration::from_secs(180);
const MAX_AGE:Duration=Duration::from_secs(1200);
#[derive(Serialize,Deserialize)]
struct Record {
    time:String,
    exclusive:bool,
    hostname:String,
    username:String,
    pid:u32,
    uid:u32,
    gid:u32,
    #[serde(default)] cloudsync_owner:String,
}
pub(super) struct Health { refreshed:Mutex<Option<Instant>> }
impl Health {
    pub(super) fn new()->Arc<Self>{Arc::new(Self{refreshed:Mutex::new(None)})}
    pub(super) fn check(&self)->Result<()>{
        let value=self.refreshed.lock().map_err(|_|anyhow::anyhow!("repository lock state unavailable"))?;
        if let Some(value)=*value{ensure!(value.elapsed()<MAX_AGE,"repository lock could not be refreshed; reopen the repository");}
        Ok(())
    }
    fn refreshed(&self)->Result<()>{*self.refreshed.lock().map_err(|_|anyhow::anyhow!("repository lock state unavailable"))?=Some(Instant::now());Ok(())}
    fn invalidate(&self){if let Ok(mut value)=self.refreshed.lock(){*value=Some(Instant::now()-MAX_AGE);}}
}
struct Worker {
    store:Store,key:crypto::Key,record:Record,path:String,health:Arc<Health>,algorithm:rustic_core::RepositoryHashAlgorithm,
}
impl Worker {
    fn conflicts(&self)->Result<()> {
        let now=Timestamp::now().as_second();
        let files=self.store.list("locks")?;
        ensure!(files.len()<=10000,"too many repository locks");
        for path in files {
            let Some(id)=path.strip_prefix("locks/") else {continue};
            if !cloudsync_base::model::valid_hash(id){continue}
            let Some(stat)=self.store.stat(&path)? else {continue};
            ensure!(stat.file&&stat.size<=65536,"invalid repository lock object");
            let bytes=self.store.read_all(&path)?;
            ensure!(crypto::object_hash(self.algorithm,&bytes)==id,"repository lock hash mismatch");
            let record:Record=serde_json::from_slice(&self.key.decrypt(&bytes)?)?;
            if record.cloudsync_owner==self.record.cloudsync_owner{continue}
            let created:Timestamp=record.time.parse().context("invalid repository lock time")?;
            if now.saturating_sub(created.as_second())>1800{continue}
            ensure!(!self.record.exclusive&&!record.exclusive,"repository locked by {} (process {})",record.hostname,record.pid);
        }
        Ok(())
    }
    fn publish(&mut self)->Result<()> {
        self.record.time=Timestamp::now().to_string();
        let data=self.key.encrypt(&serde_json::to_vec(&self.record)?)?;
        let next=format!("locks/{}",crypto::object_hash(self.algorithm,&data));
        self.store.put_bytes(&next,&data)?;
        ensure!(self.store.read_all(&next)?==data,"repository lock was not stored correctly");
        let previous=std::mem::replace(&mut self.path,next);
        self.health.refreshed()?;
        if !previous.is_empty(){self.store.delete_file(&previous)?;}
        Ok(())
    }
    fn refresh(&mut self)->Result<()> {
        self.health.check()?;
        ensure!(self.store.stat(&self.path)?.is_some(),"repository lock was removed externally");
        self.conflicts()?;
        self.publish()
    }
}
type Writer=cloudsync_store::remote_store::StorageLock;
type Done=tokio::task::JoinHandle<Result<()>>;

pub(super) fn check_context()->Result<()>{
    ensure!(cloudsync_transfer_io::in_task() || tokio::runtime::Handle::try_current().is_err(),
        "synchronous repository operation requires a transfer task or synchronous owner");
    Ok(())
}

// The cleanup task owns access for its entire lifetime. The caller hands
// back its writer before signaling stop, even if it cannot await cleanup.
pub(super) struct Lock {
    stop:Option<tokio::sync::oneshot::Sender<Option<Writer>>>,
    worker:Option<Done>,
    writer:Option<Writer>,
    health:Arc<Health>,
}
impl Lock {
    #[cfg(test)]
    fn acquire(store:Store,key:MasterKey,exclusive:bool,health:Arc<Health>)->Result<Self>{
        Self::acquire_with(store,key,rustic_core::RepositoryHashAlgorithm::Sha256,exclusive,health,None,None)
    }
    pub(super) fn acquire_with(store:Store,key:MasterKey,algorithm:rustic_core::RepositoryHashAlgorithm,exclusive:bool,health:Arc<Health>,
        access:Option<super::OperationLock>,writer:Option<Writer>)->Result<Self>{
        check_context()?;
        // Dropping the waiter must not interrupt a publish or its readback.
        // If the result is never collected, Lock::drop still signals stop.
        let job=cloudsync_base::transfer::dispatch::service(move||cloudsync_transfer_io::task(move||{
            let access=access;
            let writer=writer;
            let record=Record{time:String::new(),exclusive,hostname:std::env::var("COMPUTERNAME").or_else(|_|std::env::var("HOSTNAME")).unwrap_or_else(|_|"CloudSync".into()),username:"CloudSync".into(),pid:std::process::id(),uid:0,gid:0,cloudsync_owner:cloudsync_base::model::new_id()};
            let mut owner=Worker{store,key:crypto::Key::new(key)?,record,path:String::new(),health:health.clone(),algorithm};
            owner.conflicts()?;
            owner.publish()?;
            cloudsync_transfer_io::sleep(Duration::from_millis(200));
            if let Err(error)=owner.conflicts(){let _=owner.store.delete_file(&owner.path);health.invalidate();return Err(error)}
            let (stop,mut receive)=tokio::sync::oneshot::channel::<Option<Writer>>();
            let worker=cloudsync_base::transfer::dispatch::service(move||cloudsync_transfer_io::task(move||{
                let mut refresh=Ok(());
                let writer=loop {
                    match cloudsync_transfer_io::wait(async{tokio::time::timeout(REFRESH,&mut receive).await}){
                        Ok(signal)=>break signal.unwrap_or(None),
                        Err(_)=>if let Err(error)=owner.refresh(){
                            owner.health.invalidate();
                            eprintln!("Repository lock refresh failed: {error:#}");
                            refresh=Err(error);
                            // Never release access while a failing owner is
                            // still settling an in-flight publication.
                            break cloudsync_transfer_io::wait(receive).unwrap_or(None)
                        }
                    }
                };
                owner.health.invalidate();
                let deleted=owner.store.delete_file(&owner.path).context("repository lock retained");
                let released=writer.map(Writer::release).transpose();
                let unlocked=access.map(super::OperationLock::release).transpose();
                if let Err(error)=&deleted{eprintln!("{error:#}");}
                if let Err(error)=&released{eprintln!("Repository writer lock retained: {error:#}");}
                if let Err(error)=&unlocked{eprintln!("Repository access record retained: {error:#}");}
                refresh?;
                deleted?;
                released?;
                unlocked?;
                Ok(())
            }));
            Ok(Self{stop:Some(stop),worker:Some(worker),writer,health})
        }));
        cloudsync_transfer_io::wait(job).context("repository lock acquisition task failed")?
    }
    pub(super) fn verify(&self)->Result<()>{
        if let Some(writer)=&self.writer{writer.verify()?;}
        self.health.check()
    }
    fn stop(&mut self)->Option<Done>{
        if let Some(stop)=self.stop.take(){let _=stop.send(self.writer.take());}
        self.worker.take()
    }
    pub(super) fn close(mut self)->impl std::future::Future<Output=Result<()>>{
        let worker=self.stop();
        async move{
            if let Some(worker)=worker{
                worker.await.context("repository lock cleanup task failed")??;
            }
            Ok(())
        }
    }
}
impl Drop for Lock {
    fn drop(&mut self){
        if let Some(worker)=self.stop(){
            if !std::thread::panicking() && check_context().is_ok() {
                if let Err(error)=cloudsync_transfer_io::wait(worker).context("repository lock cleanup task failed"){
                    eprintln!("{error:#}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use cloudsync_store::remote_store::OpenStore;
    use super::*;
    use cloudsync_store::remote_store::Config;
    use crate::restic;
    use std::{collections::BTreeMap,process::Command};
    #[test]
    fn compatible_readers_exclude_maintenance(){
        let temp=tempfile::tempdir().unwrap();let repo=temp.path().join("repo");
        let config=Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"local".into(),options:BTreeMap::from([("root".into(),repo.to_str().unwrap().into())]),credentials:Default::default()};
        restic::init_with_cheap_key(&config,"lock-test-password").unwrap();
        let session=restic::Session::open(&config,"lock-test-password",None).unwrap();
        let store=config.open().unwrap();
        let shared=Lock::acquire(store.clone(),session.repo.key(),false,Health::new()).unwrap();
        assert!(Lock::acquire(store.clone(),session.repo.key(),true,Health::new()).is_err());
        if Command::new("restic").arg("version").output().is_ok(){
            let result=Command::new("restic").args(["-r",repo.to_str().unwrap(),"forget","--prune","--keep-last","1"]).env("RESTIC_PASSWORD","lock-test-password").output().unwrap();
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("locked"));
        }
        drop(shared);drop(session);
        let (repository,_access)=restic::open(&config,"lock-test-password",None).unwrap();
        assert!(Lock::acquire(store.clone(),repository.key(),true,Health::new()).is_err());
    }
}
