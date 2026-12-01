//! Restic-compatible shared and exclusive repository locks.
use super::{crypto, Store};
use anyhow::{ensure, Context, Result};
use rustic_core::{jiff::Timestamp, repofile::MasterKey};
use serde::{Deserialize, Serialize};
use std::{sync::{Arc, Mutex, mpsc},thread,time::{Duration,Instant}};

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
    store:Store,key:crypto::Key,record:Record,path:String,health:Arc<Health>,
}
impl Worker {
    fn conflicts(&self)->Result<()> {
        let now=Timestamp::now().as_second();
        let files=self.store.list("locks")?;
        ensure!(files.len()<=10000,"too many repository locks");
        for path in files {
            let Some(id)=path.strip_prefix("locks/") else {continue};
            if !crate::model::valid_hash(id){continue}
            let Some(stat)=self.store.stat(&path)? else {continue};
            ensure!(stat.file&&stat.size<=65536,"invalid repository lock object");
            let bytes=self.store.read_all(&path)?;
            ensure!(crypto::hash(&bytes)==id,"repository lock hash mismatch");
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
        let next=format!("locks/{}",crypto::hash(&data));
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
pub(super) struct Lock { stop:mpsc::Sender<()>,worker:Option<thread::JoinHandle<()>>,health:Arc<Health> }
impl Lock {
    pub(super) fn acquire(store:Store,key:MasterKey,exclusive:bool,health:Arc<Health>)->Result<Self>{
        let record=Record{time:String::new(),exclusive,hostname:std::env::var("COMPUTERNAME").or_else(|_|std::env::var("HOSTNAME")).unwrap_or_else(|_|"CloudSync".into()),username:"CloudSync".into(),pid:std::process::id(),uid:0,gid:0,cloudsync_owner:crate::model::new_id()};
        let mut owner=Worker{store,key:crypto::Key::new(key)?,record,path:String::new(),health:health.clone()};
        owner.conflicts()?;
        owner.publish()?;
        thread::sleep(Duration::from_millis(200));
        if let Err(error)=owner.conflicts(){let _=owner.store.delete_file(&owner.path);health.invalidate();return Err(error)}
        let (stop,receive)=mpsc::channel();
        let worker=thread::spawn(move||{
            loop {
                match receive.recv_timeout(REFRESH){
                    Ok(())|Err(mpsc::RecvTimeoutError::Disconnected)=>break,
                    Err(mpsc::RecvTimeoutError::Timeout)=>{
                        if let Err(error)=owner.refresh(){owner.health.invalidate();eprintln!("Repository lock refresh failed: {error:#}");break}
                    }
                }
            }
            owner.health.invalidate();
            if let Err(error)=owner.store.delete_file(&owner.path){eprintln!("Repository lock retained: {error:#}");}
        });
        Ok(Self{stop,worker:Some(worker),health})
    }
    pub(super) fn verify(&self)->Result<()>{self.health.check()}
}
impl Drop for Lock {
    fn drop(&mut self){let _=self.stop.send(());if let Some(worker)=self.worker.take(){let _=worker.join();}}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{remote_store::Config,restic};
    use std::{collections::BTreeMap,process::Command};
    #[test]
    fn compatible_readers_exclude_maintenance(){
        let temp=tempfile::tempdir().unwrap();let repo=temp.path().join("repo");
        let config=Config{backend:"local".into(),options:BTreeMap::from([("root".into(),repo.to_str().unwrap().into())]),credentials:Default::default()};
        restic::init(&config,"lock-test-password").unwrap();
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
