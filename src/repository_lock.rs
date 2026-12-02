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

pub fn unlock(config:&Config,all_clients_stopped:bool)->Result<()> {
    ensure!(all_clients_stopped,"--all-clients-stopped is required before removing repository locks");
    let store=config.open()?;
    if matches!(store,Store::Local(_)) {
        let _access=operation_lock(&store,true)?;
        let _writer=store.lock("cloudsync/writer.lock")?;
        return Ok(())
    }
    // The caller has explicitly confirmed that no process can still use these
    // claims. No age-based takeover is performed during normal operations.
    store.unlock("cloudsync/coordination.lock",true)?;
    store.unlock("cloudsync/writer.lock",true)?;
    for path in store.list("cloudsync/readers")? {
        let Some(id)=path.strip_prefix("cloudsync/readers/").and_then(|v|v.strip_suffix(".json")) else { anyhow::bail!("unexpected repository access record: {path}"); };
        ensure!(id.len()==32&&id.bytes().all(|v|v.is_ascii_hexdigit()),"invalid repository access record");
        store.delete_file(&path)?;
    }
    store.delete_file("cloudsync/maintenance.json")?;
    Ok(())
}
