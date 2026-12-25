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
fn staging(name: &str) -> bool { name.strip_prefix(".cloudsync-upload-").is_some_and(claim_id) }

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
            let stat = self.store.stat(&self.record)?.context("storage lock disappeared")?;
            ensure!(stat.file && stat.size == self.owner.len() as u64 && self.store.read_all(&self.record)? == self.owner,
                "storage lock ownership changed: {}", self.record);
        }
        Ok(())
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
            std::thread::sleep(Duration::from_millis(40));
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
                std::thread::sleep(Duration::from_millis(40));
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
                runtime.block_on(async{op.write_with(path,owner.clone()).if_not_exists(true).await})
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
