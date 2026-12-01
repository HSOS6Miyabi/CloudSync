use super::*;

/// An exclusive claim without automatic expiry. An uncertain network result
/// retains the remote claim until an administrator confirms all users stopped.
pub struct StorageLock {
    store: Store,
    path: String,
    owner: Vec<u8>,
    local: Option<File>,
    active: bool,
}
impl StorageLock {
    pub fn verify(&self) -> Result<()> {
        ensure!(self.active, "storage lock already released");
        if self.local.is_none() {
            let path=self.store.lock_owner_path(&self.path);
            let stat=self.store.stat(&path)?.context("storage lock disappeared")?;
            ensure!(stat.file&&stat.size==self.owner.len() as u64&&self.store.read_all(&path)? == self.owner,
                "storage lock ownership changed: {}", self.path);
        }
        Ok(())
    }
    pub fn release(mut self) -> Result<()> {
        self.release_inner()
    }
    fn release_inner(&mut self) -> Result<()> {
        if !self.active { return Ok(()); }
        self.verify()?;
        if let Some(file) = &self.local {
            fs2::FileExt::unlock(file)?;
        } else {
            self.store.delete_file(&self.store.lock_owner_path(&self.path))?;
            self.store.remove_lock_directory(&self.path)?;
        }
        self.active = false;
        Ok(())
    }
}
impl Drop for StorageLock {
    fn drop(&mut self) {
        if let Err(error) = self.release_inner() {
            eprintln!("Storage lock retained at {}: {error:#}", self.path);
        }
    }
}

impl Store {
    fn lock_is_object(&self) -> bool {
        matches!(self, Self::Remote{ftp:None,dav:None,..})
    }
    fn lock_owner_path(&self, path: &str) -> String {
        if self.lock_is_object() { path.into() } else { format!("{path}/owner.json") }
    }
    /// Acquire using a filesystem lock, S3 conditional PUT, or an atomic remote
    /// directory creation. Idempotent create-directory APIs must not be used.
    pub fn lock(&self, path: &str) -> Result<StorageLock> {
        checked_relative(path)?;
        if let Some((parent, _)) = path.rsplit_once('/') { self.mkdir(parent)?; }
        let owner = serde_json::to_vec(&serde_json::json!({
            "version":1,"owner":crate::model::new_id(),"pid":std::process::id(),
            "created":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()
        }))?;
        let mut result = StorageLock{store:self.clone(),path:path.into(),owner,local:None,active:false};
        match self {
            Self::Local(root) => {
                let file = fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(local_path(root,path)?)?;
                fs2::FileExt::try_lock_exclusive(&file).with_context(||format!("storage is locked: {path}"))?;
                result.local = Some(file);
            }
            Self::Sftp(s) => {
                s.session.mkdir(&s.path(path),0o700).with_context(||format!("storage lock exists or cannot be created: {path}"))?;
                self.put_bytes(&format!("{path}/owner.json"),&result.owner)?;
            }
            Self::Remote{ftp:Some(ftp),..} => {
                let mut connection = ftp.connect()?;
                connection.mkdir(path).with_context(||format!("storage lock exists or cannot be created: {path}"))?;
                self.put_bytes(&format!("{path}/owner.json"),&result.owner)?;
            }
            Self::Remote{dav:Some(dav),..} => {
                let response = dav.request("MKCOL",&format!("{path}/"))?.send()?;
                ensure!(response.status()==reqwest::StatusCode::CREATED,
                    "storage lock exists or cannot be created: {path} (HTTP {})", response.status());
                self.put_bytes(&format!("{path}/owner.json"),&result.owner)?;
            }
            Self::Remote{op,runtime,..} => {
                ensure!(op.info().capability().write_with_if_not_exists,"storage does not support atomic lock acquisition");
                runtime.block_on(async{op.write_with(path,result.owner.clone()).if_not_exists(true).await})
                    .with_context(||format!("storage lock exists or cannot be created: {path}"))?;
            }
        }
        result.active = true;
        result.verify()?;
        Ok(result)
    }
    fn remove_lock_directory(&self, path: &str) -> Result<()> {
        match self {
            Self::Local(_) => {}
            Self::Sftp(s) => { s.session.rmdir(&s.path(path))?; }
            Self::Remote{ftp:Some(ftp),..} => { ftp.connect()?.rmdir(path)?; }
            Self::Remote{dav:Some(dav),..} => {
                dav.request("DELETE",&format!("{path}/"))?.send()?.error_for_status()?;
            }
            Self::Remote{..} => {}
        }
        Ok(())
    }
    /// Administrative recovery only after all processes using the destination
    /// have stopped. Never call this as an automatic retry of acquisition.
    pub fn unlock(&self, path: &str, all_clients_stopped: bool) -> Result<()> {
        ensure!(all_clients_stopped,"confirm that all destination clients have stopped before removing locks");
        checked_relative(path)?;
        if let Self::Local(_) = self {
            return self.lock(path)?.release();
        }
        let owner = self.lock_owner_path(path);
        self.delete_file(&owner)?;
        if !self.lock_is_object() && self.stat(path)?.is_some() {
            ensure!(self.list(path)?.is_empty(),"lock directory contains unexpected objects");
            self.remove_lock_directory(path)?;
        }
        Ok(())
    }
}

pub struct Dav {
    base: reqwest::Url,
    http: reqwest::blocking::Client,
    username: Option<String>,
    password: Option<String>,
    token: Option<String>,
}
impl Dav {
    pub(super) fn new(options: &HashMap<String,String>) -> Result<Self> {
        let endpoint = options.get("endpoint").context("WebDAV endpoint is required")?;
        let mut base = reqwest::Url::parse(endpoint)?;
        ensure!(matches!(base.scheme(),"http"|"https") && base.host_str().is_some() && base.username().is_empty() && base.password().is_none() && base.query().is_none() && base.fragment().is_none(),"invalid WebDAV endpoint");
        {
            let mut parts = base.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid WebDAV endpoint"))?;
            parts.pop_if_empty();
            for part in options.get("root").map(String::as_str).unwrap_or("").split('/').filter(|part|!part.is_empty()) {
                ensure!(part!="." && part!=".." && !part.chars().any(char::is_control),"invalid WebDAV root");
                parts.push(part);
            }
            parts.push("");
        }
        let http=reqwest::blocking::Client::builder().connect_timeout(Duration::from_secs(15)).timeout(Duration::from_secs(120)).redirect(reqwest::redirect::Policy::none()).build()?;
        Ok(Self{base,http,username:options.get("username").cloned(),password:options.get("password").cloned(),token:options.get("token").cloned()})
    }
    fn request(&self, method: &str, path: &str) -> Result<reqwest::blocking::RequestBuilder> {
        let mut url=self.base.clone();
        {
            let mut parts=url.path_segments_mut().map_err(|_|anyhow::anyhow!("invalid WebDAV endpoint"))?;
            parts.pop_if_empty();
            for part in path.split('/') { parts.push(part); }
        }
        let mut request=self.http.request(reqwest::Method::from_bytes(method.as_bytes())?,url);
        if let Some(token)=&self.token { request=request.bearer_auth(token); }
        else if let Some(username)=&self.username { request=request.basic_auth(username,self.password.as_ref()); }
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_mutex_is_exclusive_and_recovers_after_drop() {
        let directory=tempfile::tempdir().unwrap();
        let store=Store::Local(directory.path().to_owned());
        let guard=store.lock("locks/writer").unwrap();
        assert!(store.lock("locks/writer").is_err());
        assert!(store.unlock("locks/writer",true).is_err());
        guard.verify().unwrap();
        guard.release().unwrap();
        store.lock("locks/writer").unwrap().release().unwrap();
        assert!(store.unlock("locks/writer",false).is_err());
        store.unlock("locks/writer",true).unwrap();
    }
    #[test]
    fn dav_paths_preserve_endpoint_prefix_and_escape_names() {
        let dav=Dav::new(&HashMap::from([("endpoint".into(),"https://example.invalid/dav/user/".into()),("root".into(),"/data space/".into())])).unwrap();
        let request=dav.request("MKCOL","cloudsync/a#b/").unwrap().build().unwrap();
        assert_eq!(request.url().as_str(),"https://example.invalid/dav/user/data%20space/cloudsync/a%23b/");
        assert!(Dav::new(&HashMap::from([("endpoint".into(),"https://name:secret@example.invalid".into())])).is_err());
    }
}
