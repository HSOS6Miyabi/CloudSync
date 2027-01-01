//! Storage configuration: its file format, recovery and fingerprints. Opening a
//! store is `remote_store::OpenStore`, so that drivers can read a configuration
//! without depending on every network client.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,fs::{self,File},io::Read,path::Path};
/// Index file of a OneDrive workspace. Startup repair looks for it by name.
pub(crate) const ONEDRIVE_INDEX_NAME:&str="onedrive-v2.sqlite";
const WEBDAV_OPTION_KEYS:[&str;3]=["http2_enabled","http3_enabled","http_strict"];
pub fn initialize_tls(){
    static TLS:std::sync::OnceLock<()> = std::sync::OnceLock::new();
    TLS.get_or_init(||{let _=rustls::crypto::ring::default_provider().install_default();});
}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config{
    pub backend:String,
    #[serde(default)]
    pub options:BTreeMap<String,String>,
    #[serde(default)]
    pub credentials:BTreeMap<String,String>,
}
// No installed SFTP provider issues a trusted server-enforced confinement
// witness for ordinary Direct sync. Protocol metadata alone is insufficient.
pub(crate) const DIRECT_SFTP_CONFINEMENT_HOLD:&str="SFTP_DIRECT_CONFINEMENT_UNAVAILABLE: remote endpoint cannot prove safe path confinement for Direct sync; no data transfer or state change";
impl Config{
    pub(crate) fn require_ordinary_direct_admission(&self)->Result<()>{
        ensure!(self.backend!="sftp","{DIRECT_SFTP_CONFINEMENT_HOLD}");
        Ok(())
    }
    pub fn read(p:&Path)->Result<Self>{
        ensure!(fs::metadata(p)?.len()<=1024*1024,"storage configuration is too large");
        let mut raw=Vec::new();
        File::open(p)?.take(1024*1024+1).read_to_end(&mut raw)?;
        ensure!(raw.len()<=1024*1024,"storage configuration is too large");
        let bytes=raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
        Ok(serde_json::from_slice(bytes)?)
    }
    /// Read a storage config with fail-closed recovery:
    /// 1) Try normal BOM-tolerant `Config::read`.
    /// 2) Missing, unreadable, or oversized (> 1 MiB) files NEVER fall back to
    ///    LKG/backup copies — return the original error immediately.
    /// 3) On JSON syntax / unknown-field / type error of a readable <= 1 MiB
    ///    file, quarantine raw bytes, attempt scalar salvage (enforcing <= 1 MiB
    ///    serialized output and fail-closed on non-object `credentials`), or
    ///    restore newest valid `last-known-good-config.json` /
    ///    `repaired-config-backup-*.json` from `state_dir`.
    pub fn read_or_recover(p:&Path,state_dir:Option<&Path>)->Result<Self>{
        match Self::read(p){
            Ok(cfg)=>return Ok(cfg),
            Err(orig_err)=>{
                // Missing, unreadable, or oversized files are NOT evidence that
                // falling back to a stale LKG config is safe.
                let file=match File::open(p){
                    Ok(f)=>f,
                    Err(_)=>return Err(orig_err),
                };
                let mut raw=Vec::new();
                if file.take(1024*1024+1).read_to_end(&mut raw).is_err() || raw.len()>1024*1024{
                    return Err(orig_err);
                }
                if let Some(dir)=state_dir{
                    let _=crate::db_recovery::quarantine_file(dir,p,false);
                }
                let trimmed=raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
                if let Ok(serde_json::Value::Object(map))=serde_json::from_slice::<serde_json::Value>(trimmed){
                    if let Some(backend)=map.get("backend").and_then(|v|v.as_str()).map(str::trim).filter(|s|!s.is_empty()){
                        let mut options=BTreeMap::new();
                        if let Some(opts)=map.get("options").and_then(|v|v.as_object()){
                            for (k,v) in opts{
                                match v{
                                    serde_json::Value::String(s)=>{options.insert(k.clone(),s.clone());}
                                    serde_json::Value::Bool(b)=>{options.insert(k.clone(),b.to_string());}
                                    serde_json::Value::Number(n)=>{options.insert(k.clone(),n.to_string());}
                                    _=>{}
                                }
                            }
                        }
                        let mut credentials=BTreeMap::new();
                        let creds_ok=match map.get("credentials"){
                            None|Some(serde_json::Value::Null)=>true,
                            Some(serde_json::Value::Object(cs))=>{
                                let mut all_str=true;
                                for (k,v) in cs{
                                    if let Some(s)=v.as_str(){credentials.insert(k.clone(),s.to_owned());}
                                    else{all_str=false;break;}
                                }
                                all_str
                            }
                            Some(_)=>false,
                        };
                        if creds_ok{
                            let mut cfg=Config{backend:backend.to_owned(),options,credentials};
                            let within_limit=serde_json::to_vec(&cfg).is_ok_and(|b|b.len()<=1024*1024);
                            if within_limit{
                                let _=crate::sync_autorepair::auto_repair_storage_config(p,state_dir,&mut cfg);
                                crate::sync_protocol::emit_auto_repair("config-recovery","salvaged-config-json",true,&cfg.backend);
                                return Ok(cfg);
                            }
                        }
                    }
                }
                if let Some(dir)=state_dir{
                    let mut candidates=vec![dir.join("last-known-good-config.json")];
                    candidates.extend(crate::sync_autorepair::config_backups(dir).into_iter().rev());
                    for cand in candidates{
                        if let Ok(cfg)=Self::read(&cand){
                            crate::sync_protocol::emit_auto_repair("config-recovery","restored-lkg-config",true,&cfg.backend);
                            return Ok(cfg);
                        }
                    }
                }
                Err(orig_err)
            }
        }
    }
    pub fn fingerprint(&self)->Result<String>{
        let mut identity=self.clone();
        identity.options.retain(|k,_|!k.starts_with("transform_"));
        identity.credentials.retain(|k,_|!k.starts_with("transform_"));
        for key in ["multipart_part_mib","multipart_concurrency"]{
            if identity.backend=="s3"{identity.options.remove(key);}
        }
        if identity.backend=="webdav"{
            for key in WEBDAV_OPTION_KEYS{
                identity.options.remove(key);
                identity.credentials.remove(key);
            }
        }
        Ok(crate::model::digest(&serde_json::to_vec(&identity)?))
    }
    /// Identify the destination independently of credentials and transfer tuning.
    pub fn destination_fingerprint(&self)->Result<String>{
        let mut options=BTreeMap::new();
        let mut credentials=BTreeMap::new();
        if self.backend=="google-drive"{
            // The "root" alias is account-relative. Only the native sync
            // command resolves and binds that alias to a Google account.
            let id=self.options.get("root_id").filter(|v|!v.is_empty()&&*v!="root")
                .context("Google Drive shared storage requires an explicit folder ID")?;
            options.insert("root_id",id);
            if let Some(drive)=self.options.get("drive_id"){options.insert("drive_id",drive);}
        }
        if self.backend=="onedrive"{
            // /me can silently change accounts when a token rotates. Generic
            // stores need a stable target before opening a cache or a journal.
            let id=self.options.get("drive_id").filter(|v|!v.trim().is_empty())
                .context("OneDrive shared storage requires an explicit drive_id; use storage-test to discover it")?;
            options.insert("drive_id",id);
        }
        for key in ["endpoint","root","bucket"]{
            if let Some(value)=self.options.get(key){options.insert(key,value);}
            if let Some(value)=self.credentials.get(key){credentials.insert(key,value);}
        }
        Ok(crate::model::digest(&serde_json::to_vec(&(&self.backend,options,credentials))?))
    }
}
impl wps365_sdk::WpsConfig for Config {
    fn backend(&self)->&str{&self.backend}
    fn option(&self,key:&str)->Option<&str>{self.options.get(key).map(String::as_str)}
    fn credential(&self,key:&str)->Option<&str>{self.credentials.get(key).map(String::as_str)}
}
#[derive(Clone,Debug,Serialize,Deserialize,PartialEq,Eq)]
pub struct Stat{pub file:bool,pub size:u64,pub modified:Option<String>}
#[derive(Debug,Clone,Copy)]
pub(crate) enum SftpHostIdentityError{Unverified,Changed}
impl std::fmt::Display for SftpHostIdentityError{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str(match self{
            Self::Unverified=>"SSH host key verification failed",
            Self::Changed=>"SFTP reconnect host identity changed; explicit revalidation is required",
        })
    }
}
impl std::error::Error for SftpHostIdentityError{}
