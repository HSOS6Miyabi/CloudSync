//! Storage configuration: its file format, recovery and fingerprints. Opening a
//! store is `remote_store::OpenStore`, so that drivers can read a configuration
//! without depending on every network client.
use anyhow::{ensure,Context,Result};
pub use cloudsync_transfer_io::connection_security::ConnectionSecurity;
use cloudsync_transfer_io::connection_security::CONNECTION_SECURITY_OPTION_KEYS;
use serde::{Deserialize,Serialize};
use std::{collections::BTreeMap,fs::{self,File},io::Read,path::Path};
/// Index file of a OneDrive workspace. Startup repair looks for it by name.
pub const ONEDRIVE_INDEX_NAME:&str="onedrive-v2.sqlite";
const WEBDAV_OPTION_KEYS:[&str;3]=["http2_enabled","http3_enabled","http_strict"];
pub fn initialize_tls(){
    static TLS:std::sync::OnceLock<()> = std::sync::OnceLock::new();
    TLS.get_or_init(||{let _=rustls::crypto::ring::default_provider().install_default();});
}
/// Explicit immutable repository format. A configuration from before this field
/// does not decide it: there the repository itself has to prove its format, see
/// `Config::read_restic_without_format`.
#[derive(Clone,Copy,Debug,Eq,PartialEq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ResticRepositoryFormat { NativeBlake3, ResticSha256 }
#[derive(Clone,Serialize)]
pub struct Config{
    pub backend:String,
    pub processor_family:crate::processor_family::ProcessorFamily,
    #[serde(skip_serializing_if="Option::is_none")]
    pub restic_native_compression:Option<i32>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub restic_repository_format:Option<ResticRepositoryFormat>,
    #[serde(skip_serializing_if="Option::is_none")]
    pub cloudsync_checksum_compatibility_seed:Option<crate::large_file_chunk::ExternalHashCompatibility>,
    pub options:BTreeMap<String,String>,
    pub credentials:BTreeMap<String,String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigWire{
    backend:String,
    processor_family:crate::processor_family::ProcessorFamily,
    #[serde(default,deserialize_with="deserialize_native_compression")]
    restic_native_compression:Option<i32>,
    #[serde(default,deserialize_with="deserialize_repository_format")]
    restic_repository_format:Option<ResticRepositoryFormat>,
    #[serde(default,deserialize_with="deserialize_checksum_seed")]
    cloudsync_checksum_compatibility_seed:Option<crate::large_file_chunk::ExternalHashCompatibility>,
    #[serde(default)] options:BTreeMap<String,String>,
    #[serde(default)] credentials:BTreeMap<String,String>,
}
impl<'de> Deserialize<'de> for Config{
    fn deserialize<D:serde::Deserializer<'de>>(d:D)->std::result::Result<Self,D::Error>{
        let cfg=Self::from(ConfigWire::deserialize(d)?);
        cfg.validate_processor_family().map_err(serde::de::Error::custom)?;
        Ok(cfg)
    }
}
impl From<ConfigWire> for Config{
    fn from(wire:ConfigWire)->Self{
        Self{backend:wire.backend,processor_family:wire.processor_family,
            restic_native_compression:wire.restic_native_compression,restic_repository_format:wire.restic_repository_format,cloudsync_checksum_compatibility_seed:wire.cloudsync_checksum_compatibility_seed,options:wire.options,credentials:wire.credentials}
    }
}
fn deserialize_checksum_seed<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<crate::large_file_chunk::ExternalHashCompatibility>,D::Error>{
    crate::large_file_chunk::ExternalHashCompatibility::deserialize(d).map(Some)
}
fn deserialize_repository_format<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<ResticRepositoryFormat>,D::Error>{
    ResticRepositoryFormat::deserialize(d).map(Some)
}
fn deserialize_native_compression<'de,D:serde::Deserializer<'de>>(d:D)->std::result::Result<Option<i32>,D::Error>{
    i32::deserialize(d).map(Some)
}
#[cfg(test)]
#[test] fn processor_family_required_and_restic_transform_rejected()->Result<()>{
    use crate::processor_family::ProcessorFamily;
    let dir=tempfile::tempdir()?;let p=dir.path().join("storage.json");
    let old=br#"{"backend":"local","options":{}}"#;fs::write(&p,old)?;
    assert!(Config::read(&p).is_err());assert!(Config::read_or_recover(&p,Some(dir.path())).is_err());
    assert_eq!(fs::read(&p)?,old);assert_eq!(fs::read_dir(dir.path())?.count(),1);
    fs::write(&p,br#"{"backend":"local","processor_family":"cloudsync","options":{"transform_encrypt":"false"}}"#)?;
    Config::read(&p)?.require_processor_family(ProcessorFamily::CloudSync)?;
    assert!(Config::read(&p)?.require_processor_family(ProcessorFamily::Restic).is_err());
    let invalid=br#"{"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256","options":{"transform_encrypt":"false"}}"#;
    fs::write(&p,invalid)?;assert!(Config::read_or_recover(&p,Some(dir.path())).is_err());assert_eq!(fs::read(&p)?,invalid);
    let missing=br#"{"backend":"local","processor_family":"restic"}"#;
    fs::write(&p,missing)?;assert!(Config::read_or_recover(&p,Some(dir.path())).is_err());assert_eq!(fs::read(&p)?,missing);
    fs::write(&p,br#"{"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256"}"#)?;
    Config::read(&p)?.require_processor_family(ProcessorFamily::Restic)?;
    assert_eq!(Config::read(&p)?.restic_native_compression,None);
    assert_eq!(Config::read(&p)?.require_restic_repository_format()?,ResticRepositoryFormat::ResticSha256);
    fs::write(&p,br#"{"backend":"local","processor_family":"restic","restic_repository_format":"native_blake3","restic_native_compression":0}"#)?;
    assert_eq!(Config::read(&p)?.restic_native_compression,Some(0));
    assert_eq!(Config::read(&p)?.require_restic_repository_format()?,ResticRepositoryFormat::NativeBlake3);
    for invalid in [
        br#"{"backend":"local","processor_family":"cloudsync","restic_repository_format":"native_blake3"}"#.as_slice(),
        br#"{"backend":"local","processor_family":"cloudsync","restic_repository_format":null}"#.as_slice(),
        br#"{"backend":"local","processor_family":"restic","restic_repository_format":"unknown"}"#.as_slice(),
        br#"{"backend":"local","processor_family":"cloudsync","restic_native_compression":0}"#.as_slice(),
        br#"{"backend":"local","processor_family":"cloudsync","restic_native_compression":null}"#.as_slice(),
        br#"{"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256","restic_native_compression":2147483647}"#.as_slice(),
    ]{
        assert!(serde_json::from_slice::<Config>(invalid).is_err());
        fs::write(&p,invalid)?;assert!(Config::read_or_recover(&p,Some(dir.path())).is_err());assert_eq!(fs::read(&p)?,invalid);
    }
    fs::write(&p,br#"{"backend":"restic","processor_family":"restic"}"#)?;
    assert!(Config::read(&p).is_err());Ok(())
}
#[cfg(test)]
#[test] fn connection_security_is_explicit_typed_and_bound_to_current_config()->Result<()>{
    let dir=tempfile::tempdir()?;let path=dir.path().join("storage.json");
    let legacy=br#"{"backend":"webdav","processor_family":"cloudsync","options":{"endpoint":"https://fixture.invalid/dav"}}"#;
    fs::write(&path,legacy)?;
    let mut cfg=Config::read(&path)?;
    let safe=ConnectionSecurity::default();
    assert!(safe.follow_redirects&&!safe.ignore_tls_certificate_errors&&!safe.allow_cross_domain_redirects&&!safe.allow_credential_forwarding);
    assert_eq!(cfg.connection_security()?,safe);
    assert_eq!(serde_json::from_str::<ConnectionSecurity>("{}")?,safe);
    assert_eq!(serde_json::from_str::<ConnectionSecurity>(r#"{"follow_redirects":false}"#)?,ConnectionSecurity{follow_redirects:false,..safe});
    let original=cfg.fingerprint()?;let destination=cfg.destination_fingerprint()?;
    safe.write_options(&mut cfg.options);
    assert_eq!(cfg.fingerprint()?,original);
    let disabled=ConnectionSecurity{follow_redirects:false,..safe};
    disabled.write_options(&mut cfg.options);
    assert_eq!(cfg.connection_security()?,disabled);
    assert_ne!(cfg.fingerprint()?,original);
    assert_eq!(cfg.destination_fingerprint()?,destination);
    let policy=ConnectionSecurity{ignore_tls_certificate_errors:true,follow_redirects:true,allow_cross_domain_redirects:true,allow_credential_forwarding:true};
    policy.write_options(&mut cfg.options);
    fs::write(&path,serde_json::to_vec(&cfg)?)?;
    assert_eq!(Config::read(&path)?.connection_security()?,policy);
    assert_eq!(serde_json::from_slice::<ConnectionSecurity>(&serde_json::to_vec(&policy)?)?,policy);
    assert!(serde_json::from_str::<ConnectionSecurity>(r#"{"follow_redirects":"true"}"#).is_err());
    assert!(serde_json::from_str::<ConnectionSecurity>(r#"{"unknown":true}"#).is_err());
    assert_ne!(cfg.fingerprint()?,original);
    assert_eq!(cfg.destination_fingerprint()?,destination);

    // A valid but relaxed old backup cannot revive settings omitted or denied
    // by a broken current config. Invalid values are not normalized into opt-in.
    fs::write(dir.path().join("last-known-good-config.json"),serde_json::to_vec(&cfg)?)?;
    for invalid in [
        br#"{"backend":"webdav","processor_family":"cloudsync","options":{"follow_redirects":"1"}}"#.as_slice(),
        br#"{"backend":"webdav","processor_family":"cloudsync","options":{"allow_credential_forwarding":true}}"#.as_slice(),
        br#"{"backend":"webdav","processor_family":"cloudsync","credentials":{"follow_redirects":"dummy"}}"#.as_slice(),
        br#"{"backend":"webdav","processor_family":"cloudsync","connection_security":{"follow_redirects":true}}"#.as_slice(),
        br#"{"backend":"webdav","processor_family":"cloudsync","options":{"allow_credential_forwarding":"true"},"unexpected":1}"#.as_slice(),
        br#"{"backend":"webdav","processor_family":"cloudsync","options":{"follow_redirects":"false"},"unexpected":1}"#.as_slice(),
        br#"{"processor_family":"cloudsync","options":{}}"#.as_slice(),
    ]{
        fs::write(&path,invalid)?;
        assert!(Config::read(&path).is_err());
        assert!(Config::read_or_recover(&path,Some(dir.path())).is_err());
        assert_eq!(fs::read(&path)?,invalid);
    }
    Ok(())
}
#[cfg(test)]
#[test] fn only_an_absent_restic_format_is_left_to_the_repository()->Result<()>{
    let dir=tempfile::tempdir()?;let p=dir.path().join("storage.json");
    let old=br#"{"backend":"local","processor_family":"restic","options":{"root":"/r"}}"#;
    fs::write(&p,old)?;
    assert!(Config::read(&p).is_err());
    let config=Config::read_restic_without_format(&p)?.context("old configuration")?;
    assert_eq!(config.require_restic_repository_format()?,ResticRepositoryFormat::ResticSha256);
    assert_eq!(fs::read(&p)?,old);
    for named in [
        br#"{"backend":"local","processor_family":"restic","restic_repository_format":"native_blake3"}"#.as_slice(),
        br#"{"backend":"local","processor_family":"restic","restic_repository_format":"restic_sha256"}"#.as_slice(),
        br#"{"backend":"local","processor_family":"cloudsync"}"#.as_slice(),
    ]{fs::write(&p,named)?;assert!(Config::read_restic_without_format(&p)?.is_none());}
    for invalid in [
        br#"{"backend":"local","processor_family":"restic","restic_repository_format":null}"#.as_slice(),
        br#"{"backend":"local","processor_family":"restic","restic_repository_format":"unknown"}"#.as_slice(),
        br#"{"backend":"local","processor_family":"restic","options":{"transform_encrypt":"false"}}"#.as_slice(),
        br#"{"backend":"local"}"#.as_slice(),
    ]{fs::write(&p,invalid)?;assert!(Config::read_restic_without_format(&p).is_err());}
    Ok(())
}
// No installed SFTP provider issues a trusted server-enforced confinement
// witness for ordinary Direct sync. Protocol metadata alone is insufficient.
pub const DIRECT_SFTP_CONFINEMENT_HOLD:&str="SFTP_DIRECT_CONFINEMENT_UNAVAILABLE: remote endpoint cannot prove safe path confinement for Direct sync; no data transfer or state change";
pub const POLICY_SYNC_ENABLED_OPTION:&str="policy_sync_enabled";
pub const POLICY_SYNC_META_PATH_OPTION:&str="policy_sync_meta_path";
impl Config{
    /// Optional workspace-level remote policy meta file configuration (CloudSync only).
    /// Returns `Ok(Some(normalized_relative_path))` when enabled and valid, `Ok(None)` when off.
    pub fn workspace_policy_sync_config(&self)->Result<Option<String>>{
        ensure!(!self.credentials.contains_key(POLICY_SYNC_ENABLED_OPTION)
            &&!self.credentials.contains_key(POLICY_SYNC_META_PATH_OPTION),
            "policy sync choices belong to non-secret storage options");
        let enabled=self.options.get(POLICY_SYNC_ENABLED_OPTION)
            .is_some_and(|v|{
                let s=v.trim();
                s.eq_ignore_ascii_case("true")||s=="1"
            });
        if !enabled{return Ok(None)}
        ensure!(self.processor_family!=crate::processor_family::ProcessorFamily::Restic,
            "Restic family cannot enable CloudSync workspace policy sync");
        let raw_path=self.options.get(POLICY_SYNC_META_PATH_OPTION)
            .context("workspace policy sync requires policy_sync_meta_path")?;
        Ok(Some(crate::hybrid_policy_sync::validate_remote_meta_path(raw_path)?))
    }
    /// Unified connection security policy, independent of driver or processor.
    pub fn connection_security(&self)->Result<ConnectionSecurity>{
        ensure!(!CONNECTION_SECURITY_OPTION_KEYS.iter().any(|key|self.credentials.contains_key(*key)),
            "connection security choices belong to non-secret storage options");
        Ok(ConnectionSecurity::from_options(&self.options)?)
    }
    /// Family is persisted explicitly; the underlying transport is not the
    /// processor. Validate before any workspace, credential or network access.
    pub fn validate_processor_family(&self)->Result<()>{
        self.connection_security()?;
        use crate::processor_family::ProcessorFamily;
        ensure!(self.backend!="restic","Restic is a processor family, not a storage driver");
        if self.processor_family==ProcessorFamily::Restic{
            ensure!(self.cloudsync_checksum_compatibility_seed.is_none(),"Restic family cannot contain CloudSync checksum creation seed");
            ensure!(self.restic_repository_format.is_some(),"explicit Restic repository format required; existing evidence retained");
            if let Some(level)=self.restic_native_compression{
                ensure!(zstd::compression_level_range().contains(&level),"unsupported native Restic compression level");
            }
            ensure!(!self.options.keys().chain(self.credentials.keys()).any(|k|k.starts_with("transform_")),
                "Restic family cannot contain CloudSync transform settings");
        }else{
            ensure!(self.restic_repository_format.is_none(),"CloudSync family cannot contain Restic repository format");
            ensure!(self.restic_native_compression.is_none(),"CloudSync family cannot contain Restic native compression");
        }
        self.workspace_policy_sync_config()?;
        Ok(())
    }
    pub fn require_processor_family(&self,expected:crate::processor_family::ProcessorFamily)->Result<()>{
        self.validate_processor_family()?;
        ensure!(self.processor_family==expected,"processor family differs from immutable workspace owner");
        Ok(())
    }
    /// Fresh registration input only; never a runtime checksum authority.
    pub fn require_restic_repository_format(&self)->Result<ResticRepositoryFormat>{
        self.require_processor_family(crate::processor_family::ProcessorFamily::Restic)?;
        self.restic_repository_format.context("explicit Restic repository format required")
    }
    pub fn require_ordinary_direct_admission(&self)->Result<()>{
        self.require_processor_family(crate::processor_family::ProcessorFamily::CloudSync)?;
        ensure!(self.backend!="sftp","{DIRECT_SFTP_CONFINEMENT_HOLD}");
        ensure!(self.backend!="onedrive","use the native onedrive command for OneDrive synchronization");
        ensure!(self.backend!="google-drive","use the native google-drive command for Google Drive synchronization");
        Ok(())
    }
    fn parse<T:serde::de::DeserializeOwned>(p:&Path)->Result<T>{
        ensure!(fs::metadata(p)?.len()<=1024*1024,"storage configuration is too large");
        let mut raw=Vec::new();
        File::open(p)?.take(1024*1024+1).read_to_end(&mut raw)?;
        ensure!(raw.len()<=1024*1024,"storage configuration is too large");
        Ok(serde_json::from_slice(raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw))?)
    }
    pub fn read(p:&Path)->Result<Self>{
        let cfg:Self=Self::parse(p)?;
        cfg.validate_processor_family()?;
        Ok(cfg)
    }
    /// A Restic configuration from before the repository format was recorded,
    /// with the standard format filled in. That is a claim, not a fact: the
    /// caller must let the repository prove it before any other use. None if
    /// the file names a format or belongs to the other family, which `read`
    /// handles. The file is never changed.
    pub fn read_restic_without_format(p:&Path)->Result<Option<Self>>{
        let wire:ConfigWire=Self::parse(p)?;
        if wire.processor_family!=crate::processor_family::ProcessorFamily::Restic||wire.restic_repository_format.is_some(){return Ok(None)}
        let cfg=Self{restic_repository_format:Some(ResticRepositoryFormat::ResticSha256),..wire.into()};
        cfg.validate_processor_family()?;
        Ok(Some(cfg))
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
                let trimmed=raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&raw);
                // Without the original explicit family there is no authority
                // for selecting a backup or interpreting old mode/config.
                let Ok(serde_json::Value::Object(original))=serde_json::from_slice::<serde_json::Value>(trimmed)else{return Err(orig_err)};
                let Some(family)=original.get("processor_family").cloned().and_then(|v|serde_json::from_value::<crate::processor_family::ProcessorFamily>(v).ok())
                    else{return Err(orig_err)};
                // Restic settings must be exact. Never salvage away an
                // incompatible ordinary transform or infer repository secrets.
                if family==crate::processor_family::ProcessorFamily::Restic
                    ||original.contains_key("restic_native_compression")
                    ||original.contains_key("restic_repository_format")
                    ||original.contains_key("cloudsync_checksum_compatibility_seed")
                    ||original.get("backend").and_then(serde_json::Value::as_str)==Some("restic"){return Err(orig_err)}
                // Never salvage malformed security choices, or restore a backup
                // with different relaxations. This would revive opt-ins without
                // the current configuration's explicit authority.
                if original.contains_key("connection_security")||CONNECTION_SECURITY_OPTION_KEYS.iter().any(|key|
                    original.contains_key(*key)||original.get("credentials").and_then(|v|v.as_object()).is_some_and(|m|m.contains_key(*key))){
                    return Err(orig_err);
                }
                let mut security_options=BTreeMap::new();
                if let Some(opts)=original.get("options").and_then(|v|v.as_object()){
                    for key in CONNECTION_SECURITY_OPTION_KEYS{
                        if let Some(value)=opts.get(key){
                            let Some(value)=value.as_str()else{return Err(orig_err)};
                            security_options.insert(key.to_owned(),value.to_owned());
                        }
                    }
                }
                let Ok(original_security)=ConnectionSecurity::from_options(&security_options)else{return Err(orig_err)};
                // Do not infer a nondefault choice (including explicit
                // redirect disablement) from a malformed/ambiguous document.
                if original_security!=ConnectionSecurity::default(){return Err(orig_err)}
                if let Some(dir)=state_dir{
                    let _=crate::db_recovery::quarantine_file(dir,p,false);
                }
                {
                    let map=&original;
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
                            let mut cfg=Config{backend:backend.to_owned(),processor_family:family,restic_native_compression:None,restic_repository_format:None,cloudsync_checksum_compatibility_seed:None,options,credentials};
                            let within_limit=serde_json::to_vec(&cfg).is_ok_and(|b|b.len()<=1024*1024);
                            if within_limit&&cfg.validate_processor_family().is_ok()&&cfg.connection_security().is_ok_and(|p|p==original_security){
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
                            if cfg.processor_family!=family||!cfg.connection_security().is_ok_and(|p|p==original_security){continue}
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
        self.connection_security()?;
        let mut identity=self.clone();
        // Absent and explicit default values have identical authority. Any
        // nondefault choice changes the transport binding, including disabling
        // redirects. Derive defaults from the one common policy.
        let mut default_options=BTreeMap::new();
        ConnectionSecurity::default().write_options(&mut default_options);
        identity.options.retain(|k,v|default_options.get(k).map(String::as_str)!=Some(v.as_str()));
        // Repository creation policy does not change the transport identity.
        identity.restic_native_compression=None;
        identity.restic_repository_format=None;
        identity.cloudsync_checksum_compatibility_seed=None;
        identity.options.retain(|k,_|!k.starts_with("transform_")&&!k.starts_with("policy_sync_"));
        identity.credentials.retain(|k,_|!k.starts_with("transform_")&&!k.starts_with("policy_sync_"));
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
pub enum SftpHostIdentityError{Unverified,Changed}
impl std::fmt::Display for SftpHostIdentityError{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{
        f.write_str(match self{
            Self::Unverified=>"SSH host key verification failed",
            Self::Changed=>"SFTP reconnect host identity changed; explicit revalidation is required",
        })
    }
}
impl std::error::Error for SftpHostIdentityError{}

#[cfg(test)]
mod policy_sync_config_tests {
    use super::*;

    fn sample_cfg(family: &str) -> Config {
        let mut val = serde_json::json!({
            "backend": "local",
            "processor_family": family,
            "options": {},
            "credentials": {}
        });
        if family == "restic" {
            val["restic_repository_format"] = serde_json::json!("restic_sha256");
        }
        serde_json::from_value(val).unwrap()
    }

    #[test]
    fn validates_optional_workspace_policy_sync_options() {
        let mut cfg = sample_cfg("cloudsync");
        assert_eq!(cfg.workspace_policy_sync_config().unwrap(), None);

        cfg.options.insert(POLICY_SYNC_ENABLED_OPTION.into(), "true".into());
        assert!(cfg.workspace_policy_sync_config().is_err());

        cfg.options.insert(POLICY_SYNC_META_PATH_OPTION.into(), "personal\\_cloudsync-workspace_.txt".into());
        assert_eq!(
            cfg.workspace_policy_sync_config().unwrap(),
            Some("personal/_cloudsync-workspace_.txt".into())
        );

        let before = cfg.fingerprint().unwrap();
        cfg.options.insert(POLICY_SYNC_META_PATH_OPTION.into(), "other/_cloudsync-workspace_.txt".into());
        assert_eq!(cfg.fingerprint().unwrap(), before);

        cfg.options.insert(POLICY_SYNC_META_PATH_OPTION.into(), "../escape.txt".into());
        assert!(cfg.validate_processor_family().is_err());

        // Never allowed in credentials map
        let mut cred_cfg = sample_cfg("cloudsync");
        cred_cfg.credentials.insert(POLICY_SYNC_ENABLED_OPTION.into(), "ENV".into());
        assert!(cred_cfg.workspace_policy_sync_config().is_err());

        // Rejected for Restic family
        let mut restic = sample_cfg("restic");
        restic.options.insert(POLICY_SYNC_ENABLED_OPTION.into(), "true".into());
        restic.options.insert(POLICY_SYNC_META_PATH_OPTION.into(), "_cloudsync-workspace_.txt".into());
        assert!(restic.validate_processor_family().is_err());
    }
}
